#pragma once

// Хранилище связей между событиями, редакций, ссылок, аннотаций и веток (threads).
// Перевод synapse/storage/databases/main/relations.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/events/event.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"

#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Типы данных связей, агрегаций и пагинации веток (relations.py)
// ============================================================================

// Токен пагинации списка веток (ThreadsNextBatch: "<topological>_<stream>").
struct ThreadsNextBatch {
  int64_t topological_ordering = 0;
  int64_t stream_ordering = 0;

  ThreadsNextBatch() = default;
  ThreadsNextBatch(int64_t topological_in, int64_t stream_in) noexcept
      : topological_ordering(topological_in), stream_ordering(stream_in) {}

  [[nodiscard]] std::string to_string() const;

  // Разбирает строковое представление "<topological>_<stream>".
  // При ошибке формата выбрасывает pcp::api::SynapseError(400, "Invalid threads token").
  [[nodiscard]] static ThreadsNextBatch from_string(std::string_view str);

  [[nodiscard]] bool operator==(const ThreadsNextBatch&) const noexcept = default;
  [[nodiscard]] std::strong_ordering operator<=>(
      const ThreadsNextBatch&) const noexcept = default;
};

// Минимальные сведения о связанном событии для последующей фильтрации
// игнорируемых пользователей (перевод _RelatedEvent из relations.py).
struct RelatedEvent {
  std::string event_id;
  std::string sender;

  RelatedEvent() = default;
  RelatedEvent(std::string event_id_in, std::string sender_in)
      : event_id(std::move(event_id_in)), sender(std::move(sender_in)) {}

  [[nodiscard]] bool operator==(const RelatedEvent&) const noexcept = default;
  [[nodiscard]] std::strong_ordering operator<=>(
      const RelatedEvent&) const noexcept = default;
};

// Сводка ветки (thread): количество ответов и последнее событие ветки.
struct ThreadSummary {
  int64_t count = 0;
  pcp::events::EventPtr latest_event;

  ThreadSummary() = default;
  ThreadSummary(int64_t count_in, pcp::events::EventPtr latest_event_in)
      : count(count_in), latest_event(std::move(latest_event_in)) {}
};

// Группа агрегации аннотаций для события (тип события, ключ аннотации и счётчик).
struct AggregationGroup {
  std::string type;
  std::string key;
  int64_t count = 0;

  AggregationGroup() = default;
  AggregationGroup(std::string type_in, std::string key_in, int64_t count_in)
      : type(std::move(type_in)), key(std::move(key_in)), count(count_in) {}

  [[nodiscard]] bool operator==(const AggregationGroup&) const noexcept = default;
};

// Страница связанных событий с необязательным токеном следующей страницы.
struct RelationsPage {
  std::vector<RelatedEvent> events;
  std::optional<pcp::types::StreamToken> next_token;
};

// Страница идентификаторов корневых событий веток с токеном пагинации.
struct ThreadsPage {
  std::vector<std::string> thread_ids;
  std::optional<ThreadsNextBatch> next_batch;
};

// ============================================================================
// RelationsWorkerStore (перевод synapse/storage/databases/main/relations.py)
// ============================================================================

class RelationsWorkerStore : public virtual pcp::storage::SQLBaseStore {
 public:
  // Колбэк загрузки объектов событий по списку event_id (переопределяется DataStore
  // для использования кэша событий EventsWorkerStore; по умолчанию выполняется SQL-запрос).
  using GetEventsCallback =
      std::function<std::unordered_map<std::string, pcp::events::EventPtr>(
          const std::vector<std::string>&)>;

  RelationsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  RelationsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  RelationsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  ~RelationsWorkerStore() override = default;

  // Регистрирует обработчик фонового обновления `threads_backfill`.
  void register_background_updates(BackgroundUpdater& updates);

  // Задаёт внешний загрузчик событий (например, EventsWorkerStore::get_events).
  void set_events_fetcher(GetEventsCallback callback);

  // Выполняет один пакет фонового заполнения таблицы `threads` (`_backfill_threads`).
  int64_t backfill_threads(const pcp::Json& progress, int64_t batch_size);

  // Возвращает страницу связанных событий для `event_id` с поддержкой фильтрации
  // по relation_type, event_type, направлению обхода, токенам пагинации и
  // рекурсивного обхода (до глубины 3 через WITH RECURSIVE).
  // Редакции (m.replace) для отредактированного родительского события скрываются.
  [[nodiscard]] RelationsPage get_relations_for_event(
      const std::string& room_id,
      const std::string& event_id,
      const pcp::events::EventBase& event,
      const std::optional<std::string>& relation_type = std::nullopt,
      const std::optional<std::string>& event_type = std::nullopt,
      int64_t limit = 5,
      pcp::api::Direction direction = pcp::api::Direction::BACKWARDS,
      const std::optional<pcp::types::StreamToken>& from_token = std::nullopt,
      const std::optional<pcp::types::StreamToken>& to_token = std::nullopt,
      bool recurse = false);

  // Возвращает сгруппированные аннотации (m.annotation) для указанного события:
  // кортежи (event_type, aggregation_key, count), упорядоченные по убыванию count.
  [[nodiscard]] std::vector<AggregationGroup> get_aggregation_groups_for_event(
      const std::string& event_id,
      const std::string& room_id,
      int64_t limit = 1000);

  // Возвращает все event_id событий, связанных с `event_id` одним из `relation_types`.
  [[nodiscard]] std::vector<std::string> get_all_relations_for_event_with_types(
      const std::string& event_id,
      const std::vector<std::string>& relation_types);

  // Возвращает все event_id событий, имеющих любую связь с `event_id`.
  [[nodiscard]] std::vector<std::string> get_all_relations_for_event(
      const std::string& event_id);

  // Проверяет, имеет ли указанное событие исходящую валидную связь в `event_relations`.
  [[nodiscard]] bool event_includes_relation(const std::string& event_id);

  // Проверяет, является ли `parent_id` целью хотя бы одной связи в `event_relations`.
  [[nodiscard]] bool event_is_target_of_relation(const std::string& parent_id);

  // Возвращает список m.reference-ссылок для одного события (с кэшированием).
  [[nodiscard]] std::vector<RelatedEvent> get_references_for_event(
      const std::string& event_id);

  // Пакетно возвращает карту event_id -> список m.reference-ссылок (с кэшированием).
  [[nodiscard]] std::unordered_map<std::string, std::vector<RelatedEvent>>
  get_references_for_events(const std::vector<std::string>& event_ids);

  // Возвращает последнее допустимое редактирование (m.replace) для одного события
  // (с совпадением sender, type и room_id) или nullptr.
  [[nodiscard]] pcp::events::EventPtr get_applicable_edit(
      const std::string& event_id);

  // Пакетно возвращает карту original_event_id -> последнее допустимое редактирование.
  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  get_applicable_edits(const std::vector<std::string>& event_ids);

  // Возвращает сводку ветки (число ответов и последнее событие) для одного события.
  [[nodiscard]] std::optional<ThreadSummary> get_thread_summary(
      const std::string& event_id);

  // Пакетно возвращает карту parent_event_id -> сводка ветки (или std::nullopt).
  [[nodiscard]] std::unordered_map<std::string, std::optional<ThreadSummary>>
  get_thread_summaries(const std::vector<std::string>& event_ids);

  // Возвращает количество ответов в ветках от указанных пользователей:
  // (parent_event_id, sender) -> count (для вычитания игнорируемых пользователей).
  [[nodiscard]] std::map<std::pair<std::string, std::string>, int64_t>
  get_threaded_messages_per_user(
      const std::vector<std::string>& event_ids,
      const std::set<std::string>& users = {});

  // Проверяет, участвовал ли пользователь `user_id` в ветке `event_id`.
  [[nodiscard]] bool get_thread_participated(
      const std::string& event_id,
      const std::string& user_id);

  // Пакетно проверяет участие `user_id` в указанных ветках.
  [[nodiscard]] std::unordered_map<std::string, bool> get_threads_participated(
      const std::vector<std::string>& event_ids,
      const std::string& user_id);

  // Возвращает подмножество `parent_ids`, имеющих хотя бы одну связь от указанных
  // отправителей и/или указанных типов связей.
  [[nodiscard]] std::vector<std::string> events_have_relations(
      const std::vector<std::string>& parent_ids,
      const std::optional<std::vector<std::string>>& relation_senders,
      const std::optional<std::vector<std::string>>& relation_types);

  // Проверяет, аннотировал ли `sender` событие `parent_id` тем же типом и ключом.
  [[nodiscard]] bool has_user_annotated_event(
      const std::string& parent_id,
      const std::string& event_type,
      const std::string& aggregation_key,
      const std::string& sender);

  // Возвращает страницу идентификаторов веток комнаты, упорядоченных по убыванию
  // (topological_ordering, stream_ordering) последнего ответа.
  [[nodiscard]] ThreadsPage get_threads(
      const std::string& room_id,
      int64_t limit = 5,
      const std::optional<ThreadsNextBatch>& from_token = std::nullopt);

  // Возвращает идентификатор корня ветки для события (обходя вверх цепочку связей
  // до глубины 3) либо MAIN_TIMELINE ("main").
  [[nodiscard]] std::string get_thread_id(const std::string& event_id);

  // Возвращает идентификатор ветки для квитанций прочтения (поднимается до корня
  // цепочки связей и проверяет наличие дочерних m.thread-связей) либо "main".
  [[nodiscard]] std::string get_thread_id_for_receipts(
      const std::string& event_id);

  // --- Инвалидация локальных кэшей связей ---

  void invalidate_relations_for_event(
      const std::string& room_id,
      const std::optional<std::string>& event_id = std::nullopt);
  void invalidate_references_for_event(const std::string& event_id);
  void invalidate_applicable_edit(const std::string& event_id);
  void invalidate_thread_summary(const std::string& event_id);
  void invalidate_thread_participated(
      const std::string& event_id,
      const std::optional<std::string>& user_id = std::nullopt);
  void invalidate_threads(const std::string& room_id);
  void invalidate_thread_id(const std::string& event_id);
  void invalidate_thread_id_for_receipts(const std::string& event_id);
  void invalidate_aggregation_groups_for_event(const std::string& event_id);

 protected:
  // Виртуальная точка загрузки событий по event_id; переопределяется в DataStore
  // или использует заданный GetEventsCallback / прямой параметризованный SQL-запрос.
  [[nodiscard]] virtual std::unordered_map<std::string, pcp::events::EventPtr>
  fetch_events_for_relations(const std::vector<std::string>& event_ids);

 private:
  void init_caches_and_updates(BackgroundUpdater* updates);

  BackgroundUpdater* updates_ = nullptr;
  mutable std::mutex fetcher_mutex_;
  GetEventsCallback events_fetcher_;

  std::unique_ptr<pcp::util::caches::TreeLruCache<RelationsPage>>
      relations_for_event_cache_;
  std::unique_ptr<pcp::util::caches::TreeLruCache<std::vector<AggregationGroup>>>
      aggregation_groups_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::vector<RelatedEvent>>>
      references_for_event_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, pcp::events::EventPtr>>
      applicable_edit_cache_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::optional<ThreadSummary>>>
      thread_summary_cache_;
  std::unique_ptr<pcp::util::caches::TreeLruCache<bool>>
      thread_participated_cache_;
  std::unique_ptr<pcp::util::caches::TreeLruCache<ThreadsPage>> threads_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<std::string, std::string>>
      thread_id_cache_;
  std::unique_ptr<pcp::util::caches::LruCache<std::string, std::string>>
      thread_id_for_receipts_cache_;
};

// ============================================================================
// RelationsStore (наследует RelationsWorkerStore, как в upstream relations.py)
// ============================================================================

class RelationsStore : public RelationsWorkerStore {
 public:
  using RelationsWorkerStore::RelationsWorkerStore;
};

}  // namespace pcp::storage::main

namespace std {

template <>
struct hash<pcp::storage::main::ThreadsNextBatch> {
  std::size_t operator()(
      const pcp::storage::main::ThreadsNextBatch& token) const noexcept;
};

}  // namespace std
