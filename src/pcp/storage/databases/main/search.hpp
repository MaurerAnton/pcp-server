#pragma once

// Хранилище полнотекстового поиска по событиям комнат (FTS4/FTS5/LIKE на SQLite
// и tsvector/websearch_to_tsquery/ts_headline на PostgreSQL).
// Перевод synapse/storage/databases/main/search.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/event_auth.hpp"
#include "pcp/events/event.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/events.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Структуры разбора запросов и результатов поиска (search.py)
// Тип `SearchEntry` определён в `pcp/storage/databases/main/events.hpp`
// для единого использования в `EventsStore` и `SearchWorkerStore` без дублирования.
// ============================================================================

// Фраза в поисковом запросе (слова внутри двойных кавычек).
struct SearchPhrase {
  std::vector<std::string> phrase;

  [[nodiscard]] bool operator==(const SearchPhrase&) const = default;
};

// Логические операторы поискового запроса.
enum class SearchToken : std::uint8_t {
  Not,
  Or,
  And,
};

using SearchQueryToken = std::variant<std::string, SearchPhrase, SearchToken>;
using SearchTokenList = std::vector<SearchQueryToken>;

// Один найденный результат поиска с оценкой релевантности и опциональным токеном пагинации.
struct SearchMatch {
  pcp::events::EventPtr event;
  double rank = 0.0;
  std::optional<std::string> pagination_token;
};

// Итоговый результат поиска по сообщениям или комнатам (`search_msgs` / `search_rooms`).
struct SearchQueryResult {
  std::vector<SearchMatch> results;
  std::vector<std::string> highlights;
  int64_t count = 0;

  [[nodiscard]] pcp::Json to_json() const;
};

// Заменяет нулевые кодовые точки U+0000 на пробелы перед вставкой в FTS-индекс
// (перевод _clean_value_for_search из search.py).
[[nodiscard]] std::string clean_value_for_search(std::string_view value);

// Форматирует параметры для PostgreSQL `ts_headline(..., options)` в виде "k1=v1,k2=v2"
// (для безопасной передачи через позиционный параметр `?`).
[[nodiscard]] std::string to_postgres_options(
    const std::map<std::string, std::string>& options_dict);

// Проверяет, является ли слово стоп-словом поискового токенизатора.
[[nodiscard]] bool is_stop_word(std::string_view word) noexcept;

// Преобразует пользовательский поисковый запрос в список токенов
// (поддерживает фразы в кавычках, операторы OR/AND и унарный `-`).
[[nodiscard]] SearchTokenList tokenize_query(std::string_view query);

// Преобразует список токенов в строку для SQLite MATCH и список слов подсветки.
[[nodiscard]] std::pair<std::string, std::vector<std::string>>
tokens_to_sqlite_match_query(const SearchTokenList& tokens);

// Преобразует произвольную UTF-8 строку поиска в запрос SQLite MATCH и список подсветки.
[[nodiscard]] std::pair<std::string, std::vector<std::string>>
parse_query_for_sqlite(std::string_view search_term);

// ============================================================================
// SearchWorkerStore — запись записей поиска в event_search
// ============================================================================

class SearchWorkerStore : public virtual pcp::storage::SQLBaseStore {
 public:
  SearchWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  SearchWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  SearchWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~SearchWorkerStore() override = default;

  // Добавляет записи в таблицу `event_search` в рамках активной транзакции.
  void store_search_entries_txn(LoggingTransaction& txn,
                                const std::vector<SearchEntry>& entries);

  // Удобная обёртка, выполняющая `store_search_entries_txn` в новой транзакции.
  void store_search_entries(const std::vector<SearchEntry>& entries);

  // Возвращает true, если поиск включён в конфигурации сервера (enable_search).
  [[nodiscard]] bool is_search_enabled() const noexcept;
};

// ============================================================================
// SearchBackgroundUpdateStore — фоновые переиндексации и очистка event_search
// ============================================================================

class SearchBackgroundUpdateStore : public SearchWorkerStore {
 public:
  static constexpr std::string_view EVENT_SEARCH_UPDATE_NAME = "event_search";
  static constexpr std::string_view EVENT_SEARCH_ORDER_UPDATE_NAME =
      "event_search_order";
  static constexpr std::string_view EVENT_SEARCH_USE_GIN_POSTGRES_NAME =
      "event_search_postgres_gin";
  static constexpr std::string_view EVENT_SEARCH_DELETE_NON_STRINGS =
      "event_search_sqlite_delete_non_strings";

  SearchBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  SearchBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  SearchBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  ~SearchBackgroundUpdateStore() override = default;

  // Регистрирует все 4 обработчика фоновых обновлений поиска.
  void register_background_updates(BackgroundUpdater& updates);

  int64_t background_reindex_search(const pcp::Json& progress, int64_t batch_size);
  int64_t background_reindex_gin_search(const pcp::Json& progress,
                                        int64_t batch_size);
  int64_t background_reindex_search_order(const pcp::Json& progress,
                                          int64_t batch_size);
  int64_t background_delete_non_strings(const pcp::Json& progress,
                                        int64_t batch_size);

 protected:
  BackgroundUpdater* search_updates_ = nullptr;
};

// ============================================================================
// SearchStore — полнотекстовый поиск, ранжирование, пагинация и подсветка
// ============================================================================

class SearchStore : public SearchBackgroundUpdateStore {
 public:
  // Колбэк загрузки списка событий с заданной политикой редакции (обычно Block).
  using GetEventsAsListCallback =
      std::function<std::vector<pcp::events::EventPtr>(
          const std::vector<std::string>&, pcp::EventRedactBehaviour)>;

  SearchStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  SearchStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  SearchStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  ~SearchStore() override = default;

  // Задаёт внешний загрузчик событий (например, EventsWorkerStore::get_events_as_list).
  void set_events_fetcher(GetEventsAsListCallback callback);

  // Выполняет полнотекстовый поиск по событиям комнат с сортировкой по релевантности
  // (`rank DESC LIMIT 500`, перевод `SearchStore.search_msgs`).
  [[nodiscard]] SearchQueryResult search_msgs(
      const std::vector<std::string>& room_ids,
      const std::string& search_term,
      const std::vector<std::string>& keys);

  // Выполняет полнотекстовый поиск с сортировкой по времени (recent:
  // `origin_server_ts DESC, stream_ordering DESC`) и курсорной пагинацией
  // (перевод `SearchStore.search_rooms`).
  [[nodiscard]] SearchQueryResult search_rooms(
      const std::vector<std::string>& room_ids,
      const std::string& search_term,
      const std::vector<std::string>& keys,
      int64_t limit,
      const std::optional<std::string>& pagination_token = std::nullopt);

  // Извлекает множество слов для подсветки совпадений через PostgreSQL `ts_headline`
  // (перевод `_find_highlights_in_postgres`).
  [[nodiscard]] std::set<std::string> find_highlights_in_postgres(
      const std::string& search_query,
      const std::vector<pcp::events::EventPtr>& events);

 protected:
  // Загружает события по списку event_id с учётом EventRedactBehaviour
  // (переопределяется в DataStore или использует прямой SQL-запрос с фильтром redactions).
  [[nodiscard]] virtual std::vector<pcp::events::EventPtr>
  fetch_events_as_list_for_search(const std::vector<std::string>& event_ids,
                                  pcp::EventRedactBehaviour redact_behaviour);

 private:
  mutable std::mutex search_fetcher_mutex_;
  GetEventsAsListCallback search_events_fetcher_;
};

}  // namespace pcp::storage::main
