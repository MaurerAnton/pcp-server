#include "pcp/storage/databases/main/search.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <deque>
#include <stdexcept>
#include <unordered_map>

namespace pcp::storage::main {

namespace {

// Декодирует один символ UTF-8 начиная с `pos` и сдвигает `pos` вперёд.
uint32_t decode_utf8_codepoint(std::string_view s, std::size_t& pos) noexcept {
  const unsigned char b0 = static_cast<unsigned char>(s[pos]);
  if (b0 < 0x80U) {
    ++pos;
    return b0;
  }
  if ((b0 & 0xE0U) == 0xC0U && pos + 1 < s.size()) {
    const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    if ((b1 & 0xC0U) == 0x80U) {
      pos += 2;
      return ((static_cast<uint32_t>(b0 & 0x1FU)) << 6U) |
             static_cast<uint32_t>(b1 & 0x3FU);
    }
  } else if ((b0 & 0xF0U) == 0xE0U && pos + 2 < s.size()) {
    const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    const unsigned char b2 = static_cast<unsigned char>(s[pos + 2]);
    if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U) {
      pos += 3;
      return ((static_cast<uint32_t>(b0 & 0x0FU)) << 12U) |
             ((static_cast<uint32_t>(b1 & 0x3FU)) << 6U) |
             static_cast<uint32_t>(b2 & 0x3FU);
    }
  } else if ((b0 & 0xF8U) == 0xF0U && pos + 3 < s.size()) {
    const unsigned char b1 = static_cast<unsigned char>(s[pos + 1]);
    const unsigned char b2 = static_cast<unsigned char>(s[pos + 2]);
    const unsigned char b3 = static_cast<unsigned char>(s[pos + 3]);
    if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U &&
        (b3 & 0xC0U) == 0x80U) {
      pos += 4;
      return ((static_cast<uint32_t>(b0 & 0x07U)) << 18U) |
             ((static_cast<uint32_t>(b1 & 0x3FU)) << 12U) |
             ((static_cast<uint32_t>(b2 & 0x3FU)) << 6U) |
             static_cast<uint32_t>(b3 & 0x3FU);
    }
  }
  ++pos;
  return b0;
}

// Проверяет, относится ли Unicode-кодовая точка к классу `[\w\-]` (буквы, цифры, `_`, `-`).
bool is_unicode_word_or_hyphen(uint32_t cp) noexcept {
  if (cp < 0x80U) {
    return std::isalnum(static_cast<int>(cp)) != 0 || cp == '_' || cp == '-';
  }
  // Исключаем пробельные символы и основные диапазоны пунктуации Unicode.
  if (cp == 0x00A0U || cp == 0x1680U || cp == 0x2028U || cp == 0x2029U ||
      cp == 0x202FU || cp == 0x205FU || cp == 0x3000U || cp == 0xFEFFU) {
    return false;
  }
  if ((cp >= 0x00A1U && cp <= 0x00BFU) || cp == 0x00D7U || cp == 0x00F7U) {
    return false;
  }
  if ((cp >= 0x2000U && cp <= 0x206FU) || (cp >= 0x3000U && cp <= 0x303FU) ||
      (cp >= 0xFE30U && cp <= 0xFE6FU) || (cp >= 0xFF00U && cp <= 0xFF0FU) ||
      (cp >= 0xFF1AU && cp <= 0xFF20U) || (cp >= 0xFF3BU && cp <= 0xFF40U) ||
      (cp >= 0xFF5BU && cp <= 0xFF65U)) {
    return false;
  }
  return true;
}

// Извлекает все последовательности `[\w\-]+` в UTF-8 (аналог re.findall(r"([\w\-]+)", part, re.UNICODE)).
std::deque<std::string> extract_unicode_words(std::string_view part) {
  std::deque<std::string> words;
  std::size_t pos = 0;
  std::size_t word_start = std::string_view::npos;

  while (pos < part.size()) {
    const std::size_t cp_start = pos;
    const uint32_t cp = decode_utf8_codepoint(part, pos);
    if (is_unicode_word_or_hyphen(cp)) {
      if (word_start == std::string_view::npos) {
        word_start = cp_start;
      }
    } else if (word_start != std::string_view::npos) {
      words.emplace_back(part.substr(word_start, cp_start - word_start));
      word_start = std::string_view::npos;
    }
  }
  if (word_start != std::string_view::npos) {
    words.emplace_back(part.substr(word_start));
  }
  return words;
}

std::string to_lower_ascii(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (const char ch : sv) {
    out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
  }
  return out;
}

bool parse_strict_i64(std::string_view sv, int64_t& out) noexcept {
  if (sv.empty()) {
    return false;
  }
  const char* begin = sv.data();
  const char* end = sv.data() + sv.size();
  int64_t parsed = 0;
  const auto [ptr, ec] = std::from_chars(begin, end, parsed, 10);
  if (ec != std::errc{} || ptr != end) {
    return false;
  }
  out = parsed;
  return true;
}

bool token_is_not_or_or(const SearchQueryToken& tok) noexcept {
  if (const auto* op = std::get_if<SearchToken>(&tok)) {
    return *op == SearchToken::Not || *op == SearchToken::Or;
  }
  return false;
}

// Экранирует спецсимволы LIKE ('%', '_', '\') для безопасного резервного поиска.
std::string escape_sql_like(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 4);
  out.push_back('%');
  for (const char ch : input) {
    if (ch == '%' || ch == '_' || ch == '\\') {
      out.push_back('\\');
    }
    out.push_back(ch);
  }
  out.push_back('%');
  return out;
}

std::string join_with_sep(const std::vector<std::string>& items,
                          std::string_view sep) {
  std::string out;
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.append(sep);
    }
    out.append(items[i]);
  }
  return out;
}

// Извлекает все непересекающиеся фрагменты между start_sel и stop_sel (аналог
// re.findall(f"{re.escape(start_sel)}(.*?){re.escape(stop_sel)}", headline)).
void collect_headline_highlights(std::string_view headline,
                                 std::string_view start_sel,
                                 std::string_view stop_sel,
                                 std::set<std::string>& out) {
  std::size_t pos = 0;
  while (pos < headline.size()) {
    const std::size_t start_pos = headline.find(start_sel, pos);
    if (start_pos == std::string_view::npos) {
      break;
    }
    const std::size_t content_start = start_pos + start_sel.size();
    const std::size_t stop_pos = headline.find(stop_sel, content_start);
    if (stop_pos == std::string_view::npos) {
      break;
    }
    const std::string_view matched =
        headline.substr(content_start, stop_pos - content_start);
    if (matched.find('\n') == std::string_view::npos) {
      out.insert(to_lower_ascii(matched));
      pos = stop_pos + stop_sel.size();
    } else {
      pos = content_start;
    }
  }
}

bool is_sqlite_missing_matchinfo_error(const std::exception& e) noexcept {
  const std::string_view msg(e.what());
  return msg.find("matchinfo") != std::string_view::npos ||
         msg.find("unable to use function MATCH") != std::string_view::npos;
}

}  // namespace

// ============================================================================
// Свободные функции очистки, токенизации и форматирования опций (search.py)
// ============================================================================

pcp::Json SearchQueryResult::to_json() const {
  pcp::Json arr = pcp::Json::array();
  for (const auto& m : results) {
    pcp::Json entry = pcp::Json::object();
    entry["event"] = m.event ? m.event->get_dict() : pcp::Json(nullptr);
    entry["rank"] = m.rank;
    if (m.pagination_token.has_value()) {
      entry["pagination_token"] = *m.pagination_token;
    }
    arr.push_back(std::move(entry));
  }
  return pcp::Json{
      {"results", std::move(arr)},
      {"highlights", highlights},
      {"count", count},
  };
}

std::string clean_value_for_search(std::string_view value) {
  std::string cleaned;
  cleaned.reserve(value.size());
  for (const char ch : value) {
    cleaned.push_back(ch == '\0' ? ' ' : ch);
  }
  return cleaned;
}

std::string to_postgres_options(
    const std::map<std::string, std::string>& options_dict) {
  std::string out;
  bool first = true;
  for (const auto& [k, v] : options_dict) {
    if (!first) {
      out.push_back(',');
    }
    first = false;
    out.append(k);
    out.push_back('=');
    out.append(v);
  }
  return out;
}

bool is_stop_word(std::string_view word) noexcept {
  return word == "the" || word == "a" || word == "you" || word == "me" ||
         word == "and" || word == "but";
}

SearchTokenList tokenize_query(std::string_view query) {
  SearchTokenList tokens;

  // Разбиваем запрос по двойным кавычкам (эквивалент query.split('"')).
  std::vector<std::string_view> parts;
  std::size_t start = 0;
  while (true) {
    const std::size_t quote_pos = query.find('"', start);
    if (quote_pos == std::string_view::npos) {
      parts.push_back(query.substr(start));
      break;
    }
    parts.push_back(query.substr(start, quote_pos - start));
    start = quote_pos + 1;
  }

  for (std::size_t i = 0; i < parts.size(); ++i) {
    const bool in_phrase = (i % 2U) == 1U;
    std::deque<std::string> words = extract_unicode_words(parts[i]);

    if (in_phrase) {
      std::vector<std::string> phrase;
      phrase.reserve(words.size());
      for (auto& word : words) {
        if (!is_stop_word(word)) {
          phrase.push_back(std::move(word));
        }
      }

      if (!phrase.empty()) {
        if (!tokens.empty() && !token_is_not_or_or(tokens.back())) {
          tokens.emplace_back(SearchToken::And);
        }
        tokens.emplace_back(SearchPhrase{std::move(phrase)});
      }
      continue;
    }

    while (!words.empty()) {
      std::string word = std::move(words.front());
      words.pop_front();

      if (!word.empty() && word.front() == '-') {
        tokens.emplace_back(SearchToken::Not);
        word.erase(word.begin());
        if (!word.empty()) {
          words.push_front(std::move(word));
        }
      } else if (to_lower_ascii(word) == "or") {
        tokens.emplace_back(SearchToken::Or);
      } else {
        if (is_stop_word(word)) {
          continue;
        }
        if (!tokens.empty() && !token_is_not_or_or(tokens.back())) {
          tokens.emplace_back(SearchToken::And);
        }
        tokens.emplace_back(std::move(word));
      }
    }
  }

  return tokens;
}

std::pair<std::string, std::vector<std::string>> tokens_to_sqlite_match_query(
    const SearchTokenList& tokens) {
  std::string match_query;
  std::vector<std::string> highlights;

  for (const auto& token : tokens) {
    if (const auto* word = std::get_if<std::string>(&token)) {
      match_query.append(*word);
      highlights.push_back(*word);
    } else if (const auto* phrase = std::get_if<SearchPhrase>(&token)) {
      const std::string joined = join_with_sep(phrase->phrase, " ");
      match_query.push_back('"');
      match_query.append(joined);
      match_query.push_back('"');
      highlights.push_back(joined);
    } else if (const auto* op = std::get_if<SearchToken>(&token)) {
      switch (*op) {
        case SearchToken::Not:
          match_query.append(" NOT ");
          break;
        case SearchToken::Or:
          match_query.append(" OR ");
          break;
        case SearchToken::And:
          match_query.append(" AND ");
          break;
      }
    }
  }

  return {std::move(match_query), std::move(highlights)};
}

std::pair<std::string, std::vector<std::string>> parse_query_for_sqlite(
    std::string_view search_term) {
  return tokens_to_sqlite_match_query(tokenize_query(search_term));
}

// ============================================================================
// SearchWorkerStore
// ============================================================================

SearchWorkerStore::SearchWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

SearchWorkerStore::SearchWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

SearchWorkerStore::SearchWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)) {}

bool SearchWorkerStore::is_search_enabled() const noexcept {
  if (config_ == nullptr) {
    return true;
  }
  return config_->server.enable_search;
}

void SearchWorkerStore::store_search_entries_txn(
    LoggingTransaction& txn,
    const std::vector<SearchEntry>& entries) {
  if (!is_search_enabled() || entries.empty()) {
    return;
  }

  if (database_engine_->is_postgres()) {
    const std::string sql =
        "INSERT INTO event_search "
        "(event_id, room_id, key, vector, stream_ordering, origin_server_ts) "
        "VALUES (?, ?, ?, to_tsvector('english', ?), ?, ?)";

    std::vector<SqlParams> batch;
    batch.reserve(entries.size());
    for (const auto& entry : entries) {
      batch.push_back(SqlParams{
          SqlValue(entry.event_id),
          SqlValue(entry.room_id),
          SqlValue(entry.key),
          SqlValue(clean_value_for_search(entry.value)),
          entry.stream_ordering.has_value()
              ? SqlValue(*entry.stream_ordering)
              : SqlValue(SQL_NULL),
          SqlValue(entry.origin_server_ts),
      });
    }
    txn.execute_batch(sql, batch);
  } else if (database_engine_->is_sqlite()) {
    std::vector<SqlParams> rows;
    rows.reserve(entries.size());
    for (const auto& entry : entries) {
      rows.push_back(SqlParams{
          SqlValue(entry.event_id),
          SqlValue(entry.room_id),
          SqlValue(entry.key),
          SqlValue(clean_value_for_search(entry.value)),
      });
    }
    txn.simple_insert_many_txn(
        "event_search", {"event_id", "room_id", "key", "value"}, rows);
  } else {
    throw NotSupportedError("Unrecognized database engine");
  }
}

void SearchWorkerStore::store_search_entries(
    const std::vector<SearchEntry>& entries) {
  if (!is_search_enabled() || entries.empty()) {
    return;
  }
  db_pool_->run_interaction(
      "store_search_entries",
      [&](LoggingTransaction& txn) { store_search_entries_txn(txn, entries); });
}

// ============================================================================
// SearchBackgroundUpdateStore
// ============================================================================

SearchBackgroundUpdateStore::SearchBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      SearchWorkerStore(std::move(database),
                        clock,
                        config,
                        std::move(cache_invalidation_stream)) {
  if (updates != nullptr) {
    register_background_updates(*updates);
  }
}

SearchBackgroundUpdateStore::SearchBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      SearchWorkerStore(std::move(database),
                        db_conn,
                        clock,
                        config,
                        std::move(cache_invalidation_stream)) {
  if (updates != nullptr) {
    register_background_updates(*updates);
  }
}

SearchBackgroundUpdateStore::SearchBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      SearchWorkerStore(std::move(database),
                        clock,
                        std::move(server_name),
                        std::move(cache_invalidation_stream)) {
  if (updates != nullptr) {
    register_background_updates(*updates);
  }
}

void SearchBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updates) {
  search_updates_ = &updates;

  updates.register_background_update_handler(
      std::string(EVENT_SEARCH_UPDATE_NAME),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return background_reindex_search(progress, batch_size);
      });
  updates.register_background_update_handler(
      std::string(EVENT_SEARCH_ORDER_UPDATE_NAME),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return background_reindex_search_order(progress, batch_size);
      });
  updates.register_background_update_handler(
      std::string(EVENT_SEARCH_USE_GIN_POSTGRES_NAME),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return background_reindex_gin_search(progress, batch_size);
      });
  updates.register_background_update_handler(
      std::string(EVENT_SEARCH_DELETE_NON_STRINGS),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return background_delete_non_strings(progress, batch_size);
      });
}

int64_t SearchBackgroundUpdateStore::background_reindex_search(
    const pcp::Json& progress,
    int64_t batch_size) {
  const int64_t target_min_stream_id =
      progress.at("target_min_stream_id_inclusive").get<int64_t>();
  const int64_t max_stream_id =
      progress.at("max_stream_id_exclusive").get<int64_t>();
  const int64_t rows_inserted =
      (progress.contains("rows_inserted") && progress["rows_inserted"].is_number_integer())
          ? progress["rows_inserted"].get<int64_t>()
          : 0;

  int64_t result = 0;
  if (is_search_enabled()) {
    result = db_pool_->run_interaction(
        std::string(EVENT_SEARCH_UPDATE_NAME),
        [&](LoggingTransaction& txn) -> int64_t {
          const std::string sql =
              "SELECT stream_ordering, event_id, room_id, type, json, origin_server_ts "
              "FROM events "
              "JOIN event_json USING (room_id, event_id) "
              "WHERE ? <= stream_ordering AND stream_ordering < ? "
              "AND (type = ? OR type = ? OR type = ?) "
              "ORDER BY stream_ordering DESC "
              "LIMIT ?";

          txn.execute(
              sql,
              SqlParams{
                  SqlValue(target_min_stream_id),
                  SqlValue(max_stream_id),
                  SqlValue(std::string(pcp::api::EventTypes::Name)),
                  SqlValue(std::string(pcp::api::EventTypes::Message)),
                  SqlValue(std::string(pcp::api::EventTypes::Topic)),
                  SqlValue(batch_size),
              });

          const auto rows = txn.fetchall();
          if (rows.empty()) {
            return 0;
          }

          const int64_t min_stream_id = sql_as_int(rows.back()[0]);

          std::vector<SearchEntry> event_search_rows;
          event_search_rows.reserve(rows.size());
          for (const auto& row : rows) {
            const int64_t stream_ordering = sql_as_int(row[0]);
            const std::string event_id = sql_as_str(row[1]);
            const std::string room_id = sql_as_str(row[2]);
            const std::string etype = sql_as_str(row[3]);
            const int64_t origin_server_ts = sql_as_int(row[5]);

            pcp::Json event_json;
            try {
              event_json = db_to_json(row[4]);
            } catch (const std::exception&) {
              continue;
            }
            if (!event_json.is_object() || !event_json.contains("content") ||
                !event_json["content"].is_object()) {
              continue;
            }
            const auto& content = event_json["content"];

            std::string key;
            std::string value;
            if (etype == pcp::api::EventTypes::Message) {
              key = "content.body";
              const auto it = content.find("body");
              if (it == content.end() || !it->is_string()) {
                continue;
              }
              value = it->get<std::string>();
            } else if (etype == pcp::api::EventTypes::Topic) {
              key = "content.topic";
              auto topic =
                  pcp::util::get_plain_text_topic_from_event_content(content);
              value = topic.value_or("");
            } else if (etype == pcp::api::EventTypes::Name) {
              key = "content.name";
              const auto it = content.find("name");
              if (it == content.end() || !it->is_string()) {
                continue;
              }
              value = it->get<std::string>();
            } else {
              throw std::runtime_error("unexpected event type " + etype);
            }

            event_search_rows.push_back(SearchEntry{
                .key = std::move(key),
                .value = std::move(value),
                .event_id = event_id,
                .room_id = room_id,
                .stream_ordering = stream_ordering,
                .origin_server_ts = origin_server_ts,
            });
          }

          store_search_entries_txn(txn, event_search_rows);

          const pcp::Json new_progress = {
              {"target_min_stream_id_inclusive", target_min_stream_id},
              {"max_stream_id_exclusive", min_stream_id},
              {"rows_inserted",
               rows_inserted + static_cast<int64_t>(event_search_rows.size())},
          };

          if (search_updates_ != nullptr) {
            search_updates_->background_update_progress_txn(
                txn, EVENT_SEARCH_UPDATE_NAME, new_progress);
          } else {
            txn.simple_update_txn(
                "background_updates",
                SqlKeyValues{
                    {"update_name", SqlValue(std::string(EVENT_SEARCH_UPDATE_NAME))}},
                SqlKeyValues{{"progress_json",
                              SqlValue(pcp::util::encode_json(new_progress))}});
          }

          return static_cast<int64_t>(event_search_rows.size());
        });
  }

  if (result == 0) {
    if (search_updates_ != nullptr) {
      search_updates_->end_background_update(EVENT_SEARCH_UPDATE_NAME);
    } else {
      db_pool_->simple_delete(
          "background_updates",
          SqlKeyValues{
              {"update_name", SqlValue(std::string(EVENT_SEARCH_UPDATE_NAME))}},
          "end_event_search_update");
    }
  }

  return result;
}

int64_t SearchBackgroundUpdateStore::background_reindex_gin_search(
    const pcp::Json& /*progress*/,
    int64_t /*batch_size*/) {
  if (database_engine_->is_postgres()) {
    db_pool_->run_with_connection([](LoggingDatabaseConnection& conn) {
      conn.rollback();
      conn.engine().attempt_to_set_autocommit(conn.raw_connection(), true);
      struct AutocommitResetGuard {
        LoggingDatabaseConnection* c;
        ~AutocommitResetGuard() noexcept {
          try {
            c->engine().attempt_to_set_autocommit(c->raw_connection(), false);
          } catch (...) {
          }
        }
      } guard{&conn};

      auto cur = conn.logging_cursor("background_reindex_gin_search");
      try {
        cur->execute(
            "CREATE INDEX CONCURRENTLY event_search_fts_idx "
            "ON event_search USING GIN (vector)");
      } catch (const ProgrammingError& e) {
        pcp::logging::get_logger("synapse.storage.databases.main.search")
            ->warningf("Ignoring error '%s' when trying to switch from GIST to GIN",
                       e.what());
      }
      cur->execute("DROP INDEX IF EXISTS event_search_fts_idx_gist");
    });
  }

  if (search_updates_ != nullptr) {
    search_updates_->end_background_update(EVENT_SEARCH_USE_GIN_POSTGRES_NAME);
  } else {
    db_pool_->simple_delete(
        "background_updates",
        SqlKeyValues{{"update_name",
                      SqlValue(std::string(EVENT_SEARCH_USE_GIN_POSTGRES_NAME))}},
        "end_event_search_gin_update");
  }
  return 1;
}

int64_t SearchBackgroundUpdateStore::background_reindex_search_order(
    const pcp::Json& progress,
    int64_t batch_size) {
  const int64_t target_min_stream_id =
      progress.at("target_min_stream_id_inclusive").get<int64_t>();
  const int64_t max_stream_id =
      progress.at("max_stream_id_exclusive").get<int64_t>();
  const int64_t rows_inserted =
      (progress.contains("rows_inserted") && progress["rows_inserted"].is_number_integer())
          ? progress["rows_inserted"].get<int64_t>()
          : 0;
  const bool have_added_index =
      progress.contains("have_added_indexes") &&
      progress["have_added_indexes"].is_boolean() &&
      progress["have_added_indexes"].get<bool>();

  if (!have_added_index) {
    if (database_engine_->is_postgres()) {
      db_pool_->run_with_connection([](LoggingDatabaseConnection& conn) {
        conn.rollback();
        conn.engine().attempt_to_set_autocommit(conn.raw_connection(), true);
        struct AutocommitResetGuard {
          LoggingDatabaseConnection* c;
          ~AutocommitResetGuard() noexcept {
            try {
              c->engine().attempt_to_set_autocommit(c->raw_connection(), false);
            } catch (...) {
            }
          }
        } guard{&conn};

        auto cur = conn.logging_cursor("background_reindex_search_order_idx");
        cur->execute(
            "CREATE INDEX CONCURRENTLY event_search_room_order "
            "ON event_search(room_id, origin_server_ts NULLS FIRST, stream_ordering NULLS FIRST)");
        cur->execute(
            "CREATE INDEX CONCURRENTLY event_search_order "
            "ON event_search(origin_server_ts NULLS FIRST, stream_ordering NULLS FIRST)");
      });
    }

    pcp::Json pg = progress;
    pg["have_added_indexes"] = true;
    db_pool_->run_interaction(
        std::string(EVENT_SEARCH_ORDER_UPDATE_NAME),
        [&](LoggingTransaction& txn) {
          if (search_updates_ != nullptr) {
            search_updates_->background_update_progress_txn(
                txn, EVENT_SEARCH_ORDER_UPDATE_NAME, pg);
          } else {
            txn.simple_update_txn(
                "background_updates",
                SqlKeyValues{
                    {"update_name",
                     SqlValue(std::string(EVENT_SEARCH_ORDER_UPDATE_NAME))}},
                SqlKeyValues{
                    {"progress_json", SqlValue(pcp::util::encode_json(pg))}});
          }
        });
  }

  auto [num_rows, finished] = db_pool_->run_interaction(
      std::string(EVENT_SEARCH_ORDER_UPDATE_NAME),
      [&](LoggingTransaction& txn) -> std::pair<int64_t, bool> {
        const std::string sql =
            "UPDATE event_search AS es "
            "SET stream_ordering = e.stream_ordering, origin_server_ts = e.origin_server_ts "
            "FROM events AS e "
            "WHERE e.event_id = es.event_id "
            "AND ? <= e.stream_ordering AND e.stream_ordering < ? "
            "RETURNING es.stream_ordering";

        const int64_t min_stream_id = max_stream_id - batch_size;
        txn.execute(sql, SqlParams{SqlValue(min_stream_id), SqlValue(max_stream_id)});
        const auto rows = txn.fetchall();

        if (min_stream_id < target_min_stream_id) {
          return {static_cast<int64_t>(rows.size()), false};
        }

        const pcp::Json new_progress = {
            {"target_min_stream_id_inclusive", target_min_stream_id},
            {"max_stream_id_exclusive", min_stream_id},
            {"rows_inserted", rows_inserted + static_cast<int64_t>(rows.size())},
            {"have_added_indexes", true},
        };

        if (search_updates_ != nullptr) {
          search_updates_->background_update_progress_txn(
              txn, EVENT_SEARCH_ORDER_UPDATE_NAME, new_progress);
        } else {
          txn.simple_update_txn(
              "background_updates",
              SqlKeyValues{{"update_name",
                            SqlValue(std::string(EVENT_SEARCH_ORDER_UPDATE_NAME))}},
              SqlKeyValues{{"progress_json",
                            SqlValue(pcp::util::encode_json(new_progress))}});
        }

        return {static_cast<int64_t>(rows.size()), true};
      });

  if (!finished) {
    if (search_updates_ != nullptr) {
      search_updates_->end_background_update(EVENT_SEARCH_ORDER_UPDATE_NAME);
    } else {
      db_pool_->simple_delete(
          "background_updates",
          SqlKeyValues{{"update_name",
                        SqlValue(std::string(EVENT_SEARCH_ORDER_UPDATE_NAME))}},
          "end_event_search_order_update");
    }
  }

  return num_rows;
}

int64_t SearchBackgroundUpdateStore::background_delete_non_strings(
    const pcp::Json& /*progress*/,
    int64_t /*batch_size*/) {
  db_pool_->run_interaction(
      std::string(EVENT_SEARCH_DELETE_NON_STRINGS),
      [](LoggingTransaction& txn) {
        txn.execute("DELETE FROM event_search WHERE typeof(value) != ?",
                    SqlParams{SqlValue(std::string("text"))});
      });

  if (search_updates_ != nullptr) {
    search_updates_->end_background_update(EVENT_SEARCH_DELETE_NON_STRINGS);
  } else {
    db_pool_->simple_delete(
        "background_updates",
        SqlKeyValues{{"update_name",
                      SqlValue(std::string(EVENT_SEARCH_DELETE_NON_STRINGS))}},
        "end_event_search_delete_non_strings");
  }
  return 1;
}

// ============================================================================
// SearchStore
// ============================================================================

SearchStore::SearchStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      SearchBackgroundUpdateStore(std::move(database),
                                  clock,
                                  config,
                                  std::move(cache_invalidation_stream),
                                  updates) {}

SearchStore::SearchStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      SearchBackgroundUpdateStore(std::move(database),
                                  db_conn,
                                  clock,
                                  config,
                                  std::move(cache_invalidation_stream),
                                  updates) {}

SearchStore::SearchStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      SearchBackgroundUpdateStore(std::move(database),
                                  clock,
                                  std::move(server_name),
                                  std::move(cache_invalidation_stream),
                                  updates) {}

void SearchStore::set_events_fetcher(GetEventsAsListCallback callback) {
  std::lock_guard<std::mutex> lock(search_fetcher_mutex_);
  search_events_fetcher_ = std::move(callback);
}

SearchQueryResult SearchStore::search_msgs(
    const std::vector<std::string>& room_ids,
    const std::string& search_term,
    const std::vector<std::string>& keys) {
  if (room_ids.empty() || keys.empty()) {
    return SearchQueryResult{};
  }

  const std::unordered_set<std::string> allowed_rooms(
      room_ids.begin(), room_ids.end());

  std::vector<std::string> clauses;
  SqlParams base_args;

  // Ограничиваем длину IN-списка 500 комнатами; окончательная фильтрация
  // выполняется ниже по allowed_rooms.
  if (room_ids.size() < 500) {
    auto [clause, room_args] =
        make_in_list_sql_clause(*database_engine_, "room_id", room_ids);
    clauses.push_back(std::move(clause));
    base_args = std::move(room_args);
  }

  std::vector<std::string> local_clauses;
  local_clauses.reserve(keys.size());
  for (const auto& key : keys) {
    local_clauses.emplace_back("key = ?");
    base_args.emplace_back(key);
  }
  clauses.push_back("(" + join_with_sep(local_clauses, " OR ") + ")");

  const std::vector<std::string> count_clauses = clauses;
  SqlParams count_args = base_args;

  std::string search_query;
  std::vector<std::string> sqlite_highlights;
  std::string sql;
  std::string count_sql;
  SqlParams args;
  bool use_sqlite_like_fallback = false;

  if (database_engine_->is_postgres()) {
    search_query = search_term;
    sql =
        "SELECT ts_rank_cd(vector, websearch_to_tsquery('english', ?)) AS rank, "
        "room_id, event_id "
        "FROM event_search "
        "WHERE vector @@ websearch_to_tsquery('english', ?)";
    args.emplace_back(search_query);
    args.emplace_back(search_query);
    args.insert(args.end(), base_args.begin(), base_args.end());

    count_sql =
        "SELECT room_id, count(*) as count FROM event_search "
        "WHERE vector @@ websearch_to_tsquery('english', ?)";
    SqlParams pg_count_args;
    pg_count_args.emplace_back(search_query);
    pg_count_args.insert(
        pg_count_args.end(), count_args.begin(), count_args.end());
    count_args = std::move(pg_count_args);
  } else if (database_engine_->is_sqlite()) {
    auto [parsed_query, parsed_highlights] = parse_query_for_sqlite(search_term);
    search_query = std::move(parsed_query);
    sqlite_highlights = std::move(parsed_highlights);
    if (search_query.empty()) {
      return SearchQueryResult{};
    }

    sql =
        "SELECT rank(matchinfo(event_search)) as rank, room_id, event_id "
        "FROM event_search "
        "WHERE value MATCH ?";
    args.emplace_back(search_query);
    args.insert(args.end(), base_args.begin(), base_args.end());

    count_sql =
        "SELECT room_id, count(*) as count FROM event_search "
        "WHERE value MATCH ?";
    SqlParams sq_count_args;
    sq_count_args.emplace_back(search_query);
    sq_count_args.insert(
        sq_count_args.end(), count_args.begin(), count_args.end());
    count_args = std::move(sq_count_args);
  } else {
    throw NotSupportedError("Unrecognized database engine");
  }

  for (const auto& clause : clauses) {
    sql += " AND " + clause;
  }
  for (const auto& clause : count_clauses) {
    count_sql += " AND " + clause;
  }
  sql += " ORDER BY rank DESC LIMIT 500";
  count_sql += " GROUP BY room_id";

  std::vector<SqlRow> raw_results;
  try {
    raw_results = db_pool_->execute("search_msgs", sql, args);
  } catch (const DatabaseError& e) {
    if (!database_engine_->is_sqlite() || !is_sqlite_missing_matchinfo_error(e)) {
      throw;
    }
    // Резервный режим для SQLite FTS5 (`bm25`) или обычной таблицы (`LIKE`).
    try {
      std::string fts5_sql =
          "SELECT -bm25(event_search) as rank, room_id, event_id "
          "FROM event_search WHERE value MATCH ?";
      for (const auto& clause : clauses) {
        fts5_sql += " AND " + clause;
      }
      fts5_sql += " ORDER BY rank DESC LIMIT 500";
      raw_results = db_pool_->execute("search_msgs_fts5", fts5_sql, args);
    } catch (const DatabaseError&) {
      use_sqlite_like_fallback = true;
      std::string like_sql =
          "SELECT 1.0 as rank, room_id, event_id "
          "FROM event_search WHERE value LIKE ? ESCAPE '\\'";
      SqlParams like_args = {SqlValue(escape_sql_like(search_term))};
      like_args.insert(like_args.end(), base_args.begin(), base_args.end());
      for (const auto& clause : clauses) {
        like_sql += " AND " + clause;
      }
      like_sql += " LIMIT 500";
      raw_results = db_pool_->execute("search_msgs_like", like_sql, like_args);
    }
  }

  struct RawHit {
    double rank = 0.0;
    std::string room_id;
    std::string event_id;
  };
  std::vector<RawHit> filtered_results;
  filtered_results.reserve(raw_results.size());
  std::vector<std::string> hit_event_ids;
  hit_event_ids.reserve(raw_results.size());

  for (const auto& row : raw_results) {
    const std::string room_id = sql_as_str(row[1]);
    if (!allowed_rooms.contains(room_id)) {
      continue;
    }
    const std::string event_id = sql_as_str(row[2]);
    filtered_results.push_back(RawHit{
        .rank = sql_as_double(row[0]),
        .room_id = room_id,
        .event_id = event_id,
    });
    hit_event_ids.push_back(event_id);
  }

  // Блокируем отредактированные события, чтобы исключить утечку удалённых данных.
  const auto events = fetch_events_as_list_for_search(
      hit_event_ids, pcp::EventRedactBehaviour::Block);

  std::unordered_map<std::string, pcp::events::EventPtr> event_map;
  event_map.reserve(events.size());
  for (const auto& ev : events) {
    if (ev != nullptr) {
      event_map.emplace(ev->event_id(), ev);
    }
  }

  std::vector<std::string> highlights;
  if (database_engine_->is_postgres()) {
    const auto pg_highlights = find_highlights_in_postgres(search_query, events);
    highlights.assign(pg_highlights.begin(), pg_highlights.end());
  } else {
    highlights = std::move(sqlite_highlights);
  }

  std::vector<SqlRow> count_rows;
  if (use_sqlite_like_fallback) {
    std::string like_count_sql =
        "SELECT room_id, count(*) as count FROM event_search "
        "WHERE value LIKE ? ESCAPE '\\'";
    SqlParams like_count_args = {SqlValue(escape_sql_like(search_term))};
    like_count_args.insert(
        like_count_args.end(), base_args.begin(), base_args.end());
    for (const auto& clause : count_clauses) {
      like_count_sql += " AND " + clause;
    }
    like_count_sql += " GROUP BY room_id";
    count_rows =
        db_pool_->execute("search_rooms_count_like", like_count_sql, like_count_args);
  } else {
    count_rows = db_pool_->execute("search_rooms_count", count_sql, count_args);
  }

  int64_t total_count = 0;
  for (const auto& row : count_rows) {
    if (allowed_rooms.contains(sql_as_str(row[0]))) {
      total_count += sql_as_int(row[1]);
    }
  }

  SearchQueryResult out;
  out.results.reserve(filtered_results.size());
  for (const auto& hit : filtered_results) {
    if (const auto it = event_map.find(hit.event_id); it != event_map.end()) {
      out.results.push_back(SearchMatch{
          .event = it->second,
          .rank = hit.rank,
          .pagination_token = std::nullopt,
      });
    }
  }
  out.highlights = std::move(highlights);
  out.count = total_count;
  return out;
}

SearchQueryResult SearchStore::search_rooms(
    const std::vector<std::string>& room_ids,
    const std::string& search_term,
    const std::vector<std::string>& keys,
    int64_t limit,
    const std::optional<std::string>& pagination_token) {
  if (room_ids.empty() || keys.empty()) {
    return SearchQueryResult{};
  }

  const std::unordered_set<std::string> allowed_rooms(
      room_ids.begin(), room_ids.end());

  std::vector<std::string> clauses;
  SqlParams base_args;

  if (room_ids.size() < 500) {
    auto [clause, room_args] =
        make_in_list_sql_clause(*database_engine_, "room_id", room_ids);
    clauses.push_back(std::move(clause));
    base_args = std::move(room_args);
  }

  std::vector<std::string> local_clauses;
  local_clauses.reserve(keys.size());
  for (const auto& key : keys) {
    local_clauses.emplace_back("key = ?");
    base_args.emplace_back(key);
  }
  clauses.push_back("(" + join_with_sep(local_clauses, " OR ") + ")");

  // Сохраняем копии условий и аргументов для count_sql ДО добавления пагинации.
  const std::vector<std::string> count_clauses = clauses;
  SqlParams count_args = base_args;

  if (pagination_token.has_value() && !pagination_token->empty()) {
    const std::size_t comma = pagination_token->find(',');
    if (comma == std::string::npos ||
        pagination_token->find(',', comma + 1) != std::string::npos) {
      throw pcp::api::SynapseError(400, "Invalid pagination token");
    }
    int64_t origin_server_ts = 0;
    int64_t stream = 0;
    const std::string_view token_view(*pagination_token);
    if (!parse_strict_i64(token_view.substr(0, comma), origin_server_ts) ||
        !parse_strict_i64(token_view.substr(comma + 1), stream)) {
      throw pcp::api::SynapseError(400, "Invalid pagination token");
    }

    clauses.emplace_back(
        "(origin_server_ts < ? OR (origin_server_ts = ? AND stream_ordering < ?))");
    base_args.emplace_back(origin_server_ts);
    base_args.emplace_back(origin_server_ts);
    base_args.emplace_back(stream);
  }

  std::string search_query;
  std::vector<std::string> sqlite_highlights;
  std::string sql;
  std::string count_sql;
  SqlParams args;
  bool use_sqlite_like_fallback = false;

  if (database_engine_->is_postgres()) {
    search_query = search_term;
    sql =
        "SELECT ts_rank_cd(vector, websearch_to_tsquery('english', ?)) as rank, "
        "room_id, event_id, origin_server_ts, stream_ordering "
        "FROM event_search "
        "WHERE vector @@ websearch_to_tsquery('english', ?) AND " +
        join_with_sep(clauses, " AND ") +
        " ORDER BY origin_server_ts DESC NULLS LAST, stream_ordering DESC NULLS LAST "
        "LIMIT ?";
    args.emplace_back(search_query);
    args.emplace_back(search_query);
    args.insert(args.end(), base_args.begin(), base_args.end());
    args.emplace_back(limit);

    count_sql =
        "SELECT room_id, count(*) as count FROM event_search "
        "WHERE vector @@ websearch_to_tsquery('english', ?) AND " +
        join_with_sep(count_clauses, " AND ") +
        " GROUP BY room_id";
    SqlParams pg_count_args;
    pg_count_args.emplace_back(search_query);
    pg_count_args.insert(
        pg_count_args.end(), count_args.begin(), count_args.end());
    count_args = std::move(pg_count_args);
  } else if (database_engine_->is_sqlite()) {
    auto [parsed_query, parsed_highlights] = parse_query_for_sqlite(search_term);
    search_query = std::move(parsed_query);
    sqlite_highlights = std::move(parsed_highlights);
    if (search_query.empty()) {
      return SearchQueryResult{};
    }

    // CROSS JOIN принудительно использует FTS-индекс event_search первым,
    // после чего подтягивает origin_server_ts и stream_ordering из events.
    sql =
        "SELECT rank(matchinfo) as rank, room_id, event_id, origin_server_ts, stream_ordering "
        "FROM ("
        " SELECT key, event_id, matchinfo(event_search) as matchinfo "
        " FROM event_search "
        " WHERE value MATCH ?"
        ") "
        "CROSS JOIN events USING (event_id) "
        "WHERE " +
        join_with_sep(clauses, " AND ") +
        " ORDER BY origin_server_ts DESC, stream_ordering DESC LIMIT ?";
    args.emplace_back(search_query);
    args.insert(args.end(), base_args.begin(), base_args.end());
    args.emplace_back(limit);

    count_sql =
        "SELECT room_id, count(*) as count FROM event_search "
        "WHERE value MATCH ? AND " +
        join_with_sep(count_clauses, " AND ") +
        " GROUP BY room_id";
    SqlParams sq_count_args;
    sq_count_args.emplace_back(search_query);
    sq_count_args.insert(
        sq_count_args.end(), count_args.begin(), count_args.end());
    count_args = std::move(sq_count_args);
  } else {
    throw NotSupportedError("Unrecognized database engine");
  }

  std::vector<SqlRow> raw_results;
  try {
    raw_results = db_pool_->execute("search_rooms", sql, args);
  } catch (const DatabaseError& e) {
    if (!database_engine_->is_sqlite() || !is_sqlite_missing_matchinfo_error(e)) {
      throw;
    }
    try {
      const std::string fts5_sql =
          "SELECT rank, room_id, event_id, origin_server_ts, stream_ordering "
          "FROM ("
          " SELECT key, event_id, -bm25(event_search) as rank "
          " FROM event_search "
          " WHERE value MATCH ?"
          ") "
          "CROSS JOIN events USING (event_id) "
          "WHERE " +
          join_with_sep(clauses, " AND ") +
          " ORDER BY origin_server_ts DESC, stream_ordering DESC LIMIT ?";
      raw_results = db_pool_->execute("search_rooms_fts5", fts5_sql, args);
    } catch (const DatabaseError&) {
      use_sqlite_like_fallback = true;
      const std::string like_sql =
          "SELECT 1.0 as rank, room_id, event_id, origin_server_ts, stream_ordering "
          "FROM ("
          " SELECT key, event_id FROM event_search "
          " WHERE value LIKE ? ESCAPE '\\'"
          ") "
          "CROSS JOIN events USING (event_id) "
          "WHERE " +
          join_with_sep(clauses, " AND ") +
          " ORDER BY origin_server_ts DESC, stream_ordering DESC LIMIT ?";
      SqlParams like_args = {SqlValue(escape_sql_like(search_term))};
      like_args.insert(like_args.end(), base_args.begin(), base_args.end());
      like_args.emplace_back(limit);
      raw_results = db_pool_->execute("search_rooms_like", like_sql, like_args);
    }
  }

  struct RawRoomHit {
    double rank = 0.0;
    std::string room_id;
    std::string event_id;
    int64_t origin_server_ts = 0;
    int64_t stream_ordering = 0;
  };

  std::vector<RawRoomHit> filtered_results;
  filtered_results.reserve(raw_results.size());
  std::vector<std::string> hit_event_ids;
  hit_event_ids.reserve(raw_results.size());

  for (const auto& row : raw_results) {
    const std::string room_id = sql_as_str(row[1]);
    if (!allowed_rooms.contains(room_id)) {
      continue;
    }
    const std::string event_id = sql_as_str(row[2]);
    filtered_results.push_back(RawRoomHit{
        .rank = sql_as_double(row[0]),
        .room_id = room_id,
        .event_id = event_id,
        .origin_server_ts = sql_as_int(row[3]),
        .stream_ordering = sql_as_int(row[4]),
    });
    hit_event_ids.push_back(event_id);
  }

  const auto events = fetch_events_as_list_for_search(
      hit_event_ids, pcp::EventRedactBehaviour::Block);

  std::unordered_map<std::string, pcp::events::EventPtr> event_map;
  event_map.reserve(events.size());
  for (const auto& ev : events) {
    if (ev != nullptr) {
      event_map.emplace(ev->event_id(), ev);
    }
  }

  std::vector<std::string> highlights;
  if (database_engine_->is_postgres()) {
    const auto pg_highlights = find_highlights_in_postgres(search_query, events);
    highlights.assign(pg_highlights.begin(), pg_highlights.end());
  } else {
    highlights = std::move(sqlite_highlights);
  }

  std::vector<SqlRow> count_rows;
  if (use_sqlite_like_fallback) {
    const std::string like_count_sql =
        "SELECT room_id, count(*) as count FROM event_search "
        "WHERE value LIKE ? ESCAPE '\\' AND " +
        join_with_sep(count_clauses, " AND ") +
        " GROUP BY room_id";
    SqlParams like_count_args = {SqlValue(escape_sql_like(search_term))};
    like_count_args.insert(
        like_count_args.end(), count_args.begin() + 1, count_args.end());
    count_rows =
        db_pool_->execute("search_rooms_count_like", like_count_sql, like_count_args);
  } else {
    count_rows = db_pool_->execute("search_rooms_count", count_sql, count_args);
  }

  int64_t total_count = 0;
  for (const auto& row : count_rows) {
    if (allowed_rooms.contains(sql_as_str(row[0]))) {
      total_count += sql_as_int(row[1]);
    }
  }

  SearchQueryResult out;
  out.results.reserve(filtered_results.size());
  for (const auto& hit : filtered_results) {
    if (const auto it = event_map.find(hit.event_id); it != event_map.end()) {
      out.results.push_back(SearchMatch{
          .event = it->second,
          .rank = hit.rank,
          .pagination_token = std::to_string(hit.origin_server_ts) + "," +
                              std::to_string(hit.stream_ordering),
      });
    }
  }
  out.highlights = std::move(highlights);
  out.count = total_count;
  return out;
}

std::set<std::string> SearchStore::find_highlights_in_postgres(
    const std::string& search_query,
    const std::vector<pcp::events::EventPtr>& events) {
  if (events.empty() || !database_engine_->is_postgres()) {
    return {};
  }

  return db_pool_->run_interaction(
      "_find_highlights",
      [&](LoggingTransaction& txn) -> std::set<std::string> {
        std::set<std::string> highlight_words;

        for (const auto& event : events) {
          if (event == nullptr || !event->content().is_object()) {
            continue;
          }

          std::vector<std::string> values;
          for (const std::string_view field : {"body", "name", "topic"}) {
            const auto it = event->content().find(std::string(field));
            if (it != event->content().end() && it->is_string()) {
              const auto& raw = it->get_ref<const std::string&>();
              if (!raw.empty()) {
                values.push_back(clean_value_for_search(raw));
              }
            }
          }

          if (values.empty()) {
            continue;
          }

          const std::string value = join_with_sep(values, " ");

          // Подбираем разделители StartSel / StopSel, гарантированно отсутствующие в тексте.
          std::string start_sel = "<";
          std::string stop_sel = ">";
          while (value.find(start_sel) != std::string::npos) {
            start_sel.push_back('<');
          }
          while (value.find(stop_sel) != std::string::npos) {
            stop_sel.push_back('>');
          }

          const std::string options_str = to_postgres_options({
              {"MaxFragments", "50"},
              {"StartSel", start_sel},
              {"StopSel", stop_sel},
          });

          txn.execute(
              "SELECT ts_headline(?, websearch_to_tsquery('english', ?), ?)",
              SqlParams{
                  SqlValue(value),
                  SqlValue(search_query),
                  SqlValue(options_str),
              });
          const auto row = txn.fetchone();
          if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
            collect_headline_highlights(
                sql_as_str((*row)[0]), start_sel, stop_sel, highlight_words);
          }
        }

        return highlight_words;
      });
}

std::vector<pcp::events::EventPtr> SearchStore::fetch_events_as_list_for_search(
    const std::vector<std::string>& event_ids,
    pcp::EventRedactBehaviour redact_behaviour) {
  if (event_ids.empty()) {
    return {};
  }

  GetEventsAsListCallback cb;
  {
    std::lock_guard<std::mutex> lock(search_fetcher_mutex_);
    cb = search_events_fetcher_;
  }
  if (cb) {
    return cb(event_ids, redact_behaviour);
  }

  // Резервная загрузка из БД с соблюдением политики EventRedactBehaviour.
  return db_pool_->run_interaction(
      "search_fetch_events_as_list",
      [&](LoggingTransaction& txn) -> std::vector<pcp::events::EventPtr> {
        auto [clause, args] =
            txn.make_in_list_sql_clause("e.event_id", event_ids);

        const std::string sql =
            "SELECT e.event_id, ej.json, ej.internal_metadata, "
            "r.room_version, e.outlier, e.stream_ordering, e.received_ts, "
            "e.instance_name, e.rejection_reason, red.event_id "
            "FROM events AS e "
            "INNER JOIN event_json AS ej ON ej.event_id = e.event_id "
            "LEFT JOIN rooms AS r ON r.room_id = e.room_id "
            "LEFT JOIN redactions AS red ON red.redacts = e.event_id "
            "WHERE " +
            clause + " AND e.rejection_reason IS NULL";

        txn.execute(sql, args);

        std::unordered_map<std::string, pcp::events::EventPtr> by_id;
        for (const auto& row : txn.fetchall()) {
          const std::string ev_id = sql_as_str(row[0]);
          if (by_id.contains(ev_id)) {
            continue;
          }

          const pcp::Json meta_json = db_to_json(row[2]);
          pcp::events::EventInternalMetadata meta =
              pcp::events::EventInternalMetadata::from_dict(meta_json);
          meta.set_outlier(sql_as_bool(row[4], false));
          if (auto so = sql_as_opt_int(row[5]); so.has_value() && *so != 0) {
            meta.set_stream_ordering(*so);
          }
          if (auto rts = sql_as_opt_int(row[6]); rts.has_value()) {
            meta.set_received_ts(*rts);
          }
          if (auto inst = sql_as_opt_str(row[7]); inst.has_value()) {
            meta.set_instance_name(*inst);
          }

          const auto redacted_by = sql_as_opt_str(row[9]);
          const bool is_redacted =
              redacted_by.has_value() || meta.is_redacted();
          if (is_redacted && redact_behaviour == pcp::EventRedactBehaviour::Block) {
            continue;
          }
          if (redacted_by.has_value()) {
            meta.set_redacted_by(*redacted_by);
          }

          const std::string rv_str =
              sql_is_null(row[3]) ? std::string("1") : sql_as_str(row[3]);
          const pcp::api::RoomVersion rv = pcp::api::KNOWN_ROOM_VERSIONS.get_or(
              rv_str, pcp::api::RoomVersions::V1);

          try {
            auto ev = pcp::events::make_event_from_json(
                sql_as_str(row[1]), rv, std::move(meta), sql_as_opt_str(row[8]));
            if (is_redacted &&
                redact_behaviour == pcp::EventRedactBehaviour::Redact) {
              ev = pcp::events::redact_event(*ev);
            }
            by_id.emplace(ev_id, std::move(ev));
          } catch (const std::exception& e) {
            pcp::logging::get_logger("synapse.storage.databases.main.search")
                ->warningf("Failed to reconstruct search event %s: %s",
                           ev_id.c_str(),
                           e.what());
          }
        }

        std::vector<pcp::events::EventPtr> ordered;
        ordered.reserve(by_id.size());
        std::unordered_set<std::string> emitted;
        for (const auto& id : event_ids) {
          if (emitted.insert(id).second) {
            if (const auto it = by_id.find(id); it != by_id.end()) {
              ordered.push_back(it->second);
            }
          }
        }
        return ordered;
      });
}

}  // namespace pcp::storage::main
