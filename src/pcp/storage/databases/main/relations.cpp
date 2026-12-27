#include "pcp/storage/databases/main/relations.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <cassert>
#include <charconv>
#include <stdexcept>
#include <tuple>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

// Пара границ пагинации: (optional<topological_ordering>, stream_ordering).
using PaginationBound = std::pair<std::optional<int64_t>, int64_t>;

// Вычисляет направление сортировки SQL ("ASC"/"DESC") и границы пагинации
// (перевод generate_pagination_bounds из synapse/storage/databases/main/stream.py).
std::tuple<std::string,
           std::optional<PaginationBound>,
           std::optional<PaginationBound>>
build_pagination_bounds(
    pcp::api::Direction direction,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  const std::string order =
      (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

  std::optional<PaginationBound> from_bound;
  if (from_token.has_value()) {
    if (from_token->topological.has_value()) {
      const auto hist = from_token->as_historical_tuple();
      from_bound = PaginationBound{hist.first, hist.second};
    } else if (direction == pcp::api::Direction::BACKWARDS) {
      from_bound = PaginationBound{std::nullopt, from_token->get_max_stream_pos()};
    } else {
      from_bound = PaginationBound{std::nullopt, from_token->stream};
    }
  }

  std::optional<PaginationBound> to_bound;
  if (to_token.has_value()) {
    if (to_token->topological.has_value()) {
      const auto hist = to_token->as_historical_tuple();
      to_bound = PaginationBound{hist.first, hist.second};
    } else if (direction == pcp::api::Direction::BACKWARDS) {
      to_bound = PaginationBound{std::nullopt, to_token->stream};
    } else {
      to_bound = PaginationBound{std::nullopt, to_token->get_max_stream_pos()};
    }
  }

  return {order, from_bound, to_bound};
}

// Строит параметризованное условие границы для двух столбцов (topological, stream)
// (параметризованный перевод _make_generic_sql_bound из stream.py).
std::pair<std::string, SqlParams> make_generic_sql_bound(
    std::string_view bound,
    const std::pair<std::string, std::string>& column_names,
    const PaginationBound& values,
    const DatabaseEngine& engine) {
  if (bound != ">" && bound != "<" && bound != ">=" && bound != "<=") {
    throw std::invalid_argument("Invalid SQL pagination bound operator");
  }
  validate_sql_identifier(column_names.first, "column", /*allow_qualified=*/true);
  validate_sql_identifier(column_names.second, "column", /*allow_qualified=*/true);

  const auto& [name1, name2] = column_names;
  const auto& [val1, val2] = values;

  if (!val1.has_value()) {
    std::string clause = "(? ";
    clause.append(bound);
    clause.push_back(' ');
    clause.append(name2);
    clause.push_back(')');
    return {std::move(clause), SqlParams{SqlValue(val2)}};
  }

  if (engine.is_postgres()) {
    // PostgreSQL лучше оптимизирует кортежное сравнение по составным индексам.
    std::string clause = "((?, ?) ";
    clause.append(bound);
    clause.append(" (");
    clause.append(name1);
    clause.push_back(',');
    clause.append(name2);
    clause.append("))");
    return {std::move(clause), SqlParams{SqlValue(*val1), SqlValue(val2)}};
  }

  // На SQLite разворачиваем (val1, val2) op (name1, name2) в явную дизъюнкцию.
  const std::string_view strict_bound = bound.substr(0, 1);
  std::string clause = "(? ";
  clause.append(strict_bound);
  clause.push_back(' ');
  clause.append(name1);
  clause.append(" OR (? = ");
  clause.append(name1);
  clause.append(" AND ? ");
  clause.append(bound);
  clause.push_back(' ');
  clause.append(name2);
  clause.append("))");
  return {std::move(clause),
          SqlParams{SqlValue(*val1), SqlValue(*val1), SqlValue(val2)}};
}

// Строит параметризованное WHERE-условие пагинации по from_token / to_token
// (перевод generate_pagination_where_clause из stream.py).
std::pair<std::string, SqlParams> build_pagination_where_clause(
    pcp::api::Direction direction,
    const std::pair<std::string, std::string>& column_names,
    const std::optional<PaginationBound>& from_token,
    const std::optional<PaginationBound>& to_token,
    const DatabaseEngine& engine) {
  std::vector<std::string> clauses;
  SqlParams args;

  if (from_token.has_value()) {
    const std::string_view op =
        (direction == pcp::api::Direction::BACKWARDS) ? ">=" : "<";
    auto [clause, bound_args] =
        make_generic_sql_bound(op, column_names, *from_token, engine);
    clauses.push_back(std::move(clause));
    args.insert(args.end(), bound_args.begin(), bound_args.end());
  }

  if (to_token.has_value()) {
    const std::string_view op =
        (direction == pcp::api::Direction::BACKWARDS) ? "<" : ">=";
    auto [clause, bound_args] =
        make_generic_sql_bound(op, column_names, *to_token, engine);
    clauses.push_back(std::move(clause));
    args.insert(args.end(), bound_args.begin(), bound_args.end());
  }

  if (clauses.empty()) {
    return {"", {}};
  }
  if (clauses.size() == 1) {
    return {std::move(clauses[0]), std::move(args)};
  }
  return {clauses[0] + " AND " + clauses[1], std::move(args)};
}

// Формирует следующий RoomStreamToken для пагинации (перевод generate_next_token).
pcp::types::RoomStreamToken build_next_token(
    pcp::api::Direction direction,
    std::optional<int64_t> last_topo_ordering,
    int64_t last_stream_ordering) {
  if (direction == pcp::api::Direction::BACKWARDS) {
    last_stream_ordering -= 1;
  }
  return pcp::types::RoomStreamToken(last_stream_ordering, last_topo_ordering);
}

// Формирует строковый ключ кэша для optional<string>.
std::string opt_str_cache_key(const std::optional<std::string>& val) {
  if (!val.has_value()) {
    return "\x01NONE";
  }
  return "\x02" + *val;
}

// Формирует строковый ключ кэша для optional<StreamToken>.
std::string opt_stream_token_cache_key(
    const std::optional<pcp::types::StreamToken>& tok) {
  if (!tok.has_value()) {
    return "\x01NONE";
  }
  return "\x02" + tok->debug_string();
}

// Формирует строковый ключ кэша для optional<ThreadsNextBatch>.
std::string opt_threads_token_cache_key(
    const std::optional<ThreadsNextBatch>& tok) {
  if (!tok.has_value()) {
    return "\x01NONE";
  }
  return "\x02" + tok->to_string();
}

// Преобразует CacheKey в строковые элементы для TreeLruCache.
std::vector<std::string> cache_key_to_strings(const CacheKey& key) {
  std::vector<std::string> out;
  out.reserve(key.size());
  for (const auto& elem : key) {
    out.push_back(sql_as_str(elem));
  }
  return out;
}

// Разбирает строгое целое число в десятичной записи (без лишних символов).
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

std::string join_with_and(const std::vector<std::string>& parts) {
  std::string out;
  for (std::size_t i = 0; i < parts.size(); ++i) {
    if (i > 0) {
      out.append(" AND ");
    }
    out.append(parts[i]);
  }
  return out;
}

}  // namespace

// ============================================================================
// ThreadsNextBatch
// ============================================================================

std::string ThreadsNextBatch::to_string() const {
  return std::to_string(topological_ordering) + "_" +
         std::to_string(stream_ordering);
}

ThreadsNextBatch ThreadsNextBatch::from_string(std::string_view str) {
  const std::size_t pos = str.find('_');
  if (pos == std::string_view::npos || str.find('_', pos + 1) != std::string_view::npos) {
    throw pcp::api::SynapseError(400, "Invalid threads token");
  }
  int64_t topo = 0;
  int64_t stream = 0;
  if (!parse_strict_i64(str.substr(0, pos), topo) ||
      !parse_strict_i64(str.substr(pos + 1), stream)) {
    throw pcp::api::SynapseError(400, "Invalid threads token");
  }
  return ThreadsNextBatch(topo, stream);
}

// ============================================================================
// RelationsWorkerStore — конструкторы и инициализация кэшей
// ============================================================================

RelationsWorkerStore::RelationsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  init_caches_and_updates(updates);
}

RelationsWorkerStore::RelationsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  init_caches_and_updates(updates);
}

RelationsWorkerStore::RelationsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)) {
  init_caches_and_updates(updates);
}

void RelationsWorkerStore::init_caches_and_updates(BackgroundUpdater* updates) {
  constexpr std::size_t kDefaultCacheSize = 10000;

  relations_for_event_cache_ =
      std::make_unique<pcp::util::caches::TreeLruCache<RelationsPage>>(
          pcp::util::caches::LruCacheOptions<std::vector<std::string>, RelationsPage>{
              .max_size = kDefaultCacheSize,
              .clock = clock_,
              .server_name = server_name_,
              .cache_name = std::string("get_relations_for_event"),
          });

  aggregation_groups_cache_ = std::make_unique<
      pcp::util::caches::TreeLruCache<std::vector<AggregationGroup>>>(
      pcp::util::caches::LruCacheOptions<std::vector<std::string>,
                                         std::vector<AggregationGroup>>{
          .max_size = kDefaultCacheSize,
          .clock = clock_,
          .server_name = server_name_,
          .cache_name = std::string("get_aggregation_groups_for_event"),
      });

  references_for_event_cache_ = std::make_unique<
      pcp::util::caches::LruCache<std::string, std::vector<RelatedEvent>>>(
      pcp::util::caches::LruCacheOptions<std::string, std::vector<RelatedEvent>>{
          .max_size = kDefaultCacheSize,
          .clock = clock_,
          .server_name = server_name_,
          .cache_name = std::string("get_references_for_event"),
      });

  applicable_edit_cache_ = std::make_unique<
      pcp::util::caches::LruCache<std::string, pcp::events::EventPtr>>(
      pcp::util::caches::LruCacheOptions<std::string, pcp::events::EventPtr>{
          .max_size = kDefaultCacheSize,
          .clock = clock_,
          .server_name = server_name_,
          .cache_name = std::string("get_applicable_edit"),
      });

  thread_summary_cache_ = std::make_unique<
      pcp::util::caches::LruCache<std::string, std::optional<ThreadSummary>>>(
      pcp::util::caches::LruCacheOptions<std::string,
                                         std::optional<ThreadSummary>>{
          .max_size = kDefaultCacheSize,
          .clock = clock_,
          .server_name = server_name_,
          .cache_name = std::string("get_thread_summary"),
      });

  thread_participated_cache_ =
      std::make_unique<pcp::util::caches::TreeLruCache<bool>>(
          pcp::util::caches::LruCacheOptions<std::vector<std::string>, bool>{
              .max_size = kDefaultCacheSize,
              .clock = clock_,
              .server_name = server_name_,
              .cache_name = std::string("get_thread_participated"),
          });

  threads_cache_ = std::make_unique<pcp::util::caches::TreeLruCache<ThreadsPage>>(
      pcp::util::caches::LruCacheOptions<std::vector<std::string>, ThreadsPage>{
          .max_size = kDefaultCacheSize,
          .clock = clock_,
          .server_name = server_name_,
          .cache_name = std::string("get_threads"),
      });

  thread_id_cache_ =
      std::make_unique<pcp::util::caches::LruCache<std::string, std::string>>(
          pcp::util::caches::LruCacheOptions<std::string, std::string>{
              .max_size = kDefaultCacheSize,
              .clock = clock_,
              .server_name = server_name_,
              .cache_name = std::string("get_thread_id"),
          });

  thread_id_for_receipts_cache_ =
      std::make_unique<pcp::util::caches::LruCache<std::string, std::string>>(
          pcp::util::caches::LruCacheOptions<std::string, std::string>{
              .max_size = kDefaultCacheSize,
              .clock = clock_,
              .server_name = server_name_,
              .cache_name = std::string("get_thread_id_for_receipts"),
          });

  // Регистрируем все кэши в SQLBaseStore для единой инвалидации по имени.
  register_cache(
      "get_relations_for_event",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto prefix = cache_key_to_strings(key);
                if (!prefix.empty()) {
                  relations_for_event_cache_->invalidate(prefix);
                }
              },
          .invalidate_all = [this]() { relations_for_event_cache_->invalidate_all(); },
      });

  register_cache(
      "get_aggregation_groups_for_event",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto prefix = cache_key_to_strings(key);
                if (!prefix.empty()) {
                  aggregation_groups_cache_->invalidate(prefix);
                }
              },
          .invalidate_all = [this]() { aggregation_groups_cache_->invalidate_all(); },
      });

  register_cache(
      "get_references_for_event",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  references_for_event_cache_->invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all =
              [this]() { references_for_event_cache_->invalidate_all(); },
      });

  register_cache(
      "get_applicable_edit",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  applicable_edit_cache_->invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { applicable_edit_cache_->invalidate_all(); },
      });

  register_cache(
      "get_thread_summary",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  thread_summary_cache_->invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { thread_summary_cache_->invalidate_all(); },
      });

  register_cache(
      "get_thread_participated",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto prefix = cache_key_to_strings(key);
                if (!prefix.empty()) {
                  thread_participated_cache_->invalidate(prefix);
                }
              },
          .invalidate_all =
              [this]() { thread_participated_cache_->invalidate_all(); },
      });

  register_cache(
      "get_threads",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                auto prefix = cache_key_to_strings(key);
                if (!prefix.empty()) {
                  threads_cache_->invalidate(prefix);
                }
              },
          .invalidate_all = [this]() { threads_cache_->invalidate_all(); },
      });

  register_cache(
      "get_thread_id",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  thread_id_cache_->invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { thread_id_cache_->invalidate_all(); },
      });

  register_cache(
      "get_thread_id_for_receipts",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  thread_id_for_receipts_cache_->invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all =
              [this]() { thread_id_for_receipts_cache_->invalidate_all(); },
      });

  if (updates != nullptr) {
    register_background_updates(*updates);
  }
}

void RelationsWorkerStore::register_background_updates(BackgroundUpdater& updates) {
  updates_ = &updates;
  updates.register_background_update_handler(
      "threads_backfill",
      [this](const pcp::Json& progress, int64_t batch_size) {
        return backfill_threads(progress, batch_size);
      });
}

void RelationsWorkerStore::set_events_fetcher(GetEventsCallback callback) {
  std::lock_guard<std::mutex> lock(fetcher_mutex_);
  events_fetcher_ = std::move(callback);
}

// ============================================================================
// Фоновое заполнение таблицы threads (_backfill_threads)
// ============================================================================

int64_t RelationsWorkerStore::backfill_threads(const pcp::Json& progress,
                                               int64_t batch_size) {
  const std::string last_thread_id =
      (progress.is_object() && progress.contains("last_thread_id") &&
       progress["last_thread_id"].is_string())
          ? progress["last_thread_id"].get<std::string>()
          : std::string();

  const int64_t result = db_pool_->run_interaction(
      "threads_backfill", [&](LoggingTransaction& txn) -> int64_t {
        // Выбираем последнее событие в каждой ветке по (topological_ordering, stream_ordering).
        const std::string select_sql =
            "SELECT room_id, relates_to_id, MAX(topological_ordering), "
            "MAX(stream_ordering), MAX(event_id) "
            "FROM event_relations "
            "INNER JOIN events USING (event_id) "
            "WHERE relates_to_id > ? AND relation_type = ? "
            "GROUP BY room_id, relates_to_id "
            "ORDER BY relates_to_id "
            "LIMIT ?";

        txn.execute(
            select_sql,
            SqlParams{
                SqlValue(last_thread_id),
                SqlValue(std::string(pcp::api::RelationTypes::THREAD)),
                SqlValue(batch_size),
            });

        const auto rows = txn.fetchall();
        if (rows.empty()) {
          return 0;
        }

        // Вставляем строки в `threads`; при конфликте предполагаем, что запись
        // уже актуальнее (DO NOTHING).
        if (txn.database_engine().is_postgres()) {
          const std::string insert_sql =
              "INSERT INTO threads "
              "(room_id, thread_id, topological_ordering, stream_ordering, latest_event_id) "
              "VALUES ? "
              "ON CONFLICT (room_id, thread_id) "
              "DO NOTHING";
          txn.execute_values(insert_sql, rows, std::nullopt, /*fetch=*/false);
        } else {
          const std::string insert_sql =
              "INSERT INTO threads "
              "(room_id, thread_id, topological_ordering, stream_ordering, latest_event_id) "
              "VALUES (?, ?, ?, ?, ?) "
              "ON CONFLICT (room_id, thread_id) "
              "DO NOTHING";
          txn.execute_batch(insert_sql, rows);
        }

        const pcp::Json new_progress = {
            {"last_thread_id", sql_as_str(rows.back()[1])},
        };
        if (updates_ != nullptr) {
          updates_->background_update_progress_txn(
              txn, "threads_backfill", new_progress);
        } else {
          txn.simple_update_txn(
              "background_updates",
              SqlKeyValues{{"update_name", SqlValue(std::string("threads_backfill"))}},
              SqlKeyValues{{"progress_json",
                            SqlValue(pcp::util::encode_json(new_progress))}});
        }

        const int64_t affected = txn.rowcount();
        return affected >= 0 ? affected : static_cast<int64_t>(rows.size());
      });

  if (result == 0) {
    if (updates_ != nullptr) {
      updates_->end_background_update("threads_backfill");
    } else {
      db_pool_->simple_delete(
          "background_updates",
          SqlKeyValues{{"update_name", SqlValue(std::string("threads_backfill"))}},
          "end_threads_backfill");
    }
  }

  return result;
}

// ============================================================================
// Загрузка связей события с пагинацией и рекурсией (get_relations_for_event)
// ============================================================================

RelationsPage RelationsWorkerStore::get_relations_for_event(
    const std::string& room_id,
    const std::string& event_id,
    const pcp::events::EventBase& event,
    const std::optional<std::string>& relation_type,
    const std::optional<std::string>& event_type,
    int64_t limit,
    pcp::api::Direction direction,
    const std::optional<pcp::types::StreamToken>& from_token,
    const std::optional<pcp::types::StreamToken>& to_token,
    bool recurse) {
  if (event.event_id() != event_id) {
    throw std::invalid_argument(
        "get_relations_for_event: event_id does not match event.event_id()");
  }
  if (limit < 0) {
    throw std::invalid_argument(
        "get_relations_for_event: limit must be non-negative");
  }

  const std::vector<std::string> cache_key = {
      room_id,
      event_id,
      opt_str_cache_key(relation_type),
      opt_str_cache_key(event_type),
      std::to_string(limit),
      std::string(pcp::api::to_string(direction)),
      opt_stream_token_cache_key(from_token),
      opt_stream_token_cache_key(to_token),
      recurse ? "1" : "0",
  };
  if (auto cached = relations_for_event_cache_->get(cache_key);
      cached.has_value()) {
    return std::move(*cached);
  }

  std::vector<std::string> where_clauses = {"room_id = ?"};
  SqlParams where_args = {SqlValue(room_id)};
  const bool is_redacted = event.internal_metadata().is_redacted();

  if (relation_type.has_value()) {
    where_clauses.emplace_back("relation_type = ?");
    where_args.emplace_back(*relation_type);
  }
  if (event_type.has_value()) {
    where_clauses.emplace_back("type = ?");
    where_args.emplace_back(*event_type);
  }

  const std::optional<pcp::types::RoomStreamToken> from_room_key =
      from_token.has_value()
          ? std::optional<pcp::types::RoomStreamToken>(from_token->room_key)
          : std::nullopt;
  const std::optional<pcp::types::RoomStreamToken> to_room_key =
      to_token.has_value()
          ? std::optional<pcp::types::RoomStreamToken>(to_token->room_key)
          : std::nullopt;

  auto [order, from_bound, to_bound] =
      build_pagination_bounds(direction, from_room_key, to_room_key);

  auto [pagination_clause, pagination_args] = build_pagination_where_clause(
      direction,
      {"topological_ordering", "stream_ordering"},
      from_bound,
      to_bound,
      *database_engine_);

  if (!pagination_clause.empty()) {
    where_clauses.push_back(std::move(pagination_clause));
    where_args.insert(
        where_args.end(), pagination_args.begin(), pagination_args.end());
  }

  const std::string joined_where = join_with_and(where_clauses);
  std::string sql;
  if (recurse) {
    // Таблица events присоединяется внутри рекурсивного CTE, чтобы планировщик
    // PostgreSQL использовал индексный доступ на каждом шаге (до глубины 3).
    sql =
        "WITH RECURSIVE related_events AS ("
        " SELECT er.event_id, er.relation_type, ev.room_id, ev.sender,"
        " ev.topological_ordering, ev.stream_ordering, ev.type, 0 AS depth"
        " FROM event_relations er"
        " INNER JOIN events ev ON ev.event_id = er.event_id"
        " WHERE er.relates_to_id = ?"
        " UNION ALL"
        " SELECT er.event_id, er.relation_type, ev.room_id, ev.sender,"
        " ev.topological_ordering, ev.stream_ordering, ev.type, r.depth + 1"
        " FROM related_events r"
        " INNER JOIN event_relations er ON er.relates_to_id = r.event_id"
        " INNER JOIN events ev ON ev.event_id = er.event_id"
        " WHERE r.depth <= 3"
        ") "
        "SELECT event_id, relation_type, sender, topological_ordering, stream_ordering "
        "FROM related_events "
        "WHERE " +
        joined_where +
        " ORDER BY topological_ordering " + order + ", stream_ordering " + order +
        " LIMIT ?";
  } else {
    sql =
        "SELECT event_id, relation_type, sender, topological_ordering, stream_ordering "
        "FROM event_relations "
        "INNER JOIN events USING (event_id) "
        "WHERE relates_to_id = ? AND " +
        joined_where +
        " ORDER BY topological_ordering " + order + ", stream_ordering " + order +
        " LIMIT ?";
  }

  SqlParams full_args;
  full_args.reserve(where_args.size() + 2);
  full_args.emplace_back(event.event_id());
  full_args.insert(full_args.end(), where_args.begin(), where_args.end());
  full_args.emplace_back(limit + 1);

  RelationsPage page = db_pool_->run_interaction(
      "get_recent_references_for_event",
      [&](LoggingTransaction& txn) -> RelationsPage {
        txn.execute(sql, full_args);
        const auto rows = txn.fetchall();

        std::vector<RelatedEvent> events;
        std::vector<int64_t> topo_orderings;
        std::vector<int64_t> stream_orderings;
        events.reserve(rows.size());
        topo_orderings.reserve(rows.size());
        stream_orderings.reserve(rows.size());

        for (const auto& row : rows) {
          const std::string rel_event_id = sql_as_str(row[0]);
          const std::string rel_type = sql_as_str(row[1]);
          const std::string sender = sql_as_str(row[2]);
          const int64_t topo_ordering = sql_as_int(row[3]);
          const int64_t stream_ordering = sql_as_int(row[4]);

          // Не возвращаем редакции (m.replace) для отредактированных событий,
          // чтобы не допустить утечки удалённого содержимого.
          if (!is_redacted || rel_type != pcp::api::RelationTypes::REPLACE) {
            events.emplace_back(rel_event_id, sender);
            topo_orderings.push_back(topo_ordering);
            stream_orderings.push_back(stream_ordering);
          }
        }

        std::optional<pcp::types::StreamToken> next_token;
        const std::size_t limit_sz = static_cast<std::size_t>(limit);
        if (events.size() > limit_sz) {
          events.resize(limit_sz);
          topo_orderings.resize(limit_sz);
          stream_orderings.resize(limit_sz);

          if (limit_sz > 0) {
            const pcp::types::RoomStreamToken next_key = build_next_token(
                direction, topo_orderings.back(), stream_orderings.back());

            if (from_token.has_value()) {
              next_token = from_token->copy_and_replace(
                  pcp::types::StreamKeyType::ROOM, next_key);
            } else {
              next_token = pcp::types::StreamToken::START().copy_and_replace(
                  pcp::types::StreamKeyType::ROOM, next_key);
            }
          }
        }

        return RelationsPage{std::move(events), std::move(next_token)};
      });

  relations_for_event_cache_->set(cache_key, page);
  return page;
}

// ============================================================================
// Группы агрегаций аннотаций (get_aggregation_groups_for_event)
// ============================================================================

std::vector<AggregationGroup>
RelationsWorkerStore::get_aggregation_groups_for_event(
    const std::string& event_id,
    const std::string& room_id,
    int64_t limit) {
  if (limit < 0) {
    throw std::invalid_argument(
        "get_aggregation_groups_for_event: limit must be non-negative");
  }

  const std::vector<std::string> cache_key = {
      event_id, room_id, std::to_string(limit)};
  if (auto cached = aggregation_groups_cache_->get(cache_key);
      cached.has_value()) {
    return std::move(*cached);
  }

  const std::string sql =
      "SELECT type, aggregation_key, COUNT(DISTINCT sender) "
      "FROM event_relations "
      "INNER JOIN events USING (event_id) "
      "WHERE relates_to_id = ? "
      "AND room_id = ? "
      "AND relation_type = ? "
      "AND aggregation_key IS NOT NULL "
      "GROUP BY type, aggregation_key "
      "ORDER BY COUNT(DISTINCT sender) DESC, MIN(stream_ordering) ASC "
      "LIMIT ?";

  std::vector<AggregationGroup> groups = db_pool_->run_interaction(
      "get_aggregation_groups_for_event",
      [&](LoggingTransaction& txn) -> std::vector<AggregationGroup> {
        txn.execute(
            sql,
            SqlParams{
                SqlValue(event_id),
                SqlValue(room_id),
                SqlValue(std::string(pcp::api::RelationTypes::ANNOTATION)),
                SqlValue(limit),
            });
        std::vector<AggregationGroup> result;
        for (const auto& row : txn.fetchall()) {
          result.emplace_back(
              sql_as_str(row[0]), sql_as_str(row[1]), sql_as_int(row[2]));
        }
        return result;
      });

  aggregation_groups_cache_->set(cache_key, groups);
  return groups;
}

// ============================================================================
// Простые выборки связей события
// ============================================================================

std::vector<std::string>
RelationsWorkerStore::get_all_relations_for_event_with_types(
    const std::string& event_id,
    const std::vector<std::string>& relation_types) {
  return db_pool_->run_interaction(
      "get_all_relation_ids_for_event_with_types",
      [&](LoggingTransaction& txn) -> std::vector<std::string> {
        SqlParams type_values;
        type_values.reserve(relation_types.size());
        for (const auto& rel_type : relation_types) {
          type_values.emplace_back(rel_type);
        }

        const auto rows = txn.simple_select_many_txn(
            "event_relations",
            "relation_type",
            type_values,
            SqlKeyValues{{"relates_to_id", SqlValue(event_id)}},
            {"event_id"});

        std::vector<std::string> result;
        result.reserve(rows.size());
        for (const auto& row : rows) {
          result.push_back(sql_as_str(row[0]));
        }
        return result;
      });
}

std::vector<std::string> RelationsWorkerStore::get_all_relations_for_event(
    const std::string& event_id) {
  return db_pool_->run_interaction(
      "get_all_relation_ids_for_event",
      [&](LoggingTransaction& txn) -> std::vector<std::string> {
        const auto rows = txn.simple_select_list_txn(
            "event_relations",
            SqlKeyValues{{"relates_to_id", SqlValue(event_id)}},
            {"event_id"});

        std::vector<std::string> result;
        result.reserve(rows.size());
        for (const auto& row : rows) {
          result.push_back(sql_as_str(row[0]));
        }
        return result;
      });
}

bool RelationsWorkerStore::event_includes_relation(const std::string& event_id) {
  const auto result = db_pool_->simple_select_one_onecol(
      "event_relations",
      SqlKeyValues{{"event_id", SqlValue(event_id)}},
      "event_id",
      /*allow_none=*/true,
      "event_includes_relation");
  return result.has_value() && !sql_is_null(*result);
}

bool RelationsWorkerStore::event_is_target_of_relation(
    const std::string& parent_id) {
  const auto result = db_pool_->simple_select_one_onecol(
      "event_relations",
      SqlKeyValues{{"relates_to_id", SqlValue(parent_id)}},
      "event_id",
      /*allow_none=*/true,
      "event_is_target_of_relation");
  return result.has_value() && !sql_is_null(*result);
}

// ============================================================================
// Ссылки m.reference (get_references_for_event / get_references_for_events)
// ============================================================================

std::vector<RelatedEvent> RelationsWorkerStore::get_references_for_event(
    const std::string& event_id) {
  auto results = get_references_for_events({event_id});
  auto it = results.find(event_id);
  if (it != results.end()) {
    return std::move(it->second);
  }
  return {};
}

std::unordered_map<std::string, std::vector<RelatedEvent>>
RelationsWorkerStore::get_references_for_events(
    const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string, std::vector<RelatedEvent>> results;
  std::vector<std::string> missing_ids;
  missing_ids.reserve(event_ids.size());

  std::unordered_set<std::string> seen_missing;
  for (const auto& event_id : event_ids) {
    if (auto cached = references_for_event_cache_->get(event_id);
        cached.has_value()) {
      results[event_id] = std::move(*cached);
    } else if (seen_missing.insert(event_id).second) {
      missing_ids.push_back(event_id);
    }
  }

  if (missing_ids.empty()) {
    return results;
  }

  auto fetched = db_pool_->run_interaction(
      "_get_references_for_events_txn",
      [&](LoggingTransaction& txn)
          -> std::unordered_map<std::string, std::vector<RelatedEvent>> {
        auto [clause, args] =
            txn.make_in_list_sql_clause("relates_to_id", missing_ids);
        args.emplace_back(std::string(pcp::api::RelationTypes::REFERENCE));

        const std::string sql =
            "SELECT relates_to_id, ref.event_id, ref.sender "
            "FROM events AS ref "
            "INNER JOIN event_relations USING (event_id) "
            "INNER JOIN events AS parent ON "
            "parent.event_id = relates_to_id "
            "AND parent.room_id = ref.room_id "
            "WHERE " +
            clause +
            " AND relation_type = ? "
            "ORDER BY ref.topological_ordering, ref.stream_ordering";

        txn.execute(sql, args);

        std::unordered_map<std::string, std::vector<RelatedEvent>> map;
        for (const auto& row : txn.fetchall()) {
          map[sql_as_str(row[0])].emplace_back(
              sql_as_str(row[1]), sql_as_str(row[2]));
        }
        return map;
      });

  for (const auto& event_id : missing_ids) {
    auto it = fetched.find(event_id);
    std::vector<RelatedEvent> refs =
        (it != fetched.end()) ? std::move(it->second) : std::vector<RelatedEvent>{};
    references_for_event_cache_->set(event_id, refs);
    results[event_id] = std::move(refs);
  }

  return results;
}

// ============================================================================
// Редактирования m.replace (get_applicable_edit / get_applicable_edits)
// ============================================================================

pcp::events::EventPtr RelationsWorkerStore::get_applicable_edit(
    const std::string& event_id) {
  auto results = get_applicable_edits({event_id});
  auto it = results.find(event_id);
  return (it != results.end()) ? it->second : nullptr;
}

std::unordered_map<std::string, pcp::events::EventPtr>
RelationsWorkerStore::get_applicable_edits(
    const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string, pcp::events::EventPtr> results;
  std::vector<std::string> missing_ids;
  missing_ids.reserve(event_ids.size());

  std::unordered_set<std::string> seen_missing;
  for (const auto& event_id : event_ids) {
    if (auto cached = applicable_edit_cache_->get(event_id); cached.has_value()) {
      results[event_id] = std::move(*cached);
    } else if (seen_missing.insert(event_id).second) {
      missing_ids.push_back(event_id);
    }
  }

  if (missing_ids.empty()) {
    return results;
  }

  // Разрешаем редактирование только для событий с тем же sender, type и room_id.
  auto edit_ids = db_pool_->run_interaction(
      "get_applicable_edits",
      [&](LoggingTransaction& txn) -> std::unordered_map<std::string, std::string> {
        auto [clause, args] =
            txn.make_in_list_sql_clause("relates_to_id", missing_ids);
        args.emplace_back(std::string(pcp::api::RelationTypes::REPLACE));

        std::string sql;
        if (txn.database_engine().is_postgres()) {
          // DISTINCT ON выбирает первую встретившуюся строку; сортировка по
          // origin_server_ts DESC, event_id DESC даёт самое свежее редактирование.
          sql =
              "SELECT DISTINCT ON (original.event_id) original.event_id, edit.event_id "
              "FROM events AS edit "
              "INNER JOIN event_relations USING (event_id) "
              "INNER JOIN events AS original ON "
              "original.event_id = relates_to_id "
              "AND edit.type = original.type "
              "AND edit.sender = original.sender "
              "AND edit.room_id = original.room_id "
              "WHERE " +
              clause +
              " AND relation_type = ? "
              "ORDER BY original.event_id DESC, edit.origin_server_ts DESC, edit.event_id DESC";
        } else {
          // На SQLite упорядочиваем по возрастанию, чтобы более свежая редакция
          // перезаписала более раннюю при записи в словарь.
          sql =
              "SELECT original.event_id, edit.event_id "
              "FROM events AS edit "
              "INNER JOIN event_relations USING (event_id) "
              "INNER JOIN events AS original ON "
              "original.event_id = relates_to_id "
              "AND edit.type = original.type "
              "AND edit.sender = original.sender "
              "AND edit.room_id = original.room_id "
              "WHERE " +
              clause +
              " AND relation_type = ? "
              "ORDER BY edit.origin_server_ts, edit.event_id";
        }

        txn.execute(sql, args);
        std::unordered_map<std::string, std::string> out;
        for (const auto& row : txn.fetchall()) {
          out[sql_as_str(row[0])] = sql_as_str(row[1]);
        }
        return out;
      });

  std::vector<std::string> edit_event_id_list;
  edit_event_id_list.reserve(edit_ids.size());
  for (const auto& [_, edit_id] : edit_ids) {
    edit_event_id_list.push_back(edit_id);
  }

  std::unordered_map<std::string, pcp::events::EventPtr> edits;
  if (!edit_event_id_list.empty()) {
    edits = fetch_events_for_relations(edit_event_id_list);
  }

  for (const auto& original_event_id : missing_ids) {
    pcp::events::EventPtr edit_event;
    if (const auto id_it = edit_ids.find(original_event_id);
        id_it != edit_ids.end()) {
      if (const auto ev_it = edits.find(id_it->second); ev_it != edits.end()) {
        edit_event = ev_it->second;
      }
    }
    applicable_edit_cache_->set(original_event_id, edit_event);
    results[original_event_id] = std::move(edit_event);
  }

  return results;
}

// ============================================================================
// Сводки веток (get_thread_summary / get_thread_summaries)
// ============================================================================

std::optional<ThreadSummary> RelationsWorkerStore::get_thread_summary(
    const std::string& event_id) {
  auto results = get_thread_summaries({event_id});
  auto it = results.find(event_id);
  if (it != results.end()) {
    return it->second;
  }
  return std::nullopt;
}

std::unordered_map<std::string, std::optional<ThreadSummary>>
RelationsWorkerStore::get_thread_summaries(
    const std::vector<std::string>& event_ids) {
  std::unordered_map<std::string, std::optional<ThreadSummary>> results;
  std::vector<std::string> missing_ids;
  missing_ids.reserve(event_ids.size());

  std::unordered_set<std::string> seen_missing;
  for (const auto& event_id : event_ids) {
    if (auto cached = thread_summary_cache_->get(event_id); cached.has_value()) {
      results[event_id] = std::move(*cached);
    } else if (seen_missing.insert(event_id).second) {
      missing_ids.push_back(event_id);
    }
  }

  if (missing_ids.empty()) {
    return results;
  }

  using CountsAndLatest =
      std::pair<std::unordered_map<std::string, int64_t>,
                std::unordered_map<std::string, std::string>>;

  auto [counts, latest_event_ids] = db_pool_->run_interaction(
      "get_thread_summaries", [&](LoggingTransaction& txn) -> CountsAndLatest {
        auto [clause, args] =
            txn.make_in_list_sql_clause("relates_to_id", missing_ids);
        args.emplace_back(std::string(pcp::api::RelationTypes::THREAD));

        std::string latest_sql;
        if (txn.database_engine().is_postgres()) {
          latest_sql =
              "SELECT DISTINCT ON (parent.event_id) parent.event_id, child.event_id "
              "FROM events AS child "
              "INNER JOIN event_relations USING (event_id) "
              "INNER JOIN events AS parent ON "
              "parent.event_id = relates_to_id "
              "AND parent.room_id = child.room_id "
              "WHERE " +
              clause +
              " AND relation_type = ? "
              "ORDER BY parent.event_id, child.topological_ordering DESC, child.stream_ordering DESC";
        } else {
          latest_sql =
              "SELECT parent.event_id, child.event_id "
              "FROM events AS child "
              "INNER JOIN event_relations USING (event_id) "
              "INNER JOIN events AS parent ON "
              "parent.event_id = relates_to_id "
              "AND parent.room_id = child.room_id "
              "WHERE " +
              clause +
              " AND relation_type = ? "
              "ORDER BY child.topological_ordering DESC, child.stream_ordering DESC";
        }

        txn.execute(latest_sql, args);
        std::unordered_map<std::string, std::string> latest_map;
        for (const auto& row : txn.fetchall()) {
          const std::string parent_id = sql_as_str(row[0]);
          if (!latest_map.contains(parent_id)) {
            latest_map.emplace(parent_id, sql_as_str(row[1]));
          }
        }

        if (latest_map.empty()) {
          return {{}, {}};
        }

        std::vector<std::string> found_parents;
        found_parents.reserve(latest_map.size());
        for (const auto& [parent_id, _] : latest_map) {
          found_parents.push_back(parent_id);
        }

        auto [count_clause, count_args] =
            txn.make_in_list_sql_clause("relates_to_id", found_parents);
        count_args.emplace_back(std::string(pcp::api::RelationTypes::THREAD));

        const std::string count_sql =
            "SELECT parent.event_id, COUNT(child.event_id) "
            "FROM events AS child "
            "INNER JOIN event_relations USING (event_id) "
            "INNER JOIN events AS parent ON "
            "parent.event_id = relates_to_id "
            "AND parent.room_id = child.room_id "
            "WHERE " +
            count_clause +
            " AND relation_type = ? "
            "GROUP BY parent.event_id";

        txn.execute(count_sql, count_args);
        std::unordered_map<std::string, int64_t> count_map;
        for (const auto& row : txn.fetchall()) {
          count_map.emplace(sql_as_str(row[0]), sql_as_int(row[1]));
        }

        return {std::move(count_map), std::move(latest_map)};
      });

  std::vector<std::string> latest_id_list;
  latest_id_list.reserve(latest_event_ids.size());
  for (const auto& [_, latest_id] : latest_event_ids) {
    latest_id_list.push_back(latest_id);
  }

  std::unordered_map<std::string, pcp::events::EventPtr> latest_events;
  if (!latest_id_list.empty()) {
    latest_events = fetch_events_for_relations(latest_id_list);
  }

  for (const auto& parent_event_id : missing_ids) {
    std::optional<ThreadSummary> summary;
    if (const auto latest_it = latest_event_ids.find(parent_event_id);
        latest_it != latest_event_ids.end()) {
      if (const auto ev_it = latest_events.find(latest_it->second);
          ev_it != latest_events.end() && ev_it->second != nullptr) {
        const auto count_it = counts.find(parent_event_id);
        const int64_t cnt = (count_it != counts.end()) ? count_it->second : 0;
        summary = ThreadSummary(cnt, ev_it->second);
      }
    }
    thread_summary_cache_->set(parent_event_id, summary);
    results[parent_event_id] = std::move(summary);
  }

  return results;
}

// ============================================================================
// Статистика и участие в ветках, фильтры связей и аннотаций
// ============================================================================

std::map<std::pair<std::string, std::string>, int64_t>
RelationsWorkerStore::get_threaded_messages_per_user(
    const std::vector<std::string>& event_ids,
    const std::set<std::string>& users) {
  if (users.empty() || event_ids.empty()) {
    return {};
  }

  const std::vector<std::string> user_list(users.begin(), users.end());

  return db_pool_->run_interaction(
      "get_threaded_messages_per_user",
      [&](LoggingTransaction& txn)
          -> std::map<std::pair<std::string, std::string>, int64_t> {
        auto [users_clause, users_args] =
            txn.make_in_list_sql_clause("child.sender", user_list);
        auto [events_clause, events_args] =
            txn.make_in_list_sql_clause("relates_to_id", event_ids);

        const std::string sql =
            "SELECT parent.event_id, child.sender, COUNT(child.event_id) "
            "FROM events AS child "
            "INNER JOIN event_relations USING (event_id) "
            "INNER JOIN events AS parent ON "
            "parent.event_id = relates_to_id "
            "AND parent.room_id = child.room_id "
            "WHERE relation_type = ? AND " +
            users_clause + " AND " + events_clause +
            " GROUP BY parent.event_id, child.sender";

        SqlParams args;
        args.reserve(1 + users_args.size() + events_args.size());
        args.emplace_back(std::string(pcp::api::RelationTypes::THREAD));
        args.insert(args.end(), users_args.begin(), users_args.end());
        args.insert(args.end(), events_args.begin(), events_args.end());

        txn.execute(sql, args);
        std::map<std::pair<std::string, std::string>, int64_t> result;
        for (const auto& row : txn.fetchall()) {
          result.emplace(
              std::make_pair(sql_as_str(row[0]), sql_as_str(row[1])),
              sql_as_int(row[2]));
        }
        return result;
      });
}

bool RelationsWorkerStore::get_thread_participated(
    const std::string& event_id,
    const std::string& user_id) {
  auto results = get_threads_participated({event_id}, user_id);
  const auto it = results.find(event_id);
  return it != results.end() && it->second;
}

std::unordered_map<std::string, bool>
RelationsWorkerStore::get_threads_participated(
    const std::vector<std::string>& event_ids,
    const std::string& user_id) {
  std::unordered_map<std::string, bool> results;
  std::vector<std::string> missing_ids;
  missing_ids.reserve(event_ids.size());

  std::unordered_set<std::string> seen_missing;
  for (const auto& event_id : event_ids) {
    if (auto cached = thread_participated_cache_->get({event_id, user_id});
        cached.has_value()) {
      results[event_id] = *cached;
    } else if (seen_missing.insert(event_id).second) {
      missing_ids.push_back(event_id);
    }
  }

  if (missing_ids.empty()) {
    return results;
  }

  auto participated_threads = db_pool_->run_interaction(
      "get_threads_participated",
      [&](LoggingTransaction& txn) -> std::unordered_set<std::string> {
        auto [clause, args] =
            txn.make_in_list_sql_clause("relates_to_id", missing_ids);
        args.emplace_back(std::string(pcp::api::RelationTypes::THREAD));
        args.emplace_back(user_id);

        const std::string sql =
            "SELECT DISTINCT relates_to_id "
            "FROM events AS child "
            "INNER JOIN event_relations USING (event_id) "
            "INNER JOIN events AS parent ON "
            "parent.event_id = relates_to_id "
            "AND parent.room_id = child.room_id "
            "WHERE " +
            clause +
            " AND relation_type = ? "
            "AND child.sender = ?";

        txn.execute(sql, args);
        std::unordered_set<std::string> out;
        for (const auto& row : txn.fetchall()) {
          out.insert(sql_as_str(row[0]));
        }
        return out;
      });

  for (const auto& event_id : missing_ids) {
    const bool participated = participated_threads.contains(event_id);
    thread_participated_cache_->set({event_id, user_id}, participated);
    results[event_id] = participated;
  }

  return results;
}

std::vector<std::string> RelationsWorkerStore::events_have_relations(
    const std::vector<std::string>& parent_ids,
    const std::optional<std::vector<std::string>>& relation_senders,
    const std::optional<std::vector<std::string>>& relation_types) {
  const bool has_senders =
      relation_senders.has_value() && !relation_senders->empty();
  const bool has_types =
      relation_types.has_value() && !relation_types->empty();
  if (!has_senders && !has_types) {
    return parent_ids;
  }
  if (parent_ids.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_if_events_have_relations",
      [&](LoggingTransaction& txn) -> std::vector<std::string> {
        std::vector<std::string> clauses;
        auto [parent_clause, args] =
            txn.make_in_list_sql_clause("relates_to_id", parent_ids);
        clauses.push_back(std::move(parent_clause));

        if (has_senders) {
          auto [senders_clause, sender_args] =
              txn.make_in_list_sql_clause("sender", *relation_senders);
          clauses.push_back(std::move(senders_clause));
          args.insert(args.end(), sender_args.begin(), sender_args.end());
        }
        if (has_types) {
          auto [types_clause, type_args] =
              txn.make_in_list_sql_clause("relation_type", *relation_types);
          clauses.push_back(std::move(types_clause));
          args.insert(args.end(), type_args.begin(), type_args.end());
        }

        const std::string sql =
            "SELECT relates_to_id FROM event_relations "
            "INNER JOIN events USING (event_id) "
            "WHERE " +
            join_with_and(clauses);

        txn.execute(sql, args);
        std::vector<std::string> result;
        for (const auto& row : txn.fetchall()) {
          result.push_back(sql_as_str(row[0]));
        }
        return result;
      });
}

bool RelationsWorkerStore::has_user_annotated_event(
    const std::string& parent_id,
    const std::string& event_type,
    const std::string& aggregation_key,
    const std::string& sender) {
  const std::string sql =
      "SELECT 1 FROM event_relations "
      "INNER JOIN events USING (event_id) "
      "WHERE relates_to_id = ? "
      "AND relation_type = ? "
      "AND type = ? "
      "AND sender = ? "
      "AND aggregation_key = ? "
      "LIMIT 1";

  return db_pool_->run_interaction(
      "get_if_user_has_annotated_event", [&](LoggingTransaction& txn) -> bool {
        txn.execute(
            sql,
            SqlParams{
                SqlValue(parent_id),
                SqlValue(std::string(pcp::api::RelationTypes::ANNOTATION)),
                SqlValue(event_type),
                SqlValue(sender),
                SqlValue(aggregation_key),
            });
        return txn.fetchone().has_value();
      });
}

// ============================================================================
// Список веток комнаты и разрешение thread_id (get_threads / get_thread_id*)
// ============================================================================

ThreadsPage RelationsWorkerStore::get_threads(
    const std::string& room_id,
    int64_t limit,
    const std::optional<ThreadsNextBatch>& from_token) {
  if (limit < 0) {
    throw std::invalid_argument("get_threads: limit must be non-negative");
  }

  const std::vector<std::string> cache_key = {
      room_id, std::to_string(limit), opt_threads_token_cache_key(from_token)};
  if (auto cached = threads_cache_->get(cache_key); cached.has_value()) {
    return std::move(*cached);
  }

  std::string pagination_clause;
  SqlParams args = {SqlValue(room_id)};
  if (from_token.has_value()) {
    pagination_clause = "AND topological_ordering <= ? AND stream_ordering < ?";
    args.emplace_back(from_token->topological_ordering);
    args.emplace_back(from_token->stream_ordering);
  }
  args.emplace_back(limit + 1);

  const std::string sql =
      "SELECT thread_id, topological_ordering, stream_ordering "
      "FROM threads "
      "WHERE room_id = ? " +
      pagination_clause +
      " ORDER BY topological_ordering DESC, stream_ordering DESC "
      "LIMIT ?";

  ThreadsPage page = db_pool_->run_interaction(
      "get_threads", [&](LoggingTransaction& txn) -> ThreadsPage {
        txn.execute(sql, args);
        const auto rows = txn.fetchall();

        std::vector<std::string> thread_ids;
        thread_ids.reserve(rows.size());
        for (const auto& row : rows) {
          thread_ids.push_back(sql_as_str(row[0]));
        }

        std::optional<ThreadsNextBatch> next_token;
        const std::size_t limit_sz = static_cast<std::size_t>(limit);
        if (thread_ids.size() > limit_sz) {
          if (rows.size() >= 2 && limit_sz > 0) {
            const auto& last_returned = rows[limit_sz - 1];
            next_token = ThreadsNextBatch(
                sql_as_int(last_returned[1]), sql_as_int(last_returned[2]));
          }
          thread_ids.resize(limit_sz);
        }

        return ThreadsPage{std::move(thread_ids), std::move(next_token)};
      });

  threads_cache_->set(cache_key, page);
  return page;
}

std::string RelationsWorkerStore::get_thread_id(const std::string& event_id) {
  if (auto cached = thread_id_cache_->get(event_id); cached.has_value()) {
    return std::move(*cached);
  }

  const std::string sql =
      "WITH RECURSIVE related_events AS ("
      " SELECT event_id, relates_to_id, relation_type, 0 AS depth"
      " FROM event_relations"
      " WHERE event_id = ?"
      " UNION"
      " SELECT e.event_id, e.relates_to_id, e.relation_type, depth + 1"
      " FROM event_relations e"
      " INNER JOIN related_events r ON r.relates_to_id = e.event_id"
      " WHERE depth <= 3"
      ") "
      "SELECT relates_to_id FROM related_events "
      "WHERE relation_type = ? "
      "ORDER BY depth DESC "
      "LIMIT 1";

  std::string thread_id = db_pool_->run_interaction(
      "get_thread_id", [&](LoggingTransaction& txn) -> std::string {
        txn.execute(
            sql,
            SqlParams{
                SqlValue(event_id),
                SqlValue(std::string(pcp::api::RelationTypes::THREAD)),
            });
        const auto row = txn.fetchone();
        if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
          return sql_as_str((*row)[0]);
        }
        return std::string(pcp::api::MAIN_TIMELINE);
      });

  thread_id_cache_->set(event_id, thread_id);
  return thread_id;
}

std::string RelationsWorkerStore::get_thread_id_for_receipts(
    const std::string& event_id) {
  if (auto cached = thread_id_for_receipts_cache_->get(event_id);
      cached.has_value()) {
    return std::move(*cached);
  }

  const std::string sql =
      "SELECT relates_to_id FROM event_relations WHERE relates_to_id = COALESCE(("
      " WITH RECURSIVE related_events AS ("
      "  SELECT event_id, relates_to_id, relation_type, 0 AS depth"
      "  FROM event_relations"
      "  WHERE event_id = ?"
      "  UNION"
      "  SELECT e.event_id, e.relates_to_id, e.relation_type, depth + 1"
      "  FROM event_relations e"
      "  INNER JOIN related_events r ON r.relates_to_id = e.event_id"
      "  WHERE depth <= 3"
      " )"
      " SELECT relates_to_id FROM related_events"
      " ORDER BY depth DESC"
      " LIMIT 1"
      "), ?) AND relation_type = ? LIMIT 1";

  std::string thread_id = db_pool_->run_interaction(
      "get_related_thread_id", [&](LoggingTransaction& txn) -> std::string {
        txn.execute(
            sql,
            SqlParams{
                SqlValue(event_id),
                SqlValue(event_id),
                SqlValue(std::string(pcp::api::RelationTypes::THREAD)),
            });
        const auto row = txn.fetchone();
        if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
          return sql_as_str((*row)[0]);
        }
        return std::string(pcp::api::MAIN_TIMELINE);
      });

  thread_id_for_receipts_cache_->set(event_id, thread_id);
  return thread_id;
}

// ============================================================================
// Инвалидация кэшей и загрузка событий по умолчанию
// ============================================================================

void RelationsWorkerStore::invalidate_relations_for_event(
    const std::string& room_id,
    const std::optional<std::string>& event_id) {
  if (event_id.has_value()) {
    relations_for_event_cache_->invalidate({room_id, *event_id});
  } else {
    relations_for_event_cache_->invalidate({room_id});
  }
}

void RelationsWorkerStore::invalidate_references_for_event(
    const std::string& event_id) {
  references_for_event_cache_->invalidate(event_id);
}

void RelationsWorkerStore::invalidate_applicable_edit(
    const std::string& event_id) {
  applicable_edit_cache_->invalidate(event_id);
}

void RelationsWorkerStore::invalidate_thread_summary(
    const std::string& event_id) {
  thread_summary_cache_->invalidate(event_id);
}

void RelationsWorkerStore::invalidate_thread_participated(
    const std::string& event_id,
    const std::optional<std::string>& user_id) {
  if (user_id.has_value()) {
    thread_participated_cache_->invalidate({event_id, *user_id});
  } else {
    thread_participated_cache_->invalidate({event_id});
  }
}

void RelationsWorkerStore::invalidate_threads(const std::string& room_id) {
  threads_cache_->invalidate({room_id});
}

void RelationsWorkerStore::invalidate_thread_id(const std::string& event_id) {
  thread_id_cache_->invalidate(event_id);
}

void RelationsWorkerStore::invalidate_thread_id_for_receipts(
    const std::string& event_id) {
  thread_id_for_receipts_cache_->invalidate(event_id);
}

void RelationsWorkerStore::invalidate_aggregation_groups_for_event(
    const std::string& event_id) {
  aggregation_groups_cache_->invalidate({event_id});
}

std::unordered_map<std::string, pcp::events::EventPtr>
RelationsWorkerStore::fetch_events_for_relations(
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return {};
  }

  GetEventsCallback cb;
  {
    std::lock_guard<std::mutex> lock(fetcher_mutex_);
    cb = events_fetcher_;
  }
  if (cb) {
    return cb(event_ids);
  }

  // Резервная загрузка событий напрямую из таблиц events + event_json + rooms.
  return db_pool_->run_interaction(
      "relations_fetch_events",
      [&](LoggingTransaction& txn)
          -> std::unordered_map<std::string, pcp::events::EventPtr> {
        auto [clause, args] = txn.make_in_list_sql_clause("e.event_id", event_ids);
        const std::string sql =
            "SELECT e.event_id, ej.json, ej.internal_metadata, "
            "r.room_version, e.outlier, e.stream_ordering, e.received_ts, "
            "e.instance_name, e.rejection_reason "
            "FROM events AS e "
            "INNER JOIN event_json AS ej ON ej.event_id = e.event_id "
            "LEFT JOIN rooms AS r ON r.room_id = e.room_id "
            "WHERE " +
            clause + " AND e.rejection_reason IS NULL";

        txn.execute(sql, args);
        std::unordered_map<std::string, pcp::events::EventPtr> out;
        for (const auto& row : txn.fetchall()) {
          const std::string ev_id = sql_as_str(row[0]);
          const std::string ev_json = sql_as_str(row[1]);
          const pcp::Json meta_json = db_to_json(row[2]);
          const std::string rv_str =
              sql_is_null(row[3]) ? std::string("1") : sql_as_str(row[3]);

          const pcp::api::RoomVersion rv =
              pcp::api::KNOWN_ROOM_VERSIONS.get_or(rv_str, pcp::api::RoomVersions::V1);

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

          try {
            auto ev = pcp::events::make_event_from_json(
                ev_json, rv, std::move(meta), sql_as_opt_str(row[8]));
            out.emplace(ev_id, std::move(ev));
          } catch (const std::exception& e) {
            pcp::logging::get_logger("synapse.storage.databases.main.relations")
                ->warningf("Failed to reconstruct event %s: %s",
                           ev_id.c_str(),
                           e.what());
          }
        }
        return out;
      });
}

}  // namespace pcp::storage::main

namespace std {

std::size_t hash<pcp::storage::main::ThreadsNextBatch>::operator()(
    const pcp::storage::main::ThreadsNextBatch& token) const noexcept {
  const std::size_t h1 = std::hash<int64_t>{}(token.topological_ordering);
  const std::size_t h2 = std::hash<int64_t>{}(token.stream_ordering);
  return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6U) + (h1 >> 2U));
}

}  // namespace std
