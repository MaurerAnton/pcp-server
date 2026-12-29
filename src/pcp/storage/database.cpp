#include "pcp/storage/database.hpp"

#include "pcp/storage/engines/postgres.hpp"
#include "pcp/storage/engines/sqlite.hpp"

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <iterator>
#include <limits>
#include <sstream>
#include <tuple>

namespace pcp::storage {

namespace {

// Возвращает первое SQL-слово запроса (пропуская пробелы и комментарии) для метки `verb`.
std::string extract_sql_verb(std::string_view sql) {
  std::size_t i = 0;
  const std::size_t n = sql.size();
  while (i < n) {
    while (i < n && std::isspace(static_cast<unsigned char>(sql[i])) != 0) {
      ++i;
    }
    if (i + 1 < n && sql[i] == '-' && sql[i + 1] == '-') {
      i += 2;
      while (i < n && sql[i] != '\n') {
        ++i;
      }
      continue;
    }
    if (i + 1 < n && sql[i] == '/' && sql[i + 1] == '*') {
      int depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (i + 1 < n && sql[i] == '/' && sql[i + 1] == '*') {
          ++depth;
          i += 2;
        } else if (i + 1 < n && sql[i] == '*' && sql[i + 1] == '/') {
          --depth;
          i += 2;
        } else {
          ++i;
        }
      }
      continue;
    }
    break;
  }

  const std::size_t start = i;
  while (i < n && std::isspace(static_cast<unsigned char>(sql[i])) == 0 &&
         sql[i] != ';' && sql[i] != '(') {
    ++i;
  }
  if (i == start) {
    return "UNKNOWN";
  }
  return std::string(sql.substr(start, i - start));
}

// Форматирует параметры SQL для отладочного лога с ограничением MAX_SQL_VALUE_LOG_LENGTH.
std::string format_sql_params_debug(const SqlParams& params) {
  std::string out = "[";
  for (std::size_t i = 0; i < params.size(); ++i) {
    if (i > 0) {
      out += ", ";
    }
    out += sql_value_debug_str(params[i], MAX_SQL_VALUE_LOG_LENGTH);
    if (out.size() > MAX_SQL_VALUE_LOG_LENGTH) {
      out.resize(MAX_SQL_VALUE_LOG_LENGTH);
      out += "... [truncated]";
      return out;
    }
  }
  out.push_back(']');
  return out;
}

std::string format_sql_param_sets_debug(
    const std::vector<SqlParams>& param_sets) {
  std::string out = "[";
  for (std::size_t i = 0; i < param_sets.size(); ++i) {
    if (i > 0) {
      out += ", ";
    }
    out += format_sql_params_debug(param_sets[i]);
    if (out.size() > MAX_SQL_VALUE_LOG_LENGTH) {
      out.resize(MAX_SQL_VALUE_LOG_LENGTH);
      out += "... [truncated]";
      return out;
    }
  }
  out.push_back(']');
  return out;
}

// Проверяет выражение столбца SELECT / ORDER BY (разрешает `*`, `1`, `COUNT(*)`, `t.col`).
void validate_sql_projection_item(std::string_view expr, std::string_view kind) {
  if (expr.empty()) {
    throw ProgrammingError("Empty SQL " + std::string(kind));
  }
  if (expr.find(';') != std::string_view::npos ||
      expr.find("--") != std::string_view::npos ||
      expr.find("/*") != std::string_view::npos) {
    throw ProgrammingError("Unsafe SQL " + std::string(kind) + ": '" +
                           std::string(expr) + "'");
  }
}

void validate_retcols(const std::vector<std::string>& retcols) {
  if (retcols.empty()) {
    throw ProgrammingError("retcols must not be empty");
  }
  for (const auto& col : retcols) {
    validate_sql_projection_item(col, "return column");
  }
}

std::string join_strings(const std::vector<std::string>& items,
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

// Находит позицию единственного неэкранированного заполнителя `?` (или `%s`)
// в запросе `execute_values`. Возвращает {pos, len} или {npos, 0}.
std::pair<std::size_t, std::size_t> find_values_placeholder(
    std::string_view sql) {
  const std::size_t n = sql.size();
  std::size_t i = 0;
  std::size_t found_pos = std::string_view::npos;
  std::size_t found_len = 0;

  while (i < n) {
    const char ch = sql[i];

    // Однострочный комментарий.
    if (ch == '-' && i + 1 < n && sql[i + 1] == '-') {
      while (i < n && sql[i] != '\n') {
        ++i;
      }
      continue;
    }

    // Блочный комментарий.
    if (ch == '/' && i + 1 < n && sql[i + 1] == '*') {
      int depth = 1;
      i += 2;
      while (i < n && depth > 0) {
        if (i + 1 < n && sql[i] == '/' && sql[i + 1] == '*') {
          ++depth;
          i += 2;
        } else if (i + 1 < n && sql[i] == '*' && sql[i + 1] == '/') {
          --depth;
          i += 2;
        } else {
          ++i;
        }
      }
      continue;
    }

    // Строковый литерал в одинарных кавычках.
    if (ch == '\'') {
      ++i;
      while (i < n) {
        if (sql[i] == '\'') {
          ++i;
          if (i < n && sql[i] == '\'') {
            ++i;
          } else {
            break;
          }
        } else {
          ++i;
        }
      }
      continue;
    }

    // Идентификатор в двойных кавычках.
    if (ch == '"') {
      ++i;
      while (i < n) {
        if (sql[i] == '"') {
          ++i;
          if (i < n && sql[i] == '"') {
            ++i;
          } else {
            break;
          }
        } else {
          ++i;
        }
      }
      continue;
    }

    if (ch == '?') {
      found_pos = i;
      found_len = 1;
      break;
    }
    if (ch == '%' && i + 1 < n && sql[i + 1] == 's') {
      found_pos = i;
      found_len = 2;
      break;
    }
    ++i;
  }

  return {found_pos, found_len};
}

// Нормализует шаблон строки execute_values: заменяет `%s` на `?` вне кавычек.
std::string normalize_values_template(std::string_view tmpl) {
  std::string out;
  out.reserve(tmpl.size());
  const std::size_t n = tmpl.size();
  std::size_t i = 0;
  while (i < n) {
    if (tmpl[i] == '\'') {
      out.push_back(tmpl[i++]);
      while (i < n) {
        out.push_back(tmpl[i]);
        if (tmpl[i++] == '\'') {
          if (i < n && tmpl[i] == '\'') {
            out.push_back(tmpl[i++]);
          } else {
            break;
          }
        }
      }
      continue;
    }
    if (tmpl[i] == '%' && i + 1 < n && tmpl[i + 1] == 's') {
      out.push_back('?');
      i += 2;
      continue;
    }
    out.push_back(tmpl[i++]);
  }
  return out;
}

double monotonic_seconds() noexcept {
  return std::chrono::duration<double>(
             std::chrono::steady_clock::now().time_since_epoch())
      .count();
}

}  // namespace

// ============================================================================
// Константы и глобальные метрики Prometheus
// ============================================================================

const std::unordered_map<std::string, std::string>&
unique_index_background_updates() {
  static const std::unordered_map<std::string, std::string> kUpdates = {
      {"user_ips", "user_ips_device_unique_index"},
      {"device_lists_remote_extremeties",
       "device_lists_remote_extremeties_unique_idx"},
      {"device_lists_remote_cache", "device_lists_remote_cache_unique_idx"},
      {"event_search", "event_search_event_id_idx"},
      {"local_media_repository_thumbnails",
       "local_media_repository_thumbnails_method_idx"},
      {"remote_media_cache_thumbnails",
       "remote_media_repository_thumbnails_method_idx"},
      {"event_push_summary", "event_push_summary_unique_index2"},
      {"receipts_linearized", "receipts_linearized_unique_index"},
      {"receipts_graph", "receipts_graph_unique_index"},
      {"e2e_cross_signing_signatures",
       "e2e_cross_signing_signatures_add_key_id_to_index"},
  };
  return kUpdates;
}

pcp::metrics::Histogram& sql_scheduling_timer() {
  static pcp::metrics::Histogram metric(
      "synapse_storage_schedule_time",
      "sec",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Histogram& sql_query_timer() {
  static pcp::metrics::Histogram metric(
      "synapse_storage_query_time",
      "sec",
      {"verb", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& sql_txn_count() {
  static pcp::metrics::Counter metric(
      "synapse_storage_transaction_time_count",
      "sec",
      {"desc", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& sql_txn_duration() {
  static pcp::metrics::Counter metric(
      "synapse_storage_transaction_time_sum",
      "sec",
      {"desc", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

// ============================================================================
// Свободные хелперы SQL-предикатов
// ============================================================================

std::pair<std::string, SqlParams> make_in_list_sql_clause(
    const DatabaseEngine& database_engine,
    std::string_view column,
    const SqlParams& values,
    bool negative) {
  validate_sql_identifier(column, "column", /*allow_qualified=*/true);

  if (values.empty()) {
    return {negative ? "TRUE" : "FALSE", {}};
  }

  if (database_engine.supports_using_any_list()) {
    // На PostgreSQL используем `column = ANY(?)` / `column != ALL(?)` с
    // параметром-массивом `{...}` (перевод database.py:2670-2678).
    std::string clause = engines::build_any_list_clause(column, negative, "?");
    SqlParams args;
    args.emplace_back(engines::format_pg_array_literal(values));
    return {std::move(clause), std::move(args)};
  }

  std::string clause(column);
  clause.append(negative ? " NOT IN (" : " IN (");
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i > 0) {
      clause.push_back(',');
    }
    clause.push_back('?');
  }
  clause.push_back(')');
  return {std::move(clause), values};
}

std::pair<std::string, SqlParams> make_tuple_in_list_sql_clause(
    const DatabaseEngine& database_engine,
    const std::vector<std::string>& columns,
    const std::vector<SqlRow>& tuples) {
  if (columns.empty()) {
    for (const auto& t : tuples) {
      if (t.empty()) {
        return {"TRUE", {}};
      }
    }
    return {"FALSE", {}};
  }

  for (const auto& col : columns) {
    validate_sql_identifier(col, "column", /*allow_qualified=*/true);
  }

  if (columns.size() == 1) {
    SqlParams flat;
    flat.reserve(tuples.size());
    for (const auto& t : tuples) {
      if (t.size() != 1) {
        throw std::invalid_argument(
            "Tuple length does not match column count in make_tuple_in_list_sql_clause");
      }
      flat.push_back(t[0]);
    }
    return make_in_list_sql_clause(database_engine, columns[0], flat, false);
  }

  if (tuples.empty()) {
    return {"FALSE", {}};
  }

  std::string tuple_sql = "(";
  for (std::size_t i = 0; i < columns.size(); ++i) {
    if (i > 0) {
      tuple_sql.push_back(',');
    }
    tuple_sql.push_back('?');
  }
  tuple_sql.push_back(')');

  std::string sql = "(";
  for (std::size_t i = 0; i < columns.size(); ++i) {
    if (i > 0) {
      sql.push_back(',');
    }
    sql.append(columns[i]);
  }
  sql.append(") IN (VALUES ");

  SqlParams args;
  args.reserve(tuples.size() * columns.size());
  for (std::size_t r = 0; r < tuples.size(); ++r) {
    if (tuples[r].size() != columns.size()) {
      throw std::invalid_argument(
          "Tuple length does not match column count in make_tuple_in_list_sql_clause");
    }
    if (r > 0) {
      sql.push_back(',');
    }
    sql.append(tuple_sql);
    for (const auto& val : tuples[r]) {
      args.push_back(val);
    }
  }
  sql.push_back(')');

  return {std::move(sql), std::move(args)};
}

std::pair<std::string, SqlParams> make_tuple_comparison_clause(
    const std::vector<std::pair<std::string, SqlValue>>& keys) {
  if (keys.empty()) {
    throw std::invalid_argument(
        "make_tuple_comparison_clause requires at least one (column, value) pair");
  }

  std::string cols = "(";
  std::string placeholders = "(";
  SqlParams args;
  args.reserve(keys.size());

  for (std::size_t i = 0; i < keys.size(); ++i) {
    validate_sql_identifier(keys[i].first, "column", /*allow_qualified=*/true);
    if (i > 0) {
      cols.push_back(',');
      placeholders.push_back(',');
    }
    cols.append(keys[i].first);
    placeholders.push_back('?');
    args.push_back(keys[i].second);
  }
  cols.push_back(')');
  placeholders.push_back(')');

  return {cols + " > " + placeholders, std::move(args)};
}

std::string user_is_local_like_pattern(std::string_view server_name) {
  return "@%:" + std::string(server_name);
}

std::string user_is_local_like_pattern(const config::HomeServerConfig& config) {
  return user_is_local_like_pattern(config.server.server_name);
}

// ============================================================================
// LoggingTransaction
// ============================================================================

LoggingTransaction::LoggingTransaction(
    std::unique_ptr<Cursor> txn,
    std::string name,
    std::string server_name,
    const DatabaseEngine& database_engine,
    TxnCallbackList* after_callbacks,
    TxnCallbackList* async_after_callbacks,
    TxnCallbackList* exception_callbacks,
    UnsafeUpsertPredicate is_unsafe_to_upsert)
    : txn_(std::move(txn)),
      name_(std::move(name)),
      server_name_(std::move(server_name)),
      database_engine_(database_engine),
      after_callbacks_(after_callbacks),
      async_after_callbacks_(async_after_callbacks),
      exception_callbacks_(exception_callbacks),
      is_unsafe_to_upsert_(std::move(is_unsafe_to_upsert)) {
  if (!txn_) {
    throw InterfaceError("LoggingTransaction requires a non-null Cursor");
  }
}

LoggingTransaction::~LoggingTransaction() {
  try {
    close();
  } catch (...) {
  }
}

void LoggingTransaction::call_after(TxnCallback callback) {
  if (after_callbacks_ == nullptr) {
    throw std::logic_error(
        "LoggingTransaction::call_after called when after_callbacks is null");
  }
  after_callbacks_->push_back(std::move(callback));
}

void LoggingTransaction::async_call_after(TxnCallback callback) {
  if (async_after_callbacks_ == nullptr) {
    throw std::logic_error(
        "LoggingTransaction::async_call_after called when async_after_callbacks is null");
  }
  async_after_callbacks_->push_back(std::move(callback));
}

void LoggingTransaction::call_on_exception(TxnCallback callback) {
  if (exception_callbacks_ == nullptr) {
    throw std::logic_error(
        "LoggingTransaction::call_on_exception called when exception_callbacks is null");
  }
  exception_callbacks_->push_back(std::move(callback));
}

std::string LoggingTransaction::make_sql_one_line(std::string_view sql) {
  std::string out;
  out.reserve(sql.size());
  std::size_t pos = 0;
  const std::size_t n = sql.size();
  while (pos < n) {
    const std::size_t eol = sql.find('\n', pos);
    const std::size_t end = (eol == std::string_view::npos) ? n : eol;
    std::size_t first = pos;
    while (first < end &&
           std::isspace(static_cast<unsigned char>(sql[first])) != 0) {
      ++first;
    }
    std::size_t last = end;
    while (last > first &&
           std::isspace(static_cast<unsigned char>(sql[last - 1])) != 0) {
      --last;
    }
    if (last > first) {
      if (!out.empty()) {
        out.push_back(' ');
      }
      out.append(sql.substr(first, last - first));
    }
    pos = (eol == std::string_view::npos) ? n : (eol + 1);
  }
  return out;
}

template <typename Fn>
decltype(auto) LoggingTransaction::do_execute(std::string_view sql,
                                              bool convert_params,
                                              const std::string* debug_values,
                                              Fn&& fn) {
  auto sql_log = pcp::logging::get_logger("synapse.storage.SQL");
  const bool debug_enabled = sql_log->is_enabled_for(pcp::logging::LogLevel::DEBUG);
  const bool tracing_enabled = pcp::logging::is_tracing_enabled();

  std::string one_line_sql;
  if (debug_enabled || tracing_enabled) {
    one_line_sql = make_sql_one_line(sql);
  }

  if (debug_enabled) {
    sql_log->debugf("[SQL] {%s} %s", name_.c_str(), one_line_sql.c_str());
    if (debug_values != nullptr) {
      sql_log->debugf(
          "[SQL values] {%s} %s", name_.c_str(), debug_values->c_str());
    }
  }

  const std::string converted_sql = convert_params
                                        ? database_engine_.convert_param_style(sql)
                                        : std::string(sql);
  const std::string verb = extract_sql_verb(converted_sql);
  const auto start_tp = std::chrono::steady_clock::now();

  struct QueryTimerGuard {
    std::chrono::steady_clock::time_point start_time;
    const std::string* name_ptr = nullptr;
    const std::string* verb_ptr = nullptr;
    const std::string* server_name_ptr = nullptr;
    bool log_debug = false;
    ~QueryTimerGuard() noexcept {
      const double secs = std::chrono::duration<double>(
                              std::chrono::steady_clock::now() - start_time)
                              .count();
      try {
        if (log_debug) {
          pcp::logging::get_logger("synapse.storage.SQL")
              ->debugf("[SQL time] {%s} %f sec", name_ptr->c_str(), secs);
        }
        sql_query_timer()
            .labels(pcp::metrics::LabelValues{*verb_ptr, *server_name_ptr})
            .observe(secs);
      } catch (...) {
      }
    }
  } timer_guard{start_tp, &name_, &verb, &server_name_, debug_enabled};

  try {
    pcp::logging::Scope query_span;
    if (tracing_enabled) {
      query_span = pcp::logging::start_active_span(
          "db.query",
          std::nullopt,
          {},
          {
              {std::string(pcp::logging::tags::DATABASE_TYPE), "sql"},
              {std::string(pcp::logging::tags::DATABASE_STATEMENT), one_line_sql},
          });
    }
    return std::invoke(std::forward<Fn>(fn), converted_sql);
  } catch (const std::exception& e) {
    if (debug_enabled) {
      sql_log->debugf("[SQL FAIL] {%s} %s", name_.c_str(), e.what());
    }
    throw;
  }
}

void LoggingTransaction::execute(std::string_view sql, const SqlParams& params) {
  auto sql_log = pcp::logging::get_logger("synapse.storage.SQL");
  std::string debug_vals;
  const std::string* debug_ptr = nullptr;
  if (!params.empty() &&
      sql_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    debug_vals = format_sql_params_debug(params);
    debug_ptr = &debug_vals;
  }

  do_execute(sql,
             /*convert_params=*/true,
             debug_ptr,
             [&](const std::string& rewritten) {
               txn_->execute(rewritten, params);
             });
}

void LoggingTransaction::execute_named(std::string_view sql,
                                       const SqlNamedParams& params) {
  auto [positional_sql, positional_params] =
      rewrite_named_params_to_positional(sql, params);
  execute(positional_sql, positional_params);
}

void LoggingTransaction::executemany(
    std::string_view sql,
    const std::vector<SqlParams>& param_sets) {
  auto sql_log = pcp::logging::get_logger("synapse.storage.SQL");
  std::string debug_vals;
  const std::string* debug_ptr = nullptr;
  if (!param_sets.empty() &&
      sql_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    debug_vals = format_sql_param_sets_debug(param_sets);
    debug_ptr = &debug_vals;
  }

  do_execute(sql,
             /*convert_params=*/true,
             debug_ptr,
             [&](const std::string& rewritten) {
               txn_->executemany(rewritten, param_sets);
             });
}

void LoggingTransaction::executescript(std::string_view script) {
  do_execute(script,
             /*convert_params=*/false,
             nullptr,
             [&](const std::string& raw_script) {
               txn_->executescript(raw_script);
             });
}

void LoggingTransaction::execute_batch(
    std::string_view sql,
    const std::vector<SqlParams>& param_sets) {
  if (param_sets.empty()) {
    return;
  }
  // Все значения передаются исключительно через параметризованные привязки SqlParams.
  executemany(sql, param_sets);
}

std::vector<SqlRow> LoggingTransaction::execute_values(
    std::string_view sql,
    const std::vector<SqlParams>& values,
    const std::optional<std::string>& template_str,
    bool fetch,
    std::size_t page_size) {
  std::vector<SqlRow> all_rows;
  if (values.empty()) {
    return all_rows;
  }
  if (page_size == 0) {
    throw std::invalid_argument("execute_values page_size must be > 0");
  }

  const auto [ph_pos, ph_len] = find_values_placeholder(sql);
  if (ph_pos == std::string_view::npos) {
    throw ProgrammingError(
        "execute_values requires a '?' (or '%s') values placeholder in SQL");
  }

  const std::size_t arity = values[0].size();
  std::string row_template;
  if (template_str.has_value() && !template_str->empty()) {
    row_template = normalize_values_template(*template_str);
  } else {
    if (arity == 0) {
      throw ProgrammingError(
          "execute_values requires non-empty rows when template is not provided");
    }
    row_template.reserve(arity * 3 + 2);
    row_template.push_back('(');
    for (std::size_t c = 0; c < arity; ++c) {
      if (c > 0) {
        row_template.append(", ");
      }
      row_template.push_back('?');
    }
    row_template.push_back(')');
  }

  // Ограничиваем размер пакета так, чтобы число параметров оставалось в безопасных
  // пределах SQLite (32766) и PostgreSQL (65535).
  constexpr std::size_t MAX_SAFE_PARAMS = 30000;
  const std::size_t cols_per_row = std::max<std::size_t>(1, arity);
  const std::size_t effective_page =
      std::max<std::size_t>(1, std::min(page_size, MAX_SAFE_PARAMS / cols_per_row));

  const std::string_view prefix = sql.substr(0, ph_pos);
  const std::string_view suffix = sql.substr(ph_pos + ph_len);

  for (std::size_t offset = 0; offset < values.size(); offset += effective_page) {
    const std::size_t chunk_end = std::min(offset + effective_page, values.size());
    const std::size_t chunk_size = chunk_end - offset;

    std::string chunk_sql;
    chunk_sql.reserve(prefix.size() + suffix.size() +
                      chunk_size * (row_template.size() + 2));
    chunk_sql.append(prefix);

    SqlParams flat_params;
    flat_params.reserve(chunk_size * cols_per_row);

    for (std::size_t r = offset; r < chunk_end; ++r) {
      if (!template_str.has_value() && values[r].size() != arity) {
        throw std::invalid_argument(
            "Inconsistent row arity in LoggingTransaction::execute_values");
      }
      if (r > offset) {
        chunk_sql.append(", ");
      }
      chunk_sql.append(row_template);
      for (const auto& val : values[r]) {
        flat_params.push_back(val);
      }
    }
    chunk_sql.append(suffix);

    execute(chunk_sql, flat_params);
    if (fetch) {
      auto rows = fetchall();
      all_rows.insert(all_rows.end(),
                      std::make_move_iterator(rows.begin()),
                      std::make_move_iterator(rows.end()));
    }
  }

  return all_rows;
}

std::optional<SqlRow> LoggingTransaction::fetchone() { return txn_->fetchone(); }

std::vector<SqlRow> LoggingTransaction::fetchmany(std::size_t size) {
  return txn_->fetchmany(size);
}

std::vector<SqlRow> LoggingTransaction::fetchall() { return txn_->fetchall(); }

std::optional<SqlNamedRow> LoggingTransaction::fetchone_named() {
  return txn_->fetchone_named();
}

std::vector<SqlNamedRow> LoggingTransaction::fetchall_named() {
  return txn_->fetchall_named();
}

const std::vector<ColumnDescription>& LoggingTransaction::description()
    const noexcept {
  return txn_->description();
}

int64_t LoggingTransaction::rowcount() const noexcept { return txn_->rowcount(); }

int64_t LoggingTransaction::lastrowid() const noexcept {
  return txn_->lastrowid();
}

void LoggingTransaction::close() {
  if (txn_ && !txn_->is_closed()) {
    txn_->close();
  }
}

bool LoggingTransaction::is_closed() const noexcept {
  return !txn_ || txn_->is_closed();
}

bool LoggingTransaction::table_is_unsafe_to_upsert(std::string_view table) const {
  if (is_unsafe_to_upsert_) {
    return is_unsafe_to_upsert_(table);
  }
  if (!database_engine_.can_native_upsert()) {
    return true;
  }
  if (database_engine_.is_sqlite() && table == "user_directory_search") {
    return true;
  }
  return false;
}

std::pair<std::string, SqlParams> LoggingTransaction::make_in_list_sql_clause(
    std::string_view column,
    const SqlParams& values,
    bool negative) const {
  return pcp::storage::make_in_list_sql_clause(
      database_engine_, column, values, negative);
}

std::pair<std::string, SqlParams>
LoggingTransaction::make_tuple_in_list_sql_clause(
    const std::vector<std::string>& columns,
    const std::vector<SqlRow>& tuples) const {
  return pcp::storage::make_tuple_in_list_sql_clause(
      database_engine_, columns, tuples);
}

// ============================================================================
// LoggingTransaction::simple_*_txn
// ============================================================================

std::optional<SqlRow> LoggingTransaction::simple_select_one_txn(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const std::vector<std::string>& retcols,
    bool allow_none) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_retcols(retcols);

  std::string sql =
      "SELECT " + join_strings(retcols, ", ") + " FROM " + std::string(table);
  SqlParams params;
  if (!keyvalues.empty()) {
    std::vector<std::string> clauses;
    clauses.reserve(keyvalues.size());
    params.reserve(keyvalues.size());
    for (const auto& [k, v] : keyvalues) {
      validate_sql_identifier(k, "column", /*allow_qualified=*/true);
      clauses.push_back(k + " = ?");
      params.push_back(v);
    }
    sql += " WHERE " + join_strings(clauses, " AND ");
  }

  execute(sql, params);
  auto row = fetchone();
  if (!row.has_value()) {
    if (allow_none) {
      return std::nullopt;
    }
    throw pcp::api::StoreError(
        404, "No row found (" + std::string(table) + ")");
  }

  // Проверяем множественность строк одинаково надёжно и на PostgreSQL, и на SQLite.
  if (rowcount() > 1 || fetchone().has_value()) {
    throw pcp::api::StoreError(
        500, "More than one row matched (" + std::string(table) + ")");
  }

  return row;
}

std::optional<SqlValue> LoggingTransaction::simple_select_one_onecol_txn(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    std::string_view retcol,
    bool allow_none) {
  auto ret = simple_select_onecol_txn(table, keyvalues, retcol);
  if (!ret.empty()) {
    return std::move(ret[0]);
  }
  if (allow_none) {
    return std::nullopt;
  }
  throw pcp::api::StoreError(404, "No row found (" + std::string(table) + ")");
}

std::vector<SqlValue> LoggingTransaction::simple_select_onecol_txn(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    std::string_view retcol) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_sql_projection_item(retcol, "return column");

  std::string sql =
      "SELECT " + std::string(retcol) + " FROM " + std::string(table);
  SqlParams params;
  if (!keyvalues.empty()) {
    std::vector<std::string> clauses;
    clauses.reserve(keyvalues.size());
    params.reserve(keyvalues.size());
    for (const auto& [k, v] : keyvalues) {
      validate_sql_identifier(k, "column", /*allow_qualified=*/true);
      clauses.push_back(k + " = ?");
      params.push_back(v);
    }
    sql += " WHERE " + join_strings(clauses, " AND ");
  }

  execute(sql, params);
  auto rows = fetchall();
  std::vector<SqlValue> result;
  result.reserve(rows.size());
  for (auto& row : rows) {
    if (!row.empty()) {
      result.push_back(std::move(row[0]));
    }
  }
  return result;
}

std::vector<SqlRow> LoggingTransaction::simple_select_list_txn(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const std::vector<std::string>& retcols) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_retcols(retcols);

  std::string sql =
      "SELECT " + join_strings(retcols, ", ") + " FROM " + std::string(table);
  SqlParams params;
  if (!keyvalues.empty()) {
    std::vector<std::string> clauses;
    clauses.reserve(keyvalues.size());
    params.reserve(keyvalues.size());
    for (const auto& [k, v] : keyvalues) {
      validate_sql_identifier(k, "column", /*allow_qualified=*/true);
      clauses.push_back(k + " = ?");
      params.push_back(v);
    }
    sql += " WHERE " + join_strings(clauses, " AND ");
  }

  execute(sql, params);
  return fetchall();
}

std::vector<SqlRow> LoggingTransaction::simple_select_list_paginate_txn(
    std::string_view table,
    std::string_view orderby,
    int64_t start,
    int64_t limit,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& filters,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& exclude_keyvalues,
    std::string_view order_direction) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_sql_projection_item(orderby, "orderby column");
  validate_retcols(retcols);

  if (order_direction != "ASC" && order_direction != "DESC") {
    throw std::invalid_argument(
        "order_direction must be one of 'ASC' or 'DESC'.");
  }

  std::vector<std::string> where_clauses;
  SqlParams args;
  where_clauses.reserve(filters.size() + keyvalues.size() +
                        exclude_keyvalues.size());
  args.reserve(filters.size() + keyvalues.size() + exclude_keyvalues.size() + 2);

  for (const auto& [k, v] : filters) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/true);
    where_clauses.push_back(k + " LIKE ?");
    args.push_back(v);
  }
  for (const auto& [k, v] : keyvalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/true);
    where_clauses.push_back(k + " = ?");
    args.push_back(v);
  }
  for (const auto& [k, v] : exclude_keyvalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/true);
    where_clauses.push_back(k + " != ?");
    args.push_back(v);
  }

  std::string sql =
      "SELECT " + join_strings(retcols, ", ") + " FROM " + std::string(table);
  if (!where_clauses.empty()) {
    sql += " WHERE " + join_strings(where_clauses, " AND ");
  }
  sql += " ORDER BY " + std::string(orderby) + " " +
         std::string(order_direction) + " LIMIT ? OFFSET ?";

  args.emplace_back(limit);
  args.emplace_back(start);

  execute(sql, args);
  return fetchall();
}

std::vector<SqlRow> LoggingTransaction::simple_select_many_txn(
    std::string_view table,
    std::string_view column,
    const SqlParams& values,
    const SqlKeyValues& keyvalues,
    const std::vector<std::string>& retcols) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_sql_identifier(column, "column", /*allow_qualified=*/true);
  validate_retcols(retcols);

  if (values.empty()) {
    return {};
  }

  auto [in_clause, params] =
      make_in_list_sql_clause(column, values, /*negative=*/false);
  std::vector<std::string> clauses;
  clauses.reserve(1 + keyvalues.size());
  clauses.push_back(std::move(in_clause));

  for (const auto& [k, v] : keyvalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/true);
    clauses.push_back(k + " = ?");
    params.push_back(v);
  }

  const std::string sql = "SELECT " + join_strings(retcols, ", ") + " FROM " +
                          std::string(table) + " WHERE " +
                          join_strings(clauses, " AND ");
  execute(sql, params);
  return fetchall();
}

std::vector<SqlRow> LoggingTransaction::simple_select_many_batch_txn(
    std::string_view table,
    std::string_view column,
    const SqlParams& values,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& keyvalues,
    std::size_t batch_size) {
  if (values.empty()) {
    return {};
  }
  std::vector<SqlRow> results;
  for (const auto& chunk : pcp::util::batch_iter(values, batch_size)) {
    auto rows = simple_select_many_txn(table, column, chunk, keyvalues, retcols);
    results.insert(results.end(),
                   std::make_move_iterator(rows.begin()),
                   std::make_move_iterator(rows.end()));
  }
  return results;
}

std::vector<SqlRow> LoggingTransaction::simple_search_list_txn(
    std::string_view table,
    const SqlKeyValues& filters,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& keyvalues,
    std::string_view orderby,
    std::string_view order_direction,
    std::optional<int64_t> limit,
    std::optional<int64_t> offset) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_retcols(retcols);

  if (!orderby.empty()) {
    validate_sql_projection_item(orderby, "orderby column");
    if (order_direction != "ASC" && order_direction != "DESC") {
      throw std::invalid_argument(
          "order_direction must be one of 'ASC' or 'DESC'.");
    }
  }

  std::vector<std::string> clauses;
  SqlParams args;
  clauses.reserve(filters.size() + keyvalues.size());
  args.reserve(filters.size() + keyvalues.size() + 2);

  for (const auto& [k, v] : filters) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/true);
    clauses.push_back(k + " LIKE ?");
    args.push_back(v);
  }
  for (const auto& [k, v] : keyvalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/true);
    clauses.push_back(k + " = ?");
    args.push_back(v);
  }

  std::string sql =
      "SELECT " + join_strings(retcols, ", ") + " FROM " + std::string(table);
  if (!clauses.empty()) {
    sql += " WHERE " + join_strings(clauses, " AND ");
  }
  if (!orderby.empty()) {
    sql += " ORDER BY " + std::string(orderby) + " " +
           std::string(order_direction);
  }
  if (limit.has_value()) {
    sql += " LIMIT ?";
    args.emplace_back(*limit);
  }
  if (offset.has_value()) {
    sql += " OFFSET ?";
    args.emplace_back(*offset);
  }

  execute(sql, args);
  return fetchall();
}

std::vector<SqlRow> LoggingTransaction::simple_search_list_txn(
    std::string_view table,
    std::string_view column,
    std::string_view pattern,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& keyvalues,
    std::optional<int64_t> limit) {
  SqlKeyValues filters;
  filters.emplace(std::string(column), SqlValue(std::string(pattern)));
  return simple_search_list_txn(
      table, filters, retcols, keyvalues, "", "ASC", limit, std::nullopt);
}

void LoggingTransaction::simple_insert_txn(std::string_view table,
                                           const SqlKeyValues& values) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (values.empty()) {
    throw ProgrammingError("simple_insert_txn requires non-empty values");
  }

  std::vector<std::string> cols;
  std::vector<std::string> placeholders;
  SqlParams params;
  cols.reserve(values.size());
  placeholders.reserve(values.size());
  params.reserve(values.size());

  for (const auto& [k, v] : values) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
    cols.push_back(k);
    placeholders.emplace_back("?");
    params.push_back(v);
  }

  const std::string sql = "INSERT INTO " + std::string(table) + " (" +
                          join_strings(cols, ", ") + ") VALUES(" +
                          join_strings(placeholders, ", ") + ")";
  execute(sql, params);
}

SqlRow LoggingTransaction::simple_insert_returning_txn(
    std::string_view table,
    const SqlKeyValues& values,
    const std::vector<std::string>& returning) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (values.empty()) {
    throw ProgrammingError(
        "simple_insert_returning_txn requires non-empty values");
  }
  validate_retcols(returning);

  std::vector<std::string> cols;
  std::vector<std::string> placeholders;
  SqlParams params;
  cols.reserve(values.size());
  placeholders.reserve(values.size());
  params.reserve(values.size());

  for (const auto& [k, v] : values) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
    cols.push_back(k);
    placeholders.emplace_back("?");
    params.push_back(v);
  }

  const std::string sql = "INSERT INTO " + std::string(table) + " (" +
                          join_strings(cols, ", ") + ") VALUES(" +
                          join_strings(placeholders, ", ") + ") RETURNING " +
                          join_strings(returning, ", ");
  execute(sql, params);
  auto row = fetchone();
  if (!row.has_value()) {
    throw pcp::api::StoreError(
        500, "INSERT RETURNING produced no row (" + std::string(table) + ")");
  }
  return std::move(*row);
}

void LoggingTransaction::simple_insert_many_txn(
    std::string_view table,
    const std::vector<std::string>& keys,
    const std::vector<SqlParams>& values) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (values.empty()) {
    return;
  }
  if (keys.empty()) {
    throw ProgrammingError("simple_insert_many_txn requires non-empty keys");
  }
  for (const auto& k : keys) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
  }
  for (const auto& row : values) {
    if (row.size() != keys.size()) {
      throw std::invalid_argument(
          "Row length does not match keys in simple_insert_many_txn");
    }
  }

  if (database_engine_.is_postgres()) {
    const std::string sql = "INSERT INTO " + std::string(table) + " (" +
                            join_strings(keys, ", ") + ") VALUES ?";
    execute_values(sql, values, std::nullopt, /*fetch=*/false);
  } else {
    std::vector<std::string> placeholders(keys.size(), "?");
    const std::string sql = "INSERT INTO " + std::string(table) + " (" +
                            join_strings(keys, ", ") + ") VALUES(" +
                            join_strings(placeholders, ", ") + ")";
    execute_batch(sql, values);
  }
}

int64_t LoggingTransaction::simple_update_txn(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& updatevalues) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (updatevalues.empty()) {
    throw ProgrammingError("simple_update_txn requires non-empty updatevalues");
  }

  std::vector<std::string> set_clauses;
  SqlParams params;
  set_clauses.reserve(updatevalues.size());
  params.reserve(updatevalues.size() + keyvalues.size());

  for (const auto& [k, v] : updatevalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
    set_clauses.push_back(k + " = ?");
    params.push_back(v);
  }

  std::string where;
  if (!keyvalues.empty()) {
    std::vector<std::string> where_clauses;
    where_clauses.reserve(keyvalues.size());
    for (const auto& [k, v] : keyvalues) {
      validate_sql_identifier(k, "column", /*allow_qualified=*/true);
      where_clauses.push_back(k + " = ?");
      params.push_back(v);
    }
    where = "WHERE " + join_strings(where_clauses, " AND ");
  }

  const std::string sql = "UPDATE " + std::string(table) + " SET " +
                          join_strings(set_clauses, ", ") +
                          (where.empty() ? "" : (" " + where));
  execute(sql, params);
  return rowcount();
}

void LoggingTransaction::simple_update_many_txn(
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (value_values.size() != key_values.size()) {
    throw std::invalid_argument(
        std::to_string(key_values.size()) + " key rows and " +
        std::to_string(value_values.size()) +
        " value rows: should be the same number.");
  }
  if (key_values.empty()) {
    return;
  }
  if (value_names.empty()) {
    throw ProgrammingError(
        "simple_update_many_txn requires non-empty value_names");
  }

  std::vector<std::string> set_clauses;
  set_clauses.reserve(value_names.size());
  for (const auto& n : value_names) {
    validate_sql_identifier(n, "column", /*allow_qualified=*/false);
    set_clauses.push_back(n + " = ?");
  }

  std::string where_clause;
  if (!key_names.empty()) {
    std::vector<std::string> where_parts;
    where_parts.reserve(key_names.size());
    for (const auto& n : key_names) {
      validate_sql_identifier(n, "column", /*allow_qualified=*/true);
      where_parts.push_back(n + " = ?");
    }
    where_clause = "WHERE " + join_strings(where_parts, " AND ");
  }

  std::vector<SqlParams> args;
  args.reserve(key_values.size());
  for (std::size_t i = 0; i < key_values.size(); ++i) {
    if (key_values[i].size() != key_names.size() ||
        value_values[i].size() != value_names.size()) {
      throw std::invalid_argument(
          "Row length does not match column names in simple_update_many_txn");
    }
    SqlParams combined;
    combined.reserve(value_values[i].size() + key_values[i].size());
    combined.insert(combined.end(), value_values[i].begin(), value_values[i].end());
    combined.insert(combined.end(), key_values[i].begin(), key_values[i].end());
    args.push_back(std::move(combined));
  }

  const std::string sql = "UPDATE " + std::string(table) + " SET " +
                          join_strings(set_clauses, ", ") +
                          (where_clause.empty() ? "" : (" " + where_clause));
  execute_batch(sql, args);
}

void LoggingTransaction::simple_update_one_txn(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& updatevalues) {
  const int64_t count = simple_update_txn(table, keyvalues, updatevalues);
  if (count == 0) {
    throw pcp::api::StoreError(404, "No row found (" + std::string(table) + ")");
  }
  if (count > 1) {
    throw pcp::api::StoreError(
        500, "More than one row matched (" + std::string(table) + ")");
  }
}

bool LoggingTransaction::simple_upsert_txn(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& values,
    const SqlKeyValues& insertion_values,
    std::string_view where_clause) {
  if (!table_is_unsafe_to_upsert(table)) {
    return simple_upsert_txn_native_upsert(
        table, keyvalues, values, insertion_values, where_clause);
  }
  return simple_upsert_txn_emulated(
      table, keyvalues, values, insertion_values, where_clause, /*lock=*/true);
}

bool LoggingTransaction::simple_upsert_txn_native_upsert(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& values,
    const SqlKeyValues& insertion_values,
    std::string_view where_clause) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (keyvalues.empty()) {
    throw ProgrammingError(
        "simple_upsert_txn_native_upsert requires non-empty keyvalues");
  }

  // Объединяем keyvalues + insertion_values + values с сохранением порядка и
  // приоритета перезаписи из database.py:1511-1519.
  SqlKeyValues allvalues = keyvalues;
  for (const auto& [k, v] : insertion_values) {
    allvalues[k] = v;
  }

  std::string latter;
  if (values.empty()) {
    latter = "NOTHING";
  } else {
    std::vector<std::string> set_parts;
    set_parts.reserve(values.size());
    for (const auto& [k, v] : values) {
      validate_sql_identifier(k, "column", /*allow_qualified=*/false);
      allvalues[k] = v;
      set_parts.push_back(k + "=EXCLUDED." + k);
    }
    latter = "UPDATE SET " + join_strings(set_parts, ", ");
  }

  std::vector<std::string> all_cols;
  std::vector<std::string> placeholders;
  SqlParams params;
  all_cols.reserve(allvalues.size());
  placeholders.reserve(allvalues.size());
  params.reserve(allvalues.size());
  for (const auto& [k, v] : allvalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
    all_cols.push_back(k);
    placeholders.emplace_back("?");
    params.push_back(v);
  }

  std::vector<std::string> conflict_cols;
  conflict_cols.reserve(keyvalues.size());
  for (const auto& [k, _] : keyvalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
    conflict_cols.push_back(k);
  }

  std::string sql = "INSERT INTO " + std::string(table) + " (" +
                    join_strings(all_cols, ", ") + ") VALUES (" +
                    join_strings(placeholders, ", ") + ") ON CONFLICT (" +
                    join_strings(conflict_cols, ", ") + ") ";
  if (!where_clause.empty()) {
    validate_sql_projection_item(where_clause, "where_clause");
    sql += "WHERE " + std::string(where_clause) + " ";
  }
  sql += "DO " + latter;

  execute(sql, params);
  return rowcount() > 0;
}

bool LoggingTransaction::simple_upsert_txn_emulated(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& values,
    const SqlKeyValues& insertion_values,
    std::string_view where_clause,
    bool lock) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (keyvalues.empty()) {
    throw ProgrammingError(
        "simple_upsert_txn_emulated requires non-empty keyvalues");
  }

  if (lock) {
    database_engine_.lock_table(*this, table);
  }

  // Для NULL-ключей генерируем `col IS NULL` (без параметра), чтобы запрос был
  // синтаксически корректен в расширенном протоколе PostgreSQL libpq и в SQLite.
  std::vector<std::string> where_parts;
  SqlParams key_args;
  where_parts.reserve(keyvalues.size() + (where_clause.empty() ? 0U : 1U));
  key_args.reserve(keyvalues.size());
  for (const auto& [k, v] : keyvalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
    if (sql_is_null(v)) {
      where_parts.push_back(k + " IS NULL");
    } else {
      where_parts.push_back(k + " = ?");
      key_args.push_back(v);
    }
  }
  if (!where_clause.empty()) {
    validate_sql_projection_item(where_clause, "where_clause");
    where_parts.emplace_back(where_clause);
  }
  const std::string where_sql = join_strings(where_parts, " AND ");

  if (values.empty()) {
    const std::string sql =
        "SELECT 1 FROM " + std::string(table) + " WHERE " + where_sql;
    execute(sql, key_args);
    if (!fetchall().empty()) {
      return false;
    }
  } else {
    std::vector<std::string> set_parts;
    SqlParams update_args;
    set_parts.reserve(values.size());
    update_args.reserve(values.size() + key_args.size());
    for (const auto& [k, v] : values) {
      validate_sql_identifier(k, "column", /*allow_qualified=*/false);
      set_parts.push_back(k + " = ?");
      update_args.push_back(v);
    }
    update_args.insert(update_args.end(), key_args.begin(), key_args.end());

    const std::string sql = "UPDATE " + std::string(table) + " SET " +
                            join_strings(set_parts, ", ") + " WHERE " +
                            where_sql;
    execute(sql, update_args);
    if (rowcount() > 0) {
      return true;
    }
  }

  // Строка не найдена — вставляем новую запись (порядок объединения как в database.py:1474-1477).
  SqlKeyValues allvalues = keyvalues;
  for (const auto& [k, v] : values) {
    allvalues[k] = v;
  }
  for (const auto& [k, v] : insertion_values) {
    allvalues[k] = v;
  }

  std::vector<std::string> all_cols;
  std::vector<std::string> placeholders;
  SqlParams insert_args;
  all_cols.reserve(allvalues.size());
  placeholders.reserve(allvalues.size());
  insert_args.reserve(allvalues.size());
  for (const auto& [k, v] : allvalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
    all_cols.push_back(k);
    placeholders.emplace_back("?");
    insert_args.push_back(v);
  }

  const std::string sql = "INSERT INTO " + std::string(table) + " (" +
                          join_strings(all_cols, ", ") + ") VALUES (" +
                          join_strings(placeholders, ", ") + ")";
  execute(sql, insert_args);
  return true;
}

void LoggingTransaction::simple_upsert_many_txn(
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values) {
  if (key_values.empty()) {
    return;
  }

  std::vector<SqlParams> empty_val_rows;
  const std::vector<SqlParams>* effective_values = &value_values;
  if (value_names.empty()) {
    empty_val_rows.resize(key_values.size());
    effective_values = &empty_val_rows;
  } else if (value_values.size() != key_values.size()) {
    throw std::invalid_argument(
        std::to_string(key_values.size()) + " key rows and " +
        std::to_string(value_values.size()) +
        " value rows: should be the same number.");
  }

  if (!table_is_unsafe_to_upsert(table)) {
    simple_upsert_many_txn_native_upsert(
        table, key_names, key_values, value_names, *effective_values);
  } else {
    simple_upsert_many_txn_emulated(
        table, key_names, key_values, value_names, *effective_values);
  }
}

void LoggingTransaction::simple_upsert_many_txn_native_upsert(
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (key_values.empty()) {
    return;
  }
  if (key_names.empty()) {
    throw ProgrammingError(
        "simple_upsert_many_txn_native_upsert requires non-empty key_names");
  }

  std::vector<std::string> allnames;
  allnames.reserve(key_names.size() + value_names.size());
  for (const auto& k : key_names) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
    allnames.push_back(k);
  }
  for (const auto& v : value_names) {
    validate_sql_identifier(v, "column", /*allow_qualified=*/false);
    allnames.push_back(v);
  }

  std::string latter;
  if (value_names.empty()) {
    latter = "NOTHING";
  } else {
    std::vector<std::string> set_parts;
    set_parts.reserve(value_names.size());
    for (const auto& v : value_names) {
      set_parts.push_back(v + "=EXCLUDED." + v);
    }
    latter = "UPDATE SET " + join_strings(set_parts, ", ");
  }

  std::vector<SqlParams> args;
  args.reserve(key_values.size());
  for (std::size_t i = 0; i < key_values.size(); ++i) {
    if (key_values[i].size() != key_names.size()) {
      throw std::invalid_argument(
          "Row key length does not match key_names in simple_upsert_many_txn_native_upsert");
    }
    if (!value_names.empty() &&
        (i >= value_values.size() || value_values[i].size() != value_names.size())) {
      throw std::invalid_argument(
          "Row value length does not match value_names in simple_upsert_many_txn_native_upsert");
    }
    SqlParams row;
    const std::size_t val_len = !value_names.empty() ? value_values[i].size() : 0U;
    row.reserve(key_values[i].size() + val_len);
    row.insert(row.end(), key_values[i].begin(), key_values[i].end());
    if (!value_names.empty()) {
      row.insert(row.end(), value_values[i].begin(), value_values[i].end());
    }
    args.push_back(std::move(row));
  }

  if (database_engine_.is_postgres()) {
    const std::string sql = "INSERT INTO " + std::string(table) + " (" +
                            join_strings(allnames, ", ") +
                            ") VALUES ? ON CONFLICT (" +
                            join_strings(key_names, ", ") + ") DO " + latter;
    execute_values(sql, args, std::nullopt, /*fetch=*/false);
  } else {
    std::vector<std::string> placeholders(allnames.size(), "?");
    const std::string sql = "INSERT INTO " + std::string(table) + " (" +
                            join_strings(allnames, ", ") + ") VALUES (" +
                            join_strings(placeholders, ", ") +
                            ") ON CONFLICT (" + join_strings(key_names, ", ") +
                            ") DO " + latter;
    execute_batch(sql, args);
  }
}

void LoggingTransaction::simple_upsert_many_txn_emulated(
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (key_values.empty()) {
    return;
  }

  // Блокируем таблицу один раз на всю пачку (как в database.py:1674-1677).
  database_engine_.lock_table(*this, table);

  for (std::size_t i = 0; i < key_values.size(); ++i) {
    if (key_values[i].size() != key_names.size()) {
      throw std::invalid_argument(
          "Row key length does not match key_names in simple_upsert_many_txn_emulated");
    }
    SqlKeyValues keys;
    for (std::size_t k = 0; k < key_names.size(); ++k) {
      keys.emplace(key_names[k], key_values[i][k]);
    }
    SqlKeyValues vals;
    if (!value_names.empty()) {
      if (i >= value_values.size() || value_values[i].size() != value_names.size()) {
        throw std::invalid_argument(
            "Row value length does not match value_names in simple_upsert_many_txn_emulated");
      }
      for (std::size_t v = 0; v < value_names.size(); ++v) {
        vals.emplace(value_names[v], value_values[i][v]);
      }
    }
    (void)simple_upsert_txn_emulated(
        table, keys, vals, {}, "", /*lock=*/false);
  }
}

int64_t LoggingTransaction::simple_delete_txn(std::string_view table,
                                              const SqlKeyValues& keyvalues) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);

  std::string sql = "DELETE FROM " + std::string(table);
  SqlParams params;
  if (!keyvalues.empty()) {
    std::vector<std::string> clauses;
    clauses.reserve(keyvalues.size());
    params.reserve(keyvalues.size());
    for (const auto& [k, v] : keyvalues) {
      validate_sql_identifier(k, "column", /*allow_qualified=*/true);
      clauses.push_back(k + " = ?");
      params.push_back(v);
    }
    sql += " WHERE " + join_strings(clauses, " AND ");
  }

  execute(sql, params);
  return rowcount();
}

void LoggingTransaction::simple_delete_one_txn(std::string_view table,
                                               const SqlKeyValues& keyvalues) {
  const int64_t count = simple_delete_txn(table, keyvalues);
  if (count == 0) {
    throw pcp::api::StoreError(404, "No row found (" + std::string(table) + ")");
  }
  if (count > 1) {
    throw pcp::api::StoreError(
        500, "More than one row matched (" + std::string(table) + ")");
  }
}

int64_t LoggingTransaction::simple_delete_many_txn(
    std::string_view table,
    std::string_view column,
    const SqlParams& values,
    const SqlKeyValues& keyvalues) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_sql_identifier(column, "column", /*allow_qualified=*/true);

  if (values.empty()) {
    return 0;
  }

  auto [in_clause, params] =
      make_in_list_sql_clause(column, values, /*negative=*/false);
  std::vector<std::string> clauses;
  clauses.reserve(1 + keyvalues.size());
  clauses.push_back(std::move(in_clause));

  for (const auto& [k, v] : keyvalues) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/true);
    clauses.push_back(k + " = ?");
    params.push_back(v);
  }

  const std::string sql = "DELETE FROM " + std::string(table) + " WHERE " +
                          join_strings(clauses, " AND ");
  execute(sql, params);
  return rowcount();
}

void LoggingTransaction::simple_delete_many_batch_txn(
    std::string_view table,
    const std::vector<std::string>& keys,
    const std::vector<SqlParams>& values) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (values.empty()) {
    return;
  }
  if (keys.empty()) {
    throw ProgrammingError(
        "simple_delete_many_batch_txn requires non-empty keys");
  }
  for (const auto& k : keys) {
    validate_sql_identifier(k, "column", /*allow_qualified=*/false);
  }
  for (const auto& row : values) {
    if (row.size() != keys.size()) {
      throw std::invalid_argument(
          "Row length does not match keys in simple_delete_many_batch_txn");
    }
  }

  if (database_engine_.is_postgres()) {
    const std::string sql = "DELETE FROM " + std::string(table) + " WHERE (" +
                            join_strings(keys, ", ") + ") IN (VALUES ?)";
    execute_values(sql, values, std::nullopt, /*fetch=*/false);
  } else {
    std::vector<std::string> placeholders(keys.size(), "?");
    const std::string sql = "DELETE FROM " + std::string(table) + " WHERE (" +
                            join_strings(keys, ", ") + ") = (" +
                            join_strings(placeholders, ", ") + ")";
    execute_batch(sql, values);
  }
}

// ============================================================================
// LoggingDatabaseConnection и make_conn
// ============================================================================

LoggingDatabaseConnection::LoggingDatabaseConnection(
    std::unique_ptr<Connection> owned_conn,
    const DatabaseEngine& engine,
    std::string default_txn_name,
    std::string server_name,
    LoggingTransaction::UnsafeUpsertPredicate is_unsafe_to_upsert)
    : owned_conn_(std::move(owned_conn)),
      conn_(owned_conn_.get()),
      engine_(engine),
      default_txn_name_(std::move(default_txn_name)),
      server_name_(std::move(server_name)),
      is_unsafe_to_upsert_(std::move(is_unsafe_to_upsert)) {
  if (conn_ == nullptr) {
    throw InterfaceError("LoggingDatabaseConnection requires a non-null Connection");
  }
}

LoggingDatabaseConnection::LoggingDatabaseConnection(
    Connection& borrowed_conn,
    const DatabaseEngine& engine,
    std::string default_txn_name,
    std::string server_name,
    ReconnectCallback reconnect_cb,
    LoggingTransaction::UnsafeUpsertPredicate is_unsafe_to_upsert)
    : conn_(&borrowed_conn),
      engine_(engine),
      default_txn_name_(std::move(default_txn_name)),
      server_name_(std::move(server_name)),
      reconnect_cb_(std::move(reconnect_cb)),
      is_unsafe_to_upsert_(std::move(is_unsafe_to_upsert)) {}

std::unique_ptr<Cursor> LoggingDatabaseConnection::cursor() {
  return logging_cursor();
}

std::unique_ptr<LoggingTransaction> LoggingDatabaseConnection::logging_cursor(
    std::string txn_name,
    TxnCallbackList* after_callbacks,
    TxnCallbackList* async_after_callbacks,
    TxnCallbackList* exception_callbacks) {
  if (conn_ == nullptr) {
    throw InterfaceError("Cannot create cursor on closed LoggingDatabaseConnection");
  }
  if (txn_name.empty()) {
    txn_name = default_txn_name_;
  }
  return std::make_unique<LoggingTransaction>(
      conn_->cursor(),
      std::move(txn_name),
      server_name_,
      engine_,
      after_callbacks,
      async_after_callbacks,
      exception_callbacks,
      is_unsafe_to_upsert_);
}

void LoggingDatabaseConnection::close() {
  if (conn_ != nullptr) {
    conn_->close();
  }
}

void LoggingDatabaseConnection::commit() {
  if (conn_ == nullptr) {
    throw InterfaceError("Cannot commit on closed LoggingDatabaseConnection");
  }
  conn_->commit();
}

void LoggingDatabaseConnection::rollback() {
  if (conn_ == nullptr) {
    throw InterfaceError("Cannot rollback on closed LoggingDatabaseConnection");
  }
  conn_->rollback();
}

bool LoggingDatabaseConnection::in_transaction() const noexcept {
  return conn_ != nullptr && conn_->in_transaction();
}

bool LoggingDatabaseConnection::is_closed() const noexcept {
  return conn_ == nullptr || conn_->is_closed();
}

void LoggingDatabaseConnection::set_autocommit(bool autocommit) {
  if (conn_ == nullptr) {
    throw InterfaceError("Cannot set_autocommit on closed LoggingDatabaseConnection");
  }
  conn_->set_autocommit(autocommit);
}

bool LoggingDatabaseConnection::autocommit() const noexcept {
  return conn_ != nullptr && conn_->autocommit();
}

void LoggingDatabaseConnection::set_isolation_level(
    std::optional<IsolationLevel> level) {
  if (conn_ == nullptr) {
    throw InterfaceError(
        "Cannot set_isolation_level on closed LoggingDatabaseConnection");
  }
  conn_->set_isolation_level(level);
}

int LoggingDatabaseConnection::server_version_num() const noexcept {
  return conn_ != nullptr ? conn_->server_version_num() : 0;
}

void LoggingDatabaseConnection::reconnect() {
  if (reconnect_cb_) {
    conn_ = nullptr;
    Connection* new_conn = reconnect_cb_();
    if (new_conn == nullptr) {
      throw InterfaceError("Reconnect callback returned null Connection");
    }
    conn_ = new_conn;
    return;
  }
  if (owned_conn_) {
    conn_ = nullptr;
    try {
      owned_conn_->close();
    } catch (...) {
    }
    owned_conn_.reset();
    pcp::logging::LoggingContextGuard ctx("db.on_new_connection", server_name_);
    owned_conn_ = engine_.open_connection(/*init_connection=*/true);
    conn_ = owned_conn_.get();
    return;
  }
  throw NotSupportedError(
      "Cannot reconnect a borrowed LoggingDatabaseConnection without a reconnect callback");
}

std::unique_ptr<LoggingDatabaseConnection> make_conn(
    const config::DatabaseConnectionConfig& /*db_config*/,
    const DatabaseEngine& engine,
    std::string default_txn_name,
    std::string server_name) {
  pcp::logging::LoggingContextGuard ctx("db.on_new_connection", server_name);
  auto native_conn = engine.open_connection(/*init_connection=*/true);
  return std::make_unique<LoggingDatabaseConnection>(
      std::move(native_conn),
      engine,
      std::move(default_txn_name),
      std::move(server_name));
}

// ============================================================================
// PerformanceCounters
// ============================================================================

void PerformanceCounters::update(const std::string& key, double duration_secs) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto& [count, cum_time] = current_counters_[key];
  count += 1;
  cum_time += duration_secs;
}

std::string PerformanceCounters::interval(double interval_duration_secs,
                                          std::size_t limit) {
  std::lock_guard<std::mutex> lock(mutex_);

  struct Entry {
    double ratio = 0.0;
    int64_t count = 0;
    std::string name;
  };

  const double safe_interval =
      (interval_duration_secs > 0.0) ? interval_duration_secs : 1e-9;

  std::vector<Entry> counters;
  counters.reserve(current_counters_.size());
  for (const auto& [name, stats] : current_counters_) {
    const auto [count, cum_time] = stats;
    int64_t prev_count = 0;
    double prev_time = 0.0;
    if (const auto it = previous_counters_.find(name);
        it != previous_counters_.end()) {
      prev_count = it->second.first;
      prev_time = it->second.second;
    }
    counters.push_back(Entry{
        (cum_time - prev_time) / safe_interval,
        count - prev_count,
        name,
    });
  }

  previous_counters_ = current_counters_;

  std::sort(counters.begin(), counters.end(),
            [](const Entry& a, const Entry& b) {
              return std::tie(a.ratio, a.count, a.name) >
                     std::tie(b.ratio, b.count, b.name);
            });

  std::ostringstream oss;
  oss << std::fixed << std::setprecision(3);
  const std::size_t n = std::min(limit, counters.size());
  for (std::size_t i = 0; i < n; ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << counters[i].name << '(' << counters[i].count << "): "
        << (100.0 * counters[i].ratio) << '%';
  }
  return oss.str();
}

// ============================================================================
// DatabasePool
// ============================================================================

DatabasePool::DatabasePool(std::string server_name,
                           pcp::util::Clock& clock,
                           config::DatabaseConnectionConfig database_config,
                           std::shared_ptr<DatabaseEngine> engine,
                           bool auto_check_safe_to_upsert)
    : server_name_(std::move(server_name)),
      clock_(&clock),
      database_config_(std::move(database_config)),
      engine_(std::move(engine)),
      metrics_state_(std::make_shared<PoolMetricsState>()),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (!engine_) {
    throw std::invalid_argument("DatabasePool requires a non-null DatabaseEngine");
  }
  init_pool(auto_check_safe_to_upsert);
}

DatabasePool::DatabasePool(std::string server_name,
                           pcp::util::Clock& clock,
                           config::DatabaseConnectionConfig database_config,
                           std::unique_ptr<DatabaseEngine> engine,
                           bool auto_check_safe_to_upsert)
    : DatabasePool(std::move(server_name),
                   clock,
                   std::move(database_config),
                   std::shared_ptr<DatabaseEngine>(std::move(engine)),
                   auto_check_safe_to_upsert) {}

DatabasePool::DatabasePool(const config::HomeServerConfig& hs_config,
                           pcp::util::Clock& clock,
                           config::DatabaseConnectionConfig database_config,
                           std::shared_ptr<DatabaseEngine> engine,
                           bool auto_check_safe_to_upsert)
    : DatabasePool(hs_config.server.server_name,
                   clock,
                   std::move(database_config),
                   std::move(engine),
                   auto_check_safe_to_upsert) {}

DatabasePool::DatabasePool(const config::HomeServerConfig& hs_config,
                           pcp::util::Clock& clock,
                           config::DatabaseConnectionConfig database_config,
                           std::unique_ptr<DatabaseEngine> engine,
                           bool auto_check_safe_to_upsert)
    : DatabasePool(hs_config.server.server_name,
                   clock,
                   std::move(database_config),
                   std::shared_ptr<DatabaseEngine>(std::move(engine)),
                   auto_check_safe_to_upsert) {}

DatabasePool::~DatabasePool() {
  close();
}

void DatabasePool::init_pool(bool auto_check_safe_to_upsert) {
  if (database_config_.config.is_object() &&
      database_config_.config.contains("txn_limit") &&
      database_config_.config["txn_limit"].is_number_integer()) {
    txn_limit_ = database_config_.config["txn_limit"].get<int64_t>();
  }

  if (engine_->single_threaded()) {
    // SQLite работает с одним соединением в пуле (особенно критично для :memory:).
    min_connections_ = 1;
    max_connections_ = 1;
  } else {
    const int cfg_min = database_config_.cp_min > 0
                            ? database_config_.cp_min
                            : config::DEFAULT_PG_CP_MIN;
    const int cfg_max = database_config_.cp_max > 0
                            ? database_config_.cp_max
                            : config::DEFAULT_PG_CP_MAX;
    max_connections_ = static_cast<std::size_t>(std::max(1, cfg_max));
    min_connections_ =
        static_cast<std::size_t>(std::clamp(cfg_min, 1, std::max(1, cfg_max)));
  }

  // Наполняем множество таблиц, небезопасных для нативного UPSERT до завершения
  // фоновых обновлений (database.py:638-645).
  {
    std::unique_lock<std::shared_mutex> lock(unsafe_tables_mutex_);
    for (const auto& [table, _] : unique_index_background_updates()) {
      unsafe_to_upsert_tables_.insert(table);
    }
    if (engine_->is_sqlite()) {
      unsafe_to_upsert_tables_.insert("user_directory_search");
    }
  }

  // Регистрируем метрики пула через безопасный shared_ptr, чтобы избежать висячего this.
  pcp::metrics::ThreadPoolMetricsProvider provider;
  provider.min_threads = min_connections_;
  provider.max_threads = max_connections_;
  auto metrics_ref = metrics_state_;
  provider.total_threads = [metrics_ref]() -> std::size_t {
    return metrics_ref->total.load(std::memory_order_relaxed);
  };
  provider.working_threads = [metrics_ref]() -> std::size_t {
    return metrics_ref->working.load(std::memory_order_relaxed);
  };
  pcp::metrics::register_threadpool(
      "database-" + database_config_.name, server_name_, provider);

  if (auto_check_safe_to_upsert) {
    schedule_upsert_safety_check(0.0);
  }
}

bool DatabasePool::is_sqlite_in_memory() const noexcept {
  if (!engine_->is_sqlite()) {
    return false;
  }
  const auto* sqlite_engine =
      dynamic_cast<const engines::Sqlite3Engine*>(engine_.get());
  return sqlite_engine != nullptr && sqlite_engine->is_in_memory();
}

std::unique_ptr<Connection> DatabasePool::open_new_native_connection() const {
  pcp::logging::LoggingContextGuard ctx("db.on_new_connection", server_name_);
  return engine_->open_connection(/*init_connection=*/true);
}

void DatabasePool::adopt_connection(std::unique_ptr<Connection> conn) {
  if (!conn) {
    throw std::invalid_argument("adopt_connection requires a non-null Connection");
  }
  std::lock_guard<std::mutex> lock(pool_mutex_);
  if (!running_.load(std::memory_order_acquire)) {
    throw InterfaceError("Cannot adopt connection into a closed DatabasePool");
  }
  if (total_connections_ >= max_connections_) {
    // Заменяем простаивающее соединение при достижении предела (типично для SQLite max=1).
    if (!idle_slots_.empty()) {
      if (idle_slots_.front().conn) {
        try {
          idle_slots_.front().conn->close();
        } catch (...) {
        }
      }
      idle_slots_.pop_front();
      --total_connections_;
    } else {
      throw InterfaceError(
          "DatabasePool has no capacity to adopt an additional connection");
    }
  }
  idle_slots_.push_back(PooledSlot{std::move(conn), 0});
  ++total_connections_;
  metrics_state_->total.store(total_connections_, std::memory_order_relaxed);
  pool_cv_.notify_one();
}

DatabasePool::PooledSlot DatabasePool::acquire_slot() {
  std::unique_lock<std::mutex> lock(pool_mutex_);
  pool_cv_.wait(lock, [this]() {
    return !running_.load(std::memory_order_acquire) || !idle_slots_.empty() ||
           total_connections_ < max_connections_;
  });

  if (!running_.load(std::memory_order_acquire)) {
    throw InterfaceError("DatabasePool is closed");
  }

  if (!idle_slots_.empty()) {
    PooledSlot slot = std::move(idle_slots_.front());
    idle_slots_.pop_front();
    ++active_connections_;
    metrics_state_->working.store(active_connections_, std::memory_order_relaxed);
    return slot;
  }

  // Резервируем слот и открываем новое соединение вне блокировки пула.
  ++total_connections_;
  ++active_connections_;
  metrics_state_->total.store(total_connections_, std::memory_order_relaxed);
  metrics_state_->working.store(active_connections_, std::memory_order_relaxed);
  lock.unlock();

  try {
    PooledSlot slot;
    slot.conn = open_new_native_connection();
    slot.txn_count = 0;
    return slot;
  } catch (...) {
    lock.lock();
    --total_connections_;
    --active_connections_;
    metrics_state_->total.store(total_connections_, std::memory_order_relaxed);
    metrics_state_->working.store(active_connections_, std::memory_order_relaxed);
    pool_cv_.notify_one();
    throw;
  }
}

void DatabasePool::release_slot(PooledSlot&& slot) noexcept {
  bool reusable = running_.load(std::memory_order_acquire) &&
                  slot.conn != nullptr &&
                  !engine_->is_connection_closed(*slot.conn);

  if (reusable && engine_->in_transaction(*slot.conn)) {
    try {
      slot.conn->rollback();
    } catch (...) {
      reusable = false;
    }
  }

  if (!reusable && slot.conn != nullptr) {
    try {
      slot.conn->close();
    } catch (...) {
    }
    slot.conn.reset();
  }

  {
    std::lock_guard<std::mutex> lock(pool_mutex_);
    if (active_connections_ > 0) {
      --active_connections_;
    }
    if (reusable && running_.load(std::memory_order_acquire)) {
      idle_slots_.push_back(std::move(slot));
    } else {
      if (slot.conn != nullptr) {
        try {
          slot.conn->close();
        } catch (...) {
        }
        slot.conn.reset();
      }
      if (total_connections_ > 0) {
        --total_connections_;
      }
    }
    metrics_state_->total.store(total_connections_, std::memory_order_relaxed);
    metrics_state_->working.store(active_connections_, std::memory_order_relaxed);
    if (!running_.load(std::memory_order_acquire) && active_connections_ == 0) {
      pool_cv_.notify_all();
    } else {
      pool_cv_.notify_one();
    }
  }
}

void DatabasePool::reconnect_slot(PooledSlot& slot) {
  if (slot.conn != nullptr) {
    try {
      slot.conn->close();
    } catch (...) {
    }
    slot.conn.reset();
  }
  slot.conn = open_new_native_connection();
  slot.txn_count = 0;
}

void DatabasePool::record_transaction_metrics(const std::string& desc,
                                              double duration_sec) {
  pcp::metrics::atomic_add_double(current_txn_total_time_, duration_sec);
  txn_perf_counters_.update(desc, duration_sec);
  const pcp::metrics::LabelValues lvals{desc, server_name_};
  sql_txn_count().labels(lvals).inc(1.0);
  sql_txn_duration().labels(lvals).inc(duration_sec);
}

void DatabasePool::start_profiling() {
  {
    std::lock_guard<std::mutex> lock(profiling_mutex_);
    previous_loop_ts_ = monotonic_seconds();
  }

  auto alive = alive_flag_;
  auto loop = clock_->looping_call(
      [this, alive]() {
        if (!alive->load(std::memory_order_acquire) || !is_running()) {
          return;
        }
        const double curr =
            current_txn_total_time_.load(std::memory_order_relaxed);
        double prev = 0.0;
        double duration = 0.0;
        {
          std::lock_guard<std::mutex> lock(profiling_mutex_);
          prev = previous_txn_total_time_;
          previous_txn_total_time_ = curr;
          const double now = monotonic_seconds();
          duration = now - previous_loop_ts_;
          previous_loop_ts_ = now;
        }
        if (duration <= 0.0) {
          return;
        }
        const double ratio = (curr - prev) / duration;
        const std::string top_three =
            txn_perf_counters_.interval(duration, /*limit=*/3);
        pcp::logging::get_logger("synapse.storage.TIME")
            ->debugf("Total database time: %.3f%% {%s}",
                     ratio * 100.0,
                     top_three.c_str());
      },
      10.0);

  std::lock_guard<std::mutex> lock(timers_mutex_);
  if (profiling_loop_) {
    profiling_loop_->stop();
  }
  profiling_loop_ = std::move(loop);
}

void DatabasePool::check_safe_to_upsert() {
  if (!is_running()) {
    return;
  }

  std::vector<SqlRow> updates;
  try {
    updates = simple_select_list(
        "background_updates", {}, {"update_name"}, "check_background_updates");
  } catch (const DbError& e) {
    pcp::logging::get_logger("synapse.storage.database")
        ->debugf("Skipping upsert safety check (background_updates unavailable): %s",
                 e.what());
    return;
  }

  std::unordered_set<std::string> pending_names;
  pending_names.reserve(updates.size());
  for (const auto& row : updates) {
    if (!row.empty()) {
      pending_names.insert(sql_as_str(row[0]));
    }
  }

  auto log = pcp::logging::get_logger("synapse.storage.database");
  {
    std::unique_lock<std::shared_mutex> lock(unsafe_tables_mutex_);
    for (const auto& [table, update_name] : unique_index_background_updates()) {
      if (!pending_names.contains(update_name)) {
        if (unsafe_to_upsert_tables_.erase(table) > 0) {
          log->debugf("Now safe to upsert in %s", table.c_str());
        }
      }
    }
  }

  // Если фоновые обновления ещё не завершены, перепланируем проверку через 15 сек.
  if (!pending_names.empty() && is_running()) {
    schedule_upsert_safety_check(15.0);
  }
}

void DatabasePool::schedule_upsert_safety_check(double delay_sec) {
  if (clock_ == nullptr || clock_->is_shutdown() || !is_running()) {
    return;
  }
  auto alive = alive_flag_;
  auto call = clock_->call_later(delay_sec, [this, alive]() {
    if (!alive->load(std::memory_order_acquire) || !is_running()) {
      return;
    }
    try {
      pcp::logging::LoggingContextGuard ctx("upsert_safety_check", server_name_);
      check_safe_to_upsert();
    } catch (const std::exception& e) {
      pcp::logging::get_logger("synapse.storage.database")
          ->warningf("upsert_safety_check failed: %s", e.what());
    }
  });

  std::lock_guard<std::mutex> lock(timers_mutex_);
  upsert_check_call_ = std::move(call);
}

bool DatabasePool::is_table_unsafe_to_upsert(std::string_view table) const {
  if (!engine_->can_native_upsert()) {
    return true;
  }
  std::shared_lock<std::shared_mutex> lock(unsafe_tables_mutex_);
  return unsafe_to_upsert_tables_.contains(std::string(table));
}

void DatabasePool::mark_table_safe_to_upsert(std::string_view table) {
  std::unique_lock<std::shared_mutex> lock(unsafe_tables_mutex_);
  unsafe_to_upsert_tables_.erase(std::string(table));
}

void DatabasePool::mark_table_unsafe_to_upsert(std::string_view table) {
  std::unique_lock<std::shared_mutex> lock(unsafe_tables_mutex_);
  unsafe_to_upsert_tables_.insert(std::string(table));
}

void DatabasePool::stop_background_updates() {
  std::shared_ptr<pcp::util::DelayedCall> call_to_cancel;
  {
    std::lock_guard<std::mutex> lock(timers_mutex_);
    call_to_cancel = std::move(upsert_check_call_);
  }
  if (call_to_cancel && clock_ != nullptr) {
    clock_->cancel_call_later(call_to_cancel, /*ignore_errs=*/true);
  }
}

void DatabasePool::close() {
  alive_flag_->store(false, std::memory_order_release);
  const bool was_running = running_.exchange(false, std::memory_order_acq_rel);

  std::shared_ptr<pcp::util::LoopingCall> prof_loop;
  std::shared_ptr<pcp::util::DelayedCall> check_call;
  {
    std::lock_guard<std::mutex> lock(timers_mutex_);
    prof_loop = std::move(profiling_loop_);
    check_call = std::move(upsert_check_call_);
  }
  if (prof_loop) {
    prof_loop->stop();
  }
  if (check_call && clock_ != nullptr) {
    clock_->cancel_call_later(check_call, /*ignore_errs=*/true);
  }

  // Будим ожидающих в acquire_slot(), чтобы они получили InterfaceError,
  // и дожидаемся возврата активных соединений перед их закрытием.
  if (was_running) {
    pool_cv_.notify_all();
  }

  std::deque<PooledSlot> to_close;
  {
    std::unique_lock<std::mutex> lock(pool_mutex_);
    if (active_connections_ > 0) {
      pool_cv_.wait_for(lock, std::chrono::seconds(5),
                        [this]() { return active_connections_ == 0; });
    }
    to_close.swap(idle_slots_);
    if (total_connections_ >= to_close.size()) {
      total_connections_ -= to_close.size();
    } else {
      total_connections_ = 0;
    }
    metrics_state_->total.store(total_connections_, std::memory_order_relaxed);
  }

  for (auto& slot : to_close) {
    if (slot.conn) {
      try {
        slot.conn->close();
      } catch (...) {
      }
    }
  }
}

std::size_t DatabasePool::active_connections() const noexcept {
  std::lock_guard<std::mutex> lock(pool_mutex_);
  return active_connections_;
}

std::size_t DatabasePool::idle_connections() const noexcept {
  std::lock_guard<std::mutex> lock(pool_mutex_);
  return idle_slots_.size();
}

std::size_t DatabasePool::total_connections() const noexcept {
  std::lock_guard<std::mutex> lock(pool_mutex_);
  return total_connections_;
}

std::vector<SqlRow> DatabasePool::execute(const std::string& desc,
                                          std::string_view query,
                                          const SqlParams& params) {
  return run_interaction(desc, [&](LoggingTransaction& txn) {
    txn.execute(query, params);
    return txn.fetchall();
  });
}

// ============================================================================
// DatabasePool::simple_* (высокоуровневые транзакционные методы)
// ============================================================================

void DatabasePool::simple_insert(std::string_view table,
                                 const SqlKeyValues& values,
                                 const std::string& desc) {
  run_interaction(desc, [&](LoggingTransaction& txn) {
    txn.simple_insert_txn(table, values);
  });
}

SqlRow DatabasePool::simple_insert_returning(
    std::string_view table,
    const SqlKeyValues& values,
    const std::vector<std::string>& returning,
    const std::string& desc) {
  return run_interaction(desc, [&](LoggingTransaction& txn) {
    return txn.simple_insert_returning_txn(table, values, returning);
  });
}

void DatabasePool::simple_insert_many(std::string_view table,
                                      const std::vector<std::string>& keys,
                                      const std::vector<SqlParams>& values,
                                      const std::string& desc) {
  run_interaction(desc, [&](LoggingTransaction& txn) {
    txn.simple_insert_many_txn(table, keys, values);
  });
}

bool DatabasePool::simple_upsert(std::string_view table,
                                 const SqlKeyValues& keyvalues,
                                 const SqlKeyValues& values,
                                 const SqlKeyValues& insertion_values,
                                 std::string_view where_clause,
                                 const std::string& desc) {
  int attempts = 0;
  while (true) {
    try {
      const bool autocommit = !is_table_unsafe_to_upsert(table);
      return run_interaction(
          desc,
          [&](LoggingTransaction& txn) {
            return txn.simple_upsert_txn(
                table, keyvalues, values, insertion_values, where_clause);
          },
          /*db_autocommit=*/autocommit);
    } catch (const IntegrityError& e) {
      ++attempts;
      if (attempts >= MAX_TRANSACTION_ATTEMPTS) {
        throw;
      }
      pcp::logging::get_logger("synapse.storage.database")
          ->warningf("IntegrityError when upserting into %s; retrying: %s",
                     std::string(table).c_str(),
                     e.what());
    }
  }
}

void DatabasePool::simple_upsert_many(
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values,
    const std::string& desc) {
  const bool autocommit = !is_table_unsafe_to_upsert(table);
  run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        txn.simple_upsert_many_txn(
            table, key_names, key_values, value_names, value_values);
      },
      /*db_autocommit=*/autocommit);
}

std::optional<SqlRow> DatabasePool::simple_select_one(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const std::vector<std::string>& retcols,
    bool allow_none,
    const std::string& desc) {
  return run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        return txn.simple_select_one_txn(table, keyvalues, retcols, allow_none);
      },
      /*db_autocommit=*/true);
}

std::optional<SqlValue> DatabasePool::simple_select_one_onecol(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    std::string_view retcol,
    bool allow_none,
    const std::string& desc) {
  return run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        return txn.simple_select_one_onecol_txn(
            table, keyvalues, retcol, allow_none);
      },
      /*db_autocommit=*/true);
}

std::vector<SqlValue> DatabasePool::simple_select_onecol(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    std::string_view retcol,
    const std::string& desc) {
  return run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        return txn.simple_select_onecol_txn(table, keyvalues, retcol);
      },
      /*db_autocommit=*/true);
}

std::vector<SqlRow> DatabasePool::simple_select_list(
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const std::vector<std::string>& retcols,
    const std::string& desc) {
  return run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        return txn.simple_select_list_txn(table, keyvalues, retcols);
      },
      /*db_autocommit=*/true);
}

std::vector<SqlRow> DatabasePool::simple_select_list_paginate(
    std::string_view table,
    std::string_view orderby,
    int64_t start,
    int64_t limit,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& filters,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& exclude_keyvalues,
    std::string_view order_direction,
    const std::string& desc) {
  return run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        return txn.simple_select_list_paginate_txn(table,
                                                   orderby,
                                                   start,
                                                   limit,
                                                   retcols,
                                                   filters,
                                                   keyvalues,
                                                   exclude_keyvalues,
                                                   order_direction);
      },
      /*db_autocommit=*/true);
}

std::vector<SqlRow> DatabasePool::simple_select_many_batch(
    std::string_view table,
    std::string_view column,
    const SqlParams& values,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& keyvalues,
    const std::string& desc,
    std::size_t batch_size) {
  std::vector<SqlRow> results;
  if (values.empty()) {
    return results;
  }
  for (const auto& chunk : pcp::util::batch_iter(values, batch_size)) {
    auto rows = run_interaction(
        desc,
        [&](LoggingTransaction& txn) {
          return txn.simple_select_many_txn(
              table, column, chunk, keyvalues, retcols);
        },
        /*db_autocommit=*/true);
    results.insert(results.end(),
                   std::make_move_iterator(rows.begin()),
                   std::make_move_iterator(rows.end()));
  }
  return results;
}

std::vector<SqlRow> DatabasePool::simple_search_list(
    std::string_view table,
    const SqlKeyValues& filters,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& keyvalues,
    std::string_view orderby,
    std::string_view order_direction,
    std::optional<int64_t> limit,
    std::optional<int64_t> offset,
    const std::string& desc) {
  return run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        return txn.simple_search_list_txn(table,
                                          filters,
                                          retcols,
                                          keyvalues,
                                          orderby,
                                          order_direction,
                                          limit,
                                          offset);
      },
      /*db_autocommit=*/true);
}

std::vector<SqlRow> DatabasePool::simple_search_list(
    std::string_view table,
    std::string_view column,
    std::string_view pattern,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& keyvalues,
    std::optional<int64_t> limit,
    const std::string& desc) {
  return run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        return txn.simple_search_list_txn(
            table, column, pattern, retcols, keyvalues, limit);
      },
      /*db_autocommit=*/true);
}

int64_t DatabasePool::simple_update(std::string_view table,
                                    const SqlKeyValues& keyvalues,
                                    const SqlKeyValues& updatevalues,
                                    const std::string& desc) {
  return run_interaction(desc, [&](LoggingTransaction& txn) {
    return txn.simple_update_txn(table, keyvalues, updatevalues);
  });
}

void DatabasePool::simple_update_many(
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values,
    const std::string& desc) {
  run_interaction(desc, [&](LoggingTransaction& txn) {
    txn.simple_update_many_txn(
        table, key_names, key_values, value_names, value_values);
  });
}

void DatabasePool::simple_update_one(std::string_view table,
                                     const SqlKeyValues& keyvalues,
                                     const SqlKeyValues& updatevalues,
                                     const std::string& desc) {
  run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        txn.simple_update_one_txn(table, keyvalues, updatevalues);
      },
      /*db_autocommit=*/true);
}

void DatabasePool::simple_delete_one(std::string_view table,
                                     const SqlKeyValues& keyvalues,
                                     const std::string& desc) {
  run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        txn.simple_delete_one_txn(table, keyvalues);
      },
      /*db_autocommit=*/true);
}

int64_t DatabasePool::simple_delete(std::string_view table,
                                    const SqlKeyValues& keyvalues,
                                    const std::string& desc) {
  return run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        return txn.simple_delete_txn(table, keyvalues);
      },
      /*db_autocommit=*/true);
}

int64_t DatabasePool::simple_delete_many(std::string_view table,
                                         std::string_view column,
                                         const SqlParams& values,
                                         const SqlKeyValues& keyvalues,
                                         const std::string& desc) {
  return run_interaction(
      desc,
      [&](LoggingTransaction& txn) {
        return txn.simple_delete_many_txn(table, column, values, keyvalues);
      },
      /*db_autocommit=*/true);
}

void DatabasePool::simple_delete_many_batch(
    std::string_view table,
    const std::vector<std::string>& keys,
    const std::vector<SqlParams>& values,
    const std::string& desc) {
  run_interaction(desc, [&](LoggingTransaction& txn) {
    txn.simple_delete_many_batch_txn(table, keys, values);
  });
}

// ============================================================================
// DatabasePool::simple_*_txn (прокси к LoggingTransaction)
// ============================================================================

void DatabasePool::simple_insert_txn(LoggingTransaction& txn,
                                     std::string_view table,
                                     const SqlKeyValues& values) {
  txn.simple_insert_txn(table, values);
}

SqlRow DatabasePool::simple_insert_returning_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const SqlKeyValues& values,
    const std::vector<std::string>& returning) {
  return txn.simple_insert_returning_txn(table, values, returning);
}

void DatabasePool::simple_insert_many_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const std::vector<std::string>& keys,
    const std::vector<SqlParams>& values) {
  txn.simple_insert_many_txn(table, keys, values);
}

bool DatabasePool::simple_upsert_txn(LoggingTransaction& txn,
                                     std::string_view table,
                                     const SqlKeyValues& keyvalues,
                                     const SqlKeyValues& values,
                                     const SqlKeyValues& insertion_values,
                                     std::string_view where_clause) const {
  if (!is_table_unsafe_to_upsert(table)) {
    return txn.simple_upsert_txn_native_upsert(
        table, keyvalues, values, insertion_values, where_clause);
  }
  return txn.simple_upsert_txn_emulated(
      table, keyvalues, values, insertion_values, where_clause, /*lock=*/true);
}

bool DatabasePool::simple_upsert_txn_native_upsert(
    LoggingTransaction& txn,
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& values,
    const SqlKeyValues& insertion_values,
    std::string_view where_clause) {
  return txn.simple_upsert_txn_native_upsert(
      table, keyvalues, values, insertion_values, where_clause);
}

bool DatabasePool::simple_upsert_txn_emulated(
    LoggingTransaction& txn,
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& values,
    const SqlKeyValues& insertion_values,
    std::string_view where_clause,
    bool lock) {
  return txn.simple_upsert_txn_emulated(
      table, keyvalues, values, insertion_values, where_clause, lock);
}

void DatabasePool::simple_upsert_many_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values) const {
  if (key_values.empty()) {
    return;
  }
  std::vector<SqlParams> empty_val_rows;
  const std::vector<SqlParams>* effective_values = &value_values;
  if (value_names.empty()) {
    empty_val_rows.resize(key_values.size());
    effective_values = &empty_val_rows;
  } else if (value_values.size() != key_values.size()) {
    throw std::invalid_argument(
        std::to_string(key_values.size()) + " key rows and " +
        std::to_string(value_values.size()) +
        " value rows: should be the same number.");
  }

  if (!is_table_unsafe_to_upsert(table)) {
    txn.simple_upsert_many_txn_native_upsert(
        table, key_names, key_values, value_names, *effective_values);
  } else {
    txn.simple_upsert_many_txn_emulated(
        table, key_names, key_values, value_names, *effective_values);
  }
}

void DatabasePool::simple_upsert_many_txn_native_upsert(
    LoggingTransaction& txn,
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values) {
  txn.simple_upsert_many_txn_native_upsert(
      table, key_names, key_values, value_names, value_values);
}

void DatabasePool::simple_upsert_many_txn_emulated(
    LoggingTransaction& txn,
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values) {
  txn.simple_upsert_many_txn_emulated(
      table, key_names, key_values, value_names, value_values);
}

std::optional<SqlRow> DatabasePool::simple_select_one_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const std::vector<std::string>& retcols,
    bool allow_none) {
  return txn.simple_select_one_txn(table, keyvalues, retcols, allow_none);
}

std::optional<SqlValue> DatabasePool::simple_select_one_onecol_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const SqlKeyValues& keyvalues,
    std::string_view retcol,
    bool allow_none) {
  return txn.simple_select_one_onecol_txn(table, keyvalues, retcol, allow_none);
}

std::vector<SqlValue> DatabasePool::simple_select_onecol_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const SqlKeyValues& keyvalues,
    std::string_view retcol) {
  return txn.simple_select_onecol_txn(table, keyvalues, retcol);
}

std::vector<SqlRow> DatabasePool::simple_select_list_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const SqlKeyValues& keyvalues,
    const std::vector<std::string>& retcols) {
  return txn.simple_select_list_txn(table, keyvalues, retcols);
}

std::vector<SqlRow> DatabasePool::simple_select_list_paginate_txn(
    LoggingTransaction& txn,
    std::string_view table,
    std::string_view orderby,
    int64_t start,
    int64_t limit,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& filters,
    const SqlKeyValues& keyvalues,
    const SqlKeyValues& exclude_keyvalues,
    std::string_view order_direction) {
  return txn.simple_select_list_paginate_txn(table,
                                             orderby,
                                             start,
                                             limit,
                                             retcols,
                                             filters,
                                             keyvalues,
                                             exclude_keyvalues,
                                             order_direction);
}

std::vector<SqlRow> DatabasePool::simple_select_many_txn(
    LoggingTransaction& txn,
    std::string_view table,
    std::string_view column,
    const SqlParams& values,
    const SqlKeyValues& keyvalues,
    const std::vector<std::string>& retcols) {
  return txn.simple_select_many_txn(table, column, values, keyvalues, retcols);
}

std::vector<SqlRow> DatabasePool::simple_select_many_batch_txn(
    LoggingTransaction& txn,
    std::string_view table,
    std::string_view column,
    const SqlParams& values,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& keyvalues,
    std::size_t batch_size) {
  return txn.simple_select_many_batch_txn(
      table, column, values, retcols, keyvalues, batch_size);
}

std::vector<SqlRow> DatabasePool::simple_search_list_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const SqlKeyValues& filters,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& keyvalues,
    std::string_view orderby,
    std::string_view order_direction,
    std::optional<int64_t> limit,
    std::optional<int64_t> offset) {
  return txn.simple_search_list_txn(table,
                                    filters,
                                    retcols,
                                    keyvalues,
                                    orderby,
                                    order_direction,
                                    limit,
                                    offset);
}

std::vector<SqlRow> DatabasePool::simple_search_list_txn(
    LoggingTransaction& txn,
    std::string_view table,
    std::string_view column,
    std::string_view pattern,
    const std::vector<std::string>& retcols,
    const SqlKeyValues& keyvalues,
    std::optional<int64_t> limit) {
  return txn.simple_search_list_txn(
      table, column, pattern, retcols, keyvalues, limit);
}

int64_t DatabasePool::simple_update_txn(LoggingTransaction& txn,
                                        std::string_view table,
                                        const SqlKeyValues& keyvalues,
                                        const SqlKeyValues& updatevalues) {
  return txn.simple_update_txn(table, keyvalues, updatevalues);
}

void DatabasePool::simple_update_many_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const std::vector<std::string>& key_names,
    const std::vector<SqlParams>& key_values,
    const std::vector<std::string>& value_names,
    const std::vector<SqlParams>& value_values) {
  txn.simple_update_many_txn(
      table, key_names, key_values, value_names, value_values);
}

void DatabasePool::simple_update_one_txn(LoggingTransaction& txn,
                                         std::string_view table,
                                         const SqlKeyValues& keyvalues,
                                         const SqlKeyValues& updatevalues) {
  txn.simple_update_one_txn(table, keyvalues, updatevalues);
}

void DatabasePool::simple_delete_one_txn(LoggingTransaction& txn,
                                         std::string_view table,
                                         const SqlKeyValues& keyvalues) {
  txn.simple_delete_one_txn(table, keyvalues);
}

int64_t DatabasePool::simple_delete_txn(LoggingTransaction& txn,
                                        std::string_view table,
                                        const SqlKeyValues& keyvalues) {
  return txn.simple_delete_txn(table, keyvalues);
}

int64_t DatabasePool::simple_delete_many_txn(LoggingTransaction& txn,
                                             std::string_view table,
                                             std::string_view column,
                                             const SqlParams& values,
                                             const SqlKeyValues& keyvalues) {
  return txn.simple_delete_many_txn(table, column, values, keyvalues);
}

void DatabasePool::simple_delete_many_batch_txn(
    LoggingTransaction& txn,
    std::string_view table,
    const std::vector<std::string>& keys,
    const std::vector<SqlParams>& values) {
  txn.simple_delete_many_batch_txn(table, keys, values);
}

// ============================================================================
// DatabasePool::get_cache_dict / get_cache_dict_raw
// ============================================================================

std::pair<std::unordered_map<std::string, int64_t>, int64_t>
DatabasePool::get_cache_dict(LoggingDatabaseConnection& db_conn,
                             std::string_view table,
                             std::string_view entity_column,
                             std::string_view stream_column,
                             int64_t max_value,
                             int64_t limit) const {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_sql_identifier(entity_column, "entity_column",
                          /*allow_qualified=*/true);
  validate_sql_identifier(stream_column, "stream_column",
                          /*allow_qualified=*/true);

  const std::string sql = "SELECT " + std::string(entity_column) + ", " +
                          std::string(stream_column) + " FROM " +
                          std::string(table) + " ORDER BY " +
                          std::string(stream_column) + " DESC LIMIT ?";

  auto txn = db_conn.logging_cursor("get_cache_dict");
  txn->execute(sql, {SqlValue(limit)});
  auto rows = txn->fetchall();
  txn->close();

  std::unordered_map<std::string, int64_t> cache;
  cache.reserve(rows.size());
  int64_t min_val = max_value;
  bool has_any = false;

  for (const auto& row : rows) {
    if (row.size() < 2) {
      continue;
    }
    const std::string entity = sql_as_str(row[0]);
    const int64_t stream_id = sql_as_int(row[1]);
    // Строки идут по убыванию stream_id — сохраняем первую (наибольшую) для каждой сущности.
    cache.try_emplace(entity, stream_id);
  }

  if (!cache.empty()) {
    min_val = std::numeric_limits<int64_t>::max();
    for (const auto& [_, val] : cache) {
      if (val < min_val) {
        min_val = val;
      }
      has_any = true;
    }
    if (has_any) {
      min_val += 1;
    } else {
      min_val = max_value;
    }
  }

  pcp::logging::get_logger("synapse.storage.database")
      ->debugf(
          "Loaded %zu entries into cache dict for %s(%s, %s) "
          "with min_val=%lld (max_value=%lld, limit=%lld)",
          cache.size(),
          std::string(table).c_str(),
          std::string(entity_column).c_str(),
          std::string(stream_column).c_str(),
          static_cast<long long>(min_val),
          static_cast<long long>(max_value),
          static_cast<long long>(limit));

  return {std::move(cache), min_val};
}

std::pair<std::map<SqlValue, int64_t>, int64_t>
DatabasePool::get_cache_dict_raw(LoggingDatabaseConnection& db_conn,
                                 std::string_view table,
                                 std::string_view entity_column,
                                 std::string_view stream_column,
                                 int64_t max_value,
                                 int64_t limit) const {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_sql_identifier(entity_column, "entity_column",
                          /*allow_qualified=*/true);
  validate_sql_identifier(stream_column, "stream_column",
                          /*allow_qualified=*/true);

  const std::string sql = "SELECT " + std::string(entity_column) + ", " +
                          std::string(stream_column) + " FROM " +
                          std::string(table) + " ORDER BY " +
                          std::string(stream_column) + " DESC LIMIT ?";

  auto txn = db_conn.logging_cursor("get_cache_dict");
  txn->execute(sql, {SqlValue(limit)});
  auto rows = txn->fetchall();
  txn->close();

  std::map<SqlValue, int64_t> cache;
  for (const auto& row : rows) {
    if (row.size() < 2) {
      continue;
    }
    const int64_t stream_id = sql_as_int(row[1]);
    cache.try_emplace(row[0], stream_id);
  }

  int64_t min_val = max_value;
  if (!cache.empty()) {
    min_val = std::numeric_limits<int64_t>::max();
    for (const auto& [_, val] : cache) {
      if (val < min_val) {
        min_val = val;
      }
    }
    min_val += 1;
  }

  return {std::move(cache), min_val};
}

}  // namespace pcp::storage
