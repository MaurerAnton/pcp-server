#include "pcp/storage/engines/sqlite.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <limits>
#include <regex>
#include <unordered_map>
#include <utility>

namespace pcp::storage::engines {

namespace {

std::string to_lower_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    out.push_back(static_cast<char>(
        std::tolower(static_cast<unsigned char>(ch))));
  }
  return out;
}

#ifdef PCP_HAS_SQLITE

// Извлекает первое ключевое слово SQL-запроса (пропуская пробелы и комментарии).
std::string extract_first_sql_keyword(std::string_view sql) {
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
      i += 2;
      while (i + 1 < n && !(sql[i] == '*' && sql[i + 1] == '/')) {
        ++i;
      }
      if (i + 1 < n) {
        i += 2;
      }
      continue;
    }
    break;
  }

  const std::size_t start = i;
  while (i < n && std::isalpha(static_cast<unsigned char>(sql[i])) != 0) {
    ++i;
  }
  std::string kw;
  kw.reserve(i - start);
  for (std::size_t j = start; j < i; ++j) {
    kw.push_back(static_cast<char>(
        std::toupper(static_cast<unsigned char>(sql[j]))));
  }
  return kw;
}

// Проверяет, содержит ли хвост [tail, end) после подготовленного выражения ещё одну SQL-инструкцию.
bool has_trailing_sql_statement(const char* tail, const char* end) noexcept {
  if (tail == nullptr || end == nullptr || tail >= end) {
    return false;
  }
  const char* p = tail;
  while (p < end && *p != '\0') {
    while (p < end && *p != '\0' &&
           (std::isspace(static_cast<unsigned char>(*p)) != 0 || *p == ';')) {
      ++p;
    }
    if (p + 1 < end && *p == '-' && *(p + 1) == '-') {
      p += 2;
      while (p < end && *p != '\0' && *p != '\n') {
        ++p;
      }
      continue;
    }
    if (p + 1 < end && *p == '/' && *(p + 1) == '*') {
      p += 2;
      while (p + 1 < end && !(*p == '*' && *(p + 1) == '/')) {
        ++p;
      }
      if (p + 1 < end) {
        p += 2;
      } else {
        p = end;
      }
      continue;
    }
    return p < end && *p != '\0';
  }
  return false;
}

// Преобразует код ошибки SQLite3 в соответствующий класс исключения DB-API2.
[[noreturn]] void throw_sqlite_error(sqlite3* db,
                                     int rc,
                                     std::string_view context,
                                     const char* explicit_msg = nullptr) {
  const int primary_rc = rc & 0xFF;
  const int extended_rc = (db != nullptr) ? sqlite3_extended_errcode(db) : rc;

  std::string detail;
  if (explicit_msg != nullptr && explicit_msg[0] != '\0') {
    detail = explicit_msg;
  } else if (db != nullptr) {
    const char* errmsg = sqlite3_errmsg(db);
    detail = (errmsg != nullptr) ? errmsg : sqlite3_errstr(rc);
  } else {
    detail = sqlite3_errstr(rc);
  }

  std::string msg = "SQLite error";
  if (!context.empty()) {
    msg += " during ";
    msg += context;
  }
  msg += " (rc=" + std::to_string(rc) + ", ext=" + std::to_string(extended_rc) +
         "): " + detail;

  switch (primary_rc) {
    case SQLITE_CONSTRAINT:
    case SQLITE_MISMATCH:
      throw IntegrityError(msg, std::nullopt, primary_rc, extended_rc);
    case SQLITE_MISUSE:
      throw InterfaceError(msg, std::nullopt, primary_rc, extended_rc);
    case SQLITE_RANGE:
      throw ProgrammingError(msg, std::nullopt, primary_rc, extended_rc);
    case SQLITE_TOOBIG:
      throw DataError(msg, std::nullopt, primary_rc, extended_rc);
    case SQLITE_INTERNAL:
    case SQLITE_NOTFOUND:
      throw InternalError(msg, std::nullopt, primary_rc, extended_rc);
    case SQLITE_BUSY:
    case SQLITE_LOCKED:
    case SQLITE_ERROR:
    case SQLITE_PERM:
    case SQLITE_ABORT:
    case SQLITE_NOMEM:
    case SQLITE_READONLY:
    case SQLITE_INTERRUPT:
    case SQLITE_IOERR:
    case SQLITE_FULL:
    case SQLITE_CANTOPEN:
    case SQLITE_PROTOCOL:
    case SQLITE_EMPTY:
    case SQLITE_SCHEMA:
    case SQLITE_NOLFS:
    case SQLITE_AUTH:
    case SQLITE_FORMAT:
    case SQLITE_NOTADB:
      throw OperationalError(msg, std::nullopt, primary_rc, extended_rc);
    default:
      throw DatabaseError(msg, std::nullopt, primary_rc, extended_rc);
  }
}

// Пользовательская функция SQLite `rank(matchinfo_blob)`.
void sqlite_rank_callback(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  if (argc != 1 || sqlite3_value_type(argv[0]) == SQLITE_NULL) {
    sqlite3_result_double(ctx, 0.0);
    return;
  }
  const auto* blob = static_cast<const uint8_t*>(sqlite3_value_blob(argv[0]));
  const int nbytes = sqlite3_value_bytes(argv[0]);
  if (blob == nullptr || nbytes <= 0) {
    sqlite3_result_double(ctx, 0.0);
    return;
  }
  const double score =
      compute_fts_rank(std::span<const uint8_t>(blob, static_cast<std::size_t>(nbytes)));
  sqlite3_result_double(ctx, score);
}

// Пользовательская функция SQLite `match(pattern, text)` (оператор `text MATCH pattern`).
void sqlite_match_callback(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  if (argc != 2 || sqlite3_value_type(argv[0]) == SQLITE_NULL ||
      sqlite3_value_type(argv[1]) == SQLITE_NULL) {
    sqlite3_result_null(ctx);
    return;
  }
  const auto* pat_ptr =
      reinterpret_cast<const char*>(sqlite3_value_text(argv[0]));
  const int pat_len = sqlite3_value_bytes(argv[0]);
  const auto* txt_ptr =
      reinterpret_cast<const char*>(sqlite3_value_text(argv[1]));
  const int txt_len = sqlite3_value_bytes(argv[1]);

  const std::string_view pat(pat_ptr ? pat_ptr : "",
                             pat_len > 0 ? static_cast<std::size_t>(pat_len) : 0);
  const std::string_view txt(txt_ptr ? txt_ptr : "",
                             txt_len > 0 ? static_cast<std::size_t>(txt_len) : 0);
  sqlite3_result_int(ctx, sqlite_match_text(pat, txt) ? 1 : 0);
}

// Пользовательская функция SQLite `regexp(pattern, text)` (оператор `text REGEXP pattern`).
void sqlite_regexp_callback(sqlite3_context* ctx, int argc, sqlite3_value** argv) {
  if (argc != 2 || sqlite3_value_type(argv[0]) == SQLITE_NULL ||
      sqlite3_value_type(argv[1]) == SQLITE_NULL) {
    sqlite3_result_null(ctx);
    return;
  }
  const auto* pat_ptr =
      reinterpret_cast<const char*>(sqlite3_value_text(argv[0]));
  const int pat_len = sqlite3_value_bytes(argv[0]);
  const auto* txt_ptr =
      reinterpret_cast<const char*>(sqlite3_value_text(argv[1]));
  const int txt_len = sqlite3_value_bytes(argv[1]);

  const std::string_view pat(pat_ptr ? pat_ptr : "",
                             pat_len > 0 ? static_cast<std::size_t>(pat_len) : 0);
  const std::string_view txt(txt_ptr ? txt_ptr : "",
                             txt_len > 0 ? static_cast<std::size_t>(txt_len) : 0);
  try {
    sqlite3_result_int(ctx, sqlite_regexp_match(pat, txt) ? 1 : 0);
  } catch (const std::exception& ex) {
    sqlite3_result_error(ctx, ex.what(), -1);
  }
}

struct SqliteStmtDeleter {
  void operator()(sqlite3_stmt* stmt) const noexcept {
    if (stmt != nullptr) {
      sqlite3_finalize(stmt);
    }
  }
};
using SqliteStmtPtr = std::unique_ptr<sqlite3_stmt, SqliteStmtDeleter>;

#endif  // PCP_HAS_SQLITE

}  // namespace

// ============================================================================
// Функции FTS-ранжирования, match и regexp (компилируются всегда)
// ============================================================================

std::vector<uint32_t> parse_match_info(std::span<const uint8_t> buf) {
  const std::size_t count = buf.size() / 4;
  std::vector<uint32_t> result;
  result.reserve(count);
  for (std::size_t i = 0; i + 4 <= buf.size(); i += 4) {
    uint32_t val = 0;
    std::memcpy(&val, buf.data() + i, sizeof(uint32_t));
    result.push_back(val);
  }
  return result;
}

double compute_fts_rank(std::span<const uint8_t> raw_match_info) {
  const std::vector<uint32_t> match_info = parse_match_info(raw_match_info);
  if (match_info.size() < 2) {
    return 0.0;
  }

  double score = 0.0;
  const uint32_t p = match_info[0];
  const uint32_t c = match_info[1];

  for (uint32_t phrase_num = 0; phrase_num < p; ++phrase_num) {
    const std::size_t phrase_info_idx =
        2U + static_cast<std::size_t>(phrase_num) * static_cast<std::size_t>(c) * 3U;
    for (uint32_t col_num = 0; col_num < c; ++col_num) {
      const std::size_t col_idx =
          phrase_info_idx + static_cast<std::size_t>(col_num) * 3U;
      if (col_idx + 1 >= match_info.size()) {
        break;
      }
      const uint32_t x1 = match_info[col_idx];
      const uint32_t x2 = match_info[col_idx + 1];
      if (x1 > 0 && x2 > 0) {
        score += static_cast<double>(x1) / static_cast<double>(x2);
      }
    }
  }
  return score;
}

bool sqlite_match_text(std::string_view pattern, std::string_view text) {
  if (pattern.empty()) {
    return true;
  }
  const std::string lower_text = to_lower_ascii(text);
  const std::string lower_pat = to_lower_ascii(pattern);

  // Разбиваем поисковый запрос на токены по пробельным символам, поддерживая
  // префиксный суффикс `*` и фразы в кавычках.
  std::size_t i = 0;
  const std::size_t n = lower_pat.size();
  bool found_any_token = false;

  while (i < n) {
    while (i < n &&
           (std::isspace(static_cast<unsigned char>(lower_pat[i])) != 0 ||
            lower_pat[i] == '"')) {
      ++i;
    }
    if (i >= n) {
      break;
    }
    const std::size_t start = i;
    while (i < n &&
           std::isspace(static_cast<unsigned char>(lower_pat[i])) == 0 &&
           lower_pat[i] != '"') {
      ++i;
    }
    std::string_view token(lower_pat.data() + start, i - start);
    if (token == "and" || token == "or" || token == "not") {
      continue;
    }
    if (!token.empty() && token.back() == '*') {
      token.remove_suffix(1);
    }
    if (token.empty()) {
      continue;
    }
    found_any_token = true;
    if (lower_text.find(token) == std::string::npos) {
      return false;
    }
  }
  return found_any_token || lower_pat.find_first_not_of(" \t\r\n\"") == std::string::npos;
}

bool sqlite_regexp_match(std::string_view pattern, std::string_view text) {
  // Потокобезопасный thread-local кэш скомпилированных std::regex для ускорения
  // повторных проверок `WHERE col REGEXP ?` на множестве строк.
  constexpr std::size_t MAX_CACHED_REGEXES = 128;
  thread_local std::unordered_map<std::string, std::regex> regex_cache;

  const std::string key(pattern);
  auto it = regex_cache.find(key);
  if (it == regex_cache.end()) {
    if (regex_cache.size() >= MAX_CACHED_REGEXES) {
      regex_cache.clear();
    }
    auto [inserted_it, _] = regex_cache.emplace(
        key, std::regex(key, std::regex_constants::ECMAScript));
    it = inserted_it;
  }
  return std::regex_search(text.begin(), text.end(), it->second);
}

// ============================================================================
// Sqlite3Cursor
// ============================================================================

Sqlite3Cursor::Sqlite3Cursor(Sqlite3Connection& conn) : conn_(conn) {
  if (conn_.is_closed()) {
    throw InterfaceError("Cannot operate on a closed SQLite3 connection.");
  }
}

Sqlite3Cursor::~Sqlite3Cursor() {
  try {
    close();
  } catch (...) {
  }
}

void Sqlite3Cursor::ensure_open() const {
  if (closed_) {
    throw InterfaceError("Cannot operate on a closed SQLite3 cursor.");
  }
  if (conn_.is_closed()) {
    throw InterfaceError("Cannot operate on a closed SQLite3 connection.");
  }
}

void Sqlite3Cursor::reset_result_state() {
#ifdef PCP_HAS_SQLITE
  finalize_stmt();
  has_pending_row_ = false;
  pending_row_.clear();
#endif
  description_.clear();
  rowcount_ = -1;
  lastrowid_ = 0;
}

#ifdef PCP_HAS_SQLITE

void Sqlite3Cursor::finalize_stmt() noexcept {
  if (stmt_ != nullptr) {
    sqlite3_finalize(stmt_);
    stmt_ = nullptr;
  }
}

SqlRow Sqlite3Cursor::read_current_row(sqlite3_stmt* stmt) const {
  const int col_count = sqlite3_column_count(stmt);
  SqlRow row;
  row.reserve(static_cast<std::size_t>(std::max(col_count, 0)));

  for (int col = 0; col < col_count; ++col) {
    const int col_type = sqlite3_column_type(stmt, col);
    switch (col_type) {
      case SQLITE_NULL:
        row.emplace_back(std::monostate{});
        break;
      case SQLITE_INTEGER:
        row.emplace_back(static_cast<int64_t>(sqlite3_column_int64(stmt, col)));
        break;
      case SQLITE_FLOAT:
        row.emplace_back(sqlite3_column_double(stmt, col));
        break;
      case SQLITE_TEXT: {
        const unsigned char* txt = sqlite3_column_text(stmt, col);
        const int nbytes = sqlite3_column_bytes(stmt, col);
        if (txt != nullptr && nbytes > 0) {
          row.emplace_back(std::string(reinterpret_cast<const char*>(txt),
                                       static_cast<std::size_t>(nbytes)));
        } else {
          row.emplace_back(std::string{});
        }
        break;
      }
      case SQLITE_BLOB: {
        const void* blob = sqlite3_column_blob(stmt, col);
        const int nbytes = sqlite3_column_bytes(stmt, col);
        if (blob != nullptr && nbytes > 0) {
          const auto* bytes = static_cast<const uint8_t*>(blob);
          row.emplace_back(
              std::vector<uint8_t>(bytes, bytes + static_cast<std::size_t>(nbytes)));
        } else {
          row.emplace_back(std::vector<uint8_t>{});
        }
        break;
      }
      default:
        row.emplace_back(std::monostate{});
        break;
    }
  }
  return row;
}

void Sqlite3Cursor::bind_parameters(sqlite3_stmt* stmt,
                                    const SqlParams& params) const {
  sqlite3* db = conn_.raw_handle();
  const int expected = sqlite3_bind_parameter_count(stmt);
  if (static_cast<std::size_t>(expected) != params.size()) {
    throw ProgrammingError(
        "Incorrect number of bindings supplied: statement expects " +
        std::to_string(expected) + ", got " + std::to_string(params.size()));
  }

  for (std::size_t i = 0; i < params.size(); ++i) {
    const int idx = static_cast<int>(i + 1);
    const int rc = std::visit(
        [stmt, idx](const auto& val) -> int {
          using T = std::decay_t<decltype(val)>;
          if constexpr (std::is_same_v<T, std::monostate>) {
            return sqlite3_bind_null(stmt, idx);
          } else if constexpr (std::is_same_v<T, int64_t>) {
            return sqlite3_bind_int64(stmt, idx, val);
          } else if constexpr (std::is_same_v<T, double>) {
            return sqlite3_bind_double(stmt, idx, val);
          } else if constexpr (std::is_same_v<T, bool>) {
            return sqlite3_bind_int(stmt, idx, val ? 1 : 0);
          } else if constexpr (std::is_same_v<T, std::string>) {
            if (val.empty()) {
              // Передаём ненулевой указатель "", иначе SQLite привяжет NULL.
              return sqlite3_bind_text(stmt, idx, "", 0, SQLITE_STATIC);
            }
            if (val.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
#if SQLITE_VERSION_NUMBER >= 3008007
              return sqlite3_bind_text64(stmt, idx, val.data(),
                                         static_cast<sqlite3_uint64>(val.size()),
                                         SQLITE_TRANSIENT, SQLITE_UTF8);
#else
              return SQLITE_TOOBIG;
#endif
            }
            return sqlite3_bind_text(stmt, idx, val.data(),
                                     static_cast<int>(val.size()),
                                     SQLITE_TRANSIENT);
          } else {
            static_assert(std::is_same_v<T, std::vector<uint8_t>>);
            if (val.empty()) {
              return sqlite3_bind_blob(stmt, idx, "", 0, SQLITE_STATIC);
            }
            if (val.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
#if SQLITE_VERSION_NUMBER >= 3008007
              return sqlite3_bind_blob64(stmt, idx, val.data(),
                                         static_cast<sqlite3_uint64>(val.size()),
                                         SQLITE_TRANSIENT);
#else
              return SQLITE_TOOBIG;
#endif
            }
            return sqlite3_bind_blob(stmt, idx, val.data(),
                                     static_cast<int>(val.size()),
                                     SQLITE_TRANSIENT);
          }
        },
        params[i]);

    if (rc != SQLITE_OK) {
      throw_sqlite_error(db, rc, "bind_parameters");
    }
  }
}

void Sqlite3Cursor::begin_implicit_txn_if_needed(std::string_view sql,
                                                 sqlite3_stmt* stmt) const {
  sqlite3* db = conn_.raw_handle();
  if (conn_.autocommit() || sqlite3_get_autocommit(db) == 0) {
    return;
  }
  const std::string kw = extract_first_sql_keyword(sql);
  const bool is_dml = (kw == "INSERT" || kw == "UPDATE" || kw == "DELETE" ||
                       kw == "REPLACE" ||
                       (kw == "WITH" && sqlite3_stmt_readonly(stmt) == 0));
  if (!is_dml) {
    return;
  }
  char* errmsg = nullptr;
  const int rc = sqlite3_exec(db, "BEGIN", nullptr, nullptr, &errmsg);
  if (rc != SQLITE_OK) {
    const std::string err_copy = errmsg ? errmsg : "";
    if (errmsg != nullptr) {
      sqlite3_free(errmsg);
    }
    throw_sqlite_error(db, rc, "implicit BEGIN",
                       err_copy.empty() ? nullptr : err_copy.c_str());
  }
}

#endif  // PCP_HAS_SQLITE

void Sqlite3Cursor::execute(std::string_view sql, const SqlParams& params) {
  ensure_open();
  reset_result_state();

#ifdef PCP_HAS_SQLITE
  if (sql.empty()) {
    return;
  }
  sqlite3* db = conn_.raw_handle();
  const char* tail = nullptr;
  sqlite3_stmt* raw_stmt = nullptr;

  const int prep_rc = sqlite3_prepare_v2(
      db, sql.data(), static_cast<int>(sql.size()), &raw_stmt, &tail);
  if (prep_rc != SQLITE_OK) {
    throw_sqlite_error(db, prep_rc, "prepare");
  }

  SqliteStmtPtr stmt_guard(raw_stmt);

  if (has_trailing_sql_statement(tail, sql.data() + sql.size())) {
    throw ProgrammingError(
        "You can only execute one statement at a time. Use executescript() for multiple statements.");
  }

  if (!stmt_guard) {
    // Пустой запрос или только комментарии.
    return;
  }

  bind_parameters(stmt_guard.get(), params);
  begin_implicit_txn_if_needed(sql, stmt_guard.get());

  const int col_count = sqlite3_column_count(stmt_guard.get());
  if (col_count > 0) {
    description_.reserve(static_cast<std::size_t>(col_count));
    for (int col = 0; col < col_count; ++col) {
      const char* name = sqlite3_column_name(stmt_guard.get(), col);
      ColumnDescription desc;
      desc.name = (name != nullptr) ? name : "";
      desc.type_code = SQLITE_NULL;
      description_.push_back(std::move(desc));
    }
  }

  const int step_rc = sqlite3_step(stmt_guard.get());
  if (step_rc == SQLITE_ROW) {
    for (int col = 0; col < col_count; ++col) {
      description_[static_cast<std::size_t>(col)].type_code =
          sqlite3_column_type(stmt_guard.get(), col);
    }
    pending_row_ = read_current_row(stmt_guard.get());
    has_pending_row_ = true;
    stmt_ = stmt_guard.release();
    rowcount_ = -1;
    if (sqlite3_stmt_readonly(stmt_) == 0) {
      lastrowid_ = sqlite3_last_insert_rowid(db);
    }
  } else if (step_rc == SQLITE_DONE) {
    if (sqlite3_stmt_readonly(stmt_guard.get()) == 0) {
#if SQLITE_VERSION_NUMBER >= 3037000
      rowcount_ = static_cast<int64_t>(sqlite3_changes64(db));
#else
      rowcount_ = static_cast<int64_t>(sqlite3_changes(db));
#endif
      lastrowid_ = sqlite3_last_insert_rowid(db);
    } else {
      rowcount_ = -1;
    }
    // stmt_guard автоматически освобождает выражение при выходе.
  } else {
    throw_sqlite_error(db, step_rc, "step");
  }
#else
  throw NotSupportedError(
      "SQLite3 support is not enabled in this build (PCP_HAS_SQLITE not defined).");
#endif
}

void Sqlite3Cursor::executemany(std::string_view sql,
                                const std::vector<SqlParams>& param_sets) {
  ensure_open();
  reset_result_state();

  if (param_sets.empty()) {
    rowcount_ = 0;
    return;
  }

#ifdef PCP_HAS_SQLITE
  if (sql.empty()) {
    rowcount_ = 0;
    return;
  }
  sqlite3* db = conn_.raw_handle();
  const char* tail = nullptr;
  sqlite3_stmt* raw_stmt = nullptr;

  const int prep_rc = sqlite3_prepare_v2(
      db, sql.data(), static_cast<int>(sql.size()), &raw_stmt, &tail);
  if (prep_rc != SQLITE_OK) {
    throw_sqlite_error(db, prep_rc, "executemany prepare");
  }
  SqliteStmtPtr stmt_guard(raw_stmt);

  if (has_trailing_sql_statement(tail, sql.data() + sql.size())) {
    throw ProgrammingError(
        "You can only execute one statement at a time in executemany().");
  }
  if (!stmt_guard) {
    rowcount_ = 0;
    return;
  }

  begin_implicit_txn_if_needed(sql, stmt_guard.get());

  int64_t total_changes = 0;
  const bool is_modifying = (sqlite3_stmt_readonly(stmt_guard.get()) == 0);

  for (const auto& params : param_sets) {
    sqlite3_reset(stmt_guard.get());
    sqlite3_clear_bindings(stmt_guard.get());
    bind_parameters(stmt_guard.get(), params);

    int rc = SQLITE_OK;
    do {
      rc = sqlite3_step(stmt_guard.get());
    } while (rc == SQLITE_ROW);

    if (rc != SQLITE_DONE) {
      throw_sqlite_error(db, rc, "executemany step");
    }

    if (is_modifying) {
#if SQLITE_VERSION_NUMBER >= 3037000
      total_changes += static_cast<int64_t>(sqlite3_changes64(db));
#else
      total_changes += static_cast<int64_t>(sqlite3_changes(db));
#endif
    }
  }

  rowcount_ = is_modifying ? total_changes : -1;
  if (is_modifying) {
    lastrowid_ = sqlite3_last_insert_rowid(db);
  }
#else
  throw NotSupportedError(
      "SQLite3 support is not enabled in this build (PCP_HAS_SQLITE not defined).");
#endif
}

void Sqlite3Cursor::executescript(std::string_view script) {
  ensure_open();
  reset_result_state();

#ifdef PCP_HAS_SQLITE
  sqlite3* db = conn_.raw_handle();

  // Соответствует CPython Modules/_sqlite/cursor.c и контракту BaseDatabaseEngine:
  // любая активная транзакция фиксируется перед выполнением скрипта.
  if (sqlite3_get_autocommit(db) == 0) {
    conn_.commit();
  }

  const std::string script_str(script);
  char* errmsg = nullptr;
  const int rc = sqlite3_exec(db, script_str.c_str(), nullptr, nullptr, &errmsg);
  if (rc != SQLITE_OK) {
    const std::string err_copy = errmsg ? errmsg : "";
    if (errmsg != nullptr) {
      sqlite3_free(errmsg);
    }
    throw_sqlite_error(db, rc, "executescript",
                       err_copy.empty() ? nullptr : err_copy.c_str());
  }
  rowcount_ = -1;
#else
  throw NotSupportedError(
      "SQLite3 support is not enabled in this build (PCP_HAS_SQLITE not defined).");
#endif
}

std::optional<SqlRow> Sqlite3Cursor::fetchone() {
  ensure_open();

#ifdef PCP_HAS_SQLITE
  if (has_pending_row_) {
    SqlRow row = std::move(pending_row_);
    pending_row_.clear();
    has_pending_row_ = false;

    // Сразу проверяем наличие следующей строки, чтобы однострочные запросы
    // (например, INSERT ... RETURNING id) немедленно финализировали stmt_.
    if (stmt_ != nullptr) {
      const int rc = sqlite3_step(stmt_);
      if (rc == SQLITE_ROW) {
        pending_row_ = read_current_row(stmt_);
        has_pending_row_ = true;
      } else if (rc == SQLITE_DONE) {
        finalize_stmt();
      } else {
        sqlite3* db = conn_.raw_handle();
        finalize_stmt();
        throw_sqlite_error(db, rc, "fetchone");
      }
    }
    return row;
  }

  if (stmt_ == nullptr) {
    return std::nullopt;
  }

  const int rc = sqlite3_step(stmt_);
  if (rc == SQLITE_ROW) {
    return read_current_row(stmt_);
  }
  if (rc == SQLITE_DONE) {
    finalize_stmt();
    return std::nullopt;
  }
  sqlite3* db = conn_.raw_handle();
  finalize_stmt();
  throw_sqlite_error(db, rc, "fetchone");
#else
  return std::nullopt;
#endif
}

std::vector<SqlRow> Sqlite3Cursor::fetchmany(std::size_t size) {
  ensure_open();
  std::vector<SqlRow> rows;
  rows.reserve(size);
  for (std::size_t i = 0; i < size; ++i) {
    auto row = fetchone();
    if (!row.has_value()) {
      break;
    }
    rows.push_back(std::move(*row));
  }
  return rows;
}

std::vector<SqlRow> Sqlite3Cursor::fetchall() {
  ensure_open();
  std::vector<SqlRow> rows;
  while (auto row = fetchone()) {
    rows.push_back(std::move(*row));
  }
  return rows;
}

void Sqlite3Cursor::close() {
  if (closed_) {
    return;
  }
  reset_result_state();
  closed_ = true;
}

// ============================================================================
// Sqlite3Connection
// ============================================================================

Sqlite3Connection::Sqlite3Connection(const std::string& database_path,
                                     int busy_timeout_ms)
    : database_path_(database_path.empty() ? ":memory:" : database_path),
      busy_timeout_ms_(busy_timeout_ms) {
#ifdef PCP_HAS_SQLITE
  const int flags = SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE |
                    SQLITE_OPEN_FULLMUTEX | SQLITE_OPEN_URI;
  const int rc = sqlite3_open_v2(database_path_.c_str(), &db_, flags, nullptr);
  if (rc != SQLITE_OK) {
    const std::string errmsg =
        (db_ != nullptr && sqlite3_errmsg(db_) != nullptr)
            ? sqlite3_errmsg(db_)
            : sqlite3_errstr(rc);
    const int ext_rc = (db_ != nullptr) ? sqlite3_extended_errcode(db_) : rc;
    if (db_ != nullptr) {
      sqlite3_close_v2(db_);
      db_ = nullptr;
    }
    throw OperationalError("Failed to open SQLite3 database '" + database_path_ +
                               "': " + errmsg,
                           std::nullopt, rc & 0xFF, ext_rc);
  }
  closed_ = false;
  if (busy_timeout_ms_ > 0) {
    sqlite3_busy_timeout(db_, busy_timeout_ms_);
  }
#else
  throw NotSupportedError(
      "Cannot open SQLite3 connection -- built without PCP_HAS_SQLITE");
#endif
}

Sqlite3Connection::~Sqlite3Connection() {
  try {
    close();
  } catch (...) {
  }
}

void Sqlite3Connection::ensure_open() const {
  if (is_closed()) {
    throw InterfaceError("SQLite3 connection is already closed.");
  }
}

#ifdef PCP_HAS_SQLITE
void Sqlite3Connection::exec_simple_sql(const char* sql) const {
  char* errmsg = nullptr;
  const int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &errmsg);
  if (rc != SQLITE_OK) {
    const std::string err_copy = errmsg ? errmsg : "";
    if (errmsg != nullptr) {
      sqlite3_free(errmsg);
    }
    throw_sqlite_error(db_, rc, sql,
                       err_copy.empty() ? nullptr : err_copy.c_str());
  }
}
#endif

std::unique_ptr<Cursor> Sqlite3Connection::cursor() {
  ensure_open();
  return std::make_unique<Sqlite3Cursor>(*this);
}

void Sqlite3Connection::close() {
  if (closed_) {
    return;
  }
#ifdef PCP_HAS_SQLITE
  if (db_ != nullptr) {
    // Используем sqlite3_close_v2: если какой-либо Sqlite3Cursor ещё не успел
    // финализировать свой sqlite3_stmt*, SQLite безопасно завершит закрытие
    // после его финализации без риска двойного sqlite3_finalize.
    sqlite3_close_v2(db_);
    db_ = nullptr;
  }
#endif
  closed_ = true;
}

void Sqlite3Connection::commit() {
  ensure_open();
#ifdef PCP_HAS_SQLITE
  if (sqlite3_get_autocommit(db_) == 0) {
    exec_simple_sql("COMMIT");
  }
#endif
}

void Sqlite3Connection::rollback() {
  ensure_open();
#ifdef PCP_HAS_SQLITE
  if (sqlite3_get_autocommit(db_) == 0) {
    exec_simple_sql("ROLLBACK");
  }
#endif
}

bool Sqlite3Connection::in_transaction() const noexcept {
#ifdef PCP_HAS_SQLITE
  return !closed_ && db_ != nullptr && sqlite3_get_autocommit(db_) == 0;
#else
  return false;
#endif
}

bool Sqlite3Connection::is_closed() const noexcept {
#ifdef PCP_HAS_SQLITE
  return closed_ || db_ == nullptr;
#else
  return closed_;
#endif
}

void Sqlite3Connection::set_autocommit(bool autocommit) {
  ensure_open();
  autocommit_ = autocommit;
}

void Sqlite3Connection::set_isolation_level(
    std::optional<IsolationLevel> /*level*/) {
  ensure_open();
  // В SQLite3 все транзакции сериализуемы по умолчанию (sqlite.py:171-175).
}

int Sqlite3Connection::server_version_num() const noexcept {
#ifdef PCP_HAS_SQLITE
  return sqlite3_libversion_number();
#else
  return 0;
#endif
}

void Sqlite3Connection::set_busy_timeout(int timeout_ms) {
  ensure_open();
  busy_timeout_ms_ = timeout_ms;
#ifdef PCP_HAS_SQLITE
  const int rc = sqlite3_busy_timeout(db_, timeout_ms);
  if (rc != SQLITE_OK) {
    throw_sqlite_error(db_, rc, "sqlite3_busy_timeout");
  }
#endif
}

void Sqlite3Connection::disable_defensive_mode() {
  ensure_open();
#if defined(PCP_HAS_SQLITE) && defined(SQLITE_DBCONFIG_DEFENSIVE)
  sqlite3_db_config(db_, SQLITE_DBCONFIG_DEFENSIVE, 0, nullptr);
#endif
}

void Sqlite3Connection::register_custom_functions() {
  ensure_open();
#ifdef PCP_HAS_SQLITE
#ifdef SQLITE_DETERMINISTIC
  constexpr int text_rep = SQLITE_UTF8 | SQLITE_DETERMINISTIC;
#else
  constexpr int text_rep = SQLITE_UTF8;
#endif

  int rc = sqlite3_create_function_v2(db_, "rank", 1, text_rep, nullptr,
                                      sqlite_rank_callback, nullptr, nullptr,
                                      nullptr);
  if (rc != SQLITE_OK) {
    throw_sqlite_error(db_, rc, "register rank()");
  }

  rc = sqlite3_create_function_v2(db_, "match", 2, text_rep, nullptr,
                                  sqlite_match_callback, nullptr, nullptr,
                                  nullptr);
  if (rc != SQLITE_OK) {
    throw_sqlite_error(db_, rc, "register match()");
  }

  rc = sqlite3_create_function_v2(db_, "regexp", 2, text_rep, nullptr,
                                  sqlite_regexp_callback, nullptr, nullptr,
                                  nullptr);
  if (rc != SQLITE_OK) {
    throw_sqlite_error(db_, rc, "register regexp()");
  }
#endif
}

void Sqlite3Connection::backup_to(Sqlite3Connection& destination) const {
  ensure_open();
  destination.ensure_open();
#ifdef PCP_HAS_SQLITE
  sqlite3_backup* backup =
      sqlite3_backup_init(destination.db_, "main", db_, "main");
  if (backup == nullptr) {
    throw_sqlite_error(destination.db_, sqlite3_errcode(destination.db_),
                       "sqlite3_backup_init");
  }
  const int step_rc = sqlite3_backup_step(backup, -1);
  const int finish_rc = sqlite3_backup_finish(backup);
  if (step_rc != SQLITE_DONE) {
    throw_sqlite_error(destination.db_, step_rc, "sqlite3_backup_step");
  }
  if (finish_rc != SQLITE_OK) {
    throw_sqlite_error(destination.db_, finish_rc, "sqlite3_backup_finish");
  }
#else
  throw NotSupportedError(
      "Cannot backup SQLite3 connection -- built without PCP_HAS_SQLITE");
#endif
}

// ============================================================================
// Sqlite3Engine
// ============================================================================

Sqlite3Engine::Sqlite3Engine(
    const config::DatabaseConnectionConfig& database_config)
    : DatabaseEngine(database_config) {
  const auto db_path = config_.database_path();
  if (!db_path.has_value() || db_path->empty() || *db_path == ":memory:") {
    database_path_ = ":memory:";
    is_in_memory_ = true;
  } else {
    database_path_ = *db_path;
    is_in_memory_ = false;
  }

  // Читаем busy_timeout (в мс) или стандартный параметр timeout (в секундах).
  if (auto ms = config_.get_arg_int("busy_timeout"); ms.has_value() && *ms >= 0) {
    busy_timeout_ms_ = static_cast<int>(
        std::min<int64_t>(*ms, std::numeric_limits<int>::max()));
  } else if (config_.config.is_object() && config_.config.contains("args") &&
             config_.config["args"].is_object() &&
             config_.config["args"].contains("timeout") &&
             config_.config["args"]["timeout"].is_number()) {
    const double secs = config_.config["args"]["timeout"].get<double>();
    if (secs >= 0.0) {
      busy_timeout_ms_ = static_cast<int>(secs * 1000.0);
    }
  }
}

bool Sqlite3Engine::is_deadlock(
    const std::exception& /*error*/) const noexcept {
  // Перевод sqlite.py:143-144.
  return false;
}

bool Sqlite3Engine::is_connection_closed(const Connection& conn) const noexcept {
  return conn.is_closed();
}

std::string Sqlite3Engine::convert_param_style(std::string_view sql) const {
  return std::string(sql);
}

void Sqlite3Engine::lock_table(Cursor& /*txn*/,
                               std::string_view /*table*/) const {
  // В SQLite блокировка осуществляется на уровне файла БД (sqlite.py:149-150).
}

bool Sqlite3Engine::in_transaction(const Connection& conn) const noexcept {
  return conn.in_transaction();
}

void Sqlite3Engine::attempt_to_set_autocommit(Connection& /*conn*/,
                                              bool /*autocommit*/) const {
  // No-op на SQLite3 (sqlite.py:164-169).
}

void Sqlite3Engine::attempt_to_set_isolation_level(
    Connection& /*conn*/,
    std::optional<IsolationLevel> /*isolation_level*/) const {
  // Все транзакции SQLite3 сериализуемы по умолчанию (sqlite.py:171-175).
}

void Sqlite3Engine::execute_script(Cursor& cursor,
                                   std::string_view script) const {
  const std::string expanded = replace_auto_increment_placeholder(
      script, auto_increment_primary_key_sql());

  // Соответствует sqlite.py:195-202: скрипт запускается внутри новой транзакции,
  // которая остаётся открытой для последующего commit() вызывающей стороной.
  cursor.executescript("BEGIN TRANSACTION;\n" + expanded);
}

void Sqlite3Engine::check_database(Connection& db_conn,
                                   bool allow_outdated_version) const {
  if (allow_outdated_version) {
    return;
  }
  int ver = db_conn.server_version_num();
#ifdef PCP_HAS_SQLITE
  if (ver == 0) {
    ver = sqlite3_libversion_number();
  }
#endif
  if (ver < MIN_SQLITE_VERSION_NUMBER) {
    throw std::runtime_error("Synapse requires SQLite 3.40.0 or above.");
  }
}

void Sqlite3Engine::check_new_database(Cursor& /*txn*/) const {
  // Нет дополнительных проверок для новой БД SQLite (sqlite.py:95-99).
}

void Sqlite3Engine::on_new_connection(Connection& db_conn) const {
  auto* sqlite_conn = dynamic_cast<Sqlite3Connection*>(&db_conn);

  if (sqlite_conn != nullptr) {
    // Отключаем SQLITE_DBCONFIG_DEFENSIVE, чтобы миграции схемы могли
    // модифицировать таблицы/триггеры (sqlite.py:107-119).
    sqlite_conn->disable_defensive_mode();
    sqlite_conn->set_busy_timeout(busy_timeout_ms_);
  }

  if (is_in_memory_) {
    if (prepped_conn_ != nullptr && sqlite_conn != nullptr) {
      prepped_conn_->backup_to(*sqlite_conn);
    } else if (in_memory_prepare_callback_) {
      in_memory_prepare_callback_(db_conn, *this);
    }
  }

  if (sqlite_conn != nullptr) {
    sqlite_conn->register_custom_functions();
  }

  db_conn.execute("PRAGMA foreign_keys = ON;");

  // Включаем WAL-журналирование (https://www.sqlite.org/wal.html).
  db_conn.execute("PRAGMA journal_mode = WAL;");
  db_conn.commit();
}

std::string Sqlite3Engine::server_version() const {
#ifdef PCP_HAS_SQLITE
  const int num = sqlite3_libversion_number();
  const int major = num / 1000000;
  const int minor = (num % 1000000) / 1000;
  const int patch = num % 1000;
  return std::to_string(major) + "." + std::to_string(minor) + "." +
         std::to_string(patch);
#else
  return "0.0.0";
#endif
}

std::unique_ptr<Connection> Sqlite3Engine::open_connection(
    bool init_connection) const {
#ifdef PCP_HAS_SQLITE
  auto conn =
      std::make_unique<Sqlite3Connection>(database_path_, busy_timeout_ms_);
  if (init_connection) {
    on_new_connection(*conn);
  }
  return conn;
#else
  throw NotSupportedError(
      "Cannot create Sqlite3Connection -- built without PCP_HAS_SQLITE");
#endif
}

std::optional<int64_t> Sqlite3Engine::current_state_group_id() const {
  std::lock_guard<std::mutex> lock(current_state_group_id_lock_);
  return current_state_group_id_;
}

void Sqlite3Engine::set_current_state_group_id(std::optional<int64_t> group_id) {
  std::lock_guard<std::mutex> lock(current_state_group_id_lock_);
  current_state_group_id_ = group_id;
}

}  // namespace pcp::storage::engines
