#include "pcp/storage/types.hpp"

#include "pcp/storage/engines/postgres.hpp"
#include "pcp/storage/engines/sqlite.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <limits>
#include <locale>
#include <sstream>
#include <utility>

namespace pcp::storage {

namespace {

bool is_ident_start(unsigned char ch) noexcept {
  return std::isalpha(ch) != 0 || ch == '_';
}

bool is_ident_cont(unsigned char ch) noexcept {
  return std::isalnum(ch) != 0 || ch == '_';
}

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const char ch : s) {
    out.push_back(static_cast<char>(
        std::tolower(static_cast<unsigned char>(ch))));
  }
  return out;
}

std::string format_double_classic(double val) {
  if (std::isnan(val)) {
    return "NaN";
  }
  if (std::isinf(val)) {
    return val > 0.0 ? "Infinity" : "-Infinity";
  }
  std::ostringstream oss;
  oss.imbue(std::locale::classic());
  oss << std::setprecision(17) << val;
  return oss.str();
}

}  // namespace

// ============================================================================
// Вспомогательные функции работы с SqlValue
// ============================================================================

bool sql_is_null(const SqlValue& value) noexcept {
  return std::holds_alternative<std::monostate>(value);
}

int64_t sql_as_int(const SqlValue& value, int64_t default_val) {
  return std::visit(
      [default_val](const auto& v) -> int64_t {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
          return default_val;
        } else if constexpr (std::is_same_v<T, int64_t>) {
          return v;
        } else if constexpr (std::is_same_v<T, bool>) {
          return v ? 1 : 0;
        } else if constexpr (std::is_same_v<T, double>) {
          if (!std::isfinite(v)) {
            return default_val;
          }
          return static_cast<int64_t>(v);
        } else if constexpr (std::is_same_v<T, std::string>) {
          if (v.empty()) {
            return default_val;
          }
          try {
            std::size_t pos = 0;
            const long long parsed = std::stoll(v, &pos, 10);
            while (pos < v.size() &&
                   std::isspace(static_cast<unsigned char>(v[pos])) != 0) {
              ++pos;
            }
            if (pos == v.size()) {
              return static_cast<int64_t>(parsed);
            }
          } catch (...) {
          }
          return default_val;
        } else {
          return default_val;
        }
      },
      value);
}

double sql_as_double(const SqlValue& value, double default_val) {
  return std::visit(
      [default_val](const auto& v) -> double {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
          return default_val;
        } else if constexpr (std::is_same_v<T, double>) {
          return v;
        } else if constexpr (std::is_same_v<T, int64_t>) {
          return static_cast<double>(v);
        } else if constexpr (std::is_same_v<T, bool>) {
          return v ? 1.0 : 0.0;
        } else if constexpr (std::is_same_v<T, std::string>) {
          if (v.empty()) {
            return default_val;
          }
          const std::string lower = to_lower_ascii(v);
          if (lower == "nan") {
            return std::numeric_limits<double>::quiet_NaN();
          }
          if (lower == "inf" || lower == "+inf" || lower == "infinity" ||
              lower == "+infinity") {
            return std::numeric_limits<double>::infinity();
          }
          if (lower == "-inf" || lower == "-infinity") {
            return -std::numeric_limits<double>::infinity();
          }
          try {
            std::istringstream iss(v);
            iss.imbue(std::locale::classic());
            double parsed = 0.0;
            iss >> parsed;
            if (!iss.fail()) {
              if (!iss.eof()) {
                iss >> std::ws;
              }
              if (iss.eof()) {
                return parsed;
              }
            }
          } catch (...) {
          }
          return default_val;
        } else {
          return default_val;
        }
      },
      value);
}

std::string sql_as_str(const SqlValue& value, std::string_view default_val) {
  return std::visit(
      [default_val](const auto& v) -> std::string {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
          return std::string(default_val);
        } else if constexpr (std::is_same_v<T, std::string>) {
          return v;
        } else if constexpr (std::is_same_v<T, int64_t>) {
          return std::to_string(v);
        } else if constexpr (std::is_same_v<T, double>) {
          return format_double_classic(v);
        } else if constexpr (std::is_same_v<T, bool>) {
          return v ? "true" : "false";
        } else {
          static_assert(std::is_same_v<T, std::vector<uint8_t>>);
          return std::string(reinterpret_cast<const char*>(v.data()), v.size());
        }
      },
      value);
}

bool sql_as_bool(const SqlValue& value, bool default_val) {
  return std::visit(
      [default_val](const auto& v) -> bool {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
          return default_val;
        } else if constexpr (std::is_same_v<T, bool>) {
          return v;
        } else if constexpr (std::is_same_v<T, int64_t>) {
          return v != 0;
        } else if constexpr (std::is_same_v<T, double>) {
          return v != 0.0;
        } else if constexpr (std::is_same_v<T, std::string>) {
          const std::string lower = to_lower_ascii(v);
          if (lower == "true" || lower == "t" || lower == "1" ||
              lower == "yes" || lower == "y" || lower == "on") {
            return true;
          }
          if (lower == "false" || lower == "f" || lower == "0" ||
              lower == "no" || lower == "n" || lower == "off" ||
              lower.empty()) {
            return false;
          }
          return true;
        } else {
          static_assert(std::is_same_v<T, std::vector<uint8_t>>);
          return !v.empty();
        }
      },
      value);
}

std::vector<uint8_t> sql_as_bytes(const SqlValue& value) {
  return std::visit(
      [](const auto& v) -> std::vector<uint8_t> {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::vector<uint8_t>>) {
          return v;
        } else if constexpr (std::is_same_v<T, std::string>) {
          return std::vector<uint8_t>(v.begin(), v.end());
        } else {
          return {};
        }
      },
      value);
}

std::optional<int64_t> sql_as_opt_int(const SqlValue& value) {
  if (sql_is_null(value)) {
    return std::nullopt;
  }
  return sql_as_int(value);
}

std::optional<double> sql_as_opt_double(const SqlValue& value) {
  if (sql_is_null(value)) {
    return std::nullopt;
  }
  return sql_as_double(value);
}

std::optional<std::string> sql_as_opt_str(const SqlValue& value) {
  if (sql_is_null(value)) {
    return std::nullopt;
  }
  return sql_as_str(value);
}

std::optional<bool> sql_as_opt_bool(const SqlValue& value) {
  if (sql_is_null(value)) {
    return std::nullopt;
  }
  return sql_as_bool(value);
}

std::optional<std::vector<uint8_t>> sql_as_opt_bytes(const SqlValue& value) {
  if (sql_is_null(value)) {
    return std::nullopt;
  }
  return sql_as_bytes(value);
}

pcp::Json sql_to_json(const SqlValue& value) {
  return std::visit(
      [](const auto& v) -> pcp::Json {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
          return pcp::Json(nullptr);
        } else if constexpr (std::is_same_v<T, int64_t>) {
          return pcp::Json(v);
        } else if constexpr (std::is_same_v<T, double>) {
          if (!std::isfinite(v)) {
            return pcp::Json(nullptr);
          }
          return pcp::Json(v);
        } else if constexpr (std::is_same_v<T, std::string>) {
          return pcp::Json(v);
        } else if constexpr (std::is_same_v<T, bool>) {
          return pcp::Json(v);
        } else {
          static_assert(std::is_same_v<T, std::vector<uint8_t>>);
          return pcp::Json(v);
        }
      },
      value);
}

SqlValue sql_from_json(const pcp::Json& json) {
  if (json.is_null()) {
    return std::monostate{};
  }
  if (json.is_boolean()) {
    return json.get<bool>();
  }
  if (json.is_number_integer()) {
    return json.get<int64_t>();
  }
  if (json.is_number_unsigned()) {
    const uint64_t u = json.get<uint64_t>();
    if (u <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
      return static_cast<int64_t>(u);
    }
    return static_cast<double>(u);
  }
  if (json.is_number_float()) {
    return json.get<double>();
  }
  if (json.is_string()) {
    return json.get<std::string>();
  }
  return json.dump();
}

std::string sql_value_debug_str(const SqlValue& value, std::size_t max_len) {
  std::string out = std::visit(
      [](const auto& v) -> std::string {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
          return "NULL";
        } else if constexpr (std::is_same_v<T, int64_t>) {
          return std::to_string(v);
        } else if constexpr (std::is_same_v<T, double>) {
          return format_double_classic(v);
        } else if constexpr (std::is_same_v<T, bool>) {
          return v ? "true" : "false";
        } else if constexpr (std::is_same_v<T, std::string>) {
          return "'" + v + "'";
        } else {
          static_assert(std::is_same_v<T, std::vector<uint8_t>>);
          return "<bytes len=" + std::to_string(v.size()) + ">";
        }
      },
      value);
  if (max_len > 3 && out.size() > max_len) {
    out.resize(max_len - 3);
    out += "...";
  }
  return out;
}

// ============================================================================
// Валидация SQL-идентификаторов и переписывание именованных параметров
// ============================================================================

bool is_valid_sql_identifier(std::string_view ident) noexcept {
  if (ident.empty() || ident.size() > 128) {
    return false;
  }
  if (!is_ident_start(static_cast<unsigned char>(ident[0]))) {
    return false;
  }
  for (std::size_t i = 1; i < ident.size(); ++i) {
    if (!is_ident_cont(static_cast<unsigned char>(ident[i]))) {
      return false;
    }
  }
  return true;
}

bool is_valid_sql_qualified_identifier(std::string_view ident) noexcept {
  if (ident.empty()) {
    return false;
  }
  const std::size_t dot = ident.find('.');
  if (dot == std::string_view::npos) {
    return is_valid_sql_identifier(ident);
  }
  if (ident.find('.', dot + 1) != std::string_view::npos) {
    return false;
  }
  return is_valid_sql_identifier(ident.substr(0, dot)) &&
         is_valid_sql_identifier(ident.substr(dot + 1));
}

void validate_sql_identifier(std::string_view ident,
                             std::string_view kind,
                             bool allow_qualified) {
  const bool ok = allow_qualified ? is_valid_sql_qualified_identifier(ident)
                                  : is_valid_sql_identifier(ident);
  if (!ok) {
    throw ProgrammingError("Invalid SQL " + std::string(kind) + ": '" +
                           std::string(ident) + "'");
  }
}

std::pair<std::string, SqlParams> rewrite_named_params_to_positional(
    std::string_view sql,
    const SqlNamedParams& named_params) {
  std::string out;
  out.reserve(sql.size());
  SqlParams positional;

  const std::size_t n = sql.size();
  std::size_t i = 0;

  while (i < n) {
    const char ch = sql[i];

    // Однострочный комментарий `-- ... \n`.
    if (ch == '-' && i + 1 < n && sql[i + 1] == '-') {
      while (i < n && sql[i] != '\n') {
        out.push_back(sql[i++]);
      }
      continue;
    }

    // Блочный комментарий `/* ... */` с поддержкой вложенности PostgreSQL.
    if (ch == '/' && i + 1 < n && sql[i + 1] == '*') {
      int depth = 1;
      out.push_back(sql[i++]);
      out.push_back(sql[i++]);
      while (i < n && depth > 0) {
        if (sql[i] == '/' && i + 1 < n && sql[i + 1] == '*') {
          ++depth;
          out.push_back(sql[i++]);
          out.push_back(sql[i++]);
        } else if (sql[i] == '*' && i + 1 < n && sql[i + 1] == '/') {
          --depth;
          out.push_back(sql[i++]);
          out.push_back(sql[i++]);
        } else {
          out.push_back(sql[i++]);
        }
      }
      continue;
    }

    // Строковый литерал в одинарных кавычках (включая E'...').
    if (ch == '\'' ||
        ((ch == 'E' || ch == 'e') && i + 1 < n && sql[i + 1] == '\'' &&
         (i == 0 || !is_ident_cont(static_cast<unsigned char>(sql[i - 1]))))) {
      const bool escape_str = (ch == 'E' || ch == 'e');
      if (escape_str) {
        out.push_back(sql[i++]);
      }
      out.push_back(sql[i++]);
      while (i < n) {
        if (escape_str && sql[i] == '\\' && i + 1 < n) {
          out.push_back(sql[i++]);
          out.push_back(sql[i++]);
        } else if (sql[i] == '\'') {
          out.push_back(sql[i++]);
          if (i < n && sql[i] == '\'') {
            out.push_back(sql[i++]);
          } else {
            break;
          }
        } else {
          out.push_back(sql[i++]);
        }
      }
      continue;
    }

    // Идентификатор в двойных кавычках `"..."`.
    if (ch == '"') {
      out.push_back(sql[i++]);
      while (i < n) {
        out.push_back(sql[i++]);
        if (sql[i - 1] == '"') {
          if (i < n && sql[i] == '"') {
            out.push_back(sql[i++]);
          } else {
            break;
          }
        }
      }
      continue;
    }

    // Dollar-quoted строка PostgreSQL `$$...$$` или `$tag$...$tag$`.
    if (ch == '$') {
      std::size_t tag_len = 0;
      if (i + 1 < n && sql[i + 1] == '$') {
        tag_len = 2;
      } else if (i + 1 < n &&
                 is_ident_start(static_cast<unsigned char>(sql[i + 1]))) {
        std::size_t j = i + 2;
        while (j < n && is_ident_cont(static_cast<unsigned char>(sql[j]))) {
          ++j;
        }
        if (j < n && sql[j] == '$') {
          tag_len = (j - i) + 1;
        }
      }
      if (tag_len > 0) {
        const std::string_view tag = sql.substr(i, tag_len);
        out.append(tag);
        i += tag_len;
        const std::size_t close_pos = sql.find(tag, i);
        if (close_pos == std::string_view::npos) {
          out.append(sql.substr(i));
          break;
        }
        out.append(sql.substr(i, (close_pos - i) + tag_len));
        i = close_pos + tag_len;
        continue;
      }
    }

    // Именованный параметр формата `%(name)s`.
    if (ch == '%' && i + 1 < n && sql[i + 1] == '(') {
      const std::size_t close_paren = sql.find(")s", i + 2);
      if (close_paren != std::string_view::npos) {
        const std::string key(sql.substr(i + 2, close_paren - (i + 2)));
        const auto it = named_params.find(key);
        if (it == named_params.end()) {
          throw ProgrammingError("Missing named SQL parameter: '" + key + "'");
        }
        out.push_back('?');
        positional.push_back(it->second);
        i = close_paren + 2;
        continue;
      }
    }

    // Приведение типа PostgreSQL `::type` — не является именованным параметром.
    if (ch == ':' && i + 1 < n && sql[i + 1] == ':') {
      out.push_back(':');
      out.push_back(':');
      i += 2;
      continue;
    }

    // Именованный параметр формата `:name`.
    if (ch == ':' && i + 1 < n &&
        is_ident_start(static_cast<unsigned char>(sql[i + 1]))) {
      std::size_t j = i + 2;
      while (j < n && is_ident_cont(static_cast<unsigned char>(sql[j]))) {
        ++j;
      }
      const std::string key(sql.substr(i + 1, j - (i + 1)));
      const auto it = named_params.find(key);
      if (it == named_params.end()) {
        throw ProgrammingError("Missing named SQL parameter: '" + key + "'");
      }
      out.push_back('?');
      positional.push_back(it->second);
      i = j;
      continue;
    }

    out.push_back(sql[i++]);
  }

  return {std::move(out), std::move(positional)};
}

// ============================================================================
// DbError
// ============================================================================

DbError::DbError(const std::string& msg,
                 std::optional<std::string> pgcode_in,
                 int sqlite_code_in,
                 int sqlite_extended_code_in)
    : std::runtime_error(msg),
      pgcode(std::move(pgcode_in)),
      sqlite_code(sqlite_code_in),
      sqlite_extended_code(sqlite_extended_code_in) {}

// ============================================================================
// Методы по умолчанию для Cursor и Connection
// ============================================================================

void Cursor::execute_named(std::string_view sql, const SqlNamedParams& params) {
  auto [rewritten_sql, positional] =
      rewrite_named_params_to_positional(sql, params);
  execute(rewritten_sql, positional);
}

void Cursor::executemany(std::string_view sql,
                         const std::vector<SqlParams>& param_sets) {
  for (const auto& params : param_sets) {
    execute(sql, params);
  }
}

std::optional<SqlNamedRow> Cursor::fetchone_named() {
  auto row_opt = fetchone();
  if (!row_opt.has_value()) {
    return std::nullopt;
  }
  const auto& cols = description();
  SqlRow row = std::move(*row_opt);
  SqlNamedRow named;
  named.reserve(row.size());
  for (std::size_t i = 0; i < row.size(); ++i) {
    const std::string col_name =
        (i < cols.size() && !cols[i].name.empty())
            ? cols[i].name
            : ("col_" + std::to_string(i));
    named.emplace(col_name, std::move(row[i]));
  }
  return named;
}

std::vector<SqlNamedRow> Cursor::fetchall_named() {
  auto rows = fetchall();
  const auto& cols = description();
  std::vector<SqlNamedRow> result;
  result.reserve(rows.size());
  for (auto& row : rows) {
    SqlNamedRow named;
    named.reserve(row.size());
    for (std::size_t i = 0; i < row.size(); ++i) {
      const std::string col_name =
          (i < cols.size() && !cols[i].name.empty())
              ? cols[i].name
              : ("col_" + std::to_string(i));
      named.emplace(col_name, std::move(row[i]));
    }
    result.push_back(std::move(named));
  }
  return result;
}

void Connection::savepoint(std::string_view name) {
  validate_sql_identifier(name, "savepoint");
  execute("SAVEPOINT " + std::string(name));
}

void Connection::release_savepoint(std::string_view name) {
  validate_sql_identifier(name, "savepoint");
  execute("RELEASE SAVEPOINT " + std::string(name));
}

void Connection::rollback_to_savepoint(std::string_view name) {
  validate_sql_identifier(name, "savepoint");
  execute("ROLLBACK TO SAVEPOINT " + std::string(name));
}

void Connection::execute(std::string_view sql, const SqlParams& params) {
  auto cur = cursor();
  cur->execute(sql, params);
  cur->close();
}

void Connection::executescript(std::string_view script) {
  auto cur = cursor();
  cur->executescript(script);
  cur->close();
}

// ============================================================================
// ScopedTransaction и ScopedSavepoint
// ============================================================================

ScopedTransaction::ScopedTransaction(Connection& conn) noexcept
    : conn_(conn), initial_uncaught_exceptions_(std::uncaught_exceptions()) {}

ScopedTransaction::~ScopedTransaction() noexcept {
  if (finished_) {
    return;
  }
  try {
    if (std::uncaught_exceptions() == initial_uncaught_exceptions_) {
      conn_.commit();
    } else {
      conn_.rollback();
    }
  } catch (...) {
  }
}

void ScopedTransaction::commit() {
  if (!finished_) {
    finished_ = true;
    conn_.commit();
  }
}

void ScopedTransaction::rollback() {
  if (!finished_) {
    finished_ = true;
    conn_.rollback();
  }
}

ScopedSavepoint::ScopedSavepoint(Connection& conn, std::string name)
    : conn_(conn),
      name_(std::move(name)),
      initial_uncaught_exceptions_(std::uncaught_exceptions()) {
  conn_.savepoint(name_);
}

ScopedSavepoint::~ScopedSavepoint() noexcept {
  if (finished_) {
    return;
  }
  try {
    if (std::uncaught_exceptions() == initial_uncaught_exceptions_) {
      conn_.release_savepoint(name_);
    } else {
      conn_.rollback_to_savepoint(name_);
    }
  } catch (...) {
  }
}

void ScopedSavepoint::release() {
  if (!finished_) {
    finished_ = true;
    conn_.release_savepoint(name_);
  }
}

void ScopedSavepoint::rollback() {
  if (!finished_) {
    finished_ = true;
    conn_.rollback_to_savepoint(name_);
  }
}

// ============================================================================
// DatabaseEngine и фабрика create_engine()
// ============================================================================

DatabaseEngine::DatabaseEngine(config::DatabaseConnectionConfig database_config)
    : config_(std::move(database_config)) {}

void DatabaseEngine::execute_script_file(
    Cursor& cursor,
    const std::filesystem::path& filepath) const {
  std::ifstream file(filepath, std::ios::in | std::ios::binary);
  if (!file.is_open()) {
    throw std::runtime_error("Failed to open SQL script file: " +
                             filepath.string());
  }
  std::ostringstream buffer;
  buffer << file.rdbuf();
  execute_script(cursor, buffer.str());
}

std::string DatabaseEngine::replace_auto_increment_placeholder(
    std::string_view script,
    std::string_view replacement) {
  std::string result;
  result.reserve(script.size());

  std::size_t pos = 0;
  while (pos < script.size()) {
    const std::size_t found =
        script.find(AUTO_INCREMENT_PRIMARY_KEYPLACEHOLDER, pos);
    if (found == std::string_view::npos) {
      result.append(script.substr(pos));
      break;
    }
    result.append(script.substr(pos, found - pos));
    result.append(replacement);
    pos = found + AUTO_INCREMENT_PRIMARY_KEYPLACEHOLDER.size();
  }
  return result;
}

std::unique_ptr<DatabaseEngine> create_engine(
    const config::DatabaseConnectionConfig& database_config) {
  std::string name = database_config.engine;
  if (name.empty() && database_config.config.is_object() &&
      database_config.config.contains("name") &&
      database_config.config["name"].is_string()) {
    name = database_config.config["name"].get<std::string>();
  }

  if (name == "sqlite3") {
    return std::make_unique<engines::Sqlite3Engine>(database_config);
  }

  if (name == "psycopg2" || name == "postgresql") {
    return std::make_unique<engines::PostgresEngine>(database_config);
  }

  throw std::runtime_error("Unsupported database engine '" + name + "'");
}

}  // namespace pcp::storage
