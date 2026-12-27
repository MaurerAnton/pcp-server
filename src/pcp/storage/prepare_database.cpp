#include "pcp/storage/prepare_database.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/types/types.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <limits>
#include <map>
#include <sstream>
#include <unordered_map>

namespace pcp::storage {

namespace {

// Встроенная копия synapse/storage/schema/common/schema_version.sql
// (используется как резерв, если schema_version.sql отсутствует на диске).
inline constexpr std::string_view kEmbeddedSchemaVersionSql = R"SQL(
CREATE TABLE IF NOT EXISTS schema_version(
    Lock CHAR(1) NOT NULL DEFAULT 'X' UNIQUE,
    version INTEGER NOT NULL,
    upgraded BOOL NOT NULL,
    CHECK (Lock='X')
);

CREATE TABLE IF NOT EXISTS schema_compat_version(
    Lock CHAR(1) NOT NULL DEFAULT 'X' UNIQUE,
    compat_version INTEGER NOT NULL,
    CHECK (Lock='X')
);

CREATE TABLE IF NOT EXISTS applied_schema_deltas(
    version INTEGER NOT NULL,
    file TEXT NOT NULL,
    UNIQUE(version, file)
);

CREATE TABLE IF NOT EXISTS applied_module_schemas(
    module_name TEXT NOT NULL,
    file TEXT NOT NULL,
    UNIQUE(module_name, file)
);
)SQL";

struct DirectoryListing {
  // file_name идёт первым для точного совпадения порядка сортировки с _DirectoryListing в Python.
  std::string file_name;
  std::filesystem::path absolute_path;

  [[nodiscard]] bool operator<(const DirectoryListing& other) const {
    if (file_name != other.file_name) {
      return file_name < other.file_name;
    }
    return absolute_path.string() < other.absolute_path.string();
  }
};

std::string trim_whitespace(std::string_view sv) {
  std::size_t start = 0;
  while (start < sv.size() &&
         std::isspace(static_cast<unsigned char>(sv[start])) != 0) {
    ++start;
  }
  std::size_t end = sv.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(sv[end - 1])) != 0) {
    --end;
  }
  return std::string(sv.substr(start, end - start));
}

bool ends_with(std::string_view str, std::string_view suffix) noexcept {
  return str.size() >= suffix.size() &&
         str.substr(str.size() - suffix.size()) == suffix;
}

// Строго разбирает неотрицательное целое число (имя каталога версии схемы).
std::optional<int> parse_version_dir_name(std::string_view name) noexcept {
  if (name.empty()) {
    return std::nullopt;
  }
  int value = 0;
  for (const char ch : name) {
    if (ch < '0' || ch > '9') {
      return std::nullopt;
    }
    const int digit = ch - '0';
    if (value > (std::numeric_limits<int>::max() - digit) / 10) {
      return std::nullopt;
    }
    value = value * 10 + digit;
  }
  return value;
}

// Разделяет имя файла на (root_name, ext) по правилам Python os.path.splitext.
std::pair<std::string, std::string> split_ext(std::string_view file_name) {
  const std::size_t dot = file_name.rfind('.');
  if (dot == std::string_view::npos || dot == 0) {
    return {std::string(file_name), ""};
  }
  // Если имя состоит только из ведущих точек (например, "..foo"), как в Python splitext.
  bool all_dots_before = true;
  for (std::size_t i = 0; i < dot; ++i) {
    if (file_name[i] != '.') {
      all_dots_before = false;
      break;
    }
  }
  if (all_dots_before) {
    return {std::string(file_name), ""};
  }
  return {std::string(file_name.substr(0, dot)),
          std::string(file_name.substr(dot))};
}

// Дедуплицирует список баз данных (исключая "common", которая добавляется автоматически).
std::vector<std::string> normalize_databases_list(
    const std::vector<std::string>& databases) {
  std::vector<std::string> result;
  std::unordered_set<std::string> seen;
  for (const auto& db : databases) {
    if (db.empty() || db == "common") {
      continue;
    }
    if (seen.insert(db).second) {
      result.push_back(db);
    }
  }
  return result;
}

std::string format_databases_repr(const std::vector<std::string>& databases) {
  std::string out = "(";
  for (std::size_t i = 0; i < databases.size(); ++i) {
    if (i > 0) {
      out += ", ";
    }
    out += "'" + databases[i] + "'";
  }
  out.push_back(')');
  return out;
}

std::string format_outdated_worker_error(int expected_ver, int actual_ver) {
  return "Expected database schema version " + std::to_string(expected_ver) +
         " but got " + std::to_string(actual_ver) +
         ": run the main synapse process to upgrade the database schema before "
         "starting worker processes.";
}

std::string format_unapplied_delta_worker_error(std::string_view rel_path) {
  return "Database schema delta " + std::string(rel_path) +
         " has not been applied: run the main synapse process to upgrade the "
         "database schema before starting worker processes.";
}

std::filesystem::path resolve_schema_dir(
    const std::filesystem::path& explicit_dir) {
  if (!explicit_dir.empty()) {
    return explicit_dir;
  }
  return default_schema_path();
}

void upgrade_existing_database(
    LoggingTransaction& cur,
    const SchemaState& current_schema_state,
    const DatabaseEngine& database_engine,
    const config::HomeServerConfig* config,
    const std::vector<std::string>& databases,
    const PrepareDatabaseOptions& options,
    const std::filesystem::path& schema_dir,
    bool is_empty) {
  auto log = pcp::logging::get_logger("synapse.storage.prepare_database");

  if (is_empty) {
    if (!current_schema_state.applied_deltas.empty()) {
      throw PrepareDatabaseException(
          "Empty database unexpectedly has applied_deltas");
    }
  } else {
    if (config == nullptr) {
      throw std::invalid_argument(
          "config==nullptr in upgrade_existing_database for non-empty database");
    }
  }

  const bool is_worker =
      (config != nullptr && config->worker.worker_app.has_value());

  // Воркеры не имеют права обновлять схему БД — отказываем при устаревшей версии.
  if (is_worker && current_schema_state.current_version < SCHEMA_VERSION) {
    throw UpgradeDatabaseException(format_outdated_worker_error(
        SCHEMA_VERSION, current_schema_state.current_version));
  }

  if (current_schema_state.compat_version.has_value() &&
      *current_schema_state.compat_version > SCHEMA_VERSION) {
    throw std::invalid_argument(
        "Cannot use this database as it is too new for the server to understand");
  }

  // Перед применением миграций на существующей main-БД проверяем совпадение server_name.
  if (!is_empty && options.run_pre_upgrade_check && config != nullptr) {
    const bool has_main =
        std::find(databases.begin(), databases.end(), "main") != databases.end();
    if (has_main) {
      check_database_before_upgrade(cur, database_engine, *config);
    }
  }

  // Обновляем schema_compat_version до начала миграций, чтобы предотвратить
  // запуск более старого кода против обновляемой базы данных.
  if (!current_schema_state.compat_version.has_value() ||
      *current_schema_state.compat_version < SCHEMA_COMPAT_VERSION) {
    cur.execute("DELETE FROM schema_compat_version");
    cur.execute(
        "INSERT INTO schema_compat_version(compat_version) VALUES (?)",
        {SqlValue(static_cast<int64_t>(SCHEMA_COMPAT_VERSION))});
  }

  int start_ver = current_schema_state.current_version;
  // Если версия получена из full_schema, дельты для этой же версии не применяем.
  if (!current_schema_state.upgraded) {
    start_ver += 1;
  }

  const std::string specific_engine_extension =
      database_engine.is_postgres() ? ".postgres" : ".sqlite";

  for (int v = start_ver; v <= SCHEMA_VERSION; ++v) {
    if (!is_worker) {
      log->infof("Applying schema deltas for v%d", v);
      cur.execute("DELETE FROM schema_version");
      cur.execute(
          "INSERT INTO schema_version (version, upgraded) VALUES (?, ?)",
          {SqlValue(static_cast<int64_t>(v)), SqlValue(true)});
    } else {
      log->infof("Checking schema deltas for v%d", v);
    }

    const std::string ver_str = std::to_string(v);
    std::vector<std::filesystem::path> directories;
    directories.reserve(1 + databases.size());
    directories.push_back(schema_dir / "common" / "delta" / ver_str);
    for (const auto& db : databases) {
      directories.push_back(schema_dir / db / "delta" / ver_str);
    }

    std::unordered_map<std::string, int> file_name_counter;
    std::vector<DirectoryListing> directory_entries;

    for (const auto& directory : directories) {
      log->debugf("Looking for schema deltas in %s", directory.string().c_str());

      std::error_code ec;
      const bool exists = std::filesystem::exists(directory, ec);
      if (ec) {
        throw UpgradeDatabaseException(
            "Could not open delta dir for version " + ver_str + ": " +
            directory.string());
      }
      if (!exists) {
        continue;
      }

      std::filesystem::directory_iterator it(directory, ec);
      if (ec) {
        throw UpgradeDatabaseException(
            "Could not open delta dir for version " + ver_str + ": " +
            directory.string());
      }

      for (const auto& entry : it) {
        const std::string file_name = entry.path().filename().string();
        directory_entries.push_back(DirectoryListing{file_name, entry.path()});
        file_name_counter[file_name] += 1;
      }
    }

    // Проверяем отсутствие одноимённых файлов дельт в одной версии схемы.
    std::vector<std::string> duplicates;
    for (const auto& [file_name, count] : file_name_counter) {
      if (count > 1) {
        duplicates.push_back(file_name);
      }
    }
    if (!duplicates.empty()) {
      std::sort(duplicates.begin(), duplicates.end());
      std::string joined;
      for (std::size_t i = 0; i < duplicates.size(); ++i) {
        if (i > 0) {
          joined += ", ";
        }
        joined += duplicates[i];
      }
      throw PrepareDatabaseException(
          "Found multiple delta files with the same name in v" + ver_str +
          ": {" + joined + "}");
    }

    // Сортируем дельты для детерминированного порядка применения на всех ФС.
    std::sort(directory_entries.begin(), directory_entries.end());

    for (const auto& entry : directory_entries) {
      const std::string& file_name = entry.file_name;
      const std::string relative_path = ver_str + "/" + file_name;
      const std::filesystem::path& absolute_path = entry.absolute_path;

      log->debugf("Found file: %s (%s)",
                  relative_path.c_str(),
                  absolute_path.string().c_str());

      if (current_schema_state.applied_deltas.contains(relative_path)) {
        continue;
      }

      const auto [root_name, ext] = split_ext(file_name);

      if (ext == ".pyc" || file_name == "__pycache__") {
        continue;
      } else if (ext == ".py") {
        if (is_worker) {
          throw PrepareDatabaseException(
              format_unapplied_delta_worker_error(relative_path));
        }
        const auto handler_it = options.native_deltas.find(relative_path);
        if (handler_it == options.native_deltas.end()) {
          log->warningf(
              "Skipping Python schema delta without registered native handler: %s",
              relative_path.c_str());
          continue;
        }
        const auto& handler = handler_it->second;
        if (handler.run_create) {
          log->infof("Running %s:run_create", relative_path.c_str());
          handler.run_create(cur, database_engine);
        }
        if (!is_empty && handler.run_upgrade && config != nullptr) {
          log->infof("Running %s:run_upgrade", relative_path.c_str());
          handler.run_upgrade(cur, database_engine, *config);
        }
      } else if (ext == ".sql") {
        if (is_worker) {
          throw PrepareDatabaseException(
              format_unapplied_delta_worker_error(relative_path));
        }
        log->infof("Applying schema %s", relative_path.c_str());
        database_engine.execute_script_file(cur, absolute_path);
      } else if (ext == specific_engine_extension && ends_with(root_name, ".sql")) {
        if (is_worker) {
          throw PrepareDatabaseException(
              format_unapplied_delta_worker_error(relative_path));
        }
        log->infof("Applying engine-specific schema %s", relative_path.c_str());
        database_engine.execute_script_file(cur, absolute_path);
      } else if ((ext == ".sqlite" || ext == ".postgres") &&
                 ends_with(root_name, ".sql")) {
        // Дельта предназначена для другого движка СУБД — пропускаем.
        continue;
      } else {
        log->warningf(
            "Found directory entry that did not end in .py or .sql: %s",
            relative_path.c_str());
        continue;
      }

      // Фиксируем применение дельта-файла в applied_schema_deltas.
      cur.execute(
          "INSERT INTO applied_schema_deltas (version, file) VALUES (?, ?)",
          {SqlValue(static_cast<int64_t>(v)), SqlValue(relative_path)});
    }
  }

  log->info("Schema now up to date");
}

void setup_new_database(LoggingTransaction& cur,
                        const DatabaseEngine& database_engine,
                        const std::vector<std::string>& databases,
                        const PrepareDatabaseOptions& options,
                        const std::filesystem::path& schema_dir) {
  auto log = pcp::logging::get_logger("synapse.storage.prepare_database");

  // Проверяем корректность конфигурации новой БД (например, COLLATE/CTYPE = 'C' для Postgres).
  database_engine.check_new_database(cur);

  const std::filesystem::path full_schemas_dir =
      schema_dir / "common" / "full_schemas";
  std::error_code ec;
  if (!std::filesystem::is_directory(full_schemas_dir, ec)) {
    throw PrepareDatabaseException(
        "Could not find common full_schemas directory: " +
        full_schemas_dir.string());
  }

  std::vector<int> valid_versions;
  for (const auto& entry : std::filesystem::directory_iterator(full_schemas_dir, ec)) {
    const auto ver_opt = parse_version_dir_name(entry.path().filename().string());
    if (ver_opt.has_value() && *ver_opt <= SCHEMA_VERSION) {
      valid_versions.push_back(*ver_opt);
    }
  }
  if (ec || valid_versions.empty()) {
    throw PrepareDatabaseException(
        "Could not find a suitable base set of full schemas");
  }

  const int max_current_ver =
      *std::max_element(valid_versions.begin(), valid_versions.end());
  const std::string ver_str = std::to_string(max_current_ver);
  log->debugf("Initialising schema v%d", max_current_ver);

  std::vector<std::filesystem::path> directories;
  directories.reserve(1 + databases.size());
  directories.push_back(full_schemas_dir / ver_str);
  for (const auto& db : databases) {
    directories.push_back(schema_dir / db / "full_schemas" / ver_str);
  }

  std::vector<DirectoryListing> directory_entries;
  for (const auto& directory : directories) {
    std::error_code dir_ec;
    if (!std::filesystem::is_directory(directory, dir_ec)) {
      throw PrepareDatabaseException(
          "Could not open full_schemas directory: " + directory.string());
    }
    for (const auto& entry : std::filesystem::directory_iterator(directory, dir_ec)) {
      directory_entries.push_back(
          DirectoryListing{entry.path().filename().string(), entry.path()});
    }
    if (dir_ec) {
      throw PrepareDatabaseException(
          "Failed reading full_schemas directory: " + directory.string());
    }
  }

  const std::string specific_suffix =
      database_engine.is_postgres() ? ".sql.postgres" : ".sql.sqlite";

  std::sort(directory_entries.begin(), directory_entries.end());
  for (const auto& entry : directory_entries) {
    if (ends_with(entry.file_name, ".sql") ||
        ends_with(entry.file_name, specific_suffix)) {
      log->debugf("Applying schema %s", entry.absolute_path.string().c_str());
      database_engine.execute_script_file(cur, entry.absolute_path);
    }
  }

  cur.execute(
      "INSERT INTO schema_version (version, upgraded) VALUES (?, ?)",
      {SqlValue(static_cast<int64_t>(max_current_ver)), SqlValue(false)});

  SchemaState initial_state;
  initial_state.current_version = max_current_ver;
  initial_state.compat_version = std::nullopt;
  initial_state.upgraded = false;

  upgrade_existing_database(cur,
                            initial_state,
                            database_engine,
                            /*config=*/nullptr,
                            databases,
                            options,
                            schema_dir,
                            /*is_empty=*/true);
}

}  // namespace

// ============================================================================
// Публичный API prepare_database
// ============================================================================

std::filesystem::path default_schema_path() {
  if (const char* env_dir = std::getenv("PCP_SCHEMA_DIR");
      env_dir != nullptr && env_dir[0] != '\0') {
    std::filesystem::path p(env_dir);
    std::error_code ec;
    if (std::filesystem::is_directory(p, ec)) {
      return p;
    }
  }

#ifdef PCP_SCHEMA_DIR
  {
    std::filesystem::path compiled(PCP_SCHEMA_DIR);
    std::error_code ec;
    if (std::filesystem::is_directory(compiled, ec)) {
      return compiled;
    }
  }
#endif

  return std::filesystem::path("src/pcp/storage/schema");
}

std::string_view embedded_schema_version_sql() noexcept {
  return kEmbeddedSchemaVersionSql;
}

std::vector<std::string> get_statements(std::istream& input) {
  std::vector<std::string> result;
  std::string statement_buffer;
  bool in_comment = false;

  std::string raw_line;
  while (std::getline(input, raw_line)) {
    std::string line = trim_whitespace(raw_line);

    if (in_comment) {
      const std::size_t end_pos = line.find("*/");
      if (end_pos == std::string::npos) {
        continue;
      }
      line = line.substr(end_pos + 2);
      in_comment = false;
    }

    // Удаляем все встроенные блочные комментарии `/* ... */` на текущей строке.
    for (;;) {
      const std::size_t open_pos = line.find("/*");
      if (open_pos == std::string::npos) {
        break;
      }
      const std::size_t close_pos = line.find("*/", open_pos + 2);
      if (close_pos == std::string::npos) {
        line.erase(open_pos);
        in_comment = true;
        break;
      }
      line.replace(open_pos, (close_pos + 2) - open_pos, " ");
    }

    // Удаляем однострочные комментарии `--` и `//` (как в prepare_database.py:655-656).
    if (const std::size_t dash_pos = line.find("--");
        dash_pos != std::string::npos) {
      line.erase(dash_pos);
    }
    if (const std::size_t slash_pos = line.find("//");
        slash_pos != std::string::npos) {
      line.erase(slash_pos);
    }

    // Разбиваем по всем `;`: первая часть склеивается с буфером, последняя идёт в буфер.
    std::vector<std::string> parts;
    std::size_t pos = 0;
    for (;;) {
      const std::size_t semi = line.find(';', pos);
      if (semi == std::string::npos) {
        parts.push_back(line.substr(pos));
        break;
      }
      parts.push_back(line.substr(pos, semi - pos));
      pos = semi + 1;
    }

    if (!parts.empty()) {
      const std::string buf_trimmed = trim_whitespace(statement_buffer);
      const std::string first_trimmed = trim_whitespace(parts[0]);
      if (buf_trimmed.empty()) {
        parts[0] = first_trimmed;
      } else if (first_trimmed.empty()) {
        parts[0] = buf_trimmed;
      } else {
        parts[0] = buf_trimmed + " " + first_trimmed;
      }

      for (std::size_t i = 0; i + 1 < parts.size(); ++i) {
        std::string stmt = trim_whitespace(parts[i]);
        if (!stmt.empty()) {
          result.push_back(std::move(stmt));
        }
      }
      statement_buffer = trim_whitespace(parts.back());
    }
  }

  return result;
}

std::vector<std::string> get_statements(std::string_view sql) {
  std::istringstream iss{std::string(sql)};
  return get_statements(iss);
}

void execute_statements_from_stream(Cursor& cur, std::istream& input) {
  for (const auto& statement : get_statements(input)) {
    if (!statement.empty()) {
      cur.execute(statement);
    }
  }
}

void executescript_file(Cursor& txn,
                        const std::filesystem::path& sql_file_path) {
  std::ifstream file(sql_file_path, std::ios::in);
  if (!file.is_open()) {
    throw PrepareDatabaseException("Failed to open SQL file: " +
                                   sql_file_path.string());
  }
  execute_statements_from_stream(txn, file);
}

void check_database_before_upgrade(Cursor& cur,
                                   const DatabaseEngine& /*database_engine*/,
                                   const config::HomeServerConfig& config) {
  auto log = pcp::logging::get_logger("synapse.storage.databases.main");
  log->info("Checking database for consistency with configuration...");

  if (config.server.server_name.empty()) {
    return;
  }

  cur.execute("SELECT name FROM users LIMIT 1");
  const auto rows = cur.fetchall();
  if (rows.empty() || rows[0].empty()) {
    return;
  }

  const std::string user_id = sql_as_str(rows[0][0]);
  const std::string user_domain = pcp::types::get_domain_from_id(user_id);
  if (user_domain == config.server.server_name) {
    return;
  }

  throw PrepareDatabaseException(
      "Found users in database not native to " + config.server.server_name +
      "!\nYou cannot change a synapse server_name after it's been configured");
}

std::optional<SchemaState> get_or_create_schema_state(
    Cursor& txn,
    const DatabaseEngine& database_engine,
    const std::filesystem::path& schema_dir_in) {
  const std::filesystem::path schema_dir = resolve_schema_dir(schema_dir_in);
  const std::filesystem::path sql_path =
      schema_dir / "common" / "schema_version.sql";

  std::error_code ec;
  if (std::filesystem::is_regular_file(sql_path, ec)) {
    database_engine.execute_script_file(txn, sql_path);
  } else {
    database_engine.execute_script(txn, kEmbeddedSchemaVersionSql);
  }

  txn.execute("SELECT version, upgraded FROM schema_version");
  const auto version_row = txn.fetchone();
  if (!version_row.has_value() || version_row->size() < 2) {
    // Новая (пустая) база данных.
    return std::nullopt;
  }

  SchemaState state;
  state.current_version = static_cast<int>(sql_as_int((*version_row)[0]));
  state.upgraded = sql_as_bool((*version_row)[1]);

  txn.execute("SELECT compat_version FROM schema_compat_version");
  const auto compat_row = txn.fetchone();
  if (compat_row.has_value() && !compat_row->empty() &&
      !sql_is_null((*compat_row)[0])) {
    state.compat_version = static_cast<int>(sql_as_int((*compat_row)[0]));
  }

  txn.execute(
      "SELECT file FROM applied_schema_deltas WHERE version >= ?",
      {SqlValue(static_cast<int64_t>(state.current_version))});
  const auto delta_rows = txn.fetchall();
  state.applied_deltas.reserve(delta_rows.size());
  for (const auto& row : delta_rows) {
    if (!row.empty()) {
      state.applied_deltas.insert(sql_as_str(row[0]));
    }
  }

  return state;
}

void apply_module_schema_files(Cursor& cur,
                               const DatabaseEngine& /*database_engine*/,
                               const std::string& modname,
                               const std::vector<ModuleSchemaFile>& files) {
  auto log = pcp::logging::get_logger("synapse.storage.prepare_database");

  cur.execute(
      "SELECT file FROM applied_module_schemas WHERE module_name = ?",
      {SqlValue(modname)});
  const auto rows = cur.fetchall();
  std::unordered_set<std::string> applied_deltas;
  applied_deltas.reserve(rows.size());
  for (const auto& row : rows) {
    if (!row.empty()) {
      applied_deltas.insert(sql_as_str(row[0]));
    }
  }

  for (const auto& file : files) {
    if (applied_deltas.contains(file.name)) {
      continue;
    }

    const auto [root_name, ext] = split_ext(file.name);
    (void)root_name;
    if (ext != ".sql") {
      throw PrepareDatabaseException(
          "only .sql files are currently supported for module schemas");
    }

    log->infof("applying schema %s for %s", file.name.c_str(), modname.c_str());
    std::istringstream stream(file.sql_content);
    execute_statements_from_stream(cur, stream);

    cur.execute(
        "INSERT INTO applied_module_schemas (module_name, file) VALUES (?, ?)",
        {SqlValue(modname), SqlValue(file.name)});
    applied_deltas.insert(file.name);
  }
}

void prepare_database(LoggingDatabaseConnection& db_conn,
                      const DatabaseEngine& database_engine,
                      const config::HomeServerConfig* config,
                      const std::vector<std::string>& databases_in,
                      const PrepareDatabaseOptions& options) {
  auto log = pcp::logging::get_logger("synapse.storage.prepare_database");
  const std::filesystem::path schema_dir = resolve_schema_dir(options.schema_dir);
  const std::vector<std::string> databases =
      normalize_databases_list(databases_in);
  const std::string db_repr = format_databases_repr(databases);

  try {
    auto cur = db_conn.logging_cursor("prepare_database");

    // Как в prepare_database.py:129-132: SQLite не открывает транзакцию на DDL/SELECT,
    // а PostgreSQL — в режиме autocommit, поэтому запускаем BEGIN TRANSACTION явно.
    if (database_engine.is_sqlite() ||
        (database_engine.is_postgres() && db_conn.autocommit())) {
      cur->execute("BEGIN TRANSACTION");
    }

    log->infof("%s: Checking existing schema version", db_repr.c_str());
    const auto version_info =
        get_or_create_schema_state(*cur, database_engine, schema_dir);

    if (version_info.has_value()) {
      log->infof("%s: Existing schema is %d (+%zu deltas)",
                 db_repr.c_str(),
                 version_info->current_version,
                 version_info->applied_deltas.size());

      if (config == nullptr) {
        throw std::invalid_argument(
            "config==None in prepare_database, but database is not empty");
      }

      upgrade_existing_database(*cur,
                                *version_info,
                                database_engine,
                                config,
                                databases,
                                options,
                                schema_dir,
                                /*is_empty=*/false);
    } else {
      log->infof("%s: Initialising new database", db_repr.c_str());

      if (config != nullptr && config->worker.worker_app.has_value()) {
        throw UpgradeDatabaseException(
            std::string(EMPTY_DATABASE_ON_WORKER_ERROR));
      }

      setup_new_database(*cur, database_engine, databases, options, schema_dir);
    }

    if (config != nullptr) {
      for (const auto& [modname, files] : options.module_schemas) {
        apply_module_schema_files(*cur, database_engine, modname, files);
      }
    }

    cur->close();
    db_conn.commit();
  } catch (...) {
    try {
      if (!db_conn.is_closed()) {
        db_conn.rollback();
      }
    } catch (...) {
    }
    throw;
  }
}

void prepare_database(Connection& db_conn,
                      const DatabaseEngine& database_engine,
                      const config::HomeServerConfig* config,
                      const std::vector<std::string>& databases,
                      const PrepareDatabaseOptions& options) {
  const std::string server_name =
      (config != nullptr) ? config->server.server_name : "";
  LoggingDatabaseConnection logging_conn(
      db_conn, database_engine, "prepare_database", server_name);
  prepare_database(logging_conn, database_engine, config, databases, options);
}

}  // namespace pcp::storage
