#include "pcp/scripts/port_db.hpp"

// Реализация утилиты потокового переноса базы данных SQLite3 -> PostgreSQL PCP Server
// (перевод synapse/_scripts/synapse_port_db.py Matrix Synapse v1.167.1).

#include "pcp/config/base.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/storage/engines/postgres.hpp"
#include "pcp/storage/engines/sqlite.hpp"

#include <yaml-cpp/yaml.h>

#include <sys/ioctl.h>
#include <termios.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <sstream>
#include <stdexcept>

namespace pcp::scripts {

namespace {

constexpr std::string_view kPortDbLogFormat =
    "%(asctime)s - %(name)s - %(lineno)d - %(levelname)s - %(message)s";

// Проверяет имя последовательности, возвращённое PostgreSQL (допускает schema.name и кавычки,
// запрещает управляющие символы, разделители инструкций и комментарии SQL).
void validate_sequence_name(std::string_view seq_name) {
  if (seq_name.empty() || seq_name.size() > 260) {
    throw pcp::storage::ProgrammingError(
        "Invalid PostgreSQL sequence name: '" + std::string(seq_name) + "'");
  }
  for (std::size_t i = 0; i < seq_name.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(seq_name[i]);
    const bool allowed =
        (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '_' || c == '.' || c == '"' || c == '$';
    if (!allowed) {
      throw pcp::storage::ProgrammingError(
          "Unsafe character in PostgreSQL sequence name: '" +
          std::string(seq_name) + "'");
    }
  }
}

// Преобразует произвольное SqlValue в bool с семантикой Python bool(col).
[[nodiscard]] bool python_bool_cast(const pcp::storage::SqlValue& col) noexcept {
  if (std::holds_alternative<std::monostate>(col)) {
    return false;
  }
  if (const auto* b = std::get_if<bool>(&col)) {
    return *b;
  }
  if (const auto* i = std::get_if<std::int64_t>(&col)) {
    return *i != 0;
  }
  if (const auto* d = std::get_if<double>(&col)) {
    return *d != 0.0;
  }
  if (const auto* s = std::get_if<std::string>(&col)) {
    return !s->empty();
  }
  if (const auto* bytes = std::get_if<std::vector<std::uint8_t>>(&col)) {
    return !bytes->empty();
  }
  return false;
}

// Форматирует секунды как "MMm SSs" (аналог "%02dm %02ds" % divmod(duration, 60)).
[[nodiscard]] std::string format_minutes_seconds(std::int64_t total_seconds) {
  if (total_seconds < 0) {
    total_seconds = 0;
  }
  const std::int64_t minutes = total_seconds / 60;
  const std::int64_t seconds = total_seconds % 60;
  char buf[48];
  std::snprintf(buf,
                sizeof(buf),
                "%02lldm %02llds",
                static_cast<long long>(minutes),
                static_cast<long long>(seconds));
  return std::string(buf);
}

// Извлекает имена столбцов из метаданных курсора description().
[[nodiscard]] std::vector<std::string> extract_headers(
    const pcp::storage::Cursor& cursor) {
  std::vector<std::string> headers;
  const auto& desc = cursor.description();
  headers.reserve(desc.size());
  for (const auto& col : desc) {
    headers.push_back(col.name);
  }
  return headers;
}

// Находит индекс столбца по имени в списке заголовков (бросает исключение, если не найден).
[[nodiscard]] std::size_t require_column_index(
    const std::vector<std::string>& headers,
    std::string_view col_name) {
  for (std::size_t i = 0; i < headers.size(); ++i) {
    if (headers[i] == col_name) {
      return i;
    }
  }
  throw std::runtime_error("Column '" + std::string(col_name) +
                           "' not found in query result headers");
}

// Настраивает корневой логгер для synapse_port_db (в файл port-synapse.log при --curses).
void configure_port_db_logging(bool verbose, bool use_curses) {
  auto root = pcp::logging::root_logger();
  const auto level =
      verbose ? pcp::logging::LogLevel::DEBUG : pcp::logging::LogLevel::INFO;
  root->set_level(level);

  std::shared_ptr<pcp::logging::LogHandler> handler;
  if (use_curses) {
    handler = std::make_shared<pcp::logging::FileHandler>(
        std::filesystem::path("port-synapse.log"),
        /*append=*/true,
        /*delay=*/false,
        level);
  } else {
    handler = std::make_shared<pcp::logging::StreamHandler>(&std::cerr, level);
  }
  handler->set_formatter(std::make_shared<pcp::logging::LogFormatter>(
      std::string(kPortDbLogFormat)));

  if (use_curses || root->handlers().empty()) {
    root->clear_handlers();
    root->add_handler(std::move(handler));
  }
}

// Выполняет преобразование одной строки для заданного множества булевых индексов.
// Возвращает std::nullopt, если строка должна быть отброшена из-за NUL-байта в тексте.
[[nodiscard]] std::optional<pcp::storage::SqlRow> convert_single_row(
    std::string_view table,
    const std::vector<std::string>& headers,
    const std::unordered_set<std::size_t>& bool_col_indices,
    const pcp::storage::SqlRow& row) {
  if (row.empty()) {
    return pcp::storage::SqlRow{};
  }
  pcp::storage::SqlRow converted;
  converted.reserve(row.size() - 1);

  for (std::size_t j = 1; j < row.size(); ++j) {
    const auto& col = row[j];
    if (bool_col_indices.contains(j)) {
      converted.emplace_back(python_bool_cast(col));
      continue;
    }
    if (const auto* bytes = std::get_if<std::vector<std::uint8_t>>(&col)) {
      converted.emplace_back(*bytes);
      continue;
    }
    if (const auto* str = std::get_if<std::string>(&col)) {
      if (str->find('\0') != std::string::npos) {
        const std::string col_name =
            (j < headers.size()) ? headers[j] : std::to_string(j);
        pcp::logging::get_logger("synapse_port_db")
            ->warning("DROPPING ROW: NUL value in table " + std::string(table) +
                      " col " + col_name + ": " +
                      pcp::storage::sql_value_debug_str(col));
        return std::nullopt;
      }
      converted.emplace_back(*str);
      continue;
    }
    converted.push_back(col);
  }
  return converted;
}

// Считывает один символ с терминала без ожидания Enter (для CursesProgress::done()).
void wait_for_any_keypress() {
  if (::isatty(STDIN_FILENO) == 0) {
    return;
  }
  struct termios old_tio{};
  if (::tcgetattr(STDIN_FILENO, &old_tio) != 0) {
    return;
  }
  struct termios new_tio = old_tio;
  new_tio.c_lflag &= static_cast<tcflag_t>(~(ICANON | ECHO));
  if (::tcsetattr(STDIN_FILENO, TCSANOW, &new_tio) == 0) {
    char ch = 0;
    const ssize_t ignored = ::read(STDIN_FILENO, &ch, 1);
    static_cast<void>(ignored);
    ::tcsetattr(STDIN_FILENO, TCSANOW, &old_tio);
  }
}

}  // namespace

// ============================================================================
// Константные таблицы метаданных переноса БД
// ============================================================================

const std::unordered_map<std::string, std::vector<std::string>>&
port_db_boolean_columns() {
  static const std::unordered_map<std::string, std::vector<std::string>> kCols = {
      {"access_tokens", {"used"}},
      {"account_validity", {"email_sent"}},
      {"delayed_events", {"is_processed"}},
      {"device_lists_changes_in_room", {"converted_to_destinations"}},
      {"device_lists_outbound_pokes", {"sent"}},
      {"devices", {"hidden"}},
      {"e2e_fallback_keys_json", {"used"}},
      {"e2e_room_keys", {"is_verified"}},
      {"event_edges", {"is_state"}},
      {"events", {"processed", "outlier", "contains_url"}},
      {"local_media_repository", {"safe_from_quarantine", "authenticated"}},
      {"per_user_experimental_features", {"enabled"}},
      {"presence_list", {"accepted"}},
      {"presence_stream", {"currently_active"}},
      {"public_room_list_stream", {"visibility"}},
      {"pushers", {"enabled"}},
      {"redactions", {"have_censored", "recheck"}},
      {"remote_media_cache", {"authenticated"}},
      {"room_memberships", {"participant"}},
      {"room_stats_state", {"is_federatable"}},
      {"rooms", {"is_public", "has_auth_chain_index"}},
      {"sliding_sync_joined_rooms", {"is_encrypted"}},
      {"sliding_sync_membership_snapshots", {"has_known_state", "is_encrypted"}},
      {"thread_subscriptions", {"subscribed", "automatic"}},
      {"users", {"shadow_banned", "approved", "locked", "suspended"}},
      {"un_partial_stated_event_stream", {"rejection_status_changed"}},
      {"users_who_share_rooms", {"share_private"}},
      {"quarantined_media_changes", {"quarantined"}},
  };
  return kCols;
}

const std::unordered_set<std::string>& port_db_append_only_tables() {
  static const std::unordered_set<std::string> kTables = {
      "cache_invalidation_stream_by_instance",
      "event_auth",
      "event_edges",
      "event_json",
      "event_reference_hashes",
      "event_search",
      "event_to_state_groups",
      "events",
      "ex_outlier_stream",
      "local_media_repository",
      "local_media_repository_thumbnails",
      "presence_stream",
      "public_room_list_stream",
      "push_rules_stream",
      "received_transactions",
      "redactions",
      "rejections",
      "remote_media_cache",
      "remote_media_cache_thumbnails",
      "room_memberships",
      "room_names",
      "rooms",
      "sent_transactions",
      "state_events",
      "state_group_edges",
      "state_groups",
      "state_groups_state",
      "stream_ordering_to_exterm",
      "topics",
      "transaction_id_to_pdu",
      "un_partial_stated_event_stream",
      "users",
  };
  return kTables;
}

const std::unordered_set<std::string>& port_db_autoincrement_tables() {
  static const std::unordered_set<std::string> kTables = {
      "sliding_sync_connections",
      "sliding_sync_connection_positions",
      "sliding_sync_connection_required_state",
      "state_groups_pending_deletion",
  };
  return kTables;
}

const std::unordered_set<std::string>& port_db_ignored_tables() {
  static const std::unordered_set<std::string> kTables = {
      // Таблицы пользовательского каталога (перегенерируются заново).
      "user_directory",
      "user_directory_search",
      "user_directory_search_content",
      "user_directory_search_docsize",
      "user_directory_search_segdir",
      "user_directory_search_segments",
      "user_directory_search_stat",
      "user_directory_search_pos",
      "users_who_share_private_rooms",
      "users_in_public_rooms",
      // Эфемерные сессии UI Auth с внешними ключами.
      "ui_auth_sessions",
      "ui_auth_sessions_credentials",
      "ui_auth_sessions_ips",
      // Временные блокировки воркеров с циклическими внешними ключами.
      "worker_read_write_locks_mode",
      "worker_read_write_locks",
  };
  return kTables;
}

const std::unordered_set<std::string>& port_db_ignored_background_updates() {
  static const std::unordered_set<std::string> kUpdates = {
      "mark_unreferenced_state_groups_for_deletion_bg_update",
  };
  return kUpdates;
}

// ============================================================================
// find_max_generated_user_id_localpart
// ============================================================================

std::int64_t find_max_generated_user_id_localpart(pcp::storage::Cursor& cur) {
  // Ограничиваем выборку диапазоном ['@0', '@a'), чтобы не сканировать всю таблицу users.
  cur.execute("SELECT name FROM users WHERE '@0' <= name AND name < '@a'");

  std::int64_t max_found = 0;
  for (const auto& row : cur.fetchall()) {
    if (row.empty() || pcp::storage::sql_is_null(row[0])) {
      continue;
    }
    const std::string user_id = pcp::storage::sql_as_str(row[0]);
    // Сопоставляем с шаблоном ^@(\d+):
    if (user_id.size() >= 3 && user_id[0] == '@') {
      std::size_t pos = 1;
      while (pos < user_id.size() && user_id[pos] >= '0' &&
             user_id[pos] <= '9') {
        ++pos;
      }
      if (pos > 1 && pos < user_id.size() && user_id[pos] == ':') {
        try {
          const std::int64_t val = std::stoll(user_id.substr(1, pos - 1));
          if (val > max_found) {
            max_found = val;
          }
        } catch (const std::out_of_range&) {
          // Игнорируем значения, выходящие за пределы int64_t.
        }
      }
    }
  }
  return max_found;
}

// ============================================================================
// Progress, TerminalProgress, CursesProgress
// ============================================================================

Progress::Progress()
    : start_time_(std::chrono::duration_cast<std::chrono::seconds>(
                      std::chrono::system_clock::now().time_since_epoch())
                      .count()) {}

void Progress::add_table(const std::string& table,
                         std::int64_t cur,
                         std::int64_t size) {
  std::lock_guard<std::mutex> lock(mutex_);
  const int perc =
      (size > 0) ? static_cast<int>((cur * 100) / size) : 100;
  tables_[table] = TableProgress{cur, cur, size, perc};
}

void Progress::update(const std::string& table, std::int64_t num_done) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto& data = tables_[table];
  data.num_done = num_done;
  data.perc = (data.total > 0)
                  ? static_cast<int>((num_done * 100) / data.total)
                  : 100;
}

void Progress::done() {}

void Progress::set_state(std::string_view /*state*/) {}

std::map<std::string, TableProgress> Progress::tables_snapshot() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return tables_;
}

TerminalProgress::TerminalProgress(std::ostream& out) : out_(out) {}

void TerminalProgress::update(const std::string& table, std::int64_t num_done) {
  TableProgress data;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& entry = tables_[table];
    entry.num_done = num_done;
    entry.perc = (entry.total > 0)
                     ? static_cast<int>((num_done * 100) / entry.total)
                     : 100;
    data = entry;
  }

  out_ << table << ": " << data.perc << "% (" << data.num_done << '/'
       << data.total << ")\n";
  out_.flush();
}

void TerminalProgress::set_state(std::string_view state) {
  out_ << state << "...\n";
  out_.flush();
}

CursesProgress::CursesProgress(std::ostream& out,
                               bool wait_for_key,
                               int fallback_rows,
                               int fallback_cols)
    : out_(out),
      wait_for_key_(wait_for_key),
      fallback_rows_(fallback_rows > 4 ? fallback_rows : 24),
      fallback_cols_(fallback_cols > 20 ? fallback_cols : 80) {}

std::pair<int, int> CursesProgress::query_terminal_size() const noexcept {
  struct winsize ws{};
  if (::isatty(STDOUT_FILENO) != 0 &&
      ::ioctl(STDOUT_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_row > 0 &&
      ws.ws_col > 0) {
    return {static_cast<int>(ws.ws_row), static_cast<int>(ws.ws_col)};
  }
  return {fallback_rows_, fallback_cols_};
}

void CursesProgress::update(const std::string& table, std::int64_t num_done) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto& entry = tables_[table];
  entry.num_done = num_done;
  entry.perc = (entry.total > 0)
                   ? static_cast<int>((num_done * 100) / entry.total)
                   : 100;

  total_processed_ = 0;
  total_remaining_ = 0;
  for (const auto& [name, data] : tables_) {
    static_cast<void>(name);
    total_processed_ += (data.num_done - data.start);
    total_remaining_ += (data.total - data.num_done);
  }

  render_locked(/*force=*/false);
}

void CursesProgress::render(bool force) {
  std::lock_guard<std::mutex> lock(mutex_);
  render_locked(force);
}

void CursesProgress::render_locked(bool force) {
  const double now =
      std::chrono::duration<double>(
          std::chrono::system_clock::now().time_since_epoch())
          .count();

  if (!force && (now - last_update_) < 0.2) {
    return;
  }

  const auto [rows, cols] = query_terminal_size();
  static_cast<void>(cols);

  const std::int64_t duration =
      static_cast<std::int64_t>(now) - start_time_;
  const std::string duration_str = format_minutes_seconds(duration);

  std::string status;
  if (finished_) {
    status = "Time spent: " + duration_str + " (Done!)";
  } else {
    std::string est_remaining_str = "Unknown";
    if (total_processed_ > 0) {
      const double left =
          static_cast<double>(std::max<std::int64_t>(0, total_remaining_)) /
          static_cast<double>(total_processed_);
      const std::int64_t est_remaining =
          static_cast<std::int64_t>(static_cast<double>(duration) * left);
      est_remaining_str = format_minutes_seconds(est_remaining) + " remaining";
    }
    status = "Time spent: " + duration_str + " (est. remaining: " +
             est_remaining_str + ")";
  }

  // Очищаем экран и переводим курсор в верхний левый угол (ANSI escape).
  std::ostringstream frame;
  frame << "\x1b[2J\x1b[H";
  frame << "\x1b[1m" << status << "\x1b[0m\n\n";

  std::size_t max_len = 0;
  std::vector<std::pair<std::string, TableProgress>> items;
  items.reserve(tables_.size());
  for (const auto& [name, data] : tables_) {
    max_len = std::max(max_len, name.size());
    items.emplace_back(name, data);
  }

  // Сортируем таблицы по (процент выполнения, имя таблицы), как в upstream.
  std::sort(items.begin(),
            items.end(),
            [](const auto& a, const auto& b) {
              if (a.second.perc != b.second.perc) {
                return a.second.perc < b.second.perc;
              }
              return a.first < b.first;
            });

  constexpr std::size_t kLeftMargin = 5;
  constexpr int kBarSize = 20;

  for (std::size_t i = 0; i < items.size(); ++i) {
    if (static_cast<int>(i) + 2 >= rows) {
      break;
    }

    const auto& [table, data] = items[i];
    const int perc = std::clamp(data.perc, 0, 100);
    const std::string_view color =
        (perc == 100) ? "\x1b[1;32m" : "\x1b[1;31m";

    const std::size_t pad = kLeftMargin + (max_len - table.size());
    const int filled = (perc * kBarSize) / 100;

    char tail_buf[128];
    std::snprintf(tail_buf,
                  sizeof(tail_buf),
                  " %3d%% (%lld/%lld)",
                  perc,
                  static_cast<long long>(data.num_done),
                  static_cast<long long>(data.total));

    frame << std::string(pad, ' ') << color << table << "\x1b[0m "
          << '[' << std::string(static_cast<std::size_t>(filled), '#')
          << std::string(static_cast<std::size_t>(kBarSize - filled), ' ')
          << ']' << tail_buf << '\n';
  }

  if (finished_) {
    frame << "Press any key to exit...\n";
  }

  out_ << frame.str();
  out_.flush();

  last_update_ = std::chrono::duration<double>(
                     std::chrono::system_clock::now().time_since_epoch())
                     .count();
}

void CursesProgress::done() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    finished_ = true;
    render_locked(/*force=*/true);
  }
  if (wait_for_key_) {
    wait_for_any_keypress();
  }
}

void CursesProgress::set_state(std::string_view state) {
  std::lock_guard<std::mutex> lock(mutex_);
  out_ << "\x1b[2J\x1b[H\x1b[1m" << state << "...\x1b[0m\n";
  out_.flush();
}

std::int64_t CursesProgress::total_processed() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return total_processed_;
}

std::int64_t CursesProgress::total_remaining() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return total_remaining_;
}

bool CursesProgress::finished() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return finished_;
}

// ============================================================================
// PortStore
// ============================================================================

PortStore::PortStore(pcp::config::DatabaseConnectionConfig db_config,
                     std::shared_ptr<pcp::storage::DatabaseEngine> engine,
                     std::unique_ptr<pcp::storage::DatabasePool> pool,
                     std::unique_ptr<pcp::storage::BackgroundUpdater> updates)
    : db_config_(std::move(db_config)),
      engine_(std::move(engine)),
      pool_(std::move(pool)),
      updates_(std::move(updates)) {}

PortStore::~PortStore() {
  close();
}

void PortStore::close() {
  if (updates_) {
    try {
      updates_->shutdown();
    } catch (...) {
    }
    updates_.reset();
  }
  if (pool_) {
    try {
      pool_->close();
    } catch (...) {
    }
    pool_.reset();
  }
}

std::vector<pcp::storage::SqlRow> PortStore::execute_sql(
    std::string_view sql,
    const pcp::storage::SqlParams& params) {
  return pool_->run_interaction(
      "execute_sql",
      [sql, &params](pcp::storage::LoggingTransaction& txn) {
        txn.execute(sql, params);
        return txn.fetchall();
      });
}

void PortStore::insert_many_txn(pcp::storage::LoggingTransaction& txn,
                                std::string_view table,
                                const std::vector<std::string>& headers,
                                const std::vector<pcp::storage::SqlRow>& rows,
                                bool override_system_value) const {
  if (rows.empty() || headers.empty()) {
    return;
  }

  pcp::storage::validate_sql_identifier(table, "table name");
  std::ostringstream cols_oss;
  std::ostringstream placeholders_oss;
  for (std::size_t i = 0; i < headers.size(); ++i) {
    pcp::storage::validate_sql_identifier(headers[i], "column name");
    if (i > 0) {
      cols_oss << ", ";
      placeholders_oss << ", ";
    }
    cols_oss << headers[i];
    placeholders_oss << '?';
  }

  // OVERRIDING SYSTEM VALUE поддерживается в PostgreSQL для GENERATED ALWAYS AS IDENTITY.
  const bool use_override =
      override_system_value && txn.database_engine().is_postgres();

  std::ostringstream sql;
  sql << "INSERT INTO " << table << " (" << cols_oss.str() << ") ";
  if (use_override) {
    sql << "OVERRIDING SYSTEM VALUE ";
  }
  sql << "VALUES (" << placeholders_oss.str() << ")";

  try {
    txn.executemany(sql.str(), rows);
  } catch (const std::exception&) {
    pcp::logging::get_logger("synapse_port_db")
        ->exception("Failed to insert: " + std::string(table));
    throw;
  }
}

[[noreturn]] void PortStore::set_room_is_public(std::string_view /*room_id*/,
                                                bool /*is_public*/) const {
  throw std::runtime_error(
      "Attempt to set room_is_public during port_db: database not empty?");
}

// ============================================================================
// Porter
// ============================================================================

Porter::Porter(pcp::Json sqlite_config,
               Progress& progress,
               std::int64_t batch_size,
               const pcp::config::HomeServerConfig& hs_config,
               pcp::util::Clock* clock,
               PorterOptions options)
    : sqlite_config_(std::move(sqlite_config)),
      progress_(progress),
      batch_size_(batch_size > 0 ? batch_size : 1000),
      hs_config_(hs_config),
      options_(std::move(options)) {
  if (clock != nullptr) {
    clock_ = clock;
  } else {
    owned_clock_ =
        std::make_unique<pcp::util::SystemClock>(hs_config_.server.server_name);
    clock_ = owned_clock_.get();
  }
}

Porter::~Porter() {
  postgres_store_.reset();
  sqlite_store_.reset();
  if (owned_clock_) {
    owned_clock_->shutdown();
  }
}

void Porter::set_stores(std::unique_ptr<PortStore> sqlite_store,
                        std::unique_ptr<PortStore> postgres_store) {
  sqlite_store_ = std::move(sqlite_store);
  postgres_store_ = std::move(postgres_store);
}

std::int64_t Porter::current_time_ms() const {
  if (options_.now_ms_override.has_value()) {
    return *options_.now_ms_override;
  }
  return std::chrono::duration_cast<std::chrono::milliseconds>(
             std::chrono::system_clock::now().time_since_epoch())
      .count();
}

std::unique_ptr<PortStore> Porter::build_db_store(
    const pcp::config::DatabaseConnectionConfig& db_config,
    bool allow_outdated_version) {
  const std::string engine_label =
      db_config.config.contains("name") && db_config.config["name"].is_string()
          ? db_config.config["name"].get<std::string>()
          : db_config.engine;
  progress_.set_state("Preparing " + engine_label);

  std::unique_ptr<pcp::storage::DatabaseEngine> created_engine =
      pcp::storage::create_engine(db_config);
  auto engine = std::shared_ptr<pcp::storage::DatabaseEngine>(
      std::move(created_engine));

  const std::string& server_name = hs_config_.server.server_name;

  bool is_sqlite_in_memory = false;
  if (engine->is_sqlite()) {
    if (const auto* sqlite_eng =
            dynamic_cast<const pcp::storage::Sqlite3Engine*>(engine.get())) {
      is_sqlite_in_memory = sqlite_eng->is_in_memory();
    }
  }

  std::unique_ptr<pcp::storage::DatabasePool> pool;
  if (is_sqlite_in_memory) {
    auto raw_conn = engine->open_connection(/*init_connection=*/true);
    engine->check_database(*raw_conn, allow_outdated_version);
    if (!options_.skip_prepare) {
      pcp::storage::prepare_database(*raw_conn,
                                     *engine,
                                     &hs_config_,
                                     db_config.databases,
                                     options_.prepare_options);
    }
    raw_conn->commit();

    pool = std::make_unique<pcp::storage::DatabasePool>(
        hs_config_,
        *clock_,
        db_config,
        engine,
        /*auto_check_safe_to_upsert=*/false);
    pool->adopt_connection(std::move(raw_conn));
  } else {
    auto db_conn =
        pcp::storage::make_conn(db_config, *engine, "portdb", server_name);
    engine->check_database(*db_conn, allow_outdated_version);
    if (!options_.skip_prepare) {
      pcp::storage::prepare_database(*db_conn,
                                     *engine,
                                     &hs_config_,
                                     db_config.databases,
                                     options_.prepare_options);
    }
    db_conn->commit();
    db_conn->close();

    pool = std::make_unique<pcp::storage::DatabasePool>(
        hs_config_,
        *clock_,
        db_config,
        engine,
        /*auto_check_safe_to_upsert=*/false);
  }

  auto updates = std::make_unique<pcp::storage::BackgroundUpdater>(
      *pool, clock_, server_name, hs_config_.background_updates);
  if (options_.register_background_updates) {
    options_.register_background_updates(
        *updates, engine->is_sqlite() ? "sqlite" : "postgres");
  }

  return std::make_unique<PortStore>(
      db_config, std::move(engine), std::move(pool), std::move(updates));
}

bool Porter::is_sqlite_autovacuum_enabled(
    pcp::storage::LoggingTransaction& txn) {
  txn.execute("PRAGMA auto_vacuum");
  const auto row = txn.fetchone();
  if (!row.has_value() || row->empty()) {
    throw std::runtime_error("`PRAGMA auto_vacuum` did not give a row.");
  }
  const std::int64_t autovacuum_setting = pcp::storage::sql_as_int((*row)[0]);
  // 0 — отключено; 1 — full; 2 — incremental.
  return autovacuum_setting != 0;
}

void Porter::remove_ignored_background_updates_from_database() {
  const auto& ignored = port_db_ignored_background_updates();
  if (ignored.empty()) {
    return;
  }

  pcp::storage::SqlParams update_names;
  update_names.reserve(ignored.size());
  for (const auto& name : ignored) {
    update_names.emplace_back(name);
  }

  postgres_store_->db_pool().run_interaction(
      "remove_delete_unreferenced_state_groups_bg_updates",
      [&update_names](pcp::storage::LoggingTransaction& txn) {
        const auto [clause, params] =
            txn.make_in_list_sql_clause("update_name", update_names);
        txn.execute("DELETE FROM background_updates WHERE " + clause, params);
      });
}

void Porter::run_background_updates_on_postgres() {
  bool postgres_ready =
      postgres_store_->updates().has_completed_background_updates();

  if (!postgres_ready) {
    progress_.set_state("Running background updates on PostgreSQL");
  }

  while (!postgres_ready) {
    static_cast<void>(
        postgres_store_->updates().do_next_background_update(/*sleep=*/true));
    postgres_ready =
        postgres_store_->updates().has_completed_background_updates();
  }
}

std::vector<pcp::storage::SqlRow> Porter::convert_rows(
    std::string_view table,
    const std::vector<std::string>& headers,
    const std::vector<pcp::storage::SqlRow>& rows) {
  std::unordered_set<std::size_t> bool_col_indices;
  const auto& bool_map = port_db_boolean_columns();
  if (const auto it = bool_map.find(std::string(table)); it != bool_map.end()) {
    for (std::size_t i = 0; i < headers.size(); ++i) {
      if (std::ranges::find(it->second, headers[i]) != it->second.end()) {
        bool_col_indices.insert(i);
      }
    }
  }

  std::vector<pcp::storage::SqlRow> outrows;
  outrows.reserve(rows.size());
  for (const auto& row : rows) {
    if (auto converted = convert_single_row(table, headers, bool_col_indices, row);
        converted.has_value()) {
      outrows.push_back(std::move(*converted));
    }
  }
  return outrows;
}

TablePortInfo Porter::setup_table(const std::string& table) {
  pcp::storage::validate_sql_identifier(table, "table name");

  std::int64_t forward_chunk = 1;
  std::int64_t backward_chunk = 0;
  std::int64_t already_ported = 0;
  std::optional<std::int64_t> total_to_port;

  if (port_db_append_only_tables().contains(table)) {
    // Для append-only таблиц можно безопасно продолжить перенос с сохранённой позиции.
    const auto row = postgres_store_->db_pool().simple_select_one(
        "port_from_sqlite3",
        pcp::storage::SqlKeyValues{
            {"table_name", pcp::storage::SqlValue{table}},
        },
        {"forward_rowid", "backward_rowid"},
        /*allow_none=*/true);

    if (!row.has_value()) {
      if (table == "sent_transactions") {
        const auto sent_setup = setup_sent_transactions();
        forward_chunk = sent_setup.next_chunk;
        already_ported = sent_setup.inserted_rows;
        total_to_port = sent_setup.total_count;
        backward_chunk = 0;
      } else {
        postgres_store_->db_pool().simple_insert(
            "port_from_sqlite3",
            pcp::storage::SqlKeyValues{
                {"table_name", pcp::storage::SqlValue{table}},
                {"forward_rowid", pcp::storage::SqlValue{std::int64_t{1}}},
                {"backward_rowid", pcp::storage::SqlValue{std::int64_t{0}}},
            });
        forward_chunk = 1;
        backward_chunk = 0;
        already_ported = 0;
      }
    } else {
      forward_chunk = pcp::storage::sql_as_int((*row)[0], 1);
      backward_chunk = pcp::storage::sql_as_int((*row)[1], 0);
    }

    if (!total_to_port.has_value()) {
      const auto [done_count, total_count] =
          get_total_count_to_port(table, forward_chunk, backward_chunk);
      already_ported = done_count;
      total_to_port = total_count;
    }
  } else {
    // Для изменяемых таблиц сбрасываем прогресс и очищаем таблицу в целевой БД.
    postgres_store_->db_pool().run_interaction(
        "delete_all",
        [&table](pcp::storage::LoggingTransaction& txn) {
          txn.execute(
              "DELETE FROM port_from_sqlite3 WHERE table_name = ?",
              pcp::storage::SqlParams{pcp::storage::SqlValue{table}});
          if (txn.database_engine().is_postgres()) {
            txn.execute("TRUNCATE " + table + " CASCADE");
          } else {
            txn.execute("DELETE FROM " + table);
          }
        });

    postgres_store_->db_pool().simple_insert(
        "port_from_sqlite3",
        pcp::storage::SqlKeyValues{
            {"table_name", pcp::storage::SqlValue{table}},
            {"forward_rowid", pcp::storage::SqlValue{std::int64_t{1}}},
            {"backward_rowid", pcp::storage::SqlValue{std::int64_t{0}}},
        });

    forward_chunk = 1;
    backward_chunk = 0;
    const auto [done_count, total_count] =
        get_total_count_to_port(table, forward_chunk, backward_chunk);
    already_ported = done_count;
    total_to_port = total_count;
  }

  return TablePortInfo{
      table,
      already_ported,
      total_to_port.value_or(0),
      forward_chunk,
      backward_chunk,
  };
}

std::unordered_map<std::string, std::unordered_set<std::string>>
Porter::get_table_constraints() {
  return postgres_store_->db_pool().run_interaction(
      "get_table_constraints",
      [](pcp::storage::LoggingTransaction& txn) {
        std::unordered_map<std::string, std::unordered_set<std::string>> results;
        if (txn.database_engine().is_postgres()) {
          constexpr std::string_view kSql =
              "SELECT DISTINCT "
              "    tc.table_name, "
              "    ccu.table_name AS foreign_table_name "
              "FROM "
              "    information_schema.table_constraints AS tc "
              "    INNER JOIN information_schema.constraint_column_usage AS ccu "
              "    USING (table_schema, constraint_name) "
              "WHERE tc.constraint_type = 'FOREIGN KEY' "
              "  AND tc.table_name != ccu.table_name";
          txn.execute(kSql);
          for (const auto& row : txn.fetchall()) {
            if (row.size() >= 2) {
              const std::string tbl = pcp::storage::sql_as_str(row[0]);
              const std::string foreign_tbl = pcp::storage::sql_as_str(row[1]);
              if (!tbl.empty() && !foreign_tbl.empty()) {
                results[tbl].insert(foreign_tbl);
              }
            }
          }
        } else {
          // Фоллбэк для SQLite-целей (например, в модульных тестах): PRAGMA foreign_key_list.
          txn.execute("SELECT name FROM sqlite_master WHERE type = 'table'");
          std::vector<std::string> tbl_names;
          for (const auto& row : txn.fetchall()) {
            if (!row.empty()) {
              tbl_names.push_back(pcp::storage::sql_as_str(row[0]));
            }
          }
          for (const auto& tbl : tbl_names) {
            if (!pcp::storage::is_valid_sql_identifier(tbl)) {
              continue;
            }
            txn.execute("PRAGMA foreign_key_list(" + tbl + ")");
            for (const auto& fk_row : txn.fetchall()) {
              // Столбец 2 в PRAGMA foreign_key_list — имя родительской таблицы.
              if (fk_row.size() >= 3) {
                const std::string foreign_tbl =
                    pcp::storage::sql_as_str(fk_row[2]);
                if (!foreign_tbl.empty() && foreign_tbl != tbl) {
                  results[tbl].insert(foreign_tbl);
                }
              }
            }
          }
        }
        return results;
      });
}

void Porter::handle_table(const std::string& table,
                          std::int64_t postgres_size,
                          std::int64_t table_size,
                          std::int64_t forward_chunk,
                          std::int64_t backward_chunk) {
  auto logger = pcp::logging::get_logger("synapse_port_db");
  {
    std::ostringstream msg;
    msg << "Table " << table << ": " << postgres_size << '/' << table_size
        << " (rows " << (backward_chunk + 1) << '-' << (forward_chunk - 1)
        << ") already ported";
    logger->info(msg.str());
  }

  if (table_size == 0) {
    return;
  }

  progress_.add_table(table, postgres_size, table_size);

  if (table == "event_search") {
    handle_search_table(postgres_size, table_size, forward_chunk, backward_chunk);
    return;
  }

  if (port_db_ignored_tables().contains(table)) {
    progress_.update(table, table_size);
    return;
  }

  if (table == "user_directory_stream_pos") {
    // Гарантируем единственную строку (X, NULL), ожидаемую Synapse.
    postgres_store_->db_pool().simple_insert(
        table,
        pcp::storage::SqlKeyValues{
            {"stream_id", pcp::storage::SqlValue{pcp::storage::SQL_NULL}},
        });
    progress_.update(table, table_size);
    return;
  }

  pcp::storage::validate_sql_identifier(table, "table name");

  // Сканируем rowid одновременно в двух направлениях: >= 1 (вперёд) и <= 0 (назад).
  const std::string forward_select =
      "SELECT rowid, * FROM " + table +
      " WHERE rowid >= ? ORDER BY rowid LIMIT ?";
  const std::string backward_select =
      "SELECT rowid, * FROM " + table +
      " WHERE rowid <= ? ORDER BY rowid DESC LIMIT ?";

  bool do_forward = true;
  bool do_backward = true;

  while (true) {
    struct BatchResult {
      std::vector<std::string> headers;
      std::vector<pcp::storage::SqlRow> forward_rows;
      std::vector<pcp::storage::SqlRow> backward_rows;
    };

    BatchResult batch = sqlite_store_->db_pool().run_interaction(
        "select",
        [&](pcp::storage::LoggingTransaction& txn) -> BatchResult {
          BatchResult res;
          if (do_forward) {
            txn.execute(
                forward_select,
                pcp::storage::SqlParams{
                    pcp::storage::SqlValue{forward_chunk},
                    pcp::storage::SqlValue{batch_size_},
                });
            res.forward_rows = txn.fetchall();
            if (res.forward_rows.empty()) {
              do_forward = false;
            } else {
              res.headers = extract_headers(txn);
            }
          }

          if (do_backward) {
            txn.execute(
                backward_select,
                pcp::storage::SqlParams{
                    pcp::storage::SqlValue{backward_chunk},
                    pcp::storage::SqlValue{batch_size_},
                });
            res.backward_rows = txn.fetchall();
            if (res.backward_rows.empty()) {
              do_backward = false;
            } else if (res.headers.empty()) {
              res.headers = extract_headers(txn);
            }
          }
          return res;
        });

    if (batch.forward_rows.empty() && batch.backward_rows.empty()) {
      return;
    }

    if (!batch.forward_rows.empty()) {
      std::int64_t max_rowid = pcp::storage::sql_as_int(batch.forward_rows[0][0]);
      for (const auto& row : batch.forward_rows) {
        max_rowid = std::max(max_rowid, pcp::storage::sql_as_int(row[0]));
      }
      forward_chunk = max_rowid + 1;
    }

    if (!batch.backward_rows.empty()) {
      std::int64_t min_rowid = pcp::storage::sql_as_int(batch.backward_rows[0][0]);
      for (const auto& row : batch.backward_rows) {
        min_rowid = std::min(min_rowid, pcp::storage::sql_as_int(row[0]));
      }
      backward_chunk = min_rowid - 1;
    }

    std::vector<pcp::storage::SqlRow> combined_rows;
    combined_rows.reserve(batch.forward_rows.size() + batch.backward_rows.size());
    for (auto& r : batch.forward_rows) {
      combined_rows.push_back(std::move(r));
    }
    for (auto& r : batch.backward_rows) {
      combined_rows.push_back(std::move(r));
    }

    auto converted_rows = convert_rows(table, batch.headers, combined_rows);
    std::vector<std::string> col_headers;
    if (batch.headers.size() > 1) {
      col_headers.assign(batch.headers.begin() + 1, batch.headers.end());
    }
    const bool override_sys_val = port_db_autoincrement_tables().contains(table);

    postgres_store_->db_pool().run_interaction(
        "insert",
        [&](pcp::storage::LoggingTransaction& txn) {
          postgres_store_->insert_many_txn(
              txn, table, col_headers, converted_rows, override_sys_val);
          pcp::storage::DatabasePool::simple_update_one_txn(
              txn,
              "port_from_sqlite3",
              pcp::storage::SqlKeyValues{
                  {"table_name", pcp::storage::SqlValue{table}},
              },
              pcp::storage::SqlKeyValues{
                  {"forward_rowid", pcp::storage::SqlValue{forward_chunk}},
                  {"backward_rowid", pcp::storage::SqlValue{backward_chunk}},
              });
        });

    postgres_size += static_cast<std::int64_t>(converted_rows.size());
    progress_.update(table, postgres_size);
  }
}

void Porter::handle_search_table(std::int64_t postgres_size,
                                 std::int64_t /*table_size*/,
                                 std::int64_t forward_chunk,
                                 std::int64_t backward_chunk) {
  auto logger = pcp::logging::get_logger("synapse_port_db");
  constexpr std::string_view kSelectSql =
      "SELECT es.rowid, es.*, e.origin_server_ts, e.stream_ordering "
      "FROM event_search as es "
      "INNER JOIN events AS e USING (event_id, room_id) "
      "WHERE es.rowid >= ? "
      "ORDER BY es.rowid LIMIT ?";

  while (true) {
    struct SearchBatch {
      std::vector<std::string> headers;
      std::vector<pcp::storage::SqlRow> rows;
    };

    SearchBatch batch = sqlite_store_->db_pool().run_interaction(
        "select",
        [&](pcp::storage::LoggingTransaction& txn) -> SearchBatch {
          txn.execute(
              kSelectSql,
              pcp::storage::SqlParams{
                  pcp::storage::SqlValue{forward_chunk},
                  pcp::storage::SqlValue{batch_size_},
              });
          SearchBatch res;
          res.rows = txn.fetchall();
          res.headers = extract_headers(txn);
          return res;
        });

    if (batch.rows.empty()) {
      return;
    }

    forward_chunk = pcp::storage::sql_as_int(batch.rows.back()[0]) + 1;

    const std::size_t idx_event_id =
        require_column_index(batch.headers, "event_id");
    const std::size_t idx_room_id =
        require_column_index(batch.headers, "room_id");
    const std::size_t idx_key = require_column_index(batch.headers, "key");
    const std::size_t idx_sender =
        require_column_index(batch.headers, "sender");
    const std::size_t idx_value = require_column_index(batch.headers, "value");
    const std::size_t idx_origin_ts =
        require_column_index(batch.headers, "origin_server_ts");
    const std::size_t idx_stream_ord =
        require_column_index(batch.headers, "stream_ordering");

    std::vector<pcp::storage::SqlParams> insert_rows;
    insert_rows.reserve(batch.rows.size());
    for (const auto& row : batch.rows) {
      if (const auto* val_str = std::get_if<std::string>(&row[idx_value]);
          val_str != nullptr && val_str->find('\0') != std::string::npos) {
        logger->warning("dropping search row for event_id=" +
                        pcp::storage::sql_as_str(row[idx_event_id]));
        continue;
      }
      insert_rows.push_back(pcp::storage::SqlParams{
          row[idx_event_id],
          row[idx_room_id],
          row[idx_key],
          row[idx_sender],
          row[idx_value],
          row[idx_origin_ts],
          row[idx_stream_ord],
      });
    }

    postgres_store_->db_pool().run_interaction(
        "insert",
        [&](pcp::storage::LoggingTransaction& txn) {
          if (!insert_rows.empty()) {
            const std::string_view insert_sql =
                txn.database_engine().is_postgres()
                    ? std::string_view(
                          "INSERT INTO event_search (event_id, room_id, key, "
                          "sender, vector, origin_server_ts, stream_ordering) "
                          "VALUES (?,?,?,?,to_tsvector('english', ?),?,?)")
                    : std::string_view(
                          "INSERT INTO event_search (event_id, room_id, key, "
                          "sender, vector, origin_server_ts, stream_ordering) "
                          "VALUES (?,?,?,?,?,?,?)");
            txn.executemany(insert_sql, insert_rows);
          }

          pcp::storage::DatabasePool::simple_update_one_txn(
              txn,
              "port_from_sqlite3",
              pcp::storage::SqlKeyValues{
                  {"table_name", pcp::storage::SqlValue{std::string("event_search")}},
              },
              pcp::storage::SqlKeyValues{
                  {"forward_rowid", pcp::storage::SqlValue{forward_chunk}},
                  {"backward_rowid", pcp::storage::SqlValue{backward_chunk}},
              });
        });

    postgres_size += static_cast<std::int64_t>(batch.rows.size());
    progress_.update("event_search", postgres_size);
  }
}

Porter::SentTransactionsSetup Porter::setup_sent_transactions() {
  // Переносим только транзакции за последние 24 часа плюс максимальный rowid на каждый destination.
  const std::int64_t yesterday = current_time_ms() - 86400000LL;

  constexpr std::string_view kSelectSql =
      "SELECT rowid, * FROM sent_transactions WHERE rowid IN ("
      "SELECT max(rowid) FROM sent_transactions GROUP BY destination"
      ")";

  struct SelectedRows {
    std::vector<std::string> headers;
    std::vector<pcp::storage::SqlRow> rows;
  };

  SelectedRows selected = sqlite_store_->db_pool().run_interaction(
      "select",
      [yesterday, kSelectSql](pcp::storage::LoggingTransaction& txn) -> SelectedRows {
        txn.execute(kSelectSql);
        const auto all_rows = txn.fetchall();
        const auto headers = extract_headers(txn);
        const std::size_t ts_ind = require_column_index(headers, "ts");

        SelectedRows out;
        out.headers = headers;
        for (const auto& r : all_rows) {
          if (ts_ind < r.size() && pcp::storage::sql_as_int(r[ts_ind]) < yesterday) {
            out.rows.push_back(r);
          }
        }
        return out;
      });

  // Вычисляем максимальный rowid среди успешно сконвертированных строк.
  std::unordered_set<std::size_t> bool_col_indices;
  const auto& bool_map = port_db_boolean_columns();
  if (const auto it = bool_map.find("sent_transactions"); it != bool_map.end()) {
    for (std::size_t i = 0; i < selected.headers.size(); ++i) {
      if (std::ranges::find(it->second, selected.headers[i]) != it->second.end()) {
        bool_col_indices.insert(i);
      }
    }
  }

  std::vector<pcp::storage::SqlRow> converted_rows;
  converted_rows.reserve(selected.rows.size());
  std::int64_t max_inserted_rowid = 0;
  bool has_inserted = false;

  for (const auto& raw_row : selected.rows) {
    auto converted = convert_single_row(
        "sent_transactions", selected.headers, bool_col_indices, raw_row);
    if (converted.has_value()) {
      const std::int64_t raw_rowid = pcp::storage::sql_as_int(raw_row[0]);
      if (!has_inserted || raw_rowid > max_inserted_rowid) {
        max_inserted_rowid = raw_rowid;
        has_inserted = true;
      }
      converted_rows.push_back(std::move(*converted));
    }
  }

  const std::int64_t inserted_rows =
      static_cast<std::int64_t>(converted_rows.size());
  if (inserted_rows > 0) {
    std::vector<std::string> col_headers;
    if (selected.headers.size() > 1) {
      col_headers.assign(selected.headers.begin() + 1, selected.headers.end());
    }
    postgres_store_->db_pool().run_interaction(
        "insert",
        [&](pcp::storage::LoggingTransaction& txn) {
          postgres_store_->insert_many_txn(
              txn, "sent_transactions", col_headers, converted_rows);
        });
  } else {
    max_inserted_rowid = 0;
  }

  std::int64_t next_chunk = sqlite_store_->db_pool().run_interaction(
      "get_start_id",
      [yesterday](pcp::storage::LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT rowid FROM sent_transactions WHERE ts >= ? "
            "ORDER BY rowid ASC LIMIT 1",
            pcp::storage::SqlParams{pcp::storage::SqlValue{yesterday}});
        const auto rows = txn.fetchall();
        if (!rows.empty() && !rows[0].empty()) {
          return pcp::storage::sql_as_int(rows[0][0], 1);
        }
        return 1;
      });

  next_chunk = std::max(max_inserted_rowid + 1, next_chunk);

  postgres_store_->db_pool().simple_insert(
      "port_from_sqlite3",
      pcp::storage::SqlKeyValues{
          {"table_name", pcp::storage::SqlValue{std::string("sent_transactions")}},
          {"forward_rowid", pcp::storage::SqlValue{next_chunk}},
          {"backward_rowid", pcp::storage::SqlValue{std::int64_t{0}}},
      });

  const std::int64_t remaining_count = sqlite_store_->db_pool().run_interaction(
      "get_sent_table_size",
      [yesterday](pcp::storage::LoggingTransaction& txn) -> std::int64_t {
        txn.execute(
            "SELECT count(*) FROM sent_transactions WHERE ts >= ?",
            pcp::storage::SqlParams{pcp::storage::SqlValue{yesterday}});
        const auto result = txn.fetchone();
        if (!result.has_value() || result->empty()) {
          throw std::runtime_error(
              "count(*) query on sent_transactions returned no row");
        }
        return pcp::storage::sql_as_int((*result)[0]);
      });

  return SentTransactionsSetup{
      next_chunk,
      inserted_rows,
      remaining_count + inserted_rows,
  };
}

std::int64_t Porter::get_remaining_count_to_port(const std::string& table,
                                                 std::int64_t forward_chunk,
                                                 std::int64_t backward_chunk) {
  pcp::storage::validate_sql_identifier(table, "table name");

  const auto frows = sqlite_store_->execute_sql(
      "SELECT count(*) FROM " + table + " WHERE rowid >= ?",
      pcp::storage::SqlParams{pcp::storage::SqlValue{forward_chunk}});
  const auto brows = sqlite_store_->execute_sql(
      "SELECT count(*) FROM " + table + " WHERE rowid <= ?",
      pcp::storage::SqlParams{pcp::storage::SqlValue{backward_chunk}});

  const std::int64_t fcount =
      (!frows.empty() && !frows[0].empty()) ? pcp::storage::sql_as_int(frows[0][0]) : 0;
  const std::int64_t bcount =
      (!brows.empty() && !brows[0].empty()) ? pcp::storage::sql_as_int(brows[0][0]) : 0;
  return fcount + bcount;
}

std::int64_t Porter::get_already_ported_count(const std::string& table) {
  pcp::storage::validate_sql_identifier(table, "table name");
  const auto rows =
      postgres_store_->execute_sql("SELECT count(*) FROM " + table);
  return (!rows.empty() && !rows[0].empty()) ? pcp::storage::sql_as_int(rows[0][0]) : 0;
}

std::pair<std::int64_t, std::int64_t> Porter::get_total_count_to_port(
    const std::string& table,
    std::int64_t forward_chunk,
    std::int64_t backward_chunk) {
  const std::int64_t remaining =
      get_remaining_count_to_port(table, forward_chunk, backward_chunk);
  const std::int64_t done = get_already_ported_count(table);
  return {done, remaining + done};
}

// ============================================================================
// Настройка последовательностей PostgreSQL перед копированием таблиц
// ============================================================================

void Porter::setup_state_group_id_seq() {
  const auto rows = sqlite_store_->execute_sql("SELECT MAX(id) FROM state_groups");
  if (rows.empty() || rows[0].empty() || pcp::storage::sql_is_null(rows[0][0])) {
    return;
  }
  const std::int64_t curr_id = pcp::storage::sql_as_int(rows[0][0]);
  if (curr_id == 0) {
    return;
  }

  const std::int64_t next_id = curr_id + 1;
  postgres_store_->db_pool().run_interaction(
      "setup_state_group_id_seq",
      [next_id](pcp::storage::LoggingTransaction& txn) {
        txn.execute("ALTER SEQUENCE state_group_id_seq RESTART WITH " +
                    std::to_string(next_id));
      });
}

void Porter::setup_user_id_seq() {
  const std::int64_t curr_id = sqlite_store_->db_pool().run_interaction(
      "setup_user_id_seq",
      [](pcp::storage::LoggingTransaction& txn) {
        return find_max_generated_user_id_localpart(txn);
      });

  const std::int64_t next_id = curr_id + 1;
  postgres_store_->db_pool().run_interaction(
      "setup_user_id_seq",
      [next_id](pcp::storage::LoggingTransaction& txn) {
        txn.execute("ALTER SEQUENCE user_id_seq RESTART WITH " +
                    std::to_string(next_id));
      });
}

void Porter::setup_events_stream_seqs() {
  const auto fwd_rows =
      sqlite_store_->execute_sql("SELECT MAX(stream_ordering) FROM events");
  std::optional<std::int64_t> curr_forward_id;
  if (!fwd_rows.empty() && !fwd_rows[0].empty() &&
      !pcp::storage::sql_is_null(fwd_rows[0][0])) {
    curr_forward_id = pcp::storage::sql_as_int(fwd_rows[0][0]);
  }

  const auto bwd_rows = sqlite_store_->execute_sql(
      "SELECT MAX(-MIN(stream_ordering), 1) FROM events");
  std::optional<std::int64_t> curr_backward_id;
  if (!bwd_rows.empty() && !bwd_rows[0].empty() &&
      !pcp::storage::sql_is_null(bwd_rows[0][0])) {
    curr_backward_id = pcp::storage::sql_as_int(bwd_rows[0][0]);
  }

  postgres_store_->db_pool().run_interaction(
      "_setup_events_stream_seqs",
      [curr_forward_id,
       curr_backward_id](pcp::storage::LoggingTransaction& txn) {
        if (curr_forward_id.has_value() && *curr_forward_id != 0) {
          txn.execute("ALTER SEQUENCE events_stream_seq RESTART WITH " +
                      std::to_string(*curr_forward_id + 1));
        }
        if (curr_backward_id.has_value() && *curr_backward_id != 0) {
          txn.execute(
              "ALTER SEQUENCE events_backfill_stream_seq RESTART WITH " +
              std::to_string(*curr_backward_id + 1));
        }
      });
}

void Porter::setup_sequence(
    const std::string& sequence_name,
    const std::vector<std::pair<std::string, std::string>>& stream_id_tables) {
  validate_sequence_name(sequence_name);

  std::int64_t max_current = 1;
  bool any_table = false;
  for (const auto& [table, column_name] : stream_id_tables) {
    pcp::storage::validate_sql_identifier(table, "table name");
    pcp::storage::validate_sql_identifier(column_name, "column name");

    const auto rows = sqlite_store_->execute_sql(
        "SELECT COALESCE(MAX(" + column_name + "), 1) FROM " + table);
    const std::int64_t max_stream_id =
        (!rows.empty() && !rows[0].empty() && !pcp::storage::sql_is_null(rows[0][0]))
            ? pcp::storage::sql_as_int(rows[0][0], 1)
            : 1;
    if (!any_table || max_stream_id > max_current) {
      max_current = max_stream_id;
      any_table = true;
    }
  }

  const std::int64_t next_id = max_current + 1;
  postgres_store_->db_pool().run_interaction(
      "_setup_" + sequence_name,
      [&sequence_name, next_id](pcp::storage::LoggingTransaction& txn) {
        txn.execute("ALTER SEQUENCE " + sequence_name + " RESTART WITH " +
                    std::to_string(next_id));
      });
}

std::optional<std::string> Porter::pg_get_serial_sequence(
    const std::string& table,
    const std::string& column) {
  return postgres_store_->db_pool().run_interaction(
      "_pg_get_serial_sequence",
      [&table, &column](
          pcp::storage::LoggingTransaction& txn) -> std::optional<std::string> {
        txn.execute("SELECT pg_get_serial_sequence(?, ?)",
                    pcp::storage::SqlParams{
                        pcp::storage::SqlValue{table},
                        pcp::storage::SqlValue{column},
                    });
        const auto result = txn.fetchone();
        if (!result.has_value() || result->empty() ||
            pcp::storage::sql_is_null((*result)[0])) {
          return std::nullopt;
        }
        return pcp::storage::sql_as_str((*result)[0]);
      });
}

void Porter::setup_autoincrement_sequence(
    const std::string& sqlite_table_name,
    const std::string& sqlite_id_column_name) {
  const auto seq_name =
      pg_get_serial_sequence(sqlite_table_name, sqlite_id_column_name);
  if (!seq_name.has_value() || seq_name->empty()) {
    throw std::runtime_error(
        "implicit sequence not found for table " + sqlite_table_name);
  }
  validate_sequence_name(*seq_name);

  // Проверяем наличие таблицы sqlite_sequence (она создаётся SQLite при первом AUTOINCREMENT).
  const auto has_seq_table = sqlite_store_->execute_sql(
      "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'");
  if (has_seq_table.empty()) {
    return;
  }

  const auto seq_val_opt = sqlite_store_->db_pool().simple_select_one_onecol(
      "sqlite_sequence",
      pcp::storage::SqlKeyValues{
          {"name", pcp::storage::SqlValue{sqlite_table_name}},
      },
      "seq",
      /*allow_none=*/true);
  if (!seq_val_opt.has_value() || pcp::storage::sql_is_null(*seq_val_opt)) {
    return;
  }

  const std::int64_t next_id = pcp::storage::sql_as_int(*seq_val_opt) + 1;
  postgres_store_->db_pool().run_interaction(
      "_setup_" + *seq_name,
      [seq = *seq_name, next_id](pcp::storage::LoggingTransaction& txn) {
        txn.execute("ALTER SEQUENCE " + seq + " RESTART WITH " +
                    std::to_string(next_id));
      });
}

void Porter::setup_auth_chain_sequence() {
  const auto rows = sqlite_store_->execute_sql(
      "SELECT MAX(chain_id) FROM event_auth_chains");
  if (rows.empty() || rows[0].empty() || pcp::storage::sql_is_null(rows[0][0])) {
    return;
  }
  const std::int64_t curr_chain_id = pcp::storage::sql_as_int(rows[0][0]);
  postgres_store_->db_pool().run_interaction(
      "_setup_event_auth_chain_id",
      [curr_chain_id](pcp::storage::LoggingTransaction& txn) {
        txn.execute("ALTER SEQUENCE event_auth_chain_id RESTART WITH " +
                    std::to_string(curr_chain_id + 1));
      });
}

void Porter::setup_all_sequences() {
  progress_.set_state("Setting up sequence generators");
  setup_state_group_id_seq();
  setup_user_id_seq();
  setup_events_stream_seqs();
  setup_sequence(
      "un_partial_stated_event_stream_sequence",
      {{"un_partial_stated_event_stream", "stream_id"}});
  setup_sequence(
      "un_partial_stated_room_stream_sequence",
      {{"un_partial_stated_room_stream", "stream_id"}});
  setup_sequence(
      "device_inbox_sequence",
      {
          {"device_inbox", "stream_id"},
          {"device_federation_outbox", "stream_id"},
      });
  setup_sequence(
      "account_data_sequence",
      {
          {"room_account_data", "stream_id"},
          {"room_tags_revisions", "stream_id"},
          {"account_data", "stream_id"},
      });
  setup_sequence(
      "receipts_sequence",
      {{"receipts_linearized", "stream_id"}});
  setup_sequence(
      "presence_stream_sequence",
      {{"presence_stream", "stream_id"}});
  setup_auth_chain_sequence();
  setup_sequence(
      "application_services_txn_id_seq",
      {{"application_services_txns", "txn_id"}});
  setup_sequence(
      "device_lists_sequence",
      {
          {"device_lists_stream", "stream_id"},
          {"user_signature_stream", "stream_id"},
          {"device_lists_outbound_pokes", "stream_id"},
          {"device_lists_changes_in_room", "stream_id"},
          {"device_lists_remote_pending", "stream_id"},
          {"device_lists_changes_converted_stream_position", "stream_id"},
      });
  setup_sequence(
      "e2e_cross_signing_keys_sequence",
      {{"e2e_cross_signing_keys", "stream_id"}});
  setup_sequence(
      "push_rules_stream_sequence",
      {{"push_rules_stream", "stream_id"}});
  setup_sequence(
      "pushers_sequence",
      {
          {"pushers", "id"},
          {"deleted_pushers", "stream_id"},
      });
  setup_autoincrement_sequence(
      "sliding_sync_connection_positions", "connection_position");
  setup_autoincrement_sequence(
      "sliding_sync_connection_required_state", "required_state_id");
  setup_autoincrement_sequence("sliding_sync_connections", "connection_key");
  setup_autoincrement_sequence(
      "state_groups_pending_deletion", "sequence_number");
  setup_sequence(
      "quarantined_media_id_seq",
      {{"quarantined_media_changes", "stream_id"}});
  setup_sequence(
      "profile_updates_sequence",
      {{"profile_updates", "stream_id"}});
}

// ============================================================================
// Porter::run() — основной конвейер миграции
// ============================================================================

PortResult Porter::run() {
  auto logger = pcp::logging::get_logger("synapse_port_db");
  end_error_.reset();
  end_error_traceback_.reset();

  try {
    // Разрешаем миграцию с устаревших версий SQLite (allow_outdated_version = true).
    if (!sqlite_store_) {
      const pcp::config::DatabaseConnectionConfig sqlite_db_cfg(
          "master-sqlite", sqlite_config_);
      sqlite_store_ =
          build_db_store(sqlite_db_cfg, /*allow_outdated_version=*/true);
    }

    // Проверка безопасности: auto_vacuum в SQLite обязан быть отключён.
    const bool autovacuum_on = sqlite_store_->db_pool().run_interaction(
        "is_sqlite_autovacuum_enabled",
        [](pcp::storage::LoggingTransaction& txn) {
          return Porter::is_sqlite_autovacuum_enabled(txn);
        });
    if (autovacuum_on) {
      end_error_ =
          "auto_vacuum is enabled in the SQLite database."
          " (This is not the default configuration.)\n"
          " This script relies on rowids being consistent and must not"
          " be used if the database could be vacuumed between re-runs.\n"
          " To disable auto_vacuum, you need to stop Synapse and run the "
          "following SQL:\n"
          " PRAGMA auto_vacuum=off;\n"
          " VACUUM;";
      return PortResult{false, *end_error_, "", 5};
    }

    // Проверяем, завершены ли все фоновые обновления в SQLite; если нет — прерываемся.
    if (!sqlite_store_->updates().has_completed_background_updates()) {
      end_error_ =
          "Pending background updates exist in the SQLite3 database."
          " Please start Synapse again and wait until every update has finished"
          " before running this script.\n";
      return PortResult{false, *end_error_, "", 5};
    }

    if (!postgres_store_) {
      postgres_store_ =
          build_db_store(hs_config_.database.get_single_database(),
                         /*allow_outdated_version=*/false);
    }

    remove_ignored_background_updates_from_database();
    run_background_updates_on_postgres();

    progress_.set_state("Creating port tables");

    // Пытаемся мигрировать старую таблицу port_from_sqlite3 (с единственной колонкой rowid).
    try {
      postgres_store_->db_pool().run_interaction(
          "alter_table", [](pcp::storage::LoggingTransaction& txn) {
            txn.execute(
                "ALTER TABLE IF EXISTS port_from_sqlite3 "
                "RENAME rowid TO forward_rowid");
            txn.execute(
                "ALTER TABLE IF EXISTS port_from_sqlite3 "
                "ADD backward_rowid bigint NOT NULL DEFAULT 0");
          });
    } catch (...) {
      // Игнорируем ошибку, если таблица ещё не существует или уже имеет новую схему.
    }

    postgres_store_->db_pool().run_interaction(
        "create_port_table", [](pcp::storage::LoggingTransaction& txn) {
          txn.execute(
              "CREATE TABLE IF NOT EXISTS port_from_sqlite3 ("
              " table_name varchar(100) NOT NULL UNIQUE,"
              " forward_rowid bigint NOT NULL,"
              " backward_rowid bigint NOT NULL"
              ")");
        });

    // Шаг 2: настраиваем генераторы последовательностей PostgreSQL ДО переноса таблиц.
    if (!options_.skip_sequence_setup && postgres_store_->engine().is_postgres()) {
      setup_all_sequences();
    }

    // Шаг 3: получаем пересечение списков таблиц в SQLite и целевой БД.
    progress_.set_state("Fetching tables");
    std::unordered_set<std::string> sqlite_tables;
    for (const auto& row : sqlite_store_->execute_sql(
             "SELECT name FROM sqlite_master WHERE type = 'table'")) {
      if (!row.empty() && !pcp::storage::sql_is_null(row[0])) {
        sqlite_tables.insert(pcp::storage::sql_as_str(row[0]));
      }
    }

    std::unordered_set<std::string> postgres_tables;
    const std::string_view pg_tables_sql =
        postgres_store_->engine().is_postgres()
            ? std::string_view(
                  "SELECT DISTINCT table_name FROM information_schema.tables")
            : std::string_view(
                  "SELECT name FROM sqlite_master WHERE type = 'table'");
    for (const auto& row : postgres_store_->execute_sql(pg_tables_sql)) {
      if (!row.empty() && !pcp::storage::sql_is_null(row[0])) {
        postgres_tables.insert(pcp::storage::sql_as_str(row[0]));
      }
    }

    std::vector<std::string> common_tables;
    for (const auto& t : sqlite_tables) {
      if (postgres_tables.contains(t)) {
        common_tables.push_back(t);
      }
    }
    std::sort(common_tables.begin(), common_tables.end());
    logger->info("Found " + std::to_string(common_tables.size()) + " tables");

    // Шаг 4: определяем объём оставшихся строк для каждой таблицы.
    progress_.set_state("Checking on port progress");
    std::map<std::string, TablePortInfo> tables_to_port_info_map;
    const auto& ignored = port_db_ignored_tables();

    for (const auto& table : common_tables) {
      if (table == "schema_version" || table == "applied_schema_deltas" ||
          table.starts_with("sqlite_")) {
        continue;
      }
      TablePortInfo info = setup_table(table);
      if (!ignored.contains(table)) {
        tables_to_port_info_map.emplace(table, std::move(info));
      }
    }

    // Шаг 5: копируем таблицы в топологическом порядке внешних ключей (FK).
    progress_.set_state("Copying to postgres");
    const auto constraints = get_table_constraints();
    std::unordered_set<std::string> tables_ported;

    while (!tables_to_port_info_map.empty()) {
      std::vector<std::string> tables_to_port;
      for (const auto& [table, info] : tables_to_port_info_map) {
        static_cast<void>(info);
        bool ready = true;
        if (const auto it = constraints.find(table); it != constraints.end()) {
          for (const auto& dep : it->second) {
            if (!tables_ported.contains(dep)) {
              ready = false;
              break;
            }
          }
        }
        if (ready) {
          tables_to_port.push_back(table);
        }
      }

      // Если ни одна таблица не готова из-за ссылок на пропущенные/внешние таблицы,
      // проверяем зависимости только среди ещё не перенесённых таблиц.
      if (tables_to_port.empty()) {
        for (const auto& [table, info] : tables_to_port_info_map) {
          static_cast<void>(info);
          bool ready = true;
          if (const auto it = constraints.find(table); it != constraints.end()) {
            for (const auto& dep : it->second) {
              if (tables_to_port_info_map.contains(dep)) {
                ready = false;
                break;
              }
            }
          }
          if (ready) {
            tables_to_port.push_back(table);
          }
        }
      }

      if (tables_to_port.empty()) {
        std::ostringstream oss;
        oss << "Circular foreign key dependency detected among remaining tables:";
        for (const auto& [table, info] : tables_to_port_info_map) {
          static_cast<void>(info);
          oss << ' ' << table;
        }
        throw std::runtime_error(oss.str());
      }

      for (const auto& table : tables_to_port) {
        const auto it = tables_to_port_info_map.find(table);
        const TablePortInfo info = it->second;
        tables_to_port_info_map.erase(it);

        handle_table(table,
                     info.postgres_size,
                     info.table_size,
                     info.forward_chunk,
                     info.backward_chunk);
        tables_ported.insert(table);
      }
    }

    progress_.done();
    return PortResult{true, "", "", 0};
  } catch (const std::exception& e) {
    const auto exc_info =
        pcp::logging::ExceptionInfo::from_exception(e, /*include_capture_stack=*/true);
    end_error_ = e.what();
    end_error_traceback_ = exc_info.traceback.empty()
                               ? exc_info.capture_stack
                               : exc_info.traceback;
    logger->exception("");
    return PortResult{false, *end_error_, *end_error_traceback_, 5};
  }
}

// ============================================================================
// Парсинг аргументов CLI и точка входа port_db_main
// ============================================================================

std::string port_db_usage() {
  return "usage: synapse_port_db [-h] [-v] --sqlite-database SQLITE_DATABASE "
         "--postgres-config POSTGRES_CONFIG [--curses] [--batch-size BATCH_SIZE]\n"
         "\n"
         "A script to port an existing synapse SQLite database to a new "
         "PostgreSQL database.\n"
         "\n"
         "options:\n"
         "  -h, --help                 show this help message and exit\n"
         "  -v                         enable verbose (DEBUG) logging\n"
         "  --sqlite-database FILE     The snapshot of the SQLite database file. "
         "This must not be currently used by a running synapse server\n"
         "  --postgres-config FILE     The database config file for the "
         "PostgreSQL database\n"
         "  --curses                   display a curses based progress UI\n"
         "  --batch-size BATCH_SIZE    The number of rows to select from the "
         "SQLite table each iteration [default=1000]\n";
}

PortDbOptions parse_port_db_args(const std::vector<std::string>& args) {
  PortDbOptions opts;

  auto parse_batch_size = [](const std::string& val) -> std::int64_t {
    std::size_t idx = 0;
    const long long parsed = std::stoll(val, &idx, 10);
    if (idx != val.size() || parsed <= 0) {
      throw std::invalid_argument(
          "argument --batch-size: invalid positive int value: '" + val + "'");
    }
    return static_cast<std::int64_t>(parsed);
  };

  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& arg = args[i];
    if (arg == "-h" || arg == "--help") {
      opts.show_help = true;
      return opts;
    }
    if (arg == "-v") {
      opts.verbose = true;
      continue;
    }
    if (arg == "--curses") {
      opts.curses = true;
      continue;
    }
    if (arg == "--sqlite-database") {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument(
            "argument --sqlite-database: expected one argument");
      }
      opts.sqlite_database = args[++i];
      continue;
    }
    constexpr std::string_view kSqlitePrefix = "--sqlite-database=";
    if (arg.starts_with(kSqlitePrefix)) {
      opts.sqlite_database = arg.substr(kSqlitePrefix.size());
      continue;
    }
    if (arg == "--postgres-config") {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument(
            "argument --postgres-config: expected one argument");
      }
      opts.postgres_config_path = args[++i];
      continue;
    }
    constexpr std::string_view kPostgresPrefix = "--postgres-config=";
    if (arg.starts_with(kPostgresPrefix)) {
      opts.postgres_config_path = arg.substr(kPostgresPrefix.size());
      continue;
    }
    if (arg == "--batch-size") {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument(
            "argument --batch-size: expected one argument");
      }
      opts.batch_size = parse_batch_size(args[++i]);
      continue;
    }
    constexpr std::string_view kBatchPrefix = "--batch-size=";
    if (arg.starts_with(kBatchPrefix)) {
      opts.batch_size = parse_batch_size(arg.substr(kBatchPrefix.size()));
      continue;
    }
    throw std::invalid_argument("unrecognized argument: " + arg);
  }

  std::vector<std::string> missing;
  if (opts.sqlite_database.empty()) {
    missing.emplace_back("--sqlite-database");
  }
  if (opts.postgres_config_path.empty()) {
    missing.emplace_back("--postgres-config");
  }
  if (!missing.empty()) {
    std::string msg = "the following arguments are required: ";
    for (std::size_t i = 0; i < missing.size(); ++i) {
      if (i > 0) {
        msg += ", ";
      }
      msg += missing[i];
    }
    throw std::invalid_argument(msg);
  }

  return opts;
}

int run_port_db(const PortDbOptions& options,
                std::ostream& out,
                std::ostream& err,
                PorterOptions porter_options) {
  if (options.show_help) {
    out << port_db_usage();
    return 0;
  }

  configure_port_db_logging(options.verbose, options.curses);

  if (!std::filesystem::is_regular_file(options.sqlite_database)) {
    err << "The sqlite database you specified does not exist, please check "
           "that you have the correct path.\n";
    return 1;
  }

  const pcp::Json sqlite_config = pcp::Json{
      {"name", "sqlite3"},
      {"args",
       {
           {"database", options.sqlite_database},
           {"cp_min", 1},
           {"cp_max", 1},
           {"check_same_thread", false},
       }},
  };

  YAML::Node hs_config;
  try {
    hs_config = pcp::config::read_yaml_file(options.postgres_config_path);
  } catch (const pcp::config::ConfigError& e) {
    err << e.format() << '\n';
    return 1;
  } catch (const std::exception& e) {
    err << e.what() << '\n';
    return 1;
  }

  if (!hs_config.IsDefined() || !hs_config.IsMap() ||
      !hs_config["database"].IsDefined() || hs_config["database"].IsNull() ||
      !hs_config["database"].IsMap()) {
    err << "The configuration file must have a 'database' section.\n";
    return 4;
  }

  const YAML::Node postgres_config = hs_config["database"];
  if (!postgres_config["name"].IsDefined() ||
      postgres_config["name"].IsNull() || !postgres_config["name"].IsScalar()) {
    err << "Malformed database config: no 'name'\n";
    return 2;
  }
  if (postgres_config["name"].Scalar() != "psycopg2") {
    err << "Database must use the 'psycopg2' connector.\n";
    return 3;
  }

  // Отключаем фоновые задачи, чтобы DataStore не запускал их во время переноса.
  hs_config["run_background_tasks_on"] = "some_other_process";

  pcp::config::HomeServerConfig config;
  try {
    config.parse_config_dict(hs_config, "", "");
  } catch (const pcp::config::ConfigError& e) {
    err << e.format() << '\n';
    return 5;
  } catch (const std::exception& e) {
    err << e.what() << '\n';
    return 5;
  }

  std::unique_ptr<Progress> progress;
  if (options.curses) {
    progress = std::make_unique<CursesProgress>(out);
  } else {
    progress = std::make_unique<TerminalProgress>(out);
  }

  Porter porter(sqlite_config,
                *progress,
                options.batch_size,
                config,
                nullptr,
                std::move(porter_options));
  const PortResult result = porter.run();

  if (!result.ok) {
    if (!result.stack_trace.empty()) {
      err << result.stack_trace << '\n';
    }
    err << result.error_message;
    if (!result.error_message.empty() && result.error_message.back() != '\n') {
      err << '\n';
    }
    return 5;
  }

  return 0;
}

int port_db_main(const std::vector<std::string>& args,
                 std::ostream& out,
                 std::ostream& err) {
  PortDbOptions opts;
  try {
    opts = parse_port_db_args(args);
  } catch (const std::exception& e) {
    err << "error: " << e.what() << '\n' << port_db_usage();
    return 2;
  }
  return run_port_db(opts, out, err);
}

int port_db_main(int argc,
                 char* const* argv,
                 std::ostream& out,
                 std::ostream& err) {
  std::vector<std::string> args;
  if (argc > 1 && argv != nullptr) {
    args.reserve(static_cast<std::size_t>(argc - 1));
    for (int i = 1; i < argc; ++i) {
      args.emplace_back(argv[i] != nullptr ? argv[i] : "");
    }
  }
  return port_db_main(args, out, err);
}

}  // namespace pcp::scripts
