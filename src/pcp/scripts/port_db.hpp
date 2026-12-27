#pragma once

// Утилита потокового переноса базы данных Synapse/PCP из SQLite3 в PostgreSQL
// таблица за таблицей с поддержкой возобновления, топологической сортировки по FK,
// конвертации булевых/бинарных/FTS-полей и настройки последовательностей PostgreSQL.
// Перевод synapse/_scripts/synapse_port_db.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/config/database.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/prepare_database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/util/clock.hpp"

#include <cstdint>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::scripts {

// ============================================================================
// Константные таблицы метаданных миграции (synapse/_scripts/synapse_port_db.py)
// ============================================================================

// Карта столбцов SQLite (хранимых как 0/1), которые в PostgreSQL имеют тип BOOLEAN.
[[nodiscard]] const std::unordered_map<std::string, std::vector<std::string>>&
port_db_boolean_columns();

// Таблицы, из которых при обычной работе не удаляются строки (поддерживают докачку).
[[nodiscard]] const std::unordered_set<std::string>&
port_db_append_only_tables();

// Таблицы с AUTOINCREMENT (SQLite) / GENERATED ALWAYS AS IDENTITY (PostgreSQL),
// требующие OVERRIDING SYSTEM VALUE и отдельной синхронизации последовательности.
[[nodiscard]] const std::unordered_set<std::string>&
port_db_autoincrement_tables();

// Таблицы, пропускаемые при переносе (перегенерируются или эфемерные).
[[nodiscard]] const std::unordered_set<std::string>& port_db_ignored_tables();

// Фоновые обновления PostgreSQL, удаляемые перед запуском фоновых обновлений порта.
[[nodiscard]] const std::unordered_set<std::string>&
port_db_ignored_background_updates();

// ============================================================================
// Вспомогательная функция поиска максимального автосгенерированного user_id
// (перевод synapse/storage/databases/main/registration.py:find_max_generated_user_id_localpart)
// ============================================================================

[[nodiscard]] std::int64_t find_max_generated_user_id_localpart(
    pcp::storage::Cursor& cur);

// ============================================================================
// Индикаторы прогресса переноса (Progress, TerminalProgress, CursesProgress)
// ============================================================================

// Статистика прогресса переноса одной таблицы (аналог TypedDict TableProgress).
struct TableProgress {
  std::int64_t start = 0;
  std::int64_t num_done = 0;
  std::int64_t total = 0;
  int perc = 0;

  [[nodiscard]] bool operator==(const TableProgress&) const = default;
};

// Базовый потокобезопасный трекер прогресса переноса.
class Progress {
 public:
  Progress();
  virtual ~Progress() = default;

  virtual void add_table(const std::string& table,
                         std::int64_t cur,
                         std::int64_t size);
  virtual void update(const std::string& table, std::int64_t num_done);
  virtual void done();
  virtual void set_state(std::string_view state);

  [[nodiscard]] std::map<std::string, TableProgress> tables_snapshot() const;
  [[nodiscard]] std::int64_t start_time() const noexcept { return start_time_; }

 protected:
  mutable std::mutex mutex_;
  std::map<std::string, TableProgress> tables_;
  std::int64_t start_time_ = 0;
};

// Текстовый прогресс-репортер, выводящий состояние построчно в поток.
class TerminalProgress : public Progress {
 public:
  explicit TerminalProgress(std::ostream& out = std::cout);

  void update(const std::string& table, std::int64_t num_done) override;
  void set_state(std::string_view state) override;

 private:
  std::ostream& out_;
};

// Полноэкранный ANSI/терминальный прогресс-индикатор (перевод CursesProgress
// без внешней зависимости линковки от libncurses).
class CursesProgress : public Progress {
 public:
  explicit CursesProgress(std::ostream& out = std::cout,
                          bool wait_for_key = true,
                          int fallback_rows = 24,
                          int fallback_cols = 80);

  void update(const std::string& table, std::int64_t num_done) override;
  void render(bool force = false);
  void done() override;
  void set_state(std::string_view state) override;

  [[nodiscard]] std::int64_t total_processed() const;
  [[nodiscard]] std::int64_t total_remaining() const;
  [[nodiscard]] bool finished() const;

 private:
  [[nodiscard]] std::pair<int, int> query_terminal_size() const noexcept;
  void render_locked(bool force);

  std::ostream& out_;
  bool wait_for_key_ = true;
  int fallback_rows_ = 24;
  int fallback_cols_ = 80;
  double last_update_ = 0.0;
  bool finished_ = false;
  std::int64_t total_processed_ = 0;
  std::int64_t total_remaining_ = 0;
};

// ============================================================================
// PortStore — обёртка хранилища для операций переноса (перевод class Store)
// ============================================================================

class PortStore {
 public:
  PortStore(pcp::config::DatabaseConnectionConfig db_config,
            std::shared_ptr<pcp::storage::DatabaseEngine> engine,
            std::unique_ptr<pcp::storage::DatabasePool> pool,
            std::unique_ptr<pcp::storage::BackgroundUpdater> updates);
  ~PortStore();

  PortStore(const PortStore&) = delete;
  PortStore& operator=(const PortStore&) = delete;

  // Выполняет параметризованный SQL-запрос в транзакции и возвращает все строки.
  [[nodiscard]] std::vector<pcp::storage::SqlRow> execute_sql(
      std::string_view sql,
      const pcp::storage::SqlParams& params = {});

  // Пакетная вставка строк в таблицу (с опцией OVERRIDING SYSTEM VALUE на PostgreSQL).
  void insert_many_txn(pcp::storage::LoggingTransaction& txn,
                       std::string_view table,
                       const std::vector<std::string>& headers,
                       const std::vector<pcp::storage::SqlRow>& rows,
                       bool override_system_value = false) const;

  // Защитный метод из upstream Store: не допускает изменение is_public во время переноса.
  [[noreturn]] void set_room_is_public(std::string_view room_id,
                                       bool is_public) const;

  // Завершает фоновые задачи и закрывает пул соединений.
  void close();

  [[nodiscard]] const pcp::config::DatabaseConnectionConfig& db_config()
      const noexcept {
    return db_config_;
  }
  [[nodiscard]] const pcp::storage::DatabaseEngine& engine() const noexcept {
    return *engine_;
  }
  [[nodiscard]] pcp::storage::DatabasePool& db_pool() noexcept { return *pool_; }
  [[nodiscard]] const pcp::storage::DatabasePool& db_pool() const noexcept {
    return *pool_;
  }
  [[nodiscard]] pcp::storage::BackgroundUpdater& updates() noexcept {
    return *updates_;
  }
  [[nodiscard]] const pcp::storage::BackgroundUpdater& updates() const noexcept {
    return *updates_;
  }

 private:
  pcp::config::DatabaseConnectionConfig db_config_;
  std::shared_ptr<pcp::storage::DatabaseEngine> engine_;
  std::unique_ptr<pcp::storage::DatabasePool> pool_;
  std::unique_ptr<pcp::storage::BackgroundUpdater> updates_;
};

// ============================================================================
// Структуры состояния, параметров и результатов переноса БД
// ============================================================================

// Информация о прогрессе и границах сканирования одной таблицы при запуске переноса.
struct TablePortInfo {
  std::string table;
  std::int64_t postgres_size = 0;
  std::int64_t table_size = 0;
  std::int64_t forward_chunk = 1;
  std::int64_t backward_chunk = 0;

  [[nodiscard]] bool operator==(const TablePortInfo&) const = default;
};

// Результат выполнения Porter::run().
struct PortResult {
  bool ok = true;
  std::string error_message;
  std::string stack_trace;
  int exit_code = 0;
};

// Дополнительные параметры исполнения Porter (по умолчанию строгое боевое поведение).
struct PorterOptions {
  // Параметры prepare_database (например, пользовательский schema_dir).
  pcp::storage::PrepareDatabaseOptions prepare_options;
  // Необязательный колбэк регистрации обработчиков фоновых обновлений для Postgres/SQLite.
  std::function<void(pcp::storage::BackgroundUpdater&, std::string_view role)>
      register_background_updates;
  // Зафиксированное текущее время (мс Unix) для детерминированного теста sent_transactions.
  std::optional<std::int64_t> now_ms_override;
  // Пропускать ли prepare_database (только для предварительно подготовленных тестовых БД).
  bool skip_prepare = false;
  // Пропускать ли настройку последовательностей PostgreSQL (для SQLite-к-SQLite тестов).
  bool skip_sequence_setup = false;
};

// ============================================================================
// Porter — основной движок переноса SQLite3 -> PostgreSQL (перевод class Porter)
// ============================================================================

class Porter {
 public:
  Porter(pcp::Json sqlite_config,
         Progress& progress,
         std::int64_t batch_size,
         const pcp::config::HomeServerConfig& hs_config,
         pcp::util::Clock* clock = nullptr,
         PorterOptions options = {});

  ~Porter();

  Porter(const Porter&) = delete;
  Porter& operator=(const Porter&) = delete;

  // Запускает полный конвейер переноса SQLite3 -> PostgreSQL.
  // Возвращает PortResult (exit_code == 0 при успехе, 5 при фатальной ошибке).
  [[nodiscard]] PortResult run();

  // Создаёт и подготавливает PortStore (check_database + prepare_database + пул).
  [[nodiscard]] std::unique_ptr<PortStore> build_db_store(
      const pcp::config::DatabaseConnectionConfig& db_config,
      bool allow_outdated_version = false);

  // Преобразует пакет строк SQLite в формат PostgreSQL:
  // - отбрасывает первый столбец rowid (индекс 0),
  // - приводит булевые столбцы из BOOLEAN_COLUMNS к bool,
  // - сохраняет BLOB как vector<uint8_t> (BYTEA),
  // - отбрасывает с предупреждением строки, содержащие NUL ('\0') в текстовых столбцах.
  [[nodiscard]] static std::vector<pcp::storage::SqlRow> convert_rows(
      std::string_view table,
      const std::vector<std::string>& headers,
      const std::vector<pcp::storage::SqlRow>& rows);

  // Проверяет, включён ли PRAGMA auto_vacuum в SQLite (0 = off, 1 = full, 2 = incremental).
  [[nodiscard]] static bool is_sqlite_autovacuum_enabled(
      pcp::storage::LoggingTransaction& txn);

  // Подготавливает таблицу к переносу: проверяет возобновление (APPEND_ONLY_TABLES)
  // или очищает целевую таблицу (TRUNCATE ... CASCADE), возвращает границы и объём.
  [[nodiscard]] TablePortInfo setup_table(const std::string& table);

  // Возвращает карту зависимостей внешних ключей: table -> множество родительских таблиц.
  [[nodiscard]] std::unordered_map<std::string, std::unordered_set<std::string>>
  get_table_constraints();

  // Выполняет потоковый перенос одной таблицы с двунаправленным обходом rowid
  // (прямо >= 1 и обратно <= 0) пакетами по batch_size строк.
  void handle_table(const std::string& table,
                    std::int64_t postgres_size,
                    std::int64_t table_size,
                    std::int64_t forward_chunk,
                    std::int64_t backward_chunk);

  // Специализированный перенос полнотекстовой таблицы event_search с JOIN events
  // и преобразованием value через to_tsvector('english', ?) на PostgreSQL.
  void handle_search_table(std::int64_t postgres_size,
                           std::int64_t table_size,
                           std::int64_t forward_chunk,
                           std::int64_t backward_chunk);

  // Удаляет игнорируемые фоновые обновления из таблицы background_updates целевой БД.
  void remove_ignored_background_updates_from_database();

  // Выполняет все ожидающие фоновые обновления в целевой БД PostgreSQL.
  void run_background_updates_on_postgres();

  // Инъекция заранее открытых хранилищ (удобно для модульных тестов).
  void set_stores(std::unique_ptr<PortStore> sqlite_store,
                  std::unique_ptr<PortStore> postgres_store);

  [[nodiscard]] const std::optional<std::string>& end_error() const noexcept {
    return end_error_;
  }
  [[nodiscard]] const std::optional<std::string>& end_error_traceback()
      const noexcept {
    return end_error_traceback_;
  }
  [[nodiscard]] std::int64_t batch_size() const noexcept { return batch_size_; }

 private:
  struct SentTransactionsSetup {
    std::int64_t next_chunk = 1;
    std::int64_t inserted_rows = 0;
    std::int64_t total_count = 0;
  };

  void setup_all_sequences();
  void setup_state_group_id_seq();
  void setup_user_id_seq();
  void setup_events_stream_seqs();
  void setup_sequence(
      const std::string& sequence_name,
      const std::vector<std::pair<std::string, std::string>>& stream_id_tables);
  void setup_autoincrement_sequence(const std::string& sqlite_table_name,
                                    const std::string& sqlite_id_column_name);
  [[nodiscard]] std::optional<std::string> pg_get_serial_sequence(
      const std::string& table,
      const std::string& column);
  void setup_auth_chain_sequence();

  [[nodiscard]] SentTransactionsSetup setup_sent_transactions();
  [[nodiscard]] std::int64_t get_remaining_count_to_port(
      const std::string& table,
      std::int64_t forward_chunk,
      std::int64_t backward_chunk);
  [[nodiscard]] std::int64_t get_already_ported_count(const std::string& table);
  [[nodiscard]] std::pair<std::int64_t, std::int64_t> get_total_count_to_port(
      const std::string& table,
      std::int64_t forward_chunk,
      std::int64_t backward_chunk);

  [[nodiscard]] std::int64_t current_time_ms() const;

  pcp::Json sqlite_config_;
  Progress& progress_;
  std::int64_t batch_size_ = 1000;
  const pcp::config::HomeServerConfig& hs_config_;
  std::unique_ptr<pcp::util::SystemClock> owned_clock_;
  pcp::util::Clock* clock_ = nullptr;
  PorterOptions options_;

  std::unique_ptr<PortStore> sqlite_store_;
  std::unique_ptr<PortStore> postgres_store_;

  std::optional<std::string> end_error_;
  std::optional<std::string> end_error_traceback_;
};

// ============================================================================
// Параметры CLI и точки входа synapse_port_db
// ============================================================================

struct PortDbOptions {
  bool verbose = false;
  std::string sqlite_database;
  std::string postgres_config_path;
  bool curses = false;
  std::int64_t batch_size = 1000;
  bool show_help = false;

  [[nodiscard]] bool operator==(const PortDbOptions&) const = default;
};

// Формирует текст справки по аргументам командной строки synapse_port_db.
[[nodiscard]] std::string port_db_usage();

// Разбирает аргументы командной строки (без argv[0]).
// Выбрасывает std::invalid_argument при ошибках аргументов.
[[nodiscard]] PortDbOptions parse_port_db_args(
    const std::vector<std::string>& args);

// Выполняет перенос БД по разобранным параметрам.
// Коды возврата совпадают с synapse_port_db.py:
//   0 — успех,
//   1 — файл SQLite не найден,
//   2 — отсутствует 'name' в секции database,
//   3 — движок БД не 'psycopg2',
//   4 — отсутствует секция 'database' в конфиге,
//   5 — ошибка в процессе выполнения Porter::run().
[[nodiscard]] int run_port_db(const PortDbOptions& options,
                              std::ostream& out = std::cout,
                              std::ostream& err = std::cerr,
                              PorterOptions porter_options = {});

// Точка входа CLI (вектор аргументов без argv[0]).
[[nodiscard]] int port_db_main(const std::vector<std::string>& args,
                               std::ostream& out = std::cout,
                               std::ostream& err = std::cerr);

// Перегрузка точки входа CLI для прямого вызова из main(int argc, char** argv).
[[nodiscard]] int port_db_main(int argc,
                               char* const* argv,
                               std::ostream& out = std::cout,
                               std::ostream& err = std::cerr);

}  // namespace pcp::scripts
