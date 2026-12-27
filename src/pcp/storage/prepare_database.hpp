#pragma once

// Инициализация и миграция схемы базы данных PCP Server.
// Перевод synapse/storage/prepare_database.py и synapse/storage/schema/__init__.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/config/homeserver.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"

#include <filesystem>
#include <functional>
#include <istream>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage {

// ============================================================================
// Константы версий схемы БД (synapse/storage/schema/__init__.py)
// ============================================================================

// Текущая ожидаемая версия схемы базы данных Matrix Synapse v1.167.1.
inline constexpr int SCHEMA_VERSION = 97;

// Минимальная версия кода, совместимая с данной структурой схемы БД.
inline constexpr int SCHEMA_COMPAT_VERSION = 84;

// ============================================================================
// Исключения и сообщения об ошибках подготовки БД (prepare_database.py)
// ============================================================================

class PrepareDatabaseException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

class UpgradeDatabaseException : public PrepareDatabaseException {
 public:
  using PrepareDatabaseException::PrepareDatabaseException;
};

inline constexpr std::string_view OUTDATED_SCHEMA_ON_WORKER_ERROR =
    "Expected database schema version %i but got %i: run the main synapse process to "
    "upgrade the database schema before starting worker processes.";

inline constexpr std::string_view EMPTY_DATABASE_ON_WORKER_ERROR =
    "Uninitialised database: run the main synapse process to prepare the database "
    "schema before starting worker processes.";

inline constexpr std::string_view UNAPPLIED_DELTA_ON_WORKER_ERROR =
    "Database schema delta %s has not been applied: run the main synapse process to "
    "upgrade the database schema before starting worker processes.";

// ============================================================================
// Вспомогательные структуры состояния схемы и модульных миграций
// ============================================================================

// Снимок текущего состояния таблиц версионирования схемы (перевод _SchemaState).
struct SchemaState {
  // Текущая версия схемы в таблице schema_version.
  int current_version = 0;
  // Совместимая версия из schema_compat_version (nullopt, если таблица пуста).
  std::optional<int> compat_version;
  // Множество уже применённых дельта-файлов (вида "<version>/<file>") для current_version+.
  std::unordered_set<std::string> applied_deltas;
  // true, если текущая версия получена применением дельт; false — из full_schema.
  bool upgraded = false;

  [[nodiscard]] bool operator==(const SchemaState&) const = default;
};

// Файл SQL-схемы, предоставляемый внешним модулем (аналог (name, stream)).
struct ModuleSchemaFile {
  std::string name;
  std::string sql_content;
};

// Нативный C++-обработчик дельта-миграции (аналог .py-дельт с run_create / run_upgrade).
struct NativeDeltaHandler {
  std::function<void(LoggingTransaction&, const DatabaseEngine&)> run_create;
  std::function<void(LoggingTransaction&,
                     const DatabaseEngine&,
                     const config::HomeServerConfig&)>
      run_upgrade;
};

// Карта нативных дельта-обработчиков, индексированная по относительному пути "<ver>/<file>".
using NativeDeltaMap = std::unordered_map<std::string, NativeDeltaHandler>;

// Дополнительные параметры запуска prepare_database().
struct PrepareDatabaseOptions {
  // Каталог со схемами (common/, main/, state/). Если пуст — используется default_schema_path().
  std::filesystem::path schema_dir;
  // Схемы модулей (пары: полное имя модуля -> список SQL-файлов).
  std::vector<std::pair<std::string, std::vector<ModuleSchemaFile>>> module_schemas;
  // Необязательные C++-обработчики для дельт, требующих программной логики.
  NativeDeltaMap native_deltas;
  // Выполнять ли проверку соответствия server_name пользователям в БД перед обновлением.
  bool run_pre_upgrade_check = true;
};

// ============================================================================
// Функции определения пути схемы, разбора SQL-скриптов и подготовки БД
// ============================================================================

// Возвращает каталог со схемами БД (PCP_SCHEMA_DIR из окружения, макрос компиляции
// PCP_SCHEMA_DIR или локальный путь src/pcp/storage/schema).
[[nodiscard]] std::filesystem::path default_schema_path();

// Возвращает встроенный SQL создания таблиц schema_version, schema_compat_version,
// applied_schema_deltas и applied_module_schemas (synapse/storage/schema/common/schema_version.sql).
[[nodiscard]] std::string_view embedded_schema_version_sql() noexcept;

// Подготавливает физическую базу данных к работе: инициализирует полную схему v72
// и последовательно применяет все числовые дельты > 72 до SCHEMA_VERSION (97),
// либо обновляет существующую БД и применяет схемы модулей.
void prepare_database(
    LoggingDatabaseConnection& db_conn,
    const DatabaseEngine& database_engine,
    const config::HomeServerConfig* config = nullptr,
    const std::vector<std::string>& databases = {"main", "state"},
    const PrepareDatabaseOptions& options = {});

// Перегрузка для сырого Connection (оборачивает его в LoggingDatabaseConnection).
void prepare_database(
    Connection& db_conn,
    const DatabaseEngine& database_engine,
    const config::HomeServerConfig* config = nullptr,
    const std::vector<std::string>& databases = {"main", "state"},
    const PrepareDatabaseOptions& options = {});

// Проверяет согласованность существующей БД main с настроенным server_name
// перед выполнением миграций (перевод check_database_before_upgrade).
void check_database_before_upgrade(Cursor& cur,
                                   const DatabaseEngine& database_engine,
                                   const config::HomeServerConfig& config);

// Создаёт таблицы версионирования схемы (если отсутствуют) и читает текущее состояние.
// Возвращает std::nullopt для пустой/новой базы данных.
[[nodiscard]] std::optional<SchemaState> get_or_create_schema_state(
    Cursor& txn,
    const DatabaseEngine& database_engine,
    const std::filesystem::path& schema_dir = {});

// Применяет SQL-файлы схемы одного модуля, отмечая их в applied_module_schemas.
void apply_module_schema_files(
    Cursor& cur,
    const DatabaseEngine& database_engine,
    const std::string& modname,
    const std::vector<ModuleSchemaFile>& files);

// Разбирает поток/строку SQL на отдельные инструкции (удаляя /*...*/, -- и // комментарии).
[[nodiscard]] std::vector<std::string> get_statements(std::istream& input);
[[nodiscard]] std::vector<std::string> get_statements(std::string_view sql);

// Последовательно выполняет все SQL-инструкции, прочитанные из потока.
void execute_statements_from_stream(Cursor& cur, std::istream& input);

// Читает SQL-файл и выполняет его инструкции через execute_statements_from_stream().
void executescript_file(Cursor& txn, const std::filesystem::path& sql_file_path);

}  // namespace pcp::storage
