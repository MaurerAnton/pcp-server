#pragma once

// Подсистема фоновых обновлений схемы и данных БД с адаптивным подбором
// размера пакета, зависимостями, паузой/возобновлением, фоновым созданием
// индексов и валидацией ограничений (CONSTRAINT).
// Перевод synapse/storage/background_updates.py Matrix Synapse v1.167.1.

#include "pcp/pch.hpp"
#include "pcp/config/ops_observability.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/sequence.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <concepts>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage {

// ============================================================================
// Ограничения таблиц (Constraint, ForeignKeyConstraint, NotNullConstraint)
// Используются в register_background_validate_constraint_and_delete_rows
// и run_validate_constraint_and_delete_rows_schema_delta.
// ============================================================================

class Constraint {
 public:
  virtual ~Constraint() = default;

  // Возвращает SQL-выражение, проверяющее соответствие строки таблицы ограничению.
  [[nodiscard]] virtual std::string make_check_clause(
      std::string_view table) const = 0;

  // Возвращает SQL-фрагмент создания ограничения для ALTER TABLE ... ADD CONSTRAINT
  // (используется только в PostgreSQL).
  [[nodiscard]] virtual std::string make_constraint_clause_postgres() const = 0;
};

// Ограничение внешнего ключа (FOREIGN KEY).
class ForeignKeyConstraint final : public Constraint {
 public:
  ForeignKeyConstraint(std::string referenced_table_in,
                       std::vector<std::pair<std::string, std::string>> columns_in,
                       bool deferred_in = false);

  [[nodiscard]] std::string make_check_clause(
      std::string_view table) const override;
  [[nodiscard]] std::string make_constraint_clause_postgres() const override;

  std::string referenced_table;
  std::vector<std::pair<std::string, std::string>> columns;
  bool deferred = false;
};

// Ограничение NOT NULL для столбца.
class NotNullConstraint final : public Constraint {
 public:
  explicit NotNullConstraint(std::string column_in);

  [[nodiscard]] std::string make_check_clause(
      std::string_view table) const override;
  [[nodiscard]] std::string make_constraint_clause_postgres() const override;

  std::string column;
};

// ============================================================================
// ValidateConstraintProgress — JSON-состояние фоновой валидации ограничения
// ============================================================================

struct ValidateConstraintProgress {
  enum class State : uint8_t {
    Check,
    Validate,
  };

  State state = State::Validate;
  std::vector<SqlValue> lower_bound;

  [[nodiscard]] static ValidateConstraintProgress from_json(
      const pcp::Json& progress);
  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] static std::string_view state_to_string(State s) noexcept;
  [[nodiscard]] static State state_from_string(std::string_view s);
};

// ============================================================================
// Типы обработчиков, контроллера обновлений, статистики и статусов
// ============================================================================

// Сигнатура обработчика фонового обновления: (progress_json, batch_size) -> items_updated.
using BackgroundUpdateCallback =
    std::function<int64_t(const pcp::Json& progress, int64_t batch_size)>;

// Дескриптор зарегистрированного обработчика фонового обновления.
struct BackgroundUpdateHandler {
  BackgroundUpdateCallback callback;
  // true для одноразовых операций (например, CREATE INDEX / VALIDATE CONSTRAINT),
  // игнорирующих целевую длительность пакета target_duration_ms.
  bool oneshot = false;
};

// RAII-область выполнения одного пакета фонового обновления
// (аналог AsyncContextManager[int], возвращаемого ON_UPDATE_CALLBACK).
class BackgroundUpdateScope {
 public:
  BackgroundUpdateScope() noexcept = default;
  explicit BackgroundUpdateScope(int64_t target_duration_ms_in,
                                 std::function<void()> on_exit_in = {}) noexcept;
  ~BackgroundUpdateScope() noexcept;

  BackgroundUpdateScope(const BackgroundUpdateScope&) = delete;
  BackgroundUpdateScope& operator=(const BackgroundUpdateScope&) = delete;
  BackgroundUpdateScope(BackgroundUpdateScope&& other) noexcept;
  BackgroundUpdateScope& operator=(BackgroundUpdateScope&& other) noexcept;

  [[nodiscard]] int64_t target_duration_ms() const noexcept {
    return target_duration_ms_;
  }

 private:
  int64_t target_duration_ms_ = 100;
  std::function<void()> on_exit_;
  bool active_ = false;
};

// Хуки внешнего контроллера модулей (ON_UPDATE_CALLBACK / DEFAULT / MIN).
using OnUpdateCallback = std::function<BackgroundUpdateScope(
    std::string_view update_name,
    std::string_view database_name,
    bool oneshot)>;
using DefaultBatchSizeCallback = std::function<int64_t(
    std::string_view update_name, std::string_view database_name)>;
using MinBatchSizeCallback = std::function<int64_t(
    std::string_view update_name, std::string_view database_name)>;

// Отслеживает скорость и объём обработки одного фонового обновления с помощью
// экспоненциального скользящего среднего (EMA с alpha = 0.1).
class BackgroundUpdatePerformance {
 public:
  explicit BackgroundUpdatePerformance(std::string name_in);

  // Обновляет накопленные счётчики и EMA после выполнения очередного пакета.
  void update(int64_t item_count, double duration_ms) noexcept;

  // Оценка текущей скорости (элементов/мс) по EMA; nullopt до первого обработанного элемента.
  [[nodiscard]] std::optional<double> average_items_per_ms() const noexcept;

  // Средняя скорость (элементов/мс) за всё время работы обновления.
  [[nodiscard]] std::optional<double> total_items_per_ms() const noexcept;

  // Сериализует статистику в формат ответа Admin API (/background_updates/status).
  [[nodiscard]] pcp::Json to_json() const;

  std::string name;
  int64_t total_item_count = 0;
  double total_duration_ms = 0.0;
  double avg_item_count = 0.0;
  double avg_duration_ms = 0.0;
};

// Статус подсистемы фоновых обновлений (используется как метрика Prometheus).
enum class UpdaterStatus : int {
  ABORTED = -1,
  DISABLED = 0,
  NOT_STARTED = 1,
  RUNNING_UPDATE = 2,
  COMPLETE = 3,
};

[[nodiscard]] std::string_view updater_status_to_string(
    UpdaterStatus status) noexcept;

// ============================================================================
// BackgroundUpdater — планировщик и исполнитель фоновых обновлений БД
// ============================================================================

class BackgroundUpdater {
 public:
  explicit BackgroundUpdater(
      DbExecutor db,
      pcp::util::Clock* clock = nullptr,
      std::string server_name = "localhost",
      config::BackgroundUpdateConfig config = config::BackgroundUpdateConfig());

  BackgroundUpdater(Connection& conn,
                    const DatabaseEngine& engine,
                    pcp::util::Clock* clock = nullptr,
                    std::string database_name = "master",
                    std::string server_name = "localhost",
                    config::BackgroundUpdateConfig config = config::BackgroundUpdateConfig());

  // Перегрузки конструкторов для прямой интеграции с forward-declared DatabasePool.
  template <typename PoolT>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool>
  explicit BackgroundUpdater(
      PoolT* db_pool,
      pcp::util::Clock* clock = nullptr,
      std::string server_name = "localhost",
      config::BackgroundUpdateConfig config = config::BackgroundUpdateConfig())
      : BackgroundUpdater(adapt_database_pool(db_pool),
                          clock,
                          std::move(server_name),
                          std::move(config)) {}

  template <typename PoolT>
    requires std::same_as<std::remove_cv_t<PoolT>, DatabasePool>
  explicit BackgroundUpdater(
      PoolT& db_pool,
      pcp::util::Clock* clock = nullptr,
      std::string server_name = "localhost",
      config::BackgroundUpdateConfig config = config::BackgroundUpdateConfig())
      : BackgroundUpdater(&db_pool,
                          clock,
                          std::move(server_name),
                          std::move(config)) {}

  ~BackgroundUpdater();

  BackgroundUpdater(const BackgroundUpdater&) = delete;
  BackgroundUpdater& operator=(const BackgroundUpdater&) = delete;

  // Останавливает фоновые обновления, очищает зарегистрированные обработчики
  // и дожидается завершения фонового потока (если он был запущен).
  void shutdown();

  // Приостанавливает выполнение фоновых обновлений (Admin API / управление нагрузкой).
  void pause();

  // Возобновляет выполнение фоновых обновлений; при start_background_task == true
  // немедленно перезапускает фоновую задачу.
  void resume(bool start_background_task = false);

  [[nodiscard]] bool is_enabled() const noexcept {
    return enabled_.load(std::memory_order_acquire);
  }
  void set_enabled(bool enabled);

  // Возвращает текущий статус планировщика фоновых обновлений.
  [[nodiscard]] UpdaterStatus get_status() const;

  // Возвращает JSON-снимок статуса для Admin API (/background_updates/status).
  [[nodiscard]] pcp::Json get_status_json() const;

  // Возвращает копию статистики текущего выполняемого обновления (если есть).
  [[nodiscard]] std::optional<BackgroundUpdatePerformance>
  get_current_update() const;

  // Регистрирует пользовательские хуки контроллера фоновых обновлений из модуля.
  // В точности как в upstream, принимаются колбэки только первого модуля.
  void register_update_controller_callbacks(
      OnUpdateCallback on_update,
      DefaultBatchSizeCallback default_batch_size = {},
      MinBatchSizeCallback min_batch_size = {});

  // Запускает фоновый поток выполнения обновлений (сбрасывает _all_done и кэш
  // завершённых обновлений — вызывается на старте и при Admin API rescheduling).
  void start_doing_background_updates();

  // Последовательно выполняет фоновые обновления до их исчерпания или отключения.
  // После 5 подряд идущих сбоев переводит статус в ABORTED и бросает std::runtime_error.
  void run_background_updates(bool sleep);

  // Проверяет, завершены ли все фоновые обновления в таблице background_updates.
  [[nodiscard]] bool has_completed_background_updates();

  // Проверяет, завершено ли конкретное фоновое обновление (с кэшированием).
  [[nodiscard]] bool has_completed_background_update(
      std::string_view update_name);

  // Проверяет, завершены ли все перечисленные фоновые обновления.
  [[nodiscard]] bool have_completed_background_updates(
      const std::vector<std::string>& update_names);

  // Выполняет один пакет следующего доступного обновления из таблицы
  // `background_updates` (с учётом `ordering` и `depends_on`).
  // Возвращает true, если очередь обновлений пуста; иначе false.
  [[nodiscard]] bool do_next_background_update(bool sleep = true);

  // Регистрирует обработчик фонового обновления.
  void register_background_update_handler(
      std::string update_name,
      BackgroundUpdateCallback update_handler,
      bool oneshot = false);

  // Псевдоним для register_background_update_handler.
  void register_update_handler(std::string update_name,
                               BackgroundUpdateCallback update_handler,
                               bool oneshot = false);

  // Регистрирует один и тот же обработчик для нескольких имён фоновых обновлений.
  void register_update_handler_n(const std::vector<std::string>& update_names,
                                 BackgroundUpdateCallback update_handler,
                                 bool oneshot = false);

  // Регистрирует обработчик фонового обновления с фиксированным/ограниченным
  // размером пакета `fixed_batch_size` (полезно для фиксированных N-шаговых обновлений).
  void register_update_handler_n(std::string update_name,
                                 int64_t fixed_batch_size,
                                 BackgroundUpdateCallback update_handler,
                                 bool oneshot = false);

  // Регистрирует одноразовое фоновое обновление для создания индекса БД
  // (CONCURRENTLY на PostgreSQL, IF NOT EXISTS на SQLite).
  void register_background_index_update(
      std::string update_name,
      std::string index_name,
      std::string table,
      std::vector<std::string> columns,
      std::optional<std::string> where_clause = std::nullopt,
      bool unique = false,
      bool psql_only = false,
      std::optional<std::string> replaces_index = std::nullopt);

  // Регистрирует фоновую валидацию ограничения PostgreSQL (ALTER TABLE ... VALIDATE CONSTRAINT).
  void register_background_validate_constraint(std::string update_name,
                                               std::string constraint_name,
                                               std::string table);

  // Создаёт индекс в фоновом режиме (поддерживает PostgreSQL CONCURRENTLY и SQLite).
  void create_index_in_background(
      std::string_view index_name,
      std::string_view table,
      const std::vector<std::string>& columns,
      const std::optional<std::string>& where_clause = std::nullopt,
      bool unique = false,
      bool psql_only = false,
      const std::optional<std::string>& replaces_index = std::nullopt);

  // Регистрирует фоновую валидацию ограничения PostgreSQL с удалением
  // несоответствующих строк.
  void register_background_validate_constraint_and_delete_rows(
      std::string update_name,
      std::string table,
      std::string constraint_name,
      std::shared_ptr<const Constraint> constraint,
      std::vector<std::string> unique_columns);

  // Выполняет один шаг валидации ограничения NOT VALID и очистки невалидных строк.
  int64_t validate_constraint_and_delete_in_background(
      std::string_view update_name,
      std::string_view table,
      std::string_view constraint_name,
      const Constraint& constraint,
      const std::vector<std::string>& unique_columns,
      const pcp::Json& progress,
      int64_t batch_size);

  // Удаляет завершённое фоновое обновление из таблицы `background_updates`.
  void end_background_update(std::string_view update_name);

  // Сохраняет обновлённый progress_json фонового обновления в новой транзакции.
  void background_update_progress(std::string_view update_name,
                                  const pcp::Json& progress);

  // Сохраняет обновлённый progress_json внутри уже открытой транзакции.
  void background_update_progress_txn(Cursor& txn,
                                      std::string_view update_name,
                                      const pcp::Json& progress);

  // Добавляет новую задачу в очередь `background_updates` (параметризованный INSERT).
  void enqueue_update(
      std::string_view update_name,
      const pcp::Json& progress = pcp::Json::object(),
      std::optional<std::string_view> depends_on = std::nullopt,
      int64_t ordering = 0);

  // Декодирует progress_json из столбца БД (TEXT / BYTEA / JSON) в pcp::Json.
  [[nodiscard]] static pcp::Json decode_progress_json(const SqlValue& db_content);

  // Настройки адаптивного расчёта размера пакета и пауз между пакетами.
  [[nodiscard]] int64_t minimum_background_batch_size() const noexcept {
    return minimum_background_batch_size_.load(std::memory_order_acquire);
  }
  void set_minimum_background_batch_size(int64_t size) noexcept {
    minimum_background_batch_size_.store(size > 0 ? size : 1,
                                         std::memory_order_release);
  }

  [[nodiscard]] int64_t default_background_batch_size() const noexcept {
    return default_background_batch_size_.load(std::memory_order_acquire);
  }
  void set_default_background_batch_size(int64_t size) noexcept {
    default_background_batch_size_.store(size > 0 ? size : 1,
                                         std::memory_order_release);
  }

  [[nodiscard]] int64_t update_duration_ms() const noexcept {
    return update_duration_ms_.load(std::memory_order_acquire);
  }
  void set_update_duration_ms(int64_t duration_ms) noexcept {
    update_duration_ms_.store(duration_ms > 0 ? duration_ms : 1,
                              std::memory_order_release);
  }

  [[nodiscard]] int64_t target_duration_ms() const noexcept {
    return update_duration_ms();
  }
  void set_target_duration_ms(int64_t duration_ms) noexcept {
    set_update_duration_ms(duration_ms);
  }

  [[nodiscard]] int64_t sleep_duration_ms() const noexcept {
    return sleep_duration_ms_.load(std::memory_order_acquire);
  }
  void set_sleep_duration_ms(int64_t duration_ms) noexcept {
    sleep_duration_ms_.store(duration_ms >= 0 ? duration_ms : 0,
                             std::memory_order_release);
  }

  [[nodiscard]] bool sleep_enabled() const noexcept {
    return sleep_enabled_.load(std::memory_order_acquire);
  }
  void set_sleep_enabled(bool enabled) noexcept {
    sleep_enabled_.store(enabled, std::memory_order_release);
  }

  [[nodiscard]] const std::string& database_name() const noexcept {
    return database_name_;
  }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }

 private:
  [[nodiscard]] BackgroundUpdateScope get_context_manager_for_update(
      bool sleep,
      std::string_view update_name,
      std::string_view database_name,
      bool oneshot);

  [[nodiscard]] int64_t compute_default_batch_size(
      std::string_view update_name, std::string_view database_name);
  [[nodiscard]] int64_t compute_min_batch_size(
      std::string_view update_name, std::string_view database_name);

  std::size_t do_background_update(double desired_duration_ms);
  [[nodiscard]] int64_t now_msec() const;
  void sleep_between_batches(int64_t duration_ms);

  DbExecutor db_;
  pcp::util::Clock* clock_ = nullptr;
  std::string server_name_;
  std::string database_name_;

  mutable std::mutex state_mutex_;
  std::optional<std::string> current_background_update_;
  OnUpdateCallback on_update_callback_;
  DefaultBatchSizeCallback default_batch_size_callback_;
  MinBatchSizeCallback min_batch_size_callback_;

  std::unordered_map<std::string, BackgroundUpdatePerformance>
      background_update_performance_;
  std::unordered_map<std::string, BackgroundUpdateHandler>
      background_update_handlers_;
  std::unordered_set<std::string> completed_background_updates_;

  bool all_done_ = false;
  bool running_ = false;
  bool aborted_ = false;
  std::atomic<bool> enabled_{true};

  std::atomic<int64_t> minimum_background_batch_size_{1};
  std::atomic<int64_t> default_background_batch_size_{100};
  std::atomic<int64_t> update_duration_ms_{100};
  std::atomic<int64_t> sleep_duration_ms_{1000};
  std::atomic<bool> sleep_enabled_{true};

  std::mutex sleep_mutex_;
  std::condition_variable sleep_cv_;
  std::mutex thread_mutex_;
  std::thread bg_thread_;
};

// ============================================================================
// Схема-дельта валидации ограничения и удаления несоответствующих строк
// (перевод run_validate_constraint_and_delete_rows_schema_delta)
// ============================================================================

void run_validate_constraint_and_delete_rows_schema_delta(
    Cursor& txn,
    const DatabaseEngine& database_engine,
    int64_t ordering,
    std::string_view update_name,
    std::string_view table,
    std::string_view constraint_name,
    const Constraint& constraint,
    std::string_view sqlite_table_name,
    std::string_view sqlite_table_schema);

}  // namespace pcp::storage
