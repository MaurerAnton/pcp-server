#pragma once

// Планировщик возобновляемых фоновых задач, диспетчер сигналов Distributor и
// построитель дерева HTTP-ресурсов (перевод synapse/util/task_scheduler.py,
// synapse/util/distributor.py и synapse/util/httpresourcetree.py из Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/system_utils.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::util {

// ============================================================================
// Часть 1: TaskScheduler (перевод synapse/util/task_scheduler.py)
// ============================================================================

// Статус запланированной задачи (соответствует synapse.types.TaskStatus).
enum class TaskStatus : std::uint8_t {
  SCHEDULED,
  ACTIVE,
  COMPLETE,
  FAILED,
  CANCELLED,
};

std::string_view task_status_to_string(TaskStatus status) noexcept;
std::optional<TaskStatus> task_status_from_string(std::string_view value) noexcept;

void to_json(pcp::Json& j, TaskStatus status);
void from_json(const pcp::Json& j, TaskStatus& status);

// Описание запланированной задачи (соответствует synapse.types.ScheduledTask).
struct ScheduledTask {
  std::string id;
  std::string action;
  TaskStatus status = TaskStatus::SCHEDULED;
  std::int64_t timestamp = 0;
  std::optional<std::string> resource_id;
  std::optional<pcp::Json> params;
  std::optional<pcp::Json> result;
  std::optional<std::string> error;

  pcp::Json to_json() const;
  static ScheduledTask from_json(const pcp::Json& j);

  bool operator==(const ScheduledTask& other) const = default;
};

void to_json(pcp::Json& j, const ScheduledTask& task);
void from_json(const pcp::Json& j, ScheduledTask& task);

// Результат, возвращаемый функцией-обработчиком задачи: (status, result, error).
struct TaskResult {
  TaskStatus status = TaskStatus::COMPLETE;
  std::optional<pcp::Json> result = std::nullopt;
  std::optional<std::string> error = std::nullopt;
};

// Абстрактное хранилище запланированных задач (отделяет TaskScheduler от слоя БД).
class TaskStore {
 public:
  virtual ~TaskStore() = default;

  virtual void insert_scheduled_task(const ScheduledTask& task) = 0;

  virtual bool update_scheduled_task(
      const std::string& id,
      std::int64_t timestamp,
      std::optional<TaskStatus> status = std::nullopt,
      std::optional<pcp::Json> result = std::nullopt,
      std::optional<std::string> error = std::nullopt) = 0;

  virtual std::optional<ScheduledTask> get_scheduled_task(
      const std::string& id) = 0;

  virtual std::vector<ScheduledTask> get_scheduled_tasks(
      const std::optional<std::vector<std::string>>& actions = std::nullopt,
      const std::optional<std::string>& resource_id = std::nullopt,
      const std::optional<std::vector<TaskStatus>>& statuses = std::nullopt,
      std::optional<std::int64_t> max_timestamp = std::nullopt,
      std::optional<std::size_t> limit = std::nullopt) = 0;

  virtual void delete_scheduled_task(const std::string& id) = 0;
};

// Потокобезопасная реализация TaskStore в памяти (для тестов и автономного запуска).
class InMemoryTaskStore final : public TaskStore {
 public:
  void insert_scheduled_task(const ScheduledTask& task) override;

  bool update_scheduled_task(
      const std::string& id,
      std::int64_t timestamp,
      std::optional<TaskStatus> status = std::nullopt,
      std::optional<pcp::Json> result = std::nullopt,
      std::optional<std::string> error = std::nullopt) override;

  std::optional<ScheduledTask> get_scheduled_task(
      const std::string& id) override;

  std::vector<ScheduledTask> get_scheduled_tasks(
      const std::optional<std::vector<std::string>>& actions = std::nullopt,
      const std::optional<std::string>& resource_id = std::nullopt,
      const std::optional<std::vector<TaskStatus>>& statuses = std::nullopt,
      std::optional<std::int64_t> max_timestamp = std::nullopt,
      std::optional<std::size_t> limit = std::nullopt) override;

  void delete_scheduled_task(const std::string& id) override;

  void clear();
  std::size_t size() const;

 private:
  mutable std::mutex mutex_;
  std::unordered_map<std::string, ScheduledTask> tasks_;
};

// Хуки репликации для воркеров, делегирующих запуск/отмену задач главному процессу.
struct TaskSchedulerReplicationHooks {
  std::function<void(const std::string& task_id)> send_new_active_task;
  std::function<void(const std::string& task_id)> send_cancel_task;
};

// Настройки планировщика задач.
struct TaskSchedulerConfig {
  std::string server_name = "localhost";
  std::string instance_id = "master";
  std::size_t max_concurrent_tasks = 5;
  bool run_background_tasks = true;
  bool auto_start_loops = true;
  pcp::metrics::BackgroundProcessMetrics* bg_metrics = nullptr;
};

// Глобальная метрика числа одновременно выполняемых задач (synapse_scheduler_running_tasks).
pcp::metrics::LaterGauge& running_tasks_gauge();

// Планировщик персистентных возобновляемых задач (перевод TaskScheduler из task_scheduler.py).
class TaskScheduler {
 public:
  // Интервал периодической проверки очереди задач (1 минута).
  static constexpr Duration SCHEDULE_INTERVAL = Duration::from_minutes(1);
  // Интервал очистки устаревших задач (30 минут).
  static constexpr std::int64_t CLEANUP_INTERVAL_MS = 30LL * 60 * 1000;
  // Срок хранения завершённых/проваленных задач до удаления (7 дней).
  static constexpr std::int64_t KEEP_TASKS_FOR_MS = 7LL * 24 * 60 * 60 * 1000;
  // Максимальное число одновременно работающих задач по умолчанию.
  static constexpr std::size_t DEFAULT_MAX_CONCURRENT_RUNNING_TASKS = 5;
  // Порог давности обновления (24 часа), после которого логируется предупреждение о зависании.
  static constexpr std::int64_t LAST_UPDATE_BEFORE_WARNING_MS =
      24LL * 60 * 60 * 1000;
  // Интервал периодического логирования прогресса выполняющейся задачи (5 минут).
  static constexpr Duration OCCASIONAL_REPORT_INTERVAL = Duration::from_minutes(5);

  using ActionCallback = std::function<TaskResult(const ScheduledTask&)>;
  using CancellableActionCallback =
      std::function<TaskResult(const ScheduledTask&, CancellationToken)>;

  TaskScheduler(Clock& clock,
                TaskStore& store,
                TaskSchedulerConfig config = {},
                TaskSchedulerReplicationHooks replication_hooks = {});
  ~TaskScheduler();

  TaskScheduler(const TaskScheduler&) = delete;
  TaskScheduler& operator=(const TaskScheduler&) = delete;

  // Регистрирует обработчик для именованного действия (action_name).
  void register_action(ActionCallback function, std::string action_name);
  void register_action(CancellableActionCallback function, std::string action_name);

  // Планирует новую задачу; если timestamp не задан или уже в прошлом, запускает немедленно.
  // Возвращает сгенерированный 16-символьный идентификатор задачи.
  std::string schedule_task(
      const std::string& action,
      std::optional<std::string> resource_id = std::nullopt,
      std::optional<std::int64_t> timestamp = std::nullopt,
      std::optional<pcp::Json> params = std::nullopt);

  // Обновляет поля задачи (timestamp, status, result, error).
  // Бросает std::invalid_argument при попытке передать терминальный статус COMPLETE/FAILED.
  bool update_task(const std::string& id,
                   std::optional<std::int64_t> timestamp = std::nullopt,
                   std::optional<TaskStatus> status = std::nullopt,
                   std::optional<pcp::Json> result = std::nullopt,
                   std::optional<std::string> error = std::nullopt);

  // Возвращает описание задачи по идентификатору.
  std::optional<ScheduledTask> get_task(const std::string& id);

  // Возвращает список задач по набору фильтров, упорядоченный по возрастанию timestamp.
  std::vector<ScheduledTask> get_tasks(
      const std::optional<std::vector<std::string>>& actions = std::nullopt,
      const std::optional<std::string>& resource_id = std::nullopt,
      const std::optional<std::vector<TaskStatus>>& statuses = std::nullopt,
      std::optional<std::int64_t> max_timestamp = std::nullopt,
      std::optional<std::size_t> limit = std::nullopt);

  // Удаляет задачу; бросает std::runtime_error, если задача не существует или имеет статус ACTIVE.
  void delete_task(const std::string& id);

  // Отменяет задачу со статусом ACTIVE или SCHEDULED (локально или через репликацию).
  void cancel_task(const std::string& id);

  // Обрабатывает отмену задачи на процессе, исполняющем фоновые задачи.
  void on_cancel_task(const std::string& id);

  // Обрабатывает уведомление репликации о добавлении новой готовой к запуску задачи.
  void on_new_task(const std::string& task_id);

  // Запускает цикл подбора и исполнения готовых задач (ACTIVE, затем SCHEDULED).
  void launch_scheduled_tasks();

  // Удаляет устаревшие завершённые/отменённые/проваленные задачи старше KEEP_TASKS_FOR_MS.
  void clean_scheduled_tasks();

  // Логирует сводку состояния и потребления ресурсов задачи в формате Synapse.
  static void log_task_usage(std::string_view state,
                             const ScheduledTask& task,
                             const pcp::logging::ContextResourceUsage& usage,
                             double active_time);

  // Ожидает завершения всех текущих запущенных задач (полезно в тестах и при остановке).
  void wait_for_running_tasks();

  // Останавливает периодические циклы, отменяет активные задачи и завершает потоки.
  void shutdown();

  std::size_t running_task_count() const;
  std::size_t max_concurrent_tasks() const noexcept;
  const std::string& server_name() const noexcept;

 private:
  struct RunningTask;
  struct State;

  static void launch_scheduled_tasks_impl(const std::shared_ptr<State>& state);
  static void clean_scheduled_tasks_impl(const std::shared_ptr<State>& state);
  static void launch_task_impl(const std::shared_ptr<State>& state,
                               const ScheduledTask& task);
  static void reap_finished_threads(const std::shared_ptr<State>& state);

  std::shared_ptr<State> state_;
};

// ============================================================================
// Часть 2: Distributor и Signal (перевод synapse/util/distributor.py)
// ============================================================================

// Точка рассылки именованного сигнала множеству наблюдателей с изоляцией исключений.
class Signal {
 public:
  using Observer = std::function<void(const pcp::Json&)>;

  explicit Signal(std::string name);

  const std::string& name() const noexcept { return name_; }

  // Регистрирует нового наблюдателя сигнала.
  void observe(Observer observer);

  // Вызывает всех наблюдателей с переданными аргументами; ошибки логируются и не прерывают рассылку.
  void fire(const pcp::Json& args = pcp::Json::object()) const;

  std::size_t observer_count() const;
  std::string repr() const;

 private:
  std::string name_;
  mutable std::mutex mutex_;
  std::vector<Observer> observers_;
};

// Типизированный сигнал для прямого вызова наблюдателей со строгими типами аргументов.
template <typename... Args>
class TypedSignal {
 public:
  using Observer = std::function<void(const Args&...)>;

  explicit TypedSignal(std::string name) : name_(std::move(name)) {}

  const std::string& name() const noexcept { return name_; }

  void observe(Observer observer) {
    if (!observer) {
      return;
    }
    std::lock_guard<std::mutex> lock(mutex_);
    observers_.push_back(std::move(observer));
  }

  void fire(const Args&... args) const {
    std::vector<Observer> snapshot;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      snapshot = observers_;
    }
    auto logger = pcp::logging::get_logger("synapse.util.distributor");
    for (const auto& obs : snapshot) {
      try {
        obs(args...);
      } catch (const std::exception& e) {
        logger->warning(name_ + " signal observer failed: " + e.what());
      } catch (...) {
        logger->warning(name_ + " signal observer failed with unknown exception");
      }
    }
  }

  std::size_t observer_count() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return observers_.size();
  }

 private:
  std::string name_;
  mutable std::mutex mutex_;
  std::vector<Observer> observers_;
};

// Центральная шина сигналов для слабосвязанных компонентов сервера
// с поддержкой предрегистрации наблюдателей до объявления сигнала.
class Distributor {
 public:
  explicit Distributor(
      std::string server_name = "localhost",
      bool async_dispatch = true,
      pcp::metrics::BackgroundProcessMetrics* bg_metrics = nullptr);
  ~Distributor();

  Distributor(const Distributor&) = delete;
  Distributor& operator=(const Distributor&) = delete;

  // Объявляет новый сигнал; прикрепляет всех ранее предзарегистрированных наблюдателей.
  // Бросает std::runtime_error, если сигнал с таким именем уже объявлен.
  void declare(const std::string& name);

  // Подписывает наблюдателя на сигнал (допускает вызов до declare(name)).
  void observe(const std::string& name, Signal::Observer observer);

  // Отправляет сигнал всем наблюдателям в фоновом процессе (или синхронно при !async_dispatch).
  // Бросает std::out_of_range, если сигнал не был объявлен.
  void fire(const std::string& name, const pcp::Json& args = pcp::Json::object());

  // Отправляет сигнал и синхронно дожидается завершения всех наблюдателей.
  void fire_and_wait(const std::string& name,
                     const pcp::Json& args = pcp::Json::object());

  bool has_signal(const std::string& name) const;
  std::size_t observer_count(const std::string& name) const;

  // Дожидается завершения всех запущенных фоновых рассылок.
  void wait_all();

  const std::string& server_name() const noexcept { return server_name_; }

 private:
  void reap_finished_workers_locked();

  std::string server_name_;
  bool async_dispatch_ = true;
  pcp::metrics::BackgroundProcessMetrics* bg_metrics_ = nullptr;

  mutable std::mutex mutex_;
  std::unordered_map<std::string, std::shared_ptr<Signal>> signals_;
  std::unordered_map<std::string, std::vector<Signal::Observer>> pre_registration_;

  std::mutex workers_mutex_;
  std::vector<std::pair<std::thread, std::shared_ptr<std::atomic<bool>>>> workers_;
};

// Удобный хелпер отправки сигнала user_left_room (synapse/util/distributor.py).
void user_left_room(Distributor& distributor,
                    const std::string& user_id,
                    const std::string& room_id);

// ============================================================================
// Часть 3: create_resource_tree (перевод synapse/util/httpresourcetree.py)
// ============================================================================

// Базовый узел дерева HTTP-ресурсов (аналог twisted.web.resource.Resource).
class HttpResource : public std::enable_shared_from_this<HttpResource> {
 public:
  struct MatchResult {
    std::shared_ptr<HttpResource> resource;
    std::vector<std::string> postpath;
  };

  explicit HttpResource(std::string name = "", bool is_leaf = false);
  virtual ~HttpResource() = default;

  void put_child(const std::string& path_seg, std::shared_ptr<HttpResource> child);
  std::shared_ptr<HttpResource> get_child(const std::string& path_seg) const;
  bool has_child(const std::string& path_seg) const;
  std::vector<std::string> list_names() const;

  bool is_leaf() const noexcept { return is_leaf_; }
  void set_leaf(bool leaf) noexcept { is_leaf_ = leaf; }
  const std::string& name() const noexcept { return name_; }

  virtual bool is_unrecognized() const noexcept { return false; }

  // Разбирает URL-путь по дереву дочерних ресурсов, останавливаясь на is_leaf или
  // на первом отсутствующем сегменте (аналог Resource.getChildForRequest).
  MatchResult resolve_path(std::string_view full_path) const;

 private:
  std::string name_;
  bool is_leaf_ = false;
  mutable std::mutex mutex_;
  std::map<std::string, std::shared_ptr<HttpResource>> children_;
};

// Заглушечный промежуточный ресурс для нераспознанных путей (аналог UnrecognizedRequestResource).
class UnrecognizedRequestResource : public HttpResource {
 public:
  UnrecognizedRequestResource() : HttpResource("UnrecognizedRequestResource", false) {}
  bool is_unrecognized() const noexcept override { return true; }
};

// Строит иерархическое дерево HTTP-ресурсов из плоской карты "путь -> ресурс",
// создавая промежуточные UnrecognizedRequestResource и перенося дочерние узлы
// при замене промежуточной заглушки реальным ресурсом.
std::shared_ptr<HttpResource> create_resource_tree(
    const std::map<std::string, std::shared_ptr<HttpResource>>& desired_tree,
    std::shared_ptr<HttpResource> root_resource);

std::shared_ptr<HttpResource> create_resource_tree(
    const std::vector<std::pair<std::string, std::shared_ptr<HttpResource>>>& desired_tree,
    std::shared_ptr<HttpResource> root_resource);

}  // namespace pcp::util
