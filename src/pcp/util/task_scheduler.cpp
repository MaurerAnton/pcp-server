#include "pcp/util/task_scheduler.hpp"

#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cstdio>
#include <sstream>

namespace pcp::util {

namespace {

std::shared_ptr<pcp::logging::Logger> task_scheduler_logger() {
  return pcp::logging::get_logger("synapse.util.task_scheduler");
}

std::shared_ptr<pcp::logging::Logger> distributor_logger() {
  return pcp::logging::get_logger("synapse.util.distributor");
}

std::shared_ptr<pcp::logging::Logger> resource_tree_logger() {
  return pcp::logging::get_logger("synapse.util.httpresourcetree");
}

std::string format_optional_json(const std::optional<pcp::Json>& opt) {
  if (!opt.has_value()) {
    return "None";
  }
  return opt->dump();
}

std::string format_optional_str(const std::optional<std::string>& opt) {
  if (!opt.has_value()) {
    return "None";
  }
  return "'" + *opt + "'";
}

std::vector<std::string> split_path_segments(std::string_view full_path) {
  std::vector<std::string> segments;
  std::size_t pos = 0;
  while (true) {
    const std::size_t slash = full_path.find('/', pos);
    if (slash == std::string_view::npos) {
      segments.emplace_back(full_path.substr(pos));
      break;
    }
    segments.emplace_back(full_path.substr(pos, slash - pos));
    pos = slash + 1;
  }
  return segments;
}

std::string make_resource_mapping_key(const HttpResource* parent,
                                      const std::string& seg) {
  std::ostringstream oss;
  oss << static_cast<const void*>(parent) << '-' << seg;
  return oss.str();
}

}  // namespace

// ============================================================================
// TaskStatus и ScheduledTask
// ============================================================================

std::string_view task_status_to_string(TaskStatus status) noexcept {
  switch (status) {
    case TaskStatus::SCHEDULED:
      return "scheduled";
    case TaskStatus::ACTIVE:
      return "active";
    case TaskStatus::COMPLETE:
      return "complete";
    case TaskStatus::FAILED:
      return "failed";
    case TaskStatus::CANCELLED:
      return "cancelled";
  }
  return "scheduled";
}

std::optional<TaskStatus> task_status_from_string(std::string_view value) noexcept {
  if (value == "scheduled") {
    return TaskStatus::SCHEDULED;
  }
  if (value == "active") {
    return TaskStatus::ACTIVE;
  }
  if (value == "complete") {
    return TaskStatus::COMPLETE;
  }
  if (value == "failed") {
    return TaskStatus::FAILED;
  }
  if (value == "cancelled") {
    return TaskStatus::CANCELLED;
  }
  return std::nullopt;
}

void to_json(pcp::Json& j, TaskStatus status) {
  j = std::string(task_status_to_string(status));
}

void from_json(const pcp::Json& j, TaskStatus& status) {
  if (!j.is_string()) {
    throw std::invalid_argument("TaskStatus must be a JSON string");
  }
  auto parsed = task_status_from_string(j.get<std::string>());
  if (!parsed.has_value()) {
    throw std::invalid_argument("Unknown TaskStatus value: " + j.get<std::string>());
  }
  status = *parsed;
}

pcp::Json ScheduledTask::to_json() const {
  pcp::Json obj = pcp::Json::object();
  obj["id"] = id;
  obj["action"] = action;
  obj["status"] = std::string(task_status_to_string(status));
  obj["timestamp"] = timestamp;
  obj["resource_id"] =
      resource_id.has_value() ? pcp::Json(*resource_id) : pcp::Json(nullptr);
  obj["params"] = params.has_value() ? *params : pcp::Json(nullptr);
  obj["result"] = result.has_value() ? *result : pcp::Json(nullptr);
  obj["error"] = error.has_value() ? pcp::Json(*error) : pcp::Json(nullptr);
  return obj;
}

ScheduledTask ScheduledTask::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw std::invalid_argument("ScheduledTask JSON must be an object");
  }
  ScheduledTask t;
  t.id = j.at("id").get<std::string>();
  t.action = j.at("action").get<std::string>();
  t.status = j.at("status").get<TaskStatus>();
  t.timestamp = j.at("timestamp").get<std::int64_t>();
  if (j.contains("resource_id") && !j["resource_id"].is_null()) {
    t.resource_id = j["resource_id"].get<std::string>();
  }
  if (j.contains("params") && !j["params"].is_null()) {
    t.params = j["params"];
  }
  if (j.contains("result") && !j["result"].is_null()) {
    t.result = j["result"];
  }
  if (j.contains("error") && !j["error"].is_null()) {
    t.error = j["error"].get<std::string>();
  }
  return t;
}

void to_json(pcp::Json& j, const ScheduledTask& task) { j = task.to_json(); }

void from_json(const pcp::Json& j, ScheduledTask& task) {
  task = ScheduledTask::from_json(j);
}

// ============================================================================
// InMemoryTaskStore
// ============================================================================

void InMemoryTaskStore::insert_scheduled_task(const ScheduledTask& task) {
  std::lock_guard<std::mutex> lock(mutex_);
  tasks_[task.id] = task;
}

bool InMemoryTaskStore::update_scheduled_task(
    const std::string& id,
    std::int64_t timestamp,
    std::optional<TaskStatus> status,
    std::optional<pcp::Json> result,
    std::optional<std::string> error) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = tasks_.find(id);
  if (it == tasks_.end()) {
    return false;
  }
  it->second.timestamp = timestamp;
  if (status.has_value()) {
    it->second.status = *status;
  }
  if (result.has_value()) {
    it->second.result = std::move(result);
  }
  if (error.has_value()) {
    it->second.error = std::move(error);
  }
  return true;
}

std::optional<ScheduledTask> InMemoryTaskStore::get_scheduled_task(
    const std::string& id) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = tasks_.find(id);
  if (it == tasks_.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::vector<ScheduledTask> InMemoryTaskStore::get_scheduled_tasks(
    const std::optional<std::vector<std::string>>& actions,
    const std::optional<std::string>& resource_id,
    const std::optional<std::vector<TaskStatus>>& statuses,
    std::optional<std::int64_t> max_timestamp,
    std::optional<std::size_t> limit) {
  if (actions.has_value() && actions->empty()) {
    return {};
  }
  if (statuses.has_value() && statuses->empty()) {
    return {};
  }

  std::vector<ScheduledTask> matched;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    matched.reserve(tasks_.size());
    for (const auto& entry : tasks_) {
      const auto& task = entry.second;
      if (resource_id.has_value() && !resource_id->empty()) {
        if (!task.resource_id.has_value() || *task.resource_id != *resource_id) {
          continue;
        }
      }
      if (actions.has_value()) {
        if (std::find(actions->begin(), actions->end(), task.action) ==
            actions->end()) {
          continue;
        }
      }
      if (statuses.has_value()) {
        if (std::find(statuses->begin(), statuses->end(), task.status) ==
            statuses->end()) {
          continue;
        }
      }
      if (max_timestamp.has_value() && task.timestamp > *max_timestamp) {
        continue;
      }
      matched.push_back(task);
    }
  }

  std::sort(matched.begin(), matched.end(),
            [](const ScheduledTask& a, const ScheduledTask& b) {
              if (a.timestamp != b.timestamp) {
                return a.timestamp < b.timestamp;
              }
              return a.id < b.id;
            });

  if (limit.has_value() && matched.size() > *limit) {
    matched.resize(*limit);
  }
  return matched;
}

void InMemoryTaskStore::delete_scheduled_task(const std::string& id) {
  std::lock_guard<std::mutex> lock(mutex_);
  tasks_.erase(id);
}

void InMemoryTaskStore::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  tasks_.clear();
}

std::size_t InMemoryTaskStore::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return tasks_.size();
}

// ============================================================================
// TaskScheduler
// ============================================================================

pcp::metrics::LaterGauge& running_tasks_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_scheduler_running_tasks",
      "The number of concurrent running tasks handled by the TaskScheduler",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

struct TaskScheduler::RunningTask {
  std::shared_ptr<CancellationSource> cancel_source;
  std::shared_ptr<std::atomic<bool>> finished;
  std::mutex worker_mutex;
  std::thread worker;
};

struct TaskScheduler::State {
  State(Clock* c,
        TaskStore* s,
        TaskSchedulerConfig cfg,
        TaskSchedulerReplicationHooks hooks)
      : clock(c),
        store(s),
        config(std::move(cfg)),
        replication_hooks(std::move(hooks)) {
    if (config.max_concurrent_tasks == 0) {
      config.max_concurrent_tasks = DEFAULT_MAX_CONCURRENT_RUNNING_TASKS;
    }
  }

  Clock* clock = nullptr;
  TaskStore* store = nullptr;
  TaskSchedulerConfig config;
  TaskSchedulerReplicationHooks replication_hooks;

  mutable std::mutex mutex;
  std::condition_variable idle_cv;
  std::unordered_map<std::string, CancellableActionCallback> actions;
  std::unordered_map<std::string, std::shared_ptr<RunningTask>> running_tasks;
  std::vector<std::shared_ptr<RunningTask>> finished_tasks;
  bool launching_new_tasks = false;
  bool shutting_down = false;

  std::shared_ptr<LoopingCall> launch_loop;
  std::shared_ptr<LoopingCall> cleanup_loop;
};

TaskScheduler::TaskScheduler(Clock& clock,
                             TaskStore& store,
                             TaskSchedulerConfig config,
                             TaskSchedulerReplicationHooks replication_hooks)
    : state_(std::make_shared<State>(
          &clock, &store, std::move(config), std::move(replication_hooks))) {
  std::weak_ptr<State> weak_state = state_;

  running_tasks_gauge().register_hook(
      state_->config.instance_id,
      [weak_state]() -> pcp::metrics::LaterGauge::HookResult {
        auto st = weak_state.lock();
        if (!st) {
          return pcp::metrics::LaterGauge::LabeledValues{};
        }
        std::lock_guard<std::mutex> lock(st->mutex);
        pcp::metrics::LaterGauge::LabeledValues vals;
        vals[{st->config.server_name}] =
            static_cast<double>(st->running_tasks.size());
        return vals;
      });

  if (state_->config.run_background_tasks && state_->config.auto_start_loops) {
    state_->launch_loop = state_->clock->looping_call(
        [weak_state]() {
          if (auto st = weak_state.lock()) {
            launch_scheduled_tasks_impl(st);
          }
        },
        SCHEDULE_INTERVAL.as_secs());

    state_->cleanup_loop = state_->clock->looping_call(
        [weak_state]() {
          if (auto st = weak_state.lock()) {
            clean_scheduled_tasks_impl(st);
          }
        },
        SCHEDULE_INTERVAL.as_secs());
  }
}

TaskScheduler::~TaskScheduler() { shutdown(); }

void TaskScheduler::register_action(ActionCallback function,
                                    std::string action_name) {
  register_action(
      [fn = std::move(function)](const ScheduledTask& task,
                                 CancellationToken) -> TaskResult {
        return fn(task);
      },
      std::move(action_name));
}

void TaskScheduler::register_action(CancellableActionCallback function,
                                    std::string action_name) {
  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->actions[std::move(action_name)] = std::move(function);
}

std::string TaskScheduler::schedule_task(
    const std::string& action,
    std::optional<std::string> resource_id,
    std::optional<std::int64_t> timestamp,
    std::optional<pcp::Json> params) {
  bool start_now = false;
  const std::int64_t now_ms = state_->clock->time_msec();
  std::int64_t effective_ts = now_ms;
  if (!timestamp.has_value() || *timestamp < now_ms) {
    effective_ts = now_ms;
    start_now = true;
  } else {
    effective_ts = *timestamp;
  }

  ScheduledTask task;
  task.id = random_string(16);
  task.action = action;
  task.status = TaskStatus::SCHEDULED;
  task.timestamp = effective_ts;
  task.resource_id = std::move(resource_id);
  task.params = std::move(params);
  task.result = std::nullopt;
  task.error = std::nullopt;

  state_->store->insert_scheduled_task(task);

  if (start_now) {
    if (state_->config.run_background_tasks) {
      launch_scheduled_tasks();
    } else if (state_->replication_hooks.send_new_active_task) {
      state_->replication_hooks.send_new_active_task(task.id);
    }
  }

  return task.id;
}

bool TaskScheduler::update_task(const std::string& id,
                                std::optional<std::int64_t> timestamp,
                                std::optional<TaskStatus> status,
                                std::optional<pcp::Json> result,
                                std::optional<std::string> error) {
  if (status.has_value() &&
      (*status == TaskStatus::COMPLETE || *status == TaskStatus::FAILED)) {
    throw std::invalid_argument(
        "update_task can't be called with a FAILED or COMPLETE status");
  }
  const std::int64_t ts = timestamp.value_or(state_->clock->time_msec());
  return state_->store->update_scheduled_task(
      id, ts, status, std::move(result), std::move(error));
}

std::optional<ScheduledTask> TaskScheduler::get_task(const std::string& id) {
  return state_->store->get_scheduled_task(id);
}

std::vector<ScheduledTask> TaskScheduler::get_tasks(
    const std::optional<std::vector<std::string>>& actions,
    const std::optional<std::string>& resource_id,
    const std::optional<std::vector<TaskStatus>>& statuses,
    std::optional<std::int64_t> max_timestamp,
    std::optional<std::size_t> limit) {
  return state_->store->get_scheduled_tasks(
      actions, resource_id, statuses, max_timestamp, limit);
}

void TaskScheduler::delete_task(const std::string& id) {
  auto task = get_task(id);
  if (!task.has_value()) {
    throw std::runtime_error("Task " + id + " does not exist");
  }
  if (task->status == TaskStatus::ACTIVE) {
    throw std::runtime_error("Task " + id +
                             " is currently ACTIVE and can't be deleted");
  }
  state_->store->delete_scheduled_task(id);
}

void TaskScheduler::cancel_task(const std::string& id) {
  auto task = get_task(id);
  if (!task.has_value()) {
    task_scheduler_logger()->debug(
        "Can't cancel task " + id + " because it doesn't exist in the DB");
    return;
  }
  if (task->status != TaskStatus::ACTIVE &&
      task->status != TaskStatus::SCHEDULED) {
    task_scheduler_logger()->debug(
        "Can't cancel task " + id +
        " because it is neither ACTIVE nor SCHEDULED");
    return;
  }

  if (state_->config.run_background_tasks) {
    on_cancel_task(id);
  } else if (state_->replication_hooks.send_cancel_task) {
    state_->replication_hooks.send_cancel_task(id);
  }
}

void TaskScheduler::on_cancel_task(const std::string& id) {
  std::shared_ptr<CancellationSource> source;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    auto it = state_->running_tasks.find(id);
    if (it != state_->running_tasks.end()) {
      source = it->second->cancel_source;
      state_->finished_tasks.push_back(it->second);
      state_->running_tasks.erase(it);
      state_->idle_cv.notify_all();
    }
  }
  if (source) {
    source->cancel("Scheduled task cancelled");
  }
  update_task(id, std::nullopt, TaskStatus::CANCELLED);
}

void TaskScheduler::on_new_task(const std::string& task_id) {
  (void)task_id;
  launch_scheduled_tasks();
}

void TaskScheduler::launch_scheduled_tasks() {
  launch_scheduled_tasks_impl(state_);
}

void TaskScheduler::clean_scheduled_tasks() {
  clean_scheduled_tasks_impl(state_);
}

void TaskScheduler::reap_finished_threads(const std::shared_ptr<State>& state) {
  std::vector<std::shared_ptr<RunningTask>> to_join;
  {
    std::lock_guard<std::mutex> lock(state->mutex);
    auto it = state->finished_tasks.begin();
    while (it != state->finished_tasks.end()) {
      if ((*it)->finished->load(std::memory_order_acquire)) {
        to_join.push_back(std::move(*it));
        it = state->finished_tasks.erase(it);
      } else {
        ++it;
      }
    }
  }
  for (auto& rt : to_join) {
    std::lock_guard<std::mutex> wlock(rt->worker_mutex);
    if (rt->worker.joinable() &&
        rt->worker.get_id() != std::this_thread::get_id()) {
      rt->worker.join();
    }
  }
}

void TaskScheduler::launch_scheduled_tasks_impl(
    const std::shared_ptr<State>& state) {
  reap_finished_threads(state);

  {
    std::lock_guard<std::mutex> lock(state->mutex);
    if (state->shutting_down) {
      return;
    }
    if (state->running_tasks.size() >= state->config.max_concurrent_tasks) {
      return;
    }
    if (state->launching_new_tasks) {
      return;
    }
    state->launching_new_tasks = true;
  }

  pcp::metrics::BackgroundProcessOptions opts;
  opts.metrics = state->config.bg_metrics;
  pcp::metrics::run_as_background_process(
      "launch_scheduled_tasks", state->config.server_name, opts, [&]() {
        struct ResetFlag {
          std::shared_ptr<State> st;
          ~ResetFlag() noexcept {
            std::lock_guard<std::mutex> lock(st->mutex);
            st->launching_new_tasks = false;
          }
        } reset_guard{state};

        const auto active_tasks = state->store->get_scheduled_tasks(
            std::nullopt,
            std::nullopt,
            std::vector<TaskStatus>{TaskStatus::ACTIVE},
            std::nullopt,
            state->config.max_concurrent_tasks);
        for (const auto& task : active_tasks) {
          launch_task_impl(state, task);
        }

        const auto scheduled_tasks = state->store->get_scheduled_tasks(
            std::nullopt,
            std::nullopt,
            std::vector<TaskStatus>{TaskStatus::SCHEDULED},
            state->clock->time_msec(),
            state->config.max_concurrent_tasks);
        for (const auto& task : scheduled_tasks) {
          launch_task_impl(state, task);
        }
      });
}

void TaskScheduler::clean_scheduled_tasks_impl(
    const std::shared_ptr<State>& state) {
  pcp::metrics::BackgroundProcessOptions opts;
  opts.metrics = state->config.bg_metrics;
  pcp::metrics::run_as_background_process(
      "clean_scheduled_tasks", state->config.server_name, opts, [&]() {
        const std::int64_t now = state->clock->time_msec();
        const auto old_tasks = state->store->get_scheduled_tasks(
            std::nullopt,
            std::nullopt,
            std::vector<TaskStatus>{
                TaskStatus::FAILED, TaskStatus::CANCELLED, TaskStatus::COMPLETE},
            now - KEEP_TASKS_FOR_MS,
            std::nullopt);
        for (const auto& task : old_tasks) {
          bool is_running = false;
          {
            std::lock_guard<std::mutex> lock(state->mutex);
            is_running = state->running_tasks.find(task.id) !=
                         state->running_tasks.end();
          }
          if (!is_running) {
            state->store->delete_scheduled_task(task.id);
          }
        }
      });
}

void TaskScheduler::log_task_usage(
    std::string_view state_str,
    const ScheduledTask& task,
    const pcp::logging::ContextResourceUsage& usage,
    double active_time) {
  char buf[512];
  std::snprintf(buf,
                sizeof(buf),
                "Task %.*s: %.3fsec (%.3fsec, %.3fsec) (%.3fsec/%.3fsec/%lld) "
                "[%lld dbevts] %s, %s",
                static_cast<int>(state_str.size()),
                state_str.data(),
                active_time,
                usage.ru_utime,
                usage.ru_stime,
                usage.db_sched_duration_sec,
                usage.db_txn_duration_sec,
                static_cast<long long>(usage.db_txn_count),
                static_cast<long long>(usage.evt_db_fetch_count),
                format_optional_str(task.resource_id).c_str(),
                format_optional_json(task.params).c_str());
  task_scheduler_logger()->info(std::string(buf));
}

void TaskScheduler::launch_task_impl(const std::shared_ptr<State>& state,
                                     const ScheduledTask& task) {
  if (!state->config.run_background_tasks) {
    throw std::logic_error(
        "Cannot launch scheduled tasks when run_background_tasks is false");
  }

  CancellableActionCallback function;
  std::shared_ptr<RunningTask> rt;
  {
    std::lock_guard<std::mutex> lock(state->mutex);
    if (state->shutting_down) {
      return;
    }
    auto ait = state->actions.find(task.action);
    if (ait == state->actions.end()) {
      throw std::runtime_error("No function associated with action " +
                               task.action + " of the scheduled task " + task.id);
    }
    function = ait->second;

    if (state->running_tasks.size() >= state->config.max_concurrent_tasks) {
      return;
    }
    if (state->running_tasks.find(task.id) != state->running_tasks.end()) {
      return;
    }

    if (state->clock->time_msec() >
        task.timestamp + LAST_UPDATE_BEFORE_WARNING_MS) {
      task_scheduler_logger()->warning(
          "Task " + task.id + " (action " + task.action +
          ") has seen no update for more than 24h and may be stuck");
    }

    rt = std::make_shared<RunningTask>();
    rt->cancel_source = std::make_shared<CancellationSource>();
    rt->finished = std::make_shared<std::atomic<bool>>(false);
    state->running_tasks[task.id] = rt;
  }

  state->store->update_scheduled_task(
      task.id, state->clock->time_msec(), TaskStatus::ACTIVE);

  ScheduledTask active_task = task;
  active_task.status = TaskStatus::ACTIVE;

  CancellationToken token = rt->cancel_source->token();
  {
    std::lock_guard<std::mutex> wlock(rt->worker_mutex);
    rt->worker = std::thread([state, active_task = std::move(active_task),
                              function = std::move(function), rt, token]() {
    pcp::metrics::BackgroundProcessOptions opts;
    opts.metrics = state->config.bg_metrics;
    pcp::metrics::run_as_background_process(
        "task-" + active_task.action, state->config.server_name, opts, [&]() {
          {
            auto log_ctx = pcp::logging::nested_logging_context(active_task.id);
            pcp::logging::LoggingContextGuard ctx_guard(log_ctx);
            const double start_time = state->clock->time();

            std::weak_ptr<pcp::logging::LoggingContext> weak_ctx = log_ctx;
            std::weak_ptr<State> weak_state = state;
            auto occasional_status_call = state->clock->looping_call(
                [weak_state, weak_ctx, active_task, start_time]() {
                  auto st = weak_state.lock();
                  auto ctx = weak_ctx.lock();
                  if (!st || !ctx) {
                    return;
                  }
                  const double current_time = st->clock->time();
                  pcp::logging::PreserveLoggingContext preserve(ctx);
                  const auto usage = ctx->get_resource_usage();
                  TaskScheduler::log_task_usage(
                      "continuing", active_task, usage, current_time - start_time);
                },
                OCCASIONAL_REPORT_INTERVAL.as_secs());

            TaskResult task_result;
            try {
              task_result = function(active_task, token);
            } catch (const CancelledError&) {
              task_result.status = TaskStatus::CANCELLED;
            } catch (const std::exception& e) {
              task_scheduler_logger()->exception("scheduled task " +
                                                 active_task.id + " failed");
              task_result.status = TaskStatus::FAILED;
              task_result.error = e.what();
            } catch (...) {
              task_scheduler_logger()->error("scheduled task " +
                                             active_task.id +
                                             " failed with unknown exception");
              task_result.status = TaskStatus::FAILED;
              task_result.error = "Unknown exception";
            }

            state->store->update_scheduled_task(active_task.id,
                                                state->clock->time_msec(),
                                                task_result.status,
                                                task_result.result,
                                                task_result.error);

            {
              std::lock_guard<std::mutex> lock(state->mutex);
              auto it = state->running_tasks.find(active_task.id);
              if (it != state->running_tasks.end()) {
                state->finished_tasks.push_back(it->second);
                state->running_tasks.erase(it);
              }
              state->idle_cv.notify_all();
            }

            const double current_time = state->clock->time();
            const auto usage = log_ctx->get_resource_usage();
            TaskScheduler::log_task_usage(
                task_status_to_string(task_result.status),
                active_task,
                usage,
                current_time - start_time);

            if (occasional_status_call) {
              occasional_status_call->stop();
            }
          }

          // После освобождения слота планируем проверку очереди через 100 мс.
          bool schedule_next = false;
          {
            std::lock_guard<std::mutex> lock(state->mutex);
            schedule_next = !state->shutting_down && !state->clock->is_shutdown();
          }
          if (schedule_next) {
            std::weak_ptr<State> weak_st = state;
            state->clock->call_later(
                Duration::from_milliseconds(100),
                [weak_st]() {
                  if (auto st = weak_st.lock()) {
                    launch_scheduled_tasks_impl(st);
                  }
                },
                true);
          }
        });

    rt->finished->store(true, std::memory_order_release);
    std::lock_guard<std::mutex> lock(state->mutex);
    state->idle_cv.notify_all();
  });
  }
}

void TaskScheduler::wait_for_running_tasks() {
  {
    std::unique_lock<std::mutex> lock(state_->mutex);
    state_->idle_cv.wait(lock, [&] { return state_->running_tasks.empty(); });
  }

  std::vector<std::shared_ptr<RunningTask>> all_finished;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    all_finished.swap(state_->finished_tasks);
  }
  for (auto& rt : all_finished) {
    std::lock_guard<std::mutex> wlock(rt->worker_mutex);
    if (rt->worker.joinable() &&
        rt->worker.get_id() != std::this_thread::get_id()) {
      rt->worker.join();
    }
  }
}

void TaskScheduler::shutdown() {
  std::shared_ptr<LoopingCall> launch_loop;
  std::shared_ptr<LoopingCall> cleanup_loop;
  std::vector<std::shared_ptr<RunningTask>> all_tasks;
  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    if (state_->shutting_down) {
      return;
    }
    state_->shutting_down = true;
    launch_loop = std::move(state_->launch_loop);
    cleanup_loop = std::move(state_->cleanup_loop);
    for (auto& entry : state_->running_tasks) {
      entry.second->cancel_source->cancel("TaskScheduler shutting down");
      all_tasks.push_back(entry.second);
    }
    state_->running_tasks.clear();
    for (auto& rt : state_->finished_tasks) {
      all_tasks.push_back(std::move(rt));
    }
    state_->finished_tasks.clear();
  }

  if (launch_loop) {
    launch_loop->stop();
  }
  if (cleanup_loop) {
    cleanup_loop->stop();
  }

  for (auto& rt : all_tasks) {
    std::lock_guard<std::mutex> wlock(rt->worker_mutex);
    if (rt->worker.joinable() &&
        rt->worker.get_id() != std::this_thread::get_id()) {
      rt->worker.join();
    }
  }

  running_tasks_gauge().unregister_hooks_for_homeserver_instance_id(
      state_->config.instance_id);
}

std::size_t TaskScheduler::running_task_count() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->running_tasks.size();
}

std::size_t TaskScheduler::max_concurrent_tasks() const noexcept {
  return state_->config.max_concurrent_tasks;
}

const std::string& TaskScheduler::server_name() const noexcept {
  return state_->config.server_name;
}

// ============================================================================
// Signal и Distributor (synapse/util/distributor.py)
// ============================================================================

Signal::Signal(std::string name) : name_(std::move(name)) {}

void Signal::observe(Observer observer) {
  if (!observer) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  observers_.push_back(std::move(observer));
}

void Signal::fire(const pcp::Json& args) const {
  std::vector<Observer> snapshot;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    snapshot = observers_;
  }
  auto logger = distributor_logger();
  for (const auto& observer : snapshot) {
    try {
      observer(args);
    } catch (const std::exception& e) {
      logger->warning(name_ + " signal observer failed: " + e.what());
    } catch (...) {
      logger->warning(name_ + " signal observer failed with unknown exception");
    }
  }
}

std::size_t Signal::observer_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return observers_.size();
}

std::string Signal::repr() const { return "<Signal name='" + name_ + "'>"; }

Distributor::Distributor(std::string server_name,
                         bool async_dispatch,
                         pcp::metrics::BackgroundProcessMetrics* bg_metrics)
    : server_name_(std::move(server_name)),
      async_dispatch_(async_dispatch),
      bg_metrics_(bg_metrics) {}

Distributor::~Distributor() { wait_all(); }

void Distributor::declare(const std::string& name) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (signals_.find(name) != signals_.end()) {
    throw std::runtime_error("Distributor already has a signal named " + name);
  }
  auto signal = std::make_shared<Signal>(name);
  auto pre_it = pre_registration_.find(name);
  if (pre_it != pre_registration_.end()) {
    for (auto& observer : pre_it->second) {
      signal->observe(std::move(observer));
    }
    pre_registration_.erase(pre_it);
  }
  signals_[name] = std::move(signal);
}

void Distributor::observe(const std::string& name, Signal::Observer observer) {
  if (!observer) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = signals_.find(name);
  if (it != signals_.end()) {
    it->second->observe(std::move(observer));
  } else {
    pre_registration_[name].push_back(std::move(observer));
  }
}

void Distributor::fire(const std::string& name, const pcp::Json& args) {
  std::shared_ptr<Signal> signal;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = signals_.find(name);
    if (it == signals_.end()) {
      throw std::out_of_range("Distributor does not have a signal named " + name);
    }
    signal = it->second;
  }

  if (!async_dispatch_) {
    pcp::metrics::BackgroundProcessOptions opts;
    opts.metrics = bg_metrics_;
    pcp::metrics::run_as_background_process(
        name, server_name_, opts, [&]() { signal->fire(args); });
    return;
  }

  std::lock_guard<std::mutex> wlock(workers_mutex_);
  reap_finished_workers_locked();
  auto done = std::make_shared<std::atomic<bool>>(false);
  std::string srv = server_name_;
  auto* metrics_ptr = bg_metrics_;
  std::thread t([name, srv = std::move(srv), metrics_ptr, signal = std::move(signal),
                 args, done]() {
    pcp::metrics::BackgroundProcessOptions opts;
    opts.metrics = metrics_ptr;
    pcp::metrics::run_as_background_process(
        name, srv, opts, [&]() { signal->fire(args); });
    done->store(true, std::memory_order_release);
  });
  workers_.emplace_back(std::move(t), std::move(done));
}

void Distributor::fire_and_wait(const std::string& name, const pcp::Json& args) {
  std::shared_ptr<Signal> signal;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = signals_.find(name);
    if (it == signals_.end()) {
      throw std::out_of_range("Distributor does not have a signal named " + name);
    }
    signal = it->second;
  }

  pcp::metrics::BackgroundProcessOptions opts;
  opts.metrics = bg_metrics_;
  pcp::metrics::run_as_background_process(
      name, server_name_, opts, [&]() { signal->fire(args); });
}

bool Distributor::has_signal(const std::string& name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return signals_.find(name) != signals_.end();
}

std::size_t Distributor::observer_count(const std::string& name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = signals_.find(name);
  if (it != signals_.end()) {
    return it->second->observer_count();
  }
  auto pit = pre_registration_.find(name);
  return pit == pre_registration_.end() ? 0 : pit->second.size();
}

void Distributor::reap_finished_workers_locked() {
  auto it = workers_.begin();
  while (it != workers_.end()) {
    if (it->second->load(std::memory_order_acquire)) {
      if (it->first.joinable()) {
        it->first.join();
      }
      it = workers_.erase(it);
    } else {
      ++it;
    }
  }
}

void Distributor::wait_all() {
  std::vector<std::pair<std::thread, std::shared_ptr<std::atomic<bool>>>> local;
  {
    std::lock_guard<std::mutex> wlock(workers_mutex_);
    local.swap(workers_);
  }
  for (auto& entry : local) {
    if (entry.first.joinable()) {
      entry.first.join();
    }
  }
}

void user_left_room(Distributor& distributor,
                    const std::string& user_id,
                    const std::string& room_id) {
  distributor.fire("user_left_room",
                   pcp::Json{{"user", user_id}, {"room_id", room_id}});
}

// ============================================================================
// HttpResource и create_resource_tree (synapse/util/httpresourcetree.py)
// ============================================================================

HttpResource::HttpResource(std::string name, bool is_leaf)
    : name_(std::move(name)), is_leaf_(is_leaf) {}

void HttpResource::put_child(const std::string& path_seg,
                             std::shared_ptr<HttpResource> child) {
  std::lock_guard<std::mutex> lock(mutex_);
  children_[path_seg] = std::move(child);
}

std::shared_ptr<HttpResource> HttpResource::get_child(
    const std::string& path_seg) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = children_.find(path_seg);
  return it == children_.end() ? nullptr : it->second;
}

bool HttpResource::has_child(const std::string& path_seg) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return children_.find(path_seg) != children_.end();
}

std::vector<std::string> HttpResource::list_names() const {
  std::lock_guard<std::mutex> lock(mutex_);
  std::vector<std::string> names;
  names.reserve(children_.size());
  for (const auto& entry : children_) {
    names.push_back(entry.first);
  }
  return names;
}

HttpResource::MatchResult HttpResource::resolve_path(
    std::string_view full_path) const {
  // Начинаем обход с текущего узла (необходим const_pointer_cast для enable_shared_from_this).
  auto current = std::const_pointer_cast<HttpResource>(shared_from_this());
  std::vector<std::string> raw_segments = split_path_segments(full_path);

  // Отбрасываем ведущий пустой сегмент от начального '/'.
  std::size_t idx = 0;
  if (!raw_segments.empty() && raw_segments[0].empty()) {
    idx = 1;
  }

  while (idx < raw_segments.size()) {
    if (current->is_leaf()) {
      break;
    }
    auto child = current->get_child(raw_segments[idx]);
    if (!child) {
      break;
    }
    current = std::move(child);
    ++idx;
  }

  std::vector<std::string> postpath;
  if (idx < raw_segments.size()) {
    postpath.assign(raw_segments.begin() + static_cast<std::ptrdiff_t>(idx),
                    raw_segments.end());
  }
  return MatchResult{std::move(current), std::move(postpath)};
}

std::shared_ptr<HttpResource> create_resource_tree(
    const std::vector<std::pair<std::string, std::shared_ptr<HttpResource>>>& desired_tree,
    std::shared_ptr<HttpResource> root_resource) {
  if (!root_resource) {
    root_resource = std::make_shared<UnrecognizedRequestResource>();
  }

  auto logger = resource_tree_logger();
  std::unordered_map<std::string, std::shared_ptr<HttpResource>> resource_mappings;

  for (const auto& entry : desired_tree) {
    const std::string& full_path = entry.first;
    const std::shared_ptr<HttpResource>& res = entry.second;
    if (!res) {
      continue;
    }

    logger->info("Attaching " +
                 (res->name().empty() ? std::string("HttpResource") : res->name()) +
                 " to path " + full_path);

    const std::vector<std::string> segments = split_path_segments(full_path);
    if (segments.empty()) {
      continue;
    }

    std::shared_ptr<HttpResource> last_resource = root_resource;

    // Проходим промежуточные сегменты пути: split('/')[1:-1] (как в httpresourcetree.py).
    if (segments.size() >= 2) {
      for (std::size_t i = 1; i + 1 < segments.size(); ++i) {
        const std::string& path_seg = segments[i];
        const std::string res_id =
            make_resource_mapping_key(last_resource.get(), path_seg);
        if (!last_resource->has_child(path_seg)) {
          auto child_resource = std::make_shared<UnrecognizedRequestResource>();
          last_resource->put_child(path_seg, child_resource);
          resource_mappings[res_id] = child_resource;
          last_resource = std::move(child_resource);
        } else {
          auto mit = resource_mappings.find(res_id);
          if (mit != resource_mappings.end()) {
            last_resource = mit->second;
          } else {
            auto existing = last_resource->get_child(path_seg);
            resource_mappings[res_id] = existing;
            last_resource = std::move(existing);
          }
        }
      }
    }

    const std::string& last_path_seg = segments.back();
    const std::string final_res_id =
        make_resource_mapping_key(last_resource.get(), last_path_seg);

    // Если на этом пути уже есть промежуточная заглушка, переносим её дочерние узлы в res.
    auto existing_it = resource_mappings.find(final_res_id);
    std::shared_ptr<HttpResource> existing_resource =
        existing_it != resource_mappings.end()
            ? existing_it->second
            : last_resource->get_child(last_path_seg);

    if (existing_resource && existing_resource != res) {
      for (const std::string& child_name : existing_resource->list_names()) {
        const std::string child_res_id =
            make_resource_mapping_key(existing_resource.get(), child_name);
        std::shared_ptr<HttpResource> child_resource;
        auto cit = resource_mappings.find(child_res_id);
        if (cit != resource_mappings.end()) {
          child_resource = cit->second;
        } else {
          child_resource = existing_resource->get_child(child_name);
        }
        if (child_resource) {
          res->put_child(child_name, child_resource);
          resource_mappings[make_resource_mapping_key(res.get(), child_name)] =
              child_resource;
        }
      }
    }

    last_resource->put_child(last_path_seg, res);
    resource_mappings[final_res_id] = res;
  }

  return root_resource;
}

std::shared_ptr<HttpResource> create_resource_tree(
    const std::map<std::string, std::shared_ptr<HttpResource>>& desired_tree,
    std::shared_ptr<HttpResource> root_resource) {
  std::vector<std::pair<std::string, std::shared_ptr<HttpResource>>> ordered;
  ordered.reserve(desired_tree.size());
  for (const auto& entry : desired_tree) {
    ordered.emplace_back(entry.first, entry.second);
  }
  return create_resource_tree(ordered, std::move(root_resource));
}

}  // namespace pcp::util
