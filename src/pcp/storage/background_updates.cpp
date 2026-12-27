#include "pcp/storage/background_updates.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/storage/engines/postgres.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <sstream>
#include <stdexcept>

namespace pcp::storage {

namespace {

std::shared_ptr<pcp::logging::Logger> bg_logger() {
  return pcp::logging::get_logger("synapse.storage.background_updates");
}

// Защитная проверка внутренних DDL-выражений (списки столбцов/выражений индекса
// и WHERE-предикаты из миграций схемы) на отсутствие недопустимых разделителей.
void validate_ddl_fragment(std::string_view fragment, std::string_view kind) {
  if (fragment.find('\0') != std::string_view::npos ||
      fragment.find(';') != std::string_view::npos) {
    throw ProgrammingError("Invalid SQL " + std::string(kind) +
                           ": contains forbidden NUL or semicolon");
  }
}

std::string join_strings(const std::vector<std::string>& parts,
                         std::string_view sep) {
  std::string out;
  for (std::size_t i = 0; i < parts.size(); ++i) {
    if (i > 0) {
      out.append(sep);
    }
    out.append(parts[i]);
  }
  return out;
}

}  // namespace

// ============================================================================
// Constraint, ForeignKeyConstraint, NotNullConstraint
// ============================================================================

ForeignKeyConstraint::ForeignKeyConstraint(
    std::string referenced_table_in,
    std::vector<std::pair<std::string, std::string>> columns_in,
    bool deferred_in)
    : referenced_table(std::move(referenced_table_in)),
      columns(std::move(columns_in)),
      deferred(deferred_in) {
  validate_sql_identifier(
      referenced_table, "referenced_table", /*allow_qualified=*/true);
  if (columns.empty()) {
    throw ProgrammingError(
        "ForeignKeyConstraint requires at least one column mapping");
  }
  for (const auto& [col1, col2] : columns) {
    validate_sql_identifier(col1, "column", /*allow_qualified=*/false);
    validate_sql_identifier(col2, "referenced column", /*allow_qualified=*/false);
  }
}

std::string ForeignKeyConstraint::make_check_clause(
    std::string_view table) const {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  std::string join_clause;
  for (std::size_t i = 0; i < columns.size(); ++i) {
    if (i > 0) {
      join_clause.append(" AND ");
    }
    join_clause.append(columns[i].first);
    join_clause.append(" = ");
    join_clause.append(table);
    join_clause.push_back('.');
    join_clause.append(columns[i].second);
  }
  return "EXISTS (SELECT 1 FROM " + referenced_table + " WHERE " + join_clause +
         ")";
}

std::string ForeignKeyConstraint::make_constraint_clause_postgres() const {
  std::vector<std::string> cols1;
  std::vector<std::string> cols2;
  cols1.reserve(columns.size());
  cols2.reserve(columns.size());
  for (const auto& [col1, col2] : columns) {
    cols1.push_back(col1);
    cols2.push_back(col2);
  }
  const std::string_view defer_clause =
      deferred ? " DEFERRABLE INITIALLY DEFERRED" : "";
  return "FOREIGN KEY (" + join_strings(cols1, ", ") + ") REFERENCES " +
         referenced_table + " (" + join_strings(cols2, ", ") + ") " +
         std::string(defer_clause);
}

NotNullConstraint::NotNullConstraint(std::string column_in)
    : column(std::move(column_in)) {
  validate_sql_identifier(column, "column", /*allow_qualified=*/false);
}

std::string NotNullConstraint::make_check_clause(
    std::string_view /*table*/) const {
  return column + " IS NOT NULL";
}

std::string NotNullConstraint::make_constraint_clause_postgres() const {
  return "CHECK (" + column + " IS NOT NULL)";
}

// ============================================================================
// ValidateConstraintProgress
// ============================================================================

std::string_view ValidateConstraintProgress::state_to_string(State s) noexcept {
  switch (s) {
    case State::Check:
      return "check";
    case State::Validate:
      return "validate";
  }
  return "validate";
}

ValidateConstraintProgress::State ValidateConstraintProgress::state_from_string(
    std::string_view s) {
  if (s == "check") {
    return State::Check;
  }
  if (s == "validate") {
    return State::Validate;
  }
  throw std::invalid_argument(
      "Unrecognized ValidateConstraintProgress state: '" + std::string(s) +
      "'");
}

ValidateConstraintProgress ValidateConstraintProgress::from_json(
    const pcp::Json& progress) {
  if (!progress.is_object()) {
    throw std::invalid_argument(
        "ValidateConstraintProgress expects a JSON object");
  }
  ValidateConstraintProgress parsed;
  if (const auto it = progress.find("state");
      it != progress.end() && !it->is_null()) {
    if (!it->is_string()) {
      throw std::invalid_argument(
          "ValidateConstraintProgress.state must be a string");
    }
    parsed.state = state_from_string(it->get_ref<const std::string&>());
  }
  if (const auto it = progress.find("lower_bound");
      it != progress.end() && !it->is_null()) {
    if (!it->is_array()) {
      throw std::invalid_argument(
          "ValidateConstraintProgress.lower_bound must be a JSON array");
    }
    parsed.lower_bound.reserve(it->size());
    for (const auto& elem : *it) {
      parsed.lower_bound.push_back(sql_from_json(elem));
    }
  }
  return parsed;
}

pcp::Json ValidateConstraintProgress::to_json() const {
  pcp::Json lb = pcp::Json::array();
  for (const auto& val : lower_bound) {
    lb.push_back(sql_to_json(val));
  }
  return pcp::Json{
      {"state", std::string(state_to_string(state))},
      {"lower_bound", std::move(lb)},
  };
}

// ============================================================================
// BackgroundUpdateScope
// ============================================================================

BackgroundUpdateScope::BackgroundUpdateScope(
    int64_t target_duration_ms_in, std::function<void()> on_exit_in) noexcept
    : target_duration_ms_(target_duration_ms_in),
      on_exit_(std::move(on_exit_in)),
      active_(true) {}

BackgroundUpdateScope::~BackgroundUpdateScope() noexcept {
  if (!active_) {
    return;
  }
  active_ = false;
  auto cb = std::move(on_exit_);
  if (cb) {
    try {
      cb();
    } catch (const std::exception& e) {
      bg_logger()->error(
          std::string("Exception in BackgroundUpdateScope exit callback: ") +
          e.what());
    } catch (...) {
      bg_logger()->error(
          "Unknown exception in BackgroundUpdateScope exit callback");
    }
  }
}

BackgroundUpdateScope::BackgroundUpdateScope(
    BackgroundUpdateScope&& other) noexcept
    : target_duration_ms_(other.target_duration_ms_),
      on_exit_(std::move(other.on_exit_)),
      active_(other.active_) {
  other.active_ = false;
  other.on_exit_ = nullptr;
}

BackgroundUpdateScope& BackgroundUpdateScope::operator=(
    BackgroundUpdateScope&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  if (active_ && on_exit_) {
    try {
      on_exit_();
    } catch (...) {
    }
  }
  target_duration_ms_ = other.target_duration_ms_;
  on_exit_ = std::move(other.on_exit_);
  active_ = other.active_;
  other.active_ = false;
  other.on_exit_ = nullptr;
  return *this;
}

// ============================================================================
// BackgroundUpdatePerformance и UpdaterStatus
// ============================================================================

BackgroundUpdatePerformance::BackgroundUpdatePerformance(std::string name_in)
    : name(std::move(name_in)) {}

void BackgroundUpdatePerformance::update(int64_t item_count,
                                         double duration_ms) noexcept {
  total_item_count += item_count;
  total_duration_ms += duration_ms;

  // Экспоненциальные скользящие средние (EMA) для числа обработанных элементов и времени.
  avg_item_count += 0.1 * (static_cast<double>(item_count) - avg_item_count);
  avg_duration_ms += 0.1 * (duration_ms - avg_duration_ms);
}

std::optional<double> BackgroundUpdatePerformance::average_items_per_ms()
    const noexcept {
  // До первого обработанного элемента возвращаем nullopt (используется default_batch_size).
  if (total_item_count == 0) {
    return std::nullopt;
  }
  if (avg_duration_ms == 0.0) {
    return 0.0;
  }
  return avg_item_count / avg_duration_ms;
}

std::optional<double> BackgroundUpdatePerformance::total_items_per_ms()
    const noexcept {
  if (total_duration_ms == 0.0) {
    return 0.0;
  }
  if (total_item_count == 0) {
    return std::nullopt;
  }
  return static_cast<double>(total_item_count) / total_duration_ms;
}

pcp::Json BackgroundUpdatePerformance::to_json() const {
  const auto avg = average_items_per_ms();
  return pcp::Json{
      {"name", name},
      {"total_item_count", total_item_count},
      {"total_duration_ms", total_duration_ms},
      {"average_items_per_ms", avg.has_value() ? pcp::Json(*avg) : pcp::Json(nullptr)},
  };
}

std::string_view updater_status_to_string(UpdaterStatus status) noexcept {
  switch (status) {
    case UpdaterStatus::ABORTED:
      return "ABORTED";
    case UpdaterStatus::DISABLED:
      return "DISABLED";
    case UpdaterStatus::NOT_STARTED:
      return "NOT_STARTED";
    case UpdaterStatus::RUNNING_UPDATE:
      return "RUNNING_UPDATE";
    case UpdaterStatus::COMPLETE:
      return "COMPLETE";
  }
  return "UNKNOWN";
}

// ============================================================================
// BackgroundUpdater
// ============================================================================

BackgroundUpdater::BackgroundUpdater(DbExecutor db,
                                     pcp::util::Clock* clock,
                                     std::string server_name,
                                     config::BackgroundUpdateConfig config)
    : db_(std::move(db)),
      clock_(clock),
      server_name_(std::move(server_name)),
      database_name_(db_.database_name),
      minimum_background_batch_size_(
          config.min_batch_size > 0 ? config.min_batch_size : 1),
      default_background_batch_size_(
          config.default_batch_size > 0 ? config.default_batch_size : 100),
      update_duration_ms_(
          config.update_duration_ms > 0 ? config.update_duration_ms : 100),
      sleep_duration_ms_(
          config.sleep_duration_ms >= 0 ? config.sleep_duration_ms : 1000),
      sleep_enabled_(config.sleep_enabled) {
  if (!db_.run_interaction) {
    throw std::invalid_argument(
        "BackgroundUpdater requires a DbExecutor with run_interaction");
  }
}

BackgroundUpdater::BackgroundUpdater(Connection& conn,
                                     const DatabaseEngine& engine,
                                     pcp::util::Clock* clock,
                                     std::string database_name,
                                     std::string server_name,
                                     config::BackgroundUpdateConfig config)
    : BackgroundUpdater(
          make_connection_executor(conn, engine, std::move(database_name)),
          clock,
          std::move(server_name),
          std::move(config)) {}

BackgroundUpdater::~BackgroundUpdater() {
  try {
    shutdown();
  } catch (...) {
  }
}

void BackgroundUpdater::shutdown() {
  enabled_.store(false, std::memory_order_release);
  sleep_cv_.notify_all();

  {
    std::lock_guard<std::mutex> lock(thread_mutex_);
    if (bg_thread_.joinable()) {
      if (bg_thread_.get_id() == std::this_thread::get_id()) {
        bg_thread_.detach();
      } else {
        bg_thread_.join();
      }
    }
  }

  std::lock_guard<std::mutex> lock(state_mutex_);
  background_update_handlers_.clear();
}

void BackgroundUpdater::pause() {
  enabled_.store(false, std::memory_order_release);
  sleep_cv_.notify_all();
}

void BackgroundUpdater::resume(bool start_background_task) {
  enabled_.store(true, std::memory_order_release);
  if (start_background_task) {
    start_doing_background_updates();
  }
}

void BackgroundUpdater::set_enabled(bool enabled) {
  if (enabled) {
    resume(false);
  } else {
    pause();
  }
}

UpdaterStatus BackgroundUpdater::get_status() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  if (aborted_) {
    return UpdaterStatus::ABORTED;
  }
  if (!enabled_.load(std::memory_order_acquire)) {
    return UpdaterStatus::DISABLED;
  }
  if (all_done_) {
    return UpdaterStatus::COMPLETE;
  }
  if (running_) {
    return UpdaterStatus::RUNNING_UPDATE;
  }
  return UpdaterStatus::NOT_STARTED;
}

pcp::Json BackgroundUpdater::get_status_json() const {
  const auto status = get_status();
  const auto current = get_current_update();
  pcp::Json current_updates = pcp::Json::object();
  if (current.has_value()) {
    current_updates[database_name_] = current->to_json();
  }
  return pcp::Json{
      {"enabled", is_enabled()},
      {"status", std::string(updater_status_to_string(status))},
      {"status_code", static_cast<int>(status)},
      {"database", database_name_},
      {"current_updates", std::move(current_updates)},
  };
}

std::optional<BackgroundUpdatePerformance>
BackgroundUpdater::get_current_update() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  if (!current_background_update_.has_value()) {
    return std::nullopt;
  }
  const std::string& update_name = *current_background_update_;
  const auto it = background_update_performance_.find(update_name);
  if (it != background_update_performance_.end()) {
    return it->second;
  }
  return BackgroundUpdatePerformance(update_name);
}

void BackgroundUpdater::register_update_controller_callbacks(
    OnUpdateCallback on_update,
    DefaultBatchSizeCallback default_batch_size,
    MinBatchSizeCallback min_batch_size) {
  std::lock_guard<std::mutex> lock(state_mutex_);
  if (on_update_callback_) {
    bg_logger()->warning(
        "More than one module tried to register callbacks for controlling"
        " background updates. Only the callbacks registered by the first module"
        " (in order of appearance in Synapse's configuration file) that tried to"
        " do so will be called.");
    return;
  }

  on_update_callback_ = std::move(on_update);
  if (default_batch_size) {
    default_batch_size_callback_ = std::move(default_batch_size);
  }
  if (min_batch_size) {
    min_batch_size_callback_ = std::move(min_batch_size);
  }
}

int64_t BackgroundUpdater::now_msec() const {
  if (clock_ != nullptr) {
    return clock_->time_msec();
  }
  const auto now = std::chrono::steady_clock::now().time_since_epoch();
  return std::chrono::duration_cast<std::chrono::milliseconds>(now).count();
}

void BackgroundUpdater::sleep_between_batches(int64_t duration_ms) {
  if (duration_ms <= 0) {
    return;
  }
  if (clock_ != nullptr) {
    clock_->sleep(static_cast<double>(duration_ms) / 1000.0);
    return;
  }
  std::unique_lock<std::mutex> lock(sleep_mutex_);
  sleep_cv_.wait_for(
      lock, std::chrono::milliseconds(duration_ms), [this]() {
        return !enabled_.load(std::memory_order_acquire);
      });
}

BackgroundUpdateScope BackgroundUpdater::get_context_manager_for_update(
    bool sleep,
    std::string_view update_name,
    std::string_view database_name,
    bool oneshot) {
  OnUpdateCallback custom_cb;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    custom_cb = on_update_callback_;
  }
  if (custom_cb) {
    return custom_cb(update_name, database_name, oneshot);
  }

  if (sleep) {
    sleep_between_batches(sleep_duration_ms_.load(std::memory_order_acquire));
  }
  return BackgroundUpdateScope(
      update_duration_ms_.load(std::memory_order_acquire));
}

int64_t BackgroundUpdater::compute_default_batch_size(
    std::string_view update_name, std::string_view database_name) {
  DefaultBatchSizeCallback cb;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    cb = default_batch_size_callback_;
  }
  if (cb) {
    return cb(update_name, database_name);
  }
  return default_background_batch_size_.load(std::memory_order_acquire);
}

int64_t BackgroundUpdater::compute_min_batch_size(
    std::string_view update_name, std::string_view database_name) {
  MinBatchSizeCallback cb;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    cb = min_batch_size_callback_;
  }
  if (cb) {
    return cb(update_name, database_name);
  }
  return minimum_background_batch_size_.load(std::memory_order_acquire);
}

void BackgroundUpdater::start_doing_background_updates() {
  if (!enabled_.load(std::memory_order_acquire)) {
    return;
  }

  bool already_running = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    all_done_ = false;
    completed_background_updates_.clear();
    already_running = running_;
  }

  if (already_running) {
    return;
  }

  const bool sleep = sleep_enabled_.load(std::memory_order_acquire);
  std::lock_guard<std::mutex> thread_lock(thread_mutex_);
  if (bg_thread_.joinable()) {
    bg_thread_.join();
  }
  bg_thread_ = std::thread([this, sleep]() {
    pcp::metrics::run_as_background_process(
        "background_updates",
        this->server_name_,
        [this, sleep]() { this->run_background_updates(sleep); });
  });
}

void BackgroundUpdater::run_background_updates(bool sleep) {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (running_ || !enabled_.load(std::memory_order_acquire)) {
      return;
    }
    running_ = true;
  }

  struct RunningResetGuard {
    BackgroundUpdater* self;
    ~RunningResetGuard() noexcept {
      std::lock_guard<std::mutex> lock(self->state_mutex_);
      self->running_ = false;
    }
  } running_guard{this};

  int back_to_back_failures = 0;

  bg_logger()->infof(
      "Starting background schema updates for database %s",
      database_name_.c_str());

  while (enabled_.load(std::memory_order_acquire)) {
    bool finished_all = false;
    try {
      finished_all = do_next_background_update(sleep);
      back_to_back_failures = 0;
    } catch (const std::exception& e) {
      bg_logger()->exception(std::string("Error doing update: ") + e.what());
      ++back_to_back_failures;
      if (back_to_back_failures >= 5) {
        {
          std::lock_guard<std::mutex> lock(state_mutex_);
          aborted_ = true;
        }
        throw std::runtime_error(
            "5 back-to-back background update failures; aborting.");
      }
      continue;
    }

    if (finished_all) {
      bg_logger()->info(
          "No more background updates to do."
          " Unscheduling background update task.");
      std::lock_guard<std::mutex> lock(state_mutex_);
      all_done_ = true;
      return;
    }
  }
}

bool BackgroundUpdater::has_completed_background_updates() {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (all_done_) {
      return true;
    }
    if (current_background_update_.has_value()) {
      return false;
    }
  }

  bool has_any = false;
  db_.run_interaction(
      "has_completed_background_updates",
      [&has_any](Cursor& txn) {
        txn.execute("SELECT 1 FROM background_updates LIMIT 1");
        has_any = txn.fetchone().has_value();
      },
      /*db_autocommit=*/false);

  if (!has_any) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    all_done_ = true;
    return true;
  }
  return false;
}

bool BackgroundUpdater::has_completed_background_update(
    std::string_view update_name) {
  const std::string name(update_name);
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (all_done_) {
      return true;
    }
    if (current_background_update_.has_value() &&
        *current_background_update_ == name) {
      return false;
    }
    if (completed_background_updates_.contains(name)) {
      return true;
    }
  }

  bool update_exists = false;
  db_.run_interaction(
      "has_completed_background_update",
      [&name, &update_exists](Cursor& txn) {
        txn.execute(
            "SELECT 1 FROM background_updates WHERE update_name = ?",
            {SqlValue(name)});
        update_exists = txn.fetchone().has_value();
      },
      /*db_autocommit=*/false);

  if (!update_exists) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    completed_background_updates_.insert(name);
  }
  return !update_exists;
}

bool BackgroundUpdater::have_completed_background_updates(
    const std::vector<std::string>& update_names) {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (all_done_) {
      return true;
    }
  }

  if (has_completed_background_updates()) {
    return true;
  }

  if (update_names.empty()) {
    return true;
  }

  bool found_uncompleted = false;
  const auto batches = pcp::util::batch_iter(update_names, 100);
  for (const auto& batch : batches) {
    auto [clause, params] = util::build_in_list_sql_clause(
        db_.engine, "update_name", batch, /*negative=*/false);
    const std::string sql =
        "SELECT update_name FROM background_updates WHERE " + clause;
    db_.run_interaction(
        "get_uncompleted_background_updates",
        [&sql, &params, &found_uncompleted](Cursor& txn) {
          txn.execute(sql, params);
          if (txn.fetchone().has_value()) {
            found_uncompleted = true;
          }
        },
        /*db_autocommit=*/false);
    if (found_uncompleted) {
      return false;
    }
  }

  return true;
}

bool BackgroundUpdater::do_next_background_update(bool sleep) {
  std::optional<std::string> current_name;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    current_name = current_background_update_;
  }

  if (!current_name.has_value()) {
    std::vector<std::pair<std::string, std::optional<std::string>>>
        all_pending_updates;

    db_.run_interaction(
        "background_updates",
        [&all_pending_updates](Cursor& txn) {
          txn.execute(
              "SELECT update_name, depends_on FROM background_updates "
              "ORDER BY ordering, update_name");
          for (const auto& row : txn.fetchall()) {
            if (row.empty()) {
              continue;
            }
            std::string name = sql_as_str(row[0]);
            std::optional<std::string> dep;
            if (row.size() >= 2) {
              dep = sql_as_opt_str(row[1]);
              if (dep.has_value() && dep->empty()) {
                dep.reset();
              }
            }
            all_pending_updates.emplace_back(std::move(name), std::move(dep));
          }
        },
        /*db_autocommit=*/false);

    if (all_pending_updates.empty()) {
      // В очереди больше нет фоновых обновлений.
      return true;
    }

    std::unordered_set<std::string> pending;
    pending.reserve(all_pending_updates.size());
    for (const auto& [name, dep] : all_pending_updates) {
      (void)dep;
      pending.insert(name);
    }

    std::optional<std::string> selected_name;
    for (const auto& [name, depends_on] : all_pending_updates) {
      if (!depends_on.has_value() || !pending.contains(*depends_on)) {
        selected_name = name;
        break;
      }
      bg_logger()->infof(
          "Not starting on bg update %s until %s is done",
          name.c_str(),
          depends_on->c_str());
    }

    if (!selected_name.has_value()) {
      throw std::runtime_error(
          "Unable to find a background update which doesn't depend on "
          "another: dependency cycle?");
    }

    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      current_background_update_ = *selected_name;
    }
    current_name = std::move(selected_name);
  }

  bool oneshot = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    const auto it = background_update_handlers_.find(*current_name);
    if (it == background_update_handlers_.end()) {
      throw std::out_of_range(
          "No handler registered for background update '" + *current_name +
          "'");
    }
    oneshot = it->second.oneshot;
  }

  auto scope = get_context_manager_for_update(
      sleep, *current_name, database_name_, oneshot);
  (void)do_background_update(static_cast<double>(scope.target_duration_ms()));
  return false;
}

std::size_t BackgroundUpdater::do_background_update(
    double desired_duration_ms) {
  std::string update_name;
  BackgroundUpdateCallback update_handler;
  std::optional<double> items_per_ms;

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!current_background_update_.has_value()) {
      throw std::logic_error(
          "do_background_update called without an active update");
    }
    update_name = *current_background_update_;

    const auto handler_it = background_update_handlers_.find(update_name);
    if (handler_it == background_update_handlers_.end() ||
        !handler_it->second.callback) {
      throw std::out_of_range(
          "No handler registered for background update '" + update_name + "'");
    }
    update_handler = handler_it->second.callback;

    auto [perf_it, inserted] = background_update_performance_.try_emplace(
        update_name, BackgroundUpdatePerformance(update_name));
    (void)inserted;
    items_per_ms = perf_it->second.average_items_per_ms();
  }

  bg_logger()->infof(
      "Starting update batch on background update '%s'", update_name.c_str());

  int64_t batch_size = 0;
  if (items_per_ms.has_value()) {
    const double scaled = desired_duration_ms * (*items_per_ms);
    batch_size = static_cast<int64_t>(scaled);
    // Ограничиваем размер пакета снизу, чтобы обновление всегда продвигалось вперёд.
    batch_size =
        std::max(batch_size, compute_min_batch_size(update_name, database_name_));
  } else {
    batch_size = compute_default_batch_size(update_name, database_name_);
  }

  SqlValue raw_progress_json;
  bool found_row = false;
  db_.run_interaction(
      "background_update_get_progress",
      [&update_name, &raw_progress_json, &found_row](Cursor& txn) {
        txn.execute(
            "SELECT progress_json FROM background_updates WHERE update_name = ?",
            {SqlValue(update_name)});
        const auto row = txn.fetchone();
        if (row.has_value() && !row->empty()) {
          raw_progress_json = (*row)[0];
          found_row = true;
        }
      },
      /*db_autocommit=*/false);

  if (!found_row) {
    throw std::runtime_error(
        "Background update '" + update_name +
        "' not found in background_updates table");
  }

  const pcp::Json progress = decode_progress_json(raw_progress_json);

  const int64_t time_start = now_msec();
  const int64_t items_updated = update_handler(progress, batch_size);
  const int64_t time_stop = now_msec();

  const double duration_ms =
      std::max(0.0, static_cast<double>(time_stop - time_start));

  std::optional<double> total_rate;
  std::optional<double> current_rate;
  int64_t total_count = 0;
  std::size_t perf_map_size = 0;

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto [perf_it, inserted] = background_update_performance_.try_emplace(
        update_name, BackgroundUpdatePerformance(update_name));
    (void)inserted;
    perf_it->second.update(items_updated, duration_ms);
    total_rate = perf_it->second.total_items_per_ms();
    current_rate = perf_it->second.average_items_per_ms();
    total_count = perf_it->second.total_item_count;
    perf_map_size = background_update_performance_.size();
  }

  std::ostringstream msg;
  msg << "Running background update '" << update_name << "'. Processed "
      << items_updated << " items in " << duration_ms << "ms. (total_rate=";
  if (total_rate.has_value()) {
    msg << *total_rate;
  } else {
    msg << "None";
  }
  msg << "/ms, current_rate=";
  if (current_rate.has_value()) {
    msg << *current_rate;
  } else {
    msg << "None";
  }
  msg << "/ms, total_updated=" << total_count << ", batch_size=" << batch_size
      << ")";
  bg_logger()->info(msg.str());

  return perf_map_size;
}

void BackgroundUpdater::register_background_update_handler(
    std::string update_name,
    BackgroundUpdateCallback update_handler,
    bool oneshot) {
  if (!update_handler) {
    throw std::invalid_argument(
        "Background update handler callback cannot be empty");
  }
  std::lock_guard<std::mutex> lock(state_mutex_);
  background_update_handlers_[std::move(update_name)] =
      BackgroundUpdateHandler{std::move(update_handler), oneshot};
}

void BackgroundUpdater::register_update_handler(
    std::string update_name,
    BackgroundUpdateCallback update_handler,
    bool oneshot) {
  register_background_update_handler(
      std::move(update_name), std::move(update_handler), oneshot);
}

void BackgroundUpdater::register_update_handler_n(
    const std::vector<std::string>& update_names,
    BackgroundUpdateCallback update_handler,
    bool oneshot) {
  if (!update_handler) {
    throw std::invalid_argument(
        "Background update handler callback cannot be empty");
  }
  std::lock_guard<std::mutex> lock(state_mutex_);
  for (const auto& name : update_names) {
    background_update_handlers_[name] =
        BackgroundUpdateHandler{update_handler, oneshot};
  }
}

void BackgroundUpdater::register_update_handler_n(
    std::string update_name,
    int64_t fixed_batch_size,
    BackgroundUpdateCallback update_handler,
    bool oneshot) {
  if (!update_handler) {
    throw std::invalid_argument(
        "Background update handler callback cannot be empty");
  }
  const int64_t clamped_n = std::max<int64_t>(fixed_batch_size, 1);
  register_background_update_handler(
      std::move(update_name),
      [handler = std::move(update_handler), clamped_n](
          const pcp::Json& progress, int64_t /*batch_size*/) -> int64_t {
        return handler(progress, clamped_n);
      },
      oneshot);
}

void BackgroundUpdater::register_background_index_update(
    std::string update_name,
    std::string index_name,
    std::string table,
    std::vector<std::string> columns,
    std::optional<std::string> where_clause,
    bool unique,
    bool psql_only,
    std::optional<std::string> replaces_index) {
  auto handler = [this,
                  update_name_copy = update_name,
                  index_name = std::move(index_name),
                  table = std::move(table),
                  columns = std::move(columns),
                  where_clause = std::move(where_clause),
                  unique,
                  psql_only,
                  replaces_index = std::move(replaces_index)](
                     const pcp::Json& /*progress*/,
                     int64_t /*batch_size*/) -> int64_t {
    this->create_index_in_background(index_name,
                                     table,
                                     columns,
                                     where_clause,
                                     unique,
                                     psql_only,
                                     replaces_index);
    this->end_background_update(update_name_copy);
    return 1;
  };

  register_background_update_handler(
      std::move(update_name), std::move(handler), /*oneshot=*/true);
}

void BackgroundUpdater::register_background_validate_constraint(
    std::string update_name,
    std::string constraint_name,
    std::string table) {
  validate_sql_identifier(
      constraint_name, "constraint_name", /*allow_qualified=*/false);
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);

  auto handler = [this,
                  update_name_copy = update_name,
                  constraint_name = std::move(constraint_name),
                  table = std::move(table)](
                     const pcp::Json& /*progress*/,
                     int64_t /*batch_size*/) -> int64_t {
    if (this->db_.engine == nullptr || !this->db_.engine->is_postgres()) {
      throw NotSupportedError(
          "validate constraint background update registered for non-Postgres database");
    }
    if (!this->db_.run_with_connection) {
      throw std::logic_error(
          "BackgroundUpdater DbExecutor has no run_with_connection");
    }

    bg_logger()->infof(
        "Validating constraint %s to %s",
        constraint_name.c_str(),
        table.c_str());

    const std::string sql =
        "ALTER TABLE " + table + " VALIDATE CONSTRAINT " + constraint_name + ";";
    this->db_.run_with_connection([&sql](Connection& conn) {
      ScopedTransaction txn(conn);
      auto c = conn.cursor();
      bg_logger()->debug("[SQL] " + sql);
      c->execute(sql);
      c->close();
      txn.commit();
    });

    this->end_background_update(update_name_copy);
    return 1;
  };

  register_background_update_handler(
      std::move(update_name), std::move(handler), /*oneshot=*/true);
}

void BackgroundUpdater::create_index_in_background(
    std::string_view index_name,
    std::string_view table,
    const std::vector<std::string>& columns,
    const std::optional<std::string>& where_clause,
    bool unique,
    bool psql_only,
    const std::optional<std::string>& replaces_index) {
  validate_sql_identifier(index_name, "index_name", /*allow_qualified=*/true);
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  if (columns.empty()) {
    throw ProgrammingError(
        "create_index_in_background requires at least one column");
  }
  for (const auto& col_expr : columns) {
    validate_ddl_fragment(col_expr, "index column expression");
  }
  if (where_clause.has_value()) {
    validate_ddl_fragment(*where_clause, "index WHERE clause");
  }
  if (replaces_index.has_value()) {
    validate_sql_identifier(
        *replaces_index, "replaces_index", /*allow_qualified=*/true);
  }

  const bool is_pg = (db_.engine != nullptr && db_.engine->is_postgres());
  if (!is_pg && psql_only) {
    return;
  }

  if (!db_.run_with_connection) {
    throw std::logic_error(
        "BackgroundUpdater DbExecutor has no run_with_connection");
  }

  const std::string unique_sql = unique ? "UNIQUE " : "";
  const std::string cols_sql = join_strings(columns, ", ");
  const std::string where_sql =
      (where_clause.has_value() && !where_clause->empty())
          ? (" WHERE " + *where_clause)
          : "";

  bg_logger()->infof(
      "Adding index %s to %s",
      std::string(index_name).c_str(),
      std::string(table).c_str());

  if (is_pg) {
    const int64_t default_timeout_ms = [&]() -> int64_t {
      if (const auto* pg =
              dynamic_cast<const engines::PostgresEngine*>(db_.engine)) {
        return pg->statement_timeout_ms().value_or(0);
      }
      return engines::DEFAULT_PG_STATEMENT_TIMEOUT_MS;
    }();

    db_.run_with_connection([&](Connection& conn) {
      conn.rollback();
      // PostgreSQL требует autocommit для CREATE/DROP INDEX CONCURRENTLY.
      db_.engine->attempt_to_set_autocommit(conn, true);

      struct PgIndexCleanupGuard {
        Connection& c;
        const DatabaseEngine* eng;
        int64_t timeout_ms;
        ~PgIndexCleanupGuard() noexcept {
          try {
            auto cur = c.cursor();
            cur->execute("SET statement_timeout = " +
                         std::to_string(timeout_ms));
            cur->close();
          } catch (...) {
          }
          try {
            eng->attempt_to_set_autocommit(c, false);
          } catch (...) {
          }
        }
      } cleanup{conn, db_.engine, default_timeout_ms};

      auto c = conn.cursor();

      // Удаляем возможно оставшийся невалидный индекс от прерванной попытки.
      const std::string drop_sql =
          "DROP INDEX CONCURRENTLY IF EXISTS " + std::string(index_name);
      bg_logger()->debug("[SQL] " + drop_sql);
      c->execute(drop_sql);

      // Отключаем statement_timeout на время длительного построения индекса.
      c->execute("SET SESSION statement_timeout = 0");

      const std::string create_sql =
          "CREATE " + unique_sql + "INDEX CONCURRENTLY " +
          std::string(index_name) + " ON " + std::string(table) + " (" +
          cols_sql + ")" + where_sql;
      bg_logger()->debug("[SQL] " + create_sql);
      c->execute(create_sql);

      if (replaces_index.has_value()) {
        const std::string drop_old_sql =
            "DROP INDEX CONCURRENTLY IF EXISTS " + *replaces_index;
        bg_logger()->debug("[SQL] " + drop_old_sql);
        c->execute(drop_old_sql);
      }

      c->close();
    });
  } else {
    db_.run_with_connection([&](Connection& conn) {
      ScopedTransaction txn(conn);
      auto c = conn.cursor();

      const std::string create_sql =
          "CREATE " + unique_sql + "INDEX IF NOT EXISTS " +
          std::string(index_name) + " ON " + std::string(table) + " (" +
          cols_sql + ")" + where_sql;
      bg_logger()->debug("[SQL] " + create_sql);
      c->execute(create_sql);

      if (replaces_index.has_value()) {
        const std::string drop_old_sql = "DROP INDEX IF EXISTS " + *replaces_index;
        bg_logger()->debug("[SQL] " + drop_old_sql);
        c->execute(drop_old_sql);
      }

      c->close();
      txn.commit();
    });
  }
}

void BackgroundUpdater::register_background_validate_constraint_and_delete_rows(
    std::string update_name,
    std::string table,
    std::string constraint_name,
    std::shared_ptr<const Constraint> constraint,
    std::vector<std::string> unique_columns) {
  if (db_.engine == nullptr || !db_.engine->is_postgres()) {
    throw NotSupportedError(
        "validate constraint background update registered for non-Postgres database");
  }
  if (!constraint) {
    throw std::invalid_argument(
        "register_background_validate_constraint_and_delete_rows requires a non-null Constraint");
  }
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_sql_identifier(
      constraint_name, "constraint_name", /*allow_qualified=*/false);
  if (unique_columns.empty()) {
    throw ProgrammingError(
        "register_background_validate_constraint_and_delete_rows requires non-empty unique_columns");
  }
  for (const auto& col : unique_columns) {
    validate_sql_identifier(col, "unique column", /*allow_qualified=*/false);
  }

  auto handler = [this,
                  update_name_copy = update_name,
                  table = std::move(table),
                  constraint_name = std::move(constraint_name),
                  constraint = std::move(constraint),
                  unique_columns = std::move(unique_columns)](
                     const pcp::Json& progress, int64_t batch_size) -> int64_t {
    return this->validate_constraint_and_delete_in_background(update_name_copy,
                                                              table,
                                                              constraint_name,
                                                              *constraint,
                                                              unique_columns,
                                                              progress,
                                                              batch_size);
  };

  register_background_update_handler(
      std::move(update_name), std::move(handler), /*oneshot=*/true);
}

int64_t BackgroundUpdater::validate_constraint_and_delete_in_background(
    std::string_view update_name,
    std::string_view table,
    std::string_view constraint_name,
    const Constraint& constraint,
    const std::vector<std::string>& unique_columns,
    const pcp::Json& progress,
    int64_t batch_size) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_sql_identifier(
      constraint_name, "constraint_name", /*allow_qualified=*/false);
  if (unique_columns.empty()) {
    throw ProgrammingError(
        "validate_constraint_and_delete_in_background requires non-empty unique_columns");
  }
  for (const auto& col : unique_columns) {
    validate_sql_identifier(col, "unique column", /*allow_qualified=*/false);
  }

  const auto parsed_progress = ValidateConstraintProgress::from_json(progress);

  if (parsed_progress.state == ValidateConstraintProgress::State::Check) {
    const std::string order_columns = join_strings(unique_columns, ", ");
    const std::string check_expr = constraint.make_check_clause(table);

    std::string where_clause;
    SqlParams args;
    if (!parsed_progress.lower_bound.empty()) {
      if (parsed_progress.lower_bound.size() != unique_columns.size()) {
        throw std::invalid_argument(
            "ValidateConstraintProgress.lower_bound length does not match unique_columns");
      }
      std::vector<std::string> placeholders(unique_columns.size(), "?");
      where_clause = "WHERE (" + order_columns + ") > (" +
                     join_strings(placeholders, ", ") + ")";
      args.insert(args.end(),
                  parsed_progress.lower_bound.begin(),
                  parsed_progress.lower_bound.end());
    }
    args.emplace_back(batch_size);

    const std::string sql =
        "SELECT " + order_columns + ", " + check_expr + " AS check_ok FROM " +
        std::string(table) + " " + where_clause + " ORDER BY " + order_columns +
        " LIMIT ?";

    // Подготавливаем параметризованный DELETE по ключам unique_columns.
    std::string delete_sql;
    if (unique_columns.size() == 1) {
      delete_sql = "DELETE FROM " + std::string(table) + " WHERE " +
                   unique_columns[0] + " = ?";
    } else {
      std::vector<std::string> placeholders(unique_columns.size(), "?");
      delete_sql = "DELETE FROM " + std::string(table) + " WHERE (" +
                   order_columns + ") = (" + join_strings(placeholders, ", ") +
                   ")";
    }

    db_.run_interaction(
        "validate_constraint_in_background_check",
        [&](Cursor& txn) {
          txn.execute(sql, args);
          const auto rows = txn.fetchall();

          ValidateConstraintProgress new_progress = parsed_progress;

          if (rows.empty()) {
            new_progress.state = ValidateConstraintProgress::State::Validate;
            this->background_update_progress_txn(
                txn, update_name, new_progress.to_json());
            return;
          }

          const std::size_t key_count = unique_columns.size();
          const auto& last_row = rows.back();
          if (last_row.size() <= key_count) {
            throw InternalError(
                "Unexpected column count in validate_constraint check query");
          }
          new_progress.lower_bound.assign(
              last_row.begin(),
              last_row.begin() + static_cast<std::ptrdiff_t>(key_count));

          std::vector<SqlParams> to_delete;
          for (const auto& row : rows) {
            if (row.size() <= key_count) {
              continue;
            }
            if (!sql_as_bool(row[key_count], false)) {
              SqlParams key_vals(
                  row.begin(),
                  row.begin() + static_cast<std::ptrdiff_t>(key_count));
              to_delete.push_back(std::move(key_vals));
            }
          }

          if (!to_delete.empty()) {
            bg_logger()->warningf(
                "Deleting %zu rows that do not pass new constraint",
                to_delete.size());
            txn.executemany(delete_sql, to_delete);
          }

          this->background_update_progress_txn(
              txn, update_name, new_progress.to_json());
        },
        /*db_autocommit=*/false);

    return batch_size;
  }

  if (parsed_progress.state == ValidateConstraintProgress::State::Validate) {
    const std::string sql = "ALTER TABLE " + std::string(table) +
                            " VALIDATE CONSTRAINT " +
                            std::string(constraint_name);

    try {
      db_.run_interaction(
          "validate_constraint_in_background_validate",
          [&sql](Cursor& txn) { txn.execute(sql); },
          /*db_autocommit=*/false);

      end_background_update(update_name);
    } catch (const IntegrityError& e) {
      // При ошибке целостности переходим в фазу сканирования и очистки строк.
      bg_logger()->warningf(
          "Integrity error when validating constraint: %s", e.what());
      ValidateConstraintProgress check_progress;
      check_progress.state = ValidateConstraintProgress::State::Check;
      background_update_progress(update_name, check_progress.to_json());
    }

    return batch_size;
  }

  throw std::runtime_error(
      "Unrecognized state when trying to validate_constraint_and_delete_in_background");
}

void BackgroundUpdater::end_background_update(std::string_view update_name) {
  const std::string name(update_name);
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!current_background_update_.has_value() ||
        *current_background_update_ != name) {
      throw std::runtime_error("Cannot end background update " + name +
                               " which isn't currently running");
    }
    current_background_update_.reset();
  }

  db_.run_interaction(
      "end_background_update",
      [&name](Cursor& txn) {
        txn.execute("DELETE FROM background_updates WHERE update_name = ?",
                    {SqlValue(name)});
      },
      /*db_autocommit=*/false);
}

void BackgroundUpdater::background_update_progress(
    std::string_view update_name, const pcp::Json& progress) {
  db_.run_interaction(
      "background_update_progress",
      [this, update_name, &progress](Cursor& txn) {
        this->background_update_progress_txn(txn, update_name, progress);
      },
      /*db_autocommit=*/false);
}

void BackgroundUpdater::background_update_progress_txn(
    Cursor& txn, std::string_view update_name, const pcp::Json& progress) {
  const std::string progress_json = pcp::util::encode_json(progress);
  txn.execute(
      "UPDATE background_updates SET progress_json = ? WHERE update_name = ?",
      {SqlValue(progress_json), SqlValue(std::string(update_name))});
}

void BackgroundUpdater::enqueue_update(
    std::string_view update_name,
    const pcp::Json& progress,
    std::optional<std::string_view> depends_on,
    int64_t ordering) {
  const std::string progress_json = pcp::util::encode_json(progress);
  SqlValue dep_val =
      (depends_on.has_value() && !depends_on->empty())
          ? SqlValue(std::string(*depends_on))
          : SqlValue(SQL_NULL);

  db_.run_interaction(
      "enqueue_background_update",
      [&](Cursor& txn) {
        txn.execute(
            "INSERT INTO background_updates "
            "(ordering, update_name, progress_json, depends_on) "
            "VALUES (?, ?, ?, ?)",
            {SqlValue(ordering),
             SqlValue(std::string(update_name)),
             SqlValue(progress_json),
             dep_val});
      },
      /*db_autocommit=*/false);

  std::lock_guard<std::mutex> lock(state_mutex_);
  all_done_ = false;
  completed_background_updates_.erase(std::string(update_name));
}

pcp::Json BackgroundUpdater::decode_progress_json(const SqlValue& db_content) {
  if (sql_is_null(db_content)) {
    return pcp::Json::object();
  }
  const std::string raw = sql_as_str(db_content);
  try {
    return pcp::util::decode_json(raw);
  } catch (const std::exception& e) {
    bg_logger()->warningf(
        "Tried to decode '%s' as JSON and failed: %s", raw.c_str(), e.what());
    throw;
  }
}

// ============================================================================
// run_validate_constraint_and_delete_rows_schema_delta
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
    std::string_view sqlite_table_schema) {
  validate_sql_identifier(table, "table", /*allow_qualified=*/true);
  validate_sql_identifier(
      constraint_name, "constraint_name", /*allow_qualified=*/false);

  if (database_engine.is_postgres()) {
    // На PostgreSQL добавляем ограничение как NOT VALID и ставим фоновую задачу
    // на его последующую валидацию и очистку нарушающих строк.
    const std::string alter_sql =
        "ALTER TABLE " + std::string(table) + " ADD CONSTRAINT " +
        std::string(constraint_name) + " " +
        constraint.make_constraint_clause_postgres() + " NOT VALID";
    txn.execute(alter_sql);

    txn.execute(
        "INSERT INTO background_updates (ordering, update_name, progress_json) "
        "VALUES (?, ?, '{}')",
        {SqlValue(ordering), SqlValue(std::string(update_name))});
    return;
  }

  // На SQLite пересоздаём таблицу синхронно:
  // 1. считываем индексы и триггеры;
  // 2. создаём новую пустую таблицу;
  // 3. копируем только строки, удовлетворяющие ограничению;
  // 4. заменяем старую таблицу новой;
  // 5. восстанавливаем все индексы и триггеры.
  validate_sql_identifier(
      sqlite_table_name, "sqlite_table_name", /*allow_qualified=*/false);

  txn.execute(
      "SELECT sql FROM sqlite_master "
      "WHERE tbl_name = ? AND type != 'table' AND sql IS NOT NULL",
      {SqlValue(std::string(table))});

  std::vector<std::string> extras;
  for (const auto& row : txn.fetchall()) {
    if (!row.empty() && !sql_is_null(row[0])) {
      extras.push_back(sql_as_str(row[0]));
    }
  }

  txn.execute(sqlite_table_schema);

  const std::string copy_sql =
      "INSERT INTO " + std::string(sqlite_table_name) + " SELECT * FROM " +
      std::string(table) + " WHERE " + constraint.make_check_clause(table);
  txn.execute(copy_sql);

  txn.execute("DROP TABLE " + std::string(table));
  txn.execute("ALTER TABLE " + std::string(sqlite_table_name) + " RENAME TO " +
              std::string(table));

  for (const auto& extra_sql : extras) {
    txn.execute(extra_sql);
  }
}

}  // namespace pcp::storage
