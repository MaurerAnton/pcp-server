#include "pcp/storage/util/id_generators.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"

#include <algorithm>
#include <exception>
#include <sstream>
#include <stdexcept>

namespace pcp::storage::util {

static_assert(pcp::types::MultiWriterIdGeneratorLike<StreamIdGenerator>);
static_assert(pcp::types::MultiWriterIdGeneratorLike<ChainedIdGenerator>);
static_assert(pcp::types::MultiWriterIdGeneratorLike<MultiWriterIdGenerator>);
static_assert(
    pcp::types::MultiWriterIdGeneratorLike<BackwardsMultiWriterIdGenerator>);

namespace {

std::shared_ptr<pcp::logging::Logger> id_gen_logger() {
  return pcp::logging::get_logger("synapse.storage.util.id_generators");
}

std::string format_positions_map(const std::map<std::string, int64_t>& pos) {
  std::ostringstream oss;
  oss << "{";
  bool first = true;
  for (const auto& [k, v] : pos) {
    if (!first) {
      oss << ", ";
    }
    first = false;
    oss << "'" << k << "': " << v;
  }
  oss << "}";
  return oss.str();
}

std::string format_int_set(const std::set<int64_t>& values) {
  std::ostringstream oss;
  oss << "{";
  bool first = true;
  for (const int64_t v : values) {
    if (!first) {
      oss << ", ";
    }
    first = false;
    oss << v;
  }
  oss << "}";
  return oss.str();
}

std::string format_str_vec(const std::vector<std::string>& values) {
  std::ostringstream oss;
  oss << "[";
  for (std::size_t i = 0; i < values.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << "'" << values[i] << "'";
  }
  oss << "]";
  return oss.str();
}

}  // namespace

// ============================================================================
// Глобальная метрика Prometheus и load_current_id
// ============================================================================

pcp::metrics::Gauge& stream_current_position_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_storage_stream_current_position",
      "The stream's current position as this process sees it."
      "Note, these are always positive, even for negative streams.",
      {"stream_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

int64_t load_current_id(Connection& db_conn,
                        std::string_view table,
                        std::string_view column,
                        int64_t step) {
  if (step == 0) {
    throw std::invalid_argument("step cannot be zero in load_current_id");
  }
  validate_sql_identifier(table, "table name", /*allow_qualified=*/true);
  validate_sql_identifier(column, "column name", /*allow_qualified=*/false);

  auto cur = db_conn.cursor();
  if (step > 0) {
    cur->execute("SELECT MAX(" + std::string(column) + ") FROM " +
                 std::string(table));
  } else {
    cur->execute("SELECT MIN(" + std::string(column) + ") FROM " +
                 std::string(table));
  }

  const auto result = cur->fetchone();
  cur->close();

  if (!result.has_value() || result->empty()) {
    throw InternalError("load_current_id query returned no rows for " +
                        std::string(table) + "(" + std::string(column) + ")");
  }

  const auto opt_val = sql_as_opt_int((*result)[0]);
  const int64_t current_id =
      (opt_val.has_value() && *opt_val != 0) ? *opt_val : step;
  const int64_t res =
      (step > 0) ? std::max(current_id, step) : std::min(current_id, step);

  id_gen_logger()->infof(
      "Initialising stream generator for %s(%s): %lld",
      std::string(table).c_str(),
      std::string(column).c_str(),
      static_cast<long long>(res));
  return res;
}

// ============================================================================
// ScopedTransactionHooks
// ============================================================================

ScopedTransactionHooks::ScopedTransactionHooks(Cursor& cur) noexcept
    : cursor_(cur) {}

ScopedTransactionHooks::~ScopedTransactionHooks() noexcept {
  if (!finalized_) {
    run_exception_callbacks();
  }
}

void ScopedTransactionHooks::call_after(std::function<void()> callback) {
  if (callback) {
    after_callbacks_.push_back(std::move(callback));
  }
}

void ScopedTransactionHooks::call_on_exception(std::function<void()> callback) {
  if (callback) {
    exception_callbacks_.push_back(std::move(callback));
  }
}

void ScopedTransactionHooks::run_after_callbacks() {
  if (finalized_) {
    return;
  }
  finalized_ = true;
  auto callbacks = std::move(after_callbacks_);
  after_callbacks_.clear();
  exception_callbacks_.clear();
  for (auto& cb : callbacks) {
    if (cb) {
      cb();
    }
  }
}

void ScopedTransactionHooks::run_exception_callbacks() noexcept {
  if (finalized_) {
    return;
  }
  finalized_ = true;
  auto callbacks = std::move(exception_callbacks_);
  after_callbacks_.clear();
  exception_callbacks_.clear();
  for (auto& cb : callbacks) {
    if (!cb) {
      continue;
    }
    try {
      cb();
    } catch (const std::exception& e) {
      id_gen_logger()->error(
          std::string("Exception in transaction exception callback: ") +
          e.what());
    } catch (...) {
      id_gen_logger()->error(
          "Unknown exception in transaction exception callback");
    }
  }
}

// ============================================================================
// StreamIdGeneratorGuard и MultiStreamIdGeneratorGuard
// ============================================================================

StreamIdGeneratorGuard::StreamIdGeneratorGuard(int64_t stream_id,
                                               ExitCallback on_exit) noexcept
    : stream_id_(stream_id),
      on_exit_(std::move(on_exit)),
      initial_uncaught_exceptions_(std::uncaught_exceptions()),
      active_(true) {}

StreamIdGeneratorGuard::~StreamIdGeneratorGuard() noexcept {
  if (!active_) {
    return;
  }
  const bool succeeded =
      (std::uncaught_exceptions() == initial_uncaught_exceptions_);
  active_ = false;
  auto cb = std::move(on_exit_);
  if (cb) {
    try {
      cb(succeeded);
    } catch (const std::exception& e) {
      id_gen_logger()->error(
          std::string("Exception while releasing StreamIdGeneratorGuard: ") +
          e.what());
    } catch (...) {
      id_gen_logger()->error(
          "Unknown exception while releasing StreamIdGeneratorGuard");
    }
  }
}

StreamIdGeneratorGuard::StreamIdGeneratorGuard(
    StreamIdGeneratorGuard&& other) noexcept
    : stream_id_(other.stream_id_),
      on_exit_(std::move(other.on_exit_)),
      initial_uncaught_exceptions_(other.initial_uncaught_exceptions_),
      active_(other.active_) {
  other.active_ = false;
  other.on_exit_ = nullptr;
}

StreamIdGeneratorGuard& StreamIdGeneratorGuard::operator=(
    StreamIdGeneratorGuard&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  if (active_) {
    rollback();
  }
  stream_id_ = other.stream_id_;
  on_exit_ = std::move(other.on_exit_);
  initial_uncaught_exceptions_ = other.initial_uncaught_exceptions_;
  active_ = other.active_;
  other.active_ = false;
  other.on_exit_ = nullptr;
  return *this;
}

void StreamIdGeneratorGuard::finish(bool succeeded) {
  if (!active_) {
    return;
  }
  active_ = false;
  auto cb = std::move(on_exit_);
  if (cb) {
    cb(succeeded);
  }
}

void StreamIdGeneratorGuard::rollback() noexcept {
  if (!active_) {
    return;
  }
  active_ = false;
  auto cb = std::move(on_exit_);
  if (cb) {
    try {
      cb(false);
    } catch (...) {
    }
  }
}

MultiStreamIdGeneratorGuard::MultiStreamIdGeneratorGuard(
    std::vector<int64_t> stream_ids, ExitCallback on_exit) noexcept
    : stream_ids_(std::move(stream_ids)),
      on_exit_(std::move(on_exit)),
      initial_uncaught_exceptions_(std::uncaught_exceptions()),
      active_(true) {}

MultiStreamIdGeneratorGuard::~MultiStreamIdGeneratorGuard() noexcept {
  if (!active_) {
    return;
  }
  const bool succeeded =
      (std::uncaught_exceptions() == initial_uncaught_exceptions_);
  active_ = false;
  auto cb = std::move(on_exit_);
  if (cb) {
    try {
      cb(succeeded);
    } catch (const std::exception& e) {
      id_gen_logger()->error(
          std::string(
              "Exception while releasing MultiStreamIdGeneratorGuard: ") +
          e.what());
    } catch (...) {
      id_gen_logger()->error(
          "Unknown exception while releasing MultiStreamIdGeneratorGuard");
    }
  }
}

MultiStreamIdGeneratorGuard::MultiStreamIdGeneratorGuard(
    MultiStreamIdGeneratorGuard&& other) noexcept
    : stream_ids_(std::move(other.stream_ids_)),
      on_exit_(std::move(other.on_exit_)),
      initial_uncaught_exceptions_(other.initial_uncaught_exceptions_),
      active_(other.active_) {
  other.active_ = false;
  other.on_exit_ = nullptr;
}

MultiStreamIdGeneratorGuard& MultiStreamIdGeneratorGuard::operator=(
    MultiStreamIdGeneratorGuard&& other) noexcept {
  if (this == &other) {
    return *this;
  }
  if (active_) {
    rollback();
  }
  stream_ids_ = std::move(other.stream_ids_);
  on_exit_ = std::move(other.on_exit_);
  initial_uncaught_exceptions_ = other.initial_uncaught_exceptions_;
  active_ = other.active_;
  other.active_ = false;
  other.on_exit_ = nullptr;
  return *this;
}

void MultiStreamIdGeneratorGuard::finish(bool succeeded) {
  if (!active_) {
    return;
  }
  active_ = false;
  auto cb = std::move(on_exit_);
  if (cb) {
    cb(succeeded);
  }
}

void MultiStreamIdGeneratorGuard::rollback() noexcept {
  if (!active_) {
    return;
  }
  active_ = false;
  auto cb = std::move(on_exit_);
  if (cb) {
    try {
      cb(false);
    } catch (...) {
    }
  }
}

// ============================================================================
// IdGenerator
// ============================================================================

IdGenerator::IdGenerator(Connection& db_conn,
                         std::string_view table,
                         std::string_view column)
    : next_id_(load_current_id(db_conn, table, column, 1)) {}

IdGenerator::IdGenerator(int64_t initial_id) noexcept : next_id_(initial_id) {}

int64_t IdGenerator::get_next() {
  std::lock_guard<std::mutex> guard(lock_);
  ++next_id_;
  return next_id_;
}

int64_t IdGenerator::current_id() const {
  std::lock_guard<std::mutex> guard(lock_);
  return next_id_;
}

// ============================================================================
// StreamIdGenerator
// ============================================================================

int64_t StreamIdGenerator::load_initial_id(
    Connection& db_conn,
    std::string_view table,
    std::string_view column,
    const std::vector<std::pair<std::string, std::string>>& extra_tables,
    int64_t step) {
  if (step == 0) {
    throw std::invalid_argument("StreamIdGenerator step cannot be zero");
  }
  int64_t best = load_current_id(db_conn, table, column, step);
  for (const auto& [extra_table, extra_col] : extra_tables) {
    const int64_t extra_id =
        load_current_id(db_conn, extra_table, extra_col, step);
    best = (step > 0) ? std::max(best, extra_id) : std::min(best, extra_id);
  }
  return best;
}

StreamIdGenerator::StreamIdGenerator(
    Connection& db_conn,
    std::string_view table,
    std::string_view column,
    std::vector<std::pair<std::string, std::string>> extra_tables,
    int64_t step,
    std::string instance_name,
    NotifyReplicationCallback notify_replication)
    : StreamIdGenerator(
          load_initial_id(db_conn, table, column, extra_tables, step),
          step,
          std::move(instance_name),
          std::move(notify_replication)) {}

StreamIdGenerator::StreamIdGenerator(
    int64_t initial_id,
    int64_t step,
    std::string instance_name,
    NotifyReplicationCallback notify_replication)
    : step_(step),
      current_max_(initial_id),
      next_id_(initial_id),
      instance_name_(std::move(instance_name)),
      notify_replication_(std::move(notify_replication)) {
  if (step_ == 0) {
    throw std::invalid_argument("StreamIdGenerator step cannot be zero");
  }
}

void StreamIdGenerator::advance(std::string_view /*instance_name*/,
                                int64_t new_id) {
  std::lock_guard<std::mutex> guard(lock_);
  if (step_ > 0) {
    if (new_id > next_id_) {
      next_id_ = new_id;
    }
    if (unfinished_ids_.empty() && new_id > current_max_) {
      current_max_ = new_id;
    }
  } else {
    if (new_id < next_id_) {
      next_id_ = new_id;
    }
    if (unfinished_ids_.empty() && new_id < current_max_) {
      current_max_ = new_id;
    }
  }
}

int64_t StreamIdGenerator::get_current_token() const {
  std::lock_guard<std::mutex> guard(lock_);
  return current_max_;
}

int64_t StreamIdGenerator::get_current_token_for_writer(
    std::string_view /*instance_name*/) const {
  return get_current_token();
}

int64_t StreamIdGenerator::get_minimal_local_current_token() const {
  return get_current_token();
}

std::map<std::string, int64_t> StreamIdGenerator::get_positions() const {
  std::lock_guard<std::mutex> guard(lock_);
  return {{instance_name_, current_max_}};
}

std::size_t StreamIdGenerator::unfinished_count() const {
  std::lock_guard<std::mutex> guard(lock_);
  return unfinished_ids_.size();
}

void StreamIdGenerator::mark_id_finished(int64_t id) {
  std::lock_guard<std::mutex> guard(lock_);
  for (auto& entry : unfinished_ids_) {
    if (entry.id == id) {
      entry.finished = true;
      break;
    }
  }

  // Продвигаем current_max_ только по непрерывному префиксу завершённых ID,
  // чтобы /sync не пропустил ещё выполняющиеся более ранние транзакции.
  while (!unfinished_ids_.empty() && unfinished_ids_.front().finished) {
    current_max_ = unfinished_ids_.front().id;
    unfinished_ids_.pop_front();
  }
}

void StreamIdGenerator::mark_ids_finished(const std::vector<int64_t>& ids) {
  if (ids.empty()) {
    return;
  }
  std::lock_guard<std::mutex> guard(lock_);
  std::unordered_set<int64_t> target(ids.begin(), ids.end());
  for (auto& entry : unfinished_ids_) {
    if (target.contains(entry.id)) {
      entry.finished = true;
    }
  }
  while (!unfinished_ids_.empty() && unfinished_ids_.front().finished) {
    current_max_ = unfinished_ids_.front().id;
    unfinished_ids_.pop_front();
  }
}

void StreamIdGenerator::notify_replication() const {
  if (notify_replication_) {
    notify_replication_();
  }
}

StreamIdGeneratorGuard StreamIdGenerator::get_next() {
  int64_t allocated = 0;
  {
    std::lock_guard<std::mutex> guard(lock_);
    next_id_ += step_;
    allocated = next_id_;
    unfinished_ids_.push_back(InFlightEntry{allocated, false});
  }

  return StreamIdGeneratorGuard(allocated, [this, allocated](bool /*succeeded*/) {
    this->mark_id_finished(allocated);
    this->notify_replication();
  });
}

MultiStreamIdGeneratorGuard StreamIdGenerator::get_next_mult(std::size_t n) {
  if (n == 0) {
    return MultiStreamIdGeneratorGuard({}, [](bool) {});
  }

  std::vector<int64_t> allocated;
  allocated.reserve(n);
  {
    std::lock_guard<std::mutex> guard(lock_);
    for (std::size_t i = 0; i < n; ++i) {
      next_id_ += step_;
      allocated.push_back(next_id_);
      unfinished_ids_.push_back(InFlightEntry{next_id_, false});
    }
  }

  return MultiStreamIdGeneratorGuard(
      allocated, [this, allocated](bool /*succeeded*/) {
        this->mark_ids_finished(allocated);
        this->notify_replication();
      });
}

int64_t StreamIdGenerator::get_next_txn(TransactionHooks& txn) {
  int64_t allocated = 0;
  {
    std::lock_guard<std::mutex> guard(lock_);
    next_id_ += step_;
    allocated = next_id_;
    unfinished_ids_.push_back(InFlightEntry{allocated, false});
  }

  txn.call_after([this, allocated]() {
    this->mark_id_finished(allocated);
    this->notify_replication();
  });
  txn.call_on_exception([this, allocated]() {
    this->mark_id_finished(allocated);
  });

  return allocated;
}

std::vector<int64_t> StreamIdGenerator::get_next_mult_txn(TransactionHooks& txn,
                                                          std::size_t n) {
  std::vector<int64_t> allocated;
  if (n == 0) {
    return allocated;
  }

  allocated.reserve(n);
  {
    std::lock_guard<std::mutex> guard(lock_);
    for (std::size_t i = 0; i < n; ++i) {
      next_id_ += step_;
      allocated.push_back(next_id_);
      unfinished_ids_.push_back(InFlightEntry{next_id_, false});
    }
  }

  txn.call_after([this, allocated]() {
    this->mark_ids_finished(allocated);
    this->notify_replication();
  });
  txn.call_on_exception([this, allocated]() {
    this->mark_ids_finished(allocated);
  });

  return allocated;
}

// ============================================================================
// ChainedIdGenerator
// ============================================================================

ChainedIdGenerator::ChainedIdGenerator(
    AbstractStreamIdGenerator& chained_generator,
    Connection& db_conn,
    std::string_view table,
    std::string_view column,
    std::vector<std::pair<std::string, std::string>> extra_tables,
    int64_t step,
    std::string instance_name,
    NotifyReplicationCallback notify_replication)
    : StreamIdGenerator(db_conn,
                        table,
                        column,
                        std::move(extra_tables),
                        step,
                        std::move(instance_name),
                        std::move(notify_replication)),
      chained_generator_(&chained_generator),
      current_chained_max_(chained_generator.get_current_token()) {}

ChainedIdGenerator::ChainedIdGenerator(
    AbstractStreamIdGenerator& chained_generator,
    int64_t initial_id,
    int64_t step,
    std::string instance_name,
    NotifyReplicationCallback notify_replication)
    : StreamIdGenerator(initial_id,
                        step,
                        std::move(instance_name),
                        std::move(notify_replication)),
      chained_generator_(&chained_generator),
      current_chained_max_(chained_generator.get_current_token()) {}

void ChainedIdGenerator::advance(std::string_view instance_name,
                                 int64_t new_id) {
  const int64_t chained_pos =
      chained_generator_ ? chained_generator_->get_current_token() : 0;
  advance_pair(instance_name, new_id, chained_pos);
}

void ChainedIdGenerator::advance_pair(std::string_view /*instance_name*/,
                                      int64_t new_id,
                                      int64_t new_chained_id) {
  std::lock_guard<std::mutex> guard(lock_);
  if (step_ > 0) {
    if (new_id > next_id_) {
      next_id_ = new_id;
    }
    if (unfinished_ids_.empty() && new_id > current_max_) {
      current_max_ = new_id;
    }
  } else {
    if (new_id < next_id_) {
      next_id_ = new_id;
    }
    if (unfinished_ids_.empty() && new_id < current_max_) {
      current_max_ = new_id;
    }
  }
  if (unfinished_chained_.empty() && new_chained_id > current_chained_max_) {
    current_chained_max_ = new_chained_id;
  }
}

std::pair<int64_t, int64_t> ChainedIdGenerator::get_current_token_pair() const {
  std::lock_guard<std::mutex> guard(lock_);
  if (unfinished_chained_.empty() && chained_generator_ != nullptr) {
    return {current_max_,
            std::max(current_chained_max_,
                     chained_generator_->get_current_token())};
  }
  return {current_max_, current_chained_max_};
}

int64_t ChainedIdGenerator::get_current_chained_token() const {
  return get_current_token_pair().second;
}

void ChainedIdGenerator::mark_chained_ids_finished(
    const std::vector<int64_t>& ids) {
  if (ids.empty()) {
    return;
  }
  std::lock_guard<std::mutex> guard(lock_);
  std::unordered_set<int64_t> target(ids.begin(), ids.end());
  for (auto& entry : unfinished_ids_) {
    if (target.contains(entry.id)) {
      entry.finished = true;
    }
  }
  while (!unfinished_ids_.empty() && unfinished_ids_.front().finished) {
    current_max_ = unfinished_ids_.front().id;
    unfinished_ids_.pop_front();
  }

  for (auto& entry : unfinished_chained_) {
    if (target.contains(entry.own_id)) {
      entry.finished = true;
    }
  }
  while (!unfinished_chained_.empty() && unfinished_chained_.front().finished) {
    current_chained_max_ =
        std::max(current_chained_max_, unfinished_chained_.front().chained_id);
    unfinished_chained_.pop_front();
  }
}

StreamIdGeneratorGuard ChainedIdGenerator::get_next() {
  const int64_t chained_pos =
      chained_generator_ ? chained_generator_->get_current_token() : 0;
  int64_t allocated = 0;
  {
    std::lock_guard<std::mutex> guard(lock_);
    next_id_ += step_;
    allocated = next_id_;
    unfinished_ids_.push_back(InFlightEntry{allocated, false});
    unfinished_chained_.push_back(
        ChainedInFlightEntry{allocated, chained_pos, false});
  }

  return StreamIdGeneratorGuard(allocated, [this, allocated](bool /*succeeded*/) {
    this->mark_chained_ids_finished({allocated});
    this->notify_replication();
  });
}

MultiStreamIdGeneratorGuard ChainedIdGenerator::get_next_mult(std::size_t n) {
  if (n == 0) {
    return MultiStreamIdGeneratorGuard({}, [](bool) {});
  }

  const int64_t chained_pos =
      chained_generator_ ? chained_generator_->get_current_token() : 0;
  std::vector<int64_t> allocated;
  allocated.reserve(n);
  {
    std::lock_guard<std::mutex> guard(lock_);
    for (std::size_t i = 0; i < n; ++i) {
      next_id_ += step_;
      allocated.push_back(next_id_);
      unfinished_ids_.push_back(InFlightEntry{next_id_, false});
      unfinished_chained_.push_back(
          ChainedInFlightEntry{next_id_, chained_pos, false});
    }
  }

  return MultiStreamIdGeneratorGuard(
      allocated, [this, allocated](bool /*succeeded*/) {
        this->mark_chained_ids_finished(allocated);
        this->notify_replication();
      });
}

int64_t ChainedIdGenerator::get_next_txn(TransactionHooks& txn) {
  const int64_t chained_pos =
      chained_generator_ ? chained_generator_->get_current_token() : 0;
  int64_t allocated = 0;
  {
    std::lock_guard<std::mutex> guard(lock_);
    next_id_ += step_;
    allocated = next_id_;
    unfinished_ids_.push_back(InFlightEntry{allocated, false});
    unfinished_chained_.push_back(
        ChainedInFlightEntry{allocated, chained_pos, false});
  }

  txn.call_after([this, allocated]() {
    this->mark_chained_ids_finished({allocated});
    this->notify_replication();
  });
  txn.call_on_exception([this, allocated]() {
    this->mark_chained_ids_finished({allocated});
  });
  return allocated;
}

std::vector<int64_t> ChainedIdGenerator::get_next_mult_txn(
    TransactionHooks& txn, std::size_t n) {
  std::vector<int64_t> allocated;
  if (n == 0) {
    return allocated;
  }

  const int64_t chained_pos =
      chained_generator_ ? chained_generator_->get_current_token() : 0;
  allocated.reserve(n);
  {
    std::lock_guard<std::mutex> guard(lock_);
    for (std::size_t i = 0; i < n; ++i) {
      next_id_ += step_;
      allocated.push_back(next_id_);
      unfinished_ids_.push_back(InFlightEntry{next_id_, false});
      unfinished_chained_.push_back(
          ChainedInFlightEntry{next_id_, chained_pos, false});
    }
  }

  txn.call_after([this, allocated]() {
    this->mark_chained_ids_finished(allocated);
    this->notify_replication();
  });
  txn.call_on_exception([this, allocated]() {
    this->mark_chained_ids_finished(allocated);
  });
  return allocated;
}

// ============================================================================
// MultiWriterIdGenerator
// ============================================================================

MultiWriterIdGenerator::MultiWriterIdGenerator(
    Connection& db_conn,
    DbExecutor db,
    MultiWriterIdGeneratorOptions options)
    : db_(std::move(db)),
      notifier_(std::move(options.notify_replication)),
      stream_name_(std::move(options.stream_name)),
      server_name_(std::move(options.server_name)),
      instance_name_(std::move(options.instance_name)),
      positive_(options.positive),
      writers_(std::move(options.writers)),
      writers_set_(writers_.begin(), writers_.end()),
      return_factor_(options.positive ? 1 : -1),
      current_position_gauge_(
          &stream_current_position_gauge().labels(pcp::metrics::LabelValues{stream_name_, server_name_})) {
  if (db_.engine == nullptr) {
    throw std::invalid_argument(
        "MultiWriterIdGenerator requires a non-null DatabaseEngine in DbExecutor");
  }
  if (!db_.run_interaction) {
    throw std::invalid_argument(
        "MultiWriterIdGenerator requires a DbExecutor with run_interaction");
  }

  // Начинаем с 1: первый выданный потоковый ID равен 2 (в точности как в Synapse).
  persisted_upto_position_ = 1;
  max_seen_allocated_stream_id_ = 1;
  max_position_of_local_instance_ = 1;

  sequence_gen_ = build_sequence_generator(
      db_conn,
      *db_.engine,
      [this](Cursor&) -> int64_t { return this->persisted_upto_position_; },
      options.sequence_name,
      /*table=*/std::nullopt,
      /*id_column=*/std::nullopt,
      /*stream_name=*/std::nullopt,
      positive_);

  // Проверяем согласованность последовательности и всех таблиц потока.
  for (const auto& spec : options.tables) {
    sequence_gen_->check_consistency(
        db_conn, spec.table, spec.id_column, stream_name_, positive_);
  }

  // Загружаем текущие позиции писателей и уже записанные ID из БД.
  load_current_ids(db_conn, options.tables, options.sequence_name);

  int64_t max_pos = 1;
  for (const auto& [inst, pos] : current_positions_) {
    (void)inst;
    max_pos = std::max(max_pos, pos);
  }
  max_seen_allocated_stream_id_ = std::max(max_pos, persisted_upto_position_);
  max_position_of_local_instance_ = max_seen_allocated_stream_id_;

  if (writers_.empty()) {
    // Если явный список писателей не задан, записывать может любой инстанс —
    // инициализируем собственную позицию текущим минимумом.
    current_positions_[instance_name_] = persisted_upto_position_;
  }

  {
    std::lock_guard<std::mutex> guard(lock_);
    report_current_position_locked();
  }

  id_gen_logger()->debugf(
      "Initialised multi-writer stream generator for %s: "
      "persisted_upto_position=%lld, current_positions=%s, writers=%s, positive=%s",
      stream_name_.c_str(),
      static_cast<long long>(persisted_upto_position_),
      format_positions_map(current_positions_).c_str(),
      format_str_vec(writers_).c_str(),
      positive_ ? "true" : "false");
}

MultiWriterIdGenerator::MultiWriterIdGenerator(
    Connection& db_conn,
    const DatabaseEngine& engine,
    MultiWriterIdGeneratorOptions options)
    : MultiWriterIdGenerator(
          db_conn,
          make_connection_executor(db_conn, engine),
          std::move(options)) {}

void MultiWriterIdGenerator::ensure_is_writer() const {
  if (!writers_.empty() && !writers_set_.contains(instance_name_)) {
    throw std::runtime_error("Tried to allocate stream ID on non-writer");
  }
}

void MultiWriterIdGenerator::report_current_position_locked() {
  // Метрика всегда публикуется как положительное число (без return_factor_).
  if (current_position_gauge_ != nullptr) {
    current_position_gauge_->set(static_cast<double>(persisted_upto_position_));
  }
}

void MultiWriterIdGenerator::load_current_ids(
    Connection& db_conn,
    const std::vector<StreamTableSpec>& tables,
    std::string_view sequence_name) {
  auto cur = db_conn.cursor();

  // 1. Загружаем текущие позиции известных писателей из stream_positions.
  if (!writers_.empty()) {
    // Удаляем устаревшие записи для воркеров, больше не являющихся писателями.
    auto [clause, in_args] = build_in_list_sql_clause(
        db_.engine, "instance_name", writers_, /*negative=*/true);

    const std::string delete_sql =
        "DELETE FROM stream_positions WHERE stream_name = ? AND " + clause;
    SqlParams delete_params;
    delete_params.reserve(1 + in_args.size());
    delete_params.emplace_back(stream_name_);
    for (auto& a : in_args) {
      delete_params.push_back(std::move(a));
    }
    cur->execute(delete_sql, delete_params);

    cur->execute(
        "SELECT instance_name, stream_id FROM stream_positions WHERE stream_name = ?",
        {SqlValue(stream_name_)});

    current_positions_.clear();
    for (const auto& row : cur->fetchall()) {
      if (row.size() < 2) {
        continue;
      }
      const std::string instance = sql_as_str(row[0]);
      if (writers_set_.contains(instance)) {
        const int64_t stream_id = sql_as_int(row[1]);
        current_positions_[instance] = stream_id * return_factor_;
      }
    }
  }

  // 2. Если мы являемся писателем на PostgreSQL, берём актуальный last_value
  // последовательности как нашу позицию (на случай отставания stream_positions).
  if (writers_set_.contains(instance_name_) && db_.engine->is_postgres()) {
    validate_sql_identifier(
        sequence_name, "sequence name", /*allow_qualified=*/true);
    cur->execute("SELECT last_value FROM " + std::string(sequence_name));
    const auto row = cur->fetchone();
    if (!row.has_value() || row->empty()) {
      cur->close();
      throw InternalError("Failed to fetch last_value from sequence '" +
                          std::string(sequence_name) + "'");
    }
    current_positions_[instance_name_] = sql_as_int((*row)[0]);
  }

  // 3. Вычисляем persisted_upto_position_ как минимум текущих позиций писателей
  // либо максимум ID в таблицах, если позиций ещё нет.
  std::optional<int64_t> min_stream_id;
  for (const auto& [inst, pos] : current_positions_) {
    (void)inst;
    if (!min_stream_id.has_value() || pos < *min_stream_id) {
      min_stream_id = pos;
    }
  }

  if (!min_stream_id.has_value()) {
    const std::string_view greatest_func =
        db_.engine->is_postgres() ? "GREATEST" : "MAX";
    const std::string_view agg = positive_ ? "MAX" : "-MIN";

    int64_t max_stream_id = 1;
    for (const auto& spec : tables) {
      validate_sql_identifier(spec.table, "table name", /*allow_qualified=*/true);
      validate_sql_identifier(
          spec.id_column, "id column", /*allow_qualified=*/false);

      const std::string sql =
          "SELECT " + std::string(greatest_func) + "(COALESCE(" +
          std::string(agg) + "(" + spec.id_column + "), 1), 1) FROM " +
          spec.table;
      cur->execute(sql);
      const auto result = cur->fetchone();
      if (!result.has_value() || result->empty()) {
        cur->close();
        throw InternalError("Failed to query initial stream position from " +
                            spec.table);
      }
      max_stream_id = std::max(max_stream_id, sql_as_int((*result)[0], 1));
    }
    persisted_upto_position_ = max_stream_id;
  } else {
    persisted_upto_position_ = *min_stream_id;

    std::vector<std::pair<std::string, int64_t>> rows;
    const std::string_view cmp = positive_ ? "<=" : ">=";
    for (const auto& spec : tables) {
      validate_sql_identifier(spec.table, "table name", /*allow_qualified=*/true);
      validate_sql_identifier(
          spec.instance_column, "instance column", /*allow_qualified=*/false);
      validate_sql_identifier(
          spec.id_column, "id column", /*allow_qualified=*/false);

      const std::string sql = "SELECT " + spec.instance_column + ", " +
                              spec.id_column + " FROM " + spec.table +
                              " WHERE ? " + std::string(cmp) + " " +
                              spec.id_column;
      cur->execute(sql, {SqlValue((*min_stream_id) * return_factor_)});

      for (const auto& row : cur->fetchall()) {
        if (row.size() < 2 || sql_is_null(row[1])) {
          continue;
        }
        rows.emplace_back(sql_as_str(row[0]), sql_as_int(row[1]));
      }
    }

    // Сортируем по нормализованному (положительному) stream_id по возрастанию,
    // чтобы не перезаписать позицию инстанса более старым значением.
    std::sort(rows.begin(),
              rows.end(),
              [factor = return_factor_](const auto& a, const auto& b) {
                return (a.second * factor) < (b.second * factor);
              });

    {
      std::lock_guard<std::mutex> guard(lock_);
      for (const auto& [instance, raw_stream_id] : rows) {
        const int64_t abs_stream_id = return_factor_ * raw_stream_id;
        add_persisted_position_locked(abs_stream_id);
        if (instance == instance_name_) {
          const auto it = current_positions_.find(instance);
          if (it == current_positions_.end() || abs_stream_id > it->second) {
            current_positions_[instance] = abs_stream_id;
          }
        }
      }
    }
  }

  // 4. Гарантируем, что у каждого настроенного писателя есть запись в карте позиций.
  if (!writers_.empty()) {
    for (const auto& writer : writers_) {
      current_positions_.try_emplace(writer, persisted_upto_position_);
    }
  }

  cur->close();
}

int64_t MultiWriterIdGenerator::load_next_id_txn(Cursor& txn) {
  const auto ids = load_next_mult_id_txn(txn, 1);
  if (ids.empty()) {
    throw InternalError("SequenceGenerator returned empty result for n=1");
  }
  return ids[0];
}

std::vector<int64_t> MultiWriterIdGenerator::load_next_mult_id_txn(
    Cursor& txn, std::size_t n) {
  if (n == 0) {
    return {};
  }

  // Регистрируем текущий максимум в in_flight_fetches_, чтобы исключить гонку,
  // при которой позиция продвигается мимо только что выделенных, но ещё не
  // добавленных в unfinished_ids_ идентификаторов.
  int64_t current_max = 0;
  {
    std::lock_guard<std::mutex> guard(lock_);
    current_max = max_seen_allocated_stream_id_;
    in_flight_fetches_.insert(current_max);
  }

  struct InFlightFetchCleanup {
    MultiWriterIdGenerator* self;
    int64_t val;
    ~InFlightFetchCleanup() noexcept {
      std::lock_guard<std::mutex> guard(self->lock_);
      const auto it = self->in_flight_fetches_.find(val);
      if (it != self->in_flight_fetches_.end()) {
        self->in_flight_fetches_.erase(it);
      }
    }
  } cleanup{this, current_max};

  std::vector<int64_t> stream_ids = sequence_gen_->get_next_mult_txn(txn, n);

  {
    std::lock_guard<std::mutex> guard(lock_);
    for (const int64_t id : stream_ids) {
      unfinished_ids_.insert(id);
    }
    if (!unfinished_ids_.empty()) {
      max_seen_allocated_stream_id_ =
          std::max(max_seen_allocated_stream_id_, *unfinished_ids_.rbegin());
    }
  }

  return stream_ids;
}

StreamIdGeneratorGuard MultiWriterIdGenerator::get_next() {
  ensure_is_writer();

  std::vector<int64_t> raw_ids;
  try {
    db_.run_interaction(
        "_load_next_mult_id",
        [this, &raw_ids](Cursor& txn) {
          raw_ids = this->load_next_mult_id_txn(txn, 1);
        },
        /*db_autocommit=*/true);
  } catch (...) {
    // Если исключение/отмена произошли после выделения ID из последовательности,
    // немедленно освобождаем их из unfinished_ids_, чтобы не заблокировать поток.
    if (!raw_ids.empty()) {
      mark_ids_as_finished(raw_ids);
      notify_replication();
    }
    throw;
  }

  if (raw_ids.empty()) {
    throw InternalError("Failed to allocate stream ID");
  }

  const int64_t public_id = raw_ids[0] * return_factor_;
  return StreamIdGeneratorGuard(
      public_id, [this, raw_ids = std::move(raw_ids)](bool succeeded) {
        this->mark_ids_as_finished(raw_ids);
        this->notify_replication();

        if (!succeeded) {
          return;
        }

        // Обновляем stream_positions только на успешном пути и в режиме autocommit,
        // чтобы снизить блокировки и избежать ошибок сериализации REPEATABLE READ.
        if (!this->writers_.empty()) {
          this->db_.run_interaction(
              "MultiWriterIdGenerator._update_table",
              [this](Cursor& txn) {
                this->update_stream_positions_table_txn(txn);
              },
              /*db_autocommit=*/true);
        }
      });
}

MultiStreamIdGeneratorGuard MultiWriterIdGenerator::get_next_mult(
    std::size_t n) {
  ensure_is_writer();
  if (n == 0) {
    return MultiStreamIdGeneratorGuard({}, [](bool) {});
  }

  std::vector<int64_t> raw_ids;
  try {
    db_.run_interaction(
        "_load_next_mult_id",
        [this, n, &raw_ids](Cursor& txn) {
          raw_ids = this->load_next_mult_id_txn(txn, n);
        },
        /*db_autocommit=*/true);
  } catch (...) {
    if (!raw_ids.empty()) {
      mark_ids_as_finished(raw_ids);
      notify_replication();
    }
    throw;
  }

  std::vector<int64_t> public_ids;
  public_ids.reserve(raw_ids.size());
  for (const int64_t raw : raw_ids) {
    public_ids.push_back(raw * return_factor_);
  }

  return MultiStreamIdGeneratorGuard(
      std::move(public_ids),
      [this, raw_ids = std::move(raw_ids)](bool succeeded) {
        this->mark_ids_as_finished(raw_ids);
        this->notify_replication();

        if (!succeeded) {
          return;
        }

        if (!this->writers_.empty()) {
          this->db_.run_interaction(
              "MultiWriterIdGenerator._update_table",
              [this](Cursor& txn) {
                this->update_stream_positions_table_txn(txn);
              },
              /*db_autocommit=*/true);
        }
      });
}

int64_t MultiWriterIdGenerator::get_next_txn(TransactionHooks& txn) {
  ensure_is_writer();

  const int64_t next_id = load_next_id_txn(txn.cursor());
  const std::vector<int64_t> ids{next_id};

  txn.call_after([this, ids]() { this->mark_ids_as_finished(ids); });
  txn.call_on_exception([this, ids]() { this->mark_ids_as_finished(ids); });
  txn.call_after([this]() { this->notify_replication(); });

  if (!writers_.empty()) {
    txn.call_after([this]() {
      pcp::metrics::run_as_background_process(
          "MultiWriterIdGenerator._update_table",
          this->server_name_,
          [this]() {
            this->db_.run_interaction(
                "MultiWriterIdGenerator._update_table",
                [this](Cursor& c) {
                  this->update_stream_positions_table_txn(c);
                },
                /*db_autocommit=*/false);
          });
    });
  }

  return return_factor_ * next_id;
}

std::vector<int64_t> MultiWriterIdGenerator::get_next_mult_txn(
    TransactionHooks& txn, std::size_t n) {
  ensure_is_writer();
  if (n == 0) {
    return {};
  }

  const std::vector<int64_t> next_ids =
      load_next_mult_id_txn(txn.cursor(), n);

  txn.call_after([this, next_ids]() { this->mark_ids_as_finished(next_ids); });
  txn.call_on_exception(
      [this, next_ids]() { this->mark_ids_as_finished(next_ids); });
  txn.call_after([this]() { this->notify_replication(); });

  if (!writers_.empty()) {
    txn.call_after([this]() {
      pcp::metrics::run_as_background_process(
          "MultiWriterIdGenerator._update_table",
          this->server_name_,
          [this]() {
            this->db_.run_interaction(
                "MultiWriterIdGenerator._update_table",
                [this](Cursor& c) {
                  this->update_stream_positions_table_txn(c);
                },
                /*db_autocommit=*/false);
          });
    });
  }

  std::vector<int64_t> public_ids;
  public_ids.reserve(next_ids.size());
  for (const int64_t id : next_ids) {
    public_ids.push_back(return_factor_ * id);
  }
  return public_ids;
}

void MultiWriterIdGenerator::mark_ids_as_finished(
    const std::vector<int64_t>& next_ids) {
  if (next_ids.empty()) {
    return;
  }

  std::lock_guard<std::mutex> guard(lock_);

  for (const int64_t id : next_ids) {
    unfinished_ids_.erase(id);
    finished_ids_.insert(id);
  }

  std::optional<int64_t> new_cur;

  if (!unfinished_ids_.empty() || !in_flight_fetches_.empty()) {
    // Новая позиция — наибольший завершённый ID строго меньше минимального
    // незавершённого ID (с учётом как unfinished_ids_, так и in_flight_fetches_).
    int64_t min_unfinished = 0;
    if (!unfinished_ids_.empty() && !in_flight_fetches_.empty()) {
      min_unfinished = std::min(*unfinished_ids_.begin(),
                                *in_flight_fetches_.begin() + 1);
    } else if (!in_flight_fetches_.empty()) {
      min_unfinished = *in_flight_fetches_.begin() + 1;
    } else {
      min_unfinished = *unfinished_ids_.begin();
    }

    std::unordered_set<int64_t> remaining_finished;
    for (const int64_t s : finished_ids_) {
      if (s < min_unfinished) {
        if (!new_cur.has_value() || *new_cur < s) {
          new_cur = s;
        }
      } else {
        remaining_finished.insert(s);
      }
    }
    finished_ids_ = std::move(remaining_finished);
  } else {
    // Незавершённых ID нет: берём наибольший из завершённых и очищаем набор.
    if (!finished_ids_.empty()) {
      new_cur = *std::max_element(finished_ids_.begin(), finished_ids_.end());
    }
    finished_ids_.clear();
  }

  if (new_cur.has_value() && *new_cur != 0) {
    const auto it = current_positions_.find(instance_name_);
    const int64_t curr = (it != current_positions_.end()) ? it->second : 0;
    current_positions_[instance_name_] = std::max(curr, *new_cur);
    max_position_of_local_instance_ =
        std::max({curr, *new_cur, max_position_of_local_instance_});
  }

  for (const int64_t next_id : next_ids) {
    add_persisted_position_locked(next_id);
  }
}

int64_t MultiWriterIdGenerator::get_current_token() const {
  return get_persisted_upto_position();
}

int64_t MultiWriterIdGenerator::get_current_token_for_writer(
    std::string_view instance_name) const {
  std::lock_guard<std::mutex> guard(lock_);
  if (instance_name_ == instance_name) {
    return return_factor_ * max_position_of_local_instance_;
  }

  const auto it = current_positions_.find(std::string(instance_name));
  int64_t pos =
      (it != current_positions_.end()) ? it->second : persisted_upto_position_;

  // Возвращаем максимум между позицией писателя и persisted_upto_position_,
  // чтобы потоки продвигались максимально быстро.
  pos = std::max(pos, persisted_upto_position_);
  return return_factor_ * pos;
}

int64_t MultiWriterIdGenerator::get_minimal_local_current_token() const {
  std::lock_guard<std::mutex> guard(lock_);
  const auto it = current_positions_.find(instance_name_);
  const int64_t pos =
      (it != current_positions_.end()) ? it->second : persisted_upto_position_;
  return return_factor_ * pos;
}

std::map<std::string, int64_t> MultiWriterIdGenerator::get_positions() const {
  std::lock_guard<std::mutex> guard(lock_);
  std::map<std::string, int64_t> out;
  for (const auto& [name, pos] : current_positions_) {
    out.emplace(name, return_factor_ * pos);
  }
  return out;
}

void MultiWriterIdGenerator::advance(std::string_view instance_name,
                                     int64_t new_id) {
  const int64_t abs_id = new_id * return_factor_;

  std::lock_guard<std::mutex> guard(lock_);
  const std::string key(instance_name);
  const auto it = current_positions_.find(key);
  const int64_t prev = (it != current_positions_.end()) ? it->second : 0;
  current_positions_[key] = std::max(abs_id, prev);

  max_seen_allocated_stream_id_ =
      std::max(max_seen_allocated_stream_id_, abs_id);

  add_persisted_position_locked(abs_id);
}

int64_t MultiWriterIdGenerator::get_persisted_upto_position() const {
  std::lock_guard<std::mutex> guard(lock_);
  return return_factor_ * persisted_upto_position_;
}

void MultiWriterIdGenerator::add_persisted_position_locked(int64_t new_id) {
  known_persisted_positions_.push(new_id);

  // Если у локального инстанса нет незавершённых записей, его собственная
  // позиция не ограничивает persisted_upto_position_ — берём минимум по всем
  // остальным писателям (иначе учитываем и нашу текущую позицию).
  const auto our_it = current_positions_.find(instance_name_);
  const int64_t our_current_position =
      (our_it != current_positions_.end()) ? our_it->second : 0;

  bool has_other_writer = false;
  int64_t min_curr = our_current_position;
  for (const auto& [name, token] : current_positions_) {
    if (name == instance_name_) {
      continue;
    }
    if (!has_other_writer || token < min_curr) {
      min_curr = token;
      has_other_writer = true;
    }
  }

  if (our_current_position != 0 &&
      (!unfinished_ids_.empty() || !in_flight_fetches_.empty())) {
    min_curr = std::min(min_curr, our_current_position);
  }

  persisted_upto_position_ = std::max(min_curr, persisted_upto_position_);

  max_position_of_local_instance_ =
      std::max(max_position_of_local_instance_, persisted_upto_position_);

  if (unfinished_ids_.empty() && in_flight_fetches_.empty()) {
    // Без активных локальных записей безопасно продвинуть локальную позицию
    // до максимального известного выделенного stream_id.
    max_position_of_local_instance_ = std::max(
        max_seen_allocated_stream_id_, max_position_of_local_instance_);
  }

  // Пропускаем вперёд непрерывные серии сохранённых позиций без пробелов
  // и очищаем кучу от устаревших элементов.
  while (!known_persisted_positions_.empty()) {
    const int64_t top = known_persisted_positions_.top();
    if (top <= persisted_upto_position_) {
      known_persisted_positions_.pop();
    } else if (top == persisted_upto_position_ + 1) {
      known_persisted_positions_.pop();
      ++persisted_upto_position_;
    } else {
      break;
    }
  }

  report_current_position_locked();

  // Диагностическое логирование issue #9533 / #19795 для потока to_device.
  auto trace_logger = pcp::logging::issue9533_logger();
  if (trace_logger->is_enabled_for(pcp::logging::LogLevel::DEBUG) &&
      our_current_position > 0 && stream_name_ == "to_device") {
    trace_logger->debugf(
        "stream_id=%lld now persisted for stream=%s; _current_positions=%s "
        "_unfinished_ids=%s, _persisted_upto_position=%lld min_curr=%lld",
        static_cast<long long>(new_id),
        stream_name_.c_str(),
        format_positions_map(current_positions_).c_str(),
        format_int_set(unfinished_ids_).c_str(),
        static_cast<long long>(persisted_upto_position_),
        static_cast<long long>(min_curr));
  }
}

void MultiWriterIdGenerator::update_stream_positions_table_txn(Cursor& txn) {
  if (writers_.empty()) {
    return;
  }

  const std::string_view cmp = positive_ ? "<" : ">";
  const std::string sql =
      "INSERT INTO stream_positions (stream_name, instance_name, stream_id) "
      "VALUES (?, ?, ?) "
      "ON CONFLICT (stream_name, instance_name) "
      "DO UPDATE SET "
      "stream_id = EXCLUDED.stream_id "
      "WHERE stream_positions.stream_id " +
      std::string(cmp) + " EXCLUDED.stream_id";

  const int64_t pos = get_current_token_for_writer(instance_name_);
  txn.execute(
      sql, {SqlValue(stream_name_), SqlValue(instance_name_), SqlValue(pos)});
}

int64_t MultiWriterIdGenerator::get_max_allocated_token() {
  int64_t max_val = 0;
  db_.run_interaction(
      "get_max_allocated_token",
      [this, &max_val](Cursor& txn) {
        max_val = this->sequence_gen_->get_max_allocated(txn);
      },
      /*db_autocommit=*/false);
  return max_val;
}

void MultiWriterIdGenerator::notify_replication() const {
  if (notifier_) {
    notifier_();
  }
}

// ============================================================================
// BackwardsMultiWriterIdGenerator
// ============================================================================

MultiWriterIdGeneratorOptions BackwardsMultiWriterIdGenerator::force_negative(
    MultiWriterIdGeneratorOptions options) noexcept {
  options.positive = false;
  return options;
}

BackwardsMultiWriterIdGenerator::BackwardsMultiWriterIdGenerator(
    Connection& db_conn,
    DbExecutor db,
    MultiWriterIdGeneratorOptions options)
    : MultiWriterIdGenerator(
          db_conn, std::move(db), force_negative(std::move(options))) {}

BackwardsMultiWriterIdGenerator::BackwardsMultiWriterIdGenerator(
    Connection& db_conn,
    const DatabaseEngine& engine,
    MultiWriterIdGeneratorOptions options)
    : MultiWriterIdGenerator(
          db_conn, engine, force_negative(std::move(options))) {}

// ============================================================================
// Хелперы SQL-границ и частичного чтения MultiWriterStreamToken
// ============================================================================

std::pair<std::string, SqlParams> make_multiwriter_sharded_token_bounds_sql(
    const DatabaseEngine& db_engine,
    std::string_view stream_id_column,
    std::string_view instance_name_column,
    const pcp::types::MultiWriterStreamToken& from_token_exclusive,
    const pcp::types::MultiWriterStreamToken& to_token_inclusive) {
  validate_sql_identifier(
      stream_id_column, "stream_id column", /*allow_qualified=*/true);
  validate_sql_identifier(
      instance_name_column, "instance_name column", /*allow_qualified=*/true);

  const auto bounds = pcp::types::make_multiwriter_sharded_token_bounds_sql(
      stream_id_column,
      instance_name_column,
      from_token_exclusive,
      to_token_inclusive,
      db_engine.is_sqlite());

  SqlParams params;
  params.reserve(bounds.args.size());
  for (const auto& arg : bounds.args) {
    std::visit(
        [&params](const auto& v) { params.emplace_back(v); },
        arg);
  }
  return {bounds.where_clause, std::move(params)};
}

pcp::types::MultiWriterStreamToken
advance_multiwriter_sharded_token_after_partial_read(
    const pcp::types::MultiWriterStreamToken& from_token_exclusive,
    const pcp::types::MultiWriterStreamToken& to_token_inclusive,
    int64_t last_read_stream_id) {
  return pcp::types::advance_multiwriter_sharded_token_after_partial_read(
      from_token_exclusive, to_token_inclusive, last_read_stream_id);
}

}  // namespace pcp::storage::util
