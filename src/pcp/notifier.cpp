// Реализация системы уведомлений Notifier, ReplicationNotifier,
// _NotificationListener, _NotifierUserStream и _NotifierAppServiceStream.
// Перевод synapse/notifier.py (1056 строк) Matrix Synapse v1.167.1 в C++23.

#include "pcp/notifier.hpp"

#include "pcp/api/presence.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/http/matrixfederationclient.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <exception>
#include <sstream>

namespace pcp {

namespace {

std::shared_ptr<pcp::logging::Logger> notifier_logger() {
  return pcp::logging::get_logger("synapse.notifier");
}

// Канонический список всех потоков StreamKeyType кроме TYPING для монотонного
// слияния StreamToken при конкурентных уведомлениях из нескольких потоков.
constexpr std::array<pcp::types::StreamKeyType, 12> kMonotonicStreamKeys = {
    pcp::types::StreamKeyType::ROOM,
    pcp::types::StreamKeyType::PRESENCE,
    pcp::types::StreamKeyType::RECEIPT,
    pcp::types::StreamKeyType::ACCOUNT_DATA,
    pcp::types::StreamKeyType::PUSH_RULES,
    pcp::types::StreamKeyType::TO_DEVICE,
    pcp::types::StreamKeyType::DEVICE_LIST,
    pcp::types::StreamKeyType::UN_PARTIAL_STATED_ROOMS,
    pcp::types::StreamKeyType::THREAD_SUBSCRIPTIONS,
    pcp::types::StreamKeyType::STICKY_EVENTS,
    pcp::types::StreamKeyType::QUARANTINED_MEDIA,
    pcp::types::StreamKeyType::PROFILE_UPDATES,
};

// Объединяет старый и новый StreamToken без регрессии монотонных потоков
// (typing_key всегда берётся из incoming, так как поток typing может сбрасываться).
pcp::types::StreamToken merge_stream_tokens_monotonically(
    const pcp::types::StreamToken& current,
    const pcp::types::StreamToken& incoming) {
  pcp::types::StreamToken merged = current;
  for (const auto key : kMonotonicStreamKeys) {
    merged = merged.copy_and_advance(key, incoming.get_field(key));
  }
  merged.typing_key = incoming.typing_key;
  return merged;
}

// Безопасно продвигает поле потока stream_key в current_token на основе значения
// new_token (включая случаи, когда для multi-writer потока вроде DEVICE_LIST
// передан int64_t, как в @overload Notifier.on_new_event из upstream Synapse).
pcp::types::StreamToken advance_token_with_event_field(
    pcp::types::StreamToken current_token,
    pcp::types::StreamKeyType stream_key,
    const pcp::types::StreamToken::FieldValue& new_token) {
  using pcp::types::MultiWriterStreamToken;
  using pcp::types::RoomStreamToken;
  using pcp::types::StreamKeyType;

  if (stream_key == StreamKeyType::TYPING) {
    if (const auto* typing_val = std::get_if<std::int64_t>(&new_token)) {
      if (*typing_val != 0 && current_token.typing_key == 0) {
        current_token.typing_key = *typing_val;
      }
    }
    return current_token;
  }

  if (stream_key == StreamKeyType::ROOM) {
    if (const auto* room_tok = std::get_if<RoomStreamToken>(&new_token)) {
      return current_token.copy_and_advance(StreamKeyType::ROOM, *room_tok);
    }
    if (const auto* int_val = std::get_if<std::int64_t>(&new_token)) {
      return current_token.copy_and_advance(StreamKeyType::ROOM,
                                            RoomStreamToken(*int_val));
    }
    return current_token;
  }

  if (stream_key == StreamKeyType::RECEIPT ||
      stream_key == StreamKeyType::DEVICE_LIST ||
      stream_key == StreamKeyType::STICKY_EVENTS ||
      stream_key == StreamKeyType::QUARANTINED_MEDIA) {
    if (const auto* mw_tok = std::get_if<MultiWriterStreamToken>(&new_token)) {
      return current_token.copy_and_advance(stream_key, *mw_tok);
    }
    if (const auto* int_val = std::get_if<std::int64_t>(&new_token)) {
      return current_token.copy_and_advance(stream_key,
                                            MultiWriterStreamToken(*int_val));
    }
    return current_token;
  }

  if (const auto* int_val = std::get_if<std::int64_t>(&new_token)) {
    return current_token.copy_and_advance(stream_key, *int_val);
  }
  return current_token;
}

std::string format_stream_field_for_log(
    const pcp::types::StreamToken::FieldValue& value) {
  return std::visit(
      [](const auto& v) -> std::string {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::int64_t>) {
          return std::to_string(v);
        } else {
          return v.debug_string();
        }
      },
      value);
}

std::vector<std::string> user_ids_to_strings(
    const std::vector<pcp::types::UserID>& users) {
  std::vector<std::string> out;
  out.reserve(users.size());
  for (const auto& uid : users) {
    out.push_back(uid.to_string());
  }
  return out;
}

std::string generate_default_instance_id() {
  static std::atomic<std::uint64_t> counter{1};
  return "notifier-" +
         std::to_string(counter.fetch_add(1, std::memory_order_relaxed));
}

// Адаптер DataStore + StorageControllers к интерфейсу pcp::VisibilityStorage
// для вызова filter_and_transform_events_for_client в Notifier::get_events_for.
class DataStoreVisibilityStorage final : public VisibilityStorage {
 public:
  DataStoreVisibilityStorage(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers,
      std::shared_ptr<pcp::util::Clock> clock)
      : store_(std::move(store)),
        controllers_(std::move(controllers)),
        clock_(std::move(clock)) {}

  [[nodiscard]] const pcp::util::Clock& clock() const override {
    return *clock_;
  }

  [[nodiscard]] bool msc4354_enabled() const noexcept override {
    return store_ ? store_->config().experimental.msc4354_enabled : false;
  }

  [[nodiscard]] AdminClientConfig get_admin_client_config_for_user(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      return store_->account_data->get_admin_client_config_for_user(
          std::string(user_id));
    }
    return AdminClientConfig{};
  }

  [[nodiscard]] bool is_server_admin(std::string_view user_id) const override {
    if (store_ && store_->registration) {
      return store_->registration->is_server_admin(std::string(user_id));
    }
    return false;
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_users(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      const auto ignored =
          store_->account_data->ignored_users(std::string(user_id));
      return std::unordered_set<std::string>(ignored.begin(), ignored.end());
    }
    return {};
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_by(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      const auto ignored =
          store_->account_data->ignored_by(std::string(user_id));
      return std::unordered_set<std::string>(ignored.begin(), ignored.end());
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids) const override {
    if (store_ && store_->user_erasure) {
      const auto erased = store_->user_erasure->are_users_erased(user_ids);
      return std::unordered_map<std::string, bool>(erased.begin(), erased.end());
    }
    return {};
  }

  [[nodiscard]] pcp::types::RetentionPolicy get_retention_policy_for_room(
      std::string_view room_id) const override {
    if (store_ && store_->room) {
      return store_->room->get_retention_policy_for_room(std::string(room_id));
    }
    return pcp::types::RetentionPolicy{};
  }

  [[nodiscard]] bool is_partial_state_room(
      std::string_view room_id) const override {
    if (store_ && store_->room) {
      return store_->room->is_partial_state_room(std::string(room_id));
    }
    return false;
  }

  [[nodiscard]] std::unordered_set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      std::string_view room_id) const override {
    if (controllers_ && controllers_->state) {
      const auto hosts =
          controllers_->state
              ->get_current_hosts_in_room_or_partial_state_approximation(
                  std::string(room_id));
      return std::unordered_set<std::string>(hosts.begin(), hosts.end());
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids,
      bool get_prev_content = false) const override {
    if (controllers_ && controllers_->main) {
      const auto raw = controllers_->main->get_events_ext(
          event_ids, /*allow_rejected=*/false, get_prev_content);
      std::unordered_map<std::string, pcp::events::EventPtr> out;
      out.reserve(raw.size());
      for (const auto& [eid, ev] : raw) {
        out.emplace(eid, ev);
      }
      return out;
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<
      std::string,
      pcp::types::StateMap<pcp::events::EventPtr>>
  get_state_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (controllers_ && controllers_->state) {
      return controllers_->state->get_state_for_events(event_ids, state_filter);
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string,
                                   pcp::types::StateMap<std::string>>
  get_state_ids_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (controllers_ && controllers_->state) {
      return controllers_->state->get_state_ids_for_events(event_ids,
                                                           state_filter);
    }
    return {};
  }

  [[nodiscard]] std::optional<ServerAclEvaluator> get_server_acl_for_room(
      std::string_view room_id) const override {
    if (controllers_ && controllers_->state) {
      const auto acl_event = controllers_->state->get_current_state_event(
          std::string(room_id), std::string(pcp::api::EventTypes::ServerACL),
          "");
      if (acl_event) {
        return server_acl_evaluator_from_event(*acl_event);
      }
    }
    return std::nullopt;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers_;
  std::shared_ptr<pcp::util::Clock> clock_;
};

}  // namespace

// ============================================================================
// Глобальные метрики Prometheus (синглтоны Мейерса без SIOF)
// ============================================================================

pcp::metrics::Counter& notified_events_counter() {
  static pcp::metrics::Counter counter(
      "synapse_notifier_notified_events", "",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& users_woken_by_stream_counter() {
  static pcp::metrics::Counter counter(
      "synapse_notifier_users_woken_by_stream", "",
      pcp::metrics::LabelNames{"stream",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& wait_for_stream_token_timeout_counter() {
  static pcp::metrics::Counter counter(
      "synapse_notifier_wait_for_stream_token_timeouts",
      "Number of times we gave up waiting to catch up to a stream token, "
      "counted once per lagging stream. `stream_key` is a `StreamToken` field "
      "name, which is not always the replication stream name",
      pcp::metrics::LabelNames{"stream_key",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::LaterGauge& notifier_listeners_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_notifier_listeners", "",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& notifier_rooms_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_notifier_rooms", "",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& notifier_users_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_notifier_users", "",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

// ============================================================================
// describe_lagging_streams (synapse/notifier.py:114-127)
// ============================================================================

std::string describe_lagging_streams(
    const pcp::types::StreamToken& target_token,
    const pcp::types::StreamToken& current_token,
    const std::vector<pcp::types::StreamKeyType>& lagging_stream_keys) {
  std::ostringstream oss;
  for (std::size_t i = 0; i < lagging_stream_keys.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    const auto key = lagging_stream_keys[i];
    oss << pcp::types::stream_key_type_to_string(key) << " (at "
        << format_stream_field_for_log(current_token.get_field(key))
        << ", waiting for "
        << format_stream_field_for_log(target_token.get_field(key)) << ')';
  }
  return oss.str();
}

// ============================================================================
// ReplicationNotifier (synapse/notifier.py:1036-1056)
// ============================================================================

void ReplicationNotifier::add_replication_callback(ReplicationCallback cb) {
  if (!cb) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  replication_callbacks_.push_back(std::move(cb));
}

void ReplicationNotifier::notify_replication() {
  std::vector<ReplicationCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    callbacks = replication_callbacks_;
  }
  for (const auto& cb : callbacks) {
    try {
      cb();
    } catch (const std::exception&) {
      notifier_logger()->exception("Error in replication callback");
    }
  }
}

std::size_t ReplicationNotifier::callback_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return replication_callbacks_.size();
}

// ============================================================================
// _NotificationListener
// ============================================================================

_NotificationListener::_NotificationListener(CancelCallback on_cancel)
    : on_cancel_(std::move(on_cancel)) {}

std::shared_ptr<_NotificationListener> _NotificationListener::resolved(
    pcp::types::StreamToken token) {
  auto listener = std::make_shared<_NotificationListener>();
  listener->state_ = State::Notified;
  listener->token_.emplace(std::move(token));
  return listener;
}

bool _NotificationListener::notify(const pcp::types::StreamToken& token) {
  std::vector<NotifyCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != State::Pending) {
      return false;
    }
    state_ = State::Notified;
    token_ = token;
    on_cancel_ = nullptr;
    callbacks.swap(notify_callbacks_);
  }
  cv_.notify_all();

  for (const auto& cb : callbacks) {
    if (cb) {
      try {
        cb(token);
      } catch (const std::exception&) {
        notifier_logger()->exception("Error in notification listener callback");
      }
    }
  }
  return true;
}

bool _NotificationListener::cancel() {
  CancelCallback on_cancel;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != State::Pending) {
      return false;
    }
    state_ = State::Cancelled;
    on_cancel = std::move(on_cancel_);
    on_cancel_ = nullptr;
    notify_callbacks_.clear();
  }
  cv_.notify_all();

  if (on_cancel) {
    on_cancel(this);
  }
  return true;
}

bool _NotificationListener::mark_timed_out() {
  CancelCallback on_cancel;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != State::Pending) {
      return false;
    }
    state_ = State::TimedOut;
    on_cancel = std::move(on_cancel_);
    on_cancel_ = nullptr;
    notify_callbacks_.clear();
  }
  cv_.notify_all();

  if (on_cancel) {
    on_cancel(this);
  }
  return true;
}

std::optional<pcp::types::StreamToken> _NotificationListener::wait_for_ms(
    std::int64_t timeout_ms, pcp::util::Clock* clock) {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ != State::Pending) {
      return (state_ == State::Notified) ? token_ : std::nullopt;
    }
  }

  if (timeout_ms <= 0) {
    mark_timed_out();
    return token();
  }

  const bool is_system_clock =
      (clock == nullptr) ||
      (dynamic_cast<pcp::util::SystemClock*>(clock) != nullptr);

  if (is_system_clock) {
    bool timed_out = false;
    {
      std::unique_lock<std::mutex> lock(mutex_);
      const bool done = cv_.wait_for(
          lock, std::chrono::milliseconds(timeout_ms),
          [this]() { return state_ != State::Pending; });
      if (!done) {
        timed_out = true;
      } else {
        return (state_ == State::Notified) ? token_ : std::nullopt;
      }
    }
    if (timed_out) {
      mark_timed_out();
    }
    std::lock_guard<std::mutex> lock(mutex_);
    return (state_ == State::Notified) ? token_ : std::nullopt;
  }

  // Для виртуальных часов (TestClock) или пользовательских Clock планируем
  // таймер через Clock::call_later(cancel_on_shutdown=false), чтобы
  // TestClock::advance() детерминированно пробуждал cv_ без реального сна.
  std::weak_ptr<_NotificationListener> weak_self = weak_from_this();
  auto timeout_call = clock->call_later(
      static_cast<double>(timeout_ms) / 1000.0,
      [weak_self]() {
        if (auto self = weak_self.lock()) {
          self->mark_timed_out();
        }
      },
      /*cancel_on_shutdown=*/false);

  std::optional<pcp::types::StreamToken> result;
  {
    std::unique_lock<std::mutex> lock(mutex_);
    cv_.wait(lock, [this]() { return state_ != State::Pending; });
    if (state_ == State::Notified) {
      result = token_;
    }
  }

  if (timeout_call && timeout_call->active()) {
    clock->cancel_call_later(timeout_call, /*ignore_errs=*/true);
  }
  return result;
}

std::optional<pcp::types::StreamToken>
_NotificationListener::wait_until_notified() {
  std::unique_lock<std::mutex> lock(mutex_);
  cv_.wait(lock, [this]() { return state_ != State::Pending; });
  if (state_ == State::Notified) {
    return token_;
  }
  return std::nullopt;
}

void _NotificationListener::add_callback(NotifyCallback cb) {
  if (!cb) {
    return;
  }
  std::optional<pcp::types::StreamToken> immediate_token;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (state_ == State::Pending) {
      notify_callbacks_.push_back(std::move(cb));
      return;
    }
    if (state_ == State::Notified) {
      immediate_token = token_;
    }
  }
  if (immediate_token.has_value()) {
    cb(*immediate_token);
  }
}

_NotificationListener::State _NotificationListener::state() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return state_;
}

bool _NotificationListener::is_resolved() const noexcept {
  return state() != State::Pending;
}

bool _NotificationListener::is_notified() const noexcept {
  return state() == State::Notified;
}

bool _NotificationListener::is_timed_out() const noexcept {
  return state() == State::TimedOut;
}

bool _NotificationListener::is_cancelled() const noexcept {
  return state() == State::Cancelled;
}

std::optional<pcp::types::StreamToken> _NotificationListener::token() const {
  std::lock_guard<std::mutex> lock(mutex_);
  if (state_ == State::Notified) {
    return token_;
  }
  return std::nullopt;
}

// ============================================================================
// _NotifierUserStream (synapse/notifier.py:140-234)
// ============================================================================

_NotifierUserStream::_NotifierUserStream(std::string user_id,
                                         std::unordered_set<std::string> rooms,
                                         pcp::types::StreamToken current_token,
                                         std::int64_t time_now_ms)
    : user_id_(std::move(user_id)),
      rooms_(std::move(rooms)),
      current_token_(std::move(current_token)),
      last_notified_ms_(time_now_ms) {}

_NotifierUserStream::_NotifierUserStream(std::string user_id,
                                         const std::vector<std::string>& rooms,
                                         pcp::types::StreamToken current_token,
                                         std::int64_t time_now_ms)
    : _NotifierUserStream(
          std::move(user_id),
          std::unordered_set<std::string>(rooms.begin(), rooms.end()),
          std::move(current_token),
          time_now_ms) {}

_NotifierUserStream::_NotifierUserStream(std::string user_id,
                                         const std::set<std::string>& rooms,
                                         pcp::types::StreamToken current_token,
                                         std::int64_t time_now_ms)
    : _NotifierUserStream(
          std::move(user_id),
          std::unordered_set<std::string>(rooms.begin(), rooms.end()),
          std::move(current_token),
          time_now_ms) {}

std::pair<std::vector<std::shared_ptr<_NotificationListener>>,
          pcp::types::StreamToken>
_NotifierUserStream::update_and_fetch_listeners(
    const pcp::types::StreamToken& new_token, std::int64_t time_now_ms) {
  std::vector<std::shared_ptr<_NotificationListener>> out;
  pcp::types::StreamToken effective_token;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    current_token_ = merge_stream_tokens_monotonically(current_token_, new_token);
    if (time_now_ms > last_notified_ms_) {
      last_notified_ms_ = time_now_ms;
    }
    effective_token = current_token_;
    out.reserve(listeners_.size());
    for (const auto& listener : listeners_) {
      out.push_back(listener);
    }
    listeners_.clear();
  }
  return {std::move(out), std::move(effective_token)};
}

std::vector<std::shared_ptr<_NotificationListener>>
_NotifierUserStream::update_and_fetch_deferreds(
    const pcp::types::StreamToken& new_token, std::int64_t time_now_ms) {
  return update_and_fetch_listeners(new_token, time_now_ms).first;
}

void _NotifierUserStream::remove(Notifier& notifier) {
  std::lock_guard<std::mutex> lock(notifier.mutex_);
  notifier.remove_user_stream_locked(shared_from_this());
}

std::shared_ptr<_NotificationListener> _NotifierUserStream::new_listener(
    const pcp::types::StreamToken& token) {
  std::lock_guard<std::mutex> lock(mutex_);
  // Немедленно пробуждаем поток, если с момента последнего токена уже что-то произошло.
  if (token != current_token_) {
    return _NotificationListener::resolved(current_token_);
  }

  std::weak_ptr<_NotifierUserStream> weak_self = weak_from_this();
  auto listener = std::make_shared<_NotificationListener>(
      [weak_self](_NotificationListener* raw_listener) {
        if (auto self = weak_self.lock()) {
          self->discard_listener(raw_listener);
        }
      });
  listeners_.insert(listener);
  return listener;
}

void _NotifierUserStream::discard_listener(
    const _NotificationListener* listener) {
  if (listener == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto it = listeners_.begin(); it != listeners_.end(); ++it) {
    if (it->get() == listener) {
      listeners_.erase(it);
      break;
    }
  }
}

std::vector<std::shared_ptr<_NotificationListener>>
_NotifierUserStream::detach_all_listeners() {
  std::vector<std::shared_ptr<_NotificationListener>> detached;
  std::lock_guard<std::mutex> lock(mutex_);
  detached.reserve(listeners_.size());
  for (const auto& listener : listeners_) {
    detached.push_back(listener);
  }
  listeners_.clear();
  return detached;
}

void _NotifierUserStream::add_room(const std::string& room_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  rooms_.insert(room_id);
}

std::unordered_set<std::string> _NotifierUserStream::rooms() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return rooms_;
}

bool _NotifierUserStream::has_room(const std::string& room_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return rooms_.contains(room_id);
}

pcp::types::StreamToken _NotifierUserStream::current_token() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return current_token_;
}

std::int64_t _NotifierUserStream::last_notified_ms() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return last_notified_ms_;
}

std::size_t _NotifierUserStream::count_listeners() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return listeners_.size();
}

// ============================================================================
// _NotifierAppServiceStream
// ============================================================================

_NotifierAppServiceStream::_NotifierAppServiceStream(
    std::string appservice_id,
    pcp::types::StreamToken current_token,
    std::int64_t time_now_ms,
    AppServiceEventFilter filter)
    : appservice_id_(std::move(appservice_id)),
      filter_(std::move(filter)),
      current_token_(std::move(current_token)),
      last_notified_ms_(time_now_ms) {}

bool _NotifierAppServiceStream::matches(
    pcp::types::StreamKeyType stream_key,
    const std::vector<std::string>& users,
    const std::vector<std::string>& rooms) const {
  if (!filter_) {
    return true;
  }
  try {
    return filter_(stream_key, users, rooms);
  } catch (const std::exception&) {
    notifier_logger()->exception(
        "Error evaluating appservice listener filter for " + appservice_id_);
    return false;
  }
}

std::pair<std::vector<std::shared_ptr<_NotificationListener>>,
          pcp::types::StreamToken>
_NotifierAppServiceStream::update_and_fetch_listeners(
    const pcp::types::StreamToken& new_token, std::int64_t time_now_ms) {
  std::vector<std::shared_ptr<_NotificationListener>> out;
  pcp::types::StreamToken effective_token;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    current_token_ = merge_stream_tokens_monotonically(current_token_, new_token);
    if (time_now_ms > last_notified_ms_) {
      last_notified_ms_ = time_now_ms;
    }
    effective_token = current_token_;
    out.reserve(listeners_.size());
    for (const auto& listener : listeners_) {
      out.push_back(listener);
    }
    listeners_.clear();
  }
  return {std::move(out), std::move(effective_token)};
}

std::shared_ptr<_NotificationListener> _NotifierAppServiceStream::new_listener(
    const pcp::types::StreamToken& token) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (token != current_token_) {
    return _NotificationListener::resolved(current_token_);
  }

  std::weak_ptr<_NotifierAppServiceStream> weak_self = weak_from_this();
  auto listener = std::make_shared<_NotificationListener>(
      [weak_self](_NotificationListener* raw_listener) {
        if (auto self = weak_self.lock()) {
          self->discard_listener(raw_listener);
        }
      });
  listeners_.insert(listener);
  return listener;
}

void _NotifierAppServiceStream::discard_listener(
    const _NotificationListener* listener) {
  if (listener == nullptr) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto it = listeners_.begin(); it != listeners_.end(); ++it) {
    if (it->get() == listener) {
      listeners_.erase(it);
      break;
    }
  }
}

std::vector<std::shared_ptr<_NotificationListener>>
_NotifierAppServiceStream::detach_all_listeners() {
  std::vector<std::shared_ptr<_NotificationListener>> detached;
  std::lock_guard<std::mutex> lock(mutex_);
  detached.reserve(listeners_.size());
  for (const auto& listener : listeners_) {
    detached.push_back(listener);
  }
  listeners_.clear();
  return detached;
}

pcp::types::StreamToken _NotifierAppServiceStream::current_token() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return current_token_;
}

std::int64_t _NotifierAppServiceStream::last_notified_ms() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return last_notified_ms_;
}

std::size_t _NotifierAppServiceStream::count_listeners() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return listeners_.size();
}

// ============================================================================
// Notifier (synapse/notifier.py:257-1034)
// ============================================================================

Notifier::Notifier() : Notifier(NotifierDependencies{}) {}

Notifier::Notifier(NotifierDependencies deps)
    : appservice_handler_(std::move(deps.appservice_handler)),
      federation_sender_(std::move(deps.federation_sender)),
      federation_client_(std::move(deps.federation_client)),
      pusher_pool_(std::move(deps.pusher_pool)),
      third_party_rules_(std::move(deps.third_party_rules)),
      visibility_storage_(std::move(deps.visibility_storage)),
      server_name_(!deps.server_name.empty()
                       ? std::move(deps.server_name)
                       : (deps.store ? deps.store->server_name()
                                     : std::string("localhost"))),
      homeserver_instance_id_(!deps.homeserver_instance_id.empty()
                                  ? std::move(deps.homeserver_instance_id)
                                  : generate_default_instance_id()),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      event_sources_(std::move(deps.event_sources)),
      replication_notifier_(std::move(deps.replication_notifier)),
      clock_(std::move(deps.clock)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (!clock_) {
    clock_ = std::make_shared<pcp::util::SystemClock>(server_name_);
  }
  if (!replication_notifier_) {
    replication_notifier_ = std::make_shared<ReplicationNotifier>();
  }
  if (!event_sources_) {
    event_sources_ = std::make_shared<pcp::streams::EventSources>(
        store_, store_ ? store_->instance_name() : std::string("master"),
        clock_.get());
  }
  if (!visibility_storage_ && (store_ || storage_controllers_)) {
    visibility_storage_ = std::make_shared<DataStoreVisibilityStorage>(
        store_, storage_controllers_, clock_);
  }

  // Регистрируем периодическую очистку неактивных потоков пользователей.
  if (deps.enable_expiry_loop && clock_) {
    auto alive = alive_flag_;
    expiry_loop_ = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          this->remove_expired_streams();
        },
        UNUSED_STREAM_EXPIRY.as_secs());
  }

  // Регистрируем хуки LaterGauge для Prometheus (synapse/notifier.py:306-334).
  auto alive = alive_flag_;
  const std::string server = server_name_;

  notifier_listeners_gauge().register_hook(
      homeserver_instance_id_,
      [this, alive, server]() -> pcp::metrics::LaterGauge::HookResult {
        if (!alive->load(std::memory_order_acquire)) {
          return pcp::metrics::LaterGauge::LabeledValues{};
        }
        return pcp::metrics::LaterGauge::LabeledValues{
            {pcp::metrics::LabelValues{server},
             static_cast<double>(this->listener_count())},
        };
      });

  notifier_rooms_gauge().register_hook(
      homeserver_instance_id_,
      [this, alive, server]() -> pcp::metrics::LaterGauge::HookResult {
        if (!alive->load(std::memory_order_acquire)) {
          return pcp::metrics::LaterGauge::LabeledValues{};
        }
        return pcp::metrics::LaterGauge::LabeledValues{
            {pcp::metrics::LabelValues{server},
             static_cast<double>(this->tracked_room_count())},
        };
      });

  notifier_users_gauge().register_hook(
      homeserver_instance_id_,
      [this, alive, server]() -> pcp::metrics::LaterGauge::HookResult {
        if (!alive->load(std::memory_order_acquire)) {
          return pcp::metrics::LaterGauge::LabeledValues{};
        }
        return pcp::metrics::LaterGauge::LabeledValues{
            {pcp::metrics::LabelValues{server},
             static_cast<double>(this->tracked_user_count())},
        };
      });
}

Notifier::~Notifier() {
  shutdown();
}

void Notifier::shutdown() {
  if (shutdown_called_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }

  if (expiry_loop_) {
    expiry_loop_->stop();
    expiry_loop_.reset();
  }

  notifier_listeners_gauge().unregister_hooks_for_homeserver_instance_id(
      homeserver_instance_id_);
  notifier_rooms_gauge().unregister_hooks_for_homeserver_instance_id(
      homeserver_instance_id_);
  notifier_users_gauge().unregister_hooks_for_homeserver_instance_id(
      homeserver_instance_id_);

  // Собираем и отменяем всех активных слушателей вне блокировок.
  std::vector<std::shared_ptr<_NotificationListener>> to_cancel;
  {
    std::vector<std::shared_ptr<_NotifierUserStream>> user_streams;
    std::vector<std::shared_ptr<_NotifierAppServiceStream>> as_streams;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      user_streams.reserve(user_to_user_stream_.size());
      for (const auto& [uid, stream] : user_to_user_stream_) {
        (void)uid;
        user_streams.push_back(stream);
      }
      as_streams.reserve(appservice_to_stream_.size());
      for (const auto& [as_id, stream] : appservice_to_stream_) {
        (void)as_id;
        as_streams.push_back(stream);
      }
      user_to_user_stream_.clear();
      room_to_user_streams_.clear();
      appservice_to_stream_.clear();
      pending_new_room_events_.clear();
    }

    for (const auto& stream : user_streams) {
      auto detached = stream->detach_all_listeners();
      to_cancel.insert(to_cancel.end(), detached.begin(), detached.end());
    }
    for (const auto& stream : as_streams) {
      auto detached = stream->detach_all_listeners();
      to_cancel.insert(to_cancel.end(), detached.begin(), detached.end());
    }
  }

  for (const auto& listener : to_cancel) {
    listener->cancel();
  }

  signal_stream_token_waiters();
}

void Notifier::set_appservice_handler(
    std::shared_ptr<ApplicationServiceNotifierInterface> handler) {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  appservice_handler_ = std::move(handler);
}

void Notifier::set_federation_sender(
    std::shared_ptr<FederationSenderNotifierInterface> sender) {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  federation_sender_ = std::move(sender);
}

void Notifier::set_federation_client(
    std::shared_ptr<pcp::http::MatrixFederationHttpClient> client) {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  federation_client_ = std::move(client);
}

void Notifier::set_pusher_pool(std::shared_ptr<pcp::push::PusherPool> pool) {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  pusher_pool_ = std::move(pool);
}

void Notifier::set_third_party_rules(
    std::shared_ptr<ThirdPartyEventRulesNotifierInterface> rules) {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  third_party_rules_ = std::move(rules);
}

void Notifier::set_visibility_storage(
    std::shared_ptr<VisibilityStorage> storage) {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  visibility_storage_ = std::move(storage);
}

void Notifier::add_replication_callback(ReplicationCallback cb) {
  replication_notifier_->add_replication_callback(std::move(cb));
}

void Notifier::add_new_join_in_room_callback(NewJoinInRoomCallback cb) {
  if (!cb) {
    return;
  }
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  new_join_in_room_callbacks_.push_back(std::move(cb));
}

void Notifier::add_lock_released_callback(LockReleasedCallback callback) {
  if (!callback) {
    return;
  }
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  lock_released_callbacks_.push_back(std::move(callback));
}

void Notifier::on_new_room_events(
    const std::vector<std::pair<pcp::events::EventPtr,
                                pcp::types::PersistedEventPosition>>&
        events_and_pos,
    const pcp::types::RoomStreamToken& max_room_stream_token,
    const std::vector<pcp::types::UserID>& extra_users) {
  std::vector<std::pair<PendingRoomEventEntry, std::string>> event_entries;
  event_entries.reserve(events_and_pos.size());

  for (const auto& [event, pos] : events_and_pos) {
    if (!event) {
      continue;
    }
    auto entry = create_pending_room_event_entry(
        pos, extra_users, event->room_id(), event->type(), event->get_state_key(),
        event->membership());
    event_entries.emplace_back(std::move(entry), event->event_id());
  }

  notify_new_room_events(event_entries, max_room_stream_token);
}

void Notifier::on_new_room_event(
    const pcp::events::EventPtr& event,
    const pcp::types::PersistedEventPosition& pos,
    const pcp::types::RoomStreamToken& max_room_stream_token,
    const std::vector<pcp::types::UserID>& extra_users) {
  if (!event) {
    return;
  }
  std::vector<std::pair<pcp::events::EventPtr,
                        pcp::types::PersistedEventPosition>>
      single;
  single.emplace_back(event, pos);
  on_new_room_events(single, max_room_stream_token, extra_users);
}

void Notifier::on_un_partial_stated_room(const std::string& room_id,
                                         std::int64_t new_token) {
  std::vector<std::shared_ptr<_NotifierUserStream>> user_streams;
  std::vector<std::shared_ptr<_NotifierAppServiceStream>> as_streams;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = room_to_user_streams_.find(room_id);
    if (it != room_to_user_streams_.end()) {
      user_streams.assign(it->second.begin(), it->second.end());
    }
    as_streams.reserve(appservice_to_stream_.size());
    for (const auto& [as_id, stream] : appservice_to_stream_) {
      (void)as_id;
      as_streams.push_back(stream);
    }
  }

  const std::int64_t time_now_ms = clock_->time_msec();
  const pcp::types::StreamToken current_token =
      event_sources_->get_current_token().copy_and_advance(
          pcp::types::StreamKeyType::UN_PARTIAL_STATED_ROOMS, new_token);

  std::vector<std::pair<std::shared_ptr<_NotificationListener>,
                        pcp::types::StreamToken>>
      to_wake;

  for (const auto& user_stream : user_streams) {
    try {
      auto [listeners, eff_token] =
          user_stream->update_and_fetch_listeners(current_token, time_now_ms);
      for (auto& listener : listeners) {
        to_wake.emplace_back(std::move(listener), eff_token);
      }
    } catch (const std::exception&) {
      notifier_logger()->exception("Failed to notify listener");
    }
  }

  const std::vector<std::string> empty_users;
  const std::vector<std::string> rooms_vec{room_id};
  for (const auto& as_stream : as_streams) {
    if (!as_stream->matches(pcp::types::StreamKeyType::UN_PARTIAL_STATED_ROOMS,
                            empty_users, rooms_vec)) {
      continue;
    }
    try {
      auto [listeners, eff_token] =
          as_stream->update_and_fetch_listeners(current_token, time_now_ms);
      for (auto& listener : listeners) {
        to_wake.emplace_back(std::move(listener), eff_token);
      }
    } catch (const std::exception&) {
      notifier_logger()->exception("Failed to notify appservice listener");
    }
  }

  if (!to_wake.empty()) {
    pcp::logging::PreserveLoggingContext preserve;
    for (const auto& [listener, tok] : to_wake) {
      listener->notify(tok);
    }
  }

  users_woken_by_stream_counter()
      .labels(pcp::metrics::LabelValues{
          std::string(pcp::types::stream_key_type_to_string(
              pcp::types::StreamKeyType::UN_PARTIAL_STATED_ROOMS)),
          server_name_})
      .inc(static_cast<double>(user_streams.size()));

  signal_stream_token_waiters();

  // Сообщаем репликации, чтобы остальные воркеры увидели обновление потока
  // un_partial_stated_rooms.
  notify_replication();
}

void Notifier::notify_new_room_events(
    const std::vector<std::pair<PendingRoomEventEntry, std::string>>&
        event_entries,
    const pcp::types::RoomStreamToken& max_room_stream_token) {
  std::shared_ptr<ThirdPartyEventRulesNotifierInterface> rules;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    rules = third_party_rules_;
  }

  for (const auto& [event_entry, event_id] : event_entries) {
    {
      std::lock_guard<std::mutex> lock(mutex_);
      pending_new_room_events_.push_back(event_entry);
    }
    if (rules) {
      try {
        rules->on_new_event(event_id);
      } catch (const std::exception&) {
        notifier_logger()->exception(
            "Error notifying third party rules of new event " + event_id);
      }
    }
  }

  _notify_pending_new_room_events(max_room_stream_token);

  notify_replication();
}

PendingRoomEventEntry Notifier::create_pending_room_event_entry(
    const pcp::types::PersistedEventPosition& event_pos,
    const std::vector<pcp::types::UserID>& extra_users,
    const std::string& room_id,
    const std::string& event_type,
    const std::optional<std::string>& state_key,
    const std::optional<std::string>& membership) const {
  return PendingRoomEventEntry{
      .event_pos = event_pos,
      .extra_users = extra_users,
      .room_id = room_id,
      .type = event_type,
      .state_key = state_key,
      .membership = membership,
  };
}

void Notifier::_notify_pending_new_room_events(
    const pcp::types::RoomStreamToken& max_room_stream_token) {
  std::vector<PendingRoomEventEntry> ready_entries;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<PendingRoomEventEntry> still_pending;
    still_pending.reserve(pending_new_room_events_.size());

    for (auto& entry : pending_new_room_events_) {
      if (entry.event_pos.persisted_after(max_room_stream_token)) {
        still_pending.push_back(std::move(entry));
      } else {
        ready_entries.push_back(std::move(entry));
      }
    }
    pending_new_room_events_ = std::move(still_pending);
  }

  std::unordered_set<std::string> users_set;
  std::unordered_set<std::string> rooms_set;

  for (const auto& entry : ready_entries) {
    if (entry.type == pcp::api::EventTypes::Member &&
        entry.membership.has_value() &&
        *entry.membership == pcp::api::Membership::JOIN &&
        entry.state_key.has_value() && !entry.state_key->empty()) {
      _user_joined_room(*entry.state_key, entry.room_id);
    }

    for (const auto& uid : entry.extra_users) {
      users_set.insert(uid.to_string());
    }
    rooms_set.insert(entry.room_id);
  }

  if (!users_set.empty() || !rooms_set.empty()) {
    std::vector<std::string> users(users_set.begin(), users_set.end());
    std::vector<std::string> rooms(rooms_set.begin(), rooms_set.end());
    on_new_event(pcp::types::StreamKeyType::ROOM,
                 pcp::types::StreamToken::FieldValue{max_room_stream_token},
                 users, rooms);
    _on_updated_room_token(max_room_stream_token);
  }
}

void Notifier::_on_updated_room_token(
    const pcp::types::RoomStreamToken& max_room_stream_token) {
  _notify_app_services(max_room_stream_token);
  _notify_pusher_pool(max_room_stream_token);

  std::shared_ptr<FederationSenderNotifierInterface> fed_sender;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    fed_sender = federation_sender_;
  }
  if (fed_sender) {
    try {
      fed_sender->notify_new_events(max_room_stream_token);
    } catch (const std::exception&) {
      notifier_logger()->exception(
          "Error notifying federation sender of new events");
    }
  }
}

void Notifier::_notify_app_services(
    const pcp::types::RoomStreamToken& max_room_stream_token) {
  std::shared_ptr<ApplicationServiceNotifierInterface> as_handler;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    as_handler = appservice_handler_;
  }
  if (!as_handler) {
    return;
  }
  try {
    as_handler->notify_interested_services(max_room_stream_token);
  } catch (const std::exception&) {
    notifier_logger()->exception(
        "Error notifying application services of event");
  }
}

void Notifier::_notify_pusher_pool(
    const pcp::types::RoomStreamToken& max_room_stream_token) {
  std::shared_ptr<pcp::push::PusherPool> pool;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    pool = pusher_pool_;
  }
  if (!pool) {
    return;
  }
  try {
    pool->on_new_notifications(max_room_stream_token);
  } catch (const std::exception&) {
    notifier_logger()->exception("Error pusher pool of event");
  }
}

void Notifier::on_new_event(
    pcp::types::StreamKeyType stream_key,
    const pcp::types::StreamToken::FieldValue& new_token,
    const std::vector<std::string>& users,
    const std::vector<std::string>& rooms) {
  const std::string stream_name(pcp::types::stream_key_type_to_string(stream_key));

  pcp::logging::log_kv(pcp::Json{
      {"waking_up_explicit_users", users.size()},
      {"waking_up_explicit_rooms", rooms.size()},
      {"users", pcp::util::shortstr(users)},
      {"rooms", pcp::util::shortstr(rooms)},
      {"stream", stream_name},
      {"stream_id", format_stream_field_for_log(new_token)},
  });

  // Собираем затронутые пользовательские и appservice-потоки под mutex_,
  // а затем пробуждаем их слушателей строго вне блокировки.
  std::unordered_set<std::shared_ptr<_NotifierUserStream>> user_streams;
  std::vector<std::shared_ptr<_NotifierAppServiceStream>> as_streams;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!user_to_user_stream_.empty() || !room_to_user_streams_.empty()) {
      for (const auto& user : users) {
        const auto it = user_to_user_stream_.find(user);
        if (it != user_to_user_stream_.end()) {
          user_streams.insert(it->second);
        }
      }
      for (const auto& room : rooms) {
        const auto it = room_to_user_streams_.find(room);
        if (it != room_to_user_streams_.end()) {
          user_streams.insert(it->second.begin(), it->second.end());
        }
      }
    }

    if (!appservice_to_stream_.empty()) {
      as_streams.reserve(appservice_to_stream_.size());
      for (const auto& [as_id, stream] : appservice_to_stream_) {
        (void)as_id;
        as_streams.push_back(stream);
      }
    }
  }

  if (stream_key == pcp::types::StreamKeyType::TO_DEVICE) {
    auto issue_log = pcp::logging::issue9533_logger();
    if (issue_log && issue_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      issue_log->debug(
          "to-device messages stream id " +
          format_stream_field_for_log(new_token) + ", awaking streams for " +
          pcp::util::shortstr(users));
    }
  }

  if (!user_streams.empty() || !as_streams.empty()) {
    const std::int64_t time_now_ms = clock_->time_msec();
    // Получаем актуальный токен и гарантируем, что переданный new_token также
    // отражён (актуально для автономных тестов без БД, где EventSources не
    // обновляется при записи в хранилище).
    const pcp::types::StreamToken current_token =
        advance_token_with_event_field(event_sources_->get_current_token(),
                                       stream_key, new_token);

    std::vector<std::pair<std::shared_ptr<_NotificationListener>,
                          pcp::types::StreamToken>>
        to_wake;

    for (const auto& user_stream : user_streams) {
      try {
        auto [listeners, eff_token] =
            user_stream->update_and_fetch_listeners(current_token, time_now_ms);
        for (auto& listener : listeners) {
          to_wake.emplace_back(std::move(listener), eff_token);
        }
      } catch (const std::exception&) {
        notifier_logger()->exception("Failed to notify listener");
      }
    }

    for (const auto& as_stream : as_streams) {
      if (!as_stream->matches(stream_key, users, rooms)) {
        continue;
      }
      try {
        auto [listeners, eff_token] =
            as_stream->update_and_fetch_listeners(current_token, time_now_ms);
        for (auto& listener : listeners) {
          to_wake.emplace_back(std::move(listener), eff_token);
        }
      } catch (const std::exception&) {
        notifier_logger()->exception("Failed to notify appservice listener");
      }
    }

    // Разрешаем все слушатели единым пакетом внутри одного PreserveLoggingContext,
    // как в synapse/notifier.py:626-633.
    if (!to_wake.empty()) {
      pcp::logging::PreserveLoggingContext preserve;
      for (const auto& [listener, tok] : to_wake) {
        listener->notify(tok);
      }
    }

    if (!user_streams.empty()) {
      users_woken_by_stream_counter()
          .labels(pcp::metrics::LabelValues{stream_name, server_name_})
          .inc(static_cast<double>(user_streams.size()));
    }
  }

  signal_stream_token_waiters();
  notify_replication();

  // Уведомляем обработчик сервисов приложений об эфемерных событиях.
  std::shared_ptr<ApplicationServiceNotifierInterface> as_handler;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    as_handler = appservice_handler_;
  }
  if (as_handler) {
    try {
      as_handler->notify_interested_services_ephemeral(stream_key, new_token,
                                                       users);
    } catch (const std::exception&) {
      notifier_logger()->exception(
          "Error notifying application services of ephemeral events");
    }
  }
}

void Notifier::on_new_event(
    pcp::types::StreamKeyType stream_key,
    const pcp::types::StreamToken::FieldValue& new_token,
    const std::vector<pcp::types::UserID>& users,
    const std::vector<std::string>& rooms) {
  on_new_event(stream_key, new_token, user_ids_to_strings(users), rooms);
}

void Notifier::on_new_event(pcp::types::StreamKeyType stream_key,
                            std::int64_t new_token,
                            const std::vector<std::string>& users,
                            const std::vector<std::string>& rooms) {
  on_new_event(stream_key, pcp::types::StreamToken::FieldValue{new_token}, users,
               rooms);
}

void Notifier::on_new_event(pcp::types::StreamKeyType stream_key,
                            std::int64_t new_token,
                            const std::vector<pcp::types::UserID>& users,
                            const std::vector<std::string>& rooms) {
  on_new_event(stream_key, pcp::types::StreamToken::FieldValue{new_token},
               user_ids_to_strings(users), rooms);
}

void Notifier::on_new_event(pcp::types::StreamKeyType stream_key,
                            const pcp::types::RoomStreamToken& new_token,
                            const std::vector<std::string>& users,
                            const std::vector<std::string>& rooms) {
  on_new_event(stream_key, pcp::types::StreamToken::FieldValue{new_token}, users,
               rooms);
}

void Notifier::on_new_event(pcp::types::StreamKeyType stream_key,
                            const pcp::types::RoomStreamToken& new_token,
                            const std::vector<pcp::types::UserID>& users,
                            const std::vector<std::string>& rooms) {
  on_new_event(stream_key, pcp::types::StreamToken::FieldValue{new_token},
               user_ids_to_strings(users), rooms);
}

void Notifier::on_new_event(pcp::types::StreamKeyType stream_key,
                            const pcp::types::MultiWriterStreamToken& new_token,
                            const std::vector<std::string>& users,
                            const std::vector<std::string>& rooms) {
  on_new_event(stream_key, pcp::types::StreamToken::FieldValue{new_token}, users,
               rooms);
}

void Notifier::on_new_event(pcp::types::StreamKeyType stream_key,
                            const pcp::types::MultiWriterStreamToken& new_token,
                            const std::vector<pcp::types::UserID>& users,
                            const std::vector<std::string>& rooms) {
  on_new_event(stream_key, pcp::types::StreamToken::FieldValue{new_token},
               user_ids_to_strings(users), rooms);
}

void Notifier::on_new_replication_data() {
  signal_stream_token_waiters();
  notify_replication();
}

EventStreamResult Notifier::get_events_for(
    const pcp::types::UserID& user,
    const pcp::streams::PaginationConfig& pagination_config,
    std::int64_t timeout,
    bool /*is_guest*/,
    const std::optional<std::string>& explicit_room_id,
    pcp::util::CancellationToken cancel_token) {
  const pcp::types::StreamToken from_token =
      pagination_config.from_token.has_value()
          ? *pagination_config.from_token
          : event_sources_->get_current_token();

  const std::int64_t limit = pagination_config.limit;
  auto [room_ids, is_joined] = _get_room_ids(user, explicit_room_id);
  const bool is_peeking = !is_joined;

  std::shared_ptr<VisibilityStorage> vis_storage;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    vis_storage = visibility_storage_;
  }

  auto check_for_updates =
      [this, &user, &from_token, limit, &room_ids, is_peeking,
       &explicit_room_id, &vis_storage](
          const pcp::types::StreamToken& before_token,
          const pcp::types::StreamToken& after_token) -> EventStreamResult {
    if (after_token == before_token) {
      return EventStreamResult({}, from_token, from_token);
    }

    std::vector<EventStreamItem> events;
    pcp::types::StreamToken end_token = from_token;

    for (const auto& [keyname, source] : event_sources_->sources.get_sources()) {
      if (!source) {
        continue;
      }
      const auto before_id = before_token.get_field(keyname);
      const auto after_id = after_token.get_field(keyname);
      if (before_id == after_id) {
        continue;
      }

      auto [raw_events, new_key] = source->get_new_events_variant(
          user, from_token.get_field(keyname), limit, is_peeking, room_ids,
          explicit_room_id);

      if (keyname == pcp::types::StreamKeyType::ROOM) {
        std::vector<pcp::events::EventPtr> room_events;
        room_events.reserve(raw_events.size());
        for (auto& item : raw_events) {
          if (auto* ev = std::get_if<pcp::events::EventPtr>(&item)) {
            if (*ev) {
              room_events.push_back(std::move(*ev));
            }
          }
        }

        if (vis_storage) {
          auto filtered = filter_and_transform_events_for_client(
              *vis_storage, user.to_string(), room_events, is_peeking);
          events.reserve(events.size() + filtered.size());
          for (auto& fev : filtered) {
            events.emplace_back(std::move(fev));
          }
        } else {
          // Автономный режим без StorageControllers / VisibilityStorage.
          events.reserve(events.size() + room_events.size());
          for (auto& ev : room_events) {
            events.emplace_back(FilteredEvent{std::move(ev), std::nullopt});
          }
        }
      } else if (keyname == pcp::types::StreamKeyType::PRESENCE) {
        const std::int64_t now = clock_->time_msec();
        events.reserve(events.size() + raw_events.size());
        for (const auto& item : raw_events) {
          if (const auto* state =
                  std::get_if<pcp::api::UserPresenceState>(&item)) {
            events.emplace_back(pcp::Json{
                {"type", std::string(pcp::api::EduTypes::PRESENCE)},
                {"content", pcp::api::format_user_presence_state(*state, now)},
            });
          } else if (const auto* json_item = std::get_if<pcp::Json>(&item)) {
            events.emplace_back(*json_item);
          }
        }
      } else {
        events.reserve(events.size() + raw_events.size());
        for (auto& item : raw_events) {
          if (auto* json_item = std::get_if<pcp::Json>(&item)) {
            events.emplace_back(std::move(*json_item));
          }
        }
      }

      end_token = end_token.copy_and_replace(keyname, new_key);
    }

    return EventStreamResult(std::move(events), from_token, std::move(end_token));
  };

  std::string user_id_for_stream = user.to_string();
  if (is_peeking) {
    // Отдельный синтетический ключ для peeking по /events, не пересекающийся
    // с реальными MXID (synapse/notifier.py:834-846).
    user_id_for_stream =
        "_PEEKING_" + explicit_room_id.value_or("") + "_" + user_id_for_stream;
  }

  return wait_for_events(user_id_for_stream, timeout, check_for_updates,
                         room_ids, from_token, std::move(cancel_token));
}

bool Notifier::wait_for_stream_token(const pcp::types::StreamToken& stream_token,
                                     std::int64_t timeout_ms) {
  pcp::types::StreamToken current_token = event_sources_->get_current_token();
  if (stream_token.is_before_or_eq(current_token)) {
    return true;
  }

  const std::int64_t start = clock_->time_msec();
  bool logged = false;
  const bool is_system_clock =
      (dynamic_cast<pcp::util::SystemClock*>(clock_.get()) != nullptr);

  while (!shutdown_called_.load(std::memory_order_acquire)) {
    current_token = event_sources_->get_current_token();
    const auto lagging_stream_keys =
        stream_token.fields_strictly_after_token(current_token);
    if (lagging_stream_keys.empty()) {
      return true;
    }

    const std::int64_t now = clock_->time_msec();
    if (now - start > timeout_ms) {
      for (const auto stream_key : lagging_stream_keys) {
        wait_for_stream_token_timeout_counter()
            .labels(pcp::metrics::LabelValues{
                std::string(pcp::types::stream_key_type_to_string(stream_key)),
                server_name_})
            .inc();
      }

      notifier_logger()->warning(
          "Timed out waiting for this worker's streams to advance to given "
          "token: " +
          describe_lagging_streams(stream_token, current_token,
                                   lagging_stream_keys));
      return false;
    }

    if (!logged) {
      notifier_logger()->info(
          "Waiting for this worker's streams to advance to given token: " +
          describe_lagging_streams(stream_token, current_token,
                                   lagging_stream_keys));
      logged = true;
    }

    if (is_system_clock) {
      // Пробуждаемся мгновенно при поступлении новых данных или каждые 500 мс.
      std::unique_lock<std::mutex> lock(stream_token_wait_mutex_);
      const std::uint64_t epoch = stream_token_wait_epoch_;
      stream_token_wait_cv_.wait_for(
          lock, std::chrono::milliseconds(500), [this, epoch]() {
            return stream_token_wait_epoch_ != epoch ||
                   shutdown_called_.load(std::memory_order_acquire);
          });
    } else {
      clock_->sleep(pcp::util::Duration::from_milliseconds(500).as_secs());
    }
  }

  return false;
}

std::shared_ptr<_NotifierAppServiceStream>
Notifier::register_appservice_listener(const std::string& appservice_id,
                                       AppServiceEventFilter filter) {
  const pcp::types::StreamToken current_token =
      event_sources_->get_current_token();
  const std::int64_t now_ms = clock_->time_msec();

  auto stream = std::make_shared<_NotifierAppServiceStream>(
      appservice_id, current_token, now_ms, std::move(filter));

  std::shared_ptr<_NotifierAppServiceStream> replaced;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = appservice_to_stream_.find(appservice_id);
    if (it != appservice_to_stream_.end()) {
      replaced = std::move(it->second);
      it->second = stream;
    } else {
      appservice_to_stream_.emplace(appservice_id, stream);
    }
  }

  if (replaced) {
    for (const auto& listener : replaced->detach_all_listeners()) {
      listener->cancel();
    }
  }

  return stream;
}

void Notifier::unregister_appservice_listener(const std::string& appservice_id) {
  std::shared_ptr<_NotifierAppServiceStream> removed;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = appservice_to_stream_.find(appservice_id);
    if (it != appservice_to_stream_.end()) {
      removed = std::move(it->second);
      appservice_to_stream_.erase(it);
    }
  }

  if (removed) {
    for (const auto& listener : removed->detach_all_listeners()) {
      listener->cancel();
    }
  }
}

std::optional<pcp::types::StreamToken> Notifier::wait_for_appservice_events(
    const std::string& appservice_id,
    const pcp::types::StreamToken& from_token,
    std::int64_t timeout_ms,
    pcp::util::CancellationToken cancel_token) {
  std::shared_ptr<_NotifierAppServiceStream> stream;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = appservice_to_stream_.find(appservice_id);
    if (it != appservice_to_stream_.end()) {
      stream = it->second;
    }
  }
  if (!stream) {
    stream = register_appservice_listener(appservice_id);
  }

  if (cancel_token.is_cancelled() ||
      shutdown_called_.load(std::memory_order_acquire)) {
    return std::nullopt;
  }

  auto listener = stream->new_listener(from_token);
  pcp::util::CancellationCallbackGuard cancel_guard;
  if (cancel_token.can_be_cancelled()) {
    std::weak_ptr<_NotificationListener> weak_listener = listener;
    cancel_guard = cancel_token.on_cancel_scoped([weak_listener]() {
      if (auto locked = weak_listener.lock()) {
        locked->cancel();
      }
    });
  }

  pcp::logging::PreserveLoggingContext preserve;
  return listener->wait_for_ms(timeout_ms, clock_.get());
}

std::pair<std::vector<std::string>, bool> Notifier::_get_room_ids(
    const pcp::types::UserID& user,
    const std::optional<std::string>& explicit_room_id) {
  std::set<std::string> joined_room_ids;
  if (store_ && store_->roommember) {
    joined_room_ids = store_->roommember->get_rooms_for_user(user.to_string());
  }

  if (explicit_room_id.has_value() && !explicit_room_id->empty()) {
    if (joined_room_ids.contains(*explicit_room_id)) {
      return {{*explicit_room_id}, true};
    }
    if (_is_world_readable(*explicit_room_id)) {
      return {{*explicit_room_id}, false};
    }
    throw pcp::api::AuthError(pcp::api::HttpStatus::FORBIDDEN,
                              "Non-joined access not allowed");
  }

  return {std::vector<std::string>(joined_room_ids.begin(),
                                   joined_room_ids.end()),
          true};
}

bool Notifier::_is_world_readable(const std::string& room_id) {
  if (!storage_controllers_ || !storage_controllers_->state) {
    return false;
  }
  const auto state = storage_controllers_->state->get_current_state_event(
      room_id, std::string(pcp::api::EventTypes::RoomHistoryVisibility), "");
  if (state && state->content().is_object()) {
    const auto it = state->content().find("history_visibility");
    if (it != state->content().end() && it->is_string()) {
      return it->get<std::string>() == pcp::api::HistoryVisibility::WORLD_READABLE;
    }
  }
  return false;
}

void Notifier::remove_expired_streams() {
  const std::int64_t time_now_ms = clock_->time_msec();
  const std::int64_t expire_before_ts =
      time_now_ms - UNUSED_STREAM_EXPIRY.as_millis();

  std::vector<std::shared_ptr<_NotifierUserStream>> candidates;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    candidates.reserve(user_to_user_stream_.size());
    for (const auto& [uid, stream] : user_to_user_stream_) {
      (void)uid;
      candidates.push_back(stream);
    }
  }

  std::vector<std::shared_ptr<_NotifierUserStream>> expired_streams;
  for (const auto& stream : candidates) {
    if (stream->count_listeners() > 0) {
      continue;
    }
    if (stream->last_notified_ms() < expire_before_ts) {
      expired_streams.push_back(stream);
    }
  }

  if (expired_streams.empty()) {
    return;
  }

  // Повторно проверяем условия под Notifier::mutex_ (иерархия 1 -> 2),
  // чтобы не удалить поток, в который только что добавился новый слушатель.
  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& stream : expired_streams) {
    if (stream->count_listeners() == 0 &&
        stream->last_notified_ms() < expire_before_ts) {
      remove_user_stream_locked(stream);
    }
  }
}

void Notifier::_register_with_keys(
    const std::shared_ptr<_NotifierUserStream>& user_stream) {
  if (!user_stream) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  user_to_user_stream_[user_stream->user_id()] = user_stream;
  const auto rooms = user_stream->rooms();
  for (const auto& room : rooms) {
    room_to_user_streams_[room].insert(user_stream);
  }
}

void Notifier::_user_joined_room(const std::string& user_id,
                                 const std::string& room_id) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = user_to_user_stream_.find(user_id);
  if (it != user_to_user_stream_.end() && it->second) {
    room_to_user_streams_[room_id].insert(it->second);
    it->second->add_room(room_id);
  }
}

void Notifier::notify_replication() {
  replication_notifier_->notify_replication();
}

void Notifier::notify_user_joined_room(const std::string& event_id,
                                       const std::string& room_id) {
  std::vector<NewJoinInRoomCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    callbacks = new_join_in_room_callbacks_;
  }
  for (const auto& cb : callbacks) {
    try {
      cb(event_id, room_id);
    } catch (const std::exception&) {
      notifier_logger()->exception("Error in new_join_in_room callback");
    }
  }
}

void Notifier::notify_remote_server_up(const std::string& server) {
  std::shared_ptr<FederationSenderNotifierInterface> fed_sender;
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> fed_client;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    fed_sender = federation_sender_;
    fed_client = federation_client_;
  }

  if (fed_sender) {
    try {
      fed_sender->wake_destination(server);
    } catch (const std::exception&) {
      notifier_logger()->exception(
          "Error waking destination on federation sender: " + server);
    }
  }

  if (fed_client) {
    try {
      fed_client->wake_destination(server);
    } catch (const std::exception&) {
      notifier_logger()->exception(
          "Error waking destination on federation client: " + server);
    }
  }
}

void Notifier::notify_new_server_joined(const std::string& server,
                                        const std::string& room_id) {
  std::shared_ptr<FederationSenderNotifierInterface> fed_sender;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    fed_sender = federation_sender_;
  }
  if (fed_sender) {
    try {
      fed_sender->notify_new_server_joined(server, room_id);
    } catch (const std::exception&) {
      notifier_logger()->exception(
          "Error notifying federation sender of newly joined server " + server);
    }
  }
}

void Notifier::notify_lock_released(const std::string& instance_name,
                                    const std::string& lock_name,
                                    const std::string& lock_key) {
  std::vector<LockReleasedCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    callbacks = lock_released_callbacks_;
  }
  for (const auto& cb : callbacks) {
    try {
      cb(instance_name, lock_name, lock_key);
    } catch (const std::exception&) {
      notifier_logger()->exception("Error in lock_released callback");
    }
  }
}

std::size_t Notifier::listener_count() const {
  std::unordered_set<std::shared_ptr<_NotifierUserStream>> all_user_streams;
  std::vector<std::shared_ptr<_NotifierAppServiceStream>> all_as_streams;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& [room_id, streams] : room_to_user_streams_) {
      (void)room_id;
      all_user_streams.insert(streams.begin(), streams.end());
    }
    for (const auto& [user_id, stream] : user_to_user_stream_) {
      (void)user_id;
      all_user_streams.insert(stream);
    }
    all_as_streams.reserve(appservice_to_stream_.size());
    for (const auto& [as_id, stream] : appservice_to_stream_) {
      (void)as_id;
      all_as_streams.push_back(stream);
    }
  }

  std::size_t total = 0;
  for (const auto& stream : all_user_streams) {
    total += stream->count_listeners();
  }
  for (const auto& stream : all_as_streams) {
    total += stream->count_listeners();
  }
  return total;
}

std::size_t Notifier::tracked_user_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return user_to_user_stream_.size();
}

std::size_t Notifier::tracked_room_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return count(
      [](const auto& kv) { return !kv.second.empty(); }, room_to_user_streams_);
}

std::size_t Notifier::tracked_appservice_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return appservice_to_stream_.size();
}

bool Notifier::has_user_stream(const std::string& user_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return user_to_user_stream_.contains(user_id);
}

bool Notifier::is_user_listening_to_room(const std::string& user_id,
                                         const std::string& room_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = room_to_user_streams_.find(room_id);
  if (it == room_to_user_streams_.end()) {
    return false;
  }
  const auto user_it = user_to_user_stream_.find(user_id);
  if (user_it == user_to_user_stream_.end()) {
    return false;
  }
  return it->second.contains(user_it->second);
}

std::shared_ptr<_NotifierUserStream> Notifier::get_or_create_user_stream(
    const std::string& user_id,
    const std::optional<std::vector<std::string>>& room_ids) {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = user_to_user_stream_.find(user_id);
    if (it != user_to_user_stream_.end() && it->second) {
      return it->second;
    }
  }

  // Получаем текущий токен и список комнат пользователя строго вне mutex_.
  const pcp::types::StreamToken current_token =
      event_sources_->get_current_token();
  std::unordered_set<std::string> rooms;
  if (room_ids.has_value()) {
    rooms.insert(room_ids->begin(), room_ids->end());
  } else if (store_ && store_->roommember) {
    const auto db_rooms = store_->roommember->get_rooms_for_user(user_id);
    rooms.insert(db_rooms.begin(), db_rooms.end());
  }

  auto created = std::make_shared<_NotifierUserStream>(
      user_id, std::move(rooms), current_token, clock_->time_msec());

  std::lock_guard<std::mutex> lock(mutex_);
  auto [it, inserted] = user_to_user_stream_.try_emplace(user_id, created);
  if (!inserted) {
    return it->second;
  }

  const auto created_rooms = created->rooms();
  for (const auto& room : created_rooms) {
    room_to_user_streams_[room].insert(created);
  }
  return created;
}

void Notifier::remove_user_stream_locked(
    const std::shared_ptr<_NotifierUserStream>& stream) {
  if (!stream) {
    return;
  }
  const auto rooms = stream->rooms();
  for (const auto& room : rooms) {
    const auto room_it = room_to_user_streams_.find(room);
    if (room_it != room_to_user_streams_.end()) {
      room_it->second.erase(stream);
      if (room_it->second.empty()) {
        room_to_user_streams_.erase(room_it);
      }
    }
  }

  const auto user_it = user_to_user_stream_.find(stream->user_id());
  if (user_it != user_to_user_stream_.end() && user_it->second == stream) {
    user_to_user_stream_.erase(user_it);
  }
}

void Notifier::signal_stream_token_waiters() {
  {
    std::lock_guard<std::mutex> lock(stream_token_wait_mutex_);
    ++stream_token_wait_epoch_;
  }
  stream_token_wait_cv_.notify_all();
}

}  // namespace pcp
