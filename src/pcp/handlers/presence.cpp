#include "pcp/handlers/presence.hpp"

#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <stdexcept>

namespace pcp::handlers {

namespace {

// Возвращает логгер подсистемы присутствия (соответствует synapse.handlers.presence).
pcp::logging::LoggerPtr presence_logger() {
  return pcp::logging::get_logger("synapse.handlers.presence");
}

// Возвращает логгер маршрутизатора присутствия (synapse.events.presence_router).
pcp::logging::LoggerPtr router_logger() {
  return pcp::logging::get_logger("synapse.events.presence_router");
}

// Проверяет, принадлежит ли строковый MXID данному домену сервера.
[[nodiscard]] bool is_local_user_id(std::string_view user_id,
                                    std::string_view server_name) noexcept {
  try {
    return pcp::types::get_domain_from_id(user_id) == server_name;
  } catch (...) {
    return false;
  }
}

// Убеждается, что состояние присутствия допустимо с учётом флага MSC3026 (busy).
[[nodiscard]] bool is_allowed_presence_state(
    std::string_view state,
    bool msc3026_enabled) noexcept {
  if (state == pcp::api::PresenceState::OFFLINE ||
      state == pcp::api::PresenceState::UNAVAILABLE ||
      state == pcp::api::PresenceState::ONLINE) {
    return true;
  }
  if (msc3026_enabled && state == pcp::api::PresenceState::BUSY) {
    return true;
  }
  return false;
}

// Извлекает строку из SqlValue, если она представлена как std::string.
[[nodiscard]] std::optional<std::string> sql_value_as_string(
    const pcp::storage::SqlValue& val) {
  if (const auto* s = std::get_if<std::string>(&val)) {
    return *s;
  }
  return std::nullopt;
}

// Извлекает целое int64_t из SqlValue.
[[nodiscard]] std::int64_t sql_value_as_int64(
    const pcp::storage::SqlValue& val,
    std::int64_t fallback = 0) noexcept {
  if (const auto* i = std::get_if<std::int64_t>(&val)) {
    return *i;
  }
  if (const auto* b = std::get_if<bool>(&val)) {
    return *b ? 1 : 0;
  }
  return fallback;
}

// Извлекает bool из SqlValue.
[[nodiscard]] bool sql_value_as_bool(const pcp::storage::SqlValue& val,
                                     bool fallback = false) noexcept {
  if (const auto* b = std::get_if<bool>(&val)) {
    return *b;
  }
  if (const auto* i = std::get_if<std::int64_t>(&val)) {
    return *i != 0;
  }
  return fallback;
}

// Преобразует обобщённую ReplicationRow в PresenceStreamRow.
[[nodiscard]] std::optional<pcp::replication::tcp::PresenceStreamRow>
decode_presence_replication_row(const pcp::storage::ReplicationRow& row) {
  pcp::replication::tcp::PresenceStreamRow out;

  if (row.data.is_object() && row.data.contains("user_id")) {
    out.user_id = row.data.value("user_id", std::string{});
    out.state = row.data.value("state", std::string(pcp::api::PresenceState::OFFLINE));
    out.last_active_ts = row.data.value("last_active_ts", std::int64_t{0});
    out.last_federation_update_ts =
        row.data.value("last_federation_update_ts", std::int64_t{0});
    out.last_user_sync_ts = row.data.value("last_user_sync_ts", std::int64_t{0});
    if (row.data.contains("status_msg") && row.data["status_msg"].is_string()) {
      out.status_msg = row.data["status_msg"].get<std::string>();
    }
    out.currently_active = row.data.value("currently_active", false);
    if (!out.user_id.empty()) {
      return out;
    }
  }

  if (row.data.is_array() && row.data.size() >= 7) {
    if (row.data[0].is_string()) {
      out.user_id = row.data[0].get<std::string>();
    }
    if (row.data[1].is_string()) {
      out.state = row.data[1].get<std::string>();
    }
    if (row.data[2].is_number_integer()) {
      out.last_active_ts = row.data[2].get<std::int64_t>();
    }
    if (row.data[3].is_number_integer()) {
      out.last_federation_update_ts = row.data[3].get<std::int64_t>();
    }
    if (row.data[4].is_number_integer()) {
      out.last_user_sync_ts = row.data[4].get<std::int64_t>();
    }
    if (row.data[5].is_string()) {
      out.status_msg = row.data[5].get<std::string>();
    }
    if (row.data[6].is_boolean()) {
      out.currently_active = row.data[6].get<bool>();
    } else if (row.data[6].is_number_integer()) {
      out.currently_active = row.data[6].get<std::int64_t>() != 0;
    }
    if (!out.user_id.empty()) {
      return out;
    }
  }

  if (row.values.size() >= 7) {
    auto uid = sql_value_as_string(row.values[0]);
    auto st = sql_value_as_string(row.values[1]);
    if (uid.has_value() && !uid->empty()) {
      out.user_id = std::move(*uid);
      out.state = st.value_or(std::string(pcp::api::PresenceState::OFFLINE));
      out.last_active_ts = sql_value_as_int64(row.values[2]);
      out.last_federation_update_ts = sql_value_as_int64(row.values[3]);
      out.last_user_sync_ts = sql_value_as_int64(row.values[4]);
      out.status_msg = sql_value_as_string(row.values[5]);
      out.currently_active = sql_value_as_bool(row.values[6]);
      return out;
    }
  }

  return std::nullopt;
}

// Преобразует обобщённую ReplicationRow в PresenceFederationStreamRow.
[[nodiscard]] std::optional<pcp::replication::tcp::PresenceFederationStreamRow>
decode_presence_federation_replication_row(
    const pcp::storage::ReplicationRow& row) {
  pcp::replication::tcp::PresenceFederationStreamRow out;

  if (row.data.is_object() && row.data.contains("destination") &&
      row.data.contains("user_id")) {
    out.destination = row.data.value("destination", std::string{});
    out.user_id = row.data.value("user_id", std::string{});
    if (!out.destination.empty() && !out.user_id.empty()) {
      return out;
    }
  }

  if (row.data.is_array() && row.data.size() >= 2 && row.data[0].is_string() &&
      row.data[1].is_string()) {
    out.destination = row.data[0].get<std::string>();
    out.user_id = row.data[1].get<std::string>();
    if (!out.destination.empty() && !out.user_id.empty()) {
      return out;
    }
  }

  if (row.values.size() >= 2) {
    auto dest = sql_value_as_string(row.values[0]);
    auto uid = sql_value_as_string(row.values[1]);
    if (dest.has_value() && uid.has_value() && !dest->empty() &&
        !uid->empty()) {
      out.destination = std::move(*dest);
      out.user_id = std::move(*uid);
      return out;
    }
  }

  return std::nullopt;
}

// Преобразует PresenceStreamRow в UserPresenceState.
[[nodiscard]] pcp::api::UserPresenceState state_from_stream_row(
    const pcp::replication::tcp::PresenceStreamRow& row) {
  pcp::api::UserPresenceState s;
  s.user_id = row.user_id;
  s.state = row.state;
  s.last_active_ts = row.last_active_ts;
  s.last_federation_update_ts = row.last_federation_update_ts;
  s.last_user_sync_ts = row.last_user_sync_ts;
  s.status_msg = row.status_msg;
  s.currently_active = row.currently_active;
  return s;
}

}  // namespace

// ============================================================================
// Метрики Prometheus подсистемы присутствия (синглтоны Мейерса без SIOF)
// ============================================================================

pcp::metrics::Counter& presence_notified_users_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_presence_notified_users",
      "Number of users notified of presence updates",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& presence_stream_updates_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_presence_stream_updates",
      "Number of presence updates persisted to the presence stream",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& presence_federation_updates_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_presence_federation_updates",
      "Number of outgoing presence updates sent over federation",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& presence_state_updates_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_presence_state_updates",
      "Number of presence state updates processed",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& presence_incoming_updates_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_presence_incoming_updates",
      "Number of incoming federation presence updates processed",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::LaterGauge& presence_user_to_current_state_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_handlers_presence_user_to_current_state",
      "Number of users tracked in current presence state map",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& presence_user_to_device_states_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_handlers_presence_user_to_device_states",
      "Number of users with per-device presence states",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& presence_user_syncing_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_handlers_presence_user_syncing",
      "Number of currently syncing user devices",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& presence_unpersisted_users_changes_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_handlers_presence_unpersisted_users_changes",
      "Number of users with unpersisted presence changes",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& presence_wheel_timer_size_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_handlers_presence_wheel_timer_size",
      "Number of entries in the presence idle wheel timer",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& presence_federation_queue_size_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_handlers_presence_federation_queue_size",
      "Number of entries in the presence federation replication queue",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

// ============================================================================
// PresenceRouter (перевод synapse/events/presence_router.py)
// ============================================================================

PresenceRouter::PresenceRouter(
    std::shared_ptr<pcp::storage::main::DataStore> store,
    const pcp::config::HomeServerConfig& config,
    std::string server_name)
    : server_name_(server_name.empty() ? config.server.server_name
                                       : std::move(server_name)) {
  (void)store;
}

void PresenceRouter::register_presence_router_callbacks(
    GetUsersForStatesCallback get_users_for_states_cb,
    GetInterestedUsersCallback get_interested_users_cb) {
  // В upstream synapse/events/presence_router.py оба колбэка должны быть
  // зарегистрированы одновременно (либо оба пустые).
  const bool has_states_cb = static_cast<bool>(get_users_for_states_cb);
  const bool has_interested_cb = static_cast<bool>(get_interested_users_cb);
  if (has_states_cb != has_interested_cb) {
    throw std::invalid_argument(
        "PresenceRouter requires both get_users_for_states and "
        "get_interested_users callbacks to be provided together");
  }

  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  if (get_users_for_states_cb_ && has_states_cb) {
    router_logger()->warning(
        "Overwriting previously registered presence router callbacks");
  }
  get_users_for_states_cb_ = std::move(get_users_for_states_cb);
  get_interested_users_cb_ = std::move(get_interested_users_cb);
}

bool PresenceRouter::has_custom_callbacks() const noexcept {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  return static_cast<bool>(get_users_for_states_cb_);
}

bool PresenceRouter::is_mine_id(std::string_view user_id) const noexcept {
  return is_local_user_id(user_id, server_name_);
}

std::unordered_map<std::string, std::vector<pcp::api::UserPresenceState>>
PresenceRouter::get_users_for_states(
    const std::vector<pcp::api::UserPresenceState>& states) {
  std::unordered_map<std::string, std::vector<pcp::api::UserPresenceState>>
      destination_users;

  if (states.empty()) {
    return destination_users;
  }

  GetUsersForStatesCallback custom_cb;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    custom_cb = get_users_for_states_cb_;
  }

  if (custom_cb) {
    try {
      destination_users = custom_cb(states);
    } catch (const std::exception& e) {
      router_logger()->error(
          std::string("PresenceRouter get_users_for_states callback failed: ") +
          e.what());
    }
  }

  // Пользователи всегда должны получать собственные обновления присутствия,
  // если они локальны для этого домашнего сервера (exact upstream behaviour).
  for (const auto& state : states) {
    if (!is_mine_id(state.user_id)) {
      continue;
    }
    auto& list = destination_users[state.user_id];
    bool already_present = false;
    for (const auto& existing : list) {
      if (existing.user_id == state.user_id) {
        already_present = true;
        break;
      }
    }
    if (!already_present) {
      list.push_back(state);
    }
  }

  return destination_users;
}

pcp::streams::PresenceRouterResult PresenceRouter::get_interested_users(
    const std::string& user_id) {
  GetInterestedUsersCallback custom_cb;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    custom_cb = get_interested_users_cb_;
  }

  pcp::streams::PresenceRouterResult result;
  if (custom_cb) {
    try {
      result = custom_cb(user_id);
      if (result.all_users) {
        return result;
      }
    } catch (const std::exception& e) {
      router_logger()->error(
          std::string("PresenceRouter get_interested_users callback failed: ") +
          e.what());
    }
  }

  // По умолчанию добавляем самого пользователя (а участники общих комнат
  // добавляются вызывающим кодом или через DataStore при запросе состояния).
  if (!result.all_users) {
    result.users.insert(user_id);
  }
  return result;
}

// ============================================================================
// PresenceIdleTimer
// ============================================================================

PresenceIdleTimer::PresenceIdleTimer()
    : config_{}, timer_(config_.bucket_size_ms) {}

PresenceIdleTimer::PresenceIdleTimer(Config cfg)
    : config_(cfg), timer_(cfg.bucket_size_ms) {}

void PresenceIdleTimer::schedule_for_state(
    const pcp::api::UserPresenceState& state,
    bool is_mine,
    std::int64_t now_ms) {
  if (is_mine) {
    if (state.state == pcp::api::PresenceState::ONLINE) {
      // Переход online -> unavailable при отсутствии активности в течение idle_timeout.
      timer_.insert(now_ms, state.user_id,
                    state.last_active_ts + config_.idle_timeout_ms);
      // Переход online -> offline, если давно не было /sync.
      timer_.insert(now_ms, state.user_id,
                    state.last_user_sync_ts + config_.sync_online_timeout_ms);
      // Сброс currently_active спустя idle_timeout (если ранее был true).
      if (state.currently_active) {
        timer_.insert(now_ms, state.user_id,
                      state.last_active_ts + config_.idle_timeout_ms);
      }
    } else if (state.state == pcp::api::PresenceState::UNAVAILABLE) {
      // Переход unavailable -> offline при отсутствии /sync.
      timer_.insert(now_ms, state.user_id,
                    state.last_user_sync_ts + config_.sync_online_timeout_ms);
    } else if (state.state == pcp::api::PresenceState::BUSY) {
      // Пользователь в BUSY переходит в offline спустя 24 часа без /sync.
      timer_.insert(now_ms, state.user_id,
                    state.last_user_sync_ts + config_.busy_online_timeout_ms);
    }

    // Периодический федеративный пинг для не-offline локальных пользователей.
    if (state.state != pcp::api::PresenceState::OFFLINE) {
      timer_.insert(
          now_ms, state.user_id,
          state.last_federation_update_ts + config_.federation_ping_interval_ms);
    }
  } else {
    // Для удалённого пользователя — переход в offline при отсутствии обновлений
    // по федерации в течение FEDERATION_TIMEOUT (30 минут).
    if (state.state != pcp::api::PresenceState::OFFLINE) {
      timer_.insert(
          now_ms, state.user_id,
          state.last_federation_update_ts + config_.federation_timeout_ms);
    }
    // Если удалённый пользователь онлайн и currently_active — проверяем idle.
    if (state.state == pcp::api::PresenceState::ONLINE &&
        state.currently_active) {
      timer_.insert(now_ms, state.user_id,
                    state.last_active_ts + config_.idle_timeout_ms);
    }
  }
}

void PresenceIdleTimer::insert(std::int64_t now_ms,
                               const std::string& user_id,
                               std::int64_t then_ms) {
  timer_.insert(now_ms, user_id, then_ms);
}

std::vector<std::string> PresenceIdleTimer::fetch(std::int64_t now_ms) {
  return timer_.fetch(now_ms);
}

std::size_t PresenceIdleTimer::size() const noexcept { return timer_.size(); }

bool PresenceIdleTimer::empty() const noexcept { return timer_.empty(); }

void PresenceIdleTimer::clear() noexcept { timer_.clear(); }

// ============================================================================
// Чистые функции конечного автомата присутствия (synapse/handlers/presence.py)
// ============================================================================

bool should_notify(const pcp::api::UserPresenceState& old_state,
                   const pcp::api::UserPresenceState& new_state,
                   std::int64_t last_active_granularity) noexcept {
  if (old_state == new_state) {
    return false;
  }

  // Любое изменение статуса, status_msg или currently_active требует уведомления.
  if (old_state.state != new_state.state ||
      old_state.status_msg != new_state.status_msg ||
      old_state.currently_active != new_state.currently_active) {
    return true;
  }

  // Если пользователь был offline и остался offline, смена last_active_ts не рассылается.
  if (new_state.state == pcp::api::PresenceState::OFFLINE) {
    return false;
  }

  // Если last_active_ts продвинулся хотя бы на last_active_granularity, уведомляем.
  if (new_state.last_active_ts - old_state.last_active_ts >=
      last_active_granularity) {
    return true;
  }

  // Федеративный пинг (обновилось last_federation_update_ts).
  if (new_state.last_federation_update_ts !=
      old_state.last_federation_update_ts) {
    return true;
  }

  return false;
}

std::optional<pcp::api::UserPresenceState> handle_timeout(
    const pcp::api::UserPresenceState& state,
    bool is_mine,
    const std::unordered_set<std::string>& syncing_user_ids,
    std::int64_t now,
    std::int64_t sync_online_timeout,
    std::int64_t idle_timeout) {
  if (state.state == pcp::api::PresenceState::OFFLINE) {
    return std::nullopt;
  }

  pcp::api::UserPresenceState updated = state;
  bool changed = false;

  if (is_mine) {
    const bool is_syncing = syncing_user_ids.contains(state.user_id);

    if (state.state == pcp::api::PresenceState::BUSY) {
      // Пользователь в статусе BUSY уходит в OFFLINE только через 24 часа без sync.
      if (!is_syncing && now - state.last_user_sync_ts > BUSY_ONLINE_TIMEOUT) {
        updated.state = std::string(pcp::api::PresenceState::OFFLINE);
        updated.currently_active = false;
        changed = true;
      }
    } else if (state.state == pcp::api::PresenceState::ONLINE) {
      if (!is_syncing && now - state.last_user_sync_ts > sync_online_timeout) {
        // Клиент перестал делать /sync дольше sync_online_timeout -> OFFLINE.
        updated.state = std::string(pcp::api::PresenceState::OFFLINE);
        updated.currently_active = false;
        changed = true;
      } else if (now - state.last_active_ts > idle_timeout) {
        // Пользователь синхронизируется, но не проявлял активности дольше idle_timeout.
        updated.state = std::string(pcp::api::PresenceState::UNAVAILABLE);
        updated.currently_active = false;
        changed = true;
      }
    } else if (state.state == pcp::api::PresenceState::UNAVAILABLE) {
      if (!is_syncing && now - state.last_user_sync_ts > sync_online_timeout) {
        updated.state = std::string(pcp::api::PresenceState::OFFLINE);
        updated.currently_active = false;
        changed = true;
      }
    }

    // Периодический федеративный пинг для не-offline локального пользователя.
    if (updated.state != pcp::api::PresenceState::OFFLINE &&
        now - updated.last_federation_update_ts > FEDERATION_PING_INTERVAL) {
      updated.last_federation_update_ts = now;
      changed = true;
    }
  } else {
    // Удалённый пользователь: таймаут федерации (30 минут без обновлений) -> OFFLINE.
    if (now - state.last_federation_update_ts > FEDERATION_TIMEOUT) {
      updated.state = std::string(pcp::api::PresenceState::OFFLINE);
      updated.currently_active = false;
      changed = true;
    } else if (state.state == pcp::api::PresenceState::ONLINE &&
               state.currently_active &&
               now - state.last_active_ts > idle_timeout) {
      updated.currently_active = false;
      changed = true;
    }
  }

  if (!changed) {
    return std::nullopt;
  }
  return updated;
}

std::vector<pcp::api::UserPresenceState> handle_timeouts(
    const std::vector<pcp::api::UserPresenceState>& user_states,
    const std::function<bool(std::string_view)>& is_mine_fn,
    const std::unordered_set<std::string>& syncing_user_ids,
    std::int64_t now,
    std::int64_t sync_online_timeout,
    std::int64_t idle_timeout) {
  std::vector<pcp::api::UserPresenceState> changes;
  changes.reserve(user_states.size());

  for (const auto& state : user_states) {
    const bool mine = is_mine_fn ? is_mine_fn(state.user_id) : false;
    auto updated = handle_timeout(state, mine, syncing_user_ids, now,
                                  sync_online_timeout, idle_timeout);
    if (updated.has_value()) {
      changes.push_back(std::move(*updated));
    }
  }
  return changes;
}

std::pair<pcp::api::UserPresenceState, bool> handle_update(
    const pcp::api::UserPresenceState& prev_state,
    const pcp::api::UserPresenceState& new_state,
    bool is_mine,
    pcp::util::WheelTimer<std::string>& wheel_timer,
    std::int64_t now,
    std::int64_t sync_online_timeout,
    std::int64_t idle_timeout,
    std::int64_t last_active_granularity) {
  pcp::api::UserPresenceState result = new_state;

  // Нормализация currently_active в зависимости от состояния и давности активности.
  if (result.state == pcp::api::PresenceState::ONLINE) {
    if (is_mine) {
      // Локальный пользователь считается currently_active, если активен в пределах idle_timeout.
      result.currently_active = (now - result.last_active_ts < idle_timeout);
    } else if (result.currently_active &&
               now - result.last_active_ts >= idle_timeout) {
      result.currently_active = false;
    }
  } else {
    result.currently_active = false;
  }

  // Если перешли в online/unavailable/busy и last_federation_update_ts == 0,
  // инициализируем метку федерации текущим временем (для локальных пользователей).
  if (is_mine && result.state != pcp::api::PresenceState::OFFLINE &&
      result.last_federation_update_ts == 0) {
    result.last_federation_update_ts = now;
  }

  const bool notify =
      should_notify(prev_state, result, last_active_granularity);

  // Обновляем last_federation_update_ts при реальной отправке локального обновления.
  if (is_mine && notify && result.state != pcp::api::PresenceState::OFFLINE) {
    result.last_federation_update_ts = now;
  }

  // Планируем следующие проверки переходов в WheelTimer.
  if (is_mine) {
    if (result.state == pcp::api::PresenceState::ONLINE) {
      wheel_timer.insert(now, result.user_id,
                         result.last_active_ts + idle_timeout);
      wheel_timer.insert(now, result.user_id,
                         result.last_user_sync_ts + sync_online_timeout);
    } else if (result.state == pcp::api::PresenceState::UNAVAILABLE) {
      wheel_timer.insert(now, result.user_id,
                         result.last_user_sync_ts + sync_online_timeout);
    } else if (result.state == pcp::api::PresenceState::BUSY) {
      wheel_timer.insert(now, result.user_id,
                         result.last_user_sync_ts + BUSY_ONLINE_TIMEOUT);
    }
    if (result.state != pcp::api::PresenceState::OFFLINE) {
      wheel_timer.insert(now, result.user_id,
                         result.last_federation_update_ts +
                             FEDERATION_PING_INTERVAL);
    }
  } else {
    if (result.state != pcp::api::PresenceState::OFFLINE) {
      wheel_timer.insert(now, result.user_id,
                         result.last_federation_update_ts + FEDERATION_TIMEOUT);
    }
    if (result.state == pcp::api::PresenceState::ONLINE &&
        result.currently_active) {
      wheel_timer.insert(now, result.user_id,
                         result.last_active_ts + idle_timeout);
    }
  }

  return {std::move(result), notify};
}

std::pair<pcp::api::UserPresenceState, bool> handle_update(
    const pcp::api::UserPresenceState& prev_state,
    const pcp::api::UserPresenceState& new_state,
    bool is_mine,
    PresenceIdleTimer& idle_timer,
    std::int64_t now) {
  return handle_update(prev_state, new_state, is_mine, idle_timer.raw_timer(),
                       now, idle_timer.config().sync_online_timeout_ms,
                       idle_timer.config().idle_timeout_ms,
                       idle_timer.config().last_active_granularity_ms);
}

pcp::api::UserPresenceState combine_device_states(
    const std::string& user_id,
    const std::unordered_map<std::optional<std::string>,
                             pcp::api::UserDevicePresenceState>& device_states,
    const pcp::api::UserPresenceState& prev_user_state,
    std::int64_t now,
    std::int64_t sync_online_timeout,
    std::int64_t idle_timeout) {
  pcp::api::UserPresenceState combined = prev_user_state;
  combined.user_id = user_id;

  if (device_states.empty()) {
    combined.state = std::string(pcp::api::PresenceState::OFFLINE);
    combined.currently_active = false;
    return combined;
  }

  std::string best_state = std::string(pcp::api::PresenceState::OFFLINE);
  int best_priority = pcp::api::presence_state_priority(best_state);
  std::int64_t max_last_active_ts = prev_user_state.last_active_ts;
  std::int64_t max_last_sync_ts = prev_user_state.last_user_sync_ts;

  for (const auto& [dev_id, dev] : device_states) {
    max_last_active_ts = std::max(max_last_active_ts, dev.last_active_ts);
    max_last_sync_ts = std::max(max_last_sync_ts, dev.last_sync_ts);

    // Определяем эффективное состояние устройства с учётом таймаутов.
    std::string effective = dev.state;
    if (effective == pcp::api::PresenceState::ONLINE) {
      if (dev.last_sync_ts > 0 && now - dev.last_sync_ts > sync_online_timeout &&
          now - dev.last_active_ts > sync_online_timeout) {
        effective = std::string(pcp::api::PresenceState::OFFLINE);
      } else if (dev.last_active_ts > 0 &&
                 now - dev.last_active_ts > idle_timeout) {
        effective = std::string(pcp::api::PresenceState::UNAVAILABLE);
      }
    } else if (effective == pcp::api::PresenceState::UNAVAILABLE) {
      if (dev.last_sync_ts > 0 && now - dev.last_sync_ts > sync_online_timeout &&
          now - dev.last_active_ts > sync_online_timeout) {
        effective = std::string(pcp::api::PresenceState::OFFLINE);
      }
    } else if (effective == pcp::api::PresenceState::BUSY) {
      if (dev.last_sync_ts > 0 && now - dev.last_sync_ts > BUSY_ONLINE_TIMEOUT &&
          now - dev.last_active_ts > BUSY_ONLINE_TIMEOUT) {
        effective = std::string(pcp::api::PresenceState::OFFLINE);
      }
    }

    const int prio = pcp::api::presence_state_priority(effective);
    if (prio > best_priority) {
      best_priority = prio;
      best_state = std::move(effective);
    }
  }

  combined.state = std::move(best_state);
  combined.last_active_ts = max_last_active_ts;
  combined.last_user_sync_ts = max_last_sync_ts;
  combined.currently_active =
      (combined.state == pcp::api::PresenceState::ONLINE &&
       max_last_active_ts > 0 && (now - max_last_active_ts < idle_timeout));

  return combined;
}

InterestedParties get_interested_parties(
    pcp::storage::main::DataStore& store,
    pcp::streams::PresenceRouterInterface* presence_router,
    const std::vector<pcp::api::UserPresenceState>& states,
    std::string_view server_name,
    const std::set<std::string>& rooms_to_exclude_from_presence) {
  InterestedParties parties;
  if (states.empty()) {
    return parties;
  }

  std::vector<std::string> user_ids;
  user_ids.reserve(states.size());
  for (const auto& state : states) {
    user_ids.push_back(state.user_id);
    // Локальные пользователи всегда должны получать собственные обновления.
    if (is_local_user_id(state.user_id, server_name)) {
      parties.users.insert(state.user_id);
    }
  }

  // 1. Комнаты, в которых состоят пользователи из states (кроме исключённых).
  if (store.roommember) {
    auto rooms_by_user = store.roommember->get_rooms_for_users(user_ids);
    for (const auto& [uid, rooms] : rooms_by_user) {
      for (const auto& room_id : rooms) {
        if (!rooms_to_exclude_from_presence.contains(room_id)) {
          parties.room_ids.insert(room_id);
        }
      }
    }
  }

  // 2. Дополнительные получатели, вычисленные через PresenceRouter (модульные хуки).
  if (presence_router != nullptr) {
    auto routed = presence_router->get_users_for_states(states);
    for (const auto& [dest_user_id, dest_states] : routed) {
      if (!dest_states.empty()) {
        parties.users.insert(dest_user_id);
      }
    }
  }

  return parties;
}

std::set<std::string> get_interested_remotes(
    pcp::storage::main::DataStore& store,
    pcp::storage::controllers::StateStorageController* state_controller,
    const std::vector<pcp::api::UserPresenceState>& states,
    std::string_view server_name,
    const std::set<std::string>& rooms_to_exclude_from_presence) {
  std::set<std::string> hosts;
  if (states.empty() || !store.roommember) {
    return hosts;
  }

  // Собираем комнаты только для локальных пользователей.
  std::vector<std::string> local_user_ids;
  for (const auto& state : states) {
    if (is_local_user_id(state.user_id, server_name)) {
      local_user_ids.push_back(state.user_id);
    }
  }
  if (local_user_ids.empty()) {
    return hosts;
  }

  auto rooms_by_user = store.roommember->get_rooms_for_users(local_user_ids);
  std::set<std::string> unique_rooms;
  for (const auto& [uid, rooms] : rooms_by_user) {
    for (const auto& room_id : rooms) {
      if (!rooms_to_exclude_from_presence.contains(room_id)) {
        unique_rooms.insert(room_id);
      }
    }
  }

  for (const auto& room_id : unique_rooms) {
    std::set<std::string> room_hosts;
    if (state_controller != nullptr) {
      room_hosts = state_controller->get_current_hosts_in_room(room_id);
    } else {
      room_hosts = store.roommember->get_current_hosts_in_room(room_id);
    }
    for (const auto& host : room_hosts) {
      if (host != server_name) {
        hosts.insert(host);
      }
    }
  }

  return hosts;
}

// ============================================================================
// PresenceFederationQueue
// ============================================================================

PresenceFederationQueue::PresenceFederationQueue(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<pcp::Notifier> notifier,
    std::shared_ptr<pcp::federation::AbstractFederationSender>
        federation_sender,
    std::string homeserver_instance_id,
    bool start_background_tasks)
    : clock_(clock),
      store_(std::move(store)),
      notifier_(std::move(notifier)),
      federation_sender_(std::move(federation_sender)),
      server_name_(config.server.server_name),
      homeserver_instance_id_(std::move(homeserver_instance_id)),
      send_federation_(config.worker.send_federation),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  if (!homeserver_instance_id_.empty()) {
    auto alive = alive_;
    presence_federation_queue_size_gauge().register_hook(
        homeserver_instance_id_,
        [this, alive]() -> pcp::metrics::LaterGauge::HookResult {
          if (!alive->load(std::memory_order_acquire)) {
            return pcp::metrics::LaterGauge::LabeledValues{};
          }
          return pcp::metrics::LaterGauge::LabeledValues{
              {{server_name_}, static_cast<double>(queue_size())}};
        });
  }

  if (start_background_tasks && !send_federation_) {
    auto alive = alive_;
    clear_loop_ = clock_.looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          clear_queue();
        },
        std::chrono::milliseconds(PRESENCE_FEDERATION_QUEUE_CLEAR_INTERVAL_MS));
  }
}

PresenceFederationQueue::~PresenceFederationQueue() { shutdown(); }

void PresenceFederationQueue::shutdown() {
  if (!alive_->exchange(false, std::memory_order_acq_rel)) {
    return;
  }
  if (clear_loop_) {
    clear_loop_->stop();
    clear_loop_.reset();
  }
  if (!homeserver_instance_id_.empty()) {
    presence_federation_queue_size_gauge()
        .unregister_hooks_for_homeserver_instance_id(homeserver_instance_id_);
  }
}

void PresenceFederationQueue::send_presence_to_destinations(
    const std::vector<pcp::api::UserPresenceState>& states,
    const std::vector<std::string>& destinations) {
  if (states.empty() || destinations.empty()) {
    return;
  }

  if (send_federation_) {
    if (federation_sender_) {
      presence_federation_updates_counter()
          .labels(pcp::metrics::LabelValues{server_name_})
          .inc(static_cast<double>(states.size() * destinations.size()));
      federation_sender_->send_presence_to_destinations(states, destinations);
    }
    return;
  }

  // На инстансах без send_federation складываем пары (destination, user_id) в
  // кольцевую очередь репликации потока presence_federation и будим репликацию.
  const std::int64_t now_ms = clock_.time_msec();
  {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& dest : destinations) {
      for (const auto& state : states) {
        const std::int64_t stream_id = next_id_++;
        queue_.push_back(QueueItem{
            .stream_id = stream_id,
            .timestamp_ms = now_ms,
            .destination = dest,
            .user_id = state.user_id,
        });
      }
    }
  }

  if (notifier_) {
    notifier_->on_new_replication_data();
  }
}

std::int64_t PresenceFederationQueue::get_current_token() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return next_id_ - 1;
}

PresenceFederationQueue::ReplicationRowsResult
PresenceFederationQueue::get_replication_rows(
    std::int64_t from_token,
    std::int64_t to_token,
    std::size_t target_row_count) const {
  ReplicationRowsResult result;
  std::lock_guard<std::mutex> lock(mutex_);

  const std::int64_t latest = next_id_ - 1;
  result.current_token = std::min(to_token, latest);
  if (from_token >= result.current_token) {
    return result;
  }

  for (const auto& item : queue_) {
    if (item.stream_id <= from_token) {
      continue;
    }
    if (item.stream_id > to_token) {
      break;
    }
    result.rows.emplace_back(
        item.stream_id,
        pcp::replication::tcp::PresenceFederationStreamRow{
            .destination = item.destination,
            .user_id = item.user_id,
        });
    if (target_row_count > 0 && result.rows.size() >= target_row_count) {
      result.current_token = item.stream_id;
      result.limited = (item.stream_id < std::min(to_token, latest));
      break;
    }
  }

  return result;
}

void PresenceFederationQueue::process_replication_rows(
    const std::vector<pcp::replication::tcp::PresenceFederationStreamRow>&
        rows) {
  if (!send_federation_ || !federation_sender_ || rows.empty() || !store_ ||
      !store_->presence) {
    return;
  }

  // Группируем по user_id -> список destinations (аналог presence.py).
  std::map<std::string, std::set<std::string>> destinations_by_user;
  std::vector<std::string> unique_users;
  for (const auto& row : rows) {
    auto [it, inserted] = destinations_by_user.try_emplace(row.user_id);
    if (inserted) {
      unique_users.push_back(row.user_id);
    }
    it->second.insert(row.destination);
  }

  auto states_map = store_->presence->get_presence_for_users(unique_users);

  // Группируем по одинаковому набору серверов назначения или отправляем по пользователям.
  std::map<std::string, std::vector<pcp::api::UserPresenceState>>
      states_by_destination;
  for (const auto& [user_id, dests] : destinations_by_user) {
    auto it = states_map.find(user_id);
    const pcp::api::UserPresenceState state =
        (it != states_map.end())
            ? it->second
            : pcp::api::UserPresenceState::default_state(user_id);
    for (const auto& dest : dests) {
      if (dest == server_name_) {
        continue;
      }
      states_by_destination[dest].push_back(state);
    }
  }

  for (const auto& [dest, states] : states_by_destination) {
    if (!states.empty()) {
      presence_federation_updates_counter()
          .labels(pcp::metrics::LabelValues{server_name_})
          .inc(static_cast<double>(states.size()));
      federation_sender_->send_presence_to_destinations(states, {dest});
    }
  }
}

void PresenceFederationQueue::clear_queue() {
  const std::int64_t cutoff =
      clock_.time_msec() - PRESENCE_FEDERATION_QUEUE_KEEP_MS;
  std::lock_guard<std::mutex> lock(mutex_);
  while (!queue_.empty() && queue_.front().timestamp_ms < cutoff) {
    queue_.pop_front();
  }
}

std::size_t PresenceFederationQueue::queue_size() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return queue_.size();
}

// ============================================================================
// BasePresenceHandler
// ============================================================================

BasePresenceHandler::SyncGuard::~SyncGuard() noexcept { release(); }

BasePresenceHandler::SyncGuard& BasePresenceHandler::SyncGuard::operator=(
    SyncGuard&& other) noexcept {
  if (this != &other) {
    release();
    on_exit_ = std::exchange(other.on_exit_, nullptr);
  }
  return *this;
}

void BasePresenceHandler::SyncGuard::release() noexcept {
  if (on_exit_) {
    auto fn = std::exchange(on_exit_, nullptr);
    try {
      fn();
    } catch (const std::exception& e) {
      presence_logger()->error(
          std::string("Exception in SyncGuard cleanup: ") + e.what());
    } catch (...) {
      presence_logger()->error("Unknown exception in SyncGuard cleanup");
    }
  }
}

BasePresenceHandler::BasePresenceHandler(PresenceHandlerDependencies deps)
    : config_([&deps]() -> const pcp::config::HomeServerConfig& {
        if (deps.config == nullptr) {
          throw std::invalid_argument(
              "BasePresenceHandler requires non-null HomeServerConfig");
        }
        return *deps.config;
      }()),
      clock_([&deps]() -> pcp::util::Clock& {
        if (deps.clock == nullptr) {
          throw std::invalid_argument(
              "BasePresenceHandler requires non-null Clock");
        }
        return *deps.clock;
      }()),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      notifier_(std::move(deps.notifier)),
      federation_sender_(std::move(deps.federation_sender)),
      federation_registry_(std::move(deps.federation_registry)),
      replication_command_handler_(std::move(deps.replication_command_handler)),
      presence_router_(
          deps.presence_router
              ? std::move(deps.presence_router)
              : std::make_shared<PresenceRouter>(store_, config_)),
      replication_runtime_(
          deps.replication_runtime.has_value()
              ? std::move(*deps.replication_runtime)
              : pcp::replication::http::ReplicationRuntime::from_config(
                    config_, clock_)),
      server_name_(config_.server.server_name),
      instance_name_(deps.instance_name.empty() ? config_.worker.instance_name
                                                : std::move(deps.instance_name)),
      homeserver_instance_id_(
          deps.homeserver_instance_id.empty()
              ? (store_ ? store_->homeserver_instance_id() : instance_name_)
              : std::move(deps.homeserver_instance_id)),
      presence_enabled_(config_.server.presence_enabled),
      track_presence_(config_.server.track_presence),
      start_background_tasks_(deps.start_background_tasks),
      last_active_granularity_(config_.server.presence_last_active_granularity),
      sync_online_timeout_(config_.server.presence_sync_online_timeout),
      idle_timeout_(config_.server.presence_idle_timeout),
      rooms_to_exclude_from_presence_(
          config_.server.rooms_to_exclude_from_presence.begin(),
          config_.server.rooms_to_exclude_from_presence.end()),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  federation_queue_ = std::make_unique<PresenceFederationQueue>(
      config_, clock_, store_, notifier_, federation_sender_,
      homeserver_instance_id_, start_background_tasks_);
}

BasePresenceHandler::~BasePresenceHandler() { shutdown(); }

void BasePresenceHandler::shutdown() {
  alive_->store(false, std::memory_order_release);
  if (federation_queue_) {
    federation_queue_->shutdown();
  }
}

bool BasePresenceHandler::is_mine(
    const pcp::types::UserID& user) const noexcept {
  return user.domain == server_name_;
}

bool BasePresenceHandler::is_mine_id(std::string_view user_id) const noexcept {
  return is_local_user_id(user_id, server_name_);
}

BasePresenceHandler::ParsedPresenceInput
BasePresenceHandler::parse_and_validate_state(const pcp::Json& state) const {
  if (!state.is_object()) {
    throw pcp::api::SynapseError(
        400, "Presence state must be a JSON object", pcp::api::Codes::BAD_JSON);
  }

  if (!state.contains("presence") || !state["presence"].is_string()) {
    throw pcp::api::SynapseError(
        400, "Missing or invalid 'presence' field", pcp::api::Codes::INVALID_PARAM);
  }

  ParsedPresenceInput parsed;
  parsed.presence = state["presence"].get<std::string>();

  if (!is_allowed_presence_state(parsed.presence,
                                 config_.experimental.msc3026_enabled)) {
    throw pcp::api::SynapseError(
        400, "Invalid presence state: " + parsed.presence,
        pcp::api::Codes::INVALID_PARAM);
  }

  if (state.contains("status_msg")) {
    const auto& sm = state["status_msg"];
    if (sm.is_null()) {
      parsed.status_msg = std::optional<std::string>{std::nullopt};
    } else if (sm.is_string()) {
      parsed.status_msg = std::optional<std::string>{sm.get<std::string>()};
    } else {
      throw pcp::api::SynapseError(
          400, "status_msg must be a string.", pcp::api::Codes::INVALID_PARAM);
    }
  }

  return parsed;
}

pcp::Json BasePresenceHandler::get_state(const pcp::types::UserID& target_user,
                                         bool state,
                                         bool as_event) {
  auto results = get_states({target_user.to_string()}, state, as_event);
  auto it = results.find(target_user.to_string());
  if (it != results.end()) {
    return it->second;
  }
  const auto def =
      pcp::api::UserPresenceState::default_state(target_user.to_string());
  const std::int64_t now_ms = clock_.time_msec();
  if (as_event) {
    return pcp::api::format_user_presence_event(def, now_ms);
  }
  return pcp::api::format_user_presence_state(def, now_ms, false);
}

std::map<std::string, pcp::Json> BasePresenceHandler::get_states(
    const std::vector<std::string>& target_users,
    bool state,
    bool as_event) {
  (void)state;
  auto current_states = current_state_for_users(target_users);
  const std::int64_t now_ms = clock_.time_msec();

  std::map<std::string, pcp::Json> formatted;
  for (const auto& user_id : target_users) {
    auto it = current_states.find(user_id);
    const pcp::api::UserPresenceState st =
        (it != current_states.end())
            ? it->second
            : pcp::api::UserPresenceState::default_state(user_id);

    if (as_event) {
      formatted.emplace(user_id,
                        pcp::api::format_user_presence_event(st, now_ms));
    } else {
      formatted.emplace(
          user_id, pcp::api::format_user_presence_state(st, now_ms, false));
    }
  }
  return formatted;
}

std::map<std::string, pcp::api::UserPresenceState>
BasePresenceHandler::current_state_for_users(
    const std::vector<std::string>& user_ids) {
  std::map<std::string, pcp::api::UserPresenceState> result;
  if (user_ids.empty()) {
    return result;
  }

  if (store_ && store_->presence) {
    auto db_states = store_->presence->get_presence_for_users(user_ids);
    for (const auto& uid : user_ids) {
      auto it = db_states.find(uid);
      if (it != db_states.end()) {
        result.emplace(uid, it->second);
      } else {
        result.emplace(uid, pcp::api::UserPresenceState::default_state(uid));
      }
    }
  } else {
    for (const auto& uid : user_ids) {
      result.emplace(uid, pcp::api::UserPresenceState::default_state(uid));
    }
  }
  return result;
}

pcp::api::UserPresenceState BasePresenceHandler::current_state_for_user(
    const std::string& user_id) {
  auto map = current_state_for_users({user_id});
  auto it = map.find(user_id);
  if (it != map.end()) {
    return it->second;
  }
  return pcp::api::UserPresenceState::default_state(user_id);
}

BasePresenceHandler::SyncGuard BasePresenceHandler::user_syncing(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    bool affect_presence) {
  if (!affect_presence || !presence_enabled_ || !track_presence_) {
    return SyncGuard{};
  }

  UserDeviceKey key{user_id, device_id};
  {
    std::lock_guard<std::mutex> lock(syncing_mutex_);
    user_to_num_syncs_[key] += 1;
  }

  auto alive = alive_;
  return SyncGuard([this, alive, key = std::move(key)]() {
    if (!alive->load(std::memory_order_acquire)) {
      return;
    }
    std::lock_guard<std::mutex> lock(syncing_mutex_);
    auto it = user_to_num_syncs_.find(key);
    if (it != user_to_num_syncs_.end()) {
      if (it->second <= 1) {
        user_to_num_syncs_.erase(it);
      } else {
        it->second -= 1;
      }
    }
  });
}

std::vector<std::tuple<std::string, std::optional<std::string>, std::int64_t>>
BasePresenceHandler::get_currently_syncing_users_for_replication() const {
  const std::int64_t now_ms = clock_.time_msec();
  std::vector<std::tuple<std::string, std::optional<std::string>, std::int64_t>>
      result;
  std::lock_guard<std::mutex> lock(syncing_mutex_);
  result.reserve(user_to_num_syncs_.size());
  for (const auto& [key, count] : user_to_num_syncs_) {
    if (count > 0) {
      result.emplace_back(key.user_id, key.device_id, now_ms);
    }
  }
  return result;
}

void BasePresenceHandler::update_external_syncs_row(
    const std::string& process_id,
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    bool is_syncing,
    std::int64_t sync_time_msec) {
  (void)process_id;
  (void)user_id;
  (void)device_id;
  (void)is_syncing;
  (void)sync_time_msec;
}

void BasePresenceHandler::update_external_syncs_clear(
    const std::string& process_id) {
  (void)process_id;
}

void BasePresenceHandler::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<pcp::storage::ReplicationRow>& rows) {
  (void)instance_name;
  if (rows.empty()) {
    return;
  }

  if (stream_name == pcp::storage::main::PRESENCE_STREAM_NAME) {
    std::vector<pcp::replication::tcp::PresenceStreamRow> parsed;
    parsed.reserve(rows.size());
    for (const auto& row : rows) {
      auto decoded = decode_presence_replication_row(row);
      if (decoded.has_value()) {
        parsed.push_back(std::move(*decoded));
      }
    }
    if (!parsed.empty()) {
      process_presence_replication_rows(parsed, token);
    }
  } else if (stream_name == "presence_federation") {
    std::vector<pcp::replication::tcp::PresenceFederationStreamRow> parsed;
    parsed.reserve(rows.size());
    for (const auto& row : rows) {
      auto decoded = decode_presence_federation_replication_row(row);
      if (decoded.has_value()) {
        parsed.push_back(std::move(*decoded));
      }
    }
    if (!parsed.empty()) {
      process_presence_federation_replication_rows(parsed);
    }
  }
}

void BasePresenceHandler::process_presence_replication_rows(
    const std::vector<pcp::replication::tcp::PresenceStreamRow>& rows,
    std::int64_t token) {
  (void)rows;
  (void)token;
}

void BasePresenceHandler::process_presence_federation_replication_rows(
    const std::vector<pcp::replication::tcp::PresenceFederationStreamRow>&
        rows) {
  if (federation_queue_) {
    federation_queue_->process_replication_rows(rows);
  }
}

void BasePresenceHandler::maybe_send_presence_to_interested_destinations(
    const std::vector<pcp::api::UserPresenceState>& states) {
  if (!presence_enabled_ || states.empty() || !store_ || !federation_queue_) {
    return;
  }

  // Отправляем по федерации только состояния локальных пользователей.
  std::vector<pcp::api::UserPresenceState> local_states;
  for (const auto& state : states) {
    if (is_mine_id(state.user_id)) {
      local_states.push_back(state);
    }
  }
  if (local_states.empty()) {
    return;
  }

  pcp::storage::controllers::StateStorageController* state_ctrl =
      storage_controllers_ ? storage_controllers_->state.get() : nullptr;

  // Группируем по каждому локальному пользователю его целевые удалённые серверы,
  // чтобы не рассылать состояние пользователя серверам комнат других пользователей.
  std::map<std::string, std::vector<pcp::api::UserPresenceState>>
      states_by_host;

  std::vector<std::string> local_user_ids;
  local_user_ids.reserve(local_states.size());
  for (const auto& s : local_states) {
    local_user_ids.push_back(s.user_id);
  }

  if (!store_->roommember) {
    return;
  }
  auto rooms_by_user = store_->roommember->get_rooms_for_users(local_user_ids);

  // Кэшируем список хостов для каждой комнаты в рамках одного вызова.
  std::unordered_map<std::string, std::set<std::string>> room_hosts_cache;

  for (const auto& state : local_states) {
    auto rooms_it = rooms_by_user.find(state.user_id);
    if (rooms_it == rooms_by_user.end()) {
      continue;
    }

    std::set<std::string> dest_hosts;
    for (const auto& room_id : rooms_it->second) {
      if (rooms_to_exclude_from_presence_.contains(room_id)) {
        continue;
      }
      auto cache_it = room_hosts_cache.find(room_id);
      if (cache_it == room_hosts_cache.end()) {
        std::set<std::string> hosts =
            state_ctrl != nullptr
                ? state_ctrl->get_current_hosts_in_room(room_id)
                : store_->roommember->get_current_hosts_in_room(room_id);
        cache_it = room_hosts_cache.emplace(room_id, std::move(hosts)).first;
      }
      for (const auto& host : cache_it->second) {
        if (host != server_name_) {
          dest_hosts.insert(host);
        }
      }
    }

    for (const auto& host : dest_hosts) {
      states_by_host[host].push_back(state);
    }
  }

  for (const auto& [host, host_states] : states_by_host) {
    if (!host_states.empty()) {
      federation_queue_->send_presence_to_destinations(host_states, {host});
    }
  }
}

void BasePresenceHandler::send_full_presence_to_users(
    const std::vector<std::string>& user_ids) {
  if (!presence_enabled_ || user_ids.empty() || !store_ || !store_->presence) {
    return;
  }

  store_->presence->add_users_to_send_full_presence_to(user_ids);

  if (notifier_) {
    const std::int64_t presence_token =
        store_->presence->get_current_presence_token();
    notifier_->on_new_event(pcp::types::StreamKeyType::PRESENCE, presence_token,
                            user_ids);
  }
}

bool BasePresenceHandler::is_visible(const pcp::types::UserID& observed_user,
                                     const pcp::types::UserID& observer_user) {
  if (observed_user == observer_user) {
    return true;
  }

  const std::string observed_id = observed_user.to_string();
  const std::string observer_id = observer_user.to_string();

  // 1. Проверяем маршрутизатор присутствия (если задан кастомный модуль).
  if (presence_router_) {
    auto interested = presence_router_->get_interested_users(observer_id);
    if (interested.all_users || interested.users.contains(observed_id)) {
      return true;
    }
  }

  // 2. Проверяем наличие общих комнат между observed_user и observer_user.
  if (store_ && store_->roommember) {
    auto shared_users = store_->roommember->get_users_who_share_room_with_user(
        observer_id, rooms_to_exclude_from_presence_);
    if (shared_users.contains(observed_id)) {
      return true;
    }
  }

  return false;
}

// ============================================================================
// WorkerPresenceHandler
// ============================================================================

WorkerPresenceHandler::WorkerPresenceHandler(PresenceHandlerDependencies deps)
    : BasePresenceHandler(std::move(deps)) {
  if (!config_.worker.writers.presence.empty()) {
    presence_writer_instance_ = config_.worker.writers.presence.front();
  } else {
    presence_writer_instance_ =
        std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
  }

  // Точная формула из upstream WorkerPresenceHandler.__init__:
  // _sync_presence_relay_interval = min(sync_online_timeout, last_active_granularity) * 5 // 6
  sync_presence_relay_interval_ =
      (std::min(sync_online_timeout_, last_active_granularity_) * 5) / 6;
  if (sync_presence_relay_interval_ <= 0) {
    sync_presence_relay_interval_ = 1000;
  }

  set_state_client_ =
      pcp::replication::http::ReplicationPresenceSetState::make_client(
          replication_runtime_);
  bump_active_time_client_ =
      pcp::replication::http::ReplicationBumpPresenceActiveTime::make_client(
          replication_runtime_);

  // Регистрируем маршрутизацию EDU m.presence на инстанс presence writer.
  if (federation_registry_ && !config_.worker.writers.presence.empty()) {
    federation_registry_->register_instances_for_edu(
        std::string(pcp::api::EduTypes::PRESENCE),
        config_.worker.writers.presence);
  }

  if (start_background_tasks_) {
    auto alive = alive_;
    sweep_loop_ = clock_.looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          sweep_last_sent_presence();
        },
        std::chrono::milliseconds(WORKER_SWEEP_LAST_SENT_INTERVAL_MS));

    clock_.add_system_event_trigger("before", "shutdown", [this, alive]() {
      if (!alive->load(std::memory_order_acquire)) {
        return;
      }
      on_shutdown();
    });
  }
}

WorkerPresenceHandler::~WorkerPresenceHandler() { shutdown(); }

void WorkerPresenceHandler::shutdown() {
  if (!alive_->load(std::memory_order_acquire)) {
    return;
  }
  on_shutdown();
  if (sweep_loop_) {
    sweep_loop_->stop();
    sweep_loop_.reset();
  }
  {
    std::lock_guard<std::mutex> lock(worker_mutex_);
    for (auto& [key, delayed] : user_devices_going_offline_) {
      if (delayed) {
        clock_.cancel_call_later(delayed, true);
      }
    }
    user_devices_going_offline_.clear();
  }
  BasePresenceHandler::shutdown();
}

void WorkerPresenceHandler::on_shutdown() {
  if (replication_command_handler_) {
    try {
      replication_command_handler_->send_clear_user_syncs(instance_name_);
    } catch (const std::exception& e) {
      presence_logger()->warning(
          std::string("Failed to send CLEAR_USER_SYNCS on worker shutdown: ") +
          e.what());
    }
  }
}

BasePresenceHandler::SyncGuard WorkerPresenceHandler::user_syncing(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    bool affect_presence) {
  if (!affect_presence || !presence_enabled_ || !track_presence_) {
    return SyncGuard{};
  }

  UserDeviceKey key{user_id, device_id};
  bool first_sync = false;
  {
    std::lock_guard<std::mutex> lock(syncing_mutex_);
    auto& count = user_to_num_syncs_[key];
    count += 1;
    first_sync = (count == 1);
  }

  if (first_sync) {
    mark_as_coming_online(user_id, device_id);
  }

  auto alive = alive_;
  return SyncGuard([this, alive, user_id, device_id]() {
    if (!alive->load(std::memory_order_acquire)) {
      return;
    }
    UserDeviceKey k{user_id, device_id};
    bool last_sync = false;
    {
      std::lock_guard<std::mutex> lock(syncing_mutex_);
      auto it = user_to_num_syncs_.find(k);
      if (it != user_to_num_syncs_.end()) {
        if (it->second <= 1) {
          user_to_num_syncs_.erase(it);
          last_sync = true;
        } else {
          it->second -= 1;
        }
      }
    }
    if (last_sync) {
      mark_as_going_offline(user_id, device_id);
    }
  });
}

std::vector<std::tuple<std::string, std::optional<std::string>, std::int64_t>>
WorkerPresenceHandler::get_currently_syncing_users_for_replication() const {
  const std::int64_t now_ms = clock_.time_msec();
  std::vector<std::tuple<std::string, std::optional<std::string>, std::int64_t>>
      result;
  std::lock_guard<std::mutex> lock(syncing_mutex_);
  result.reserve(user_to_num_syncs_.size());
  for (const auto& [key, count] : user_to_num_syncs_) {
    if (count > 0) {
      result.emplace_back(key.user_id, key.device_id, now_ms);
    }
  }
  return result;
}

void WorkerPresenceHandler::mark_as_coming_online(
    const std::string& user_id,
    const std::optional<std::string>& device_id) {
  const std::int64_t now_ms = clock_.time_msec();
  UserDeviceKey key{user_id, device_id};
  bool should_send = false;

  {
    std::lock_guard<std::mutex> lock(worker_mutex_);
    // Отменяем запланированный уход в offline, если клиент быстро переподключился.
    auto off_it = user_devices_going_offline_.find(key);
    if (off_it != user_devices_going_offline_.end()) {
      if (off_it->second) {
        clock_.cancel_call_later(off_it->second, true);
      }
      user_devices_going_offline_.erase(off_it);
    }

    auto sent_it = last_sent_presence_.find(key);
    if (sent_it == last_sent_presence_.end() ||
        now_ms - sent_it->second >= sync_presence_relay_interval_) {
      last_sent_presence_[key] = now_ms;
      should_send = true;
    }
  }

  if (should_send && replication_command_handler_) {
    replication_command_handler_->send_user_sync(instance_name_, user_id,
                                                 device_id, true, now_ms);
  }
}

void WorkerPresenceHandler::mark_as_going_offline(
    const std::string& user_id,
    const std::optional<std::string>& device_id) {
  UserDeviceKey key{user_id, device_id};
  auto alive = alive_;

  std::lock_guard<std::mutex> lock(worker_mutex_);
  // Если клиент снова начал синхронизацию, не планируем offline.
  {
    std::lock_guard<std::mutex> sync_lock(syncing_mutex_);
    auto it = user_to_num_syncs_.find(key);
    if (it != user_to_num_syncs_.end() && it->second > 0) {
      return;
    }
  }

  auto existing = user_devices_going_offline_.find(key);
  if (existing != user_devices_going_offline_.end()) {
    if (existing->second) {
      clock_.cancel_call_later(existing->second, true);
    }
    user_devices_going_offline_.erase(existing);
  }

  auto delayed = clock_.call_later(
      std::chrono::milliseconds(WORKER_GOING_OFFLINE_DELAY_MS),
      [this, alive, user_id, device_id]() {
        if (!alive->load(std::memory_order_acquire)) {
          return;
        }
        send_stop_syncing(user_id, device_id);
      });
  user_devices_going_offline_.emplace(std::move(key), std::move(delayed));
}

void WorkerPresenceHandler::send_stop_syncing(
    const std::string& user_id,
    const std::optional<std::string>& device_id) {
  UserDeviceKey key{user_id, device_id};
  {
    std::lock_guard<std::mutex> lock(worker_mutex_);
    user_devices_going_offline_.erase(key);
    last_sent_presence_.erase(key);
  }

  // Повторная проверка: не возобновился ли /sync к моменту срабатывания таймера.
  {
    std::lock_guard<std::mutex> sync_lock(syncing_mutex_);
    auto it = user_to_num_syncs_.find(key);
    if (it != user_to_num_syncs_.end() && it->second > 0) {
      return;
    }
  }

  if (replication_command_handler_) {
    replication_command_handler_->send_user_sync(
        instance_name_, user_id, device_id, false, clock_.time_msec());
  }
}

void WorkerPresenceHandler::sweep_last_sent_presence() {
  const std::int64_t cutoff = clock_.time_msec() - sync_presence_relay_interval_;
  std::lock_guard<std::mutex> lock(worker_mutex_);
  for (auto it = last_sent_presence_.begin();
       it != last_sent_presence_.end();) {
    if (it->second < cutoff) {
      it = last_sent_presence_.erase(it);
    } else {
      ++it;
    }
  }
}

void WorkerPresenceHandler::set_state(
    const pcp::types::UserID& target_user,
    const std::optional<std::string>& device_id,
    const pcp::Json& state,
    bool force_notify,
    bool is_sync) {
  if (!presence_enabled_) {
    return;
  }

  // Проверяем валидность входных параметров на стороне воркера до RPC.
  (void)parse_and_validate_state(state);

  if (set_state_client_) {
    (void)set_state_client_(target_user.to_string(), device_id, state,
                            force_notify, is_sync, presence_writer_instance_);
  }
}

void WorkerPresenceHandler::bump_presence_active_time(
    const pcp::types::UserID& user,
    const std::optional<std::string>& device_id) {
  if (!presence_enabled_ || !track_presence_) {
    return;
  }

  if (bump_active_time_client_) {
    (void)bump_active_time_client_(user.to_string(), device_id,
                                   presence_writer_instance_);
  }
}

void WorkerPresenceHandler::notify_from_replication(
    const std::vector<pcp::api::UserPresenceState>& states,
    std::int64_t stream_id) {
  if (states.empty() || !notifier_ || !store_) {
    return;
  }

  auto parties = get_interested_parties(*store_, presence_router_.get(), states,
                                        server_name_,
                                        rooms_to_exclude_from_presence_);
  std::vector<std::string> users_vec(parties.users.begin(),
                                     parties.users.end());
  std::vector<std::string> rooms_vec(parties.room_ids.begin(),
                                     parties.room_ids.end());

  presence_notified_users_counter()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc(static_cast<double>(users_vec.size()));

  notifier_->on_new_event(pcp::types::StreamKeyType::PRESENCE, stream_id,
                          users_vec, rooms_vec);
}

void WorkerPresenceHandler::process_presence_replication_rows(
    const std::vector<pcp::replication::tcp::PresenceStreamRow>& rows,
    std::int64_t token) {
  if (rows.empty()) {
    return;
  }

  std::vector<pcp::api::UserPresenceState> states;
  states.reserve(rows.size());
  for (const auto& row : rows) {
    states.push_back(state_from_stream_row(row));
  }
  notify_from_replication(states, token);
}

// ============================================================================
// PresenceHandler (главный обработчик-писатель присутствия)
// ============================================================================

PresenceHandler::PresenceHandler(PresenceHandlerDependencies deps)
    : BasePresenceHandler(std::move(deps)),
      idle_timer_(PresenceIdleTimer::Config{
          .last_active_granularity_ms = last_active_granularity_,
          .sync_online_timeout_ms = sync_online_timeout_,
          .idle_timeout_ms = idle_timeout_,
          .busy_online_timeout_ms = BUSY_ONLINE_TIMEOUT,
          .federation_timeout_ms = FEDERATION_TIMEOUT,
          .federation_ping_interval_ms = FEDERATION_PING_INTERVAL,
          .bucket_size_ms =
              pcp::util::WheelTimer<std::string>::DEFAULT_BUCKET_SIZE_MS,
      }),
      external_sync_linearizer_("presence_external_sync"),
      persist_linearizer_("presence_persist") {
  // Загружаем стартовые не-offline состояния присутствия из БД и создаём
  // псевдоустройства (device_id = nullopt), как в PresenceHandler.__init__.
  const std::int64_t now_ms = clock_.time_msec();
  if (store_ && store_->presence) {
    startup_presence_states_ = store_->presence->take_presence_startup_info();
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& state : startup_presence_states_) {
      user_to_current_state_[state.user_id] = state;
      if (is_mine_id(state.user_id)) {
        pcp::api::UserDevicePresenceState pseudo_device;
        pseudo_device.user_id = state.user_id;
        pseudo_device.device_id = std::nullopt;
        pseudo_device.state = state.state;
        pseudo_device.last_active_ts = state.last_active_ts;
        pseudo_device.last_sync_ts = state.last_user_sync_ts;
        user_to_device_states_[state.user_id][std::nullopt] =
            std::move(pseudo_device);
      }
      idle_timer_.schedule_for_state(state, is_mine_id(state.user_id), now_ms);
    }
  }

  // Начальная позиция потока дельт состояния комнат.
  if (store_) {
    last_state_delta_pos_ = store_->get_room_max_stream_ordering();
  }

  // Регистрируем обработчик входящего EDU m.presence на FederationHandlerRegistry.
  if (federation_registry_) {
    auto alive = alive_;
    federation_registry_->register_edu_handler(
        std::string(pcp::api::EduTypes::PRESENCE),
        [this, alive](const std::string& origin, const pcp::Json& content) {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          incoming_presence(origin, content);
        });
  }

  // Регистрируем Prometheus LaterGauge-метрики без утечки указателя после shutdown.
  if (!homeserver_instance_id_.empty()) {
    auto alive = alive_;
    presence_user_to_current_state_gauge().register_hook(
        homeserver_instance_id_,
        [this, alive]() -> pcp::metrics::LaterGauge::HookResult {
          if (!alive->load(std::memory_order_acquire)) {
            return pcp::metrics::LaterGauge::LabeledValues{};
          }
          std::lock_guard<std::mutex> lock(state_mutex_);
          return pcp::metrics::LaterGauge::LabeledValues{
              {{server_name_},
               static_cast<double>(user_to_current_state_.size())}};
        });

    presence_user_to_device_states_gauge().register_hook(
        homeserver_instance_id_,
        [this, alive]() -> pcp::metrics::LaterGauge::HookResult {
          if (!alive->load(std::memory_order_acquire)) {
            return pcp::metrics::LaterGauge::LabeledValues{};
          }
          std::lock_guard<std::mutex> lock(state_mutex_);
          return pcp::metrics::LaterGauge::LabeledValues{
              {{server_name_},
               static_cast<double>(user_to_device_states_.size())}};
        });

    presence_user_syncing_gauge().register_hook(
        homeserver_instance_id_,
        [this, alive]() -> pcp::metrics::LaterGauge::HookResult {
          if (!alive->load(std::memory_order_acquire)) {
            return pcp::metrics::LaterGauge::LabeledValues{};
          }
          std::size_t total = 0;
          {
            std::lock_guard<std::mutex> sync_lock(syncing_mutex_);
            total += user_to_num_syncs_.size();
          }
          {
            std::lock_guard<std::mutex> lock(state_mutex_);
            for (const auto& [proc_id, syncs] :
                 external_process_to_current_syncs_) {
              total += syncs.size();
            }
          }
          return pcp::metrics::LaterGauge::LabeledValues{
              {{server_name_}, static_cast<double>(total)}};
        });

    presence_unpersisted_users_changes_gauge().register_hook(
        homeserver_instance_id_,
        [this, alive]() -> pcp::metrics::LaterGauge::HookResult {
          if (!alive->load(std::memory_order_acquire)) {
            return pcp::metrics::LaterGauge::LabeledValues{};
          }
          std::lock_guard<std::mutex> lock(state_mutex_);
          return pcp::metrics::LaterGauge::LabeledValues{
              {{server_name_},
               static_cast<double>(unpersisted_users_changes_.size())}};
        });

    presence_wheel_timer_size_gauge().register_hook(
        homeserver_instance_id_,
        [this, alive]() -> pcp::metrics::LaterGauge::HookResult {
          if (!alive->load(std::memory_order_acquire)) {
            return pcp::metrics::LaterGauge::LabeledValues{};
          }
          std::lock_guard<std::mutex> lock(state_mutex_);
          return pcp::metrics::LaterGauge::LabeledValues{
              {{server_name_}, static_cast<double>(idle_timer_.size())}};
        });
  }

  // Запускаем фоновые задачи, если присутствие включено и разрешён автостарт.
  if (presence_enabled_ && start_background_tasks_) {
    auto alive = alive_;

    // Периодическая проверка таймаутов (каждые 5 секунд).
    timeout_loop_ = clock_.looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          pcp::metrics::run_as_background_process(
              "presence.handle_timeouts", server_name_,
              [this]() { handle_timeouts_tick(); });
        },
        std::chrono::milliseconds(HANDLE_TIMEOUTS_INTERVAL_MS));

    // Периодическая запись отложенных изменений присутствия (каждые 60 секунд).
    unpersisted_flush_loop_ = clock_.looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          pcp::metrics::run_as_background_process(
              "presence.persist_unpersisted_changes", server_name_,
              [this]() { persist_unpersisted_changes(); });
        },
        std::chrono::milliseconds(UNPERSISTED_FLUSH_INTERVAL_MS));

    // Очистка устаревшего присутствия после запуска сервера.
    clock_.call_when_running([this, alive]() {
      if (!alive->load(std::memory_order_acquire)) {
        return;
      }
      pcp::metrics::run_as_background_process(
          "presence.mark_stale_presence_as_offline", server_name_,
          [this]() { mark_stale_presence_as_offline(); });
    });

    // Сохранение несохранённых изменений перед остановкой БД.
    clock_.add_system_event_trigger("before", "shutdown", [this, alive]() {
      if (!alive->load(std::memory_order_acquire)) {
        return;
      }
      on_shutdown();
    });
  }
}

PresenceHandler::~PresenceHandler() { shutdown(); }

void PresenceHandler::shutdown() {
  if (!alive_->load(std::memory_order_acquire)) {
    return;
  }

  on_shutdown();

  if (timeout_loop_) {
    timeout_loop_->stop();
    timeout_loop_.reset();
  }
  if (unpersisted_flush_loop_) {
    unpersisted_flush_loop_->stop();
    unpersisted_flush_loop_.reset();
  }
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (persist_and_notify_call_) {
      clock_.cancel_call_later(persist_and_notify_call_, true);
      persist_and_notify_call_.reset();
    }
    persist_and_notify_scheduled_ = false;
  }

  if (!homeserver_instance_id_.empty()) {
    presence_user_to_current_state_gauge()
        .unregister_hooks_for_homeserver_instance_id(homeserver_instance_id_);
    presence_user_to_device_states_gauge()
        .unregister_hooks_for_homeserver_instance_id(homeserver_instance_id_);
    presence_user_syncing_gauge().unregister_hooks_for_homeserver_instance_id(
        homeserver_instance_id_);
    presence_unpersisted_users_changes_gauge()
        .unregister_hooks_for_homeserver_instance_id(homeserver_instance_id_);
    presence_wheel_timer_size_gauge()
        .unregister_hooks_for_homeserver_instance_id(homeserver_instance_id_);
  }

  BasePresenceHandler::shutdown();
}

void PresenceHandler::on_shutdown() {
  // Сохраняем накопленные изменения присутствия, только если пул БД ещё работает.
  if (store_ && store_->db_pool().is_running()) {
    try {
      persist_unpersisted_changes();
    } catch (const std::exception& e) {
      presence_logger()->warning(
          std::string("Failed to persist presence changes during shutdown: ") +
          e.what());
    }
  }
}

std::map<std::string, pcp::api::UserPresenceState>
PresenceHandler::current_state_for_users(
    const std::vector<std::string>& user_ids) {
  std::map<std::string, pcp::api::UserPresenceState> result;
  if (user_ids.empty()) {
    return result;
  }

  std::vector<std::string> missing;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& uid : user_ids) {
      auto it = user_to_current_state_.find(uid);
      if (it != user_to_current_state_.end()) {
        result.emplace(uid, it->second);
      } else {
        missing.push_back(uid);
      }
    }
  }

  if (!missing.empty()) {
    if (store_ && store_->presence) {
      auto db_states = store_->presence->get_presence_for_users(missing);
      std::lock_guard<std::mutex> lock(state_mutex_);
      for (const auto& uid : missing) {
        auto it = db_states.find(uid);
        if (it != db_states.end()) {
          user_to_current_state_.try_emplace(uid, it->second);
          result.emplace(uid, it->second);
        } else {
          auto def = pcp::api::UserPresenceState::default_state(uid);
          result.emplace(uid, std::move(def));
        }
      }
    } else {
      for (const auto& uid : missing) {
        result.emplace(uid, pcp::api::UserPresenceState::default_state(uid));
      }
    }
  }

  return result;
}

pcp::api::UserPresenceState PresenceHandler::current_state_for_user(
    const std::string& user_id) {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto it = user_to_current_state_.find(user_id);
    if (it != user_to_current_state_.end()) {
      return it->second;
    }
  }
  auto states = current_state_for_users({user_id});
  auto it = states.find(user_id);
  if (it != states.end()) {
    return it->second;
  }
  return pcp::api::UserPresenceState::default_state(user_id);
}

std::unordered_set<std::string> PresenceHandler::get_syncing_user_ids_locked()
    const {
  std::unordered_set<std::string> syncing;
  {
    std::lock_guard<std::mutex> sync_lock(syncing_mutex_);
    for (const auto& [key, count] : user_to_num_syncs_) {
      if (count > 0) {
        syncing.insert(key.user_id);
      }
    }
  }
  for (const auto& [proc_id, entries] : external_process_to_current_syncs_) {
    for (const auto& [key, ts] : entries) {
      (void)ts;
      syncing.insert(key.user_id);
    }
  }
  return syncing;
}

pcp::api::UserPresenceState PresenceHandler::update_device_state_locked(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    std::string new_device_state,
    std::optional<std::int64_t> last_active_ts,
    std::optional<std::int64_t> last_sync_ts,
    const std::optional<std::optional<std::string>>& status_msg,
    std::int64_t now_ms,
    bool is_sync) {
  // Получаем текущее агрегированное состояние пользователя (из кэша или default).
  auto cur_it = user_to_current_state_.find(user_id);
  pcp::api::UserPresenceState prev_user =
      (cur_it != user_to_current_state_.end())
          ? cur_it->second
          : pcp::api::UserPresenceState::default_state(user_id);

  auto& devices = user_to_device_states_[user_id];

  // Если раньше был только псевдодевайс (nullopt) и пришло реальное устройство,
  // сохраняем его временные метки и удаляем устаревший псевдодевайс при обновлении.
  if (device_id.has_value()) {
    auto pseudo_it = devices.find(std::nullopt);
    if (pseudo_it != devices.end() && devices.size() == 1) {
      devices.erase(pseudo_it);
    }
  }

  auto& dev_state = devices[device_id];
  if (dev_state.user_id.empty()) {
    dev_state =
        pcp::api::UserDevicePresenceState::default_state(user_id, device_id);
  }

  // Пользователь в статусе BUSY не должен автоматически переводиться в ONLINE
  // обычным вызовом /sync (is_sync == true).
  if (is_sync && dev_state.state == pcp::api::PresenceState::BUSY) {
    if (last_sync_ts.has_value()) {
      dev_state.last_sync_ts = std::max(dev_state.last_sync_ts, *last_sync_ts);
    }
    if (last_active_ts.has_value()) {
      dev_state.last_active_ts =
          std::max(dev_state.last_active_ts, *last_active_ts);
    }
  } else {
    dev_state.state = std::move(new_device_state);
    if (last_active_ts.has_value()) {
      dev_state.last_active_ts =
          std::max(dev_state.last_active_ts, *last_active_ts);
    }
    if (last_sync_ts.has_value()) {
      dev_state.last_sync_ts = std::max(dev_state.last_sync_ts, *last_sync_ts);
    }
  }

  // При явном переводе пользователем в OFFLINE или BUSY (не через /sync)
  // применяем состояние на все устройства пользователя (как в Synapse).
  if (!is_sync &&
      (dev_state.state == pcp::api::PresenceState::OFFLINE ||
       dev_state.state == pcp::api::PresenceState::BUSY)) {
    for (auto& [other_dev_id, other_dev] : devices) {
      if (other_dev_id != device_id) {
        other_dev.state = dev_state.state;
      }
    }
  }

  // Вычисляем объединённое состояние всех устройств.
  pcp::api::UserPresenceState combined = combine_device_states(
      user_id, devices, prev_user, now_ms, sync_online_timeout_, idle_timeout_);

  // Применяем обновлённый status_msg, если передан.
  if (status_msg.has_value()) {
    combined.status_msg = *status_msg;
  }

  // Если все устройства перешли в OFFLINE, очищаем map устройств для экономии памяти.
  bool all_offline = true;
  for (const auto& [d_id, d_st] : devices) {
    (void)d_id;
    if (d_st.state != pcp::api::PresenceState::OFFLINE) {
      all_offline = false;
      break;
    }
  }
  if (all_offline) {
    user_to_device_states_.erase(user_id);
  }

  return combined;
}

BasePresenceHandler::SyncGuard PresenceHandler::user_syncing(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    bool affect_presence) {
  if (!affect_presence || !presence_enabled_ || !track_presence_) {
    return SyncGuard{};
  }

  const std::int64_t now_ms = clock_.time_msec();
  UserDeviceKey key{user_id, device_id};
  {
    std::lock_guard<std::mutex> lock(syncing_mutex_);
    user_to_num_syncs_[key] += 1;
  }

  // Подгружаем текущее состояние в память при необходимости.
  (void)current_state_for_user(user_id);

  // Обновляем время синхронизации устройства и при необходимости переводим в ONLINE.
  pcp::api::UserPresenceState next_state;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto cur_it = user_to_current_state_.find(user_id);
    std::string target_device_state =
        std::string(pcp::api::PresenceState::ONLINE);
    if (cur_it != user_to_current_state_.end() &&
        cur_it->second.state == pcp::api::PresenceState::UNAVAILABLE) {
      // Если пользователь был UNAVAILABLE, остаёмся UNAVAILABLE, пока нет активности.
      target_device_state =
          std::string(pcp::api::PresenceState::UNAVAILABLE);
    }
    next_state = update_device_state_locked(
        user_id, device_id, std::move(target_device_state), std::nullopt,
        now_ms, std::nullopt, now_ms, /*is_sync=*/true);
  }
  update_states({std::move(next_state)});

  auto alive = alive_;
  return SyncGuard([this, alive, user_id, device_id]() {
    if (!alive->load(std::memory_order_acquire)) {
      return;
    }
    const std::int64_t exit_now_ms = clock_.time_msec();
    UserDeviceKey k{user_id, device_id};
    {
      std::lock_guard<std::mutex> lock(syncing_mutex_);
      auto it = user_to_num_syncs_.find(k);
      if (it != user_to_num_syncs_.end()) {
        if (it->second <= 1) {
          user_to_num_syncs_.erase(it);
        } else {
          it->second -= 1;
        }
      }
    }

    // Обновляем last_user_sync_ts и планируем проверку таймаута sync_online_timeout.
    std::optional<pcp::api::UserPresenceState> updated;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      auto cur_it = user_to_current_state_.find(user_id);
      if (cur_it != user_to_current_state_.end()) {
        pcp::api::UserPresenceState st = cur_it->second;
        st.last_user_sync_ts = std::max(st.last_user_sync_ts, exit_now_ms);
        auto dev_map_it = user_to_device_states_.find(user_id);
        if (dev_map_it != user_to_device_states_.end()) {
          auto dev_it = dev_map_it->second.find(device_id);
          if (dev_it != dev_map_it->second.end()) {
            dev_it->second.last_sync_ts =
                std::max(dev_it->second.last_sync_ts, exit_now_ms);
          }
        }
        updated = std::move(st);
      }
    }
    if (updated.has_value()) {
      update_states({std::move(*updated)});
    }
  });
}

void PresenceHandler::set_state(const pcp::types::UserID& target_user,
                                const std::optional<std::string>& device_id,
                                const pcp::Json& state,
                                bool force_notify,
                                bool is_sync) {
  if (!presence_enabled_) {
    return;
  }

  const ParsedPresenceInput parsed = parse_and_validate_state(state);
  const std::string user_id = target_user.to_string();
  const std::int64_t now_ms = clock_.time_msec();

  // Гарантируем, что текущее состояние пользователя загружено из БД.
  (void)current_state_for_user(user_id);

  std::optional<std::int64_t> last_active_ts;
  std::optional<std::int64_t> last_sync_ts;

  if (parsed.presence == pcp::api::PresenceState::ONLINE) {
    last_active_ts = now_ms;
    last_sync_ts = now_ms;
  } else if (parsed.presence == pcp::api::PresenceState::UNAVAILABLE) {
    last_sync_ts = now_ms;
  } else if (parsed.presence == pcp::api::PresenceState::BUSY) {
    last_active_ts = now_ms;
    last_sync_ts = now_ms;
  }

  pcp::api::UserPresenceState new_state;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    new_state = update_device_state_locked(
        user_id, device_id, parsed.presence, last_active_ts, last_sync_ts,
        parsed.status_msg, now_ms, is_sync);
  }

  update_states({std::move(new_state)}, force_notify, /*is_federation=*/false);
}

void PresenceHandler::bump_presence_active_time(
    const pcp::types::UserID& user,
    const std::optional<std::string>& device_id) {
  if (!presence_enabled_ || !track_presence_) {
    return;
  }

  const std::string user_id = user.to_string();
  const std::int64_t now_ms = clock_.time_msec();

  (void)current_state_for_user(user_id);

  pcp::api::UserPresenceState new_state;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto cur_it = user_to_current_state_.find(user_id);
    std::string desired_state = std::string(pcp::api::PresenceState::ONLINE);
    // Если пользователь в статусе BUSY, активность обновляет метки времени,
    // но не сбрасывает статус BUSY.
    if (cur_it != user_to_current_state_.end() &&
        cur_it->second.state == pcp::api::PresenceState::BUSY) {
      desired_state = std::string(pcp::api::PresenceState::BUSY);
    }
    new_state = update_device_state_locked(
        user_id, device_id, std::move(desired_state), now_ms, now_ms,
        std::nullopt, now_ms, /*is_sync=*/false);
  }

  update_states({std::move(new_state)});
}

void PresenceHandler::update_external_syncs_row(
    const std::string& process_id,
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    bool is_syncing,
    std::int64_t sync_time_msec) {
  if (!presence_enabled_ || !track_presence_) {
    return;
  }

  auto guard = external_sync_linearizer_.queue(process_id);
  const std::int64_t now_ms = clock_.time_msec();
  const std::int64_t effective_ts =
      (sync_time_msec > 0) ? sync_time_msec : now_ms;

  (void)current_state_for_user(user_id);

  std::optional<pcp::api::UserPresenceState> updated;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    UserDeviceKey key{user_id, device_id};
    if (is_syncing) {
      external_process_to_current_syncs_[process_id][key] = effective_ts;
      auto cur_it = user_to_current_state_.find(user_id);
      std::string dev_st = std::string(pcp::api::PresenceState::ONLINE);
      if (cur_it != user_to_current_state_.end() &&
          cur_it->second.state == pcp::api::PresenceState::UNAVAILABLE) {
        dev_st = std::string(pcp::api::PresenceState::UNAVAILABLE);
      }
      updated = update_device_state_locked(
          user_id, device_id, std::move(dev_st), std::nullopt, effective_ts,
          std::nullopt, now_ms, /*is_sync=*/true);
    } else {
      auto proc_it = external_process_to_current_syncs_.find(process_id);
      if (proc_it != external_process_to_current_syncs_.end()) {
        proc_it->second.erase(key);
        if (proc_it->second.empty()) {
          external_process_to_current_syncs_.erase(proc_it);
        }
      }
      auto cur_it = user_to_current_state_.find(user_id);
      if (cur_it != user_to_current_state_.end()) {
        pcp::api::UserPresenceState st = cur_it->second;
        st.last_user_sync_ts = std::max(st.last_user_sync_ts, effective_ts);
        auto dev_map_it = user_to_device_states_.find(user_id);
        if (dev_map_it != user_to_device_states_.end()) {
          auto dev_it = dev_map_it->second.find(device_id);
          if (dev_it != dev_map_it->second.end()) {
            dev_it->second.last_sync_ts =
                std::max(dev_it->second.last_sync_ts, effective_ts);
          }
        }
        updated = std::move(st);
      }
    }
  }

  if (updated.has_value()) {
    update_states({std::move(*updated)});
  }
}

void PresenceHandler::update_external_syncs_clear(
    const std::string& process_id) {
  if (!presence_enabled_ || !track_presence_) {
    return;
  }

  auto guard = external_sync_linearizer_.queue(process_id);
  const std::int64_t now_ms = clock_.time_msec();

  std::vector<pcp::api::UserPresenceState> affected;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    auto proc_it = external_process_to_current_syncs_.find(process_id);
    if (proc_it == external_process_to_current_syncs_.end()) {
      return;
    }

    std::unordered_set<std::string> affected_users;
    for (const auto& [key, ts] : proc_it->second) {
      (void)ts;
      affected_users.insert(key.user_id);
    }
    external_process_to_current_syncs_.erase(proc_it);

    for (const auto& uid : affected_users) {
      auto cur_it = user_to_current_state_.find(uid);
      if (cur_it != user_to_current_state_.end()) {
        pcp::api::UserPresenceState st = cur_it->second;
        st.last_user_sync_ts = std::max(st.last_user_sync_ts, now_ms);
        affected.push_back(std::move(st));
      }
    }
  }

  if (!affected.empty()) {
    update_states(affected);
  }
}

void PresenceHandler::incoming_presence(const std::string& origin,
                                        const pcp::Json& content) {
  if (!presence_enabled_) {
    return;
  }

  if (!content.is_object() || !content.contains("push") ||
      !content["push"].is_array()) {
    return;
  }

  const std::int64_t now_ms = clock_.time_msec();
  std::vector<pcp::api::UserPresenceState> updates;
  const auto& push_list = content["push"];
  updates.reserve(push_list.size());

  for (const auto& item : push_list) {
    if (!item.is_object()) {
      continue;
    }
    if (!item.contains("user_id") || !item["user_id"].is_string()) {
      continue;
    }
    if (!item.contains("presence") || !item["presence"].is_string()) {
      continue;
    }

    const std::string user_id = item["user_id"].get<std::string>();
    const std::string presence_str = item["presence"].get<std::string>();

    // Проверяем соответствие домена MXID отправителю EDU (origin).
    std::string domain;
    try {
      domain = pcp::types::get_domain_from_id(user_id);
    } catch (...) {
      continue;
    }
    if (domain != origin) {
      presence_logger()->info(
          "Got presence update from " + origin + " with bad user_id: " + user_id);
      continue;
    }

    // Отбрасываем недопустимые состояния присутствия.
    if (!is_allowed_presence_state(presence_str,
                                   config_.experimental.msc3026_enabled)) {
      continue;
    }

    pcp::api::UserPresenceState state;
    state.user_id = user_id;
    state.state = presence_str;
    state.last_federation_update_ts = now_ms;

    if (item.contains("last_active_ago") &&
        item["last_active_ago"].is_number_integer()) {
      const std::int64_t ago =
          std::max<std::int64_t>(0, item["last_active_ago"].get<std::int64_t>());
      state.last_active_ts = std::max<std::int64_t>(0, now_ms - ago);
    }

    if (item.contains("status_msg") && item["status_msg"].is_string()) {
      state.status_msg = item["status_msg"].get<std::string>();
    }

    if (item.contains("currently_active") &&
        item["currently_active"].is_boolean()) {
      state.currently_active = item["currently_active"].get<bool>();
    }

    updates.push_back(std::move(state));
  }

  if (updates.empty()) {
    return;
  }

  presence_incoming_updates_counter()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc(static_cast<double>(updates.size()));

  // Подгружаем предыдущие состояния всех обновляемых пользователей из БД.
  std::vector<std::string> uids;
  uids.reserve(updates.size());
  for (const auto& u : updates) {
    uids.push_back(u.user_id);
  }
  (void)current_state_for_users(uids);

  update_states(updates, /*force_notify=*/false, /*is_federation=*/true);
}

void PresenceHandler::update_states(
    const std::vector<pcp::api::UserPresenceState>& new_states,
    bool force_notify,
    bool is_federation) {
  if (!presence_enabled_ || new_states.empty()) {
    return;
  }

  pcp::util::Measure measure(clock_, "presence.update_states", server_name_);
  const std::int64_t now_ms = clock_.time_msec();

  std::vector<pcp::api::UserPresenceState> to_notify;
  to_notify.reserve(new_states.size());

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& raw_new : new_states) {
      auto prev_it = user_to_current_state_.find(raw_new.user_id);
      const pcp::api::UserPresenceState prev_state =
          (prev_it != user_to_current_state_.end())
              ? prev_it->second
              : pcp::api::UserPresenceState::default_state(raw_new.user_id);

      const bool mine = is_mine_id(raw_new.user_id);
      auto [updated_state, should_persist_and_notify] =
          handle_update(prev_state, raw_new, mine, idle_timer_, now_ms);

      user_to_current_state_[updated_state.user_id] = updated_state;

      if (should_persist_and_notify || force_notify) {
        to_notify.push_back(updated_state);
        unpersisted_users_changes_.erase(updated_state.user_id);
      } else if (updated_state != prev_state) {
        unpersisted_users_changes_[updated_state.user_id] = updated_state;
      }
    }
  }

  presence_state_updates_counter()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc(static_cast<double>(new_states.size()));

  if (!to_notify.empty()) {
    // Отправляем федерацию только для локальных пользователей (не при входящей федерации).
    if (!is_federation) {
      maybe_send_presence_to_interested_destinations(to_notify);
    }

    // Коалесцируем запись в БД и уведомление Notifier на 1 секунду (если запущены
    // фоновые таймеры), иначе записываем сразу (удобно в синхронных тестах).
    if (start_background_tasks_) {
      bool schedule_now = false;
      {
        std::lock_guard<std::mutex> lock(state_mutex_);
        for (const auto& st : to_notify) {
          pending_persist_and_notify_[st.user_id] = st;
        }
        if (!persist_and_notify_scheduled_) {
          persist_and_notify_scheduled_ = true;
          schedule_now = true;
        }
      }
      if (schedule_now) {
        auto alive = alive_;
        auto call = clock_.call_later(
            std::chrono::milliseconds(MIN_DELAY_BEFORE_PERSIST_MS),
            [this, alive]() {
              if (!alive->load(std::memory_order_acquire)) {
                return;
              }
              std::vector<pcp::api::UserPresenceState> batch;
              {
                std::lock_guard<std::mutex> lock(state_mutex_);
                persist_and_notify_scheduled_ = false;
                persist_and_notify_call_.reset();
                batch.reserve(pending_persist_and_notify_.size());
                for (auto& [uid, st] : pending_persist_and_notify_) {
                  batch.push_back(std::move(st));
                }
                pending_persist_and_notify_.clear();
              }
              if (!batch.empty()) {
                pcp::metrics::run_as_background_process(
                    "presence.persist_and_notify", server_name_,
                    [this, batch = std::move(batch)]() {
                      persist_and_notify(batch);
                    });
              }
            });
        std::lock_guard<std::mutex> lock(state_mutex_);
        persist_and_notify_call_ = std::move(call);
      }
    } else {
      persist_and_notify(to_notify);
    }
  }
}

void PresenceHandler::persist_and_notify(
    const std::vector<pcp::api::UserPresenceState>& users) {
  if (!store_ || !store_->presence) {
    return;
  }

  auto guard = persist_linearizer_.queue("persist_and_notify");

  // Объединяем переданных пользователей со всеми накопленными unpersisted изменениями.
  std::unordered_map<std::string, pcp::api::UserPresenceState> combined;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (auto& [uid, st] : unpersisted_users_changes_) {
      combined.emplace(uid, std::move(st));
    }
    unpersisted_users_changes_.clear();
  }
  for (const auto& st : users) {
    combined[st.user_id] = st;
  }

  if (combined.empty()) {
    return;
  }

  std::vector<pcp::api::UserPresenceState> states_to_persist;
  states_to_persist.reserve(combined.size());
  for (auto& [uid, st] : combined) {
    states_to_persist.push_back(std::move(st));
  }

  auto [stream_id, max_token] =
      store_->presence->update_presence(states_to_persist);
  (void)stream_id;

  presence_stream_updates_counter()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc(static_cast<double>(states_to_persist.size()));

  if (!users.empty() && notifier_) {
    auto parties = get_interested_parties(*store_, presence_router_.get(), users,
                                          server_name_,
                                          rooms_to_exclude_from_presence_);
    std::vector<std::string> users_vec(parties.users.begin(),
                                       parties.users.end());
    std::vector<std::string> rooms_vec(parties.room_ids.begin(),
                                       parties.room_ids.end());

    presence_notified_users_counter()
        .labels(pcp::metrics::LabelValues{server_name_})
        .inc(static_cast<double>(users_vec.size()));

    notifier_->on_new_event(pcp::types::StreamKeyType::PRESENCE, max_token,
                            users_vec, rooms_vec);
  }
}

void PresenceHandler::persist_unpersisted_changes() {
  std::vector<pcp::api::UserPresenceState> pending;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (pending_persist_and_notify_.empty() &&
        unpersisted_users_changes_.empty()) {
      return;
    }
    pending.reserve(pending_persist_and_notify_.size());
    for (auto& [uid, st] : pending_persist_and_notify_) {
      pending.push_back(std::move(st));
    }
    pending_persist_and_notify_.clear();
    persist_and_notify_scheduled_ = false;
    if (persist_and_notify_call_) {
      clock_.cancel_call_later(persist_and_notify_call_, true);
      persist_and_notify_call_.reset();
    }
  }
  persist_and_notify(pending);
}

void PresenceHandler::handle_timeouts_tick() {
  if (!presence_enabled_) {
    return;
  }

  pcp::util::Measure measure(clock_, "presence.handle_timeouts", server_name_);
  const std::int64_t now_ms = clock_.time_msec();

  std::vector<pcp::api::UserPresenceState> candidate_states;
  std::unordered_set<std::string> syncing_users;

  {
    std::lock_guard<std::mutex> lock(state_mutex_);

    // 1. Удаляем просроченные внешние синхронизации (старше EXTERNAL_PROCESS_EXPIRY).
    std::unordered_set<std::string> expired_external_users;
    for (auto proc_it = external_process_to_current_syncs_.begin();
         proc_it != external_process_to_current_syncs_.end();) {
      auto& entries = proc_it->second;
      for (auto it = entries.begin(); it != entries.end();) {
        if (now_ms - it->second > EXTERNAL_PROCESS_EXPIRY) {
          expired_external_users.insert(it->first.user_id);
          it = entries.erase(it);
        } else {
          ++it;
        }
      }
      if (entries.empty()) {
        proc_it = external_process_to_current_syncs_.erase(proc_it);
      } else {
        ++proc_it;
      }
    }

    // 2. Извлекаем пользователей, чьи таймеры истекли в WheelTimer.
    auto due_users = idle_timer_.fetch(now_ms);
    std::unordered_set<std::string> to_check(due_users.begin(), due_users.end());
    to_check.insert(expired_external_users.begin(),
                    expired_external_users.end());

    if (to_check.empty()) {
      return;
    }

    syncing_users = get_syncing_user_ids_locked();
    candidate_states.reserve(to_check.size());
    for (const auto& uid : to_check) {
      auto it = user_to_current_state_.find(uid);
      if (it != user_to_current_state_.end()) {
        candidate_states.push_back(it->second);
      }
    }
  }

  if (candidate_states.empty()) {
    return;
  }

  auto changed = handle_timeouts(
      candidate_states,
      [this](std::string_view uid) { return is_mine_id(uid); }, syncing_users,
      now_ms, sync_online_timeout_, idle_timeout_);

  // Очищаем устройства для локальных пользователей, перешедших в OFFLINE.
  if (!changed.empty()) {
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      for (const auto& st : changed) {
        if (st.state == pcp::api::PresenceState::OFFLINE) {
          user_to_device_states_.erase(st.user_id);
        } else {
          // Переустанавливаем таймер для пользователей, оставшихся не-offline.
          idle_timer_.schedule_for_state(st, is_mine_id(st.user_id), now_ms);
        }
      }
    }
    update_states(changed);
  }
}

void PresenceHandler::mark_stale_presence_as_offline() {
  if (!presence_enabled_ || startup_presence_states_.empty()) {
    return;
  }

  const std::int64_t now_ms = clock_.time_msec();
  std::vector<pcp::api::UserPresenceState> initial_states;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    initial_states = std::move(startup_presence_states_);
    startup_presence_states_.clear();
  }

  // Обрабатываем пакетами по 500 пользователей, как в upstream presence.py.
  for (std::size_t offset = 0; offset < initial_states.size();
       offset += STALE_PRESENCE_BATCH_SIZE) {
    const std::size_t end =
        std::min(offset + STALE_PRESENCE_BATCH_SIZE, initial_states.size());

    std::vector<pcp::api::UserPresenceState> batch;
    std::unordered_set<std::string> syncing_users;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      syncing_users = get_syncing_user_ids_locked();
      batch.reserve(end - offset);
      for (std::size_t i = offset; i < end; ++i) {
        auto it = user_to_current_state_.find(initial_states[i].user_id);
        if (it != user_to_current_state_.end()) {
          batch.push_back(it->second);
        }
      }
    }

    auto stale_updates = handle_timeouts(
        batch, [this](std::string_view uid) { return is_mine_id(uid); },
        syncing_users, now_ms, sync_online_timeout_, idle_timeout_);
    if (!stale_updates.empty()) {
      update_states(stale_updates);
    }
  }
}

bool PresenceHandler::is_visible(const pcp::types::UserID& observed_user,
                                 const pcp::types::UserID& observer_user) {
  return BasePresenceHandler::is_visible(observed_user, observer_user);
}

pcp::storage::main::PresenceUpdatesBatch
PresenceHandler::get_all_presence_updates(std::string_view instance_name,
                                          std::int64_t last_id,
                                          std::int64_t current_id,
                                          std::int64_t limit) {
  if (!store_ || !store_->presence) {
    return {};
  }
  return store_->presence->get_all_presence_updates(instance_name, last_id,
                                                    current_id, limit);
}

void PresenceHandler::notify_new_event() {
  if (!presence_enabled_ || !store_ || !storage_controllers_ ||
      !storage_controllers_->state) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(delta_mutex_);
    if (is_processing_deltas_) {
      delta_rerun_needed_ = true;
      return;
    }
    is_processing_deltas_ = true;
    delta_rerun_needed_ = false;
  }

  try {
    for (;;) {
      unsafe_process_state_deltas();
      std::lock_guard<std::mutex> lock(delta_mutex_);
      if (!delta_rerun_needed_) {
        is_processing_deltas_ = false;
        break;
      }
      delta_rerun_needed_ = false;
    }
  } catch (...) {
    std::lock_guard<std::mutex> lock(delta_mutex_);
    is_processing_deltas_ = false;
    throw;
  }
}

void PresenceHandler::unsafe_process_state_deltas() {
  if (!store_ || !storage_controllers_ || !storage_controllers_->state) {
    return;
  }

  pcp::util::Measure measure(clock_, "presence.process_state_deltas",
                             server_name_);

  for (;;) {
    const std::int64_t max_pos = store_->get_room_max_stream_ordering();
    std::int64_t prev_pos = 0;
    {
      std::lock_guard<std::mutex> lock(delta_mutex_);
      prev_pos = last_state_delta_pos_;
    }

    if (prev_pos >= max_pos) {
      break;
    }

    auto [next_pos, deltas] =
        storage_controllers_->state->get_current_state_deltas(prev_pos, max_pos);

    if (deltas.empty() && next_pos <= prev_pos) {
      std::lock_guard<std::mutex> lock(delta_mutex_);
      last_state_delta_pos_ = max_pos;
      pcp::metrics::event_processing_positions()
          .labels(pcp::metrics::LabelValues{"presence_stream", server_name_})
          .set(static_cast<double>(max_pos));
      break;
    }

    for (const auto& delta : deltas) {
      try {
        handle_state_delta(delta);
      } catch (const std::exception& e) {
        presence_logger()->error(
            std::string("Error handling presence state delta in room ") +
            delta.room_id + ": " + e.what());
      }
    }

    {
      std::lock_guard<std::mutex> lock(delta_mutex_);
      last_state_delta_pos_ = std::max(prev_pos, next_pos);
    }

    pcp::metrics::event_processing_positions()
        .labels(pcp::metrics::LabelValues{"presence_stream", server_name_})
        .set(static_cast<double>(next_pos));

    if (next_pos >= max_pos) {
      break;
    }
  }
}

void PresenceHandler::handle_state_delta(
    const pcp::storage::main::StateDelta& delta) {
  // Нас интересуют только изменения m.room.member в неисключённых комнатах.
  if (delta.event_type != pcp::api::EventTypes::Member) {
    return;
  }
  if (rooms_to_exclude_from_presence_.contains(delta.room_id)) {
    return;
  }
  if (!delta.event_id.has_value() || !store_ || !store_->events_worker ||
      !store_->roommember) {
    return;
  }

  auto event = store_->events_worker->get_event(
      *delta.event_id, pcp::storage::main::EventRedactBehaviour::redact, false,
      false, /*allow_none=*/true);
  if (!event) {
    return;
  }

  auto membership = event->membership();
  if (!membership.has_value() || *membership != pcp::api::Membership::JOIN) {
    return;
  }

  // Если предыдущее событие также было JOIN (смена профиля), это не новый вход.
  if (delta.prev_event_id.has_value()) {
    auto prev_event = store_->events_worker->get_event(
        *delta.prev_event_id, pcp::storage::main::EventRedactBehaviour::redact,
        false, false, /*allow_none=*/true);
    if (prev_event) {
      auto prev_mem = prev_event->membership();
      if (prev_mem.has_value() && *prev_mem == pcp::api::Membership::JOIN) {
        return;
      }
    }
  }

  const std::string& joined_user_id = delta.state_key;
  const std::int64_t now_ms = clock_.time_msec();

  // Собираем текущих участников комнаты.
  auto room_users = store_->roommember->get_users_in_room(delta.room_id);
  if (room_users.empty()) {
    return;
  }

  if (is_mine_id(joined_user_id)) {
    // Локальный пользователь вошёл в комнату:
    // 1. Отправляем его собственное состояние присутствия всем участникам/серверам комнаты.
    auto joined_state = current_state_for_user(joined_user_id);
    if (joined_state.state != pcp::api::PresenceState::OFFLINE ||
        (joined_state.last_active_ts > 0 &&
         now_ms - joined_state.last_active_ts <
             OFFLINE_USER_JOIN_THRESHOLD_MS)) {
      if (notifier_ && store_->presence) {
        const std::int64_t token =
            store_->presence->get_current_presence_token();
        notifier_->on_new_event(pcp::types::StreamKeyType::PRESENCE, token,
                                std::vector<std::string>{},
                                std::vector<std::string>{delta.room_id});
      }
      if (federation_queue_) {
        std::set<std::string> hosts =
            storage_controllers_ && storage_controllers_->state
                ? storage_controllers_->state->get_current_hosts_in_room(
                      delta.room_id)
                : store_->roommember->get_current_hosts_in_room(delta.room_id);
        std::vector<std::string> remote_hosts;
        for (const auto& h : hosts) {
          if (h != server_name_) {
            remote_hosts.push_back(h);
          }
        }
        if (!remote_hosts.empty()) {
          federation_queue_->send_presence_to_destinations({joined_state},
                                                           remote_hosts);
        }
      }
    }

    // 2. Помечаем вошедшего локального пользователя для получения полного присутствия
    //    при следующем /sync (чтобы он увидел присутствие участников новой комнаты).
    send_full_presence_to_users({joined_user_id});
  } else {
    // Удалённый пользователь вошёл в комнату: отправляем серверу этого пользователя
    // актуальные состояния локальных участников комнаты, которые не offline либо
    // были активны не более 7 дней назад (exact upstream 7-day threshold).
    std::string remote_host;
    try {
      remote_host = pcp::types::get_domain_from_id(joined_user_id);
    } catch (...) {
      return;
    }

    // Проверяем, является ли этот удалённый хост новым в комнате (если в комнате
    // уже были другие пользователи с того же хоста, он уже получает обновления).
    bool host_already_present = false;
    for (const auto& uid : room_users) {
      if (uid == joined_user_id) {
        continue;
      }
      try {
        if (pcp::types::get_domain_from_id(uid) == remote_host) {
          host_already_present = true;
          break;
        }
      } catch (...) {
      }
    }
    if (host_already_present) {
      return;
    }

    std::vector<std::string> local_members;
    for (const auto& uid : room_users) {
      if (is_mine_id(uid)) {
        local_members.push_back(uid);
      }
    }
    if (local_members.empty() || !federation_queue_) {
      return;
    }

    auto member_states = current_state_for_users(local_members);
    std::vector<pcp::api::UserPresenceState> states_to_push;
    for (const auto& [uid, st] : member_states) {
      if (st.state != pcp::api::PresenceState::OFFLINE ||
          (st.last_active_ts > 0 &&
           now_ms - st.last_active_ts < OFFLINE_USER_JOIN_THRESHOLD_MS)) {
        states_to_push.push_back(st);
      }
    }

    if (!states_to_push.empty()) {
      federation_queue_->send_presence_to_destinations(states_to_push,
                                                       {remote_host});
    }
  }
}

// ============================================================================
// Фабрика PresenceEventSource
// ============================================================================

std::shared_ptr<PresenceEventSource> make_presence_event_source(
    std::shared_ptr<pcp::storage::main::DataStore> store,
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<BasePresenceHandler> presence_handler) {
  std::set<std::string> excluded(
      config.server.rooms_to_exclude_from_presence.begin(),
      config.server.rooms_to_exclude_from_presence.end());

  std::shared_ptr<pcp::streams::PresenceRouterInterface> router =
      presence_handler ? presence_handler->presence_router() : nullptr;

  PresenceEventSource::CurrentStatesLookup lookup;
  if (presence_handler) {
    std::weak_ptr<BasePresenceHandler> weak_handler = presence_handler;
    lookup = [weak_handler](const std::vector<std::string>& user_ids)
        -> std::map<std::string, pcp::api::UserPresenceState> {
      if (auto locked = weak_handler.lock()) {
        return locked->current_state_for_users(user_ids);
      }
      return {};
    };
  }

  return std::make_shared<PresenceEventSource>(
      std::move(store), config.server.server_name, std::move(excluded),
      std::move(router), std::move(lookup));
}

}  // namespace pcp::handlers
