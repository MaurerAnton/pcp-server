#include "pcp/api/ratelimiting.hpp"

#include "pcp/util/duration.hpp"

#include <cmath>
#include <stdexcept>

namespace pcp::api {

// ============================================================================
// RatelimitSettings
// ============================================================================

RatelimitSettings RatelimitSettings::parse(
    const pcp::Json& config,
    const std::string& key,
    double default_per_second,
    std::int64_t default_burst_count) {
  const pcp::Json* current = &config;
  std::size_t start = 0;

  while (start <= key.size()) {
    const std::size_t dot = key.find('.', start);
    const std::string part =
        (dot == std::string::npos) ? key.substr(start)
                                   : key.substr(start, dot - start);

    if (current != nullptr && current->is_object()) {
      const auto it = current->find(part);
      if (it != current->end()) {
        current = &(*it);
      } else {
        current = nullptr;
      }
    } else {
      current = nullptr;
    }

    if (dot == std::string::npos) {
      break;
    }
    start = dot + 1;
  }

  double per_second = default_per_second;
  std::int64_t burst_count = default_burst_count;

  if (current != nullptr && current->is_object()) {
    if (const auto it = current->find("per_second");
        it != current->end() && it->is_number()) {
      per_second = it->get<double>();
    }
    if (const auto it = current->find("burst_count");
        it != current->end() && it->is_number()) {
      burst_count = static_cast<std::int64_t>(it->get<double>());
    }
  }

  return RatelimitSettings{key, per_second, burst_count};
}

pcp::Json RatelimitSettings::to_json() const {
  return pcp::Json{
      {"key", key},
      {"per_second", per_second},
      {"burst_count", burst_count},
  };
}

// ============================================================================
// Ratelimiter
// ============================================================================

Ratelimiter::Ratelimiter(
    RatelimitStoreInterface* store,
    pcp::util::Clock& clock,
    RatelimitSettings cfg,
    RatelimitModuleCallbacks* ratelimit_callbacks)
    : store_(store),
      clock_(&clock),
      rate_hz_(cfg.per_second),
      burst_count_(cfg.burst_count),
      limiter_name_(std::move(cfg.key)),
      ratelimit_callbacks_(ratelimit_callbacks),
      state_(std::make_shared<State>()) {
  std::weak_ptr<State> weak_state = state_;
  pcp::util::Clock* clock_ptr = clock_;
  // Периодическая очистка просроченных корзин каждые 15 секунд (как в Synapse).
  prune_call_ = clock_->looping_call(
      [weak_state = std::move(weak_state), clock_ptr]() {
        if (auto locked = weak_state.lock()) {
          prune_state(*locked, clock_ptr->time());
        }
      },
      pcp::util::Duration::from_seconds(15).as_secs());
}

Ratelimiter::~Ratelimiter() {
  if (prune_call_) {
    prune_call_->stop();
  }
}

std::string Ratelimiter::resolve_key(
    const std::optional<RatelimitRequester>& requester,
    const std::optional<std::string>& key) {
  if (key.has_value()) {
    return *key;
  }
  if (!requester.has_value()) {
    throw std::invalid_argument(
        "Must supply at least one of `requester` or `key`");
  }
  return requester->user_id;
}

void Ratelimiter::record_action_inner_locked(
    State& state,
    const std::string& key,
    std::int64_t action_count,
    double time_start,
    double rate_hz,
    double time_now_s) {
  if (rate_hz <= 0.0) {
    if (action_count <= 0) {
      state.actions.erase(key);
    } else {
      state.actions[key] = ActionCountEntry{action_count, time_start, rate_hz};
    }
    return;
  }

  double prune_time_s =
      time_start + static_cast<double>(action_count) / rate_hz;

  // Если время очистки уже в прошлом, удаляем запись вместо вставки и немедленного удаления.
  if (prune_time_s <= time_now_s) {
    state.actions.erase(key);
    return;
  }

  state.actions[key] = ActionCountEntry{action_count, time_start, rate_hz};

  // Планируем очистку немного позже истечения, чтобы сработавший таймер точно мог её удалить.
  prune_time_s += 0.1;

  state.timer.insert(
      static_cast<std::int64_t>(time_now_s * 1000.0),
      key,
      static_cast<std::int64_t>(prune_time_s * 1000.0));
}

void Ratelimiter::prune_state(State& state, double time_now_s) {
  std::lock_guard<std::mutex> lock(state.mutex);

  const auto to_prune =
      state.timer.fetch(static_cast<std::int64_t>(time_now_s * 1000.0));

  for (const auto& key : to_prune) {
    const auto it = state.actions.find(key);
    if (it == state.actions.end()) {
      continue;
    }

    const ActionCountEntry& entry = it->second;
    if (entry.rate_hz <= 0.0) {
      continue;
    }

    const double time_delta = time_now_s - entry.time_start;
    if (static_cast<double>(entry.action_count) - time_delta * entry.rate_hz >
        0.0) {
      continue;
    }

    state.actions.erase(it);
  }
}

std::pair<bool, double> Ratelimiter::can_do_action(
    const std::optional<RatelimitRequester>& requester,
    const std::optional<std::string>& key,
    std::optional<double> rate_hz,
    std::optional<std::int64_t> burst_count,
    bool update,
    std::int64_t n_actions,
    std::optional<double> time_now_s) {
  const std::string eff_key = resolve_key(requester, key);

  if (requester.has_value() && store_ != nullptr) {
    // Отключаем ограничение для пользователей сервисов приложений с rate_limited: false.
    if (requester->app_service_id.has_value() &&
        !requester->app_service_id->empty()) {
      const auto app_service =
          store_->get_app_service_by_id(*requester->app_service_id);
      if (app_service.has_value() && !app_service->is_rate_limited()) {
        return {true, -1.0};
      }
    }

    // Проверяем, отключено ли ограничение частоты для пользователя в ratelimit_override
    // (null или 0 в messages_per_second полностью отключает все ограничители для пользователя).
    const auto override =
        store_->get_ratelimit_for_user(requester->effective_authenticated_entity());
    if (override.has_value() &&
        (!override->messages_per_second.has_value() ||
         *override->messages_per_second == 0.0)) {
      return {true, -1.0};
    }
  }

  if (requester.has_value() && ratelimit_callbacks_ != nullptr) {
    // Переопределение для данного конкретного ограничителя из Module API.
    const auto module_override =
        ratelimit_callbacks_->get_ratelimit_override_for_user(
            requester->user_id, limiter_name_);
    if (module_override.has_value()) {
      rate_hz = module_override->per_second;
      burst_count = module_override->burst_count;
    }
  }

  const double now_s = time_now_s.value_or(clock_->time());

  std::lock_guard<std::mutex> lock(state_->mutex);

  // Локальное переопределение лимита для конкретного ключа (если не задано явно в вызове).
  double eff_rate_hz = rate_hz_;
  std::int64_t eff_burst_count = burst_count_;
  if (const auto ov_it = state_->key_overrides.find(eff_key);
      ov_it != state_->key_overrides.end()) {
    eff_rate_hz = ov_it->second.per_second;
    eff_burst_count = ov_it->second.burst_count;
  }
  if (rate_hz.has_value()) {
    eff_rate_hz = *rate_hz;
  }
  if (burst_count.has_value()) {
    eff_burst_count = *burst_count;
  }

  // Читаем текущее состояние корзины (или создаём пустую корзину на текущий момент).
  std::int64_t action_count = 0;
  double time_start = now_s;
  if (const auto it = state_->actions.find(eff_key);
      it != state_->actions.end()) {
    action_count = it->second.action_count;
    time_start = it->second.time_start;
  }

  // Вычисляем число оставшихся в корзине токенов с учётом утечки за прошедшее время.
  const double time_delta = now_s - time_start;
  double performed_count =
      static_cast<double>(action_count) - time_delta * eff_rate_hz;
  if (performed_count < 0.0) {
    performed_count = 0.0;
    action_count = 0;
    time_start = now_s;
  }

  // Сравниваем performed_count > burst_count - n_actions (как в Synapse, чтобы избежать
  // погрешностей округления при сложении дробного performed_count с n_actions).
  bool allowed = false;
  if (performed_count > static_cast<double>(eff_burst_count - n_actions)) {
    allowed = false;
  } else {
    allowed = true;
    action_count += n_actions;
  }

  if (allowed && update) {
    record_action_inner_locked(
        *state_, eff_key, action_count, time_start, eff_rate_hz, now_s);
  }

  double time_allowed = -1.0;
  if (eff_rate_hz > 0.0) {
    time_allowed =
        time_start +
        static_cast<double>(action_count - eff_burst_count + 1) / eff_rate_hz;
    if (time_allowed < now_s) {
      time_allowed = now_s;
    }
  }

  return {allowed, time_allowed};
}

std::pair<bool, double> Ratelimiter::can_do_action(
    const std::string& key,
    std::optional<double> rate_hz,
    std::optional<std::int64_t> burst_count,
    bool update,
    std::int64_t n_actions,
    std::optional<double> time_now_s) {
  return can_do_action(
      std::nullopt,
      std::optional<std::string>(key),
      rate_hz,
      burst_count,
      update,
      n_actions,
      time_now_s);
}

void Ratelimiter::record_action(
    const std::optional<RatelimitRequester>& requester,
    const std::optional<std::string>& key,
    std::int64_t n_actions,
    std::optional<double> time_now_s) {
  const std::string eff_key = resolve_key(requester, key);
  const double now_s = time_now_s.value_or(clock_->time());

  std::lock_guard<std::mutex> lock(state_->mutex);

  ActionCountEntry entry{0, now_s, rate_hz_};
  if (const auto ov_it = state_->key_overrides.find(eff_key);
      ov_it != state_->key_overrides.end()) {
    entry.rate_hz = ov_it->second.per_second;
  }
  if (const auto it = state_->actions.find(eff_key);
      it != state_->actions.end()) {
    entry = it->second;
  }

  record_action_inner_locked(
      *state_,
      eff_key,
      entry.action_count + n_actions,
      entry.time_start,
      entry.rate_hz,
      now_s);
}

void Ratelimiter::record_action(
    const std::string& key,
    std::int64_t n_actions,
    std::optional<double> time_now_s) {
  record_action(
      std::nullopt, std::optional<std::string>(key), n_actions, time_now_s);
}

void Ratelimiter::ratelimit(
    const std::optional<RatelimitRequester>& requester,
    const std::optional<std::string>& key,
    std::optional<double> rate_hz,
    std::optional<std::int64_t> burst_count,
    bool update,
    std::int64_t n_actions,
    std::optional<double> time_now_s,
    std::optional<double> pause) {
  const double now_s = time_now_s.value_or(clock_->time());

  const auto [allowed, time_allowed] = can_do_action(
      requester, key, rate_hz, burst_count, update, n_actions, now_s);

  if (!allowed) {
    const auto retry_after_ms =
        static_cast<std::int64_t>(1000.0 * (time_allowed - now_s));
    throw LimitExceededError(
        limiter_name_,
        HttpStatus::TOO_MANY_REQUESTS,
        retry_after_ms,
        Codes::LIMIT_EXCEEDED,
        pause);
  }
}

void Ratelimiter::ratelimit(
    const std::string& key,
    std::optional<double> rate_hz,
    std::optional<std::int64_t> burst_count,
    bool update,
    std::int64_t n_actions,
    std::optional<double> time_now_s,
    std::optional<double> pause) {
  ratelimit(
      std::nullopt,
      std::optional<std::string>(key),
      rate_hz,
      burst_count,
      update,
      n_actions,
      time_now_s,
      pause);
}

ActionCountEntry Ratelimiter::get_action_count(
    const std::string& key, std::optional<double> time_now_s) const {
  const double now_s = time_now_s.value_or(clock_->time());
  std::lock_guard<std::mutex> lock(state_->mutex);
  if (const auto it = state_->actions.find(key); it != state_->actions.end()) {
    return it->second;
  }
  double eff_rate_hz = rate_hz_;
  if (const auto ov_it = state_->key_overrides.find(key);
      ov_it != state_->key_overrides.end()) {
    eff_rate_hz = ov_it->second.per_second;
  }
  return ActionCountEntry{0, now_s, eff_rate_hz};
}

double Ratelimiter::get_effective_action_count(
    const std::string& key, std::optional<double> time_now_s) const {
  const double now_s = time_now_s.value_or(clock_->time());
  const ActionCountEntry entry = get_action_count(key, now_s);
  const double time_delta = now_s - entry.time_start;
  const double remaining =
      static_cast<double>(entry.action_count) - time_delta * entry.rate_hz;
  return remaining > 0.0 ? remaining : 0.0;
}

void Ratelimiter::set_key_override(
    const std::string& key, RatelimitSettings settings) {
  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->key_overrides[key] = std::move(settings);
}

void Ratelimiter::remove_key_override(const std::string& key) {
  std::lock_guard<std::mutex> lock(state_->mutex);
  state_->key_overrides.erase(key);
}

std::optional<RatelimitSettings> Ratelimiter::get_key_override(
    const std::string& key) const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  if (const auto it = state_->key_overrides.find(key);
      it != state_->key_overrides.end()) {
    return it->second;
  }
  return std::nullopt;
}

void Ratelimiter::prune_message_counts(std::optional<double> time_now_s) {
  prune_state(*state_, time_now_s.value_or(clock_->time()));
}

std::size_t Ratelimiter::tracked_key_count() const {
  std::lock_guard<std::mutex> lock(state_->mutex);
  return state_->actions.size();
}

// ============================================================================
// RequestRatelimiter
// ============================================================================

RequestRatelimiter::RequestRatelimiter(
    RatelimitStoreInterface* store,
    pcp::util::Clock& clock,
    RatelimitSettings rc_message,
    std::optional<RatelimitSettings> rc_admin_redaction)
    : store_(store),
      rc_message_(std::move(rc_message)),
      request_ratelimiter_(
          store,
          clock,
          RatelimitSettings{rc_message_.key, 0.0, 0}) {
  if (rc_admin_redaction.has_value()) {
    admin_redaction_ratelimiter_ = std::make_unique<Ratelimiter>(
        store, clock, std::move(*rc_admin_redaction));
  }
}

void RequestRatelimiter::ratelimit(
    const RatelimitRequester& requester,
    bool update,
    bool is_admin_redaction,
    std::int64_t n_actions,
    std::optional<double> time_now_s) {
  const std::string& user_id = requester.user_id;

  // Отправитель самого сервиса приложений никогда не ограничивается по частоте.
  if (store_ != nullptr &&
      store_->get_app_service_by_user_id(user_id).has_value()) {
    return;
  }

  double messages_per_second = rc_message_.per_second;
  std::int64_t burst_count = rc_message_.burst_count;

  if (store_ != nullptr) {
    const auto override = store_->get_ratelimit_for_user(user_id);
    if (override.has_value()) {
      // Null или 0 в messages_per_second полностью отключает ограничение для пользователя.
      if (!override->messages_per_second.has_value() ||
          *override->messages_per_second == 0.0) {
        return;
      }
      messages_per_second = *override->messages_per_second;
      if (override->burst_count.has_value()) {
        burst_count = *override->burst_count;
      }
    }
  }

  if (is_admin_redaction && admin_redaction_ratelimiter_ != nullptr) {
    admin_redaction_ratelimiter_->ratelimit(
        requester,
        std::nullopt,
        std::nullopt,
        std::nullopt,
        update,
        n_actions,
        time_now_s);
  } else {
    request_ratelimiter_.ratelimit(
        requester,
        std::nullopt,
        messages_per_second,
        burst_count,
        update,
        n_actions,
        time_now_s);
  }
}

}  // namespace pcp::api
