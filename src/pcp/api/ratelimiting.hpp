#pragma once

// Ограничение частоты запросов по алгоритму leaky-bucket
// (перевод synapse/api/ratelimiting.py и RatelimitSettings из
// synapse/config/ratelimiting.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/wheel_timer.hpp"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>

namespace pcp::api {

// Настройки ограничителя частоты (перевод synapse.config.ratelimiting.RatelimitSettings).
struct RatelimitSettings {
  std::string key;
  double per_second = 0.17;
  std::int64_t burst_count = 3;

  // Разбирает конфигурацию вида config["a"]["b"]["c"] по ключу с разделителем '.'.
  // При отсутствии секции подставляет значения по умолчанию.
  [[nodiscard]] static RatelimitSettings parse(
      const pcp::Json& config,
      const std::string& key,
      double default_per_second = 0.17,
      std::int64_t default_burst_count = 3);

  [[nodiscard]] pcp::Json to_json() const;

  bool operator==(const RatelimitSettings&) const = default;
};

// Переопределение лимитов пользователя из таблицы ratelimit_override.
// Если messages_per_second отсутствует или равно 0, ограничение отключено.
struct UserRatelimitOverride {
  std::optional<double> messages_per_second;
  std::optional<std::int64_t> burst_count;

  bool operator==(const UserRatelimitOverride&) const = default;
};

// Сведения о сервисе приложений, необходимые для проверки освобождения от лимитов.
struct RatelimitAppServiceInfo {
  std::string id;
  bool rate_limited = true;

  [[nodiscard]] bool is_rate_limited() const noexcept { return rate_limited; }
};

// Легковесное описание инициатора запроса для Ratelimiter (без зависимости от pcp/types).
struct RatelimitRequester {
  std::string user_id;
  std::string authenticated_entity;
  std::optional<std::string> app_service_id;

  [[nodiscard]] const std::string& effective_authenticated_entity()
      const noexcept {
    return authenticated_entity.empty() ? user_id : authenticated_entity;
  }
};

// Абстрактный интерфейс хранилища для исключения циклической зависимости от storage/.
class RatelimitStoreInterface {
 public:
  virtual ~RatelimitStoreInterface() = default;

  virtual std::optional<RatelimitAppServiceInfo> get_app_service_by_id(
      const std::string& as_id) = 0;

  virtual std::optional<RatelimitAppServiceInfo> get_app_service_by_user_id(
      const std::string& user_id) = 0;

  virtual std::optional<UserRatelimitOverride> get_ratelimit_for_user(
      const std::string& user_id) = 0;
};

// Абстрактный интерфейс колбэков модулей (перевод RatelimitModuleApiCallbacks).
class RatelimitModuleCallbacks {
 public:
  virtual ~RatelimitModuleCallbacks() = default;

  virtual std::optional<RatelimitSettings> get_ratelimit_override_for_user(
      const std::string& user_id, const std::string& limiter_name) = 0;
};

// Состояние отдельной корзины (leaky bucket) для ключа ограничителя.
struct ActionCountEntry {
  // Накопленное количество действий с момента последнего опустошения корзины.
  std::int64_t action_count = 0;
  // Метка времени (в секундах), когда корзина последний раз была полностью пустой.
  double time_start = 0.0;
  // Скорость утечки (действий в секунду) для данной корзины.
  double rate_hz = 0.0;

  bool operator==(const ActionCountEntry&) const = default;
};

// Ограничитель частоты действий по произвольным ключам на базе leaky-bucket
// (перевод synapse.api.ratelimiting.Ratelimiter).
class Ratelimiter {
 public:
  Ratelimiter(
      RatelimitStoreInterface* store,
      pcp::util::Clock& clock,
      RatelimitSettings cfg,
      RatelimitModuleCallbacks* ratelimit_callbacks = nullptr);
  ~Ratelimiter();

  Ratelimiter(const Ratelimiter&) = delete;
  Ratelimiter& operator=(const Ratelimiter&) = delete;

  // Проверяет, допустимо ли выполнение n_actions действий в текущий момент.
  // Возвращает пару (allowed, time_allowed_s), где time_allowed_s == -1.0 при rate_hz <= 0
  // или при отключённом ограничении.
  [[nodiscard]] std::pair<bool, double> can_do_action(
      const std::optional<RatelimitRequester>& requester,
      const std::optional<std::string>& key = std::nullopt,
      std::optional<double> rate_hz = std::nullopt,
      std::optional<std::int64_t> burst_count = std::nullopt,
      bool update = true,
      std::int64_t n_actions = 1,
      std::optional<double> time_now_s = std::nullopt);

  // Удобная перегрузка для проверки по строковому ключу без requester.
  [[nodiscard]] std::pair<bool, double> can_do_action(
      const std::string& key,
      std::optional<double> rate_hz = std::nullopt,
      std::optional<std::int64_t> burst_count = std::nullopt,
      bool update = true,
      std::int64_t n_actions = 1,
      std::optional<double> time_now_s = std::nullopt);

  // Регистрирует выполнение действия, даже если оно превышает лимит
  // (n_actions может быть отрицательным для возврата квоты).
  void record_action(
      const std::optional<RatelimitRequester>& requester,
      const std::optional<std::string>& key = std::nullopt,
      std::int64_t n_actions = 1,
      std::optional<double> time_now_s = std::nullopt);

  void record_action(
      const std::string& key,
      std::int64_t n_actions = 1,
      std::optional<double> time_now_s = std::nullopt);

  // Проверяет лимит и выбрасывает LimitExceededError (HTTP 429) с точным
  // retry_after_ms при отказе.
  void ratelimit(
      const std::optional<RatelimitRequester>& requester,
      const std::optional<std::string>& key = std::nullopt,
      std::optional<double> rate_hz = std::nullopt,
      std::optional<std::int64_t> burst_count = std::nullopt,
      bool update = true,
      std::int64_t n_actions = 1,
      std::optional<double> time_now_s = std::nullopt,
      std::optional<double> pause = 0.5);

  void ratelimit(
      const std::string& key,
      std::optional<double> rate_hz = std::nullopt,
      std::optional<std::int64_t> burst_count = std::nullopt,
      bool update = true,
      std::int64_t n_actions = 1,
      std::optional<double> time_now_s = std::nullopt,
      std::optional<double> pause = 0.5);

  // Возвращает текущее состояние корзины для ключа (или пустую корзину на time_now_s).
  [[nodiscard]] ActionCountEntry get_action_count(
      const std::string& key,
      std::optional<double> time_now_s = std::nullopt) const;

  // Возвращает текущее расчётное число невытекших токенов в корзине на момент time_now_s.
  [[nodiscard]] double get_effective_action_count(
      const std::string& key,
      std::optional<double> time_now_s = std::nullopt) const;

  // Задаёт или снимает локальное переопределение лимита для конкретного ключа.
  void set_key_override(const std::string& key, RatelimitSettings settings);
  void remove_key_override(const std::string& key);
  [[nodiscard]] std::optional<RatelimitSettings> get_key_override(
      const std::string& key) const;

  // Принудительно очищает просроченные записи (обычно вызывается каждые 15 секунд).
  void prune_message_counts(std::optional<double> time_now_s = std::nullopt);

  [[nodiscard]] std::size_t tracked_key_count() const;
  [[nodiscard]] double rate_hz() const noexcept { return rate_hz_; }
  [[nodiscard]] std::int64_t burst_count() const noexcept {
    return burst_count_;
  }
  [[nodiscard]] const std::string& limiter_name() const noexcept {
    return limiter_name_;
  }

 private:
  struct State {
    mutable std::mutex mutex;
    std::unordered_map<std::string, ActionCountEntry> actions;
    std::unordered_map<std::string, RatelimitSettings> key_overrides;
    pcp::util::WheelTimer<std::string> timer;
  };

  [[nodiscard]] static std::string resolve_key(
      const std::optional<RatelimitRequester>& requester,
      const std::optional<std::string>& key);

  static void record_action_inner_locked(
      State& state,
      const std::string& key,
      std::int64_t action_count,
      double time_start,
      double rate_hz,
      double time_now_s);

  static void prune_state(State& state, double time_now_s);

  RatelimitStoreInterface* store_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  double rate_hz_ = 0.0;
  std::int64_t burst_count_ = 0;
  std::string limiter_name_;
  RatelimitModuleCallbacks* ratelimit_callbacks_ = nullptr;

  std::shared_ptr<State> state_;
  std::shared_ptr<pcp::util::LoopingCall> prune_call_;
};

// Специализированный ограничитель отправки событий и админских редакций
// (перевод synapse.api.ratelimiting.RequestRatelimiter).
class RequestRatelimiter {
 public:
  RequestRatelimiter(
      RatelimitStoreInterface* store,
      pcp::util::Clock& clock,
      RatelimitSettings rc_message,
      std::optional<RatelimitSettings> rc_admin_redaction = std::nullopt);

  void ratelimit(
      const RatelimitRequester& requester,
      bool update = true,
      bool is_admin_redaction = false,
      std::int64_t n_actions = 1,
      std::optional<double> time_now_s = std::nullopt);

  [[nodiscard]] Ratelimiter& request_ratelimiter() noexcept {
    return request_ratelimiter_;
  }
  [[nodiscard]] Ratelimiter* admin_redaction_ratelimiter() noexcept {
    return admin_redaction_ratelimiter_.get();
  }

 private:
  RatelimitStoreInterface* store_ = nullptr;
  RatelimitSettings rc_message_;
  Ratelimiter request_ratelimiter_;
  std::unique_ptr<Ratelimiter> admin_redaction_ratelimiter_;
};

}  // namespace pcp::api
