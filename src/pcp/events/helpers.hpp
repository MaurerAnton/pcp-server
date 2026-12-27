#pragma once

// Маршрутизатор обновлений присутствия (PresenceRouter) и модуль автоматического
// принятия приглашений (InviteAutoAccepter) (перевод
// synapse/events/presence_router.py и synapse/events/auto_accept_invites.py
// из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/config/federation_rooms.hpp"
#include "pcp/events/event.hpp"
#include "pcp/types/types.hpp"

#include <cstddef>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <variant>
#include <vector>

namespace pcp::config {
class ServerConfig;
}  // namespace pcp::config

namespace pcp::events {

// ============================================================================
// PresenceRouter (перевод synapse/events/presence_router.py)
// ============================================================================

// Строгий слабый порядок для UserPresenceState, позволяющий хранить состояния в std::set.
struct UserPresenceStateLess {
  [[nodiscard]] bool operator()(
      const api::UserPresenceState& lhs,
      const api::UserPresenceState& rhs) const noexcept;
};

using UserPresenceStateSet = std::set<api::UserPresenceState, UserPresenceStateLess>;
using UsersForStatesMap = std::unordered_map<std::string, UserPresenceStateSet>;

// Результат get_interested_users: либо множество user_id, либо маркер PresenceRouter::ALL_USERS.
using InterestedUsersResult = std::variant<std::set<std::string>, std::string>;

// Колбэки модулей маршрутизации присутствия (аналог GET_USERS_FOR_STATES_CALLBACK и
// GET_INTERESTED_USERS_CALLBACK).
using GetUsersForStatesCallback =
    std::function<UsersForStatesMap(const std::vector<api::UserPresenceState>&)>;
using GetInterestedUsersCallback =
    std::function<InterestedUsersResult(const std::string&)>;

// Интерфейс устаревшего подключаемого модуля маршрутизации присутствия
// (для load_legacy_presence_router).
class LegacyPresenceRouterModule {
 public:
  virtual ~LegacyPresenceRouterModule() = default;

  [[nodiscard]] virtual bool implements_get_users_for_states() const noexcept {
    return false;
  }
  [[nodiscard]] virtual bool implements_get_interested_users() const noexcept {
    return false;
  }

  virtual UsersForStatesMap get_users_for_states(
      const std::vector<api::UserPresenceState>& state_updates);
  virtual InterestedUsersResult get_interested_users(const std::string& user_id);
};

// Фабрика создания экземпляра устаревшего модуля presence_router по имени класса и конфигурации.
using LegacyPresenceRouterFactory =
    std::function<std::shared_ptr<LegacyPresenceRouterModule>(
        const std::string& module_class, const pcp::Json& config)>;

// Маршрутизатор обновлений присутствия пользователей по дополнительным направлениям,
// зарегистрированным модулями расширения.
class PresenceRouter {
 public:
  // Специальный маркер: пользователь должен получать все локальные и удалённые обновления presence.
  static constexpr std::string_view ALL_USERS = "ALL";

  PresenceRouter() = default;

  // Регистрирует парные колбэки маршрутизации присутствия.
  // Модуль обязан предоставить либо оба колбэка, либо ни одного; при передаче только
  // одного выбрасывается std::runtime_error.
  void register_presence_router_callbacks(
      GetUsersForStatesCallback get_users_for_states = nullptr,
      GetInterestedUsersCallback get_interested_users = nullptr);

  // Определяет дополнительные пары user_id -> множество обновлений присутствия,
  // которые должны быть доставлены пользователям.
  [[nodiscard]] UsersForStatesMap get_users_for_states(
      const std::vector<api::UserPresenceState>& state_updates) const;

  // Возвращает множество user_id, за чьим присутствием следит локальный user_id
  // сверх общих комнат, либо строку PresenceRouter::ALL_USERS.
  [[nodiscard]] InterestedUsersResult get_interested_users(
      const std::string& user_id) const;

  // Проверяет, равен ли результат get_interested_users маркеру PresenceRouter::ALL_USERS.
  [[nodiscard]] static bool is_all_users(const InterestedUsersResult& result) noexcept;

  [[nodiscard]] std::size_t callback_count() const;

 private:
  mutable std::mutex mutex_;
  std::vector<GetUsersForStatesCallback> get_users_for_states_callbacks_;
  std::vector<GetInterestedUsersCallback> get_interested_users_callbacks_;
};

// Загружает устаревший модуль presence_router из конфигурации сервера и регистрирует
// его хуки в PresenceRouter (перевод load_legacy_presence_router).
void load_legacy_presence_router(
    const config::ServerConfig& server_config,
    PresenceRouter& router,
    const LegacyPresenceRouterFactory& factory = {});

// ============================================================================
// InviteAutoAccepter (перевод synapse/events/auto_accept_invites.py)
// ============================================================================

// Абстрактный интерфейс ModuleApi, используемый модулем автопринятия приглашений.
class AutoAcceptInvitesModuleApi {
 public:
  virtual ~AutoAcceptInvitesModuleApi() = default;

  [[nodiscard]] virtual const std::string& server_name() const = 0;
  [[nodiscard]] virtual const std::optional<std::string>& worker_name() const = 0;
  [[nodiscard]] virtual bool is_mine(std::string_view user_id) const = 0;

  virtual std::optional<types::UserInfo> get_userinfo_by_id(
      const std::string& user_id) = 0;

  virtual std::optional<pcp::Json> get_global_account_data(
      const std::string& user_id, std::string_view data_type) = 0;

  virtual void put_global_account_data(
      const std::string& user_id,
      std::string_view data_type,
      const pcp::Json& content) = 0;

  // Отправляет событие изменения членства (например, "join") и возвращает созданное событие.
  virtual EventPtr update_room_membership(
      const std::string& sender,
      const std::string& target,
      const std::string& room_id,
      const std::string& new_membership) = 0;

  // Задержка между повторными попытками make_join (в секундах).
  virtual void sleep_seconds(double seconds) = 0;

  // Регистрирует обработчик новых событий (аналог register_third_party_rules_callbacks).
  virtual void register_on_new_event_callback(
      std::function<void(const EventBase&)> callback) = 0;

  // Запускает задачу в контексте фонового процесса (по умолчанию использует
  // pcp::metrics::run_as_background_process).
  virtual void run_background_task(
      const std::string& desc, std::function<void()> task);
};

// Модуль автоматического принятия приглашений в комнаты для локальных пользователей.
class InviteAutoAccepter {
 public:
  // Максимальное число попыток отправки join при экспоненциальном backoff.
  static constexpr int MAX_JOIN_RETRIES = 5;

  InviteAutoAccepter(
      config::AutoAcceptInvitesConfig config, AutoAcceptInvitesModuleApi* api);

  InviteAutoAccepter(const InviteAutoAccepter&) = delete;
  InviteAutoAccepter& operator=(const InviteAutoAccepter&) = delete;
  InviteAutoAccepter(InviteAutoAccepter&&) = delete;
  InviteAutoAccepter& operator=(InviteAutoAccepter&&) = delete;

  // Обрабатывает новое событие и при выполнении всех условий конфигурации
  // запускает автоматический вход пользователя в комнату (и помечает DM в m.direct).
  void on_new_event(const EventBase& event);

  // Добавляет комнату room_id в глобальные данные аккаунта m.direct пользователя user_id
  // для собеседника dm_user_id.
  void mark_room_as_direct_message(
      const std::string& user_id,
      const std::string& dm_user_id,
      const std::string& room_id);

  // Повторяет отправку update_room_membership до MAX_JOIN_RETRIES раз с задержками
  // 0, 1, 2, 4, 8 секунд (обход состояния гонки при федеративных приглашениях).
  void retry_make_join(
      const std::string& sender,
      const std::string& target,
      const std::string& room_id,
      const std::string& new_membership);

  [[nodiscard]] const std::string& server_name() const noexcept { return server_name_; }
  [[nodiscard]] const config::AutoAcceptInvitesConfig& config() const noexcept {
    return config_;
  }
  [[nodiscard]] bool is_active() const noexcept { return active_; }

 private:
  AutoAcceptInvitesModuleApi* api_ = nullptr;
  std::string server_name_;
  config::AutoAcceptInvitesConfig config_;
  bool active_ = false;
};

}  // namespace pcp::events
