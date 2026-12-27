#pragma once

// Блокировка аутентификации и операций при превышении лимитов MAU или отключении сервера
// (перевод synapse/api/auth_blocking.py из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::api {

// Зарезервированный сторонний идентификатор (3PID) для исключения из лимита MAU.
struct ReservedThreepid {
  std::string medium;
  std::string address;

  bool operator==(const ReservedThreepid&) const = default;
};

// Проверяет, входит ли 3PID в список зарезервированных (аналог is_threepid_reserved).
[[nodiscard]] bool is_threepid_reserved(
    const std::vector<ReservedThreepid>& reserved_threepids,
    const ReservedThreepid& threepid) noexcept;

[[nodiscard]] bool is_threepid_reserved(
    const std::vector<ReservedThreepid>& reserved_threepids,
    const pcp::Json& threepid);

// Легковесное описание инициатора запроса для AuthBlocking (без зависимости от pcp/types).
struct AuthBlockingRequester {
  std::string authenticated_entity;
  std::optional<std::string> app_service_id;
};

// Конфигурация модуля блокировки по лимитам ресурсов.
struct AuthBlockingConfig {
  // MXID системного пользователя Server Notices (никогда не блокируется).
  std::optional<std::string> server_notices_mxid;
  // Флаг полного отключения домашнего сервера.
  bool hs_disabled = false;
  // Текст ошибки при отключённом домашнем сервере.
  std::string hs_disabled_message = "Homeserver has been disabled";
  // Контакт администратора для поля admin_contact в ResourceLimitError.
  std::optional<std::string> admin_contact;
  // Максимально допустимое число ежемесячно активных пользователей (MAU).
  std::int64_t max_mau_value = 0;
  // Включено ли ограничение использования по MAU.
  bool limit_usage_by_mau = false;
  // Список зарезервированных 3PID, допускаемых к регистрации сверх лимита MAU.
  std::vector<ReservedThreepid> mau_limits_reserved_threepids;
  // Учитывать ли пользователей сервисов приложений в лимитах MAU.
  bool track_appservice_user_ips = false;
  // Имя локального домашнего сервера.
  std::string server_name;
  // Опциональный предикат проверки принадлежности имени сервера текущему инстансу.
  std::function<bool(std::string_view)> is_mine_server_name;
};

// Абстрактный интерфейс хранилища для исключения циклической зависимости от storage/.
class AuthBlockingStoreInterface {
 public:
  virtual ~AuthBlockingStoreInterface() = default;

  virtual bool is_support_user(const std::string& user_id) = 0;
  virtual std::optional<std::int64_t> user_last_seen_monthly_active(
      const std::string& user_id) = 0;
  virtual bool is_trial_user(const std::string& user_id) = 0;
  virtual std::int64_t get_monthly_active_count() = 0;
};

// Хук интеграции с Server Notices при срабатывании блокировки по ресурсному лимиту
// (например, для отправки системного уведомления m.server_notice.usage_limit_reached).
using ServerNoticesBlockingHook = std::function<void(
    const std::string& user_id,
    std::string_view limit_type,
    const std::optional<std::string>& admin_contact)>;

// Проверка блокировки пользователей по MAU или глобальному флагу hs_disabled
// (перевод synapse.api.auth_blocking.AuthBlocking).
class AuthBlocking {
 public:
  AuthBlocking(
      AuthBlockingStoreInterface* store,
      AuthBlockingConfig config = {},
      ServerNoticesBlockingHook server_notices_hook = {});

  // Проверяет, должен ли запрос/пользователь быть отклонён с ResourceLimitError (HTTP 403).
  // Одновременная передача user_id и requester считается ошибкой (std::invalid_argument).
  // При включённом limit_usage_by_mau одновременная передача user_id и threepid запрещена.
  void check_auth_blocking(
      const std::optional<std::string>& user_id = std::nullopt,
      const std::optional<ReservedThreepid>& threepid = std::nullopt,
      const std::optional<std::string>& user_type = std::nullopt,
      const std::optional<AuthBlockingRequester>& requester =
          std::nullopt) const;

  // Перегрузка с передачей 3PID в виде JSON-объекта {"medium": ..., "address": ...}.
  void check_auth_blocking_json(
      const std::optional<std::string>& user_id,
      const std::optional<pcp::Json>& threepid,
      const std::optional<std::string>& user_type = std::nullopt,
      const std::optional<AuthBlockingRequester>& requester =
          std::nullopt) const;

  void set_server_notices_hook(ServerNoticesBlockingHook hook);
  void set_server_notices_mxid(std::optional<std::string> mxid);

  [[nodiscard]] const AuthBlockingConfig& config() const noexcept {
    return config_;
  }

 private:
  [[nodiscard]] bool is_mine_server_name(std::string_view name) const;
  void notify_server_notices(
      const std::optional<std::string>& user_id,
      std::string_view limit_type) const;

  AuthBlockingStoreInterface* store_ = nullptr;
  AuthBlockingConfig config_{};
  ServerNoticesBlockingHook server_notices_hook_;
};

}  // namespace pcp::api
