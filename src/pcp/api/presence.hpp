#pragma once

// Структуры состояния присутствия пользователей и вспомогательные функции
// сериализации (перевод synapse/api/presence.py и helpers из
// synapse/handlers/presence.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/api/constants.hpp"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace pcp::api {

// Текущее состояние присутствия отдельного устройства пользователя.
struct UserDevicePresenceState {
  // Идентификатор пользователя Matrix (@localpart:server).
  std::string user_id;
  // Идентификатор устройства пользователя (может отсутствовать для псевдоустройств).
  std::optional<std::string> device_id;
  // Состояние присутствия (см. PresenceState).
  std::string state = std::string(PresenceState::OFFLINE);
  // Время последней активности устройства на сервере (мс с эпохи Unix).
  std::int64_t last_active_ts = 0;
  // Время последнего завершённого /sync (или event stream) устройства (мс).
  std::int64_t last_sync_ts = 0;

  // Возвращает состояние присутствия устройства по умолчанию (OFFLINE, ts = 0).
  [[nodiscard]] static UserDevicePresenceState default_state(
      std::string user_id,
      std::optional<std::string> device_id = std::nullopt);

  [[nodiscard]] pcp::Json as_dict() const;
  [[nodiscard]] static UserDevicePresenceState from_dict(const pcp::Json& data);

  bool operator==(const UserDevicePresenceState&) const = default;
};

// Текущее агрегированное состояние присутствия пользователя.
struct UserPresenceState {
  // Описание частичного обновления полей для copy_and_replace (аналог attr.evolve).
  // Для status_msg двойной std::optional позволяет различать:
  //   - std::nullopt: оставить текущее значение без изменений;
  //   - std::optional<std::string>{std::nullopt}: явно сбросить status_msg в null;
  //   - std::optional<std::string>{"..."}: установить новое сообщение статуса.
  struct Patch {
    std::optional<std::string> user_id = std::nullopt;
    std::optional<std::string> state = std::nullopt;
    std::optional<std::int64_t> last_active_ts = std::nullopt;
    std::optional<std::int64_t> last_federation_update_ts = std::nullopt;
    std::optional<std::int64_t> last_user_sync_ts = std::nullopt;
    std::optional<std::optional<std::string>> status_msg = std::nullopt;
    std::optional<bool> currently_active = std::nullopt;
  };

  // Идентификатор пользователя Matrix.
  std::string user_id;
  // Состояние присутствия (см. PresenceState).
  std::string state = std::string(PresenceState::OFFLINE);
  // Время последнего взаимодействия пользователя с сервером (мс).
  std::int64_t last_active_ts = 0;
  // Время последнего отправленного (локальный пользователь) или полученного
  // (удалённый пользователь) федеративного обновления присутствия (мс).
  std::int64_t last_federation_update_ts = 0;
  // Время последнего завершённого /sync пользователя (мс).
  std::int64_t last_user_sync_ts = 0;
  // Пользовательское сообщение статуса (опционально).
  std::optional<std::string> status_msg;
  // true, если пользователь активно выполняет /sync в данный момент.
  bool currently_active = false;

  // Возвращает JSON-словарь со всеми полями структуры (аналог attr.asdict).
  [[nodiscard]] pcp::Json as_dict() const;

  // Восстанавливает состояние присутствия из JSON-словаря.
  [[nodiscard]] static UserPresenceState from_dict(const pcp::Json& data);

  // Возвращает копию состояния с применёнными изменениями из patch (аналог attr.evolve).
  [[nodiscard]] UserPresenceState copy_and_replace(const Patch& patch) const;

  // Возвращает состояние присутствия пользователя по умолчанию (OFFLINE).
  [[nodiscard]] static UserPresenceState default_state(std::string user_id);

  bool operator==(const UserPresenceState&) const = default;
};

// Проверяет, является ли строка допустимым значением PresenceState.
[[nodiscard]] bool is_valid_presence_state(std::string_view state) noexcept;

// Возвращает приоритет состояния присутствия согласно правилам Synapse:
// BUSY (3) > ONLINE (2) > UNAVAILABLE (1) > OFFLINE (0); для неизвестного: -1.
[[nodiscard]] int presence_state_priority(std::string_view state) noexcept;

// Объединяет два состояния присутствия устройств, выбирая состояние с большим
// приоритетом (BUSY > ONLINE > UNAVAILABLE > OFFLINE).
[[nodiscard]] std::string_view coalesce_presence_states(
    std::string_view first, std::string_view second) noexcept;

// Преобразует UserPresenceState в JSON-формат Matrix для отправки клиентам (/sync)
// или удалённым серверам (federation /send).
// При include_user_id == true включает поле `user_id`.
// Поле `last_active_ago` добавляется, только если last_active_ts != 0.
// Поле `status_msg` добавляется, только если status_msg задано и непусто.
// Поле `currently_active` добавляется, только если state == PresenceState::ONLINE.
[[nodiscard]] pcp::Json format_user_presence_state(
    const UserPresenceState& state,
    std::int64_t now_ms,
    bool include_user_id = true);

// Форматирует клиентское событие m.presence для выдачи в /sync.
[[nodiscard]] pcp::Json format_user_presence_event(
    const UserPresenceState& state, std::int64_t now_ms);

void to_json(pcp::Json& j, const UserDevicePresenceState& state);
void from_json(const pcp::Json& j, UserDevicePresenceState& state);

void to_json(pcp::Json& j, const UserPresenceState& state);
void from_json(const pcp::Json& j, UserPresenceState& state);

}  // namespace pcp::api
