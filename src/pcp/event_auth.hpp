#pragma once

// Правила авторизации событий Matrix по всем версиям комнат (V1..V12, HydraV11,
// MSC3757, MSC4289, MSC4291, MSC4242 State DAGs) — перевод synapse/event_auth.py
// Matrix Synapse v1.167.1.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/event.hpp"
#include "pcp/types/types.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace pcp {

// ============================================================================
// Вспомогательные типы и интерфейсы хранилища событий для авторизации
// ============================================================================

// Поведение при извлечении отредактированных событий из БД
// (перевод EventRedactBehaviour из synapse/storage/databases/main/events_worker.py).
enum class EventRedactBehaviour : std::uint8_t {
  AsIs,
  Redact,
  Block,
};

// Отображение состояния авторизации: (event_type, state_key) -> событие.
using AuthEventsMap = pcp::types::StateMap<pcp::events::EventPtr>;

// Отображение event_id -> событие для пакетной проверки авторизации.
using EventIdMap = std::unordered_map<std::string, pcp::events::EventPtr>;

// Отображение event_id -> причина отклонения для каскадного отклонения в пакетах.
using RejectionMap = std::unordered_map<std::string, std::string>;

// Ключ состояния события создания комнаты ("m.room.create", "")
// (аналог CREATE_KEY из synapse/state/__init__.py).
[[nodiscard]] const pcp::types::StateKey& create_state_key();

// Абстрактный источник событий для state-independent проверки авторизации
// (перевод протокола _EventSourceStore из synapse/event_auth.py).
class EventSourceStore {
 public:
  virtual ~EventSourceStore() = default;

  // Возвращает найденные события по списку идентификаторов.
  [[nodiscard]] virtual EventIdMap get_events(
      const std::vector<std::string>& event_ids,
      EventRedactBehaviour redact_behaviour = EventRedactBehaviour::AsIs,
      bool get_prev_content = false,
      bool allow_rejected = false) const = 0;
};

// Потокобезопасная реализация EventSourceStore в памяти (для пакетных проверок и тестов).
class InMemoryEventSourceStore final : public EventSourceStore {
 public:
  InMemoryEventSourceStore() = default;
  explicit InMemoryEventSourceStore(EventIdMap initial_events);

  void add_event(pcp::events::EventPtr event);
  void add_events(std::span<const pcp::events::EventPtr> events);
  void remove_event(std::string_view event_id);
  void clear();

  [[nodiscard]] bool contains(std::string_view event_id) const;
  [[nodiscard]] std::size_t size() const;

  [[nodiscard]] EventIdMap get_events(
      const std::vector<std::string>& event_ids,
      EventRedactBehaviour redact_behaviour = EventRedactBehaviour::AsIs,
      bool get_prev_content = false,
      bool allow_rejected = false) const override;

 private:
  mutable std::mutex mutex_;
  EventIdMap events_;
};

// Результат пакетной проверки авторизации одного события в check_auth_rules_batch.
struct EventAuthBatchResult {
  std::string event_id;
  bool accepted = false;
  // Причина отклонения (например, pcp::api::RejectedReason::AUTH_ERROR или OVERSIZED_EVENT).
  std::optional<std::string> rejection_reason;
  // Подробное диагностическое сообщение об ошибке (для логов/аудита).
  std::optional<std::string> error_message;

  [[nodiscard]] bool operator==(const EventAuthBatchResult&) const = default;
};

// ============================================================================
// Валидация события для версии комнаты и проверка ограничений размера PDU
// ============================================================================

// Проверяет ограничения размера PDU (64 КиБ в каноническом JSON) и длины полей
// (255 кодовых точек строго и 255 UTF-8 байтов с учётом strict_event_byte_limits_room_versions).
// Выбрасывает pcp::api::EventSizeError при нарушении.
void check_size_limits(const pcp::events::EventBase& event);

// Проверяет соответствие события ограничениям версии комнаты и наличие обязательных подписей
// (сервера отправителя, origin для v1/v2 и авторизующего сервера для restricted join).
// Не проверяет криптографическую валидность подписей и правила состояния комнаты.
// Выбрасывает pcp::api::SynapseError / EventSizeError / AuthError при нарушении.
void validate_event_for_room_version(const pcp::events::EventBase& event);

// ============================================================================
// Выбор обязательных типов auth_events
// ============================================================================

// Возвращает множество пар (event_type, state_key), необходимых для авторизации события
// согласно алгоритму выбора auth_events спецификации Matrix.
[[nodiscard]] std::set<pcp::types::StateKey> auth_types_for_event(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event);

// Перегрузка по полям события (удобна для EventBuilder и неподписанных шаблонов PDU).
[[nodiscard]] std::set<pcp::types::StateKey> auth_types_for_event(
    const pcp::api::RoomVersion& room_version,
    std::string_view event_type,
    std::string_view sender,
    const std::optional<std::string>& state_key,
    const pcp::Json& content);

// ============================================================================
// Независимые и зависимые от состояния правила авторизации Matrix
// ============================================================================

// Проверяет правила авторизации, не зависящие от состояния комнаты:
// - для m.room.create: вызывает check_create;
// - для MSC4242 State DAG: проверяет все prev_state_events (комната, is_state, не rejected);
// - проверяет все auth_events (существование, та же комната, отсутствие дубликатов (type, state_key),
//   соответствие auth_types_for_event, отсутствие rejected и наличие m.room.create).
// Выбрасывает pcp::api::AuthError при нарушении правил, std::runtime_error при неизвестном
// auth_event и std::logic_error при неизвестном prev_state_event.
void check_state_independent_auth_rules(
    const EventSourceStore& store,
    const pcp::events::EventBase& event,
    const EventIdMap* batched_auth_events = nullptr,
    const RejectionMap* batched_rejections = nullptr);

// Проверяет правила авторизации, зависящие от состояния комнаты (auth_events).
// Подходит как для первичной авторизации PDU, так и для state resolution.
// Выбрасывает pcp::api::AuthError / UnstableSpecAuthError / SynapseError при отказе.
void check_state_dependent_auth_rules(
    const pcp::events::EventBase& event,
    std::span<const pcp::events::EventPtr> auth_events);

void check_state_dependent_auth_rules(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events);

// Выполняет полную проверку авторизации одного события (state-independent + state-dependent),
// догружая недостающие auth_events из store поверх batched_auth_events.
void check_auth_rules_for_event(
    const EventSourceStore& store,
    const pcp::events::EventBase& event,
    const EventIdMap* batched_auth_events = nullptr,
    const RejectionMap* batched_rejections = nullptr);

// Выполняет пакетную проверку авторизации последовательности событий с учётом
// внутрипакетных ссылок auth_events / prev_state_events и каскадирования отклонений
// через batched_rejections.
[[nodiscard]] std::vector<EventAuthBatchResult> check_auth_rules_batch(
    const EventSourceStore& store,
    const std::vector<pcp::events::EventPtr>& events,
    bool validate_room_version = true,
    const EventIdMap* extra_batched_auth_events = nullptr,
    const RejectionMap* initial_rejections = nullptr);

// ============================================================================
// Правила авторизации по типам событий (_check_* из synapse/event_auth.py)
// ============================================================================

// Проверяет правила авторизации события m.room.create (prev_events, MSC4242 prev_state_events,
// MSC4291 отсутствие room_id / совпадение домена, KNOWN_ROOM_VERSIONS, creator, MSC4289 additional_creators).
void check_create(const pcp::events::EventBase& event);

// Проверяет корректность поля additional_creators по MSC4289.
// Выбрасывает pcp::api::AuthError(400, ...) при нарушении.
void check_valid_additional_creators(const pcp::Json& additional_creators);

// Возвращает true, если комната допускает федерацию (content["m.federate"] отсутствует или === true).
[[nodiscard]] bool can_federate(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events);

// Проверяет специальные правила авторизации для m.room.aliases (версии комнат V1..V5,
// где room_version.special_case_aliases_auth == true).
void check_aliases(const pcp::events::EventBase& event);

// Проверяет допустимость изменения членства m.room.member (создатель комнаты, федерация,
// 3PID-приглашения, join/invite/leave/ban/knock, restricted/knock_restricted join rules).
void check_membership(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events);

// Псевдоним check_membership с именем из synapse/event_auth.py (_is_membership_change_allowed).
inline void is_membership_change_allowed(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events) {
  check_membership(room_version, event, auth_events);
}

// Проверяет, что отправитель события находится в комнате (membership == join).
void check_event_sender_in_room(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events);

// Проверяет, что событие членства подтверждает статус join для user_id в room_id.
void check_joined_room(
    const pcp::events::EventPtr& member_event,
    std::string_view user_id,
    std::string_view room_id);

// Проверяет права отправителя на отправку события m.room.third_party_invite (user_level >= invite).
void check_third_party_invite(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events);

// Проверяет криптографическую подпись (Ed25519 через OpenSSL 3 EVP) и соответствие
// m.room.member приглашения по стороннему идентификатору (third_party_invite).
[[nodiscard]] bool verify_third_party_invite(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events);

// Извлекает список публичных ключей (public_key / public_keys) из события m.room.third_party_invite.
[[nodiscard]] std::vector<pcp::Json> get_public_keys(
    const pcp::events::EventBase& invite_event);

// Проверяет права на отправку события (уровень прав + защита чужого @-state_key и MSC3757).
[[nodiscard]] bool can_send_event(
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events);

// Проверяет правила изменения m.room.power_levels (валидация users, MSC4289 запрет создателей
// в content.users, v10+ enforce_int_power_levels, MSC2209 notifications, ограничения изменения уровней).
void check_power_levels(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events);

// Проверяет права на редакцию события (m.room.redaction).
// Возвращает false, если отправитель имеет право редактировать без доп. проверок (user_level >= redact
// или невалидный redacts в v1/v2); true — если требуется проверка авторства целевого события
// (для v3+ выставляет internal_metadata.set_recheck_redaction(true)).
// Выбрасывает pcp::api::AuthError(403) при однозначном запрете.
[[nodiscard]] bool check_redaction(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event,
    const AuthEventsMap& auth_events);

// ============================================================================
// Вычисление уровней прав (power levels)
// ============================================================================

// Возвращает событие m.room.power_levels (state_key == "") из auth_events или nullptr.
[[nodiscard]] pcp::events::EventPtr get_power_level_event(
    const AuthEventsMap& auth_events);

// Псевдоним get_power_level_event для явного именования уровня комнаты.
[[nodiscard]] inline pcp::events::EventPtr get_room_power_level_event(
    const AuthEventsMap& auth_events) {
  return get_power_level_event(auth_events);
}

// Вычисляет уровень прав пользователя с учётом MSC4289 (CREATOR_POWER_LEVEL = 2^53),
// m.room.power_levels (users / users_default) и implicit_room_creator при отсутствии PL-события.
[[nodiscard]] std::int64_t get_user_power_level(
    std::string_view user_id,
    const AuthEventsMap& auth_events);

// Возвращает именованный уровень прав из m.room.power_levels (invite, kick, ban, redact и т.д.)
// или default_level при отсутствии события/поля.
[[nodiscard]] std::int64_t get_named_level(
    const AuthEventsMap& auth_events,
    std::string_view name,
    std::int64_t default_level);

// Вычисляет требуемый уровень прав для отправки события заданного типа и state_key.
[[nodiscard]] std::int64_t get_send_level(
    std::string_view etype,
    const std::optional<std::string>& state_key,
    const pcp::events::EventPtr& power_levels_event);

}  // namespace pcp
