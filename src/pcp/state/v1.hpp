#pragma once

// Алгоритм разрешения конфликтов состояния Matrix State Resolution v1
// и правила авторизации событий, зависящие от состояния комнаты.
// Перевод synapse/state/v1.py и state-dependent правил synapse/event_auth.py
// (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/event.hpp"
#include "pcp/types/types.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::state {

// ============================================================================
// Общие псевдонимы типов и ключи состояния подсистемы pcp::state
// ============================================================================

using EventPtr = pcp::events::EventPtr;
using EventMap = std::unordered_map<std::string, EventPtr>;
using StateKey = pcp::types::StateKey;
using StateMap = pcp::types::StateMap<std::string>;
using MutableStateMap = pcp::types::MutableStateMap<std::string>;
using StateEventMap = pcp::types::StateMap<EventPtr>;
using ConflictedStateMap = pcp::types::StateMap<std::set<std::string>>;
using ConflictedStateEventMap = pcp::types::StateMap<std::vector<EventPtr>>;

// Ключ события создания комнаты ("m.room.create", "").
inline const StateKey CREATE_KEY{std::string(pcp::api::EventTypes::Create), ""};

// Ключ события уровней прав комнаты ("m.room.power_levels", "").
inline const StateKey POWER_KEY{std::string(pcp::api::EventTypes::PowerLevels), ""};

// Безопасные к порядку статической инициализации аксессоры стандартных ключей.
[[nodiscard]] const StateKey& create_state_key();
[[nodiscard]] const StateKey& power_levels_state_key();

// ============================================================================
// Правила авторизации событий, используемые State Resolution v1 и v2/v2.1
// (перевод auth_types_for_event и check_state_dependent_auth_rules из synapse/event_auth.py)
// ============================================================================

// Разбирает целочисленный уровень прав из JSON-значения по семантике Python int(v)
// (поддерживает целые, bool, float с усечением и десятичные строки; при ошибке бросает std::invalid_argument).
[[nodiscard]] std::int64_t parse_power_level_int(const pcp::Json& value);

// Возвращает множество пар (event_type, state_key), необходимых для авторизации события.
[[nodiscard]] std::set<StateKey> auth_types_for_event(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event);

// Извлекает событие m.room.power_levels из словаря auth_events (или nullptr).
[[nodiscard]] EventPtr get_power_level_event(const StateEventMap& auth_events);

// Вычисляет уровень прав пользователя user_id в состоянии auth_events
// (с учётом MSC4289 creator power и implicit_room_creator).
[[nodiscard]] std::int64_t get_user_power_level(
    std::string_view user_id, const StateEventMap& auth_events);

// Возвращает именованный порог прав (invite, kick, ban, redact и т.п.) из power_levels или default_level.
[[nodiscard]] std::int64_t get_named_level(
    const StateEventMap& auth_events,
    std::string_view name,
    std::int64_t default_level);

// Вычисляет минимальный уровень прав, требуемый для отправки события данного типа.
[[nodiscard]] std::int64_t get_send_level(
    std::string_view event_type,
    const std::optional<std::string>& state_key,
    const EventPtr& power_levels_event);

// Проверяет право отправителя на редакцию события (check_redaction из event_auth.py).
// Выбрасывает pcp::api::AuthError при отсутствии прав.
[[nodiscard]] bool check_redaction(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event,
    const StateEventMap& auth_events);

// Проверяет все правила авторизации события, зависящие от состояния комнаты.
// Выбрасывает pcp::api::AuthError (или pcp::api::SynapseError для невалидных power_levels / MSC3757).
void check_state_dependent_auth_rules(
    const pcp::events::EventBase& event,
    const StateEventMap& auth_dict);

void check_state_dependent_auth_rules(
    const pcp::events::EventBase& event,
    const std::vector<EventPtr>& auth_events);

// ============================================================================
// Matrix State Resolution v1 (перевод synapse/state/v1.py)
// ============================================================================

namespace v1 {

// Фабрика загрузки событий по множеству их идентификаторов (аналог state_map_factory).
using StateMapFactory = std::function<EventMap(const std::set<std::string>&)>;

// Результат разделения состояний на неконфликтные и конфликтные ключи.
struct SeparateResult {
  MutableStateMap unconflicted_state;
  ConflictedStateMap conflicted_state;
};

// Вычисляет SHA-1 дайджест event_id (в UTF-8) в нижнем шестнадцатеричном регистре через OpenSSL 3 EVP.
[[nodiscard]] std::string sha1_event_id_hex(std::string_view event_id);

// Разделяет наборы состояний на unconflicted_state и conflicted_state по правилам v1
// (ключ, присутствующий только в части наборов с одним и тем же event_id, считается неконфликтным).
[[nodiscard]] SeparateResult separate(std::span<const StateMap> state_sets);

// Собирает идентификаторы событий авторизации из unconflicted_state для всех конфликтных событий.
[[nodiscard]] StateMap create_auth_events_from_maps(
    const pcp::api::RoomVersion& room_version,
    const StateMap& unconflicted_state,
    const ConflictedStateMap& conflicted_state,
    const EventMap& state_map);

// Сортирует события по ключу (-depth, sha1(event_id_utf8)) — от наибольшей глубины к наименьшей.
[[nodiscard]] std::vector<EventPtr> ordered_events(
    const std::vector<EventPtr>& events);

// Разрешает конфликт для auth-событий (power_levels, join_rules, member)
// в обратном порядке глубины с пошаговой проверкой авторизации.
[[nodiscard]] EventPtr resolve_auth_events(
    const pcp::api::RoomVersion& room_version,
    const std::vector<EventPtr>& events,
    const StateEventMap& auth_events);

// Разрешает конфликт для обычных событий состояния, выбирая первое прошедшее auth-проверку
// (либо событие с наименьшей глубиной, если все не прошли проверку).
[[nodiscard]] EventPtr resolve_normal_events(
    const std::vector<EventPtr>& events,
    const StateEventMap& auth_events);

// Выполняет 4-фазное разрешение конфликтных событий состояния:
// 1) m.room.power_levels -> 2) m.room.join_rules -> 3) m.room.member -> 4) прочие события.
[[nodiscard]] StateEventMap resolve_state_events(
    const pcp::api::RoomVersion& room_version,
    const ConflictedStateEventMap& conflicted_state,
    StateEventMap auth_events);

// Разрешает состояние по уже загруженной карте событий state_map.
[[nodiscard]] MutableStateMap resolve_with_state(
    const pcp::api::RoomVersion& room_version,
    MutableStateMap unconflicted_state_ids,
    const ConflictedStateMap& conflicted_state_ids,
    const StateMap& auth_event_ids,
    const EventMap& state_map);

// Главная точка входа алгоритма State Resolution v1 (перевод v1.resolve_events_with_store).
[[nodiscard]] StateMap resolve_events_with_store(
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version,
    std::span<const StateMap> state_sets,
    const EventMap* event_map,
    const StateMapFactory& state_map_factory);

}  // namespace v1

}  // namespace pcp::state
