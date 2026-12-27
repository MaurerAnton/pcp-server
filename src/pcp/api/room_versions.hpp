#pragma once

// Определения версий комнат Matrix (перевод rust/src/room_versions.rs и
// synapse/api/room_versions.py из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <algorithm>
#include <array>
#include <compare>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <ostream>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::api {

// Внутреннее перечисление версий формата событий Synapse, независимое от
// идентификатора версии комнаты.
struct EventFormatVersions {
  // Формат идентификаторов событий $id:server (комнаты v1 и v2).
  static constexpr std::int32_t ROOM_V1_V2 = 1;
  // Формат идентификаторов событий $hash по MSC1659 (комната v3).
  static constexpr std::int32_t ROOM_V3 = 2;
  // Формат идентификаторов событий $hash по MSC1884 (комната v4 и выше).
  static constexpr std::int32_t ROOM_V4_PLUS = 3;
  // Идентификаторы комнат как хеши события создания по MSC4291 (HydraV11 и выше).
  static constexpr std::int32_t ROOM_V11_HYDRA_PLUS = 4;
  // State DAG по MSC4242: добавляет prev_state_events, убирает auth_events.
  static constexpr std::int32_t ROOM_VMSC4242 = 5;
};

// Множество всех известных версий формата событий.
inline constexpr std::array<std::int32_t, 5> KNOWN_EVENT_FORMAT_VERSIONS = {
    EventFormatVersions::ROOM_V1_V2,
    EventFormatVersions::ROOM_V3,
    EventFormatVersions::ROOM_V4_PLUS,
    EventFormatVersions::ROOM_V11_HYDRA_PLUS,
    EventFormatVersions::ROOM_VMSC4242,
};

[[nodiscard]] bool is_known_event_format_version(std::int32_t version) noexcept;

// Алгоритмы разрешения конфликтов состояния комнаты (State Resolution).
struct StateResolutionVersions {
  // Алгоритм state res v1 (комната v1).
  static constexpr std::int32_t V1 = 1;
  // Алгоритм state res v2 по MSC1442 (комната v2 и выше).
  static constexpr std::int32_t V2 = 2;
  // Алгоритм state res v2.1 по MSC4297 (HydraV11 / v12 и выше).
  static constexpr std::int32_t V2_1 = 3;
};

[[nodiscard]] bool is_known_state_resolution_version(std::int32_t version) noexcept;

// Статус стабильности версии комнаты.
struct RoomDisposition {
  static constexpr std::string_view STABLE = "stable";
  static constexpr std::string_view UNSTABLE = "unstable";
};

// Флаги возможностей версий комнат для правил push-уведомлений (MSC3931).
struct PushRuleRoomFlag {
  // MSC3932: версия комнаты поддерживает расширяемые события MSC1767.
  static constexpr std::string_view EXTENSIBLE_EVENTS =
      "org.matrix.msc3932.extensible_events";
};

// Описание уникальных атрибутов и флагов конкретной версии комнаты Matrix.
struct RoomVersion {
  // Строковый идентификатор версии комнаты (например, "1", "12", "org.matrix.hydra.11").
  std::string_view identifier;
  // Одно из значений RoomDisposition (STABLE / UNSTABLE).
  std::string_view disposition;
  // Одно из значений EventFormatVersions.
  std::int32_t event_format;
  // Одно из значений StateResolutionVersions.
  std::int32_t state_res;
  // Проверять срок действия ключей подписи серверов при проверке событий.
  bool enforce_key_validity;
  // До MSC2432 события m.room.aliases имели особые правила авторизации и редакции.
  bool special_case_aliases_auth;
  // Строгая проверка канонического JSON (запрет float, NaN/Inf и int вне [-2^53+1, 2^53-1]).
  bool strict_canonicaljson;
  // MSC2209: проверять ключ `notifications` в правилах авторизации m.room.power_levels.
  bool limit_notifications_power_levels;
  // MSC3820: не включать поле `creator` в события m.room.create (комната v11+).
  bool implicit_room_creator;
  // MSC3820: применять обновлённые правила редакции событий из версии комнаты 11.
  bool updated_redaction_rules;
  // Поддержка правила входа `restricted`.
  bool restricted_join_rule;
  // Исправленные правила редакции для `restricted` join rule (требует restricted_join_rule).
  bool restricted_join_rule_fix;
  // Поддержка правила входа `knock`.
  bool knock_join_rule;
  // MSC3389: сохранять информацию о связях (relations) при редакции событий.
  bool msc3389_relation_redactions;
  // Поддержка правила входа `knock_restricted`.
  bool knock_restricted_join_rule;
  // Требовать целочисленные значения уровней прав в m.room.power_levels.
  bool enforce_int_power_levels;
  // MSC3931: список флагов возможностей версии комнаты для push-правил (значения PushRuleRoomFlag).
  std::span<const std::string_view> msc3931_push_features;
  // MSC3757: ограничение прав на перезапись события состояния.
  bool msc3757_enabled;
  // MSC4289: особый уровень прав создателей комнаты (creator power).
  bool msc4289_creator_power_enabled;
  // MSC4291: идентификаторы комнат как хеши события m.room.create.
  bool msc4291_room_ids_as_hashes;
  // Строгая проверка ограничений размера ключей/полей события в байтах вместо кодовых точек.
  bool strict_event_byte_limits_room_versions;
  // MSC4242: State DAG — использование prev_state_events вместо auth_events.
  bool msc4242_state_dags;
  // MSC4311 / Matrix v1.18: требование строгой валидации stripped state в invite/knock.
  bool msc4311_stripped_state;

  // Проверяет наличие указанного флага MSC3931 среди msc3931_push_features.
  [[nodiscard]] constexpr bool has_push_feature(
      std::string_view flag) const noexcept {
    for (const auto f : msc3931_push_features) {
      if (f == flag) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] std::string to_string() const { return std::string(identifier); }

  [[nodiscard]] pcp::Json to_json() const;

  // Поиск версии комнаты по строковому идентификатору среди всех 18 версий.
  [[nodiscard]] static std::optional<RoomVersion> from_str(
      std::string_view id) noexcept;

  // Поиск указателя на статический дескриптор версии комнаты (nullptr, если не найдена).
  [[nodiscard]] static const RoomVersion* find(std::string_view id) noexcept;

  // Парсинг идентификатора версии комнаты; выбрасывает std::invalid_argument
  // с сообщением "Unknown room version: <id>" для неизвестных версий.
  [[nodiscard]] static RoomVersion parse(std::string_view id);

  [[nodiscard]] constexpr bool operator==(
      const RoomVersion& other) const noexcept {
    if (identifier != other.identifier ||
        disposition != other.disposition ||
        event_format != other.event_format ||
        state_res != other.state_res ||
        enforce_key_validity != other.enforce_key_validity ||
        special_case_aliases_auth != other.special_case_aliases_auth ||
        strict_canonicaljson != other.strict_canonicaljson ||
        limit_notifications_power_levels !=
            other.limit_notifications_power_levels ||
        implicit_room_creator != other.implicit_room_creator ||
        updated_redaction_rules != other.updated_redaction_rules ||
        restricted_join_rule != other.restricted_join_rule ||
        restricted_join_rule_fix != other.restricted_join_rule_fix ||
        knock_join_rule != other.knock_join_rule ||
        msc3389_relation_redactions != other.msc3389_relation_redactions ||
        knock_restricted_join_rule != other.knock_restricted_join_rule ||
        enforce_int_power_levels != other.enforce_int_power_levels ||
        msc3757_enabled != other.msc3757_enabled ||
        msc4289_creator_power_enabled != other.msc4289_creator_power_enabled ||
        msc4291_room_ids_as_hashes != other.msc4291_room_ids_as_hashes ||
        strict_event_byte_limits_room_versions !=
            other.strict_event_byte_limits_room_versions ||
        msc4242_state_dags != other.msc4242_state_dags ||
        msc4311_stripped_state != other.msc4311_stripped_state) {
      return false;
    }
    if (msc3931_push_features.size() != other.msc3931_push_features.size()) {
      return false;
    }
    for (std::size_t i = 0; i < msc3931_push_features.size(); ++i) {
      if (msc3931_push_features[i] != other.msc3931_push_features[i]) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] constexpr std::strong_ordering operator<=>(
      const RoomVersion& other) const noexcept {
    if (auto c = identifier <=> other.identifier; c != 0) return c;
    if (auto c = disposition <=> other.disposition; c != 0) return c;
    if (auto c = event_format <=> other.event_format; c != 0) return c;
    if (auto c = state_res <=> other.state_res; c != 0) return c;
    if (auto c = enforce_key_validity <=> other.enforce_key_validity; c != 0)
      return c;
    if (auto c = special_case_aliases_auth <=> other.special_case_aliases_auth;
        c != 0)
      return c;
    if (auto c = strict_canonicaljson <=> other.strict_canonicaljson; c != 0)
      return c;
    if (auto c = limit_notifications_power_levels <=>
                 other.limit_notifications_power_levels;
        c != 0)
      return c;
    if (auto c = implicit_room_creator <=> other.implicit_room_creator; c != 0)
      return c;
    if (auto c = updated_redaction_rules <=> other.updated_redaction_rules;
        c != 0)
      return c;
    if (auto c = restricted_join_rule <=> other.restricted_join_rule; c != 0)
      return c;
    if (auto c = restricted_join_rule_fix <=> other.restricted_join_rule_fix;
        c != 0)
      return c;
    if (auto c = knock_join_rule <=> other.knock_join_rule; c != 0) return c;
    if (auto c =
            msc3389_relation_redactions <=> other.msc3389_relation_redactions;
        c != 0)
      return c;
    if (auto c =
            knock_restricted_join_rule <=> other.knock_restricted_join_rule;
        c != 0)
      return c;
    if (auto c = enforce_int_power_levels <=> other.enforce_int_power_levels;
        c != 0)
      return c;
    {
      const std::size_t n = std::min(msc3931_push_features.size(),
                                     other.msc3931_push_features.size());
      for (std::size_t i = 0; i < n; ++i) {
        if (auto c =
                msc3931_push_features[i] <=> other.msc3931_push_features[i];
            c != 0) {
          return c;
        }
      }
      if (auto c = msc3931_push_features.size() <=>
                   other.msc3931_push_features.size();
          c != 0) {
        return c;
      }
    }
    if (auto c = msc3757_enabled <=> other.msc3757_enabled; c != 0) return c;
    if (auto c =
            msc4289_creator_power_enabled <=> other.msc4289_creator_power_enabled;
        c != 0)
      return c;
    if (auto c = msc4291_room_ids_as_hashes <=> other.msc4291_room_ids_as_hashes;
        c != 0)
      return c;
    if (auto c = strict_event_byte_limits_room_versions <=>
                 other.strict_event_byte_limits_room_versions;
        c != 0)
      return c;
    if (auto c = msc4242_state_dags <=> other.msc4242_state_dags; c != 0)
      return c;
    return msc4311_stripped_state <=> other.msc4311_stripped_state;
  }

  // Статические константы для прямого доступа в стиле Rust (RoomVersion::V1 и т.д.).
  static const RoomVersion V1;
  static const RoomVersion V2;
  static const RoomVersion V3;
  static const RoomVersion V4;
  static const RoomVersion V5;
  static const RoomVersion V6;
  static const RoomVersion V7;
  static const RoomVersion V8;
  static const RoomVersion V9;
  static const RoomVersion V10;
  static const RoomVersion MSC3389V10;
  static const RoomVersion MSC1767V10;
  static const RoomVersion MSC3757V10;
  static const RoomVersion V11;
  static const RoomVersion MSC3757V11;
  static const RoomVersion HYDRA_V11;
  static const RoomVersion V12;
  static const RoomVersion MSC4242V12;
};

std::ostream& operator<<(std::ostream& os, const RoomVersion& rv);
void to_json(pcp::Json& j, const RoomVersion& rv);

namespace detail {

inline constexpr std::array<std::string_view, 1> kMsc1767PushFeatures = {
    PushRuleRoomFlag::EXTENSIBLE_EVENTS,
};

consteval RoomVersion make_v1() noexcept {
  return RoomVersion{
      .identifier = "1",
      .disposition = RoomDisposition::STABLE,
      .event_format = EventFormatVersions::ROOM_V1_V2,
      .state_res = StateResolutionVersions::V1,
      .enforce_key_validity = false,
      .special_case_aliases_auth = true,
      .strict_canonicaljson = false,
      .limit_notifications_power_levels = false,
      .implicit_room_creator = false,
      .updated_redaction_rules = false,
      .restricted_join_rule = false,
      .restricted_join_rule_fix = false,
      .knock_join_rule = false,
      .msc3389_relation_redactions = false,
      .knock_restricted_join_rule = false,
      .enforce_int_power_levels = false,
      .msc3931_push_features = {},
      .msc3757_enabled = false,
      .msc4289_creator_power_enabled = false,
      .msc4291_room_ids_as_hashes = false,
      .strict_event_byte_limits_room_versions = false,
      .msc4242_state_dags = false,
      .msc4311_stripped_state = false,
  };
}

consteval RoomVersion make_v2() noexcept {
  RoomVersion v = make_v1();
  v.identifier = "2";
  v.state_res = StateResolutionVersions::V2;
  return v;
}

consteval RoomVersion make_v3() noexcept {
  RoomVersion v = make_v2();
  v.identifier = "3";
  v.event_format = EventFormatVersions::ROOM_V3;
  return v;
}

consteval RoomVersion make_v4() noexcept {
  RoomVersion v = make_v3();
  v.identifier = "4";
  v.event_format = EventFormatVersions::ROOM_V4_PLUS;
  return v;
}

consteval RoomVersion make_v5() noexcept {
  RoomVersion v = make_v4();
  v.identifier = "5";
  v.enforce_key_validity = true;
  return v;
}

consteval RoomVersion make_v6() noexcept {
  RoomVersion v = make_v5();
  v.identifier = "6";
  v.special_case_aliases_auth = false;
  v.strict_canonicaljson = true;
  v.limit_notifications_power_levels = true;
  return v;
}

consteval RoomVersion make_v7() noexcept {
  RoomVersion v = make_v6();
  v.identifier = "7";
  v.knock_join_rule = true;
  return v;
}

consteval RoomVersion make_v8() noexcept {
  RoomVersion v = make_v7();
  v.identifier = "8";
  v.restricted_join_rule = true;
  return v;
}

consteval RoomVersion make_v9() noexcept {
  RoomVersion v = make_v8();
  v.identifier = "9";
  v.restricted_join_rule_fix = true;
  return v;
}

consteval RoomVersion make_v10() noexcept {
  RoomVersion v = make_v9();
  v.identifier = "10";
  v.knock_restricted_join_rule = true;
  v.enforce_int_power_levels = true;
  return v;
}

// MSC3389 (изменения редакции для событий со связями) на основе версии 10.
consteval RoomVersion make_msc3389_v10() noexcept {
  RoomVersion v = make_v10();
  v.identifier = "org.matrix.msc3389.10";
  v.disposition = RoomDisposition::UNSTABLE;
  v.msc3389_relation_redactions = true;
  v.strict_event_byte_limits_room_versions = true;
  return v;
}

// MSC1767 (расширяемые события) на основе версии 10.
consteval RoomVersion make_msc1767_v10() noexcept {
  RoomVersion v = make_v10();
  v.identifier = "org.matrix.msc1767.10";
  v.disposition = RoomDisposition::UNSTABLE;
  v.msc3931_push_features = std::span<const std::string_view>{kMsc1767PushFeatures};
  return v;
}

// MSC3757 (ограничение перезаписи событий состояния) на основе версии 10.
consteval RoomVersion make_msc3757_v10() noexcept {
  RoomVersion v = make_v10();
  v.identifier = "org.matrix.msc3757.10";
  v.disposition = RoomDisposition::UNSTABLE;
  v.msc3757_enabled = true;
  return v;
}

consteval RoomVersion make_v11() noexcept {
  RoomVersion v = make_v10();
  v.identifier = "11";
  v.implicit_room_creator = true;    // MSC3820
  v.updated_redaction_rules = true;  // MSC3820
  v.strict_event_byte_limits_room_versions = true;
  return v;
}

// MSC3757 (ограничение перезаписи событий состояния) на основе версии 11.
consteval RoomVersion make_msc3757_v11() noexcept {
  RoomVersion v = make_v11();
  v.identifier = "org.matrix.msc3757.11";
  v.disposition = RoomDisposition::UNSTABLE;
  v.msc3757_enabled = true;
  return v;
}

// Экспериментальная версия Hydra (MSC4289 / MSC4291 / MSC4297) на основе версии 11.
consteval RoomVersion make_hydra_v11() noexcept {
  RoomVersion v = make_v11();
  v.identifier = "org.matrix.hydra.11";
  v.disposition = RoomDisposition::UNSTABLE;
  v.event_format = EventFormatVersions::ROOM_V11_HYDRA_PLUS;
  v.state_res = StateResolutionVersions::V2_1;
  v.msc4289_creator_power_enabled = true;
  v.msc4291_room_ids_as_hashes = true;
  return v;
}

consteval RoomVersion make_v12() noexcept {
  RoomVersion v = make_v11();
  v.identifier = "12";
  v.disposition = RoomDisposition::STABLE;
  v.event_format = EventFormatVersions::ROOM_V11_HYDRA_PLUS;
  v.state_res = StateResolutionVersions::V2_1;
  v.msc4289_creator_power_enabled = true;
  v.msc4291_room_ids_as_hashes = true;
  v.msc4311_stripped_state = true;
  return v;
}

// MSC4242 (State DAGs) на основе версии 12.
consteval RoomVersion make_msc4242_v12() noexcept {
  RoomVersion v = make_v12();
  v.identifier = "org.matrix.msc4242.12";
  v.disposition = RoomDisposition::UNSTABLE;
  v.event_format = EventFormatVersions::ROOM_VMSC4242;
  v.msc4242_state_dags = true;
  return v;
}

}  // namespace detail

// Контейнер constexpr-констант всех версий комнат (соответствует Python RoomVersions).
struct RoomVersions {
  static constexpr RoomVersion V1 = detail::make_v1();
  static constexpr RoomVersion V2 = detail::make_v2();
  static constexpr RoomVersion V3 = detail::make_v3();
  static constexpr RoomVersion V4 = detail::make_v4();
  static constexpr RoomVersion V5 = detail::make_v5();
  static constexpr RoomVersion V6 = detail::make_v6();
  static constexpr RoomVersion V7 = detail::make_v7();
  static constexpr RoomVersion V8 = detail::make_v8();
  static constexpr RoomVersion V9 = detail::make_v9();
  static constexpr RoomVersion V10 = detail::make_v10();
  static constexpr RoomVersion MSC1767v10 = detail::make_msc1767_v10();
  static constexpr RoomVersion MSC3389v10 = detail::make_msc3389_v10();
  static constexpr RoomVersion MSC3757v10 = detail::make_msc3757_v10();
  static constexpr RoomVersion V11 = detail::make_v11();
  static constexpr RoomVersion MSC3757v11 = detail::make_msc3757_v11();
  static constexpr RoomVersion HydraV11 = detail::make_hydra_v11();
  static constexpr RoomVersion V12 = detail::make_v12();
  static constexpr RoomVersion MSC4242v12 = detail::make_msc4242_v12();

  // Псевдонимы в стиле Rust для удобства переносимого кода.
  static constexpr RoomVersion MSC1767V10 = MSC1767v10;
  static constexpr RoomVersion MSC3389V10 = MSC3389v10;
  static constexpr RoomVersion MSC3757V10 = MSC3757v10;
  static constexpr RoomVersion MSC3757V11 = MSC3757v11;
  static constexpr RoomVersion HYDRA_V11 = HydraV11;
  static constexpr RoomVersion MSC4242V12 = MSC4242v12;

  // Полный список всех 18 определённых версий комнат.
  static constexpr std::array<RoomVersion, 18> ALL = {
      V1,          V2,         V3,         V4,         V5,         V6,
      V7,          V8,         V9,         V10,        V11,        V12,
      MSC1767v10,  MSC3389v10, MSC3757v10, MSC3757v11, HydraV11,   MSC4242v12,
  };
};

inline const RoomVersion RoomVersion::V1 = RoomVersions::V1;
inline const RoomVersion RoomVersion::V2 = RoomVersions::V2;
inline const RoomVersion RoomVersion::V3 = RoomVersions::V3;
inline const RoomVersion RoomVersion::V4 = RoomVersions::V4;
inline const RoomVersion RoomVersion::V5 = RoomVersions::V5;
inline const RoomVersion RoomVersion::V6 = RoomVersions::V6;
inline const RoomVersion RoomVersion::V7 = RoomVersions::V7;
inline const RoomVersion RoomVersion::V8 = RoomVersions::V8;
inline const RoomVersion RoomVersion::V9 = RoomVersions::V9;
inline const RoomVersion RoomVersion::V10 = RoomVersions::V10;
inline const RoomVersion RoomVersion::MSC3389V10 = RoomVersions::MSC3389v10;
inline const RoomVersion RoomVersion::MSC1767V10 = RoomVersions::MSC1767v10;
inline const RoomVersion RoomVersion::MSC3757V10 = RoomVersions::MSC3757v10;
inline const RoomVersion RoomVersion::V11 = RoomVersions::V11;
inline const RoomVersion RoomVersion::MSC3757V11 = RoomVersions::MSC3757v11;
inline const RoomVersion RoomVersion::HYDRA_V11 = RoomVersions::HydraV11;
inline const RoomVersion RoomVersion::V12 = RoomVersions::V12;
inline const RoomVersion RoomVersion::MSC4242V12 = RoomVersions::MSC4242v12;

// Потокобезопасный реестр поддерживаемых версий комнат с детерминированным
// порядком ключей (перевод KnownRoomVersionsMapping из rust/src/room_versions.rs).
class KnownRoomVersionsMapping {
 public:
  KnownRoomVersionsMapping() = default;
  explicit KnownRoomVersionsMapping(std::vector<RoomVersion> initial_versions);

  KnownRoomVersionsMapping(const KnownRoomVersionsMapping& other);
  KnownRoomVersionsMapping& operator=(const KnownRoomVersionsMapping& other);

  // Регистрирует новую версию комнаты (идемпотентно по identifier).
  void add_room_version(const RoomVersion& version);

  // Проверяет, зарегистрирована ли версия комнаты с данным идентификатором.
  [[nodiscard]] bool contains(std::string_view key) const;

  // Возвращает RoomVersion по ключу или std::nullopt.
  [[nodiscard]] std::optional<RoomVersion> get(std::string_view key) const;

  // Возвращает RoomVersion по ключу или default_version.
  [[nodiscard]] RoomVersion get_or(std::string_view key,
                                   const RoomVersion& default_version) const;

  // Возвращает RoomVersion по ключу; выбрасывает std::out_of_range, если ключ отсутствует.
  [[nodiscard]] RoomVersion at(std::string_view key) const;
  [[nodiscard]] RoomVersion operator[](std::string_view key) const;

  // Возвращает ключи/значения/пары в детерминированном порядке добавления.
  [[nodiscard]] std::vector<std::string_view> keys() const;
  [[nodiscard]] std::vector<RoomVersion> values() const;
  [[nodiscard]] std::vector<std::pair<std::string_view, RoomVersion>> items() const;

  [[nodiscard]] std::size_t size() const;
  [[nodiscard]] bool empty() const;

 private:
  mutable std::shared_mutex mutex_;
  std::vector<RoomVersion> versions_;
};

using KnownRoomVersions = KnownRoomVersionsMapping;

// Создаёт отображение со стандартным набором из 15 версий комнат,
// поддерживаемых Synapse по умолчанию (V1..V12, MSC3757v10, MSC3757v11, HydraV11).
[[nodiscard]] KnownRoomVersionsMapping make_default_known_room_versions();

// Глобальный реестр поддерживаемых версий комнат текущего экземпляра сервера.
[[nodiscard]] KnownRoomVersionsMapping& known_room_versions();

// Глобальная ссылка для совместимости с KNOWN_ROOM_VERSIONS в Synapse.
inline KnownRoomVersionsMapping& KNOWN_ROOM_VERSIONS = known_room_versions();

}  // namespace pcp::api

namespace std {

template <>
struct hash<pcp::api::RoomVersion> {
  std::size_t operator()(const pcp::api::RoomVersion& rv) const noexcept;
};

}  // namespace std
