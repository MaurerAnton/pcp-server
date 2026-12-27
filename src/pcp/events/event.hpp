#pragma once

// Модель данных событий Matrix Synapse (перевод synapse/events/__init__.py,
// rust/src/events/mod.rs, rust/src/events/unsigned.rs,
// rust/src/events/signatures.rs, rust/src/events/formats/*,
// rust/src/events/relations.rs, rust/src/events/constants.rs,
// rust/src/events/utils.rs и хеширования из synapse/crypto/event_signing.py
// Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/duration.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::events {

class EventBase;

// Псевдоним для совместимости с Rust/Python классом Event в Synapse v1.167.1.
using Event = EventBase;
using EventPtr = std::shared_ptr<const EventBase>;
using MutableEventPtr = std::shared_ptr<EventBase>;

// ============================================================================
// Константы событий Matrix (перевод rust/src/events/constants.rs)
// ============================================================================

inline constexpr std::size_t MAX_PDU_SIZE_BYTES = 65536;

namespace event_type {

inline constexpr std::string_view M_ROOM_MEMBER = "m.room.member";
inline constexpr std::string_view M_ROOM_CREATE = "m.room.create";
inline constexpr std::string_view M_ROOM_JOIN_RULES = "m.room.join_rules";
inline constexpr std::string_view M_ROOM_POWER_LEVELS = "m.room.power_levels";
inline constexpr std::string_view M_ROOM_ALIASES = "m.room.aliases";
inline constexpr std::string_view M_ROOM_HISTORY_VISIBILITY = "m.room.history_visibility";
inline constexpr std::string_view M_ROOM_REDACTION = "m.room.redaction";

}  // namespace event_type

namespace event_field {

inline constexpr std::string_view AUTH_EVENTS = "auth_events";
inline constexpr std::string_view CONTENT = "content";
inline constexpr std::string_view DEPTH = "depth";
inline constexpr std::string_view HASHES = "hashes";
inline constexpr std::string_view ORIGIN_SERVER_TS = "origin_server_ts";
inline constexpr std::string_view PREV_EVENTS = "prev_events";
inline constexpr std::string_view ROOM_ID = "room_id";
inline constexpr std::string_view SENDER = "sender";
inline constexpr std::string_view SIGNATURES = "signatures";
inline constexpr std::string_view STATE_KEY = "state_key";
inline constexpr std::string_view TYPE = "type";
inline constexpr std::string_view UNSIGNED = "unsigned";
inline constexpr std::string_view EVENT_ID = "event_id";
inline constexpr std::string_view ORIGIN = "origin";
inline constexpr std::string_view PREV_STATE = "prev_state";
inline constexpr std::string_view MEMBERSHIP = "membership";
inline constexpr std::string_view REPLACES_STATE = "replaces_state";
inline constexpr std::string_view MSC4354_STICKY = "msc4354_sticky";
inline constexpr std::string_view PREV_STATE_EVENTS = "prev_state_events";
inline constexpr std::string_view M_RELATES_TO = "m.relates_to";

}  // namespace event_field

namespace unsigned_field {

inline constexpr std::string_view AGE = "age";
inline constexpr std::string_view AGE_TS = "age_ts";
inline constexpr std::string_view REDACTED_BECAUSE = "redacted_because";
inline constexpr std::string_view REDACTED_BY = "redacted_by";
inline constexpr std::string_view TRANSACTION_ID = "transaction_id";
inline constexpr std::string_view DELAY_ID = "org.matrix.msc4140.delay_id";
inline constexpr std::string_view MEMBERSHIP = "membership";
inline constexpr std::string_view STICKY_TTL = "msc4354_sticky_duration_ttl_ms";
inline constexpr std::string_view SOFT_FAILED = "io.element.synapse.soft_failed";
inline constexpr std::string_view POLICY_SERVER_SPAMMY =
    "io.element.synapse.policy_server_spammy";
inline constexpr std::string_view INVITE_ROOM_STATE = "invite_room_state";
inline constexpr std::string_view KNOCK_ROOM_STATE = "knock_room_state";
inline constexpr std::string_view M_RELATIONS = "m.relations";
inline constexpr std::string_view REPLACES_STATE = "replaces_state";
inline constexpr std::string_view PREV_CONTENT = "prev_content";
inline constexpr std::string_view PREV_SENDER = "prev_sender";

}  // namespace unsigned_field

namespace relation_type {

inline constexpr std::string_view REFERENCE = "m.reference";
inline constexpr std::string_view REPLACE = "m.replace";
inline constexpr std::string_view THREAD = "m.thread";
inline constexpr std::string_view ANNOTATION = "m.annotation";

}  // namespace relation_type

namespace membership_field {

inline constexpr std::string_view MEMBERSHIP = "membership";
inline constexpr std::string_view JOIN_AUTHORISED_VIA_USERS_SERVER =
    "join_authorised_via_users_server";
inline constexpr std::string_view THIRD_PARTY_INVITE = "third_party_invite";
inline constexpr std::string_view SIGNED = "signed";

}  // namespace membership_field

namespace create_field {

inline constexpr std::string_view CREATOR = "creator";

}  // namespace create_field

namespace join_rules_field {

inline constexpr std::string_view JOIN_RULE = "join_rule";
inline constexpr std::string_view ALLOW = "allow";

}  // namespace join_rules_field

namespace power_levels_field {

inline constexpr std::string_view USERS = "users";
inline constexpr std::string_view USERS_DEFAULT = "users_default";
inline constexpr std::string_view EVENTS = "events";
inline constexpr std::string_view EVENTS_DEFAULT = "events_default";
inline constexpr std::string_view STATE_DEFAULT = "state_default";
inline constexpr std::string_view BAN = "ban";
inline constexpr std::string_view KICK = "kick";
inline constexpr std::string_view REDACT = "redact";
inline constexpr std::string_view INVITE = "invite";

}  // namespace power_levels_field

namespace aliases_field {

inline constexpr std::string_view ALIASES = "aliases";

}  // namespace aliases_field

namespace history_visibility_field {

inline constexpr std::string_view HISTORY_VISIBILITY = "history_visibility";

}  // namespace history_visibility_field

namespace redaction_field {

inline constexpr std::string_view REDACTS = "redacts";

}  // namespace redaction_field

// ============================================================================
// Signatures — потокобезопасный контейнер подписей события (signatures.rs)
// ============================================================================

using SignaturesMap = std::map<std::string, std::map<std::string, std::string>>;

class Signatures {
 public:
  Signatures();
  // Создаёт контейнер подписей и отбрасывает серверы с пустой картой подписей.
  explicit Signatures(SignaturesMap signatures);

  Signatures(const Signatures& other);
  Signatures& operator=(const Signatures& other);
  Signatures(Signatures&& other) noexcept;
  Signatures& operator=(Signatures&& other) noexcept;
  ~Signatures();

  // Десериализует из JSON-объекта вида {server_name: {key_id: signature}}.
  [[nodiscard]] static Signatures from_json(const pcp::Json& j);

  [[nodiscard]] Signatures deep_copy() const;

  // Проверяет наличие записей подписей для указанного имени сервера.
  [[nodiscard]] bool contains(std::string_view server_name) const;
  [[nodiscard]] std::size_t size() const;
  [[nodiscard]] bool empty() const;

  // Возвращает подпись для пары (server_name, key_id), если она существует.
  [[nodiscard]] std::optional<std::string> get_signature(
      std::string_view server_name, std::string_view key_id) const;

  // Возвращает все подписи для сервера (или std::nullopt / std::out_of_range).
  [[nodiscard]] std::optional<std::map<std::string, std::string>> get_server_signatures(
      std::string_view server_name) const;
  [[nodiscard]] std::map<std::string, std::string> at(std::string_view server_name) const;

  // Возвращает список серверов, подписавших событие.
  [[nodiscard]] std::vector<std::string> server_names() const;

  // Добавляет или заменяет подпись для указанного сервера и идентификатора ключа.
  void add_signature(
      std::string server_name, std::string key_id, std::string signature) const;

  // Перезаписывает подписи для всех серверов из other.
  // Сервер с пустой картой подписей в other удаляется (совпадает с Rust Signatures::update).
  void update(const SignaturesMap& other) const;
  void update(const pcp::Json& other) const;

  [[nodiscard]] SignaturesMap as_map() const;
  [[nodiscard]] pcp::Json as_dict() const;
  [[nodiscard]] pcp::Json to_json() const { return as_dict(); }

  [[nodiscard]] std::string repr() const;
  [[nodiscard]] bool operator==(const Signatures& other) const;

 private:
  struct Inner;

  [[nodiscard]] Inner& require_inner() const;

  std::unique_ptr<Inner> inner_;
};

std::ostream& operator<<(std::ostream& os, const Signatures& signatures);
void to_json(pcp::Json& j, const Signatures& signatures);
void from_json(const pcp::Json& j, Signatures& signatures);

// ============================================================================
// Unsigned — потокобезопасный контейнер неподписанных данных события (unsigned.rs)
// ============================================================================

enum class UnsignedField : std::uint8_t {
  AgeTs,
  ReplacesState,
  InviteRoomState,
  KnockRoomState,
  PrevContent,
  PrevSender,
};

[[nodiscard]] std::optional<UnsignedField> parse_unsigned_field(
    std::string_view key) noexcept;

class Unsigned {
 public:
  Unsigned();

  Unsigned(const Unsigned& other);
  Unsigned& operator=(const Unsigned& other);
  Unsigned(Unsigned&& other) noexcept;
  Unsigned& operator=(Unsigned&& other) noexcept;
  ~Unsigned();

  [[nodiscard]] static Unsigned from_json(const pcp::Json& j);
  [[nodiscard]] static Unsigned from_json_str(std::string_view unsigned_json);

  [[nodiscard]] Unsigned deep_copy() const;

  [[nodiscard]] bool contains(std::string_view key) const;
  [[nodiscard]] bool empty() const;

  // Доступ по ключу (выбрасывает std::out_of_range для неизвестных или не заданных ключей).
  [[nodiscard]] pcp::Json at(std::string_view key) const;
  [[nodiscard]] std::optional<pcp::Json> get(std::string_view key) const;
  [[nodiscard]] pcp::Json get(std::string_view key, pcp::Json default_value) const;

  // Установка/удаление известных полей (выбрасывает std::out_of_range для неизвестных ключей
  // и std::invalid_argument при несоответствии типа значения).
  void set(std::string_view key, pcp::Json value) const;
  void erase(std::string_view key) const;

  // Типизированные геттеры и сеттеры.
  [[nodiscard]] std::optional<std::int64_t> age_ts() const;
  [[nodiscard]] std::optional<pcp::Json> age_ts_json() const;
  void set_age_ts(std::optional<std::int64_t> value) const;

  [[nodiscard]] std::optional<std::string> replaces_state() const;
  void set_replaces_state(std::optional<std::string> value) const;

  [[nodiscard]] std::optional<std::vector<pcp::Json>> invite_room_state() const;
  void set_invite_room_state(std::optional<std::vector<pcp::Json>> value) const;

  [[nodiscard]] std::optional<std::vector<pcp::Json>> knock_room_state() const;
  void set_knock_room_state(std::optional<std::vector<pcp::Json>> value) const;

  [[nodiscard]] std::optional<pcp::Json> prev_content() const;
  void set_prev_content(std::optional<pcp::Json> value) const;

  [[nodiscard]] std::optional<std::string> prev_sender() const;
  void set_prev_sender(std::optional<std::string> value) const;

  // Возвращает только поля, сохраняемые в БД (age_ts, replaces_state, invite/knock_room_state).
  [[nodiscard]] pcp::Json for_persistence() const;

  // Возвращает все заданные поля (включая in-memory prev_content и prev_sender).
  [[nodiscard]] pcp::Json for_event() const;
  [[nodiscard]] pcp::Json to_json() const { return for_event(); }

  [[nodiscard]] std::string repr() const;
  [[nodiscard]] bool operator==(const Unsigned& other) const;

 private:
  struct Inner;

  [[nodiscard]] Inner& require_inner() const;

  std::unique_ptr<Inner> inner_;
};

std::ostream& operator<<(std::ostream& os, const Unsigned& unsigned_data);
void to_json(pcp::Json& j, const Unsigned& unsigned_data);
void from_json(const pcp::Json& j, Unsigned& unsigned_data);

// ============================================================================
// Форматы событий по версиям комнат (rust/src/events/formats/*)
// ============================================================================

// Общие неизменяемые поля всех форматов событий Matrix.
struct EventCommonFields {
  pcp::Json content = pcp::Json::object();
  std::int64_t depth = 0;
  std::map<std::string, std::string> hashes;
  std::int64_t origin_server_ts = 0;
  std::string sender;
  // Отсутствует для не-state событий; при парсинге JSON null отклоняется.
  std::optional<std::string> state_key;
  std::string type;
  // Прочие нераспознанные поля верхнего уровня (сохраняются без потерь при round-trip).
  std::map<std::string, pcp::Json> other_fields;

  [[nodiscard]] std::optional<std::pair<std::string_view, std::string_view>>
  type_state_key_tuple() const noexcept;

  [[nodiscard]] bool operator==(const EventCommonFields& other) const = default;
};

// Пара [event_id, {hash_alg: hash}] для формата V1 (комнаты v1 и v2).
using EventHashReference = std::pair<std::string, std::map<std::string, std::string>>;

// Формат событий V1 (комнаты v1 и v2): явный event_id, пары [id, hashes].
struct EventFormatV1 {
  std::vector<EventHashReference> auth_events;
  std::vector<EventHashReference> prev_events;
  std::string room_id;
  std::string event_id;

  void validate(const EventCommonFields& common_fields) const;
  [[nodiscard]] std::vector<std::string> auth_event_ids() const;
  [[nodiscard]] std::vector<std::string> prev_event_ids() const;

  [[nodiscard]] bool operator==(const EventFormatV1& other) const = default;
};

// Формат событий V2/V3 (комнаты v3..v11): плоские списки ID, event_id вычисляется по хешу.
struct EventFormatV2V3 {
  std::string room_id;
  std::vector<std::string> auth_events;
  std::vector<std::string> prev_events;

  void validate(const EventCommonFields& common_fields) const;
  [[nodiscard]] std::vector<std::string> auth_event_ids() const;
  [[nodiscard]] std::vector<std::string> prev_event_ids() const;

  [[nodiscard]] bool operator==(const EventFormatV2V3& other) const = default;
};

// Вспомогательные проверки и вывод room_id для форматов V4 (MSC4291 / v12) и VMSC4242.
[[nodiscard]] std::optional<std::string> validate_optional_room_id(
    const std::optional<std::string>& room_id, const EventCommonFields& common_fields);

[[nodiscard]] std::string get_room_id_for_optional_room_id(
    const std::optional<std::string>& room_id,
    std::string_view event_id,
    const EventCommonFields& common_fields);

// Формат событий V4 (HydraV11 / v12+): room_id отсутствует у m.room.create и выводится из хеша;
// событие m.room.create неявно включается в auth_events всех остальных событий.
struct EventFormatV4 {
  std::optional<std::string> room_id;
  std::vector<std::string> auth_events;
  std::vector<std::string> prev_events;

  void validate(const EventCommonFields& common_fields) const;
  [[nodiscard]] std::string resolve_room_id(
      std::string_view event_id, const EventCommonFields& common_fields) const;
  [[nodiscard]] std::vector<std::string> auth_event_ids(
      const EventCommonFields& common_fields) const;
  [[nodiscard]] std::vector<std::string> prev_event_ids() const;

  [[nodiscard]] bool operator==(const EventFormatV4& other) const = default;
};

// Формат событий MSC4242 (State DAGs): добавляет prev_state_events, запрещает явный auth_events.
struct EventFormatVMSC4242 {
  std::vector<std::string> prev_state_events;
  std::vector<std::string> prev_events;
  std::optional<std::string> room_id;

  void validate(const EventCommonFields& common_fields) const;
  [[nodiscard]] std::string resolve_room_id(
      std::string_view event_id, const EventCommonFields& common_fields) const;
  [[nodiscard]] std::vector<std::string> auth_event_ids(const EventBase& event) const;
  [[nodiscard]] std::vector<std::string> prev_event_ids() const;

  [[nodiscard]] bool operator==(const EventFormatVMSC4242& other) const = default;
};

using EventFormatVariant =
    std::variant<EventFormatV1, EventFormatV2V3, EventFormatV4, EventFormatVMSC4242>;

// ============================================================================
// Связи, агрегации, stripped state и метаданные (relations.rs, __init__.py)
// ============================================================================

// Информация о связи события (`content["m.relates_to"]`, аналог _EventRelation).
struct EventRelation {
  std::string parent_id;
  std::string rel_type;
  // Заполняется только для rel_type == "m.annotation", если `key` — строка.
  std::optional<std::string> aggregation_key;

  [[nodiscard]] bool operator==(const EventRelation& other) const = default;
};

// Агрегированная сводка треда для клиентской сериализации (relations.rs).
struct ThreadAggregation {
  EventPtr latest_event;
  std::int64_t count = 0;
  bool current_user_participated = false;

  ThreadAggregation() = default;
  ThreadAggregation(
      EventPtr latest_event_in, std::int64_t count_in, bool current_user_participated_in)
      : latest_event(std::move(latest_event_in)),
        count(count_in),
        current_user_participated(current_user_participated_in) {}
};

// Набор серверных агрегаций, вкладываемых в `unsigned.m.relations` (relations.rs).
struct BundledAggregations {
  std::optional<pcp::Json> references;
  EventPtr replace;
  std::optional<ThreadAggregation> thread;

  BundledAggregations() = default;
  BundledAggregations(
      std::optional<pcp::Json> references_in,
      EventPtr replace_in = nullptr,
      std::optional<ThreadAggregation> thread_in = std::nullopt)
      : references(std::move(references_in)),
        replace(std::move(replace_in)),
        thread(std::move(thread_in)) {}

  // Совпадает с Rust/Python __bool__: пустой словарь references считается ложным.
  [[nodiscard]] explicit operator bool() const noexcept {
    const bool has_refs =
        references.has_value() && references->is_object() && !references->empty();
    return has_refs || replace != nullptr || thread.has_value();
  }

  [[nodiscard]] bool empty() const noexcept { return !static_cast<bool>(*this); }
};

// Усечённое событие состояния для invite/knock (synapse/events/__init__.py).
struct StrippedStateEvent {
  std::string type;
  std::string state_key;
  std::string sender;
  pcp::Json content = pcp::Json::object();

  [[nodiscard]] pcp::Json as_json_dict() const;
  [[nodiscard]] pcp::Json to_json() const { return as_json_dict(); }
  [[nodiscard]] static std::optional<StrippedStateEvent> from_json_dict(
      const pcp::Json& raw_stripped_event);

  [[nodiscard]] bool operator==(const StrippedStateEvent& other) const = default;
};

void to_json(pcp::Json& j, const StrippedStateEvent& event);

// Краткие метаданные события (возвращаются из get_metadata_for_events).
struct EventMetadata {
  std::string room_id;
  std::string event_type;
  std::optional<std::string> state_key;
  std::optional<std::string> rejection_reason;

  [[nodiscard]] bool operator==(const EventMetadata& other) const = default;
};

// ============================================================================
// EventBase — основное представление события Matrix (rust/src/events/mod.rs)
// ============================================================================

class EventBase {
 private:
  struct PassKey {
    explicit PassKey() = default;
  };

 public:
  // Внутренний конструктор (доступен фабричным функциям через PassKey).
  EventBase(
      PassKey,
      std::shared_ptr<const EventCommonFields> common_fields,
      std::shared_ptr<const EventFormatVariant> specific_fields,
      Signatures signatures,
      Unsigned unsigned_data,
      std::string event_id,
      std::string room_id,
      api::RoomVersion room_version,
      EventInternalMetadata internal_metadata,
      std::optional<std::string> rejected_reason);

  // Создаёт EventBase из разобранного JSON-объекта.
  // Выбрасывает std::invalid_argument при невалидной структуре или нарушении правил формата.
  [[nodiscard]] static MutableEventPtr from_dict(
      const pcp::Json& event_dict,
      const api::RoomVersion& room_version = api::RoomVersions::V1,
      EventInternalMetadata metadata = {},
      std::optional<std::string> rejected_reason = std::nullopt);

  // Создаёт EventBase из JSON-строки (отклоняет NaN/Infinity и некорректный UTF-8).
  // Выбрасывает std::invalid_argument при ошибке разбора или валидации.
  [[nodiscard]] static MutableEventPtr from_json_str(
      std::string_view event_json,
      const api::RoomVersion& room_version = api::RoomVersions::V1,
      EventInternalMetadata metadata = {},
      std::optional<std::string> rejected_reason = std::nullopt);

  // --- Базовые атрибуты события ---

  [[nodiscard]] const std::string& event_id() const noexcept { return event_id_; }
  [[nodiscard]] const std::string& room_id() const noexcept { return room_id_; }
  [[nodiscard]] const std::string& type() const noexcept { return common_fields_->type; }
  [[nodiscard]] const std::string& sender() const noexcept { return common_fields_->sender; }
  // Устаревший псевдоним sender (для обратной совместимости с Synapse).
  [[nodiscard]] const std::string& user_id() const noexcept { return common_fields_->sender; }

  [[nodiscard]] const std::optional<std::string>& state_key() const noexcept {
    return common_fields_->state_key;
  }
  [[nodiscard]] const std::optional<std::string>& get_state_key() const noexcept {
    return common_fields_->state_key;
  }
  // Возвращает state_key или выбрасывает std::logic_error, если событие не является state-событием.
  [[nodiscard]] const std::string& require_state_key() const;
  [[nodiscard]] std::optional<types::StateKey> state_key_tuple() const;

  [[nodiscard]] bool is_state() const noexcept {
    return common_fields_->state_key.has_value();
  }

  // Возвращает значение content["membership"] для событий m.room.member (если это строка).
  [[nodiscard]] std::optional<std::string> membership() const;
  // Возвращает сырое JSON-значение content["membership"] для событий m.room.member.
  [[nodiscard]] std::optional<pcp::Json> membership_value() const;

  [[nodiscard]] std::int64_t origin_server_ts() const noexcept {
    return common_fields_->origin_server_ts;
  }
  [[nodiscard]] std::int64_t depth() const noexcept { return common_fields_->depth; }

  [[nodiscard]] const pcp::Json& content() const noexcept { return common_fields_->content; }
  [[nodiscard]] const Unsigned& unsigned_data() const noexcept { return unsigned_; }
  [[nodiscard]] const Signatures& signatures() const noexcept { return signatures_; }
  [[nodiscard]] const std::map<std::string, std::string>& hashes() const noexcept {
    return common_fields_->hashes;
  }
  [[nodiscard]] const std::map<std::string, pcp::Json>& other_fields() const noexcept {
    return common_fields_->other_fields;
  }

  // Ссылки в DAG комнаты.
  [[nodiscard]] std::vector<std::string> prev_event_ids() const;
  [[nodiscard]] std::vector<std::string> auth_event_ids() const;

  // MSC4242: возвращает prev_state_events; выбрасывает std::logic_error для других форматов.
  [[nodiscard]] std::vector<std::string> prev_state_events() const;
  [[nodiscard]] std::optional<std::vector<std::string>> try_prev_state_events() const;

  // Поле `redacts`: в комнатах с updated_redaction_rules (v11+) находится в content["redacts"],
  // в более ранних версиях (v1..v10) — на верхнем уровне события.
  [[nodiscard]] std::optional<std::string> redacts() const;
  [[nodiscard]] std::optional<pcp::Json> redacts_json() const;

  [[nodiscard]] const api::RoomVersion& room_version() const noexcept { return room_version_; }
  [[nodiscard]] std::int32_t format_version() const noexcept {
    return room_version_.event_format;
  }

  [[nodiscard]] const EventInternalMetadata& internal_metadata() const noexcept {
    return internal_metadata_;
  }
  [[nodiscard]] EventInternalMetadata& internal_metadata() noexcept {
    return internal_metadata_;
  }

  [[nodiscard]] const std::optional<std::string>& rejected_reason() const noexcept {
    return rejected_reason_;
  }

  [[nodiscard]] const EventCommonFields& common_fields() const noexcept {
    return *common_fields_;
  }
  [[nodiscard]] const EventFormatVariant& specific_fields() const noexcept {
    return *specific_fields_;
  }

  // --- Сериализация и представление события ---

  // Преобразует событие в JSON-словарь (полный over-the-wire формат).
  [[nodiscard]] pcp::Json get_dict() const;

  // Как get_dict(), но для `unsigned` включает только поля, сохраняемые в БД.
  [[nodiscard]] pcp::Json get_dict_for_persistence() const;

  // Как get_dict(), но форматирует `unsigned` для отправки по федерации
  // (при наличии time_now преобразует age_ts в age и удаляет redacted_because).
  [[nodiscard]] pcp::Json get_pdu_json(
      std::optional<std::int64_t> time_now = std::nullopt) const;

  // Как get_dict(), но удаляет `signatures`, `unsigned` и `hashes` (для make_join/leave/knock).
  [[nodiscard]] pcp::Json get_templated_pdu_json() const;

  // Возвращает отредактированный (pruned) JSON-словарь события по правилам room_version.
  [[nodiscard]] pcp::Json get_redacted_dict() const;

  // Проверяет флаг редакции в internal_metadata.
  [[nodiscard]] bool is_redacted() const;

  // Возвращает структурированный JSON со всеми Matrix-сущностями, упоминаемыми событием.
  [[nodiscard]] pcp::Json get_entities_json() const;

  // --- Связи (relations) ---

  // Извлекает валидную структуру связи из content["m.relates_to"].
  [[nodiscard]] std::optional<EventRelation> get_relation() const;

  // Возвращает сырой JSON-объект content["m.relates_to"], если он присутствует и является объектом.
  [[nodiscard]] std::optional<pcp::Json> relates_to() const;

  // --- Закреплённые события (MSC4354 Sticky Events) ---

  // Возвращает длительность закрепления (ограничена 1 часом); std::nullopt для спама/rejected.
  [[nodiscard]] std::optional<pcp::util::Duration> sticky_duration() const;

  // Локальная метка времени (мс) истечения закрепления на этом homeserver.
  [[nodiscard]] std::optional<std::int64_t> locally_sticky_until_ts() const;

  // --- Доступ в стиле отображения (для совместимости с Synapse Event mapping API) ---

  [[nodiscard]] bool contains(std::string_view key) const;
  [[nodiscard]] std::optional<pcp::Json> get(std::string_view key) const;
  [[nodiscard]] pcp::Json get(std::string_view key, pcp::Json default_value) const;
  [[nodiscard]] pcp::Json at(std::string_view key) const;
  [[nodiscard]] std::vector<std::string> keys() const;
  [[nodiscard]] std::vector<std::pair<std::string, pcp::Json>> items() const;

  // --- Копирование и отладочное представление ---

  // Глубокая копия: разделяет неизменяемые common/specific поля и копирует
  // signatures, unsigned и internal_metadata.
  [[nodiscard]] MutableEventPtr deep_copy() const;

  // Форматирует `<Event event_id=..., type=..., ...>` (аналог Rust Event::__repr__).
  [[nodiscard]] std::string repr() const;
  [[nodiscard]] std::string to_string() const { return repr(); }

 private:
  friend MutableEventPtr redact_event(const EventBase& event);

  std::shared_ptr<const EventCommonFields> common_fields_;
  std::shared_ptr<const EventFormatVariant> specific_fields_;
  Signatures signatures_;
  Unsigned unsigned_;
  std::string event_id_;
  std::string room_id_;
  api::RoomVersion room_version_;
  EventInternalMetadata internal_metadata_;
  std::optional<std::string> rejected_reason_;
};

std::ostream& operator<<(std::ostream& os, const EventBase& event);

// ============================================================================
// Фабрики, редакция, криптографическое хеширование и хелперы событий
// ============================================================================

// Создаёт событие из JSON-словаря; при ошибке разбора или формата выбрасывает
// pcp::api::SynapseError(400, "Invalid event JSON", pcp::api::Codes::BAD_JSON).
[[nodiscard]] MutableEventPtr make_event_from_dict(
    const pcp::Json& event_dict,
    const api::RoomVersion& room_version = api::RoomVersions::V1,
    EventInternalMetadata metadata = {},
    std::optional<std::string> rejected_reason = std::nullopt);

// Создаёт событие из JSON-строки; при ошибке разбора или формата выбрасывает
// pcp::api::SynapseError(400, "Invalid event JSON", pcp::api::Codes::BAD_JSON).
[[nodiscard]] MutableEventPtr make_event_from_json(
    std::string_view event_json,
    const api::RoomVersion& room_version = api::RoomVersions::V1,
    EventInternalMetadata metadata = {},
    std::optional<std::string> rejected_reason = std::nullopt);

// Выполняет редакцию (pruning) словаря события согласно правилам указанной версии комнаты.
[[nodiscard]] pcp::Json redact_event_dict(
    const pcp::Json& event_dict, const api::RoomVersion& room_version);

// Создаёт отредактированную копию события (помечая internal_metadata.redacted = true).
[[nodiscard]] MutableEventPtr redact_event(const EventBase& event);
[[nodiscard]] MutableEventPtr prune_event(const EventBase& event);

// Создаёт независимую копию события (эквивалент event.deep_copy()).
[[nodiscard]] MutableEventPtr clone_event(const EventBase& event);

// Вычисляет сырой 32-байтовый SHA-256 reference hash (хеш отредактированного события
// без signatures, unsigned и age_ts в каноническом JSON).
[[nodiscard]] std::array<std::uint8_t, 32> compute_event_reference_hash_bytes(
    const pcp::Json& event_dict, const api::RoomVersion& room_version);
[[nodiscard]] std::array<std::uint8_t, 32> compute_event_reference_hash_bytes(
    const EventBase& event);

// Вычисляет закодированный в unpadded Base64 SHA-256 reference hash события:
// - стандартный unpadded Base64 для ROOM_V1_V2 и ROOM_V3;
// - URL-safe unpadded Base64 для ROOM_V4_PLUS, ROOM_V11_HYDRA_PLUS, ROOM_VMSC4242.
[[nodiscard]] std::string compute_event_reference_hash(
    const pcp::Json& event_dict, const api::RoomVersion& room_version);
[[nodiscard]] std::string compute_event_reference_hash(const EventBase& event);

// Вычисляет event_id (`$<reference_hash>`) для комнат v3+.
// Выбрасывает std::invalid_argument для комнат v1/v2 или неизвестного формата.
[[nodiscard]] std::string calculate_event_id(
    const pcp::Json& event_dict, const api::RoomVersion& room_version);

// Вычисляет сырой 32-байтовый SHA-256 content hash неотредактированного события
// (после удаления age_ts, unsigned, signatures, hashes, outlier, destinations).
[[nodiscard]] std::array<std::uint8_t, 32> compute_event_content_hash_bytes(
    const pcp::Json& event_dict);
[[nodiscard]] std::array<std::uint8_t, 32> compute_event_content_hash_bytes(
    const EventBase& event);

// Вычисляет SHA-256 content hash события в стандартном unpadded Base64.
[[nodiscard]] std::string compute_event_content_hash(const pcp::Json& event_dict);
[[nodiscard]] std::string compute_event_content_hash(const EventBase& event);

// Проверяет совпадение `event.hashes()["sha256"]` с вычисленным content hash.
// Выбрасывает SynapseError(400, ..., Codes::UNAUTHORIZED) при отсутствии алгоритма или битом base64.
[[nodiscard]] bool check_event_content_hash(const EventBase& event);

// Извлекает валидную связь из события (synapse/events/__init__.py:relation_from_event).
[[nodiscard]] std::optional<EventRelation> relation_from_event(const EventBase& event);

// Проверяет, входит ли событие в State DAG (MSC4242).
[[nodiscard]] bool event_exists_in_state_dag(const EventBase& event) noexcept;
[[nodiscard]] bool event_exists_in_state_dag(const EventMetadata& meta) noexcept;
[[nodiscard]] bool event_exists_in_state_dag(const types::StateKey& state_key) noexcept;

// Проверяет, является ли user_id создателем комнаты (включая additional_creators по MSC4289).
// Требует create.type() == "m.room.create", иначе выбрасывает std::invalid_argument.
[[nodiscard]] bool is_creator(const EventBase& create, std::string_view user_id);

// Возвращает true, если версия комнаты события использует MSC4242 State DAG.
[[nodiscard]] bool supports_msc4242_state_dag(const EventBase& event) noexcept;

}  // namespace pcp::events
