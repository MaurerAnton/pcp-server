#pragma once

// Константы протокола Matrix и Synapse (перевод synapse/api/constants.py и
// rust/src/matrix_const.rs из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace pcp::api {

// Максимальный размер события в каноническом JSON (в байтах).
inline constexpr std::size_t MAX_PDU_SIZE = 65536;

// Мягкое ограничение размера EDU (совпадает с MAX_PDU_SIZE для совместимости
// с ограничением max_request_body_size в /federation/v1/send).
inline constexpr std::size_t SOFT_MAX_EDU_SIZE = 65536;

// Максимальный размер содержимого to-device сообщения (MSC / PR #2340).
inline constexpr std::size_t MAX_TO_DEVICE_CONTENT_SIZE = SOFT_MAX_EDU_SIZE;

// Максимальное количество EDU в одной федеративной транзакции по спецификации.
inline constexpr std::size_t MAX_EDUS_PER_TRANSACTION = 100;

// Количество EDU, резервируемых Synapse в транзакции для служебных нужд
// (например, постепенной рассылки обновлений списков устройств).
inline constexpr std::size_t NUMBER_OF_RESERVED_EDUS_PER_TRANSACTION = 10;

// Максимально допустимый размер HTTP-запроса (200 * 64 КиБ ≈ 12.5 МиБ).
inline constexpr std::size_t MAX_REQUEST_SIZE = 200 * MAX_PDU_SIZE;

// Границы целых чисел в каноническом JSON: [-(2^53 - 1), 2^53 - 1].
inline constexpr std::int64_t CANONICALJSON_MAX_INT = (std::int64_t{1} << 53) - 1;
inline constexpr std::int64_t CANONICALJSON_MIN_INT = -CANONICALJSON_MAX_INT;

// Максимальное значение поля depth события (совпадает с CANONICALJSON_MAX_INT).
inline constexpr std::int64_t MAX_DEPTH = CANONICALJSON_MAX_INT;

// Максимальная длина псевдонима комнаты (в символах).
inline constexpr std::size_t MAX_ALIAS_LENGTH = 255;

// Максимальная длина идентификатора пользователя (в символах).
inline constexpr std::size_t MAX_USERID_LENGTH = 255;

// Константа псевдопотока для основной ленты сообщений комнаты.
inline constexpr std::string_view MAIN_TIMELINE = "main";

// Уровень прав создателя комнаты: CANONICALJSON_MAX_INT + 1 = 2^53,
// всегда выше любого допустимого уровня прав в каноническом JSON.
inline constexpr std::int64_t CREATOR_POWER_LEVEL = std::int64_t{1} << 53;

// Состояния участия пользователя в комнате.
struct Membership {
  static constexpr std::string_view INVITE = "invite";
  static constexpr std::string_view JOIN = "join";
  static constexpr std::string_view KNOCK = "knock";
  static constexpr std::string_view LEAVE = "leave";
  static constexpr std::string_view BAN = "ban";
  static constexpr std::array<std::string_view, 5> LIST = {
      INVITE, JOIN, KNOCK, LEAVE, BAN};

  [[nodiscard]] static bool is_valid(std::string_view value) noexcept;
};

// Состояния присутствия (presence) пользователя.
struct PresenceState {
  static constexpr std::string_view OFFLINE = "offline";
  static constexpr std::string_view UNAVAILABLE = "unavailable";
  static constexpr std::string_view ONLINE = "online";
  static constexpr std::string_view BUSY = "org.matrix.msc3026.busy";
  static constexpr std::array<std::string_view, 4> ALL = {
      OFFLINE, UNAVAILABLE, ONLINE, BUSY};

  [[nodiscard]] static bool is_valid(std::string_view value) noexcept;
};

// Правила входа в комнату (m.room.join_rules).
struct JoinRules {
  static constexpr std::string_view PUBLIC = "public";
  static constexpr std::string_view KNOCK = "knock";
  static constexpr std::string_view INVITE = "invite";
  static constexpr std::string_view PRIVATE = "private";
  // Определено в MSC3083.
  static constexpr std::string_view RESTRICTED = "restricted";
  // Определено в MSC3787.
  static constexpr std::string_view KNOCK_RESTRICTED = "knock_restricted";
  static constexpr std::array<std::string_view, 6> ALL = {
      PUBLIC, KNOCK, INVITE, PRIVATE, RESTRICTED, KNOCK_RESTRICTED};

  [[nodiscard]] static bool is_valid(std::string_view value) noexcept;
};

// Поддерживаемые типы условий allow для правил restricted join.
struct RestrictedJoinRuleTypes {
  static constexpr std::string_view ROOM_MEMBERSHIP = "m.room_membership";
};

// Типы аутентификации (логина / UIAA).
struct LoginType {
  static constexpr std::string_view PASSWORD = "m.login.password";
  static constexpr std::string_view EMAIL_IDENTITY = "m.login.email.identity";
  static constexpr std::string_view MSISDN = "m.login.msisdn";
  static constexpr std::string_view RECAPTCHA = "m.login.recaptcha";
  static constexpr std::string_view TERMS = "m.login.terms";
  static constexpr std::string_view SSO = "m.login.sso";
  static constexpr std::string_view DUMMY = "m.login.dummy";
  static constexpr std::string_view REGISTRATION_TOKEN = "m.login.registration_token";
};

// Значение параметра `type` в /register при регистрации пользователя через appservice.
inline constexpr std::string_view APP_SERVICE_REGISTRATION_TYPE =
    "m.login.application_service";

// Известные типы событий Matrix.
struct EventTypes {
  static constexpr std::string_view Member = "m.room.member";
  static constexpr std::string_view Create = "m.room.create";
  static constexpr std::string_view Tombstone = "m.room.tombstone";
  static constexpr std::string_view JoinRules = "m.room.join_rules";
  static constexpr std::string_view PowerLevels = "m.room.power_levels";
  static constexpr std::string_view Aliases = "m.room.aliases";
  static constexpr std::string_view Redaction = "m.room.redaction";
  static constexpr std::string_view ThirdPartyInvite = "m.room.third_party_invite";

  static constexpr std::string_view RoomHistoryVisibility = "m.room.history_visibility";
  static constexpr std::string_view CanonicalAlias = "m.room.canonical_alias";
  static constexpr std::string_view Encrypted = "m.room.encrypted";
  static constexpr std::string_view RoomAvatar = "m.room.avatar";
  static constexpr std::string_view RoomEncryption = "m.room.encryption";
  static constexpr std::string_view GuestAccess = "m.room.guest_access";

  // События, используемые при валидации.
  static constexpr std::string_view Message = "m.room.message";
  static constexpr std::string_view Topic = "m.room.topic";
  static constexpr std::string_view Name = "m.room.name";

  static constexpr std::string_view ServerACL = "m.room.server_acl";
  static constexpr std::string_view Pinned = "m.room.pinned_events";

  static constexpr std::string_view Retention = "m.room.retention";

  static constexpr std::string_view Dummy = "org.matrix.dummy_event";

  static constexpr std::string_view SpaceChild = "m.space.child";
  static constexpr std::string_view SpaceParent = "m.space.parent";

  static constexpr std::string_view Reaction = "m.reaction";
  static constexpr std::string_view Sticker = "m.sticker";
  static constexpr std::string_view LiveLocationShareStart = "m.beacon_info";

  static constexpr std::string_view CallInvite = "m.call.invite";

  static constexpr std::string_view PollStart = "m.poll.start";

  static constexpr std::string_view RoomPolicy = "m.room.policy";

  static constexpr std::string_view RtcSlot = "m.rtc.slot";
};

// Типы to-device событий.
struct ToDeviceEventTypes {
  static constexpr std::string_view RoomKeyRequest = "m.room_key_request";
};

// Алгоритмы генерации ключей устройств по спецификации.
struct DeviceKeyAlgorithms {
  static constexpr std::string_view ED25519 = "ed25519";
  static constexpr std::string_view CURVE25519 = "curve25519";
  static constexpr std::string_view SIGNED_CURVE25519 = "signed_curve25519";
};

// Типы эфемерных событий (EDU).
struct EduTypes {
  static constexpr std::string_view PRESENCE = "m.presence";
  static constexpr std::string_view TYPING = "m.typing";
  static constexpr std::string_view RECEIPT = "m.receipt";
  static constexpr std::string_view DEVICE_LIST_UPDATE = "m.device_list_update";
  static constexpr std::string_view SIGNING_KEY_UPDATE = "m.signing_key_update";
  static constexpr std::string_view UNSTABLE_SIGNING_KEY_UPDATE =
      "org.matrix.signing_key_update";
  static constexpr std::string_view DIRECT_TO_DEVICE = "m.direct_to_device";
};

// Причины отклонения события.
struct RejectedReason {
  static constexpr std::string_view AUTH_ERROR = "auth_error";
  static constexpr std::string_view OVERSIZED_EVENT = "oversized_event";
};

// Пресеты создания комнат (/createRoom).
struct RoomCreationPreset {
  static constexpr std::string_view PRIVATE_CHAT = "private_chat";
  static constexpr std::string_view PUBLIC_CHAT = "public_chat";
  static constexpr std::string_view TRUSTED_PRIVATE_CHAT = "trusted_private_chat";
  static constexpr std::array<std::string_view, 3> ALL = {
      PRIVATE_CHAT, PUBLIC_CHAT, TRUSTED_PRIVATE_CHAT};

  [[nodiscard]] static bool is_valid(std::string_view value) noexcept;
};

// Типы сторонних сущностей (third-party networks).
struct ThirdPartyEntityKind {
  static constexpr std::string_view USER = "user";
  static constexpr std::string_view LOCATION = "location";
};

// Типы сообщений системных уведомлений сервера (Server Notices).
inline constexpr std::string_view ServerNoticeMsgType = "m.server_notice";
inline constexpr std::string_view ServerNoticeLimitReached =
    "m.server_notice.usage_limit_reached";

// Встроенные типы пользователей. Дополнительные типы задаются в конфигурации.
struct UserTypes {
  static constexpr std::string_view SUPPORT = "support";
  static constexpr std::string_view BOT = "bot";
  static constexpr std::array<std::string_view, 2> ALL_BUILTIN_USER_TYPES = {
      SUPPORT, BOT};

  [[nodiscard]] static bool is_builtin(std::string_view value) noexcept;
};

// Известные серверу типы связей (relations) между событиями.
struct RelationTypes {
  static constexpr std::string_view ANNOTATION = "m.annotation";
  static constexpr std::string_view REPLACE = "m.replace";
  static constexpr std::string_view REFERENCE = "m.reference";
  static constexpr std::string_view THREAD = "m.thread";
};

// Причины блокировки сервера из-за превышения лимитов.
struct LimitBlockingTypes {
  static constexpr std::string_view MONTHLY_ACTIVE_USER = "monthly_active_user";
  static constexpr std::string_view HS_DISABLED = "hs_disabled";
};

// Поля объекта content событий.
struct EventContentFields {
  // Метки события (MSC2326).
  static constexpr std::string_view LABELS = "org.matrix.labels";

  // Метка времени самоуничтожения события (MSC2228).
  static constexpr std::string_view SELF_DESTRUCT_AFTER =
      "org.matrix.self_destruct_after";

  // Тип комнаты (MSC1772).
  static constexpr std::string_view ROOM_TYPE = "type";

  // Флаг разрешения федерации для комнаты.
  static constexpr std::string_view FEDERATE = "m.federate";

  // Создатель комнаты в m.room.create (устарело в MSC2175 / v11).
  static constexpr std::string_view ROOM_CREATOR = "creator";
  // Дополнительные создатели комнаты (MSC4289).
  static constexpr std::string_view ADDITIONAL_CREATORS = "additional_creators";

  // Версия комнаты в m.room.create.
  static constexpr std::string_view ROOM_VERSION = "room_version";

  static constexpr std::string_view ROOM_NAME = "name";

  static constexpr std::string_view MEMBERSHIP = "membership";
  static constexpr std::string_view MEMBERSHIP_DISPLAYNAME = "displayname";
  static constexpr std::string_view MEMBERSHIP_AVATAR_URL = "avatar_url";

  // Поле событий m.room.guest_access.
  static constexpr std::string_view GUEST_ACCESS = "guest_access";

  // Авторизующий пользователь при входе в restricted-комнату.
  static constexpr std::string_view AUTHORISING_USER =
      "join_authorised_via_users_server";

  // Упоминания пользователей.
  static constexpr std::string_view MENTIONS = "m.mentions";

  // Неспецифицированное поле идентификатора to-device сообщения.
  static constexpr std::string_view TO_DEVICE_MSGID = "org.matrix.msgid";

  // Поле алгоритма шифрования в m.room.encryption.
  static constexpr std::string_view ENCRYPTION_ALGORITHM = "algorithm";

  static constexpr std::string_view TOMBSTONE_SUCCESSOR_ROOM = "replacement_room";

  // Поля событий m.room.topic.
  static constexpr std::string_view TOPIC = "topic";
  static constexpr std::string_view M_TOPIC = "m.topic";
  static constexpr std::string_view M_TEXT = "m.text";

  // Поле join_rule события m.room.join_rules.
  static constexpr std::string_view JOIN_RULE = "join_rule";
};

// Поля объекта unsigned события.
struct EventUnsignedContentFields {
  // Статус участия запрашивающего пользователя (MSC4115).
  static constexpr std::string_view MEMBERSHIP = "membership";

  // Время жизни закреплённого (sticky) события (MSC4354).
  static constexpr std::string_view STICKY_TTL = "msc4354_sticky_duration_ttl_ms";
};

// Поля внутри блоков содержимого m.text.
struct MTextFields {
  static constexpr std::string_view BODY = "body";
  static constexpr std::string_view MIMETYPE = "mimetype";
};

// Известные значения поля room_type (content.type) в событиях m.room.create.
struct RoomTypes {
  static constexpr std::string_view SPACE = "m.space";
};

// Алгоритмы шифрования комнат.
struct RoomEncryptionAlgorithms {
  static constexpr std::string_view MEGOLM_V1_AES_SHA2 = "m.megolm.v1.aes-sha2";
  static constexpr std::string_view DEFAULT = MEGOLM_V1_AES_SHA2;
};

// Типы пользовательских данных аккаунта (account_data).
struct AccountDataTypes {
  static constexpr std::string_view DIRECT = "m.direct";
  static constexpr std::string_view IGNORED_USER_LIST = "m.ignored_user_list";
  static constexpr std::string_view TAG = "m.tag";
  static constexpr std::string_view PUSH_RULES = "m.push_rules";
  // MSC4155: фильтрация приглашений.
  static constexpr std::string_view MSC4155_INVITE_PERMISSION_CONFIG =
      "org.matrix.msc4155.invite_permission_config";
  // MSC4380: блокировка приглашений.
  static constexpr std::string_view INVITE_PERMISSION_CONFIG =
      "m.invite_permission_config";
  // Специфичная для Synapse конфигурация клиентского Admin API.
  static constexpr std::string_view SYNAPSE_ADMIN_CLIENT_CONFIG =
      "io.element.synapse.admin_client_config";
};

// Уровни видимости истории комнаты (m.room.history_visibility).
struct HistoryVisibility {
  static constexpr std::string_view INVITED = "invited";
  static constexpr std::string_view JOINED = "joined";
  static constexpr std::string_view SHARED = "shared";
  static constexpr std::string_view WORLD_READABLE = "world_readable";
  static constexpr std::array<std::string_view, 4> ALL = {
      INVITED, JOINED, SHARED, WORLD_READABLE};

  [[nodiscard]] static bool is_valid(std::string_view value) noexcept;
};

// Политики гостевого доступа (m.room.guest_access).
struct GuestAccess {
  static constexpr std::string_view CAN_JOIN = "can_join";
  // Любое значение, отличное от can_join, считается запретом доступа.
  static constexpr std::string_view FORBIDDEN = "forbidden";
  static constexpr std::array<std::string_view, 2> ALL = {CAN_JOIN, FORBIDDEN};

  [[nodiscard]] static bool is_valid(std::string_view value) noexcept;
};

// Типы квитанций прочтения (receipts).
struct ReceiptTypes {
  static constexpr std::string_view READ = "m.read";
  static constexpr std::string_view READ_PRIVATE = "m.read.private";
  static constexpr std::string_view FULLY_READ = "m.fully_read";
  static constexpr std::array<std::string_view, 3> ALL = {
      READ, READ_PRIVATE, FULLY_READ};

  [[nodiscard]] static bool is_valid(std::string_view value) noexcept;
};

// Поддерживаемые поля фильтра поиска в /publicRooms.
struct PublicRoomsFilterFields {
  static constexpr std::string_view GENERIC_SEARCH_TERM = "generic_search_term";
  static constexpr std::string_view ROOM_TYPES = "room_types";
};

// Способы уведомления об одобрении регистрации пользователя (MSC3866).
struct ApprovalNoticeMedium {
  static constexpr std::string_view NONE = "org.matrix.msc3866.none";
  static constexpr std::string_view EMAIL = "org.matrix.msc3866.email";
};

// Направление обхода ленты событий (пагинации).
enum class Direction : char {
  BACKWARDS = 'b',
  FORWARDS = 'f',
};

[[nodiscard]] std::string_view to_string(Direction dir) noexcept;
[[nodiscard]] std::optional<Direction> direction_from_string(
    std::string_view value) noexcept;

void to_json(pcp::Json& j, Direction dir);
void from_json(const pcp::Json& j, Direction& dir);

// Стандартные поля профиля пользователя.
struct ProfileFields {
  static constexpr std::string_view DISPLAYNAME = "displayname";
  static constexpr std::string_view AVATAR_URL = "avatar_url";
};

// Тип действия в потоковых таблицах обновлений профилей пользователей.
enum class ProfileUpdateAction {
  JOINED_ROOM,
  LEFT_ROOM,
  UPDATE,
};

[[nodiscard]] std::string_view to_string(ProfileUpdateAction action) noexcept;
[[nodiscard]] std::optional<ProfileUpdateAction> profile_update_action_from_string(
    std::string_view value) noexcept;

void to_json(pcp::Json& j, ProfileUpdateAction action);
void from_json(const pcp::Json& j, ProfileUpdateAction& action);

// Содержимое поля `sticky` события (MSC4354).
struct StickyEventField {
  std::int64_t duration_ms = 0;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static StickyEventField from_json(const pcp::Json& j);

  bool operator==(const StickyEventField&) const = default;
};

void to_json(pcp::Json& j, const StickyEventField& field);
void from_json(const pcp::Json& j, StickyEventField& field);

// Константы закреплённых (sticky) событий (MSC4354 / MSC4480).
struct StickyEvent {
  // Query-параметр (/rooms/.../send/..., /rooms/.../state/...) или поле тела
  // запроса (/rooms/.../delayed_event/...).
  static constexpr std::string_view REQUEST_PARAM_NAME =
      "org.matrix.msc4354.sticky_duration_ms";

  // Имя поля верхнего уровня в объекте события для sticky-метаданных.
  static constexpr std::string_view EVENT_FIELD_NAME = "msc4354_sticky";

  // Максимальная длительность закрепления события по MSC4354 (1 час).
  static constexpr std::chrono::hours MAX_DURATION{1};
  static constexpr std::int64_t MAX_DURATION_MS = static_cast<std::int64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(MAX_DURATION)
          .count());

  // Максимальное суммарное количество sticky-событий в ответе /sync.
  static constexpr std::size_t MAX_STICKY_EVENTS_IN_SYNC = 100;

  // Максимальное количество sticky-событий на комнату в Sliding Sync (MSC4480).
  static constexpr std::size_t MAX_EVENTS_PER_ROOM_IN_SLIDING_SYNC = 100;
};

// Константы Sliding Sync (MSC3575 / MSC4508).
struct SlidingSync {
  // Зарезервированное значение для всех списков или всех подписок комнат.
  static constexpr std::string_view EXTENSION_WILDCARD = "*";
};

// Константы State DAG (MSC4242).
struct StateDag {
  static constexpr std::string_view GET_MISSING_EVENTS_FIELD =
      "org.matrix.msc4242.state_dag";
  // Максимальное количество событий в одном ответе /get_missing_events.
  static constexpr std::size_t MAX_MISSING_EVENTS = 1000;
  // Максимальное количество prev_state_events на событии MSC4242.
  static constexpr std::size_t MAX_PREV_STATE_EVENTS = 20;
};

// Псевдонимы верхнего уровня из rust/src/matrix_const.rs для прямой совместимости.
inline constexpr std::string_view HISTORY_VISIBILITY_WORLD_READABLE =
    HistoryVisibility::WORLD_READABLE;
inline constexpr std::string_view HISTORY_VISIBILITY_SHARED =
    HistoryVisibility::SHARED;
inline constexpr std::string_view HISTORY_VISIBILITY_INVITED =
    HistoryVisibility::INVITED;
inline constexpr std::string_view HISTORY_VISIBILITY_JOINED =
    HistoryVisibility::JOINED;

inline constexpr std::string_view MEMBERSHIP_BAN = Membership::BAN;
inline constexpr std::string_view MEMBERSHIP_LEAVE = Membership::LEAVE;
inline constexpr std::string_view MEMBERSHIP_KNOCK = Membership::KNOCK;
inline constexpr std::string_view MEMBERSHIP_INVITE = Membership::INVITE;
inline constexpr std::string_view MEMBERSHIP_JOIN = Membership::JOIN;

}  // namespace pcp::api
