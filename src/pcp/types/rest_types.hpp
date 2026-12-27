#pragma once

// Модели запросов/ответов REST API, фильтры событий, параметры пагинации,
// типы обработчиков и константы фоновых обновлений БД
// (перевод synapse/types/rest/__init__.py, synapse/types/rest/client/__init__.py,
// synapse/types/handlers/__init__.py, synapse/types/storage/__init__.py,
// synapse/streams/config.py, synapse/api/filtering.py из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/threepids.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <ostream>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::types {

// ============================================================================
// Константы обработчиков (synapse/types/handlers/__init__.py)
// ============================================================================

// Типы событий, считающиеся новой активностью и обновляющие bump_stamp в Sliding Sync.
inline constexpr std::array<std::string_view, 7>
    SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES = {
        pcp::api::EventTypes::Create,
        pcp::api::EventTypes::Message,
        pcp::api::EventTypes::Encrypted,
        pcp::api::EventTypes::Sticker,
        pcp::api::EventTypes::CallInvite,
        pcp::api::EventTypes::PollStart,
        pcp::api::EventTypes::LiveLocationShareStart,
};

[[nodiscard]] const std::set<std::string>&
sliding_sync_default_bump_event_types_set();

// Параметры закрытия (shutdown) комнаты администратором (ShutdownRoomParams).
struct ShutdownRoomParams {
  std::optional<std::string> requester_user_id;
  std::optional<std::string> new_room_user_id;
  std::optional<std::string> new_room_name;
  std::optional<std::string> message;
  bool block = false;
  bool purge = false;
  bool force_purge = false;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static ShutdownRoomParams from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const ShutdownRoomParams& other) const = default;
};

void to_json(pcp::Json& j, const ShutdownRoomParams& params);
void from_json(const pcp::Json& j, ShutdownRoomParams& params);

// Результат закрытия комнаты (ShutdownRoomResponse).
struct ShutdownRoomResponse {
  std::vector<std::string> kicked_users;
  std::vector<std::string> failed_to_kick_users;
  std::vector<std::string> local_aliases;
  std::optional<std::string> new_room_id;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static ShutdownRoomResponse from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const ShutdownRoomResponse& other) const = default;
};

void to_json(pcp::Json& j, const ShutdownRoomResponse& resp);
void from_json(const pcp::Json& j, ShutdownRoomResponse& resp);

// ============================================================================
// Константы фоновых обновлений БД (synapse/types/storage/__init__.py)
// ============================================================================

struct BackgroundUpdates {
  static constexpr std::string_view EVENT_ORIGIN_SERVER_TS_NAME =
      "event_origin_server_ts";
  static constexpr std::string_view EVENT_FIELDS_SENDER_URL_UPDATE_NAME =
      "event_fields_sender_url";
  static constexpr std::string_view DELETE_SOFT_FAILED_EXTREMITIES =
      "delete_soft_failed_extremities";
  static constexpr std::string_view POPULATE_STREAM_ORDERING2 =
      "populate_stream_ordering2";
  static constexpr std::string_view INDEX_STREAM_ORDERING2 =
      "index_stream_ordering2";
  static constexpr std::string_view INDEX_STREAM_ORDERING2_CONTAINS_URL =
      "index_stream_ordering2_contains_url";
  static constexpr std::string_view INDEX_STREAM_ORDERING2_ROOM_ORDER =
      "index_stream_ordering2_room_order";
  static constexpr std::string_view INDEX_STREAM_ORDERING2_ROOM_STREAM =
      "index_stream_ordering2_room_stream";
  static constexpr std::string_view INDEX_STREAM_ORDERING2_TS =
      "index_stream_ordering2_ts";
  static constexpr std::string_view REPLACE_STREAM_ORDERING_COLUMN =
      "replace_stream_ordering_column";

  static constexpr std::string_view EVENT_EDGES_REPLACE_INDEX =
      "event_edges_replace_index";
  static constexpr std::string_view EVENTS_POPULATE_STATE_KEY_REJECTIONS =
      "events_populate_state_key_rejections";
  static constexpr std::string_view EVENTS_JUMP_TO_DATE_INDEX =
      "events_jump_to_date_index";

  static constexpr std::string_view
      CURRENT_STATE_EVENTS_STREAM_ORDERING_INDEX_UPDATE_NAME =
          "current_state_events_stream_ordering_idx";
  static constexpr std::string_view
      ROOM_MEMBERSHIPS_STREAM_ORDERING_INDEX_UPDATE_NAME =
          "room_memberships_stream_ordering_idx";
  static constexpr std::string_view
      LOCAL_CURRENT_MEMBERSHIP_STREAM_ORDERING_INDEX_UPDATE_NAME =
          "local_current_membership_stream_ordering_idx";

  static constexpr std::string_view
      SLIDING_SYNC_PREFILL_JOINED_ROOMS_TO_RECALCULATE_TABLE_BG_UPDATE =
          "sliding_sync_prefill_joined_rooms_to_recalculate_table_bg_update";
  static constexpr std::string_view SLIDING_SYNC_JOINED_ROOMS_BG_UPDATE =
      "sliding_sync_joined_rooms_bg_update";
  static constexpr std::string_view SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE =
      "sliding_sync_membership_snapshots_bg_update";
  static constexpr std::string_view
      SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_FIX_FORGOTTEN_COLUMN_BG_UPDATE =
          "sliding_sync_membership_snapshots_fix_forgotten_column_bg_update";

  static constexpr std::string_view
      MARK_UNREFERENCED_STATE_GROUPS_FOR_DELETION_BG_UPDATE =
          "mark_unreferenced_state_groups_for_deletion_bg_update";
  static constexpr std::string_view FIXUP_MAX_DEPTH_CAP = "fixup_max_depth_cap";
  static constexpr std::string_view REDACTIONS_RECHECK_BG_UPDATE =
      "redactions_recheck";
  static constexpr std::string_view EVENT_RESIGN = "event_resign";
};

// ============================================================================
// Базовый маркер и валидаторы REST-моделей (synapse/types/rest/client/__init__.py)
// ============================================================================

// Базовый тип для моделей тела REST-запроса (аналог RequestBodyModel / ParseModel).
struct RequestBodyModel {
  RequestBodyModel() = default;
  RequestBodyModel(const RequestBodyModel&) = default;
  RequestBodyModel(RequestBodyModel&&) noexcept = default;
  RequestBodyModel& operator=(const RequestBodyModel&) = default;
  RequestBodyModel& operator=(RequestBodyModel&&) noexcept = default;
  virtual ~RequestBodyModel() = default;
};

// Проверяет client_secret по спецификации Matrix: ^[0-9a-zA-Z.=_-]{1,255}$.
// Выбрасывает pcp::api::SynapseError(400, ..., INVALID_PARAM) при нарушении.
void validate_client_secret_param(std::string_view client_secret);

// Проверяет двухбуквенный код страны ISO 3166-1 alpha-2 (^[A-Z]{2}$).
// Выбрасывает pcp::api::SynapseError(400, ..., INVALID_PARAM) при нарушении.
void validate_iso3166_1_alpha_2(std::string_view country);

// Данные пользовательской интерактивной аутентификации (UIAA AuthenticationData).
// Сохраняет произвольные дополнительные поля в `extra` (extra="allow").
struct AuthenticationData {
  std::optional<std::string> session;
  std::optional<std::string> type;
  pcp::Json extra = pcp::Json::object();

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static AuthenticationData from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const AuthenticationData& other) const = default;
};

void to_json(pcp::Json& j, const AuthenticationData& data);
void from_json(const pcp::Json& j, AuthenticationData& data);

// Тело запроса, которое может нести данные UIAA (UserInteractiveAuthBody).
struct UserInteractiveAuthBody {
  std::optional<AuthenticationData> auth;
  pcp::Json extra = pcp::Json::object();

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static UserInteractiveAuthBody from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(
      const UserInteractiveAuthBody& other) const = default;
};

void to_json(pcp::Json& j, const UserInteractiveAuthBody& body);
void from_json(const pcp::Json& j, UserInteractiveAuthBody& body);

// Базовое тело запроса 3PID requestToken (ThreepidRequestTokenBody).
struct ThreepidRequestTokenBody {
  std::string client_secret;
  std::optional<std::string> id_server;
  std::optional<std::string> id_access_token;
  std::optional<std::string> next_link;
  std::int64_t send_attempt = 0;

  // Проверяет client_secret и правило: id_access_token обязателен при наличии id_server.
  void validate() const;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static ThreepidRequestTokenBody from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(
      const ThreepidRequestTokenBody& other) const = default;
};

void to_json(pcp::Json& j, const ThreepidRequestTokenBody& body);
void from_json(const pcp::Json& j, ThreepidRequestTokenBody& body);

// Тело запроса /account/3pid/email/requestToken (EmailRequestTokenBody).
// Валидирует и канонизирует email через pcp::util::validate_email.
struct EmailRequestTokenBody : ThreepidRequestTokenBody {
  std::string email;

  void validate_and_canonicalise();

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static EmailRequestTokenBody from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(
      const EmailRequestTokenBody& other) const = default;
};

void to_json(pcp::Json& j, const EmailRequestTokenBody& body);
void from_json(const pcp::Json& j, EmailRequestTokenBody& body);

// Тело запроса /account/3pid/msisdn/requestToken (MsisdnRequestTokenBody).
struct MsisdnRequestTokenBody : ThreepidRequestTokenBody {
  std::string country;
  std::string phone_number;

  void validate_msisdn() const;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static MsisdnRequestTokenBody from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(
      const MsisdnRequestTokenBody& other) const = default;
};

void to_json(pcp::Json& j, const MsisdnRequestTokenBody& body);
void from_json(const pcp::Json& j, MsisdnRequestTokenBody& body);

// ============================================================================
// Тело запроса Sliding Sync (MSC3575 / MSC4186 — SlidingSyncBody)
// ============================================================================

struct SlidingSyncBody {
  static constexpr std::size_t MAX_LISTS = 100;
  static constexpr std::size_t MAX_LIST_KEY_LENGTH = 64;
  static constexpr std::int64_t MAX_TIMELINE_LIMIT = 1000;

  // Общие параметры комнаты для списков и подписок на комнаты.
  struct CommonRoomParameters {
    std::vector<std::pair<std::string, std::string>> required_state;
    std::int64_t timeline_limit = 0;

    void validate() const;

    [[nodiscard]] pcp::Json to_json() const;
    [[nodiscard]] static CommonRoomParameters from_json(const pcp::Json& j);

    [[nodiscard]] bool operator==(
        const CommonRoomParameters& other) const = default;
  };

  // Конфигурация скользящего списка комнат (SlidingSyncList).
  struct SlidingSyncList : CommonRoomParameters {
    // Фильтры списка комнат (все заданные критерии объединяются через AND).
    struct Filters {
      std::optional<bool> is_dm;
      std::optional<std::vector<std::string>> spaces;
      std::optional<bool> is_encrypted;
      std::optional<bool> is_invite;
      // nullopt внутри вектора соответствует JSON null (комнаты без поля type в m.room.create).
      std::optional<std::vector<std::optional<std::string>>> room_types;
      std::optional<std::vector<std::optional<std::string>>> not_room_types;
      std::optional<std::string> room_name_like;
      std::optional<std::vector<std::string>> tags;
      std::optional<std::vector<std::string>> not_tags;

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static Filters from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(const Filters& other) const = default;
    };

    std::optional<std::vector<std::pair<std::int64_t, std::int64_t>>> ranges;
    std::optional<bool> slow_get_all_rooms = false;
    std::optional<Filters> filters;

    void validate_list() const;

    [[nodiscard]] pcp::Json to_json() const;
    [[nodiscard]] static SlidingSyncList from_json(const pcp::Json& j);

    [[nodiscard]] bool operator==(const SlidingSyncList& other) const = default;
  };

  // Подписка на конкретную комнату (RoomSubscription).
  struct RoomSubscription : CommonRoomParameters {
    [[nodiscard]] pcp::Json to_json() const;
    [[nodiscard]] static RoomSubscription from_json(const pcp::Json& j);

    [[nodiscard]] bool operator==(const RoomSubscription& other) const = default;
  };

  // Секция расширений запроса Sliding Sync (Extensions).
  struct Extensions {
    static constexpr std::string_view THREAD_SUBSCRIPTIONS_KEY =
        "io.element.msc4308.thread_subscriptions";
    static constexpr std::string_view STICKY_EVENTS_KEY =
        "org.matrix.msc4354.sticky_events";
    static constexpr std::string_view PROFILES_KEY =
        "org.matrix.msc4262.profiles";

    // Расширение to-device (MSC3885).
    struct ToDeviceExtension {
      std::optional<bool> enabled = false;
      std::int64_t limit = 100;
      std::optional<std::string> since;

      void validate() const;

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static ToDeviceExtension from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(
          const ToDeviceExtension& other) const = default;
    };

    // Расширение E2EE (MSC3884).
    struct E2eeExtension {
      bool enabled = false;

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static E2eeExtension from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(const E2eeExtension& other) const = default;
    };

    // Расширение account_data (MSC4548 / MSC3959).
    struct AccountDataExtension {
      bool enabled = false;
      std::vector<std::string> lists = {
          std::string(pcp::api::SlidingSync::EXTENSION_WILDCARD)};
      std::vector<std::string> rooms = {
          std::string(pcp::api::SlidingSync::EXTENSION_WILDCARD)};

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static AccountDataExtension from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(
          const AccountDataExtension& other) const = default;
    };

    // Расширение receipts (MSC4551 / MSC3960).
    struct ReceiptsExtension {
      bool enabled = false;
      std::vector<std::string> lists = {
          std::string(pcp::api::SlidingSync::EXTENSION_WILDCARD)};
      std::vector<std::string> rooms = {
          std::string(pcp::api::SlidingSync::EXTENSION_WILDCARD)};

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static ReceiptsExtension from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(
          const ReceiptsExtension& other) const = default;
    };

    // Расширение typing (MSC4508 / MSC3961).
    struct TypingExtension {
      bool enabled = false;
      std::vector<std::string> lists = {
          std::string(pcp::api::SlidingSync::EXTENSION_WILDCARD)};
      std::vector<std::string> rooms = {
          std::string(pcp::api::SlidingSync::EXTENSION_WILDCARD)};

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static TypingExtension from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(const TypingExtension& other) const = default;
    };

    // Расширение thread_subscriptions (MSC4308).
    struct ThreadSubscriptionsExtension {
      bool enabled = false;
      std::int64_t limit = 100;

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static ThreadSubscriptionsExtension from_json(
          const pcp::Json& j);

      [[nodiscard]] bool operator==(
          const ThreadSubscriptionsExtension& other) const = default;
    };

    // Расширение sticky_events (MSC4354 / MSC4480).
    struct StickyEventsExtension {
      bool enabled = false;
      std::int64_t limit = static_cast<std::int64_t>(
          pcp::api::StickyEvent::MAX_EVENTS_PER_ROOM_IN_SLIDING_SYNC);
      std::vector<std::string> lists = {
          std::string(pcp::api::SlidingSync::EXTENSION_WILDCARD)};
      std::vector<std::string> rooms = {
          std::string(pcp::api::SlidingSync::EXTENSION_WILDCARD)};

      void validate() const;

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static StickyEventsExtension from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(
          const StickyEventsExtension& other) const = default;
    };

    // Расширение profiles (MSC4262).
    struct ProfilesExtension {
      bool enabled = false;
      // Отсутствует по умолчанию (Absent); JSON null запрещён.
      MaybeAbsent<std::vector<std::string>> fields =
          MaybeAbsent<std::vector<std::string>>::absent();

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static ProfilesExtension from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(
          const ProfilesExtension& other) const = default;
    };

    std::optional<ToDeviceExtension> to_device;
    std::optional<E2eeExtension> e2ee;
    std::optional<AccountDataExtension> account_data;
    std::optional<ReceiptsExtension> receipts;
    std::optional<TypingExtension> typing;
    std::optional<ThreadSubscriptionsExtension> thread_subscriptions;
    MaybeAbsent<StickyEventsExtension> sticky_events =
        MaybeAbsent<StickyEventsExtension>::absent();
    MaybeAbsent<ProfilesExtension> profiles =
        MaybeAbsent<ProfilesExtension>::absent();

    [[nodiscard]] pcp::Json to_json() const;
    [[nodiscard]] static Extensions from_json(const pcp::Json& j);

    [[nodiscard]] bool operator==(const Extensions& other) const = default;
  };

  std::optional<std::string> conn_id;
  std::optional<std::map<std::string, SlidingSyncList>> lists;
  std::optional<std::map<std::string, RoomSubscription>> room_subscriptions;
  std::optional<Extensions> extensions;

  void validate() const;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static SlidingSyncBody from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const SlidingSyncBody& other) const = default;
};

void to_json(pcp::Json& j, const SlidingSyncBody& body);
void from_json(const pcp::Json& j, SlidingSyncBody& body);

// ============================================================================
// Пагинация, контекст события, результаты поиска и записи каталога комнат
// ============================================================================

// Конфигурация пагинации (перевод PaginationConfig из synapse/streams/config.py).
struct PaginationConfig {
  static constexpr std::int64_t MAX_LIMIT = 1000;

  std::optional<StreamToken> from_token;
  std::optional<StreamToken> to_token;
  pcp::api::Direction direction = pcp::api::Direction::FORWARDS;
  std::int64_t limit = 10;

  // Разбирает query-параметры ("from", "to", "dir", "limit") с поддержкой "END" -> nullopt.
  [[nodiscard]] static PaginationConfig from_params(
      const InstanceMapResolver& resolver,
      const std::optional<std::string>& from_tok_str,
      const std::optional<std::string>& to_tok_str,
      const std::optional<std::string>& dir_str,
      std::optional<std::int64_t> limit_opt,
      std::int64_t default_limit,
      pcp::api::Direction default_dir = pcp::api::Direction::FORWARDS);

  [[nodiscard]] static PaginationConfig from_params(
      const std::optional<std::string>& from_tok_str,
      const std::optional<std::string>& to_tok_str,
      const std::optional<std::string>& dir_str,
      std::optional<std::int64_t> limit_opt,
      std::int64_t default_limit,
      pcp::api::Direction default_dir = pcp::api::Direction::FORWARDS);

  [[nodiscard]] std::string repr() const;
  [[nodiscard]] pcp::Json to_json(const InstanceMapResolver& resolver) const;
  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const PaginationConfig& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const PaginationConfig& cfg);

// Контекст события для эндпоинта /rooms/{roomId}/context/{eventId}
// (перевод EventContext из synapse/handlers/room.py).
struct EventContext {
  std::vector<pcp::Json> events_before;
  pcp::Json event = pcp::Json::object();
  std::vector<pcp::Json> events_after;
  std::vector<pcp::Json> state;
  std::map<std::string, pcp::Json> aggregations;
  std::string start;
  std::string end;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static EventContext from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const EventContext& other) const = default;
};

void to_json(pcp::Json& j, const EventContext& ctx);
void from_json(const pcp::Json& j, EventContext& ctx);

// Результат полнотекстового поиска событий (/search, перевод _SearchResult из
// synapse/handlers/search.py и схемы ответа room_events).
struct EventSearchResult {
  std::int64_t count = 0;
  std::map<std::string, double> rank_map;
  std::vector<pcp::Json> allowed_events;
  std::map<std::string, pcp::Json> room_groups;
  std::set<std::string> highlights;
  std::optional<std::string> next_batch;
  std::map<std::string, std::vector<pcp::Json>> state;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static EventSearchResult from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const EventSearchResult& other) const = default;
};

void to_json(pcp::Json& j, const EventSearchResult& res);
void from_json(const pcp::Json& j, EventSearchResult& res);

// Запись публичной комнаты в каталоге /publicRooms
// (перевод формата комнаты из synapse/handlers/room_list.py).
struct RoomListEntry {
  std::string room_id;
  std::optional<std::string> name;
  std::optional<std::string> topic;
  std::optional<std::string> canonical_alias;
  std::vector<std::string> aliases;
  std::optional<std::string> avatar_url;
  std::int64_t num_joined_members = 0;
  bool world_readable = false;
  bool guest_can_join = false;
  std::optional<std::string> join_rule;
  std::optional<std::string> room_type;
  bool m_federate = true;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RoomListEntry from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const RoomListEntry& other) const = default;
};

void to_json(pcp::Json& j, const RoomListEntry& entry);
void from_json(const pcp::Json& j, RoomListEntry& entry);

// ============================================================================
// Фильтры событий Matrix (/filter, /sync, /messages — synapse/api/filtering.py)
// ============================================================================

// Фильтр событий комнаты / потока (RoomEventFilter / Filter из synapse/api/filtering.py).
struct RoomEventFilter {
  std::int64_t limit = 10;
  bool lazy_load_members = false;
  bool include_redundant_members = false;
  bool unread_thread_notifications = false;

  std::optional<std::vector<std::string>> types;
  std::vector<std::string> not_types;

  std::optional<std::vector<std::string>> rooms;
  std::vector<std::string> not_rooms;

  std::optional<std::vector<std::string>> senders;
  std::vector<std::string> not_senders;

  std::optional<bool> contains_url;

  // MSC2326: фильтрация по меткам событий (org.matrix.labels / org.matrix.not_labels).
  std::optional<std::vector<std::string>> labels;
  std::vector<std::string> not_labels;

  // MSC3440: фильтрация по связям (related_by_senders / related_by_rel_types).
  std::optional<std::vector<std::string>> related_by_senders;
  std::optional<std::vector<std::string>> related_by_rel_types;

  // MSC3874: фильтрация по типу связи события (rel_types / not_rel_types).
  std::optional<std::vector<std::string>> rel_types;
  std::vector<std::string> not_rel_types;

  // Исходный JSON-объект фильтра.
  pcp::Json filter_json = pcp::Json::object();

  // Сопоставление типа события с поддержкой хвостового wildcard (например, "m.room.*").
  [[nodiscard]] static bool matches_wildcard(
      std::optional<std::string_view> actual_value,
      std::string_view filter_value) noexcept;

  [[nodiscard]] bool filters_all_types() const noexcept;
  [[nodiscard]] bool filters_all_senders() const noexcept;
  [[nodiscard]] bool filters_all_rooms() const noexcept;

  // Проверяет, проходит ли JSON-событие (PDU / account_data / ephemeral) через фильтр.
  [[nodiscard]] bool matches_event(const pcp::Json& event) const;

  // Проверяет, проходит ли состояние присутствия через фильтр.
  [[nodiscard]] bool matches_presence(
      const pcp::api::UserPresenceState& presence) const;

  // Возвращает отфильтрованный список JSON-событий.
  [[nodiscard]] std::vector<pcp::Json> filter_events(
      const std::vector<pcp::Json>& events) const;

  // Применяет фильтр rooms / not_rooms к списку room_id.
  [[nodiscard]] std::set<std::string> filter_rooms(
      const std::vector<std::string>& room_ids) const;

  // Возвращает копию фильтра с добавленными room_ids в список rooms.
  [[nodiscard]] RoomEventFilter with_room_ids(
      const std::vector<std::string>& room_ids) const;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RoomEventFilter from_json(
      const pcp::Json& j,
      bool msc3773_enabled = true,
      bool msc3874_enabled = true);

  [[nodiscard]] bool operator==(const RoomEventFilter& other) const = default;
};

void to_json(pcp::Json& j, const RoomEventFilter& filter);
void from_json(const pcp::Json& j, RoomEventFilter& filter);

// Секция room в пользовательском фильтре /sync (ROOM_FILTER_SCHEMA).
struct RoomFilter {
  std::optional<std::vector<std::string>> rooms;
  std::vector<std::string> not_rooms;
  bool include_leave = false;
  RoomEventFilter ephemeral;
  RoomEventFilter state;
  RoomEventFilter timeline;
  RoomEventFilter account_data;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RoomFilter from_json(
      const pcp::Json& j,
      bool msc3773_enabled = true,
      bool msc3874_enabled = true);

  [[nodiscard]] bool operator==(const RoomFilter& other) const = default;
};

void to_json(pcp::Json& j, const RoomFilter& filter);
void from_json(const pcp::Json& j, RoomFilter& filter);

// Полный пользовательский фильтр /sync (USER_FILTER_SCHEMA).
struct UserFilter {
  RoomEventFilter presence;
  RoomEventFilter account_data;
  RoomFilter room;
  std::string event_format = "client";
  std::vector<std::string> event_fields;
  std::set<std::string> profile_fields;
  pcp::Json raw_json = pcp::Json::object();

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static UserFilter from_json(
      const pcp::Json& j,
      bool msc3773_enabled = true,
      bool msc3874_enabled = true,
      bool include_profile_updates_in_sync = false);

  [[nodiscard]] bool operator==(const UserFilter& other) const = default;
};

void to_json(pcp::Json& j, const UserFilter& filter);
void from_json(const pcp::Json& j, UserFilter& filter);

}  // namespace pcp::types
