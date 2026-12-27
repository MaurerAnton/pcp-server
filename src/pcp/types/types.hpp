#pragma once

// Базовые типы данных Matrix и Synapse (перевод synapse/types/__init__.py,
// rust/src/identifier.rs, rust/src/types/mod.rs и хелперов токенов
// MultiWriterIdGenerator из synapse/storage/util/id_generators.py
// Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"

#include <array>
#include <compare>
#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <ostream>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::types {

// ============================================================================
// Базовые псевдонимы типов (synapse/types/__init__.py)
// ============================================================================

// Ключ состояния комнаты: пара (event_type, state_key).
using StateKey = std::pair<std::string, std::string>;

// Отображение состояния комнаты (type, state_key) -> T (обычно event_id или событие).
template <typename T>
using StateMap = std::map<StateKey, T>;

// Изменяемое отображение состояния комнаты (type, state_key) -> T.
template <typename T>
using MutableStateMap = std::map<StateKey, T>;

// Псевдонимы JSON-типов из synapse/types/__init__.py.
using SimpleJsonValue = std::variant<std::nullptr_t, bool, std::int64_t, std::string>;
using JsonValue = pcp::Json;
using JsonDict = pcp::Json;
using JsonMapping = pcp::Json;
using JsonSerializable = pcp::Json;
using StrictJsonValue = pcp::Json;
using StrictJsonList = std::vector<pcp::Json>;
using StrictJsonDict = std::map<std::string, pcp::Json>;
using StrictJsonSequence = std::vector<pcp::Json>;
using StrictJsonMapping = std::map<std::string, pcp::Json>;

// Коллекции строк и обобщённые коллекции (исключают одиночную строку str).
using StrCollection = std::vector<std::string>;
using StrSequence = std::vector<std::string>;
using StrSet = std::set<std::string>;

template <typename T>
using Collection = std::vector<T>;

// Сущность, прошедшая аутентификацию при выполнении запроса.
using AuthenticatedEntity = std::string;

// ============================================================================
// Сентинел AbsentType / Absent (различает отсутствие поля и JSON null)
// ============================================================================

// Тип-сентинел, обозначающий отсутствие значения (в отличие от JSON null).
// Совместим по семантике с AbsentType / Absent из synapse/types/__init__.py.
struct AbsentType {
  constexpr explicit operator bool() const noexcept { return false; }
  constexpr bool operator==(const AbsentType&) const noexcept = default;
  [[nodiscard]] std::string to_string() const { return "Absent"; }
};

inline constexpr AbsentType Absent{};

// Значение, которое может отсутствовать (Absent) или содержать значение T.
// Для различения «отсутствует / null / значение» используется MaybeAbsent<std::optional<U>>
// (или pcp::util::AllowMissing<std::optional<U>>).
template <typename T>
using MaybeAbsent = pcp::util::AllowMissing<T>;

// Проверяет, является ли целое число неотрицательным строгим int (NonNegativeStrictInt).
[[nodiscard]] constexpr bool is_non_negative_strict_int(std::int64_t value) noexcept {
  return value >= 0;
}

// Проверяет JSON-значение на соответствие NonNegativeStrictInt (целое число >= 0, не bool/float/str).
[[nodiscard]] std::int64_t parse_non_negative_strict_int(
    const pcp::Json& value, std::string_view field_name = "value");

// ============================================================================
// Ошибки разбора идентификаторов Matrix (rust/src/identifier.rs)
// ============================================================================

enum class IdentifierError : std::uint8_t {
  IncorrectSigil,
  MissingColon,
  InvalidOpaqueIdentifier,
};

[[nodiscard]] std::string_view identifier_error_to_string(
    IdentifierError err) noexcept;

std::ostream& operator<<(std::ostream& os, IdentifierError err);

// Результат разбора идентификатора без исключений (аналог Result<T, IdentifierError> из Rust).
template <typename T>
class IdentifierResult {
 public:
  IdentifierResult(T value) : storage_(std::move(value)) {}
  IdentifierResult(IdentifierError err) : storage_(err) {}

  [[nodiscard]] bool is_ok() const noexcept {
    return std::holds_alternative<T>(storage_);
  }
  [[nodiscard]] bool is_err() const noexcept {
    return std::holds_alternative<IdentifierError>(storage_);
  }
  [[nodiscard]] bool has_value() const noexcept { return is_ok(); }
  [[nodiscard]] explicit operator bool() const noexcept { return is_ok(); }

  [[nodiscard]] const T& value() const {
    if (!is_ok()) {
      throw std::logic_error(
          std::string("IdentifierResult holds error: ") +
          std::string(identifier_error_to_string(error())));
    }
    return std::get<T>(storage_);
  }

  [[nodiscard]] T& value() {
    if (!is_ok()) {
      throw std::logic_error(
          std::string("IdentifierResult holds error: ") +
          std::string(identifier_error_to_string(error())));
    }
    return std::get<T>(storage_);
  }

  [[nodiscard]] IdentifierError error() const {
    if (!is_err()) {
      throw std::logic_error("IdentifierResult does not hold an error");
    }
    return std::get<IdentifierError>(storage_);
  }

  [[nodiscard]] bool operator==(const IdentifierResult& other) const = default;

 private:
  std::variant<T, IdentifierError> storage_;
};

// ============================================================================
// Хелперы извлечения домена и локальной части ID
// ============================================================================

// Извлекает доменную часть после первого ':' (бросает SynapseError(400) при отсутствии ':').
[[nodiscard]] std::string get_domain_from_id(std::string_view id);

// Извлекает локальную часть между первым символом-сигилом и первым ':'
// (бросает SynapseError(400) при отсутствии ':').
[[nodiscard]] std::string get_localpart_from_id(std::string_view id);

// ============================================================================
// Константы и функции валидации/отображения MXID (synapse/types/__init__.py)
// ============================================================================

inline constexpr std::string_view MXID_LOCALPART_ALLOWED_CHARACTERS =
    pcp::util::MXID_LOCALPART_ALLOWED_CHARACTERS;

// Регулярное выражение для гостевых localpart (только ASCII-цифры).
[[nodiscard]] const std::regex& guest_user_id_pattern();

// Проверяет, является ли localpart гостевым (только цифры ^[0-9]+$).
[[nodiscard]] bool is_guest_user_id_localpart(std::string_view localpart) noexcept;

// Проверяет, содержит ли localpart символы, недопустимые для современных User ID.
[[nodiscard]] bool contains_invalid_mxid_characters(std::string_view localpart) noexcept;

// Проверяет, находится ли localpart в совместимом диапазоне (непустой, байты 0x21..0x7E).
[[nodiscard]] bool is_compliant_user_id_localpart(std::string_view localpart) noexcept;

// Проверяет, является ли localpart заданного user_id совместимым (без исключений).
[[nodiscard]] bool is_compliant_user_id(std::string_view user_id) noexcept;

// Отображает произвольное имя пользователя (UTF-8) в допустимый MXID localpart
// согласно спецификации Matrix (mapping-from-other-character-sets).
[[nodiscard]] std::string map_username_to_mxid_localpart(
    std::string_view username, bool case_sensitive = false);

// ============================================================================
// Идентификаторы Matrix: DomainSpecificString, UserID, RoomAlias, RoomID, EventID, OpaqueIdentifier
// ============================================================================

// Общий базовый класс для Matrix-идентификаторов вида <sigil><localpart>:<domain>.
class DomainSpecificString {
 public:
  std::string localpart;
  std::string domain;

  DomainSpecificString() = default;
  DomainSpecificString(std::string localpart_in, std::string domain_in)
      : localpart(std::move(localpart_in)), domain(std::move(domain_in)) {}

  DomainSpecificString(const DomainSpecificString&) = default;
  DomainSpecificString(DomainSpecificString&&) noexcept = default;
  DomainSpecificString& operator=(const DomainSpecificString&) = default;
  DomainSpecificString& operator=(DomainSpecificString&&) noexcept = default;
  virtual ~DomainSpecificString() = default;

  [[nodiscard]] virtual char sigil() const noexcept = 0;

  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] std::string repr() const { return to_string(); }
  [[nodiscard]] std::string_view server_name() const noexcept { return domain; }

 protected:
  // Общая реализация разбора <sigil><localpart>:<domain> с точными сообщениями SynapseError.
  static std::pair<std::string, std::string> parse_parts(
      std::string_view s, char expected_sigil, std::string_view class_name);

  // Общая проверка валидности: синтаксис + parse_and_validate_server_name(domain).
  static bool validate_parts(
      std::string_view s, char expected_sigil, std::string_view class_name) noexcept;
};

// Идентификатор пользователя Matrix: @localpart:domain.
class UserID final : public DomainSpecificString {
 public:
  static constexpr char SIGIL = '@';
  static constexpr std::string_view SIGIL_STR = "@";

  UserID() = default;
  UserID(std::string localpart_in, std::string domain_in)
      : DomainSpecificString(std::move(localpart_in), std::move(domain_in)) {}

  [[nodiscard]] char sigil() const noexcept override { return SIGIL; }

  // Разбирает строку в UserID; при ошибке выбрасывает pcp::api::SynapseError(400, ..., INVALID_PARAM).
  [[nodiscard]] static UserID from_string(std::string_view s);

  // Безопасный разбор в стиле rust/src/identifier.rs (TryFrom).
  [[nodiscard]] static IdentifierResult<UserID> try_from(std::string_view s);

  // Проверяет базовую валидность UserID (сигил, двоеточие и валидный server_name).
  [[nodiscard]] static bool is_valid(std::string_view s) noexcept;

  // Строгая проверка UserID по спецификации historical-user-ids (<= 255 байт UTF-8,
  // совместимый localpart 0x21..0x7E и валидный server_name).
  [[nodiscard]] static bool is_valid_strict(std::string_view s) noexcept;

  [[nodiscard]] bool operator==(const UserID& other) const noexcept {
    return localpart == other.localpart && domain == other.domain;
  }

  [[nodiscard]] std::strong_ordering operator<=>(const UserID& other) const noexcept {
    if (auto c = localpart <=> other.localpart; c != 0) {
      return c;
    }
    return domain <=> other.domain;
  }
};

std::ostream& operator<<(std::ostream& os, const UserID& id);
void to_json(pcp::Json& j, const UserID& id);
void from_json(const pcp::Json& j, UserID& id);

// Разбирает строку идентификатора пользователя в UserID (обёртка над UserID::from_string).
[[nodiscard]] UserID parse_userid(std::string_view s);
[[nodiscard]] std::optional<UserID> try_parse_userid(std::string_view s) noexcept;

// Псевдоним комнаты Matrix: #localpart:domain.
class RoomAlias final : public DomainSpecificString {
 public:
  static constexpr char SIGIL = '#';
  static constexpr std::string_view SIGIL_STR = "#";

  RoomAlias() = default;
  RoomAlias(std::string localpart_in, std::string domain_in)
      : DomainSpecificString(std::move(localpart_in), std::move(domain_in)) {}

  [[nodiscard]] char sigil() const noexcept override { return SIGIL; }

  [[nodiscard]] static RoomAlias from_string(std::string_view s);
  [[nodiscard]] static IdentifierResult<RoomAlias> try_from(std::string_view s);
  [[nodiscard]] static bool is_valid(std::string_view s) noexcept;

  [[nodiscard]] bool operator==(const RoomAlias& other) const noexcept {
    return localpart == other.localpart && domain == other.domain;
  }

  [[nodiscard]] std::strong_ordering operator<=>(const RoomAlias& other) const noexcept {
    if (auto c = localpart <=> other.localpart; c != 0) {
      return c;
    }
    return domain <=> other.domain;
  }
};

std::ostream& operator<<(std::ostream& os, const RoomAlias& alias);
void to_json(pcp::Json& j, const RoomAlias& alias);
void from_json(const pcp::Json& j, RoomAlias& alias);

// Идентификатор комнаты с доменным суффиксом: !localpart:domain (версии комнат до MSC4291).
class RoomIdWithDomain final : public DomainSpecificString {
 public:
  static constexpr char SIGIL = '!';
  static constexpr std::string_view SIGIL_STR = "!";

  RoomIdWithDomain() = default;
  RoomIdWithDomain(std::string localpart_in, std::string domain_in)
      : DomainSpecificString(std::move(localpart_in), std::move(domain_in)) {}

  [[nodiscard]] char sigil() const noexcept override { return SIGIL; }

  [[nodiscard]] static RoomIdWithDomain from_string(std::string_view s);
  [[nodiscard]] static IdentifierResult<RoomIdWithDomain> try_from(std::string_view s);
  [[nodiscard]] static bool is_valid(std::string_view s) noexcept;

  [[nodiscard]] bool operator==(const RoomIdWithDomain& other) const noexcept {
    return localpart == other.localpart && domain == other.domain;
  }

  [[nodiscard]] std::strong_ordering operator<=>(
      const RoomIdWithDomain& other) const noexcept {
    if (auto c = localpart <=> other.localpart; c != 0) {
      return c;
    }
    return domain <=> other.domain;
  }
};

std::ostream& operator<<(std::ostream& os, const RoomIdWithDomain& id);
void to_json(pcp::Json& j, const RoomIdWithDomain& id);
void from_json(const pcp::Json& j, RoomIdWithDomain& id);

// Проверяет, является ли часть после '!' допустимым бездоменным room_id по MSC4291
// (ровно 43 символа urlsafe unpadded Base64: [A-Za-z0-9\-_]{43}).
[[nodiscard]] bool is_valid_domainless_room_id_body(std::string_view val) noexcept;

// Идентификатор комнаты Matrix: поддерживает обе формы —
// "!localpart:domain" (версии до MSC4291) и "!<43-char-urlsafe-b64>" (MSC4291 / v12+).
class RoomID {
 public:
  static constexpr char SIGIL = '!';
  static constexpr std::string_view SIGIL_STR = "!";

  std::string id;
  std::optional<RoomIdWithDomain> room_id_with_domain;

  RoomID() = default;
  RoomID(std::string id_in, std::optional<RoomIdWithDomain> with_domain = std::nullopt)
      : id(std::move(id_in)), room_id_with_domain(std::move(with_domain)) {}

  // Конструктор из localpart и domain для обратной совместимости со старым форматом.
  RoomID(std::string localpart_in, std::string domain_in)
      : id("!" + localpart_in + ":" + domain_in),
        room_id_with_domain(
            RoomIdWithDomain(std::move(localpart_in), std::move(domain_in))) {}

  [[nodiscard]] static RoomID from_string(std::string_view s);
  [[nodiscard]] static IdentifierResult<RoomID> try_from(std::string_view s);
  [[nodiscard]] static bool is_valid(std::string_view s) noexcept;

  // Возвращает домен комнаты или std::nullopt для бездоменных MSC4291 комнат.
  [[nodiscard]] std::optional<std::string> get_domain() const;
  [[nodiscard]] std::optional<std::string> domain() const { return get_domain(); }
  [[nodiscard]] std::optional<std::string> server_name() const { return get_domain(); }

  // Возвращает localpart для комнат с доменом или часть после '!' для бездоменных комнат.
  [[nodiscard]] std::string localpart() const;

  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] std::string repr() const { return to_string(); }

  [[nodiscard]] bool operator==(const RoomID& other) const noexcept {
    return to_string() == other.to_string();
  }

  [[nodiscard]] std::strong_ordering operator<=>(const RoomID& other) const noexcept {
    return to_string() <=> other.to_string();
  }
};

std::ostream& operator<<(std::ostream& os, const RoomID& id);
void to_json(pcp::Json& j, const RoomID& id);
void from_json(const pcp::Json& j, RoomID& id);

// Идентификатор события Matrix с доменным суффиксом: $localpart:domain (комнаты v1/v2).
// Дополнительно предоставляет методы проверки для v3/v4+ ($hash) и rust/src/identifier.rs.
class EventID final : public DomainSpecificString {
 public:
  static constexpr char SIGIL = '$';
  static constexpr std::string_view SIGIL_STR = "$";

  EventID() = default;
  EventID(std::string localpart_in, std::string domain_in)
      : DomainSpecificString(std::move(localpart_in), std::move(domain_in)) {}

  [[nodiscard]] char sigil() const noexcept override { return SIGIL; }

  // Разбирает v1/v2 EventID вида $localpart:domain.
  [[nodiscard]] static EventID from_string(std::string_view s);
  [[nodiscard]] static bool is_valid(std::string_view s) noexcept;

  // Проверяет v3/v4+ формат $hash (43 символа standard или urlsafe unpadded Base64).
  [[nodiscard]] static bool is_valid_v3_plus(std::string_view s) noexcept;

  // Проверяет любой допустимый формат EventID (v1/v2 или v3/v4+).
  [[nodiscard]] static bool is_valid_any(std::string_view s) noexcept;

  // Базовая проверка в стиле rust/src/identifier.rs (начинается с '$').
  [[nodiscard]] static IdentifierResult<std::string> try_from_raw(std::string_view s);

  [[nodiscard]] bool operator==(const EventID& other) const noexcept {
    return localpart == other.localpart && domain == other.domain;
  }

  [[nodiscard]] std::strong_ordering operator<=>(const EventID& other) const noexcept {
    if (auto c = localpart <=> other.localpart; c != 0) {
      return c;
    }
    return domain <=> other.domain;
  }
};

std::ostream& operator<<(std::ostream& os, const EventID& id);
void to_json(pcp::Json& j, const EventID& id);
void from_json(const pcp::Json& j, EventID& id);

// Непрозрачный идентификатор Matrix (rust/src/identifier.rs):
// от 1 до 255 ASCII-байт из множества [A-Za-z0-9._~-].
class OpaqueIdentifier {
 public:
  OpaqueIdentifier() = default;

  [[nodiscard]] static bool is_valid(std::string_view s) noexcept;
  [[nodiscard]] static IdentifierResult<OpaqueIdentifier> try_from(std::string_view s);
  [[nodiscard]] static OpaqueIdentifier from_string(std::string_view s);

  [[nodiscard]] const std::string& value() const noexcept { return value_; }
  [[nodiscard]] const std::string& to_string() const noexcept { return value_; }
  [[nodiscard]] std::string_view as_view() const noexcept { return value_; }

  [[nodiscard]] bool operator==(const OpaqueIdentifier& other) const noexcept = default;
  [[nodiscard]] std::strong_ordering operator<=>(
      const OpaqueIdentifier& other) const noexcept = default;

 private:
  explicit OpaqueIdentifier(std::string val) : value_(std::move(val)) {}

  std::string value_;
};

std::ostream& operator<<(std::ostream& os, const OpaqueIdentifier& id);
void to_json(pcp::Json& j, const OpaqueIdentifier& id);
void from_json(const pcp::Json& j, OpaqueIdentifier& id);

// Идентификатор стороннего экземпляра сети: <appservice_id>|<network_id>.
struct ThirdPartyInstanceID {
  std::optional<std::string> appservice_id;
  std::optional<std::string> network_id;

  ThirdPartyInstanceID() = default;
  ThirdPartyInstanceID(
      std::optional<std::string> appservice_id_in,
      std::optional<std::string> network_id_in)
      : appservice_id(std::move(appservice_id_in)),
        network_id(std::move(network_id_in)) {}

  [[nodiscard]] static ThirdPartyInstanceID from_string(std::string_view s);
  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] bool operator==(const ThirdPartyInstanceID& other) const = default;
  [[nodiscard]] std::strong_ordering operator<=>(
      const ThirdPartyInstanceID& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const ThirdPartyInstanceID& id);
void to_json(pcp::Json& j, const ThirdPartyInstanceID& id);
void from_json(const pcp::Json& j, ThirdPartyInstanceID& id);

// ============================================================================
// Requester, DeviceInfo, RemoteServer (rust/src/types/mod.rs + synapse/types)
// ============================================================================

// Представление пользователя, выполняющего запрос к серверу (перевод Requester
// из rust/src/types/mod.rs и create_requester из synapse/types/__init__.py).
struct Requester {
  // Строковый идентификатор пользователя (@localpart:domain).
  std::string user_id;
  // ID access token, использованного в запросе (nullopt для appservice/гостей/admin API).
  std::optional<std::int64_t> access_token_id;
  // true, если запрос выполняется гостевым пользователем.
  bool is_guest = false;
  // OAuth scope токена доступа (пустое множество для обычных токенов или без токена).
  std::set<std::string> scope;
  // true, если пользователь находится в теневом бане (shadow-banned).
  bool shadow_banned = false;
  // Идентификатор устройства, установленный при аутентификации.
  std::optional<std::string> device_id;
  // Идентификатор Application Service, действующего от имени пользователя.
  std::optional<std::string> app_service_id;
  // Сущность, прошедшая аутентификацию (отличается от user_id при puppeting).
  AuthenticatedEntity authenticated_entity;

  // Возвращает разобранный UserID пользователя.
  [[nodiscard]] UserID user() const;

  // Сериализует Requester в JSON-словарь репликации.
  // ВАЖНО: поле app_service_id сериализуется под проволочным ключом "app_server_id"
  // для полной совместимости с rust/src/types/mod.rs.
  [[nodiscard]] pcp::Json serialize() const;

  // Десериализует Requester из словаря, созданного serialize().
  // Поддерживает отсутствие "scope" (пустое множество) и целочисленные 0/1 для bool.
  [[nodiscard]] static Requester deserialize(const pcp::Json& input);

  [[nodiscard]] std::string repr() const;

  [[nodiscard]] bool operator==(const Requester& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const Requester& requester);
void to_json(pcp::Json& j, const Requester& requester);
void from_json(const pcp::Json& j, Requester& requester);

// Фабричные функции create_requester (перевод synapse/types/__init__.py).
[[nodiscard]] Requester create_requester(
    const UserID& user_id,
    std::optional<std::int64_t> access_token_id = std::nullopt,
    bool is_guest = false,
    const StrCollection& scope = {},
    bool shadow_banned = false,
    std::optional<std::string> device_id = std::nullopt,
    std::optional<std::string> app_service_id = std::nullopt,
    std::optional<std::string> authenticated_entity = std::nullopt);

[[nodiscard]] Requester create_requester(
    std::string_view user_id,
    std::optional<std::int64_t> access_token_id = std::nullopt,
    bool is_guest = false,
    const StrCollection& scope = {},
    bool shadow_banned = false,
    std::optional<std::string> device_id = std::nullopt,
    std::optional<std::string> app_service_id = std::nullopt,
    std::optional<std::string> authenticated_entity = std::nullopt);

template <typename AppServiceT>
requires requires(const AppServiceT& as) {
  { as.id } -> std::convertible_to<std::string>;
}
[[nodiscard]] Requester create_requester_for_appservice(
    const UserID& user_id,
    const AppServiceT* app_service,
    std::optional<std::int64_t> access_token_id = std::nullopt,
    bool is_guest = false,
    const StrCollection& scope = {},
    bool shadow_banned = false,
    std::optional<std::string> device_id = std::nullopt,
    std::optional<std::string> authenticated_entity = std::nullopt) {
  std::optional<std::string> as_id =
      app_service ? std::optional<std::string>(app_service->id) : std::nullopt;
  return create_requester(
      user_id,
      access_token_id,
      is_guest,
      scope,
      shadow_banned,
      std::move(device_id),
      std::move(as_id),
      std::move(authenticated_entity));
}

// Сведения об устройстве пользователя Matrix (/devices и таблица devices).
struct DeviceInfo {
  std::string device_id;
  std::optional<std::string> user_id;
  std::optional<std::string> display_name;
  std::optional<std::string> last_seen_ip;
  std::optional<std::int64_t> last_seen_ts;
  std::optional<std::string> last_seen_user_agent;
  bool hidden = false;
  bool dehydrated = false;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static DeviceInfo from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const DeviceInfo& other) const = default;
};

void to_json(pcp::Json& j, const DeviceInfo& info);
void from_json(const pcp::Json& j, DeviceInfo& info);

// Представление удалённого Matrix-сервера (имя сервера, хост и опциональный порт).
struct RemoteServer {
  std::string server_name;
  std::string host;
  std::optional<int> port;

  RemoteServer() = default;
  RemoteServer(std::string server_name_in, std::string host_in, std::optional<int> port_in)
      : server_name(std::move(server_name_in)),
        host(std::move(host_in)),
        port(port_in) {}

  // Разбирает и валидирует server_name через pcp::util::parse_and_validate_server_name.
  // Выбрасывает pcp::api::SynapseError(400, ..., INVALID_PARAM) при некорректном имени.
  [[nodiscard]] static RemoteServer parse(std::string_view server_name);
  [[nodiscard]] static bool is_valid(std::string_view server_name) noexcept;

  [[nodiscard]] const std::string& to_string() const noexcept { return server_name; }
  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RemoteServer from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const RemoteServer& other) const = default;
  [[nodiscard]] std::strong_ordering operator<=>(
      const RemoteServer& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const RemoteServer& server);
void to_json(pcp::Json& j, const RemoteServer& server);
void from_json(const pcp::Json& j, RemoteServer& server);

// ============================================================================
// Резолвер отображений instance_id <-> instance_name и концепт MultiWriterIdGenerator
// ============================================================================

// Абстрактный интерфейс преобразования между числовыми ID инстансов БД и их именами
// (устраняет прямую зависимость pcp::types от pcp::storage::main::DataStore).
class InstanceMapResolver {
 public:
  virtual ~InstanceMapResolver() = default;
  [[nodiscard]] virtual std::string get_name_from_instance_id(
      std::int64_t instance_id) const = 0;
  [[nodiscard]] virtual std::int64_t get_id_for_instance(
      std::string_view instance_name) const = 0;
};

// Простой потокобезопасный резолвер в памяти для тестов и монолитного режима.
class InMemoryInstanceMapResolver final : public InstanceMapResolver {
 public:
  InMemoryInstanceMapResolver() = default;
  explicit InMemoryInstanceMapResolver(std::map<std::int64_t, std::string> id_to_name);

  // Регистрирует явное соответствие id <-> name.
  void register_instance(std::int64_t instance_id, std::string instance_name);

  // Возвращает существующий ID или выделяет новый при auto_assign == true.
  std::int64_t ensure_instance(std::string_view instance_name);

  [[nodiscard]] std::string get_name_from_instance_id(
      std::int64_t instance_id) const override;
  [[nodiscard]] std::int64_t get_id_for_instance(
      std::string_view instance_name) const override;

 private:
  mutable std::mutex mutex_;
  std::map<std::int64_t, std::string> id_to_name_;
  std::map<std::string, std::int64_t> name_to_id_;
  std::int64_t next_id_ = 1;
};

// Концепт для любого генератора идентификаторов, совместимого с MultiWriterIdGenerator.
template <typename Gen>
concept MultiWriterIdGeneratorLike = requires(const Gen& g) {
  { g.get_current_token() } -> std::convertible_to<std::int64_t>;
  { g.get_positions() };
};

// Снимок состояния генератора MultiWriterIdGenerator (удобен при отсутствии прямой ссылки).
struct MultiWriterGeneratorSnapshot {
  std::int64_t current_token = 0;
  std::map<std::string, std::int64_t> positions;

  [[nodiscard]] std::int64_t get_current_token() const noexcept {
    return current_token;
  }
  [[nodiscard]] const std::map<std::string, std::int64_t>& get_positions()
      const noexcept {
    return positions;
  }
};

// ============================================================================
// Потоковые токены: AbstractMultiWriterStreamToken, RoomStreamToken,
// MultiWriterStreamToken, UnresolvedMultiWriterStreamToken, StreamToken,
// SlidingSyncStreamToken, ThreadSubscriptionsToken, PersistedEventPosition
// ============================================================================

// Базовый класс потокового токена с поддержкой нескольких писателей (vector clock).
class AbstractMultiWriterStreamToken {
 public:
  std::int64_t stream = 0;
  std::map<std::string, std::int64_t> instance_map;

  AbstractMultiWriterStreamToken() = default;
  explicit AbstractMultiWriterStreamToken(
      std::int64_t stream_in,
      std::map<std::string, std::int64_t> instance_map_in = {});

  AbstractMultiWriterStreamToken(const AbstractMultiWriterStreamToken&) = default;
  AbstractMultiWriterStreamToken(AbstractMultiWriterStreamToken&&) noexcept = default;
  AbstractMultiWriterStreamToken& operator=(const AbstractMultiWriterStreamToken&) = default;
  AbstractMultiWriterStreamToken& operator=(
      AbstractMultiWriterStreamToken&&) noexcept = default;
  virtual ~AbstractMultiWriterStreamToken() = default;

  // Возвращает максимальную позицию потока среди stream и всех значений instance_map.
  [[nodiscard]] std::int64_t get_max_stream_pos() const noexcept;

  // Возвращает позицию конкретного писателя (если нет в instance_map, возвращает stream).
  [[nodiscard]] virtual std::int64_t get_stream_pos_for_instance(
      std::string_view instance_name) const;

  // Проверяет, что каждый компонент данного токена <= соответствующему компоненту other.
  [[nodiscard]] bool is_before_or_eq(
      const AbstractMultiWriterStreamToken& other_token) const noexcept;

  [[nodiscard]] bool operator==(
      const AbstractMultiWriterStreamToken& other) const = default;

 protected:
  // Валидирует инвариант: все значения в instance_map строго больше stream.
  void validate_instance_map() const;

  // Общие хелперы вычисления (stream, instance_map) для copy_and_advance / bound_stream_token.
  [[nodiscard]] std::pair<std::int64_t, std::map<std::string, std::int64_t>>
  compute_advanced(const AbstractMultiWriterStreamToken& other) const;

  [[nodiscard]] std::pair<std::int64_t, std::map<std::string, std::int64_t>>
  compute_bounded(std::int64_t max_stream) const;
};

// Токен позиции в потоке событий комнаты (live "s<N>", historical "t<T>-<S>",
// multi-writer "m<S>~<id>.<pos>...").
class RoomStreamToken final : public AbstractMultiWriterStreamToken {
 public:
  std::optional<std::int64_t> topological;

  RoomStreamToken() = default;
  explicit RoomStreamToken(
      std::int64_t stream_in,
      std::optional<std::int64_t> topological_in = std::nullopt,
      std::map<std::string, std::int64_t> instance_map_in = {});

  // Разбирает строковое представление ("s...", "t...", "m...") с использованием резолвера.
  [[nodiscard]] static RoomStreamToken parse(
      const InstanceMapResolver& resolver, std::string_view str);

  // Разбирает "s..." или "t..." токен без доступа к таблице instance_map.
  // Для "m..." без резолвера выбрасывает SynapseError(400).
  [[nodiscard]] static RoomStreamToken parse_without_resolver(std::string_view str);

  // Разбирает только live-токен вида "s<int>" (аналог RoomStreamToken.parse_stream_token).
  [[nodiscard]] static RoomStreamToken parse_stream_token(std::string_view str);

  // Создаёт токен из MultiWriterIdGenerator или MultiWriterGeneratorSnapshot.
  template <MultiWriterIdGeneratorLike Gen>
  [[nodiscard]] static RoomStreamToken from_generator(const Gen& generator) {
    const std::int64_t min_pos = generator.get_current_token();
    std::map<std::string, std::int64_t> positions;
    for (const auto& [instance, pos] : generator.get_positions()) {
      if (pos > min_pos) {
        positions.emplace(instance, pos);
      }
    }
    return RoomStreamToken(min_pos, std::nullopt, std::move(positions));
  }

  // Продвигает токен до максимума из self и other (запрещено для topological-токенов).
  [[nodiscard]] RoomStreamToken copy_and_advance(const RoomStreamToken& other) const;

  // Возвращает пару (topological, stream) для исторического токена; бросает для live-токена.
  [[nodiscard]] std::pair<std::int64_t, std::int64_t> as_historical_tuple() const;

  // Возвращает позицию писателя для live-токена (бросает std::logic_error для topological).
  [[nodiscard]] std::int64_t get_stream_pos_for_instance(
      std::string_view instance_name) const override;

  // Сериализует токен в строку ("t<T>-<S>", "m<S>~..." или "s<S>").
  [[nodiscard]] std::string to_string(const InstanceMapResolver& resolver) const;

  // Сериализует токен без резолвера (бросает std::logic_error при непустом instance_map).
  [[nodiscard]] std::string to_string() const;

  // Ограничивает все позиции потока сверху значением max_stream (только для live-токенов).
  [[nodiscard]] RoomStreamToken bound_stream_token(std::int64_t max_stream) const;

  // Читаемое отладочное представление (аналог __str__ в Synapse).
  [[nodiscard]] std::string debug_string() const;

  [[nodiscard]] bool operator==(const RoomStreamToken& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const RoomStreamToken& token);

// Неразрешённая форма MultiWriterStreamToken с числовыми instance_id вместо имён воркеров.
// Пригодна для сериализации и десериализации без доступа к базе данных.
struct UnresolvedMultiWriterStreamToken {
  std::int64_t stream = 0;
  std::map<std::int64_t, std::int64_t> instance_id_to_stream_pos;

  UnresolvedMultiWriterStreamToken() = default;
  explicit UnresolvedMultiWriterStreamToken(
      std::int64_t stream_in,
      std::map<std::int64_t, std::int64_t> instance_id_map = {})
      : stream(stream_in), instance_id_to_stream_pos(std::move(instance_id_map)) {}

  // Разбирает строку вида "<int>" или "m<stream>~<id>.<pos>~...".
  [[nodiscard]] static UnresolvedMultiWriterStreamToken parse(std::string_view str);

  // Сериализует в строку "<stream>" или "m<stream>~<id>.<pos>~...".
  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] bool operator==(
      const UnresolvedMultiWriterStreamToken& other) const = default;
};

std::ostream& operator<<(
    std::ostream& os, const UnresolvedMultiWriterStreamToken& token);

// Токен для потоков с несколькими писателями (receipts, device_list, sticky_events и т.д.).
class MultiWriterStreamToken final : public AbstractMultiWriterStreamToken {
 public:
  MultiWriterStreamToken() = default;
  explicit MultiWriterStreamToken(
      std::int64_t stream_in,
      std::map<std::string, std::int64_t> instance_map_in = {})
      : AbstractMultiWriterStreamToken(stream_in, std::move(instance_map_in)) {}

  [[nodiscard]] static MultiWriterStreamToken parse(
      const InstanceMapResolver& resolver, std::string_view str);

  [[nodiscard]] static MultiWriterStreamToken parse_without_resolver(
      std::string_view str);

  [[nodiscard]] static MultiWriterStreamToken from_unresolved(
      const InstanceMapResolver& resolver,
      const UnresolvedMultiWriterStreamToken& unresolved);

  template <MultiWriterIdGeneratorLike Gen>
  [[nodiscard]] static MultiWriterStreamToken from_generator(const Gen& generator) {
    const std::int64_t min_pos = generator.get_current_token();
    std::map<std::string, std::int64_t> positions;
    for (const auto& [instance, pos] : generator.get_positions()) {
      if (pos > min_pos) {
        positions.emplace(instance, pos);
      }
    }
    return MultiWriterStreamToken(min_pos, std::move(positions));
  }

  [[nodiscard]] UnresolvedMultiWriterStreamToken to_unresolved(
      const InstanceMapResolver& resolver) const;

  [[nodiscard]] std::string to_string(const InstanceMapResolver& resolver) const;
  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] MultiWriterStreamToken copy_and_advance(
      const MultiWriterStreamToken& other) const;

  [[nodiscard]] MultiWriterStreamToken bound_stream_token(
      std::int64_t max_stream) const;

  // Проверяет попадание позиции (instance_name, pos) в полуинтервал (low, high].
  [[nodiscard]] static bool is_stream_position_in_range(
      const AbstractMultiWriterStreamToken* low,
      const AbstractMultiWriterStreamToken* high,
      const std::optional<std::string>& instance_name,
      std::int64_t pos) noexcept;

  [[nodiscard]] std::string debug_string() const;

  [[nodiscard]] bool operator==(const MultiWriterStreamToken& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const MultiWriterStreamToken& token);

// Хелперы MultiWriterIdGenerator для SQL-выборок и частичного чтения по шардированным токенам
// (перевод make_multiwriter_sharded_token_bounds_sql и
// advance_multiwriter_sharded_token_after_partial_read из synapse/storage/util/id_generators.py).
using MultiWriterSqlArg = std::variant<std::int64_t, std::string>;

struct MultiWriterTokenBoundsSql {
  std::string where_clause;
  std::vector<MultiWriterSqlArg> args;

  [[nodiscard]] bool operator==(const MultiWriterTokenBoundsSql& other) const = default;
};

// Строит параметризованное SQL-условие для диапазона from_token_exclusive < row <= to_token_inclusive.
[[nodiscard]] MultiWriterTokenBoundsSql make_multiwriter_sharded_token_bounds_sql(
    std::string_view stream_id_column,
    std::string_view instance_name_column,
    const MultiWriterStreamToken& from_token_exclusive,
    const MultiWriterStreamToken& to_token_inclusive,
    bool is_sqlite = false);

// Вычисляет новый нижний токен после частичного чтения строк, упорядоченных по stream_id.
[[nodiscard]] MultiWriterStreamToken
advance_multiwriter_sharded_token_after_partial_read(
    const MultiWriterStreamToken& from_token_exclusive,
    const MultiWriterStreamToken& to_token_inclusive,
    std::int64_t last_read_stream_id);

// Известные типы потоков, входящие в составной StreamToken.
enum class StreamKeyType : std::uint8_t {
  ROOM,
  PRESENCE,
  TYPING,
  RECEIPT,
  ACCOUNT_DATA,
  PUSH_RULES,
  TO_DEVICE,
  DEVICE_LIST,
  UN_PARTIAL_STATED_ROOMS,
  THREAD_SUBSCRIPTIONS,
  STICKY_EVENTS,
  QUARANTINED_MEDIA,
  PROFILE_UPDATES,
};

[[nodiscard]] std::string_view stream_key_type_to_string(StreamKeyType key) noexcept;
[[nodiscard]] std::optional<StreamKeyType> stream_key_type_from_string(
    std::string_view value) noexcept;

// Составной токен синхронизации (/sync next_batch / prev_batch) из 14 потоков,
// разделённых подчёркиванием '_'.
struct StreamToken {
  using FieldValue = std::variant<std::int64_t, RoomStreamToken, MultiWriterStreamToken>;

  static constexpr char SEPARATOR = '_';
  static constexpr std::size_t FIELD_COUNT = 14;

  RoomStreamToken room_key{0};
  std::int64_t presence_key = 0;
  std::int64_t typing_key = 0;
  MultiWriterStreamToken receipt_key{0};
  std::int64_t account_data_key = 0;
  std::int64_t push_rules_key = 0;
  std::int64_t to_device_key = 0;
  MultiWriterStreamToken device_list_key{0};
  // Поле groups_key больше не используется, но сохраняется в сериализации для совместимости.
  std::int64_t groups_key = 0;
  std::int64_t un_partial_stated_rooms_key = 0;
  std::int64_t thread_subscriptions_key = 0;
  MultiWriterStreamToken sticky_events_key{0};
  MultiWriterStreamToken quarantined_media_key{0};
  std::int64_t profile_updates_key = 0;

  // Начальный токен (все позиции равны 0, room_key = s0).
  [[nodiscard]] static const StreamToken& START() noexcept;

  // Разбирает строковый токен вида s2633508_17_338_... с резолвером инстансов.
  [[nodiscard]] static StreamToken from_string(
      const InstanceMapResolver& resolver, std::string_view str);

  // Разбирает строковый токен без резолвера (если нет m-частей с instance_id).
  [[nodiscard]] static StreamToken from_string(std::string_view str);

  [[nodiscard]] std::string to_string(const InstanceMapResolver& resolver) const;
  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] std::int64_t room_stream_id() const noexcept { return room_key.stream; }

  // Возвращает значение указанного потока.
  [[nodiscard]] FieldValue get_field(StreamKeyType key) const;

  // Возвращает копию токена с заменённым полем key.
  [[nodiscard]] StreamToken copy_and_replace(
      StreamKeyType key, const FieldValue& new_value) const;
  [[nodiscard]] StreamToken copy_and_replace(
      StreamKeyType key, std::int64_t new_value) const;
  [[nodiscard]] StreamToken copy_and_replace(
      StreamKeyType key, const RoomStreamToken& new_value) const;
  [[nodiscard]] StreamToken copy_and_replace(
      StreamKeyType key, const MultiWriterStreamToken& new_value) const;

  // Продвигает указанное поле вперёд, только если new_value находится после текущего значения.
  [[nodiscard]] StreamToken copy_and_advance(
      StreamKeyType key, const FieldValue& new_value) const;
  [[nodiscard]] StreamToken copy_and_advance(
      StreamKeyType key, std::int64_t new_value) const;
  [[nodiscard]] StreamToken copy_and_advance(
      StreamKeyType key, const RoomStreamToken& new_value) const;
  [[nodiscard]] StreamToken copy_and_advance(
      StreamKeyType key, const MultiWriterStreamToken& new_value) const;

  // Возвращает ключи потоков (исключая TYPING), по которым self строго опережает other_token.
  [[nodiscard]] std::vector<StreamKeyType> fields_strictly_after_token(
      const StreamToken& other_token) const;

  // Проверяет, что каждый поток self (кроме TYPING) находится до или равен other_token.
  [[nodiscard]] bool is_before_or_eq(const StreamToken& other_token) const;

  [[nodiscard]] std::string debug_string() const;

  [[nodiscard]] bool operator==(const StreamToken& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const StreamToken& token);

// Токен позиции Sliding Sync: <connection_position>/<stream_token>.
struct SlidingSyncStreamToken {
  StreamToken stream_token;
  std::int64_t connection_position = 0;

  SlidingSyncStreamToken() = default;
  SlidingSyncStreamToken(StreamToken token_in, std::int64_t conn_pos)
      : stream_token(std::move(token_in)), connection_position(conn_pos) {}

  [[nodiscard]] static SlidingSyncStreamToken from_string(
      const InstanceMapResolver& resolver, std::string_view str);
  [[nodiscard]] static SlidingSyncStreamToken from_string(std::string_view str);

  [[nodiscard]] std::string to_string(const InstanceMapResolver& resolver) const;
  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] bool operator==(const SlidingSyncStreamToken& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const SlidingSyncStreamToken& token);

// Токен позиции потока подписок на треды (MSC4306 / MSC4308): "ts<stream_id>".
struct ThreadSubscriptionsToken {
  std::int64_t stream_id = 0;

  ThreadSubscriptionsToken() = default;
  explicit ThreadSubscriptionsToken(std::int64_t id) : stream_id(id) {}

  [[nodiscard]] static ThreadSubscriptionsToken from_string(std::string_view s);
  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] bool operator==(
      const ThreadSubscriptionsToken& other) const noexcept = default;
  [[nodiscard]] std::strong_ordering operator<=>(
      const ThreadSubscriptionsToken& other) const noexcept = default;
};

std::ostream& operator<<(std::ostream& os, const ThreadSubscriptionsToken& token);
void to_json(pcp::Json& j, const ThreadSubscriptionsToken& token);
void from_json(const pcp::Json& j, ThreadSubscriptionsToken& token);

// Позиция сохранённой строки потока с указанием инстанса-писателя.
struct PersistedPosition {
  std::string instance_name;
  std::int64_t stream = 0;

  PersistedPosition() = default;
  PersistedPosition(std::string instance_name_in, std::int64_t stream_in)
      : instance_name(std::move(instance_name_in)), stream(stream_in) {}

  // Возвращает true, если позиция была записана строго после token.
  [[nodiscard]] bool persisted_after(
      const AbstractMultiWriterStreamToken& token) const;

  [[nodiscard]] bool operator==(const PersistedPosition& other) const = default;
};

// Позиция сохранённого события с указанием инстанса-писателя.
struct PersistedEventPosition : PersistedPosition {
  using PersistedPosition::PersistedPosition;

  // Преобразует позицию в RoomStreamToken для той же комнаты.
  [[nodiscard]] RoomStreamToken to_room_stream_token() const;

  [[nodiscard]] bool operator==(const PersistedEventPosition& other) const = default;
};

// ============================================================================
// Квитанции прочтения, обновления списков устройств и криптографические ключи
// ============================================================================

// Типы квитанций прочтения (соответствуют pcp::api::ReceiptTypes).
enum class ReadReceiptType : std::uint8_t {
  READ,
  READ_PRIVATE,
  FULLY_READ,
};

[[nodiscard]] std::string_view read_receipt_type_to_string(
    ReadReceiptType type) noexcept;
[[nodiscard]] std::optional<ReadReceiptType> read_receipt_type_from_string(
    std::string_view value) noexcept;

void to_json(pcp::Json& j, ReadReceiptType type);
void from_json(const pcp::Json& j, ReadReceiptType& type);

// Сведения о квитанции прочтения (ReadReceipt из synapse/types/__init__.py).
struct ReadReceipt {
  std::string room_id;
  std::string receipt_type;
  std::string user_id;
  std::vector<std::string> event_ids;
  std::optional<std::string> thread_id;
  JsonDict data = pcp::Json::object();

  [[nodiscard]] std::optional<ReadReceiptType> parsed_receipt_type() const noexcept;
  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static ReadReceipt from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const ReadReceipt& other) const = default;
};

void to_json(pcp::Json& j, const ReadReceipt& receipt);
void from_json(const pcp::Json& j, ReadReceipt& receipt);

// Разностные обновления списков устройств пользователей для E2EE (DeviceListUpdates).
struct DeviceListUpdates {
  // Множество пользователей, изменивших устройства/ключи кросс-подписи или вошедших в общую E2EE-комнату.
  std::set<std::string> changed;
  // Множество пользователей, за списками устройств которых больше не нужно следить.
  std::set<std::string> left;

  [[nodiscard]] explicit operator bool() const noexcept {
    return !changed.empty() || !left.empty();
  }
  [[nodiscard]] bool empty() const noexcept {
    return changed.empty() && left.empty();
  }

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static DeviceListUpdates from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const DeviceListUpdates& other) const = default;
};

// Псевдоним в единственном числе для совместимости с вызывающим кодом.
using DeviceListUpdate = DeviceListUpdates;

void to_json(pcp::Json& j, const DeviceListUpdates& updates);
void from_json(const pcp::Json& j, DeviceListUpdates& updates);

// Декодированный публичный ключ проверки кросс-подписи (аналог signedjson VerifyKey).
struct VerifyKeyData {
  std::string key_id;
  std::string alg;
  std::string version;
  std::vector<std::uint8_t> key_bytes;

  [[nodiscard]] bool operator==(const VerifyKeyData& other) const = default;
};

// Извлекает key_id и декодированный ключ проверки из словаря кросс-подписи.
// Выбрасывает std::invalid_argument("Invalid key") при отсутствии поля "keys",
// количестве ключей != 1 или некорректных данных ключа.
[[nodiscard]] std::pair<std::string, VerifyKeyData>
get_verify_key_from_cross_signing_key(const pcp::Json& key_info);

// ============================================================================
// Сведения о пользователях, профили, политика хранения и запланированные задачи
// ============================================================================

// Полная информация о пользователе (результат get_user_by_id).
struct UserInfo {
  UserID user_id;
  std::optional<std::int64_t> appservice_id;
  std::optional<std::string> consent_server_notice_sent;
  std::optional<std::string> consent_version;
  std::optional<std::int64_t> consent_ts;
  std::optional<std::string> user_type;
  std::int64_t creation_ts = 0;
  bool is_admin = false;
  bool is_deactivated = false;
  bool is_guest = false;
  bool is_shadow_banned = false;
  bool approved = true;
  bool locked = false;
  bool suspended = false;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static UserInfo from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const UserInfo& other) const = default;
};

void to_json(pcp::Json& j, const UserInfo& info);
void from_json(const pcp::Json& j, UserInfo& info);

// Профиль пользователя (UserProfile TypedDict).
struct UserProfile {
  std::string user_id;
  std::optional<std::string> display_name;
  std::optional<std::string> avatar_url;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static UserProfile from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const UserProfile& other) const = default;
};

void to_json(pcp::Json& j, const UserProfile& profile);
void from_json(const pcp::Json& j, UserProfile& profile);

// Политика срока хранения сообщений в комнате (m.room.retention).
struct RetentionPolicy {
  std::optional<std::int64_t> min_lifetime;
  std::optional<std::int64_t> max_lifetime;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RetentionPolicy from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const RetentionPolicy& other) const = default;
};

void to_json(pcp::Json& j, const RetentionPolicy& policy);
void from_json(const pcp::Json& j, RetentionPolicy& policy);

// Статус запланированной фоновой задачи (TaskStatus).
enum class TaskStatus : std::uint8_t {
  SCHEDULED,
  ACTIVE,
  COMPLETE,
  FAILED,
  CANCELLED,
};

[[nodiscard]] std::string_view task_status_to_string(TaskStatus status) noexcept;
[[nodiscard]] std::optional<TaskStatus> task_status_from_string(
    std::string_view value) noexcept;

void to_json(pcp::Json& j, TaskStatus status);
void from_json(const pcp::Json& j, TaskStatus& status);

// Описание запланированной фоновой задачи (ScheduledTask).
struct ScheduledTask {
  std::string id;
  std::string action;
  TaskStatus status = TaskStatus::SCHEDULED;
  std::int64_t timestamp = 0;
  std::optional<std::string> resource_id;
  std::optional<JsonMapping> params;
  std::optional<JsonMapping> result;
  std::optional<std::string> error;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static ScheduledTask from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const ScheduledTask& other) const = default;
};

void to_json(pcp::Json& j, const ScheduledTask& task);
void from_json(const pcp::Json& j, ScheduledTask& task);

// Порядковые координаты сохранённого события (stream_ordering и topological/depth).
struct EventOrderings {
  std::int64_t stream = 0;
  std::int64_t topological = 0;

  EventOrderings() = default;
  EventOrderings(std::int64_t stream_in, std::int64_t topological_in)
      : stream(stream_in), topological(topological_in) {}

  template <typename EventT>
  requires requires(const EventT& ev) {
    { ev.internal_metadata.stream_ordering };
    { ev.depth } -> std::convertible_to<std::int64_t>;
  }
  [[nodiscard]] static EventOrderings from_event(const EventT& event) {
    const auto& ordering = event.internal_metadata.stream_ordering;
    if (!ordering.has_value()) {
      throw std::logic_error(
          "EventOrderings::from_event requires a persisted event with stream_ordering");
    }
    return EventOrderings(*ordering, static_cast<std::int64_t>(event.depth));
  }

  [[nodiscard]] bool operator==(const EventOrderings& other) const noexcept = default;
  [[nodiscard]] std::strong_ordering operator<=>(
      const EventOrderings& other) const noexcept = default;
};

// Извлекает значение из std::optional или выбрасывает std::logic_error (аналог unwrap из Synapse).
template <typename T>
[[nodiscard]] const T& unwrap(const std::optional<T>& val) {
  if (!val.has_value()) {
    throw std::logic_error("Called unwrap() on an empty std::optional");
  }
  return *val;
}

template <typename T>
[[nodiscard]] T unwrap(std::optional<T>&& val) {
  if (!val.has_value()) {
    throw std::logic_error("Called unwrap() on an empty std::optional");
  }
  return std::move(*val);
}

}  // namespace pcp::types

// Специализации std::hash для кэширования идентификаторов и потоковых токенов.
namespace std {

template <>
struct hash<pcp::types::UserID> {
  std::size_t operator()(const pcp::types::UserID& id) const noexcept;
};

template <>
struct hash<pcp::types::RoomAlias> {
  std::size_t operator()(const pcp::types::RoomAlias& alias) const noexcept;
};

template <>
struct hash<pcp::types::RoomIdWithDomain> {
  std::size_t operator()(const pcp::types::RoomIdWithDomain& id) const noexcept;
};

template <>
struct hash<pcp::types::RoomID> {
  std::size_t operator()(const pcp::types::RoomID& id) const noexcept;
};

template <>
struct hash<pcp::types::EventID> {
  std::size_t operator()(const pcp::types::EventID& id) const noexcept;
};

template <>
struct hash<pcp::types::OpaqueIdentifier> {
  std::size_t operator()(const pcp::types::OpaqueIdentifier& id) const noexcept;
};

template <>
struct hash<pcp::types::ThirdPartyInstanceID> {
  std::size_t operator()(const pcp::types::ThirdPartyInstanceID& id) const noexcept;
};

template <>
struct hash<pcp::types::RoomStreamToken> {
  std::size_t operator()(const pcp::types::RoomStreamToken& token) const noexcept;
};

template <>
struct hash<pcp::types::UnresolvedMultiWriterStreamToken> {
  std::size_t operator()(
      const pcp::types::UnresolvedMultiWriterStreamToken& token) const noexcept;
};

template <>
struct hash<pcp::types::MultiWriterStreamToken> {
  std::size_t operator()(const pcp::types::MultiWriterStreamToken& token) const noexcept;
};

template <>
struct hash<pcp::types::StreamToken> {
  std::size_t operator()(const pcp::types::StreamToken& token) const noexcept;
};

template <>
struct hash<pcp::types::SlidingSyncStreamToken> {
  std::size_t operator()(const pcp::types::SlidingSyncStreamToken& token) const noexcept;
};

template <>
struct hash<pcp::types::ThreadSubscriptionsToken> {
  std::size_t operator()(
      const pcp::types::ThreadSubscriptionsToken& token) const noexcept;
};

template <>
struct hash<pcp::types::PersistedPosition> {
  std::size_t operator()(const pcp::types::PersistedPosition& pos) const noexcept;
};

template <>
struct hash<pcp::types::PersistedEventPosition> {
  std::size_t operator()(const pcp::types::PersistedEventPosition& pos) const noexcept;
};

}  // namespace std
