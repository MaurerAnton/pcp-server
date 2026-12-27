#include "pcp/types/types.hpp"

#include "pcp/logging/logger.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cstdio>
#include <limits>
#include <sstream>

namespace pcp::types {

namespace {

using pcp::api::Codes;
using pcp::api::HttpStatus;
using pcp::api::SynapseError;

std::shared_ptr<pcp::logging::Logger> types_logger() {
  static auto log = pcp::logging::get_logger("synapse.types");
  return log;
}

// Форматирует строку в стиле Python %r для сообщений об ошибках SynapseError.
std::string quote_repr(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 2);
  out.push_back('\'');
  for (unsigned char c : s) {
    if (c == '\\') {
      out += "\\\\";
    } else if (c == '\'') {
      out += "\\'";
    } else if (c == '\n') {
      out += "\\n";
    } else if (c == '\r') {
      out += "\\r";
    } else if (c == '\t') {
      out += "\\t";
    } else if (c < 0x20 || c >= 0x7F) {
      char buf[8];
      std::snprintf(buf, sizeof(buf), "\\x%02x", static_cast<unsigned int>(c));
      out += buf;
    } else {
      out.push_back(static_cast<char>(c));
    }
  }
  out.push_back('\'');
  return out;
}

// Строго разбирает знаковое 64-битное целое число из строки без хвостового мусора.
std::optional<std::int64_t> parse_int64_strict(std::string_view s) noexcept {
  if (s.empty()) {
    return std::nullopt;
  }
  // Отклоняем ведущие пробелы и знак '+', чтобы поведение было детерминированным;
  // допускаем опциональный ведущий '-'.
  const char* begin = s.data();
  const char* end = s.data() + s.size();
  std::int64_t value = 0;
  auto [ptr, ec] = std::from_chars(begin, end, value);
  if (ec != std::errc{} || ptr != end) {
    return std::nullopt;
  }
  return value;
}

// Извлекает строгое знаковое 64-битное целое из JSON (не bool, не float, не string).
std::int64_t extract_strict_int64(
    const pcp::Json& value, std::string_view field_name) {
  if (!value.is_number_integer()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Field '" + std::string(field_name) + "' must be an integer",
        Codes::INVALID_PARAM);
  }
  if (value.is_number_unsigned()) {
    const auto u = value.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Field '" + std::string(field_name) + "' integer overflow",
          Codes::INVALID_PARAM);
    }
    return static_cast<std::int64_t>(u);
  }
  return value.get<std::int64_t>();
}

// Извлекает булево значение с поддержкой SQLite truthiness (0/1, bool),
// как в rust/src/types/mod.rs для Requester::deserialize.
bool extract_truthy_bool(const pcp::Json& value, std::string_view field_name) {
  if (value.is_boolean()) {
    return value.get<bool>();
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>() != 0;
  }
  if (value.is_number_float()) {
    return value.get<double>() != 0.0;
  }
  if (value.is_null()) {
    return false;
  }
  if (value.is_string()) {
    return !value.get_ref<const std::string&>().empty();
  }
  if (value.is_array() || value.is_object()) {
    return !value.empty();
  }
  throw SynapseError(
      HttpStatus::BAD_REQUEST,
      "Invalid boolean field '" + std::string(field_name) + "'",
      Codes::INVALID_PARAM);
}

std::vector<std::string_view> split_char(std::string_view s, char delim) {
  std::vector<std::string_view> result;
  std::size_t start = 0;
  while (true) {
    const std::size_t pos = s.find(delim, start);
    if (pos == std::string_view::npos) {
      result.push_back(s.substr(start));
      break;
    }
    result.push_back(s.substr(start, pos - start));
    start = pos + 1;
  }
  return result;
}

bool is_allowed_mxid_char_without_equals(unsigned char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' ||
         c == '-' || c == '.' || c == '/' || c == '+';
}

bool is_urlsafe_b64_char(unsigned char c) noexcept {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '-' || c == '_';
}

bool is_std_b64_char(unsigned char c) noexcept {
  return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
         (c >= '0' && c <= '9') || c == '+' || c == '/';
}

// Заглушка-резолвер для разбора токенов без базы данных (кидает ошибку при обращении к БД).
class NoDbInstanceMapResolver final : public InstanceMapResolver {
 public:
  std::string get_name_from_instance_id(std::int64_t instance_id) const override {
    throw std::runtime_error(
        "Cannot resolve multi-writer instance_id " + std::to_string(instance_id) +
        " without InstanceMapResolver");
  }

  std::int64_t get_id_for_instance(std::string_view instance_name) const override {
    throw std::runtime_error(
        "Cannot resolve multi-writer instance_name '" + std::string(instance_name) +
        "' without InstanceMapResolver");
  }
};

const NoDbInstanceMapResolver& no_db_resolver() noexcept {
  static const NoDbInstanceMapResolver instance;
  return instance;
}

}  // namespace

// ============================================================================
// NonNegativeStrictInt
// ============================================================================

std::int64_t parse_non_negative_strict_int(
    const pcp::Json& value, std::string_view field_name) {
  const std::int64_t parsed = extract_strict_int64(value, field_name);
  if (parsed < 0) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Field '" + std::string(field_name) + "' must be >= 0",
        Codes::INVALID_PARAM);
  }
  return parsed;
}

// ============================================================================
// IdentifierError
// ============================================================================

std::string_view identifier_error_to_string(IdentifierError err) noexcept {
  switch (err) {
    case IdentifierError::IncorrectSigil:
      return "IncorrectSigil";
    case IdentifierError::MissingColon:
      return "MissingColon";
    case IdentifierError::InvalidOpaqueIdentifier:
      return "InvalidOpaqueIdentifier";
  }
  return "UnknownIdentifierError";
}

std::ostream& operator<<(std::ostream& os, IdentifierError err) {
  return os << identifier_error_to_string(err);
}

// ============================================================================
// get_domain_from_id / get_localpart_from_id
// ============================================================================

std::string get_domain_from_id(std::string_view id) {
  const std::size_t idx = id.find(':');
  if (idx == std::string_view::npos) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST, "Invalid ID: " + quote_repr(id));
  }
  return std::string(id.substr(idx + 1));
}

std::string get_localpart_from_id(std::string_view id) {
  const std::size_t idx = id.find(':');
  if (idx == std::string_view::npos) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST, "Invalid ID: " + quote_repr(id));
  }
  if (idx <= 1) {
    return {};
  }
  return std::string(id.substr(1, idx - 1));
}

// ============================================================================
// Функции валидации и отображения MXID localpart
// ============================================================================

const std::regex& guest_user_id_pattern() {
  static const std::regex pattern(R"(^\d+$)");
  return pattern;
}

bool is_guest_user_id_localpart(std::string_view localpart) noexcept {
  if (localpart.empty()) {
    return false;
  }
  for (unsigned char c : localpart) {
    if (c < '0' || c > '9') {
      return false;
    }
  }
  return true;
}

bool contains_invalid_mxid_characters(std::string_view localpart) noexcept {
  return pcp::util::contains_invalid_mxid_characters(localpart);
}

bool is_compliant_user_id_localpart(std::string_view localpart) noexcept {
  return pcp::util::is_compliant_user_id_localpart(localpart);
}

bool is_compliant_user_id(std::string_view user_id) noexcept {
  if (user_id.empty() || user_id[0] != UserID::SIGIL) {
    return false;
  }
  const std::string_view body = user_id.substr(1);
  const std::size_t colon = body.find(':');
  const std::string_view localpart =
      colon == std::string_view::npos ? body : body.substr(0, colon);
  return is_compliant_user_id_localpart(localpart);
}

std::string map_username_to_mxid_localpart(
    std::string_view username, bool case_sensitive) {
  // Шаг 1: обработка заглавных ASCII-букв и '_' в зависимости от case_sensitive.
  std::string stage1;
  stage1.reserve(username.size() * 2);
  if (case_sensitive) {
    for (unsigned char b : username) {
      if (b >= 'A' && b <= 'Z') {
        stage1.push_back('_');
        stage1.push_back(static_cast<char>(b - 'A' + 'a'));
      } else if (b == '_') {
        stage1.push_back('_');
        stage1.push_back('_');
      } else {
        stage1.push_back(static_cast<char>(b));
      }
    }
  } else {
    for (unsigned char b : username) {
      if (b >= 'A' && b <= 'Z') {
        stage1.push_back(static_cast<char>(b - 'A' + 'a'));
      } else {
        stage1.push_back(static_cast<char>(b));
      }
    }
  }

  // Шаг 2: замена всех байтов вне (MXID_LOCALPART_ALLOWED_CHARACTERS - {'='}) на =xx.
  static constexpr char kHex[] = "0123456789abcdef";
  std::string stage2;
  stage2.reserve(stage1.size() * 3);
  for (unsigned char b : stage1) {
    if (is_allowed_mxid_char_without_equals(b)) {
      stage2.push_back(static_cast<char>(b));
    } else {
      stage2.push_back('=');
      stage2.push_back(kHex[(b >> 4) & 0x0F]);
      stage2.push_back(kHex[b & 0x0F]);
    }
  }

  // Шаг 3: экранирование ведущего символа '_' в "=5f".
  if (!stage2.empty() && stage2[0] == '_') {
    stage2.replace(0, 1, "=5f");
  }

  return stage2;
}

// ============================================================================
// DomainSpecificString
// ============================================================================

std::string DomainSpecificString::to_string() const {
  std::string out;
  out.reserve(1 + localpart.size() + 1 + domain.size());
  out.push_back(sigil());
  out += localpart;
  out.push_back(':');
  out += domain;
  return out;
}

std::pair<std::string, std::string> DomainSpecificString::parse_parts(
    std::string_view s, char expected_sigil, std::string_view class_name) {
  if (s.empty() || s[0] != expected_sigil) {
    std::string msg = "Expected ";
    msg += class_name;
    msg += " string to start with '";
    msg.push_back(expected_sigil);
    msg += "'";
    throw SynapseError(HttpStatus::BAD_REQUEST, msg, Codes::INVALID_PARAM);
  }

  const std::string_view rest = s.substr(1);
  const std::size_t colon = rest.find(':');
  if (colon == std::string_view::npos) {
    std::string msg = "Expected ";
    msg += class_name;
    msg += " of the form '";
    msg.push_back(expected_sigil);
    msg += "localname:domain'";
    throw SynapseError(HttpStatus::BAD_REQUEST, msg, Codes::INVALID_PARAM);
  }

  return {std::string(rest.substr(0, colon)), std::string(rest.substr(colon + 1))};
}

bool DomainSpecificString::validate_parts(
    std::string_view s, char expected_sigil, std::string_view class_name) noexcept {
  try {
    auto [lp, dom] = parse_parts(s, expected_sigil, class_name);
    (void)lp;
    (void)pcp::util::parse_and_validate_server_name(dom);
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

// ============================================================================
// UserID
// ============================================================================

UserID UserID::from_string(std::string_view s) {
  auto [lp, dom] = parse_parts(s, SIGIL, "UserID");
  return UserID(std::move(lp), std::move(dom));
}

IdentifierResult<UserID> UserID::try_from(std::string_view s) {
  if (s.empty() || s[0] != SIGIL) {
    return IdentifierError::IncorrectSigil;
  }
  const std::string_view rest = s.substr(1);
  const std::size_t colon = rest.find(':');
  if (colon == std::string_view::npos) {
    return IdentifierError::MissingColon;
  }
  return UserID(std::string(rest.substr(0, colon)), std::string(rest.substr(colon + 1)));
}

bool UserID::is_valid(std::string_view s) noexcept {
  return validate_parts(s, SIGIL, "UserID");
}

bool UserID::is_valid_strict(std::string_view s) noexcept {
  if (s.size() > pcp::api::MAX_USERID_LENGTH) {
    return false;
  }
  try {
    const UserID obj = UserID::from_string(s);
    if (!is_compliant_user_id_localpart(obj.localpart)) {
      return false;
    }
    (void)pcp::util::parse_and_validate_server_name(obj.domain);
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

std::ostream& operator<<(std::ostream& os, const UserID& id) {
  return os << id.to_string();
}

void to_json(pcp::Json& j, const UserID& id) {
  j = id.to_string();
}

void from_json(const pcp::Json& j, UserID& id) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST, "Expected string for UserID", Codes::INVALID_PARAM);
  }
  id = UserID::from_string(j.get_ref<const std::string&>());
}

UserID parse_userid(std::string_view s) {
  return UserID::from_string(s);
}

std::optional<UserID> try_parse_userid(std::string_view s) noexcept {
  auto res = UserID::try_from(s);
  if (res.is_ok()) {
    return std::move(res.value());
  }
  return std::nullopt;
}

// ============================================================================
// RoomAlias
// ============================================================================

RoomAlias RoomAlias::from_string(std::string_view s) {
  auto [lp, dom] = parse_parts(s, SIGIL, "RoomAlias");
  return RoomAlias(std::move(lp), std::move(dom));
}

IdentifierResult<RoomAlias> RoomAlias::try_from(std::string_view s) {
  if (s.empty() || s[0] != SIGIL) {
    return IdentifierError::IncorrectSigil;
  }
  const std::string_view rest = s.substr(1);
  const std::size_t colon = rest.find(':');
  if (colon == std::string_view::npos) {
    return IdentifierError::MissingColon;
  }
  return RoomAlias(
      std::string(rest.substr(0, colon)), std::string(rest.substr(colon + 1)));
}

bool RoomAlias::is_valid(std::string_view s) noexcept {
  return validate_parts(s, SIGIL, "RoomAlias");
}

std::ostream& operator<<(std::ostream& os, const RoomAlias& alias) {
  return os << alias.to_string();
}

void to_json(pcp::Json& j, const RoomAlias& alias) {
  j = alias.to_string();
}

void from_json(const pcp::Json& j, RoomAlias& alias) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST, "Expected string for RoomAlias", Codes::INVALID_PARAM);
  }
  alias = RoomAlias::from_string(j.get_ref<const std::string&>());
}

// ============================================================================
// RoomIdWithDomain & RoomID
// ============================================================================

RoomIdWithDomain RoomIdWithDomain::from_string(std::string_view s) {
  auto [lp, dom] = parse_parts(s, SIGIL, "RoomIdWithDomain");
  return RoomIdWithDomain(std::move(lp), std::move(dom));
}

IdentifierResult<RoomIdWithDomain> RoomIdWithDomain::try_from(std::string_view s) {
  if (s.empty() || s[0] != SIGIL) {
    return IdentifierError::IncorrectSigil;
  }
  const std::string_view rest = s.substr(1);
  const std::size_t colon = rest.find(':');
  if (colon == std::string_view::npos) {
    return IdentifierError::MissingColon;
  }
  return RoomIdWithDomain(
      std::string(rest.substr(0, colon)), std::string(rest.substr(colon + 1)));
}

bool RoomIdWithDomain::is_valid(std::string_view s) noexcept {
  return validate_parts(s, SIGIL, "RoomIdWithDomain");
}

std::ostream& operator<<(std::ostream& os, const RoomIdWithDomain& id) {
  return os << id.to_string();
}

void to_json(pcp::Json& j, const RoomIdWithDomain& id) {
  j = id.to_string();
}

void from_json(const pcp::Json& j, RoomIdWithDomain& id) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Expected string for RoomIdWithDomain",
        Codes::INVALID_PARAM);
  }
  id = RoomIdWithDomain::from_string(j.get_ref<const std::string&>());
}

bool is_valid_domainless_room_id_body(std::string_view val) noexcept {
  if (val.size() != 43) {
    return false;
  }
  for (unsigned char c : val) {
    if (!is_urlsafe_b64_char(c)) {
      return false;
    }
  }
  return true;
}

RoomID RoomID::from_string(std::string_view s) {
  if (s.empty() || s[0] != SIGIL) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Expected RoomID string to start with '!'",
        Codes::INVALID_PARAM);
  }

  std::optional<RoomIdWithDomain> with_domain;
  if (s.find(':') != std::string_view::npos) {
    with_domain = RoomIdWithDomain::from_string(s);
  } else {
    const std::string_view val = s.substr(1);
    if (!is_valid_domainless_room_id_body(val)) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Expected RoomID string to be valid urlsafe unpadded base64 '" +
              std::string(val) + "'",
          Codes::INVALID_PARAM);
    }
  }

  return RoomID(std::string(s), std::move(with_domain));
}

IdentifierResult<RoomID> RoomID::try_from(std::string_view s) {
  if (s.empty() || s[0] != SIGIL) {
    return IdentifierError::IncorrectSigil;
  }
  if (s.find(':') != std::string_view::npos) {
    auto res = RoomIdWithDomain::try_from(s);
    if (res.is_err()) {
      return res.error();
    }
    return RoomID(std::string(s), std::move(res.value()));
  }
  if (is_valid_domainless_room_id_body(s.substr(1))) {
    return RoomID(std::string(s), std::nullopt);
  }
  return IdentifierError::MissingColon;
}

bool RoomID::is_valid(std::string_view s) noexcept {
  if (s.find(':') != std::string_view::npos) {
    return RoomIdWithDomain::is_valid(s);
  }
  try {
    (void)RoomID::from_string(s);
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

std::optional<std::string> RoomID::get_domain() const {
  if (!room_id_with_domain.has_value()) {
    return std::nullopt;
  }
  return room_id_with_domain->domain;
}

std::string RoomID::localpart() const {
  if (room_id_with_domain.has_value()) {
    return room_id_with_domain->localpart;
  }
  if (!id.empty() && id[0] == SIGIL) {
    return id.substr(1);
  }
  return id;
}

std::string RoomID::to_string() const {
  if (room_id_with_domain.has_value()) {
    return room_id_with_domain->to_string();
  }
  return id;
}

std::ostream& operator<<(std::ostream& os, const RoomID& id) {
  return os << id.to_string();
}

void to_json(pcp::Json& j, const RoomID& id) {
  j = id.to_string();
}

void from_json(const pcp::Json& j, RoomID& id) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST, "Expected string for RoomID", Codes::INVALID_PARAM);
  }
  id = RoomID::from_string(j.get_ref<const std::string&>());
}

// ============================================================================
// EventID
// ============================================================================

EventID EventID::from_string(std::string_view s) {
  auto [lp, dom] = parse_parts(s, SIGIL, "EventID");
  return EventID(std::move(lp), std::move(dom));
}

bool EventID::is_valid(std::string_view s) noexcept {
  return validate_parts(s, SIGIL, "EventID");
}

bool EventID::is_valid_v3_plus(std::string_view s) noexcept {
  if (s.size() != 44 || s[0] != SIGIL) {
    return false;
  }
  const std::string_view body = s.substr(1);
  bool all_urlsafe = true;
  bool all_std = true;
  for (unsigned char c : body) {
    if (!is_urlsafe_b64_char(c)) {
      all_urlsafe = false;
    }
    if (!is_std_b64_char(c)) {
      all_std = false;
    }
  }
  return all_urlsafe || all_std;
}

bool EventID::is_valid_any(std::string_view s) noexcept {
  return is_valid(s) || is_valid_v3_plus(s);
}

IdentifierResult<std::string> EventID::try_from_raw(std::string_view s) {
  if (s.empty() || s[0] != SIGIL) {
    return IdentifierError::IncorrectSigil;
  }
  return std::string(s);
}

std::ostream& operator<<(std::ostream& os, const EventID& id) {
  return os << id.to_string();
}

void to_json(pcp::Json& j, const EventID& id) {
  j = id.to_string();
}

void from_json(const pcp::Json& j, EventID& id) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST, "Expected string for EventID", Codes::INVALID_PARAM);
  }
  id = EventID::from_string(j.get_ref<const std::string&>());
}

// ============================================================================
// OpaqueIdentifier (rust/src/identifier.rs)
// ============================================================================

bool OpaqueIdentifier::is_valid(std::string_view s) noexcept {
  if (s.empty() || s.size() > 255) {
    return false;
  }
  for (unsigned char b : s) {
    const bool ok = (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z') ||
                    (b >= '0' && b <= '9') || b == '-' || b == '.' ||
                    b == '_' || b == '~';
    if (!ok) {
      return false;
    }
  }
  return true;
}

IdentifierResult<OpaqueIdentifier> OpaqueIdentifier::try_from(std::string_view s) {
  if (!is_valid(s)) {
    return IdentifierError::InvalidOpaqueIdentifier;
  }
  return OpaqueIdentifier(std::string(s));
}

OpaqueIdentifier OpaqueIdentifier::from_string(std::string_view s) {
  auto res = try_from(s);
  if (res.is_err()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Invalid opaque identifier: " + quote_repr(s),
        Codes::INVALID_PARAM);
  }
  return std::move(res.value());
}

std::ostream& operator<<(std::ostream& os, const OpaqueIdentifier& id) {
  return os << id.to_string();
}

void to_json(pcp::Json& j, const OpaqueIdentifier& id) {
  j = id.to_string();
}

void from_json(const pcp::Json& j, OpaqueIdentifier& id) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Expected string for OpaqueIdentifier",
        Codes::INVALID_PARAM);
  }
  id = OpaqueIdentifier::from_string(j.get_ref<const std::string&>());
}

// ============================================================================
// ThirdPartyInstanceID
// ============================================================================

ThirdPartyInstanceID ThirdPartyInstanceID::from_string(std::string_view s) {
  const std::size_t first = s.find('|');
  if (first == std::string_view::npos) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid ID " + quote_repr(s));
  }
  // В Python: s.split("|", 2) даёт >2 элементов, если есть второй '|'.
  const std::size_t second = s.find('|', first + 1);
  if (second != std::string_view::npos) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid ID " + quote_repr(s));
  }
  return ThirdPartyInstanceID(
      std::string(s.substr(0, first)), std::string(s.substr(first + 1)));
}

std::string ThirdPartyInstanceID::to_string() const {
  return (appservice_id.has_value() ? *appservice_id : std::string("None")) +
         "|" +
         (network_id.has_value() ? *network_id : std::string("None"));
}

std::ostream& operator<<(std::ostream& os, const ThirdPartyInstanceID& id) {
  return os << id.to_string();
}

void to_json(pcp::Json& j, const ThirdPartyInstanceID& id) {
  j = id.to_string();
}

void from_json(const pcp::Json& j, ThirdPartyInstanceID& id) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Expected string for ThirdPartyInstanceID",
        Codes::INVALID_PARAM);
  }
  id = ThirdPartyInstanceID::from_string(j.get_ref<const std::string&>());
}

// ============================================================================
// Requester (rust/src/types/mod.rs + create_requester)
// ============================================================================

UserID Requester::user() const {
  return UserID::from_string(user_id);
}

pcp::Json Requester::serialize() const {
  pcp::Json out = pcp::Json::object();
  out["user_id"] = user_id;
  if (access_token_id.has_value()) {
    out["access_token_id"] = *access_token_id;
  } else {
    out["access_token_id"] = nullptr;
  }
  out["is_guest"] = is_guest;

  pcp::Json scope_arr = pcp::Json::array();
  for (const auto& s : scope) {
    scope_arr.push_back(s);
  }
  out["scope"] = std::move(scope_arr);

  out["shadow_banned"] = shadow_banned;
  if (device_id.has_value()) {
    out["device_id"] = *device_id;
  } else {
    out["device_id"] = nullptr;
  }
  // Важно: проволочный ключ — "app_server_id" (как в rust/src/types/mod.rs).
  if (app_service_id.has_value()) {
    out["app_server_id"] = *app_service_id;
  } else {
    out["app_server_id"] = nullptr;
  }
  out["authenticated_entity"] = authenticated_entity;
  return out;
}

Requester Requester::deserialize(const pcp::Json& input) {
  if (!input.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Requester payload must be a JSON object",
        Codes::INVALID_PARAM);
  }

  auto require_key = [&](const char* key) -> const pcp::Json& {
    const auto it = input.find(key);
    if (it == input.end()) {
      throw std::out_of_range(std::string("Missing required key: ") + key);
    }
    return *it;
  };

  Requester req;
  req.user_id = require_key("user_id").get<std::string>();

  const auto& tok = require_key("access_token_id");
  if (!tok.is_null()) {
    req.access_token_id = extract_strict_int64(tok, "access_token_id");
  }

  req.is_guest = extract_truthy_bool(require_key("is_guest"), "is_guest");

  // Для обратной совместимости отсутствие "scope" трактуется как пустое множество.
  if (const auto it = input.find("scope"); it != input.end() && !it->is_null()) {
    if (!it->is_array()) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Requester 'scope' must be a list of strings",
          Codes::INVALID_PARAM);
    }
    for (const auto& item : *it) {
      req.scope.insert(item.get<std::string>());
    }
  }

  req.shadow_banned =
      extract_truthy_bool(require_key("shadow_banned"), "shadow_banned");

  const auto& dev = require_key("device_id");
  if (!dev.is_null()) {
    req.device_id = dev.get<std::string>();
  }

  const auto& app = require_key("app_server_id");
  if (!app.is_null()) {
    req.app_service_id = app.get<std::string>();
  }

  req.authenticated_entity =
      require_key("authenticated_entity").get<std::string>();
  return req;
}

std::string Requester::repr() const {
  std::ostringstream oss;
  oss << "Requester(user_id=" << user_id << ", access_token_id=";
  if (access_token_id.has_value()) {
    oss << *access_token_id;
  } else {
    oss << "None";
  }
  oss << ", is_guest=" << (is_guest ? "true" : "false") << ", scope={";
  bool first = true;
  for (const auto& s : scope) {
    if (!first) {
      oss << ", ";
    }
    first = false;
    oss << quote_repr(s);
  }
  oss << "}, shadow_banned=" << (shadow_banned ? "true" : "false")
      << ", device_id=";
  if (device_id.has_value()) {
    oss << quote_repr(*device_id);
  } else {
    oss << "None";
  }
  oss << ", app_service_id=";
  if (app_service_id.has_value()) {
    oss << quote_repr(*app_service_id);
  } else {
    oss << "None";
  }
  oss << ", authenticated_entity=" << authenticated_entity << ")";
  return oss.str();
}

std::ostream& operator<<(std::ostream& os, const Requester& requester) {
  return os << requester.repr();
}

void to_json(pcp::Json& j, const Requester& requester) {
  j = requester.serialize();
}

void from_json(const pcp::Json& j, Requester& requester) {
  requester = Requester::deserialize(j);
}

Requester create_requester(
    const UserID& user_id,
    std::optional<std::int64_t> access_token_id,
    bool is_guest,
    const StrCollection& scope,
    bool shadow_banned,
    std::optional<std::string> device_id,
    std::optional<std::string> app_service_id,
    std::optional<std::string> authenticated_entity) {
  Requester req;
  req.user_id = user_id.to_string();
  req.access_token_id = access_token_id;
  req.is_guest = is_guest;
  req.scope.insert(scope.begin(), scope.end());
  req.shadow_banned = shadow_banned;
  req.device_id = std::move(device_id);
  req.app_service_id = std::move(app_service_id);
  req.authenticated_entity = authenticated_entity.has_value()
                                 ? std::move(*authenticated_entity)
                                 : req.user_id;
  return req;
}

Requester create_requester(
    std::string_view user_id,
    std::optional<std::int64_t> access_token_id,
    bool is_guest,
    const StrCollection& scope,
    bool shadow_banned,
    std::optional<std::string> device_id,
    std::optional<std::string> app_service_id,
    std::optional<std::string> authenticated_entity) {
  const UserID parsed = UserID::from_string(user_id);
  return create_requester(
      parsed,
      access_token_id,
      is_guest,
      scope,
      shadow_banned,
      std::move(device_id),
      std::move(app_service_id),
      std::move(authenticated_entity));
}

// ============================================================================
// DeviceInfo
// ============================================================================

pcp::Json DeviceInfo::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["device_id"] = device_id;
  if (user_id.has_value()) {
    j["user_id"] = *user_id;
  }
  if (display_name.has_value()) {
    j["display_name"] = *display_name;
  } else {
    j["display_name"] = nullptr;
  }
  if (last_seen_ip.has_value()) {
    j["last_seen_ip"] = *last_seen_ip;
  } else {
    j["last_seen_ip"] = nullptr;
  }
  if (last_seen_ts.has_value()) {
    j["last_seen_ts"] = *last_seen_ts;
  } else {
    j["last_seen_ts"] = nullptr;
  }
  if (last_seen_user_agent.has_value()) {
    j["last_seen_user_agent"] = *last_seen_user_agent;
  }
  if (hidden) {
    j["hidden"] = true;
  }
  if (dehydrated) {
    j["dehydrated"] = true;
  }
  return j;
}

DeviceInfo DeviceInfo::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "DeviceInfo must be a JSON object",
        Codes::INVALID_PARAM);
  }
  DeviceInfo info;
  info.device_id = j.at("device_id").get<std::string>();
  if (auto it = j.find("user_id"); it != j.end() && !it->is_null()) {
    info.user_id = it->get<std::string>();
  }
  if (auto it = j.find("display_name"); it != j.end() && !it->is_null()) {
    info.display_name = it->get<std::string>();
  }
  if (auto it = j.find("last_seen_ip"); it != j.end() && !it->is_null()) {
    info.last_seen_ip = it->get<std::string>();
  }
  if (auto it = j.find("last_seen_ts"); it != j.end() && !it->is_null()) {
    info.last_seen_ts = extract_strict_int64(*it, "last_seen_ts");
  }
  if (auto it = j.find("last_seen_user_agent"); it != j.end() && !it->is_null()) {
    info.last_seen_user_agent = it->get<std::string>();
  }
  if (auto it = j.find("hidden"); it != j.end() && !it->is_null()) {
    info.hidden = extract_truthy_bool(*it, "hidden");
  }
  if (auto it = j.find("dehydrated"); it != j.end() && !it->is_null()) {
    info.dehydrated = extract_truthy_bool(*it, "dehydrated");
  }
  return info;
}

void to_json(pcp::Json& j, const DeviceInfo& info) {
  j = info.to_json();
}

void from_json(const pcp::Json& j, DeviceInfo& info) {
  info = DeviceInfo::from_json(j);
}

// ============================================================================
// RemoteServer
// ============================================================================

RemoteServer RemoteServer::parse(std::string_view server_name) {
  try {
    auto [host, port] = pcp::util::parse_and_validate_server_name(server_name);
    return RemoteServer(std::string(server_name), std::move(host), port);
  } catch (const std::exception& e) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Invalid server name " + quote_repr(server_name) + ": " + e.what(),
        Codes::INVALID_PARAM);
  }
}

bool RemoteServer::is_valid(std::string_view server_name) noexcept {
  try {
    (void)pcp::util::parse_and_validate_server_name(server_name);
    return true;
  } catch (const std::exception&) {
    return false;
  }
}

pcp::Json RemoteServer::to_json() const {
  return server_name;
}

RemoteServer RemoteServer::from_json(const pcp::Json& j) {
  if (j.is_string()) {
    return RemoteServer::parse(j.get_ref<const std::string&>());
  }
  if (j.is_object() && j.contains("server_name") && j["server_name"].is_string()) {
    return RemoteServer::parse(j["server_name"].get_ref<const std::string&>());
  }
  throw SynapseError(
      HttpStatus::BAD_REQUEST,
      "Expected string or object with 'server_name' for RemoteServer",
      Codes::INVALID_PARAM);
}

std::ostream& operator<<(std::ostream& os, const RemoteServer& server) {
  return os << server.server_name;
}

void to_json(pcp::Json& j, const RemoteServer& server) {
  j = server.to_json();
}

void from_json(const pcp::Json& j, RemoteServer& server) {
  server = RemoteServer::from_json(j);
}

// ============================================================================
// InMemoryInstanceMapResolver
// ============================================================================

InMemoryInstanceMapResolver::InMemoryInstanceMapResolver(
    std::map<std::int64_t, std::string> id_to_name) {
  for (auto& [id, name] : id_to_name) {
    register_instance(id, std::move(name));
  }
}

void InMemoryInstanceMapResolver::register_instance(
    std::int64_t instance_id, std::string instance_name) {
  std::lock_guard<std::mutex> lock(mutex_);
  name_to_id_[instance_name] = instance_id;
  id_to_name_[instance_id] = std::move(instance_name);
  if (instance_id >= next_id_) {
    next_id_ = instance_id + 1;
  }
}

std::int64_t InMemoryInstanceMapResolver::ensure_instance(
    std::string_view instance_name) {
  std::lock_guard<std::mutex> lock(mutex_);
  const std::string key(instance_name);
  if (auto it = name_to_id_.find(key); it != name_to_id_.end()) {
    return it->second;
  }
  const std::int64_t assigned = next_id_++;
  name_to_id_[key] = assigned;
  id_to_name_[assigned] = key;
  return assigned;
}

std::string InMemoryInstanceMapResolver::get_name_from_instance_id(
    std::int64_t instance_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = id_to_name_.find(instance_id);
  if (it == id_to_name_.end()) {
    throw std::out_of_range(
        "Unknown instance_id: " + std::to_string(instance_id));
  }
  return it->second;
}

std::int64_t InMemoryInstanceMapResolver::get_id_for_instance(
    std::string_view instance_name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = name_to_id_.find(std::string(instance_name));
  if (it == name_to_id_.end()) {
    throw std::out_of_range(
        "Unknown instance_name: " + std::string(instance_name));
  }
  return it->second;
}

// ============================================================================
// AbstractMultiWriterStreamToken
// ============================================================================

AbstractMultiWriterStreamToken::AbstractMultiWriterStreamToken(
    std::int64_t stream_in,
    std::map<std::string, std::int64_t> instance_map_in)
    : stream(stream_in), instance_map(std::move(instance_map_in)) {
  validate_instance_map();
}

void AbstractMultiWriterStreamToken::validate_instance_map() const {
  for (const auto& [instance, pos] : instance_map) {
    if (pos <= stream) {
      throw std::invalid_argument(
          "'instance_map' includes a stream position before the main 'stream' "
          "attribute. Instance: " +
          instance);
    }
  }
}

std::int64_t AbstractMultiWriterStreamToken::get_max_stream_pos() const noexcept {
  std::int64_t max_pos = stream;
  for (const auto& [instance, pos] : instance_map) {
    (void)instance;
    if (pos > max_pos) {
      max_pos = pos;
    }
  }
  return max_pos;
}

std::int64_t AbstractMultiWriterStreamToken::get_stream_pos_for_instance(
    std::string_view instance_name) const {
  const auto it = instance_map.find(std::string(instance_name));
  if (it != instance_map.end()) {
    return it->second;
  }
  return stream;
}

bool AbstractMultiWriterStreamToken::is_before_or_eq(
    const AbstractMultiWriterStreamToken& other_token) const noexcept {
  if (stream > other_token.stream) {
    return false;
  }

  for (const auto& [instance, self_pos] : instance_map) {
    const auto other_it = other_token.instance_map.find(instance);
    const std::int64_t other_pos =
        other_it != other_token.instance_map.end() ? other_it->second
                                                   : other_token.stream;
    if (self_pos > other_pos) {
      return false;
    }
  }

  for (const auto& [instance, other_pos] : other_token.instance_map) {
    const auto self_it = instance_map.find(instance);
    const std::int64_t self_pos =
        self_it != instance_map.end() ? self_it->second : stream;
    if (self_pos > other_pos) {
      return false;
    }
  }

  return true;
}

std::pair<std::int64_t, std::map<std::string, std::int64_t>>
AbstractMultiWriterStreamToken::compute_advanced(
    const AbstractMultiWriterStreamToken& other) const {
  const std::int64_t max_stream = std::max(stream, other.stream);
  std::set<std::string> all_instances;
  for (const auto& [k, v] : instance_map) {
    (void)v;
    all_instances.insert(k);
  }
  for (const auto& [k, v] : other.instance_map) {
    (void)v;
    all_instances.insert(k);
  }

  std::map<std::string, std::int64_t> merged;
  for (const auto& instance : all_instances) {
    const auto self_it = instance_map.find(instance);
    const std::int64_t self_pos =
        self_it != instance_map.end() ? self_it->second : stream;
    const auto other_it = other.instance_map.find(instance);
    const std::int64_t other_pos =
        other_it != other.instance_map.end() ? other_it->second : other.stream;
    const std::int64_t pos = std::max(self_pos, other_pos);
    if (pos > max_stream) {
      merged.emplace(instance, pos);
    }
  }

  return {max_stream, std::move(merged)};
}

std::pair<std::int64_t, std::map<std::string, std::int64_t>>
AbstractMultiWriterStreamToken::compute_bounded(std::int64_t max_stream) const {
  if (get_max_stream_pos() <= max_stream) {
    return {stream, instance_map};
  }
  const std::int64_t min_pos = std::min(stream, max_stream);
  std::map<std::string, std::int64_t> bounded;
  for (const auto& [k, s] : instance_map) {
    const std::int64_t clamped = std::min(s, max_stream);
    if (clamped > min_pos) {
      bounded.emplace(k, clamped);
    }
  }
  return {min_pos, std::move(bounded)};
}

// ============================================================================
// RoomStreamToken
// ============================================================================

RoomStreamToken::RoomStreamToken(
    std::int64_t stream_in,
    std::optional<std::int64_t> topological_in,
    std::map<std::string, std::int64_t> instance_map_in)
    : AbstractMultiWriterStreamToken(stream_in, std::move(instance_map_in)),
      topological(topological_in) {
  if (!instance_map.empty() && topological.has_value()) {
    throw std::invalid_argument(
        "Cannot set both 'topological' and 'instance_map' on 'RoomStreamToken'.");
  }
}

RoomStreamToken RoomStreamToken::parse(
    const InstanceMapResolver& resolver, std::string_view str) {
  if (str.empty() || (str[0] != 's' && str[0] != 't' && str[0] != 'm')) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST, "Invalid room stream token " + quote_repr(str));
  }

  try {
    if (str[0] == 's') {
      const auto parsed = parse_int64_strict(str.substr(1));
      if (!parsed.has_value()) {
        throw std::invalid_argument("Invalid stream integer");
      }
      return RoomStreamToken(*parsed, std::nullopt);
    }
    if (str[0] == 't') {
      const std::string_view body = str.substr(1);
      const std::size_t dash = body.find('-');
      if (dash == std::string_view::npos) {
        throw std::invalid_argument("Missing '-' in topological token");
      }
      const auto topo = parse_int64_strict(body.substr(0, dash));
      const auto stream_pos = parse_int64_strict(body.substr(dash + 1));
      if (!topo.has_value() || !stream_pos.has_value()) {
        throw std::invalid_argument("Invalid topological token integers");
      }
      return RoomStreamToken(*stream_pos, *topo);
    }
    if (str[0] == 'm') {
      const auto parts = split_char(str.substr(1), '~');
      if (parts.empty()) {
        throw std::invalid_argument("Empty multi-writer token");
      }
      const auto stream_pos = parse_int64_strict(parts[0]);
      if (!stream_pos.has_value()) {
        throw std::invalid_argument("Invalid multi-writer base stream");
      }

      std::map<std::string, std::int64_t> inst_map;
      for (std::size_t i = 1; i < parts.size(); ++i) {
        const std::string_view part = parts[i];
        if (part.empty()) {
          // Поддержка исторического бага токенов вида `m5~`.
          continue;
        }
        const auto kv = split_char(part, '.');
        if (kv.size() != 2) {
          throw std::invalid_argument("Invalid multi-writer entry");
        }
        const auto instance_id = parse_int64_strict(kv[0]);
        const auto pos = parse_int64_strict(kv[1]);
        if (!instance_id.has_value() || !pos.has_value()) {
          throw std::invalid_argument("Invalid multi-writer entry numbers");
        }
        const std::string instance_name =
            resolver.get_name_from_instance_id(*instance_id);
        inst_map[instance_name] = *pos;
      }

      return RoomStreamToken(*stream_pos, std::nullopt, std::move(inst_map));
    }
  } catch (const std::exception& e) {
    types_logger()->error(
        "Failed to parse stream token: " + quote_repr(str) + " (" + e.what() + ")");
  }

  throw SynapseError(
      HttpStatus::BAD_REQUEST, "Invalid room stream token " + quote_repr(str));
}

RoomStreamToken RoomStreamToken::parse_without_resolver(std::string_view str) {
  return parse(no_db_resolver(), str);
}

RoomStreamToken RoomStreamToken::parse_stream_token(std::string_view str) {
  if (!str.empty() && str[0] == 's') {
    const auto parsed = parse_int64_strict(str.substr(1));
    if (parsed.has_value()) {
      return RoomStreamToken(*parsed, std::nullopt);
    }
  }
  throw SynapseError(
      HttpStatus::BAD_REQUEST, "Invalid room stream token " + quote_repr(str));
}

RoomStreamToken RoomStreamToken::copy_and_advance(
    const RoomStreamToken& other) const {
  if (topological.has_value() || other.topological.has_value()) {
    throw std::runtime_error("Can't advance topological tokens");
  }
  auto [new_stream, new_map] = compute_advanced(other);
  return RoomStreamToken(new_stream, std::nullopt, std::move(new_map));
}

std::pair<std::int64_t, std::int64_t>
RoomStreamToken::as_historical_tuple() const {
  if (!topological.has_value()) {
    throw std::runtime_error(
        "Cannot call `RoomStreamToken.as_historical_tuple` on live token");
  }
  return {*topological, stream};
}

std::int64_t RoomStreamToken::get_stream_pos_for_instance(
    std::string_view instance_name) const {
  if (topological.has_value()) {
    throw std::logic_error(
        "RoomStreamToken::get_stream_pos_for_instance called on topological token");
  }
  return AbstractMultiWriterStreamToken::get_stream_pos_for_instance(instance_name);
}

std::string RoomStreamToken::to_string(const InstanceMapResolver& resolver) const {
  if (topological.has_value()) {
    return "t" + std::to_string(*topological) + "-" + std::to_string(stream);
  }
  if (!instance_map.empty()) {
    std::vector<std::string> entries;
    entries.reserve(instance_map.size());
    for (const auto& [name, pos] : instance_map) {
      if (pos <= stream) {
        continue;
      }
      const std::int64_t instance_id = resolver.get_id_for_instance(name);
      entries.push_back(std::to_string(instance_id) + "." + std::to_string(pos));
    }
    if (!entries.empty()) {
      std::string out = "m" + std::to_string(stream);
      for (const auto& entry : entries) {
        out.push_back('~');
        out += entry;
      }
      return out;
    }
    return "s" + std::to_string(stream);
  }
  return "s" + std::to_string(stream);
}

std::string RoomStreamToken::to_string() const {
  return to_string(no_db_resolver());
}

RoomStreamToken RoomStreamToken::bound_stream_token(std::int64_t max_stream) const {
  if (topological.has_value()) {
    throw std::logic_error(
        "RoomStreamToken::bound_stream_token called on topological token");
  }
  auto [new_stream, new_map] = compute_bounded(max_stream);
  return RoomStreamToken(new_stream, std::nullopt, std::move(new_map));
}

std::string RoomStreamToken::debug_string() const {
  std::ostringstream oss;
  oss << "RoomStreamToken(stream: " << stream << ", topological: ";
  if (topological.has_value()) {
    oss << *topological;
  } else {
    oss << "None";
  }
  oss << ", instances: {";
  bool first = true;
  for (const auto& [k, v] : instance_map) {
    if (!first) {
      oss << ", ";
    }
    first = false;
    oss << k << ": " << v;
  }
  oss << "})";
  return oss.str();
}

std::ostream& operator<<(std::ostream& os, const RoomStreamToken& token) {
  return os << token.debug_string();
}

// ============================================================================
// UnresolvedMultiWriterStreamToken
// ============================================================================

UnresolvedMultiWriterStreamToken UnresolvedMultiWriterStreamToken::parse(
    std::string_view str) {
  try {
    if (!str.empty() && std::isdigit(static_cast<unsigned char>(str[0])) != 0) {
      const auto parsed = parse_int64_strict(str);
      if (parsed.has_value()) {
        return UnresolvedMultiWriterStreamToken(*parsed);
      }
    } else if (!str.empty() && str[0] == 'm') {
      const auto parts = split_char(str.substr(1), '~');
      if (parts.empty()) {
        throw std::invalid_argument("Empty multi-writer stream token");
      }
      const auto base_stream = parse_int64_strict(parts[0]);
      if (!base_stream.has_value()) {
        throw std::invalid_argument("Invalid multi-writer base stream");
      }

      std::map<std::int64_t, std::int64_t> inst_map;
      for (std::size_t i = 1; i < parts.size(); ++i) {
        const std::string_view part = parts[i];
        if (part.empty()) {
          // Поддержка токенов вида `m5~`, возникших из-за исторического бага.
          continue;
        }
        const auto kv = split_char(part, '.');
        if (kv.size() != 2) {
          throw std::invalid_argument("Invalid multi-writer key/value pair");
        }
        const auto instance_id = parse_int64_strict(kv[0]);
        const auto pos = parse_int64_strict(kv[1]);
        if (!instance_id.has_value() || !pos.has_value()) {
          throw std::invalid_argument("Invalid multi-writer numbers");
        }
        inst_map[*instance_id] = *pos;
      }

      return UnresolvedMultiWriterStreamToken(*base_stream, std::move(inst_map));
    }
  } catch (const std::exception& e) {
    types_logger()->error(
        "Failed to parse stream token: " + quote_repr(str) + " (" + e.what() + ")");
  }

  throw SynapseError(
      HttpStatus::BAD_REQUEST, "Invalid stream token " + quote_repr(str));
}

std::string UnresolvedMultiWriterStreamToken::to_string() const {
  if (!instance_id_to_stream_pos.empty()) {
    std::vector<std::string> entries;
    entries.reserve(instance_id_to_stream_pos.size());
    for (const auto& [instance_id, pos] : instance_id_to_stream_pos) {
      if (pos <= stream) {
        continue;
      }
      entries.push_back(std::to_string(instance_id) + "." + std::to_string(pos));
    }
    if (!entries.empty()) {
      std::string out = "m" + std::to_string(stream);
      for (const auto& entry : entries) {
        out.push_back('~');
        out += entry;
      }
      return out;
    }
  }
  return std::to_string(stream);
}

std::ostream& operator<<(
    std::ostream& os, const UnresolvedMultiWriterStreamToken& token) {
  return os << token.to_string();
}

// ============================================================================
// MultiWriterStreamToken
// ============================================================================

MultiWriterStreamToken MultiWriterStreamToken::parse(
    const InstanceMapResolver& resolver, std::string_view str) {
  const auto unresolved = UnresolvedMultiWriterStreamToken::parse(str);
  return from_unresolved(resolver, unresolved);
}

MultiWriterStreamToken MultiWriterStreamToken::parse_without_resolver(
    std::string_view str) {
  return parse(no_db_resolver(), str);
}

MultiWriterStreamToken MultiWriterStreamToken::from_unresolved(
    const InstanceMapResolver& resolver,
    const UnresolvedMultiWriterStreamToken& unresolved) {
  try {
    std::map<std::string, std::int64_t> inst_map;
    for (const auto& [instance_id, pos] : unresolved.instance_id_to_stream_pos) {
      const std::string name = resolver.get_name_from_instance_id(instance_id);
      inst_map[name] = pos;
    }
    return MultiWriterStreamToken(unresolved.stream, std::move(inst_map));
  } catch (const std::exception& e) {
    const std::string raw = unresolved.to_string();
    types_logger()->error(
        "Failed to parse stream token: " + quote_repr(raw) + " (" + e.what() + ")");
    throw SynapseError(
        HttpStatus::BAD_REQUEST, "Invalid stream token " + quote_repr(raw));
  }
}

UnresolvedMultiWriterStreamToken MultiWriterStreamToken::to_unresolved(
    const InstanceMapResolver& resolver) const {
  std::map<std::int64_t, std::int64_t> id_map;
  for (const auto& [instance_name, pos] : instance_map) {
    const std::int64_t instance_id = resolver.get_id_for_instance(instance_name);
    id_map[instance_id] = pos;
  }
  return UnresolvedMultiWriterStreamToken(stream, std::move(id_map));
}

std::string MultiWriterStreamToken::to_string(
    const InstanceMapResolver& resolver) const {
  return to_unresolved(resolver).to_string();
}

std::string MultiWriterStreamToken::to_string() const {
  return to_string(no_db_resolver());
}

MultiWriterStreamToken MultiWriterStreamToken::copy_and_advance(
    const MultiWriterStreamToken& other) const {
  auto [new_stream, new_map] = compute_advanced(other);
  return MultiWriterStreamToken(new_stream, std::move(new_map));
}

MultiWriterStreamToken MultiWriterStreamToken::bound_stream_token(
    std::int64_t max_stream) const {
  auto [new_stream, new_map] = compute_bounded(max_stream);
  return MultiWriterStreamToken(new_stream, std::move(new_map));
}

bool MultiWriterStreamToken::is_stream_position_in_range(
    const AbstractMultiWriterStreamToken* low,
    const AbstractMultiWriterStreamToken* high,
    const std::optional<std::string>& instance_name,
    std::int64_t pos) noexcept {
  if (low != nullptr) {
    std::int64_t low_stream = low->stream;
    if (instance_name.has_value() && !instance_name->empty()) {
      const auto it = low->instance_map.find(*instance_name);
      if (it != low->instance_map.end()) {
        low_stream = it->second;
      }
    }
    if (pos <= low_stream) {
      return false;
    }
  }

  if (high != nullptr) {
    std::int64_t high_stream = high->stream;
    if (instance_name.has_value() && !instance_name->empty()) {
      const auto it = high->instance_map.find(*instance_name);
      if (it != high->instance_map.end()) {
        high_stream = it->second;
      }
    }
    if (high_stream < pos) {
      return false;
    }
  }

  return true;
}

std::string MultiWriterStreamToken::debug_string() const {
  std::ostringstream oss;
  oss << "MultiWriterStreamToken(stream: " << stream << ", instances: {";
  bool first = true;
  for (const auto& [k, v] : instance_map) {
    if (!first) {
      oss << ", ";
    }
    first = false;
    oss << k << ": " << v;
  }
  oss << "})";
  return oss.str();
}

std::ostream& operator<<(std::ostream& os, const MultiWriterStreamToken& token) {
  return os << token.debug_string();
}

// ============================================================================
// Хелперы MultiWriterIdGenerator для SQL-диапазонов и частичных чтений
// ============================================================================

MultiWriterTokenBoundsSql make_multiwriter_sharded_token_bounds_sql(
    std::string_view stream_id_column,
    std::string_view instance_name_column,
    const MultiWriterStreamToken& from_token_exclusive,
    const MultiWriterStreamToken& to_token_inclusive,
    bool is_sqlite) {
  const std::string_view is_not_distinct_from =
      is_sqlite ? "IS" : "IS NOT DISTINCT FROM";

  std::vector<std::string> clauses;
  std::vector<MultiWriterSqlArg> values;

  clauses.push_back("? < " + std::string(stream_id_column));
  clauses.push_back(std::string(stream_id_column) + " <= ?");
  values.emplace_back(from_token_exclusive.stream);
  values.emplace_back(to_token_inclusive.get_max_stream_pos());

  for (const auto& [instance_name, pos] : from_token_exclusive.instance_map) {
    clauses.push_back(
        "NOT (" + std::string(instance_name_column) + " " +
        std::string(is_not_distinct_from) + " ? AND " +
        std::string(stream_id_column) + " <= ?)");
    values.emplace_back(instance_name);
    values.emplace_back(pos);
  }

  std::vector<std::string> upper_or_clauses;
  std::vector<MultiWriterSqlArg> upper_or_values;
  upper_or_clauses.push_back(std::string(stream_id_column) + " <= ?");
  upper_or_values.emplace_back(to_token_inclusive.stream);

  for (const auto& [instance_name, pos] : to_token_inclusive.instance_map) {
    upper_or_clauses.push_back(
        "(" + std::string(instance_name_column) + " " +
        std::string(is_not_distinct_from) + " ? AND " +
        std::string(stream_id_column) + " <= ?)");
    upper_or_values.emplace_back(instance_name);
    upper_or_values.emplace_back(pos);
  }

  std::string upper_joined = "( ";
  for (std::size_t i = 0; i < upper_or_clauses.size(); ++i) {
    if (i > 0) {
      upper_joined += " OR ";
    }
    upper_joined += upper_or_clauses[i];
  }
  upper_joined += " )";

  clauses.push_back(std::move(upper_joined));
  for (auto& v : upper_or_values) {
    values.push_back(std::move(v));
  }

  std::string where_clause = "( ";
  for (std::size_t i = 0; i < clauses.size(); ++i) {
    if (i > 0) {
      where_clause += " AND ";
    }
    where_clause += clauses[i];
  }
  where_clause += " )";

  return MultiWriterTokenBoundsSql{std::move(where_clause), std::move(values)};
}

MultiWriterStreamToken advance_multiwriter_sharded_token_after_partial_read(
    const MultiWriterStreamToken& from_token_exclusive,
    const MultiWriterStreamToken& to_token_inclusive,
    std::int64_t last_read_stream_id) {
  if (from_token_exclusive.stream >= last_read_stream_id) {
    throw std::invalid_argument("read was out of bounds");
  }

  const std::int64_t new_baseline = std::max(
      from_token_exclusive.stream,
      std::min(last_read_stream_id, to_token_inclusive.stream));

  std::set<std::string> relevant_instances;
  for (const auto& [k, v] : from_token_exclusive.instance_map) {
    (void)v;
    relevant_instances.insert(k);
  }
  for (const auto& [k, v] : to_token_inclusive.instance_map) {
    (void)v;
    relevant_instances.insert(k);
  }

  std::map<std::string, std::int64_t> advanced_instance_map;
  for (const auto& instance_name : relevant_instances) {
    const std::int64_t worker_pos = std::max(
        from_token_exclusive.get_stream_pos_for_instance(instance_name),
        std::min(
            last_read_stream_id,
            to_token_inclusive.get_stream_pos_for_instance(instance_name)));
    if (worker_pos > new_baseline) {
      advanced_instance_map.emplace(instance_name, worker_pos);
    }
  }

  return MultiWriterStreamToken(new_baseline, std::move(advanced_instance_map));
}

// ============================================================================
// StreamKeyType & StreamToken
// ============================================================================

std::string_view stream_key_type_to_string(StreamKeyType key) noexcept {
  switch (key) {
    case StreamKeyType::ROOM:
      return "room_key";
    case StreamKeyType::PRESENCE:
      return "presence_key";
    case StreamKeyType::TYPING:
      return "typing_key";
    case StreamKeyType::RECEIPT:
      return "receipt_key";
    case StreamKeyType::ACCOUNT_DATA:
      return "account_data_key";
    case StreamKeyType::PUSH_RULES:
      return "push_rules_key";
    case StreamKeyType::TO_DEVICE:
      return "to_device_key";
    case StreamKeyType::DEVICE_LIST:
      return "device_list_key";
    case StreamKeyType::UN_PARTIAL_STATED_ROOMS:
      return "un_partial_stated_rooms_key";
    case StreamKeyType::THREAD_SUBSCRIPTIONS:
      return "thread_subscriptions_key";
    case StreamKeyType::STICKY_EVENTS:
      return "sticky_events_key";
    case StreamKeyType::QUARANTINED_MEDIA:
      return "quarantined_media_key";
    case StreamKeyType::PROFILE_UPDATES:
      return "profile_updates_key";
  }
  return "";
}

std::optional<StreamKeyType> stream_key_type_from_string(
    std::string_view value) noexcept {
  if (value == "room_key") return StreamKeyType::ROOM;
  if (value == "presence_key") return StreamKeyType::PRESENCE;
  if (value == "typing_key") return StreamKeyType::TYPING;
  if (value == "receipt_key") return StreamKeyType::RECEIPT;
  if (value == "account_data_key") return StreamKeyType::ACCOUNT_DATA;
  if (value == "push_rules_key") return StreamKeyType::PUSH_RULES;
  if (value == "to_device_key") return StreamKeyType::TO_DEVICE;
  if (value == "device_list_key") return StreamKeyType::DEVICE_LIST;
  if (value == "un_partial_stated_rooms_key") {
    return StreamKeyType::UN_PARTIAL_STATED_ROOMS;
  }
  if (value == "thread_subscriptions_key") {
    return StreamKeyType::THREAD_SUBSCRIPTIONS;
  }
  if (value == "sticky_events_key") return StreamKeyType::STICKY_EVENTS;
  if (value == "quarantined_media_key") return StreamKeyType::QUARANTINED_MEDIA;
  if (value == "profile_updates_key") return StreamKeyType::PROFILE_UPDATES;
  return std::nullopt;
}

const StreamToken& StreamToken::START() noexcept {
  static const StreamToken kStart{
      .room_key = RoomStreamToken(0),
      .presence_key = 0,
      .typing_key = 0,
      .receipt_key = MultiWriterStreamToken(0),
      .account_data_key = 0,
      .push_rules_key = 0,
      .to_device_key = 0,
      .device_list_key = MultiWriterStreamToken(0),
      .groups_key = 0,
      .un_partial_stated_rooms_key = 0,
      .thread_subscriptions_key = 0,
      .sticky_events_key = MultiWriterStreamToken(0),
      .quarantined_media_key = MultiWriterStreamToken(0),
      .profile_updates_key = 0,
  };
  return kStart;
}

StreamToken StreamToken::from_string(
    const InstanceMapResolver& resolver, std::string_view str) {
  try {
    std::vector<std::string_view> keys = split_char(str, SEPARATOR);
    if (keys.size() > FIELD_COUNT) {
      throw std::invalid_argument("Too many fields in stream token");
    }
    while (keys.size() < FIELD_COUNT) {
      keys.push_back("0");
    }

    auto req_int = [](std::string_view s) -> std::int64_t {
      const auto parsed = parse_int64_strict(s);
      if (!parsed.has_value()) {
        throw std::invalid_argument("Invalid integer in stream token");
      }
      return *parsed;
    };

    StreamToken token;
    token.room_key = RoomStreamToken::parse(resolver, keys[0]);
    token.presence_key = req_int(keys[1]);
    token.typing_key = req_int(keys[2]);
    token.receipt_key = MultiWriterStreamToken::parse(resolver, keys[3]);
    token.account_data_key = req_int(keys[4]);
    token.push_rules_key = req_int(keys[5]);
    token.to_device_key = req_int(keys[6]);
    token.device_list_key = MultiWriterStreamToken::parse(resolver, keys[7]);
    token.groups_key = req_int(keys[8]);
    token.un_partial_stated_rooms_key = req_int(keys[9]);
    token.thread_subscriptions_key = req_int(keys[10]);
    token.sticky_events_key = MultiWriterStreamToken::parse(resolver, keys[11]);
    token.quarantined_media_key = MultiWriterStreamToken::parse(resolver, keys[12]);
    token.profile_updates_key = req_int(keys[13]);
    return token;
  } catch (const std::exception&) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid stream token");
  }
}

StreamToken StreamToken::from_string(std::string_view str) {
  return from_string(no_db_resolver(), str);
}

std::string StreamToken::to_string(const InstanceMapResolver& resolver) const {
  std::ostringstream oss;
  oss << room_key.to_string(resolver) << SEPARATOR
      << presence_key << SEPARATOR
      << typing_key << SEPARATOR
      << receipt_key.to_string(resolver) << SEPARATOR
      << account_data_key << SEPARATOR
      << push_rules_key << SEPARATOR
      << to_device_key << SEPARATOR
      << device_list_key.to_string(resolver) << SEPARATOR
      << groups_key << SEPARATOR
      << un_partial_stated_rooms_key << SEPARATOR
      << thread_subscriptions_key << SEPARATOR
      << sticky_events_key.to_string(resolver) << SEPARATOR
      << quarantined_media_key.to_string(resolver) << SEPARATOR
      << profile_updates_key;
  return oss.str();
}

std::string StreamToken::to_string() const {
  return to_string(no_db_resolver());
}

StreamToken::FieldValue StreamToken::get_field(StreamKeyType key) const {
  switch (key) {
    case StreamKeyType::ROOM:
      return room_key;
    case StreamKeyType::PRESENCE:
      return presence_key;
    case StreamKeyType::TYPING:
      return typing_key;
    case StreamKeyType::RECEIPT:
      return receipt_key;
    case StreamKeyType::ACCOUNT_DATA:
      return account_data_key;
    case StreamKeyType::PUSH_RULES:
      return push_rules_key;
    case StreamKeyType::TO_DEVICE:
      return to_device_key;
    case StreamKeyType::DEVICE_LIST:
      return device_list_key;
    case StreamKeyType::UN_PARTIAL_STATED_ROOMS:
      return un_partial_stated_rooms_key;
    case StreamKeyType::THREAD_SUBSCRIPTIONS:
      return thread_subscriptions_key;
    case StreamKeyType::STICKY_EVENTS:
      return sticky_events_key;
    case StreamKeyType::QUARANTINED_MEDIA:
      return quarantined_media_key;
    case StreamKeyType::PROFILE_UPDATES:
      return profile_updates_key;
  }
  throw std::invalid_argument("Unknown StreamKeyType");
}

StreamToken StreamToken::copy_and_replace(
    StreamKeyType key, const FieldValue& new_value) const {
  StreamToken copy = *this;
  switch (key) {
    case StreamKeyType::ROOM:
      if (!std::holds_alternative<RoomStreamToken>(new_value)) {
        throw std::invalid_argument("StreamKeyType::ROOM requires RoomStreamToken");
      }
      copy.room_key = std::get<RoomStreamToken>(new_value);
      return copy;
    case StreamKeyType::RECEIPT:
      if (!std::holds_alternative<MultiWriterStreamToken>(new_value)) {
        throw std::invalid_argument(
            "StreamKeyType::RECEIPT requires MultiWriterStreamToken");
      }
      copy.receipt_key = std::get<MultiWriterStreamToken>(new_value);
      return copy;
    case StreamKeyType::DEVICE_LIST:
      if (!std::holds_alternative<MultiWriterStreamToken>(new_value)) {
        throw std::invalid_argument(
            "StreamKeyType::DEVICE_LIST requires MultiWriterStreamToken");
      }
      copy.device_list_key = std::get<MultiWriterStreamToken>(new_value);
      return copy;
    case StreamKeyType::STICKY_EVENTS:
      if (!std::holds_alternative<MultiWriterStreamToken>(new_value)) {
        throw std::invalid_argument(
            "StreamKeyType::STICKY_EVENTS requires MultiWriterStreamToken");
      }
      copy.sticky_events_key = std::get<MultiWriterStreamToken>(new_value);
      return copy;
    case StreamKeyType::QUARANTINED_MEDIA:
      if (!std::holds_alternative<MultiWriterStreamToken>(new_value)) {
        throw std::invalid_argument(
            "StreamKeyType::QUARANTINED_MEDIA requires MultiWriterStreamToken");
      }
      copy.quarantined_media_key = std::get<MultiWriterStreamToken>(new_value);
      return copy;
    case StreamKeyType::PRESENCE:
    case StreamKeyType::TYPING:
    case StreamKeyType::ACCOUNT_DATA:
    case StreamKeyType::PUSH_RULES:
    case StreamKeyType::TO_DEVICE:
    case StreamKeyType::UN_PARTIAL_STATED_ROOMS:
    case StreamKeyType::THREAD_SUBSCRIPTIONS:
    case StreamKeyType::PROFILE_UPDATES: {
      if (!std::holds_alternative<std::int64_t>(new_value)) {
        throw std::invalid_argument("Integer stream key requires int64_t");
      }
      const std::int64_t val = std::get<std::int64_t>(new_value);
      if (key == StreamKeyType::PRESENCE) copy.presence_key = val;
      else if (key == StreamKeyType::TYPING) copy.typing_key = val;
      else if (key == StreamKeyType::ACCOUNT_DATA) copy.account_data_key = val;
      else if (key == StreamKeyType::PUSH_RULES) copy.push_rules_key = val;
      else if (key == StreamKeyType::TO_DEVICE) copy.to_device_key = val;
      else if (key == StreamKeyType::UN_PARTIAL_STATED_ROOMS) {
        copy.un_partial_stated_rooms_key = val;
      } else if (key == StreamKeyType::THREAD_SUBSCRIPTIONS) {
        copy.thread_subscriptions_key = val;
      } else if (key == StreamKeyType::PROFILE_UPDATES) {
        copy.profile_updates_key = val;
      }
      return copy;
    }
  }
  throw std::invalid_argument("Unknown StreamKeyType");
}

StreamToken StreamToken::copy_and_replace(
    StreamKeyType key, std::int64_t new_value) const {
  return copy_and_replace(key, FieldValue(new_value));
}

StreamToken StreamToken::copy_and_replace(
    StreamKeyType key, const RoomStreamToken& new_value) const {
  return copy_and_replace(key, FieldValue(new_value));
}

StreamToken StreamToken::copy_and_replace(
    StreamKeyType key, const MultiWriterStreamToken& new_value) const {
  return copy_and_replace(key, FieldValue(new_value));
}

StreamToken StreamToken::copy_and_advance(
    StreamKeyType key, const FieldValue& new_value) const {
  if (key == StreamKeyType::ROOM) {
    if (!std::holds_alternative<RoomStreamToken>(new_value)) {
      throw std::invalid_argument("StreamKeyType::ROOM requires RoomStreamToken");
    }
    return copy_and_replace(
        StreamKeyType::ROOM,
        room_key.copy_and_advance(std::get<RoomStreamToken>(new_value)));
  }
  if (key == StreamKeyType::RECEIPT) {
    if (!std::holds_alternative<MultiWriterStreamToken>(new_value)) {
      throw std::invalid_argument(
          "StreamKeyType::RECEIPT requires MultiWriterStreamToken");
    }
    return copy_and_replace(
        StreamKeyType::RECEIPT,
        receipt_key.copy_and_advance(std::get<MultiWriterStreamToken>(new_value)));
  }
  if (key == StreamKeyType::DEVICE_LIST) {
    if (!std::holds_alternative<MultiWriterStreamToken>(new_value)) {
      throw std::invalid_argument(
          "StreamKeyType::DEVICE_LIST requires MultiWriterStreamToken");
    }
    return copy_and_replace(
        StreamKeyType::DEVICE_LIST,
        device_list_key.copy_and_advance(
            std::get<MultiWriterStreamToken>(new_value)));
  }
  if (key == StreamKeyType::QUARANTINED_MEDIA) {
    if (!std::holds_alternative<MultiWriterStreamToken>(new_value)) {
      throw std::invalid_argument(
          "StreamKeyType::QUARANTINED_MEDIA requires MultiWriterStreamToken");
    }
    return copy_and_replace(
        StreamKeyType::QUARANTINED_MEDIA,
        quarantined_media_key.copy_and_advance(
            std::get<MultiWriterStreamToken>(new_value)));
  }
  if (key == StreamKeyType::STICKY_EVENTS) {
    if (!std::holds_alternative<MultiWriterStreamToken>(new_value)) {
      throw std::invalid_argument(
          "StreamKeyType::STICKY_EVENTS requires MultiWriterStreamToken");
    }
    return copy_and_replace(
        StreamKeyType::STICKY_EVENTS,
        sticky_events_key.copy_and_advance(
            std::get<MultiWriterStreamToken>(new_value)));
  }

  if (!std::holds_alternative<std::int64_t>(new_value)) {
    throw std::invalid_argument("Integer stream key requires int64_t");
  }
  const std::int64_t new_id = std::get<std::int64_t>(new_value);
  const std::int64_t old_id = std::get<std::int64_t>(get_field(key));
  if (old_id < new_id) {
    return copy_and_replace(key, new_id);
  }
  return *this;
}

StreamToken StreamToken::copy_and_advance(
    StreamKeyType key, std::int64_t new_value) const {
  return copy_and_advance(key, FieldValue(new_value));
}

StreamToken StreamToken::copy_and_advance(
    StreamKeyType key, const RoomStreamToken& new_value) const {
  return copy_and_advance(key, FieldValue(new_value));
}

StreamToken StreamToken::copy_and_advance(
    StreamKeyType key, const MultiWriterStreamToken& new_value) const {
  return copy_and_advance(key, FieldValue(new_value));
}

std::vector<StreamKeyType> StreamToken::fields_strictly_after_token(
    const StreamToken& other_token) const {
  // Порядок полностью соответствует StreamKeyType (TYPING намеренно пропускается,
  // так как поток typing может сбрасываться).
  std::vector<StreamKeyType> after;
  if (!room_key.is_before_or_eq(other_token.room_key)) {
    after.push_back(StreamKeyType::ROOM);
  }
  if (presence_key > other_token.presence_key) {
    after.push_back(StreamKeyType::PRESENCE);
  }
  if (!receipt_key.is_before_or_eq(other_token.receipt_key)) {
    after.push_back(StreamKeyType::RECEIPT);
  }
  if (account_data_key > other_token.account_data_key) {
    after.push_back(StreamKeyType::ACCOUNT_DATA);
  }
  if (push_rules_key > other_token.push_rules_key) {
    after.push_back(StreamKeyType::PUSH_RULES);
  }
  if (to_device_key > other_token.to_device_key) {
    after.push_back(StreamKeyType::TO_DEVICE);
  }
  if (!device_list_key.is_before_or_eq(other_token.device_list_key)) {
    after.push_back(StreamKeyType::DEVICE_LIST);
  }
  if (un_partial_stated_rooms_key > other_token.un_partial_stated_rooms_key) {
    after.push_back(StreamKeyType::UN_PARTIAL_STATED_ROOMS);
  }
  if (thread_subscriptions_key > other_token.thread_subscriptions_key) {
    after.push_back(StreamKeyType::THREAD_SUBSCRIPTIONS);
  }
  if (!sticky_events_key.is_before_or_eq(other_token.sticky_events_key)) {
    after.push_back(StreamKeyType::STICKY_EVENTS);
  }
  if (!quarantined_media_key.is_before_or_eq(other_token.quarantined_media_key)) {
    after.push_back(StreamKeyType::QUARANTINED_MEDIA);
  }
  if (profile_updates_key > other_token.profile_updates_key) {
    after.push_back(StreamKeyType::PROFILE_UPDATES);
  }
  return after;
}

bool StreamToken::is_before_or_eq(const StreamToken& other_token) const {
  return room_key.is_before_or_eq(other_token.room_key) &&
         presence_key <= other_token.presence_key &&
         receipt_key.is_before_or_eq(other_token.receipt_key) &&
         account_data_key <= other_token.account_data_key &&
         push_rules_key <= other_token.push_rules_key &&
         to_device_key <= other_token.to_device_key &&
         device_list_key.is_before_or_eq(other_token.device_list_key) &&
         un_partial_stated_rooms_key <= other_token.un_partial_stated_rooms_key &&
         thread_subscriptions_key <= other_token.thread_subscriptions_key &&
         sticky_events_key.is_before_or_eq(other_token.sticky_events_key) &&
         quarantined_media_key.is_before_or_eq(other_token.quarantined_media_key) &&
         profile_updates_key <= other_token.profile_updates_key;
}

std::string StreamToken::debug_string() const {
  std::ostringstream oss;
  oss << "StreamToken(room: " << room_key.debug_string()
      << ", presence: " << presence_key
      << ", typing: " << typing_key
      << ", receipt: " << receipt_key.debug_string()
      << ", account_data: " << account_data_key
      << ", push_rules: " << push_rules_key
      << ", to_device: " << to_device_key
      << ", device_list: " << device_list_key.debug_string()
      << ", groups: " << groups_key
      << ", un_partial_stated_rooms: " << un_partial_stated_rooms_key
      << ", thread_subscriptions: " << thread_subscriptions_key
      << ", sticky_events: " << sticky_events_key.debug_string()
      << ", quarantined_media: " << quarantined_media_key.debug_string()
      << ", profile_updates: " << profile_updates_key << ")";
  return oss.str();
}

std::ostream& operator<<(std::ostream& os, const StreamToken& token) {
  return os << token.debug_string();
}

// ============================================================================
// SlidingSyncStreamToken
// ============================================================================

SlidingSyncStreamToken SlidingSyncStreamToken::from_string(
    const InstanceMapResolver& resolver, std::string_view str) {
  try {
    const std::size_t slash = str.find('/');
    if (slash == std::string_view::npos) {
      throw std::invalid_argument("Missing '/' in sliding sync stream token");
    }
    const auto conn_pos = parse_int64_strict(str.substr(0, slash));
    if (!conn_pos.has_value()) {
      throw std::invalid_argument("Invalid connection_position");
    }
    StreamToken token = StreamToken::from_string(resolver, str.substr(slash + 1));
    return SlidingSyncStreamToken(std::move(token), *conn_pos);
  } catch (const std::exception&) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid stream token");
  }
}

SlidingSyncStreamToken SlidingSyncStreamToken::from_string(std::string_view str) {
  return from_string(no_db_resolver(), str);
}

std::string SlidingSyncStreamToken::to_string(
    const InstanceMapResolver& resolver) const {
  return std::to_string(connection_position) + "/" + stream_token.to_string(resolver);
}

std::string SlidingSyncStreamToken::to_string() const {
  return to_string(no_db_resolver());
}

std::ostream& operator<<(std::ostream& os, const SlidingSyncStreamToken& token) {
  return os << token.connection_position << "/" << token.stream_token.debug_string();
}

// ============================================================================
// ThreadSubscriptionsToken
// ============================================================================

ThreadSubscriptionsToken ThreadSubscriptionsToken::from_string(std::string_view s) {
  if (!s.starts_with("ts")) {
    throw std::invalid_argument("thread subscription token must start with `ts`");
  }
  const auto id = parse_int64_strict(s.substr(2));
  if (!id.has_value()) {
    throw std::invalid_argument("Invalid thread subscription token stream_id");
  }
  return ThreadSubscriptionsToken(*id);
}

std::string ThreadSubscriptionsToken::to_string() const {
  return "ts" + std::to_string(stream_id);
}

std::ostream& operator<<(std::ostream& os, const ThreadSubscriptionsToken& token) {
  return os << token.to_string();
}

void to_json(pcp::Json& j, const ThreadSubscriptionsToken& token) {
  j = token.to_string();
}

void from_json(const pcp::Json& j, ThreadSubscriptionsToken& token) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Expected string for ThreadSubscriptionsToken",
        Codes::INVALID_PARAM);
  }
  token = ThreadSubscriptionsToken::from_string(j.get_ref<const std::string&>());
}

// ============================================================================
// PersistedPosition & PersistedEventPosition
// ============================================================================

bool PersistedPosition::persisted_after(
    const AbstractMultiWriterStreamToken& token) const {
  return token.get_stream_pos_for_instance(instance_name) < stream;
}

RoomStreamToken PersistedEventPosition::to_room_stream_token() const {
  return RoomStreamToken(stream);
}

// ============================================================================
// ReadReceiptType & ReadReceipt
// ============================================================================

std::string_view read_receipt_type_to_string(ReadReceiptType type) noexcept {
  switch (type) {
    case ReadReceiptType::READ:
      return pcp::api::ReceiptTypes::READ;
    case ReadReceiptType::READ_PRIVATE:
      return pcp::api::ReceiptTypes::READ_PRIVATE;
    case ReadReceiptType::FULLY_READ:
      return pcp::api::ReceiptTypes::FULLY_READ;
  }
  return "";
}

std::optional<ReadReceiptType> read_receipt_type_from_string(
    std::string_view value) noexcept {
  if (value == pcp::api::ReceiptTypes::READ) return ReadReceiptType::READ;
  if (value == pcp::api::ReceiptTypes::READ_PRIVATE) {
    return ReadReceiptType::READ_PRIVATE;
  }
  if (value == pcp::api::ReceiptTypes::FULLY_READ) {
    return ReadReceiptType::FULLY_READ;
  }
  return std::nullopt;
}

void to_json(pcp::Json& j, ReadReceiptType type) {
  j = std::string(read_receipt_type_to_string(type));
}

void from_json(const pcp::Json& j, ReadReceiptType& type) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Expected string for ReadReceiptType",
        Codes::INVALID_PARAM);
  }
  const auto parsed = read_receipt_type_from_string(j.get_ref<const std::string&>());
  if (!parsed.has_value()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Unknown read receipt type: " + j.get_ref<const std::string&>(),
        Codes::INVALID_PARAM);
  }
  type = *parsed;
}

std::optional<ReadReceiptType> ReadReceipt::parsed_receipt_type() const noexcept {
  return read_receipt_type_from_string(receipt_type);
}

pcp::Json ReadReceipt::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["room_id"] = room_id;
  j["receipt_type"] = receipt_type;
  j["user_id"] = user_id;
  j["event_ids"] = event_ids;
  if (thread_id.has_value()) {
    j["thread_id"] = *thread_id;
  } else {
    j["thread_id"] = nullptr;
  }
  j["data"] = data;
  return j;
}

ReadReceipt ReadReceipt::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "ReadReceipt must be a JSON object",
        Codes::INVALID_PARAM);
  }
  ReadReceipt r;
  r.room_id = j.at("room_id").get<std::string>();
  r.receipt_type = j.at("receipt_type").get<std::string>();
  r.user_id = j.at("user_id").get<std::string>();
  r.event_ids = j.at("event_ids").get<std::vector<std::string>>();
  if (auto it = j.find("thread_id"); it != j.end() && !it->is_null()) {
    r.thread_id = it->get<std::string>();
  }
  if (auto it = j.find("data"); it != j.end()) {
    r.data = *it;
  } else {
    r.data = pcp::Json::object();
  }
  return r;
}

void to_json(pcp::Json& j, const ReadReceipt& receipt) {
  j = receipt.to_json();
}

void from_json(const pcp::Json& j, ReadReceipt& receipt) {
  receipt = ReadReceipt::from_json(j);
}

// ============================================================================
// DeviceListUpdates & VerifyKeyData
// ============================================================================

pcp::Json DeviceListUpdates::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["changed"] = std::vector<std::string>(changed.begin(), changed.end());
  j["left"] = std::vector<std::string>(left.begin(), left.end());
  return j;
}

DeviceListUpdates DeviceListUpdates::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "DeviceListUpdates must be a JSON object",
        Codes::INVALID_PARAM);
  }
  DeviceListUpdates u;
  if (auto it = j.find("changed"); it != j.end() && !it->is_null()) {
    for (const auto& s : *it) {
      u.changed.insert(s.get<std::string>());
    }
  }
  if (auto it = j.find("left"); it != j.end() && !it->is_null()) {
    for (const auto& s : *it) {
      u.left.insert(s.get<std::string>());
    }
  }
  return u;
}

void to_json(pcp::Json& j, const DeviceListUpdates& updates) {
  j = updates.to_json();
}

void from_json(const pcp::Json& j, DeviceListUpdates& updates) {
  updates = DeviceListUpdates::from_json(j);
}

std::pair<std::string, VerifyKeyData> get_verify_key_from_cross_signing_key(
    const pcp::Json& key_info) {
  if (!key_info.is_object() || !key_info.contains("keys") ||
      !key_info["keys"].is_object()) {
    throw std::invalid_argument("Invalid key");
  }
  const auto& keys = key_info["keys"];
  if (keys.size() != 1) {
    throw std::invalid_argument("Invalid key");
  }

  const auto it = keys.begin();
  const std::string key_id = it.key();
  if (!it.value().is_string()) {
    throw std::invalid_argument("Invalid key");
  }
  const std::string& key_b64 = it.value().get_ref<const std::string&>();

  const std::size_t colon = key_id.find(':');
  if (colon == std::string::npos || colon == 0 || colon + 1 >= key_id.size()) {
    throw std::invalid_argument("Invalid key");
  }

  std::vector<std::uint8_t> decoded;
  try {
    decoded = pcp::util::b64decode_unpadded(key_b64);
  } catch (const std::exception&) {
    throw std::invalid_argument("Invalid key");
  }

  const std::string alg = key_id.substr(0, colon);
  const std::string version = key_id.substr(colon + 1);
  if (alg == pcp::api::DeviceKeyAlgorithms::ED25519 && decoded.size() != 32) {
    throw std::invalid_argument("Invalid key");
  }

  VerifyKeyData vk{
      .key_id = key_id,
      .alg = alg,
      .version = version,
      .key_bytes = std::move(decoded),
  };
  return {key_id, std::move(vk)};
}

// ============================================================================
// UserInfo, UserProfile, RetentionPolicy, TaskStatus, ScheduledTask
// ============================================================================

pcp::Json UserInfo::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["user_id"] = user_id.to_string();
  j["appservice_id"] =
      appservice_id.has_value() ? pcp::Json(*appservice_id) : pcp::Json(nullptr);
  j["consent_server_notice_sent"] = consent_server_notice_sent.has_value()
                                        ? pcp::Json(*consent_server_notice_sent)
                                        : pcp::Json(nullptr);
  j["consent_version"] = consent_version.has_value()
                             ? pcp::Json(*consent_version)
                             : pcp::Json(nullptr);
  j["consent_ts"] =
      consent_ts.has_value() ? pcp::Json(*consent_ts) : pcp::Json(nullptr);
  j["user_type"] =
      user_type.has_value() ? pcp::Json(*user_type) : pcp::Json(nullptr);
  j["creation_ts"] = creation_ts;
  j["is_admin"] = is_admin;
  j["is_deactivated"] = is_deactivated;
  j["is_guest"] = is_guest;
  j["is_shadow_banned"] = is_shadow_banned;
  j["approved"] = approved;
  j["locked"] = locked;
  j["suspended"] = suspended;
  return j;
}

UserInfo UserInfo::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "UserInfo must be a JSON object",
        Codes::INVALID_PARAM);
  }
  UserInfo info;
  info.user_id = UserID::from_string(j.at("user_id").get<std::string>());
  if (auto it = j.find("appservice_id"); it != j.end() && !it->is_null()) {
    info.appservice_id = extract_strict_int64(*it, "appservice_id");
  }
  if (auto it = j.find("consent_server_notice_sent");
      it != j.end() && !it->is_null()) {
    info.consent_server_notice_sent = it->get<std::string>();
  }
  if (auto it = j.find("consent_version"); it != j.end() && !it->is_null()) {
    info.consent_version = it->get<std::string>();
  }
  if (auto it = j.find("consent_ts"); it != j.end() && !it->is_null()) {
    info.consent_ts = extract_strict_int64(*it, "consent_ts");
  }
  if (auto it = j.find("user_type"); it != j.end() && !it->is_null()) {
    info.user_type = it->get<std::string>();
  }
  info.creation_ts = extract_strict_int64(j.at("creation_ts"), "creation_ts");
  info.is_admin = extract_truthy_bool(j.at("is_admin"), "is_admin");
  info.is_deactivated =
      extract_truthy_bool(j.at("is_deactivated"), "is_deactivated");
  info.is_guest = extract_truthy_bool(j.at("is_guest"), "is_guest");
  info.is_shadow_banned =
      extract_truthy_bool(j.at("is_shadow_banned"), "is_shadow_banned");
  info.approved = extract_truthy_bool(j.at("approved"), "approved");
  info.locked = extract_truthy_bool(j.at("locked"), "locked");
  info.suspended = extract_truthy_bool(j.at("suspended"), "suspended");
  return info;
}

void to_json(pcp::Json& j, const UserInfo& info) {
  j = info.to_json();
}

void from_json(const pcp::Json& j, UserInfo& info) {
  info = UserInfo::from_json(j);
}

pcp::Json UserProfile::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["user_id"] = user_id;
  j["display_name"] =
      display_name.has_value() ? pcp::Json(*display_name) : pcp::Json(nullptr);
  j["avatar_url"] =
      avatar_url.has_value() ? pcp::Json(*avatar_url) : pcp::Json(nullptr);
  return j;
}

UserProfile UserProfile::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "UserProfile must be a JSON object",
        Codes::INVALID_PARAM);
  }
  UserProfile p;
  p.user_id = j.at("user_id").get<std::string>();
  if (auto it = j.find("display_name"); it != j.end() && !it->is_null()) {
    p.display_name = it->get<std::string>();
  }
  if (auto it = j.find("avatar_url"); it != j.end() && !it->is_null()) {
    p.avatar_url = it->get<std::string>();
  }
  return p;
}

void to_json(pcp::Json& j, const UserProfile& profile) {
  j = profile.to_json();
}

void from_json(const pcp::Json& j, UserProfile& profile) {
  profile = UserProfile::from_json(j);
}

pcp::Json RetentionPolicy::to_json() const {
  pcp::Json j = pcp::Json::object();
  if (min_lifetime.has_value()) {
    j["min_lifetime"] = *min_lifetime;
  } else {
    j["min_lifetime"] = nullptr;
  }
  if (max_lifetime.has_value()) {
    j["max_lifetime"] = *max_lifetime;
  } else {
    j["max_lifetime"] = nullptr;
  }
  return j;
}

RetentionPolicy RetentionPolicy::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "RetentionPolicy must be a JSON object",
        Codes::INVALID_PARAM);
  }
  RetentionPolicy policy;
  if (auto it = j.find("min_lifetime"); it != j.end() && !it->is_null()) {
    policy.min_lifetime = extract_strict_int64(*it, "min_lifetime");
  }
  if (auto it = j.find("max_lifetime"); it != j.end() && !it->is_null()) {
    policy.max_lifetime = extract_strict_int64(*it, "max_lifetime");
  }
  return policy;
}

void to_json(pcp::Json& j, const RetentionPolicy& policy) {
  j = policy.to_json();
}

void from_json(const pcp::Json& j, RetentionPolicy& policy) {
  policy = RetentionPolicy::from_json(j);
}

std::string_view task_status_to_string(TaskStatus status) noexcept {
  switch (status) {
    case TaskStatus::SCHEDULED:
      return "scheduled";
    case TaskStatus::ACTIVE:
      return "active";
    case TaskStatus::COMPLETE:
      return "complete";
    case TaskStatus::FAILED:
      return "failed";
    case TaskStatus::CANCELLED:
      return "cancelled";
  }
  return "";
}

std::optional<TaskStatus> task_status_from_string(
    std::string_view value) noexcept {
  if (value == "scheduled") return TaskStatus::SCHEDULED;
  if (value == "active") return TaskStatus::ACTIVE;
  if (value == "complete") return TaskStatus::COMPLETE;
  if (value == "failed") return TaskStatus::FAILED;
  if (value == "cancelled") return TaskStatus::CANCELLED;
  return std::nullopt;
}

void to_json(pcp::Json& j, TaskStatus status) {
  j = std::string(task_status_to_string(status));
}

void from_json(const pcp::Json& j, TaskStatus& status) {
  if (!j.is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Expected string for TaskStatus",
        Codes::INVALID_PARAM);
  }
  const auto parsed = task_status_from_string(j.get_ref<const std::string&>());
  if (!parsed.has_value()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Unknown TaskStatus: " + j.get_ref<const std::string&>(),
        Codes::INVALID_PARAM);
  }
  status = *parsed;
}

pcp::Json ScheduledTask::to_json() const {
  pcp::Json j = pcp::Json::object();
  j["id"] = id;
  j["action"] = action;
  j["status"] = std::string(task_status_to_string(status));
  j["timestamp"] = timestamp;
  j["resource_id"] =
      resource_id.has_value() ? pcp::Json(*resource_id) : pcp::Json(nullptr);
  j["params"] = params.has_value() ? *params : pcp::Json(nullptr);
  j["result"] = result.has_value() ? *result : pcp::Json(nullptr);
  j["error"] = error.has_value() ? pcp::Json(*error) : pcp::Json(nullptr);
  return j;
}

ScheduledTask ScheduledTask::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "ScheduledTask must be a JSON object",
        Codes::INVALID_PARAM);
  }
  ScheduledTask task;
  task.id = j.at("id").get<std::string>();
  task.action = j.at("action").get<std::string>();
  pcp::types::from_json(j.at("status"), task.status);
  task.timestamp = extract_strict_int64(j.at("timestamp"), "timestamp");
  if (auto it = j.find("resource_id"); it != j.end() && !it->is_null()) {
    task.resource_id = it->get<std::string>();
  }
  if (auto it = j.find("params"); it != j.end() && !it->is_null()) {
    task.params = *it;
  }
  if (auto it = j.find("result"); it != j.end() && !it->is_null()) {
    task.result = *it;
  }
  if (auto it = j.find("error"); it != j.end() && !it->is_null()) {
    task.error = it->get<std::string>();
  }
  return task;
}

void to_json(pcp::Json& j, const ScheduledTask& task) {
  j = task.to_json();
}

void from_json(const pcp::Json& j, ScheduledTask& task) {
  task = ScheduledTask::from_json(j);
}

}  // namespace pcp::types

// ============================================================================
// Специализации std::hash
// ============================================================================

namespace std {

namespace {

void pcp_hash_combine(std::size_t& seed, std::size_t value) noexcept {
  seed ^= value + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2);
}

std::size_t hash_instance_map(
    const std::map<std::string, std::int64_t>& m) noexcept {
  std::size_t h = m.size();
  for (const auto& [k, v] : m) {
    pcp_hash_combine(h, std::hash<std::string>{}(k));
    pcp_hash_combine(h, std::hash<std::int64_t>{}(v));
  }
  return h;
}

}  // namespace

std::size_t hash<pcp::types::UserID>::operator()(
    const pcp::types::UserID& id) const noexcept {
  std::size_t h = std::hash<std::string>{}(id.localpart);
  pcp_hash_combine(h, std::hash<std::string>{}(id.domain));
  return h;
}

std::size_t hash<pcp::types::RoomAlias>::operator()(
    const pcp::types::RoomAlias& alias) const noexcept {
  std::size_t h = std::hash<std::string>{}(alias.localpart);
  pcp_hash_combine(h, std::hash<std::string>{}(alias.domain));
  return h;
}

std::size_t hash<pcp::types::RoomIdWithDomain>::operator()(
    const pcp::types::RoomIdWithDomain& id) const noexcept {
  std::size_t h = std::hash<std::string>{}(id.localpart);
  pcp_hash_combine(h, std::hash<std::string>{}(id.domain));
  return h;
}

std::size_t hash<pcp::types::RoomID>::operator()(
    const pcp::types::RoomID& id) const noexcept {
  return std::hash<std::string>{}(id.to_string());
}

std::size_t hash<pcp::types::EventID>::operator()(
    const pcp::types::EventID& id) const noexcept {
  std::size_t h = std::hash<std::string>{}(id.localpart);
  pcp_hash_combine(h, std::hash<std::string>{}(id.domain));
  return h;
}

std::size_t hash<pcp::types::OpaqueIdentifier>::operator()(
    const pcp::types::OpaqueIdentifier& id) const noexcept {
  return std::hash<std::string>{}(id.value());
}

std::size_t hash<pcp::types::ThirdPartyInstanceID>::operator()(
    const pcp::types::ThirdPartyInstanceID& id) const noexcept {
  std::size_t h = 0;
  pcp_hash_combine(h, std::hash<bool>{}(id.appservice_id.has_value()));
  if (id.appservice_id.has_value()) {
    pcp_hash_combine(h, std::hash<std::string>{}(*id.appservice_id));
  }
  pcp_hash_combine(h, std::hash<bool>{}(id.network_id.has_value()));
  if (id.network_id.has_value()) {
    pcp_hash_combine(h, std::hash<std::string>{}(*id.network_id));
  }
  return h;
}

std::size_t hash<pcp::types::RoomStreamToken>::operator()(
    const pcp::types::RoomStreamToken& token) const noexcept {
  std::size_t h = std::hash<std::int64_t>{}(token.stream);
  pcp_hash_combine(h, std::hash<bool>{}(token.topological.has_value()));
  if (token.topological.has_value()) {
    pcp_hash_combine(h, std::hash<std::int64_t>{}(*token.topological));
  }
  pcp_hash_combine(h, hash_instance_map(token.instance_map));
  return h;
}

std::size_t hash<pcp::types::UnresolvedMultiWriterStreamToken>::operator()(
    const pcp::types::UnresolvedMultiWriterStreamToken& token) const noexcept {
  std::size_t h = std::hash<std::int64_t>{}(token.stream);
  for (const auto& [k, v] : token.instance_id_to_stream_pos) {
    pcp_hash_combine(h, std::hash<std::int64_t>{}(k));
    pcp_hash_combine(h, std::hash<std::int64_t>{}(v));
  }
  return h;
}

std::size_t hash<pcp::types::MultiWriterStreamToken>::operator()(
    const pcp::types::MultiWriterStreamToken& token) const noexcept {
  std::size_t h = std::hash<std::int64_t>{}(token.stream);
  pcp_hash_combine(h, hash_instance_map(token.instance_map));
  return h;
}

std::size_t hash<pcp::types::StreamToken>::operator()(
    const pcp::types::StreamToken& token) const noexcept {
  std::size_t h = std::hash<pcp::types::RoomStreamToken>{}(token.room_key);
  pcp_hash_combine(h, std::hash<std::int64_t>{}(token.presence_key));
  pcp_hash_combine(h, std::hash<std::int64_t>{}(token.typing_key));
  pcp_hash_combine(
      h, std::hash<pcp::types::MultiWriterStreamToken>{}(token.receipt_key));
  pcp_hash_combine(h, std::hash<std::int64_t>{}(token.account_data_key));
  pcp_hash_combine(h, std::hash<std::int64_t>{}(token.push_rules_key));
  pcp_hash_combine(h, std::hash<std::int64_t>{}(token.to_device_key));
  pcp_hash_combine(
      h, std::hash<pcp::types::MultiWriterStreamToken>{}(token.device_list_key));
  pcp_hash_combine(h, std::hash<std::int64_t>{}(token.groups_key));
  pcp_hash_combine(
      h, std::hash<std::int64_t>{}(token.un_partial_stated_rooms_key));
  pcp_hash_combine(
      h, std::hash<std::int64_t>{}(token.thread_subscriptions_key));
  pcp_hash_combine(
      h, std::hash<pcp::types::MultiWriterStreamToken>{}(token.sticky_events_key));
  pcp_hash_combine(
      h,
      std::hash<pcp::types::MultiWriterStreamToken>{}(token.quarantined_media_key));
  pcp_hash_combine(h, std::hash<std::int64_t>{}(token.profile_updates_key));
  return h;
}

std::size_t hash<pcp::types::SlidingSyncStreamToken>::operator()(
    const pcp::types::SlidingSyncStreamToken& token) const noexcept {
  std::size_t h = std::hash<pcp::types::StreamToken>{}(token.stream_token);
  pcp_hash_combine(h, std::hash<std::int64_t>{}(token.connection_position));
  return h;
}

std::size_t hash<pcp::types::ThreadSubscriptionsToken>::operator()(
    const pcp::types::ThreadSubscriptionsToken& token) const noexcept {
  return std::hash<std::int64_t>{}(token.stream_id);
}

std::size_t hash<pcp::types::PersistedPosition>::operator()(
    const pcp::types::PersistedPosition& pos) const noexcept {
  std::size_t h = std::hash<std::string>{}(pos.instance_name);
  pcp_hash_combine(h, std::hash<std::int64_t>{}(pos.stream));
  return h;
}

std::size_t hash<pcp::types::PersistedEventPosition>::operator()(
    const pcp::types::PersistedEventPosition& pos) const noexcept {
  return std::hash<pcp::types::PersistedPosition>{}(pos);
}

}  // namespace std
