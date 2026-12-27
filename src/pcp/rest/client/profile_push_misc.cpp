#include "pcp/rest/client/profile_push_misc.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/appservice/appservice.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/discovery.hpp"
#include "pcp/handlers/profile_account_data.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/matrixfederationclient.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/media/media_repository.hpp"
#include "pcp/media/media_storage.hpp"
#include "pcp/media/thumbnailer.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/base_rules.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/rest/client/e2ee_devices.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/macaroons.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <exception>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <typeinfo>
#include <unordered_set>
#include <variant>
#include <vector>

namespace pcp::rest::client {

namespace {

using pcp::api::AuthError;
using pcp::api::CodeMessageException;
using pcp::api::Codes;
using pcp::api::HttpResponseException;
using pcp::api::HttpStatus;
using pcp::api::NotFoundError;
using pcp::api::ProfileFields;
using pcp::api::RatelimitRequester;
using pcp::api::StoreError;
using pcp::api::SynapseError;
using pcp::api::ThirdPartyEntityKind;
using pcp::api::UnrecognizedRequestError;
using pcp::handlers::InvalidRuleException;
using pcp::handlers::RuleSpec;
using pcp::storage::InconsistentRuleException;
using pcp::storage::RuleNotFoundException;
using pcp::storage::main::ExperimentalFeature;
using pcp::types::OpaqueIdentifier;
using pcp::types::Requester;
using pcp::types::RoomAlias;
using pcp::types::UserID;

// ============================================================================
// Общие вспомогательные функции аутентификации, парсинга и HTTP
// ============================================================================

Requester to_types_requester(const pcp::api::AuthRequester& ar) {
  pcp::types::StrCollection scope_vec(ar.scope.begin(), ar.scope.end());
  std::optional<std::string> auth_entity;
  if (!ar.authenticated_entity.empty()) {
    auth_entity = ar.authenticated_entity;
  }
  return pcp::types::create_requester(
      ar.user_id, ar.access_token_id, ar.is_guest, scope_vec, ar.shadow_banned,
      ar.device_id, ar.app_service_id, std::move(auth_entity));
}

RatelimitRequester to_ratelimit_requester(const Requester& req) {
  return RatelimitRequester{
      req.user_id, req.authenticated_entity, req.app_service_id};
}

std::pair<pcp::api::AuthRequester, Requester> authenticate_request_with_auth(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request,
    bool allow_guest = false,
    bool allow_expired = false,
    bool allow_locked = false) {
  auto auth_req = request.to_auth_http_request();
  const auto auth_requester =
      auth.get_user_by_req(auth_req, allow_guest, allow_expired, allow_locked);
  auto req = to_types_requester(auth_requester);
  if (std::holds_alternative<std::monostate>(request.get_requester())) {
    request.set_requester(req);
  }
  return {auth_requester, std::move(req)};
}

Requester authenticate_request(pcp::api::BaseAuth& auth,
                               pcp::http::SynapseRequest& request,
                               bool allow_guest = false,
                               bool allow_expired = false,
                               bool allow_locked = false) {
  return authenticate_request_with_auth(
             auth, request, allow_guest, allow_expired, allow_locked)
      .second;
}

std::optional<Requester> authenticate_optional_request(
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request,
    bool allow_guest = false,
    bool allow_expired = false,
    bool allow_locked = false) {
  auto auth_req = request.to_auth_http_request();
  const auto opt_auth_requester = auth.get_optional_user_by_req(
      auth_req, allow_guest, allow_expired, allow_locked);
  if (!opt_auth_requester.has_value()) {
    return std::nullopt;
  }
  auto req = to_types_requester(*opt_auth_requester);
  if (std::holds_alternative<std::monostate>(request.get_requester())) {
    request.set_requester(req);
  }
  return req;
}

std::string capture_or_empty(const pcp::http::SynapseRequest& request,
                             const std::string& key) {
  const auto it = request.path_captures.find(key);
  if (it == request.path_captures.end()) {
    return {};
  }
  return it->second;
}

std::optional<std::string> capture_optional(
    const pcp::http::SynapseRequest& request,
    const std::string& key) {
  const auto it = request.path_captures.find(key);
  if (it == request.path_captures.end() || it->second.empty()) {
    return std::nullopt;
  }
  return it->second;
}

std::string trim_ascii_ows(std::string_view s) {
  std::size_t start = 0;
  while (start < s.size() &&
         (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' ||
          s[start] == '\n')) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start &&
         (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' ||
          s[end - 1] == '\n')) {
    --end;
  }
  return std::string(s.substr(start, end - start));
}

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (unsigned char ch : s) {
    out.push_back(static_cast<char>(std::tolower(ch)));
  }
  return out;
}

// Экранирует строку для безопасного включения в регулярное выражение (аналог Python re.escape).
std::string regex_escape(std::string_view s) {
  static constexpr std::string_view kSpecial = R"(\.^$|()[]{}*+?)";
  std::string out;
  out.reserve(s.size() * 2);
  for (char c : s) {
    if (kSpecial.find(c) != std::string_view::npos) {
      out.push_back('\\');
    }
    out.push_back(c);
  }
  return out;
}

// Проверяет, что строка является корректной последовательностью UTF-8.
bool is_valid_utf8(std::string_view data) noexcept {
  std::size_t i = 0;
  const std::size_t n = data.size();
  while (i < n) {
    const unsigned char c = static_cast<unsigned char>(data[i]);
    if (c <= 0x7F) {
      ++i;
    } else if (c >= 0xC2 && c <= 0xDF) {
      if (i + 1 >= n) {
        return false;
      }
      const unsigned char c1 = static_cast<unsigned char>(data[i + 1]);
      if ((c1 & 0xC0) != 0x80) {
        return false;
      }
      i += 2;
    } else if (c >= 0xE0 && c <= 0xEF) {
      if (i + 2 >= n) {
        return false;
      }
      const unsigned char c1 = static_cast<unsigned char>(data[i + 1]);
      const unsigned char c2 = static_cast<unsigned char>(data[i + 2]);
      if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80) {
        return false;
      }
      if (c == 0xE0 && c1 < 0xA0) {
        return false;
      }
      if (c == 0xED && c1 >= 0xA0) {
        return false;
      }
      i += 3;
    } else if (c >= 0xF0 && c <= 0xF4) {
      if (i + 3 >= n) {
        return false;
      }
      const unsigned char c1 = static_cast<unsigned char>(data[i + 1]);
      const unsigned char c2 = static_cast<unsigned char>(data[i + 2]);
      const unsigned char c3 = static_cast<unsigned char>(data[i + 3]);
      if ((c1 & 0xC0) != 0x80 || (c2 & 0xC0) != 0x80 || (c3 & 0xC0) != 0x80) {
        return false;
      }
      if (c == 0xF0 && c1 < 0x90) {
        return false;
      }
      if (c == 0xF4 && c1 > 0x8F) {
        return false;
      }
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

// Стандартное кодирование Base64 с дополнением '=' (требуется для TURN REST API).
std::string b64encode_padded(const std::uint8_t* data, std::size_t len) {
  std::string encoded = pcp::util::b64encode_unpadded(data, len);
  const std::size_t rem = encoded.size() % 4;
  if (rem != 0) {
    encoded.append(4 - rem, '=');
  }
  return encoded;
}

// ============================================================================
// Хелперы профилей (synapse/rest/client/profile.py)
// ============================================================================

bool read_propagate(const pcp::HomeServer& hs,
                    const pcp::http::SynapseRequest& request) {
  bool propagate = true;
  if (hs.get_config().experimental.msc4069_profile_inhibit_propagation) {
    if (request.has_arg("org.matrix.msc4069.propagate")) {
      propagate = pcp::http::parse_boolean_or(
          request, "org.matrix.msc4069.propagate", false);
    }
  }
  return propagate;
}

std::optional<Requester> auth_and_ratelimit_profile_lookup(
    pcp::HomeServer& hs,
    pcp::api::BaseAuth& auth,
    pcp::http::SynapseRequest& request) {
  std::optional<Requester> requester;
  if (hs.get_config().server.require_auth_for_profile_requests) {
    requester = authenticate_request(auth, request, /*allow_guest=*/false);
  } else {
    requester =
        authenticate_optional_request(auth, request, /*allow_guest=*/true);
  }

  auto limiter = hs.get_profile_lookup_ratelimiter();
  if (requester.has_value()) {
    limiter->ratelimit(to_ratelimit_requester(*requester), std::nullopt);
  } else {
    limiter->ratelimit(std::nullopt, request.get_client_ip());
  }
  return requester;
}

void validate_profile_field_name_path(std::string_view field_name) {
  if (field_name.empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Field name too short",
                       Codes::INVALID_PARAM);
  }
  if (field_name.size() > pcp::handlers::MAX_CUSTOM_FIELD_LEN) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Field name too long",
                       Codes::KEY_TOO_LARGE);
  }
  if (!pcp::util::is_namedspaced_grammar(field_name)) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Field name does not follow Common Namespaced Identifier Grammar",
        Codes::INVALID_PARAM);
  }
}

// ============================================================================
// Хелперы каталога комнат (synapse/rest/client/directory.py)
// ============================================================================

std::string parse_directory_visibility_body(
    const pcp::http::SynapseRequest& request) {
  const pcp::Json content = pcp::http::parse_json_object_from_request(request);
  if (!content.contains("visibility")) {
    return "public";
  }
  const auto& vis = content["visibility"];
  if (!vis.is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "'visibility' must be 'public' or 'private'",
                       Codes::BAD_JSON);
  }
  const std::string val = vis.get<std::string>();
  if (val != "public" && val != "private") {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "'visibility' must be 'public' or 'private'",
                       Codes::BAD_JSON);
  }
  return val;
}

// ============================================================================
// Хелперы push-правил (synapse/rest/client/push_rule.py)
// ============================================================================

// Разбиение строки по '/' в точности по семантике Python str.split("/").
std::vector<std::string> split_path_python(std::string_view path) {
  std::vector<std::string> parts;
  std::size_t pos = 0;
  while (true) {
    const std::size_t slash = path.find('/', pos);
    if (slash == std::string_view::npos) {
      parts.emplace_back(path.substr(pos));
      break;
    }
    parts.emplace_back(path.substr(pos, slash - pos));
    pos = slash + 1;
  }
  return parts;
}

RuleSpec rule_spec_from_path(const std::vector<std::string>& path) {
  if (path.size() < 2) {
    throw UnrecognizedRequestError();
  }
  if (path[0] != "pushrules") {
    throw UnrecognizedRequestError();
  }

  const std::string& scope = path[1];
  if (scope != "global") {
    throw UnrecognizedRequestError();
  }

  if (path.size() <= 2) {
    throw UnrecognizedRequestError();
  }

  const std::string& template_name = path[2];

  if (path.size() <= 3 || path[3].empty()) {
    throw UnrecognizedRequestError();
  }

  const std::string& rule_id = path[3];

  std::string attr;
  if (path.size() > 4 && !path[4].empty()) {
    attr = path[4];
  }

  return RuleSpec{scope, template_name, rule_id, std::move(attr)};
}

std::int32_t priority_class_from_spec(const RuleSpec& spec) {
  const auto& pcm = pcp::push::priority_class_map();
  const auto it = pcm.find(spec.template_name);
  if (it == pcm.end()) {
    throw InvalidRuleException("Unknown template: " + spec.template_name);
  }
  return it->second;
}

std::pair<std::vector<pcp::Json>, std::vector<pcp::Json>>
rule_tuple_from_request_object(const std::string& rule_template,
                               const std::string& rule_id,
                               const pcp::Json& req_obj) {
  if (rule_template == "postcontent") {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "user-defined rules using `postcontent` are not accepted",
        Codes::INVALID_PARAM);
  }

  if (!req_obj.is_object()) {
    throw InvalidRuleException("Content must be a JSON object");
  }

  std::vector<pcp::Json> conditions;
  if (rule_template == "override" || rule_template == "underride") {
    if (!req_obj.contains("conditions")) {
      throw InvalidRuleException("Missing 'conditions'");
    }
    const auto& conds_json = req_obj["conditions"];
    if (!conds_json.is_array()) {
      throw InvalidRuleException("'conditions' must be a list");
    }
    conditions.reserve(conds_json.size());
    for (const auto& c : conds_json) {
      if (!c.is_object() || !c.contains("kind")) {
        throw InvalidRuleException("Condition without 'kind'");
      }
      conditions.push_back(c);
    }
  } else if (rule_template == "room") {
    conditions.push_back(pcp::Json{
        {"kind", "event_match"},
        {"key", "room_id"},
        {"pattern", rule_id},
    });
  } else if (rule_template == "sender") {
    conditions.push_back(pcp::Json{
        {"kind", "event_match"},
        {"key", "user_id"},
        {"pattern", rule_id},
    });
  } else if (rule_template == "content") {
    if (!req_obj.contains("pattern")) {
      throw InvalidRuleException("Content rule missing 'pattern'");
    }
    conditions.push_back(pcp::Json{
        {"kind", "event_match"},
        {"key", "content.body"},
        {"pattern", req_obj["pattern"]},
    });
  } else {
    throw InvalidRuleException("Unknown rule template: " + rule_template);
  }

  if (!req_obj.contains("actions")) {
    throw InvalidRuleException("No actions found");
  }
  const auto& actions_json = req_obj["actions"];
  if (!actions_json.is_array()) {
    throw InvalidRuleException("Actions must be a list");
  }

  std::vector<pcp::Json> actions;
  actions.reserve(actions_json.size());
  for (const auto& a : actions_json) {
    actions.push_back(a);
  }

  pcp::handlers::check_actions(actions);
  return {std::move(conditions), std::move(actions)};
}

pcp::Json filter_ruleset_with_path(const pcp::Json& ruleset,
                                   const std::vector<std::string>& path) {
  if (path.empty()) {
    throw UnrecognizedRequestError(
        PushRuleRestServlet::SLIGHTLY_PEDANTIC_TRAILING_SLASH_ERROR);
  }
  if (path[0].empty()) {
    return ruleset;
  }

  const std::string& template_kind = path[0];
  if (!ruleset.is_object() || !ruleset.contains(template_kind)) {
    throw UnrecognizedRequestError();
  }

  if (path.size() == 1) {
    throw UnrecognizedRequestError(
        PushRuleRestServlet::SLIGHTLY_PEDANTIC_TRAILING_SLASH_ERROR);
  }
  if (path[1].empty()) {
    return ruleset[template_kind];
  }

  const std::string& rule_id = path[1];
  const pcp::Json* the_rule = nullptr;
  const auto& kind_rules = ruleset[template_kind];
  if (kind_rules.is_array()) {
    for (const auto& r : kind_rules) {
      if (r.is_object() && r.contains("rule_id") && r["rule_id"].is_string() &&
          r["rule_id"].get<std::string>() == rule_id) {
        the_rule = &r;
      }
    }
  }
  if (the_rule == nullptr) {
    throw NotFoundError();
  }

  if (path.size() == 2) {
    return *the_rule;
  }

  const std::string& attr = path[2];
  if (the_rule->contains(attr)) {
    return pcp::Json{{attr, (*the_rule)[attr]}};
  }
  throw UnrecognizedRequestError();
}

// ============================================================================
// Хелперы ULID, HTTP-дат и ETag/If-Match/If-None-Match для Rendezvous
// ============================================================================

inline constexpr std::string_view CROCKFORD_ALPHABET =
    "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

// Генерирует канонический 26-символьный ULID (48 бит мс + 80 бит CSPRNG).
std::string generate_ulid(std::int64_t now_ms) {
  const std::uint64_t ts =
      now_ms < 0 ? 0ULL : static_cast<std::uint64_t>(now_ms);
  const auto rand_bytes = pcp::util::random_bytes(10);

  // Упаковываем 128-битный ULID в 16 байт big-endian: 6 байт времени + 10 байт случайных.
  std::array<std::uint8_t, 16> raw{};
  raw[0] = static_cast<std::uint8_t>((ts >> 40) & 0xFFU);
  raw[1] = static_cast<std::uint8_t>((ts >> 32) & 0xFFU);
  raw[2] = static_cast<std::uint8_t>((ts >> 24) & 0xFFU);
  raw[3] = static_cast<std::uint8_t>((ts >> 16) & 0xFFU);
  raw[4] = static_cast<std::uint8_t>((ts >> 8) & 0xFFU);
  raw[5] = static_cast<std::uint8_t>(ts & 0xFFU);
  for (std::size_t i = 0; i < 10; ++i) {
    raw[6 + i] = rand_bytes[i];
  }

  // Кодируем 128 бит в 26 символов Crockford Base32 (2 старших бита дополнены нулями).
  std::string out(26, '0');
  // Первые 10 символов — 48-битная метка времени.
  out[0] = CROCKFORD_ALPHABET[(raw[0] & 0xE0U) >> 5];
  out[1] = CROCKFORD_ALPHABET[raw[0] & 0x1FU];
  out[2] = CROCKFORD_ALPHABET[(raw[1] & 0xF8U) >> 3];
  out[3] = CROCKFORD_ALPHABET[((raw[1] & 0x07U) << 2) | ((raw[2] & 0xC0U) >> 6)];
  out[4] = CROCKFORD_ALPHABET[(raw[2] & 0x3EU) >> 1];
  out[5] = CROCKFORD_ALPHABET[((raw[2] & 0x01U) << 4) | ((raw[3] & 0xF0U) >> 4)];
  out[6] = CROCKFORD_ALPHABET[((raw[3] & 0x0FU) << 1) | ((raw[4] & 0x80U) >> 7)];
  out[7] = CROCKFORD_ALPHABET[(raw[4] & 0x7CU) >> 2];
  out[8] = CROCKFORD_ALPHABET[((raw[4] & 0x03U) << 3) | ((raw[5] & 0xE0U) >> 5)];
  out[9] = CROCKFORD_ALPHABET[raw[5] & 0x1FU];

  // Следующие 16 символов — 80 случайных бит (две группы по 40 бит -> 8 символов).
  for (std::size_t g = 0; g < 2; ++g) {
    const std::size_t b = 6 + g * 5;
    const std::size_t o = 10 + g * 8;
    out[o + 0] = CROCKFORD_ALPHABET[(raw[b + 0] & 0xF8U) >> 3];
    out[o + 1] = CROCKFORD_ALPHABET[((raw[b + 0] & 0x07U) << 2) |
                                    ((raw[b + 1] & 0xC0U) >> 6)];
    out[o + 2] = CROCKFORD_ALPHABET[(raw[b + 1] & 0x3EU) >> 1];
    out[o + 3] = CROCKFORD_ALPHABET[((raw[b + 1] & 0x01U) << 4) |
                                    ((raw[b + 2] & 0xF0U) >> 4)];
    out[o + 4] = CROCKFORD_ALPHABET[((raw[b + 2] & 0x0FU) << 1) |
                                    ((raw[b + 3] & 0x80U) >> 7)];
    out[o + 5] = CROCKFORD_ALPHABET[(raw[b + 3] & 0x7CU) >> 2];
    out[o + 6] = CROCKFORD_ALPHABET[((raw[b + 3] & 0x03U) << 3) |
                                    ((raw[b + 4] & 0xE0U) >> 5)];
    out[o + 7] = CROCKFORD_ALPHABET[raw[b + 4] & 0x1FU];
  }

  return out;
}

// Валидирует и нормализует ULID (26 символов Crockford Base32, первый символ <= '7').
std::optional<std::string> parse_ulid(std::string_view input) {
  if (input.size() != 26) {
    return std::nullopt;
  }

  auto decode_char = [](char c) -> int {
    const unsigned char uc = static_cast<unsigned char>(c);
    if (uc >= '0' && uc <= '9') {
      return uc - '0';
    }
    const unsigned char up = static_cast<unsigned char>(std::toupper(uc));
    switch (up) {
      case 'O':
        return 0;
      case 'I':
      case 'L':
        return 1;
      case 'A':
        return 10;
      case 'B':
        return 11;
      case 'C':
        return 12;
      case 'D':
        return 13;
      case 'E':
        return 14;
      case 'F':
        return 15;
      case 'G':
        return 16;
      case 'H':
        return 17;
      case 'J':
        return 18;
      case 'K':
        return 19;
      case 'M':
        return 20;
      case 'N':
        return 21;
      case 'P':
        return 22;
      case 'Q':
        return 23;
      case 'R':
        return 24;
      case 'S':
        return 25;
      case 'T':
        return 26;
      case 'V':
        return 27;
      case 'W':
        return 28;
      case 'X':
        return 29;
      case 'Y':
        return 30;
      case 'Z':
        return 31;
      default:
        return -1;
    }
  };

  std::string normalized;
  normalized.reserve(26);
  for (std::size_t i = 0; i < 26; ++i) {
    const int v = decode_char(input[i]);
    if (v < 0) {
      return std::nullopt;
    }
    if (i == 0 && v > 7) {
      // Переполнение старших 2 бит 128-битного ULID.
      return std::nullopt;
    }
    normalized.push_back(CROCKFORD_ALPHABET[static_cast<std::size_t>(v)]);
  }
  return normalized;
}

// Форматирует UNIX-время (мс) в IMF-fixdate (RFC 9110 §5.6.7): "Sun, 06 Nov 1994 08:49:37 GMT".
std::string format_http_date_ms(std::int64_t time_ms) {
  static constexpr std::array<const char*, 7> kDays = {
      "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"};
  static constexpr std::array<const char*, 12> kMonths = {
      "Jan", "Feb", "Mar", "Apr", "May", "Jun",
      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"};

  const std::time_t secs = static_cast<std::time_t>(time_ms / 1000);
  std::tm utc{};
  ::gmtime_r(&secs, &utc);

  char buf[64];
  std::snprintf(buf, sizeof(buf), "%s, %02d %s %04d %02d:%02d:%02d GMT",
                kDays[static_cast<std::size_t>(utc.tm_wday % 7)], utc.tm_mday,
                kMonths[static_cast<std::size_t>(utc.tm_mon % 12)],
                utc.tm_year + 1900, utc.tm_hour, utc.tm_min, utc.tm_sec);
  return std::string(buf);
}

// Разбирает список entity-tag из заголовков If-Match / If-None-Match (RFC 9110 §13.1).
// Возвращает false при синтаксически некорректном заголовке.
bool parse_etag_header_list(const std::vector<std::string>& raw_values,
                            bool& is_wildcard,
                            std::vector<std::pair<bool, std::string>>& tags) {
  is_wildcard = false;
  tags.clear();

  bool seen_any = false;
  for (const auto& header_val : raw_values) {
    std::size_t i = 0;
    const std::size_t n = header_val.size();
    while (i < n) {
      while (i < n &&
             (header_val[i] == ' ' || header_val[i] == '\t' ||
              header_val[i] == ',')) {
        ++i;
      }
      if (i >= n) {
        break;
      }
      seen_any = true;
      if (header_val[i] == '*') {
        ++i;
        while (i < n && (header_val[i] == ' ' || header_val[i] == '\t')) {
          ++i;
        }
        if (i < n && header_val[i] != ',') {
          return false;
        }
        is_wildcard = true;
        continue;
      }

      bool weak = false;
      if (i + 2 <= n && header_val[i] == 'W' && header_val[i + 1] == '/') {
        weak = true;
        i += 2;
      }
      if (i >= n || header_val[i] != '"') {
        return false;
      }
      const std::size_t quote_start = i;
      ++i;
      while (i < n && header_val[i] != '"') {
        ++i;
      }
      if (i >= n || header_val[i] != '"') {
        return false;
      }
      ++i;
      tags.emplace_back(weak, header_val.substr(quote_start, i - quote_start));
      while (i < n && (header_val[i] == ' ' || header_val[i] == '\t')) {
        ++i;
      }
      if (i < n && header_val[i] != ',') {
        return false;
      }
    }
  }

  return seen_any;
}

// Проверяет условие If-Match (сильное сравнение по RFC 9110 §13.1.1).
bool if_match_precondition_passes(const std::vector<std::string>& raw_values,
                                  std::string_view current_etag) {
  bool is_wildcard = false;
  std::vector<std::pair<bool, std::string>> tags;
  if (!parse_etag_header_list(raw_values, is_wildcard, tags)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Invalid header 'If-Match'", Codes::INVALID_PARAM);
  }
  if (is_wildcard) {
    return true;
  }
  for (const auto& [weak, tag] : tags) {
    if (!weak && tag == current_etag) {
      return true;
    }
  }
  return false;
}

// Проверяет условие If-None-Match (слабое сравнение по RFC 9110 §13.1.2).
// Возвращает true, если запрос МОЖЕТ выполняться (нет совпадения ETag),
// и false, если следует ответить 304 Not Modified.
bool if_none_match_precondition_passes(
    const std::vector<std::string>& raw_values,
    std::string_view current_etag) {
  bool is_wildcard = false;
  std::vector<std::pair<bool, std::string>> tags;
  if (!parse_etag_header_list(raw_values, is_wildcard, tags)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Invalid header 'If-None-Match'", Codes::INVALID_PARAM);
  }
  if (is_wildcard) {
    return false;
  }
  for (const auto& [weak, tag] : tags) {
    (void)weak;
    if (tag == current_etag) {
      return false;
    }
  }
  return true;
}

// Парсит JSON-тело запроса MSC4388, различая M_NOT_JSON и M_BAD_JSON.
pcp::Json parse_msc4388_json_object(const pcp::http::SynapseRequest& request) {
  const std::string body = request.body_as_string();
  pcp::Json parsed = pcp::Json::parse(body, nullptr, /*allow_exceptions=*/false);
  if (parsed.is_discarded()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Content not JSON",
                       Codes::NOT_JSON);
  }
  if (!parsed.is_object()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Invalid request body: expected JSON object",
                       Codes::BAD_JSON);
  }
  return parsed;
}

void check_msc4388_data_length(std::string_view data,
                               std::uint64_t max_content_length) {
  if (static_cast<std::uint64_t>(data.size()) > max_content_length) {
    throw SynapseError(HttpStatus::PAYLOAD_TOO_LARGE, "Payload too large",
                       Codes::TOO_LARGE);
  }
}

// Конвертирует pcp::http::HttpHeaders (входящего SynapseRequest) в pcp::http::Headers
// для проксирования через proxy_request_to_appservice.
pcp::http::Headers to_client_headers(const pcp::http::HttpHeaders& in) {
  pcp::http::Headers out;
  for (const auto& [lower_key, entry] : in.entries()) {
    (void)lower_key;
    out.set_raw_headers(entry.name, entry.values);
  }
  return out;
}

// Записывает OutboundProxyResponse в SynapseRequest и завершает запрос.
void write_proxy_response(pcp::http::SynapseRequest& request,
                          const pcp::http::OutboundProxyResponse& proxy_resp) {
  request.set_response_code(proxy_resp.code);
  for (const auto& [name, values] : proxy_resp.headers.entries()) {
    request.response.headers.set_raw_headers(name, values);
  }
  if (!proxy_resp.body.empty()) {
    request.write(proxy_resp.body);
  }
  pcp::http::finish_request(request);
}

}  // namespace

// ============================================================================
// 1. Сервлеты профилей (synapse/rest/client/profile.py)
// ============================================================================

ProfileRestServlet::ProfileRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      profile_handler_(hs.get_profile_handler()),
      auth_(hs.get_auth()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/profile/(?P<user_id>[^/]*)$", {"r0", "v3"}, true, /*v1=*/true))};
}

pcp::http::ServletResult ProfileRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string user_id = capture_or_empty(request, "user_id");

  const auto requester =
      auth_and_ratelimit_profile_lookup(hs_, *auth_, request);
  const std::optional<UserID> requester_user =
      requester.has_value() ? std::optional<UserID>(requester->user())
                            : std::nullopt;

  if (!UserID::is_valid(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid user id",
                       Codes::INVALID_PARAM);
  }

  const UserID user = UserID::from_string(user_id);
  profile_handler_->check_profile_query_allowed(user, requester_user);

  pcp::Json ret = profile_handler_->get_profile(user);
  return std::make_pair(HttpStatus::OK, std::move(ret));
}

ProfileFieldRestServlet::ProfileFieldRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      profile_handler_(hs.get_profile_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      include_profile_updates_in_sync_(
          hs.get_config().server.include_profile_updates_in_sync) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/profile/(?P<user_id>[^/]*)/(?P<field_name>displayname)$",
          {"r0", "v3"}, true, /*v1=*/true)),
      pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
          "/profile/(?P<user_id>[^/]*)/(?P<field_name>avatar_url)$",
          {"r0", "v3"}, true, /*v1=*/true)),
      pcp::http::CompiledRoutePattern(
          R"(^/_matrix/client/v3/profile/(?P<user_id>[^/]*)/(?P<field_name>[^/]*)$)"),
  };

  if (hs.get_config().experimental.msc4133_enabled) {
    PATTERN.emplace_back(
        R"(^/_matrix/client/unstable/uk\.tcpip\.msc4133/profile/(?P<user_id>[^/]*)/(?P<field_name>[^/]*)$)");
  }
}

pcp::http::ServletResult ProfileFieldRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string user_id = capture_or_empty(request, "user_id");
  const std::string field_name = capture_or_empty(request, "field_name");

  const auto requester =
      auth_and_ratelimit_profile_lookup(hs_, *auth_, request);
  const std::optional<UserID> requester_user =
      requester.has_value() ? std::optional<UserID>(requester->user())
                            : std::nullopt;

  if (!UserID::is_valid(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid user id",
                       Codes::INVALID_PARAM);
  }
  validate_profile_field_name_path(field_name);

  const UserID user = UserID::from_string(user_id);
  profile_handler_->check_profile_query_allowed(user, requester_user);

  pcp::Json ret = pcp::Json::object();
  if (field_name == ProfileFields::DISPLAYNAME) {
    if (const auto displayname = profile_handler_->get_displayname(user);
        displayname.has_value()) {
      ret[field_name] = *displayname;
    }
  } else if (field_name == ProfileFields::AVATAR_URL) {
    if (const auto avatar_url = profile_handler_->get_avatar_url(user);
        avatar_url.has_value()) {
      ret[field_name] = *avatar_url;
    }
  } else {
    ret[field_name] = profile_handler_->get_profile_field(user, field_name);
  }

  return std::make_pair(HttpStatus::OK, std::move(ret));
}

pcp::http::ServletResult ProfileFieldRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string user_id = capture_or_empty(request, "user_id");
  const std::string field_name = capture_or_empty(request, "field_name");

  if (!UserID::is_valid(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid user id",
                       Codes::INVALID_PARAM);
  }

  // Гостевые пользователи могут устанавливать собственный displayname.
  const auto [auth_requester, requester] = authenticate_request_with_auth(
      *auth_, request,
      /*allow_guest=*/field_name == ProfileFields::DISPLAYNAME);
  const UserID user = UserID::from_string(user_id);
  const bool is_admin = auth_->is_server_admin(auth_requester);

  validate_profile_field_name_path(field_name);

  const pcp::Json content = pcp::http::parse_json_object_from_request(request);
  if (!content.contains(field_name)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Missing key '" + field_name + "'",
                       Codes::MISSING_PARAM);
  }
  const pcp::Json& new_value = content[field_name];

  if (new_value.is_null() && !include_profile_updates_in_sync_) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "'" + field_name + "' cannot be `null`.",
                       Codes::INVALID_PARAM);
  }

  const bool propagate = read_propagate(hs_, request);

  if (store_->registration->get_user_suspended_status(requester.user_id)) {
    throw SynapseError(
        HttpStatus::FORBIDDEN,
        "Updating profile while account is suspended is not allowed.",
        Codes::USER_ACCOUNT_SUSPENDED);
  }

  profile_handler_->dispatch_set_profile_field(
      user, requester, field_name, new_value, is_admin, propagate);

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

pcp::http::ServletResult ProfileFieldRestServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const std::string user_id = capture_or_empty(request, "user_id");
  const std::string field_name = capture_or_empty(request, "field_name");

  if (!UserID::is_valid(user_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid user id",
                       Codes::INVALID_PARAM);
  }

  const auto [auth_requester, requester] = authenticate_request_with_auth(
      *auth_, request,
      /*allow_guest=*/field_name == ProfileFields::DISPLAYNAME);
  const UserID user = UserID::from_string(user_id);
  const bool is_admin = auth_->is_server_admin(auth_requester);

  validate_profile_field_name_path(field_name);

  const bool propagate = read_propagate(hs_, request);

  if (store_->registration->get_user_suspended_status(requester.user_id)) {
    throw SynapseError(
        HttpStatus::FORBIDDEN,
        "Updating profile while account is suspended is not allowed.",
        Codes::USER_ACCOUNT_SUSPENDED);
  }

  if (field_name == ProfileFields::DISPLAYNAME ||
      field_name == ProfileFields::AVATAR_URL) {
    profile_handler_->dispatch_set_profile_field(
        user, requester, field_name, pcp::Json(""), is_admin, propagate);
  } else {
    profile_handler_->dispatch_delete_profile_field(
        user, requester, field_name, is_admin);
  }

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

ProfileQueryRestServlet::ProfileQueryRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      profile_handler_(hs.get_profile_handler()),
      auth_(hs.get_auth()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      R"(/org\.matrix\.msc4536/profile/query$)", {}, /*unstable=*/true,
      /*v1=*/false))};
}

pcp::http::ServletResult ProfileQueryRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      auth_and_ratelimit_profile_lookup(hs_, *auth_, request);
  if (!requester.has_value()) {
    throw SynapseError(HttpStatus::UNAUTHORIZED,
                       "You must be authenticated to query profiles.",
                       Codes::MISSING_TOKEN);
  }

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  // Валидация поля `users` (ошибки возвращают M_BAD_JSON согласно MSC4536).
  if (!body.contains("users") || !body["users"].is_array()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "'users' must be a non-empty list of valid user IDs",
                       Codes::BAD_JSON);
  }
  const auto& users_json = body["users"];
  if (users_json.empty() || users_json.size() > PROFILE_QUERY_MAX_TARGET_USERS) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "'users' must contain between 1 and " +
            std::to_string(PROFILE_QUERY_MAX_TARGET_USERS) + " items",
        Codes::BAD_JSON);
  }

  std::vector<std::string> target_users;
  std::unordered_set<std::string> seen_users;
  target_users.reserve(users_json.size());
  for (const auto& item : users_json) {
    if (!item.is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'users' elements must be strings", Codes::BAD_JSON);
    }
    const std::string uid = item.get<std::string>();
    if (!UserID::is_valid(uid)) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid user id " + uid,
                         Codes::BAD_JSON);
    }
    if (seen_users.insert(uid).second) {
      target_users.push_back(uid);
    }
  }

  // Валидация опционального поля `fields` (присутствие со значением null запрещено).
  std::optional<std::set<std::string>> field_names;
  if (body.contains("fields")) {
    const auto& fields_json = body["fields"];
    if (!fields_json.is_array() || fields_json.empty() ||
        fields_json.size() > PROFILE_QUERY_MAX_FIELD_NAMES) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "'fields' must be a list of 1 to " +
              std::to_string(PROFILE_QUERY_MAX_FIELD_NAMES) + " field names",
          Codes::BAD_JSON);
    }
    std::set<std::string> parsed_fields;
    for (const auto& item : fields_json) {
      if (!item.is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "'fields' elements must be strings",
                           Codes::BAD_JSON);
      }
      const std::string fname = item.get<std::string>();
      if (fname.empty()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "Field name can not be an empty string",
                           Codes::BAD_JSON);
      }
      if (fname.size() > pcp::handlers::MAX_CUSTOM_FIELD_LEN) {
        throw SynapseError(
            HttpStatus::BAD_REQUEST,
            "Field name too long (max " +
                std::to_string(pcp::handlers::MAX_CUSTOM_FIELD_LEN) + " bytes)",
            Codes::BAD_JSON);
      }
      parsed_fields.insert(fname);
    }
    field_names = std::move(parsed_fields);
  }

  const auto filtered_profiles =
      profile_handler_->check_profile_query_allowed_for_users(
          target_users, requester->user());

  const auto profiles_map = profile_handler_->get_locally_known_profiles(
      filtered_profiles, field_names);

  pcp::Json ret = pcp::Json::object();
  for (const auto& [uid, profile_json] : profiles_map) {
    ret[uid] = profile_json;
  }
  return std::make_pair(HttpStatus::OK, std::move(ret));
}

// ============================================================================
// 2. Сервлеты каталога комнат (synapse/rest/client/directory.py)
// ============================================================================

ClientDirectoryServer::ClientDirectoryServer(pcp::HomeServer& hs)
    : store_(hs.get_datastore()),
      directory_handler_(hs.get_directory_handler()),
      auth_(hs.get_auth()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/directory/room/(?P<room_alias>[^/]*)$", {"r0", "v3"}, true,
      /*v1=*/true))};
}

pcp::http::ServletResult ClientDirectoryServer::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_alias = capture_or_empty(request, "room_alias");
  if (!RoomAlias::is_valid(room_alias)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Room alias invalid",
                       Codes::INVALID_PARAM);
  }
  const RoomAlias room_alias_obj = RoomAlias::from_string(room_alias);

  pcp::Json res = directory_handler_->get_association(room_alias_obj);
  return std::make_pair(HttpStatus::OK, std::move(res));
}

pcp::http::ServletResult ClientDirectoryServer::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_alias = capture_or_empty(request, "room_alias");
  if (!RoomAlias::is_valid(room_alias)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Room alias invalid",
                       Codes::INVALID_PARAM);
  }
  const RoomAlias room_alias_obj = RoomAlias::from_string(room_alias);

  const pcp::Json content = pcp::http::parse_json_object_from_request(request);
  if (!content.contains("room_id") || !content["room_id"].is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "'room_id' must be a string",
                       Codes::BAD_JSON);
  }
  const std::string room_id = content["room_id"].get<std::string>();

  std::optional<std::vector<std::string>> servers;
  if (content.contains("servers") && !content["servers"].is_null()) {
    if (!content["servers"].is_array()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'servers' must be a list of strings",
                         Codes::BAD_JSON);
    }
    std::vector<std::string> server_list;
    server_list.reserve(content["servers"].size());
    for (const auto& item : content["servers"]) {
      if (!item.is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "'servers' elements must be strings",
                           Codes::BAD_JSON);
      }
      server_list.push_back(item.get<std::string>());
    }
    servers = std::move(server_list);
  }

  if (!store_->room->get_room(room_id).has_value()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Room does not exist");
  }

  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  directory_handler_->create_association(
      requester, room_alias_obj, room_id, servers);

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

pcp::http::ServletResult ClientDirectoryServer::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const std::string room_alias = capture_or_empty(request, "room_alias");
  if (!RoomAlias::is_valid(room_alias)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Room alias invalid",
                       Codes::INVALID_PARAM);
  }
  const RoomAlias room_alias_obj = RoomAlias::from_string(room_alias);

  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  std::optional<pcp::config::ApplicationService> app_service;
  if (requester.app_service_id.has_value() &&
      !requester.app_service_id->empty()) {
    app_service =
        store_->appservice->get_app_service_by_id(*requester.app_service_id);
  }

  if (app_service.has_value()) {
    directory_handler_->delete_appservice_association(
        *app_service, room_alias_obj);
  } else {
    (void)directory_handler_->delete_association(requester, room_alias_obj);
  }

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

ClientDirectoryListServer::ClientDirectoryListServer(pcp::HomeServer& hs)
    : store_(hs.get_datastore()),
      directory_handler_(hs.get_directory_handler()),
      auth_(hs.get_auth()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/directory/list/room/(?P<room_id>[^/]*)$", {"r0", "v3"}, true,
      /*v1=*/true))};
}

pcp::http::ServletResult ClientDirectoryListServer::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const auto room = store_->room->get_room(room_id);
  if (!room.has_value()) {
    throw NotFoundError("Unknown room");
  }
  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{{"visibility", room->first ? "public" : "private"}});
}

pcp::http::ServletResult ClientDirectoryListServer::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string room_id = capture_or_empty(request, "room_id");
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string visibility = parse_directory_visibility_body(request);

  directory_handler_->edit_published_room_list(requester, room_id, visibility);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

ClientAppserviceDirectoryListServer::ClientAppserviceDirectoryListServer(
    pcp::HomeServer& hs)
    : store_(hs.get_datastore()),
      directory_handler_(hs.get_directory_handler()),
      auth_(hs.get_auth()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/directory/list/appservice/(?P<network_id>[^/]*)/(?P<room_id>[^/]*)$",
      {"r0", "v3"}, true, /*v1=*/true))};
}

pcp::http::ServletResult ClientAppserviceDirectoryListServer::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string network_id = capture_or_empty(request, "network_id");
  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string visibility = parse_directory_visibility_body(request);
  return edit(request, network_id, room_id, visibility);
}

pcp::http::ServletResult ClientAppserviceDirectoryListServer::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const std::string network_id = capture_or_empty(request, "network_id");
  const std::string room_id = capture_or_empty(request, "room_id");
  return edit(request, network_id, room_id, "private");
}

pcp::http::ServletResult ClientAppserviceDirectoryListServer::edit(
    pcp::http::SynapseRequest& request,
    const std::string& network_id,
    const std::string& room_id,
    std::string_view visibility) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  if (!requester.app_service_id.has_value() ||
      requester.app_service_id->empty()) {
    throw AuthError(
        HttpStatus::FORBIDDEN,
        "Only appservices can edit the appservice published room list");
  }

  directory_handler_->edit_published_appservice_room_list(
      *requester.app_service_id, network_id, room_id, visibility);
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// 3. Сервлет поиска в каталоге пользователей (synapse/rest/client/user_directory.py)
// ============================================================================

UserDirectorySearchRestServlet::UserDirectorySearchRestServlet(
    pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      user_directory_handler_(hs.get_user_directory_handler()),
      ratelimit_store_(std::make_unique<pcp::handlers::AuthRatelimitStoreAdapter>(
          hs.get_datastore())),
      per_user_limiter_(std::make_unique<pcp::api::Ratelimiter>(
          ratelimit_store_.get(),
          hs.get_clock(),
          hs.get_config().ratelimiting.rc_user_directory)) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/user_directory/search$"))};
}

UserDirectorySearchRestServlet::~UserDirectorySearchRestServlet() = default;

pcp::http::ServletResult UserDirectorySearchRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  if (!hs_.get_config().userdirectory.user_directory_search_enabled) {
    return std::make_pair(
        HttpStatus::OK,
        pcp::Json{{"limited", false}, {"results", pcp::Json::array()}});
  }

  per_user_limiter_->ratelimit(to_ratelimit_requester(requester));

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  std::int64_t limit = 10;
  if (body.contains("limit")) {
    const auto& lim_json = body["limit"];
    if (lim_json.is_number_integer()) {
      limit = lim_json.get<std::int64_t>();
    } else if (lim_json.is_number_unsigned()) {
      const auto u = lim_json.get<std::uint64_t>();
      limit = u > 50ULL ? 50LL : static_cast<std::int64_t>(u);
    } else if (lim_json.is_number_float()) {
      limit = static_cast<std::int64_t>(lim_json.get<double>());
    } else if (lim_json.is_string()) {
      const std::string s = lim_json.get<std::string>();
      std::int64_t parsed = 0;
      const auto [ptr, ec] =
          std::from_chars(s.data(), s.data() + s.size(), parsed);
      if (ec != std::errc{} || ptr != s.data() + s.size()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "'limit' must be an integer", Codes::BAD_JSON);
      }
      limit = parsed;
    } else {
      throw SynapseError(HttpStatus::BAD_REQUEST, "'limit' must be an integer",
                         Codes::BAD_JSON);
    }
  }
  limit = std::clamp<std::int64_t>(limit, 0, 50);

  if (!body.contains("search_term") || !body["search_term"].is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "`search_term` is required field");
  }
  const std::string search_term = body["search_term"].get<std::string>();

  const auto results = user_directory_handler_->search_users(
      requester.user_id, search_term, limit);
  return std::make_pair(HttpStatus::OK, results.to_json());
}

// ============================================================================
// 4. Сервлет управления правилами push (synapse/rest/client/push_rule.py)
// ============================================================================

PushRuleRestServlet::PushRuleRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      notifier_(hs.get_notifier()),
      push_rules_handler_(hs.get_push_rules_handler()),
      push_rule_linearizer_("push_rules", &hs.get_clock()) {
  const auto& writers = hs.get_config().worker.writers.push_rules;
  is_push_worker_ =
      std::find(writers.begin(), writers.end(), hs.get_instance_name()) !=
      writers.end();

  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/(?P<path>pushrules/.*)$", {"r0", "v3"}, true, /*v1=*/true))};
}

pcp::http::ServletResult PushRuleRestServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  if (!is_push_worker_) {
    throw std::runtime_error("Cannot handle PUT /push_rules on worker");
  }

  const std::string path = capture_or_empty(request, "path");
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  auto guard = push_rule_linearizer_.queue(requester.user_id);
  return handle_put(request, path, requester.user_id);
}

std::pair<int, pcp::Json> PushRuleRestServlet::handle_put(
    pcp::http::SynapseRequest& request,
    const std::string& path,
    const std::string& user_id) {
  const RuleSpec spec = rule_spec_from_path(split_path_python(path));

  std::int32_t priority_class = 0;
  try {
    priority_class = priority_class_from_spec(spec);
  } catch (const InvalidRuleException& e) {
    throw SynapseError(HttpStatus::BAD_REQUEST, e.what());
  }

  if (spec.rule_id.find('/') != std::string::npos ||
      spec.rule_id.find('\\') != std::string::npos) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "rule_id may not contain slashes");
  }

  const auto content = pcp::http::parse_json_value_from_request(request);
  const pcp::Json content_val = content.has_value() ? *content : pcp::Json(nullptr);

  if (!spec.attr.empty()) {
    try {
      push_rules_handler_->set_rule_attr(user_id, spec, content_val);
    } catch (const InvalidRuleException& e) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         std::string("Invalid actions: ") + e.what());
    } catch (const RuleNotFoundException&) {
      throw NotFoundError("Unknown rule");
    }
    return {HttpStatus::OK, pcp::Json::object()};
  }

  if (!spec.rule_id.empty() && spec.rule_id.front() == '.') {
    // Идентификаторы, начинающиеся с '.', зарезервированы для базовых правил сервера.
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "cannot add new rule_ids that start with '.'");
  }

  std::vector<pcp::Json> conditions;
  std::vector<pcp::Json> actions;
  try {
    auto [conds, acts] = rule_tuple_from_request_object(
        spec.template_name, spec.rule_id, content_val);
    conditions = std::move(conds);
    actions = std::move(acts);
  } catch (const InvalidRuleException& e) {
    throw SynapseError(HttpStatus::BAD_REQUEST, e.what());
  }

  std::optional<std::string> before = pcp::http::parse_string(request, "before");
  if (before.has_value() && !before->empty()) {
    before = "global/" + spec.template_name + "/" + *before;
  } else {
    before = std::nullopt;
  }

  std::optional<std::string> after = pcp::http::parse_string(request, "after");
  if (after.has_value() && !after->empty()) {
    after = "global/" + spec.template_name + "/" + *after;
  } else {
    after = std::nullopt;
  }

  try {
    store_->push_rules->add_push_rule(
        user_id, "global/" + spec.template_name + "/" + spec.rule_id,
        priority_class, conditions, actions, before, after);
    push_rules_handler_->notify_user(user_id);
  } catch (const InconsistentRuleException& e) {
    throw SynapseError(HttpStatus::BAD_REQUEST, e.what());
  } catch (const RuleNotFoundException& e) {
    throw SynapseError(HttpStatus::BAD_REQUEST, e.what());
  }

  return {HttpStatus::OK, pcp::Json::object()};
}

pcp::http::ServletResult PushRuleRestServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  if (!is_push_worker_) {
    throw std::runtime_error("Cannot handle DELETE /push_rules on worker");
  }

  const std::string path = capture_or_empty(request, "path");
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  auto guard = push_rule_linearizer_.queue(requester.user_id);
  return handle_delete(request, path, requester.user_id);
}

std::pair<int, pcp::Json> PushRuleRestServlet::handle_delete(
    pcp::http::SynapseRequest& /*request*/,
    const std::string& path,
    const std::string& user_id) {
  const RuleSpec spec = rule_spec_from_path(split_path_python(path));
  const std::string namespaced_rule_id =
      "global/" + spec.template_name + "/" + spec.rule_id;

  try {
    store_->push_rules->delete_push_rule(user_id, namespaced_rule_id);
    push_rules_handler_->notify_user(user_id);
    return {HttpStatus::OK, pcp::Json::object()};
  } catch (const StoreError& e) {
    if (e.code == HttpStatus::NOT_FOUND) {
      throw NotFoundError();
    }
    throw;
  }
}

pcp::http::ServletResult PushRuleRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string path = capture_or_empty(request, "path");
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  pcp::Json rules = push_rules_handler_->push_rules_for_user(requester.user());

  auto all_parts = split_path_python(path);
  std::vector<std::string> path_parts;
  if (all_parts.size() > 1) {
    path_parts.assign(all_parts.begin() + 1, all_parts.end());
  }

  if (path_parts.empty()) {
    throw UnrecognizedRequestError(SLIGHTLY_PEDANTIC_TRAILING_SLASH_ERROR);
  }

  if (path_parts[0].empty()) {
    return std::make_pair(HttpStatus::OK, std::move(rules));
  }
  if (path_parts[0] == "global") {
    std::vector<std::string> sub_parts(path_parts.begin() + 1,
                                       path_parts.end());
    pcp::Json result = filter_ruleset_with_path(rules["global"], sub_parts);
    return std::make_pair(HttpStatus::OK, std::move(result));
  }

  throw UnrecognizedRequestError();
}

// ============================================================================
// 5. Сервлеты пушеров и отписки от email (pusher.py + unsubscribe.py)
// ============================================================================

PushersRestServlet::PushersRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/pushers$", {"r0", "v3"}, true, /*v1=*/true))};
}

pcp::http::ServletResult PushersRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string& user_id = requester.user_id;

  const bool msc3881_enabled =
      store_->experimental_features->is_feature_enabled(
          user_id, ExperimentalFeature::MSC3881);

  const auto pushers = store_->pushers->get_pushers_by_user_id(user_id);

  pcp::Json pusher_dicts = pcp::Json::array();
  for (const auto& p : pushers) {
    pcp::Json d = p.as_dict();
    if (msc3881_enabled) {
      d["org.matrix.msc3881.enabled"] =
          d.contains("enabled") ? d["enabled"] : pcp::Json(true);
      d["org.matrix.msc3881.device_id"] =
          d.contains("device_id") ? d["device_id"] : pcp::Json(nullptr);
    }
    d.erase("enabled");
    d.erase("device_id");
    pusher_dicts.push_back(std::move(d));
  }

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"pushers", std::move(pusher_dicts)}});
}

PushersSetRestServlet::PushersSetRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      notifier_(hs.get_notifier()),
      pusher_pool_(hs.get_pusherpool()),
      store_(hs.get_datastore()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/pushers/set$", {"r0", "v3"}, true, /*v1=*/true))};
}

pcp::http::ServletResult PushersSetRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);
  const std::string& user_id = requester.user_id;

  const bool msc3881_enabled =
      store_->experimental_features->is_feature_enabled(
          user_id, ExperimentalFeature::MSC3881);

  const pcp::Json content = pcp::http::parse_json_object_from_request(request);

  if (content.contains("pushkey") && content.contains("app_id") &&
      content.contains("kind") && content["kind"].is_null()) {
    if (!content["app_id"].is_string() || !content["pushkey"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'app_id' and 'pushkey' must be strings",
                         Codes::BAD_JSON);
    }
    pusher_pool_->remove_pusher(content["app_id"].get<std::string>(),
                                content["pushkey"].get<std::string>(), user_id);
    return std::make_pair(HttpStatus::OK, pcp::Json::object());
  }

  pcp::http::assert_params_in_dict(
      content, {"kind", "app_id", "app_display_name", "device_display_name",
                "pushkey", "lang", "data"});

  auto require_str = [&](std::string_view key) -> std::string {
    const auto& val = content[std::string(key)];
    if (!val.is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'" + std::string(key) + "' must be a string",
                         Codes::BAD_JSON);
    }
    return val.get<std::string>();
  };

  const std::string kind = require_str("kind");
  const std::string app_id = require_str("app_id");
  const std::string app_display_name = require_str("app_display_name");
  const std::string device_display_name = require_str("device_display_name");
  const std::string pushkey = require_str("pushkey");

  std::optional<std::string> lang;
  if (!content["lang"].is_null()) {
    if (!content["lang"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "'lang' must be a string",
                         Codes::BAD_JSON);
    }
    lang = content["lang"].get<std::string>();
  }

  std::string profile_tag;
  if (content.contains("profile_tag") && !content["profile_tag"].is_null()) {
    if (!content["profile_tag"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'profile_tag' must be a string", Codes::BAD_JSON);
    }
    profile_tag = content["profile_tag"].get<std::string>();
  }

  bool append = false;
  if (content.contains("append")) {
    if (!content["append"].is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "'append' must be a boolean",
                         Codes::BAD_JSON);
    }
    append = content["append"].get<bool>();
  }

  bool enabled = true;
  if (msc3881_enabled && content.contains("org.matrix.msc3881.enabled")) {
    if (!content["org.matrix.msc3881.enabled"].is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'org.matrix.msc3881.enabled' must be a boolean",
                         Codes::BAD_JSON);
    }
    enabled = content["org.matrix.msc3881.enabled"].get<bool>();
  }

  if (!append) {
    pusher_pool_->remove_pushers_by_app_id_and_pushkey_not_user(
        app_id, pushkey, user_id);
  }

  try {
    (void)pusher_pool_->add_or_update_pusher(
        user_id, kind, app_id, app_display_name, device_display_name, pushkey,
        lang, content["data"], profile_tag, enabled, requester.device_id);
  } catch (const pcp::push::PusherConfigException& pce) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       std::string("Config Error: ") + pce.what(),
                       Codes::MISSING_PARAM);
  }

  notifier_->on_new_replication_data();
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

UnsubscribeResource::UnsubscribeResource(pcp::HomeServer& hs)
    : pcp::http::DirectServeHtmlResource(/*extract_context=*/false,
                                         &hs.get_clock()),
      notifier_(hs.get_notifier()),
      pusher_pool_(hs.get_pusherpool()),
      macaroon_generator_(hs.get_macaroon_generator()) {}

void UnsubscribeResource::handle_unsubscribe(pcp::http::SynapseRequest& request) {
  const std::string token =
      pcp::http::parse_string_required(request, "access_token");
  const std::string app_id = pcp::http::parse_string_required(request, "app_id");
  const std::string pushkey =
      pcp::http::parse_string_required(request, "pushkey");

  std::string user_id;
  try {
    user_id = macaroon_generator_->verify_delete_pusher_token(
        token, app_id, pushkey);
  } catch (const SynapseError&) {
    throw;
  } catch (const pcp::util::MacaroonException& e) {
    throw SynapseError(HttpStatus::BAD_REQUEST, e.what(), Codes::INVALID_PARAM);
  }

  try {
    pusher_pool_->remove_pusher(app_id, pushkey, user_id);
  } catch (const StoreError& se) {
    if (se.code != HttpStatus::NOT_FOUND) {
      throw;
    }
  }

  notifier_->on_new_replication_data();

  pcp::http::respond_with_html(request, HttpStatus::OK, SUCCESS_HTML);
}

pcp::http::ServletResult UnsubscribeResource::async_render_GET(
    pcp::http::SynapseRequest& request) {
  handle_unsubscribe(request);
  return std::nullopt;
}

pcp::http::ServletResult UnsubscribeResource::async_render_POST(
    pcp::http::SynapseRequest& request) {
  handle_unsubscribe(request);
  return std::nullopt;
}

LegacyPushersRemoveRestServlet::LegacyPushersRemoveRestServlet(
    pcp::HomeServer& hs)
    : unsubscribe_(std::make_shared<UnsubscribeResource>(hs)) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/pushers/remove$", {}, /*unstable=*/true, /*v1=*/false))};
}

pcp::http::ServletResult LegacyPushersRemoveRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  unsubscribe_->handle_unsubscribe(request);
  return std::nullopt;
}

// ============================================================================
// 6. Сервлет VoIP / TURN (synapse/rest/client/voip.py)
// ============================================================================

VoipRestServlet::VoipRestServlet(pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/voip/turnServer$", {"r0", "v3"}, true, /*v1=*/true))};
}

pcp::http::ServletResult VoipRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto& voip = hs_.get_config().voip;
  const auto requester =
      authenticate_request(*auth_, request, voip.turn_allow_guests);

  const auto& turn_uris = voip.turn_uris;
  const auto& turn_secret = voip.turn_shared_secret;
  const auto& turn_username = voip.turn_username;
  const auto& turn_password = voip.turn_password;
  const std::int64_t user_lifetime = voip.turn_user_lifetime;

  std::string username;
  std::string password;

  if (!turn_uris.empty() && turn_secret.has_value() && !turn_secret->empty() &&
      user_lifetime > 0) {
    const std::int64_t expiry =
        (hs_.get_clock().time_msec() + user_lifetime) / 1000;
    username = std::to_string(expiry) + ":" + requester.user_id;

    const auto mac = pcp::util::hmac_sha1_bytes(*turn_secret, username);
    // TURN-сервер ожидает стандартное Base64-кодирование с дополнением '='.
    password = b64encode_padded(mac.data(), mac.size());
  } else if (!turn_uris.empty() && turn_username.has_value() &&
             !turn_username->empty() && turn_password.has_value() &&
             !turn_password->empty() && user_lifetime > 0) {
    username = *turn_username;
    password = *turn_password;
  } else {
    return std::make_pair(HttpStatus::OK, pcp::Json::object());
  }

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{
                            {"username", std::move(username)},
                            {"password", std::move(password)},
                            {"ttl", user_lifetime / 1000},
                            {"uris", turn_uris},
                        });
}

// ============================================================================
// 7. Сервлеты MatrixRTC (synapse/rest/client/matrixrtc.py)
// ============================================================================

MatrixRTCTransportsRestServlet::MatrixRTCTransportsRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), transports_(hs.get_config().matrix_rtc.transports) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/rtc/transports$", {"v1"}, /*unstable=*/false, /*v1=*/false))};
}

pcp::http::ServletResult MatrixRTCTransportsRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request, /*allow_guest=*/true);
  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"transports", transports_}});
}

UnstableMatrixRTCTransportsRestServlet::UnstableMatrixRTCTransportsRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), transports_(hs.get_config().matrix_rtc.transports) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      R"(/org\.matrix\.msc4143/rtc/transports$)", {}, /*unstable=*/true,
      /*v1=*/false))};
}

pcp::http::ServletResult UnstableMatrixRTCTransportsRestServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request, /*allow_guest=*/true);
  if (!transports_.empty()) {
    return std::make_pair(HttpStatus::OK,
                          pcp::Json{{"rtc_transports", transports_}});
  }
  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

MatrixRTCLiveKitGetTokenRestServlet::MatrixRTCLiveKitGetTokenRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      ratelimiter_(hs.get_request_ratelimiter()),
      handler_(hs.get_matrixrtc_livekit_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/rtc/livekit/get_token$", {"v1", R"(unstable/io\.element\.msc4195)"},
      /*unstable=*/false, /*v1=*/false))};
}

pcp::http::ServletResult MatrixRTCLiveKitGetTokenRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  ratelimiter_->ratelimit(to_ratelimit_requester(requester));

  const pcp::Json body = pcp::http::parse_json_object_from_request(request);

  std::optional<std::string> server_name;
  if (body.contains("server_name") && !body["server_name"].is_null()) {
    if (!body["server_name"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'server_name' must be a string or null",
                         Codes::BAD_JSON);
    }
    server_name = body["server_name"].get<std::string>();
  }

  auto require_non_empty_str = [&](std::string_view key) -> std::string {
    const std::string k(key);
    if (!body.contains(k) || !body[k].is_string() ||
        body[k].get_ref<const std::string&>().empty()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'" + k + "' must be a non-empty string",
                         Codes::BAD_JSON);
    }
    return body[k].get<std::string>();
  };

  const std::string url = require_non_empty_str("url");
  const std::string room_id = require_non_empty_str("room_id");
  const std::string slot_id = require_non_empty_str("slot_id");
  const std::string member_id = require_non_empty_str("member_id");

  const std::string jwt = handler_->get_token(
      requester, server_name, url, room_id, slot_id, member_id);
  return std::make_pair(HttpStatus::OK, pcp::Json{{"jwt", jwt}});
}

MatrixRTCLiveKitDelegateDelayedLeaveRestServlet::
    MatrixRTCLiveKitDelegateDelayedLeaveRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), ratelimiter_(hs.get_request_ratelimiter()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/rtc/livekit/delegate_delayed_leave$",
      {"v1", R"(unstable/io\.element\.msc4195)"}, /*unstable=*/false,
      /*v1=*/false))};
}

pcp::http::ServletResult
MatrixRTCLiveKitDelegateDelayedLeaveRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/true);
  ratelimiter_->ratelimit(to_ratelimit_requester(requester));

  throw pcp::handlers::no_local_sfu_error();
}

// ============================================================================
// 8. Rendezvous (MSC4108 и MSC4388)
// ============================================================================

std::string MSC4108RendezvousHandler::Session::etag() const {
  return "\"" +
         pcp::util::b64encode_urlsafe_unpadded(hash.data(), hash.size()) +
         "\"";
}

void MSC4108RendezvousHandler::Session::update(
    std::vector<std::uint8_t> new_data,
    std::string new_content_type,
    std::int64_t now_ms) {
  hash = pcp::util::sha256_bytes(new_data);
  data = std::move(new_data);
  content_type = std::move(new_content_type);
  last_modified_ms = now_ms;
}

MSC4108RendezvousHandler::MSC4108RendezvousHandler(
    pcp::HomeServer& hs,
    std::size_t capacity,
    std::uint64_t max_content_length,
    std::int64_t eviction_interval_ms,
    std::int64_t ttl_ms)
    : state_(std::make_shared<State>()) {
  state_->clock = &hs.get_clock();
  std::string base = hs.get_config().server.public_baseurl;
  if (!base.empty() && base.back() != '/') {
    base.push_back('/');
  }
  state_->base_uri = base + "_synapse/client/rendezvous";
  state_->capacity = capacity;
  state_->max_content_length = max_content_length;
  state_->ttl_ms = ttl_ms;

  std::weak_ptr<State> weak_state = state_;
  evict_loop_ = hs.get_clock().looping_call(
      [weak_state]() {
        if (auto st = weak_state.lock()) {
          std::lock_guard<std::mutex> lock(st->mutex);
          evict_locked(*st, st->clock->time_msec());
        }
      },
      static_cast<double>(eviction_interval_ms) / 1000.0);
}

MSC4108RendezvousHandler::~MSC4108RendezvousHandler() {
  if (evict_loop_) {
    evict_loop_->stop();
  }
}

void MSC4108RendezvousHandler::evict() {
  std::lock_guard<std::mutex> lock(state_->mutex);
  evict_locked(*state_, state_->clock->time_msec());
}

void MSC4108RendezvousHandler::evict_locked(State& state, std::int64_t now_ms) {
  for (auto it = state.sessions.begin(); it != state.sessions.end();) {
    if (it->second.expired(now_ms)) {
      it = state.sessions.erase(it);
    } else {
      ++it;
    }
  }
  while (state.sessions.size() > state.capacity) {
    state.sessions.erase(state.sessions.begin());
  }
}

std::string MSC4108RendezvousHandler::check_input_headers(
    const pcp::http::SynapseRequest& request,
    std::uint64_t max_content_length) {
  const auto cl_header = request.get_header("Content-Length");
  if (!cl_header.has_value()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Missing required header 'Content-Length'",
                       Codes::INVALID_PARAM);
  }
  const std::string cl_trimmed = trim_ascii_ows(*cl_header);
  std::uint64_t content_length = 0;
  const auto [ptr, ec] = std::from_chars(
      cl_trimmed.data(), cl_trimmed.data() + cl_trimmed.size(), content_length);
  if (ec != std::errc{} || ptr != cl_trimmed.data() + cl_trimmed.size()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Invalid header 'Content-Length'", Codes::INVALID_PARAM);
  }

  if (content_length > max_content_length) {
    throw SynapseError(HttpStatus::PAYLOAD_TOO_LARGE, "Payload too large",
                       Codes::TOO_LARGE);
  }

  const auto ct_header = request.get_header("Content-Type");
  if (!ct_header.has_value()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Missing required header 'Content-Type'",
                       Codes::INVALID_PARAM);
  }
  const std::string ct_norm = to_lower_ascii(trim_ascii_ows(*ct_header));
  if (ct_norm != "text/plain") {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Content-Type must be text/plain", Codes::INVALID_PARAM);
  }
  return "text/plain";
}

void MSC4108RendezvousHandler::prepare_headers(
    pcp::http::SynapseRequest& request, const Session& session) {
  request.set_response_header("Access-Control-Allow-Origin", "*");
  request.set_response_header("Access-Control-Expose-Headers", "ETag");
  request.set_response_header("Pragma", "no-cache");
  request.set_response_header("Cache-Control", "no-store, no-transform");
  request.set_response_header("ETag", session.etag());
  request.set_response_header("Expires", format_http_date_ms(session.expires_ms));
  request.set_response_header("Last-Modified",
                              format_http_date_ms(session.last_modified_ms));
}

pcp::api::HttpHeaders MSC4108RendezvousHandler::prepare_error_headers(
    const Session& session) {
  return pcp::api::HttpHeaders{
      {"Access-Control-Allow-Origin", "*"},
      {"Access-Control-Expose-Headers", "ETag"},
      {"Pragma", "no-cache"},
      {"Cache-Control", "no-store, no-transform"},
      {"ETag", session.etag()},
      {"Expires", format_http_date_ms(session.expires_ms)},
      {"Last-Modified", format_http_date_ms(session.last_modified_ms)},
  };
}

void MSC4108RendezvousHandler::handle_post(pcp::http::SynapseRequest& request) {
  const std::string content_type =
      check_input_headers(request, state_->max_content_length);

  std::lock_guard<std::mutex> lock(state_->mutex);
  const std::int64_t now_ms = state_->clock->time_msec();

  const std::string id = generate_ulid(now_ms);
  const std::string uri = state_->base_uri + "/" + id;

  Session session;
  session.hash = pcp::util::sha256_bytes(request.body);
  session.data = request.body;
  session.content_type = content_type;
  session.last_modified_ms = now_ms;
  session.expires_ms = now_ms + state_->ttl_ms;

  // Тело ответа — абсолютный URL сессии в `_synapse/client/rendezvous/{id}`.
  const std::string response_body = pcp::Json{{"url", uri}}.dump();

  request.set_response_code(HttpStatus::CREATED);
  request.set_response_header("Content-Type", "application/json");
  request.set_response_header("Content-Length",
                              std::to_string(response_body.size()));
  prepare_headers(request, session);
  request.write(response_body);
  pcp::http::finish_request(request);

  state_->sessions.insert_or_assign(id, std::move(session));
}

void MSC4108RendezvousHandler::handle_get(pcp::http::SynapseRequest& request,
                                          std::string_view id) {
  const auto if_none_match = request.get_raw_headers("If-None-Match");

  const auto parsed_id = parse_ulid(id);
  if (!parsed_id.has_value()) {
    throw NotFoundError();
  }

  std::lock_guard<std::mutex> lock(state_->mutex);
  const std::int64_t now_ms = state_->clock->time_msec();

  const auto it = state_->sessions.find(*parsed_id);
  if (it == state_->sessions.end() || it->second.expired(now_ms)) {
    throw NotFoundError();
  }
  const Session& session = it->second;

  if (!if_none_match.empty() &&
      !if_none_match_precondition_passes(if_none_match, session.etag())) {
    request.set_response_code(HttpStatus::NOT_MODIFIED);
    prepare_headers(request, session);
    pcp::http::finish_request(request);
    return;
  }

  request.set_response_code(HttpStatus::OK);
  prepare_headers(request, session);
  request.set_response_header("Content-Type", session.content_type);
  request.set_response_header("Content-Length",
                              std::to_string(session.data.size()));
  if (!session.data.empty()) {
    request.write(std::span<const std::uint8_t>(session.data));
  }
  pcp::http::finish_request(request);
}

void MSC4108RendezvousHandler::handle_put(pcp::http::SynapseRequest& request,
                                          std::string_view id) {
  const std::string content_type =
      check_input_headers(request, state_->max_content_length);

  const auto if_match = request.get_raw_headers("If-Match");
  if (if_match.empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Missing required header 'If-Match'",
                       Codes::INVALID_PARAM);
  }

  const auto parsed_id = parse_ulid(id);
  if (!parsed_id.has_value()) {
    throw NotFoundError();
  }

  std::lock_guard<std::mutex> lock(state_->mutex);
  const std::int64_t now_ms = state_->clock->time_msec();

  const auto it = state_->sessions.find(*parsed_id);
  if (it == state_->sessions.end() || it->second.expired(now_ms)) {
    throw NotFoundError();
  }
  Session& session = it->second;

  if (!if_match_precondition_passes(if_match, session.etag())) {
    throw SynapseError(
        HttpStatus::PRECONDITION_FAILED, "ETag does not match", Codes::UNKNOWN,
        pcp::Json{{"org.matrix.msc4108.errcode", "M_CONCURRENT_WRITE"}},
        prepare_error_headers(session));
  }

  session.update(request.body, content_type, now_ms);

  request.set_response_code(HttpStatus::ACCEPTED);
  prepare_headers(request, session);
  // Явно выставляем text/plain, чтобы обратные прокси не вырезали заголовок ETag.
  request.set_response_header("Content-Type", "text/plain");
  request.set_response_header("Content-Length", "0");
  pcp::http::finish_request(request);
}

void MSC4108RendezvousHandler::handle_delete(pcp::http::SynapseRequest& request,
                                             std::string_view id) {
  const auto parsed_id = parse_ulid(id);
  if (!parsed_id.has_value()) {
    throw NotFoundError();
  }

  {
    std::lock_guard<std::mutex> lock(state_->mutex);
    const auto it = state_->sessions.find(*parsed_id);
    if (it == state_->sessions.end()) {
      throw NotFoundError();
    }
    state_->sessions.erase(it);
  }

  request.set_response_code(HttpStatus::NO_CONTENT);
  request.set_response_header("Access-Control-Allow-Origin", "*");
  request.set_response_header("Content-Length", "0");
  pcp::http::finish_request(request);
}

// --- MSC4388RendezvousHandler ---

std::optional<std::string> MSC4388RendezvousHandler::Session::transaction_outcome(
    const OpaqueIdentifier& txn_id) const {
  for (const auto& [recorded_id, seq_token] : transactions) {
    if (recorded_id == txn_id) {
      return seq_token;
    }
  }
  return std::nullopt;
}

std::optional<std::string> MSC4388RendezvousHandler::Session::send(
    const OpaqueIdentifier& txn_id,
    std::string_view expected_sequence_token,
    std::string new_data,
    std::int64_t now_ms) {
  if (sequence_token() != expected_sequence_token) {
    return std::nullopt;
  }
  ++sequence;
  data = std::move(new_data);
  last_modified_ms = now_ms;
  std::string new_seq_token = sequence_token();

  transactions.emplace_back(txn_id, new_seq_token);
  while (transactions.size() > MAX_RECORDED_TRANSACTIONS) {
    transactions.pop_front();
  }
  return new_seq_token;
}

pcp::Json MSC4388RendezvousHandler::Session::post_response(
    std::int64_t now_ms) const {
  const std::uint64_t expires_in =
      expires_ms > now_ms ? static_cast<std::uint64_t>(expires_ms - now_ms)
                          : 0ULL;
  return pcp::Json{
      {"id", id},
      {"sequence_token", sequence_token()},
      {"expires_in_ms", expires_in},
  };
}

pcp::Json MSC4388RendezvousHandler::Session::get_response(
    std::int64_t now_ms) const {
  const std::uint64_t expires_in =
      expires_ms > now_ms ? static_cast<std::uint64_t>(expires_ms - now_ms)
                          : 0ULL;
  return pcp::Json{
      {"data", data},
      {"sequence_token", sequence_token()},
      {"expires_in_ms", expires_in},
  };
}

MSC4388RendezvousHandler::MSC4388RendezvousHandler(
    pcp::HomeServer& hs,
    std::size_t max_unauthenticated_sessions,
    std::uint64_t max_content_length,
    std::int64_t eviction_interval_ms,
    std::int64_t ttl_ms)
    : state_(std::make_shared<State>()) {
  state_->clock = &hs.get_clock();
  state_->max_unauthenticated_sessions = max_unauthenticated_sessions;
  state_->max_content_length = max_content_length;
  state_->ttl_ms = ttl_ms;

  std::weak_ptr<State> weak_state = state_;
  evict_loop_ = hs.get_clock().looping_call(
      [weak_state]() {
        if (auto st = weak_state.lock()) {
          std::lock_guard<std::mutex> lock(st->mutex);
          evict_locked(*st, st->clock->time_msec());
        }
      },
      static_cast<double>(eviction_interval_ms) / 1000.0);
}

MSC4388RendezvousHandler::~MSC4388RendezvousHandler() {
  if (evict_loop_) {
    evict_loop_->stop();
  }
}

void MSC4388RendezvousHandler::evict() {
  std::lock_guard<std::mutex> lock(state_->mutex);
  evict_locked(*state_, state_->clock->time_msec());
}

void MSC4388RendezvousHandler::evict_locked(State& state, std::int64_t now_ms) {
  std::size_t unauth = 0;
  for (auto it = state.sessions.begin(); it != state.sessions.end();) {
    if (it->second.expired(now_ms)) {
      it = state.sessions.erase(it);
    } else {
      if (!it->second.authenticated) {
        ++unauth;
      }
      ++it;
    }
  }
  state.unauthenticated_sessions = unauth;
}

std::pair<int, pcp::Json> MSC4388RendezvousHandler::handle_post(
    const pcp::http::SynapseRequest& request, bool authenticated) {
  const pcp::Json body = parse_msc4388_json_object(request);
  if (!body.contains("data") || !body["data"].is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Invalid request body: missing or invalid 'data'",
                       Codes::BAD_JSON);
  }
  std::string data = body["data"].get<std::string>();
  check_msc4388_data_length(data, state_->max_content_length);

  std::lock_guard<std::mutex> lock(state_->mutex);
  const std::int64_t now_ms = state_->clock->time_msec();

  if (!authenticated) {
    if (state_->unauthenticated_sessions >=
        state_->max_unauthenticated_sessions) {
      evict_locked(*state_, now_ms);
    }
    if (state_->unauthenticated_sessions >=
        state_->max_unauthenticated_sessions) {
      throw SynapseError(
          HttpStatus::TOO_MANY_REQUESTS,
          "Too many rendezvous sessions in progress, try again later",
          Codes::LIMIT_EXCEEDED);
    }
  }

  const std::string id = generate_ulid(now_ms);
  Session session;
  session.id = id;
  session.data = std::move(data);
  session.sequence = 0;
  session.last_modified_ms = now_ms;
  session.expires_ms = now_ms + state_->ttl_ms;
  session.authenticated = authenticated;

  pcp::Json response = session.post_response(now_ms);
  state_->sessions.insert_or_assign(id, std::move(session));
  if (!authenticated) {
    ++state_->unauthenticated_sessions;
  }

  return {HttpStatus::OK, std::move(response)};
}

std::pair<int, pcp::Json> MSC4388RendezvousHandler::handle_get(
    std::string_view id, const pcp::http::SynapseRequest& request) {
  // Проверяем заголовки Fetch Metadata (Sec-Fetch-*) согласно MSC4388.
  if (const auto dest = request.get_header("sec-fetch-dest");
      dest.has_value() && *dest != "empty") {
    throw SynapseError(
        HttpStatus::FORBIDDEN,
        "Rendezvous content is not accessible from the request destination",
        Codes::FORBIDDEN);
  }
  if (const auto mode = request.get_header("sec-fetch-mode");
      mode.has_value() && *mode == "navigate") {
    throw SynapseError(
        HttpStatus::FORBIDDEN,
        "Rendezvous content is not accessible via top-level navigation",
        Codes::FORBIDDEN);
  }
  if (const auto user = request.get_header("sec-fetch-user");
      user.has_value() && *user == "?1") {
    throw SynapseError(
        HttpStatus::FORBIDDEN,
        "Rendezvous content is not accessible from requests with user activation",
        Codes::FORBIDDEN);
  }
  if (const auto site = request.get_header("sec-fetch-site");
      site.has_value() && *site == "none") {
    throw SynapseError(
        HttpStatus::FORBIDDEN,
        "Rendezvous content is not accessible from requests from user interaction",
        Codes::FORBIDDEN);
  }

  const auto parsed_id = parse_ulid(id);
  if (!parsed_id.has_value()) {
    throw NotFoundError();
  }

  std::lock_guard<std::mutex> lock(state_->mutex);
  const std::int64_t now_ms = state_->clock->time_msec();

  const auto it = state_->sessions.find(*parsed_id);
  if (it == state_->sessions.end() || it->second.expired(now_ms)) {
    throw NotFoundError();
  }

  return {HttpStatus::OK, it->second.get_response(now_ms)};
}

std::pair<int, pcp::Json> MSC4388RendezvousHandler::handle_put(
    std::string_view id,
    std::string_view txn_id_raw,
    const pcp::http::SynapseRequest& request) {
  const auto txn_res = OpaqueIdentifier::try_from(txn_id_raw);
  if (!txn_res.is_ok()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid transaction ID",
                       Codes::INVALID_PARAM);
  }
  const OpaqueIdentifier& txn_id = txn_res.value();

  const auto parsed_id = parse_ulid(id);
  if (!parsed_id.has_value()) {
    throw NotFoundError();
  }

  std::lock_guard<std::mutex> lock(state_->mutex);
  const std::int64_t now_ms = state_->clock->time_msec();

  const auto it = state_->sessions.find(*parsed_id);
  if (it == state_->sessions.end() || it->second.expired(now_ms)) {
    throw NotFoundError();
  }
  Session& session = it->second;

  // Повторный PUT с тем же txn_id идемпотентен и проверяется ДО разбора тела запроса.
  if (const auto existing = session.transaction_outcome(txn_id);
      existing.has_value()) {
    return {HttpStatus::OK, pcp::Json{{"sequence_token", *existing}}};
  }

  const pcp::Json body = parse_msc4388_json_object(request);
  if (!body.contains("sequence_token") || !body["sequence_token"].is_string() ||
      !body.contains("data") || !body["data"].is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Invalid request body: missing or invalid 'sequence_token' or 'data'",
        Codes::BAD_JSON);
  }

  const std::string sequence_token = body["sequence_token"].get<std::string>();
  std::string data = body["data"].get<std::string>();
  check_msc4388_data_length(data, state_->max_content_length);

  const auto new_seq =
      session.send(txn_id, sequence_token, std::move(data), now_ms);
  if (!new_seq.has_value()) {
    throw SynapseError(HttpStatus::CONFLICT, "sequence_token does not match",
                       "IO_ELEMENT_MSC4388_CONCURRENT_WRITE");
  }

  return {HttpStatus::OK, pcp::Json{{"sequence_token", *new_seq}}};
}

std::pair<int, pcp::Json> MSC4388RendezvousHandler::handle_delete(
    std::string_view id) {
  const auto parsed_id = parse_ulid(id);
  if (!parsed_id.has_value()) {
    throw NotFoundError();
  }

  std::lock_guard<std::mutex> lock(state_->mutex);
  const std::int64_t now_ms = state_->clock->time_msec();

  const auto it = state_->sessions.find(*parsed_id);
  if (it == state_->sessions.end()) {
    throw NotFoundError();
  }
  const bool was_authenticated = it->second.authenticated;
  const bool was_expired = it->second.expired(now_ms);
  state_->sessions.erase(it);

  if (!was_authenticated && state_->unauthenticated_sessions > 0) {
    --state_->unauthenticated_sessions;
  }

  if (was_expired) {
    throw NotFoundError();
  }

  return {HttpStatus::OK, pcp::Json::object()};
}

// --- Сервлеты MSC4108 и MSC4388 ---

MSC4108DelegationRendezvousServlet::MSC4108DelegationRendezvousServlet(
    pcp::HomeServer& hs) {
  const auto& target = hs.get_config().experimental.msc4108_delegation_endpoint;
  if (!target.has_value()) {
    throw std::logic_error(
        "MSC4108DelegationRendezvousServlet requires msc4108_delegation_endpoint");
  }
  endpoint_ = *target;
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      R"(/org\.matrix\.msc4108/rendezvous$)", {}, /*unstable=*/true,
      /*v1=*/false))};
}

pcp::http::ServletResult MSC4108DelegationRendezvousServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  pcp::http::respond_with_redirect(
      request, endpoint_, HttpStatus::TEMPORARY_REDIRECT, /*cors=*/true);
  return std::nullopt;
}

MSC4108RendezvousServlet::MSC4108RendezvousServlet(
    pcp::HomeServer& hs,
    std::shared_ptr<MSC4108RendezvousHandler> handler)
    : handler_(std::move(handler)),
      ratelimit_store_(std::make_unique<pcp::handlers::AuthRatelimitStoreAdapter>(
          hs.get_datastore())),
      create_ratelimiter_(std::make_unique<pcp::api::Ratelimiter>(
          ratelimit_store_.get(),
          hs.get_clock(),
          hs.get_config().experimental.msc4108_rc_create)) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      R"(/org\.matrix\.msc4108/rendezvous$)", {}, /*unstable=*/true,
      /*v1=*/false))};
}

MSC4108RendezvousServlet::~MSC4108RendezvousServlet() = default;

pcp::http::ServletResult MSC4108RendezvousServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  create_ratelimiter_->ratelimit(std::nullopt, request.get_client_ip());
  handler_->handle_post(request);
  return std::nullopt;
}

MSC4108RendezvousSessionServlet::MSC4108RendezvousSessionServlet(
    pcp::HomeServer& hs,
    std::shared_ptr<MSC4108RendezvousHandler> handler)
    : handler_(std::move(handler)),
      ratelimit_store_(std::make_unique<pcp::handlers::AuthRatelimitStoreAdapter>(
          hs.get_datastore())),
      requests_ratelimiter_(std::make_unique<pcp::api::Ratelimiter>(
          ratelimit_store_.get(),
          hs.get_clock(),
          hs.get_config().experimental.msc4108_rc_requests)) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      R"(^/_synapse/client/rendezvous/(?P<session_id>[^/]+)$)")};
}

MSC4108RendezvousSessionServlet::~MSC4108RendezvousSessionServlet() = default;

std::string MSC4108RendezvousSessionServlet::prepare(
    const pcp::http::SynapseRequest& request) {
  requests_ratelimiter_->ratelimit(std::nullopt, request.get_client_ip());
  const std::string session_id = capture_or_empty(request, "session_id");
  if (session_id.empty()) {
    throw UnrecognizedRequestError();
  }
  return session_id;
}

pcp::http::ServletResult MSC4108RendezvousSessionServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string session_id = prepare(request);
  handler_->handle_get(request, session_id);
  return std::nullopt;
}

pcp::http::ServletResult MSC4108RendezvousSessionServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const std::string session_id = prepare(request);
  handler_->handle_put(request, session_id);
  return std::nullopt;
}

pcp::http::ServletResult MSC4108RendezvousSessionServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  const std::string session_id = prepare(request);
  handler_->handle_delete(request, session_id);
  return std::nullopt;
}

MSC4388CreateRendezvousServlet::MSC4388CreateRendezvousServlet(
    pcp::HomeServer& hs,
    std::shared_ptr<MSC4388RendezvousHandler> handler,
    std::shared_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store,
    std::shared_ptr<pcp::api::Ratelimiter> create_ratelimiter,
    std::shared_ptr<pcp::api::Ratelimiter> requests_ratelimiter)
    : handler_(std::move(handler)),
      auth_(hs.get_auth()),
      require_authentication_(
          hs.get_config().experimental.msc4388_requires_authentication),
      ratelimit_store_(std::move(ratelimit_store)),
      create_ratelimiter_(std::move(create_ratelimiter)),
      requests_ratelimiter_(std::move(requests_ratelimiter)) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      R"(/io\.element\.msc4388/rendezvous$)", {}, /*unstable=*/true,
      /*v1=*/false))};
}

std::optional<Requester> MSC4388CreateRendezvousServlet::get_requester(
    pcp::http::SynapseRequest& request) {
  return authenticate_optional_request(*auth_, request, /*allow_guest=*/false);
}

bool MSC4388CreateRendezvousServlet::can_create(
    const std::optional<Requester>& requester) const noexcept {
  return requester.has_value() || !require_authentication_;
}

pcp::http::ServletResult MSC4388CreateRendezvousServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  requests_ratelimiter_->ratelimit(std::nullopt, request.get_client_ip());
  const auto requester = get_requester(request);
  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"create_available", can_create(requester)}});
}

pcp::http::ServletResult MSC4388CreateRendezvousServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester = get_requester(request);

  if (requester.has_value()) {
    create_ratelimiter_->ratelimit(to_ratelimit_requester(*requester),
                                   std::nullopt);
  } else {
    create_ratelimiter_->ratelimit(std::nullopt, request.get_client_ip());
  }

  if (!can_create(requester)) {
    throw SynapseError(
        HttpStatus::FORBIDDEN,
        "Authentication is required to create a rendezvous session",
        Codes::FORBIDDEN);
  }

  return handler_->handle_post(request, requester.has_value());
}

MSC4388UpdateRendezvousServlet::MSC4388UpdateRendezvousServlet(
    std::shared_ptr<MSC4388RendezvousHandler> handler,
    std::shared_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store,
    std::shared_ptr<pcp::api::Ratelimiter> requests_ratelimiter)
    : handler_(std::move(handler)),
      ratelimit_store_(std::move(ratelimit_store)),
      requests_ratelimiter_(std::move(requests_ratelimiter)) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      R"(/io\.element\.msc4388/rendezvous/(?P<rendezvous_id>[^/]+)$)", {},
      /*unstable=*/true, /*v1=*/false))};
}

pcp::http::ServletResult MSC4388UpdateRendezvousServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  requests_ratelimiter_->ratelimit(std::nullopt, request.get_client_ip());
  const std::string rendezvous_id = capture_or_empty(request, "rendezvous_id");
  return handler_->handle_get(rendezvous_id, request);
}

pcp::http::ServletResult MSC4388UpdateRendezvousServlet::on_DELETE(
    pcp::http::SynapseRequest& request) {
  requests_ratelimiter_->ratelimit(std::nullopt, request.get_client_ip());
  const std::string rendezvous_id = capture_or_empty(request, "rendezvous_id");
  return handler_->handle_delete(rendezvous_id);
}

MSC4388SendRendezvousServlet::MSC4388SendRendezvousServlet(
    std::shared_ptr<MSC4388RendezvousHandler> handler,
    std::shared_ptr<pcp::handlers::AuthRatelimitStoreAdapter> ratelimit_store,
    std::shared_ptr<pcp::api::Ratelimiter> requests_ratelimiter)
    : handler_(std::move(handler)),
      ratelimit_store_(std::move(ratelimit_store)),
      requests_ratelimiter_(std::move(requests_ratelimiter)) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      R"(/io\.element\.msc4388/rendezvous/(?P<rendezvous_id>[^/]+)/(?P<txn_id>[^/]+)$)",
      {}, /*unstable=*/true, /*v1=*/false))};
}

pcp::http::ServletResult MSC4388SendRendezvousServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  requests_ratelimiter_->ratelimit(std::nullopt, request.get_client_ip());
  const std::string rendezvous_id = capture_or_empty(request, "rendezvous_id");
  const std::string txn_id = capture_or_empty(request, "txn_id");
  return handler_->handle_put(rendezvous_id, txn_id, request);
}

// ============================================================================
// 9. Сервлеты сторонних сетей 3PE (synapse/rest/client/thirdparty.py)
// ============================================================================

ThirdPartyProtocolsServlet::ThirdPartyProtocolsServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      appservice_handler_(hs.get_application_service_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      pcp::api::client_pattern_string("/thirdparty/protocols$"))};
}

pcp::http::ServletResult ThirdPartyProtocolsServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request, /*allow_guest=*/true);
  pcp::Json protocols = appservice_handler_->get_3pe_protocols();
  return std::make_pair(HttpStatus::OK, std::move(protocols));
}

ThirdPartyProtocolServlet::ThirdPartyProtocolServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      appservice_handler_(hs.get_application_service_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/thirdparty/protocol/(?P<protocol>[^/]+)$"))};
}

pcp::http::ServletResult ThirdPartyProtocolServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::string protocol = capture_or_empty(request, "protocol");

  pcp::Json protocols = appservice_handler_->get_3pe_protocols(protocol);
  if (protocols.is_object() && protocols.contains(protocol)) {
    return std::make_pair(HttpStatus::OK, protocols[protocol]);
  }
  return std::make_pair(HttpStatus::NOT_FOUND,
                        pcp::Json{{"error", "Unknown protocol"}});
}

ThirdPartyUserServlet::ThirdPartyUserServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      appservice_handler_(hs.get_application_service_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/thirdparty/user(/(?P<protocol>[^/]+))?$"))};
}

pcp::http::ServletResult ThirdPartyUserServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::string protocol = capture_or_empty(request, "protocol");

  pcp::http::QueryParams fields = request.query_params;
  fields.erase("access_token");

  const auto results = appservice_handler_->query_3pe(
      std::string(ThirdPartyEntityKind::USER), protocol, fields);
  return std::make_pair(HttpStatus::OK, pcp::Json(results));
}

ThirdPartyLocationServlet::ThirdPartyLocationServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      appservice_handler_(hs.get_application_service_handler()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/thirdparty/location(/(?P<protocol>[^/]+))?$"))};
}

pcp::http::ServletResult ThirdPartyLocationServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  (void)authenticate_request(*auth_, request, /*allow_guest=*/true);
  const std::string protocol = capture_or_empty(request, "protocol");

  pcp::http::QueryParams fields = request.query_params;
  fields.erase("access_token");

  const auto results = appservice_handler_->query_3pe(
      std::string(ThirdPartyEntityKind::LOCATION), protocol, fields);
  return std::make_pair(HttpStatus::OK, pcp::Json(results));
}

// ============================================================================
// 10. Сервлеты аутентифицированных клиентских медиа (synapse/rest/client/media.py)
// ============================================================================

PreviewURLServlet::PreviewURLServlet(
    pcp::HomeServer& hs,
    std::shared_ptr<pcp::media::MediaRepository> media_repo)
    : auth_(hs.get_auth()),
      clock_(&hs.get_clock()),
      media_repo_(std::move(media_repo)) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      R"(^/_matrix/client/v1/media/preview_url$)")};
}

pcp::http::ServletResult PreviewURLServlet::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  auto* previewer = media_repo_ ? media_repo_->url_previewer() : nullptr;
  if (previewer == nullptr) {
    throw SynapseError(HttpStatus::FORBIDDEN, "URL Previews are disabled",
                       Codes::FORBIDDEN);
  }

  const std::string url = pcp::http::parse_string_required(request, "url");
  const std::int64_t ts =
      pcp::http::parse_integer(request, "ts").value_or(clock_->time_msec());

  const std::string og = previewer->preview(url, requester.user(), ts);
  pcp::http::respond_with_json_bytes(request, HttpStatus::OK, og,
                                     /*send_cors=*/true);
  return std::nullopt;
}

MediaConfigResource::MediaConfigResource(pcp::HomeServer& hs)
    : hs_(hs),
      clock_(&hs.get_clock()),
      auth_(hs.get_auth()),
      limits_dict_(pcp::Json{
          {"m.upload.size", hs.get_config().media.max_upload_size}}) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(R"(^/_matrix/client/v1/media/config$)")};
}

pcp::http::ServletResult MediaConfigResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  std::optional<pcp::Json> user_specific_config;
  if (auto callbacks = hs_.get_module_api_callbacks()) {
    user_specific_config =
        callbacks->media_repository.get_media_config_for_user(
            requester.user_id);
  }

  const pcp::Json& response =
      (user_specific_config.has_value() && !user_specific_config->empty())
          ? *user_specific_config
          : limits_dict_;
  pcp::http::respond_with_json(request, HttpStatus::OK, response,
                               /*send_cors=*/true);
  return std::nullopt;
}

ThumbnailResource::ThumbnailResource(
    pcp::HomeServer& hs,
    std::shared_ptr<pcp::media::MediaRepository> media_repo)
    : hs_(hs),
      store_(hs.get_datastore()),
      media_repo_(std::move(media_repo)),
      dynamic_thumbnails_(hs.get_config().media.dynamic_thumbnails),
      prevent_media_downloads_from_(
          hs.get_config().media.prevent_media_downloads_from),
      auth_(hs.get_auth()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      R"(^/_matrix/client/v1/media/thumbnail/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$)")};
}

pcp::http::ServletResult ThumbnailResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string server_name = capture_or_empty(request, "server_name");
  const std::string media_id = capture_or_empty(request, "media_id");

  try {
    (void)pcp::util::parse_and_validate_server_name(server_name);
  } catch (const std::invalid_argument& e) {
    throw SynapseError(HttpStatus::BAD_REQUEST, e.what(), Codes::INVALID_PARAM);
  }

  (void)authenticate_request(*auth_, request, /*allow_guest=*/true);

  pcp::http::set_cors_headers(request);
  pcp::http::set_corp_headers(request);

  const std::int64_t width =
      pcp::http::parse_integer_required(request, "width");
  const std::int64_t height =
      pcp::http::parse_integer_required(request, "height");
  const std::string method =
      pcp::http::parse_string_or(request, "method", "scale");
  const bool animated =
      pcp::http::parse_boolean_or(request, "animated", false);
  const std::string m_type =
      animated ? std::string(pcp::media::ANIMATED_THUMBNAIL_TYPE)
               : std::string("image/png");
  const std::int64_t raw_timeout = pcp::http::parse_integer_or(
      request, "timeout_ms", pcp::media::DEFAULT_MAX_TIMEOUT_MS);
  const std::int64_t max_timeout_ms =
      std::min(raw_timeout, pcp::media::MAXIMUM_ALLOWED_MAX_TIMEOUT_MS);

  auto& thumbnailer = media_repo_->thumbnail_provider();
  if (hs_.is_mine_server_name(server_name)) {
    if (dynamic_thumbnails_) {
      thumbnailer.select_or_generate_local_thumbnail(
          request, media_id, width, height, method, m_type, max_timeout_ms,
          /*for_federation=*/false, /*allow_authenticated=*/true, animated);
    } else {
      thumbnailer.respond_local_thumbnail(
          request, media_id, width, height, method, m_type, max_timeout_ms,
          /*for_federation=*/false, /*allow_authenticated=*/true);
    }
    media_repo_->mark_recently_accessed(std::nullopt, media_id);
  } else {
    if (std::find(prevent_media_downloads_from_.begin(),
                  prevent_media_downloads_from_.end(),
                  server_name) != prevent_media_downloads_from_.end()) {
      pcp::media::respond_404(request);
      return std::nullopt;
    }

    const std::string ip_address = request.get_client_ip();
    if (dynamic_thumbnails_) {
      thumbnailer.select_or_generate_remote_thumbnail(
          request, server_name, media_id, width, height, method, m_type,
          max_timeout_ms, ip_address, /*use_federation=*/true,
          /*allow_authenticated=*/true, animated);
    } else {
      thumbnailer.respond_remote_thumbnail(
          request, server_name, media_id, width, height, method, m_type,
          max_timeout_ms, ip_address, /*use_federation=*/true,
          /*allow_authenticated=*/true);
    }
    media_repo_->mark_recently_accessed(server_name, media_id);
  }

  return std::nullopt;
}

DownloadResource::DownloadResource(
    pcp::HomeServer& hs,
    std::shared_ptr<pcp::media::MediaRepository> media_repo)
    : hs_(hs), media_repo_(std::move(media_repo)), auth_(hs.get_auth()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      R"(^/_matrix/client/v1/media/download/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)(/(?P<file_name>[^/]*))?$)")};
}

pcp::http::ServletResult DownloadResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string server_name = capture_or_empty(request, "server_name");
  const std::string media_id = capture_or_empty(request, "media_id");
  const std::optional<std::string> file_name =
      capture_optional(request, "file_name");

  try {
    (void)pcp::util::parse_and_validate_server_name(server_name);
  } catch (const std::invalid_argument& e) {
    throw SynapseError(HttpStatus::BAD_REQUEST, e.what(), Codes::INVALID_PARAM);
  }

  const auto [auth_requester, requester] =
      authenticate_request_with_auth(*auth_, request, /*allow_guest=*/true);
  (void)requester;
  const bool is_admin = auth_->is_server_admin(auth_requester);

  bool bypass_quarantine = false;
  if (pcp::http::parse_string(request, "admin_unsafely_bypass_quarantine") ==
      std::optional<std::string>("true")) {
    if (is_admin) {
      bypass_quarantine = true;
    } else {
      pcp::http::respond_with_json(
          request, HttpStatus::BAD_REQUEST,
          pcp::api::cs_error("Must be a server admin to bypass quarantine",
                             Codes::UNKNOWN),
          /*send_cors=*/true);
      return std::nullopt;
    }
  }

  pcp::http::set_cors_headers(request);
  pcp::http::set_corp_headers(request);
  request.set_response_header(
      "Content-Security-Policy",
      "sandbox;"
      " default-src 'none';"
      " script-src 'none';"
      " plugin-types application/pdf;"
      " style-src 'unsafe-inline';"
      " media-src 'self';"
      " object-src 'self';");
  request.set_response_header("X-Content-Security-Policy", "sandbox;");
  request.set_response_header("Referrer-Policy", "no-referrer");

  const std::int64_t raw_timeout = pcp::http::parse_integer_or(
      request, "timeout_ms", pcp::media::DEFAULT_MAX_TIMEOUT_MS);
  const std::int64_t max_timeout_ms =
      std::min(raw_timeout, pcp::media::MAXIMUM_ALLOWED_MAX_TIMEOUT_MS);

  if (hs_.is_mine_server_name(server_name)) {
    media_repo_->get_local_media(request, media_id, file_name, max_timeout_ms,
                                 /*allow_authenticated=*/true,
                                 /*federation=*/false, bypass_quarantine);
  } else {
    const std::string ip_address = request.get_client_ip();
    media_repo_->get_remote_media(request, server_name, media_id, file_name,
                                  max_timeout_ms, ip_address,
                                  /*use_federation_endpoint=*/true,
                                  /*allow_authenticated=*/true,
                                  bypass_quarantine);
  }

  return std::nullopt;
}

// ============================================================================
// 11. Сервлет appservice ping (synapse/rest/client/appservice_ping.py)
// ============================================================================

AppservicePingRestServlet::AppservicePingRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      as_api_(hs.get_application_service_api()),
      scheduler_(hs.get_application_service_scheduler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {
  PATTERN = {pcp::http::CompiledRoutePattern(pcp::api::client_pattern_string(
      "/appservice/(?P<appservice_id>[^/]*)/ping$", {"v1"}, /*unstable=*/true,
      /*v1=*/false))};
}

pcp::http::ServletResult AppservicePingRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const std::string appservice_id = capture_or_empty(request, "appservice_id");
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  std::optional<pcp::config::ApplicationService> cfg_service;
  if (requester.app_service_id.has_value() &&
      !requester.app_service_id->empty()) {
    cfg_service =
        store_->appservice->get_app_service_by_id(*requester.app_service_id);
  }

  if (!cfg_service.has_value()) {
    throw SynapseError(
        HttpStatus::FORBIDDEN,
        "Only application services can use the /appservice/ping endpoint",
        Codes::FORBIDDEN);
  }
  if (cfg_service->id != appservice_id) {
    throw SynapseError(HttpStatus::FORBIDDEN,
                       "Mismatching application service ID in path",
                       Codes::FORBIDDEN);
  }
  if (!cfg_service->url.has_value() || cfg_service->url->empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "The application service does not have a URL set",
                       Codes::AS_PING_URL_NOT_SET);
  }

  const pcp::Json content = pcp::http::parse_json_object_from_request(request);
  std::optional<std::string> txn_id;
  if (content.contains("transaction_id") &&
      !content["transaction_id"].is_null()) {
    if (!content["transaction_id"].is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'transaction_id' must be a string", Codes::BAD_JSON);
    }
    txn_id = content["transaction_id"].get<std::string>();
  }

  const auto app_service = pcp::appservice::ApplicationService::from_config(
      *cfg_service, &hs_.get_clock());

  const auto start = std::chrono::steady_clock::now();
  try {
    as_api_->ping(app_service, txn_id);
    // Сервис приложений ответил успешно — инициируем немедленное восстановление, если он DOWN.
    scheduler_->txn_ctrl().force_retry(app_service);
  } catch (const pcp::http::RequestTimedOutError& e) {
    throw SynapseError(HttpStatus::GATEWAY_TIMEOUT, e.msg,
                       Codes::AS_PING_CONNECTION_TIMEOUT);
  } catch (const HttpResponseException& e) {
    pcp::Json additional_fields{{"status", e.code}};
    if (is_valid_utf8(e.response)) {
      additional_fields["body"] = e.response;
    }
    throw SynapseError(HttpStatus::BAD_GATEWAY,
                       "HTTP " + std::to_string(e.code) + " " + e.msg,
                       Codes::AS_PING_BAD_STATUS,
                       std::move(additional_fields));
  } catch (const CodeMessageException& e) {
    throw SynapseError(HttpStatus::BAD_GATEWAY,
                       "HTTP " + std::to_string(e.code) + " " + e.msg,
                       Codes::AS_PING_BAD_STATUS,
                       pcp::Json{{"status", e.code}});
  } catch (const std::exception& e) {
    throw SynapseError(
        HttpStatus::BAD_GATEWAY,
        std::string(typeid(e).name()) + ": " + e.what(),
        Codes::AS_PING_CONNECTION_FAILED);
  }

  const auto elapsed = std::chrono::steady_clock::now() - start;
  const auto duration_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(elapsed).count();

  return std::make_pair(HttpStatus::OK, pcp::Json{{"duration_ms", duration_ms}});
}

// ============================================================================
// 12. Сервлет федеративного прокси сервисов приложений MSC4512
// (synapse/rest/client/appservice_federation_proxy.py)
// ============================================================================

AppserviceFederationProxyRestServlet::AppserviceFederationProxyRestServlet(
    pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      R"(^/_matrix/client/unstable/io\.element\.msc4512/appservice/fed_proxy$)")};
}

pcp::http::ServletResult AppserviceFederationProxyRestServlet::on_POST(
    pcp::http::SynapseRequest& request) {
  const auto requester =
      authenticate_request(*auth_, request, /*allow_guest=*/false);

  std::optional<pcp::config::ApplicationService> app_service;
  if (requester.app_service_id.has_value() &&
      !requester.app_service_id->empty()) {
    app_service =
        store_->appservice->get_app_service_by_id(*requester.app_service_id);
  }

  if (!app_service.has_value()) {
    throw SynapseError(HttpStatus::FORBIDDEN,
                       "Only application services can use this endpoint",
                       Codes::FORBIDDEN);
  }

  const pcp::Json content = pcp::http::parse_json_object_from_request(request);

  if (!content.contains("destination") || !content["destination"].is_string() ||
      content["destination"].get_ref<const std::string&>().empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Missing or invalid destination", Codes::MISSING_PARAM);
  }
  const std::string destination = content["destination"].get<std::string>();

  if (!content.contains("method") || !content["method"].is_string()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "method must be one of ('GET', 'PUT', 'POST', 'DELETE')",
        Codes::INVALID_PARAM);
  }
  const std::string method = content["method"].get<std::string>();
  if (method != "GET" && method != "PUT" && method != "POST" &&
      method != "DELETE") {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "method must be one of ('GET', 'PUT', 'POST', 'DELETE')",
        Codes::INVALID_PARAM);
  }

  if (!content.contains("path") || !content["path"].is_string() ||
      content["path"].get_ref<const std::string&>().empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Missing or invalid path",
                       Codes::MISSING_PARAM);
  }
  const std::string path = content["path"].get<std::string>();

  std::optional<pcp::Json> body;
  if (content.contains("body") && !content["body"].is_null()) {
    if (!content["body"].is_object()) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "body must be an object",
                         Codes::INVALID_PARAM);
    }
    if (method == "GET" || method == "DELETE") {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'body' is not supported for " + method,
                         Codes::INVALID_PARAM);
    }
    body = content["body"];
  }

  std::optional<pcp::http::QueryParams> query;
  if (content.contains("query") && !content["query"].is_null()) {
    if (!content["query"].is_object()) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "query must be an object",
                         Codes::INVALID_PARAM);
    }
    pcp::http::QueryParams parsed_query;
    for (const auto& [k, v] : content["query"].items()) {
      if (!v.is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "'query' values must be strings",
                           Codes::INVALID_PARAM);
      }
      parsed_query[k] = {v.get<std::string>()};
    }
    query = std::move(parsed_query);
  }

  auto fed_client = hs_.get_federation_http_client();
  auto [status, response_content] =
      pcp::http::send_federation_request_from_appservice(
          hs_.get_hostname(), *app_service, method, destination, path, body,
          query,
          [fed_client](std::string_view m, const std::string& dest,
                       const std::string& p,
                       const std::optional<pcp::http::QueryParams>& args,
                       const std::optional<pcp::Json>& json_body) -> pcp::Json {
            return fed_client->send_direct_request(m, dest, p, args, json_body);
          });

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"status", status},
          {"content", response_content.has_value() ? *response_content
                                                   : pcp::Json(nullptr)},
      });
}

// ============================================================================
// Функции регистрации сервлетов
// ============================================================================

void register_profile_servlets(pcp::HomeServer& hs,
                               pcp::http::JsonResource& http_server) {
  std::make_shared<ProfileFieldRestServlet>(hs)->register_servlet(http_server);
  if (hs.get_config().experimental.msc4536_enabled) {
    std::make_shared<ProfileQueryRestServlet>(hs)->register_servlet(
        http_server);
  }
  std::make_shared<ProfileRestServlet>(hs)->register_servlet(http_server);
}

void register_directory_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server) {
  std::make_shared<ClientDirectoryServer>(hs)->register_servlet(http_server);
  if (!hs.get_config().worker.worker_app.has_value()) {
    std::make_shared<ClientDirectoryListServer>(hs)->register_servlet(
        http_server);
    std::make_shared<ClientAppserviceDirectoryListServer>(hs)->register_servlet(
        http_server);
  }
}

void register_user_directory_servlets(pcp::HomeServer& hs,
                                      pcp::http::JsonResource& http_server) {
  std::make_shared<UserDirectorySearchRestServlet>(hs)->register_servlet(
      http_server);
}

void register_push_rule_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server) {
  std::make_shared<PushRuleRestServlet>(hs)->register_servlet(http_server);
}

void register_pusher_servlets(pcp::HomeServer& hs,
                              pcp::http::JsonResource& http_server) {
  std::make_shared<PushersRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<PushersSetRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<LegacyPushersRemoveRestServlet>(hs)->register_servlet(
      http_server);
}

void register_voip_servlets(pcp::HomeServer& hs,
                            pcp::http::JsonResource& http_server) {
  std::make_shared<VoipRestServlet>(hs)->register_servlet(http_server);
}

void register_matrixrtc_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server) {
  std::make_shared<MatrixRTCTransportsRestServlet>(hs)->register_servlet(
      http_server);
  if (hs.get_config().experimental.msc4143_enabled) {
    std::make_shared<UnstableMatrixRTCTransportsRestServlet>(hs)
        ->register_servlet(http_server);
  }
  if (!hs.get_config().matrix_rtc.livekit_proxied_to_appservice()) {
    std::make_shared<MatrixRTCLiveKitGetTokenRestServlet>(hs)->register_servlet(
        http_server);
    std::make_shared<MatrixRTCLiveKitDelegateDelayedLeaveRestServlet>(hs)
        ->register_servlet(http_server);
  }
}

void register_rendezvous_servlets(pcp::HomeServer& hs,
                                  pcp::http::JsonResource& http_server) {
  const auto& exp = hs.get_config().experimental;

  if (exp.msc4108_enabled) {
    auto msc4108_handler = std::make_shared<MSC4108RendezvousHandler>(
        hs, static_cast<std::size_t>(exp.msc4108_session_capacity),
        MSC4108RendezvousHandler::DEFAULT_MAX_CONTENT_LENGTH,
        MSC4108RendezvousHandler::DEFAULT_EVICTION_INTERVAL_MS,
        exp.msc4108_session_ttl_ms);
    std::make_shared<MSC4108RendezvousServlet>(hs, msc4108_handler)
        ->register_servlet(http_server);
    std::make_shared<MSC4108RendezvousSessionServlet>(hs, msc4108_handler)
        ->register_servlet(http_server);
  }

  if (exp.msc4108_delegation_endpoint.has_value()) {
    std::make_shared<MSC4108DelegationRendezvousServlet>(hs)->register_servlet(
        http_server);
  }

  if (exp.msc4388_enabled) {
    auto msc4388_handler = std::make_shared<MSC4388RendezvousHandler>(
        hs, static_cast<std::size_t>(exp.msc4388_max_unauthenticated_sessions),
        MSC4388RendezvousHandler::DEFAULT_MAX_CONTENT_LENGTH,
        MSC4388RendezvousHandler::DEFAULT_EVICTION_INTERVAL_MS,
        exp.msc4388_session_ttl_ms);

    auto rl_store = std::make_shared<pcp::handlers::AuthRatelimitStoreAdapter>(
        hs.get_datastore());
    auto create_limiter = std::make_shared<pcp::api::Ratelimiter>(
        rl_store.get(), hs.get_clock(), exp.msc4388_rc_create);
    auto requests_limiter = std::make_shared<pcp::api::Ratelimiter>(
        rl_store.get(), hs.get_clock(), exp.msc4388_rc_requests);

    std::make_shared<MSC4388CreateRendezvousServlet>(
        hs, msc4388_handler, rl_store, create_limiter, requests_limiter)
        ->register_servlet(http_server);
    std::make_shared<MSC4388UpdateRendezvousServlet>(
        msc4388_handler, rl_store, requests_limiter)
        ->register_servlet(http_server);
    std::make_shared<MSC4388SendRendezvousServlet>(
        msc4388_handler, rl_store, requests_limiter)
        ->register_servlet(http_server);
  }
}

void register_thirdparty_servlets(pcp::HomeServer& hs,
                                  pcp::http::JsonResource& http_server) {
  std::make_shared<ThirdPartyProtocolsServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<ThirdPartyProtocolServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<ThirdPartyUserServlet>(hs)->register_servlet(http_server);
  std::make_shared<ThirdPartyLocationServlet>(hs)->register_servlet(
      http_server);
}

void register_media_servlets(pcp::HomeServer& hs,
                             pcp::http::JsonResource& http_server) {
  if (!hs.get_config().media.can_load_media_repo) {
    return;
  }
  auto media_repo = hs.get_media_repository();
  if (!media_repo) {
    return;
  }
  std::make_shared<PreviewURLServlet>(hs, media_repo)
      ->register_servlet(http_server);
  std::make_shared<MediaConfigResource>(hs)->register_servlet(http_server);
  std::make_shared<ThumbnailResource>(hs, media_repo)
      ->register_servlet(http_server);
  std::make_shared<DownloadResource>(hs, media_repo)
      ->register_servlet(http_server);
}

void register_appservice_ping_servlets(pcp::HomeServer& hs,
                                       pcp::http::JsonResource& http_server) {
  std::make_shared<AppservicePingRestServlet>(hs)->register_servlet(
      http_server);
}

void register_appservice_proxy_servlets(pcp::HomeServer& hs,
                                        pcp::http::JsonResource& http_server) {
  if (!hs.get_config().experimental.msc4512_enabled) {
    return;
  }

  auto auth = hs.get_auth();
  auto ratelimiter = hs.get_request_ratelimiter();
  auto proxied_client = hs.get_proxied_http_client();
  auto store = hs.get_datastore();

  static constexpr std::array<std::string_view, 4> kProxyMethods = {
      "GET", "POST", "PUT", "DELETE"};

  for (const auto& appservice : store->appservice->get_app_services()) {
    if (!appservice.proxy_prefix.has_value()) {
      continue;
    }

    const std::string pattern_str =
        "^/_matrix/client/(?:unstable/[^/]+|v[^/]+)/" +
        regex_escape(appservice.proxy_prefix->path_prefix) + "(/.*)?$";
    const std::vector<pcp::http::CompiledRoutePattern> patterns = {
        pcp::http::CompiledRoutePattern(pattern_str)};

    pcp::http::ServletCallback callback =
        [auth, ratelimiter, proxied_client, appservice](
            pcp::http::SynapseRequest& request,
            const pcp::http::PathCaptures& /*captures*/)
            -> pcp::http::ServletResult {
      const bool allow_guests = appservice.proxy_prefix->allow_guests;
      const auto requester =
          authenticate_request(*auth, request, allow_guests);
      ratelimiter->ratelimit(to_ratelimit_requester(requester));

      pcp::http::InboundProxyRequest inbound;
      inbound.method = request.method;
      inbound.uri = request.raw_uri;
      inbound.headers = to_client_headers(request.headers);
      inbound.body = request.body_as_string();

      const auto outbound = pcp::http::proxy_request_to_appservice(
          inbound, *proxied_client->agent(), appservice,
          {{"X-Matrix-User-Identifier", requester.user_id}});
      write_proxy_response(request, outbound);
      return std::nullopt;
    };

    for (const std::string_view method : kProxyMethods) {
      http_server.register_paths(method, patterns, callback,
                                 "ApplicationServiceClientProxy");
    }
  }
}

void register_appservice_federation_proxy_servlets(
    pcp::HomeServer& hs, pcp::http::JsonResource& http_server) {
  if (!hs.get_config().experimental.msc4512_enabled) {
    return;
  }
  std::make_shared<AppserviceFederationProxyRestServlet>(hs)->register_servlet(
      http_server);
}

void register_profile_push_misc_servlets(pcp::HomeServer& hs,
                                         pcp::http::JsonResource& http_server) {
  register_profile_servlets(hs, http_server);
  register_directory_servlets(hs, http_server);
  register_user_directory_servlets(hs, http_server);
  register_push_rule_servlets(hs, http_server);
  register_pusher_servlets(hs, http_server);
  register_voip_servlets(hs, http_server);
  register_matrixrtc_servlets(hs, http_server);
  register_rendezvous_servlets(hs, http_server);
  register_thirdparty_servlets(hs, http_server);
  register_media_servlets(hs, http_server);
  register_appservice_ping_servlets(hs, http_server);
  register_appservice_proxy_servlets(hs, http_server);
  register_appservice_federation_proxy_servlets(hs, http_server);
}

void register_e2ee_misc_servlets(pcp::HomeServer& hs,
                                 pcp::http::JsonResource& http_server) {
  register_e2ee_devices_servlets(hs, http_server);
  register_profile_push_misc_servlets(hs, http_server);
}

}  // namespace pcp::rest::client
