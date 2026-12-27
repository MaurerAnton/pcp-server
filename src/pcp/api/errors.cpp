#include "pcp/api/errors.hpp"

#include <cmath>
#include <sstream>
#include <typeinfo>

namespace pcp::api {

namespace {

// Вспомогательная функция нормализации дополнительных JSON-полей к объекту.
pcp::Json normalize_additional_fields(pcp::Json fields) {
  if (fields.is_object()) {
    return fields;
  }
  return pcp::Json::object();
}

// Форматирует сообщение базового исключения CodeMessageException: "<code>: <msg>".
std::string format_code_message(int code, std::string_view msg) {
  std::string out;
  out.reserve(16 + msg.size());
  out.append(std::to_string(code));
  out.append(": ");
  out.append(msg);
  return out;
}

// Формирует заголовок WWW-Authenticate для OAuthInsufficientScopeError.
HttpHeaders build_oauth_scope_headers(const std::vector<std::string>& required_scopes) {
  std::string scope_list;
  for (std::size_t i = 0; i < required_scopes.size(); ++i) {
    if (i > 0) {
      scope_list.push_back(' ');
    }
    scope_list.append(required_scopes[i]);
  }
  return HttpHeaders{
      {"WWW-Authenticate", "Bearer error=\"insufficient_scope\", scope=\"" + scope_list + "\""},
  };
}

// Формирует заголовки для LimitExceededError (Retry-After в секундах с округлением вверх).
std::optional<HttpHeaders> build_limit_exceeded_headers(
    std::optional<std::int64_t> retry_after_ms) {
  if (!retry_after_ms.has_value()) {
    return std::nullopt;
  }
  const auto retry_after_seconds = static_cast<std::int64_t>(
      std::ceil(static_cast<double>(*retry_after_ms) / 1000.0));
  return HttpHeaders{{"Retry-After", std::to_string(retry_after_seconds)}};
}

// Формирует дополнительные поля для UserLimitExceededError.
pcp::Json build_user_limit_fields(std::string_view info_uri, bool can_upgrade) {
  pcp::Json fields = pcp::Json::object();
  fields["info_uri"] = std::string(info_uri);
  if (can_upgrade) {
    fields["can_upgrade"] = true;
  }
  return fields;
}

// Проверяет корректность уровня серьезности FederationError.
std::string validate_federation_level(std::string_view level) {
  if (level != "FATAL" && level != "ERROR" && level != "WARN") {
    throw std::invalid_argument("Level is not valid: " + std::string(level));
  }
  return std::string(level);
}

// Форматирует сообщение FederationError: "<level> <code>: <reason>".
std::string format_federation_error_message(
    std::string_view level,
    int code,
    std::string_view reason) {
  std::string out;
  out.reserve(level.size() + 16 + reason.size());
  out.append(level);
  out.push_back(' ');
  out.append(std::to_string(code));
  out.append(": ");
  out.append(reason);
  return out;
}

// Форматирует сообщение FederationPullAttemptBackoffError.
std::string format_backoff_message(
    const std::vector<std::string>& event_ids,
    const std::optional<std::string>& message) {
  if (message.has_value() && !message->empty()) {
    return *message;
  }
  std::ostringstream oss;
  oss << "Not attempting to pull event_ids=[";
  for (std::size_t i = 0; i < event_ids.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << '\'' << event_ids[i] << '\'';
  }
  oss << "] because we already tried to pull them recently (backing off).";
  return oss.str();
}

// Извлекает тип и сообщение из std::exception_ptr для RequestSendFailed.
std::pair<std::string, std::string> describe_exception_ptr(
    const std::exception_ptr& ep,
    std::string_view fallback_type,
    std::string_view fallback_msg) {
  std::string type_name(fallback_type);
  std::string message(fallback_msg);
  if (ep && (type_name.empty() || message.empty())) {
    try {
      std::rethrow_exception(ep);
    } catch (const std::exception& ex) {
      if (type_name.empty()) {
        type_name = typeid(ex).name();
      }
      if (message.empty()) {
        message = ex.what();
      }
    } catch (...) {
      if (type_name.empty()) {
        type_name = "unknown";
      }
      if (message.empty()) {
        message = "unknown exception";
      }
    }
  }
  if (type_name.empty()) {
    type_name = "exception";
  }
  return {std::move(type_name), std::move(message)};
}

// Форматирует итоговое сообщение RequestSendFailed.
std::string format_request_send_failed(
    std::string_view inner_type,
    std::string_view inner_msg) {
  std::string out("Failed to send request: ");
  out.append(inner_type);
  out.append(": ");
  out.append(inner_msg);
  return out;
}

// Разбирает тело HTTP-ответа как JSON-объект Matrix-ошибки с безопасными значениями по умолчанию.
struct ParsedHttpErrorBody {
  std::string errcode;
  std::string errmsg;
  pcp::Json remaining_fields;
};

ParsedHttpErrorBody parse_http_error_body(
    const std::string& response,
    const std::string& fallback_msg) {
  pcp::Json parsed = pcp::Json::parse(response, nullptr, false);
  if (parsed.is_discarded() || !parsed.is_object()) {
    parsed = pcp::Json::object();
  }

  std::string errcode(Codes::UNKNOWN);
  if (auto it = parsed.find("errcode"); it != parsed.end()) {
    if (it->is_string()) {
      errcode = it->get<std::string>();
    }
    parsed.erase(it);
  }

  std::string errmsg = fallback_msg;
  if (auto it = parsed.find("error"); it != parsed.end()) {
    if (it->is_string()) {
      errmsg = it->get<std::string>();
    }
    parsed.erase(it);
  }

  return ParsedHttpErrorBody{
      std::move(errcode),
      std::move(errmsg),
      std::move(parsed),
  };
}

}  // namespace

std::string_view http_status_reason(int status_code) noexcept {
  switch (status_code) {
    case 100: return "Continue";
    case 101: return "Switching Protocols";
    case 102: return "Processing";
    case 103: return "Early Hints";
    case 200: return "OK";
    case 201: return "Created";
    case 202: return "Accepted";
    case 203: return "Non-Authoritative Information";
    case 204: return "No Content";
    case 205: return "Reset Content";
    case 206: return "Partial Content";
    case 207: return "Multi-Status";
    case 208: return "Already Reported";
    case 226: return "IM Used";
    case 300: return "Multiple Choices";
    case 301: return "Moved Permanently";
    case 302: return "Found";
    case 303: return "See Other";
    case 304: return "Not Modified";
    case 305: return "Use Proxy";
    case 307: return "Temporary Redirect";
    case 308: return "Permanent Redirect";
    case 400: return "Bad Request";
    case 401: return "Unauthorized";
    case 402: return "Payment Required";
    case 403: return "Forbidden";
    case 404: return "Not Found";
    case 405: return "Method Not Allowed";
    case 406: return "Not Acceptable";
    case 407: return "Proxy Authentication Required";
    case 408: return "Request Timeout";
    case 409: return "Conflict";
    case 410: return "Gone";
    case 411: return "Length Required";
    case 412: return "Precondition Failed";
    case 413: return "Payload Too Large";
    case 414: return "URI Too Long";
    case 415: return "Unsupported Media Type";
    case 416: return "Range Not Satisfiable";
    case 417: return "Expectation Failed";
    case 418: return "I'm a teapot";
    case 421: return "Misdirected Request";
    case 422: return "Unprocessable Entity";
    case 423: return "Locked";
    case 424: return "Failed Dependency";
    case 425: return "Too Early";
    case 426: return "Upgrade Required";
    case 428: return "Precondition Required";
    case 429: return "Too Many Requests";
    case 431: return "Request Header Fields Too Large";
    case 451: return "Unavailable For Legal Reasons";
    case 499: return "Client Closed Request";
    case 500: return "Internal Server Error";
    case 501: return "Not Implemented";
    case 502: return "Bad Gateway";
    case 503: return "Service Unavailable";
    case 504: return "Gateway Timeout";
    case 505: return "HTTP Version Not Supported";
    case 506: return "Variant Also Negotiates";
    case 507: return "Insufficient Storage";
    case 508: return "Loop Detected";
    case 510: return "Not Extended";
    case 511: return "Network Authentication Required";
    default: return "";
  }
}

bool is_valid_http_header_value(std::string_view value) noexcept {
  for (unsigned char ch : value) {
    if (!((ch >= 0x20 && ch <= 0x7E) || ch == '\t')) {
      return false;
    }
  }
  return true;
}

void validate_http_headers(const HttpHeaders& headers) {
  for (const auto& entry : headers) {
    if (!is_valid_http_header_value(entry.second)) {
      throw std::invalid_argument(
          "Could not construct SynapseError: header value is not valid ASCII");
    }
  }
}

std::string_view errcode_to_string(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::UNRECOGNIZED: return Codes::UNRECOGNIZED;
    case ErrorCode::UNAUTHORIZED: return Codes::UNAUTHORIZED;
    case ErrorCode::FORBIDDEN: return Codes::FORBIDDEN;
    case ErrorCode::BAD_JSON: return Codes::BAD_JSON;
    case ErrorCode::NOT_JSON: return Codes::NOT_JSON;
    case ErrorCode::USER_IN_USE: return Codes::USER_IN_USE;
    case ErrorCode::ROOM_IN_USE: return Codes::ROOM_IN_USE;
    case ErrorCode::BAD_PAGINATION: return Codes::BAD_PAGINATION;
    case ErrorCode::BAD_STATE: return Codes::BAD_STATE;
    case ErrorCode::UNKNOWN: return Codes::UNKNOWN;
    case ErrorCode::NOT_FOUND: return Codes::NOT_FOUND;
    case ErrorCode::MISSING_TOKEN: return Codes::MISSING_TOKEN;
    case ErrorCode::UNKNOWN_TOKEN: return Codes::UNKNOWN_TOKEN;
    case ErrorCode::GUEST_ACCESS_FORBIDDEN: return Codes::GUEST_ACCESS_FORBIDDEN;
    case ErrorCode::LIMIT_EXCEEDED: return Codes::LIMIT_EXCEEDED;
    case ErrorCode::CAPTCHA_NEEDED: return Codes::CAPTCHA_NEEDED;
    case ErrorCode::CAPTCHA_INVALID: return Codes::CAPTCHA_INVALID;
    case ErrorCode::MISSING_PARAM: return Codes::MISSING_PARAM;
    case ErrorCode::INVALID_PARAM: return Codes::INVALID_PARAM;
    case ErrorCode::TOO_LARGE: return Codes::TOO_LARGE;
    case ErrorCode::EXCLUSIVE: return Codes::EXCLUSIVE;
    case ErrorCode::THREEPID_AUTH_FAILED: return Codes::THREEPID_AUTH_FAILED;
    case ErrorCode::THREEPID_IN_USE: return Codes::THREEPID_IN_USE;
    case ErrorCode::THREEPID_NOT_FOUND: return Codes::THREEPID_NOT_FOUND;
    case ErrorCode::THREEPID_DENIED: return Codes::THREEPID_DENIED;
    case ErrorCode::INVALID_USERNAME: return Codes::INVALID_USERNAME;
    case ErrorCode::THREEPID_MEDIUM_NOT_SUPPORTED: return Codes::THREEPID_MEDIUM_NOT_SUPPORTED;
    case ErrorCode::SERVER_NOT_TRUSTED: return Codes::SERVER_NOT_TRUSTED;
    case ErrorCode::CONSENT_NOT_GIVEN: return Codes::CONSENT_NOT_GIVEN;
    case ErrorCode::CANNOT_LEAVE_SERVER_NOTICE_ROOM: return Codes::CANNOT_LEAVE_SERVER_NOTICE_ROOM;
    case ErrorCode::RESOURCE_LIMIT_EXCEEDED: return Codes::RESOURCE_LIMIT_EXCEEDED;
    case ErrorCode::UNSUPPORTED_ROOM_VERSION: return Codes::UNSUPPORTED_ROOM_VERSION;
    case ErrorCode::INCOMPATIBLE_ROOM_VERSION: return Codes::INCOMPATIBLE_ROOM_VERSION;
    case ErrorCode::WRONG_ROOM_KEYS_VERSION: return Codes::WRONG_ROOM_KEYS_VERSION;
    case ErrorCode::EXPIRED_ACCOUNT: return Codes::EXPIRED_ACCOUNT;
    case ErrorCode::PASSWORD_TOO_SHORT: return Codes::PASSWORD_TOO_SHORT;
    case ErrorCode::PASSWORD_NO_DIGIT: return Codes::PASSWORD_NO_DIGIT;
    case ErrorCode::PASSWORD_NO_UPPERCASE: return Codes::PASSWORD_NO_UPPERCASE;
    case ErrorCode::PASSWORD_NO_LOWERCASE: return Codes::PASSWORD_NO_LOWERCASE;
    case ErrorCode::PASSWORD_NO_SYMBOL: return Codes::PASSWORD_NO_SYMBOL;
    case ErrorCode::PASSWORD_IN_DICTIONARY: return Codes::PASSWORD_IN_DICTIONARY;
    case ErrorCode::WEAK_PASSWORD: return Codes::WEAK_PASSWORD;
    case ErrorCode::INVALID_SIGNATURE: return Codes::INVALID_SIGNATURE;
    case ErrorCode::USER_DEACTIVATED: return Codes::USER_DEACTIVATED;
    case ErrorCode::USER_LOCKED: return Codes::USER_LOCKED;
    case ErrorCode::NOT_YET_UPLOADED: return Codes::NOT_YET_UPLOADED;
    case ErrorCode::CANNOT_OVERWRITE_MEDIA: return Codes::CANNOT_OVERWRITE_MEDIA;
    case ErrorCode::ALREADY_JOINED: return Codes::ALREADY_JOINED;
    case ErrorCode::NOT_JOINED: return Codes::NOT_JOINED;
    case ErrorCode::INSUFFICIENT_POWER: return Codes::INSUFFICIENT_POWER;
    case ErrorCode::USER_ACCOUNT_SUSPENDED: return Codes::USER_ACCOUNT_SUSPENDED;
    case ErrorCode::BAD_ALIAS: return Codes::BAD_ALIAS;
    case ErrorCode::UNABLE_AUTHORISE_JOIN: return Codes::UNABLE_AUTHORISE_JOIN;
    case ErrorCode::UNABLE_TO_GRANT_JOIN: return Codes::UNABLE_TO_GRANT_JOIN;
    case ErrorCode::UNREDACTED_CONTENT_DELETED: return Codes::UNREDACTED_CONTENT_DELETED;
    case ErrorCode::UNABLE_DUE_TO_PARTIAL_STATE: return Codes::UNABLE_DUE_TO_PARTIAL_STATE;
    case ErrorCode::USER_AWAITING_APPROVAL: return Codes::USER_AWAITING_APPROVAL;
    case ErrorCode::AS_PING_URL_NOT_SET: return Codes::AS_PING_URL_NOT_SET;
    case ErrorCode::AS_PING_BAD_STATUS: return Codes::AS_PING_BAD_STATUS;
    case ErrorCode::AS_PING_CONNECTION_TIMEOUT: return Codes::AS_PING_CONNECTION_TIMEOUT;
    case ErrorCode::AS_PING_CONNECTION_FAILED: return Codes::AS_PING_CONNECTION_FAILED;
    case ErrorCode::AS_FEDPROXY_NO_PROXY_PREFIX: return Codes::AS_FEDPROXY_NO_PROXY_PREFIX;
    case ErrorCode::AS_FEDPROXY_PATH_NOT_ALLOWED: return Codes::AS_FEDPROXY_PATH_NOT_ALLOWED;
    case ErrorCode::AS_FEDPROXY_CONNECTION_FAILED: return Codes::AS_FEDPROXY_CONNECTION_FAILED;
    case ErrorCode::AS_FEDPROXY_DESTINATION_DENIED: return Codes::AS_FEDPROXY_DESTINATION_DENIED;
    case ErrorCode::DUPLICATE_ANNOTATION: return Codes::DUPLICATE_ANNOTATION;
    case ErrorCode::UNKNOWN_POS: return Codes::UNKNOWN_POS;
    case ErrorCode::PROFILE_TOO_LARGE: return Codes::PROFILE_TOO_LARGE;
    case ErrorCode::KEY_TOO_LARGE: return Codes::KEY_TOO_LARGE;
    case ErrorCode::DELAY_TOO_LARGE: return Codes::DELAY_TOO_LARGE;
    case ErrorCode::INVITE_BLOCKED: return Codes::INVITE_BLOCKED;
    case ErrorCode::APPSERVICE_LOGIN_UNSUPPORTED: return Codes::APPSERVICE_LOGIN_UNSUPPORTED;
    case ErrorCode::MSC4306_CONFLICTING_UNSUBSCRIPTION: return Codes::MSC4306_CONFLICTING_UNSUBSCRIPTION;
    case ErrorCode::MSC4306_NOT_IN_THREAD: return Codes::MSC4306_NOT_IN_THREAD;
    case ErrorCode::UNKNOWN_DEVICE: return Codes::UNKNOWN_DEVICE;
    case ErrorCode::USER_LIMIT_EXCEEDED: return Codes::USER_LIMIT_EXCEEDED;
  }
  return Codes::UNKNOWN;
}

std::optional<ErrorCode> errcode_from_string(std::string_view errcode) noexcept {
  static const std::unordered_map<std::string_view, ErrorCode> kLookup = {
      {Codes::UNRECOGNIZED, ErrorCode::UNRECOGNIZED},
      {Codes::UNAUTHORIZED, ErrorCode::UNAUTHORIZED},
      {Codes::FORBIDDEN, ErrorCode::FORBIDDEN},
      {Codes::BAD_JSON, ErrorCode::BAD_JSON},
      {Codes::NOT_JSON, ErrorCode::NOT_JSON},
      {Codes::USER_IN_USE, ErrorCode::USER_IN_USE},
      {Codes::ROOM_IN_USE, ErrorCode::ROOM_IN_USE},
      {Codes::BAD_PAGINATION, ErrorCode::BAD_PAGINATION},
      {Codes::BAD_STATE, ErrorCode::BAD_STATE},
      {Codes::UNKNOWN, ErrorCode::UNKNOWN},
      {Codes::NOT_FOUND, ErrorCode::NOT_FOUND},
      {Codes::MISSING_TOKEN, ErrorCode::MISSING_TOKEN},
      {Codes::UNKNOWN_TOKEN, ErrorCode::UNKNOWN_TOKEN},
      {Codes::GUEST_ACCESS_FORBIDDEN, ErrorCode::GUEST_ACCESS_FORBIDDEN},
      {Codes::LIMIT_EXCEEDED, ErrorCode::LIMIT_EXCEEDED},
      {Codes::CAPTCHA_NEEDED, ErrorCode::CAPTCHA_NEEDED},
      {Codes::CAPTCHA_INVALID, ErrorCode::CAPTCHA_INVALID},
      {Codes::MISSING_PARAM, ErrorCode::MISSING_PARAM},
      {Codes::INVALID_PARAM, ErrorCode::INVALID_PARAM},
      {Codes::TOO_LARGE, ErrorCode::TOO_LARGE},
      {Codes::EXCLUSIVE, ErrorCode::EXCLUSIVE},
      {Codes::THREEPID_AUTH_FAILED, ErrorCode::THREEPID_AUTH_FAILED},
      {Codes::THREEPID_IN_USE, ErrorCode::THREEPID_IN_USE},
      {Codes::THREEPID_NOT_FOUND, ErrorCode::THREEPID_NOT_FOUND},
      {Codes::THREEPID_DENIED, ErrorCode::THREEPID_DENIED},
      {Codes::INVALID_USERNAME, ErrorCode::INVALID_USERNAME},
      {Codes::THREEPID_MEDIUM_NOT_SUPPORTED, ErrorCode::THREEPID_MEDIUM_NOT_SUPPORTED},
      {Codes::SERVER_NOT_TRUSTED, ErrorCode::SERVER_NOT_TRUSTED},
      {Codes::CONSENT_NOT_GIVEN, ErrorCode::CONSENT_NOT_GIVEN},
      {Codes::CANNOT_LEAVE_SERVER_NOTICE_ROOM, ErrorCode::CANNOT_LEAVE_SERVER_NOTICE_ROOM},
      {Codes::RESOURCE_LIMIT_EXCEEDED, ErrorCode::RESOURCE_LIMIT_EXCEEDED},
      {Codes::UNSUPPORTED_ROOM_VERSION, ErrorCode::UNSUPPORTED_ROOM_VERSION},
      {Codes::INCOMPATIBLE_ROOM_VERSION, ErrorCode::INCOMPATIBLE_ROOM_VERSION},
      {Codes::WRONG_ROOM_KEYS_VERSION, ErrorCode::WRONG_ROOM_KEYS_VERSION},
      {Codes::EXPIRED_ACCOUNT, ErrorCode::EXPIRED_ACCOUNT},
      {Codes::PASSWORD_TOO_SHORT, ErrorCode::PASSWORD_TOO_SHORT},
      {Codes::PASSWORD_NO_DIGIT, ErrorCode::PASSWORD_NO_DIGIT},
      {Codes::PASSWORD_NO_UPPERCASE, ErrorCode::PASSWORD_NO_UPPERCASE},
      {Codes::PASSWORD_NO_LOWERCASE, ErrorCode::PASSWORD_NO_LOWERCASE},
      {Codes::PASSWORD_NO_SYMBOL, ErrorCode::PASSWORD_NO_SYMBOL},
      {Codes::PASSWORD_IN_DICTIONARY, ErrorCode::PASSWORD_IN_DICTIONARY},
      {Codes::WEAK_PASSWORD, ErrorCode::WEAK_PASSWORD},
      {Codes::INVALID_SIGNATURE, ErrorCode::INVALID_SIGNATURE},
      {Codes::USER_DEACTIVATED, ErrorCode::USER_DEACTIVATED},
      {Codes::USER_LOCKED, ErrorCode::USER_LOCKED},
      {Codes::NOT_YET_UPLOADED, ErrorCode::NOT_YET_UPLOADED},
      {Codes::CANNOT_OVERWRITE_MEDIA, ErrorCode::CANNOT_OVERWRITE_MEDIA},
      {Codes::ALREADY_JOINED, ErrorCode::ALREADY_JOINED},
      {Codes::NOT_JOINED, ErrorCode::NOT_JOINED},
      {Codes::INSUFFICIENT_POWER, ErrorCode::INSUFFICIENT_POWER},
      {Codes::USER_ACCOUNT_SUSPENDED, ErrorCode::USER_ACCOUNT_SUSPENDED},
      {Codes::BAD_ALIAS, ErrorCode::BAD_ALIAS},
      {Codes::UNABLE_AUTHORISE_JOIN, ErrorCode::UNABLE_AUTHORISE_JOIN},
      {Codes::UNABLE_TO_GRANT_JOIN, ErrorCode::UNABLE_TO_GRANT_JOIN},
      {Codes::UNREDACTED_CONTENT_DELETED, ErrorCode::UNREDACTED_CONTENT_DELETED},
      {Codes::UNABLE_DUE_TO_PARTIAL_STATE, ErrorCode::UNABLE_DUE_TO_PARTIAL_STATE},
      {Codes::USER_AWAITING_APPROVAL, ErrorCode::USER_AWAITING_APPROVAL},
      {Codes::AS_PING_URL_NOT_SET, ErrorCode::AS_PING_URL_NOT_SET},
      {Codes::AS_PING_BAD_STATUS, ErrorCode::AS_PING_BAD_STATUS},
      {Codes::AS_PING_CONNECTION_TIMEOUT, ErrorCode::AS_PING_CONNECTION_TIMEOUT},
      {Codes::AS_PING_CONNECTION_FAILED, ErrorCode::AS_PING_CONNECTION_FAILED},
      {Codes::AS_FEDPROXY_NO_PROXY_PREFIX, ErrorCode::AS_FEDPROXY_NO_PROXY_PREFIX},
      {Codes::AS_FEDPROXY_PATH_NOT_ALLOWED, ErrorCode::AS_FEDPROXY_PATH_NOT_ALLOWED},
      {Codes::AS_FEDPROXY_CONNECTION_FAILED, ErrorCode::AS_FEDPROXY_CONNECTION_FAILED},
      {Codes::AS_FEDPROXY_DESTINATION_DENIED, ErrorCode::AS_FEDPROXY_DESTINATION_DENIED},
      {Codes::DUPLICATE_ANNOTATION, ErrorCode::DUPLICATE_ANNOTATION},
      {Codes::UNKNOWN_POS, ErrorCode::UNKNOWN_POS},
      {Codes::PROFILE_TOO_LARGE, ErrorCode::PROFILE_TOO_LARGE},
      {Codes::KEY_TOO_LARGE, ErrorCode::KEY_TOO_LARGE},
      {Codes::DELAY_TOO_LARGE, ErrorCode::DELAY_TOO_LARGE},
      {Codes::INVITE_BLOCKED, ErrorCode::INVITE_BLOCKED},
      {Codes::APPSERVICE_LOGIN_UNSUPPORTED, ErrorCode::APPSERVICE_LOGIN_UNSUPPORTED},
      {Codes::MSC4306_CONFLICTING_UNSUBSCRIPTION, ErrorCode::MSC4306_CONFLICTING_UNSUBSCRIPTION},
      {Codes::MSC4306_NOT_IN_THREAD, ErrorCode::MSC4306_NOT_IN_THREAD},
      {Codes::UNKNOWN_DEVICE, ErrorCode::UNKNOWN_DEVICE},
      {Codes::USER_LIMIT_EXCEEDED, ErrorCode::USER_LIMIT_EXCEEDED},
  };

  if (auto it = kLookup.find(errcode); it != kLookup.end()) {
    return it->second;
  }
  return std::nullopt;
}

std::string_view Codes::to_string(ErrorCode code) noexcept {
  return errcode_to_string(code);
}

std::optional<ErrorCode> Codes::from_string(std::string_view errcode) noexcept {
  return errcode_from_string(errcode);
}

bool Codes::is_known(std::string_view errcode) noexcept {
  return errcode_from_string(errcode).has_value();
}

const std::vector<std::string_view>& Codes::all() {
  static const std::vector<std::string_view> kAll = {
      Codes::UNRECOGNIZED,
      Codes::UNAUTHORIZED,
      Codes::FORBIDDEN,
      Codes::BAD_JSON,
      Codes::NOT_JSON,
      Codes::USER_IN_USE,
      Codes::ROOM_IN_USE,
      Codes::BAD_PAGINATION,
      Codes::BAD_STATE,
      Codes::UNKNOWN,
      Codes::NOT_FOUND,
      Codes::MISSING_TOKEN,
      Codes::UNKNOWN_TOKEN,
      Codes::GUEST_ACCESS_FORBIDDEN,
      Codes::LIMIT_EXCEEDED,
      Codes::CAPTCHA_NEEDED,
      Codes::CAPTCHA_INVALID,
      Codes::MISSING_PARAM,
      Codes::INVALID_PARAM,
      Codes::TOO_LARGE,
      Codes::EXCLUSIVE,
      Codes::THREEPID_AUTH_FAILED,
      Codes::THREEPID_IN_USE,
      Codes::THREEPID_NOT_FOUND,
      Codes::THREEPID_DENIED,
      Codes::INVALID_USERNAME,
      Codes::THREEPID_MEDIUM_NOT_SUPPORTED,
      Codes::SERVER_NOT_TRUSTED,
      Codes::CONSENT_NOT_GIVEN,
      Codes::CANNOT_LEAVE_SERVER_NOTICE_ROOM,
      Codes::RESOURCE_LIMIT_EXCEEDED,
      Codes::UNSUPPORTED_ROOM_VERSION,
      Codes::INCOMPATIBLE_ROOM_VERSION,
      Codes::WRONG_ROOM_KEYS_VERSION,
      Codes::EXPIRED_ACCOUNT,
      Codes::PASSWORD_TOO_SHORT,
      Codes::PASSWORD_NO_DIGIT,
      Codes::PASSWORD_NO_UPPERCASE,
      Codes::PASSWORD_NO_LOWERCASE,
      Codes::PASSWORD_NO_SYMBOL,
      Codes::PASSWORD_IN_DICTIONARY,
      Codes::WEAK_PASSWORD,
      Codes::INVALID_SIGNATURE,
      Codes::USER_DEACTIVATED,
      Codes::USER_LOCKED,
      Codes::NOT_YET_UPLOADED,
      Codes::CANNOT_OVERWRITE_MEDIA,
      Codes::ALREADY_JOINED,
      Codes::NOT_JOINED,
      Codes::INSUFFICIENT_POWER,
      Codes::USER_ACCOUNT_SUSPENDED,
      Codes::BAD_ALIAS,
      Codes::UNABLE_AUTHORISE_JOIN,
      Codes::UNABLE_TO_GRANT_JOIN,
      Codes::UNREDACTED_CONTENT_DELETED,
      Codes::UNABLE_DUE_TO_PARTIAL_STATE,
      Codes::USER_AWAITING_APPROVAL,
      Codes::AS_PING_URL_NOT_SET,
      Codes::AS_PING_BAD_STATUS,
      Codes::AS_PING_CONNECTION_TIMEOUT,
      Codes::AS_PING_CONNECTION_FAILED,
      Codes::AS_FEDPROXY_NO_PROXY_PREFIX,
      Codes::AS_FEDPROXY_PATH_NOT_ALLOWED,
      Codes::AS_FEDPROXY_CONNECTION_FAILED,
      Codes::AS_FEDPROXY_DESTINATION_DENIED,
      Codes::DUPLICATE_ANNOTATION,
      Codes::UNKNOWN_POS,
      Codes::PROFILE_TOO_LARGE,
      Codes::KEY_TOO_LARGE,
      Codes::DELAY_TOO_LARGE,
      Codes::INVITE_BLOCKED,
      Codes::APPSERVICE_LOGIN_UNSUPPORTED,
      Codes::MSC4306_CONFLICTING_UNSUBSCRIPTION,
      Codes::MSC4306_NOT_IN_THREAD,
      Codes::UNKNOWN_DEVICE,
      Codes::USER_LIMIT_EXCEEDED,
  };
  return kAll;
}

int default_http_status_for_errcode(ErrorCode code) noexcept {
  switch (code) {
    case ErrorCode::UNRECOGNIZED:
    case ErrorCode::BAD_JSON:
    case ErrorCode::NOT_JSON:
    case ErrorCode::USER_IN_USE:
    case ErrorCode::ROOM_IN_USE:
    case ErrorCode::BAD_PAGINATION:
    case ErrorCode::BAD_STATE:
    case ErrorCode::CAPTCHA_NEEDED:
    case ErrorCode::CAPTCHA_INVALID:
    case ErrorCode::MISSING_PARAM:
    case ErrorCode::INVALID_PARAM:
    case ErrorCode::EXCLUSIVE:
    case ErrorCode::THREEPID_AUTH_FAILED:
    case ErrorCode::THREEPID_IN_USE:
    case ErrorCode::THREEPID_NOT_FOUND:
    case ErrorCode::INVALID_USERNAME:
    case ErrorCode::THREEPID_MEDIUM_NOT_SUPPORTED:
    case ErrorCode::SERVER_NOT_TRUSTED:
    case ErrorCode::CANNOT_LEAVE_SERVER_NOTICE_ROOM:
    case ErrorCode::UNSUPPORTED_ROOM_VERSION:
    case ErrorCode::INCOMPATIBLE_ROOM_VERSION:
    case ErrorCode::PASSWORD_TOO_SHORT:
    case ErrorCode::PASSWORD_NO_DIGIT:
    case ErrorCode::PASSWORD_NO_UPPERCASE:
    case ErrorCode::PASSWORD_NO_LOWERCASE:
    case ErrorCode::PASSWORD_NO_SYMBOL:
    case ErrorCode::PASSWORD_IN_DICTIONARY:
    case ErrorCode::WEAK_PASSWORD:
    case ErrorCode::INVALID_SIGNATURE:
    case ErrorCode::BAD_ALIAS:
    case ErrorCode::UNABLE_AUTHORISE_JOIN:
    case ErrorCode::UNABLE_TO_GRANT_JOIN:
    case ErrorCode::UNABLE_DUE_TO_PARTIAL_STATE:
    case ErrorCode::AS_PING_URL_NOT_SET:
    case ErrorCode::AS_FEDPROXY_NO_PROXY_PREFIX:
    case ErrorCode::DUPLICATE_ANNOTATION:
    case ErrorCode::UNKNOWN_POS:
    case ErrorCode::PROFILE_TOO_LARGE:
    case ErrorCode::KEY_TOO_LARGE:
    case ErrorCode::DELAY_TOO_LARGE:
    case ErrorCode::APPSERVICE_LOGIN_UNSUPPORTED:
    case ErrorCode::MSC4306_NOT_IN_THREAD:
      return HttpStatus::BAD_REQUEST;

    case ErrorCode::UNAUTHORIZED:
    case ErrorCode::MISSING_TOKEN:
    case ErrorCode::UNKNOWN_TOKEN:
    case ErrorCode::EXPIRED_ACCOUNT:
    case ErrorCode::USER_LOCKED:
      return HttpStatus::UNAUTHORIZED;

    case ErrorCode::FORBIDDEN:
    case ErrorCode::GUEST_ACCESS_FORBIDDEN:
    case ErrorCode::THREEPID_DENIED:
    case ErrorCode::CONSENT_NOT_GIVEN:
    case ErrorCode::RESOURCE_LIMIT_EXCEEDED:
    case ErrorCode::WRONG_ROOM_KEYS_VERSION:
    case ErrorCode::USER_DEACTIVATED:
    case ErrorCode::ALREADY_JOINED:
    case ErrorCode::NOT_JOINED:
    case ErrorCode::INSUFFICIENT_POWER:
    case ErrorCode::USER_ACCOUNT_SUSPENDED:
    case ErrorCode::USER_AWAITING_APPROVAL:
    case ErrorCode::AS_FEDPROXY_PATH_NOT_ALLOWED:
    case ErrorCode::AS_FEDPROXY_DESTINATION_DENIED:
    case ErrorCode::INVITE_BLOCKED:
    case ErrorCode::USER_LIMIT_EXCEEDED:
      return HttpStatus::FORBIDDEN;

    case ErrorCode::NOT_FOUND:
    case ErrorCode::UNREDACTED_CONTENT_DELETED:
    case ErrorCode::UNKNOWN_DEVICE:
      return HttpStatus::NOT_FOUND;

    case ErrorCode::CANNOT_OVERWRITE_MEDIA:
    case ErrorCode::MSC4306_CONFLICTING_UNSUBSCRIPTION:
      return HttpStatus::CONFLICT;

    case ErrorCode::TOO_LARGE:
      return HttpStatus::PAYLOAD_TOO_LARGE;

    case ErrorCode::LIMIT_EXCEEDED:
      return HttpStatus::TOO_MANY_REQUESTS;

    case ErrorCode::AS_PING_BAD_STATUS:
    case ErrorCode::AS_PING_CONNECTION_FAILED:
    case ErrorCode::AS_FEDPROXY_CONNECTION_FAILED:
      return HttpStatus::BAD_GATEWAY;

    case ErrorCode::NOT_YET_UPLOADED:
    case ErrorCode::AS_PING_CONNECTION_TIMEOUT:
      return HttpStatus::GATEWAY_TIMEOUT;

    case ErrorCode::UNKNOWN:
      return HttpStatus::INTERNAL_SERVER_ERROR;
  }
  return HttpStatus::INTERNAL_SERVER_ERROR;
}

int default_http_status_for_errcode(std::string_view errcode) noexcept {
  if (const auto parsed = errcode_from_string(errcode)) {
    return default_http_status_for_errcode(*parsed);
  }
  return HttpStatus::INTERNAL_SERVER_ERROR;
}

bool operator==(ErrorCode lhs, std::string_view rhs) noexcept {
  return errcode_to_string(lhs) == rhs;
}

void to_json(pcp::Json& j, ErrorCode code) {
  j = std::string(errcode_to_string(code));
}

void from_json(const pcp::Json& j, ErrorCode& code) {
  if (!j.is_string()) {
    throw std::invalid_argument("Expected string for Matrix error code");
  }
  const auto str = j.get<std::string>();
  const auto parsed = errcode_from_string(str);
  if (!parsed.has_value()) {
    throw std::invalid_argument("Unknown Matrix error code: " + str);
  }
  code = *parsed;
}

pcp::Json cs_error(
    std::string_view msg,
    std::string_view code,
    const pcp::Json& extra) {
  pcp::Json err = pcp::Json::object();
  err["error"] = std::string(msg);
  err["errcode"] = std::string(code);
  if (extra.is_object()) {
    for (auto it = extra.begin(); it != extra.end(); ++it) {
      err[it.key()] = it.value();
    }
  }
  return err;
}

pcp::Json cs_error(
    std::string_view msg,
    ErrorCode code,
    const pcp::Json& extra) {
  return cs_error(msg, errcode_to_string(code), extra);
}

// --- CodeMessageException ---

CodeMessageException::CodeMessageException(
    int code_in,
    std::string_view msg_in,
    std::optional<HttpHeaders> headers_in)
    : std::runtime_error(format_code_message(code_in, msg_in)),
      code(code_in),
      msg(msg_in),
      headers(std::move(headers_in)) {}

bool CodeMessageException::has_headers() const noexcept {
  return headers.has_value() && !headers->empty();
}

void CodeMessageException::set_header(std::string name, std::string value) {
  if (!headers.has_value()) {
    headers.emplace();
  }
  (*headers)[std::move(name)] = std::move(value);
}

// --- RedirectException ---

RedirectException::RedirectException(std::string_view location_in, int http_code)
    : CodeMessageException(http_code, "Redirect to " + std::string(location_in)),
      location(location_in) {}

// --- SynapseError ---

SynapseError::SynapseError(
    int code_in,
    std::string_view msg_in,
    std::string_view errcode_in,
    pcp::Json additional_fields_in,
    std::optional<HttpHeaders> headers_in)
    : CodeMessageException(code_in, msg_in, std::move(headers_in)),
      errcode(errcode_in),
      additional_fields(normalize_additional_fields(std::move(additional_fields_in))) {}

SynapseError::SynapseError(
    int code_in,
    std::string_view msg_in,
    ErrorCode errcode_in,
    pcp::Json additional_fields_in,
    std::optional<HttpHeaders> headers_in)
    : SynapseError(
          code_in,
          msg_in,
          errcode_to_string(errcode_in),
          std::move(additional_fields_in),
          std::move(headers_in)) {}

SynapseError SynapseError::create_validated(
    int code_in,
    std::string_view msg_in,
    std::string_view errcode_in,
    pcp::Json additional_fields_in,
    std::optional<HttpHeaders> headers_in) {
  if (headers_in.has_value()) {
    validate_http_headers(*headers_in);
  }
  return SynapseError(
      code_in,
      msg_in,
      errcode_in,
      std::move(additional_fields_in),
      std::move(headers_in));
}

pcp::Json SynapseError::error_dict(const ErrorFormatOptions& /*options*/) const {
  return cs_error(msg, errcode, additional_fields);
}

pcp::Json SynapseError::to_dict(const ErrorFormatOptions& options) const {
  return error_dict(options);
}

pcp::Json SynapseError::to_json(const ErrorFormatOptions& options) const {
  return error_dict(options);
}

std::optional<std::string> SynapseError::debug_context() const {
  return std::nullopt;
}

void to_json(pcp::Json& j, const SynapseError& err) {
  j = err.error_dict();
}

// --- InvalidAPICallError ---

InvalidAPICallError::InvalidAPICallError(std::string_view msg_in)
    : SynapseError(HttpStatus::BAD_REQUEST, msg_in, Codes::BAD_JSON) {}

// --- InvalidProxyCredentialsError ---

InvalidProxyCredentialsError::InvalidProxyCredentialsError(
    std::string_view msg_in,
    std::string_view errcode_in)
    : SynapseError(HttpStatus::UNAUTHORIZED, msg_in, errcode_in) {}

InvalidProxyCredentialsError::InvalidProxyCredentialsError(
    std::string_view msg_in,
    ErrorCode errcode_in)
    : InvalidProxyCredentialsError(msg_in, errcode_to_string(errcode_in)) {}

// --- ProxiedRequestError ---

ProxiedRequestError::ProxiedRequestError(
    int code_in,
    std::string_view msg_in,
    std::string_view errcode_in,
    pcp::Json additional_fields_in)
    : SynapseError(code_in, msg_in, errcode_in, std::move(additional_fields_in)) {}

ProxiedRequestError::ProxiedRequestError(
    int code_in,
    std::string_view msg_in,
    ErrorCode errcode_in,
    pcp::Json additional_fields_in)
    : ProxiedRequestError(
          code_in,
          msg_in,
          errcode_to_string(errcode_in),
          std::move(additional_fields_in)) {}

// --- ConsentNotGivenError ---

ConsentNotGivenError::ConsentNotGivenError(
    std::string_view msg_in,
    std::string_view consent_uri_in)
    : SynapseError(HttpStatus::FORBIDDEN, msg_in, Codes::CONSENT_NOT_GIVEN),
      consent_uri(consent_uri_in) {}

pcp::Json ConsentNotGivenError::error_dict(const ErrorFormatOptions& /*options*/) const {
  return cs_error(msg, errcode, pcp::Json{{"consent_uri", consent_uri}});
}

// --- UserDeactivatedError ---

UserDeactivatedError::UserDeactivatedError(std::string_view msg_in)
    : SynapseError(HttpStatus::FORBIDDEN, msg_in, Codes::USER_DEACTIVATED) {}

// --- UserLockedError ---

UserLockedError::UserLockedError()
    : SynapseError(
          HttpStatus::UNAUTHORIZED,
          "User account has been locked",
          Codes::USER_LOCKED,
          pcp::Json{{"soft_logout", true}}) {}

// --- UserSuspendedError ---

UserSuspendedError::UserSuspendedError(std::string_view msg_in)
    : SynapseError(HttpStatus::FORBIDDEN, msg_in, Codes::USER_ACCOUNT_SUSPENDED) {}

// --- FederationDeniedError ---

FederationDeniedError::FederationDeniedError(std::optional<std::string> destination_in)
    : SynapseError(
          HttpStatus::FORBIDDEN,
          "Federation denied with " + destination_in.value_or("None") + ".",
          Codes::FORBIDDEN),
      destination(std::move(destination_in)) {}

// --- InteractiveAuthIncompleteError ---

InteractiveAuthIncompleteError::InteractiveAuthIncompleteError(
    std::string session_id_in,
    pcp::Json result_in)
    : std::runtime_error("Interactive auth not yet complete"),
      session_id(std::move(session_id_in)),
      result(std::move(result_in)) {}

int InteractiveAuthIncompleteError::http_status() const noexcept {
  return HttpStatus::UNAUTHORIZED;
}

pcp::Json InteractiveAuthIncompleteError::to_dict() const {
  return result;
}

pcp::Json InteractiveAuthIncompleteError::to_json() const {
  return result;
}

// --- UnrecognizedRequestError ---

UnrecognizedRequestError::UnrecognizedRequestError(std::string_view msg_in, int code_in)
    : SynapseError(code_in, msg_in, Codes::UNRECOGNIZED) {}

// --- NotFoundError ---

NotFoundError::NotFoundError(std::string_view msg_in, std::string_view errcode_in)
    : SynapseError(HttpStatus::NOT_FOUND, msg_in, errcode_in) {}

NotFoundError::NotFoundError(std::string_view msg_in, ErrorCode errcode_in)
    : NotFoundError(msg_in, errcode_to_string(errcode_in)) {}

// --- MediaNotFoundError ---

MediaNotFoundError::MediaNotFoundError(std::string_view msg_in)
    : NotFoundError(msg_in, Codes::NOT_FOUND) {}

// --- NotYetUploadedError ---

NotYetUploadedError::NotYetUploadedError(std::string_view msg_in)
    : SynapseError(HttpStatus::GATEWAY_TIMEOUT, msg_in, Codes::NOT_YET_UPLOADED) {}

// --- AuthError ---

AuthError::AuthError(
    int code_in,
    std::string_view msg_in,
    std::string_view errcode_in,
    pcp::Json additional_fields_in)
    : SynapseError(code_in, msg_in, errcode_in, std::move(additional_fields_in)) {}

AuthError::AuthError(
    int code_in,
    std::string_view msg_in,
    ErrorCode errcode_in,
    pcp::Json additional_fields_in)
    : AuthError(
          code_in,
          msg_in,
          errcode_to_string(errcode_in),
          std::move(additional_fields_in)) {}

// --- OAuthInsufficientScopeError ---

OAuthInsufficientScopeError::OAuthInsufficientScopeError(
    std::vector<std::string> required_scopes_in)
    : SynapseError(
          HttpStatus::UNAUTHORIZED,
          "Insufficient scope",
          Codes::FORBIDDEN,
          pcp::Json::object(),
          build_oauth_scope_headers(required_scopes_in)),
      required_scopes(std::move(required_scopes_in)) {}

// --- UnstableSpecAuthError ---

UnstableSpecAuthError::UnstableSpecAuthError(
    int code_in,
    std::string_view msg_in,
    std::string_view errcode_in,
    std::string_view previous_errcode_in,
    pcp::Json additional_fields_in)
    : AuthError(code_in, msg_in, errcode_in, std::move(additional_fields_in)),
      previous_errcode(previous_errcode_in) {}

UnstableSpecAuthError::UnstableSpecAuthError(
    int code_in,
    std::string_view msg_in,
    ErrorCode errcode_in,
    std::string_view previous_errcode_in,
    pcp::Json additional_fields_in)
    : UnstableSpecAuthError(
          code_in,
          msg_in,
          errcode_to_string(errcode_in),
          previous_errcode_in,
          std::move(additional_fields_in)) {}

UnstableSpecAuthError::UnstableSpecAuthError(
    int code_in,
    std::string_view msg_in,
    ErrorCode errcode_in,
    ErrorCode previous_errcode_in,
    pcp::Json additional_fields_in)
    : UnstableSpecAuthError(
          code_in,
          msg_in,
          errcode_to_string(errcode_in),
          errcode_to_string(previous_errcode_in),
          std::move(additional_fields_in)) {}

pcp::Json UnstableSpecAuthError::error_dict(const ErrorFormatOptions& options) const {
  pcp::Json extra = pcp::Json::object();
  if (options.msc3848_enabled) {
    extra["org.matrix.msc3848.unstable.errcode"] = errcode;
  }
  if (additional_fields.is_object()) {
    for (auto it = additional_fields.begin(); it != additional_fields.end(); ++it) {
      extra[it.key()] = it.value();
    }
  }
  // Upstream Synapse: errcode всегда = previous_errcode, а новый код идёт в org.matrix.msc3848.unstable.errcode.
  return cs_error(msg, previous_errcode, extra);
}

// --- InvalidClientCredentialsError ---

InvalidClientCredentialsError::InvalidClientCredentialsError(
    std::string_view msg_in,
    std::string_view errcode_in)
    : SynapseError(HttpStatus::UNAUTHORIZED, msg_in, errcode_in) {}

InvalidClientCredentialsError::InvalidClientCredentialsError(
    std::string_view msg_in,
    ErrorCode errcode_in)
    : InvalidClientCredentialsError(msg_in, errcode_to_string(errcode_in)) {}

// --- MissingClientTokenError ---

MissingClientTokenError::MissingClientTokenError(std::string_view msg_in)
    : InvalidClientCredentialsError(msg_in, Codes::MISSING_TOKEN) {}

// --- InvalidClientTokenError ---

InvalidClientTokenError::InvalidClientTokenError(
    std::string_view msg_in,
    bool soft_logout_in)
    : InvalidClientCredentialsError(msg_in, Codes::UNKNOWN_TOKEN),
      soft_logout(soft_logout_in) {}

pcp::Json InvalidClientTokenError::error_dict(const ErrorFormatOptions& options) const {
  pcp::Json d = InvalidClientCredentialsError::error_dict(options);
  d["soft_logout"] = soft_logout;
  return d;
}

// --- ResourceLimitError ---

ResourceLimitError::ResourceLimitError(
    int code_in,
    std::string_view msg_in,
    std::string_view errcode_in,
    std::optional<std::string> admin_contact_in,
    std::optional<std::string> limit_type_in)
    : SynapseError(code_in, msg_in, errcode_in),
      admin_contact(std::move(admin_contact_in)),
      limit_type(std::move(limit_type_in)) {}

pcp::Json ResourceLimitError::error_dict(const ErrorFormatOptions& /*options*/) const {
  pcp::Json extra = pcp::Json::object();
  extra["admin_contact"] =
      admin_contact.has_value() ? pcp::Json(*admin_contact) : pcp::Json(nullptr);
  extra["limit_type"] =
      limit_type.has_value() ? pcp::Json(*limit_type) : pcp::Json(nullptr);
  return cs_error(msg, errcode, extra);
}

// --- UserLimitExceededError ---

UserLimitExceededError::UserLimitExceededError(
    int code_in,
    std::string_view msg_in,
    std::string_view info_uri_in,
    bool can_upgrade_in)
    : SynapseError(
          code_in,
          msg_in,
          Codes::USER_LIMIT_EXCEEDED,
          build_user_limit_fields(info_uri_in, can_upgrade_in)),
      info_uri(info_uri_in),
      can_upgrade(can_upgrade_in) {}

// --- EventSizeError ---

EventSizeError::EventSizeError(std::string_view msg_in, bool unpersistable_in)
    : SynapseError(HttpStatus::PAYLOAD_TOO_LARGE, msg_in, Codes::TOO_LARGE),
      unpersistable(unpersistable_in) {}

// --- SyncError ---

SyncError::SyncError(int code_in, std::string_view msg_in, std::string_view errcode_in)
    : SynapseError(code_in, msg_in, errcode_in) {}

// --- InvalidCaptchaError ---

InvalidCaptchaError::InvalidCaptchaError(
    int code_in,
    std::string_view msg_in,
    std::optional<std::string> error_url_in,
    std::string_view errcode_in)
    : SynapseError(code_in, msg_in, errcode_in),
      error_url(std::move(error_url_in)) {}

pcp::Json InvalidCaptchaError::error_dict(const ErrorFormatOptions& /*options*/) const {
  pcp::Json extra = pcp::Json::object();
  extra["error_url"] = error_url.has_value() ? pcp::Json(*error_url) : pcp::Json(nullptr);
  return cs_error(msg, errcode, extra);
}

// --- LimitExceededError ---

LimitExceededError::LimitExceededError(
    std::string_view limiter_name_in,
    int code_in,
    std::optional<std::int64_t> retry_after_ms_in,
    std::string_view errcode_in,
    std::optional<double> pause_in)
    : SynapseError(
          code_in,
          "Too Many Requests",
          errcode_in,
          pcp::Json::object(),
          build_limit_exceeded_headers(retry_after_ms_in)),
      limiter_name(limiter_name_in),
      retry_after_ms(retry_after_ms_in),
      pause(pause_in) {}

pcp::Json LimitExceededError::error_dict(const ErrorFormatOptions& /*options*/) const {
  pcp::Json extra = pcp::Json::object();
  extra["retry_after_ms"] =
      retry_after_ms.has_value() ? pcp::Json(*retry_after_ms) : pcp::Json(nullptr);
  return cs_error(msg, errcode, extra);
}

std::optional<std::string> LimitExceededError::debug_context() const {
  return limiter_name;
}

// --- RoomKeysVersionError ---

RoomKeysVersionError::RoomKeysVersionError(std::string_view current_version_in)
    : SynapseError(
          HttpStatus::FORBIDDEN,
          "Wrong room_keys version",
          Codes::WRONG_ROOM_KEYS_VERSION),
      current_version(current_version_in) {}

pcp::Json RoomKeysVersionError::error_dict(const ErrorFormatOptions& /*options*/) const {
  return cs_error(msg, errcode, pcp::Json{{"current_version", current_version}});
}

// --- UnsupportedRoomVersionError ---

UnsupportedRoomVersionError::UnsupportedRoomVersionError(std::string_view msg_in)
    : SynapseError(HttpStatus::BAD_REQUEST, msg_in, Codes::UNSUPPORTED_ROOM_VERSION) {}

// --- ThreepidValidationError ---

ThreepidValidationError::ThreepidValidationError(
    std::string_view msg_in,
    std::string_view errcode_in)
    : SynapseError(HttpStatus::BAD_REQUEST, msg_in, errcode_in) {}

ThreepidValidationError::ThreepidValidationError(
    std::string_view msg_in,
    ErrorCode errcode_in)
    : ThreepidValidationError(msg_in, errcode_to_string(errcode_in)) {}

// --- IncompatibleRoomVersionError ---

IncompatibleRoomVersionError::IncompatibleRoomVersionError(std::string_view room_version_in)
    : SynapseError(
          HttpStatus::BAD_REQUEST,
          "Your homeserver does not support the features required to "
          "interact with this room",
          Codes::INCOMPATIBLE_ROOM_VERSION),
      room_version(room_version_in) {}

pcp::Json IncompatibleRoomVersionError::error_dict(
    const ErrorFormatOptions& /*options*/) const {
  return cs_error(msg, errcode, pcp::Json{{"room_version", room_version}});
}

// --- PasswordRefusedError ---

PasswordRefusedError::PasswordRefusedError(
    std::string_view msg_in,
    std::string_view errcode_in)
    : SynapseError(HttpStatus::BAD_REQUEST, msg_in, errcode_in) {}

PasswordRefusedError::PasswordRefusedError(
    std::string_view msg_in,
    ErrorCode errcode_in)
    : PasswordRefusedError(msg_in, errcode_to_string(errcode_in)) {}

// --- RequestSendFailed ---

RequestSendFailed::RequestSendFailed(
    std::pair<std::string, std::string> described,
    std::exception_ptr inner_exception_in,
    bool can_retry_in)
    : std::runtime_error(format_request_send_failed(described.first, described.second)),
      inner_exception(std::move(inner_exception_in)),
      inner_exception_type(std::move(described.first)),
      inner_exception_message(std::move(described.second)),
      can_retry(can_retry_in) {}

RequestSendFailed::RequestSendFailed(
    std::exception_ptr inner_exception_in,
    bool can_retry_in,
    std::string_view inner_type_in,
    std::string_view inner_msg_in)
    : RequestSendFailed(
          describe_exception_ptr(inner_exception_in, inner_type_in, inner_msg_in),
          inner_exception_in,
          can_retry_in) {}

RequestSendFailed::RequestSendFailed(
    const std::exception& inner_exception_in,
    bool can_retry_in)
    : RequestSendFailed(
          typeid(inner_exception_in).name(),
          inner_exception_in.what(),
          can_retry_in) {
  inner_exception = std::current_exception();
}

RequestSendFailed::RequestSendFailed(
    std::string_view inner_type_in,
    std::string_view inner_msg_in,
    bool can_retry_in)
    : std::runtime_error(format_request_send_failed(inner_type_in, inner_msg_in)),
      inner_exception(nullptr),
      inner_exception_type(inner_type_in),
      inner_exception_message(inner_msg_in),
      can_retry(can_retry_in) {}

// --- UnredactedContentDeletedError ---

UnredactedContentDeletedError::UnredactedContentDeletedError(
    std::optional<std::int64_t> content_keep_ms_in)
    : SynapseError(
          HttpStatus::NOT_FOUND,
          "The content for that event has already been erased from the database",
          Codes::UNREDACTED_CONTENT_DELETED),
      content_keep_ms(content_keep_ms_in) {}

pcp::Json UnredactedContentDeletedError::error_dict(
    const ErrorFormatOptions& /*options*/) const {
  pcp::Json extra = pcp::Json::object();
  if (content_keep_ms.has_value()) {
    extra["fi.mau.msc2815.content_keep_ms"] = *content_keep_ms;
  }
  return cs_error(msg, errcode, extra);
}

// --- NotApprovedError ---

NotApprovedError::NotApprovedError(
    std::string_view msg_in,
    std::string_view approval_notice_medium_in)
    : SynapseError(
          HttpStatus::FORBIDDEN,
          msg_in,
          Codes::USER_AWAITING_APPROVAL,
          pcp::Json{{"approval_notice_medium", std::string(approval_notice_medium_in)}}),
      approval_notice_medium(approval_notice_medium_in) {}

// --- FederationError ---

FederationError::FederationError(
    std::string_view level_in,
    int code_in,
    std::string_view reason_in,
    std::string_view affected_in,
    std::optional<std::string> source_in)
    : std::runtime_error(format_federation_error_message(
          validate_federation_level(level_in),
          code_in,
          reason_in)),
      level(level_in),
      code(code_in),
      reason(reason_in),
      affected(affected_in),
      source(std::move(source_in)) {}

pcp::Json FederationError::get_dict() const {
  const std::string& effective_source =
      (source.has_value() && !source->empty()) ? *source : affected;
  return pcp::Json{
      {"level", level},
      {"code", code},
      {"reason", reason},
      {"affected", affected},
      {"source", effective_source},
  };
}

pcp::Json FederationError::to_dict() const {
  return get_dict();
}

pcp::Json FederationError::to_json() const {
  return get_dict();
}

void to_json(pcp::Json& j, const FederationError& err) {
  j = err.get_dict();
}

// --- FederationPullAttemptBackoffError ---

FederationPullAttemptBackoffError::FederationPullAttemptBackoffError(
    std::vector<std::string> event_ids_in,
    std::optional<std::string> message_in,
    std::int64_t retry_after_ms_in)
    : std::runtime_error(format_backoff_message(event_ids_in, message_in)),
      event_ids(std::move(event_ids_in)),
      retry_after_ms(retry_after_ms_in) {}

// --- HttpResponseException ---

HttpResponseException::HttpResponseException(
    int code_in,
    std::string_view msg_in,
    std::string response_in)
    : CodeMessageException(code_in, msg_in),
      response(std::move(response_in)) {}

HttpResponseException::HttpResponseException(int code_in, std::string response_in)
    : HttpResponseException(code_in, http_status_reason(code_in), std::move(response_in)) {}

ProxiedRequestError HttpResponseException::unsafe_to_verbatim_synapse_error() const {
  auto parsed = parse_http_error_body(response, msg);
  return ProxiedRequestError(
      code,
      parsed.errmsg,
      parsed.errcode,
      std::move(parsed.remaining_fields));
}

ProxiedRequestError HttpResponseException::to_synapse_error() const {
  auto parsed = parse_http_error_body(response, msg);

  // Запрещаем проброс M_UNKNOWN_TOKEN клиенту (GHSA-95fh-hv8c-chvq),
  // чтобы избежать ложного разлогинивания при ошибке внешнего сервера.
  if (parsed.errcode == Codes::UNKNOWN_TOKEN) {
    parsed.errcode = std::string(Codes::UNKNOWN);
  }

  int status = code;
  if (status == HttpStatus::UNAUTHORIZED) {
    status = HttpStatus::BAD_REQUEST;
  }

  return ProxiedRequestError(
      status,
      parsed.errmsg,
      parsed.errcode,
      std::move(parsed.remaining_fields));
}

// --- Прочие исключения ---

HomeServerNotSetupException::HomeServerNotSetupException(std::string_view msg_in)
    : std::runtime_error(std::string(msg_in)) {}

ShadowBanError::ShadowBanError(std::string_view msg_in)
    : std::runtime_error(std::string(msg_in)) {}

ModuleFailedException::ModuleFailedException(std::string_view msg_in)
    : std::runtime_error(std::string(msg_in)) {}

// --- PartialStateConflictError ---

PartialStateConflictError::PartialStateConflictError()
    : SynapseError(HttpStatus::CONFLICT, message(), Codes::UNKNOWN) {}

// --- SlidingSyncUnknownPosition ---

SlidingSyncUnknownPosition::SlidingSyncUnknownPosition(std::string_view message_in)
    : SynapseError(HttpStatus::BAD_REQUEST, message_in, Codes::UNKNOWN_POS) {}

}  // namespace pcp::api
