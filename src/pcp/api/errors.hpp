#pragma once

#include "pcp/pch.hpp"

#include <exception>

namespace pcp::api {

// Карта HTTP-заголовков ответа для исключений.
using HttpHeaders = std::map<std::string, std::string>;

// Стандартные коды состояния HTTP, используемые в обработке ошибок Matrix/Synapse.
struct HttpStatus {
  static constexpr int OK = 200;
  static constexpr int CREATED = 201;
  static constexpr int ACCEPTED = 202;
  static constexpr int NO_CONTENT = 204;

  static constexpr int MOVED_PERMANENTLY = 301;
  static constexpr int FOUND = 302;
  static constexpr int SEE_OTHER = 303;
  static constexpr int NOT_MODIFIED = 304;
  static constexpr int TEMPORARY_REDIRECT = 307;
  static constexpr int PERMANENT_REDIRECT = 308;

  static constexpr int BAD_REQUEST = 400;
  static constexpr int UNAUTHORIZED = 401;
  static constexpr int PAYMENT_REQUIRED = 402;
  static constexpr int FORBIDDEN = 403;
  static constexpr int NOT_FOUND = 404;
  static constexpr int METHOD_NOT_ALLOWED = 405;
  static constexpr int NOT_ACCEPTABLE = 406;
  static constexpr int PROXY_AUTHENTICATION_REQUIRED = 407;
  static constexpr int REQUEST_TIMEOUT = 408;
  static constexpr int CONFLICT = 409;
  static constexpr int GONE = 410;
  static constexpr int LENGTH_REQUIRED = 411;
  static constexpr int PRECONDITION_FAILED = 412;
  static constexpr int PAYLOAD_TOO_LARGE = 413;
  static constexpr int REQUEST_ENTITY_TOO_LARGE = 413;
  static constexpr int URI_TOO_LONG = 414;
  static constexpr int UNSUPPORTED_MEDIA_TYPE = 415;
  static constexpr int RANGE_NOT_SATISFIABLE = 416;
  static constexpr int EXPECTATION_FAILED = 417;
  static constexpr int IM_A_TEAPOT = 418;
  static constexpr int MISDIRECTED_REQUEST = 421;
  static constexpr int UNPROCESSABLE_ENTITY = 422;
  static constexpr int LOCKED = 423;
  static constexpr int FAILED_DEPENDENCY = 424;
  static constexpr int TOO_EARLY = 425;
  static constexpr int UPGRADE_REQUIRED = 426;
  static constexpr int PRECONDITION_REQUIRED = 428;
  static constexpr int TOO_MANY_REQUESTS = 429;
  static constexpr int REQUEST_HEADER_FIELDS_TOO_LARGE = 431;
  static constexpr int UNAVAILABLE_FOR_LEGAL_REASONS = 451;
  static constexpr int REQUEST_CANCELLED = 499;

  static constexpr int INTERNAL_SERVER_ERROR = 500;
  static constexpr int NOT_IMPLEMENTED = 501;
  static constexpr int BAD_GATEWAY = 502;
  static constexpr int SERVICE_UNAVAILABLE = 503;
  static constexpr int GATEWAY_TIMEOUT = 504;
  static constexpr int HTTP_VERSION_NOT_SUPPORTED = 505;
  static constexpr int INSUFFICIENT_STORAGE = 507;
  static constexpr int LOOP_DETECTED = 508;
  static constexpr int NOT_EXTENDED = 510;
  static constexpr int NETWORK_AUTHENTICATION_REQUIRED = 511;
};

// Возвращает каноническую фразу причины для кода состояния HTTP (аналог http::StatusCode::canonical_reason).
std::string_view http_status_reason(int status_code) noexcept;

// Проверяет, что значение HTTP-заголовка состоит из допустимых видимых ASCII-символов или HTAB.
bool is_valid_http_header_value(std::string_view value) noexcept;

// Проверяет все значения в карте HTTP-заголовков; выбрасывает std::invalid_argument при невалидном ASCII.
void validate_http_headers(const HttpHeaders& headers);

// Перечисление всех известных кодов ошибок Matrix / Synapse.
enum class ErrorCode : std::uint16_t {
  UNRECOGNIZED,
  UNAUTHORIZED,
  FORBIDDEN,
  BAD_JSON,
  NOT_JSON,
  USER_IN_USE,
  ROOM_IN_USE,
  BAD_PAGINATION,
  BAD_STATE,
  UNKNOWN,
  NOT_FOUND,
  MISSING_TOKEN,
  UNKNOWN_TOKEN,
  GUEST_ACCESS_FORBIDDEN,
  LIMIT_EXCEEDED,
  CAPTCHA_NEEDED,
  CAPTCHA_INVALID,
  MISSING_PARAM,
  INVALID_PARAM,
  TOO_LARGE,
  EXCLUSIVE,
  THREEPID_AUTH_FAILED,
  THREEPID_IN_USE,
  THREEPID_NOT_FOUND,
  THREEPID_DENIED,
  INVALID_USERNAME,
  THREEPID_MEDIUM_NOT_SUPPORTED,
  SERVER_NOT_TRUSTED,
  CONSENT_NOT_GIVEN,
  CANNOT_LEAVE_SERVER_NOTICE_ROOM,
  RESOURCE_LIMIT_EXCEEDED,
  UNSUPPORTED_ROOM_VERSION,
  INCOMPATIBLE_ROOM_VERSION,
  WRONG_ROOM_KEYS_VERSION,
  EXPIRED_ACCOUNT,
  PASSWORD_TOO_SHORT,
  PASSWORD_NO_DIGIT,
  PASSWORD_NO_UPPERCASE,
  PASSWORD_NO_LOWERCASE,
  PASSWORD_NO_SYMBOL,
  PASSWORD_IN_DICTIONARY,
  WEAK_PASSWORD,
  INVALID_SIGNATURE,
  USER_DEACTIVATED,
  USER_LOCKED,
  NOT_YET_UPLOADED,
  CANNOT_OVERWRITE_MEDIA,
  ALREADY_JOINED,
  NOT_JOINED,
  INSUFFICIENT_POWER,
  USER_ACCOUNT_SUSPENDED,
  BAD_ALIAS,
  UNABLE_AUTHORISE_JOIN,
  UNABLE_TO_GRANT_JOIN,
  UNREDACTED_CONTENT_DELETED,
  UNABLE_DUE_TO_PARTIAL_STATE,
  USER_AWAITING_APPROVAL,
  AS_PING_URL_NOT_SET,
  AS_PING_BAD_STATUS,
  AS_PING_CONNECTION_TIMEOUT,
  AS_PING_CONNECTION_FAILED,
  AS_FEDPROXY_NO_PROXY_PREFIX,
  AS_FEDPROXY_PATH_NOT_ALLOWED,
  AS_FEDPROXY_CONNECTION_FAILED,
  AS_FEDPROXY_DESTINATION_DENIED,
  DUPLICATE_ANNOTATION,
  UNKNOWN_POS,
  PROFILE_TOO_LARGE,
  KEY_TOO_LARGE,
  DELAY_TOO_LARGE,
  INVITE_BLOCKED,
  APPSERVICE_LOGIN_UNSUPPORTED,
  MSC4306_CONFLICTING_UNSUBSCRIPTION,
  MSC4306_NOT_IN_THREAD,
  UNKNOWN_DEVICE,
  USER_LIMIT_EXCEEDED,
};

// Строковые константы всех известных кодов ошибок Matrix / Synapse.
struct Codes {
  static constexpr std::string_view UNRECOGNIZED = "M_UNRECOGNIZED";
  static constexpr std::string_view UNAUTHORIZED = "M_UNAUTHORIZED";
  static constexpr std::string_view FORBIDDEN = "M_FORBIDDEN";
  static constexpr std::string_view BAD_JSON = "M_BAD_JSON";
  static constexpr std::string_view NOT_JSON = "M_NOT_JSON";
  static constexpr std::string_view USER_IN_USE = "M_USER_IN_USE";
  static constexpr std::string_view ROOM_IN_USE = "M_ROOM_IN_USE";
  static constexpr std::string_view BAD_PAGINATION = "M_BAD_PAGINATION";
  static constexpr std::string_view BAD_STATE = "M_BAD_STATE";
  static constexpr std::string_view UNKNOWN = "M_UNKNOWN";
  static constexpr std::string_view NOT_FOUND = "M_NOT_FOUND";
  static constexpr std::string_view MISSING_TOKEN = "M_MISSING_TOKEN";
  static constexpr std::string_view UNKNOWN_TOKEN = "M_UNKNOWN_TOKEN";
  static constexpr std::string_view GUEST_ACCESS_FORBIDDEN = "M_GUEST_ACCESS_FORBIDDEN";
  static constexpr std::string_view LIMIT_EXCEEDED = "M_LIMIT_EXCEEDED";
  static constexpr std::string_view CAPTCHA_NEEDED = "M_CAPTCHA_NEEDED";
  static constexpr std::string_view CAPTCHA_INVALID = "M_CAPTCHA_INVALID";
  static constexpr std::string_view MISSING_PARAM = "M_MISSING_PARAM";
  static constexpr std::string_view INVALID_PARAM = "M_INVALID_PARAM";
  static constexpr std::string_view TOO_LARGE = "M_TOO_LARGE";
  static constexpr std::string_view EXCLUSIVE = "M_EXCLUSIVE";
  static constexpr std::string_view THREEPID_AUTH_FAILED = "M_THREEPID_AUTH_FAILED";
  static constexpr std::string_view THREEPID_IN_USE = "M_THREEPID_IN_USE";
  static constexpr std::string_view THREEPID_NOT_FOUND = "M_THREEPID_NOT_FOUND";
  static constexpr std::string_view THREEPID_DENIED = "M_THREEPID_DENIED";
  static constexpr std::string_view INVALID_USERNAME = "M_INVALID_USERNAME";
  static constexpr std::string_view THREEPID_MEDIUM_NOT_SUPPORTED = "M_THREEPID_MEDIUM_NOT_SUPPORTED";
  static constexpr std::string_view SERVER_NOT_TRUSTED = "M_SERVER_NOT_TRUSTED";
  static constexpr std::string_view CONSENT_NOT_GIVEN = "M_CONSENT_NOT_GIVEN";
  static constexpr std::string_view CANNOT_LEAVE_SERVER_NOTICE_ROOM = "M_CANNOT_LEAVE_SERVER_NOTICE_ROOM";
  static constexpr std::string_view RESOURCE_LIMIT_EXCEEDED = "M_RESOURCE_LIMIT_EXCEEDED";
  static constexpr std::string_view UNSUPPORTED_ROOM_VERSION = "M_UNSUPPORTED_ROOM_VERSION";
  static constexpr std::string_view INCOMPATIBLE_ROOM_VERSION = "M_INCOMPATIBLE_ROOM_VERSION";
  static constexpr std::string_view WRONG_ROOM_KEYS_VERSION = "M_WRONG_ROOM_KEYS_VERSION";
  static constexpr std::string_view EXPIRED_ACCOUNT = "ORG_MATRIX_EXPIRED_ACCOUNT";
  static constexpr std::string_view PASSWORD_TOO_SHORT = "M_PASSWORD_TOO_SHORT";
  static constexpr std::string_view PASSWORD_NO_DIGIT = "M_PASSWORD_NO_DIGIT";
  static constexpr std::string_view PASSWORD_NO_UPPERCASE = "M_PASSWORD_NO_UPPERCASE";
  static constexpr std::string_view PASSWORD_NO_LOWERCASE = "M_PASSWORD_NO_LOWERCASE";
  static constexpr std::string_view PASSWORD_NO_SYMBOL = "M_PASSWORD_NO_SYMBOL";
  static constexpr std::string_view PASSWORD_IN_DICTIONARY = "M_PASSWORD_IN_DICTIONARY";
  static constexpr std::string_view WEAK_PASSWORD = "M_WEAK_PASSWORD";
  static constexpr std::string_view INVALID_SIGNATURE = "M_INVALID_SIGNATURE";
  static constexpr std::string_view USER_DEACTIVATED = "M_USER_DEACTIVATED";
  static constexpr std::string_view USER_LOCKED = "M_USER_LOCKED";
  static constexpr std::string_view NOT_YET_UPLOADED = "M_NOT_YET_UPLOADED";
  static constexpr std::string_view CANNOT_OVERWRITE_MEDIA = "M_CANNOT_OVERWRITE_MEDIA";

  // MSC3848: расширенные коды ошибок прав доступа и членства в комнате.
  static constexpr std::string_view ALREADY_JOINED = "ORG.MATRIX.MSC3848.ALREADY_JOINED";
  static constexpr std::string_view NOT_JOINED = "ORG.MATRIX.MSC3848.NOT_JOINED";
  static constexpr std::string_view INSUFFICIENT_POWER = "ORG.MATRIX.MSC3848.INSUFFICIENT_POWER";

  // MSC3823: обратимая приостановка учетной записи пользователя.
  static constexpr std::string_view USER_ACCOUNT_SUSPENDED = "M_USER_SUSPENDED";

  static constexpr std::string_view BAD_ALIAS = "M_BAD_ALIAS";

  // Ограниченные правила входа в комнату.
  static constexpr std::string_view UNABLE_AUTHORISE_JOIN = "M_UNABLE_TO_AUTHORISE_JOIN";
  static constexpr std::string_view UNABLE_TO_GRANT_JOIN = "M_UNABLE_TO_GRANT_JOIN";

  // MSC2815: неотредактированное содержимое события уже удалено.
  static constexpr std::string_view UNREDACTED_CONTENT_DELETED = "FI.MAU.MSC2815_UNREDACTED_CONTENT_DELETED";

  // MSC3895: невозможность обработать федеративный запрос из-за частичного состояния комнаты.
  static constexpr std::string_view UNABLE_DUE_TO_PARTIAL_STATE = "ORG.MATRIX.MSC3895_UNABLE_DUE_TO_PARTIAL_STATE";

  // MSC3866: учетная запись ожидает подтверждения администратором.
  static constexpr std::string_view USER_AWAITING_APPROVAL = "ORG.MATRIX.MSC3866_USER_AWAITING_APPROVAL";

  // Ошибки ping-запросов к сервисам приложений (appservice).
  static constexpr std::string_view AS_PING_URL_NOT_SET = "M_URL_NOT_SET";
  static constexpr std::string_view AS_PING_BAD_STATUS = "M_BAD_STATUS";
  static constexpr std::string_view AS_PING_CONNECTION_TIMEOUT = "M_CONNECTION_TIMEOUT";
  static constexpr std::string_view AS_PING_CONNECTION_FAILED = "M_CONNECTION_FAILED";

  // MSC4512: ошибки федеративного прокси сервисов приложений.
  static constexpr std::string_view AS_FEDPROXY_NO_PROXY_PREFIX = "IO.ELEMENT.MSC4512.M_FEDPROXY_NO_PROXY_PREFIX";
  static constexpr std::string_view AS_FEDPROXY_PATH_NOT_ALLOWED = "IO.ELEMENT.MSC4512.M_FEDPROXY_PATH_NOT_ALLOWED";
  static constexpr std::string_view AS_FEDPROXY_CONNECTION_FAILED = "IO.ELEMENT.MSC4512.M_FEDPROXY_CONNECTION_FAILED";
  static constexpr std::string_view AS_FEDPROXY_DESTINATION_DENIED = "IO.ELEMENT.MSC4512.M_FEDPROXY_DESTINATION_DENIED";

  // MSC2677: дублирующаяся аннотация с тем же типом события и ключом.
  static constexpr std::string_view DUPLICATE_ANNOTATION = "M_DUPLICATE_ANNOTATION";

  // MSC3575: устаревшая позиция sliding sync.
  static constexpr std::string_view UNKNOWN_POS = "M_UNKNOWN_POS";

  // MSC4133: превышение лимита размера профиля или ключа.
  static constexpr std::string_view PROFILE_TOO_LARGE = "M_PROFILE_TOO_LARGE";
  static constexpr std::string_view KEY_TOO_LARGE = "M_KEY_TOO_LARGE";

  // MSC4140: слишком большая задержка отложенного события.
  static constexpr std::string_view DELAY_TOO_LARGE = "ORG.MATRIX.MSC4140_DELAY_TOO_LARGE";

  // MSC4155 / MSC4380: приглашение заблокировано политикой.
  static constexpr std::string_view INVITE_BLOCKED = "M_INVITE_BLOCKED";

  // MSC4190: вход сервиса приложений не поддерживается.
  static constexpr std::string_view APPSERVICE_LOGIN_UNSUPPORTED = "M_APPSERVICE_LOGIN_UNSUPPORTED";

  // MSC4306: подписки на треды.
  static constexpr std::string_view MSC4306_CONFLICTING_UNSUBSCRIPTION =
      "IO.ELEMENT.MSC4306.M_CONFLICTING_UNSUBSCRIPTION";
  static constexpr std::string_view MSC4306_NOT_IN_THREAD = "IO.ELEMENT.MSC4306.M_NOT_IN_THREAD";

  // MSC4326: неизвестное устройство.
  static constexpr std::string_view UNKNOWN_DEVICE = "M_UNKNOWN_DEVICE";

  // Превышен лимит ресурсов пользователя.
  static constexpr std::string_view USER_LIMIT_EXCEEDED = "M_USER_LIMIT_EXCEEDED";

  static std::string_view to_string(ErrorCode code) noexcept;
  static std::optional<ErrorCode> from_string(std::string_view errcode) noexcept;
  static bool is_known(std::string_view errcode) noexcept;
  static const std::vector<std::string_view>& all();
};

// Преобразование ErrorCode <-> строковое представление Matrix errcode.
std::string_view errcode_to_string(ErrorCode code) noexcept;
std::optional<ErrorCode> errcode_from_string(std::string_view errcode) noexcept;

// Сопоставление кода ошибки Matrix с типовым кодом состояния HTTP.
int default_http_status_for_errcode(ErrorCode code) noexcept;
int default_http_status_for_errcode(std::string_view errcode) noexcept;

// Оператор сравнения ErrorCode со строковым errcode (в C++23 поддерживает оба порядка и !=).
bool operator==(ErrorCode lhs, std::string_view rhs) noexcept;

// Сериализация ErrorCode в JSON и десериализация из JSON (ADL для nlohmann::json).
void to_json(pcp::Json& j, ErrorCode code);
void from_json(const pcp::Json& j, ErrorCode& code);

// Параметры форматирования тела ответа ошибки (заменяет прямую зависимость от HomeServerConfig).
struct ErrorFormatOptions {
  bool msc3848_enabled = false;
};

// Формирует JSON-словарь ошибки для Client-Server API: {"error": msg, "errcode": code, ...extra}.
pcp::Json cs_error(
    std::string_view msg,
    std::string_view code = Codes::UNKNOWN,
    const pcp::Json& extra = pcp::Json::object());

pcp::Json cs_error(
    std::string_view msg,
    ErrorCode code,
    const pcp::Json& extra = pcp::Json::object());

// Базовое исключение с HTTP-кодом, сообщением и необязательными HTTP-заголовками.
class CodeMessageException : public std::runtime_error {
 public:
  CodeMessageException(
      int code,
      std::string_view msg,
      std::optional<HttpHeaders> headers = std::nullopt);

  CodeMessageException(const CodeMessageException&) = default;
  CodeMessageException(CodeMessageException&&) = default;
  CodeMessageException& operator=(const CodeMessageException&) = default;
  CodeMessageException& operator=(CodeMessageException&&) = default;
  ~CodeMessageException() override = default;

  bool has_headers() const noexcept;
  void set_header(std::string name, std::string value);

  int code;
  std::string msg;
  std::optional<HttpHeaders> headers;
};

// Исключение-сигнал перенаправления HTTP-клиента на другой URI с необязательными Set-Cookie.
class RedirectException : public CodeMessageException {
 public:
  explicit RedirectException(
      std::string_view location,
      int http_code = HttpStatus::FOUND);

  std::string location;
  std::vector<std::string> cookies;
};

// Базовое исключение Matrix-ошибки с HTTP-кодом, Matrix errcode и дополнительными JSON-полями.
class SynapseError : public CodeMessageException {
 public:
  SynapseError(
      int code,
      std::string_view msg,
      std::string_view errcode = Codes::UNKNOWN,
      pcp::Json additional_fields = pcp::Json::object(),
      std::optional<HttpHeaders> headers = std::nullopt);

  SynapseError(
      int code,
      std::string_view msg,
      ErrorCode errcode,
      pcp::Json additional_fields = pcp::Json::object(),
      std::optional<HttpHeaders> headers = std::nullopt);

  // Создает SynapseError с проверкой ASCII-валидности заголовков (аналог Rust SynapseError::new).
  static SynapseError create_validated(
      int code,
      std::string_view msg,
      std::string_view errcode = Codes::UNKNOWN,
      pcp::Json additional_fields = pcp::Json::object(),
      std::optional<HttpHeaders> headers = std::nullopt);

  virtual pcp::Json error_dict(const ErrorFormatOptions& options = {}) const;

  pcp::Json to_dict(const ErrorFormatOptions& options = {}) const;
  pcp::Json to_json(const ErrorFormatOptions& options = {}) const;

  // Возвращает внутренний отладочный контекст, не предназначенный для отправки клиенту.
  virtual std::optional<std::string> debug_context() const;

  std::string errcode;
  pcp::Json additional_fields;
};

void to_json(pcp::Json& j, const SynapseError& err);

// Ошибка некорректных или неполных входных данных при вызове существующей конечной точки API.
class InvalidAPICallError : public SynapseError {
 public:
  explicit InvalidAPICallError(std::string_view msg);
};

// Ошибка недействительных учетных данных прокси.
class InvalidProxyCredentialsError : public SynapseError {
 public:
  explicit InvalidProxyCredentialsError(
      std::string_view msg,
      std::string_view errcode = Codes::UNKNOWN);

  InvalidProxyCredentialsError(std::string_view msg, ErrorCode errcode);
};

// Ошибка, полученная при проксировании Matrix API запроса.
class ProxiedRequestError : public SynapseError {
 public:
  ProxiedRequestError(
      int code,
      std::string_view msg,
      std::string_view errcode = Codes::UNKNOWN,
      pcp::Json additional_fields = pcp::Json::object());

  ProxiedRequestError(
      int code,
      std::string_view msg,
      ErrorCode errcode,
      pcp::Json additional_fields = pcp::Json::object());
};

// Ошибка отсутствия согласия пользователя с политикой конфиденциальности.
class ConsentNotGivenError : public SynapseError {
 public:
  ConsentNotGivenError(std::string_view msg, std::string_view consent_uri);

  pcp::Json error_dict(const ErrorFormatOptions& options = {}) const override;

  std::string consent_uri;
};

// Ошибка доступа деактивированной учетной записи к аутентифицированной конечной точке.
class UserDeactivatedError : public SynapseError {
 public:
  explicit UserDeactivatedError(
      std::string_view msg = "This account has been deactivated");
};

// Ошибка доступа заблокированной учетной записи (с флагом soft_logout).
class UserLockedError : public SynapseError {
 public:
  UserLockedError();
};

// Ошибка действия, запрещенного для приостановленной учетной записи (MSC3823).
class UserSuspendedError : public SynapseError {
 public:
  explicit UserSuspendedError(
      std::string_view msg = "User account has been suspended");
};

// Ошибка запрета федерации с удаленным сервером вне разрешенного списка.
class FederationDeniedError : public SynapseError {
 public:
  explicit FederationDeniedError(
      std::optional<std::string> destination = std::nullopt);

  std::optional<std::string> destination;
};

// Ошибка незавершенной интерактивной аутентификации пользователя (UIAA, ответ 401 с телом result).
class InteractiveAuthIncompleteError : public std::runtime_error {
 public:
  InteractiveAuthIncompleteError(std::string session_id, pcp::Json result);

  int http_status() const noexcept;
  pcp::Json to_dict() const;
  pcp::Json to_json() const;

  std::string session_id;
  pcp::Json result;
};

// Ошибка нераспознанного запроса.
class UnrecognizedRequestError : public SynapseError {
 public:
  explicit UnrecognizedRequestError(
      std::string_view msg = "Unrecognized request",
      int code = HttpStatus::BAD_REQUEST);
};

// Ошибка отсутствия запрошенного ресурса (404).
class NotFoundError : public SynapseError {
 public:
  explicit NotFoundError(
      std::string_view msg = "Not found",
      std::string_view errcode = Codes::NOT_FOUND);

  NotFoundError(std::string_view msg, ErrorCode errcode);
};

// Ошибка отсутствия запрошенного медиафайла (404).
class MediaNotFoundError : public NotFoundError {
 public:
  explicit MediaNotFoundError(std::string_view msg = "Not found");
};

// Ошибка запроса к медиафайлу, загрузка которого еще не завершена (504, M_NOT_YET_UPLOADED).
class NotYetUploadedError : public SynapseError {
 public:
  explicit NotYetUploadedError(
      std::string_view msg = "Media has not been uploaded yet");
};

// Ошибка авторизации события или действия пользователя.
class AuthError : public SynapseError {
 public:
  AuthError(
      int code,
      std::string_view msg,
      std::string_view errcode = Codes::FORBIDDEN,
      pcp::Json additional_fields = pcp::Json::object());

  AuthError(
      int code,
      std::string_view msg,
      ErrorCode errcode,
      pcp::Json additional_fields = pcp::Json::object());
};

// Ошибка недостаточных OAuth scope с заголовком WWW-Authenticate.
class OAuthInsufficientScopeError : public SynapseError {
 public:
  explicit OAuthInsufficientScopeError(std::vector<std::string> required_scopes);

  std::vector<std::string> required_scopes;
};

// Ошибка авторизации с нестабильным кодом ошибки MSC3848 и обратной совместимостью по previous_errcode.
class UnstableSpecAuthError : public AuthError {
 public:
  UnstableSpecAuthError(
      int code,
      std::string_view msg,
      std::string_view errcode,
      std::string_view previous_errcode = Codes::FORBIDDEN,
      pcp::Json additional_fields = pcp::Json::object());

  UnstableSpecAuthError(
      int code,
      std::string_view msg,
      ErrorCode errcode,
      std::string_view previous_errcode = Codes::FORBIDDEN,
      pcp::Json additional_fields = pcp::Json::object());

  UnstableSpecAuthError(
      int code,
      std::string_view msg,
      ErrorCode errcode,
      ErrorCode previous_errcode,
      pcp::Json additional_fields = pcp::Json::object());

  pcp::Json error_dict(const ErrorFormatOptions& options = {}) const override;

  std::string previous_errcode;
};

// Ошибка учетных данных клиента (HTTP 401).
class InvalidClientCredentialsError : public SynapseError {
 public:
  InvalidClientCredentialsError(std::string_view msg, std::string_view errcode);
  InvalidClientCredentialsError(std::string_view msg, ErrorCode errcode);
};

// Ошибка отсутствующего access token в клиентском запросе.
class MissingClientTokenError : public InvalidClientCredentialsError {
 public:
  explicit MissingClientTokenError(std::string_view msg = "Missing access token");
};

// Ошибка нераспознанного access token с признаком soft_logout.
class InvalidClientTokenError : public InvalidClientCredentialsError {
 public:
  explicit InvalidClientTokenError(
      std::string_view msg = "Unrecognised access token",
      bool soft_logout = false);

  pcp::Json error_dict(const ErrorFormatOptions& options = {}) const override;

  bool soft_logout;
};

// Ошибка превышения ресурсного лимита сервера (например, MAU).
class ResourceLimitError : public SynapseError {
 public:
  ResourceLimitError(
      int code,
      std::string_view msg,
      std::string_view errcode = Codes::RESOURCE_LIMIT_EXCEEDED,
      std::optional<std::string> admin_contact = std::nullopt,
      std::optional<std::string> limit_type = std::nullopt);

  pcp::Json error_dict(const ErrorFormatOptions& options = {}) const override;

  std::optional<std::string> admin_contact;
  std::optional<std::string> limit_type;
};

// Ошибка превышения пользовательского лимита (M_USER_LIMIT_EXCEEDED).
class UserLimitExceededError : public SynapseError {
 public:
  UserLimitExceededError(
      int code,
      std::string_view msg,
      std::string_view info_uri,
      bool can_upgrade = false);

  std::string info_uri;
  bool can_upgrade;
};

// Ошибка превышения допустимого размера события (HTTP 413, M_TOO_LARGE).
class EventSizeError : public SynapseError {
 public:
  EventSizeError(std::string_view msg, bool unpersistable);

  bool unpersistable;
};

// Ошибка при выполнении входа пользователя.
class LoginError : public SynapseError {
 public:
  using SynapseError::SynapseError;
};

// Ошибка при чтении или сохранении данных в хранилище.
class StoreError : public SynapseError {
 public:
  using SynapseError::SynapseError;
};

// Ошибка при выполнении синхронизации.
class SyncError : public SynapseError {
 public:
  explicit SyncError(
      int code = HttpStatus::BAD_REQUEST,
      std::string_view msg = "Sync error",
      std::string_view errcode = Codes::UNKNOWN);
};

// Ошибка невалидной CAPTCHA.
class InvalidCaptchaError : public SynapseError {
 public:
  explicit InvalidCaptchaError(
      int code = HttpStatus::BAD_REQUEST,
      std::string_view msg = "Invalid captcha.",
      std::optional<std::string> error_url = std::nullopt,
      std::string_view errcode = Codes::CAPTCHA_INVALID);

  pcp::Json error_dict(const ErrorFormatOptions& options = {}) const override;

  std::optional<std::string> error_url;
};

// Ошибка превышения лимита частоты запросов (HTTP 429) с заголовком Retry-After.
class LimitExceededError : public SynapseError {
 public:
  explicit LimitExceededError(
      std::string_view limiter_name = "",
      int code = HttpStatus::TOO_MANY_REQUESTS,
      std::optional<std::int64_t> retry_after_ms = std::nullopt,
      std::string_view errcode = Codes::LIMIT_EXCEEDED,
      std::optional<double> pause = std::nullopt);

  pcp::Json error_dict(const ErrorFormatOptions& options = {}) const override;
  std::optional<std::string> debug_context() const override;

  std::string limiter_name;
  std::optional<std::int64_t> retry_after_ms;
  std::optional<double> pause;
};

// Ошибка несоответствия версии резервной копии ключей комнаты.
class RoomKeysVersionError : public SynapseError {
 public:
  explicit RoomKeysVersionError(std::string_view current_version);

  pcp::Json error_dict(const ErrorFormatOptions& options = {}) const override;

  std::string current_version;
};

// Ошибка запроса создания комнаты неподдерживаемой версии.
class UnsupportedRoomVersionError : public SynapseError {
 public:
  explicit UnsupportedRoomVersionError(
      std::string_view msg = "Homeserver does not support this room version");
};

// Ошибка валидации стороннего идентификатора (3PID).
class ThreepidValidationError : public SynapseError {
 public:
  explicit ThreepidValidationError(
      std::string_view msg,
      std::string_view errcode = Codes::FORBIDDEN);

  ThreepidValidationError(std::string_view msg, ErrorCode errcode);
};

// Ошибка несовместимой версии комнаты при make_join.
class IncompatibleRoomVersionError : public SynapseError {
 public:
  explicit IncompatibleRoomVersionError(std::string_view room_version);

  pcp::Json error_dict(const ErrorFormatOptions& options = {}) const override;

  std::string room_version;
};

// Ошибка отклонения пароля политикой безопасности сервера.
class PasswordRefusedError : public SynapseError {
 public:
  explicit PasswordRefusedError(
      std::string_view msg = "This password doesn't comply with the server's policy",
      std::string_view errcode = Codes::WEAK_PASSWORD);

  PasswordRefusedError(std::string_view msg, ErrorCode errcode);
};

// Ошибка сетевой отправки исходящего HTTP-запроса (например, DNS или таймаут).
class RequestSendFailed : public std::runtime_error {
 public:
  RequestSendFailed(
      std::exception_ptr inner_exception,
      bool can_retry,
      std::string_view inner_type = "",
      std::string_view inner_msg = "");

  RequestSendFailed(const std::exception& inner_exception, bool can_retry);

  RequestSendFailed(
      std::string_view inner_type,
      std::string_view inner_msg,
      bool can_retry);

  std::exception_ptr inner_exception;
  std::string inner_exception_type;
  std::string inner_exception_message;
  bool can_retry;

 private:
  RequestSendFailed(
      std::pair<std::string, std::string> described,
      std::exception_ptr inner_exception,
      bool can_retry);
};

// Ошибка: неотредактированное содержимое события удалено из базы (MSC2815).
class UnredactedContentDeletedError : public SynapseError {
 public:
  explicit UnredactedContentDeletedError(
      std::optional<std::int64_t> content_keep_ms = std::nullopt);

  pcp::Json error_dict(const ErrorFormatOptions& options = {}) const override;

  std::optional<std::int64_t> content_keep_ms;
};

// Ошибка ожидания подтверждения учетной записи (MSC3866).
class NotApprovedError : public SynapseError {
 public:
  NotApprovedError(std::string_view msg, std::string_view approval_notice_medium);

  std::string approval_notice_medium;
};

// Ошибка обработки некорректного PDU в федерации (уровни: FATAL, ERROR, WARN).
class FederationError : public std::runtime_error {
 public:
  FederationError(
      std::string_view level,
      int code,
      std::string_view reason,
      std::string_view affected,
      std::optional<std::string> source = std::nullopt);

  pcp::Json get_dict() const;
  pcp::Json to_dict() const;
  pcp::Json to_json() const;

  std::string level;
  int code;
  std::string reason;
  std::string affected;
  std::optional<std::string> source;
};

void to_json(pcp::Json& j, const FederationError& err);

// Ошибка отказа от повторной загрузки событий по федерации из-за активного backoff.
class FederationPullAttemptBackoffError : public std::runtime_error {
 public:
  FederationPullAttemptBackoffError(
      std::vector<std::string> event_ids,
      std::optional<std::string> message,
      std::int64_t retry_after_ms);

  std::vector<std::string> event_ids;
  std::int64_t retry_after_ms;
};

// Исключение, представляющее неуспешный HTTP-ответ от внешнего или внутреннего узла.
class HttpResponseException : public CodeMessageException {
 public:
  HttpResponseException(int code, std::string_view msg, std::string response);

  // Конструктор по коду состояния с автоматической подстановкой канонической фразы причины.
  HttpResponseException(int code, std::string response);

  // Преобразует доверенный HTTP-ответ в ProxiedRequestError без фильтрации errcode/status.
  ProxiedRequestError unsafe_to_verbatim_synapse_error() const;

  // Безопасно преобразует внешний HTTP-ответ в ProxiedRequestError (маскирует M_UNKNOWN_TOKEN и 401).
  ProxiedRequestError to_synapse_error() const;

  std::string response;
};

// Исключение обращения к HomeServer до завершения его инициализации.
class HomeServerNotSetupException : public std::runtime_error {
 public:
  explicit HomeServerNotSetupException(
      std::string_view msg = "HomeServer has not been set up");
};

// Исключение при попытке действия от shadow-banned пользователя (обрабатывается фейковым успехом).
class ShadowBanError : public std::runtime_error {
 public:
  explicit ShadowBanError(std::string_view msg = "User is shadow-banned");
};

// Исключение сбоя обратного вызова модуля расширения.
class ModuleFailedException : public std::runtime_error {
 public:
  explicit ModuleFailedException(std::string_view msg = "Module callback failed");
};

// Внутренняя ошибка конфликта при попытке сохранить partial-state событие в полной комнате (409).
class PartialStateConflictError : public SynapseError {
 public:
  static constexpr std::string_view message() noexcept {
    return "Cannot persist partial state event in un-partial stated room";
  }

  PartialStateConflictError();
};

// Ошибка неизвестной позиции sliding sync (MSC3575, 400 M_UNKNOWN_POS).
class SlidingSyncUnknownPosition : public SynapseError {
 public:
  explicit SlidingSyncUnknownPosition(std::string_view message = "Unknown position");
};

}  // namespace pcp::api
