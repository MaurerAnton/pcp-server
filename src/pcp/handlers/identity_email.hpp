#pragma once

// Обработчики серверов идентификации (3PID валидация, привязка/отвязка, поиск,
// сторонние приглашения) и отправки электронной почты по SMTP/STARTTLS/SMTPS.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/handlers/identity.py (815 строк)
// - synapse/handlers/send_email.py (212 строк)

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/context_factory.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/matrixfederationclient.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/util/clock.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace pcp::handlers {

// ============================================================================
// Константы и перечисления IdentityHandler (synapse/handlers/identity.py)
// ============================================================================

// Длина генерируемого идентификатора сессии подтверждения 3PID (sid) и токена.
inline constexpr std::size_t THREEPID_SID_LENGTH = 32;
inline constexpr std::size_t THREEPID_TOKEN_LENGTH = 32;

// Путь прокси отправки кода подтверждения MSISDN (submit_url).
inline constexpr std::string_view MSISDN_SUBMIT_TOKEN_PATH =
    "/_matrix/client/unstable/add_threepid/msisdn/submit_token";

// Алгоритмы хеширования для Matrix Identity Service API v2 /lookup (LookupAlgorithm).
enum class LookupAlgorithm : std::uint8_t {
  SHA256,
  NONE,
};

[[nodiscard]] std::string_view lookup_algorithm_to_string(
    LookupAlgorithm alg) noexcept;
[[nodiscard]] std::optional<LookupAlgorithm> lookup_algorithm_from_string(
    std::string_view s) noexcept;

// Формирует HTTP-заголовки с Bearer-токеном доступа к identity-серверу v2
// (перевод create_id_access_token_header из synapse/handlers/identity.py).
[[nodiscard]] pcp::http::RawHeaders create_id_access_token_header(
    std::string_view id_access_token);

// ============================================================================
// Модели данных и зависимости IdentityHandler
// ============================================================================

// Результат запроса store-invite к серверу идентификации для стороннего приглашения.
struct ThirdPartyInviteResult {
  std::string token;
  // Список пар (public_key, optional<key_validity_url>).
  std::vector<std::pair<std::string, std::optional<std::string>>> public_keys;
  std::string fallback_public_key;
  std::string display_name;

  [[nodiscard]] bool operator==(const ThirdPartyInviteResult&) const = default;
};

// Зависимости IdentityHandler (без циклических заголовков с соседними обработчиками).
struct IdentityHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;

  // Исходящий HTTP-клиент с IP-блоклистом для обращений к внешним identity-серверам.
  std::shared_ptr<pcp::http::BaseHttpClient> http_client;

  // Доверенный HTTP-клиент (без IP-блоклиста) для настроенного делегата MSISDN;
  // при отсутствии используется http_client.
  std::shared_ptr<pcp::http::BaseHttpClient> trusted_http_client;

  // Клиент федерации для подписи запросов X-Matrix при отвязке 3PID (v2/3pid/unbind).
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> federation_client;

  // Опциональные интерфейсы ограничителя частоты запросов.
  pcp::api::RatelimitStoreInterface* ratelimit_store = nullptr;
  pcp::api::RatelimitModuleCallbacks* ratelimit_callbacks = nullptr;
};

// ============================================================================
// IdentityHandler (перевод synapse/handlers/identity.py)
// ============================================================================

class IdentityHandler {
 public:
  // Колбэк отправки письма подтверждения email:
  // (email_address, token, client_secret, sid).
  using SendValidationEmailFn = std::function<void(
      const std::string& email_address,
      const std::string& token,
      const std::string& client_secret,
      const std::string& sid)>;

  explicit IdentityHandler(IdentityHandlerDependencies deps);
  ~IdentityHandler() = default;

  IdentityHandler(const IdentityHandler&) = delete;
  IdentityHandler& operator=(const IdentityHandler&) = delete;

  // Проверяет ограничители частоты (по IP и по адресу 3PID) для запросов requestToken.
  // Выбрасывает pcp::api::LimitExceededError (HTTP 429) при превышении лимита.
  void ratelimit_request_token_requests(
      const std::string& ip_address,
      const std::string& medium,
      const std::string& address);

  // Получает подтверждённый 3PID у внешнего identity-сервера по creds (sid, client_secret).
  // Использует API v2 при наличии id_access_token или legacy api/v1 при его отсутствии.
  [[nodiscard]] std::optional<pcp::Json> threepid_from_creds(
      const std::string& id_server,
      const pcp::Json& creds,
      const std::optional<std::string>& id_access_token = std::nullopt);

  // Привязывает 3PID к MXID на указанном identity-сервере и сохраняет запись о привязке в БД.
  [[nodiscard]] pcp::Json bind_threepid(
      const std::string& client_secret,
      const std::string& sid,
      const std::string& mxid,
      const std::string& id_server,
      const std::optional<std::string>& id_access_token = std::nullopt);

  // Пытается отвязать 3PID от всех identity-серверов, с которыми он был привязан пользователем.
  // Возвращает true, если отвязка успешно выполнена на всех серверах.
  [[nodiscard]] bool try_unbind_threepid(
      const std::string& mxid,
      const pcp::Json& threepid);

  // Пытается отвязать 3PID на конкретном identity-сервере с X-Matrix подписью
  // (`POST /_matrix/identity/v2/3pid/unbind`) и удаляет запись из БД при успехе.
  [[nodiscard]] bool try_unbind_threepid_with_id_server(
      const std::string& mxid,
      const pcp::Json& threepid,
      const std::string& id_server);

  // Запускает или продолжает локальную сессию подтверждения email:
  // проверяет идемпотентность по send_attempt, генерирует 32-символьные sid/token,
  // дописывает `sid` в next_link, сохраняет сессию в БД и вызывает send_email_fn.
  [[nodiscard]] std::string send_threepid_validation(
      const std::string& email_address,
      const std::string& client_secret,
      std::int64_t send_attempt,
      const SendValidationEmailFn& send_email_fn,
      const std::optional<std::string>& next_link = std::nullopt);

  // Запрашивает токен подтверждения MSISDN у делегата `account_threepid_delegate_msisdn`
  // и добавляет `submit_url` к ответу (перевод IdentityHandler.requestMsisdnToken).
  [[nodiscard]] pcp::Json requestMsisdnToken(
      const std::string& country,
      const std::string& phone_number,
      const std::string& client_secret,
      std::int64_t send_attempt,
      const std::optional<std::string>& next_link = std::nullopt);

  // Псевдоним в стиле snake_case.
  [[nodiscard]] pcp::Json request_msisdn_token(
      const std::string& country,
      const std::string& phone_number,
      const std::string& client_secret,
      std::int64_t send_attempt,
      const std::optional<std::string>& next_link = std::nullopt) {
    return requestMsisdnToken(
        country, phone_number, client_secret, send_attempt, next_link);
  }

  // Проверяет, что сессия подтверждения 3PID (email в локальной БД или MSISDN на делегате)
  // успешно пройдена. Возвращает JSON `{"medium", "address", "validated_at"}` либо
  // выбрасывает SynapseError(400, ..., Codes::THREEPID_AUTH_FAILED).
  [[nodiscard]] pcp::Json validate_threepid_session(
      const std::string& client_secret,
      const std::string& sid);

  // Проксирует подтверждение кода MSISDN на делегат `account_threepid_delegate_msisdn`
  // (`POST /_matrix/identity/api/v1/validate/msisdn/submitToken`).
  [[nodiscard]] pcp::Json proxy_msisdn_submit_token(
      const std::string& sid,
      const std::string& client_secret,
      const std::string& token);

  [[nodiscard]] pcp::Json proxy_msisdn_submit_token(const pcp::Json& body);

  // Ищет Matrix User ID по 3PID на указанном identity-сервере
  // (v2 с SHA256/NONE хешированием при наличии id_access_token или v1 без него).
  [[nodiscard]] std::optional<std::string> lookup_3pid(
      const std::string& id_server,
      const std::string& medium,
      const std::string& address,
      const std::optional<std::string>& id_access_token = std::nullopt);

  // Запрашивает создание стороннего приглашения на identity-сервере (`store-invite`).
  [[nodiscard]] ThirdPartyInviteResult ask_id_server_for_third_party_invite(
      const std::string& requester_user_id,
      const std::string& medium,
      const std::string& address,
      const std::string& room_id,
      const std::string& inviter_user_id,
      const std::optional<std::string>& room_alias,
      const std::optional<std::string>& room_avatar_url,
      const std::optional<std::string>& room_join_rules,
      const std::optional<std::string>& room_name,
      const std::optional<std::string>& room_type,
      const std::optional<std::string>& inviter_display_name,
      const std::optional<std::string>& inviter_avatar_url,
      const std::string& id_server,
      const std::optional<std::string>& id_access_token = std::nullopt);

 private:
  [[nodiscard]] std::optional<std::string> lookup_3pid_v2(
      const std::string& id_server,
      const std::string& id_access_token,
      const std::string& medium,
      const std::string& address);

  [[nodiscard]] pcp::http::BaseHttpClient& require_external_http_client() const;
  [[nodiscard]] pcp::http::BaseHttpClient& require_trusted_http_client() const;

  IdentityHandlerDependencies deps_;
  pcp::api::Ratelimiter request_token_ip_ratelimiter_;
  pcp::api::Ratelimiter request_token_address_ratelimiter_;
};

// ============================================================================
// SendEmailHandler и клиент SMTP / STARTTLS / SMTPS (synapse/handlers/send_email.py)
// ============================================================================

// Таймаут сетевых операций SMTP по умолчанию (30 секунд, как в send_email.py).
inline constexpr double DEFAULT_SMTP_TIMEOUT_SEC = 30.0;

// Исключение ошибки SMTP-сессии при отправке электронного письма.
class SmtpError : public std::runtime_error {
 public:
  explicit SmtpError(const std::string& msg, int smtp_code_in = 0)
      : std::runtime_error(msg), smtp_code(smtp_code_in) {}

  int smtp_code = 0;
};

// Параметры одного исходящего SMTP-отправления.
struct SmtpSendParams {
  std::string smtp_host = "localhost";
  int smtp_port = 25;
  std::string from_addr;
  std::string to_addr;
  std::string raw_message;
  std::optional<std::string> smtp_user;
  std::optional<std::string> smtp_pass;
  bool require_transport_security = false;
  bool enable_tls = true;
  bool force_tls = false;
  std::optional<std::string> tlsname;
  double timeout_sec = DEFAULT_SMTP_TIMEOUT_SEC;
};

// Выполняет реальную доставку электронного письма по ESMTP поверх POSIX TCP и OpenSSL 3
// (поддерживает SMTPS implicit TLS, STARTTLS с проверкой сертификата, AUTH PLAIN / LOGIN,
// нормализацию CRLF и RFC 5321 dot-stuffing).
void send_mail_smtp(
    const SmtpSendParams& params,
    const pcp::crypto::ClientTLSOptionsFactory* tls_factory = nullptr);

// Обработчик формирования MIME-писем и отправки почты (перевод SendEmailHandler).
class SendEmailHandler {
 public:
  using SendMailFn = std::function<void(const SmtpSendParams&)>;

  SendEmailHandler(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      SendMailFn custom_send_fn = {},
      std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory = nullptr);

  // Формирует RFC 2822 / MIME `multipart/alternative` письмо (text/plain + text/html)
  // с RFC 3834 Auto-Submitted, X-Auto-Response-Suppress, Date, Message-ID и From.
  // Возвращает пару (raw_envelope_from_addr, raw_mime_message).
  [[nodiscard]] std::pair<std::string, std::string> build_mime_message(
      const std::string& email_address,
      const std::string& subject,
      const std::string& html,
      const std::string& text,
      const std::map<std::string, std::string>& additional_headers = {}) const;

  // Формирует MIME-письмо и отправляет его через SMTP-сервер из config.email
  // (или через внедрённый custom_send_fn в тестах).
  void send_email(
      const std::string& email_address,
      const std::string& subject,
      const std::string& html,
      const std::string& text,
      const std::map<std::string, std::string>& additional_headers = {}) const;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  SendMailFn send_fn_;
  std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory_;
};

}  // namespace pcp::handlers
