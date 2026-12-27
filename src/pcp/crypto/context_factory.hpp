#pragma once

// Фабрики TLS-контекстов OpenSSL 3 для входящих соединений и исходящей федерации,
// проверка SNI/SAN/CN и политика белых списков сертификатов
// (перевод synapse/crypto/context_factory.py и rust/src/federation_client/tls.rs
// из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/config/homeserver.hpp"
#include "pcp/config/ops_observability.hpp"
#include "pcp/util/stringutils.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <regex>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

// Предварительные объявления типов OpenSSL для облегчения заголовочного файла.
struct ssl_ctx_st;
struct ssl_st;
struct x509_st;
struct evp_pkey_st;

namespace pcp::crypto {

// ============================================================================
// Константы и версии протокола TLS
// ============================================================================

// Усиленный список шифров для входящего TLS-сервера (synapse/crypto/context_factory.py).
inline constexpr std::string_view SERVER_TLS_CIPHER_LIST =
    "ECDH+AESGCM:ECDH+CHACHA20:ECDH+AES256:ECDH+AES128:!aNULL:!SHA1:!AESCCM";

// Поддерживаемые версии протокола TLS (значения совпадают с OpenSSL TLS1*_VERSION).
enum class TlsProtocolVersion : int {
  TLSv1_0 = 0x0301,
  TLSv1_1 = 0x0302,
  TLSv1_2 = 0x0303,
  TLSv1_3 = 0x0304,
};

// Разбирает строковую версию TLS ("1", "1.1", "1.2", "1.3") в TlsProtocolVersion.
// Выбрасывает TlsError(TlsErrorKind::Setup) при неизвестной версии.
[[nodiscard]] TlsProtocolVersion parse_tls_version(std::string_view version_str);

// Возвращает строковое представление версии TLS ("1", "1.1", "1.2", "1.3").
[[nodiscard]] std::string_view tls_version_to_string(TlsProtocolVersion version) noexcept;

// Возвращает целочисленную константу версии протокола OpenSSL (TLS1_VERSION..TLS1_3_VERSION).
[[nodiscard]] int tls_version_to_openssl_proto(TlsProtocolVersion version) noexcept;

// ============================================================================
// Исключения TLS (rust/src/federation_client/tls.rs + service_identity)
// ============================================================================

enum class TlsErrorKind : std::uint8_t {
  Setup,
  Handshake,
  Verification,
};

// Ошибка настройки, рукопожатия или проверки сертификата TLS (перевод TlsError из tls.rs).
class TlsError : public std::runtime_error {
 public:
  TlsError(TlsErrorKind kind, std::string message);

  [[nodiscard]] static TlsError setup(std::string detail);
  [[nodiscard]] static TlsError handshake(std::string detail);
  [[nodiscard]] static TlsError verification(std::string detail);

  [[nodiscard]] TlsErrorKind kind() const noexcept { return kind_; }

 private:
  TlsErrorKind kind_;
};

// Ошибка проверки имени хоста, IP-адреса или цепочки X.509 сертификата
// (аналог service_identity.VerificationError).
class CertificateVerificationError : public TlsError {
 public:
  explicit CertificateVerificationError(std::string detail);
};

// ============================================================================
// RAII-дескрипторы OpenSSL SSL_CTX и SSL
// ============================================================================

struct SslCtxDeleter {
  void operator()(::ssl_ctx_st* ctx) const noexcept;
};

struct SslDeleter {
  void operator()(::ssl_st* ssl) const noexcept;
};

using SslCtxPtr = std::shared_ptr<::ssl_ctx_st>;
using SslUniquePtr = std::unique_ptr<::ssl_st, SslDeleter>;

// ============================================================================
// Утилиты проверки IP/имени хоста, извлечения SAN/CN и валидации X.509 сертификата
// ============================================================================

// Проверяет, является ли строка IPv4 или IPv6 адресом (включая IPv6 в квадратных скобках).
[[nodiscard]] bool is_ip_address(std::string_view host) noexcept;

// Снимает окружающие квадратные скобки с IPv6-литерала (например, "[::1]" -> "::1").
[[nodiscard]] std::string strip_ipv6_brackets(std::string_view host);

// Проверяет, является ли строка допустимым ASCII-именем хоста или IP-адресом для TLS/SNI.
[[nodiscard]] bool is_valid_tls_server_name(std::string_view host) noexcept;

// Извлекает все DNS-имена из расширения Subject Alternative Name (SAN dNSName) сертификата X.509.
[[nodiscard]] std::vector<std::string> extract_certificate_san_dns_names(
    const ::x509_st* cert);

// Извлекает все IP-адреса из расширения Subject Alternative Name (SAN iPAddress) сертификата X.509.
[[nodiscard]] std::vector<std::string> extract_certificate_san_ip_addresses(
    const ::x509_st* cert);

// Извлекает Common Name (CN) из субъекта сертификата X.509 (при отсутствии — std::nullopt).
[[nodiscard]] std::optional<std::string> extract_certificate_common_name(
    const ::x509_st* cert);

// Проверяет соответствие сертификата X.509 имени хоста (SAN dNSName с приоритетом по RFC 6125;
// при отсутствии SAN dNSName и allow_cn_fallback == true проверяется CN).
// Выбрасывает CertificateVerificationError при несоответствии.
void verify_certificate_hostname(const ::x509_st* cert,
                                 std::string_view hostname,
                                 bool allow_cn_fallback = true);

// Проверяет соответствие сертификата X.509 IP-адресу (SAN iPAddress).
// Выбрасывает CertificateVerificationError при несоответствии.
void verify_certificate_ip(const ::x509_st* cert, std::string_view ip_address);

// Выполняет полную проверку сертификата удалённого узла на соединении SSL*:
// цепочка доверия (SSL_get_verify_result == X509_V_OK) + соответствие SAN/CN или IP.
void verify_peer_certificate(const ::ssl_st* ssl,
                             std::string_view hostname_or_ip,
                             bool allow_cn_fallback = true);

// ============================================================================
// ServerContextFactory (перевод ServerContextFactory из synapse/crypto/context_factory.py)
// ============================================================================

// Потокобезопасная фабрика серверных контекстов OpenSSL SSL_CTX для входящих TLS-соединений.
// Поддерживает горячую перезагрузку сертификата/ключа без разрыва активных соединений.
class ServerContextFactory {
 public:
  explicit ServerContextFactory(const pcp::config::HomeServerConfig& config);
  explicit ServerContextFactory(const pcp::config::TlsConfig& tls_config);

  // Создаёт фабрику непосредственно из путей к файлам PEM цепочки сертификатов и закрытого ключа.
  [[nodiscard]] static ServerContextFactory from_files(
      const std::string& certificate_chain_path,
      const std::string& private_key_path);

  // Создаёт фабрику из содержимого PEM цепочки сертификатов и закрытого ключа в памяти.
  [[nodiscard]] static ServerContextFactory from_pem(
      std::string_view certificate_chain_pem,
      std::string_view private_key_pem);

  // Пересоздаёт SSL_CTX из актуальных сертификата и ключа в конфигурации.
  // Новые соединения получат новый контекст, существующие продолжат работу со старым.
  void reload(const pcp::config::HomeServerConfig& config);
  void reload(const pcp::config::TlsConfig& tls_config);
  void reload_from_files(const std::string& certificate_chain_path,
                         const std::string& private_key_path);
  void reload_from_pem(std::string_view certificate_chain_pem,
                       std::string_view private_key_pem);

  // Возвращает текущий разделяемый указатель на SSL_CTX.
  ServerContextFactory(ServerContextFactory&& other) noexcept;
  ServerContextFactory& operator=(ServerContextFactory&& other) noexcept;

  [[nodiscard]] SslCtxPtr get_context_shared() const noexcept;

  // Возвращает сырой указатель на текущий SSL_CTX (совместимость с getContext()).
  [[nodiscard]] ::ssl_ctx_st* get_context() const noexcept;
  [[nodiscard]] ::ssl_ctx_st* getContext() const noexcept { return get_context(); }

  // Создаёт новый объект SSL* в серверном режиме (SSL_set_accept_state) из текущего SSL_CTX.
  [[nodiscard]] SslUniquePtr create_server_ssl() const;

  // Строит и настраивает новый серверный SSL_CTX из секции TlsConfig.
  [[nodiscard]] static SslCtxPtr build_context(const pcp::config::TlsConfig& tls_config);

  // Применяет настройки Synapse (TLS >= 1.2, цепочка сертификатов, закрытый ключ, шифры) к SSL_CTX.
  static void configure_context(::ssl_ctx_st* ctx,
                                const pcp::config::TlsConfig& tls_config);

 private:
  explicit ServerContextFactory(SslCtxPtr context);

  static SslCtxPtr build_context_from_files(const std::string& certificate_chain_path,
                                            const std::string& private_key_path);
  static SslCtxPtr build_context_from_pem(std::string_view certificate_chain_pem,
                                          std::string_view private_key_pem);

  mutable std::shared_mutex mutex_;
  SslCtxPtr context_;
};

// ============================================================================
// ConnectionVerifier и SSLClientConnectionCreator / ClientTLSOptionsFactory
// (перевод context_factory.py)
// ============================================================================

// Устанавливает SNI и выполняет проверку сертификата удалённого сервера
// (перевод ConnectionVerifier из synapse/crypto/context_factory.py).
class ConnectionVerifier {
 public:
  ConnectionVerifier(std::string hostname,
                     bool verify_certs,
                     bool allow_cn_fallback = true);

  // Настраивает клиентский SSL*: выставляет SNI (для доменных имён), режим проверки
  // и параметры X509_VERIFY_PARAM для проверки SAN/CN или IP во время рукопожатия.
  void configure_ssl(::ssl_st* ssl) const;

  // Обработчик OpenSSL info callback (SSL_CB_HANDSHAKE_START / SSL_CB_HANDSHAKE_DONE).
  void verify_context_info_cb(const ::ssl_st* ssl, int where) const;

  // Невыбрасывающая пост-проверка сертификата после завершения рукопожатия.
  [[nodiscard]] bool verify_peer(const ::ssl_st* ssl,
                                 std::string* error_out = nullptr) const noexcept;

  [[nodiscard]] const std::string& hostname() const noexcept { return hostname_ascii_; }
  [[nodiscard]] bool is_ip_address() const noexcept { return is_ip_address_; }
  [[nodiscard]] bool verify_certs() const noexcept { return verify_certs_; }
  [[nodiscard]] bool allow_cn_fallback() const noexcept { return allow_cn_fallback_; }

 private:
  std::string hostname_ascii_;
  bool is_ip_address_ = false;
  bool verify_certs_ = true;
  bool allow_cn_fallback_ = true;
};

// Создатель клиентских OpenSSL SSL* соединений для конкретного хоста назначения
// (перевод SSLClientConnectionCreator / twisted.internet.ssl.ClientTLSOptions).
class SSLClientConnectionCreator {
 public:
  SSLClientConnectionCreator(std::string hostname,
                             SslCtxPtr ctx,
                             bool verify_certs,
                             bool allow_cn_fallback = true);

  // Создаёт и настраивает новый клиентский SSL* (SSL_set_connect_state + SNI + верификация).
  // При verify_certs == true и отсутствии доверенных корневых CA (ctx == nullptr)
  // немедленно выбрасывает TlsError::handshake("no trusted CA certificates").
  [[nodiscard]] SslUniquePtr create_client_ssl() const;
  [[nodiscard]] SslUniquePtr client_connection_for_tls() const {
    return create_client_ssl();
  }

  [[nodiscard]] ::ssl_ctx_st* context() const noexcept { return ctx_.get(); }
  [[nodiscard]] SslCtxPtr context_shared() const noexcept { return ctx_; }
  [[nodiscard]] const ConnectionVerifier& verifier() const noexcept { return verifier_; }
  [[nodiscard]] const std::string& hostname() const noexcept {
    return verifier_.hostname();
  }
  [[nodiscard]] bool should_verify() const noexcept { return verifier_.verify_certs(); }

 private:
  SslCtxPtr ctx_;
  ConnectionVerifier verifier_;
};

// Псевдоним в стиле Twisted ClientTLSOptions.
using ClientTLSOptions = SSLClientConnectionCreator;

// Абстрактная фабрика клиентских параметров TLS по имени хоста/netloc
// (аналог IPolicyForHTTPS / ClientTLSOptionsFactory).
class ClientTLSOptionsFactory {
 public:
  virtual ~ClientTLSOptionsFactory() = default;

  // Возвращает создатель клиентского TLS-соединения для указанного хоста.
  [[nodiscard]] virtual SSLClientConnectionCreator get_options(
      std::string_view hostname) const = 0;

  // Реализация интерфейса IPolicyForHTTPS::creatorForNetloc(hostname, port).
  [[nodiscard]] virtual SSLClientConnectionCreator creator_for_netloc(
      std::string_view hostname,
      std::uint16_t port) const {
    (void)port;
    return get_options(hostname);
  }

  [[nodiscard]] SSLClientConnectionCreator creatorForNetloc(
      std::string_view hostname,
      std::uint16_t port) const {
    return creator_for_netloc(hostname, port);
  }

  // Возвращает true, если для указанного хоста требуется проверка TLS-сертификата.
  [[nodiscard]] virtual bool should_verify_hostname(
      std::string_view hostname) const = 0;
};

// ============================================================================
// FederationTlsSettings, FederationPolicyForHTTPS (TlsPolicy), RegularPolicyForHTTPS
// ============================================================================

// Настройки TLS для исходящей федерации (перевод TlsConfig из rust/src/federation_client/tls.rs).
struct FederationTlsSettings {
  // Глобальный флаг проверки сертификатов федерации (federation_verify_certificates).
  bool verify_certificates = true;

  // Белый список glob-шаблонов доменов без проверки сертификатов
  // (federation_certificate_verification_whitelist, например "*.EXAMPLE.com").
  std::vector<std::string> verify_whitelist;

  // Необязательный список PEM-строк пользовательских корневых CA (federation_custom_ca_list).
  // При задании полностью заменяет системные корневые CA (fail-closed при пустом списке).
  std::optional<std::vector<std::string>> custom_ca_pems;

  // Если true (поведение rust/src/federation_client/tls.rs), из каждого файла custom_ca_pems
  // доверяется только первый сертификат; если false — загружаются все сертификаты в PEM.
  bool custom_ca_first_cert_only = true;

  // Минимально допустимая версия протокола TLS (federation_client_minimum_tls_version).
  TlsProtocolVersion minimum_version = TlsProtocolVersion::TLSv1_0;

  // Отключать возобновление TLS-сессий (session cache / tickets), чтобы каждое
  // соединение заново проверяло цепочку сертификатов (поведение tls.rs).
  bool disable_session_resumption = true;

  // Разрешать fallback на Subject CN при отсутствии SAN dNSName в сертификате.
  bool allow_cn_fallback = true;
};

// Политика исходящей федерации HTTPS/TLS (объединяет FederationPolicyForHTTPS из
// synapse/crypto/context_factory.py и TlsPolicy из rust/src/federation_client/tls.rs).
class FederationPolicyForHTTPS final : public ClientTLSOptionsFactory {
 public:
  explicit FederationPolicyForHTTPS(const pcp::config::HomeServerConfig& config);
  explicit FederationPolicyForHTTPS(const pcp::config::TlsConfig& tls_config);
  explicit FederationPolicyForHTTPS(const FederationTlsSettings& settings);

  // Выбирает verify или no-verify SSL_CTX для хоста и возвращает SSLClientConnectionCreator.
  [[nodiscard]] SSLClientConnectionCreator get_options(
      std::string_view hostname) const override;

  // Возвращает true, если проверка сертификата включена глобально и хост не в белом списке.
  [[nodiscard]] bool should_verify_hostname(std::string_view hostname) const override;

  // Проверяет, совпадает ли имя хоста с каким-либо шаблоном белого списка.
  [[nodiscard]] bool is_whitelisted(std::string_view hostname) const;

  // Возвращает указатель на verify SSL_CTX (может быть nullptr при отсутствии корневых CA).
  [[nodiscard]] ::ssl_ctx_st* verify_context() const noexcept {
    return verify_ssl_context_.get();
  }

  // Возвращает указатель на no-verify SSL_CTX.
  [[nodiscard]] ::ssl_ctx_st* no_verify_context() const noexcept {
    return no_verify_ssl_context_.get();
  }

  [[nodiscard]] bool verify_certificates_enabled() const noexcept {
    return should_verify_;
  }

  [[nodiscard]] TlsProtocolVersion minimum_tls_version() const noexcept {
    return minimum_version_;
  }

 private:
  void init_from_tls_config(const pcp::config::TlsConfig& tls_config);
  void init_from_settings(const FederationTlsSettings& settings);

  SslCtxPtr verify_ssl_context_;
  SslCtxPtr no_verify_ssl_context_;
  bool should_verify_ = true;
  bool allow_cn_fallback_ = true;
  TlsProtocolVersion minimum_version_ = TlsProtocolVersion::TLSv1_0;
  std::vector<pcp::util::GlobMatcher> whitelist_matchers_;
  std::vector<std::regex> whitelist_regexes_;
};

// Псевдоним в стиле rust/src/federation_client/tls.rs.
using TlsPolicy = FederationPolicyForHTTPS;

// Политика HTTPS/TLS для не-федерационных исходящих соединений
// (перевод RegularPolicyForHTTPS из synapse/crypto/context_factory.py).
class RegularPolicyForHTTPS final : public ClientTLSOptionsFactory {
 public:
  explicit RegularPolicyForHTTPS(
      bool use_insecure_ssl_for_testing = false,
      TlsProtocolVersion minimum_version = TlsProtocolVersion::TLSv1_2);

  [[nodiscard]] SSLClientConnectionCreator get_options(
      std::string_view hostname) const override;

  [[nodiscard]] bool should_verify_hostname(std::string_view hostname) const override;

  [[nodiscard]] ::ssl_ctx_st* context() const noexcept { return ssl_context_.get(); }

 private:
  SslCtxPtr ssl_context_;
  bool should_verify_ = true;
};

// ============================================================================
// Хелпер выполнения TLS-рукопожатия через memory BIO (для локальных соединений и тестов)
// ============================================================================

// Результат выполнения TLS-рукопожатия.
struct TlsHandshakeResult {
  // Согласованная версия протокола TLS (например, "TLSv1.3", "TLSv1.2").
  std::string protocol_version;
  // Согласованный набор шифров.
  std::string cipher_name;
  // true, если TLS-сессия была возобновлена (session reused).
  bool session_reused = false;
  // Имя SNI, полученное серверной стороной (если клиент передавал SNI).
  std::optional<std::string> server_received_sni;
};

// Выполняет полноценное двустороннее TLS-рукопожатие OpenSSL 3 между клиентским
// и серверным объектами SSL* через пару memory BIO (аналог _handshake / handshake_to).
// Выбрасывает TlsError(TlsErrorKind::Handshake) при ошибке рукопожатия или верификации.
[[nodiscard]] TlsHandshakeResult perform_in_memory_tls_handshake(
    ::ssl_st* client_ssl,
    ::ssl_st* server_ssl,
    std::size_t bio_buffer_size = 65536);

}  // namespace pcp::crypto
