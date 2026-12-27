#include "pcp/crypto/context_factory.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/opensslv.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::crypto {

static_assert(static_cast<int>(TlsProtocolVersion::TLSv1_0) == TLS1_VERSION);
static_assert(static_cast<int>(TlsProtocolVersion::TLSv1_1) == TLS1_1_VERSION);
static_assert(static_cast<int>(TlsProtocolVersion::TLSv1_2) == TLS1_2_VERSION);
static_assert(static_cast<int>(TlsProtocolVersion::TLSv1_3) == TLS1_3_VERSION);

namespace {

std::shared_ptr<pcp::logging::Logger> tls_logger() {
  return pcp::logging::get_logger("synapse.crypto.context_factory");
}

// Собирает текстовое описание всех ошибок из очереди OpenSSL и очищает её.
std::string drain_openssl_errors(std::string_view fallback = "OpenSSL error") {
  std::ostringstream oss;
  bool first = true;
  unsigned long err_code = 0;
  while ((err_code = ERR_get_error()) != 0UL) {
    char buf[256];
    ERR_error_string_n(err_code, buf, sizeof(buf));
    if (!first) {
      oss << "; ";
    }
    first = false;
    oss << buf;
  }
  const std::string res = oss.str();
  return res.empty() ? std::string(fallback) : res;
}

using BioUniquePtr = std::unique_ptr<BIO, decltype(&BIO_free)>;
using X509UniquePtr = std::unique_ptr<X509, decltype(&X509_free)>;
using EvpPkeyUniquePtr = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using GeneralNamesUniquePtr =
    std::unique_ptr<GENERAL_NAMES, decltype(&GENERAL_NAMES_free)>;

// Возвращает уникальный индекс ex_data для хранения копии ConnectionVerifier на SSL*.
int verifier_ex_data_index();

}  // namespace

extern "C" {

// Деструктор ex_data OpenSSL для копии ConnectionVerifier, прикреплённой к SSL*.
static void pcp_tls_verifier_ex_data_free(void* /*parent*/,
                                          void* ptr,
                                          CRYPTO_EX_DATA* /*ad*/,
                                          int /*idx*/,
                                          long /*argl*/,
                                          void* /*argp*/) {
  delete static_cast<ConnectionVerifier*>(ptr);
}

// Информационный callback OpenSSL (аналог _context_info_cb из context_factory.py).
static void pcp_tls_context_info_callback(const SSL* ssl, int where, int /*ret*/) {
  if (ssl == nullptr) {
    return;
  }
  const int idx = verifier_ex_data_index();
  if (idx < 0) {
    return;
  }
  const auto* verifier =
      static_cast<const ConnectionVerifier*>(SSL_get_ex_data(ssl, idx));
  if (verifier == nullptr) {
    return;
  }
  try {
    verifier->verify_context_info_cb(ssl, where);
  } catch (const std::exception& e) {
    tls_logger()->debug(
        "TLS verification info_callback reported error for '" +
        verifier->hostname() + "': " + e.what());
  } catch (...) {
    tls_logger()->debug("Unknown error during TLS info_callback");
  }
}

}  // extern "C"

namespace {

int verifier_ex_data_index() {
  static const int kIndex = SSL_get_ex_new_index(
      0, nullptr, nullptr, nullptr, &pcp_tls_verifier_ex_data_free);
  return kIndex;
}

// Загружает цепочку X.509 сертификатов из PEM-буфера в серверный SSL_CTX.
void load_server_certificate_chain_from_pem(SSL_CTX* ctx, std::string_view pem) {
  if (pem.empty()) {
    throw TlsError::setup("Empty TLS certificate PEM");
  }
  if (pem.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    throw TlsError::setup("TLS certificate PEM exceeds maximum BIO size");
  }

  ERR_clear_error();
  BioUniquePtr bio(
      BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
  if (!bio) {
    throw TlsError::setup("BIO_new_mem_buf failed: " + drain_openssl_errors());
  }

  X509UniquePtr leaf(
      PEM_read_bio_X509_AUX(bio.get(), nullptr, nullptr, nullptr), &X509_free);
  if (!leaf) {
    throw TlsError::setup("Failed to parse leaf TLS certificate PEM: " +
                          drain_openssl_errors());
  }

  if (SSL_CTX_use_certificate(ctx, leaf.get()) != 1) {
    throw TlsError::setup("SSL_CTX_use_certificate failed: " +
                          drain_openssl_errors());
  }

  // Загружаем промежуточные сертификаты цепочки, если они присутствуют в PEM.
  while (true) {
    X509* raw_ca = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
    if (raw_ca == nullptr) {
      const unsigned long err = ERR_peek_last_error();
      if (ERR_GET_LIB(err) == ERR_LIB_PEM &&
          ERR_GET_REASON(err) == PEM_R_NO_START_LINE) {
        ERR_clear_error();
        break;
      }
      throw TlsError::setup("Failed to parse intermediate certificate PEM: " +
                            drain_openssl_errors());
    }
    X509UniquePtr ca_guard(raw_ca, &X509_free);
    // SSL_CTX_add_extra_chain_cert забирает владение X509* только при успехе (возврат 1).
    if (SSL_CTX_add_extra_chain_cert(ctx, ca_guard.get()) != 1) {
      throw TlsError::setup("SSL_CTX_add_extra_chain_cert failed: " +
                            drain_openssl_errors());
    }
    ca_guard.release();
  }
}

// Загружает закрытый ключ из PEM-буфера в серверный SSL_CTX.
void load_server_private_key_from_pem(SSL_CTX* ctx, std::string_view pem) {
  if (pem.empty()) {
    throw TlsError::setup("Empty TLS private key PEM");
  }
  if (pem.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    throw TlsError::setup("TLS private key PEM exceeds maximum BIO size");
  }

  ERR_clear_error();
  BioUniquePtr bio(
      BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
  if (!bio) {
    throw TlsError::setup("BIO_new_mem_buf failed: " + drain_openssl_errors());
  }

  EvpPkeyUniquePtr pkey(
      PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr), &EVP_PKEY_free);
  if (!pkey) {
    throw TlsError::setup("Failed to parse TLS private key PEM: " +
                          drain_openssl_errors());
  }

  if (SSL_CTX_use_PrivateKey(ctx, pkey.get()) != 1) {
    throw TlsError::setup("SSL_CTX_use_PrivateKey failed: " +
                          drain_openssl_errors());
  }
}

// Добавляет X509* в X509_STORE с игнорированием дубликатов.
void add_cert_to_store(X509_STORE* store, X509* cert) {
  if (X509_STORE_add_cert(store, cert) != 1) {
    const unsigned long err = ERR_peek_last_error();
    if (ERR_GET_LIB(err) == ERR_LIB_X509 &&
        ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
      ERR_clear_error();
      return;
    }
    throw TlsError::setup("Failed to add CA certificate to X509_STORE: " +
                          drain_openssl_errors());
  }
}

// Создаёт клиентский SSL_CTX с минимальной версией TLS и настройкой session resumption.
SslCtxPtr create_base_client_ssl_ctx(TlsProtocolVersion minimum_version,
                                     bool disable_session_resumption) {
  ERR_clear_error();
  SSL_CTX* raw_ctx = SSL_CTX_new(TLS_client_method());
  if (raw_ctx == nullptr) {
    throw TlsError::setup("SSL_CTX_new(TLS_client_method) failed: " +
                          drain_openssl_errors());
  }
  SslCtxPtr ctx(raw_ctx, SslCtxDeleter{});

  // Запрещаем устаревшие SSLv2/SSLv3 и все версии TLS ниже minimum_version.
  std::uint64_t opts = SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3;
  const int min_proto = tls_version_to_openssl_proto(minimum_version);
  if (min_proto >= TLS1_1_VERSION) {
    opts |= SSL_OP_NO_TLSv1;
  }
  if (min_proto >= TLS1_2_VERSION) {
    opts |= SSL_OP_NO_TLSv1_1;
  }
  if (min_proto >= TLS1_3_VERSION) {
    opts |= SSL_OP_NO_TLSv1_2;
  }
  if (disable_session_resumption) {
    opts |= SSL_OP_NO_TICKET;
    SSL_CTX_set_session_cache_mode(ctx.get(), SSL_SESS_CACHE_OFF);
  }
  SSL_CTX_set_options(ctx.get(), opts);

  if (SSL_CTX_set_min_proto_version(ctx.get(), min_proto) != 1) {
    throw TlsError::setup("SSL_CTX_set_min_proto_version failed: " +
                          drain_openssl_errors());
  }

  SSL_CTX_set_info_callback(ctx.get(), &pcp_tls_context_info_callback);
  return ctx;
}

// Извлекает одноранговый сертификат OpenSSL 3 без использования устаревших функций.
X509UniquePtr get_peer_cert_guard(const SSL* ssl) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
  return X509UniquePtr(SSL_get1_peer_certificate(ssl), &X509_free);
#else
  return X509UniquePtr(SSL_get_peer_certificate(ssl), &X509_free);
#endif
}

}  // namespace

// ============================================================================
// Версии TLS и исключения
// ============================================================================

TlsProtocolVersion parse_tls_version(std::string_view version_str) {
  if (version_str == "1" || version_str == "1.0") {
    return TlsProtocolVersion::TLSv1_0;
  }
  if (version_str == "1.1") {
    return TlsProtocolVersion::TLSv1_1;
  }
  if (version_str == "1.2") {
    return TlsProtocolVersion::TLSv1_2;
  }
  if (version_str == "1.3") {
    return TlsProtocolVersion::TLSv1_3;
  }
  throw TlsError::setup(
      "Unsupported TLS version '" + std::string(version_str) +
      "': expected one of 1, 1.1, 1.2, 1.3");
}

std::string_view tls_version_to_string(TlsProtocolVersion version) noexcept {
  switch (version) {
    case TlsProtocolVersion::TLSv1_0:
      return "1";
    case TlsProtocolVersion::TLSv1_1:
      return "1.1";
    case TlsProtocolVersion::TLSv1_2:
      return "1.2";
    case TlsProtocolVersion::TLSv1_3:
      return "1.3";
  }
  return "1.2";
}

int tls_version_to_openssl_proto(TlsProtocolVersion version) noexcept {
  return static_cast<int>(version);
}

TlsError::TlsError(TlsErrorKind kind, std::string message)
    : std::runtime_error(std::move(message)), kind_(kind) {}

TlsError TlsError::setup(std::string detail) {
  return TlsError(TlsErrorKind::Setup, "TLS setup failed: " + std::move(detail));
}

TlsError TlsError::handshake(std::string detail) {
  return TlsError(TlsErrorKind::Handshake, "TLS handshake failed: " + std::move(detail));
}

TlsError TlsError::verification(std::string detail) {
  return TlsError(
      TlsErrorKind::Verification,
      "TLS certificate verification failed: " + std::move(detail));
}

CertificateVerificationError::CertificateVerificationError(std::string detail)
    : TlsError(TlsErrorKind::Verification,
               "TLS certificate verification failed: " + std::move(detail)) {}

// ============================================================================
// RAII Deleters
// ============================================================================

void SslCtxDeleter::operator()(::ssl_ctx_st* ctx) const noexcept {
  if (ctx != nullptr) {
    SSL_CTX_free(ctx);
  }
}

void SslDeleter::operator()(::ssl_st* ssl) const noexcept {
  if (ssl != nullptr) {
    SSL_free(ssl);
  }
}

// ============================================================================
// Утилиты IP/DNS и проверки X.509 сертификатов
// ============================================================================

std::string strip_ipv6_brackets(std::string_view host) {
  if (host.size() >= 2 && host.front() == '[' && host.back() == ']') {
    return std::string(host.substr(1, host.size() - 2));
  }
  return std::string(host);
}

bool is_ip_address(std::string_view host) noexcept {
  if (host.empty()) {
    return false;
  }
  std::string_view bare = host;
  if (bare.size() >= 2 && bare.front() == '[' && bare.back() == ']') {
    bare = bare.substr(1, bare.size() - 2);
  }
  return pcp::util::IpAddress::parse(bare).has_value();
}

bool is_valid_tls_server_name(std::string_view host) noexcept {
  if (host.empty() || host.size() > 255) {
    return false;
  }
  for (const char ch : host) {
    const auto b = static_cast<unsigned char>(ch);
    if (b <= 0x20U || b >= 0x7FU) {
      return false;
    }
  }
  if (is_ip_address(host)) {
    return true;
  }

  // Проверяем корректность DNS-имени (ASCII-метки 1..63 символов, разделённые '.').
  std::string_view dns = host;
  if (!dns.empty() && dns.back() == '.') {
    dns.remove_suffix(1);
  }
  if (dns.empty() || dns.size() > 253) {
    return false;
  }

  std::size_t pos = 0;
  while (pos < dns.size()) {
    const std::size_t dot = dns.find('.', pos);
    const std::string_view label =
        (dot == std::string_view::npos) ? dns.substr(pos) : dns.substr(pos, dot - pos);
    if (label.empty() || label.size() > 63) {
      return false;
    }
    if (label.front() == '-' || label.back() == '-') {
      return false;
    }
    for (const char ch : label) {
      const bool ok = (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
                      (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
      if (!ok) {
        return false;
      }
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }
  return true;
}

std::vector<std::string> extract_certificate_san_dns_names(const ::x509_st* cert) {
  std::vector<std::string> names;
  if (cert == nullptr) {
    return names;
  }

  auto* raw_sans = static_cast<GENERAL_NAMES*>(
      X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
  if (raw_sans == nullptr) {
    return names;
  }
  GeneralNamesUniquePtr sans(raw_sans, &GENERAL_NAMES_free);

  const int count = sk_GENERAL_NAME_num(sans.get());
  for (int i = 0; i < count; ++i) {
    const GENERAL_NAME* gn = sk_GENERAL_NAME_value(sans.get(), i);
    if (gn == nullptr || gn->type != GEN_DNS || gn->d.dNSName == nullptr) {
      continue;
    }
    const unsigned char* data = ASN1_STRING_get0_data(gn->d.dNSName);
    const int len = ASN1_STRING_length(gn->d.dNSName);
    if (data == nullptr || len <= 0) {
      continue;
    }
    // Защита от NUL-байтов внутри dNSName.
    if (std::memchr(data, '\0', static_cast<std::size_t>(len)) != nullptr) {
      continue;
    }
    names.emplace_back(reinterpret_cast<const char*>(data), static_cast<std::size_t>(len));
  }

  return names;
}

std::vector<std::string> extract_certificate_san_ip_addresses(const ::x509_st* cert) {
  std::vector<std::string> ips;
  if (cert == nullptr) {
    return ips;
  }

  auto* raw_sans = static_cast<GENERAL_NAMES*>(
      X509_get_ext_d2i(cert, NID_subject_alt_name, nullptr, nullptr));
  if (raw_sans == nullptr) {
    return ips;
  }
  GeneralNamesUniquePtr sans(raw_sans, &GENERAL_NAMES_free);

  const int count = sk_GENERAL_NAME_num(sans.get());
  for (int i = 0; i < count; ++i) {
    const GENERAL_NAME* gn = sk_GENERAL_NAME_value(sans.get(), i);
    if (gn == nullptr || gn->type != GEN_IPADD || gn->d.iPAddress == nullptr) {
      continue;
    }
    const unsigned char* data = ASN1_STRING_get0_data(gn->d.iPAddress);
    const int len = ASN1_STRING_length(gn->d.iPAddress);
    if (data == nullptr) {
      continue;
    }
    if (len == 4) {
      std::array<std::uint8_t, 4> bytes{};
      std::memcpy(bytes.data(), data, 4);
      ips.push_back(pcp::util::IpAddress::from_ipv4_bytes(bytes).to_string());
    } else if (len == 16) {
      std::array<std::uint8_t, 16> bytes{};
      std::memcpy(bytes.data(), data, 16);
      ips.push_back(pcp::util::IpAddress::from_ipv6_bytes(bytes).to_string());
    }
  }

  return ips;
}

std::optional<std::string> extract_certificate_common_name(const ::x509_st* cert) {
  if (cert == nullptr) {
    return std::nullopt;
  }
  X509_NAME* subject = X509_get_subject_name(cert);
  if (subject == nullptr) {
    return std::nullopt;
  }
  const int pos = X509_NAME_get_index_by_NID(subject, NID_commonName, -1);
  if (pos < 0) {
    return std::nullopt;
  }
  X509_NAME_ENTRY* entry = X509_NAME_get_entry(subject, pos);
  if (entry == nullptr) {
    return std::nullopt;
  }
  const ASN1_STRING* data_str = X509_NAME_ENTRY_get_data(entry);
  if (data_str == nullptr) {
    return std::nullopt;
  }
  unsigned char* utf8_buf = nullptr;
  const int len = ASN1_STRING_to_UTF8(&utf8_buf, data_str);
  if (len < 0 || utf8_buf == nullptr) {
    return std::nullopt;
  }
  struct OpensslBufGuard {
    unsigned char* p;
    ~OpensslBufGuard() noexcept { OPENSSL_free(p); }
  } guard{utf8_buf};

  if (std::memchr(utf8_buf, '\0', static_cast<std::size_t>(len)) != nullptr) {
    return std::nullopt;
  }
  return std::string(reinterpret_cast<const char*>(utf8_buf), static_cast<std::size_t>(len));
}

void verify_certificate_hostname(const ::x509_st* cert,
                                 std::string_view hostname,
                                 bool allow_cn_fallback) {
  if (cert == nullptr) {
    throw CertificateVerificationError("Peer presented no certificate");
  }
  if (hostname.empty() || !pcp::util::is_ascii(hostname)) {
    throw CertificateVerificationError("Invalid ASCII hostname for certificate verification");
  }

  unsigned int flags = X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
  if (!allow_cn_fallback) {
    flags |= X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
  }

  // OpenSSL X509_check_host принимает non-const X509* в заголовке C API (не изменяет данные).
  const int rc = X509_check_host(
      const_cast<X509*>(cert),
      hostname.data(),
      hostname.size(),
      flags,
      nullptr);
  if (rc != 1) {
    throw CertificateVerificationError(
        "Certificate does not match hostname '" + std::string(hostname) + "'");
  }
}

void verify_certificate_ip(const ::x509_st* cert, std::string_view ip_address) {
  if (cert == nullptr) {
    throw CertificateVerificationError("Peer presented no certificate");
  }
  const std::string bare_ip = strip_ipv6_brackets(ip_address);
  if (bare_ip.empty()) {
    throw CertificateVerificationError("Empty IP address for certificate verification");
  }

  const int rc = X509_check_ip_asc(const_cast<X509*>(cert), bare_ip.c_str(), 0);
  if (rc != 1) {
    throw CertificateVerificationError(
        "Certificate does not match IP address '" + bare_ip + "'");
  }
}

void verify_peer_certificate(const ::ssl_st* ssl,
                             std::string_view hostname_or_ip,
                             bool allow_cn_fallback) {
  if (ssl == nullptr) {
    throw CertificateVerificationError("SSL connection handle is null");
  }

  X509UniquePtr peer_cert = get_peer_cert_guard(ssl);
  if (!peer_cert) {
    throw CertificateVerificationError("Peer presented no certificate");
  }

  const long verify_res = SSL_get_verify_result(ssl);
  if (verify_res != X509_V_OK) {
    const char* err_str = X509_verify_cert_error_string(verify_res);
    throw CertificateVerificationError(
        std::string("Certificate chain verification failed: ") +
        (err_str != nullptr ? err_str : "unknown error"));
  }

  if (is_ip_address(hostname_or_ip)) {
    verify_certificate_ip(peer_cert.get(), hostname_or_ip);
  } else {
    verify_certificate_hostname(peer_cert.get(), hostname_or_ip, allow_cn_fallback);
  }
}

// ============================================================================
// ServerContextFactory
// ============================================================================

ServerContextFactory::ServerContextFactory(SslCtxPtr context)
    : context_(std::move(context)) {}

ServerContextFactory::ServerContextFactory(const pcp::config::HomeServerConfig& config)
    : context_(build_context(config.tls)) {}

ServerContextFactory::ServerContextFactory(const pcp::config::TlsConfig& tls_config)
    : context_(build_context(tls_config)) {}

ServerContextFactory::ServerContextFactory(ServerContextFactory&& other) noexcept {
  std::lock_guard<std::shared_mutex> lock(other.mutex_);
  context_ = std::move(other.context_);
}

ServerContextFactory& ServerContextFactory::operator=(ServerContextFactory&& other) noexcept {
  if (this != &other) {
    std::unique_lock<std::shared_mutex> lock1(mutex_, std::defer_lock);
    std::unique_lock<std::shared_mutex> lock2(other.mutex_, std::defer_lock);
    std::lock(lock1, lock2);
    context_ = std::move(other.context_);
  }
  return *this;
}

ServerContextFactory ServerContextFactory::from_files(
    const std::string& certificate_chain_path,
    const std::string& private_key_path) {
  return ServerContextFactory(
      build_context_from_files(certificate_chain_path, private_key_path));
}

ServerContextFactory ServerContextFactory::from_pem(
    std::string_view certificate_chain_pem,
    std::string_view private_key_pem) {
  return ServerContextFactory(
      build_context_from_pem(certificate_chain_pem, private_key_pem));
}

void ServerContextFactory::reload(const pcp::config::HomeServerConfig& config) {
  reload(config.tls);
}

void ServerContextFactory::reload(const pcp::config::TlsConfig& tls_config) {
  SslCtxPtr new_ctx = build_context(tls_config);
  std::unique_lock<std::shared_mutex> lock(mutex_);
  context_ = std::move(new_ctx);
}

void ServerContextFactory::reload_from_files(
    const std::string& certificate_chain_path,
    const std::string& private_key_path) {
  SslCtxPtr new_ctx =
      build_context_from_files(certificate_chain_path, private_key_path);
  std::unique_lock<std::shared_mutex> lock(mutex_);
  context_ = std::move(new_ctx);
}

void ServerContextFactory::reload_from_pem(
    std::string_view certificate_chain_pem,
    std::string_view private_key_pem) {
  SslCtxPtr new_ctx =
      build_context_from_pem(certificate_chain_pem, private_key_pem);
  std::unique_lock<std::shared_mutex> lock(mutex_);
  context_ = std::move(new_ctx);
}

SslCtxPtr ServerContextFactory::get_context_shared() const noexcept {
  std::shared_lock<std::shared_mutex> lock(mutex_);
  return context_;
}

::ssl_ctx_st* ServerContextFactory::get_context() const noexcept {
  std::shared_lock<std::shared_mutex> lock(mutex_);
  return context_.get();
}

SslUniquePtr ServerContextFactory::create_server_ssl() const {
  SslCtxPtr ctx = get_context_shared();
  if (!ctx) {
    throw TlsError::setup("ServerContextFactory has no initialized SSL_CTX");
  }

  ERR_clear_error();
  SSL* raw_ssl = SSL_new(ctx.get());
  if (raw_ssl == nullptr) {
    throw TlsError::setup("SSL_new failed: " + drain_openssl_errors());
  }
  SslUniquePtr ssl(raw_ssl);
  SSL_set_accept_state(ssl.get());
  return ssl;
}

SslCtxPtr ServerContextFactory::build_context(
    const pcp::config::TlsConfig& tls_config) {
  ERR_clear_error();
  SSL_CTX* raw_ctx = SSL_CTX_new(TLS_server_method());
  if (raw_ctx == nullptr) {
    throw TlsError::setup("SSL_CTX_new(TLS_server_method) failed: " +
                          drain_openssl_errors());
  }
  SslCtxPtr ctx(raw_ctx, SslCtxDeleter{});
  configure_context(ctx.get(), tls_config);
  return ctx;
}

void ServerContextFactory::configure_context(
    ::ssl_ctx_st* ctx,
    const pcp::config::TlsConfig& tls_config) {
  if (ctx == nullptr) {
    throw TlsError::setup("ServerContextFactory::configure_context received null SSL_CTX");
  }

  ERR_clear_error();

  // Входящие TLS-соединения допускают только TLS 1.2 и выше.
  const std::uint64_t opts =
      SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1;
  SSL_CTX_set_options(ctx, opts);
  if (SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) != 1) {
    throw TlsError::setup("SSL_CTX_set_min_proto_version(TLS1_2) failed: " +
                          drain_openssl_errors());
  }

  // Загружаем цепочку сертификатов из файла (приоритетно, как в Synapse) или из памяти.
  if (tls_config.tls_certificate_file.has_value() &&
      !tls_config.tls_certificate_file->empty()) {
    if (SSL_CTX_use_certificate_chain_file(
            ctx, tls_config.tls_certificate_file->c_str()) != 1) {
      throw TlsError::setup(
          "SSL_CTX_use_certificate_chain_file('" + *tls_config.tls_certificate_file +
          "') failed: " + drain_openssl_errors());
    }
  } else if (tls_config.tls_certificate.has_value()) {
    if (!tls_config.tls_certificate->pem.empty()) {
      load_server_certificate_chain_from_pem(ctx, tls_config.tls_certificate->pem);
    } else if (tls_config.tls_certificate->x509) {
      if (SSL_CTX_use_certificate(ctx, tls_config.tls_certificate->x509.get()) != 1) {
        throw TlsError::setup("SSL_CTX_use_certificate failed: " +
                              drain_openssl_errors());
      }
    } else {
      throw TlsError::setup("TLS certificate in config is empty");
    }
  } else {
    throw TlsError::setup("Missing TLS certificate file or certificate object");
  }

  // Загружаем закрытый ключ из памяти (tls_private_key, как в Synapse) или из файла.
  if (tls_config.tls_private_key.has_value()) {
    if (tls_config.tls_private_key->pkey) {
      if (SSL_CTX_use_PrivateKey(ctx, tls_config.tls_private_key->pkey.get()) != 1) {
        throw TlsError::setup("SSL_CTX_use_PrivateKey failed: " +
                              drain_openssl_errors());
      }
    } else if (!tls_config.tls_private_key->pem.empty()) {
      load_server_private_key_from_pem(ctx, tls_config.tls_private_key->pem);
    } else {
      throw TlsError::setup("TLS private key in config is empty");
    }
  } else if (tls_config.tls_private_key_file.has_value() &&
             !tls_config.tls_private_key_file->empty()) {
    if (SSL_CTX_use_PrivateKey_file(
            ctx, tls_config.tls_private_key_file->c_str(), SSL_FILETYPE_PEM) != 1) {
      throw TlsError::setup(
          "SSL_CTX_use_PrivateKey_file('" + *tls_config.tls_private_key_file +
          "') failed: " + drain_openssl_errors());
    }
  } else {
    throw TlsError::setup("Missing TLS private key in config");
  }

  // Проверяем соответствие закрытого ключа загруженному сертификату.
  if (SSL_CTX_check_private_key(ctx) != 1) {
    throw TlsError::setup("TLS private key does not match certificate: " +
                          drain_openssl_errors());
  }

  // Устанавливаем усиленный список шифров (synapse/crypto/context_factory.py).
  const std::string cipher_list(SERVER_TLS_CIPHER_LIST);
  if (SSL_CTX_set_cipher_list(ctx, cipher_list.c_str()) != 1) {
    throw TlsError::setup("SSL_CTX_set_cipher_list failed: " +
                          drain_openssl_errors());
  }
}

SslCtxPtr ServerContextFactory::build_context_from_files(
    const std::string& certificate_chain_path,
    const std::string& private_key_path) {
  pcp::config::TlsConfig cfg;
  cfg.tls_certificate_file = certificate_chain_path;
  cfg.tls_private_key_file = private_key_path;
  return build_context(cfg);
}

SslCtxPtr ServerContextFactory::build_context_from_pem(
    std::string_view certificate_chain_pem,
    std::string_view private_key_pem) {
  ERR_clear_error();
  SSL_CTX* raw_ctx = SSL_CTX_new(TLS_server_method());
  if (raw_ctx == nullptr) {
    throw TlsError::setup("SSL_CTX_new(TLS_server_method) failed: " +
                          drain_openssl_errors());
  }
  SslCtxPtr ctx(raw_ctx, SslCtxDeleter{});

  const std::uint64_t opts =
      SSL_OP_NO_SSLv2 | SSL_OP_NO_SSLv3 | SSL_OP_NO_TLSv1 | SSL_OP_NO_TLSv1_1;
  SSL_CTX_set_options(ctx.get(), opts);
  if (SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION) != 1) {
    throw TlsError::setup("SSL_CTX_set_min_proto_version(TLS1_2) failed: " +
                          drain_openssl_errors());
  }

  load_server_certificate_chain_from_pem(ctx.get(), certificate_chain_pem);
  load_server_private_key_from_pem(ctx.get(), private_key_pem);

  if (SSL_CTX_check_private_key(ctx.get()) != 1) {
    throw TlsError::setup("TLS private key does not match certificate: " +
                          drain_openssl_errors());
  }

  const std::string cipher_list(SERVER_TLS_CIPHER_LIST);
  if (SSL_CTX_set_cipher_list(ctx.get(), cipher_list.c_str()) != 1) {
    throw TlsError::setup("SSL_CTX_set_cipher_list failed: " +
                          drain_openssl_errors());
  }

  return ctx;
}

// ============================================================================
// ConnectionVerifier и SSLClientConnectionCreator
// ============================================================================

ConnectionVerifier::ConnectionVerifier(std::string hostname,
                                       bool verify_certs,
                                       bool allow_cn_fallback)
    : hostname_ascii_(std::move(hostname)),
      is_ip_address_(pcp::crypto::is_ip_address(hostname_ascii_)),
      verify_certs_(verify_certs),
      allow_cn_fallback_(allow_cn_fallback) {
  if (!is_valid_tls_server_name(hostname_ascii_)) {
    throw TlsError::handshake("invalid hostname \"" + hostname_ascii_ + "\"");
  }
}

void ConnectionVerifier::configure_ssl(::ssl_st* ssl) const {
  if (ssl == nullptr) {
    throw TlsError::handshake("SSL handle is null");
  }

  // По RFC 6066 SNI устанавливается только для доменных имён (не для IP-адресов).
  if (!is_ip_address_) {
    if (SSL_set_tlsext_host_name(ssl, const_cast<char*>(hostname_ascii_.c_str())) != 1) {
      throw TlsError::handshake("SSL_set_tlsext_host_name failed: " +
                                drain_openssl_errors());
    }
  }

  if (verify_certs_) {
    SSL_set_verify(ssl, SSL_VERIFY_PEER, nullptr);
    X509_VERIFY_PARAM* param = SSL_get0_param(ssl);
    if (param == nullptr) {
      throw TlsError::handshake("SSL_get0_param returned null");
    }

    if (is_ip_address_) {
      const std::string bare_ip = strip_ipv6_brackets(hostname_ascii_);
      if (X509_VERIFY_PARAM_set1_ip_asc(param, bare_ip.c_str()) != 1) {
        throw TlsError::handshake("X509_VERIFY_PARAM_set1_ip_asc failed: " +
                                  drain_openssl_errors());
      }
    } else {
      unsigned int flags = X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS;
      if (!allow_cn_fallback_) {
        flags |= X509_CHECK_FLAG_NEVER_CHECK_SUBJECT;
      }
      X509_VERIFY_PARAM_set_hostflags(param, flags);
      if (X509_VERIFY_PARAM_set1_host(
              param, hostname_ascii_.data(), hostname_ascii_.size()) != 1) {
        throw TlsError::handshake("X509_VERIFY_PARAM_set1_host failed: " +
                                  drain_openssl_errors());
      }
    }
  } else {
    SSL_set_verify(ssl, SSL_VERIFY_NONE, nullptr);
  }

  // Прикрепляем копию ConnectionVerifier к SSL* для info_callback (владеет OpenSSL).
  const int idx = verifier_ex_data_index();
  if (idx >= 0) {
    auto* existing =
        static_cast<ConnectionVerifier*>(SSL_get_ex_data(ssl, idx));
    auto* owned_copy = new ConnectionVerifier(*this);
    if (SSL_set_ex_data(ssl, idx, owned_copy) == 1) {
      delete existing;
    } else {
      delete owned_copy;
    }
  }
}

void ConnectionVerifier::verify_context_info_cb(const ::ssl_st* ssl, int where) const {
  if ((where & SSL_CB_HANDSHAKE_DONE) != 0 && verify_certs_) {
    verify_peer_certificate(ssl, hostname_ascii_, allow_cn_fallback_);
  }
}

bool ConnectionVerifier::verify_peer(const ::ssl_st* ssl,
                                     std::string* error_out) const noexcept {
  if (!verify_certs_) {
    return true;
  }
  try {
    verify_peer_certificate(ssl, hostname_ascii_, allow_cn_fallback_);
    return true;
  } catch (const std::exception& e) {
    if (error_out != nullptr) {
      *error_out = e.what();
    }
    return false;
  } catch (...) {
    if (error_out != nullptr) {
      *error_out = "Unknown TLS peer verification error";
    }
    return false;
  }
}

SSLClientConnectionCreator::SSLClientConnectionCreator(std::string hostname,
                                                       SslCtxPtr ctx,
                                                       bool verify_certs,
                                                       bool allow_cn_fallback)
    : ctx_(std::move(ctx)),
      verifier_(std::move(hostname), verify_certs, allow_cn_fallback) {}

SslUniquePtr SSLClientConnectionCreator::create_client_ssl() const {
  if (!ctx_) {
    if (verifier_.verify_certs()) {
      throw TlsError::handshake("no trusted CA certificates");
    }
    throw TlsError::setup("Client SSL_CTX is null");
  }

  ERR_clear_error();
  SSL* raw_ssl = SSL_new(ctx_.get());
  if (raw_ssl == nullptr) {
    throw TlsError::handshake("SSL_new failed: " + drain_openssl_errors());
  }
  SslUniquePtr ssl(raw_ssl);
  SSL_set_connect_state(ssl.get());
  verifier_.configure_ssl(ssl.get());
  return ssl;
}

// ============================================================================
// FederationPolicyForHTTPS (TlsPolicy)
// ============================================================================

FederationPolicyForHTTPS::FederationPolicyForHTTPS(
    const pcp::config::HomeServerConfig& config) {
  init_from_tls_config(config.tls);
}

FederationPolicyForHTTPS::FederationPolicyForHTTPS(
    const pcp::config::TlsConfig& tls_config) {
  init_from_tls_config(tls_config);
}

FederationPolicyForHTTPS::FederationPolicyForHTTPS(
    const FederationTlsSettings& settings) {
  init_from_settings(settings);
}

void FederationPolicyForHTTPS::init_from_tls_config(
    const pcp::config::TlsConfig& tls_config) {
  auto log = tls_logger();

  should_verify_ = tls_config.federation_verify_certificates;
  allow_cn_fallback_ = true;
  minimum_version_ = parse_tls_version(tls_config.federation_client_minimum_tls_version);

  // Компилируем белый список из glob-шаблонов (или сохраняем готовые std::regex из TlsConfig).
  whitelist_matchers_.clear();
  whitelist_regexes_.clear();
  if (!tls_config.federation_certificate_verification_whitelist_patterns.empty()) {
    whitelist_matchers_.reserve(
        tls_config.federation_certificate_verification_whitelist_patterns.size());
    for (const auto& pattern :
         tls_config.federation_certificate_verification_whitelist_patterns) {
      if (!pcp::util::is_ascii(pattern)) {
        throw TlsError::setup(
            "Non-ASCII pattern in federation_certificate_verification_whitelist: " +
            pattern);
      }
      whitelist_matchers_.emplace_back(
          pattern, pcp::util::GlobMatchType::Whole, /*case_insensitive=*/true);
    }
  } else {
    whitelist_regexes_ = tls_config.federation_certificate_verification_whitelist;
  }

  // Строим no-verify контекст (для federation_verify_certificates: false и доменов белого списка).
  no_verify_ssl_context_ =
      create_base_client_ssl_ctx(minimum_version_, /*disable_session_resumption=*/true);
  SSL_CTX_set_verify(no_verify_ssl_context_.get(), SSL_VERIFY_NONE, nullptr);

  // Строим verify контекст с пользовательским CA или системным хранилищем доверия.
  if (tls_config.federation_ca_trust_root.has_value()) {
    const auto& custom_root = *tls_config.federation_ca_trust_root;
    if (custom_root.certificates.empty()) {
      if (should_verify_) {
        log->warning(
            "No CA certificates were found to verify federation servers' TLS "
            "certificates, so outbound federation will fail. Install the "
            "system's CA certificates, or set `federation_custom_ca_list`.");
      }
      verify_ssl_context_ = nullptr;
    } else {
      verify_ssl_context_ = create_base_client_ssl_ctx(
          minimum_version_, /*disable_session_resumption=*/true);
      X509_STORE* store = SSL_CTX_get_cert_store(verify_ssl_context_.get());
      if (store == nullptr) {
        throw TlsError::setup("SSL_CTX_get_cert_store returned null");
      }
      for (const auto& cert : custom_root.certificates) {
        if (cert.x509) {
          add_cert_to_store(store, cert.x509.get());
        }
      }
      SSL_CTX_set_verify(verify_ssl_context_.get(), SSL_VERIFY_PEER, nullptr);
    }
  } else {
    verify_ssl_context_ = create_base_client_ssl_ctx(
        minimum_version_, /*disable_session_resumption=*/true);
    if (SSL_CTX_set_default_verify_paths(verify_ssl_context_.get()) != 1) {
      log->warning(
          "Failed to load system CA certificates: " + drain_openssl_errors());
      verify_ssl_context_ = nullptr;
    } else {
      SSL_CTX_set_verify(verify_ssl_context_.get(), SSL_VERIFY_PEER, nullptr);
    }
  }
}

void FederationPolicyForHTTPS::init_from_settings(
    const FederationTlsSettings& settings) {
  auto log = tls_logger();

  should_verify_ = settings.verify_certificates;
  allow_cn_fallback_ = settings.allow_cn_fallback;
  minimum_version_ = settings.minimum_version;

  whitelist_matchers_.clear();
  whitelist_regexes_.clear();
  whitelist_matchers_.reserve(settings.verify_whitelist.size());
  for (const auto& glob : settings.verify_whitelist) {
    if (!pcp::util::is_ascii(glob)) {
      throw TlsError::setup(
          "Non-ASCII pattern in federation_certificate_verification_whitelist: " + glob);
    }
    whitelist_matchers_.emplace_back(
        glob, pcp::util::GlobMatchType::Whole, /*case_insensitive=*/true);
  }

  no_verify_ssl_context_ = create_base_client_ssl_ctx(
      minimum_version_, settings.disable_session_resumption);
  SSL_CTX_set_verify(no_verify_ssl_context_.get(), SSL_VERIFY_NONE, nullptr);

  if (settings.custom_ca_pems.has_value()) {
    const auto& pem_list = *settings.custom_ca_pems;
    if (pem_list.empty()) {
      if (should_verify_) {
        log->warning(
            "No CA certificates were found to verify federation servers' TLS "
            "certificates, so outbound federation will fail. Install the "
            "system's CA certificates, or set `federation_custom_ca_list`.");
      }
      verify_ssl_context_ = nullptr;
      return;
    }

    SslCtxPtr ctx = create_base_client_ssl_ctx(
        minimum_version_, settings.disable_session_resumption);
    X509_STORE* store = SSL_CTX_get_cert_store(ctx.get());
    if (store == nullptr) {
      throw TlsError::setup("SSL_CTX_get_cert_store returned null");
    }

    std::size_t loaded_count = 0;
    for (const auto& pem : pem_list) {
      if (pem.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
        throw TlsError::setup("Custom CA PEM exceeds maximum BIO size");
      }
      ERR_clear_error();
      BioUniquePtr bio(
          BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())), &BIO_free);
      if (!bio) {
        throw TlsError::setup("BIO_new_mem_buf failed: " + drain_openssl_errors());
      }

      if (settings.custom_ca_first_cert_only) {
        // Частная федерация доверяет только первому сертификату каждого CA-файла (tls.rs).
        X509UniquePtr cert(
            PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr), &X509_free);
        if (!cert) {
          throw TlsError::setup("Failed to parse custom CA PEM certificate: " +
                                drain_openssl_errors());
        }
        add_cert_to_store(store, cert.get());
        ++loaded_count;
      } else {
        std::size_t certs_in_entry = 0;
        while (true) {
          X509* raw_cert = PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr);
          if (raw_cert == nullptr) {
            const unsigned long err = ERR_peek_last_error();
            if (certs_in_entry > 0 && ERR_GET_LIB(err) == ERR_LIB_PEM &&
                ERR_GET_REASON(err) == PEM_R_NO_START_LINE) {
              ERR_clear_error();
              break;
            }
            throw TlsError::setup("Failed to parse custom CA PEM certificate: " +
                                  drain_openssl_errors());
          }
          X509UniquePtr cert(raw_cert, &X509_free);
          add_cert_to_store(store, cert.get());
          ++certs_in_entry;
          ++loaded_count;
        }
      }
    }

    if (loaded_count == 0) {
      verify_ssl_context_ = nullptr;
    } else {
      SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
      verify_ssl_context_ = std::move(ctx);
    }
  } else {
    SslCtxPtr ctx = create_base_client_ssl_ctx(
        minimum_version_, settings.disable_session_resumption);
    if (SSL_CTX_set_default_verify_paths(ctx.get()) != 1) {
      log->warning(
          "Failed to load system CA certificates: " + drain_openssl_errors());
      verify_ssl_context_ = nullptr;
    } else {
      SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
      verify_ssl_context_ = std::move(ctx);
    }
  }
}

bool FederationPolicyForHTTPS::is_whitelisted(std::string_view hostname) const {
  for (const auto& matcher : whitelist_matchers_) {
    if (matcher.is_match(hostname)) {
      return true;
    }
  }
  if (!whitelist_regexes_.empty()) {
    const std::string host_str(hostname);
    for (const auto& regex : whitelist_regexes_) {
      if (std::regex_match(host_str, regex)) {
        return true;
      }
    }
  }
  return false;
}

bool FederationPolicyForHTTPS::should_verify_hostname(std::string_view hostname) const {
  if (!is_valid_tls_server_name(hostname)) {
    throw TlsError::handshake("invalid hostname \"" + std::string(hostname) + "\"");
  }
  if (!should_verify_) {
    return false;
  }
  return !is_whitelisted(hostname);
}

SSLClientConnectionCreator FederationPolicyForHTTPS::get_options(
    std::string_view hostname) const {
  const bool verify = should_verify_hostname(hostname);
  SslCtxPtr ctx = verify ? verify_ssl_context_ : no_verify_ssl_context_;
  return SSLClientConnectionCreator(
      std::string(hostname), std::move(ctx), verify, allow_cn_fallback_);
}

// ============================================================================
// RegularPolicyForHTTPS
// ============================================================================

RegularPolicyForHTTPS::RegularPolicyForHTTPS(bool use_insecure_ssl_for_testing,
                                             TlsProtocolVersion minimum_version)
    : should_verify_(!use_insecure_ssl_for_testing) {
  ssl_context_ =
      create_base_client_ssl_ctx(minimum_version, /*disable_session_resumption=*/false);
  if (should_verify_) {
    if (SSL_CTX_set_default_verify_paths(ssl_context_.get()) != 1) {
      throw TlsError::setup("SSL_CTX_set_default_verify_paths failed: " +
                            drain_openssl_errors());
    }
    SSL_CTX_set_verify(ssl_context_.get(), SSL_VERIFY_PEER, nullptr);
  } else {
    SSL_CTX_set_verify(ssl_context_.get(), SSL_VERIFY_NONE, nullptr);
  }
}

SSLClientConnectionCreator RegularPolicyForHTTPS::get_options(
    std::string_view hostname) const {
  if (!is_valid_tls_server_name(hostname)) {
    throw TlsError::handshake("invalid hostname \"" + std::string(hostname) + "\"");
  }
  return SSLClientConnectionCreator(
      std::string(hostname), ssl_context_, should_verify_, /*allow_cn_fallback=*/true);
}

bool RegularPolicyForHTTPS::should_verify_hostname(std::string_view hostname) const {
  if (!is_valid_tls_server_name(hostname)) {
    throw TlsError::handshake("invalid hostname \"" + std::string(hostname) + "\"");
  }
  return should_verify_;
}

// ============================================================================
// Двустороннее TLS-рукопожатие OpenSSL 3 через пару memory BIO
// ============================================================================

TlsHandshakeResult perform_in_memory_tls_handshake(::ssl_st* client_ssl,
                                                   ::ssl_st* server_ssl,
                                                   std::size_t bio_buffer_size) {
  if (client_ssl == nullptr || server_ssl == nullptr) {
    throw TlsError::handshake("Client and server SSL handles must not be null");
  }

  ERR_clear_error();
  BIO* client_bio = nullptr;
  BIO* server_bio = nullptr;
  if (BIO_new_bio_pair(&client_bio, bio_buffer_size, &server_bio, bio_buffer_size) != 1) {
    throw TlsError::handshake("BIO_new_bio_pair failed: " + drain_openssl_errors());
  }

  // SSL_set_bio забирает владение переданными BIO.
  SSL_set_bio(client_ssl, client_bio, client_bio);
  SSL_set_bio(server_ssl, server_bio, server_bio);

  bool client_done = false;
  bool server_done = false;
  constexpr int kMaxIterations = 128;

  for (int iter = 0; iter < kMaxIterations && (!client_done || !server_done); ++iter) {
    if (!client_done) {
      const int rc = SSL_do_handshake(client_ssl);
      if (rc == 1) {
        client_done = true;
      } else {
        const int err = SSL_get_error(client_ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
          const long vres = SSL_get_verify_result(client_ssl);
          std::string msg = drain_openssl_errors("client handshake error");
          if (vres != X509_V_OK) {
            const char* vstr = X509_verify_cert_error_string(vres);
            if (vstr != nullptr) {
              msg += " (verify: ";
              msg += vstr;
              msg += ")";
            }
          }
          throw TlsError::handshake(std::move(msg));
        }
      }
    }

    if (!server_done) {
      const int rc = SSL_do_handshake(server_ssl);
      if (rc == 1) {
        server_done = true;
      } else {
        const int err = SSL_get_error(server_ssl, rc);
        if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE) {
          throw TlsError::handshake(drain_openssl_errors("server handshake error"));
        }
      }
    }
  }

  if (!client_done || !server_done) {
    throw TlsError::handshake("TLS handshake did not complete within iteration limit");
  }

  TlsHandshakeResult res;
  if (const char* ver = SSL_get_version(client_ssl); ver != nullptr) {
    res.protocol_version = ver;
  }
  if (const char* cipher = SSL_get_cipher_name(client_ssl); cipher != nullptr) {
    res.cipher_name = cipher;
  }
  res.session_reused = (SSL_session_reused(client_ssl) == 1);
  if (const char* sni = SSL_get_servername(server_ssl, TLSEXT_NAMETYPE_host_name);
      sni != nullptr && *sni != '\0') {
    res.server_received_sni = std::string(sni);
  }
  return res;
}

}  // namespace pcp::crypto
