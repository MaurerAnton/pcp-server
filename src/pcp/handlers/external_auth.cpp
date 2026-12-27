// Реализация обработчиков внешней аутентификации PCP Server:
// OpenSSL 3 JWT/JWS/JWKS, OIDC (Discovery, PKCE S256, Back-Channel Logout),
// SAML 2.0 (AuthnRequest DEFLATE+Base64, XML + XMLDSig), CAS v2/v3 и JWT Login.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/handlers/oidc.py (1859 строк)
// - synapse/handlers/saml.py (524 строки)
// - synapse/handlers/cas.py (413 строк)
// - synapse/handlers/jwt.py (120 строк)

#include "pcp/handlers/external_auth.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ecdsa.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <zlib.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <sstream>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> oidc_logger() {
  return pcp::logging::get_logger("synapse.handlers.oidc");
}

std::shared_ptr<pcp::logging::Logger> saml_logger() {
  return pcp::logging::get_logger("synapse.handlers.saml");
}

std::shared_ptr<pcp::logging::Logger> cas_logger() {
  return pcp::logging::get_logger("synapse.handlers.cas");
}

std::shared_ptr<pcp::logging::Logger> jwt_logger() {
  return pcp::logging::get_logger("synapse.handlers.jwt");
}

// ============================================================================
// RAII-обёртки OpenSSL 3 (без устаревших API OpenSSL 1.1)
// ============================================================================

struct BioDeleter {
  void operator()(BIO* p) const noexcept { BIO_free_all(p); }
};
struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};
struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};
struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};
struct EvpMacDeleter {
  void operator()(EVP_MAC* p) const noexcept { EVP_MAC_free(p); }
};
struct EvpMacCtxDeleter {
  void operator()(EVP_MAC_CTX* p) const noexcept { EVP_MAC_CTX_free(p); }
};
struct OsslParamBldDeleter {
  void operator()(OSSL_PARAM_BLD* p) const noexcept { OSSL_PARAM_BLD_free(p); }
};
struct OsslParamDeleter {
  void operator()(OSSL_PARAM* p) const noexcept { OSSL_PARAM_free(p); }
};
struct BnDeleter {
  void operator()(BIGNUM* p) const noexcept { BN_free(p); }
};
struct EcdsaSigDeleter {
  void operator()(ECDSA_SIG* p) const noexcept { ECDSA_SIG_free(p); }
};
struct X509Deleter {
  void operator()(X509* p) const noexcept { X509_free(p); }
};

using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using EvpPkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter>;
using EvpMdCtxPtr = std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter>;
using EvpMacPtr = std::unique_ptr<EVP_MAC, EvpMacDeleter>;
using EvpMacCtxPtr = std::unique_ptr<EVP_MAC_CTX, EvpMacCtxDeleter>;
using OsslParamBldPtr = std::unique_ptr<OSSL_PARAM_BLD, OsslParamBldDeleter>;
using OsslParamPtr = std::unique_ptr<OSSL_PARAM, OsslParamDeleter>;
using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;
using EcdsaSigPtr = std::unique_ptr<ECDSA_SIG, EcdsaSigDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;

std::string openssl_last_error_string() {
  const unsigned long err = ERR_get_error();
  if (err == 0) {
    return "unknown OpenSSL error";
  }
  char buf[256] = {};
  ERR_error_string_n(err, buf, sizeof(buf));
  return std::string(buf);
}

// Стандартный Base64 с выравниванием '=' (RFC 4648).
std::string b64encode_padded(const std::uint8_t* data, std::size_t len) {
  std::string out = pcp::util::b64encode_unpadded(data, len);
  while (out.size() % 4 != 0) {
    out.push_back('=');
  }
  return out;
}

std::string b64encode_padded(std::string_view data) {
  return b64encode_padded(
      reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

// Декодирует Base64 с предварительным удалением пробелов и переносов строк (для XML/PEM).
std::vector<std::uint8_t> b64decode_ignoring_whitespace(std::string_view input) {
  std::string cleaned;
  cleaned.reserve(input.size());
  for (const unsigned char c : input) {
    if (!std::isspace(c)) {
      cleaned.push_back(static_cast<char>(c));
    }
  }
  return pcp::util::b64decode_unpadded(cleaned);
}

std::string to_lower_ascii(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (const unsigned char c : s) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

std::string_view trim_ascii(std::string_view s) noexcept {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
    s.remove_prefix(1);
  }
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.remove_suffix(1);
  }
  return s;
}

bool starts_with_icase(std::string_view s, std::string_view prefix) noexcept {
  if (s.size() < prefix.size()) {
    return false;
  }
  for (std::size_t i = 0; i < prefix.size(); ++i) {
    if (std::tolower(static_cast<unsigned char>(s[i])) !=
        std::tolower(static_cast<unsigned char>(prefix[i]))) {
      return false;
    }
  }
  return true;
}

std::string strip_trailing_slashes(std::string_view s) {
  while (!s.empty() && s.back() == '/') {
    s.remove_suffix(1);
  }
  return std::string(s);
}

std::string join_url_path(std::string_view base, std::string_view path) {
  std::string out = strip_trailing_slashes(base);
  if (!path.empty() && path.front() != '/') {
    out.push_back('/');
  }
  out.append(path);
  return out;
}

// Извлекает одно значение из query или application/x-www-form-urlencoded тела POST-запроса.
std::optional<std::string> get_query_or_form_param(
    const pcp::http::SynapseRequest& request,
    std::string_view name) {
  if (const auto q = request.get_arg(name); q.has_value()) {
    return q;
  }
  if (!request.body.empty()) {
    const std::string body_str = request.body_as_string();
    const auto parsed = pcp::http::parse_query_string(body_str);
    const auto it = parsed.find(std::string(name));
    if (it != parsed.end() && !it->second.empty()) {
      return it->second.front();
    }
  }
  return std::nullopt;
}

// ============================================================================
// Криптографические хелперы OpenSSL 3 для JWS / JWKS
// ============================================================================

const EVP_MD* md_for_jws_alg(std::string_view alg) noexcept {
  if (alg == "HS256" || alg == "RS256" || alg == "PS256" || alg == "ES256") {
    return EVP_sha256();
  }
  if (alg == "HS384" || alg == "RS384" || alg == "PS384" || alg == "ES384") {
    return EVP_sha384();
  }
  if (alg == "HS512" || alg == "RS512" || alg == "PS512" || alg == "ES512") {
    return EVP_sha512();
  }
  return nullptr;
}

const char* digest_name_for_hmac_alg(std::string_view alg) noexcept {
  if (alg == "HS256") {
    return "SHA256";
  }
  if (alg == "HS384") {
    return "SHA384";
  }
  if (alg == "HS512") {
    return "SHA512";
  }
  return nullptr;
}

bool is_hmac_alg(std::string_view alg) noexcept {
  return alg == "HS256" || alg == "HS384" || alg == "HS512";
}

bool is_rsa_pkcs1_alg(std::string_view alg) noexcept {
  return alg == "RS256" || alg == "RS384" || alg == "RS512";
}

bool is_rsa_pss_alg(std::string_view alg) noexcept {
  return alg == "PS256" || alg == "PS384" || alg == "PS512";
}

bool is_ecdsa_alg(std::string_view alg) noexcept {
  return alg == "ES256" || alg == "ES384" || alg == "ES512";
}

std::size_t ecdsa_coord_size_for_alg(std::string_view alg) noexcept {
  if (alg == "ES256") {
    return 32;
  }
  if (alg == "ES384") {
    return 48;
  }
  if (alg == "ES512") {
    return 66;
  }
  return 0;
}

// Вычисляет HMAC (SHA256/384/512) через OpenSSL 3 EVP_MAC (без устаревших вызовов).
std::vector<std::uint8_t> compute_hmac_evp(
    std::string_view digest_name,
    const std::uint8_t* key,
    std::size_t key_len,
    const std::uint8_t* data,
    std::size_t data_len) {
  EvpMacPtr mac(EVP_MAC_fetch(nullptr, "HMAC", nullptr));
  if (!mac) {
    throw JwtVerificationError("EVP_MAC_fetch(HMAC) failed: " + openssl_last_error_string());
  }
  EvpMacCtxPtr ctx(EVP_MAC_CTX_new(mac.get()));
  if (!ctx) {
    throw JwtVerificationError("EVP_MAC_CTX_new failed: " + openssl_last_error_string());
  }

  std::string digest_copy(digest_name);
  OSSL_PARAM params[2];
  params[0] = OSSL_PARAM_construct_utf8_string(
      OSSL_MAC_PARAM_DIGEST, digest_copy.data(), digest_copy.size());
  params[1] = OSSL_PARAM_construct_end();

  if (EVP_MAC_init(ctx.get(), key, key_len, params) != 1) {
    throw JwtVerificationError("EVP_MAC_init failed: " + openssl_last_error_string());
  }
  if (data_len > 0 && EVP_MAC_update(ctx.get(), data, data_len) != 1) {
    throw JwtVerificationError("EVP_MAC_update failed: " + openssl_last_error_string());
  }
  std::size_t out_len = 0;
  if (EVP_MAC_final(ctx.get(), nullptr, &out_len, 0) != 1) {
    throw JwtVerificationError("EVP_MAC_final(size) failed: " + openssl_last_error_string());
  }
  std::vector<std::uint8_t> out(out_len);
  if (EVP_MAC_final(ctx.get(), out.data(), &out_len, out.size()) != 1) {
    throw JwtVerificationError("EVP_MAC_final failed: " + openssl_last_error_string());
  }
  out.resize(out_len);
  return out;
}

// Загружает открытый ключ EVP_PKEY из PEM-строки (SubjectPublicKeyInfo или X.509 сертификат).
EvpPkeyPtr load_public_key_from_pem(std::string_view pem) {
  BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) {
    throw JwtVerificationError("BIO_new_mem_buf failed");
  }

  // Сначала пробуем прочитать как SubjectPublicKeyInfo (BEGIN PUBLIC KEY).
  EvpPkeyPtr pkey(PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
  if (pkey) {
    return pkey;
  }

  // Сбрасываем BIO и пробуем прочитать как сертификат X.509 (BEGIN CERTIFICATE).
  ERR_clear_error();
  (void)BIO_reset(bio.get());
  X509Ptr cert(PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr));
  if (cert) {
    pkey.reset(X509_get_pubkey(cert.get()));
    if (pkey) {
      return pkey;
    }
  }

  // Также допускаем загрузку открытой части из PEM приватного ключа (для тестов/JWT).
  ERR_clear_error();
  (void)BIO_reset(bio.get());
  pkey.reset(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
  if (pkey) {
    return pkey;
  }

  throw JwtVerificationError("Failed to parse PEM public key or certificate: " +
                             openssl_last_error_string());
}

// Загружает закрытый ключ EVP_PKEY из PEM-строки.
EvpPkeyPtr load_private_key_from_pem(std::string_view pem) {
  BioPtr bio(BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size())));
  if (!bio) {
    throw JwtVerificationError("BIO_new_mem_buf failed");
  }
  EvpPkeyPtr pkey(PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
  if (!pkey) {
    throw JwtVerificationError("Failed to parse PEM private key: " +
                               openssl_last_error_string());
  }
  return pkey;
}

// Импортирует открытый ключ EVP_PKEY из одного JWK-объекта RFC 7517 (RSA / EC / OKP / x5c)
// через OpenSSL 3 OSSL_PARAM_BLD + EVP_PKEY_fromdata.
EvpPkeyPtr load_public_key_from_jwk(const pcp::Json& jwk) {
  if (!jwk.is_object()) {
    throw JwtVerificationError("JWK entry is not a JSON object");
  }

  const std::string kty = jwk.value("kty", "");

  if (kty == "RSA") {
    if (!jwk.contains("n") || !jwk.contains("e") ||
        !jwk["n"].is_string() || !jwk["e"].is_string()) {
      throw JwtVerificationError("RSA JWK missing 'n' or 'e'");
    }
    const auto n_bytes = pcp::util::b64decode_urlsafe_unpadded(jwk["n"].get<std::string>());
    const auto e_bytes = pcp::util::b64decode_urlsafe_unpadded(jwk["e"].get<std::string>());
    if (n_bytes.empty() || e_bytes.empty()) {
      throw JwtVerificationError("RSA JWK has empty modulus or exponent");
    }

    BnPtr bn_n(BN_bin2bn(n_bytes.data(), static_cast<int>(n_bytes.size()), nullptr));
    BnPtr bn_e(BN_bin2bn(e_bytes.data(), static_cast<int>(e_bytes.size()), nullptr));
    if (!bn_n || !bn_e) {
      throw JwtVerificationError("BN_bin2bn failed for RSA JWK");
    }

    OsslParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_N, bn_n.get()) != 1 ||
        OSSL_PARAM_BLD_push_BN(bld.get(), OSSL_PKEY_PARAM_RSA_E, bn_e.get()) != 1) {
      throw JwtVerificationError("Failed to build RSA OSSL_PARAM");
    }
    OsslParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    if (!params) {
      throw JwtVerificationError("OSSL_PARAM_BLD_to_param failed for RSA JWK");
    }

    EvpPkeyCtxPtr pctx(EVP_PKEY_CTX_new_from_name(nullptr, "RSA", nullptr));
    if (!pctx || EVP_PKEY_fromdata_init(pctx.get()) != 1) {
      throw JwtVerificationError("EVP_PKEY_fromdata_init(RSA) failed");
    }
    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_fromdata(pctx.get(), &raw_pkey, EVP_PKEY_PUBLIC_KEY, params.get()) != 1 ||
        raw_pkey == nullptr) {
      throw JwtVerificationError("EVP_PKEY_fromdata(RSA) failed: " +
                                 openssl_last_error_string());
    }
    return EvpPkeyPtr(raw_pkey);
  }

  if (kty == "EC") {
    if (!jwk.contains("crv") || !jwk.contains("x") || !jwk.contains("y") ||
        !jwk["crv"].is_string() || !jwk["x"].is_string() || !jwk["y"].is_string()) {
      throw JwtVerificationError("EC JWK missing 'crv', 'x', or 'y'");
    }
    const std::string crv = jwk["crv"].get<std::string>();
    const char* group_name = nullptr;
    std::size_t coord_len = 0;
    if (crv == "P-256") {
      group_name = "prime256v1";
      coord_len = 32;
    } else if (crv == "P-384") {
      group_name = "secp384r1";
      coord_len = 48;
    } else if (crv == "P-521") {
      group_name = "secp521r1";
      coord_len = 66;
    } else {
      throw JwtVerificationError("Unsupported EC JWK curve: " + crv);
    }

    const auto x_bytes = pcp::util::b64decode_urlsafe_unpadded(jwk["x"].get<std::string>());
    const auto y_bytes = pcp::util::b64decode_urlsafe_unpadded(jwk["y"].get<std::string>());
    if (x_bytes.size() > coord_len || y_bytes.size() > coord_len) {
      throw JwtVerificationError("EC JWK coordinate exceeds curve field size");
    }

    // Несжатое представление точки SEC1: 0x04 || x(padded) || y(padded).
    std::vector<std::uint8_t> pub_point(1 + 2 * coord_len, 0);
    pub_point[0] = 0x04;
    std::memcpy(
        pub_point.data() + 1 + (coord_len - x_bytes.size()),
        x_bytes.data(),
        x_bytes.size());
    std::memcpy(
        pub_point.data() + 1 + coord_len + (coord_len - y_bytes.size()),
        y_bytes.data(),
        y_bytes.size());

    OsslParamBldPtr bld(OSSL_PARAM_BLD_new());
    if (!bld ||
        OSSL_PARAM_BLD_push_utf8_string(
            bld.get(), OSSL_PKEY_PARAM_GROUP_NAME, group_name, 0) != 1 ||
        OSSL_PARAM_BLD_push_octet_string(
            bld.get(), OSSL_PKEY_PARAM_PUB_KEY, pub_point.data(), pub_point.size()) != 1) {
      throw JwtVerificationError("Failed to build EC OSSL_PARAM");
    }
    OsslParamPtr params(OSSL_PARAM_BLD_to_param(bld.get()));
    if (!params) {
      throw JwtVerificationError("OSSL_PARAM_BLD_to_param failed for EC JWK");
    }

    EvpPkeyCtxPtr pctx(EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr));
    if (!pctx || EVP_PKEY_fromdata_init(pctx.get()) != 1) {
      throw JwtVerificationError("EVP_PKEY_fromdata_init(EC) failed");
    }
    EVP_PKEY* raw_pkey = nullptr;
    if (EVP_PKEY_fromdata(pctx.get(), &raw_pkey, EVP_PKEY_PUBLIC_KEY, params.get()) != 1 ||
        raw_pkey == nullptr) {
      throw JwtVerificationError("EVP_PKEY_fromdata(EC) failed: " +
                                 openssl_last_error_string());
    }
    return EvpPkeyPtr(raw_pkey);
  }

  if (kty == "OKP") {
    if (!jwk.contains("crv") || !jwk.contains("x") ||
        !jwk["crv"].is_string() || !jwk["x"].is_string()) {
      throw JwtVerificationError("OKP JWK missing 'crv' or 'x'");
    }
    const std::string crv = jwk["crv"].get<std::string>();
    const auto x_bytes = pcp::util::b64decode_urlsafe_unpadded(jwk["x"].get<std::string>());
    int key_type = 0;
    if (crv == "Ed25519") {
      key_type = EVP_PKEY_ED25519;
    } else if (crv == "Ed448") {
      key_type = EVP_PKEY_ED448;
    } else {
      throw JwtVerificationError("Unsupported OKP JWK curve: " + crv);
    }
    EvpPkeyPtr pkey(
        EVP_PKEY_new_raw_public_key(key_type, nullptr, x_bytes.data(), x_bytes.size()));
    if (!pkey) {
      throw JwtVerificationError("EVP_PKEY_new_raw_public_key failed: " +
                                 openssl_last_error_string());
    }
    return pkey;
  }

  // Запасной путь: загрузка открытого ключа из первого X.509 сертификата в `x5c`.
  if (jwk.contains("x5c") && jwk["x5c"].is_array() && !jwk["x5c"].empty() &&
      jwk["x5c"][0].is_string()) {
    const auto der = b64decode_ignoring_whitespace(jwk["x5c"][0].get<std::string>());
    const unsigned char* p = der.data();
    X509Ptr cert(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
    if (!cert) {
      throw JwtVerificationError("Failed to decode x5c certificate in JWK");
    }
    EvpPkeyPtr pkey(X509_get_pubkey(cert.get()));
    if (!pkey) {
      throw JwtVerificationError("Failed to extract public key from x5c certificate");
    }
    return pkey;
  }

  throw JwtVerificationError("Unsupported JWK key type: " + kty);
}

// Преобразует JWS-подпись ECDSA формата IEEE P1363 (r || s) в ASN.1 DER.
std::vector<std::uint8_t> ecdsa_p1363_to_der(
    const std::vector<std::uint8_t>& raw_sig,
    std::size_t coord_len) {
  if (raw_sig.size() != 2 * coord_len) {
    throw JwtSignatureError("Invalid ECDSA JWS signature length");
  }
  EcdsaSigPtr sig(ECDSA_SIG_new());
  if (!sig) {
    throw JwtSignatureError("ECDSA_SIG_new failed");
  }
  BIGNUM* r = BN_bin2bn(raw_sig.data(), static_cast<int>(coord_len), nullptr);
  BIGNUM* s = BN_bin2bn(
      raw_sig.data() + coord_len, static_cast<int>(coord_len), nullptr);
  if (!r || !s) {
    BN_free(r);
    BN_free(s);
    throw JwtSignatureError("BN_bin2bn failed for ECDSA signature");
  }
  if (ECDSA_SIG_set0(sig.get(), r, s) != 1) {
    BN_free(r);
    BN_free(s);
    throw JwtSignatureError("ECDSA_SIG_set0 failed");
  }

  const int der_len = i2d_ECDSA_SIG(sig.get(), nullptr);
  if (der_len <= 0) {
    throw JwtSignatureError("i2d_ECDSA_SIG length calculation failed");
  }
  std::vector<std::uint8_t> der(static_cast<std::size_t>(der_len));
  unsigned char* out_ptr = der.data();
  if (i2d_ECDSA_SIG(sig.get(), &out_ptr) != der_len) {
    throw JwtSignatureError("i2d_ECDSA_SIG encoding failed");
  }
  return der;
}

// Преобразует ASN.1 DER подпись ECDSA в фиксированный формат JWS IEEE P1363 (r || s).
std::vector<std::uint8_t> ecdsa_der_to_p1363(
    const std::vector<std::uint8_t>& der_sig,
    std::size_t coord_len) {
  const unsigned char* p = der_sig.data();
  EcdsaSigPtr sig(d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der_sig.size())));
  if (!sig) {
    throw JwtVerificationError("d2i_ECDSA_SIG failed");
  }
  const BIGNUM* r = nullptr;
  const BIGNUM* s = nullptr;
  ECDSA_SIG_get0(sig.get(), &r, &s);
  if (!r || !s) {
    throw JwtVerificationError("ECDSA_SIG_get0 returned null");
  }
  std::vector<std::uint8_t> out(2 * coord_len, 0);
  if (BN_bn2binpad(r, out.data(), static_cast<int>(coord_len)) <= 0 ||
      BN_bn2binpad(s, out.data() + coord_len, static_cast<int>(coord_len)) <= 0) {
    throw JwtVerificationError("BN_bn2binpad failed for ECDSA signature");
  }
  return out;
}

// Проверяет асимметричную JWS-подпись с использованием открытого ключа EVP_PKEY.
bool verify_jws_asymmetric(
    const DecodedJwt& decoded,
    EVP_PKEY* pkey) {
  if (pkey == nullptr) {
    return false;
  }

  const std::string& alg = decoded.algorithm;
  EvpMdCtxPtr md_ctx(EVP_MD_CTX_new());
  if (!md_ctx) {
    return false;
  }

  if (alg == "EdDSA") {
    if (EVP_DigestVerifyInit(md_ctx.get(), nullptr, nullptr, nullptr, pkey) != 1) {
      return false;
    }
    const int rc = EVP_DigestVerify(
        md_ctx.get(),
        decoded.signature.data(),
        decoded.signature.size(),
        reinterpret_cast<const unsigned char*>(decoded.signing_input.data()),
        decoded.signing_input.size());
    return rc == 1;
  }

  const EVP_MD* md = md_for_jws_alg(alg);
  if (md == nullptr) {
    return false;
  }

  EVP_PKEY_CTX* pkey_ctx = nullptr;
  if (EVP_DigestVerifyInit(md_ctx.get(), &pkey_ctx, md, nullptr, pkey) != 1) {
    return false;
  }

  if (is_rsa_pkcs1_alg(alg)) {
    if (EVP_PKEY_CTX_set_rsa_padding(pkey_ctx, RSA_PKCS1_PADDING) <= 0) {
      return false;
    }
  } else if (is_rsa_pss_alg(alg)) {
    if (EVP_PKEY_CTX_set_rsa_padding(pkey_ctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_pss_saltlen(pkey_ctx, RSA_PSS_SALTLEN_DIGEST) <= 0) {
      return false;
    }
  }

  std::vector<std::uint8_t> sig_for_evp = decoded.signature;
  if (is_ecdsa_alg(alg)) {
    const std::size_t coord_len = ecdsa_coord_size_for_alg(alg);
    try {
      sig_for_evp = ecdsa_p1363_to_der(decoded.signature, coord_len);
    } catch (const JwtSignatureError&) {
      return false;
    }
  }

  const int rc = EVP_DigestVerify(
      md_ctx.get(),
      sig_for_evp.data(),
      sig_for_evp.size(),
      reinterpret_cast<const unsigned char*>(decoded.signing_input.data()),
      decoded.signing_input.size());
  return rc == 1;
}

// Проверяет стандартные claims JWT (exp, nbf, iat, iss, aud) согласно RFC 7519.
void validate_jwt_claims(const pcp::Json& payload, const JwtVerifyOptions& options) {
  if (!payload.is_object()) {
    throw JwtClaimError("JWT payload must be a JSON object");
  }

  const std::int64_t now_sec =
      options.now_seconds.value_or(static_cast<std::int64_t>(std::time(nullptr)));

  auto read_numeric_ts = [](const pcp::Json& obj, const char* key) -> std::optional<double> {
    if (!obj.contains(key) || obj[key].is_null()) {
      return std::nullopt;
    }
    if (obj[key].is_number()) {
      return obj[key].get<double>();
    }
    throw JwtClaimError(std::string("JWT claim '") + key + "' must be numeric");
  };

  if (options.verify_exp) {
    const auto exp = read_numeric_ts(payload, "exp");
    if (!exp.has_value()) {
      if (options.require_exp) {
        throw JwtClaimError("JWT is missing required 'exp' claim");
      }
    } else if (static_cast<double>(now_sec - options.leeway_seconds) >= *exp) {
      throw JwtExpiredError("JWT expired");
    }
  }

  if (options.verify_nbf) {
    const auto nbf = read_numeric_ts(payload, "nbf");
    if (nbf.has_value() &&
        static_cast<double>(now_sec + options.leeway_seconds) < *nbf) {
      throw JwtClaimError("JWT is not yet valid (nbf)");
    }
  }

  if (options.require_iat) {
    const auto iat = read_numeric_ts(payload, "iat");
    if (!iat.has_value()) {
      throw JwtClaimError("JWT is missing required 'iat' claim");
    }
  }

  if (options.expected_issuer.has_value()) {
    if (!payload.contains("iss") || !payload["iss"].is_string() ||
        payload["iss"].get<std::string>() != *options.expected_issuer) {
      throw JwtClaimError("Invalid JWT issuer");
    }
  }

  if (options.expected_audiences.has_value()) {
    if (!payload.contains("aud")) {
      throw JwtClaimError("JWT is missing required 'aud' claim");
    }
    const auto& aud = payload["aud"];
    std::vector<std::string> token_auds;
    if (aud.is_string()) {
      token_auds.push_back(aud.get<std::string>());
    } else if (aud.is_array()) {
      for (const auto& item : aud) {
        if (!item.is_string()) {
          throw JwtClaimError("JWT 'aud' array contains non-string element");
        }
        token_auds.push_back(item.get<std::string>());
      }
    } else {
      throw JwtClaimError("JWT 'aud' claim must be a string or list of strings");
    }

    bool matched = false;
    for (const auto& expected : *options.expected_audiences) {
      if (std::find(token_auds.begin(), token_auds.end(), expected) !=
          token_auds.end()) {
        matched = true;
        break;
      }
    }
    if (!matched) {
      throw JwtClaimError("Invalid JWT audience");
    }
  } else if (options.reject_unexpected_audience &&
             payload.contains("aud") && !payload["aud"].is_null()) {
    throw JwtClaimError("Unexpected JWT audience claim");
  }
}

void check_allowed_alg(const std::string& alg, const JwtVerifyOptions& options) {
  if (alg.empty() || to_lower_ascii(alg) == "none") {
    throw JwtSignatureError("Unsecured JWT algorithm 'none' is not allowed");
  }
  if (!options.allowed_algorithms.empty()) {
    if (std::find(options.allowed_algorithms.begin(),
                  options.allowed_algorithms.end(),
                  alg) == options.allowed_algorithms.end()) {
      throw JwtSignatureError("Disallowed JWT algorithm: " + alg);
    }
  }
}

// ============================================================================
// Лёгкий самодостаточный парсер XML (для SAML 2.0 и CAS v2/v3)
// ============================================================================

struct XmlElement {
  std::string raw_name;
  std::string local_name;
  std::map<std::string, std::string> attrs;
  std::string text;
  std::vector<XmlElement> children;
  // Позиции открывающего тега и всего элемента в исходной XML-строке (для XMLDSig).
  std::size_t start_offset = 0;
  std::size_t end_offset = 0;

  [[nodiscard]] const XmlElement* find_child(std::string_view lname) const noexcept {
    for (const auto& ch : children) {
      if (ch.local_name == lname) {
        return &ch;
      }
    }
    return nullptr;
  }

  [[nodiscard]] std::vector<const XmlElement*> find_children(
      std::string_view lname) const {
    std::vector<const XmlElement*> out;
    for (const auto& ch : children) {
      if (ch.local_name == lname) {
        out.push_back(&ch);
      }
    }
    return out;
  }

  [[nodiscard]] const XmlElement* find_descendant(
      std::string_view lname) const noexcept {
    for (const auto& ch : children) {
      if (ch.local_name == lname) {
        return &ch;
      }
      if (const auto* nested = ch.find_descendant(lname)) {
        return nested;
      }
    }
    return nullptr;
  }

  [[nodiscard]] std::optional<std::string> get_attr(
      std::string_view attr_name) const {
    const auto it = attrs.find(std::string(attr_name));
    if (it != attrs.end()) {
      return it->second;
    }
    // Пробуем поиск по локальному имени атрибута без префикса пространства имён.
    for (const auto& [k, v] : attrs) {
      const auto colon = k.rfind(':');
      const std::string_view local =
          colon == std::string::npos ? std::string_view(k)
                                     : std::string_view(k).substr(colon + 1);
      if (local == attr_name) {
        return v;
      }
    }
    return std::nullopt;
  }
};

std::string xml_local_name(std::string_view raw) {
  const auto colon = raw.rfind(':');
  if (colon != std::string_view::npos) {
    return std::string(raw.substr(colon + 1));
  }
  // Также поддерживаем синтаксис Clark notation `{namespace}local`.
  const auto brace = raw.rfind('}');
  if (brace != std::string_view::npos) {
    return std::string(raw.substr(brace + 1));
  }
  return std::string(raw);
}

std::string xml_unescape(std::string_view s) {
  std::string out;
  out.reserve(s.size());
  for (std::size_t i = 0; i < s.size(); ++i) {
    if (s[i] != '&') {
      out.push_back(s[i]);
      continue;
    }
    const auto semi = s.find(';', i + 1);
    if (semi == std::string_view::npos || semi - i > 16) {
      out.push_back('&');
      continue;
    }
    const std::string_view ent = s.substr(i + 1, semi - i - 1);
    if (ent == "amp") {
      out.push_back('&');
    } else if (ent == "lt") {
      out.push_back('<');
    } else if (ent == "gt") {
      out.push_back('>');
    } else if (ent == "quot") {
      out.push_back('"');
    } else if (ent == "apos") {
      out.push_back('\'');
    } else if (!ent.empty() && ent.front() == '#') {
      unsigned long cp = 0;
      bool ok = false;
      try {
        if (ent.size() >= 2 && (ent[1] == 'x' || ent[1] == 'X')) {
          cp = std::stoul(std::string(ent.substr(2)), nullptr, 16);
        } else {
          cp = std::stoul(std::string(ent.substr(1)), nullptr, 10);
        }
        ok = true;
      } catch (const std::exception&) {
        ok = false;
      }
      if (ok && cp > 0 && cp <= 0x10FFFFUL) {
        if (cp < 0x80) {
          out.push_back(static_cast<char>(cp));
        } else if (cp < 0x800) {
          out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
          out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else if (cp < 0x10000) {
          out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
          out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
          out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        } else {
          out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
          out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
          out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
          out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
        }
      } else {
        out.append(s.substr(i, semi - i + 1));
      }
    } else {
      out.append(s.substr(i, semi - i + 1));
    }
    i = semi;
  }
  return out;
}

class SimpleXmlParser {
 public:
  explicit SimpleXmlParser(std::string_view src) : src_(src) {}

  XmlElement parse_document() {
    skip_misc();
    if (pos_ >= src_.size() || src_[pos_] != '<') {
      throw std::runtime_error("Invalid XML: missing root element");
    }
    return parse_element(0);
  }

 private:
  static constexpr int kMaxXmlDepth = 128;

  void skip_ws() noexcept {
    while (pos_ < src_.size() &&
           std::isspace(static_cast<unsigned char>(src_[pos_]))) {
      ++pos_;
    }
  }

  void skip_misc() {
    while (pos_ < src_.size()) {
      skip_ws();
      if (src_.substr(pos_, 2) == "<?") {
        const auto end = src_.find("?>", pos_ + 2);
        if (end == std::string_view::npos) {
          throw std::runtime_error("Unterminated XML processing instruction");
        }
        pos_ = end + 2;
      } else if (src_.substr(pos_, 4) == "<!--") {
        const auto end = src_.find("-->", pos_ + 4);
        if (end == std::string_view::npos) {
          throw std::runtime_error("Unterminated XML comment");
        }
        pos_ = end + 3;
      } else if (src_.substr(pos_, 9) == "<!DOCTYPE") {
        // Отклоняем DOCTYPE для защиты от XXE-атак (поведение defusedxml в Synapse!).
        throw std::runtime_error("XML DOCTYPE declarations are forbidden (XXE protection)");
      } else {
        break;
      }
    }
  }

  std::string parse_name() {
    const std::size_t start = pos_;
    while (pos_ < src_.size()) {
      const unsigned char c = static_cast<unsigned char>(src_[pos_]);
      if (std::isspace(c) || c == '=' || c == '/' || c == '>' || c == '<') {
        break;
      }
      ++pos_;
    }
    if (pos_ == start) {
      throw std::runtime_error("Expected XML identifier");
    }
    return std::string(src_.substr(start, pos_ - start));
  }

  XmlElement parse_element(int depth) {
    if (depth > kMaxXmlDepth) {
      throw std::runtime_error("XML nesting depth limit exceeded");
    }
    if (pos_ >= src_.size() || src_[pos_] != '<') {
      throw std::runtime_error("Expected '<' starting XML element");
    }

    XmlElement el;
    el.start_offset = pos_;
    ++pos_;  // Пропускаем '<'.
    el.raw_name = parse_name();
    el.local_name = xml_local_name(el.raw_name);

    // Разбираем атрибуты открывающего тега.
    while (pos_ < src_.size()) {
      skip_ws();
      if (pos_ >= src_.size()) {
        throw std::runtime_error("Unexpected EOF in XML start tag");
      }
      if (src_[pos_] == '/') {
        if (pos_ + 1 >= src_.size() || src_[pos_ + 1] != '>') {
          throw std::runtime_error("Malformed self-closing XML tag");
        }
        pos_ += 2;
        el.end_offset = pos_;
        return el;
      }
      if (src_[pos_] == '>') {
        ++pos_;
        break;
      }
      const std::string attr_name = parse_name();
      skip_ws();
      if (pos_ >= src_.size() || src_[pos_] != '=') {
        throw std::runtime_error("Expected '=' after XML attribute name");
      }
      ++pos_;
      skip_ws();
      if (pos_ >= src_.size() || (src_[pos_] != '"' && src_[pos_] != '\'')) {
        throw std::runtime_error("Expected quoted XML attribute value");
      }
      const char quote = src_[pos_++];
      const std::size_t val_start = pos_;
      const auto val_end = src_.find(quote, pos_);
      if (val_end == std::string_view::npos) {
        throw std::runtime_error("Unterminated XML attribute value");
      }
      el.attrs[attr_name] = xml_unescape(src_.substr(val_start, val_end - val_start));
      pos_ = val_end + 1;
    }

    // Разбираем содержимое элемента до закрывающего тега.
    while (pos_ < src_.size()) {
      if (src_.substr(pos_, 2) == "</") {
        pos_ += 2;
        const std::string close_name = parse_name();
        skip_ws();
        if (pos_ >= src_.size() || src_[pos_] != '>') {
          throw std::runtime_error("Expected '>' in XML closing tag");
        }
        ++pos_;
        if (close_name != el.raw_name) {
          throw std::runtime_error(
              "Mismatched XML closing tag: expected </" + el.raw_name +
              ">, got </" + close_name + ">");
        }
        el.end_offset = pos_;
        return el;
      }
      if (src_.substr(pos_, 4) == "<!--") {
        const auto end = src_.find("-->", pos_ + 4);
        if (end == std::string_view::npos) {
          throw std::runtime_error("Unterminated XML comment");
        }
        pos_ = end + 3;
        continue;
      }
      if (src_.substr(pos_, 9) == "<![CDATA[") {
        const auto end = src_.find("]]>", pos_ + 9);
        if (end == std::string_view::npos) {
          throw std::runtime_error("Unterminated XML CDATA section");
        }
        el.text.append(src_.substr(pos_ + 9, end - (pos_ + 9)));
        pos_ = end + 3;
        continue;
      }
      if (src_[pos_] == '<') {
        if (src_.substr(pos_, 9) == "<!DOCTYPE") {
          throw std::runtime_error("XML DOCTYPE declarations are forbidden");
        }
        el.children.push_back(parse_element(depth + 1));
        continue;
      }
      const auto next_lt = src_.find('<', pos_);
      if (next_lt == std::string_view::npos) {
        throw std::runtime_error("Unexpected EOF before XML closing tag </" +
                                 el.raw_name + ">");
      }
      el.text.append(xml_unescape(src_.substr(pos_, next_lt - pos_)));
      pos_ = next_lt;
    }

    throw std::runtime_error("Unclosed XML element <" + el.raw_name + ">");
  }

  std::string_view src_;
  std::size_t pos_ = 0;
};

// Форматирует временную метку ISO-8601 UTC (YYYY-MM-DDTHH:MM:SSZ) для SAML AuthnRequest.
std::string format_iso8601_utc(std::int64_t epoch_sec) {
  const std::time_t tt = static_cast<std::time_t>(epoch_sec);
  std::tm utc_tm{};
  gmtime_r(&tt, &utc_tm);
  char buf[32] = {};
  std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &utc_tm);
  return std::string(buf);
}

// Разбирает ISO-8601 UTC метку вида "YYYY-MM-DDTHH:MM:SS[.fff]Z" в Unix-секунды.
std::optional<std::int64_t> parse_iso8601_utc(std::string_view ts) {
  ts = trim_ascii(ts);
  if (ts.size() < 20 || ts[4] != '-' || ts[7] != '-' ||
      (ts[10] != 'T' && ts[10] != 't') || ts[13] != ':' || ts[16] != ':') {
    return std::nullopt;
  }
  std::tm tm_val{};
  try {
    tm_val.tm_year = std::stoi(std::string(ts.substr(0, 4))) - 1900;
    tm_val.tm_mon = std::stoi(std::string(ts.substr(5, 2))) - 1;
    tm_val.tm_mday = std::stoi(std::string(ts.substr(8, 2)));
    tm_val.tm_hour = std::stoi(std::string(ts.substr(11, 2)));
    tm_val.tm_min = std::stoi(std::string(ts.substr(14, 2)));
    tm_val.tm_sec = std::stoi(std::string(ts.substr(17, 2)));
  } catch (const std::exception&) {
    return std::nullopt;
  }
  return static_cast<std::int64_t>(timegm(&tm_val));
}

// Сырое сжатие DEFLATE (RFC 1951, -MAX_WBITS) для SAML 2.0 HTTP-Redirect Binding.
std::vector<std::uint8_t> raw_deflate_compress(std::string_view input) {
  z_stream zs{};
  if (deflateInit2(
          &zs,
          Z_DEFAULT_COMPRESSION,
          Z_DEFLATED,
          -MAX_WBITS,
          8,
          Z_DEFAULT_STRATEGY) != Z_OK) {
    throw std::runtime_error("zlib deflateInit2 failed for SAML AuthnRequest");
  }

  zs.next_in = reinterpret_cast<Bytef*>(const_cast<char*>(input.data()));
  zs.avail_in = static_cast<uInt>(input.size());

  std::vector<std::uint8_t> out;
  std::array<std::uint8_t, 4096> chunk{};
  int ret = Z_OK;
  do {
    zs.next_out = chunk.data();
    zs.avail_out = static_cast<uInt>(chunk.size());
    ret = deflate(&zs, Z_FINISH);
    if (ret != Z_OK && ret != Z_STREAM_END) {
      deflateEnd(&zs);
      throw std::runtime_error("zlib deflate failed for SAML AuthnRequest");
    }
    const std::size_t produced = chunk.size() - zs.avail_out;
    out.insert(
        out.end(),
        chunk.begin(),
        chunk.begin() + static_cast<std::ptrdiff_t>(produced));
  } while (ret != Z_STREAM_END);

  deflateEnd(&zs);
  return out;
}

// Проверяет XMLDSig `<Signature>` элемента SAML с помощью OpenSSL 3 EVP.
bool verify_saml_xmldsig(
    const XmlElement& sig_el,
    std::string_view raw_xml,
    const std::optional<std::string>& configured_idp_cert_pem) {
  const XmlElement* signed_info = sig_el.find_child("SignedInfo");
  const XmlElement* sig_value_el = sig_el.find_child("SignatureValue");
  if (!signed_info || !sig_value_el) {
    return false;
  }

  // Определяем алгоритм подписи из SignatureMethod/@Algorithm.
  const XmlElement* sig_method = signed_info->find_child("SignatureMethod");
  const std::string alg_uri =
      sig_method ? sig_method->get_attr("Algorithm").value_or("") : "";

  const EVP_MD* md = nullptr;
  if (alg_uri.find("sha256") != std::string::npos ||
      alg_uri.find("SHA256") != std::string::npos) {
    md = EVP_sha256();
  } else if (alg_uri.find("sha384") != std::string::npos) {
    md = EVP_sha384();
  } else if (alg_uri.find("sha512") != std::string::npos) {
    md = EVP_sha512();
  } else if (alg_uri.find("sha1") != std::string::npos) {
    md = EVP_sha1();
  } else {
    md = EVP_sha256();
  }

  // Загружаем открытый ключ: приоритет — настроенный сертификат IdP,
  // иначе встроенный X509Certificate из KeyInfo (для самоподписанных тестовых/метаданных).
  EvpPkeyPtr pkey;
  if (configured_idp_cert_pem.has_value() && !configured_idp_cert_pem->empty()) {
    pkey = load_public_key_from_pem(*configured_idp_cert_pem);
  } else {
    const XmlElement* x509_cert_el = sig_el.find_descendant("X509Certificate");
    if (!x509_cert_el) {
      return false;
    }
    const auto der = b64decode_ignoring_whitespace(x509_cert_el->text);
    const unsigned char* p = der.data();
    X509Ptr cert(d2i_X509(nullptr, &p, static_cast<long>(der.size())));
    if (!cert) {
      return false;
    }
    pkey.reset(X509_get_pubkey(cert.get()));
  }
  if (!pkey) {
    return false;
  }

  std::vector<std::uint8_t> sig_bytes;
  try {
    sig_bytes = b64decode_ignoring_whitespace(sig_value_el->text);
  } catch (const std::exception&) {
    return false;
  }

  // Извлекаем сырой срез `<SignedInfo>...</SignedInfo>` и проверяем подпись.
  if (signed_info->end_offset <= signed_info->start_offset ||
      signed_info->end_offset > raw_xml.size()) {
    return false;
  }
  const std::string_view signed_info_slice = raw_xml.substr(
      signed_info->start_offset,
      signed_info->end_offset - signed_info->start_offset);

  EvpMdCtxPtr md_ctx(EVP_MD_CTX_new());
  if (!md_ctx) {
    return false;
  }
  if (EVP_DigestVerifyInit(md_ctx.get(), nullptr, md, nullptr, pkey.get()) != 1) {
    return false;
  }
  return EVP_DigestVerify(
             md_ctx.get(),
             sig_bytes.data(),
             sig_bytes.size(),
             reinterpret_cast<const unsigned char*>(signed_info_slice.data()),
             signed_info_slice.size()) == 1;
}

}  // namespace

// ============================================================================
// Движок JWT / JWS / JWKS (публичные функции)
// ============================================================================

DecodedJwt parse_jwt_unverified(std::string_view token) {
  const auto dot1 = token.find('.');
  if (dot1 == std::string_view::npos) {
    throw JwtVerificationError("Malformed JWT: missing segments");
  }
  const auto dot2 = token.find('.', dot1 + 1);
  if (dot2 == std::string_view::npos || token.find('.', dot2 + 1) != std::string_view::npos) {
    throw JwtVerificationError("Malformed JWT: expected exactly 3 segments");
  }

  const std::string_view header_b64 = token.substr(0, dot1);
  const std::string_view payload_b64 = token.substr(dot1 + 1, dot2 - dot1 - 1);
  const std::string_view sig_b64 = token.substr(dot2 + 1);

  DecodedJwt decoded;
  decoded.signing_input = std::string(token.substr(0, dot2));

  try {
    const std::string header_json_str =
        pcp::util::b64decode_urlsafe_unpadded_str(header_b64);
    decoded.header = pcp::util::decode_json(header_json_str);
  } catch (const std::exception& e) {
    throw JwtVerificationError(std::string("Invalid JWT header: ") + e.what());
  }

  if (!decoded.header.is_object()) {
    throw JwtVerificationError("JWT header is not a JSON object");
  }

  try {
    const std::string payload_json_str =
        pcp::util::b64decode_urlsafe_unpadded_str(payload_b64);
    decoded.payload = pcp::util::decode_json(payload_json_str);
  } catch (const std::exception& e) {
    throw JwtVerificationError(std::string("Invalid JWT payload: ") + e.what());
  }

  if (!decoded.payload.is_object()) {
    throw JwtVerificationError("JWT payload is not a JSON object");
  }

  try {
    decoded.signature = pcp::util::b64decode_urlsafe_unpadded(sig_b64);
  } catch (const std::exception& e) {
    throw JwtVerificationError(std::string("Invalid JWT signature encoding: ") + e.what());
  }

  if (decoded.header.contains("alg") && decoded.header["alg"].is_string()) {
    decoded.algorithm = decoded.header["alg"].get<std::string>();
  }
  if (decoded.header.contains("kid") && decoded.header["kid"].is_string()) {
    decoded.kid = decoded.header["kid"].get<std::string>();
  }

  return decoded;
}

pcp::Json verify_jwt_with_key(
    std::string_view token,
    std::string_view secret_or_pem_key,
    const JwtVerifyOptions& options) {
  const DecodedJwt decoded = parse_jwt_unverified(token);
  check_allowed_alg(decoded.algorithm, options);

  if (is_hmac_alg(decoded.algorithm)) {
    const char* digest_name = digest_name_for_hmac_alg(decoded.algorithm);
    const auto expected_mac = compute_hmac_evp(
        digest_name,
        reinterpret_cast<const std::uint8_t*>(secret_or_pem_key.data()),
        secret_or_pem_key.size(),
        reinterpret_cast<const std::uint8_t*>(decoded.signing_input.data()),
        decoded.signing_input.size());
    if (!pcp::util::constant_time_compare(expected_mac, decoded.signature)) {
      throw JwtSignatureError("JWT HMAC signature verification failed");
    }
  } else {
    EvpPkeyPtr pkey = load_public_key_from_pem(secret_or_pem_key);
    if (!verify_jws_asymmetric(decoded, pkey.get())) {
      throw JwtSignatureError("JWT asymmetric signature verification failed");
    }
  }

  validate_jwt_claims(decoded.payload, options);
  return decoded.payload;
}

pcp::Json verify_jwt_with_jwks(
    std::string_view token,
    const pcp::Json& jwks,
    const JwtVerifyOptions& options) {
  const DecodedJwt decoded = parse_jwt_unverified(token);
  check_allowed_alg(decoded.algorithm, options);

  if (!jwks.is_object() || !jwks.contains("keys") || !jwks["keys"].is_array()) {
    throw JwtSignatureError("JWKS does not contain a valid 'keys' array");
  }

  const auto& keys = jwks["keys"];
  bool verified = false;

  for (const auto& jwk : keys) {
    if (!jwk.is_object()) {
      continue;
    }
    // Фильтрация по назначению ключа: пропускаем ключи шифрования (`use == "enc"`).
    if (jwk.contains("use") && jwk["use"].is_string() &&
        jwk["use"].get<std::string>() != "sig") {
      continue;
    }
    // Если в заголовке JWT указан `kid`, пробуем только ключи с совпадающим `kid`.
    if (decoded.kid.has_value()) {
      if (!jwk.contains("kid") || !jwk["kid"].is_string() ||
          jwk["kid"].get<std::string>() != *decoded.kid) {
        continue;
      }
    }
    // Если у ключа явно задан `alg`, он должен совпадать с алгоритмом токена.
    if (jwk.contains("alg") && jwk["alg"].is_string() &&
        jwk["alg"].get<std::string>() != decoded.algorithm) {
      continue;
    }

    const std::string kty = jwk.value("kty", "");
    if (is_hmac_alg(decoded.algorithm)) {
      if (kty != "oct" || !jwk.contains("k") || !jwk["k"].is_string()) {
        continue;
      }
      try {
        const auto key_bytes =
            pcp::util::b64decode_urlsafe_unpadded(jwk["k"].get<std::string>());
        const auto expected_mac = compute_hmac_evp(
            digest_name_for_hmac_alg(decoded.algorithm),
            key_bytes.data(),
            key_bytes.size(),
            reinterpret_cast<const std::uint8_t*>(decoded.signing_input.data()),
            decoded.signing_input.size());
        if (pcp::util::constant_time_compare(expected_mac, decoded.signature)) {
          verified = true;
          break;
        }
      } catch (const std::exception&) {
        continue;
      }
    } else {
      // Проверяем совместимость типа ключа kty и алгоритма подписи.
      if ((is_rsa_pkcs1_alg(decoded.algorithm) || is_rsa_pss_alg(decoded.algorithm)) &&
          kty != "RSA" && !jwk.contains("x5c")) {
        continue;
      }
      if (is_ecdsa_alg(decoded.algorithm) && kty != "EC" && !jwk.contains("x5c")) {
        continue;
      }
      if (decoded.algorithm == "EdDSA" && kty != "OKP") {
        continue;
      }

      try {
        EvpPkeyPtr pkey = load_public_key_from_jwk(jwk);
        if (verify_jws_asymmetric(decoded, pkey.get())) {
          verified = true;
          break;
        }
      } catch (const std::exception&) {
        continue;
      }
    }
  }

  if (!verified) {
    throw JwtSignatureError(
        "Failed to verify JWT signature against any matching key in JWKS");
  }

  validate_jwt_claims(decoded.payload, options);
  return decoded.payload;
}

std::string sign_jwt(
    const pcp::Json& header,
    const pcp::Json& payload,
    std::string_view secret_or_pem_private_key) {
  if (!header.is_object() || !header.contains("alg") || !header["alg"].is_string()) {
    throw JwtVerificationError("JWT header must specify string 'alg'");
  }
  const std::string alg = header["alg"].get<std::string>();

  const std::string header_b64 =
      pcp::util::b64encode_urlsafe_unpadded(pcp::util::encode_json(header));
  const std::string payload_b64 =
      pcp::util::b64encode_urlsafe_unpadded(pcp::util::encode_json(payload));
  const std::string signing_input = header_b64 + "." + payload_b64;

  std::vector<std::uint8_t> sig_bytes;

  if (is_hmac_alg(alg)) {
    sig_bytes = compute_hmac_evp(
        digest_name_for_hmac_alg(alg),
        reinterpret_cast<const std::uint8_t*>(secret_or_pem_private_key.data()),
        secret_or_pem_private_key.size(),
        reinterpret_cast<const std::uint8_t*>(signing_input.data()),
        signing_input.size());
  } else {
    EvpPkeyPtr pkey = load_private_key_from_pem(secret_or_pem_private_key);
    EvpMdCtxPtr md_ctx(EVP_MD_CTX_new());
    if (!md_ctx) {
      throw JwtVerificationError("EVP_MD_CTX_new failed");
    }

    if (alg == "EdDSA") {
      if (EVP_DigestSignInit(md_ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
        throw JwtVerificationError("EVP_DigestSignInit(EdDSA) failed: " +
                                   openssl_last_error_string());
      }
      std::size_t sig_len = 0;
      if (EVP_DigestSign(
              md_ctx.get(),
              nullptr,
              &sig_len,
              reinterpret_cast<const unsigned char*>(signing_input.data()),
              signing_input.size()) != 1) {
        throw JwtVerificationError("EVP_DigestSign(EdDSA, size) failed");
      }
      sig_bytes.resize(sig_len);
      if (EVP_DigestSign(
              md_ctx.get(),
              sig_bytes.data(),
              &sig_len,
              reinterpret_cast<const unsigned char*>(signing_input.data()),
              signing_input.size()) != 1) {
        throw JwtVerificationError("EVP_DigestSign(EdDSA) failed");
      }
      sig_bytes.resize(sig_len);
    } else {
      const EVP_MD* md = md_for_jws_alg(alg);
      if (md == nullptr) {
        throw JwtVerificationError("Unsupported JWT signing algorithm: " + alg);
      }
      EVP_PKEY_CTX* pkey_ctx = nullptr;
      if (EVP_DigestSignInit(md_ctx.get(), &pkey_ctx, md, nullptr, pkey.get()) != 1) {
        throw JwtVerificationError("EVP_DigestSignInit failed: " +
                                   openssl_last_error_string());
      }
      if (is_rsa_pkcs1_alg(alg)) {
        if (EVP_PKEY_CTX_set_rsa_padding(pkey_ctx, RSA_PKCS1_PADDING) <= 0) {
          throw JwtVerificationError("Failed to set RSA PKCS1 padding");
        }
      } else if (is_rsa_pss_alg(alg)) {
        if (EVP_PKEY_CTX_set_rsa_padding(pkey_ctx, RSA_PKCS1_PSS_PADDING) <= 0 ||
            EVP_PKEY_CTX_set_rsa_pss_saltlen(pkey_ctx, RSA_PSS_SALTLEN_DIGEST) <= 0) {
          throw JwtVerificationError("Failed to set RSA-PSS padding");
        }
      }

      std::size_t sig_len = 0;
      if (EVP_DigestSign(
              md_ctx.get(),
              nullptr,
              &sig_len,
              reinterpret_cast<const unsigned char*>(signing_input.data()),
              signing_input.size()) != 1) {
        throw JwtVerificationError("EVP_DigestSign(size) failed: " +
                                   openssl_last_error_string());
      }
      std::vector<std::uint8_t> raw_out(sig_len);
      if (EVP_DigestSign(
              md_ctx.get(),
              raw_out.data(),
              &sig_len,
              reinterpret_cast<const unsigned char*>(signing_input.data()),
              signing_input.size()) != 1) {
        throw JwtVerificationError("EVP_DigestSign failed: " +
                                   openssl_last_error_string());
      }
      raw_out.resize(sig_len);

      if (is_ecdsa_alg(alg)) {
        sig_bytes = ecdsa_der_to_p1363(raw_out, ecdsa_coord_size_for_alg(alg));
      } else {
        sig_bytes = std::move(raw_out);
      }
    }
  }

  return signing_input + "." + pcp::util::b64encode_urlsafe_unpadded(sig_bytes);
}

std::string compute_oidc_at_hash(
    std::string_view access_token,
    std::string_view jws_alg) {
  const EVP_MD* md = nullptr;
  if (jws_alg == "HS256" || jws_alg == "RS256" || jws_alg == "PS256" ||
      jws_alg == "ES256") {
    md = EVP_sha256();
  } else if (jws_alg == "HS384" || jws_alg == "RS384" || jws_alg == "PS384" ||
             jws_alg == "ES384") {
    md = EVP_sha384();
  } else {
    md = EVP_sha512();
  }

  unsigned char digest[EVP_MAX_MD_SIZE] = {};
  unsigned int digest_len = 0;
  if (EVP_Digest(
          access_token.data(),
          access_token.size(),
          digest,
          &digest_len,
          md,
          nullptr) != 1 ||
      digest_len < 2) {
    throw JwtVerificationError("Failed to compute OIDC at_hash digest");
  }

  // OpenID Connect Core §3.1.3.8: берётся левая половина байтов хеша в Base64url без '='.
  return pcp::util::b64encode_urlsafe_unpadded(digest, digest_len / 2);
}

// ============================================================================
// Часть 1: OpenID Connect (oidc.py)
// ============================================================================

OidcCallbackError::OidcCallbackError(
    std::string error_code,
    std::optional<std::string> error_description_in)
    : OidcError(
          error_description_in.has_value() && !error_description_in->empty()
              ? error_code + ": " + *error_description_in
              : error_code),
      error(std::move(error_code)),
      error_description(std::move(error_description_in)) {}

OidcProviderMetadata OidcProviderMetadata::from_discovery_json(
    const pcp::Json& j,
    const std::string& expected_issuer,
    bool skip_verification) {
  if (!j.is_object()) {
    throw OidcMetadataError("OIDC discovery document must be a JSON object");
  }

  OidcProviderMetadata meta;
  meta.raw_json = j;

  auto get_opt_str = [&j](const char* key) -> std::optional<std::string> {
    if (j.contains(key) && j[key].is_string() && !j[key].get<std::string>().empty()) {
      return j[key].get<std::string>();
    }
    return std::nullopt;
  };

  auto get_str_vec = [&j](const char* key) -> std::vector<std::string> {
    std::vector<std::string> out;
    if (j.contains(key) && j[key].is_array()) {
      for (const auto& item : j[key]) {
        if (item.is_string()) {
          out.push_back(item.get<std::string>());
        }
      }
    }
    return out;
  };

  const auto issuer = get_opt_str("issuer");
  if (!issuer.has_value()) {
    throw OidcMetadataError("OIDC discovery document missing 'issuer'");
  }
  meta.issuer = *issuer;

  if (!skip_verification &&
      strip_trailing_slashes(meta.issuer) != strip_trailing_slashes(expected_issuer)) {
    throw OidcMetadataError(
        "OIDC discovery issuer mismatch: expected '" + expected_issuer +
        "', got '" + meta.issuer + "'");
  }

  const auto auth_ep = get_opt_str("authorization_endpoint");
  const auto token_ep = get_opt_str("token_endpoint");
  if (!auth_ep.has_value() || !token_ep.has_value()) {
    throw OidcMetadataError(
        "OIDC discovery document missing authorization_endpoint or token_endpoint");
  }
  meta.authorization_endpoint = *auth_ep;
  meta.token_endpoint = *token_ep;
  meta.userinfo_endpoint = get_opt_str("userinfo_endpoint");
  meta.jwks_uri = get_opt_str("jwks_uri");
  meta.id_token_signing_alg_values_supported =
      get_str_vec("id_token_signing_alg_values_supported");
  meta.code_challenge_methods_supported =
      get_str_vec("code_challenge_methods_supported");
  meta.token_endpoint_auth_methods_supported =
      get_str_vec("token_endpoint_auth_methods_supported");
  meta.backchannel_logout_supported = j.value("backchannel_logout_supported", false);
  meta.backchannel_logout_session_supported =
      j.value("backchannel_logout_session_supported", false);

  return meta;
}

OidcProviderMetadata OidcProviderMetadata::from_static_config(
    const pcp::config::OidcProviderConfig& config) {
  OidcProviderMetadata meta;
  meta.issuer = config.issuer;
  if (!config.authorization_endpoint.has_value() ||
      !config.token_endpoint.has_value()) {
    throw OidcMetadataError(
        "Static OIDC provider config requires authorization_endpoint and token_endpoint");
  }
  meta.authorization_endpoint = *config.authorization_endpoint;
  meta.token_endpoint = *config.token_endpoint;
  meta.userinfo_endpoint = config.userinfo_endpoint;
  meta.jwks_uri = config.jwks_uri;
  if (config.id_token_signing_alg_values_supported.has_value()) {
    meta.id_token_signing_alg_values_supported =
        *config.id_token_signing_alg_values_supported;
  } else {
    meta.id_token_signing_alg_values_supported = {"RS256"};
  }
  return meta;
}

// --- JwtClientSecret ---

JwtClientSecret::JwtClientSecret(
    pcp::config::OidcProviderClientSecretJwtKey key_config,
    std::string client_id,
    std::string issuer,
    pcp::util::Clock& clock)
    : key_config_(std::move(key_config)),
      client_id_(std::move(client_id)),
      issuer_(std::move(issuer)),
      clock_(&clock) {}

std::string JwtClientSecret::get_secret() {
  const std::int64_t now_sec = static_cast<std::int64_t>(clock_->time());
  std::lock_guard<std::mutex> lock(mutex_);
  if (!cached_jwt_.empty() &&
      now_sec + OIDC_JWT_CLIENT_SECRET_REFRESH_MARGIN_SEC < cached_expiry_sec_) {
    return cached_jwt_;
  }

  pcp::Json header = pcp::Json::object();
  for (const auto& [k, v] : key_config_.jwt_header) {
    header[k] = v;
  }
  if (!header.contains("alg")) {
    header["alg"] = "ES256";
  }

  const std::int64_t exp_sec = now_sec + OIDC_JWT_CLIENT_SECRET_LIFETIME_SEC;
  pcp::Json payload = {
      {"iss", client_id_},
      {"sub", client_id_},
      {"aud", issuer_},
      {"iat", now_sec},
      {"exp", exp_sec},
  };
  for (const auto& [k, v] : key_config_.jwt_payload) {
    payload[k] = v;
  }

  cached_jwt_ = sign_jwt(header, payload, key_config_.key);
  cached_expiry_sec_ = exp_sec;
  return cached_jwt_;
}

// --- OidcMappingProvider & JinjaOidcMappingProvider ---

std::map<std::string, std::vector<std::string>>
OidcMappingProvider::extract_attributes_for_requirements(
    const pcp::Json& userinfo) const {
  std::map<std::string, std::vector<std::string>> attrs;
  if (!userinfo.is_object()) {
    return attrs;
  }
  for (const auto& [k, v] : userinfo.items()) {
    if (v.is_string()) {
      attrs[k].push_back(v.get<std::string>());
    } else if (v.is_boolean()) {
      attrs[k].push_back(v.get<bool>() ? "true" : "false");
    } else if (v.is_number_integer()) {
      attrs[k].push_back(std::to_string(v.get<std::int64_t>()));
    } else if (v.is_array()) {
      std::vector<std::string> vals;
      for (const auto& item : v) {
        if (item.is_string()) {
          vals.push_back(item.get<std::string>());
        } else if (item.is_boolean()) {
          vals.push_back(item.get<bool>() ? "true" : "false");
        } else if (item.is_number_integer()) {
          vals.push_back(std::to_string(item.get<std::int64_t>()));
        }
      }
      if (!vals.empty()) {
        attrs[k] = std::move(vals);
      }
    }
  }
  return attrs;
}

JinjaOidcMappingProvider::JinjaOidcMappingProvider(
    const pcp::config::JinjaOidcMappingConfig& config)
    : config_(config),
      renderer_(
          {},
          pcp::util::TemplateConfig{},
          [](const std::optional<std::string>&) { return false; }) {}

std::string JinjaOidcMappingProvider::render_expr(
    const std::string& tmpl_source,
    const pcp::Json& context) const {
  if (tmpl_source.empty()) {
    return "";
  }
  try {
    const std::string rendered = renderer_.render_string(tmpl_source, context);
    // В Synapse _finalize преобразует None в пустую строку "".
    if (rendered == "null" || rendered == "None") {
      return "";
    }
    return rendered;
  } catch (const std::exception& e) {
    throw MappingException(
        std::string("Failed to render OIDC Jinja template: ") + e.what());
  }
}

std::string JinjaOidcMappingProvider::get_remote_user_id(
    const pcp::Json& userinfo) const {
  const pcp::Json ctx = {{"user", userinfo}};
  const std::string subject = render_expr(config_.subject_template, ctx);
  if (subject.empty()) {
    throw MappingException("OIDC subject_template rendered an empty remote_user_id");
  }
  return subject;
}

UserAttributes JinjaOidcMappingProvider::map_user_attributes(
    const pcp::Json& userinfo,
    const OidcToken& token,
    int failures) const {
  UserAttributes attrs;
  attrs.confirm_localpart = config_.confirm_localpart;

  pcp::Json ctx = {
      {"user", userinfo},
      {"failures", failures},
      {"token", token.raw_response},
  };

  if (config_.localpart_template.has_value() && !config_.localpart_template->empty()) {
    std::string localpart = render_expr(*config_.localpart_template, ctx);
    if (!localpart.empty()) {
      // Приводим к допустимому MXID localpart согласно synapse/handlers/oidc.py.
      localpart = pcp::types::map_username_to_mxid_localpart(localpart);
      if (failures > 0) {
        localpart += std::to_string(failures);
      }
      attrs.localpart = std::move(localpart);
    }
  }

  if (config_.display_name_template.has_value() &&
      !config_.display_name_template->empty()) {
    const std::string dn = render_expr(*config_.display_name_template, ctx);
    if (!dn.empty()) {
      attrs.display_name = dn;
    }
  }

  if (config_.email_template.has_value() && !config_.email_template->empty()) {
    const std::string email = render_expr(*config_.email_template, ctx);
    if (!email.empty()) {
      attrs.emails.push_back(email);
    }
  }

  if (!config_.picture_template.empty()) {
    const std::string pic = render_expr(config_.picture_template, ctx);
    if (!pic.empty()) {
      attrs.picture = pic;
    }
  }

  if (!config_.extra_attributes.empty()) {
    pcp::Json extra = pcp::Json::object();
    for (const auto& [attr_name, tmpl_str] : config_.extra_attributes) {
      const std::string val = render_expr(tmpl_str, ctx);
      if (!val.empty()) {
        extra[attr_name] = val;
      }
    }
    attrs.extra_attributes = std::move(extra);
  }

  return attrs;
}

// --- OidcProvider ---

OidcProvider::OidcProvider(
    const pcp::config::HomeServerConfig& hs_config,
    pcp::config::OidcProviderConfig provider_config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::http::BaseHttpClient> http_client,
    pcp::util::MacaroonGenerator& macaroon_generator,
    SsoHandler& sso_handler,
    std::shared_ptr<OidcMappingProvider> custom_mapping_provider)
    : hs_config_(&hs_config),
      config_(std::move(provider_config)),
      clock_(&clock),
      http_client_(std::move(http_client)),
      macaroon_generator_(&macaroon_generator),
      sso_handler_(&sso_handler),
      mapping_provider_(std::move(custom_mapping_provider)) {
  if (!mapping_provider_) {
    const pcp::config::JinjaOidcMappingConfig jinja_cfg =
        config_.parsed_jinja_mapping_config.value_or(
            pcp::config::JinjaOidcMappingConfig::parse_config(
                config_.user_mapping_provider_config));
    mapping_provider_ = std::make_shared<JinjaOidcMappingProvider>(jinja_cfg);
  }

  if (config_.client_secret_jwt_key.has_value()) {
    jwt_client_secret_ = std::make_unique<JwtClientSecret>(
        *config_.client_secret_jwt_key,
        config_.client_id,
        config_.issuer,
        *clock_);
  }

  if (config_.redirect_uri.has_value() && !config_.redirect_uri->empty()) {
    redirect_uri_ = *config_.redirect_uri;
  } else if (!hs_config_->oidc.oidc_callback_url.empty()) {
    redirect_uri_ = hs_config_->oidc.oidc_callback_url;
  } else {
    redirect_uri_ =
        join_url_path(hs_config_->server.public_baseurl, OIDC_CALLBACK_PATH);
  }
  callback_is_https_ = starts_with_icase(redirect_uri_, "https://");

  metadata_cache_ =
      std::make_unique<pcp::util::caches::RetryOnExceptionCachedCall<OidcProviderMetadata>>(
          [this]() { return fetch_metadata_uncached(); });
}

OidcProviderMetadata OidcProvider::load_metadata() {
  return metadata_cache_->get();
}

OidcProviderMetadata OidcProvider::fetch_metadata_uncached() {
  if (!config_.discover) {
    return OidcProviderMetadata::from_static_config(config_);
  }

  if (!http_client_) {
    throw OidcDiscoveryError("HTTP client is not configured for OIDC discovery");
  }

  const std::string discovery_url =
      strip_trailing_slashes(config_.issuer) + "/.well-known/openid-configuration";

  pcp::Json doc;
  try {
    doc = http_client_->get_json(discovery_url);
  } catch (const std::exception& e) {
    throw OidcDiscoveryError(
        "Failed to fetch OIDC discovery document from " + discovery_url +
        ": " + e.what());
  }

  return OidcProviderMetadata::from_discovery_json(
      doc, config_.issuer, config_.skip_verification);
}

pcp::Json OidcProvider::load_jwks(bool force_reload) {
  const std::int64_t now_ms = clock_->time_msec();
  {
    std::lock_guard<std::mutex> lock(jwks_mutex_);
    if (cached_jwks_.has_value()) {
      if (!force_reload ||
          (now_ms - jwks_last_loaded_ms_) < OIDC_JWKS_MIN_RELOAD_INTERVAL_MS) {
        return *cached_jwks_;
      }
    }
  }

  const OidcProviderMetadata meta = load_metadata();
  if (!meta.jwks_uri.has_value() || meta.jwks_uri->empty()) {
    throw OidcMetadataError("OIDC provider has no jwks_uri configured");
  }
  if (!http_client_) {
    throw OidcError("HTTP client is not configured for OIDC JWKS fetch");
  }

  pcp::Json jwks;
  try {
    jwks = http_client_->get_json(*meta.jwks_uri);
  } catch (const std::exception& e) {
    throw OidcError("Failed to fetch JWKS from " + *meta.jwks_uri + ": " + e.what());
  }

  if (!jwks.is_object() || !jwks.contains("keys") || !jwks["keys"].is_array()) {
    throw OidcMetadataError("JWKS document from " + *meta.jwks_uri +
                            " does not contain a 'keys' array");
  }

  {
    std::lock_guard<std::mutex> lock(jwks_mutex_);
    cached_jwks_ = jwks;
    jwks_last_loaded_ms_ = clock_->time_msec();
  }
  return jwks;
}

bool OidcProvider::uses_pkce(const OidcProviderMetadata& metadata) const {
  if (config_.pkce_method == "always") {
    return true;
  }
  if (config_.pkce_method == "never") {
    return false;
  }
  // Режим "auto": включаем PKCE S256, если провайдер объявил поддержку S256 в discovery.
  return std::find(
             metadata.code_challenge_methods_supported.begin(),
             metadata.code_challenge_methods_supported.end(),
             "S256") != metadata.code_challenge_methods_supported.end();
}

std::string OidcProvider::handle_redirect_request(
    pcp::http::SynapseRequest& request,
    const std::optional<std::string>& client_redirect_url,
    const std::optional<std::string>& ui_auth_session_id) {
  const OidcProviderMetadata metadata = load_metadata();

  const std::string state = pcp::util::random_string(30);
  const std::string nonce = pcp::util::random_string(30);

  std::string code_verifier;
  std::optional<std::string> code_challenge;
  if (uses_pkce(metadata)) {
    code_verifier = pcp::util::random_string(48);
    code_challenge = pcp::util::sha256_and_url_safe_base64(code_verifier);
  }

  pcp::util::OidcSessionData session_data;
  session_data.idp_id = config_.idp_id;
  session_data.nonce = nonce;
  session_data.client_redirect_url = client_redirect_url.value_or("");
  session_data.ui_auth_session_id = ui_auth_session_id.value_or("");
  session_data.code_verifier = code_verifier;

  const std::string cookie_value = macaroon_generator_->generate_oidc_session_token(
      state, session_data, OIDC_SESSION_COOKIE_LIFETIME_MS);

  // Ставим обе cookie (с SameSite=None и без SameSite) для совместимости с Safari/старыми браузерами.
  CookieOptions samesite_opts;
  samesite_opts.path = "/";
  samesite_opts.max_age_sec = OIDC_SESSION_COOKIE_MAX_AGE_SEC;
  samesite_opts.secure = callback_is_https_;
  samesite_opts.http_only = true;
  samesite_opts.same_site = callback_is_https_ ? std::optional<std::string>("None")
                                               : std::optional<std::string>("Lax");
  add_response_cookie(request, OIDC_SESSION_COOKIE_NAME, cookie_value, samesite_opts);

  CookieOptions legacy_opts;
  legacy_opts.path = "/";
  legacy_opts.max_age_sec = OIDC_SESSION_COOKIE_MAX_AGE_SEC;
  legacy_opts.secure = callback_is_https_;
  legacy_opts.http_only = true;
  add_response_cookie(
      request, OIDC_SESSION_NO_SAMESITE_COOKIE_NAME, cookie_value, legacy_opts);

  // Формируем scope (пробел-разделённый список).
  std::string scope_str;
  for (std::size_t i = 0; i < config_.scopes.size(); ++i) {
    if (i > 0) {
      scope_str.push_back(' ');
    }
    scope_str.append(config_.scopes[i]);
  }
  if (scope_str.empty()) {
    scope_str = "openid";
  }

  std::vector<std::pair<std::string, std::string>> params = {
      {"response_type", "code"},
      {"client_id", config_.client_id},
      {"redirect_uri", redirect_uri_},
      {"scope", scope_str},
      {"state", state},
      {"nonce", nonce},
  };

  if (code_challenge.has_value()) {
    params.emplace_back("code_challenge", *code_challenge);
    params.emplace_back("code_challenge_method", "S256");
  }

  // Статические дополнительные параметры авторизации из конфига.
  for (const auto& [k, v] : config_.additional_authorization_parameters) {
    params.emplace_back(k, v);
  }

  // Пробрасываемые параметры авторизации из входящего запроса клиента.
  for (const auto& param_name : config_.passthrough_authorization_parameters) {
    if (const auto val = request.get_arg(param_name); val.has_value()) {
      params.emplace_back(param_name, *val);
    }
  }

  std::string auth_url = metadata.authorization_endpoint;
  const std::string encoded_query = pcp::api::url_encode_query(params);
  auth_url.push_back(auth_url.find('?') == std::string::npos ? '?' : '&');
  auth_url.append(encoded_query);
  return auth_url;
}

std::optional<std::string> OidcProvider::resolve_client_secret() {
  if (jwt_client_secret_) {
    return jwt_client_secret_->get_secret();
  }
  return config_.client_secret;
}

std::vector<std::string> OidcProvider::allowed_id_token_algs(
    const OidcProviderMetadata& metadata) const {
  if (config_.id_token_signing_alg_values_supported.has_value() &&
      !config_.id_token_signing_alg_values_supported->empty()) {
    return *config_.id_token_signing_alg_values_supported;
  }
  if (!metadata.id_token_signing_alg_values_supported.empty()) {
    return metadata.id_token_signing_alg_values_supported;
  }
  return {"RS256"};
}

pcp::Json OidcProvider::verify_jwt_against_provider_jwks(
    const OidcProviderMetadata& metadata,
    std::string_view jwt,
    const JwtVerifyOptions& options) {
  const DecodedJwt unverified = parse_jwt_unverified(jwt);
  if (is_hmac_alg(unverified.algorithm)) {
    const auto secret = resolve_client_secret();
    if (!secret.has_value()) {
      throw JwtSignatureError(
          "OIDC provider uses HMAC JWT algorithm without client_secret");
    }
    return verify_jwt_with_key(jwt, *secret, options);
  }

  // Первая попытка с кэшированным JWKS.
  const pcp::Json jwks = load_jwks(/*force_reload=*/false);
  try {
    return verify_jwt_with_jwks(jwt, jwks, options);
  } catch (const JwtSignatureError&) {
    // Ключи на сервере могли обновиться (key rotation): перезагружаем JWKS однократно.
    oidc_logger()->infof(
        "OIDC JWT signature failed for %s; reloading JWKS from %s",
        config_.idp_id.c_str(),
        metadata.jwks_uri.value_or("").c_str());
    const pcp::Json refreshed_jwks = load_jwks(/*force_reload=*/true);
    return verify_jwt_with_jwks(jwt, refreshed_jwks, options);
  }
}

OidcToken OidcProvider::exchange_code_for_token(
    const OidcProviderMetadata& metadata,
    const std::string& code,
    const std::string& nonce,
    const std::string& code_verifier) {
  if (!http_client_) {
    throw OidcError("HTTP client is not configured for OIDC token exchange");
  }

  pcp::http::QueryParams form_args;
  form_args["grant_type"] = {"authorization_code"};
  form_args["code"] = {code};
  form_args["redirect_uri"] = {redirect_uri_};
  if (!code_verifier.empty()) {
    form_args["code_verifier"] = {code_verifier};
  }

  pcp::http::RawHeaders headers;
  headers["Accept"] = {"application/json"};

  const auto client_secret = resolve_client_secret();

  if (config_.client_auth_method == "client_secret_basic") {
    if (!client_secret.has_value()) {
      throw OidcError("OIDC client_secret_basic requires client_secret");
    }
    // RFC 6749 §2.3.1: client_id и client_secret URL-кодируются перед объединением через ':'.
    const std::string creds =
        pcp::api::url_quote_plus(config_.client_id) + ":" +
        pcp::api::url_quote_plus(*client_secret);
    headers["Authorization"] = {"Basic " + b64encode_padded(creds)};
  } else if (config_.client_auth_method == "client_secret_post") {
    form_args["client_id"] = {config_.client_id};
    if (client_secret.has_value()) {
      form_args["client_secret"] = {*client_secret};
    }
  } else if (config_.client_auth_method == "none") {
    form_args["client_id"] = {config_.client_id};
  } else {
    throw OidcError("Unsupported OIDC client_auth_method: " +
                    config_.client_auth_method);
  }

  pcp::Json token_json;
  try {
    token_json = http_client_->post_urlencoded_get_json(
        metadata.token_endpoint, form_args, headers);
  } catch (const std::exception& e) {
    throw OidcError("OIDC token endpoint request failed: " + std::string(e.what()));
  }

  if (!token_json.is_object()) {
    throw OidcError("OIDC token endpoint did not return a JSON object");
  }
  if (token_json.contains("error") && token_json["error"].is_string()) {
    std::optional<std::string> desc;
    if (token_json.contains("error_description") &&
        token_json["error_description"].is_string()) {
      desc = token_json["error_description"].get<std::string>();
    }
    throw OidcCallbackError(token_json["error"].get<std::string>(), desc);
  }

  OidcToken token;
  token.raw_response = token_json;
  if (token_json.contains("access_token") && token_json["access_token"].is_string()) {
    token.access_token = token_json["access_token"].get<std::string>();
  }
  if (token_json.contains("token_type") && token_json["token_type"].is_string()) {
    token.token_type = token_json["token_type"].get<std::string>();
  }
  if (token_json.contains("id_token") && token_json["id_token"].is_string()) {
    token.id_token = token_json["id_token"].get<std::string>();
  }
  if (token_json.contains("refresh_token") && token_json["refresh_token"].is_string()) {
    token.refresh_token = token_json["refresh_token"].get<std::string>();
  }
  if (token_json.contains("expires_in") && token_json["expires_in"].is_number_integer()) {
    token.expires_in = token_json["expires_in"].get<std::int64_t>();
  }
  if (token_json.contains("scope") && token_json["scope"].is_string()) {
    token.scope = token_json["scope"].get<std::string>();
  }

  if (token.id_token.has_value()) {
    const std::optional<std::string> opt_at =
        token.access_token.empty() ? std::nullopt
                                   : std::optional<std::string>(token.access_token);
    token.id_token_claims = verify_id_token(metadata, *token.id_token, nonce, opt_at);
  }

  return token;
}

pcp::Json OidcProvider::verify_id_token(
    const OidcProviderMetadata& metadata,
    const std::string& id_token_str,
    const std::string& expected_nonce,
    const std::optional<std::string>& access_token) {
  const DecodedJwt unverified = parse_jwt_unverified(id_token_str);

  JwtVerifyOptions opts;
  opts.allowed_algorithms = allowed_id_token_algs(metadata);
  opts.expected_issuer = metadata.issuer;
  opts.expected_audiences = std::vector<std::string>{config_.client_id};
  opts.leeway_seconds = JWT_DEFAULT_LEEWAY_SEC;
  opts.now_seconds = static_cast<std::int64_t>(clock_->time());
  opts.verify_exp = true;
  opts.verify_nbf = true;
  opts.require_exp = true;
  opts.require_iat = true;

  pcp::Json claims = verify_jwt_against_provider_jwks(metadata, id_token_str, opts);

  // OpenID Connect Core §3.1.3.7: при нескольких аудиториях обязан совпадать `azp`.
  if (claims.contains("aud") && claims["aud"].is_array() &&
      claims["aud"].size() > 1) {
    if (!claims.contains("azp") || !claims["azp"].is_string() ||
        claims["azp"].get<std::string>() != config_.client_id) {
      throw JwtClaimError(
          "OIDC ID token with multiple audiences must have matching 'azp'");
    }
  } else if (claims.contains("azp") && claims["azp"].is_string() &&
             claims["azp"].get<std::string>() != config_.client_id) {
    throw JwtClaimError("OIDC ID token 'azp' does not match client_id");
  }

  // Проверка `nonce` для защиты от replay-атак.
  if (!expected_nonce.empty()) {
    if (!claims.contains("nonce") || !claims["nonce"].is_string() ||
        !pcp::util::constant_time_compare(
            claims["nonce"].get<std::string>(), expected_nonce)) {
      throw JwtClaimError("OIDC ID token 'nonce' mismatch");
    }
  }

  // Проверка `at_hash` при его наличии (OpenID Connect Core §3.1.3.8).
  if (claims.contains("at_hash") && claims["at_hash"].is_string()) {
    if (!access_token.has_value() || access_token->empty()) {
      throw JwtClaimError("OIDC ID token contains 'at_hash' without access_token");
    }
    const std::string expected_at_hash =
        compute_oidc_at_hash(*access_token, unverified.algorithm);
    if (!pcp::util::constant_time_compare(
            claims["at_hash"].get<std::string>(), expected_at_hash)) {
      throw JwtClaimError("OIDC ID token 'at_hash' verification failed");
    }
  }

  return claims;
}

pcp::Json OidcProvider::load_userinfo(
    const OidcProviderMetadata& metadata,
    const OidcToken& token) {
  pcp::Json merged = token.id_token_claims.is_object()
                         ? token.id_token_claims
                         : pcp::Json::object();

  const bool should_fetch_userinfo =
      metadata.userinfo_endpoint.has_value() &&
      !metadata.userinfo_endpoint->empty() &&
      !token.access_token.empty() &&
      (config_.user_profile_method == "userinfo_endpoint" ||
       config_.user_profile_method == "auto");

  if (!should_fetch_userinfo) {
    return merged;
  }

  if (!http_client_) {
    throw OidcError("HTTP client is not configured for OIDC userinfo fetch");
  }

  pcp::http::RawHeaders headers;
  headers["Authorization"] = {"Bearer " + token.access_token};
  headers["Accept"] = {"application/json"};

  pcp::Json userinfo;
  try {
    userinfo = http_client_->get_json(
        *metadata.userinfo_endpoint, std::nullopt, headers);
  } catch (const std::exception& e) {
    if (config_.user_profile_method == "userinfo_endpoint") {
      throw OidcError("Failed to fetch OIDC userinfo: " + std::string(e.what()));
    }
    oidc_logger()->warningf(
        "OIDC userinfo request failed for %s (falling back to ID token claims): %s",
        config_.idp_id.c_str(),
        e.what());
    return merged;
  }

  if (!userinfo.is_object()) {
    throw OidcError("OIDC userinfo endpoint did not return a JSON object");
  }

  // OpenID Connect Core §5.3.4: sub из userinfo обязан совпадать с sub из id_token.
  if (merged.contains("sub") && merged["sub"].is_string() &&
      userinfo.contains("sub") && userinfo["sub"].is_string()) {
    if (merged["sub"].get<std::string>() != userinfo["sub"].get<std::string>()) {
      throw OidcError("OIDC userinfo 'sub' does not match ID token 'sub'");
    }
  }

  for (const auto& [k, v] : userinfo.items()) {
    merged[k] = v;
  }
  return merged;
}

std::optional<SsoLoginCompletionResult> OidcProvider::handle_oidc_callback(
    pcp::http::SynapseRequest& request,
    const std::string& /*state*/,
    const pcp::util::OidcSessionData& session_data) {
  // Проверяем, не вернул ли IdP ошибку авторизации в query-параметрах.
  if (const auto err = request.get_arg("error"); err.has_value() && !err->empty()) {
    const auto desc = request.get_arg("error_description");
    oidc_logger()->warningf(
        "OIDC provider %s returned error '%s': %s",
        config_.idp_id.c_str(),
        err->c_str(),
        desc.value_or("").c_str());
    sso_handler_->render_error(
        request, *err, desc, pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  const auto code = request.get_arg("code");
  if (!code.has_value() || code->empty()) {
    sso_handler_->render_error(
        request,
        "missing_code",
        "Missing 'code' query parameter in OIDC callback",
        pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  OidcProviderMetadata metadata;
  OidcToken token;
  pcp::Json userinfo;
  try {
    metadata = load_metadata();
    token = exchange_code_for_token(
        metadata, *code, session_data.nonce, session_data.code_verifier);
    userinfo = load_userinfo(metadata, token);
  } catch (const OidcCallbackError& e) {
    sso_handler_->render_error(
        request, e.error, e.error_description, pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  } catch (const std::exception& e) {
    oidc_logger()->warningf(
        "OIDC authentication failed for provider %s: %s",
        config_.idp_id.c_str(),
        e.what());
    sso_handler_->render_error(
        request,
        "oidc_error",
        e.what(),
        pcp::api::HttpStatus::BAD_GATEWAY);
    return std::nullopt;
  }

  // Проверка обязательных атрибутов (attribute_requirements).
  if (!config_.attribute_requirements.empty()) {
    const auto attr_map =
        mapping_provider_->extract_attributes_for_requirements(userinfo);
    if (!check_required_attributes(config_.attribute_requirements, attr_map)) {
      oidc_logger()->infof(
          "OIDC user did not meet attribute_requirements for provider %s",
          config_.idp_id.c_str());
      sso_handler_->render_error(
          request,
          "unauthorized",
          "Your account is not authorized to sign in to this homeserver.",
          pcp::api::HttpStatus::FORBIDDEN);
      return std::nullopt;
    }
  }

  std::string remote_user_id;
  try {
    remote_user_id = mapping_provider_->get_remote_user_id(userinfo);
  } catch (const MappingException& e) {
    sso_handler_->render_error(
        request, "mapping", e.what(), pcp::api::HttpStatus::INTERNAL_SERVER_ERROR);
    return std::nullopt;
  }

  std::optional<std::string> sid;
  if (token.id_token_claims.is_object() &&
      token.id_token_claims.contains("sid") &&
      token.id_token_claims["sid"].is_string() &&
      !token.id_token_claims["sid"].get<std::string>().empty()) {
    sid = token.id_token_claims["sid"].get<std::string>();
  }

  const auto user_attrs_fn = [this, userinfo, token](int failures) -> UserAttributes {
    return mapping_provider_->map_user_attributes(userinfo, token, failures);
  };

  SsoHandler::GrandfatherUserFn grandfather_fn;
  if (config_.allow_existing_users) {
    grandfather_fn = [this, userinfo, token]() -> std::optional<std::string> {
      const UserAttributes attrs =
          mapping_provider_->map_user_attributes(userinfo, token, 0);
      if (!attrs.localpart.has_value() || attrs.localpart->empty()) {
        return std::nullopt;
      }
      return pcp::types::UserID(*attrs.localpart, hs_config_->server.server_name)
          .to_string();
    };
  }

  const std::optional<std::string> opt_redirect =
      session_data.client_redirect_url.empty()
          ? std::nullopt
          : std::optional<std::string>(session_data.client_redirect_url);
  const std::optional<std::string> opt_ui_auth =
      session_data.ui_auth_session_id.empty()
          ? std::nullopt
          : std::optional<std::string>(session_data.ui_auth_session_id);

  return sso_handler_->handle_sso_callback(
      request,
      config_.idp_id,
      remote_user_id,
      opt_redirect,
      opt_ui_auth,
      user_attrs_fn,
      config_.enable_registration,
      sid,
      grandfather_fn);
}

LogoutToken OidcProvider::verify_logout_token(
    const OidcProviderMetadata& metadata,
    const std::string& logout_token_str) {
  JwtVerifyOptions opts;
  opts.allowed_algorithms = allowed_id_token_algs(metadata);
  opts.expected_issuer = metadata.issuer;
  opts.expected_audiences = std::vector<std::string>{config_.client_id};
  opts.leeway_seconds = JWT_DEFAULT_LEEWAY_SEC;
  opts.now_seconds = static_cast<std::int64_t>(clock_->time());
  opts.verify_exp = true;
  opts.verify_nbf = true;
  opts.require_exp = false;
  opts.require_iat = true;

  const pcp::Json claims =
      verify_jwt_against_provider_jwks(metadata, logout_token_str, opts);

  // OpenID Connect Back-Channel Logout 1.0 §2.4:
  // 1) Logout Token НЕ ДОЛЖЕН содержать claim `nonce`.
  if (claims.contains("nonce") && !claims["nonce"].is_null()) {
    throw JwtClaimError("OIDC logout token must not contain a 'nonce' claim");
  }

  // 2) Обязателен объект `events` с ключом `http://schemas.openid.net/event/backchannel-logout`.
  if (!claims.contains("events") || !claims["events"].is_object() ||
      !claims["events"].contains(std::string(OIDC_BACKCHANNEL_LOGOUT_EVENT)) ||
      !claims["events"][std::string(OIDC_BACKCHANNEL_LOGOUT_EVENT)].is_object()) {
    throw JwtClaimError("OIDC logout token missing backchannel-logout event");
  }

  LogoutToken out;
  out.iss = claims.value("iss", "");
  out.iat = claims.value("iat", std::int64_t{0});
  out.raw_claims = claims;

  if (claims.contains("sub") && claims["sub"].is_string() &&
      !claims["sub"].get<std::string>().empty()) {
    out.sub = claims["sub"].get<std::string>();
  }
  if (claims.contains("sid") && claims["sid"].is_string() &&
      !claims["sid"].get<std::string>().empty()) {
    out.sid = claims["sid"].get<std::string>();
  }
  if (claims.contains("jti") && claims["jti"].is_string() &&
      !claims["jti"].get<std::string>().empty()) {
    out.jti = claims["jti"].get<std::string>();
  }

  // 3) Должен присутствовать хотя бы один из claims `sub` или `sid`.
  if (!out.sub.has_value() && !out.sid.has_value()) {
    throw JwtClaimError("OIDC logout token must contain 'sub' or 'sid'");
  }

  return out;
}

void OidcProvider::handle_backchannel_logout(const std::string& logout_token_str) {
  if (!config_.backchannel_logout_enabled) {
    throw pcp::api::NotFoundError(
        "Back-channel logout is not enabled for provider: " + config_.idp_id);
  }

  const OidcProviderMetadata metadata = load_metadata();
  LogoutToken token;
  try {
    token = verify_logout_token(metadata, logout_token_str);
  } catch (const std::exception& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        std::string("Invalid logout_token: ") + e.what(),
        pcp::api::Codes::INVALID_PARAM);
  }

  if (token.sid.has_value()) {
    // Если задан sub и не включён backchannel_logout_ignore_sub, проверяем соответствие пользователя.
    if (token.sub.has_value() && !config_.backchannel_logout_ignore_sub &&
        sso_handler_->store() && sso_handler_->store()->registration) {
      const auto mapped_user =
          sso_handler_->store()->registration->get_user_by_external_id(
              config_.idp_id, *token.sub);
      if (!mapped_user.has_value()) {
        oidc_logger()->warningf(
            "OIDC backchannel logout received unknown sub '%s' for provider %s",
            token.sub->c_str(),
            config_.idp_id.c_str());
        return;
      }
    }
    sso_handler_->revoke_sessions_for_provider_session_id(
        config_.idp_id, *token.sid);
    return;
  }

  // Если передан только `sub` без `sid` — отзываем все устройства данного пользователя.
  if (token.sub.has_value() && sso_handler_->store() &&
      sso_handler_->store()->registration && sso_handler_->store()->devices) {
    const auto user_id =
        sso_handler_->store()->registration->get_user_by_external_id(
            config_.idp_id, *token.sub);
    if (!user_id.has_value()) {
      return;
    }
    const auto devices_map =
        sso_handler_->store()->devices->get_devices_by_user(*user_id);
    std::vector<std::string> device_ids;
    device_ids.reserve(devices_map.size());
    for (const auto& [dev_id, rec] : devices_map) {
      (void)rec;
      device_ids.push_back(dev_id);
    }
    if (!device_ids.empty()) {
      (void)sso_handler_->store()->registration->user_delete_access_tokens_for_devices(
          *user_id, device_ids);
      sso_handler_->store()->devices->delete_devices(*user_id, device_ids);
    }
  }
}

// --- OidcHandler ---

OidcHandler::OidcHandler(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::http::BaseHttpClient> http_client,
    pcp::util::MacaroonGenerator& macaroon_generator,
    SsoHandler& sso_handler,
    bool register_with_sso)
    : config_(&config),
      clock_(&clock),
      macaroon_generator_(&macaroon_generator),
      sso_handler_(&sso_handler) {
  const std::string cb = !config.oidc.oidc_callback_url.empty()
                             ? config.oidc.oidc_callback_url
                             : join_url_path(config.server.public_baseurl,
                                             OIDC_CALLBACK_PATH);
  callback_is_https_ = starts_with_icase(cb, "https://");

  for (const auto& provider_cfg : config.oidc.oidc_providers) {
    auto provider = std::make_shared<OidcProvider>(
        config,
        provider_cfg,
        clock,
        http_client,
        macaroon_generator,
        sso_handler);
    add_provider(std::move(provider), register_with_sso);
  }
}

void OidcHandler::add_provider(
    std::shared_ptr<OidcProvider> provider,
    bool register_with_sso) {
  if (!provider) {
    throw SsoSetupError("Cannot add null OidcProvider");
  }
  const std::string id = provider->idp_id();
  if (providers_.contains(id)) {
    throw SsoSetupError("Duplicate OIDC provider id: " + id);
  }
  providers_.emplace(id, provider);
  if (register_with_sso && sso_handler_ != nullptr) {
    sso_handler_->register_identity_provider(provider);
  }
}

void OidcHandler::preload_metadata() {
  for (const auto& [id, provider] : providers_) {
    try {
      (void)provider->load_metadata();
      oidc_logger()->infof("Preloaded OIDC metadata for provider %s", id.c_str());
    } catch (const std::exception& e) {
      oidc_logger()->warningf(
          "Failed to preload OIDC metadata for provider %s: %s",
          id.c_str(),
          e.what());
    }
  }
}

std::shared_ptr<OidcProvider> OidcHandler::get_provider(
    const std::string& idp_id) const {
  const auto it = providers_.find(idp_id);
  if (it == providers_.end()) {
    throw pcp::api::NotFoundError("Unknown OIDC provider: " + idp_id);
  }
  return it->second;
}

std::optional<SsoLoginCompletionResult> OidcHandler::handle_oidc_callback(
    pcp::http::SynapseRequest& request) {
  // Извлекаем session-cookie (приоритет oidc_session, резерв oidc_session_no_samesite).
  std::optional<std::string> session_cookie =
      get_request_cookie(request, OIDC_SESSION_COOKIE_NAME);
  if (!session_cookie.has_value() || session_cookie->empty()) {
    session_cookie =
        get_request_cookie(request, OIDC_SESSION_NO_SAMESITE_COOKIE_NAME);
  }

  // Немедленно удаляем обе cookie на клиенте (одноразовое использование).
  delete_response_cookie(
      request,
      OIDC_SESSION_COOKIE_NAME,
      "/",
      callback_is_https_,
      callback_is_https_ ? std::optional<std::string>("None")
                         : std::optional<std::string>("Lax"));
  delete_response_cookie(
      request,
      OIDC_SESSION_NO_SAMESITE_COOKIE_NAME,
      "/",
      callback_is_https_,
      std::nullopt);

  if (!session_cookie.has_value() || session_cookie->empty()) {
    sso_handler_->render_error(
        request,
        "missing_session",
        "Missing OIDC session cookie",
        pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  const auto state = request.get_arg("state");
  if (!state.has_value() || state->empty()) {
    sso_handler_->render_error(
        request,
        "missing_state",
        "Missing 'state' query parameter in OIDC callback",
        pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  pcp::util::OidcSessionData session_data;
  try {
    session_data =
        macaroon_generator_->verify_oidc_session_token(*session_cookie, *state);
  } catch (const pcp::util::MacaroonException& e) {
    oidc_logger()->warningf(
        "OIDC session macaroon verification failed: %s", e.what());
    sso_handler_->render_error(
        request,
        "invalid_session",
        "OIDC session is invalid or expired",
        pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  const auto it = providers_.find(session_data.idp_id);
  if (it == providers_.end()) {
    sso_handler_->render_error(
        request,
        "unknown_provider",
        "Unknown OIDC provider: " + session_data.idp_id,
        pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  return it->second->handle_oidc_callback(request, *state, session_data);
}

void OidcHandler::handle_backchannel_logout(
    pcp::http::SynapseRequest& request,
    const std::optional<std::string>& idp_id) {
  const auto logout_token = get_query_or_form_param(request, "logout_token");
  if (!logout_token.has_value() || logout_token->empty()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing 'logout_token' parameter",
        pcp::api::Codes::MISSING_PARAM);
  }

  std::shared_ptr<OidcProvider> provider;
  if (idp_id.has_value() && !idp_id->empty()) {
    provider = get_provider(*idp_id);
  } else {
    // Подбираем провайдер по `iss` (и опционально `aud`) из неподтверждённого payload.
    const DecodedJwt unverified = parse_jwt_unverified(*logout_token);
    const std::string token_iss = unverified.payload.value("iss", "");
    for (const auto& [id, candidate] : providers_) {
      (void)id;
      if (!candidate->provider_config().backchannel_logout_enabled) {
        continue;
      }
      if (strip_trailing_slashes(candidate->provider_config().issuer) ==
          strip_trailing_slashes(token_iss)) {
        provider = candidate;
        break;
      }
    }
    if (!provider) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "No OIDC provider configured for backchannel logout with issuer: " +
              token_iss,
          pcp::api::Codes::INVALID_PARAM);
    }
  }

  provider->handle_backchannel_logout(*logout_token);
}

// ============================================================================
// Часть 2: SAML 2.0 (saml.py)
// ============================================================================

std::string dot_replace_for_mxid(std::string_view source) {
  std::string replaced;
  replaced.reserve(source.size());
  for (const char c : source) {
    replaced.push_back(c == '@' ? '.' : c);
  }
  return pcp::types::map_username_to_mxid_localpart(replaced);
}

DefaultSamlMappingProvider::DefaultSamlMappingProvider(
    pcp::config::SamlMappingConfig config)
    : config_(std::move(config)) {}

std::string DefaultSamlMappingProvider::get_remote_user_id(
    const SamlAuthnResponse& saml_response,
    const std::optional<std::string>& /*client_redirect_url*/) const {
  const auto uid_it = saml_response.attributes.find("uid");
  if (uid_it != saml_response.attributes.end() && !uid_it->second.empty() &&
      !uid_it->second.front().empty()) {
    return uid_it->second.front();
  }
  if (saml_response.name_id.has_value() && !saml_response.name_id->empty()) {
    return *saml_response.name_id;
  }
  throw MappingException("SAML response contains neither 'uid' attribute nor NameID");
}

UserAttributes DefaultSamlMappingProvider::saml_response_to_user_attributes(
    const SamlAuthnResponse& saml_response,
    int failures,
    const std::optional<std::string>& /*client_redirect_url*/) const {
  UserAttributes attrs;

  const auto src_it = saml_response.attributes.find(config_.mxid_source_attribute);
  if (src_it != saml_response.attributes.end() && !src_it->second.empty() &&
      !src_it->second.front().empty()) {
    std::string mapped = config_.map_mxid(src_it->second.front());
    if (failures > 0) {
      mapped += std::to_string(failures);
    }
    attrs.localpart = std::move(mapped);
  } else if (saml_response.name_id.has_value() && !saml_response.name_id->empty()) {
    std::string mapped = config_.map_mxid(*saml_response.name_id);
    if (failures > 0) {
      mapped += std::to_string(failures);
    }
    attrs.localpart = std::move(mapped);
  }

  for (const char* dn_key : {"displayName", "cn", "urn:oid:2.16.840.1.113730.3.1.241"}) {
    const auto it = saml_response.attributes.find(dn_key);
    if (it != saml_response.attributes.end() && !it->second.empty() &&
        !it->second.front().empty()) {
      attrs.display_name = it->second.front();
      break;
    }
  }

  for (const char* email_key : {"email", "mail", "urn:oid:0.9.2342.19200300.100.1.3"}) {
    const auto it = saml_response.attributes.find(email_key);
    if (it != saml_response.attributes.end() && !it->second.empty()) {
      attrs.emails = it->second;
      break;
    }
  }

  return attrs;
}

// --- SamlHandler ---

SamlHandler::SamlHandler(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    SsoHandler& sso_handler,
    std::shared_ptr<SamlMappingProvider> custom_mapping_provider,
    bool register_with_sso,
    bool start_background_tasks)
    : config_(&config),
      clock_(&clock),
      sso_handler_(&sso_handler),
      mapping_provider_(std::move(custom_mapping_provider)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (!mapping_provider_) {
    const pcp::config::SamlMappingConfig cfg =
        config_->saml2.parsed_default_mapping_config.value_or(
            pcp::config::SamlMappingConfig::parse_config(
                config_->saml2.saml2_user_mapping_provider_config));
    mapping_provider_ = std::make_shared<DefaultSamlMappingProvider>(cfg);
  }

  if (register_with_sso && config_->saml2.saml2_enabled) {
    // Сам SamlHandler передаётся вызывающим кодом через shared_ptr при регистрации,
    // либо регистрируется через non-owning alias shared_ptr, если вызвано из конструктора.
    // Чтобы не создавать некорректный shared_ptr на `this`, оставляем регистрацию на
    // владельца shared_ptr<SamlHandler> (или вызываем register_identity_provider извне).
    init_counters_for_auth_provider(std::string(SAML_IDP_ID));
  }

  if (start_background_tasks && !clock_->is_shutdown()) {
    std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
    expire_loop_ = clock_->looping_call(
        [this, weak_alive]() {
          const auto alive = weak_alive.lock();
          if (!alive || !alive->load(std::memory_order_acquire)) {
            return;
          }
          expire_sessions();
        },
        SSO_SESSION_EXPIRE_INTERVAL_SEC);
  }
}

SamlHandler::~SamlHandler() {
  shutdown();
}

std::shared_ptr<SamlHandler> SamlHandler::create(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    SsoHandler& sso_handler,
    std::shared_ptr<SamlMappingProvider> custom_mapping_provider,
    bool register_with_sso,
    bool start_background_tasks) {
  auto handler = std::make_shared<SamlHandler>(
      config,
      clock,
      sso_handler,
      std::move(custom_mapping_provider),
      /*register_with_sso=*/false,
      start_background_tasks);
  if (register_with_sso && config.saml2.saml2_enabled) {
    sso_handler.register_identity_provider(handler);
  }
  return handler;
}

void SamlHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (expire_loop_) {
    expire_loop_->stop();
    expire_loop_.reset();
  }
}

std::string SamlHandler::resolve_sp_entity_id() const {
  if (config_->saml2.saml2_sp_config.is_object() &&
      config_->saml2.saml2_sp_config.contains("entityid") &&
      config_->saml2.saml2_sp_config["entityid"].is_string()) {
    return config_->saml2.saml2_sp_config["entityid"].get<std::string>();
  }
  return join_url_path(config_->server.public_baseurl, SAML_METADATA_PATH);
}

std::string SamlHandler::resolve_acs_url() const {
  if (config_->saml2.saml2_sp_config.is_object() &&
      config_->saml2.saml2_sp_config.contains("service") &&
      config_->saml2.saml2_sp_config["service"].is_object()) {
    const auto& svc = config_->saml2.saml2_sp_config["service"];
    if (svc.contains("sp") && svc["sp"].is_object() &&
        svc["sp"].contains("endpoints") && svc["sp"]["endpoints"].is_object()) {
      const auto& eps = svc["sp"]["endpoints"];
      if (eps.contains("assertion_consumer_service") &&
          eps["assertion_consumer_service"].is_array() &&
          !eps["assertion_consumer_service"].empty()) {
        const auto& first = eps["assertion_consumer_service"][0];
        if (first.is_array() && !first.empty() && first[0].is_string()) {
          return first[0].get<std::string>();
        }
        if (first.is_string()) {
          return first.get<std::string>();
        }
      }
    }
  }
  return join_url_path(config_->server.public_baseurl, SAML_CALLBACK_PATH);
}

std::string SamlHandler::resolve_idp_sso_url() const {
  const auto& sp_cfg = config_->saml2.saml2_sp_config;
  if (sp_cfg.is_object()) {
    if (sp_cfg.contains("idp_sso_url") && sp_cfg["idp_sso_url"].is_string()) {
      return sp_cfg["idp_sso_url"].get<std::string>();
    }
    if (sp_cfg.contains("idp_redirect_url") && sp_cfg["idp_redirect_url"].is_string()) {
      return sp_cfg["idp_redirect_url"].get<std::string>();
    }
  }
  if (config_->saml2.saml2_idp_entityid.has_value() &&
      !config_->saml2.saml2_idp_entityid->empty()) {
    return *config_->saml2.saml2_idp_entityid;
  }
  throw SsoSetupError("SAML2 IdP SSO redirect URL is not configured");
}

std::optional<std::string> SamlHandler::resolve_idp_cert_pem() const {
  const auto& sp_cfg = config_->saml2.saml2_sp_config;
  if (sp_cfg.is_object() && sp_cfg.contains("idp_cert_pem") &&
      sp_cfg["idp_cert_pem"].is_string()) {
    return sp_cfg["idp_cert_pem"].get<std::string>();
  }
  return std::nullopt;
}

std::string SamlHandler::handle_redirect_request(
    pcp::http::SynapseRequest& /*request*/,
    const std::optional<std::string>& client_redirect_url,
    const std::optional<std::string>& ui_auth_session_id) {
  const std::string request_id =
      "id-" + pcp::util::bytes_to_hex(pcp::util::random_bytes(16));
  const std::string issue_instant =
      format_iso8601_utc(static_cast<std::int64_t>(clock_->time()));
  const std::string sp_entity_id = resolve_sp_entity_id();
  const std::string acs_url = resolve_acs_url();
  const std::string idp_sso_url = resolve_idp_sso_url();

  std::ostringstream xml;
  xml << "<samlp:AuthnRequest "
      << "xmlns:samlp=\"urn:oasis:names:tc:SAML:2.0:protocol\" "
      << "xmlns:saml=\"urn:oasis:names:tc:SAML:2.0:assertion\" "
      << "ID=\"" << pcp::http::html_escape(request_id) << "\" "
      << "Version=\"2.0\" "
      << "IssueInstant=\"" << issue_instant << "\" "
      << "Destination=\"" << pcp::http::html_escape(idp_sso_url) << "\" "
      << "ProtocolBinding=\"" << pcp::config::SAML2_BINDING_HTTP_POST << "\" "
      << "AssertionConsumerServiceURL=\"" << pcp::http::html_escape(acs_url) << "\">"
      << "<saml:Issuer>" << pcp::http::html_escape(sp_entity_id) << "</saml:Issuer>"
      << "</samlp:AuthnRequest>";

  const std::vector<std::uint8_t> deflated = raw_deflate_compress(xml.str());
  const std::string saml_request_b64 =
      b64encode_padded(deflated.data(), deflated.size());

  const std::int64_t now_ms = clock_->time_msec();
  const std::int64_t lifetime_ms =
      config_->saml2.saml2_session_lifetime > 0
          ? config_->saml2.saml2_session_lifetime
          : pcp::config::SAML2Config::DEFAULT_SAML_SESSION_LIFETIME_MS;

  {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    outstanding_requests_[request_id] = Saml2SessionData{
        client_redirect_url,
        ui_auth_session_id,
        now_ms + lifetime_ms,
    };
  }

  return add_query_param_to_url(idp_sso_url, "SAMLRequest", saml_request_b64);
}

SamlAuthnResponse SamlHandler::parse_and_validate_saml_response(
    const std::string& saml_response_b64) const {
  const auto raw_bytes = b64decode_ignoring_whitespace(saml_response_b64);
  const std::string xml_str(
      reinterpret_cast<const char*>(raw_bytes.data()), raw_bytes.size());

  SimpleXmlParser parser(xml_str);
  const XmlElement root = parser.parse_document();
  if (root.local_name != "Response") {
    throw std::runtime_error("SAML root element is not <Response>");
  }

  SamlAuthnResponse resp;
  resp.raw_xml = xml_str;
  resp.response_id = root.get_attr("ID").value_or("");
  resp.in_response_to = root.get_attr("InResponseTo");

  if (const XmlElement* issuer_el = root.find_child("Issuer")) {
    resp.issuer = std::string(trim_ascii(issuer_el->text));
  }

  // Проверка статуса ответа SAML.
  if (const XmlElement* status_el = root.find_child("Status")) {
    if (const XmlElement* code_el = status_el->find_child("StatusCode")) {
      resp.status_code = code_el->get_attr("Value").value_or("");
    }
    if (const XmlElement* msg_el = status_el->find_child("StatusMessage")) {
      resp.status_message = std::string(trim_ascii(msg_el->text));
    }
  }
  if (resp.status_code != SAML_STATUS_SUCCESS) {
    throw std::runtime_error(
        "SAML authentication failed with status: " + resp.status_code +
        (resp.status_message.has_value() ? " (" + *resp.status_message + ")" : ""));
  }

  const XmlElement* assertion = root.find_child("Assertion");
  if (!assertion) {
    throw std::runtime_error("SAML Response does not contain an <Assertion>");
  }

  if (resp.issuer.empty()) {
    if (const XmlElement* a_issuer = assertion->find_child("Issuer")) {
      resp.issuer = std::string(trim_ascii(a_issuer->text));
    }
  }

  if (config_->saml2.saml2_idp_entityid.has_value() &&
      !config_->saml2.saml2_idp_entityid->empty() &&
      !resp.issuer.empty() &&
      resp.issuer != *config_->saml2.saml2_idp_entityid) {
    throw std::runtime_error(
        "SAML Issuer mismatch: expected '" + *config_->saml2.saml2_idp_entityid +
        "', got '" + resp.issuer + "'");
  }

  // Извлекаем Subject/NameID и SubjectConfirmationData/@InResponseTo.
  if (const XmlElement* subject = assertion->find_child("Subject")) {
    if (const XmlElement* name_id = subject->find_child("NameID")) {
      const std::string nid(trim_ascii(name_id->text));
      if (!nid.empty()) {
        resp.name_id = nid;
      }
    }
    if (!resp.in_response_to.has_value()) {
      if (const XmlElement* sc = subject->find_child("SubjectConfirmation")) {
        if (const XmlElement* scd = sc->find_child("SubjectConfirmationData")) {
          resp.in_response_to = scd->get_attr("InResponseTo");
        }
      }
    }
  }

  // Проверка временных ограничений и AudienceRestriction в <Conditions>.
  const std::int64_t now_sec = static_cast<std::int64_t>(clock_->time());
  constexpr std::int64_t kSamlClockSkewSec = 60;
  if (const XmlElement* cond = assertion->find_child("Conditions")) {
    resp.not_before = cond->get_attr("NotBefore");
    resp.not_on_or_after = cond->get_attr("NotOnOrAfter");

    if (resp.not_before.has_value()) {
      if (const auto nb = parse_iso8601_utc(*resp.not_before);
          nb.has_value() && now_sec + kSamlClockSkewSec < *nb) {
        throw std::runtime_error("SAML Assertion is not yet valid (NotBefore)");
      }
    }
    if (resp.not_on_or_after.has_value()) {
      if (const auto noa = parse_iso8601_utc(*resp.not_on_or_after);
          noa.has_value() && now_sec - kSamlClockSkewSec >= *noa) {
        throw std::runtime_error("SAML Assertion has expired (NotOnOrAfter)");
      }
    }

    if (const XmlElement* aud_rest = cond->find_child("AudienceRestriction")) {
      if (const XmlElement* aud_el = aud_rest->find_child("Audience")) {
        resp.audience = std::string(trim_ascii(aud_el->text));
        const std::string expected_sp = resolve_sp_entity_id();
        if (!expected_sp.empty() && !resp.audience->empty() &&
            *resp.audience != expected_sp) {
          throw std::runtime_error(
              "SAML Audience mismatch: expected '" + expected_sp +
              "', got '" + *resp.audience + "'");
        }
      }
    }
  }

  // Извлекаем SessionIndex из <AuthnStatement>.
  if (const XmlElement* authn = assertion->find_child("AuthnStatement")) {
    resp.session_index = authn->get_attr("SessionIndex");
  }

  // Извлекаем все атрибуты утверждения (индексируя по FriendlyName и Name).
  for (const XmlElement* attr_stmt : assertion->find_children("AttributeStatement")) {
    for (const XmlElement* attr_el : attr_stmt->find_children("Attribute")) {
      const auto friendly = attr_el->get_attr("FriendlyName");
      const auto name = attr_el->get_attr("Name");
      std::vector<std::string> values;
      for (const XmlElement* val_el : attr_el->find_children("AttributeValue")) {
        values.emplace_back(trim_ascii(val_el->text));
      }
      if (values.empty()) {
        continue;
      }
      if (friendly.has_value() && !friendly->empty()) {
        auto& dst = resp.attributes[*friendly];
        dst.insert(dst.end(), values.begin(), values.end());
      }
      if (name.has_value() && !name->empty() &&
          (!friendly.has_value() || *name != *friendly)) {
        auto& dst = resp.attributes[*name];
        dst.insert(dst.end(), values.begin(), values.end());
      }
    }
  }

  // Проверяем XMLDSig подпись на <Assertion> или <Response>.
  const XmlElement* sig_el = assertion->find_child("Signature");
  if (!sig_el) {
    sig_el = root.find_child("Signature");
  }
  const auto configured_cert = resolve_idp_cert_pem();
  if (sig_el != nullptr) {
    resp.signature_present = true;
    resp.signature_verified =
        verify_saml_xmldsig(*sig_el, xml_str, configured_cert);
    if (!resp.signature_verified) {
      throw std::runtime_error("SAML XMLDSig signature verification failed");
    }
  } else if (configured_cert.has_value() && !configured_cert->empty()) {
    throw std::runtime_error(
        "SAML Response is unsigned, but an IdP signing certificate is configured");
  }

  return resp;
}

std::optional<SsoLoginCompletionResult> SamlHandler::handle_saml_response(
    pcp::http::SynapseRequest& request,
    const std::string& saml_response_b64) {
  SamlAuthnResponse parsed;
  try {
    parsed = parse_and_validate_saml_response(saml_response_b64);
  } catch (const std::exception& e) {
    saml_logger()->warningf("Invalid SAMLResponse: %s", e.what());
    sso_handler_->render_error(
        request, "saml_error", e.what(), pcp::api::HttpStatus::BAD_REQUEST);
    return std::nullopt;
  }

  // Находим и погашаем ожидающий SAML AuthnRequest по InResponseTo.
  std::optional<Saml2SessionData> session_data;
  if (parsed.in_response_to.has_value() && !parsed.in_response_to->empty()) {
    const std::int64_t now_ms = clock_->time_msec();
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    const auto it = outstanding_requests_.find(*parsed.in_response_to);
    if (it != outstanding_requests_.end()) {
      if (now_ms < it->second.expiry_ts_ms) {
        session_data = it->second;
      }
      outstanding_requests_.erase(it);
    }
  }

  if (!session_data.has_value()) {
    // Допускаем IdP-initiated поток только если передан RelayState, иначе отклоняем как истёкший.
    const auto relay_state = get_query_or_form_param(request, "RelayState");
    if (relay_state.has_value() && !relay_state->empty()) {
      Saml2SessionData idp_init;
      idp_init.client_redirect_url = *relay_state;
      session_data = idp_init;
    } else {
      sso_handler_->render_error(
          request,
          "expired_session",
          "Unknown or expired SAML login session.",
          pcp::api::HttpStatus::BAD_REQUEST);
      return std::nullopt;
    }
  }

  // Проверяем attribute_requirements.
  if (!config_->saml2.attribute_requirements.empty() &&
      !check_required_attributes(
          config_->saml2.attribute_requirements, parsed.attributes)) {
    sso_handler_->render_error(
        request,
        "unauthorized",
        "Your SAML account does not satisfy required attributes.",
        pcp::api::HttpStatus::FORBIDDEN);
    return std::nullopt;
  }

  std::string remote_user_id;
  try {
    remote_user_id = mapping_provider_->get_remote_user_id(
        parsed, session_data->client_redirect_url);
  } catch (const MappingException& e) {
    sso_handler_->render_error(
        request, "mapping", e.what(), pcp::api::HttpStatus::INTERNAL_SERVER_ERROR);
    return std::nullopt;
  }

  const auto user_attrs_fn =
      [this, parsed, redirect = session_data->client_redirect_url](int failures) {
        return mapping_provider_->saml_response_to_user_attributes(
            parsed, failures, redirect);
      };

  // Grandfathering для существующих пользователей по saml2_grandfathered_mxid_source_attribute.
  SsoHandler::GrandfatherUserFn grandfather_fn;
  const std::string& gf_attr =
      config_->saml2.saml2_grandfathered_mxid_source_attribute;
  if (!gf_attr.empty()) {
    grandfather_fn = [this, parsed, gf_attr]() -> std::optional<std::string> {
      const auto it = parsed.attributes.find(gf_attr);
      if (it == parsed.attributes.end() || it->second.empty() ||
          it->second.front().empty()) {
        return std::nullopt;
      }
      const std::string localpart =
          pcp::types::map_username_to_mxid_localpart(it->second.front());
      return pcp::types::UserID(localpart, config_->server.server_name).to_string();
    };
  }

  return sso_handler_->handle_sso_callback(
      request,
      std::string(SAML_IDP_ID),
      remote_user_id,
      session_data->client_redirect_url,
      session_data->ui_auth_session_id,
      user_attrs_fn,
      /*enable_registration=*/true,
      parsed.session_index,
      grandfather_fn);
}

std::string SamlHandler::get_metadata_xml() const {
  const std::string entity_id = resolve_sp_entity_id();
  const std::string acs_url = resolve_acs_url();
  std::ostringstream oss;
  oss << "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
      << "<md:EntityDescriptor xmlns:md=\"urn:oasis:names:tc:SAML:2.0:metadata\" "
      << "entityID=\"" << pcp::http::html_escape(entity_id) << "\">\n"
      << "  <md:SPSSODescriptor protocolSupportEnumeration="
      << "\"urn:oasis:names:tc:SAML:2.0:protocol\">\n"
      << "    <md:AssertionConsumerService Binding=\""
      << pcp::config::SAML2_BINDING_HTTP_POST << "\" "
      << "Location=\"" << pcp::http::html_escape(acs_url) << "\" index=\"1\"/>\n"
      << "  </md:SPSSODescriptor>\n"
      << "</md:EntityDescriptor>\n";
  return oss.str();
}

void SamlHandler::expire_sessions() {
  const std::int64_t now_ms = clock_->time_msec();
  std::lock_guard<std::mutex> lock(sessions_mutex_);
  for (auto it = outstanding_requests_.begin();
       it != outstanding_requests_.end();) {
    if (now_ms >= it->second.expiry_ts_ms) {
      it = outstanding_requests_.erase(it);
    } else {
      ++it;
    }
  }
}

std::size_t SamlHandler::outstanding_request_count() const {
  std::lock_guard<std::mutex> lock(sessions_mutex_);
  return outstanding_requests_.size();
}

// ============================================================================
// Часть 3: CAS v2/v3 (cas.py)
// ============================================================================

CasHandler::CasHandler(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<pcp::http::BaseHttpClient> http_client,
    SsoHandler& sso_handler,
    bool register_with_sso)
    : config_(&config),
      http_client_(std::move(http_client)),
      sso_handler_(&sso_handler) {
  cas_server_url_ = strip_trailing_slashes(config.cas.cas_server_url.value_or(""));
  cas_service_url_ = strip_trailing_slashes(
      config.cas.cas_service_url.value_or(config.server.public_baseurl));
  cas_protocol_version_ = config.cas.cas_protocol_version.value_or(2);
  if (register_with_sso && config.cas.cas_enabled) {
    init_counters_for_auth_provider(std::string(CAS_IDP_ID));
  }
}

std::shared_ptr<CasHandler> CasHandler::create(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<pcp::http::BaseHttpClient> http_client,
    SsoHandler& sso_handler,
    bool register_with_sso) {
  auto handler = std::make_shared<CasHandler>(
      config, std::move(http_client), sso_handler, /*register_with_sso=*/false);
  if (register_with_sso && config.cas.cas_enabled) {
    sso_handler.register_identity_provider(handler);
  }
  return handler;
}

std::string CasHandler::build_service_url(
    const std::optional<std::string>& client_redirect_url,
    const std::optional<std::string>& ui_auth_session_id) const {
  std::string url = join_url_path(cas_service_url_, CAS_TICKET_PATH);
  if (ui_auth_session_id.has_value() && !ui_auth_session_id->empty()) {
    url = add_query_param_to_url(url, "session", *ui_auth_session_id);
  } else if (client_redirect_url.has_value() && !client_redirect_url->empty()) {
    url = add_query_param_to_url(url, "redirectUrl", *client_redirect_url);
  }
  return url;
}

std::string CasHandler::handle_redirect_request(
    pcp::http::SynapseRequest& /*request*/,
    const std::optional<std::string>& client_redirect_url,
    const std::optional<std::string>& ui_auth_session_id) {
  if (cas_server_url_.empty()) {
    throw SsoSetupError("CAS server_url is not configured");
  }
  const std::string service_url =
      build_service_url(client_redirect_url, ui_auth_session_id);
  return add_query_param_to_url(cas_server_url_ + "/login", "service", service_url);
}

CasResponse CasHandler::parse_cas_xml_response(std::string_view xml_body) {
  SimpleXmlParser parser(xml_body);
  const XmlElement root = parser.parse_document();
  if (root.local_name != "serviceResponse") {
    throw CasError("CAS response root element is not <serviceResponse>");
  }

  if (const XmlElement* failure = root.find_child("authenticationFailure")) {
    const std::string code = failure->get_attr("code").value_or("UNKNOWN");
    const std::string msg(trim_ascii(failure->text));
    throw CasError("CAS authentication failure (" + code + "): " + msg);
  }

  const XmlElement* success = root.find_child("authenticationSuccess");
  if (!success) {
    throw CasError("CAS response contains neither authenticationSuccess nor authenticationFailure");
  }

  const XmlElement* user_el = success->find_child("user");
  if (!user_el) {
    throw CasError("CAS authenticationSuccess missing <user> element");
  }

  CasResponse resp;
  resp.username = std::string(trim_ascii(user_el->text));
  if (resp.username.empty()) {
    throw CasError("CAS <user> element is empty");
  }

  if (const XmlElement* attrs_el = success->find_child("attributes")) {
    for (const auto& attr_child : attrs_el->children) {
      const std::string val(trim_ascii(attr_child.text));
      resp.attributes[attr_child.local_name].push_back(val);
    }
  }

  return resp;
}

CasResponse CasHandler::validate_ticket(
    const std::string& ticket,
    const std::string& service_url) const {
  if (!http_client_) {
    throw CasError("HTTP client is not configured for CAS ticket validation");
  }
  if (cas_server_url_.empty()) {
    throw CasError("CAS server_url is not configured");
  }

  const std::string validate_path =
      cas_protocol_version_ >= 3 ? "/p3/proxyValidate" : "/proxyValidate";
  const std::string validate_url = cas_server_url_ + validate_path;

  pcp::http::QueryParams args;
  args["ticket"] = {ticket};
  args["service"] = {service_url};

  std::string xml_body;
  try {
    xml_body = http_client_->get_raw(validate_url, args);
  } catch (const std::exception& e) {
    throw CasError("CAS validation HTTP request failed: " + std::string(e.what()));
  }

  return parse_cas_xml_response(xml_body);
}

std::optional<SsoLoginCompletionResult> CasHandler::handle_ticket(
    pcp::http::SynapseRequest& request,
    const std::string& ticket,
    const std::optional<std::string>& client_redirect_url,
    const std::optional<std::string>& ui_auth_session_id) {
  const std::string service_url =
      build_service_url(client_redirect_url, ui_auth_session_id);

  CasResponse cas_resp;
  try {
    cas_resp = validate_ticket(ticket, service_url);
  } catch (const std::exception& e) {
    cas_logger()->warningf("CAS ticket validation failed: %s", e.what());
    sso_handler_->render_error(
        request, "cas_error", e.what(), pcp::api::HttpStatus::UNAUTHORIZED);
    return std::nullopt;
  }

  // Проверка обязательных атрибутов CAS.
  if (!config_->cas.cas_required_attributes.empty() &&
      !check_required_attributes(
          config_->cas.cas_required_attributes, cas_resp.attributes)) {
    cas_logger()->infof(
        "CAS user '%s' failed required_attributes check",
        cas_resp.username.c_str());
    sso_handler_->render_error(
        request,
        "unauthorized",
        "Your CAS account does not satisfy the required attributes.",
        pcp::api::HttpStatus::FORBIDDEN);
    return std::nullopt;
  }

  const std::string remote_user_id = cas_resp.username;

  // Обработка числовых идентификаторов CAS (cas_allow_numeric_ids / cas_numeric_ids_prefix).
  std::string localpart_base =
      pcp::types::map_username_to_mxid_localpart(cas_resp.username);
  if (pcp::types::is_guest_user_id_localpart(localpart_base)) {
    if (!config_->cas.cas_allow_numeric_ids.value_or(false)) {
      sso_handler_->render_error(
          request,
          "invalid_username",
          "Numeric CAS usernames are not allowed.",
          pcp::api::HttpStatus::FORBIDDEN);
      return std::nullopt;
    }
    const std::string prefix = config_->cas.cas_numeric_ids_prefix.value_or("u");
    localpart_base = prefix + localpart_base;
  }

  std::optional<std::string> display_name;
  if (config_->cas.cas_displayname_attribute.has_value() &&
      !config_->cas.cas_displayname_attribute->empty()) {
    const auto it = cas_resp.attributes.find(*config_->cas.cas_displayname_attribute);
    if (it != cas_resp.attributes.end() && !it->second.empty() &&
        !it->second.front().empty()) {
      display_name = it->second.front();
    }
  }

  const auto user_attrs_fn =
      [localpart_base, display_name](int failures) -> UserAttributes {
        UserAttributes attrs;
        attrs.localpart = failures > 0
                              ? localpart_base + std::to_string(failures)
                              : localpart_base;
        attrs.display_name = display_name;
        return attrs;
      };

  // Grandfathering для ранее существовавших локальных пользователей CAS.
  const SsoHandler::GrandfatherUserFn grandfather_fn =
      [this, localpart_base]() -> std::optional<std::string> {
        return pcp::types::UserID(localpart_base, config_->server.server_name)
            .to_string();
      };

  return sso_handler_->handle_sso_callback(
      request,
      std::string(CAS_IDP_ID),
      remote_user_id,
      client_redirect_url,
      ui_auth_session_id,
      user_attrs_fn,
      config_->cas.cas_enable_registration,
      /*auth_provider_session_id=*/std::nullopt,
      grandfather_fn);
}

// ============================================================================
// Часть 4: JWT Login (jwt.py)
// ============================================================================

JwtHandler::JwtHandler(JwtHandlerDependencies deps) : deps_(std::move(deps)) {
  if (deps_.config == nullptr) {
    throw SsoSetupError("JwtHandler requires non-null HomeServerConfig");
  }
  server_name_ = deps_.config->server.server_name;
  jwt_enabled_ = deps_.config->jwt.jwt_enabled;
  jwt_secret_ = deps_.config->jwt.jwt_secret.value_or("");
  jwt_algorithm_ = deps_.config->jwt.jwt_algorithm.value_or("HS256");
  jwt_subject_claim_ = deps_.config->jwt.jwt_subject_claim.value_or("sub");
  jwt_display_name_claim_ = deps_.config->jwt.jwt_display_name_claim;
  jwt_issuer_ = deps_.config->jwt.jwt_issuer;
  jwt_audiences_ = deps_.config->jwt.jwt_audiences;
}

JwtLoginResult JwtHandler::validate_login(const pcp::Json& login_submission) {
  if (!jwt_enabled_) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::FORBIDDEN,
        "JWT login is not enabled on this homeserver",
        pcp::api::Codes::FORBIDDEN);
  }

  if (!login_submission.is_object() ||
      !login_submission.contains("token") ||
      !login_submission["token"].is_string() ||
      login_submission["token"].get<std::string>().empty()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Token field for JWT is missing",
        pcp::api::Codes::FORBIDDEN);
  }

  const std::string token = login_submission["token"].get<std::string>();

  JwtVerifyOptions opts;
  opts.allowed_algorithms = {jwt_algorithm_};
  opts.expected_issuer = jwt_issuer_;
  opts.expected_audiences = jwt_audiences_;
  // Точное поведение PyJWT в synapse/handlers/jwt.py:
  // если audiences не заданы в конфиге, наличие `aud` в токене отклоняется!
  opts.reject_unexpected_audience = !jwt_audiences_.has_value();
  opts.leeway_seconds = JWT_DEFAULT_LEEWAY_SEC;
  if (deps_.clock != nullptr) {
    opts.now_seconds = static_cast<std::int64_t>(deps_.clock->time());
  }

  pcp::Json payload;
  try {
    payload = verify_jwt_with_key(token, jwt_secret_, opts);
  } catch (const JwtExpiredError&) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::FORBIDDEN,
        "JWT expired",
        pcp::api::Codes::FORBIDDEN);
  } catch (const JwtVerificationError& e) {
    jwt_logger()->infof("JWT validation failed: %s", e.what());
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Invalid JWT",
        pcp::api::Codes::FORBIDDEN);
  }

  if (!payload.contains(jwt_subject_claim_) ||
      !payload[jwt_subject_claim_].is_string() ||
      payload[jwt_subject_claim_].get<std::string>().empty()) {
    throw pcp::api::LoginError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Invalid JWT",
        pcp::api::Codes::FORBIDDEN);
  }

  const std::string user_localpart = payload[jwt_subject_claim_].get<std::string>();
  std::optional<std::string> display_name;
  if (jwt_display_name_claim_.has_value() &&
      !jwt_display_name_claim_->empty() &&
      payload.contains(*jwt_display_name_claim_) &&
      payload[*jwt_display_name_claim_].is_string()) {
    display_name = payload[*jwt_display_name_claim_].get<std::string>();
  }

  const pcp::types::UserID candidate_uid(user_localpart, server_name_);
  const std::string candidate_user_id = candidate_uid.to_string();

  // Проверяем существование пользователя без учёта регистра (точное поведение jwt.py).
  std::optional<std::string> existing_user_id;
  if (deps_.check_user_exists_fn) {
    existing_user_id = deps_.check_user_exists_fn(candidate_user_id);
  } else if (deps_.store && deps_.store->registration) {
    const auto users =
        deps_.store->registration->get_users_by_id_case_insensitive(candidate_user_id);
    if (!users.empty()) {
      const auto exact = users.find(candidate_user_id);
      existing_user_id =
          exact != users.end() ? exact->first : users.begin()->first;
    }
  }

  if (existing_user_id.has_value()) {
    return JwtLoginResult{*existing_user_id, display_name, /*newly_registered=*/false};
  }

  // Пользователь не существует — автоматически регистрируем нового пользователя JWT.
  std::string registered_user_id;
  if (deps_.register_user_fn) {
    registered_user_id = deps_.register_user_fn(user_localpart, display_name);
  } else if (deps_.store && deps_.store->registration) {
    deps_.store->registration->register_user(
        candidate_user_id,
        /*password_hash=*/std::nullopt,
        /*was_guest=*/false,
        /*make_guest=*/false,
        /*appservice_id=*/std::nullopt,
        /*create_profile_with_displayname=*/display_name,
        /*admin=*/false,
        /*user_type=*/std::nullopt,
        /*shadow_banned=*/false,
        /*approved=*/true);
    if (deps_.store->profile) {
      deps_.store->profile->create_profile(candidate_uid);
      if (display_name.has_value()) {
        (void)deps_.store->profile->set_profile_displayname(
            candidate_uid, display_name);
      }
    }
    registered_user_id = candidate_user_id;
  } else {
    registered_user_id = candidate_user_id;
  }

  return JwtLoginResult{registered_user_id, display_name, /*newly_registered=*/true};
}

}  // namespace pcp::handlers
