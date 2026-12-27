#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <array>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::util {

namespace {

constexpr std::array<char, 16> kHexChars = {
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
};

// Непустой фиктивный байт, чтобы никогда не передавать nullptr в OpenSSL для пустых буферов.
constexpr std::uint8_t kEmptySentinel = 0;

template <std::size_t DigestLen>
std::array<std::uint8_t, DigestLen> compute_evp_digest(
    const EVP_MD* md, const std::uint8_t* data, std::size_t len) {
  std::array<std::uint8_t, DigestLen> out{};
  unsigned int out_len = 0;
  const std::uint8_t* safe_data = (len == 0 || data == nullptr) ? &kEmptySentinel : data;
  if (EVP_Digest(safe_data, len, out.data(), &out_len, md, nullptr) != 1 ||
      out_len != DigestLen) {
    throw std::runtime_error("OpenSSL EVP_Digest failed");
  }
  return out;
}

template <std::size_t DigestLen>
std::array<std::uint8_t, DigestLen> compute_hmac(
    const EVP_MD* md,
    const std::uint8_t* key,
    std::size_t key_len,
    const std::uint8_t* data,
    std::size_t data_len) {
  if (key_len > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    throw std::length_error("HMAC key length exceeds OpenSSL limit");
  }
  std::array<std::uint8_t, DigestLen> out{};
  unsigned int out_len = 0;
  const std::uint8_t* safe_key = (key_len == 0 || key == nullptr) ? &kEmptySentinel : key;
  const std::uint8_t* safe_data = (data_len == 0 || data == nullptr) ? &kEmptySentinel : data;
  if (HMAC(md,
           safe_key,
           static_cast<int>(key_len),
           safe_data,
           data_len,
           out.data(),
           &out_len) == nullptr ||
      out_len != DigestLen) {
    throw std::runtime_error("OpenSSL HMAC computation failed");
  }
  return out;
}

}  // namespace

std::string bytes_to_hex(const std::uint8_t* data, std::size_t len) {
  std::string out;
  out.reserve(len * 2);
  for (std::size_t i = 0; i < len; ++i) {
    out.push_back(kHexChars[(data[i] >> 4) & 0x0Fu]);
    out.push_back(kHexChars[data[i] & 0x0Fu]);
  }
  return out;
}

std::string bytes_to_hex(const std::vector<std::uint8_t>& data) {
  return bytes_to_hex(data.data(), data.size());
}

std::array<std::uint8_t, SHA256_DIGEST_LEN> sha256_bytes(
    const std::uint8_t* data, std::size_t len) {
  return compute_evp_digest<SHA256_DIGEST_LEN>(EVP_sha256(), data, len);
}

std::array<std::uint8_t, SHA256_DIGEST_LEN> sha256_bytes(std::string_view data) {
  return sha256_bytes(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

std::array<std::uint8_t, SHA256_DIGEST_LEN> sha256_bytes(
    const std::vector<std::uint8_t>& data) {
  return sha256_bytes(data.data(), data.size());
}

std::string sha256_hex(const std::uint8_t* data, std::size_t len) {
  const auto digest = sha256_bytes(data, len);
  return bytes_to_hex(digest.data(), digest.size());
}

std::string sha256_hex(std::string_view data) {
  return sha256_hex(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

std::string sha256_hex(const std::vector<std::uint8_t>& data) {
  return sha256_hex(data.data(), data.size());
}

std::string sha256_b64(const std::uint8_t* data, std::size_t len) {
  const auto digest = sha256_bytes(data, len);
  return b64encode_unpadded(digest.data(), digest.size());
}

std::string sha256_b64(std::string_view data) {
  return sha256_b64(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

std::string sha256_b64(const std::vector<std::uint8_t>& data) {
  return sha256_b64(data.data(), data.size());
}

std::array<std::uint8_t, SHA512_DIGEST_LEN> sha512_bytes(
    const std::uint8_t* data, std::size_t len) {
  return compute_evp_digest<SHA512_DIGEST_LEN>(EVP_sha512(), data, len);
}

std::array<std::uint8_t, SHA512_DIGEST_LEN> sha512_bytes(std::string_view data) {
  return sha512_bytes(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

std::array<std::uint8_t, SHA512_DIGEST_LEN> sha512_bytes(
    const std::vector<std::uint8_t>& data) {
  return sha512_bytes(data.data(), data.size());
}

std::string sha512_hex(const std::uint8_t* data, std::size_t len) {
  const auto digest = sha512_bytes(data, len);
  return bytes_to_hex(digest.data(), digest.size());
}

std::string sha512_hex(std::string_view data) {
  return sha512_hex(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

std::string sha512_hex(const std::vector<std::uint8_t>& data) {
  return sha512_hex(data.data(), data.size());
}

std::array<std::uint8_t, SHA256_DIGEST_LEN> hmac_sha256_bytes(
    const std::uint8_t* key,
    std::size_t key_len,
    const std::uint8_t* data,
    std::size_t data_len) {
  return compute_hmac<SHA256_DIGEST_LEN>(EVP_sha256(), key, key_len, data, data_len);
}

std::array<std::uint8_t, SHA256_DIGEST_LEN> hmac_sha256_bytes(
    std::string_view key, std::string_view data) {
  return hmac_sha256_bytes(
      reinterpret_cast<const std::uint8_t*>(key.data()),
      key.size(),
      reinterpret_cast<const std::uint8_t*>(data.data()),
      data.size());
}

std::array<std::uint8_t, SHA256_DIGEST_LEN> hmac_sha256_bytes(
    const std::vector<std::uint8_t>& key, const std::vector<std::uint8_t>& data) {
  return hmac_sha256_bytes(key.data(), key.size(), data.data(), data.size());
}

std::string hmac_sha256_hex(std::string_view key, std::string_view data) {
  const auto mac = hmac_sha256_bytes(key, data);
  return bytes_to_hex(mac.data(), mac.size());
}

std::array<std::uint8_t, SHA1_DIGEST_LEN> hmac_sha1_bytes(
    const std::uint8_t* key,
    std::size_t key_len,
    const std::uint8_t* data,
    std::size_t data_len) {
  return compute_hmac<SHA1_DIGEST_LEN>(EVP_sha1(), key, key_len, data, data_len);
}

std::array<std::uint8_t, SHA1_DIGEST_LEN> hmac_sha1_bytes(
    std::string_view key, std::string_view data) {
  return hmac_sha1_bytes(
      reinterpret_cast<const std::uint8_t*>(key.data()),
      key.size(),
      reinterpret_cast<const std::uint8_t*>(data.data()),
      data.size());
}

std::array<std::uint8_t, SHA1_DIGEST_LEN> hmac_sha1_bytes(
    const std::vector<std::uint8_t>& key, const std::vector<std::uint8_t>& data) {
  return hmac_sha1_bytes(key.data(), key.size(), data.data(), data.size());
}

std::string hmac_sha1_hex(std::string_view key, std::string_view data) {
  const auto mac = hmac_sha1_bytes(key, data);
  return bytes_to_hex(mac.data(), mac.size());
}

std::string sha256_and_url_safe_base64(std::string_view input_text) {
  const auto digest = sha256_bytes(input_text);
  return b64encode_urlsafe_unpadded(digest.data(), digest.size());
}

bool constant_time_compare(
    const std::uint8_t* a,
    std::size_t a_len,
    const std::uint8_t* b,
    std::size_t b_len) noexcept {
  if (a_len != b_len) {
    return false;
  }
  if (a_len == 0) {
    return true;
  }
  if (a == nullptr || b == nullptr) {
    return false;
  }
  return CRYPTO_memcmp(a, b, a_len) == 0;
}

bool constant_time_compare(std::string_view a, std::string_view b) noexcept {
  return constant_time_compare(
      reinterpret_cast<const std::uint8_t*>(a.data()),
      a.size(),
      reinterpret_cast<const std::uint8_t*>(b.data()),
      b.size());
}

bool constant_time_compare(
    const std::vector<std::uint8_t>& a, const std::vector<std::uint8_t>& b) noexcept {
  return constant_time_compare(a.data(), a.size(), b.data(), b.size());
}

Sha256Hasher::Sha256Hasher() : ctx_(EVP_MD_CTX_new()) {
  if (ctx_ == nullptr) {
    throw std::runtime_error("EVP_MD_CTX_new failed");
  }
  if (EVP_DigestInit_ex(ctx_, EVP_sha256(), nullptr) != 1) {
    EVP_MD_CTX_free(ctx_);
    ctx_ = nullptr;
    throw std::runtime_error("EVP_DigestInit_ex(SHA-256) failed");
  }
}

Sha256Hasher::~Sha256Hasher() {
  if (ctx_ != nullptr) {
    EVP_MD_CTX_free(ctx_);
    ctx_ = nullptr;
  }
}

Sha256Hasher::Sha256Hasher(Sha256Hasher&& other) noexcept
    : ctx_(std::exchange(other.ctx_, nullptr)),
      finalized_(std::exchange(other.finalized_, true)) {}

Sha256Hasher& Sha256Hasher::operator=(Sha256Hasher&& other) noexcept {
  if (this != &other) {
    if (ctx_ != nullptr) {
      EVP_MD_CTX_free(ctx_);
    }
    ctx_ = std::exchange(other.ctx_, nullptr);
    finalized_ = std::exchange(other.finalized_, true);
  }
  return *this;
}

void Sha256Hasher::update(const std::uint8_t* data, std::size_t len) {
  if (ctx_ == nullptr || finalized_) {
    throw std::logic_error("Sha256Hasher cannot be updated after finalization");
  }
  if (len == 0) {
    return;
  }
  if (data == nullptr) {
    throw std::invalid_argument("Null input buffer with non-zero length");
  }
  if (EVP_DigestUpdate(ctx_, data, len) != 1) {
    throw std::runtime_error("EVP_DigestUpdate(SHA-256) failed");
  }
}

void Sha256Hasher::update(std::string_view data) {
  update(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

void Sha256Hasher::update(const std::vector<std::uint8_t>& data) {
  update(data.data(), data.size());
}

std::array<std::uint8_t, SHA256_DIGEST_LEN> Sha256Hasher::finalize_bytes() {
  if (ctx_ == nullptr || finalized_) {
    throw std::logic_error("Sha256Hasher already finalized");
  }
  std::array<std::uint8_t, SHA256_DIGEST_LEN> out{};
  unsigned int out_len = 0;
  finalized_ = true;
  if (EVP_DigestFinal_ex(ctx_, out.data(), &out_len) != 1 || out_len != SHA256_DIGEST_LEN) {
    throw std::runtime_error("EVP_DigestFinal_ex(SHA-256) failed");
  }
  return out;
}

std::string Sha256Hasher::finalize_hex() {
  const auto digest = finalize_bytes();
  return bytes_to_hex(digest.data(), digest.size());
}

std::string Sha256Hasher::finalize_urlsafe_b64() {
  const auto digest = finalize_bytes();
  return b64encode_urlsafe_unpadded(digest.data(), digest.size());
}

Sha512Hasher::Sha512Hasher() : ctx_(EVP_MD_CTX_new()) {
  if (ctx_ == nullptr) {
    throw std::runtime_error("EVP_MD_CTX_new failed");
  }
  if (EVP_DigestInit_ex(ctx_, EVP_sha512(), nullptr) != 1) {
    EVP_MD_CTX_free(ctx_);
    ctx_ = nullptr;
    throw std::runtime_error("EVP_DigestInit_ex(SHA-512) failed");
  }
}

Sha512Hasher::~Sha512Hasher() {
  if (ctx_ != nullptr) {
    EVP_MD_CTX_free(ctx_);
    ctx_ = nullptr;
  }
}

Sha512Hasher::Sha512Hasher(Sha512Hasher&& other) noexcept
    : ctx_(std::exchange(other.ctx_, nullptr)),
      finalized_(std::exchange(other.finalized_, true)) {}

Sha512Hasher& Sha512Hasher::operator=(Sha512Hasher&& other) noexcept {
  if (this != &other) {
    if (ctx_ != nullptr) {
      EVP_MD_CTX_free(ctx_);
    }
    ctx_ = std::exchange(other.ctx_, nullptr);
    finalized_ = std::exchange(other.finalized_, true);
  }
  return *this;
}

void Sha512Hasher::update(const std::uint8_t* data, std::size_t len) {
  if (ctx_ == nullptr || finalized_) {
    throw std::logic_error("Sha512Hasher cannot be updated after finalization");
  }
  if (len == 0) {
    return;
  }
  if (data == nullptr) {
    throw std::invalid_argument("Null input buffer with non-zero length");
  }
  if (EVP_DigestUpdate(ctx_, data, len) != 1) {
    throw std::runtime_error("EVP_DigestUpdate(SHA-512) failed");
  }
}

void Sha512Hasher::update(std::string_view data) {
  update(reinterpret_cast<const std::uint8_t*>(data.data()), data.size());
}

void Sha512Hasher::update(const std::vector<std::uint8_t>& data) {
  update(data.data(), data.size());
}

std::array<std::uint8_t, SHA512_DIGEST_LEN> Sha512Hasher::finalize_bytes() {
  if (ctx_ == nullptr || finalized_) {
    throw std::logic_error("Sha512Hasher already finalized");
  }
  std::array<std::uint8_t, SHA512_DIGEST_LEN> out{};
  unsigned int out_len = 0;
  finalized_ = true;
  if (EVP_DigestFinal_ex(ctx_, out.data(), &out_len) != 1 || out_len != SHA512_DIGEST_LEN) {
    throw std::runtime_error("EVP_DigestFinal_ex(SHA-512) failed");
  }
  return out;
}

std::string Sha512Hasher::finalize_hex() {
  const auto digest = finalize_bytes();
  return bytes_to_hex(digest.data(), digest.size());
}

}  // namespace pcp::util
