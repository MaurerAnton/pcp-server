#pragma once

#include "pcp/pch.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

// Предварительное объявление контекста OpenSSL EVP для облегчения заголовочного файла.
struct evp_md_ctx_st;

namespace pcp::util {

inline constexpr std::size_t SHA1_DIGEST_LEN = 20;
inline constexpr std::size_t SHA256_DIGEST_LEN = 32;
inline constexpr std::size_t SHA512_DIGEST_LEN = 64;

// Преобразует буфер байтов в шестнадцатеричную строку в нижнем регистре.
std::string bytes_to_hex(const std::uint8_t* data, std::size_t len);
std::string bytes_to_hex(const std::vector<std::uint8_t>& data);

// Вычисление SHA-256 через OpenSSL EVP.
std::array<std::uint8_t, SHA256_DIGEST_LEN> sha256_bytes(
    const std::uint8_t* data, std::size_t len);
std::array<std::uint8_t, SHA256_DIGEST_LEN> sha256_bytes(std::string_view data);
std::array<std::uint8_t, SHA256_DIGEST_LEN> sha256_bytes(
    const std::vector<std::uint8_t>& data);

std::string sha256_hex(const std::uint8_t* data, std::size_t len);
std::string sha256_hex(std::string_view data);
std::string sha256_hex(const std::vector<std::uint8_t>& data);

// SHA-256 в стандартном unpadded Base64 (используется в Matrix для хешей событий).
std::string sha256_b64(const std::uint8_t* data, std::size_t len);
std::string sha256_b64(std::string_view data);
std::string sha256_b64(const std::vector<std::uint8_t>& data);

// Вычисление SHA-512 через OpenSSL EVP.
std::array<std::uint8_t, SHA512_DIGEST_LEN> sha512_bytes(
    const std::uint8_t* data, std::size_t len);
std::array<std::uint8_t, SHA512_DIGEST_LEN> sha512_bytes(std::string_view data);
std::array<std::uint8_t, SHA512_DIGEST_LEN> sha512_bytes(
    const std::vector<std::uint8_t>& data);

std::string sha512_hex(const std::uint8_t* data, std::size_t len);
std::string sha512_hex(std::string_view data);
std::string sha512_hex(const std::vector<std::uint8_t>& data);

// Вычисление HMAC-SHA256 через OpenSSL.
std::array<std::uint8_t, SHA256_DIGEST_LEN> hmac_sha256_bytes(
    const std::uint8_t* key,
    std::size_t key_len,
    const std::uint8_t* data,
    std::size_t data_len);
std::array<std::uint8_t, SHA256_DIGEST_LEN> hmac_sha256_bytes(
    std::string_view key, std::string_view data);
std::array<std::uint8_t, SHA256_DIGEST_LEN> hmac_sha256_bytes(
    const std::vector<std::uint8_t>& key, const std::vector<std::uint8_t>& data);

std::string hmac_sha256_hex(std::string_view key, std::string_view data);

// Вычисление HMAC-SHA1 через OpenSSL.
std::array<std::uint8_t, SHA1_DIGEST_LEN> hmac_sha1_bytes(
    const std::uint8_t* key,
    std::size_t key_len,
    const std::uint8_t* data,
    std::size_t data_len);
std::array<std::uint8_t, SHA1_DIGEST_LEN> hmac_sha1_bytes(
    std::string_view key, std::string_view data);
std::array<std::uint8_t, SHA1_DIGEST_LEN> hmac_sha1_bytes(
    const std::vector<std::uint8_t>& key, const std::vector<std::uint8_t>& data);

std::string hmac_sha1_hex(std::string_view key, std::string_view data);

// Вычисляет SHA-256 от входной UTF-8 строки и кодирует дайджест в URL-safe unpadded Base64.
// Прямой перевод synapse.util.hash.sha256_and_url_safe_base64.
std::string sha256_and_url_safe_base64(std::string_view input_text);

// Сравнение буферов за постоянное время (OpenSSL CRYPTO_memcmp) для защиты от timing-атак.
bool constant_time_compare(
    const std::uint8_t* a,
    std::size_t a_len,
    const std::uint8_t* b,
    std::size_t b_len) noexcept;
bool constant_time_compare(std::string_view a, std::string_view b) noexcept;
bool constant_time_compare(
    const std::vector<std::uint8_t>& a, const std::vector<std::uint8_t>& b) noexcept;

// Потоковый инкрементальный вычислитель SHA-256 поверх OpenSSL EVP_MD_CTX.
class Sha256Hasher {
 public:
  Sha256Hasher();
  ~Sha256Hasher();

  Sha256Hasher(const Sha256Hasher&) = delete;
  Sha256Hasher& operator=(const Sha256Hasher&) = delete;
  Sha256Hasher(Sha256Hasher&& other) noexcept;
  Sha256Hasher& operator=(Sha256Hasher&& other) noexcept;

  void update(const std::uint8_t* data, std::size_t len);
  void update(std::string_view data);
  void update(const std::vector<std::uint8_t>& data);

  std::array<std::uint8_t, SHA256_DIGEST_LEN> finalize_bytes();
  std::string finalize_hex();
  std::string finalize_urlsafe_b64();

 private:
  ::evp_md_ctx_st* ctx_ = nullptr;
  bool finalized_ = false;
};

// Потоковый инкрементальный вычислитель SHA-512 поверх OpenSSL EVP_MD_CTX.
class Sha512Hasher {
 public:
  Sha512Hasher();
  ~Sha512Hasher();

  Sha512Hasher(const Sha512Hasher&) = delete;
  Sha512Hasher& operator=(const Sha512Hasher&) = delete;
  Sha512Hasher(Sha512Hasher&& other) noexcept;
  Sha512Hasher& operator=(Sha512Hasher&& other) noexcept;

  void update(const std::uint8_t* data, std::size_t len);
  void update(std::string_view data);
  void update(const std::vector<std::uint8_t>& data);

  std::array<std::uint8_t, SHA512_DIGEST_LEN> finalize_bytes();
  std::string finalize_hex();

 private:
  ::evp_md_ctx_st* ctx_ = nullptr;
  bool finalized_ = false;
};

}  // namespace pcp::util
