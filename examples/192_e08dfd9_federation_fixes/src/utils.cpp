#include "utils.hpp"

#include "crypto.hpp"

#include <argon2.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <random>

namespace utils {

std::string vec_to_bytes(const std::vector<std::string>& strings) {
  std::string out;
  for (const auto& s : strings) {
    if (!out.empty()) out.push_back('\0');  // join(&0)
    out += s;
  }
  return out;
}

std::vector<std::string> bytes_to_vec(const std::string& bytes) {
  std::vector<std::string> out;
  size_t start = 0;
  while (true) {
    const size_t nul = bytes.find('\0', start);
    if (nul == std::string::npos) {
      out.push_back(bytes.substr(start));
      break;
    }
    out.push_back(bytes.substr(start, nul - start));
    start = nul + 1;
  }
  return out;
}

uint64_t millis_since_unix_epoch() {
  const auto now = std::chrono::system_clock::now();
  return static_cast<uint64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch())
          .count());
}

uint64_t u64_from_bytes(const std::string& bytes) {
  uint64_t number = 0;
  for (const char b : bytes) number = (number << 8) | static_cast<unsigned char>(b);
  return number;
}

std::string increment(const std::optional<std::string>& old) {
  const uint64_t number = (old ? u64_from_bytes(*old) : 0) + 1;
  std::string out(8, '\0');
  for (int i = 0; i < 8; ++i) {
    out[static_cast<size_t>(i)] =
        static_cast<char>((number >> ((7 - i) * 8)) & 0xFF);
  }
  return out;
}

// pub fn random_string(length: usize) -> String — alphanumeric.
// Upstream uses rand::rng() (ChaCha CSPRNG); the C++ translation draws from
// OpenSSL RAND_bytes so access tokens / salts / ids stay unpredictable.
// (A thread-local MT19937 here would leak its state through its outputs.)
std::string random_string(size_t length) {
  static const char* kAlphabet =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const size_t alphabet_len = std::strlen(kAlphabet);  // 62
  std::string rnd(length, '\0');
  if (RAND_bytes(reinterpret_cast<unsigned char*>(rnd.data()),
                 static_cast<int>(length)) != 1) {
    // Extremely unlikely; fall back to std::random_device.
    std::random_device rd;
    for (auto& byte : rnd) byte = static_cast<char>(rd());
  }
  std::string out;
  out.reserve(length);
  for (size_t i = 0; i < length; ++i) {
    out.push_back(kAlphabet[static_cast<unsigned char>(rnd[i]) % alphabet_len]);
  }
  return out;
}

/// Calculate a new hash for the given password.
/// pub fn calculate_hash(password: &str) -> Result<String, argon2::Error>
/// Config { variant: Variant::Argon2id, ..Default::default() } — i.e.
/// m=4096 KiB, t=2, p=1, hash_len=32, salt as given (32 random chars).
std::optional<std::string> calculate_hash(const std::string& password) {
  const uint32_t t_cost = 2;
  const uint32_t m_cost = 1 << 12;  // KiB
  const uint32_t lanes = 1;
  const std::string salt = random_string(32);

  size_t encoded_len = argon2_encodedlen(t_cost, m_cost, lanes,
                                         static_cast<const uint32_t>(salt.size()),
                                         32, Argon2_id);
  std::string encoded(encoded_len, '\0');

  const int rc = argon2id_hash_encoded(
      t_cost, m_cost, lanes,
      password.data(), password.size(),
      salt.data(), salt.size(),
      32,                      // hash length
      encoded.data(), encoded.size());
  if (rc != ARGON2_OK) return std::nullopt;

  // Trim trailing NUL padding from the fixed-size buffer.
  encoded.resize(std::strlen(encoded.c_str()));
  return encoded;
}

}  // namespace utils

// Returns a versioned keypair blob (NEW in dd749b8ae, utils.rs):
// random_string(8) + 0xff + 32-byte Ed25519 secret from a CSPRNG.
// The prefix is the key *version* label used in "ed25519:<version>" key ids.
std::string utils::generate_keypair() {
  std::string value = random_string(8);
  value.push_back(static_cast<char>(0xff));
  value += crypto::ed25519_generate_seed();
  return value;
}

