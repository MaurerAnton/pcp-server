#include "pcp/crypto/event_signing.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"

#include <openssl/crypto.h>
#include <openssl/evp.h>

#include <algorithm>
#include <cstring>
#include <fstream>
#include <memory>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::crypto {

namespace {

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};

struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};

constexpr std::uint8_t kEmptyMessageSentinel = 0;

std::shared_ptr<pcp::logging::Logger> event_signing_logger() {
  return pcp::logging::get_logger("synapse.crypto.event_signing");
}

std::string trim_ascii_whitespace(std::string_view s) {
  while (!s.empty() &&
         (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' ||
          s.front() == '\n' || s.front() == '\f' || s.front() == '\v')) {
    s.remove_prefix(1);
  }
  while (!s.empty() &&
         (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' ||
          s.back() == '\n' || s.back() == '\f' || s.back() == '\v')) {
    s.remove_suffix(1);
  }
  return std::string(s);
}

std::vector<std::string> split_ascii_whitespace(std::string_view s) {
  std::vector<std::string> tokens;
  std::istringstream iss{std::string(s)};
  std::string token;
  while (iss >> token) {
    tokens.push_back(std::move(token));
  }
  return tokens;
}

// Вычисляет 32-байтный публичный ключ Ed25519 из 32-байтного seed через OpenSSL 3 EVP.
std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> derive_ed25519_public_key_from_seed(
    const std::array<std::uint8_t, ED25519_SEED_LEN>& seed) {
  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
      EVP_PKEY_new_raw_private_key(
          EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
  if (!pkey) {
    throw SigningKeyError("OpenSSL EVP_PKEY_new_raw_private_key(ED25519) failed");
  }

  std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> pub{};
  std::size_t pub_len = pub.size();
  if (EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &pub_len) != 1 ||
      pub_len != ED25519_PUBLIC_KEY_LEN) {
    throw SigningKeyError("OpenSSL EVP_PKEY_get_raw_public_key(ED25519) failed");
  }
  return pub;
}

// Проверяет, что заголовок Authorization состоит исключительно из печатных ASCII (0x20..0x7E)
// без табуляции и управляющих символов (соответствует HeaderValue + проверке в signing.rs).
bool is_valid_x_matrix_header(std::string_view header) noexcept {
  for (const char ch : header) {
    const auto b = static_cast<unsigned char>(ch);
    if (b < 0x20U || b > 0x7EU) {
      return false;
    }
  }
  return true;
}

// Возвращает человекочитаемое имя типа JSON для диагностических сообщений check_event_content_hash.
std::string_view json_type_name(const pcp::Json& value) noexcept {
  switch (value.type()) {
    case pcp::Json::value_t::null:
      return "null";
    case pcp::Json::value_t::object:
      return "object";
    case pcp::Json::value_t::array:
      return "array";
    case pcp::Json::value_t::string:
      return "string";
    case pcp::Json::value_t::boolean:
      return "boolean";
    case pcp::Json::value_t::number_integer:
    case pcp::Json::value_t::number_unsigned:
      return "integer";
    case pcp::Json::value_t::number_float:
      return "float";
    case pcp::Json::value_t::binary:
      return "binary";
    case pcp::Json::value_t::discarded:
      return "discarded";
  }
  return "unknown";
}

// Разбирает key_id формата "<algorithm>:<version>" на пару (algorithm, version).
std::pair<std::string_view, std::string_view> split_key_id(std::string_view key_id) {
  const std::size_t colon = key_id.find(':');
  if (colon == std::string_view::npos) {
    throw std::invalid_argument("Invalid key_id '" + std::string(key_id) + "'");
  }
  return {key_id.substr(0, colon), key_id.substr(colon + 1)};
}

}  // namespace

// ============================================================================
// SigningError
// ============================================================================

std::string SigningError::default_message(SigningErrorCode code) {
  switch (code) {
    case SigningErrorCode::NoDestination:
      return "Exactly one of the arguments destination and destination_is must be a nonempty string.";
    case SigningErrorCode::InvalidHeader:
      return "not a valid header value";
  }
  return "signing error";
}

SigningError::SigningError(SigningErrorCode code)
    : std::runtime_error(default_message(code)), code_(code) {}

SigningError::SigningError(SigningErrorCode code, const std::string& message)
    : std::runtime_error(message), code_(code) {}

// ============================================================================
// VerifyKey
// ============================================================================

bool VerifyKey::verify_bytes(const std::uint8_t* message,
                             std::size_t message_len,
                             const std::uint8_t* signature,
                             std::size_t signature_len) const noexcept {
  if (algorithm != ED25519_ALGORITHM || signature == nullptr ||
      signature_len != ED25519_SIGNATURE_LEN) {
    return false;
  }

  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
      EVP_PKEY_new_raw_public_key(
          EVP_PKEY_ED25519, nullptr, public_key.data(), public_key.size()));
  if (!pkey) {
    return false;
  }

  std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> md_ctx(EVP_MD_CTX_new());
  if (!md_ctx) {
    return false;
  }

  if (EVP_DigestVerifyInit(md_ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
    return false;
  }

  const std::uint8_t* safe_msg =
      (message == nullptr || message_len == 0) ? &kEmptyMessageSentinel : message;
  return EVP_DigestVerify(
             md_ctx.get(), signature, signature_len, safe_msg, message_len) == 1;
}

bool VerifyKey::verify_bytes(std::span<const std::uint8_t> message,
                             std::span<const std::uint8_t> signature) const noexcept {
  return verify_bytes(message.data(), message.size(), signature.data(), signature.size());
}

bool VerifyKey::verify_bytes(std::string_view message,
                             std::span<const std::uint8_t> signature) const noexcept {
  return verify_bytes(
      reinterpret_cast<const std::uint8_t*>(message.data()),
      message.size(),
      signature.data(),
      signature.size());
}

bool VerifyKey::verify_bytes(std::string_view message,
                             std::string_view signature_b64) const noexcept {
  try {
    const std::vector<std::uint8_t> sig = pcp::util::b64decode_unpadded(signature_b64);
    return verify_bytes(
        reinterpret_cast<const std::uint8_t*>(message.data()),
        message.size(),
        sig.data(),
        sig.size());
  } catch (...) {
    return false;
  }
}

std::string VerifyKey::to_base64() const {
  return pcp::util::b64encode_unpadded(public_key.data(), public_key.size());
}

VerifyKey VerifyKey::from_bytes(std::string_view key_id,
                                std::span<const std::uint8_t> pubkey_bytes) {
  const auto [alg_sv, ver_sv] = split_key_id(key_id);
  return from_bytes(alg_sv, ver_sv, pubkey_bytes);
}

VerifyKey VerifyKey::from_bytes(std::string_view algorithm_in,
                                std::string_view version_in,
                                std::span<const std::uint8_t> pubkey_bytes) {
  if (algorithm_in != ED25519_ALGORITHM) {
    throw std::invalid_argument(
        "Unsupported algorithm '" + std::string(algorithm_in) + "'");
  }
  if (version_in.empty()) {
    throw std::invalid_argument("Verify key version must not be empty");
  }
  if (pubkey_bytes.size() != ED25519_PUBLIC_KEY_LEN) {
    throw std::invalid_argument(
        "Invalid Ed25519 verify key length: expected 32 bytes, got " +
        std::to_string(pubkey_bytes.size()));
  }

  // Валидируем сырые байты публичного ключа через OpenSSL 3 EVP.
  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
      EVP_PKEY_new_raw_public_key(
          EVP_PKEY_ED25519, nullptr, pubkey_bytes.data(), pubkey_bytes.size()));
  if (!pkey) {
    throw std::invalid_argument("Invalid Ed25519 public key bytes");
  }

  VerifyKey out;
  out.algorithm = std::string(algorithm_in);
  out.version = std::string(version_in);
  std::memcpy(out.public_key.data(), pubkey_bytes.data(), ED25519_PUBLIC_KEY_LEN);
  return out;
}

VerifyKey VerifyKey::from_base64(std::string_view key_id,
                                 std::string_view key_b64) {
  const auto [alg_sv, ver_sv] = split_key_id(key_id);
  return from_base64(alg_sv, ver_sv, key_b64);
}

VerifyKey VerifyKey::from_base64(std::string_view algorithm_in,
                                 std::string_view version_in,
                                 std::string_view key_b64) {
  const std::vector<std::uint8_t> decoded = pcp::util::b64decode_unpadded(key_b64);
  return from_bytes(
      algorithm_in,
      version_in,
      std::span<const std::uint8_t>(decoded.data(), decoded.size()));
}

VerifyKey VerifyKey::from_config(const pcp::config::VerifyKey& cfg_key) {
  return from_bytes(
      cfg_key.alg,
      cfg_key.version,
      std::span<const std::uint8_t>(cfg_key.key_bytes.data(), cfg_key.key_bytes.size()));
}

pcp::config::VerifyKey VerifyKey::to_config() const {
  pcp::config::VerifyKey out;
  out.alg = algorithm;
  out.version = version;
  out.key_bytes = public_key;
  return out;
}

// ============================================================================
// SigningKey
// ============================================================================

SigningKey::SigningKey(SigningKey&& other) noexcept
    : algorithm(std::move(other.algorithm)),
      version(std::move(other.version)),
      seed(other.seed),
      public_key(other.public_key) {
  OPENSSL_cleanse(other.seed.data(), other.seed.size());
}

SigningKey& SigningKey::operator=(SigningKey&& other) noexcept {
  if (this != &other) {
    OPENSSL_cleanse(seed.data(), seed.size());
    algorithm = std::move(other.algorithm);
    version = std::move(other.version);
    seed = other.seed;
    public_key = other.public_key;
    OPENSSL_cleanse(other.seed.data(), other.seed.size());
  }
  return *this;
}

SigningKey::~SigningKey() noexcept {
  OPENSSL_cleanse(seed.data(), seed.size());
}

VerifyKey SigningKey::verify_key() const {
  return VerifyKey{algorithm, version, public_key};
}

std::string SigningKey::seed_base64() const {
  return pcp::util::b64encode_unpadded(seed.data(), seed.size());
}

std::array<std::uint8_t, ED25519_SIGNATURE_LEN> SigningKey::sign_bytes(
    const std::uint8_t* message,
    std::size_t message_len) const {
  if (algorithm != ED25519_ALGORITHM) {
    throw std::invalid_argument("Unsupported signing algorithm: " + algorithm);
  }

  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
      EVP_PKEY_new_raw_private_key(
          EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
  if (!pkey) {
    throw std::runtime_error("OpenSSL EVP_PKEY_new_raw_private_key(ED25519) failed");
  }

  std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> md_ctx(EVP_MD_CTX_new());
  if (!md_ctx) {
    throw std::runtime_error("OpenSSL EVP_MD_CTX_new failed");
  }

  if (EVP_DigestSignInit(md_ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
    throw std::runtime_error("OpenSSL EVP_DigestSignInit(ED25519) failed");
  }

  std::array<std::uint8_t, ED25519_SIGNATURE_LEN> sig{};
  std::size_t sig_len = sig.size();
  const std::uint8_t* safe_msg =
      (message == nullptr || message_len == 0) ? &kEmptyMessageSentinel : message;
  if (EVP_DigestSign(md_ctx.get(), sig.data(), &sig_len, safe_msg, message_len) != 1 ||
      sig_len != ED25519_SIGNATURE_LEN) {
    throw std::runtime_error("OpenSSL EVP_DigestSign(ED25519) failed");
  }

  return sig;
}

std::array<std::uint8_t, ED25519_SIGNATURE_LEN> SigningKey::sign_bytes(
    std::span<const std::uint8_t> message) const {
  return sign_bytes(message.data(), message.size());
}

std::array<std::uint8_t, ED25519_SIGNATURE_LEN> SigningKey::sign_bytes(
    std::string_view message) const {
  return sign_bytes(
      reinterpret_cast<const std::uint8_t*>(message.data()), message.size());
}

std::string SigningKey::sign_bytes_base64(
    std::span<const std::uint8_t> message) const {
  const auto sig = sign_bytes(message);
  return pcp::util::b64encode_unpadded(sig.data(), sig.size());
}

std::string SigningKey::sign_bytes_base64(std::string_view message) const {
  const auto sig = sign_bytes(message);
  return pcp::util::b64encode_unpadded(sig.data(), sig.size());
}

std::string SigningKey::to_synapse_key_file_line() const {
  return algorithm + " " + version + " " + seed_base64();
}

SigningKey SigningKey::generate(std::string version_in) {
  if (version_in.empty()) {
    throw std::invalid_argument("Signing key version must not be empty");
  }

  std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> ctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
  if (!ctx) {
    throw std::runtime_error("OpenSSL EVP_PKEY_CTX_new_id(ED25519) failed");
  }
  if (EVP_PKEY_keygen_init(ctx.get()) != 1) {
    throw std::runtime_error("OpenSSL EVP_PKEY_keygen_init(ED25519) failed");
  }

  EVP_PKEY* raw_pkey = nullptr;
  if (EVP_PKEY_keygen(ctx.get(), &raw_pkey) != 1 || raw_pkey == nullptr) {
    throw std::runtime_error("OpenSSL EVP_PKEY_keygen(ED25519) failed");
  }
  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(raw_pkey);

  SigningKey out;
  out.algorithm = std::string(ED25519_ALGORITHM);
  out.version = std::move(version_in);

  std::size_t seed_len = out.seed.size();
  if (EVP_PKEY_get_raw_private_key(pkey.get(), out.seed.data(), &seed_len) != 1 ||
      seed_len != ED25519_SEED_LEN) {
    throw std::runtime_error("OpenSSL EVP_PKEY_get_raw_private_key(ED25519) failed");
  }

  std::size_t pub_len = out.public_key.size();
  if (EVP_PKEY_get_raw_public_key(pkey.get(), out.public_key.data(), &pub_len) != 1 ||
      pub_len != ED25519_PUBLIC_KEY_LEN) {
    throw std::runtime_error("OpenSSL EVP_PKEY_get_raw_public_key(ED25519) failed");
  }

  return out;
}

SigningKey SigningKey::from_seed(std::string version_in,
                                 std::span<const std::uint8_t> seed_bytes,
                                 std::string algorithm_in) {
  if (algorithm_in != ED25519_ALGORITHM) {
    throw std::invalid_argument("Unsupported algorithm '" + algorithm_in + "'");
  }
  if (version_in.empty()) {
    throw std::invalid_argument("Signing key version must not be empty");
  }
  if (seed_bytes.size() != ED25519_SEED_LEN) {
    throw SigningKeyError("invalid Ed25519 seed");
  }

  SigningKey out;
  out.algorithm = std::move(algorithm_in);
  out.version = std::move(version_in);
  std::memcpy(out.seed.data(), seed_bytes.data(), ED25519_SEED_LEN);
  out.public_key = derive_ed25519_public_key_from_seed(out.seed);
  return out;
}

SigningKey SigningKey::from_seed(
    std::string version_in,
    const std::array<std::uint8_t, ED25519_SEED_LEN>& seed_bytes,
    std::string algorithm_in) {
  return from_seed(
      std::move(version_in),
      std::span<const std::uint8_t>(seed_bytes.data(), seed_bytes.size()),
      std::move(algorithm_in));
}

SigningKey SigningKey::from_base64(std::string_view algorithm_in,
                                   std::string_view version_in,
                                   std::string_view seed_b64) {
  if (algorithm_in != ED25519_ALGORITHM) {
    throw std::invalid_argument(
        "Unsupported algorithm '" + std::string(algorithm_in) + "'");
  }
  if (version_in.empty()) {
    throw std::invalid_argument("Signing key version must not be empty");
  }

  std::vector<std::uint8_t> decoded = pcp::util::b64decode_unpadded(seed_b64);
  struct CleanseGuard {
    std::vector<std::uint8_t>& buf;
    ~CleanseGuard() noexcept {
      if (!buf.empty()) {
        OPENSSL_cleanse(buf.data(), buf.size());
      }
    }
  } guard{decoded};

  if (decoded.size() != ED25519_SEED_LEN) {
    throw SigningKeyError(
        "Invalid Ed25519 signing key length: expected 32 bytes, got " +
        std::to_string(decoded.size()));
  }

  return from_seed(
      std::string(version_in),
      std::span<const std::uint8_t>(decoded.data(), decoded.size()),
      std::string(algorithm_in));
}

SigningKey SigningKey::from_synapse_key_file_line(std::string_view line) {
  const std::string trimmed = trim_ascii_whitespace(line);
  const auto tokens = split_ascii_whitespace(trimmed);
  if (tokens.size() != 3) {
    throw std::invalid_argument(
        "Invalid signing key line: expected 'ed25519 <version> <base64>'");
  }
  return from_base64(tokens[0], tokens[1], tokens[2]);
}

std::vector<SigningKey> SigningKey::parse_synapse_key_file_content(
    std::string_view content) {
  std::vector<SigningKey> keys;
  std::size_t pos = 0;
  while (pos < content.size()) {
    const std::size_t nl = content.find('\n', pos);
    std::string_view line = (nl == std::string_view::npos)
                                ? content.substr(pos)
                                : content.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    if (!trim_ascii_whitespace(line).empty()) {
      keys.push_back(from_synapse_key_file_line(line));
    }
    if (nl == std::string_view::npos) {
      break;
    }
    pos = nl + 1;
  }
  return keys;
}

std::vector<SigningKey> SigningKey::from_synapse_key_file(
    const std::filesystem::path& file_path) {
  std::ifstream ifs(file_path, std::ios::in | std::ios::binary);
  if (!ifs.is_open()) {
    throw std::runtime_error(
        "Unable to open signing key file '" + file_path.string() + "'");
  }
  std::ostringstream oss;
  oss << ifs.rdbuf();
  if (ifs.bad()) {
    throw std::runtime_error(
        "Error reading signing key file '" + file_path.string() + "'");
  }
  std::string content = oss.str();
  struct CleanseStringGuard {
    std::string& s;
    ~CleanseStringGuard() noexcept {
      if (!s.empty()) {
        OPENSSL_cleanse(s.data(), s.size());
      }
    }
  } guard{content};

  return parse_synapse_key_file_content(content);
}

SigningKey SigningKey::from_config(const pcp::config::SigningKey& cfg_key) {
  return from_seed(
      cfg_key.version,
      std::span<const std::uint8_t>(cfg_key.seed.data(), cfg_key.seed.size()),
      cfg_key.alg);
}

pcp::config::SigningKey SigningKey::to_config() const {
  pcp::config::SigningKey out;
  out.alg = algorithm;
  out.version = version;
  out.seed = seed;
  out.verify_key_bytes = public_key;
  return out;
}

// ============================================================================
// Хелперы signedjson.key
// ============================================================================

bool is_signing_algorithm_supported(std::string_view key_id) noexcept {
  return key_id.starts_with("ed25519:");
}

VerifyKey decode_verify_key_bytes(std::string_view key_id,
                                  std::span<const std::uint8_t> key_bytes) {
  return VerifyKey::from_bytes(key_id, key_bytes);
}

std::string encode_verify_key_base64(const VerifyKey& key) {
  return key.to_base64();
}

VerifyKey get_verify_key(const SigningKey& key) {
  return key.verify_key();
}

// ============================================================================
// Подпись и проверка JSON-объектов (signedjson.sign)
// ============================================================================

std::vector<std::string> signature_ids(const pcp::Json& obj,
                                       const std::string& signature_name,
                                       bool supported_algorithms_only) {
  std::vector<std::string> result;
  if (!obj.is_object()) {
    return result;
  }
  const auto sigs_it = obj.find("signatures");
  if (sigs_it == obj.end() || !sigs_it->is_object()) {
    return result;
  }
  const auto entity_it = sigs_it->find(signature_name);
  if (entity_it == sigs_it->end() || !entity_it->is_object()) {
    return result;
  }

  result.reserve(entity_it->size());
  for (auto it = entity_it->begin(); it != entity_it->end(); ++it) {
    if (!supported_algorithms_only || is_signing_algorithm_supported(it.key())) {
      result.push_back(it.key());
    }
  }
  return result;
}

pcp::Json& sign_json(pcp::Json& obj,
                     const std::string& signing_name,
                     const SigningKey& key) {
  if (!obj.is_object()) {
    throw std::invalid_argument("sign_json requires a JSON object");
  }

  // Извлекаем существующие signatures и unsigned, чтобы не включать их в подписываемый байтовый поток.
  pcp::Json signatures = pcp::Json::object();
  if (const auto sigs_it = obj.find("signatures"); sigs_it != obj.end()) {
    if (!sigs_it->is_object()) {
      throw std::invalid_argument("'signatures' field must be a JSON object");
    }
    signatures = std::move(*sigs_it);
    obj.erase(sigs_it);
  }

  std::optional<pcp::Json> unsigned_field;
  if (const auto uns_it = obj.find("unsigned"); uns_it != obj.end()) {
    unsigned_field = std::move(*uns_it);
    obj.erase(uns_it);
  }

  // Восстанавливаем unsigned и signatures даже при исключении во время сериализации/подписи.
  std::string message;
  try {
    message = pcp::util::encode_canonical_json(
        obj, pcp::util::CanonicalizationOptions::relaxed());
  } catch (...) {
    if (unsigned_field.has_value()) {
      obj["unsigned"] = std::move(*unsigned_field);
    }
    if (!signatures.empty()) {
      obj["signatures"] = std::move(signatures);
    }
    throw;
  }

  std::string sig_b64;
  try {
    sig_b64 = key.sign_bytes_base64(message);
  } catch (...) {
    if (unsigned_field.has_value()) {
      obj["unsigned"] = std::move(*unsigned_field);
    }
    if (!signatures.empty()) {
      obj["signatures"] = std::move(signatures);
    }
    throw;
  }

  auto& entity_sigs = signatures[signing_name];
  if (!entity_sigs.is_object()) {
    entity_sigs = pcp::Json::object();
  }
  entity_sigs[key.key_id()] = std::move(sig_b64);

  obj["signatures"] = std::move(signatures);
  if (unsigned_field.has_value()) {
    obj["unsigned"] = std::move(*unsigned_field);
  }
  return obj;
}

void verify_signed_json(const pcp::Json& obj,
                        const std::string& signing_name,
                        const VerifyKey& key) {
  if (!obj.is_object()) {
    throw SignatureVerifyException("Signed JSON must be a JSON object");
  }

  const auto sigs_it = obj.find("signatures");
  if (sigs_it == obj.end() || !sigs_it->is_object()) {
    throw SignatureVerifyException("No signatures on this object");
  }

  const auto entity_it = sigs_it->find(signing_name);
  if (entity_it == sigs_it->end() || !entity_it->is_object()) {
    throw SignatureVerifyException("No signature for " + signing_name);
  }

  const std::string key_id = key.key_id();
  const auto key_sig_it = entity_it->find(key_id);
  if (key_sig_it == entity_it->end() || !key_sig_it->is_string()) {
    throw SignatureVerifyException(
        "Signature not found for " + signing_name + " with key " + key_id);
  }

  const std::string& sig_b64 = key_sig_it->get_ref<const std::string&>();
  std::vector<std::uint8_t> sig_bytes;
  try {
    sig_bytes = pcp::util::b64decode_unpadded(sig_b64);
  } catch (const std::exception& e) {
    throw SignatureVerifyException(
        "Unable to decode signature for " + signing_name + ": " + e.what());
  }
  if (sig_bytes.size() != ED25519_SIGNATURE_LEN) {
    throw SignatureVerifyException(
        "Invalid signature length for " + signing_name + ": expected 64 bytes, got " +
        std::to_string(sig_bytes.size()));
  }

  // Создаём копию объекта без `signatures` и `unsigned` для канонического кодирования.
  pcp::Json obj_copy = pcp::Json::object();
  for (auto it = obj.begin(); it != obj.end(); ++it) {
    if (it.key() == "signatures" || it.key() == "unsigned") {
      continue;
    }
    obj_copy[it.key()] = it.value();
  }

  std::string message;
  try {
    message = pcp::util::encode_canonical_json(
        obj_copy, pcp::util::CanonicalizationOptions::relaxed());
  } catch (const std::exception& e) {
    throw SignatureVerifyException(
        "Failed to canonicalize JSON for " + signing_name + ": " + e.what());
  }

  if (!key.verify_bytes(
          message, std::span<const std::uint8_t>(sig_bytes.data(), sig_bytes.size()))) {
    throw SignatureVerifyException("Unable to verify signature for " + signing_name);
  }
}

bool try_verify_signed_json(const pcp::Json& obj,
                            const std::string& signing_name,
                            const VerifyKey& key,
                            std::string* error_out) noexcept {
  try {
    verify_signed_json(obj, signing_name, key);
    return true;
  } catch (const std::exception& e) {
    if (error_out != nullptr) {
      *error_out = e.what();
    }
    return false;
  } catch (...) {
    if (error_out != nullptr) {
      *error_out = "Unknown signature verification error";
    }
    return false;
  }
}

// ============================================================================
// Хеширование, редакция и подпись событий Matrix
// ============================================================================

HashAlgorithm sha256_hash_algorithm() {
  return [](std::span<const std::uint8_t> data)
             -> std::pair<std::string, std::vector<std::uint8_t>> {
    const auto digest = pcp::util::sha256_bytes(data.data(), data.size());
    return {"sha256", std::vector<std::uint8_t>(digest.begin(), digest.end())};
  };
}

HashAlgorithm sha512_hash_algorithm() {
  return [](std::span<const std::uint8_t> data)
             -> std::pair<std::string, std::vector<std::uint8_t>> {
    const auto digest = pcp::util::sha512_bytes(data.data(), data.size());
    return {"sha512", std::vector<std::uint8_t>(digest.begin(), digest.end())};
  };
}

pcp::Json prune_event_dict(const pcp::api::RoomVersion& room_version,
                           const pcp::Json& event_dict) {
  if (!event_dict.is_object()) {
    throw std::invalid_argument("Event is not a JSON object");
  }

  const auto type_it = event_dict.find("type");
  if (type_it == event_dict.end()) {
    throw std::invalid_argument("Missing type field in json");
  }
  if (!type_it->is_string()) {
    throw std::invalid_argument("type field is not a string");
  }
  const std::string& event_type = type_it->get_ref<const std::string&>();

  const auto content_it = event_dict.find("content");
  if (content_it == event_dict.end()) {
    throw std::invalid_argument("Missing content field in json");
  }
  const pcp::Json& event_content = *content_it;

  std::set<std::string_view> allowed_keys = {
      "event_id",
      "sender",
      "room_id",
      "hashes",
      "signatures",
      "content",
      "type",
      "state_key",
      "depth",
      "prev_events",
      "origin_server_ts",
  };

  // Ранние версии комнат (до v11 / updated_redaction_rules) сохраняли prev_state, membership, origin.
  if (!room_version.updated_redaction_rules) {
    allowed_keys.insert("prev_state");
    allowed_keys.insert("membership");
    allowed_keys.insert("origin");
  }

  // Версии комнат с MSC4242 используют prev_state_events вместо auth_events.
  if (room_version.msc4242_state_dags) {
    allowed_keys.insert("prev_state_events");
  } else {
    allowed_keys.insert("auth_events");
  }

  pcp::Json new_content = pcp::Json::object();
  auto add_content_field = [&](std::string_view field) {
    if (!event_content.is_object()) {
      return;
    }
    const std::string key(field);
    if (const auto it = event_content.find(key); it != event_content.end()) {
      new_content[key] = *it;
    }
  };

  if (event_type == pcp::api::EventTypes::Member) {
    add_content_field("membership");
    if (room_version.restricted_join_rule_fix) {
      add_content_field("join_authorised_via_users_server");
    }
    if (room_version.updated_redaction_rules && event_content.is_object()) {
      // Сохраняем поле signed внутри third_party_invite (MSC2176 / v11+).
      if (const auto tpi_it = event_content.find("third_party_invite");
          tpi_it != event_content.end() && tpi_it->is_object()) {
        pcp::Json new_tpi = pcp::Json::object();
        if (const auto signed_it = tpi_it->find("signed");
            signed_it != tpi_it->end()) {
          new_tpi["signed"] = *signed_it;
        }
        new_content["third_party_invite"] = std::move(new_tpi);
      }
    }
  } else if (event_type == pcp::api::EventTypes::Create) {
    if (room_version.updated_redaction_rules && event_content.is_object()) {
      // По правилам MSC2176 (v11+) содержимое события m.room.create не редактируется.
      for (auto it = event_content.begin(); it != event_content.end(); ++it) {
        new_content[it.key()] = it.value();
      }
    }
    if (!room_version.implicit_room_creator) {
      add_content_field("creator");
    }
    if (room_version.msc4291_room_ids_as_hashes) {
      // В комнатах MSC4291 / v12+ событие m.room.create не содержит room_id.
      allowed_keys.erase("room_id");
    }
  } else if (event_type == pcp::api::EventTypes::JoinRules) {
    add_content_field("join_rule");
    if (room_version.restricted_join_rule) {
      add_content_field("allow");
    }
  } else if (event_type == pcp::api::EventTypes::PowerLevels) {
    add_content_field("users");
    add_content_field("users_default");
    add_content_field("events");
    add_content_field("events_default");
    add_content_field("state_default");
    add_content_field("ban");
    add_content_field("kick");
    add_content_field("redact");
    if (room_version.updated_redaction_rules) {
      add_content_field("invite");
    }
  } else if (event_type == pcp::api::EventTypes::Aliases &&
             room_version.special_case_aliases_auth) {
    add_content_field("aliases");
  } else if (event_type == pcp::api::EventTypes::RoomHistoryVisibility) {
    add_content_field("history_visibility");
  } else if (event_type == pcp::api::EventTypes::Redaction &&
             room_version.updated_redaction_rules) {
    add_content_field("redacts");
  }

  // MSC3389: сохраняем rel_type и event_id внутри content["m.relates_to"].
  if (room_version.msc3389_relation_redactions && event_content.is_object()) {
    if (const auto rel_it = event_content.find("m.relates_to");
        rel_it != event_content.end() && rel_it->is_object()) {
      pcp::Json new_relates_to = pcp::Json::object();
      for (const std::string_view field : {"rel_type", "event_id"}) {
        const std::string key(field);
        if (const auto it = rel_it->find(key); it != rel_it->end()) {
          new_relates_to[key] = *it;
        }
      }
      if (!new_relates_to.empty()) {
        new_content["m.relates_to"] = std::move(new_relates_to);
      }
    }
  }

  pcp::Json allowed_fields = pcp::Json::object();
  for (auto it = event_dict.begin(); it != event_dict.end(); ++it) {
    if (allowed_keys.contains(it.key())) {
      allowed_fields[it.key()] = it.value();
    }
  }
  allowed_fields["content"] = std::move(new_content);

  // Сохраняем только допустимые ключи unsigned: age_ts и replaces_state.
  if (const auto uns_it = event_dict.find("unsigned");
      uns_it != event_dict.end() && uns_it->is_object()) {
    pcp::Json new_unsigned = pcp::Json::object();
    for (const std::string_view key_sv : {"age_ts", "replaces_state"}) {
      const std::string key(key_sv);
      if (const auto it = uns_it->find(key); it != uns_it->end()) {
        new_unsigned[key] = *it;
      }
    }
    allowed_fields["unsigned"] = std::move(new_unsigned);
  }

  return allowed_fields;
}

std::pair<std::string, std::vector<std::uint8_t>> compute_content_hash(
    const pcp::Json& event_dict,
    const HashAlgorithm& hash_algorithm) {
  if (!event_dict.is_object()) {
    throw std::invalid_argument("compute_content_hash requires a JSON object");
  }
  if (!hash_algorithm) {
    throw std::invalid_argument("hash_algorithm must not be empty");
  }

  pcp::Json filtered = pcp::Json::object();
  for (auto it = event_dict.begin(); it != event_dict.end(); ++it) {
    const std::string& k = it.key();
    if (k == "age_ts" || k == "unsigned" || k == "signatures" || k == "hashes" ||
        k == "outlier" || k == "destinations") {
      continue;
    }
    filtered[k] = it.value();
  }

  // Поле room_id у create-событий MSC4291 не удаляем, так как его там уже не должно быть.
  const std::string event_json_bytes = pcp::util::encode_canonical_json(
      filtered, pcp::util::CanonicalizationOptions::relaxed());

  return hash_algorithm(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(event_json_bytes.data()),
      event_json_bytes.size()));
}

bool check_event_content_hash(const pcp::Json& event_dict,
                              const HashAlgorithm& hash_algorithm) {
  auto trace_scope = pcp::logging::is_tracing_enabled()
                         ? pcp::logging::start_active_span("check_event_content_hash")
                         : pcp::logging::Scope{};

  const auto [name, expected_hash] = compute_content_hash(event_dict, hash_algorithm);

  auto log = event_signing_logger();
  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    std::string event_id_str = "<unknown>";
    if (event_dict.is_object()) {
      if (const auto eid_it = event_dict.find("event_id");
          eid_it != event_dict.end() && eid_it->is_string()) {
        event_id_str = eid_it->get<std::string>();
      }
    }
    log->debug("Verifying content hash on " + event_id_str + " (expecting: " +
               pcp::util::b64encode_unpadded(expected_hash) + ")");
  }

  // Защищаемся от отсутствующего или невалидного поля `hashes`.
  const auto hashes_it = event_dict.find("hashes");
  if (hashes_it == event_dict.end() || !hashes_it->is_object()) {
    const std::string_view actual_type =
        (hashes_it == event_dict.end()) ? "NoneType" : json_type_name(*hashes_it);
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Malformed 'hashes': " + std::string(actual_type),
        pcp::api::Codes::UNAUTHORIZED);
  }

  const auto alg_it = hashes_it->find(name);
  if (alg_it == hashes_it->end()) {
    std::vector<std::string> present_keys;
    present_keys.reserve(hashes_it->size());
    for (auto it = hashes_it->begin(); it != hashes_it->end(); ++it) {
      present_keys.push_back(it.key());
    }
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Algorithm " + name + " not in hashes " + pcp::util::shortstr(present_keys, 16),
        pcp::api::Codes::UNAUTHORIZED);
  }

  if (!alg_it->is_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid base64: non-string hash value",
        pcp::api::Codes::UNAUTHORIZED);
  }

  const std::string& message_hash_base64 = alg_it->get_ref<const std::string&>();
  std::vector<std::uint8_t> message_hash_bytes;
  try {
    message_hash_bytes = pcp::util::b64decode_unpadded(message_hash_base64);
  } catch (const std::exception&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid base64: " + message_hash_base64,
        pcp::api::Codes::UNAUTHORIZED);
  }

  return pcp::util::constant_time_compare(message_hash_bytes, expected_hash);
}

std::pair<std::string, std::vector<std::uint8_t>> compute_reference_hash(
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& event_dict,
    const HashAlgorithm& hash_algorithm) {
  if (!hash_algorithm) {
    throw std::invalid_argument("hash_algorithm must not be empty");
  }

  pcp::Json redacted = prune_event_dict(room_version, event_dict);
  redacted.erase("signatures");
  redacted.erase("age_ts");
  redacted.erase("unsigned");

  const std::string event_json_bytes = pcp::util::encode_canonical_json(
      redacted, pcp::util::CanonicalizationOptions::relaxed());

  return hash_algorithm(std::span<const std::uint8_t>(
      reinterpret_cast<const std::uint8_t*>(event_json_bytes.data()),
      event_json_bytes.size()));
}

std::pair<std::string, std::vector<std::uint8_t>> compute_event_reference_hash(
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& event_dict,
    const HashAlgorithm& hash_algorithm) {
  return compute_reference_hash(room_version, event_dict, hash_algorithm);
}

std::string compute_reference_hash_base64(
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& event_dict) {
  const auto [name, digest] =
      compute_reference_hash(room_version, event_dict, sha256_hash_algorithm());
  (void)name;

  if (room_version.event_format == pcp::api::EventFormatVersions::ROOM_V3) {
    return pcp::util::b64encode_unpadded(digest);
  }
  return pcp::util::b64encode_urlsafe_unpadded(digest);
}

std::string calculate_event_id(const pcp::api::RoomVersion& room_version,
                               const pcp::Json& event_dict) {
  switch (room_version.event_format) {
    case pcp::api::EventFormatVersions::ROOM_V1_V2:
      throw std::invalid_argument(
          "Attempted to calculate event_id using reference hash for room version v1/v2");
    case pcp::api::EventFormatVersions::ROOM_V3:
    case pcp::api::EventFormatVersions::ROOM_V4_PLUS:
    case pcp::api::EventFormatVersions::ROOM_V11_HYDRA_PLUS:
    case pcp::api::EventFormatVersions::ROOM_VMSC4242:
      return "$" + compute_reference_hash_base64(room_version, event_dict);
    default:
      throw std::invalid_argument(
          "Unknown event format version " + std::to_string(room_version.event_format));
  }
}

pcp::Json compute_event_signature(const pcp::api::RoomVersion& room_version,
                                  const pcp::Json& event_dict,
                                  const std::string& signature_name,
                                  const SigningKey& signing_key) {
  pcp::Json redact_json = prune_event_dict(room_version, event_dict);
  redact_json.erase("age_ts");
  redact_json.erase("unsigned");

  auto log = event_signing_logger();
  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug(
        "Signing event: " +
        pcp::util::encode_canonical_json(
            redact_json, pcp::util::CanonicalizationOptions::relaxed()));
  }

  sign_json(redact_json, signature_name, signing_key);

  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug(
        "Signed event: " +
        pcp::util::encode_canonical_json(
            redact_json, pcp::util::CanonicalizationOptions::relaxed()));
  }

  return redact_json["signatures"];
}

void add_hashes(pcp::Json& event_dict) {
  if (!event_dict.is_object()) {
    throw std::invalid_argument("add_hashes requires a JSON object");
  }
  const auto [name, digest] =
      compute_content_hash(event_dict, sha256_hash_algorithm());

  auto hashes_it = event_dict.find("hashes");
  if (hashes_it == event_dict.end() || !hashes_it->is_object()) {
    event_dict["hashes"] = pcp::Json::object();
    hashes_it = event_dict.find("hashes");
  }
  (*hashes_it)[name] = pcp::util::b64encode_unpadded(digest);
}

void add_hashes_and_signatures(const pcp::api::RoomVersion& room_version,
                               pcp::Json& event_dict,
                               const std::string& signature_name,
                               const SigningKey& signing_key) {
  add_hashes(event_dict);
  event_dict["signatures"] = compute_event_signature(
      room_version, event_dict, signature_name, signing_key);
}

pcp::Json resign_event(const pcp::api::RoomVersion& room_version,
                       const pcp::Json& event_dict,
                       const std::string& server_name,
                       const SigningKey& signing_key,
                       std::optional<std::int64_t> time_now) {
  if (!event_dict.is_object()) {
    throw std::invalid_argument("resign_event requires a JSON object");
  }

  pcp::Json result = event_dict;

  // Эмулируем get_pdu_json(time_now): при наличии unsigned.age_ts и time_now вычисляем age.
  if (time_now.has_value()) {
    if (const auto uns_it = result.find("unsigned");
        uns_it != result.end() && uns_it->is_object()) {
      if (const auto age_ts_it = uns_it->find("age_ts");
          age_ts_it != uns_it->end() && age_ts_it->is_number_integer()) {
        (*uns_it)["age"] = *time_now - age_ts_it->get<std::int64_t>();
        uns_it->erase(age_ts_it);
      }
    }
  }

  const std::string key_id = signing_key.key_id();
  const pcp::Json signatures =
      compute_event_signature(room_version, event_dict, server_name, signing_key);

  if (!result.contains("signatures") || !result["signatures"].is_object()) {
    result["signatures"] = pcp::Json::object();
  }
  result["signatures"][server_name] = pcp::Json{
      {key_id, signatures[server_name][key_id]},
  };
  return result;
}

bool event_needs_resigning(const pcp::Json& event_dict,
                           const std::string& server_name,
                           const VerifyKey& verify_key) {
  if (!event_dict.is_object()) {
    return false;
  }
  const auto sender_it = event_dict.find("sender");
  if (sender_it == event_dict.end() || !sender_it->is_string()) {
    return false;
  }

  const pcp::types::UserID sender =
      pcp::types::UserID::from_string(sender_it->get_ref<const std::string&>());
  if (sender.domain != server_name) {
    return false;
  }

  const std::string want_key_id = verify_key.key_id();
  if (const auto sigs_it = event_dict.find("signatures");
      sigs_it != event_dict.end() && sigs_it->is_object()) {
    if (const auto srv_it = sigs_it->find(server_name);
        srv_it != sigs_it->end() && srv_it->is_object()) {
      if (const auto key_it = srv_it->find(want_key_id);
          key_it != srv_it->end() && key_it->is_string() &&
          !key_it->get_ref<const std::string&>().empty()) {
        return false;
      }
    }
  }

  return true;
}

// ============================================================================
// RequestSigner и sign_federation_request (rust/src/federation_client/signing.rs)
// ============================================================================

RequestSigner::RequestSigner(std::string origin,
                             std::string key_id,
                             std::span<const std::uint8_t> seed)
    : origin_(std::move(origin)), key_id_(std::move(key_id)) {
  if (seed.size() != ED25519_SEED_LEN) {
    throw SigningKeyError("invalid Ed25519 seed");
  }

  // Если key_id имеет формат "ed25519:<ver>", извлекаем версию; иначе храним ключ с версией "1"
  // и используем переданный key_id в заголовке X-Matrix точно как в signing.rs.
  std::string version = "1";
  if (const std::size_t colon = key_id_.find(':');
      colon != std::string::npos && colon + 1 < key_id_.size()) {
    version = key_id_.substr(colon + 1);
  }
  key_ = SigningKey::from_seed(std::move(version), seed, std::string(ED25519_ALGORITHM));
}

RequestSigner::RequestSigner(std::string origin, const SigningKey& key)
    : key_(key), origin_(std::move(origin)), key_id_(key.key_id()) {
  if (key_.algorithm != ED25519_ALGORITHM) {
    throw SigningKeyError("Unsupported signing algorithm: " + key_.algorithm);
  }
}

std::string RequestSigner::authorization(const SigningInput& input) const {
  std::string_view header_destination;
  const bool has_dest = input.destination.has_value();
  const bool has_dest_is = input.destination_is.has_value();

  if (has_dest && !has_dest_is && !input.destination->empty()) {
    header_destination = *input.destination;
  } else if (!has_dest && has_dest_is && !input.destination_is->empty()) {
    header_destination = *input.destination_is;
  } else {
    throw SigningError(SigningErrorCode::NoDestination);
  }

  // Строим объект SignedFields без content (поле "content" лексикографически предшествует
  // destination/destination_is/method/origin/uri и при наличии вставляется в начало).
  pcp::Json fields_obj = pcp::Json::object();
  if (input.destination.has_value()) {
    fields_obj["destination"] = std::string(*input.destination);
  }
  if (input.destination_is.has_value()) {
    fields_obj["destination_is"] = std::string(*input.destination_is);
  }
  fields_obj["method"] = std::string(input.method);
  fields_obj["origin"] = origin_;
  fields_obj["uri"] = std::string(input.uri);

  const std::string fields_canonical = pcp::util::encode_canonical_json(
      fields_obj, pcp::util::CanonicalizationOptions::strict());

  std::vector<std::uint8_t> message;
  if (input.content.has_value()) {
    constexpr std::string_view kContentPrefix = "{\"content\":";
    const auto content_span = *input.content;
    // fields_canonical начинается с '{'; пропускаем открывающую фигурную скобку.
    const std::string_view fields_tail =
        std::string_view(fields_canonical).substr(1);
    message.reserve(kContentPrefix.size() + content_span.size() + 1 + fields_tail.size());
    message.insert(message.end(), kContentPrefix.begin(), kContentPrefix.end());
    message.insert(message.end(), content_span.begin(), content_span.end());
    message.push_back(static_cast<std::uint8_t>(','));
    message.insert(message.end(), fields_tail.begin(), fields_tail.end());
  } else {
    message.assign(fields_canonical.begin(), fields_canonical.end());
  }

  const std::string sig = sign(std::span<const std::uint8_t>(message));

  std::string header;
  header.reserve(
      48 + origin_.size() + key_id_.size() + sig.size() + header_destination.size());
  header.append("X-Matrix origin=\"");
  header.append(origin_);
  header.append("\",key=\"");
  header.append(key_id_);
  header.append("\",sig=\"");
  header.append(sig);
  header.append("\",destination=\"");
  header.append(header_destination);
  header.push_back('"');

  if (!is_valid_x_matrix_header(header)) {
    throw SigningError(SigningErrorCode::InvalidHeader);
  }

  return header;
}

std::string RequestSigner::sign(std::span<const std::uint8_t> message) const {
  return key_.sign_bytes_base64(message);
}

std::string RequestSigner::sign(std::string_view message) const {
  return key_.sign_bytes_base64(message);
}

std::string sign_federation_request(const std::string& origin,
                                    const SigningKey& key,
                                    std::string_view method,
                                    std::string_view uri,
                                    std::string_view destination,
                                    const std::optional<pcp::Json>& content) {
  RequestSigner signer(origin, key);
  std::string content_canonical;
  SigningInput input;
  input.method = method;
  input.uri = uri;
  input.destination = destination;
  if (content.has_value()) {
    content_canonical = pcp::util::encode_canonical_json(
        *content, pcp::util::CanonicalizationOptions::relaxed());
    input.content = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(content_canonical.data()),
        content_canonical.size());
  }
  return signer.authorization(input);
}

std::string sign_federation_request(const std::string& origin,
                                    const SigningKey& key,
                                    const SigningInput& input) {
  RequestSigner signer(origin, key);
  return signer.authorization(input);
}

}  // namespace pcp::crypto
