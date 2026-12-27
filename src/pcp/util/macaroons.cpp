#include "pcp/util/macaroons.hpp"

#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"

#include <charconv>
#include <cstdio>
#include <sstream>

#include <openssl/evp.h>

namespace pcp::util {

namespace {

constexpr std::uint8_t V2_FORMAT_VERSION = 0x02;
constexpr std::uint8_t V2_FIELD_EOS = 0x00;
constexpr std::uint8_t V2_FIELD_LOCATION = 0x01;
constexpr std::uint8_t V2_FIELD_IDENTIFIER = 0x02;
constexpr std::uint8_t V2_FIELD_VID = 0x04;
constexpr std::uint8_t V2_FIELD_SIGNATURE = 0x06;

constexpr std::size_t AES_GCM_IV_LEN = 12;
constexpr std::size_t AES_GCM_TAG_LEN = 16;
constexpr std::size_t MAX_DISCHARGE_DEPTH = 32;

// Кодирует беззнаковое 64-битное число в формат varint (LEB128, спецификация Macaroons V2).
void append_varint(std::vector<std::uint8_t>& out, std::uint64_t value) {
  while (value >= 0x80U) {
    out.push_back(static_cast<std::uint8_t>((value & 0x7FU) | 0x80U));
    value >>= 7;
  }
  out.push_back(static_cast<std::uint8_t>(value));
}

// Декодирует varint (LEB128) с контролем переполнения и границ буфера.
std::uint64_t read_varint(const std::uint8_t* data,
                          std::size_t len,
                          std::size_t& offset) {
  std::uint64_t result = 0;
  unsigned shift = 0;
  while (offset < len) {
    const std::uint8_t byte = data[offset++];
    if (shift >= 64) {
      throw MacaroonDeserializationException("Varint overflow in V2 macaroon");
    }
    const std::uint64_t payload = static_cast<std::uint64_t>(byte & 0x7FU);
    if (shift == 63 && payload > 1U) {
      throw MacaroonDeserializationException("Varint exceeds 64 bits in V2 macaroon");
    }
    result |= (payload << shift);
    if ((byte & 0x80U) == 0) {
      return result;
    }
    shift += 7;
  }
  throw MacaroonDeserializationException("Unexpected EOF while reading V2 varint");
}

void append_v2_field(std::vector<std::uint8_t>& out,
                     std::uint8_t field_type,
                     const std::uint8_t* data,
                     std::size_t len) {
  append_varint(out, field_type);
  append_varint(out, len);
  out.insert(out.end(), data, data + len);
}

void append_v2_field(std::vector<std::uint8_t>& out,
                     std::uint8_t field_type,
                     std::string_view data) {
  append_v2_field(out,
                  field_type,
                  reinterpret_cast<const std::uint8_t*>(data.data()),
                  data.size());
}

// Кодирует один пакет формата V1: <4 hex len><key> <payload>\n.
void append_v1_packet(std::vector<std::uint8_t>& out,
                      std::string_view key,
                      const std::uint8_t* payload,
                      std::size_t payload_len) {
  const std::size_t total_len = 4 + key.size() + 1 + payload_len + 1;
  if (total_len > 0xFFFFU) {
    throw MacaroonException("V1 macaroon packet exceeds maximum length (65535 bytes)");
  }
  char hdr[5];
  std::snprintf(hdr, sizeof(hdr), "%04x", static_cast<unsigned>(total_len));
  out.insert(out.end(), hdr, hdr + 4);
  out.insert(out.end(), key.begin(), key.end());
  out.push_back(static_cast<std::uint8_t>(' '));
  out.insert(out.end(), payload, payload + payload_len);
  out.push_back(static_cast<std::uint8_t>('\n'));
}

void append_v1_packet(std::vector<std::uint8_t>& out,
                      std::string_view key,
                      std::string_view payload) {
  append_v1_packet(out,
                   key,
                   reinterpret_cast<const std::uint8_t*>(payload.data()),
                   payload.size());
}

int hex_nibble(std::uint8_t ch) noexcept {
  if (ch >= '0' && ch <= '9') {
    return ch - '0';
  }
  if (ch >= 'a' && ch <= 'f') {
    return 10 + (ch - 'a');
  }
  if (ch >= 'A' && ch <= 'F') {
    return 10 + (ch - 'A');
  }
  return -1;
}

bool parse_v1_packet(const std::uint8_t* data,
                     std::size_t len,
                     std::size_t& offset,
                     std::string& key_out,
                     std::vector<std::uint8_t>& payload_out) {
  if (offset >= len) {
    return false;
  }
  if (len - offset < 6) {
    throw MacaroonDeserializationException("Truncated V1 macaroon packet header");
  }
  std::size_t packet_len = 0;
  for (std::size_t i = 0; i < 4; ++i) {
    const int nib = hex_nibble(data[offset + i]);
    if (nib < 0) {
      throw MacaroonDeserializationException("Invalid hex length in V1 macaroon packet");
    }
    packet_len = (packet_len << 4) | static_cast<std::size_t>(nib);
  }
  if (packet_len < 6 || offset + packet_len > len) {
    throw MacaroonDeserializationException("Invalid V1 macaroon packet length");
  }

  const std::uint8_t* body = data + offset + 4;
  const std::size_t body_len = packet_len - 4;
  if (body[body_len - 1] != '\n') {
    throw MacaroonDeserializationException("V1 macaroon packet missing trailing newline");
  }

  const std::uint8_t* space_ptr =
      static_cast<const std::uint8_t*>(std::memchr(body, ' ', body_len - 1));
  if (space_ptr == nullptr) {
    throw MacaroonDeserializationException("V1 macaroon packet missing key/value separator");
  }

  const std::size_t key_len = static_cast<std::size_t>(space_ptr - body);
  key_out.assign(reinterpret_cast<const char*>(body), key_len);

  const std::uint8_t* val_start = space_ptr + 1;
  const std::size_t val_len = (body_len - 1) - key_len - 1;
  payload_out.assign(val_start, val_start + val_len);

  offset += packet_len;
  return true;
}

std::vector<std::uint8_t> decode_flexible_base64(std::string_view input) {
  // Удаляем пробельные символы по краям и нормализуем стандартный/URL-safe Base64.
  std::string cleaned;
  cleaned.reserve(input.size());
  for (char c : input) {
    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
      continue;
    }
    if (c == '+') {
      cleaned.push_back('-');
    } else if (c == '/') {
      cleaned.push_back('_');
    } else {
      cleaned.push_back(c);
    }
  }
  if (cleaned.empty()) {
    throw MacaroonDeserializationException("Empty macaroon string");
  }
  try {
    return b64decode_urlsafe_unpadded(cleaned);
  } catch (const std::exception& e) {
    throw MacaroonDeserializationException(
        std::string("Invalid base64 in macaroon: ") + e.what());
  }
}

bool parse_strict_int64(std::string_view text, std::int64_t& value_out) noexcept {
  if (text.empty()) {
    return false;
  }
  const char* begin = text.data();
  const char* end = text.data() + text.size();
  auto [ptr, ec] = std::from_chars(begin, end, value_out);
  return ec == std::errc{} && ptr == end;
}

}  // namespace

// ============================================================================
// Macaroon
// ============================================================================

std::array<std::uint8_t, Macaroon::SIGNATURE_LEN> Macaroon::generate_derived_key(
    const std::uint8_t* key, std::size_t key_len) {
  return hmac_sha256_bytes(
      reinterpret_cast<const std::uint8_t*>(MAGIC_KEY.data()),
      MAGIC_KEY.size(),
      key,
      key_len);
}

std::array<std::uint8_t, Macaroon::SIGNATURE_LEN> Macaroon::generate_derived_key(
    std::string_view key) {
  return generate_derived_key(
      reinterpret_cast<const std::uint8_t*>(key.data()), key.size());
}

std::array<std::uint8_t, Macaroon::SIGNATURE_LEN> Macaroon::generate_derived_key(
    const std::vector<std::uint8_t>& key) {
  return generate_derived_key(key.data(), key.size());
}

Macaroon::Macaroon(std::string location,
                   std::string identifier,
                   std::string_view key,
                   MacaroonVersion version)
    : location_(std::move(location)),
      identifier_(std::move(identifier)),
      version_(version) {
  const auto derived = generate_derived_key(key);
  signature_ = hmac_sha256_bytes(
      derived.data(),
      derived.size(),
      reinterpret_cast<const std::uint8_t*>(identifier_.data()),
      identifier_.size());
}

Macaroon::Macaroon(std::string location,
                   std::string identifier,
                   const std::vector<std::uint8_t>& key,
                   MacaroonVersion version)
    : location_(std::move(location)),
      identifier_(std::move(identifier)),
      version_(version) {
  const auto derived = generate_derived_key(key);
  signature_ = hmac_sha256_bytes(
      derived.data(),
      derived.size(),
      reinterpret_cast<const std::uint8_t*>(identifier_.data()),
      identifier_.size());
}

Macaroon Macaroon::from_derived_key(
    std::string location,
    std::string identifier,
    const std::array<std::uint8_t, SIGNATURE_LEN>& derived_key,
    MacaroonVersion version) {
  Macaroon m;
  m.location_ = std::move(location);
  m.identifier_ = std::move(identifier);
  m.version_ = version;
  m.signature_ = hmac_sha256_bytes(
      derived_key.data(),
      derived_key.size(),
      reinterpret_cast<const std::uint8_t*>(m.identifier_.data()),
      m.identifier_.size());
  return m;
}

std::vector<Caveat> Macaroon::first_party_caveats() const {
  std::vector<Caveat> out;
  for (const auto& c : caveats_) {
    if (c.first_party()) {
      out.push_back(c);
    }
  }
  return out;
}

std::vector<Caveat> Macaroon::third_party_caveats() const {
  std::vector<Caveat> out;
  for (const auto& c : caveats_) {
    if (c.third_party()) {
      out.push_back(c);
    }
  }
  return out;
}

std::string Macaroon::signature() const {
  return bytes_to_hex(signature_.data(), signature_.size());
}

Macaroon& Macaroon::add_first_party_caveat(std::string predicate) {
  signature_ = hmac_sha256_bytes(
      signature_.data(),
      signature_.size(),
      reinterpret_cast<const std::uint8_t*>(predicate.data()),
      predicate.size());
  caveats_.push_back(Caveat{std::move(predicate), {}, {}});
  return *this;
}

std::vector<std::uint8_t> Macaroon::encrypt_verification_id(
    const std::array<std::uint8_t, SIGNATURE_LEN>& key,
    const std::array<std::uint8_t, SIGNATURE_LEN>& plaintext) {
  const std::vector<std::uint8_t> iv = random_bytes(AES_GCM_IV_LEN);
  std::vector<std::uint8_t> out(AES_GCM_IV_LEN + SIGNATURE_LEN + AES_GCM_TAG_LEN);
  std::memcpy(out.data(), iv.data(), AES_GCM_IV_LEN);

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    throw MacaroonException("Failed to allocate OpenSSL EVP_CIPHER_CTX");
  }
  struct CtxGuard {
    EVP_CIPHER_CTX* c;
    ~CtxGuard() { EVP_CIPHER_CTX_free(c); }
  } guard{ctx};

  int out_len = 0;
  int final_len = 0;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, AES_GCM_IV_LEN, nullptr) != 1 ||
      EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data()) != 1 ||
      EVP_EncryptUpdate(ctx,
                        out.data() + AES_GCM_IV_LEN,
                        &out_len,
                        plaintext.data(),
                        static_cast<int>(plaintext.size())) != 1 ||
      EVP_EncryptFinal_ex(ctx,
                          out.data() + AES_GCM_IV_LEN + out_len,
                          &final_len) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx,
                          EVP_CTRL_GCM_GET_TAG,
                          AES_GCM_TAG_LEN,
                          out.data() + AES_GCM_IV_LEN + SIGNATURE_LEN) != 1) {
    throw MacaroonException("OpenSSL AES-256-GCM encryption failed for third-party caveat");
  }

  return out;
}

std::array<std::uint8_t, Macaroon::SIGNATURE_LEN> Macaroon::decrypt_verification_id(
    const std::array<std::uint8_t, SIGNATURE_LEN>& key,
    const std::vector<std::uint8_t>& vid) {
  if (vid.size() != AES_GCM_IV_LEN + SIGNATURE_LEN + AES_GCM_TAG_LEN) {
    throw MacaroonVerificationFailedException(
        "Invalid verification_key_id length in third-party caveat");
  }

  EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    throw MacaroonException("Failed to allocate OpenSSL EVP_CIPHER_CTX");
  }
  struct CtxGuard {
    EVP_CIPHER_CTX* c;
    ~CtxGuard() { EVP_CIPHER_CTX_free(c); }
  } guard{ctx};

  std::array<std::uint8_t, SIGNATURE_LEN> plaintext{};
  int out_len = 0;
  int final_len = 0;
  std::array<std::uint8_t, AES_GCM_TAG_LEN> tag{};
  std::memcpy(tag.data(), vid.data() + AES_GCM_IV_LEN + SIGNATURE_LEN, AES_GCM_TAG_LEN);

  if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, AES_GCM_IV_LEN, nullptr) != 1 ||
      EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), vid.data()) != 1 ||
      EVP_DecryptUpdate(ctx,
                        plaintext.data(),
                        &out_len,
                        vid.data() + AES_GCM_IV_LEN,
                        static_cast<int>(SIGNATURE_LEN)) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, AES_GCM_TAG_LEN, tag.data()) != 1 ||
      EVP_DecryptFinal_ex(ctx, plaintext.data() + out_len, &final_len) != 1) {
    throw MacaroonVerificationFailedException(
        "Failed to decrypt third-party caveat verification_key_id");
  }

  return plaintext;
}

std::array<std::uint8_t, Macaroon::SIGNATURE_LEN>
Macaroon::chain_third_party_signature(
    const std::array<std::uint8_t, SIGNATURE_LEN>& current_sig,
    const std::vector<std::uint8_t>& vid,
    std::string_view cid) {
  const auto hash1 =
      hmac_sha256_bytes(current_sig.data(), current_sig.size(), vid.data(), vid.size());
  const auto hash2 = hmac_sha256_bytes(
      current_sig.data(),
      current_sig.size(),
      reinterpret_cast<const std::uint8_t*>(cid.data()),
      cid.size());

  std::array<std::uint8_t, SIGNATURE_LEN * 2> combined{};
  std::memcpy(combined.data(), hash1.data(), SIGNATURE_LEN);
  std::memcpy(combined.data() + SIGNATURE_LEN, hash2.data(), SIGNATURE_LEN);

  return hmac_sha256_bytes(
      current_sig.data(), current_sig.size(), combined.data(), combined.size());
}

std::array<std::uint8_t, Macaroon::SIGNATURE_LEN> Macaroon::bind_signature(
    const std::array<std::uint8_t, SIGNATURE_LEN>& root_sig,
    const std::array<std::uint8_t, SIGNATURE_LEN>& discharge_sig) {
  const std::array<std::uint8_t, SIGNATURE_LEN> zero_key{};
  const auto hash1 = hmac_sha256_bytes(
      zero_key.data(), zero_key.size(), root_sig.data(), root_sig.size());
  const auto hash2 = hmac_sha256_bytes(
      zero_key.data(), zero_key.size(), discharge_sig.data(), discharge_sig.size());

  std::array<std::uint8_t, SIGNATURE_LEN * 2> combined{};
  std::memcpy(combined.data(), hash1.data(), SIGNATURE_LEN);
  std::memcpy(combined.data() + SIGNATURE_LEN, hash2.data(), SIGNATURE_LEN);

  return hmac_sha256_bytes(
      zero_key.data(), zero_key.size(), combined.data(), combined.size());
}

Macaroon& Macaroon::add_third_party_caveat(std::string location,
                                           std::string_view key,
                                           std::string key_id) {
  const auto derived_caveat_key = generate_derived_key(key);
  std::vector<std::uint8_t> vid = encrypt_verification_id(signature_, derived_caveat_key);
  signature_ = chain_third_party_signature(signature_, vid, key_id);
  caveats_.push_back(Caveat{std::move(key_id), std::move(vid), std::move(location)});
  return *this;
}

Macaroon& Macaroon::add_third_party_caveat(std::string location,
                                           const std::vector<std::uint8_t>& key,
                                           std::string key_id) {
  const auto derived_caveat_key = generate_derived_key(key);
  std::vector<std::uint8_t> vid = encrypt_verification_id(signature_, derived_caveat_key);
  signature_ = chain_third_party_signature(signature_, vid, key_id);
  caveats_.push_back(Caveat{std::move(key_id), std::move(vid), std::move(location)});
  return *this;
}

Macaroon Macaroon::prepare_for_request(const Macaroon& discharge) const {
  Macaroon bound = discharge.copy();
  bound.signature_ = bind_signature(signature_, discharge.signature_);
  return bound;
}

std::vector<std::uint8_t> Macaroon::serialize_binary(
    std::optional<MacaroonVersion> version) const {
  const MacaroonVersion ver = version.value_or(version_);
  std::vector<std::uint8_t> out;

  if (ver == MacaroonVersion::V1) {
    if (!location_.empty()) {
      append_v1_packet(out, "location", location_);
    }
    append_v1_packet(out, "identifier", identifier_);
    for (const auto& caveat : caveats_) {
      append_v1_packet(out, "cid", caveat.caveat_id);
      if (!caveat.verification_key_id.empty()) {
        append_v1_packet(out,
                         "vid",
                         caveat.verification_key_id.data(),
                         caveat.verification_key_id.size());
      }
      if (!caveat.location.empty()) {
        append_v1_packet(out, "cl", caveat.location);
      }
    }
    append_v1_packet(out, "signature", signature_.data(), signature_.size());
    return out;
  }

  // Бинарный формат Macaroons V2.
  out.push_back(V2_FORMAT_VERSION);
  if (!location_.empty()) {
    append_v2_field(out, V2_FIELD_LOCATION, location_);
  }
  append_v2_field(out, V2_FIELD_IDENTIFIER, identifier_);
  out.push_back(V2_FIELD_EOS);

  for (const auto& caveat : caveats_) {
    if (!caveat.location.empty()) {
      append_v2_field(out, V2_FIELD_LOCATION, caveat.location);
    }
    append_v2_field(out, V2_FIELD_IDENTIFIER, caveat.caveat_id);
    if (!caveat.verification_key_id.empty()) {
      append_v2_field(out,
                      V2_FIELD_VID,
                      caveat.verification_key_id.data(),
                      caveat.verification_key_id.size());
    }
    out.push_back(V2_FIELD_EOS);
  }
  out.push_back(V2_FIELD_EOS);

  append_v2_field(out, V2_FIELD_SIGNATURE, signature_.data(), signature_.size());
  return out;
}

std::string Macaroon::serialize(std::optional<MacaroonVersion> version) const {
  const auto raw = serialize_binary(version);
  return b64encode_urlsafe_unpadded(raw);
}

Macaroon Macaroon::deserialize_binary(const std::uint8_t* data, std::size_t len) {
  if (data == nullptr || len == 0) {
    throw MacaroonDeserializationException("Empty binary macaroon");
  }

  // Автоопределение версии: V2 всегда начинается с байта 0x02.
  if (data[0] == V2_FORMAT_VERSION) {
    Macaroon m;
    m.version_ = MacaroonVersion::V2;
    std::size_t offset = 1;

    // Секция заголовка: [location] identifier EOS.
    bool saw_identifier = false;
    while (offset < len) {
      const std::uint64_t field = read_varint(data, len, offset);
      if (field == V2_FIELD_EOS) {
        break;
      }
      const std::uint64_t field_len = read_varint(data, len, offset);
      if (field_len > len - offset) {
        throw MacaroonDeserializationException("Truncated field in V2 macaroon header");
      }
      const std::uint8_t* fptr = data + offset;
      offset += static_cast<std::size_t>(field_len);

      if (field == V2_FIELD_LOCATION) {
        m.location_.assign(reinterpret_cast<const char*>(fptr),
                           static_cast<std::size_t>(field_len));
      } else if (field == V2_FIELD_IDENTIFIER) {
        m.identifier_.assign(reinterpret_cast<const char*>(fptr),
                             static_cast<std::size_t>(field_len));
        saw_identifier = true;
      } else {
        throw MacaroonDeserializationException("Unexpected field type in V2 header");
      }
    }
    if (!saw_identifier) {
      throw MacaroonDeserializationException("Missing identifier in V2 macaroon");
    }

    // Секция списка caveats, завершающаяся пустым EOS.
    while (offset < len) {
      const std::uint64_t first_field = read_varint(data, len, offset);
      if (first_field == V2_FIELD_EOS) {
        break;
      }

      Caveat caveat;
      bool saw_cid = false;
      std::uint64_t field = first_field;
      while (true) {
        const std::uint64_t field_len = read_varint(data, len, offset);
        if (field_len > len - offset) {
          throw MacaroonDeserializationException("Truncated field in V2 caveat");
        }
        const std::uint8_t* fptr = data + offset;
        offset += static_cast<std::size_t>(field_len);

        if (field == V2_FIELD_LOCATION) {
          caveat.location.assign(reinterpret_cast<const char*>(fptr),
                                 static_cast<std::size_t>(field_len));
        } else if (field == V2_FIELD_IDENTIFIER) {
          caveat.caveat_id.assign(reinterpret_cast<const char*>(fptr),
                                  static_cast<std::size_t>(field_len));
          saw_cid = true;
        } else if (field == V2_FIELD_VID) {
          caveat.verification_key_id.assign(fptr, fptr + static_cast<std::size_t>(field_len));
        } else {
          throw MacaroonDeserializationException("Unexpected field type in V2 caveat");
        }

        if (offset >= len) {
          throw MacaroonDeserializationException("Unterminated caveat in V2 macaroon");
        }
        field = read_varint(data, len, offset);
        if (field == V2_FIELD_EOS) {
          break;
        }
      }

      if (!saw_cid) {
        throw MacaroonDeserializationException("V2 caveat missing identifier");
      }
      m.caveats_.push_back(std::move(caveat));
    }

    // Финальный пакет подписи.
    if (offset >= len) {
      throw MacaroonDeserializationException("Missing signature in V2 macaroon");
    }
    const std::uint64_t sig_field = read_varint(data, len, offset);
    if (sig_field != V2_FIELD_SIGNATURE) {
      throw MacaroonDeserializationException("Expected signature field in V2 macaroon");
    }
    const std::uint64_t sig_len = read_varint(data, len, offset);
    if (sig_len != SIGNATURE_LEN || offset + SIGNATURE_LEN != len) {
      throw MacaroonDeserializationException("Invalid signature length in V2 macaroon");
    }
    std::memcpy(m.signature_.data(), data + offset, SIGNATURE_LEN);
    return m;
  }

  // Десериализация формата V1.
  Macaroon m;
  m.version_ = MacaroonVersion::V1;
  std::size_t offset = 0;
  std::string key;
  std::vector<std::uint8_t> payload;
  bool saw_identifier = false;
  bool saw_signature = false;

  while (parse_v1_packet(data, len, offset, key, payload)) {
    if (saw_signature) {
      throw MacaroonDeserializationException("Trailing data after V1 macaroon signature");
    }
    if (key == "location") {
      m.location_.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
    } else if (key == "identifier") {
      m.identifier_.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
      saw_identifier = true;
    } else if (key == "cid") {
      Caveat c;
      c.caveat_id.assign(reinterpret_cast<const char*>(payload.data()), payload.size());
      m.caveats_.push_back(std::move(c));
    } else if (key == "vid") {
      if (m.caveats_.empty()) {
        throw MacaroonDeserializationException("V1 vid packet without preceding cid");
      }
      m.caveats_.back().verification_key_id = payload;
    } else if (key == "cl") {
      if (m.caveats_.empty()) {
        throw MacaroonDeserializationException("V1 cl packet without preceding cid");
      }
      m.caveats_.back().location.assign(
          reinterpret_cast<const char*>(payload.data()), payload.size());
    } else if (key == "signature") {
      if (payload.size() != SIGNATURE_LEN) {
        throw MacaroonDeserializationException("Invalid signature length in V1 macaroon");
      }
      std::memcpy(m.signature_.data(), payload.data(), SIGNATURE_LEN);
      saw_signature = true;
    } else {
      throw MacaroonDeserializationException("Unknown V1 macaroon packet key: " + key);
    }
  }

  if (!saw_identifier || !saw_signature) {
    throw MacaroonDeserializationException(
        "Incomplete V1 macaroon: missing identifier or signature");
  }
  return m;
}

Macaroon Macaroon::deserialize_binary(const std::vector<std::uint8_t>& data) {
  return deserialize_binary(data.data(), data.size());
}

Macaroon Macaroon::deserialize(std::string_view serialized) {
  if (serialized.empty()) {
    throw MacaroonDeserializationException("Empty macaroon");
  }
  // Поддерживаем как сырые бинарные V2-макаруны (начинающиеся с 0x02), так и Base64 (V1/V2).
  if (static_cast<std::uint8_t>(serialized[0]) == V2_FORMAT_VERSION) {
    return deserialize_binary(
        reinterpret_cast<const std::uint8_t*>(serialized.data()), serialized.size());
  }
  const std::vector<std::uint8_t> raw = decode_flexible_base64(serialized);
  return deserialize_binary(raw);
}

std::string Macaroon::inspect() const {
  std::ostringstream oss;
  if (!location_.empty()) {
    oss << "location " << location_ << '\n';
  }
  oss << "identifier " << identifier_ << '\n';
  for (const auto& c : caveats_) {
    oss << "cid " << c.caveat_id << '\n';
    if (!c.verification_key_id.empty()) {
      oss << "vid " << b64encode_urlsafe_unpadded(c.verification_key_id) << '\n';
    }
    if (!c.location.empty()) {
      oss << "cl " << c.location << '\n';
    }
  }
  oss << "signature " << signature();
  return oss.str();
}

bool Macaroon::operator==(const Macaroon& other) const {
  return location_ == other.location_ &&
         identifier_ == other.identifier_ &&
         caveats_ == other.caveats_ &&
         constant_time_compare(signature_.data(),
                               signature_.size(),
                               other.signature_.data(),
                               other.signature_.size());
}

// ============================================================================
// Verifier
// ============================================================================

void Verifier::satisfy_exact(std::string predicate) {
  exact_caveats_.insert(std::move(predicate));
}

void Verifier::satisfy_general(GeneralCallback callback) {
  if (callback) {
    general_callbacks_.push_back(std::move(callback));
  }
}

bool Verifier::is_first_party_caveat_satisfied(const std::string& predicate) const {
  if (exact_caveats_.find(predicate) != exact_caveats_.end()) {
    return true;
  }
  for (const auto& cb : general_callbacks_) {
    if (cb && cb(predicate)) {
      return true;
    }
  }
  return false;
}

void Verifier::verify_caveat_chain(
    const Macaroon& root_macaroon,
    const Macaroon& current_macaroon,
    const std::array<std::uint8_t, Macaroon::SIGNATURE_LEN>& derived_key,
    const std::vector<Macaroon>& discharge_macaroons,
    bool is_root,
    std::size_t depth) const {
  if (depth > MAX_DISCHARGE_DEPTH) {
    throw MacaroonVerificationFailedException(
        "Third-party caveat discharge chain too deep");
  }

  auto computed_sig = hmac_sha256_bytes(
      derived_key.data(),
      derived_key.size(),
      reinterpret_cast<const std::uint8_t*>(current_macaroon.identifier().data()),
      current_macaroon.identifier().size());

  for (const auto& caveat : current_macaroon.caveats()) {
    if (caveat.first_party()) {
      if (!is_first_party_caveat_satisfied(caveat.caveat_id)) {
        throw MacaroonVerificationFailedException(
            "Caveat not met: " + caveat.caveat_id);
      }
      computed_sig = hmac_sha256_bytes(
          computed_sig.data(),
          computed_sig.size(),
          reinterpret_cast<const std::uint8_t*>(caveat.caveat_id.data()),
          caveat.caveat_id.size());
    } else {
      const Macaroon* matched_discharge = nullptr;
      for (const auto& discharge : discharge_macaroons) {
        if (discharge.identifier() == caveat.caveat_id) {
          matched_discharge = &discharge;
          break;
        }
      }
      if (matched_discharge == nullptr) {
        throw MacaroonVerificationFailedException(
            "Missing discharge macaroon for third-party caveat: " + caveat.caveat_id);
      }

      const auto caveat_derived_key =
          Macaroon::decrypt_verification_id(computed_sig, caveat.verification_key_id);
      verify_caveat_chain(root_macaroon,
                          *matched_discharge,
                          caveat_derived_key,
                          discharge_macaroons,
                          false,
                          depth + 1);

      computed_sig = Macaroon::chain_third_party_signature(
          computed_sig, caveat.verification_key_id, caveat.caveat_id);
    }
  }

  const auto expected_sig =
      is_root ? computed_sig
              : Macaroon::bind_signature(root_macaroon.signature_bytes(), computed_sig);

  if (!constant_time_compare(expected_sig.data(),
                             expected_sig.size(),
                             current_macaroon.signature_bytes().data(),
                             current_macaroon.signature_bytes().size())) {
    throw MacaroonVerificationFailedException("Signatures do not match");
  }
}

bool Verifier::verify_with_derived_key(
    const Macaroon& macaroon,
    const std::array<std::uint8_t, Macaroon::SIGNATURE_LEN>& derived_key,
    const std::vector<Macaroon>& discharge_macaroons) const {
  verify_caveat_chain(
      macaroon, macaroon, derived_key, discharge_macaroons, true, 0);
  return true;
}

bool Verifier::verify(const Macaroon& macaroon,
                      std::string_view key,
                      const std::vector<Macaroon>& discharge_macaroons) const {
  return verify_with_derived_key(
      macaroon, Macaroon::generate_derived_key(key), discharge_macaroons);
}

bool Verifier::verify(const Macaroon& macaroon,
                      const std::vector<std::uint8_t>& key,
                      const std::vector<Macaroon>& discharge_macaroons) const {
  return verify_with_derived_key(
      macaroon, Macaroon::generate_derived_key(key), discharge_macaroons);
}

// ============================================================================
// Хелперы caveats и функции Synapse (synapse/util/macaroons.py)
// ============================================================================

std::string gen_caveat_time(std::int64_t expiry_ms) {
  return "time < " + std::to_string(expiry_ms);
}

std::string gen_caveat_user_id(std::string_view user_id) {
  std::string out;
  out.reserve(10 + user_id.size());
  out.append("user_id = ");
  out.append(user_id);
  return out;
}

std::string gen_caveat_type(std::string_view type) {
  std::string out;
  out.reserve(7 + type.size());
  out.append("type = ");
  out.append(type);
  return out;
}

std::string gen_caveat_nonce(std::string_view nonce) {
  std::string out = "nonce = ";
  if (nonce.empty()) {
    out.append(random_string_with_symbols(16));
  } else {
    out.append(nonce);
  }
  return out;
}

std::string get_value_from_macaroon(const Macaroon& macaroon,
                                    std::string_view key) {
  std::string prefix;
  prefix.reserve(key.size() + 3);
  prefix.append(key);
  prefix.append(" = ");

  std::optional<std::string> result;
  for (const auto& caveat : macaroon.caveats()) {
    if (!caveat.first_party()) {
      continue;
    }
    if (!caveat.caveat_id.starts_with(prefix)) {
      continue;
    }

    const std::string val = caveat.caveat_id.substr(prefix.size());
    if (!result.has_value()) {
      result = val;
    } else if (val != *result) {
      throw MacaroonVerificationFailedException(
          "Conflicting values for caveat " + std::string(key));
    }
  }

  if (result.has_value()) {
    return *result;
  }

  throw MacaroonVerificationFailedException(
      "No " + std::string(key) + " caveat in macaroon");
}

void satisfy_expiry(Verifier& verifier,
                    std::function<std::int64_t()> get_time_ms) {
  verifier.satisfy_general([get_time_ms = std::move(get_time_ms)](
                               const std::string& caveat) -> bool {
    constexpr std::string_view prefix = "time < ";
    if (!caveat.starts_with(prefix)) {
      return false;
    }
    std::int64_t expiry = 0;
    if (!parse_strict_int64(
            std::string_view(caveat).substr(prefix.size()), expiry)) {
      return false;
    }
    const std::int64_t time_msec = get_time_ms();
    return time_msec < expiry;
  });
}

// ============================================================================
// MacaroonGenerator
// ============================================================================

MacaroonGenerator::MacaroonGenerator(Clock& clock,
                                     std::string location,
                                     std::vector<std::uint8_t> secret_key)
    : clock_(&clock),
      location_(std::move(location)),
      secret_key_(std::move(secret_key)) {}

MacaroonGenerator::MacaroonGenerator(Clock& clock,
                                     std::string location,
                                     std::string_view secret_key)
    : clock_(&clock),
      location_(std::move(location)),
      secret_key_(
          reinterpret_cast<const std::uint8_t*>(secret_key.data()),
          reinterpret_cast<const std::uint8_t*>(secret_key.data()) + secret_key.size()) {}

Macaroon MacaroonGenerator::generate_base_macaroon(std::string_view type) const {
  Macaroon macaroon(location_, "key", secret_key_, MacaroonVersion::V1);
  macaroon.add_first_party_caveat("gen = 1");
  macaroon.add_first_party_caveat(gen_caveat_type(type));
  return macaroon;
}

Verifier MacaroonGenerator::base_verifier(std::string_view type) const {
  Verifier v;
  v.satisfy_exact("gen = 1");
  v.satisfy_exact(gen_caveat_type(type));
  return v;
}

std::string MacaroonGenerator::generate_access_token(
    const std::string& user_id,
    const std::vector<std::string>& extra_caveats,
    std::optional<std::int64_t> duration_in_ms) const {
  Macaroon macaroon = generate_base_macaroon(MacaroonTypes::ACCESS);
  macaroon.add_first_party_caveat(gen_caveat_user_id(user_id));
  macaroon.add_first_party_caveat(gen_caveat_nonce());
  if (duration_in_ms.has_value()) {
    const std::int64_t expiry = clock_->time_msec() + *duration_in_ms;
    macaroon.add_first_party_caveat(gen_caveat_time(expiry));
  }
  for (const auto& caveat : extra_caveats) {
    macaroon.add_first_party_caveat(caveat);
  }
  return macaroon.serialize();
}

VerifiedAccessToken MacaroonGenerator::verify_access_token_details(
    std::string_view token, bool allow_guest) const {
  const Macaroon macaroon = Macaroon::deserialize(token);
  const std::string user_id = get_value_from_macaroon(macaroon, "user_id");

  bool is_guest = false;
  std::optional<std::string> nonce;
  std::optional<std::int64_t> min_expiry;

  for (const auto& caveat : macaroon.caveats()) {
    if (!caveat.first_party()) {
      continue;
    }
    if (caveat.caveat_id == "guest = true") {
      is_guest = true;
    } else if (caveat.caveat_id.starts_with("nonce = ")) {
      nonce = caveat.caveat_id.substr(8);
    } else if (caveat.caveat_id.starts_with("time < ")) {
      std::int64_t exp = 0;
      if (parse_strict_int64(std::string_view(caveat.caveat_id).substr(7), exp)) {
        if (!min_expiry.has_value() || exp < *min_expiry) {
          min_expiry = exp;
        }
      }
    }
  }

  if (is_guest && !allow_guest) {
    throw MacaroonVerificationFailedException("Guest access token not allowed");
  }

  Verifier v = base_verifier(MacaroonTypes::ACCESS);
  if (allow_guest) {
    v.satisfy_exact("guest = true");
  }
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("user_id = "); });
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("nonce = "); });
  satisfy_expiry(v, [this]() { return clock_->time_msec(); });
  v.verify(macaroon, secret_key_);

  return VerifiedAccessToken{user_id, is_guest, std::move(nonce), min_expiry};
}

std::string MacaroonGenerator::verify_access_token(std::string_view token,
                                                   bool allow_guest) const {
  return verify_access_token_details(token, allow_guest).user_id;
}

std::string MacaroonGenerator::generate_guest_access_token(
    const std::string& user_id) const {
  const std::string nonce = random_string_with_symbols(16);
  Macaroon macaroon = generate_base_macaroon(MacaroonTypes::ACCESS);
  macaroon.add_first_party_caveat(gen_caveat_user_id(user_id));
  macaroon.add_first_party_caveat(gen_caveat_nonce(nonce));
  macaroon.add_first_party_caveat("guest = true");
  return macaroon.serialize();
}

std::string MacaroonGenerator::verify_guest_token(std::string_view token) const {
  const Macaroon macaroon = Macaroon::deserialize(token);
  const std::string user_id = get_value_from_macaroon(macaroon, "user_id");

  // Явно проверяем наличие "guest = true", чтобы обычные старые макаруны не проходили
  // проверку как гостевые токены (synapse/util/macaroons.py).
  bool is_guest = false;
  for (const auto& caveat : macaroon.caveats()) {
    if (caveat.first_party() && caveat.caveat_id == "guest = true") {
      is_guest = true;
      break;
    }
  }
  if (!is_guest) {
    throw MacaroonVerificationFailedException("Macaroon is not a guest token");
  }

  Verifier v = base_verifier(MacaroonTypes::ACCESS);
  v.satisfy_exact("guest = true");
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("user_id = "); });
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("nonce = "); });
  satisfy_expiry(v, [this]() { return clock_->time_msec(); });
  v.verify(macaroon, secret_key_);

  return user_id;
}

std::string MacaroonGenerator::generate_short_term_login_token(
    const std::string& user_id,
    std::int64_t duration_in_ms,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id) const {
  const std::int64_t expiry = clock_->time_msec() + duration_in_ms;
  Macaroon macaroon = generate_base_macaroon(MacaroonTypes::LOGIN);
  macaroon.add_first_party_caveat(gen_caveat_user_id(user_id));
  macaroon.add_first_party_caveat(gen_caveat_time(expiry));
  macaroon.add_first_party_caveat(gen_caveat_nonce());
  if (auth_provider_id.has_value()) {
    macaroon.add_first_party_caveat("auth_provider_id = " + *auth_provider_id);
  }
  if (auth_provider_session_id.has_value()) {
    macaroon.add_first_party_caveat("auth_provider_session_id = " +
                                    *auth_provider_session_id);
  }
  return macaroon.serialize();
}

std::string MacaroonGenerator::verify_short_term_login_token(
    std::string_view token) const {
  const Macaroon macaroon = Macaroon::deserialize(token);
  const std::string user_id = get_value_from_macaroon(macaroon, "user_id");

  Verifier v = base_verifier(MacaroonTypes::LOGIN);
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("user_id = "); });
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("nonce = "); });
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("auth_provider_id = "); });
  v.satisfy_general([](const std::string& c) {
    return c.starts_with("auth_provider_session_id = ");
  });
  satisfy_expiry(v, [this]() { return clock_->time_msec(); });
  v.verify(macaroon, secret_key_);

  return user_id;
}

std::string MacaroonGenerator::generate_delete_pusher_token(
    const std::string& user_id,
    const std::string& app_id,
    const std::string& pushkey) const {
  Macaroon macaroon = generate_base_macaroon(MacaroonTypes::DELETE_PUSHER);
  macaroon.add_first_party_caveat(gen_caveat_user_id(user_id));
  macaroon.add_first_party_caveat("app_id = " + app_id);
  macaroon.add_first_party_caveat("pushkey = " + pushkey);
  return macaroon.serialize();
}

std::string MacaroonGenerator::verify_delete_pusher_token(
    std::string_view token,
    const std::string& app_id,
    const std::string& pushkey) const {
  const Macaroon macaroon = Macaroon::deserialize(token);
  const std::string user_id = get_value_from_macaroon(macaroon, "user_id");

  Verifier v = base_verifier(MacaroonTypes::DELETE_PUSHER);
  v.satisfy_exact("app_id = " + app_id);
  v.satisfy_exact("pushkey = " + pushkey);
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("user_id = "); });
  v.verify(macaroon, secret_key_);

  return user_id;
}

std::string MacaroonGenerator::generate_registration_token(
    const std::string& user_id,
    std::optional<std::int64_t> duration_in_ms,
    const std::vector<std::string>& extra_caveats) const {
  Macaroon macaroon = generate_base_macaroon(MacaroonTypes::REGISTRATION);
  if (!user_id.empty()) {
    macaroon.add_first_party_caveat(gen_caveat_user_id(user_id));
  }
  macaroon.add_first_party_caveat(gen_caveat_nonce());
  if (duration_in_ms.has_value()) {
    const std::int64_t expiry = clock_->time_msec() + *duration_in_ms;
    macaroon.add_first_party_caveat(gen_caveat_time(expiry));
  }
  for (const auto& caveat : extra_caveats) {
    macaroon.add_first_party_caveat(caveat);
  }
  return macaroon.serialize();
}

std::string MacaroonGenerator::verify_registration_token(
    std::string_view token) const {
  const Macaroon macaroon = Macaroon::deserialize(token);

  Verifier v = base_verifier(MacaroonTypes::REGISTRATION);
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("user_id = "); });
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("nonce = "); });
  satisfy_expiry(v, [this]() { return clock_->time_msec(); });
  v.verify(macaroon, secret_key_);

  for (const auto& caveat : macaroon.caveats()) {
    if (caveat.first_party() && caveat.caveat_id.starts_with("user_id = ")) {
      return get_value_from_macaroon(macaroon, "user_id");
    }
  }
  return "";
}

std::string MacaroonGenerator::generate_oidc_session_token(
    const std::string& state,
    const OidcSessionData& session_data,
    std::int64_t duration_in_ms) const {
  const std::int64_t now = clock_->time_msec();
  const std::int64_t expiry = now + duration_in_ms;

  Macaroon macaroon = generate_base_macaroon(MacaroonTypes::SESSION);
  macaroon.add_first_party_caveat("state = " + state);
  macaroon.add_first_party_caveat("idp_id = " + session_data.idp_id);
  macaroon.add_first_party_caveat(gen_caveat_nonce(session_data.nonce));
  macaroon.add_first_party_caveat("client_redirect_url = " +
                                  session_data.client_redirect_url);
  macaroon.add_first_party_caveat("ui_auth_session_id = " +
                                  session_data.ui_auth_session_id);
  macaroon.add_first_party_caveat("code_verifier = " +
                                  session_data.code_verifier);
  macaroon.add_first_party_caveat(gen_caveat_time(expiry));

  return macaroon.serialize();
}

OidcSessionData MacaroonGenerator::verify_oidc_session_token(
    std::string_view session, const std::string& state) const {
  const Macaroon macaroon = Macaroon::deserialize(session);

  Verifier v = base_verifier(MacaroonTypes::SESSION);
  v.satisfy_exact("state = " + state);
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("nonce = "); });
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("idp_id = "); });
  v.satisfy_general([](const std::string& c) {
    return c.starts_with("client_redirect_url = ");
  });
  v.satisfy_general([](const std::string& c) {
    return c.starts_with("ui_auth_session_id = ");
  });
  v.satisfy_general(
      [](const std::string& c) { return c.starts_with("code_verifier = "); });
  satisfy_expiry(v, [this]() { return clock_->time_msec(); });

  v.verify(macaroon, secret_key_);

  OidcSessionData data;
  data.nonce = get_value_from_macaroon(macaroon, "nonce");
  data.idp_id = get_value_from_macaroon(macaroon, "idp_id");
  data.client_redirect_url =
      get_value_from_macaroon(macaroon, "client_redirect_url");
  data.ui_auth_session_id =
      get_value_from_macaroon(macaroon, "ui_auth_session_id");
  data.code_verifier = get_value_from_macaroon(macaroon, "code_verifier");
  return data;
}

}  // namespace pcp::util
