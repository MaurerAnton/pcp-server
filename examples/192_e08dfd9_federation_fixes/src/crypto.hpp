// crypto.hpp — ruma_signatures::reference_hash, translated.
//
//   "$" + base64_url_nopad(sha256(canonical_json(redact(event))))
//
// SHA-256 via OpenSSL; redaction follows the room v1-v4 era algorithm
// ruma-signatures applied in 2020; canonical JSON = nlohmann sorted dump().
#pragma once

#include <nlohmann/json.hpp>

#include <optional>
#include <string>

namespace crypto {

using json = nlohmann::json;

std::string sha256(const std::string& input);              // raw 32 bytes
std::string base64_url_nopad(const std::string& raw);
json redact(const json& event);
std::string reference_hash(const json& event);

// --- NEW in b0d9ccdb: Ed25519 (ruma_signatures::Ed25519KeyPair) --------------
// NEW in dd749b8ae: the keypair is a versioned blob, <version> 0xff <32B
// seed (see utils::generate_keypair); key ids are "ed25519:<version>".
// All functions below accept the blob and split it internally, so the
// version label and the key bytes can never disagree.
std::string ed25519_generate_seed();  // 32 random bytes
// Version label of a keypair blob ("" when malformed).
std::string keypair_version(const std::string& keypair);
std::string ed25519_public_b64(const std::string& keypair);  // base64url, no pad
std::string ed25519_sign(const std::string& keypair, const std::string& msg);
bool ed25519_verify(const std::string& pub_b64, const std::string& msg,
                    const std::string& sig_b64);

// ruma_signatures::hash_and_sign_event(hostname, keypair, event):
//   hashes.sha256 = sha256(canonical(redact(event)))
//   signatures[hostname]["ed25519:<version>"] = sign(canonical(event))
void hash_and_sign_event(const std::string& hostname, const std::string& keypair,
                         json& event);

// ruma_signatures::sign_json(hostname, keypair, json): adds
// signatures[hostname]["ed25519:<version>"] over canonical(json minus
// signatures). Used for key documents and federation requests (no content
// hash involved).
void sign_json(const std::string& hostname, const std::string& keypair, json& obj);

// --- NEW in d49911c: m.login.token verification (jsonwebtoken HS256) --------
// Verifies a compact JWT signed with the server's jwt_secret and returns its
// payload. Checks alg == "HS256", the HMAC-SHA256 signature (constant-time
// compare) and expiry ("exp" must be absent or in the future). Returns
// nullopt on any failure. Mirrors jsonwebtoken::decode::<Claims> with
// Validation::default().
std::optional<json> jwt_verify_hs256(const std::string& secret,
                                     const std::string& token);


}  // namespace crypto
