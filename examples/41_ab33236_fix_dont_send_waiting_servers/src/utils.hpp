// utils.hpp — translation of Conduit's src/utils.rs through fa322689
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

namespace utils {

std::string vec_to_bytes(const std::vector<std::string>& strings);
std::vector<std::string> bytes_to_vec(const std::string& bytes);
uint64_t millis_since_unix_epoch();

// NEW in fa322689:
uint64_t u64_from_bytes(const std::string& bytes);             // u64::from_be_bytes
std::string increment(const std::optional<std::string>& old);  // be counter + 1

// NEW in fa9e127a (utils.rs):
std::string random_string(size_t length);  // Alphanumeric, like upstream's rng

// NEW in dd749b8ae (utils.rs): versioned keypair blob: random_string(8) +
// 0xff + 32-byte Ed25519 secret. The prefix is the key *version* label used
// in "ed25519:<version>" key ids; see load_or_generate_keypair.
std::string generate_keypair();
// Calculate a new hash for the given password (Argon2id encoded PHC string).
std::optional<std::string> calculate_hash(const std::string& password);

}  // namespace utils
