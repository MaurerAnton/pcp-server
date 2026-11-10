// server_server.hpp — translation of Conduit's src/server_server.rs
// (send_request from b0d9ccdb; server identity routes arrive in 1af6dd98).
// fce2236: improved auth chain calculation with cycle detection.

#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <optional>
#include <set>
#include <string>

class Data;

namespace federation {

// Signs {method, uri, origin, destination, content} and POSTs it to
// https://destination<path>. Returns the parsed JSON response or nullopt.
// Updated in f7816b1 to take Data& (Globals) instead of individual params.
std::optional<nlohmann::json> send_request(
    Data& data, const std::string& destination, const std::string& path,
    const nlohmann::json& content = {});
// NEW in 4cc0a070: request_well_known — fetches
// https://<destination>/.well-known/matrix/server and returns the m.server
// delegation hint. Returns nullopt on any network/parse/format error.
std::optional<std::string> request_well_known(const std::string& destination);

// NEW in fce2236: improved auth chain calculation with cycle detection.
// Returns the transitive closure of auth event IDs for the given starting events.
std::set<std::string> get_auth_chain(Data& db, const std::vector<std::string>& starting_events);

// NEW in e08dfd9: SRV lookup for federation delegation.
// Parses a raw DNS response buffer for _matrix._tcp SRV records (lowest
// priority wins); exposed for unit testing without network access.
std::optional<std::pair<std::string, uint16_t>> parse_srv_response(
    const uint8_t* msg, size_t len);
// Full lookup: queries _matrix._tcp.<hostname>, parses, nullopt on any
// failure (caller falls back to hostname:8448).
std::optional<std::pair<std::string, uint16_t>> lookup_srv_record(
    const std::string& hostname);

}  // namespace federation
