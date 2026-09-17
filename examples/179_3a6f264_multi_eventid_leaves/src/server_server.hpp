// server_server.hpp — translation of Conduit's src/server_server.rs
// (send_request from b0d9ccdb; server identity routes arrive in 1af6dd98).
// fce2236: improved auth chain calculation with cycle detection.

#pragma once

#include <nlohmann/json.hpp>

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

}  // namespace federation
