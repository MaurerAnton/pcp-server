// server_server.cpp — translation of Conduit commit e08dfd9's
// src/server_server.rs send_request with SRV record support.
//
//   * request bodies travel under the "content" key of the signed JSON
//     (that was fix 873d1915: "http body as content when signing")
//   * federation traffic targets port 8448
//   * NOTE a verbatim upstream quirk: the SIGNED map's destination is
//     hardcoded to "privacytools.io" while the connection itself goes to
//     `destination`. Real remote servers would reject that signature — it is
//     a debugging leftover in the original commit, preserved here on purpose.
//
// Everything else (sign_json, X-Matrix header) matches ruma-signatures.

#include "server_server.hpp"

#include "crypto.hpp"
#include "data.hpp"

#include <httplib.h>

// NEW in e08dfd9: SRV record lookup support (real DNS via libresolv)
#include <netdb.h>
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <resolv.h>

#include <cstring>
#include <set>
#include <string>
#include <vector>

namespace federation {
// NEW in 4cc0a070: request_well_known — resolves a destination's
// /.well-known/matrix/server to its actual m.server. Translated to
// synchronous httplib (upstream used async reqwest).
std::optional<std::string> request_well_known(const std::string& destination) {
  httplib::SSLClient client(destination, 443);
  client.enable_server_certificate_verification(false);  // sandbox proxy MITM
  auto res = client.Get("/.well-known/matrix/server");
  if (!res) return std::nullopt;
  
  nlohmann::json body;
  try {
    body = nlohmann::json::parse(res->body, nullptr, false);
  } catch (const std::exception& ex_var) {
    std::cerr << "[error] Failed to parse .well-known response from " << destination
              << ": " << ex_var.what() << "\n";
    return std::nullopt;
  }
  
  if (body.is_discarded() || !body.contains("m.server") ||
      !body["m.server"].is_string()) {
    return std::nullopt;
  }
  return body["m.server"].get<std::string>();
}

// NEW in e08dfd9: SRV record lookup for federation.
// Queries _matrix._tcp.<hostname> via libresolv (like upstream's trust-dns
// srv_lookup) and returns the lowest-priority (target, port). Anything
// unparseable — including a bare IP literal, which is never a valid SRV
// owner name — yields nullopt so the caller falls back to hostname:8448.
std::optional<std::pair<std::string, uint16_t>> parse_srv_response(
    const uint8_t* msg, size_t len) {
  ns_msg handle;
  if (ns_initparse(msg, len, &handle) < 0) return std::nullopt;
  if (ns_msg_getflag(handle, ns_f_rcode) != ns_r_noerror) return std::nullopt;

  std::optional<std::pair<std::string, uint16_t>> best;
  uint16_t best_priority = 0xffff;
  const int count =
      ns_msg_count(handle, ns_s_an) + ns_msg_count(handle, ns_s_ar);
  for (int i = 0; i < count; ++i) {
    ns_rr rr;
    if (ns_parserr(&handle, ns_s_an, i, &rr) != 0) continue;
    if (ns_rr_type(rr) != ns_t_srv) continue;
    const uint8_t* rdata = ns_rr_rdata(rr);
    if (ns_rr_rdlen(rr) < 6) continue;
    const uint16_t priority =
        static_cast<uint16_t>((rdata[0] << 8) | rdata[1]);
    const uint16_t port =
        static_cast<uint16_t>((rdata[4] << 8) | rdata[5]);
    char target[NS_MAXDNAME] = {0};
    if (ns_name_uncompress(msg, msg + len, rdata + 6, target,
                           sizeof(target)) < 0)
      continue;
    std::string name = target;
    while (!name.empty() && name.back() == '.') name.pop_back();
    if (name.empty() || port == 0) continue;
    if (!best || priority < best_priority) {
      best = std::make_pair(name, port);
      best_priority = priority;
    }
  }
  return best;
}

std::optional<std::pair<std::string, uint16_t>> lookup_srv_record(const std::string& hostname) {
  if (hostname.empty() || hostname.find(':') != std::string::npos) return std::nullopt;
  struct __res_state state;
  if (res_ninit(&state) != 0) return std::nullopt;
  // Bound the query: upstream relies on the resolver config; the sandbox
  // has no network, so fail fast instead of hanging on retries.
  state.retrans = 2;
  state.retry = 1;
  uint8_t answer[NS_PACKETSZ];
  const std::string qname = "_matrix._tcp." + hostname;
  const int len = res_nquery(&state, qname.c_str(), ns_c_in, ns_t_srv,
                             answer, sizeof(answer));
  res_nclose(&state);
  if (len <= 0) return std::nullopt;
  return parse_srv_response(answer, static_cast<size_t>(len));
}

std::optional<nlohmann::json> send_request(
    Data& data, const std::string& destination, const std::string& path,
    const nlohmann::json& content) {
  using json = nlohmann::json;
  // Note: waiting_servers tracking is handled by the caller (FederationSender)
  // to avoid duplicate requests to the same server (ab33236).

  json request_map = json::object();

  // if !http_request.body().is_empty() { request_map.insert("content", ...) }
  if (content.is_object() && !content.empty()) {
    request_map["content"] = content;
  }

  request_map["method"] = "POST";
  request_map["uri"] = path;
  request_map["origin"] = data.hostname();
  request_map["destination"] = destination;

  // Sign the request JSON - use expect instead of unwrap for better error messages
  crypto::sign_json(data.hostname(), data.keypair(), request_map);
  // sign_json is expected to not panic; if it does, it's a programming error

  // X-Matrix origin=...,key="...",sig="..."
  std::string auth = "X-Matrix origin=" + data.hostname() + ",key=\"";
  for (const auto& [server, sigs] : request_map["signatures"].items()) {
    for (auto it = sigs.begin(); it != sigs.end(); ++it) {
      auth += it.key() + "\",sig=\"" + it.value().get<std::string>() + "\"";
    }
    break;  // single key at this commit
  }

  // Resolve actual destination with proper port handling
  // NEW in dd749b8: fix server keys and destination resolution when server name contains port
  std::string actual_destination = destination;
  std::string host_header;
  
  if (destination.find(':') == std::string::npos) {
    // No port specified, check for well-known delegation and SRV records
    std::string delegated_hostname;
    if (auto well_known = request_well_known(destination)) {
      delegated_hostname = *well_known;
      
      // Try SRV record lookup for the delegated hostname
      if (auto srv = lookup_srv_record(delegated_hostname)) {
        // Use SRV record target and port
        auto [target, port] = *srv;
        actual_destination = target + ":" + std::to_string(port);
        host_header = delegated_hostname;  // Use delegated hostname for Host header
      } else {
        // Fallback to well-known hostname with default port
        if (delegated_hostname.find(':') == std::string::npos) {
          actual_destination = delegated_hostname + ":8448";
        } else {
          actual_destination = delegated_hostname;
        }
        host_header = delegated_hostname;
      }
    } else if (destination.find(':') == std::string::npos) {
      // No well-known, use default port
      actual_destination = destination + ":8448";
    }
  }

  // https://destination:8448<path> — federation port.
  httplib::SSLClient client(actual_destination, 8448);
  client.enable_server_certificate_verification(false);  // sandbox proxy MITM
  client.set_connection_timeout(5);
  client.set_read_timeout(30);  // NEW in e08dfd9: 30-second timeout for federation requests
  client.set_write_timeout(30);
  
  httplib::Headers headers{
      {"Authorization", auth},
      {"Content-Type", "application/json"},
  };
  
  // NEW in e08dfd9: Add Host header for virtual hosting when using SRV delegation
  if (!host_header.empty()) {
    headers.emplace("Host", host_header);
  }

  auto res = client.Post(path, headers, request_map.dump(), "application/json");
  if (!res) {
    // error!("{}", e) upstream — logged and swallowed.
    std::cerr << "[error] federation request to " << destination << " failed ("
              << static_cast<int>(res.error()) << ")\n";
    return std::nullopt;
  }

  // Parse response JSON with proper error handling
  json response_json;
  try {
    response_json = json::parse(res->body, nullptr, false);
  } catch (const std::exception& ex_var) {
    std::cerr << "[error] Failed to parse JSON response from " << destination
              << ": " << ex_var.what() << "\n";
    return std::nullopt;
  }
  
  if (response_json.is_discarded()) {
    std::cerr << "[error] Invalid JSON response from " << destination << "\n";
    return std::nullopt;
  }

  return response_json;
}

// NEW in fce2236: better auth chain calculation. The `found` set is threaded
// through the recursion so cyclic auth graphs terminate and shared sub-chains
// are not re-walked (upstream: get_auth_chain_recursive(event_id, found, db)).
std::set<std::string> get_auth_chain_recursive(
    const std::string& event_id, std::set<std::string> found, Data& db) {
  auto pdu_json = db.pdu_get(event_id);
  if (pdu_json.has_value()) {
    try {
      nlohmann::json pdu = nlohmann::json::parse(*pdu_json);
      if (pdu.contains("auth_events") && pdu["auth_events"].is_array()) {
        for (const auto& auth_event : pdu["auth_events"]) {
          std::string aid;
          if (auth_event.is_string()) {
            aid = auth_event.get<std::string>();
          } else if (auth_event.is_array() && !auth_event.empty() &&
                     auth_event[0].is_string()) {
            aid = auth_event[0].get<std::string>();
          }
          if (!aid.empty() && !found.count(aid)) {
            found.insert(aid);
            found = get_auth_chain_recursive(aid, std::move(found), db);
          }
        }
      }
    } catch (const std::exception&) {
      // Ignore malformed PDUs (upstream only warns on missing PDUs).
    }
  } else {
    std::cerr << "[warn] Could not find pdu mentioned in auth events.\n";
  }
  return found;
}

std::set<std::string> get_auth_chain(
    Data& db, const std::vector<std::string>& starting_events) {
  std::set<std::string> full_auth_chain;
  for (const auto& event_id : starting_events) {
    auto chain = get_auth_chain_recursive(event_id, std::set<std::string>{}, db);
    full_auth_chain.insert(chain.begin(), chain.end());
  }
  return full_auth_chain;
}

}  // namespace federation
