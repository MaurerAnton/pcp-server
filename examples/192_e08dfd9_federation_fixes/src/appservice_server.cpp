#include "appservice_server.hpp"
#include "crypto.hpp"
#include "data.hpp"
#include "ruma_wrapper.hpp"

#include <httplib.h>

#include <nlohmann/json.hpp>
#include <mutex>
#include <random>
#include <regex>

namespace appservice {

AppserviceManager::AppserviceManager(class Data& data) : data_(data) {}

// Generate a random token
static std::string generate_token() {
    static const char alphanum[] =
        "0123456789"
        "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
        "abcdefghijklmnopqrstuvwxyz";
    std::string token;
    token.reserve(32);
    thread_local std::mt19937_64 rng{std::random_device{}()};
    std::uniform_int_distribution<size_t> dist(0, sizeof(alphanum) - 2);
    for (size_t i = 0; i < 32; ++i) {
        token += alphanum[dist(rng)];
    }
    return token;
}

nlohmann::json AppserviceManager::register_appservice(
    const nlohmann::json& request) {
    std::lock_guard<std::mutex> lock(mutex_);

    // Generate tokens
    std::string as_token = generate_token();
    std::string hs_token = generate_token();

    // Generate appservice ID
    std::string appservice_id = "appsvc_" + generate_token();

    // Create appservice registration
    AppserviceRegistration reg;
    reg.id = appservice_id;
    reg.url = request.value("url", "");
    reg.as_token = as_token;
    reg.hs_token = hs_token;
    reg.sender_localpart = request.value("sender_localpart", "");
    reg.namespaces_users = request.value("namespaces", nlohmann::json::object()).value("users", std::vector<std::string>{});
    reg.namespaces_aliases = request.value("namespaces", nlohmann::json::object()).value("aliases", std::vector<std::string>{});
    reg.namespaces_rooms = request.value("namespaces", nlohmann::json::object()).value("rooms", std::vector<std::string>{});
    reg.rate_limited = request.value("rate_limited", false);

    appservices_[appservice_id] = std::move(reg);

    nlohmann::json response;
    response["id"] = appservice_id;
    response["as_token"] = as_token;
    response["hs_token"] = hs_token;
    response["sender_localpart"] = request.value("sender_localpart", "");

    return response;
}

std::optional<AppserviceRegistration> AppserviceManager::get_appservice(
    const std::string& appservice_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = appservices_.find(appservice_id);
    if (it != appservices_.end()) {
        return it->second;
    }
    return std::nullopt;
}

std::vector<AppserviceRegistration> AppserviceManager::all_registrations() const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<AppserviceRegistration> out;
    for (const auto& [id, reg] : appservices_) out.push_back(reg);
    return out;
}

namespace {
// Percent-encode a path segment (upstream ruma percent-encodes the alias
// in the query URL the same way).
std::string path_encode(const std::string& s) {
    static const char* hex = "0123456789ABCDEF";
    std::string out;
    for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
            out += static_cast<char>(c);
        } else {
            out += '%';
            out += hex[c >> 4];
            out += hex[c & 0xF];
        }
    }
    return out;
}
}  // namespace

std::optional<std::pair<std::string, std::vector<std::string>>>
AppserviceManager::query_alias(const std::string& room_alias) const {
    // Snapshot the registrations so no lock is held during HTTP.
    const std::vector<AppserviceRegistration> regs = all_registrations();
    for (const auto& reg : regs) {
        bool claimed = false;
        for (const auto& pattern : reg.namespaces_aliases) {
            try {
                // Upstream Regex::is_match is an unanchored search.
                if (std::regex_search(room_alias, std::regex(pattern))) {
                    claimed = true;
                    break;
                }
            } catch (const std::regex_error&) {
                continue;  // ignore invalid admin-supplied patterns
            }
        }
        if (!claimed || reg.url.empty()) continue;
        httplib::Client client(reg.url.c_str());
        client.set_connection_timeout(5);
        client.set_read_timeout(10);
        auto res = client.Get(("/rooms/" + path_encode(room_alias)).c_str());
        if (!res || res->status != 200) continue;
        nlohmann::json body =
            nlohmann::json::parse(res->body, nullptr, false);
        if (body.is_discarded() || !body.contains("room_id") ||
            !body["room_id"].is_string())
            continue;
        std::vector<std::string> servers;
        if (body.contains("servers") && body["servers"].is_array()) {
            for (const auto& s : body["servers"])
                if (s.is_string()) servers.push_back(s.get<std::string>());
        }
        return std::make_pair(body["room_id"].get<std::string>(),
                              std::move(servers));
    }
    return std::nullopt;
}

nlohmann::json AppserviceManager::handle_transaction(
    const std::string& appservice_id,
    const nlohmann::json& request) {
    std::lock_guard<std::mutex> lock(mutex_);

    auto it = appservices_.find(appservice_id);
    if (it == appservices_.end()) {
        // Return error response
        nlohmann::json error;
        error["errcode"] = "M_NOT_FOUND";
        error["error"] = "Appservice not found";
        return error;
    }

    const auto& appservice = it->second;

    // Verify hs_token
    // TODO: Verify hs_token from request

    nlohmann::json response;
    response["pdus"] = nlohmann::json::object();

    // Process each PDU in the transaction
    if (request.contains("pdus") && request["pdus"].is_array()) {
        for (const auto& pdu : request["pdus"]) {
            // TODO: Process each PDU
            // This is a simplified implementation
        }
    }

    return response;
}

}  // namespace appservice