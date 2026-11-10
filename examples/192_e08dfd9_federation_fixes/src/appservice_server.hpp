#pragma once

#include "data.hpp"
#include "ruma_wrapper.hpp"

#include <nlohmann/json.hpp>
#include <optional>
#include <string>
#include <vector>

namespace appservice {

struct AppserviceRegistration {
    std::string id;
    std::string url;
    std::string as_token;
    std::string hs_token;
    std::string sender_localpart;
    std::vector<std::string> namespaces_users;
    std::vector<std::string> namespaces_aliases;
    std::vector<std::string> namespaces_rooms;
    bool rate_limited = false;
};

struct AppserviceRegistrationResponse {
    std::string id;
    std::string as_token;
    std::string hs_token;
    std::string sender_localpart;
};

struct SendTransactionMessageResponse {
    nlohmann::json pdus = nlohmann::json::object();
};

class AppserviceManager {
public:
    AppserviceManager(class Data& data);

    // Register a new appservice
    nlohmann::json register_appservice(
        const nlohmann::json& request);

    // Get appservice info
    std::optional<AppserviceRegistration> get_appservice(const std::string& appservice_id) const;

    // All registrations (for namespace matching).
    std::vector<AppserviceRegistration> all_registrations() const;

    // NEW in f2ec2be: ask appservices whose alias namespace matches for a
    // room alias (upstream: Regex.is_match + query_room_alias request).
    // Returns {room_id, servers} on the first successful answer.
    std::optional<std::pair<std::string, std::vector<std::string>>> query_alias(
        const std::string& room_alias) const;

    // Handle appservice transaction
    nlohmann::json handle_transaction(
        const std::string& appservice_id,
        const nlohmann::json& request);

private:
    class Data& data_;
    mutable std::mutex mutex_;
    std::map<std::string, AppserviceRegistration> appservices_;
};

}  // namespace appservice