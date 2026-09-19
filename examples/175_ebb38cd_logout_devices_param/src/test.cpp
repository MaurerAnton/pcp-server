// test.cpp — translation of Conduit commit fa9e127a's src/test.rs
//
// Upstream (rocket::local::Client, in-process):
//   register_login:                          first POST /register -> 401 + flows
//   login_after_register_correct_password:   dummy-auth register -> login 200
//   login_after_register_incorrect_password: register -> login -> M_FORBIDDEN 403
//
// UIAA (c85d363d) is now translated, so the first register returns 401 with
// the m.login.dummy flow and the second (dummy-auth) register succeeds.
//
// Environment note: this sandbox only routes loopback connections between
// separate processes, so the harness spawns ./server as a child process
// instead of using an in-process client.

#include "crypto.hpp"
#include "routes.hpp"
#include "ruma_wrapper.hpp"

#include <httplib.h>

#include <csignal>
#include <sys/wait.h>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>

namespace {

constexpr const char* kPort = "18099";

int failures = 0;

void expect(bool condition, const char* what) {
  std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << std::endl;
  if (!condition) ++failures;
}

void registration_init(std::string* body) {
  // fn registration_init() -> &'static str
  *body = R"({
    "username": "cheeky_monkey",
    "password": "ilovebananas",
    "device_id": "GHTYAJCE",
    "initial_device_display_name": "Jungle Phone",
    "inhibit_login": false
  })";
}

void login_with_password(const char* password, std::string* body) {
  nlohmann::json j{
      {"type", "m.login.password"},
      {"identifier", {{"type", "m.id.user"}, {"user", "cheeky_monkey"}}},
      {"password", password},
      {"initial_device_display_name", "Jungle Phone"},
  };
  *body = j.dump();
}

std::string server_url() { return std::string("http://127.0.0.1:") + kPort; }

bool wait_for_server(httplib::Client& client) {
  // 60s budget: a cold RocksDB open on a loaded box can take >10s.
  for (int i = 0; i < 600; ++i) {
    if (auto r = client.Get("/_matrix/client/versions")) return true;
    std::this_thread::sleep_for(std::chrono::milliseconds(100));
  }
  return false;
}

}  // namespace

int main() {
  const char* home = ::getenv("HOME");
  const std::filesystem::path data_dir =
      (home ? std::filesystem::path{home} : std::filesystem::path{"/tmp"}) /
      ".local/share/conduit-step07-tests";
  std::filesystem::remove_all(data_dir);  // Database::try_remove("temp")

  // Spawn the real server binary as a child process.
  const std::string cmd = std::string(TEST_SERVER_BINARY) + " --port " + kPort +
                          " --data-dir " + data_dir.string() +
                          " >> /tmp/opencode/child_server.log 2>&1 & echo $!";
  FILE* pipe = ::popen(cmd.c_str(), "r");
  if (!pipe) {
    std::cout << "FATAL: cannot spawn server\n";
    return 2;
  }
  pid_t server_pid = 0;
  char buf[64] = {};
  if (::fgets(buf, sizeof(buf), pipe)) server_pid = static_cast<pid_t>(::atoi(buf));
  ::pclose(pipe);
  std::cout << "[dbg] server pid: " << server_pid << std::endl;

  httplib::Client client(server_url());
  client.set_read_timeout(std::chrono::seconds(30));

  if (!wait_for_server(client)) {
    std::cout << "FATAL: server did not come up\n";
    if (server_pid) ::kill(server_pid, SIGKILL);
    return 2;
  }

  // ---- register_login: first POST /register -> 401 + flows (UIAA) -----------
  std::string reg_body;
  registration_init(&reg_body);
  auto r = client.Post("/_matrix/client/r0/register", reg_body, "application/json");
  bool first_401 = r && r->status == 401 &&
                   r->body.find("m.login.dummy") != std::string::npos;
  expect(first_401, "first register returns 401 + flows");

  // Complete the m.login.dummy stage (upstream: dummy auth registers directly).
  std::string session;
  if (r && r->status == 401) {
    auto body = nlohmann::json::parse(r->body, nullptr, false);
    if (!body.is_discarded()) session = body.value("session", "");
  }
  auto reg = nlohmann::json::parse(reg_body, nullptr, false);
  if (!reg.is_discarded()) {
    reg["auth"] = {{"type", "m.login.dummy"}, {"session", session}};
    r = client.Post("/_matrix/client/r0/register", reg.dump(), "application/json");
  }
  expect(r && r->status == 200, "register returns 200");

  // ---- login_after_register_correct_password --------------------------------
  std::string good;
  login_with_password("ilovebananas", &good);
  r = client.Post("/_matrix/client/r0/login", good, "application/json");
  expect(r && r->status == 200, "login with correct password returns 200");

  std::string access_token;
  if (r && r->status == 200) {
    auto body = nlohmann::json::parse(r->body, nullptr, false);
    if (!body.is_discarded()) access_token = body.value("access_token", "");
  }

  // ---- NEW in b0d9ccdb: stored events carry verifiable Ed25519 signatures ---
  {
    httplib::Headers auth{{"Authorization", "Bearer " + access_token}};
    auto sres = client.Post("/_matrix/client/r0/createRoom", auth,
                            nlohmann::json{{"name", "Sig Check"}}.dump(),
                            "application/json");
    std::cout << "[dbg] createRoom=" << (sres ? sres->status : -1)
              << " token_len=" << access_token.size() << std::endl;
    if (sres) std::cout << "[dbg] room body=" << sres->body.substr(0,80) << std::endl;
    if (sres && sres->status == 200) {
      auto room = nlohmann::json::parse(sres->body, nullptr, false);
      client.Put(std::string("/_matrix/client/r0/rooms/") +
                     room.value("room_id", "") + "/send/m.room.message/t1",
                 auth,
                 nlohmann::json{{"msgtype", "m.text"}, {"body", "sign me"}}
                     .dump(),
                 "application/json");
    }
    r = client.Get("/_matrix/client/r0/sync",
                   {{"Authorization", "Bearer " + access_token}});
    std::cout << "[dbg] sync=" << (r ? r->status : -1)
              << " bytes=" << (r ? r->body.size() : 0) << std::endl;
    bool signed_ok = false;
    std::string key_id, sig;
    if (r && r->status == 200) {
      auto body = nlohmann::json::parse(r->body, nullptr, false);
      for (auto& [rid, room] : body["rooms"]["join"].items()) {
        for (auto& ev : room["timeline"]["events"]) {
          const std::string host = "localhost";
          if (!ev.contains("signatures")) continue;
          for (auto& [s, ks] : ev["signatures"].items())
            for (auto& [k, v] : ks.items()) { key_id = k; sig = v; }
          nlohmann::json to_verify = ev;
          to_verify.erase("signatures");
          to_verify.erase("unsigned");
          signed_ok = crypto::ed25519_verify(
              key_id.substr(8), to_verify.dump(), sig);
          if (signed_ok) break;
        }
      }
    }
    if (!signed_ok) {
      std::cout << "[dbg] last checked key_id=" << key_id
                << " sig=" << sig.substr(0, 16) << "...\n";
    }
    expect(signed_ok, "synced event signature verifies against embedded key");
  }

  // ---- NEW in 1af6dd98: server publishes signed keys; verify PDU EXTERNALLY --
  {
    auto keys = client.Get("/_matrix/key/v2/server");
    bool doc_ok = false, pdu_ok = false;
    std::string pub_b64;
    if (keys && keys->status == 200) {
      auto doc = nlohmann::json::parse(keys->body, nullptr, false);
      if (!doc.is_discarded() && doc.contains("verify_keys")) {
        for (auto& [kid, entry] : doc["verify_keys"].items()) {
          pub_b64 = entry.value("key", "");
          // The key document itself must carry a valid self-signature.
          nlohmann::json to_check = doc;
          to_check.erase("signatures");
          const std::string server_name = doc.value("server_name", "");
          doc_ok = crypto::ed25519_verify(
              pub_b64, to_check.dump(),
              doc["signatures"][server_name].value(kid, ""));
        }
      }
    }
    expect(doc_ok, "key document self-signature verifies");

    // Pull a synced event and verify it against the PUBLISHED key — the same
    // flow a federating homeserver would use (fetch keys, then verify).
    r = client.Get("/_matrix/client/r0/sync",
                   {{"Authorization", "Bearer " + access_token}});
    if (r && r->status == 200) {
      auto body = nlohmann::json::parse(r->body, nullptr, false);
      for (auto& [rid, room] : body["rooms"]["join"].items())
        for (auto& ev : room["timeline"]["events"]) {
          std::string key_id, sig;
          for (auto& [s, ks] : ev["signatures"].items())
            for (auto& [k, v] : ks.items()) { key_id = k; sig = v; }
          nlohmann::json to_verify = ev;
          to_verify.erase("signatures");
          to_verify.erase("unsigned");
          if (!pub_b64.empty() &&
              crypto::ed25519_verify(pub_b64, to_verify.dump(), sig)) {
            pdu_ok = true;
            break;
          }
        }
    }
    expect(pdu_ok, "event signature verifies against published key");
  }

  // ---- login_after_register_incorrect_password ------------------------------
  std::string bad;
  login_with_password("idontlovebananas", &bad);
  r = client.Post("/_matrix/client/r0/login", bad, "application/json");
  bool forbidden =
      r && r->status == 403 && r->body.find("M_FORBIDDEN") != std::string::npos;
  expect(forbidden, "login with incorrect password returns M_FORBIDDEN 403");

  // ---- NEW in ebb38cd: logout_devices on password change --------------------
  const std::string logout_localpart = "logout_devices_user";
  const std::string logout_device_a = "LOGOUTDEVICEA";
  const std::string logout_device_b = "LOGOUTDEVICEB";
  const std::string initial_password = "initial-password-1";
  const std::string temporary_password = "temporary-password-2";
  const std::string final_password = "final-password-3";
  const std::string other_password = "other-password-4";
  auto sync_status = [&](const std::string& token) {
    auto sync_response = client.Get(
        "/_matrix/client/r0/sync",
        {{"Authorization", "Bearer " + token}});
    return sync_response ? sync_response->status : -1;
  };

  nlohmann::json logout_register = {
      {"username", logout_localpart},
      {"password", initial_password},
      {"device_id", logout_device_a},
      {"initial_device_display_name", "Device A"},
      {"inhibit_login", false},
  };
  auto password_test = client.Post("/_matrix/client/r0/register",
                                   logout_register.dump(),
                                   "application/json");
  expect(password_test && password_test->status == 401,
         "password-change user starts UIAA with 401");
  std::string logout_session;
  if (password_test && password_test->status == 401) {
    auto uiaa = nlohmann::json::parse(password_test->body, nullptr, false);
    if (!uiaa.is_discarded()) logout_session = uiaa.value("session", "");
  }
  logout_register["auth"] = {{"type", "m.login.dummy"},
                             {"session", logout_session}};
  password_test = client.Post("/_matrix/client/r0/register",
                              logout_register.dump(), "application/json");
  expect(password_test && password_test->status == 200,
         "password-change user registers with dummy auth");
  std::string token_a;
  if (password_test && password_test->status == 200) {
    auto registered = nlohmann::json::parse(password_test->body, nullptr, false);
    if (!registered.is_discarded()) {
      token_a = registered.value("access_token", "");
    }
  }

  nlohmann::json second_login = {
      {"type", "m.login.password"},
      {"identifier",
       {{"type", "m.id.user"}, {"user", logout_localpart}}},
      {"password", initial_password},
      {"device_id", logout_device_b},
  };
  password_test = client.Post("/_matrix/client/r0/login", second_login.dump(),
                              "application/json");
  expect(password_test && password_test->status == 200,
         "second device logs in before changing password");
  std::string token_b;
  if (password_test && password_test->status == 200) {
    auto logged_in = nlohmann::json::parse(password_test->body, nullptr, false);
    if (!logged_in.is_discarded()) {
      token_b = logged_in.value("access_token", "");
    }
  }

  auto change_password = [&](const std::string& current_password,
                             const std::string& replacement_password,
                             nlohmann::json logout_devices) {
    nlohmann::json change = {
        {"new_password", replacement_password},
        {"auth",
         {{"type", "m.login.password"}, {"password", current_password}}},
    };
    if (!logout_devices.is_null()) change["logout_devices"] = logout_devices;
    return client.Post("/_matrix/client/r0/account/password",
                       {{"Authorization", "Bearer " + token_a}},
                       change.dump(), "application/json");
  };

  // An explicit false keeps the other device signed in.
  password_test = change_password(initial_password, temporary_password, false);
  expect(password_test && password_test->status == 200,
         "logout_devices=false changes password");
  expect(sync_status(token_b) == 200,
         "logout_devices=false keeps the other device signed in");

  // A non-boolean is rejected as a malformed request.
  password_test =
      change_password(temporary_password, temporary_password, "yes");
  expect(password_test && password_test->status == 400 &&
             password_test->body.find("M_INVALID_PARAM") != std::string::npos,
         "non-boolean logout_devices is rejected");

  // An explicit true removes the other device but keeps the current one.
  password_test = change_password(temporary_password, final_password, true);
  expect(password_test && password_test->status == 200,
         "logout_devices=true changes password");
  expect(sync_status(token_a) == 200,
         "logout_devices=true keeps the current device signed in");
  expect(sync_status(token_b) == 401,
         "logout_devices=true removes the other device");

  // A missing field retains upstream's default-true behavior.
  second_login["password"] = final_password;
  password_test = client.Post("/_matrix/client/r0/login", second_login.dump(),
                              "application/json");
  expect(password_test && password_test->status == 200,
         "second device logs in again before default check");
  if (password_test && password_test->status == 200) {
    auto logged_in = nlohmann::json::parse(password_test->body, nullptr, false);
    if (!logged_in.is_discarded()) {
      token_b = logged_in.value("access_token", "");
    }
  }
  password_test = change_password(final_password, other_password, nullptr);
  expect(password_test && password_test->status == 200,
         "omitted logout_devices changes password");
  expect(sync_status(token_b) == 401,
         "omitted logout_devices removes the other device");

  if (server_pid) ::kill(server_pid, SIGTERM);

  std::cout << (failures ? "TESTS FAILED\n" : "ALL TESTS PASSED\n");
  return failures ? 1 : 0;
}
