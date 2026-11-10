// test.cpp — translation of Conduit commit fa9e127a's src/test.rs
//
// Upstream (rocket::local::Client, in-process):
//   register_login:                          first POST /register -> 401 + flows
//   login_after_register_correct_password:   dummy-auth register -> login 200
//   login_after_register_incorrect_password: register -> login -> M_FORBIDDEN 403
//
// UIAA (c85d363d) is translated, so the first register returns 401 with
// the m.login.dummy flow and the second (dummy-auth) register succeeds.
//
// Environment note: this sandbox only routes loopback connections between
// separate processes, so the harness spawns ./server as a child process
// instead of using an in-process client.

#include "crypto.hpp"
#include "data.hpp"
#include "routes.hpp"
#include "ruma_wrapper.hpp"
#include "server_server.hpp"

#include <httplib.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>

#include <chrono>
#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <set>
#include <string>
#include <vector>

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
  for (int i = 0; i < 100; ++i) {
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
                          " --jwt-secret testsecret123" +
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

  // ---- versions + CORS (34a53ce2, kept through the tip era) -----------------
  {
    auto v = client.Get("/_matrix/client/versions");
    bool versions_ok = false;
    if (v && v->status == 200) {
      auto body = nlohmann::json::parse(v->body, nullptr, false);
      versions_ok =
          !body.is_discarded() && body.contains("versions") &&
          std::find(body["versions"].begin(), body["versions"].end(), "r0.5.0") !=
              body["versions"].end() &&
          body.contains("unstable_features") &&
          body["unstable_features"].value("org.matrix.e2e_cross_signing", false) == true;
    }
    expect(versions_ok, "versions list r0.5.0/r0.6.0 + e2e_cross_signing flag");
    expect(v && v->has_header("Access-Control-Allow-Origin"),
           "CORS allow-origin header present");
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

  // ---- NEW in 4cf3c43: canonical alias set on room creation -------------
  // Returns the "alias" of the room's m.room.canonical_alias event in the
  // /sync timeline, or "" when the room has none.
  auto canonical_alias_of = [&](const std::string& room_id) {
    std::string alias;
    auto sync =
        client.Get("/_matrix/client/r0/sync", {{"Authorization", "Bearer " + access_token}});
    if (sync && sync->status == 200) {
      auto body = nlohmann::json::parse(sync->body, nullptr, false);
      if (!body.is_discarded() && body.contains("rooms") && body["rooms"].contains("join") &&
          body["rooms"]["join"].contains(room_id)) {
        for (auto& ev : body["rooms"]["join"][room_id]["timeline"]["events"]) {
          if (ev.value("type", "") == "m.room.canonical_alias" && ev.contains("content"))
            alias = ev["content"].value("alias", "");
        }
      }
    }
    return alias;
  };
  {
    httplib::Headers auth{{"Authorization", "Bearer " + access_token}};
    auto aliased = client.Post("/_matrix/client/r0/createRoom", auth,
                               nlohmann::json{{"room_alias_name", "canoncheck"}}.dump(),
                               "application/json");
    expect(aliased && aliased->status == 200, "createRoom with alias returns 200");
    if (aliased && aliased->status == 200) {
      auto room = nlohmann::json::parse(aliased->body, nullptr, false);
      expect(canonical_alias_of(room.value("room_id", "")) == "#canoncheck:localhost",
             "creation sets m.room.canonical_alias state event");
    }
    auto plain = client.Post("/_matrix/client/r0/createRoom", auth,
                             nlohmann::json::object().dump(), "application/json");
    expect(plain && plain->status == 200, "createRoom without alias returns 200");
    if (plain && plain->status == 200) {
      auto room = nlohmann::json::parse(plain->body, nullptr, false);
      expect(canonical_alias_of(room.value("room_id", "")).empty(),
             "room without alias has no m.room.canonical_alias event");
    }
  }

  // ---- NEW in 989a20e: rooms can be created with a version ------------------
  // Returns the room_version found in the room's m.room.create event
  // (via /sync timeline), or "" when absent.
  auto create_version_of = [&](const std::string& room_id) {
    std::string version;
    auto sync =
        client.Get("/_matrix/client/r0/sync", {{"Authorization", "Bearer " + access_token}});
    if (sync && sync->status == 200) {
      auto body = nlohmann::json::parse(sync->body, nullptr, false);
      if (!body.is_discarded() && body.contains("rooms") && body["rooms"].contains("join") &&
          body["rooms"]["join"].contains(room_id)) {
        for (auto& ev : body["rooms"]["join"][room_id]["timeline"]["events"]) {
          if (ev.value("type", "") == "m.room.create" && ev.contains("content"))
            version = ev["content"].value("room_version", "");
        }
      }
    }
    return version;
  };
  {
    httplib::Headers auth{{"Authorization", "Bearer " + access_token}};
    // Explicit version 5 lands in the create event.
    auto v5 = client.Post("/_matrix/client/r0/createRoom", auth,
                          nlohmann::json{{"room_version", "5"}}.dump(), "application/json");
    expect(v5 && v5->status == 200, "createRoom with room_version 5 returns 200");
    if (v5 && v5->status == 200) {
      auto room = nlohmann::json::parse(v5->body, nullptr, false);
      expect(create_version_of(room.value("room_id", "")) == "5",
             "create event carries room_version 5");
    }
    // Unsupported versions are rejected like upstream (M_UNSUPPORTED_ROOM_VERSION).
    auto bad = client.Post("/_matrix/client/r0/createRoom", auth,
                           nlohmann::json{{"room_version", "1"}}.dump(), "application/json");
    expect(bad && bad->status == 400 &&
               bad->body.find("M_UNSUPPORTED_ROOM_VERSION") != std::string::npos,
           "createRoom with room_version 1 returns 400 M_UNSUPPORTED_ROOM_VERSION");
    // No version requested: upstream default (6).
    auto def = client.Post("/_matrix/client/r0/createRoom", auth, nlohmann::json::object().dump(),
                           "application/json");
    expect(def && def->status == 200, "createRoom without version returns 200");
    if (def && def->status == 200) {
      auto room = nlohmann::json::parse(def->body, nullptr, false);
      expect(create_version_of(room.value("room_id", "")) == "6",
             "create event defaults to room_version 6");
    }
  }

  // ---- NEW in a119d85: push rule settings --------------------------------
  {
    httplib::Headers auth{{"Authorization", "Bearer " + access_token}};
    const std::string base = "/_matrix/client/r0/pushrules/";
    // Seeded server-default ruleset at registration.
    auto all = client.Get(base.c_str(), auth);
    expect(all && all->status == 200 &&
               all->body.find(".m.rule.master") != std::string::npos,
           "GET pushrules returns seeded default ruleset");
    // Single default rule read.
    auto master = client.Get((base + "global/override/.m.rule.master").c_str(), auth);
    bool master_ok = false;
    if (master && master->status == 200) {
      auto rule = nlohmann::json::parse(master->body, nullptr, false);
      master_ok = !rule.is_discarded() &&
                  rule.value("rule_id", "") == ".m.rule.master" &&
                  rule.value("enabled", true) == false;
    }
    expect(master_ok, "default .m.rule.master present and disabled");
    // Toggle enabled off -> on.
    auto en_put = client.Put((base + "global/override/.m.rule.master/enabled").c_str(), auth,
                             nlohmann::json{{"enabled", true}}.dump(),
                             "application/json");
    expect(en_put && en_put->status == 200, "PUT rule enabled returns 200");
    auto en_get = client.Get((base + "global/override/.m.rule.master/enabled").c_str(), auth);
    bool en_ok = false;
    if (en_get && en_get->status == 200) {
      auto body = nlohmann::json::parse(en_get->body, nullptr, false);
      en_ok = !body.is_discarded() && body.value("enabled", false) == true;
    }
    expect(en_ok, "rule enabled flag persisted");
    // Default rule actions.
    auto acts = client.Get((base + "global/override/.m.rule.invite_for_me/actions").c_str(), auth);
    expect(acts && acts->status == 200 &&
               acts->body.find("notify") != std::string::npos,
           "default rule actions readable");
    // Custom content rule lifecycle: create -> read -> delete -> gone.
    auto put_rule = client.Put((base + "global/content/.test.hello").c_str(), auth,
                               nlohmann::json{{"actions", {"notify"}},
                                              {"pattern", "hello"}}
                                   .dump(),
                               "application/json");
    expect(put_rule && put_rule->status == 200, "PUT custom content rule returns 200");
    bool custom_ok = false;
    auto get_rule = client.Get((base + "global/content/.test.hello").c_str(), auth);
    if (get_rule && get_rule->status == 200) {
      auto rule = nlohmann::json::parse(get_rule->body, nullptr, false);
      custom_ok = !rule.is_discarded() && rule.value("pattern", "") == "hello";
    }
    expect(custom_ok, "custom rule readable with its pattern");
    auto del_rule = client.Delete((base + "global/content/.test.hello").c_str(), auth);
    expect(del_rule && del_rule->status == 200, "DELETE custom rule returns 200");
    auto gone = client.Get((base + "global/content/.test.hello").c_str(), auth);
    expect(gone && gone->status == 400 &&
               gone->body.find("M_NOT_FOUND") != std::string::npos,
           "deleted rule reads back 400 M_NOT_FOUND");
    // Non-global scopes are rejected like upstream.
    auto scope = client.Get((base + "device/override/.m.rule.master").c_str(), auth);
    expect(scope && scope->status == 400 &&
               scope->body.find("M_INVALID_PARAM") != std::string::npos,
           "non-global scope returns 400 M_INVALID_PARAM");
  }

  // ---- NEW in 2d69e81: pushers set/get ----------------------------------
  {
    httplib::Headers auth{{"Authorization", "Bearer " + access_token}};
    const std::string url = "/_matrix/client/r0/pushers";
    auto empty = client.Get(url.c_str(), auth);
    bool empty_ok = false;
    if (empty && empty->status == 200) {
      auto body = nlohmann::json::parse(empty->body, nullptr, false);
      empty_ok = !body.is_discarded() && body.contains("pushers") &&
                 body["pushers"].is_array() && body["pushers"].empty();
    }
    expect(empty_ok, "GET pushers starts empty");
    nlohmann::json pusher{{"pushkey", "testpushkey"},
                          {"kind", "http"},
                          {"app_id", "test.app"},
                          {"app_display_name", "Test App"},
                          {"device_display_name", "Test Device"},
                          {"lang", "en"},
                          {"data", {{"url", "https://push.example/notify"}}}};
    auto set = client.Post((url + "/set").c_str(), auth, pusher.dump(), "application/json");
    expect(set && set->status == 200, "POST pushers/set returns 200");
    auto listed = client.Get(url.c_str(), auth);
    bool listed_ok = false;
    if (listed && listed->status == 200) {
      auto body = nlohmann::json::parse(listed->body, nullptr, false);
      listed_ok = !body.is_discarded() && body.contains("pushers") &&
                  body["pushers"].size() == 1 &&
                  body["pushers"][0].value("pushkey", "") == "testpushkey" &&
                  body["pushers"][0].value("app_id", "") == "test.app";
    }
    expect(listed_ok, "GET pushers lists the stored pusher");
    // Same pushkey updates in place instead of duplicating.
    pusher["device_display_name"] = "Renamed Device";
    auto upd = client.Post((url + "/set").c_str(), auth, pusher.dump(), "application/json");
    expect(upd && upd->status == 200, "POST pushers/set update returns 200");
    auto relisted = client.Get(url.c_str(), auth);
    bool updated_ok = false;
    if (relisted && relisted->status == 200) {
      auto body = nlohmann::json::parse(relisted->body, nullptr, false);
      updated_ok = !body.is_discarded() && body["pushers"].size() == 1 &&
                   body["pushers"][0].value("device_display_name", "") == "Renamed Device";
    }
    expect(updated_ok, "pusher update replaces, not duplicates");
    // NEW in 7312462: null kind deletes the pusher.
    auto del = client.Post((url + "/set").c_str(), auth,
                           nlohmann::json{{"pushkey", "testpushkey"},
                                          {"kind", nullptr}}
                               .dump(),
                           "application/json");
    expect(del && del->status == 200, "POST null-kind pusher delete returns 200");
    auto gone = client.Get(url.c_str(), auth);
    bool gone_ok = false;
    if (gone && gone->status == 200) {
      auto body = nlohmann::json::parse(gone->body, nullptr, false);
      gone_ok = !body.is_discarded() && body.contains("pushers") &&
                body["pushers"].is_array() && body["pushers"].empty();
    }
    expect(gone_ok, "deleted pusher no longer listed");
    // Missing pushkey is rejected; unauthenticated reads are rejected.
    auto bad = client.Post((url + "/set").c_str(), auth,
                           nlohmann::json{{"kind", "http"}}.dump(), "application/json");
    expect(bad && bad->status == 400, "pusher without pushkey returns 400");
    httplib::Client anon(server_url());
    auto noauth = anon.Get(url.c_str());
    expect(noauth && noauth->status == 401, "GET pushers without token returns 401");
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
    // NEW in dd749b8ae: key ids are version labels ("ed25519:<version>"),
    // so the public key is resolved through the published key document —
    // the same flow a federating homeserver uses.
    std::map<std::string, std::string> key_by_id;
    if (auto keys = client.Get("/_matrix/key/v2/server");
        keys && keys->status == 200) {
      auto doc = nlohmann::json::parse(keys->body, nullptr, false);
      if (!doc.is_discarded() && doc.contains("verify_keys")) {
        for (auto& [kid, entry] : doc["verify_keys"].items())
          key_by_id[kid] = entry.value("key", "");
      }
    }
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
          auto kit = key_by_id.find(key_id);
          if (kit != key_by_id.end() && !kit->second.empty())
            signed_ok = crypto::ed25519_verify(kit->second, to_verify.dump(), sig);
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

  // ---- NEW in d49911c: m.login.token login via JWT -----------------------
  // The test server runs with --jwt-secret testsecret123 (see spawn above).
  {
    const uint64_t now_s =
        static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::seconds>(
                                  std::chrono::system_clock::now().time_since_epoch())
                                  .count());
    auto make_jwt = [&](const std::string& secret, const std::string& sub,
                        uint64_t exp) {
      const std::string h =
          crypto::base64_url_nopad(R"({"alg":"HS256","typ":"JWT"})");
      const std::string p =
          crypto::base64_url_nopad(nlohmann::json{{"sub", sub}, {"exp", exp}}.dump());
      const std::string in = h + "." + p;
      unsigned char mac[EVP_MAX_MD_SIZE];
      unsigned int mac_len = 0;
      HMAC(EVP_sha256(), secret.data(), static_cast<int>(secret.size()),
           reinterpret_cast<const unsigned char*>(in.data()), in.size(), mac,
           &mac_len);
      return in + "." +
             crypto::base64_url_nopad(
                 std::string(reinterpret_cast<const char*>(mac), mac_len));
    };
    auto token_login = [&](const std::string& token) {
      return client.Post("/_matrix/client/r0/login",
                         nlohmann::json{{"type", "m.login.token"}, {"token", token}}.dump(),
                         "application/json");
    };
    const std::string user = "@cheeky_monkey:localhost";
    // Valid token logs in and yields a working access token.
    auto ok = token_login(make_jwt("testsecret123", user, now_s + 3600));
    bool ok_login = false;
    if (ok && ok->status == 200) {
      auto body = nlohmann::json::parse(ok->body, nullptr, false);
      ok_login = !body.is_discarded() && body.value("user_id", "") == user &&
                 !body.value("access_token", "").empty();
    }
    expect(ok_login, "m.login.token with valid JWT returns 200 + token");
    // Expired tokens are rejected.
    auto expired = token_login(make_jwt("testsecret123", user, now_s - 10));
    expect(expired && expired->status == 400, "expired JWT login returns 400");
    // Wrong secret fails verification.
    auto forged = token_login(make_jwt("wrongsecret", user, now_s + 3600));
    expect(forged && forged->status == 400, "wrong-secret JWT login returns 400");
    // Garbage is not a token.
    auto garbage = token_login("not.a.token");
    expect(garbage && garbage->status == 400, "malformed JWT login returns 400");
  }

  // ---- NEW in fce2236: get_auth_chain terminates on cyclic auth graphs -----
  // Fixtures are inserted verbatim (pdu_append rewrites auth_events).
  // NOTE: runs in a forked child that _exit()s instead of returning: the
  // system RocksDB (librocksdb.so.11.1.1) cannot cleanly close a database
  // with >1 column family on this machine (~ColumnFamilySet `last_ref`
  // assert; also reproducible with raw RocksDB calls), so the child never
  // runs Data's destructor. The server is unaffected (it never closes its
  // database either — it exits via signal).
  {
    const std::filesystem::path auth_dir =
        std::filesystem::temp_directory_path() / "conduit-179-authchain";
    std::filesystem::remove_all(auth_dir);
    pid_t auth_pid = ::fork();
    if (auth_pid == 0) {
      int auth_failures = 0;
      auto auth_expect = [&](bool condition, const char* what) {
        std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << std::endl;
        if (!condition) ++auth_failures;
      };
      Data db = Data::load_or_create(auth_dir);
      auto mk = [&](const std::string& id, std::vector<std::string> auth) {
        nlohmann::json e{{"event_id", id},
                         {"room_id", "!authchain:x"},
                         {"type", "m.room.message"},
                         {"sender", "@auth:x"},
                         {"content", {{"msgtype", "m.text"}, {"body", id}}},
                         {"auth_events", nlohmann::json::array()}};
        for (auto& a : auth) e["auth_events"].push_back(a);
        return e;
      };
      db.debug_insert_pdu("$A", "d!authchain:x#1", mk("$A", {"$B"}));
      db.debug_insert_pdu("$B", "d!authchain:x#2", mk("$B", {"$A", "$C"}));
      db.debug_insert_pdu("$C", "d!authchain:x#3", mk("$C", {}));
      db.debug_insert_pdu("$D", "d!authchain:x#4", mk("$D", {"$missing"}));
      // Must terminate despite the A<->B cycle; $A is reachable from itself.
      auth_expect(federation::get_auth_chain(db, {"$A"}) ==
                      std::set<std::string>{"$A", "$B", "$C"},
                  "auth chain of $A is {A,B,C}, terminates on cycle");
      auth_expect(federation::get_auth_chain(db, {"$C"}).empty(),
                  "auth chain of $C (no auth events) is empty");
      const auto dangling = federation::get_auth_chain(db, {"$D"});
      auth_expect(dangling.size() == 1 && dangling.count("$missing") == 1,
                  "dangling auth ref collected, missing pdu skipped");

      // ---- NEW in 3a6f264: leaves accept multiple event ids ---------------
      const std::string lroom = "!leaves:x";
      const std::string luser = "@leaves:x";
      auto lmk = [&](const std::string& id) {
        return nlohmann::json{{"event_id", id},
                              {"room_id", lroom},
                              {"type", "m.room.message"},
                              {"sender", luser},
                              {"content", {{"msgtype", "m.text"}, {"body", id}}},
                              {"auth_events", nlohmann::json::array()}};
      };
      db.debug_insert_pdu("$L1", "d!leaves:x#1", lmk("$L1"));
      db.debug_insert_pdu("$L2", "d!leaves:x#2", lmk("$L2"));
      // Join first: room_join appends a member event of its own, which would
      // collapse the fork we are about to force.
      auth_expect(db.room_join(lroom, luser), "leaves fixture: join room");
      // Forcing two leaves enables a forked DAG instead of collapsing to one.
      // The join left exactly one leaf behind, which force reports back.
      auth_expect(db.pdu_leaves_replace(lroom, {"$L1", "$L2"}).size() == 1,
                  "force two fork leaves, one previous leaf reported");
      auth_expect(db.pdu_append("$C", lroom, lmk("$C")), "append C onto fork");
      std::set<std::string> c_prev;
      if (auto t = db.pdu_get("$C")) {
        auto p = nlohmann::json::parse(*t, nullptr, false);
        if (!p.is_discarded() && p.contains("prev_events"))
          for (auto& e : p["prev_events"])
            if (e.is_string()) c_prev.insert(e.get<std::string>());
      }
      auth_expect(c_prev == std::set<std::string>{"$L1", "$L2"},
                  "C.prev_events spans both fork leaves");
      // Appending collapses the fork back to the single new leaf.
      auth_expect(db.pdu_append("$D", lroom, lmk("$D")), "append D");
      std::set<std::string> d_prev;
      if (auto t = db.pdu_get("$D")) {
        auto p = nlohmann::json::parse(*t, nullptr, false);
        if (!p.is_discarded() && p.contains("prev_events"))
          for (auto& e : p["prev_events"])
            if (e.is_string()) d_prev.insert(e.get<std::string>());
      }
      auth_expect(d_prev == std::set<std::string>{"$C"},
                  "D.prev_events is just $C; fork collapsed");
      std::cout << std::flush;
      ::_exit(auth_failures ? 1 : 0);
    }
    int auth_status = 0;
    ::waitpid(auth_pid, &auth_status, 0);
    expect(WIFEXITED(auth_status) && WEXITSTATUS(auth_status) == 0,
           "auth-chain checks pass in helper process");
    std::filesystem::remove_all(auth_dir);
  }

  if (server_pid) ::kill(server_pid, SIGTERM);

  std::cout << (failures ? "TESTS FAILED\n" : "ALL TESTS PASSED\n");
  return failures ? 1 : 0;
}
