// test.cpp — translation of Conduit commit fa9e127a's src/test.rs
//
// Upstream (rocket::local::Client, in-process):
//   register_login:                          first POST /register -> 401 + flows
//   login_after_register_correct_password:   dummy-auth register -> login 200
//   login_after_register_incorrect_password: register -> login -> M_FORBIDDEN 403
//
// This snapshot implements UIAA: assert the initial 401 challenge, then
// complete the m.login.dummy stage before checking registration and login.
//
// Environment note: this sandbox only routes loopback connections between
// separate processes, so the harness spawns ./server as a child process
// instead of using an in-process client.

#include "crypto.hpp"
#include "data.hpp"
#include "routes.hpp"
#include "ruma_wrapper.hpp"

#include <httplib.h>

#include <csignal>
#include <sys/wait.h>
#include <unistd.h>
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

  // ---- register: UIAA challenge followed by dummy-auth completion ----------
  std::string reg_body;
  registration_init(&reg_body);
  auto r = client.Post("/_matrix/client/r0/register", reg_body, "application/json");
  expect(r && r->status == 401 &&
             r->body.find("m.login.dummy") != std::string::npos,
         "first register returns 401 + dummy flow");
  auto challenge = r ? nlohmann::json::parse(r->body, nullptr, false)
                     : nlohmann::json();
  const std::string session = challenge.is_object()
                                  ? challenge.value("session", "") : "";
  expect(!session.empty(), "registration challenge supplies session");
  auto registration = nlohmann::json::parse(reg_body);
  registration["auth"] = {{"type", "m.login.dummy"}, {"session", session}};
  r = client.Post("/_matrix/client/r0/register", registration.dump(),
                  "application/json");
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

  // ---- NEW in 6bc8fb2: admin check for room creation -----------------------
  // Unit checks run in a forked child that _exit()s (RocksDB on this machine
  // cannot cleanly close a multi-CF database).
  {
    const std::filesystem::path admin_dir =
        std::filesystem::temp_directory_path() / "conduit-209-admin";
    std::filesystem::remove_all(admin_dir);
    const pid_t admin_pid = ::fork();
    if (admin_pid == 0) {
      int admin_failures = 0;
      auto admin_expect = [&](bool condition, const char* what) {
        std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << std::endl;
        if (!condition) ++admin_failures;
      };
      Data db = Data::load_or_create(admin_dir);
      db.set_hostname("localhost");
      const std::string admin = "@admin:localhost";
      const std::string user = "@user:localhost";
      admin_expect(!db.is_admin(admin) && !db.is_admin(user),
                   "no admin room means nobody is admin");
      admin_expect(db.allow_room_creation(),
                   "room creation allowed by default");
      // Create the admin room and join only the admin user.
      const std::string admin_room = "!adminsroom:localhost";
      admin_expect(db.room_join(admin_room, admin), "admin joins admin room");
      db.set_alias("#admins:localhost", admin_room);
      admin_expect(db.is_admin(admin), "admin-room member is admin");
      admin_expect(!db.is_admin(user), "non-member is not admin");
      db.set_allow_room_creation(false);
      admin_expect(!db.allow_room_creation(),
                   "room creation can be disabled");
      std::cout << std::flush;
      ::_exit(admin_failures ? 1 : 0);
    }
    int admin_status = 0;
    ::waitpid(admin_pid, &admin_status, 0);
    expect(WIFEXITED(admin_status) && WEXITSTATUS(admin_status) == 0,
           "admin check unit tests pass (6bc8fb2)");
    std::filesystem::remove_all(admin_dir);
  }

  // ---- NEW in f2b8aa28/a6976e6d/f602d32a: make_user_admin unit checks -----
  // Heap Data intentionally leaked; the child _exit()s (multi-CF RocksDB
  // close aborts on this machine).
  {
    const std::filesystem::path admin_dir =
        std::filesystem::temp_directory_path() / "conduit-269-make-admin";
    std::filesystem::remove_all(admin_dir);
    const pid_t admin_pid = ::fork();
    if (admin_pid == 0) {
      int admin_failures = 0;
      auto admin_expect = [&](bool condition, const char* what) {
        std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << std::endl;
        if (!condition) ++admin_failures;
      };
      Data db = Data::load_or_create(admin_dir);
      db.set_hostname("localhost");
      const std::string admin = "@admin:localhost";
      admin_expect(db.make_user_admin(admin), "make_user_admin succeeds");
      admin_expect(db.is_admin(admin), "user is admin after make_user_admin");
      // The welcome message should have been sent
      const std::string alias = "#admins:localhost";
      const auto room_id = db.id_from_alias(alias);
      admin_expect(room_id && !room_id->empty(), "admin room alias exists");
      // Check that the user is in the admin room
      admin_expect(db.is_joined(admin, *room_id), "admin user joined admin room");
      std::cout << std::flush;
      ::_exit(admin_failures ? 1 : 0);
    }
    int admin_status = 0;
    ::waitpid(admin_pid, &admin_status, 0);
    expect(WIFEXITED(admin_status) && WEXITSTATUS(admin_status) == 0,
           "make_user_admin unit tests pass (f2b8aa28/a6976e6d/f602d32a)");
    std::filesystem::remove_all(admin_dir);
  }

  // ---- NEW in ee8e72f7: server ACL matching unit checks --------------------
  // Heap Data intentionally leaked; the child _exit()s (multi-CF RocksDB
  // close aborts on this machine).
  {
    const std::filesystem::path acl_dir =
        std::filesystem::temp_directory_path() / "conduit-269-acl";
    std::filesystem::remove_all(acl_dir);
    const pid_t acl_pid = ::fork();
    if (acl_pid == 0) {
      int acl_failures = 0;
      auto acl_expect = [&](bool condition, const char* what) {
        std::cout << (condition ? "[PASS] " : "[FAIL] ") << what << std::endl;
        if (!condition) ++acl_failures;
      };
      try {
        Data* dbp = new Data(Data::load_or_create(acl_dir));
        Data& db = *dbp;
        db.set_hostname("localhost");
        const std::string room = "!acl:localhost";
        const std::string user = "@admin:localhost";
        acl_expect(db.room_join(room, user), "acl fixture joins room");
        acl_expect(db.server_allowed_by_acl("anything.example", room),
                   "no ACL event means allowed");
        auto put_acl = [&](nlohmann::json content) {
          nlohmann::json event = {
              {"type", "m.room.server_acl"},
              {"content", std::move(content)},
              {"event_id", "$tbf"},
              {"origin_server_ts", 1},
              {"room_id", room},
              {"sender", user},
              {"state_key", ""},
              {"unsigned", nlohmann::json::object()},
          };
          const std::string id = crypto::reference_hash(event);
          event["event_id"] = id;
          return db.pdu_append(id, room, std::move(event));
        };
        acl_expect(put_acl({{"allow", {"*"}}, {"deny", {"evil.example"}}}),
                   "acl state appended");
        acl_expect(!db.server_allowed_by_acl("evil.example", room),
                   "denied server rejected");
        acl_expect(db.server_allowed_by_acl("good.example", room),
                   "non-denied server allowed");
        acl_expect(db.server_allowed_by_acl("localhost", room),
                   "local server allowed by default allow");
        acl_expect(put_acl({{"allow", {"*.example"}}, {"deny", {}}}),
                   "wildcard acl appended");
        acl_expect(db.server_allowed_by_acl("a.example", room) &&
                       !db.server_allowed_by_acl("example", room),
                   "star matches subdomains, not the bare name");
        acl_expect(put_acl({{"allow", nlohmann::json::array()},
                            {"deny", nlohmann::json::array()}}),
                   "empty allow appended");
        acl_expect(!db.server_allowed_by_acl("good.example", room),
                   "empty allow list denies everything");
        acl_expect(put_acl({{"allow", {"*"}},
                            {"allow_ip_literals", false}}),
                   "ip-literal ban appended");
        acl_expect(!db.server_allowed_by_acl("1.2.3.4", room) &&
                       !db.server_allowed_by_acl("::1", room) &&
                       db.server_allowed_by_acl("host.example", room),
                   "IP literals rejected unless allowed");
      } catch (...) {
        ++acl_failures;
      }
      std::cout << std::flush;
      ::_exit(acl_failures ? 1 : 0);
    }
    int acl_status = 0;
    ::waitpid(acl_pid, &acl_status, 0);
    expect(WIFEXITED(acl_status) && WEXITSTATUS(acl_status) == 0,
           "server ACL unit tests pass (ee8e72f7)");
    std::filesystem::remove_all(acl_dir);
  }

  if (server_pid) ::kill(server_pid, SIGTERM);

  std::cout << (failures ? "TESTS FAILED\n" : "ALL TESTS PASSED\n");
  return failures ? 1 : 0;
}
