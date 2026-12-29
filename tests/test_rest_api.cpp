// Комплексные интеграционные тесты прямого HTTP-диспетчера JsonResource / REST API
// PCP Server (Matrix Synapse v1.167.1):
// - /_matrix/client/versions
// - /_matrix/client/v3/register (UIAA + dummy completion + ошибки M_NOT_JSON/M_BAD_JSON)
// - /_matrix/client/v3/login (успех + M_FORBIDDEN)
// - /_matrix/client/v3/account/whoami (200 + M_MISSING_TOKEN + M_UNKNOWN_TOKEN)
// - /_matrix/client/v3/createRoom
// - /_matrix/client/v3/rooms/{roomId}/send/m.room.message/{txnId} (+ идемпотентность)
// - /_matrix/client/v3/sync
// - /_matrix/client/v3/keys/upload, /keys/query, /keys/claim
// - /_matrix/client/v3/devices (+ GET/PUT/DELETE /devices/{deviceId} с UIAA)
// - /_matrix/client/v3/profile/{userId} (+ GET/PUT/DELETE /displayname)
// - /_matrix/client/v3/presence/{userId}/status (+ 403 для чужого статуса)
// - /_matrix/client/v3/pushrules/ (+ PUT/attr/DELETE и проверка trailing slash)
// - /_matrix/key/v2/server (валидация Ed25519-подписи и отсутствие CORS)
// - /health, /_matrix/metrics, /_synapse/metrics
// - /_synapse/admin/v1/server_version
// - маршрутизация: 404 M_UNRECOGNIZED, 405 M_UNRECOGNIZED, OPTIONS 204 + CORS.

#include <gtest/gtest.h>

#include "pcp/api/errors.hpp"
#include "pcp/config/database.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/key.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/rest/admin/ops.hpp"
#include "pcp/rest/client/auth_account.hpp"
#include "pcp/rest/client/e2ee_devices.hpp"
#include "pcp/rest/client/profile_push_misc.hpp"
#include "pcp/rest/client/room.hpp"
#include "pcp/rest/client/state_ephemeral.hpp"
#include "pcp/rest/client/sync.hpp"
#include "pcp/rest/key/v2/key_resources.hpp"
#include "pcp/rest/synapse_extra.hpp"
#include "pcp/server.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/version.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using pcp::Json;

// Создаёт конфигурацию домашнего сервера для REST-тестов (:memory: SQLite3, без медиарепо).
std::shared_ptr<pcp::config::HomeServerConfig> make_rest_test_config() {
  auto cfg = std::make_shared<pcp::config::HomeServerConfig>();
  cfg->server.server_name = "test";
  cfg->server.public_baseurl = "http://localhost/";
  cfg->server.presence_enabled = true;
  cfg->server.track_presence = true;

  cfg->database.databases.clear();
  cfg->database.databases.emplace_back(
      "master", Json{{"name", "sqlite3"},
                     {"args", Json{{"database", ":memory:"}}}});

  cfg->registration.enable_registration = true;
  cfg->registration.enable_registration_without_verification = true;
  cfg->registration.bcrypt_rounds = 4;

  cfg->key.signing_key = {pcp::config::generate_signing_key("a_rest")};
  cfg->key.key_server_signing_keys = cfg->key.signing_key;
  cfg->key.macaroon_secret_key.assign(32, 0x55);

  cfg->userdirectory.user_directory_search_enabled = true;
  cfg->metrics.enable_metrics = true;
  cfg->media.can_load_media_repo = false;

  cfg->ratelimiting.rc_registration.per_second = 1000.0;
  cfg->ratelimiting.rc_registration.burst_count = 1000;
  cfg->ratelimiting.rc_login_address.per_second = 1000.0;
  cfg->ratelimiting.rc_login_address.burst_count = 1000;
  cfg->ratelimiting.rc_login_account.per_second = 1000.0;
  cfg->ratelimiting.rc_login_account.burst_count = 1000;
  cfg->ratelimiting.rc_login_failed_attempts.per_second = 1000.0;
  cfg->ratelimiting.rc_login_failed_attempts.burst_count = 1000;
  cfg->ratelimiting.rc_message.per_second = 1000.0;
  cfg->ratelimiting.rc_message.burst_count = 1000;
  cfg->ratelimiting.rc_room_creation.per_second = 1000.0;
  cfg->ratelimiting.rc_room_creation.burst_count = 1000;
  cfg->ratelimiting.rc_presence_per_user.per_second = 1000.0;
  cfg->ratelimiting.rc_presence_per_user.burst_count = 1000;
  cfg->ratelimiting.rc_profile.per_second = 1000.0;
  cfg->ratelimiting.rc_profile.burst_count = 1000;
  cfg->ratelimiting.rc_user_directory.per_second = 1000.0;
  cfg->ratelimiting.rc_user_directory.burst_count = 1000;
  cfg->ratelimiting.rc_joins_local.per_second = 1000.0;
  cfg->ratelimiting.rc_joins_local.burst_count = 1000;
  cfg->ratelimiting.rc_joins_per_room.per_second = 1000.0;
  cfg->ratelimiting.rc_joins_per_room.burst_count = 1000;
  cfg->ratelimiting.rc_key_requests.per_second = 1000.0;
  cfg->ratelimiting.rc_key_requests.burst_count = 1000;
  cfg->ratelimiting.rc_invites_per_room.per_second = 1000.0;
  cfg->ratelimiting.rc_invites_per_room.burst_count = 1000;
  cfg->ratelimiting.rc_invites_per_user.per_second = 1000.0;
  cfg->ratelimiting.rc_invites_per_user.burst_count = 1000;

  return cfg;
}

// Базовый фикстурный стенд прямого вызова сервлетов через JsonResource::render().
class RestApiTest : public ::testing::Test {
 protected:
  void SetUp() override {
    config_ = make_rest_test_config();
    clock_ = std::make_shared<pcp::util::TestClock>(1700000000.0, "test");
    hs_ = std::make_unique<pcp::HomeServer>(config_, clock_);
    hs_->setup();

    router_ = std::make_shared<pcp::http::JsonResource>(
        &hs_->get_clock(), &hs_->get_config());

    // Регистрируем все группы REST-сервлетов Synapse на едином JsonResource.
    pcp::rest::client::register_auth_account_servlets(*hs_, *router_);
    pcp::rest::client::e2ee_devices::register_servlets(*hs_, *router_);
    pcp::rest::client::profile_push_misc::register_servlets(*hs_, *router_);
    pcp::rest::client::room::register_servlets(*hs_, *router_);
    pcp::rest::client::sync::register_servlets(*hs_, *router_);
    pcp::rest::client::presence::register_servlets(*hs_, *router_);
    pcp::rest::client::receipts::register_servlets(*hs_, *router_);
    pcp::rest::client::read_marker::register_servlets(*hs_, *router_);
    pcp::rest::client::tags::register_servlets(*hs_, *router_);
    pcp::rest::client::account_data::register_servlets(*hs_, *router_);
    pcp::rest::client::notifications::register_servlets(*hs_, *router_);
    pcp::rest::admin::register_admin_servlets(*hs_, *router_);
    pcp::rest::key::v2::register_servlets(*hs_, *router_);
    pcp::rest::register_extra_servlets(*hs_, *router_);
  }

  void TearDown() override {
    router_.reset();
    if (hs_) {
      hs_->shutdown();
      hs_.reset();
    }
  }

  struct HttpResponse {
    int status = 0;
    pcp::http::SynapseResponse response;
    Json json;

    [[nodiscard]] bool has_cors() const {
      return response.has_header("Access-Control-Allow-Origin");
    }

    [[nodiscard]] std::string header(std::string_view name) const {
      const auto val = response.get_header(name);
      return val.has_value() ? *val : std::string{};
    }
  };

  HttpResponse dispatch(
      const std::string& method,
      const std::string& path,
      const std::string& query = "",
      const std::optional<std::string>& token = std::nullopt,
      const std::string& body = "",
      const std::string& content_type = "application/json") {
    pcp::http::SynapseRequest req(hs_->get_hostname());
    req.method = method;
    req.path = path;
    req.query_string = query;
    req.raw_uri = path + (query.empty() ? "" : "?" + query);
    req.query_params = pcp::http::parse_query_string(query);
    req.client_ip = "127.0.0.1";
    req.client_port = 50000;
    if (!content_type.empty()) {
      req.headers.set("Content-Type", content_type);
    }
    if (token.has_value()) {
      req.headers.set("Authorization", "Bearer " + *token);
    }
    req.body.assign(body.begin(), body.end());

    pcp::http::SynapseResponse resp = router_->render(req);

    HttpResponse out;
    out.status = resp.status_code;
    out.json = Json::object();
    if (!resp.body.empty()) {
      out.json = Json::parse(resp.body_as_string(), nullptr, false);
    }
    out.response = std::move(resp);
    return out;
  }

  HttpResponse dispatch_json(const std::string& method,
                             const std::string& path,
                             const std::optional<std::string>& token = std::nullopt,
                             const Json& body = Json::object(),
                             const std::string& query = "") {
    return dispatch(method, path, query, token,
                    body.is_null() ? std::string{} : body.dump(),
                    "application/json");
  }

  struct RegisteredSession {
    std::string user_id;
    std::string access_token;
    std::string device_id;
  };

  // Полный цикл регистрации через /register (UIAA m.login.dummy).
  RegisteredSession register_via_http(const std::string& username,
                                      const std::string& password,
                                      const std::string& device_id = "") {
    Json init_body = Json{
        {"username", username},
        {"password", password},
    };
    if (!device_id.empty()) {
      init_body["device_id"] = device_id;
    }
    const auto step1 = dispatch_json("POST", "/_matrix/client/v3/register",
                                     std::nullopt, init_body);
    EXPECT_EQ(step1.status, 401);
    const std::string session = step1.json.value("session", "");
    EXPECT_FALSE(session.empty());

    Json complete_body = init_body;
    complete_body["auth"] = Json{
        {"type", "m.login.dummy"},
        {"session", session},
    };
    const auto step2 = dispatch_json("POST", "/_matrix/client/v3/register",
                                     std::nullopt, complete_body);
    EXPECT_EQ(step2.status, 200);
    return RegisteredSession{
        step2.json.value("user_id", ""),
        step2.json.value("access_token", ""),
        step2.json.value("device_id", ""),
    };
  }

  std::shared_ptr<pcp::config::HomeServerConfig> config_;
  std::shared_ptr<pcp::util::TestClock> clock_;
  std::unique_ptr<pcp::HomeServer> hs_;
  std::shared_ptr<pcp::http::JsonResource> router_;
};

// ============================================================================
// 1. Версии, health, метрики, server_version и key/v2/server
// ============================================================================

TEST_F(RestApiTest, VersionsHealthMetricsAndServerVersion) {
  // GET /_matrix/client/versions
  const auto versions = dispatch("GET", "/_matrix/client/versions");
  ASSERT_EQ(versions.status, 200);
  EXPECT_TRUE(versions.has_cors());
  EXPECT_NE(versions.header("Cache-Control").find("max-age=600"),
            std::string::npos);
  EXPECT_EQ(versions.header("Vary"), "Authorization");
  ASSERT_TRUE(versions.json.contains("versions"));
  ASSERT_TRUE(versions.json.at("versions").is_array());
  bool has_v1_17 = false;
  bool has_v1_1 = false;
  for (const auto& v : versions.json.at("versions")) {
    if (v.is_string() && v.get<std::string>() == "v1.17") {
      has_v1_17 = true;
    }
    if (v.is_string() && v.get<std::string>() == "v1.1") {
      has_v1_1 = true;
    }
  }
  EXPECT_TRUE(has_v1_17);
  EXPECT_TRUE(has_v1_1);
  EXPECT_TRUE(versions.json.contains("unstable_features"));

  // GET /health
  const auto health = dispatch("GET", "/health");
  ASSERT_EQ(health.status, 200);
  EXPECT_EQ(health.response.body_as_string(), "OK");
  EXPECT_NE(health.header("Content-Type").find("text/plain"),
            std::string::npos);

  // GET /_matrix/metrics и /_synapse/metrics
  for (const std::string path : {"/_matrix/metrics", "/_synapse/metrics"}) {
    const auto metrics = dispatch("GET", path);
    ASSERT_EQ(metrics.status, 200) << "Path: " << path;
    EXPECT_NE(metrics.header("Content-Type").find("text/plain"),
              std::string::npos);
    const std::string text = metrics.response.body_as_string();
    EXPECT_NE(text.find("# HELP"), std::string::npos);
    EXPECT_NE(text.find("# TYPE"), std::string::npos);
  }

  // GET /_synapse/admin/v1/server_version (без авторизации)
  const auto srv_ver = dispatch("GET", "/_synapse/admin/v1/server_version");
  ASSERT_EQ(srv_ver.status, 200);
  EXPECT_EQ(srv_ver.json.value("server_version", ""), "1.167.1");
  EXPECT_EQ(pcp::SYNAPSE_VERSION, "1.167.1");
}

TEST_F(RestApiTest, KeyServerV2SignedDocumentAndNoCors) {
  const auto resp = dispatch("GET", "/_matrix/key/v2/server");
  ASSERT_EQ(resp.status, 200);
  // Key Server API v2 не добавляет CORS-заголовки.
  EXPECT_FALSE(resp.has_cors());
  EXPECT_EQ(resp.json.value("server_name", ""), "test");
  ASSERT_TRUE(resp.json.contains("verify_keys"));
  ASSERT_TRUE(resp.json.contains("signatures"));
  EXPECT_TRUE(resp.json.contains("valid_until_ts"));
  EXPECT_TRUE(resp.json.contains("old_verify_keys"));

  // Проверяем криптографическую Ed25519-подпись ответа нашим ключом из конфига.
  const auto& cfg_key = hs_->get_config().key.signing_key.front();
  const auto verify_key = pcp::crypto::VerifyKey::from_config(cfg_key.verify_key());
  EXPECT_NO_THROW(
      pcp::crypto::verify_signed_json(resp.json, "test", verify_key));
  EXPECT_TRUE(resp.json.at("verify_keys").contains(verify_key.key_id()));
  EXPECT_EQ(resp.json.at("verify_keys")
                .at(verify_key.key_id())
                .at("key")
                .get<std::string>(),
            verify_key.to_base64());

  // Проверяем также путь с явным key_id: /_matrix/key/v2/server/{keyId}.
  const auto key_by_id =
      dispatch("GET", "/_matrix/key/v2/server/" + verify_key.key_id());
  ASSERT_EQ(key_by_id.status, 200);
  EXPECT_EQ(key_by_id.json.value("server_name", ""), "test");
}

// ============================================================================
// 2. Регистрация, вход, whoami и валидация ошибок
// ============================================================================

TEST_F(RestApiTest, RegisterLoginAndWhoami) {
  // Первый шаг UIAA /register: 401 с session и flows.
  const auto reg_init = dispatch_json(
      "POST", "/_matrix/client/v3/register", std::nullopt,
      Json{{"username", "alice"}, {"password", "AlicePass!23"}});
  ASSERT_EQ(reg_init.status, 401);
  EXPECT_FALSE(reg_init.json.value("session", "").empty());
  ASSERT_TRUE(reg_init.json.contains("flows"));
  ASSERT_TRUE(reg_init.json.at("flows").is_array());
  bool has_dummy_flow = false;
  for (const auto& flow : reg_init.json.at("flows")) {
    if (flow.is_object() && flow.contains("stages") && flow.at("stages").is_array()) {
      for (const auto& stage : flow.at("stages")) {
        if (stage.is_string() && stage.get<std::string>() == "m.login.dummy") {
          has_dummy_flow = true;
        }
      }
    }
  }
  EXPECT_TRUE(has_dummy_flow);

  // Завершение регистрации с m.login.dummy.
  const auto reg_done = dispatch_json(
      "POST", "/_matrix/client/v3/register", std::nullopt,
      Json{{"username", "alice"},
           {"password", "AlicePass!23"},
           {"device_id", "ALICE_D1"},
           {"auth",
            Json{{"type", "m.login.dummy"},
                 {"session", reg_init.json.at("session")}}}});
  ASSERT_EQ(reg_done.status, 200);
  EXPECT_EQ(reg_done.json.value("user_id", ""), "@alice:test");
  EXPECT_EQ(reg_done.json.value("device_id", ""), "ALICE_D1");
  EXPECT_EQ(reg_done.json.value("home_server", ""), "test");
  const std::string reg_token = reg_done.json.value("access_token", "");
  EXPECT_FALSE(reg_token.empty());

  // Некорректный JSON -> 400 M_NOT_JSON.
  const auto bad_json = dispatch("POST", "/_matrix/client/v3/register", "", std::nullopt,
                                 "{broken json", "application/json");
  ASSERT_EQ(bad_json.status, 400);
  EXPECT_EQ(bad_json.json.value("errcode", ""), pcp::api::Codes::NOT_JSON);

  // JSON-массив вместо объекта -> 400 M_BAD_JSON.
  const auto non_obj = dispatch("POST", "/_matrix/client/v3/register", "", std::nullopt,
                                "[]", "application/json");
  ASSERT_EQ(bad_json.status, 400);
  EXPECT_EQ(non_obj.status, 400);
  EXPECT_EQ(non_obj.json.value("errcode", ""), pcp::api::Codes::BAD_JSON);

  // Успешный вход по логину/паролю.
  const auto login_ok = dispatch_json(
      "POST", "/_matrix/client/v3/login", std::nullopt,
      Json{{"type", "m.login.password"},
           {"identifier", Json{{"type", "m.id.user"}, {"user", "alice"}}},
           {"password", "AlicePass!23"},
           {"device_id", "ALICE_D2"}});
  ASSERT_EQ(login_ok.status, 200);
  EXPECT_EQ(login_ok.json.value("user_id", ""), "@alice:test");
  EXPECT_EQ(login_ok.json.value("device_id", ""), "ALICE_D2");
  EXPECT_EQ(login_ok.json.value("home_server", ""), "test");
  const std::string login_token = login_ok.json.value("access_token", "");
  EXPECT_FALSE(login_token.empty());

  // Неверный пароль -> 403 M_FORBIDDEN.
  const auto login_bad = dispatch_json(
      "POST", "/_matrix/client/v3/login", std::nullopt,
      Json{{"type", "m.login.password"},
           {"identifier", Json{{"type", "m.id.user"}, {"user", "alice"}}},
           {"password", "WrongPassword!"}});
  ASSERT_EQ(login_bad.status, 403);
  EXPECT_EQ(login_bad.json.value("errcode", ""), pcp::api::Codes::FORBIDDEN);

  // GET /account/whoami с валидным токеном.
  const auto whoami = dispatch("GET", "/_matrix/client/v3/account/whoami",
                               "", login_token);
  ASSERT_EQ(whoami.status, 200);
  EXPECT_EQ(whoami.json.value("user_id", ""), "@alice:test");
  EXPECT_EQ(whoami.json.value("device_id", ""), "ALICE_D2");
  EXPECT_FALSE(whoami.json.value("is_guest", true));

  // GET /account/whoami без токена -> 401 M_MISSING_TOKEN.
  const auto whoami_no_tok =
      dispatch("GET", "/_matrix/client/v3/account/whoami", "", std::nullopt);
  ASSERT_EQ(whoami_no_tok.status, 401);
  EXPECT_EQ(whoami_no_tok.json.value("errcode", ""),
            pcp::api::Codes::MISSING_TOKEN);

  // GET /account/whoami с невалидным токеном -> 401 M_UNKNOWN_TOKEN.
  const auto whoami_bad_tok = dispatch(
      "GET", "/_matrix/client/v3/account/whoami", "", "not_a_real_token");
  ASSERT_EQ(whoami_bad_tok.status, 401);
  EXPECT_EQ(whoami_bad_tok.json.value("errcode", ""),
            pcp::api::Codes::UNKNOWN_TOKEN);
}

// ============================================================================
// 3. Комнаты, отправка сообщений, идемпотентность и /sync
// ============================================================================

TEST_F(RestApiTest, CreateRoomSendMessageAndSync) {
  const auto alice = register_via_http("alice", "AlicePass!23", "A_DEV");
  ASSERT_EQ(alice.user_id, "@alice:test");

  // POST /createRoom
  const auto create_resp = dispatch_json(
      "POST", "/_matrix/client/v3/createRoom", alice.access_token,
      Json{{"preset", "private_chat"},
           {"name", "REST Room"},
           {"topic", "Testing REST API"}});
  ASSERT_EQ(create_resp.status, 200);
  const std::string room_id = create_resp.json.value("room_id", "");
  ASSERT_FALSE(room_id.empty());
  EXPECT_EQ(room_id.front(), '!');

  // PUT /rooms/{roomId}/send/m.room.message/{txnId}
  const std::string send_path =
      "/_matrix/client/v3/rooms/" + room_id + "/send/m.room.message/txn-1";
  const auto send_resp = dispatch_json(
      "PUT", send_path, alice.access_token,
      Json{{"msgtype", "m.text"}, {"body", "Hello over HTTP"}});
  ASSERT_EQ(send_resp.status, 200);
  const std::string event_id = send_resp.json.value("event_id", "");
  ASSERT_FALSE(event_id.empty());
  EXPECT_EQ(event_id.front(), '$');

  // Повторная отправка с тем же txnId возвращает тот же event_id (идемпотентность).
  const auto send_replay = dispatch_json(
      "PUT", send_path, alice.access_token,
      Json{{"msgtype", "m.text"}, {"body", "Hello over HTTP"}});
  ASSERT_EQ(send_replay.status, 200);
  EXPECT_EQ(send_replay.json.value("event_id", ""), event_id);

  // GET /sync?timeout=0 (без since — initial sync)
  const auto sync_resp =
      dispatch("GET", "/_matrix/client/v3/sync", "timeout=0", alice.access_token);
  ASSERT_EQ(sync_resp.status, 200) << sync_resp.response.body;
  const std::string next_batch = sync_resp.json.value("next_batch", "");
  ASSERT_FALSE(next_batch.empty());

  // Пустой since= отклоняется как невалидный токен (400, как в upstream Synapse).
  const auto bad_since = dispatch(
      "GET", "/_matrix/client/v3/sync", "timeout=0&since=", alice.access_token);
  EXPECT_EQ(bad_since.status, 400);
  EXPECT_TRUE(sync_resp.json.contains("rooms"));
  EXPECT_TRUE(sync_resp.json.contains("account_data"));
  EXPECT_TRUE(sync_resp.json.contains("presence"));
  EXPECT_TRUE(sync_resp.json.contains("to_device"));
  EXPECT_TRUE(sync_resp.json.contains("device_lists"));
  EXPECT_TRUE(sync_resp.json.contains("device_one_time_keys_count"));
  EXPECT_TRUE(sync_resp.json.contains("device_unused_fallback_key_types"));

  ASSERT_TRUE(sync_resp.json.at("rooms").contains("join"));
  ASSERT_TRUE(sync_resp.json.at("rooms").at("join").contains(room_id));
  const auto& room_sync = sync_resp.json.at("rooms").at("join").at(room_id);
  ASSERT_TRUE(room_sync.contains("timeline"));
  ASSERT_TRUE(room_sync.at("timeline").contains("events"));

  bool saw_message = false;
  for (const auto& ev : room_sync.at("timeline").at("events")) {
    if (ev.is_object() && ev.value("event_id", "") == event_id) {
      saw_message = true;
      EXPECT_EQ(ev.value("type", ""), "m.room.message");
      EXPECT_EQ(ev.at("content").value("body", ""), "Hello over HTTP");
    }
  }
  EXPECT_TRUE(saw_message);
}

// ============================================================================
// 4. E2EE: /keys/upload, /keys/query, /keys/claim
// ============================================================================

TEST_F(RestApiTest, E2eeKeysUploadQueryAndClaim) {
  const auto alice = register_via_http("alice", "AlicePass!23", "KEYS_DEV1");

  const Json device_keys = Json{
      {"user_id", alice.user_id},
      {"device_id", "KEYS_DEV1"},
      {"algorithms",
       Json::array({"m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"})},
      {"keys",
       Json{{"curve25519:KEYS_DEV1", "alice_curve25519_pub"},
            {"ed25519:KEYS_DEV1", "alice_ed25519_pub"}}},
      {"signatures",
       Json{{alice.user_id,
             Json{{"ed25519:KEYS_DEV1", "dummy_sig_value"}}}}},
  };

  // POST /keys/upload (device_keys + one_time_keys)
  const auto upload_resp = dispatch_json(
      "POST", "/_matrix/client/v3/keys/upload", alice.access_token,
      Json{{"device_keys", device_keys},
           {"one_time_keys",
            Json{{"signed_curve25519:otk1",
                  Json{{"key", "alice_otk_1"},
                       {"fallback", false},
                       {"signatures",
                        Json{{alice.user_id,
                              Json{{"ed25519:KEYS_DEV1", "otk_sig_1"}}}}}}},
                 {"signed_curve25519:otk2",
                  Json{{"key", "alice_otk_2"},
                       {"fallback", false},
                       {"signatures",
                        Json{{alice.user_id,
                              Json{{"ed25519:KEYS_DEV1", "otk_sig_2"}}}}}}}}}});
  ASSERT_EQ(upload_resp.status, 200);
  ASSERT_TRUE(upload_resp.json.contains("one_time_key_counts"));
  EXPECT_EQ(upload_resp.json.at("one_time_key_counts")
                .value("signed_curve25519", int64_t{0}),
            int64_t{2});

  // Несовпадение user_id в device_keys -> 400 M_BAD_JSON.
  Json bad_dk = device_keys;
  bad_dk["user_id"] = "@someoneelse:test";
  const auto bad_upload = dispatch_json(
      "POST", "/_matrix/client/v3/keys/upload", alice.access_token,
      Json{{"device_keys", bad_dk}});
  ASSERT_EQ(bad_upload.status, 400);
  EXPECT_EQ(bad_upload.json.value("errcode", ""), pcp::api::Codes::BAD_JSON);

  // POST /keys/query
  const auto query_resp = dispatch_json(
      "POST", "/_matrix/client/v3/keys/query", alice.access_token,
      Json{{"device_keys", Json{{alice.user_id, Json::array()}}}});
  ASSERT_EQ(query_resp.status, 200);
  ASSERT_TRUE(query_resp.json.contains("device_keys"));
  ASSERT_TRUE(query_resp.json.contains("failures"));
  ASSERT_TRUE(query_resp.json.at("device_keys").contains(alice.user_id));
  ASSERT_TRUE(
      query_resp.json.at("device_keys").at(alice.user_id).contains("KEYS_DEV1"));
  EXPECT_EQ(query_resp.json.at("device_keys")
                .at(alice.user_id)
                .at("KEYS_DEV1")
                .at("keys")
                .value("ed25519:KEYS_DEV1", ""),
            "alice_ed25519_pub");

  // POST /keys/claim (алгоритм передаётся строкой согласно CS v3)
  const auto claim_resp = dispatch_json(
      "POST", "/_matrix/client/v3/keys/claim", alice.access_token,
      Json{{"one_time_keys",
            Json{{alice.user_id,
                  Json{{"KEYS_DEV1", "signed_curve25519"}}}}}});
  ASSERT_EQ(claim_resp.status, 200);
  ASSERT_TRUE(claim_resp.json.contains("one_time_keys"));
  ASSERT_TRUE(claim_resp.json.contains("failures"));
  const auto& claimed =
      claim_resp.json.at("one_time_keys").at(alice.user_id).at("KEYS_DEV1");
  ASSERT_EQ(claimed.size(), 1u);
  bool claimed_valid = false;
  for (const auto& [kid, key_obj] : claimed.items()) {
    EXPECT_TRUE(kid.starts_with("signed_curve25519:"));
    claimed_valid = key_obj.is_object() && key_obj.contains("key");
  }
  EXPECT_TRUE(claimed_valid);

  // Повторный claim выдаёт оставшийся второй OTK.
  const auto claim2 = dispatch_json(
      "POST", "/_matrix/client/v3/keys/claim", alice.access_token,
      Json{{"one_time_keys",
            Json{{alice.user_id,
                  Json{{"KEYS_DEV1", "signed_curve25519"}}}}}});
  ASSERT_EQ(claim2.status, 200);
  EXPECT_EQ(claim2.json.at("one_time_keys").at(alice.user_id).at("KEYS_DEV1").size(),
            1u);
}

// ============================================================================
// 5. Устройства (/devices, /devices/{id}, DELETE с UIAA) и профиль (/profile)
// ============================================================================

TEST_F(RestApiTest, DevicesAndProfileEndpoints) {
  const auto alice = register_via_http("alice", "AlicePass!23", "DEV_MAIN");

  // GET /devices
  const auto list_resp =
      dispatch("GET", "/_matrix/client/v3/devices", "", alice.access_token);
  ASSERT_EQ(list_resp.status, 200);
  ASSERT_TRUE(list_resp.json.contains("devices"));
  ASSERT_FALSE(list_resp.json.at("devices").empty());
  EXPECT_EQ(list_resp.json.at("devices")[0].value("device_id", ""), "DEV_MAIN");

  // GET /devices/{deviceId}
  const auto get_resp = dispatch(
      "GET", "/_matrix/client/v3/devices/DEV_MAIN", "", alice.access_token);
  ASSERT_EQ(get_resp.status, 200);
  EXPECT_EQ(get_resp.json.value("device_id", ""), "DEV_MAIN");

  // PUT /devices/{deviceId}
  const auto put_resp = dispatch_json(
      "PUT", "/_matrix/client/v3/devices/DEV_MAIN", alice.access_token,
      Json{{"display_name", "Main Browser"}});
  ASSERT_EQ(put_resp.status, 200);

  const auto get_updated = dispatch(
      "GET", "/_matrix/client/v3/devices/DEV_MAIN", "", alice.access_token);
  ASSERT_EQ(get_updated.status, 200);
  EXPECT_EQ(get_updated.json.value("display_name", ""), "Main Browser");

  // GET несуществующего устройства -> 404 M_NOT_FOUND.
  const auto get_missing = dispatch(
      "GET", "/_matrix/client/v3/devices/NO_SUCH_DEV", "", alice.access_token);
  ASSERT_EQ(get_missing.status, 404);
  EXPECT_EQ(get_missing.json.value("errcode", ""), pcp::api::Codes::NOT_FOUND);

  // DELETE /devices/{deviceId} требует UIAA (первый вызов с {} -> 401).
  const auto del_uia = dispatch_json(
      "DELETE", "/_matrix/client/v3/devices/DEV_MAIN", alice.access_token,
      Json::object());
  ASSERT_EQ(del_uia.status, 401);
  const std::string del_session = del_uia.json.value("session", "");
  ASSERT_FALSE(del_session.empty());

  // Логиним второе устройство DEV_SECOND до удаления DEV_MAIN, т.к. удаление
  // текущего устройства отзывает его токен (upstream synapse/handlers/device.py).
  const auto login2 = dispatch_json(
      "POST", "/_matrix/client/v3/login", "",
      Json{{"type", "m.login.password"},
           {"identifier", Json{{"type", "m.id.user"}, {"user", "alice"}}},
           {"password", "AlicePass!23"},
           {"device_id", "DEV_SECOND"}});
  ASSERT_EQ(login2.status, 200) << login2.response.body;
  const std::string second_token = login2.json.value("access_token", "");
  ASSERT_FALSE(second_token.empty());

  // Завершение UIAA по паролю удаляет устройство.
  const auto del_ok = dispatch_json(
      "DELETE", "/_matrix/client/v3/devices/DEV_MAIN", alice.access_token,
      Json{{"auth",
            Json{{"type", "m.login.password"},
                 {"session", del_session},
                 {"identifier",
                  Json{{"type", "m.id.user"}, {"user", "alice"}}},
                 {"password", "AlicePass!23"}}}});
  ASSERT_EQ(del_ok.status, 200);

  // Токен удалённого устройства DEV_MAIN отозван -> 401 M_UNKNOWN_TOKEN.
  const auto get_revoked = dispatch(
      "GET", "/_matrix/client/v3/devices/DEV_MAIN", "", alice.access_token);
  ASSERT_EQ(get_revoked.status, 401);

  // Со второго устройства DEV_SECOND запрос к удалённому DEV_MAIN -> 404.
  const auto get_after_del = dispatch(
      "GET", "/_matrix/client/v3/devices/DEV_MAIN", "", second_token);
  ASSERT_EQ(get_after_del.status, 404);

  // Профиль: GET/PUT/DELETE /profile/{userId}/displayname и GET /profile/{userId}.
  const std::string profile_path =
      "/_matrix/client/v3/profile/" + alice.user_id;
  const auto prof_put = dispatch_json(
      "PUT", profile_path + "/displayname", second_token,
      Json{{"displayname", "Alice Wonderland"}});
  ASSERT_EQ(prof_put.status, 200);

  const auto prof_get_field = dispatch(
      "GET", profile_path + "/displayname", "", second_token);
  ASSERT_EQ(prof_get_field.status, 200);
  EXPECT_EQ(prof_get_field.json.value("displayname", ""), "Alice Wonderland");

  const auto prof_get_all = dispatch(
      "GET", profile_path, "", second_token);
  ASSERT_EQ(prof_get_all.status, 200);
  EXPECT_EQ(prof_get_all.json.value("displayname", ""), "Alice Wonderland");

  const auto prof_del = dispatch(
      "DELETE", profile_path + "/displayname", "", second_token);
  ASSERT_EQ(prof_del.status, 200);

  const auto prof_after_del = dispatch(
      "GET", profile_path + "/displayname", "", second_token);
  ASSERT_EQ(prof_after_del.status, 200);
  EXPECT_TRUE(prof_after_del.json.value("displayname", "").empty());
}

// ============================================================================
// 6. Presence (/presence/{userId}/status) и Push Rules (/pushrules/)
// ============================================================================

TEST_F(RestApiTest, PresenceAndPushRulesEndpoints) {
  const auto alice = register_via_http("alice", "AlicePass!23", "A1");
  const auto bob = register_via_http("bob", "BobPass!23", "B1");

  const std::string alice_presence =
      "/_matrix/client/v3/presence/" + alice.user_id + "/status";
  const std::string bob_presence =
      "/_matrix/client/v3/presence/" + bob.user_id + "/status";

  // PUT собственного статуса.
  const auto put_status = dispatch_json(
      "PUT", alice_presence, alice.access_token,
      Json{{"presence", "online"}, {"status_msg", "Testing REST"}});
  ASSERT_EQ(put_status.status, 200);

  // GET собственного статуса.
  const auto get_status =
      dispatch("GET", alice_presence, "", alice.access_token);
  ASSERT_EQ(get_status.status, 200);
  EXPECT_EQ(get_status.json.value("presence", ""), "online");
  EXPECT_EQ(get_status.json.value("status_msg", ""), "Testing REST");

  // Попытка изменить чужой статус -> 403 M_FORBIDDEN.
  const auto put_other = dispatch_json(
      "PUT", bob_presence, alice.access_token,
      Json{{"presence", "busy"}});
  ASSERT_EQ(put_other.status, 403);
  EXPECT_EQ(put_other.json.value("errcode", ""), pcp::api::Codes::FORBIDDEN);

  // GET /pushrules без завершающего слэша не матчится на роут -> 404 M_UNRECOGNIZED
  // (upstream synapse/rest/client/push_rule.py), а /pushrules/global без
  // завершающего слэша -> 400 M_UNRECOGNIZED (trailing slash error).
  const auto no_slash =
      dispatch("GET", "/_matrix/client/v3/pushrules", "", alice.access_token);
  ASSERT_EQ(no_slash.status, 404);
  EXPECT_EQ(no_slash.json.value("errcode", ""),
            pcp::api::Codes::UNRECOGNIZED);

  const auto scope_no_slash = dispatch(
      "GET", "/_matrix/client/v3/pushrules/global", "", alice.access_token);
  ASSERT_EQ(scope_no_slash.status, 400);
  EXPECT_EQ(scope_no_slash.json.value("errcode", ""),
            pcp::api::Codes::UNRECOGNIZED);

  // GET /pushrules/ (с завершающим слэшем -> 200).
  const auto rules_get =
      dispatch("GET", "/_matrix/client/v3/pushrules/", "", alice.access_token);
  ASSERT_EQ(rules_get.status, 200);
  ASSERT_TRUE(rules_get.json.contains("global"));
  ASSERT_TRUE(rules_get.json.at("global").contains("override"));
  ASSERT_TRUE(rules_get.json.at("global").contains("content"));
  ASSERT_TRUE(rules_get.json.at("global").contains("postcontent"));
  ASSERT_TRUE(rules_get.json.at("global").contains("room"));
  ASSERT_TRUE(rules_get.json.at("global").contains("sender"));
  ASSERT_TRUE(rules_get.json.at("global").contains("underride"));

  // PUT /pushrules/global/override/custom_tag
  const auto put_rule = dispatch_json(
      "PUT", "/_matrix/client/v3/pushrules/global/override/custom_tag",
      alice.access_token,
      Json{{"conditions",
            Json::array({Json{{"kind", "event_match"},
                              {"key", "content.body"},
                              {"pattern", "ping"}}})},
           {"actions", Json::array({"notify"})}});
  ASSERT_EQ(put_rule.status, 200);

  // PUT /pushrules/global/override/custom_tag/enabled -> false
  const auto disable_rule = dispatch_json(
      "PUT", "/_matrix/client/v3/pushrules/global/override/custom_tag/enabled",
      alice.access_token, Json(false));
  ASSERT_EQ(disable_rule.status, 200);

  // PUT /pushrules/global/override/custom_tag/actions
  const auto set_actions = dispatch_json(
      "PUT", "/_matrix/client/v3/pushrules/global/override/custom_tag/actions",
      alice.access_token, Json::array({"dont_notify"}));
  ASSERT_EQ(set_actions.status, 200);

  // DELETE /pushrules/global/override/custom_tag
  const auto del_rule = dispatch(
      "DELETE", "/_matrix/client/v3/pushrules/global/override/custom_tag",
      "", alice.access_token);
  ASSERT_EQ(del_rule.status, 200);
}

// ============================================================================
// 7. Маршрутизация: 404, 405, OPTIONS preflight
// ============================================================================

TEST_F(RestApiTest, UnknownRouteMethodNotAllowedAndOptionsPreflight) {
  // Несуществующий путь -> 404 M_UNRECOGNIZED.
  const auto unknown = dispatch("GET", "/_matrix/client/v3/does_not_exist");
  ASSERT_EQ(unknown.status, 404);
  EXPECT_EQ(unknown.json.value("errcode", ""), pcp::api::Codes::UNRECOGNIZED);

  // Неподдерживаемый метод на известном пути -> 405 M_UNRECOGNIZED.
  const auto wrong_method =
      dispatch("POST", "/_matrix/client/versions", "", std::nullopt, "{}");
  ASSERT_EQ(wrong_method.status, 405);
  EXPECT_EQ(wrong_method.json.value("errcode", ""),
            pcp::api::Codes::UNRECOGNIZED);

  // OPTIONS preflight -> 204 No Content + CORS-заголовки.
  const auto options = dispatch("OPTIONS", "/_matrix/client/v3/login");
  ASSERT_EQ(options.status, 204);
  EXPECT_TRUE(options.has_cors());
  EXPECT_TRUE(options.response.body.empty());
}

}  // namespace
