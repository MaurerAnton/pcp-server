// Комплексные модульные и интеграционные тесты хранилища SQLite3 и обработчиков
// PCP Server (Matrix Synapse v1.167.1):
// - прямой вызов prepare_database() на :memory: SQLite3 с полной схемой v72 + дельтами до v97;
// - регистрация пользователей, вход по паролю, токены доступа, CRUD устройств;
// - E2EE device keys / OTK / fallback keys / cross-signing / server-side room key backups;
// - createRoom, сохранение событий, текущее состояние комнаты, упорядочивание потока;
// - SyncHandler (начальный и инкрементальный /sync, приглашения);
// - квитанции прочтения, typing, presence, pushers, account_data, фильтры, теги, push_rules;
// - связи событий (редакции, реакции, ветки, ссылки), каталоги комнат и пользователей.

#include <gtest/gtest.h>

#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/config/database.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/key.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/events/event.hpp"
#include "pcp/handlers/auth.hpp"
#include "pcp/handlers/device.hpp"
#include "pcp/handlers/discovery.hpp"
#include "pcp/handlers/e2e_keys.hpp"
#include "pcp/handlers/ephemeral.hpp"
#include "pcp/handlers/message.hpp"
#include "pcp/handlers/presence.hpp"
#include "pcp/handlers/profile_account_data.hpp"
#include "pcp/handlers/register_account.hpp"
#include "pcp/handlers/room.hpp"
#include "pcp/handlers/room_member.hpp"
#include "pcp/handlers/search_relations.hpp"
#include "pcp/handlers/sync.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/e2e_room_keys.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stream.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/storage/engines/sqlite.hpp"
#include "pcp/storage/prepare_database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"

#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

using pcp::Json;

// Создаёт полностью настроенную конфигурацию HomeServerConfig для тестового сервера
// с in-memory SQLite3 без внешних зависимостей и с высокими лимитами rate-limiting.
std::shared_ptr<pcp::config::HomeServerConfig> make_test_config() {
  auto cfg = std::make_shared<pcp::config::HomeServerConfig>();
  cfg->server.server_name = "test";
  cfg->server.public_baseurl = "http://localhost/";
  cfg->server.presence_enabled = true;
  cfg->server.track_presence = true;

  cfg->database.databases.clear();
  cfg->database.databases.emplace_back(
      "master",
      pcp::Json{{"name", "sqlite3"},
                {"args", pcp::Json{{"database", ":memory:"}}}});

  cfg->registration.enable_registration = true;
  cfg->registration.enable_registration_without_verification = true;
  cfg->registration.bcrypt_rounds = 4;

  cfg->key.signing_key = {pcp::config::generate_signing_key("a_test")};
  cfg->key.key_server_signing_keys = cfg->key.signing_key;
  cfg->key.macaroon_secret_key.assign(32, 0x42);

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

  return cfg;
}

// Общий фикстурный стенд с поднятым HomeServer на :memory: SQLite3 и TestClock.
class StorageHandlersFixture : public ::testing::Test {
 protected:
  void SetUp() override {
    config_ = make_test_config();
    clock_ = std::make_shared<pcp::util::TestClock>(1700000000.0, "test");
    hs_ = std::make_unique<pcp::HomeServer>(config_, clock_);
    hs_->setup();
    store_ = hs_->get_datastore();
  }

  void TearDown() override {
    if (hs_) {
      hs_->shutdown();
      hs_.reset();
    }
  }

  struct RegisteredUser {
    std::string user_id;
    std::string device_id;
    std::string access_token;
    pcp::types::Requester requester;
  };

  RegisteredUser register_and_login(const std::string& localpart,
                                    const std::string& password,
                                    const std::string& device_id,
                                    const std::string& display_name = "") {
    auto reg_h = hs_->get_registration_handler();
    const std::string user_id = reg_h->register_user(
        localpart, password, std::nullopt, false, false, std::nullopt,
        std::nullopt,
        display_name.empty() ? std::nullopt
                             : std::optional<std::string>(display_name));
    const auto dev_res = reg_h->register_device(
        user_id, device_id,
        display_name.empty() ? std::nullopt
                             : std::optional<std::string>(display_name),
        false, false);
    pcp::types::Requester req = pcp::types::create_requester(
        pcp::types::UserID::from_string(user_id),
        std::nullopt,
        false,
        {},
        false,
        std::optional<std::string>(dev_res.device_id));
    return RegisteredUser{user_id, dev_res.device_id, dev_res.access_token,
                          std::move(req)};
  }

  std::shared_ptr<pcp::config::HomeServerConfig> config_;
  std::shared_ptr<pcp::util::TestClock> clock_;
  std::unique_ptr<pcp::HomeServer> hs_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// 1. Прямая проверка prepare_database() и полной схемы SQLite3 (v72 -> v97)
// ============================================================================

TEST(PrepareDatabaseSchemaTest, LoadsFullSchemaAndDeltasToVersion97) {
  pcp::config::HomeServerConfig cfg;
  cfg.server.server_name = "test";
  cfg.database.databases.emplace_back(
      "master", Json{{"name", "sqlite3"},
                     {"args", Json{{"database", ":memory:"}}}});

  const auto& db_cfg = cfg.database.databases.front();
  pcp::storage::engines::Sqlite3Engine engine(db_cfg);
  ASSERT_TRUE(engine.is_in_memory());
  EXPECT_EQ(engine.database_path(), ":memory:");

  auto conn = engine.open_connection(/*init_connection=*/true);
  ASSERT_NE(conn, nullptr);
  pcp::storage::LoggingDatabaseConnection logging_conn(
      *conn, engine, "startup", "test");

  pcp::storage::prepare_database(logging_conn, engine, &cfg);

  auto cur = logging_conn.cursor();
  ASSERT_NE(cur, nullptr);
  const auto state =
      pcp::storage::get_or_create_schema_state(*cur, engine);
  ASSERT_TRUE(state.has_value());
  EXPECT_EQ(state->current_version, pcp::storage::SCHEMA_VERSION);
  EXPECT_EQ(state->current_version, 97);
  ASSERT_TRUE(state->compat_version.has_value());
  EXPECT_EQ(*state->compat_version, pcp::storage::SCHEMA_COMPAT_VERSION);
  EXPECT_EQ(*state->compat_version, 84);
  EXPECT_TRUE(state->upgraded);

  // Проверяем наличие всех ключевых таблиц Synapse в sqlite_master.
  cur->execute("SELECT name FROM sqlite_master WHERE type = 'table'");
  const auto rows = cur->fetchall();
  std::unordered_set<std::string> tables;
  for (const auto& row : rows) {
    ASSERT_FALSE(row.empty());
    tables.insert(pcp::storage::sql_as_str(row[0]));
  }

  const std::vector<std::string> expected_tables = {
      "users",
      "access_tokens",
      "devices",
      "events",
      "event_json",
      "state_groups",
      "state_groups_state",
      "current_state_events",
      "event_forward_extremities",
      "room_memberships",
      "e2e_device_keys_json",
      "e2e_one_time_keys_json",
      "e2e_fallback_keys_json",
      "e2e_cross_signing_keys",
      "e2e_room_keys",
      "e2e_room_keys_versions",
      "receipts_linearized",
      "presence_stream",
      "push_rules",
      "pushers",
      "room_aliases",
      "user_directory",
      "user_directory_search",
      "event_relations",
      "threads",
      "user_filters",
      "profiles",
      "account_data",
  };
  for (const auto& tbl : expected_tables) {
    EXPECT_TRUE(tables.contains(tbl)) << "Missing table: " << tbl;
  }
  EXPECT_GE(tables.size(), expected_tables.size());
}

// ============================================================================
// 2. Регистрация, вход, токены доступа и CRUD устройств
// ============================================================================

TEST_F(StorageHandlersFixture, RegistrationLoginTokensAndDeviceCrud) {
  const std::string user_id = hs_->get_registration_handler()->register_user(
      "alice", "S3cretPass!23", std::nullopt, false, false, std::nullopt,
      std::nullopt, std::optional<std::string>("Alice"));
  EXPECT_EQ(user_id, "@alice:test");

  // Учётная запись сохранена в store->registration.
  const auto user_info = store_->registration->get_user_by_id(user_id);
  ASSERT_TRUE(user_info.has_value());
  EXPECT_EQ(user_info->user_id.to_string(), "@alice:test");
  EXPECT_FALSE(user_info->is_deactivated);
  EXPECT_FALSE(user_info->is_guest);

  // Проверка пароля и входа через AuthHandler::validate_login.
  const auto validated = hs_->get_auth_handler()->validate_login(
      Json{{"type", "m.login.password"},
           {"identifier", Json{{"type", "m.id.user"}, {"user", "alice"}}},
           {"password", "S3cretPass!23"}},
      /*ratelimit=*/false);
  EXPECT_EQ(validated.first, "@alice:test");

  // Неверный пароль должен отклоняться.
  EXPECT_THROW(
      hs_->get_auth_handler()->validate_login(
          Json{{"type", "m.login.password"},
               {"identifier", Json{{"type", "m.id.user"}, {"user", "alice"}}},
               {"password", "WrongPassword"}},
          /*ratelimit=*/false),
      pcp::api::SynapseError);

  // Выпуск устройства и access-токена.
  const auto dev_auth = hs_->get_registration_handler()->register_device(
      user_id, "DEV1", std::optional<std::string>("Workstation"), false, false);
  EXPECT_EQ(dev_auth.device_id, "DEV1");
  EXPECT_FALSE(dev_auth.access_token.empty());

  const auto token_lookup =
      store_->registration->get_user_by_access_token(dev_auth.access_token);
  ASSERT_TRUE(token_lookup.has_value());
  EXPECT_EQ(token_lookup->user_id, user_id);
  EXPECT_EQ(token_lookup->device_id, std::optional<std::string>("DEV1"));
  EXPECT_FALSE(token_lookup->is_guest);

  // Ручное добавление и удаление токена доступа в RegistrationStore.
  const std::string extra_token = "manual_access_token_001";
  const int64_t token_row_id = store_->registration->add_access_token_to_user(
      user_id, extra_token, "DEV1", std::nullopt);
  EXPECT_GT(token_row_id, 0);
  const auto extra_lookup =
      store_->registration->get_user_by_access_token(extra_token);
  ASSERT_TRUE(extra_lookup.has_value());
  EXPECT_EQ(extra_lookup->user_id, user_id);

  store_->registration->delete_access_token(extra_token);
  EXPECT_FALSE(
      store_->registration->get_user_by_access_token(extra_token).has_value());

  // CRUD устройств через DeviceHandler.
  auto device_h = hs_->get_device_handler();
  EXPECT_TRUE(device_h->upsert_device(user_id, "DEV2",
                                      std::optional<std::string>("Phone")));
  EXPECT_FALSE(device_h->upsert_device(
      user_id, "DEV2", std::optional<std::string>("Phone Updated")));

  const auto devices = device_h->get_devices_by_user(user_id);
  EXPECT_EQ(devices.size(), 2u);

  const Json dev2 = device_h->get_device(user_id, "DEV2");
  EXPECT_EQ(dev2.at("device_id").get<std::string>(), "DEV2");
  EXPECT_EQ(dev2.at("display_name").get<std::string>(), "Phone Updated");

  device_h->update_device(user_id, "DEV2", Json{{"display_name", "Tablet"}});
  EXPECT_EQ(device_h->get_device(user_id, "DEV2")
                .at("display_name")
                .get<std::string>(),
            "Tablet");

  // Несуществующее устройство должно выбрасывать NotFoundError (404).
  EXPECT_THROW(device_h->get_device(user_id, "NO_SUCH_DEV"),
               pcp::api::NotFoundError);
  EXPECT_THROW(
      device_h->update_device(user_id, "NO_SUCH_DEV",
                              Json{{"display_name", "X"}}),
      pcp::api::NotFoundError);

  device_h->delete_devices(user_id, {"DEV2"});
  EXPECT_THROW(device_h->get_device(user_id, "DEV2"), pcp::api::NotFoundError);
}

// ============================================================================
// 3. E2EE-ключи (device keys, OTK, fallback, cross-signing) и room key backups
// ============================================================================

TEST_F(StorageHandlersFixture, E2eeDeviceKeysOtksCrossSigningAndRoomBackups) {
  const auto u = register_and_login("e2ee", "E2eePass!23", "E2E1", "E2EE User");
  auto keys_h = hs_->get_e2e_keys_handler();
  auto room_keys_h = hs_->get_e2e_room_keys_handler();

  // 1. Загрузка device_keys + OTK + fallback_keys.
  const Json device_keys = Json{
      {"user_id", u.user_id},
      {"device_id", "E2E1"},
      {"algorithms",
       Json::array({"m.olm.v1.curve25519-aes-sha2", "m.megolm.v1.aes-sha2"})},
      {"keys",
       Json{{"curve25519:E2E1", "curve25519_public_key_e2e1"},
            {"ed25519:E2E1", "ed25519_public_key_e2e1"}}},
      {"signatures",
       Json{{u.user_id, Json{{"ed25519:E2E1", "device_signature_e2e1"}}}}},
  };

  const Json upload_body = Json{
      {"device_keys", device_keys},
      {"one_time_keys",
       Json{{"signed_curve25519:AAAAAQ", Json{{"key", "otk_one"}}},
            {"signed_curve25519:AAAAAg", Json{{"key", "otk_two"}}}}},
      {"fallback_keys",
       Json{{"signed_curve25519:fallback1",
             Json{{"key", "fallback_one"}, {"fallback", true}}}}},
  };

  const Json upload_res = keys_h->upload_keys_for_user(u.user_id, "E2E1",
                                                      upload_body);
  ASSERT_TRUE(upload_res.contains("one_time_key_counts"));
  EXPECT_EQ(upload_res.at("one_time_key_counts")
                .at("signed_curve25519")
                .get<int64_t>(),
            2);

  // Повторная загрузка того же OTK идемпотентна; конфликтующий ключ -> 400.
  const Json dup_ok_res = keys_h->upload_keys_for_user(
      u.user_id, "E2E1",
      Json{{"one_time_keys",
            Json{{"signed_curve25519:AAAAAQ", Json{{"key", "otk_one"}}}}}});
  EXPECT_EQ(dup_ok_res.at("one_time_key_counts")
                .at("signed_curve25519")
                .get<int64_t>(),
            2);

  EXPECT_THROW(
      keys_h->upload_keys_for_user(
          u.user_id, "E2E1",
          Json{{"one_time_keys",
                Json{{"signed_curve25519:AAAAAQ",
                      Json{{"key", "different_otk"}}}}}}),
      pcp::api::SynapseError);

  // Превышение лимита 500 OTK на алгоритм -> 400 M_TOO_LARGE.
  Json massive_otks = Json::object();
  for (int i = 0; i < 501; ++i) {
    massive_otks["signed_curve25519:BULK" + std::to_string(i)] =
        Json{{"key", "k" + std::to_string(i)}};
  }
  try {
    (void)keys_h->upload_keys_for_user(
        u.user_id, "E2E1", Json{{"one_time_keys", massive_otks}});
    FAIL() << "Expected SynapseError for >500 OTKs";
  } catch (const pcp::api::SynapseError& e) {
    EXPECT_EQ(e.code, 400);
    EXPECT_EQ(e.errcode, pcp::api::Codes::TOO_LARGE);
  }

  // 2. Запрос ключей устройств через query_devices.
  const Json query_res = keys_h->query_devices(
      Json{{"device_keys", Json{{u.user_id, Json::array()}}}}, 10000, u.user_id,
      "E2E1");
  ASSERT_TRUE(query_res.contains("device_keys"));
  ASSERT_TRUE(query_res.at("device_keys").contains(u.user_id));
  ASSERT_TRUE(query_res.at("device_keys").at(u.user_id).contains("E2E1"));
  EXPECT_EQ(query_res.at("device_keys")
                .at(u.user_id)
                .at("E2E1")
                .at("user_id")
                .get<std::string>(),
            u.user_id);

  // 3. Получение (claim) обоих OTK и переход на fallback-ключ при исчерпании.
  pcp::handlers::OneTimeKeyClaimRequestMap claim_req;
  claim_req[u.user_id]["E2E1"]["signed_curve25519"] = 2;
  const Json claim_res =
      keys_h->claim_one_time_keys(claim_req, u.requester.user(), 10000,
                                  /*always_include_fallback_keys=*/false);
  ASSERT_TRUE(claim_res.contains("one_time_keys"));
  const auto& claimed_dev = claim_res.at("one_time_keys").at(u.user_id).at("E2E1");
  EXPECT_EQ(claimed_dev.size(), 2u);

  pcp::handlers::OneTimeKeyClaimRequestMap fallback_req;
  fallback_req[u.user_id]["E2E1"]["signed_curve25519"] = 1;
  const Json fallback_res =
      keys_h->claim_one_time_keys(fallback_req, u.requester.user(), 10000,
                                  /*always_include_fallback_keys=*/false);
  const auto& fb_dev =
      fallback_res.at("one_time_keys").at(u.user_id).at("E2E1");
  EXPECT_EQ(fb_dev.size(), 1u);

  // 4. Кросс-подпись (master, self_signing, user_signing).
  const auto master_key = pcp::crypto::SigningKey::generate("master01");
  const auto self_key = pcp::crypto::SigningKey::generate("self01");
  const auto user_key = pcp::crypto::SigningKey::generate("user01");

  const auto make_cs_key = [&](const pcp::crypto::SigningKey& sk,
                               const std::string& usage) -> Json {
    return Json{
        {"user_id", u.user_id},
        {"usage", Json::array({usage})},
        {"keys",
         Json{{sk.verify_key().key_id(), sk.verify_key().to_base64()}}},
    };
  };

  Json master_json = make_cs_key(master_key, "master");
  Json self_json = make_cs_key(self_key, "self_signing");
  pcp::crypto::sign_json(self_json, u.user_id, master_key);
  Json user_json = make_cs_key(user_key, "user_signing");
  pcp::crypto::sign_json(user_json, u.user_id, master_key);

  (void)keys_h->upload_signing_keys_for_user(
      u.user_id, Json{{"master_key", master_json},
                      {"self_signing_key", self_json},
                      {"user_signing_key", user_json}});

  const Json cs_query = keys_h->query_devices(
      Json{{"device_keys", Json{{u.user_id, Json::array()}}}}, 10000, u.user_id,
      "E2E1");
  ASSERT_TRUE(cs_query.contains("master_keys"));
  ASSERT_TRUE(cs_query.at("master_keys").contains(u.user_id));
  ASSERT_TRUE(cs_query.contains("self_signing_keys"));
  ASSERT_TRUE(cs_query.at("self_signing_keys").contains(u.user_id));
  ASSERT_TRUE(cs_query.contains("user_signing_keys"));
  ASSERT_TRUE(cs_query.at("user_signing_keys").contains(u.user_id));

  // 5. Серверный бэкап ключей комнат (e2e_room_keys).
  const std::string v1 = room_keys_h->create_version(
      u.user_id,
      Json{{"algorithm", "m.megolm_backup.v1.curve25519-aes-sha2"},
           {"auth_data",
            Json{{"public_key", "backup_pub_key_v1"},
                 {"signatures", Json::object()}}}});
  EXPECT_EQ(v1, "1");

  const Json v1_info = room_keys_h->get_version_info(u.user_id);
  EXPECT_EQ(v1_info.at("version").get<std::string>(), "1");
  EXPECT_EQ(v1_info.at("count").get<int64_t>(), 0);
  ASSERT_TRUE(v1_info.at("etag").is_string());

  const std::string room_id = "!backup:test";
  const Json initial_upload = Json::parse(R"JSON({
    "rooms": {
      "!backup:test": {
        "sessions": {
          "sess1": {
            "first_message_index": 5,
            "forwarded_count": 2,
            "is_verified": false,
            "session_data": {
              "ephemeral": "eph1",
              "ciphertext": "ct1",
              "mac": "mac1"
            }
          }
        }
      }
    }
  })JSON");

  const Json up1 = room_keys_h->upload_room_keys(u.user_id, v1, initial_upload);
  const std::string etag1 = up1.at("etag").get<std::string>();
  EXPECT_EQ(up1.at("count").get<int64_t>(), 1);

  // Идентичная загрузка не меняет etag (no-op).
  const Json up_noop =
      room_keys_h->upload_room_keys(u.user_id, v1, initial_upload);
  EXPECT_EQ(up_noop.at("etag").get<std::string>(), etag1);

  // Меньший first_message_index заменяет ключ и увеличивает etag.
  const auto make_session_upload = [&](int64_t first_msg_idx,
                                       int64_t fwd_count,
                                       bool verified,
                                       const std::string& email) {
    Json upload = Json::object();
    Json session = Json::object();
    session["first_message_index"] = first_msg_idx;
    session["forwarded_count"] = fwd_count;
    session["is_verified"] = verified;
    Json session_data = Json::object();
    session_data["ephemeral"] = email;
    session_data["ciphertext"] = "ct_new";
    session_data["mac"] = "mac_new";
    session["session_data"] = std::move(session_data);
    upload["rooms"][room_id]["sessions"]["sess1"] = std::move(session);
    return upload;
  };

  const Json up2 = room_keys_h->upload_room_keys(
      u.user_id, v1, make_session_upload(3, 2, false, "eph2"));
  const std::string etag2 = up2.at("etag").get<std::string>();
  EXPECT_NE(etag2, etag1);

  // Меньший forwarded_count заменяет ключ.
  const Json up3 = room_keys_h->upload_room_keys(
      u.user_id, v1, make_session_upload(3, 1, false, "eph3"));
  const std::string etag3 = up3.at("etag").get<std::string>();
  EXPECT_NE(etag3, etag2);

  // Повышение is_verified заменяет ключ.
  const Json up4 = room_keys_h->upload_room_keys(
      u.user_id, v1, make_session_upload(3, 1, true, "eph4_verified"));
  const std::string etag4 = up4.at("etag").get<std::string>();
  EXPECT_NE(etag4, etag3);

  const Json fetched =
      room_keys_h->get_room_keys(u.user_id, v1, room_id, "sess1");
  ASSERT_TRUE(fetched.contains("rooms"));
  EXPECT_EQ(fetched.at("rooms")
                .at(room_id)
                .at("sessions")
                .at("sess1")
                .at("session_data")
                .at("ephemeral")
                .get<std::string>(),
            "eph4_verified");

  const Json upd_ver = room_keys_h->update_version(
      u.user_id, v1,
      Json{{"version", v1},
           {"algorithm", "m.megolm_backup.v1.curve25519-aes-sha2"},
           {"auth_data", Json{{"public_key", "backup_pub_key_v1_updated"}}}});
  (void)upd_ver;

  // Удаление ключа комнаты и проверка инкремента etag.
  const Json del_key =
      room_keys_h->delete_room_keys(u.user_id, v1, room_id, "sess1");
  EXPECT_EQ(del_key.at("count").get<int64_t>(), 0);
  EXPECT_NE(del_key.at("etag").get<std::string>(), etag4);

  // Создание второй версии и проверка ошибки M_WRONG_ROOM_KEYS_VERSION.
  const std::string v2 = room_keys_h->create_version(
      u.user_id,
      Json{{"algorithm", "m.megolm_backup.v1.curve25519-aes-sha2"},
           {"auth_data", Json{{"public_key", "backup_pub_key_v2"}}}});
  EXPECT_EQ(v2, "2");

  try {
    (void)room_keys_h->upload_room_keys(u.user_id, v1, initial_upload);
    FAIL() << "Expected RoomKeysVersionError for stale backup version";
  } catch (const pcp::api::RoomKeysVersionError& e) {
    EXPECT_EQ(e.code, 403);
    EXPECT_EQ(e.errcode, pcp::api::Codes::WRONG_ROOM_KEYS_VERSION);
  }

  room_keys_h->delete_version(u.user_id, v2);
  room_keys_h->delete_version(u.user_id, v1);
  EXPECT_THROW(room_keys_h->get_version_info(u.user_id),
               pcp::api::SynapseError);
}

// ============================================================================
// 4. createRoom, сохранение событий, current state и упорядочивание потока
// ============================================================================

TEST_F(StorageHandlersFixture, CreateRoomEventsCurrentStateAndStreamOrdering) {
  const auto alice =
      register_and_login("alice", "AlicePass!23", "A1", "Alice");
  const auto bob = register_and_login("bob", "BobPass!23", "B1", "Bob");

  const Json room_cfg = Json{
      {"preset", "public_chat"},
      {"name", "Test Room"},
      {"topic", "Storage & Stream Verification"},
      {"visibility", "public"},
      {"room_alias_name", "testroom"},
      {"invite", Json::array({bob.user_id})},
      {"initial_state",
       Json::array({Json{{"type", "m.room.custom"},
                         {"state_key", ""},
                         {"content", Json{{"hello", "world"}}}}})},
  };

  const auto [room_id, alias, last_stream_id] =
      hs_->get_room_creation_handler()->create_room(alice.requester, room_cfg,
                                                    /*ratelimit=*/false);
  EXPECT_FALSE(room_id.empty());
  EXPECT_EQ(room_id.front(), '!');
  ASSERT_TRUE(alias.has_value());
  EXPECT_EQ(alias->to_string(), "#testroom:test");
  EXPECT_GE(last_stream_id, 0);

  // Проверяем текущее состояние комнаты в контроллере состояния.
  const auto state =
      hs_->get_storage_controllers()->state->get_current_state_ids(room_id);
  const auto has_state = [&](std::string_view type,
                             std::string_view key) -> bool {
    return state.contains({std::string(type), std::string(key)});
  };
  EXPECT_TRUE(has_state("m.room.create", ""));
  EXPECT_TRUE(has_state("m.room.member", alice.user_id));
  EXPECT_TRUE(has_state("m.room.member", bob.user_id));
  EXPECT_TRUE(has_state("m.room.power_levels", ""));
  EXPECT_TRUE(has_state("m.room.join_rules", ""));
  EXPECT_TRUE(has_state("m.room.history_visibility", ""));
  EXPECT_TRUE(has_state("m.room.name", ""));
  EXPECT_TRUE(has_state("m.room.topic", ""));
  EXPECT_TRUE(has_state("m.room.custom", ""));

  // Отправка двух сообщений с проверкой дедупликации по txn_id и stream_ordering.
  auto ec_h = hs_->get_event_creation_handler();
  const Json msg1_dict = Json{
      {"type", "m.room.message"},
      {"room_id", room_id},
      {"sender", alice.user_id},
      {"content", Json{{"msgtype", "m.text"}, {"body", "First message"}}},
  };
  const auto [ev1, stream_id_1] = ec_h->create_and_send_nonmember_event(
      alice.requester, msg1_dict, std::nullopt, std::nullopt,
      /*ratelimit=*/false, "txn-msg-1");
  ASSERT_NE(ev1, nullptr);
  EXPECT_FALSE(ev1->event_id().empty());

  // Повтор с тем же txn_id возвращает то же событие.
  const auto [ev1_dup, stream_id_1_dup] = ec_h->create_and_send_nonmember_event(
      alice.requester, msg1_dict, std::nullopt, std::nullopt,
      /*ratelimit=*/false, "txn-msg-1");
  ASSERT_NE(ev1_dup, nullptr);
  EXPECT_EQ(ev1_dup->event_id(), ev1->event_id());
  EXPECT_EQ(stream_id_1_dup, stream_id_1);

  const Json msg2_dict = Json{
      {"type", "m.room.message"},
      {"room_id", room_id},
      {"sender", alice.user_id},
      {"content", Json{{"msgtype", "m.text"}, {"body", "Second message"}}},
  };
  const auto [ev2, stream_id_2] = ec_h->create_and_send_nonmember_event(
      alice.requester, msg2_dict, std::nullopt, std::nullopt,
      /*ratelimit=*/false, "txn-msg-2");
  ASSERT_NE(ev2, nullptr);
  EXPECT_NE(ev2->event_id(), ev1->event_id());
  EXPECT_GT(stream_id_2, stream_id_1);

  // Чтение событий из EventsWorkerStore и порядковые координаты.
  const auto loaded_ev1 = store_->events_worker->get_event(ev1->event_id());
  ASSERT_NE(loaded_ev1, nullptr);
  EXPECT_EQ(loaded_ev1->room_id(), room_id);
  EXPECT_EQ(loaded_ev1->type(), "m.room.message");
  EXPECT_EQ(loaded_ev1->sender(), alice.user_id);
  EXPECT_EQ(loaded_ev1->content().at("body").get<std::string>(),
            "First message");

  const auto [topo1, stream1] =
      store_->events_worker->get_event_ordering(ev1->event_id());
  const auto [topo2, stream2] =
      store_->events_worker->get_event_ordering(ev2->event_id());
  EXPECT_GT(stream2, stream1);
  EXPECT_GE(topo1, 0);
  EXPECT_GE(topo2, topo1);

  // Свежие события комнаты и обратная пагинация.
  const auto [recent, recent_token] =
      store_->stream->get_recent_events_for_room(
          room_id, 50, store_->get_room_max_token());
  EXPECT_GE(recent.size(), 2u);
  EXPECT_GT(recent_token.stream, 0);

  const auto page = store_->stream->paginate_room_events(
      room_id, store_->get_room_max_token(), std::nullopt,
      pcp::api::Direction::BACKWARDS, 50, nullptr);
  EXPECT_FALSE(page.events.empty());
  bool saw_ev1 = false;
  bool saw_ev2 = false;
  for (const auto& ev : page.events) {
    if (ev->event_id() == ev1->event_id()) {
      saw_ev1 = true;
    }
    if (ev->event_id() == ev2->event_id()) {
      saw_ev2 = true;
    }
  }
  EXPECT_TRUE(saw_ev1);
  EXPECT_TRUE(saw_ev2);
}

// ============================================================================
// 5. SyncHandler: начальный sync, инкрементальный sync, приглашения
// ============================================================================

TEST_F(StorageHandlersFixture, SyncHandlerInitialIncrementalAndInvited) {
  const auto alice = register_and_login("alice", "AlicePass!23", "A1");
  const auto bob = register_and_login("bob", "BobPass!23", "B1");

  const auto [room_id, alias, last_stream_id] =
      hs_->get_room_creation_handler()->create_room(
          alice.requester,
          Json{{"preset", "private_chat"},
               {"name", "Sync Test Room"},
               {"invite", Json::array({bob.user_id})}},
          /*ratelimit=*/false);
  (void)alias;
  (void)last_stream_id;
  ASSERT_FALSE(room_id.empty());

  auto make_sync_cfg = [](const std::string& uid,
                          const std::string& dev_id) {
    pcp::handlers::SyncConfig sc;
    sc.user = pcp::types::UserID::from_string(uid);
    sc.filter_collection = pcp::api::FilterCollection(
        Json::object(), nullptr, pcp::api::FilteringOptions{});
    sc.device_id = dev_id;
    return sc;
  };

  auto sync_h = hs_->get_sync_handler();

  // Начальный /sync для alice.
  const auto initial_sync =
      sync_h->current_sync_for_user(make_sync_cfg(alice.user_id, "A1"),
                                    std::nullopt, /*full_state=*/false);
  const std::string next_batch_1 = initial_sync.next_batch.to_string();
  EXPECT_FALSE(next_batch_1.empty());

  const auto joined_it = std::find_if(
      initial_sync.joined.begin(), initial_sync.joined.end(),
      [&](const pcp::handlers::JoinedSyncResult& j) {
        return j.room_id == room_id;
      });
  ASSERT_NE(joined_it, initial_sync.joined.end());
  EXPECT_FALSE(joined_it->state.empty() ||
               joined_it->timeline.events.empty());

  // Приглашённый пользователь bob должен видеть комнату в разделе invited.
  const auto bob_sync =
      sync_h->current_sync_for_user(make_sync_cfg(bob.user_id, "B1"),
                                    std::nullopt, /*full_state=*/false);
  const auto invited_it = std::find_if(
      bob_sync.invited.begin(), bob_sync.invited.end(),
      [&](const pcp::handlers::InvitedSyncResult& inv) {
        return inv.room_id == room_id;
      });
  ASSERT_NE(invited_it, bob_sync.invited.end());
  ASSERT_NE(invited_it->invite, nullptr);
  EXPECT_EQ(invited_it->invite->type(), "m.room.member");

  // Добавляем новое сообщение и глобальный account_data, затем выполняем инкрементальный /sync.
  const auto [ev_msg, ev_stream] =
      hs_->get_event_creation_handler()->create_and_send_nonmember_event(
          alice.requester,
          Json{{"type", "m.room.message"},
               {"room_id", room_id},
               {"sender", alice.user_id},
               {"content",
                Json{{"msgtype", "m.text"}, {"body", "Incremental message"}}}},
          std::nullopt, std::nullopt, /*ratelimit=*/false, "txn-sync-1");
  ASSERT_NE(ev_msg, nullptr);
  (void)ev_stream;

  (void)hs_->get_account_data_handler()->add_account_data_for_user(
      alice.user_id, "m.direct",
      Json{{bob.user_id, Json::array({room_id})}});

  const auto inc_sync = sync_h->current_sync_for_user(
      make_sync_cfg(alice.user_id, "A1"), initial_sync.next_batch,
      /*full_state=*/false);
  EXPECT_NE(inc_sync.next_batch.to_string(), next_batch_1);

  const auto inc_room_it = std::find_if(
      inc_sync.joined.begin(), inc_sync.joined.end(),
      [&](const pcp::handlers::JoinedSyncResult& j) {
        return j.room_id == room_id;
      });
  ASSERT_NE(inc_room_it, inc_sync.joined.end());
  const auto new_ev_it = std::find_if(
      inc_room_it->timeline.events.begin(), inc_room_it->timeline.events.end(),
      [&](const pcp::events::FilteredEvent& fe) {
        return fe.event->event_id() == ev_msg->event_id();
      });
  EXPECT_NE(new_ev_it, inc_room_it->timeline.events.end());

  const auto gac_it = std::find_if(
      inc_sync.account_data.begin(), inc_sync.account_data.end(),
      [](const Json& ev) {
        return ev.is_object() && ev.value("type", "") == "m.direct";
      });
  EXPECT_NE(gac_it, inc_sync.account_data.end());
}

// ============================================================================
// 6. Квитанции, typing, presence, pushers, account_data, фильтры, теги, push rules
// ============================================================================

TEST_F(StorageHandlersFixture, ReceiptsTypingPresencePushersFiltersTagsPushRules) {
  const auto alice = register_and_login("alice", "AlicePass!23", "A1");
  const auto bob = register_and_login("bob", "BobPass!23", "B1");

  const auto [room_id, alias, last_stream_id] =
      hs_->get_room_creation_handler()->create_room(
          alice.requester,
          Json{{"preset", "public_chat"}, {"name", "Ephemeral Room"}},
          /*ratelimit=*/false);
  (void)alias;
  (void)last_stream_id;

  // Bob вступает в комнату.
  (void)hs_->get_room_member_handler()->update_membership(
      bob.requester, pcp::types::UserID::from_string(bob.user_id), room_id,
      "join", std::nullopt, {}, std::nullopt, /*ratelimit=*/false);

  // Отправляем сообщение для привязки квитанции прочтения.
  const auto [ev, ev_stream] =
      hs_->get_event_creation_handler()->create_and_send_nonmember_event(
          alice.requester,
          Json{{"type", "m.room.message"},
               {"room_id", room_id},
               {"sender", alice.user_id},
               {"content", Json{{"msgtype", "m.text"}, {"body", "Read me"}}}},
          std::nullopt, std::nullopt, /*ratelimit=*/false, "txn-r-1");
  ASSERT_NE(ev, nullptr);
  (void)ev_stream;

  // 1. Квитанции прочтения (receipts).
  hs_->get_receipts_handler()->received_client_receipt(
      room_id, "m.read", pcp::types::UserID::from_string(alice.user_id),
      ev->event_id());
  const auto user_receipts =
      store_->receipts->get_receipts_for_user(alice.user_id, {"m.read"});
  ASSERT_TRUE(user_receipts.contains(room_id));
  EXPECT_EQ(user_receipts.at(room_id), ev->event_id());

  // 2. Typing-уведомления (bob уже в комнате).
  auto typing_writer = hs_->get_typing_writer_handler();
  auto typing_follower = hs_->get_typing_handler();
  typing_writer->started_typing(pcp::types::UserID::from_string(bob.user_id),
                                bob.requester, room_id, 30000);
  EXPECT_TRUE(typing_follower->is_typing(room_id, bob.user_id));
  EXPECT_TRUE(typing_follower->get_typing_users(room_id).contains(bob.user_id));

  typing_writer->stopped_typing(pcp::types::UserID::from_string(bob.user_id),
                                bob.requester, room_id);
  EXPECT_FALSE(typing_follower->is_typing(room_id, bob.user_id));

  // 3. Presence.
  auto presence_h = hs_->get_presence_handler();
  presence_h->set_state(pcp::types::UserID::from_string(alice.user_id),
                        std::optional<std::string>("A1"),
                        Json{{"presence", "online"}, {"status_msg", "Coding"}},
                        /*force_notify=*/false, /*is_sync=*/false);
  const auto presence_state = presence_h->current_state_for_user(alice.user_id);
  EXPECT_EQ(presence_state.state, "online");
  ASSERT_TRUE(presence_state.status_msg.has_value());
  EXPECT_EQ(*presence_state.status_msg, "Coding");

  // 4. Pushers.
  store_->pushers->add_pusher(alice.user_id, "http", "com.example.app", "App",
                              "Device", "pushkey123", 1700000000000LL, "en",
                              Json{{"url", "https://example.com/push"}}, 0,
                              "", true, "A1", std::nullopt);
  EXPECT_EQ(store_->pushers->get_pushers_by_user_id(alice.user_id).size(), 1u);
  store_->pushers->delete_pusher_by_app_id_pushkey_user_id(
      "com.example.app", "pushkey123", alice.user_id);
  EXPECT_TRUE(store_->pushers->get_pushers_by_user_id(alice.user_id).empty());

  // 5. Account data (глобальные и комнатные).
  auto ad_h = hs_->get_account_data_handler();
  (void)ad_h->add_account_data_for_user(alice.user_id, "com.example.settings",
                                        Json{{"theme", "dark"}});
  const auto g_data = store_->account_data->get_global_account_data_by_type_for_user(
      alice.user_id, "com.example.settings");
  ASSERT_TRUE(g_data.has_value());
  EXPECT_EQ(g_data->at("theme").get<std::string>(), "dark");

  (void)ad_h->add_account_data_to_room(alice.user_id, room_id,
                                       "com.example.room_pref",
                                       Json{{"muted", true}});
  const auto r_data =
      store_->account_data->get_account_data_for_room_and_type(
          alice.user_id, room_id, "com.example.room_pref");
  ASSERT_TRUE(r_data.has_value());
  EXPECT_TRUE(r_data->at("muted").get<bool>());

  (void)ad_h->remove_account_data_for_room(alice.user_id, room_id,
                                           "com.example.room_pref");
  EXPECT_FALSE(
      store_->account_data
          ->get_account_data_for_room_and_type(alice.user_id, room_id,
                                               "com.example.room_pref")
          .has_value());

  (void)ad_h->remove_account_data_for_user(alice.user_id,
                                           "com.example.settings");
  const auto g_after = store_->account_data->get_global_account_data_by_type_for_user(
      alice.user_id, "com.example.settings");
  EXPECT_FALSE(g_after.has_value() && !g_after->empty());

  // 6. Фильтры синхронизации (дедупликация, валидация ID, 404).
  const Json filter_json = Json{
      {"room", Json{{"timeline", Json{{"limit", 25}}}}},
      {"presence", Json{{"types", Json::array({"m.presence"})}}},
  };
  const int64_t filter_id_1 =
      store_->filtering->add_user_filter(alice.user_id, filter_json);
  const int64_t filter_id_2 =
      store_->filtering->add_user_filter(alice.user_id, filter_json);
  EXPECT_EQ(filter_id_1, filter_id_2);

  const Json loaded_filter = store_->filtering->get_user_filter(
      pcp::types::UserID::from_string(alice.user_id),
      std::to_string(filter_id_1));
  EXPECT_EQ(loaded_filter.at("room")
                .at("timeline")
                .at("limit")
                .get<int64_t>(),
            25);

  EXPECT_THROW(store_->filtering->get_user_filter(alice.user_id, "not_a_num"),
               pcp::api::SynapseError);
  EXPECT_THROW(store_->filtering->get_user_filter(alice.user_id, "999999"),
               pcp::api::SynapseError);

  // 7. Теги комнат (room_tags).
  (void)store_->tags->add_tag_to_room(alice.user_id, room_id, "m.favourite",
                                      Json{{"order", 0.5}});
  const auto tags = store_->tags->get_tags_for_room(alice.user_id, room_id);
  ASSERT_TRUE(tags.contains("m.favourite"));
  EXPECT_DOUBLE_EQ(tags.at("m.favourite").at("order").get<double>(), 0.5);
  (void)store_->tags->remove_tag_from_room(alice.user_id, room_id,
                                           "m.favourite");
  EXPECT_TRUE(
      store_->tags->get_tags_for_room(alice.user_id, room_id).empty());

  // 8. Правила push-уведомлений и set_rule_attr.
  store_->push_rules->add_push_rule(
      alice.user_id, "global/override/custom_hello", /*priority_class=*/5,
      std::vector<Json>{Json{{"kind", "event_match"},
                             {"key", "content.body"},
                             {"pattern", "hello"}}},
      std::vector<Json>{Json("notify")});
  const Json rules =
      hs_->get_push_rules_handler()->push_rules_for_user(alice.requester.user());
  ASSERT_TRUE(rules.contains("global"));
  ASSERT_TRUE(rules.at("global").contains("override"));
  bool found_custom = false;
  for (const auto& r : rules.at("global").at("override")) {
    if (r.value("rule_id", "") == "custom_hello") {
      found_custom = true;
      EXPECT_TRUE(r.value("enabled", false));
    }
  }
  EXPECT_TRUE(found_custom);

  hs_->get_push_rules_handler()->set_rule_attr(
      alice.user_id,
      pcp::handlers::RuleSpec{"global", "override", "custom_hello", "enabled"},
      false);
  const Json rules_after = hs_->get_push_rules_handler()->push_rules_for_user(
      alice.requester.user());
  for (const auto& r : rules_after.at("global").at("override")) {
    if (r.value("rule_id", "") == "custom_hello") {
      EXPECT_FALSE(r.value("enabled", true));
    }
  }
}

// ============================================================================
// 7. Связи событий (редакции, реакции, ветки, ссылки), каталоги комнат и пользователей
// ============================================================================

TEST_F(StorageHandlersFixture, RelationsThreadsDirectoryAndUserDirectorySearch) {
  const auto alice = register_and_login("alice", "AlicePass!23", "A1", "Alice");
  const auto bob = register_and_login("bob", "BobPass!23", "B1", "Bob");

  const auto [room_id, alias, last_stream_id] =
      hs_->get_room_creation_handler()->create_room(
          alice.requester,
          Json{{"preset", "public_chat"}, {"name", "Relations Room"}},
          /*ratelimit=*/false);
  (void)alias;
  (void)last_stream_id;

  (void)hs_->get_room_member_handler()->update_membership(
      bob.requester, pcp::types::UserID::from_string(bob.user_id), room_id,
      "join", std::nullopt, {}, std::nullopt, /*ratelimit=*/false);

  auto ec_h = hs_->get_event_creation_handler();

  // Исходное сообщение.
  const auto [orig, orig_stream] = ec_h->create_and_send_nonmember_event(
      alice.requester,
      Json{{"type", "m.room.message"},
           {"room_id", room_id},
           {"sender", alice.user_id},
           {"content", Json{{"msgtype", "m.text"}, {"body", "Original"}}}},
      std::nullopt, std::nullopt, /*ratelimit=*/false, "rel-orig");
  ASSERT_NE(orig, nullptr);
  (void)orig_stream;

  // 1. Редакция (m.replace).
  const auto [edit_ev, edit_stream] = ec_h->create_and_send_nonmember_event(
      alice.requester,
      Json{{"type", "m.room.message"},
           {"room_id", room_id},
           {"sender", alice.user_id},
           {"content",
            Json{{"msgtype", "m.text"},
                 {"body", "* Edited text"},
                 {"m.new_content",
                  Json{{"msgtype", "m.text"}, {"body", "Edited text"}}},
                 {"m.relates_to",
                  Json{{"rel_type", "m.replace"},
                       {"event_id", orig->event_id()}}}}}},
      std::nullopt, std::nullopt, /*ratelimit=*/false, "rel-edit");
  ASSERT_NE(edit_ev, nullptr);
  (void)edit_stream;

  const auto applicable_edit =
      store_->relations->get_applicable_edit(orig->event_id());
  ASSERT_NE(applicable_edit, nullptr);
  EXPECT_EQ(applicable_edit->event_id(), edit_ev->event_id());
  EXPECT_EQ(applicable_edit->content()
                .at("m.new_content")
                .at("body")
                .get<std::string>(),
            "Edited text");

  // 2. Реакция (m.annotation) и запрет дубликата M_DUPLICATE_ANNOTATION.
  const Json reaction_dict = Json{
      {"type", "m.reaction"},
      {"room_id", room_id},
      {"sender", bob.user_id},
      {"content",
       Json{{"m.relates_to",
             Json{{"rel_type", "m.annotation"},
                  {"event_id", orig->event_id()},
                  {"key", "👍"}}}}},
  };
  const auto [reaction_ev, reaction_stream] =
      ec_h->create_and_send_nonmember_event(
          bob.requester, reaction_dict, std::nullopt, std::nullopt,
          /*ratelimit=*/false, "rel-react-1");
  ASSERT_NE(reaction_ev, nullptr);
  (void)reaction_stream;

  try {
    (void)ec_h->create_and_send_nonmember_event(
        bob.requester, reaction_dict, std::nullopt, std::nullopt,
        /*ratelimit=*/false, "rel-react-2");
    FAIL() << "Expected M_DUPLICATE_ANNOTATION on duplicate reaction";
  } catch (const pcp::api::SynapseError& e) {
    EXPECT_EQ(e.code, 400);
    EXPECT_EQ(e.errcode, pcp::api::Codes::DUPLICATE_ANNOTATION);
  }

  const auto agg_groups = store_->relations->get_aggregation_groups_for_event(
      orig->event_id(), room_id);
  ASSERT_EQ(agg_groups.size(), 1u);
  EXPECT_EQ(agg_groups[0].type, "m.reaction");
  EXPECT_EQ(agg_groups[0].key, "👍");
  EXPECT_EQ(agg_groups[0].count, 1);

  // 3. Ветка / thread (m.thread).
  const auto [thread_reply, thread_stream] =
      ec_h->create_and_send_nonmember_event(
          bob.requester,
          Json{{"type", "m.room.message"},
               {"room_id", room_id},
               {"sender", bob.user_id},
               {"content",
                Json{{"msgtype", "m.text"},
                     {"body", "Thread reply"},
                     {"m.relates_to",
                      Json{{"rel_type", "m.thread"},
                           {"event_id", orig->event_id()},
                           {"is_falling_back", true},
                           {"m.in_reply_to",
                            Json{{"event_id", orig->event_id()}}}}}}}},
          std::nullopt, std::nullopt, /*ratelimit=*/false, "rel-thread-1");
  ASSERT_NE(thread_reply, nullptr);
  (void)thread_stream;

  const auto thread_summary =
      store_->relations->get_thread_summary(orig->event_id());
  ASSERT_TRUE(thread_summary.has_value());
  EXPECT_EQ(thread_summary->count, 1);
  ASSERT_NE(thread_summary->latest_event, nullptr);
  EXPECT_EQ(thread_summary->latest_event->event_id(),
            thread_reply->event_id());

  const auto threads_page = store_->relations->get_threads(room_id, 10);
  ASSERT_FALSE(threads_page.thread_ids.empty());
  EXPECT_NE(std::find(threads_page.thread_ids.begin(),
                      threads_page.thread_ids.end(), orig->event_id()),
            threads_page.thread_ids.end());

  // 4. Ссылка (m.reference).
  const auto [ref_ev, ref_stream] = ec_h->create_and_send_nonmember_event(
      alice.requester,
      Json{{"type", "m.room.message"},
           {"room_id", room_id},
           {"sender", alice.user_id},
           {"content",
            Json{{"msgtype", "m.text"},
                 {"body", "See original"},
                 {"m.relates_to",
                  Json{{"rel_type", "m.reference"},
                       {"event_id", orig->event_id()}}}}}},
      std::nullopt, std::nullopt, /*ratelimit=*/false, "rel-ref-1");
  ASSERT_NE(ref_ev, nullptr);
  (void)ref_stream;

  const auto refs =
      store_->relations->get_references_for_event(orig->event_id());
  ASSERT_EQ(refs.size(), 1u);
  EXPECT_EQ(refs[0].event_id, ref_ev->event_id());
  EXPECT_EQ(refs[0].sender, alice.user_id);

  // 5. Каталог псевдонимов комнат и публичный каталог (DirectoryHandler / RoomListHandler).
  auto dir_h = hs_->get_directory_handler();
  const pcp::types::RoomAlias pub_alias("public-relations", "test");
  dir_h->create_association(alice.requester, pub_alias, room_id, std::nullopt,
                            /*check_membership=*/false);

  const Json assoc = dir_h->get_association(pub_alias);
  EXPECT_EQ(assoc.at("room_id").get<std::string>(), room_id);

  dir_h->edit_published_room_list(alice.requester, room_id, "public");
  auto pub_list =
      hs_->get_room_list_handler()->get_local_public_room_list();
  ASSERT_TRUE(pub_list.contains("chunk"));
  bool found_in_public = false;
  for (const auto& entry : pub_list.at("chunk")) {
    if (entry.value("room_id", "") == room_id) {
      found_in_public = true;
      EXPECT_EQ(entry.value("name", ""), "Relations Room");
    }
  }
  if (!found_in_public) {
    hs_->get_room_list_handler()->invalidate_room_entry(room_id);
    pub_list = hs_->get_room_list_handler()->get_local_public_room_list();
    for (const auto& entry : pub_list.at("chunk")) {
      if (entry.value("room_id", "") == room_id) {
        found_in_public = true;
        EXPECT_EQ(entry.value("name", ""), "Relations Room");
      }
    }
  }
  EXPECT_TRUE(found_in_public);

  const std::string deleted_room_id =
      dir_h->delete_association(alice.requester, pub_alias);
  EXPECT_EQ(deleted_room_id, room_id);
  EXPECT_THROW(dir_h->get_association(pub_alias), pcp::api::SynapseError);

  // 6. Каталог пользователей (UserDirectoryStore и UserDirectoryHandler).
  const auto kate =
      register_and_login("kate", "KatePass!23", "K1", "Kate");
  const auto leo =
      register_and_login("leo", "LeoPass!23", "L1", "Leo");

  store_->user_directory->update_profile_in_user_dir(
      kate.user_id, std::optional<std::string>("Kate"), std::nullopt);
  store_->user_directory->update_profile_in_user_dir(
      leo.user_id, std::optional<std::string>("Leo"), std::nullopt);
  store_->user_directory->add_users_in_public_rooms(
      room_id, std::vector<std::string>{kate.user_id, leo.user_id});

  const auto dir_res = hs_->get_user_directory_handler()->search_users(
      leo.user_id, "Kate", 10);
  EXPECT_FALSE(dir_res.limited);
  ASSERT_EQ(dir_res.results.size(), 1u);
  EXPECT_EQ(dir_res.results[0].user_id, kate.user_id);
  ASSERT_TRUE(dir_res.results[0].display_name.has_value());
  EXPECT_EQ(*dir_res.results[0].display_name, "Kate");

  const auto nina =
      register_and_login("nina", "NinaPass!23", "N1", "Kate Two");
  store_->user_directory->update_profile_in_user_dir(
      nina.user_id, std::optional<std::string>("Kate Two"), std::nullopt);
  store_->user_directory->add_users_in_public_rooms(
      room_id, std::vector<std::string>{nina.user_id});
  const auto limited_res = store_->user_directory->search_user_dir(
      leo.user_id, "Kate", 1, /*show_locked_users=*/false);
  EXPECT_TRUE(limited_res.limited);
  EXPECT_EQ(limited_res.results.size(), 1u);
}

}  // namespace
