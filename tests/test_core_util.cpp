// Модульные тесты базовых констант, версий комнат, ошибок, типов Matrix,
// канонического JSON, криптографии/утилит, кэшей, часов, макарунов,
// ограничителя частоты, фильтрации событий и конфигурации HomeServerConfig.

#include <gtest/gtest.h>

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/macaroons.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <future>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

// RAII-обёртка для временного каталога, гарантирующая очистку после теста.
class ScopedTempDir {
 public:
  explicit ScopedTempDir(std::string_view prefix) {
    const auto base = std::filesystem::temp_directory_path();
    path_ = base / (std::string(prefix) + "_" + pcp::util::random_string(12));
    std::filesystem::create_directories(path_);
  }

  ~ScopedTempDir() {
    std::error_code ec;
    std::filesystem::remove_all(path_, ec);
  }

  ScopedTempDir(const ScopedTempDir&) = delete;
  ScopedTempDir& operator=(const ScopedTempDir&) = delete;

  const std::filesystem::path& path() const noexcept { return path_; }

 private:
  std::filesystem::path path_;
};

// RAII-страж для восстановления флага use_global_lru_list после теста TTL.
class ScopedGlobalLruFlag {
 public:
  explicit ScopedGlobalLruFlag(bool new_value)
      : previous_(pcp::util::caches::use_global_lru_list()) {
    pcp::util::caches::set_use_global_lru_list(new_value);
  }

  ~ScopedGlobalLruFlag() {
    pcp::util::caches::set_use_global_lru_list(previous_);
  }

  ScopedGlobalLruFlag(const ScopedGlobalLruFlag&) = delete;
  ScopedGlobalLruFlag& operator=(const ScopedGlobalLruFlag&) = delete;

 private:
  bool previous_;
};

// Заглушка хранилища для тестов Ratelimiter и RequestRatelimiter.
class MockRatelimitStore final : public pcp::api::RatelimitStoreInterface {
 public:
  std::unordered_map<std::string, pcp::api::RatelimitAppServiceInfo> appservices_by_id;
  std::unordered_map<std::string, pcp::api::RatelimitAppServiceInfo> appservices_by_user;
  std::unordered_map<std::string, pcp::api::UserRatelimitOverride> user_overrides;

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_id(
      const std::string& as_id) override {
    if (const auto it = appservices_by_id.find(as_id); it != appservices_by_id.end()) {
      return it->second;
    }
    return std::nullopt;
  }

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_user_id(
      const std::string& user_id) override {
    if (const auto it = appservices_by_user.find(user_id); it != appservices_by_user.end()) {
      return it->second;
    }
    return std::nullopt;
  }

  std::optional<pcp::api::UserRatelimitOverride> get_ratelimit_for_user(
      const std::string& user_id) override {
    if (const auto it = user_overrides.find(user_id); it != user_overrides.end()) {
      return it->second;
    }
    return std::nullopt;
  }
};

// Заглушка хранилища для тестов Filtering и связей MSC3440.
class MockFilteringStore final : public pcp::api::FilteringStoreInterface {
 public:
  std::int64_t next_filter_id = 1;
  std::map<std::pair<std::string, std::string>, pcp::Json> saved_filters;
  std::unordered_set<std::string> events_with_matching_relations;

  pcp::Json get_user_filter(
      const std::string& user_id, const std::string& filter_id) override {
    const auto it = saved_filters.find({user_id, filter_id});
    if (it == saved_filters.end()) {
      throw pcp::api::NotFoundError("Unknown filter");
    }
    return it->second;
  }

  std::int64_t add_user_filter(
      const std::string& user_id, const pcp::Json& user_filter) override {
    const std::int64_t id = next_filter_id++;
    saved_filters[{user_id, std::to_string(id)}] = user_filter;
    return id;
  }

  std::unordered_set<std::string> events_have_relations(
      const std::vector<std::string>& event_ids,
      const std::optional<std::vector<std::string>>& /*related_by_senders*/,
      const std::optional<std::vector<std::string>>& /*related_by_rel_types*/) override {
    std::unordered_set<std::string> matched;
    for (const auto& eid : event_ids) {
      if (events_with_matching_relations.contains(eid)) {
        matched.insert(eid);
      }
    }
    return matched;
  }
};

// ============================================================================
// 1. Константы Matrix и Synapse (pcp/api/constants.hpp)
// ============================================================================

TEST(ConstantsTest, CanonicalJsonAndProtocolBounds) {
  using namespace pcp::api;

  EXPECT_EQ(MAX_PDU_SIZE, std::size_t{65536});
  EXPECT_EQ(SOFT_MAX_EDU_SIZE, std::size_t{65536});
  EXPECT_EQ(MAX_REQUEST_SIZE, std::size_t{200} * MAX_PDU_SIZE);
  EXPECT_EQ(CANONICALJSON_MAX_INT, std::int64_t{9007199254740991LL});
  EXPECT_EQ(CANONICALJSON_MIN_INT, std::int64_t{-9007199254740991LL});
  EXPECT_EQ(MAX_DEPTH, CANONICALJSON_MAX_INT);
  EXPECT_EQ(CREATOR_POWER_LEVEL, CANONICALJSON_MAX_INT + 1);
  EXPECT_EQ(StickyEvent::MAX_DURATION_MS, std::int64_t{3600000LL});
  EXPECT_EQ(StateDag::MAX_PREV_STATE_EVENTS, std::size_t{20});
}

TEST(ConstantsTest, MembershipPresenceJoinRulesAndOtherValidators) {
  using namespace pcp::api;

  for (const auto m : Membership::LIST) {
    EXPECT_TRUE(Membership::is_valid(m));
  }
  EXPECT_FALSE(Membership::is_valid("unknown"));

  for (const auto p : PresenceState::ALL) {
    EXPECT_TRUE(PresenceState::is_valid(p));
  }
  EXPECT_FALSE(PresenceState::is_valid("away"));

  for (const auto jr : JoinRules::ALL) {
    EXPECT_TRUE(JoinRules::is_valid(jr));
  }
  EXPECT_FALSE(JoinRules::is_valid("open"));

  for (const auto hv : HistoryVisibility::ALL) {
    EXPECT_TRUE(HistoryVisibility::is_valid(hv));
  }
  EXPECT_FALSE(HistoryVisibility::is_valid("secret"));

  for (const auto ga : GuestAccess::ALL) {
    EXPECT_TRUE(GuestAccess::is_valid(ga));
  }
  EXPECT_FALSE(GuestAccess::is_valid("allowed"));

  for (const auto rt : ReceiptTypes::ALL) {
    EXPECT_TRUE(ReceiptTypes::is_valid(rt));
  }
  EXPECT_FALSE(ReceiptTypes::is_valid("m.delivered"));

  for (const auto preset : RoomCreationPreset::ALL) {
    EXPECT_TRUE(RoomCreationPreset::is_valid(preset));
  }
  EXPECT_FALSE(RoomCreationPreset::is_valid("custom"));

  EXPECT_TRUE(UserTypes::is_builtin(UserTypes::SUPPORT));
  EXPECT_TRUE(UserTypes::is_builtin(UserTypes::BOT));
  EXPECT_FALSE(UserTypes::is_builtin("admin"));
}

TEST(ConstantsTest, DirectionProfileActionAndStickyEventJson) {
  using namespace pcp::api;

  EXPECT_EQ(to_string(Direction::BACKWARDS), "b");
  EXPECT_EQ(to_string(Direction::FORWARDS), "f");
  const auto dir_b = direction_from_string("b");
  ASSERT_TRUE(dir_b.has_value());
  EXPECT_EQ(*dir_b, Direction::BACKWARDS);
  const auto dir_f = direction_from_string("f");
  ASSERT_TRUE(dir_f.has_value());
  EXPECT_EQ(*dir_f, Direction::FORWARDS);
  EXPECT_FALSE(direction_from_string("x").has_value());

  const pcp::Json dir_json = Direction::FORWARDS;
  EXPECT_EQ(dir_json.get<Direction>(), Direction::FORWARDS);

  const auto action_str = to_string(ProfileUpdateAction::JOINED_ROOM);
  const auto parsed_action = profile_update_action_from_string(action_str);
  ASSERT_TRUE(parsed_action.has_value());
  EXPECT_EQ(*parsed_action, ProfileUpdateAction::JOINED_ROOM);
  EXPECT_FALSE(profile_update_action_from_string("invalid_action").has_value());

  const pcp::Json act_json = ProfileUpdateAction::UPDATE;
  EXPECT_EQ(act_json.get<ProfileUpdateAction>(), ProfileUpdateAction::UPDATE);

  const StickyEventField sticky{.duration_ms = 60000};
  const pcp::Json sticky_json = sticky;
  EXPECT_EQ(StickyEventField::from_json(sticky_json), sticky);
  EXPECT_EQ(sticky_json.get<StickyEventField>(), sticky);
}

// ============================================================================
// 2. Версии комнат V1..V12 / Hydra / MSC4242 и KnownRoomVersions
// ============================================================================

TEST(RoomVersionsTest, AllEighteenVersionsDefinedAndUnique) {
  using namespace pcp::api;

  EXPECT_EQ(RoomVersions::ALL.size(), std::size_t{18});
  std::set<std::string_view> ids;
  for (const auto& rv : RoomVersions::ALL) {
    EXPECT_TRUE(ids.insert(rv.identifier).second)
        << "Duplicate room version identifier: " << rv.identifier;
    EXPECT_TRUE(is_known_event_format_version(rv.event_format));
    EXPECT_TRUE(is_known_state_resolution_version(rv.state_res));
    const auto found = RoomVersion::from_str(rv.identifier);
    ASSERT_TRUE(found.has_value());
    EXPECT_EQ(*found, rv);
  }
  EXPECT_FALSE(is_known_event_format_version(999));
  EXPECT_FALSE(is_known_state_resolution_version(999));
}

TEST(RoomVersionsTest, ProgressiveFeatureFlagsV1ThroughV10) {
  using namespace pcp::api;

  // V1: базовые флаги первой версии комнаты.
  EXPECT_EQ(RoomVersions::V1.identifier, "1");
  EXPECT_EQ(RoomVersions::V1.disposition, RoomDisposition::STABLE);
  EXPECT_EQ(RoomVersions::V1.event_format, EventFormatVersions::ROOM_V1_V2);
  EXPECT_EQ(RoomVersions::V1.state_res, StateResolutionVersions::V1);
  EXPECT_FALSE(RoomVersions::V1.enforce_key_validity);
  EXPECT_TRUE(RoomVersions::V1.special_case_aliases_auth);
  EXPECT_FALSE(RoomVersions::V1.strict_canonicaljson);
  EXPECT_FALSE(RoomVersions::V1.limit_notifications_power_levels);

  // V2: State Resolution v2.
  EXPECT_EQ(RoomVersions::V2.event_format, EventFormatVersions::ROOM_V1_V2);
  EXPECT_EQ(RoomVersions::V2.state_res, StateResolutionVersions::V2);

  // V3: формат событий MSC1659 ($hash).
  EXPECT_EQ(RoomVersions::V3.event_format, EventFormatVersions::ROOM_V3);

  // V4: формат событий MSC1884 (URL-safe Base64 $hash).
  EXPECT_EQ(RoomVersions::V4.event_format, EventFormatVersions::ROOM_V4_PLUS);

  // V5: проверка срока действия ключей подписи серверов.
  EXPECT_FALSE(RoomVersions::V4.enforce_key_validity);
  EXPECT_TRUE(RoomVersions::V5.enforce_key_validity);

  // V6: строгий Canonical JSON, отмена особых правил m.room.aliases и лимит notifications.
  EXPECT_FALSE(RoomVersions::V6.special_case_aliases_auth);
  EXPECT_TRUE(RoomVersions::V6.strict_canonicaljson);
  EXPECT_TRUE(RoomVersions::V6.limit_notifications_power_levels);
  EXPECT_FALSE(RoomVersions::V6.knock_join_rule);

  // V7..V10: поэтапное включение knock, restricted, restricted_fix, knock_restricted и int PL.
  EXPECT_TRUE(RoomVersions::V7.knock_join_rule);
  EXPECT_FALSE(RoomVersions::V7.restricted_join_rule);

  EXPECT_TRUE(RoomVersions::V8.restricted_join_rule);
  EXPECT_FALSE(RoomVersions::V8.restricted_join_rule_fix);

  EXPECT_TRUE(RoomVersions::V9.restricted_join_rule_fix);
  EXPECT_FALSE(RoomVersions::V9.knock_restricted_join_rule);
  EXPECT_FALSE(RoomVersions::V9.enforce_int_power_levels);

  EXPECT_TRUE(RoomVersions::V10.knock_restricted_join_rule);
  EXPECT_TRUE(RoomVersions::V10.enforce_int_power_levels);
  EXPECT_FALSE(RoomVersions::V10.implicit_room_creator);
  EXPECT_FALSE(RoomVersions::V10.updated_redaction_rules);
}

TEST(RoomVersionsTest, V11HydraV12AndMSC4242FeatureFlags) {
  using namespace pcp::api;

  // V11: неявный создатель комнаты (MSC3820), обновлённая редакция и строгие байтовые лимиты.
  EXPECT_EQ(RoomVersions::V11.identifier, "11");
  EXPECT_EQ(RoomVersions::V11.disposition, RoomDisposition::STABLE);
  EXPECT_EQ(RoomVersions::V11.event_format, EventFormatVersions::ROOM_V4_PLUS);
  EXPECT_EQ(RoomVersions::V11.state_res, StateResolutionVersions::V2);
  EXPECT_TRUE(RoomVersions::V11.implicit_room_creator);
  EXPECT_TRUE(RoomVersions::V11.updated_redaction_rules);
  EXPECT_TRUE(RoomVersions::V11.strict_event_byte_limits_room_versions);
  EXPECT_FALSE(RoomVersions::V11.msc4289_creator_power_enabled);
  EXPECT_FALSE(RoomVersions::V11.msc4291_room_ids_as_hashes);

  // HydraV11: экспериментальная ветка перед v12 (MSC4289 / MSC4291 / MSC4297).
  EXPECT_EQ(RoomVersions::HydraV11.identifier, "org.matrix.hydra.11");
  EXPECT_EQ(RoomVersions::HydraV11.disposition, RoomDisposition::UNSTABLE);
  EXPECT_EQ(RoomVersions::HydraV11.event_format, EventFormatVersions::ROOM_V11_HYDRA_PLUS);
  EXPECT_EQ(RoomVersions::HydraV11.state_res, StateResolutionVersions::V2_1);
  EXPECT_TRUE(RoomVersions::HydraV11.msc4289_creator_power_enabled);
  EXPECT_TRUE(RoomVersions::HydraV11.msc4291_room_ids_as_hashes);
  EXPECT_FALSE(RoomVersions::HydraV11.msc4311_stripped_state);
  EXPECT_FALSE(RoomVersions::HydraV11.msc4242_state_dags);
  EXPECT_EQ(RoomVersion::HYDRA_V11, RoomVersions::HydraV11);

  // V12: стабильная версия с Hydra-флагами и MSC4311 stripped state.
  EXPECT_EQ(RoomVersions::V12.identifier, "12");
  EXPECT_EQ(RoomVersions::V12.disposition, RoomDisposition::STABLE);
  EXPECT_EQ(RoomVersions::V12.event_format, EventFormatVersions::ROOM_V11_HYDRA_PLUS);
  EXPECT_EQ(RoomVersions::V12.state_res, StateResolutionVersions::V2_1);
  EXPECT_TRUE(RoomVersions::V12.msc4289_creator_power_enabled);
  EXPECT_TRUE(RoomVersions::V12.msc4291_room_ids_as_hashes);
  EXPECT_TRUE(RoomVersions::V12.msc4311_stripped_state);
  EXPECT_FALSE(RoomVersions::V12.msc4242_state_dags);

  // MSC4242v12: State DAG поверх v12.
  EXPECT_EQ(RoomVersions::MSC4242v12.identifier, "org.matrix.msc4242.12");
  EXPECT_EQ(RoomVersions::MSC4242v12.disposition, RoomDisposition::UNSTABLE);
  EXPECT_EQ(RoomVersions::MSC4242v12.event_format, EventFormatVersions::ROOM_VMSC4242);
  EXPECT_EQ(RoomVersions::MSC4242v12.state_res, StateResolutionVersions::V2_1);
  EXPECT_TRUE(RoomVersions::MSC4242v12.msc4242_state_dags);
  EXPECT_TRUE(RoomVersions::MSC4242v12.msc4289_creator_power_enabled);
  EXPECT_TRUE(RoomVersions::MSC4242v12.msc4291_room_ids_as_hashes);
  EXPECT_TRUE(RoomVersions::MSC4242v12.msc4311_stripped_state);
}

TEST(RoomVersionsTest, ExperimentalV10AndV11Variants) {
  using namespace pcp::api;

  EXPECT_EQ(RoomVersions::MSC1767v10.disposition, RoomDisposition::UNSTABLE);
  EXPECT_TRUE(RoomVersions::MSC1767v10.has_push_feature(PushRuleRoomFlag::EXTENSIBLE_EVENTS));
  EXPECT_FALSE(RoomVersions::V10.has_push_feature(PushRuleRoomFlag::EXTENSIBLE_EVENTS));

  EXPECT_TRUE(RoomVersions::MSC3389v10.msc3389_relation_redactions);
  EXPECT_TRUE(RoomVersions::MSC3389v10.strict_event_byte_limits_room_versions);
  EXPECT_FALSE(RoomVersions::V10.msc3389_relation_redactions);

  EXPECT_TRUE(RoomVersions::MSC3757v10.msc3757_enabled);
  EXPECT_FALSE(RoomVersions::MSC3757v10.implicit_room_creator);
  EXPECT_TRUE(RoomVersions::MSC3757v11.msc3757_enabled);
  EXPECT_TRUE(RoomVersions::MSC3757v11.implicit_room_creator);
}

TEST(RoomVersionsTest, LookupParsingComparisonHashingAndJson) {
  using namespace pcp::api;

  ASSERT_NE(RoomVersion::find("12"), nullptr);
  EXPECT_EQ(*RoomVersion::find("12"), RoomVersions::V12);
  EXPECT_EQ(RoomVersion::find("does-not-exist"), nullptr);

  EXPECT_EQ(RoomVersion::parse("org.matrix.msc4242.12"), RoomVersions::MSC4242v12);
  EXPECT_THROW((void)RoomVersion::parse("999"), std::invalid_argument);

  EXPECT_NE(RoomVersions::V11, RoomVersions::V12);
  EXPECT_TRUE((RoomVersions::V1 <=> RoomVersions::V2) < 0);

  const std::hash<RoomVersion> hasher;
  EXPECT_EQ(hasher(RoomVersions::V12), hasher(RoomVersion::parse("12")));

  const pcp::Json rv_json = RoomVersions::V12;
  EXPECT_TRUE(rv_json.is_object());
  EXPECT_EQ(rv_json.at("identifier").get<std::string>(), "12");
}

TEST(RoomVersionsTest, KnownRoomVersionsRegistryOperations) {
  using namespace pcp::api;

  KnownRoomVersions registry = make_default_known_room_versions();
  EXPECT_EQ(registry.size(), std::size_t{15});
  EXPECT_FALSE(registry.empty());
  EXPECT_TRUE(registry.contains("1"));
  EXPECT_TRUE(registry.contains("12"));
  EXPECT_TRUE(registry.contains("org.matrix.hydra.11"));
  EXPECT_TRUE(registry.contains("org.matrix.msc3757.10"));
  EXPECT_TRUE(registry.contains("org.matrix.msc3757.11"));
  EXPECT_FALSE(registry.contains("org.matrix.msc4242.12"));

  // Идемпотентное добавление и регистрация экспериментальной версии.
  registry.add_room_version(RoomVersions::V12);
  EXPECT_EQ(registry.size(), std::size_t{15});
  registry.add_room_version(RoomVersions::MSC4242v12);
  EXPECT_EQ(registry.size(), std::size_t{16});
  EXPECT_EQ(registry.at("org.matrix.msc4242.12"), RoomVersions::MSC4242v12);
  EXPECT_EQ(registry["12"], RoomVersions::V12);
  const auto got_v11 = registry.get("11");
  ASSERT_TRUE(got_v11.has_value());
  EXPECT_EQ(*got_v11, RoomVersions::V11);
  EXPECT_FALSE(registry.get("missing").has_value());
  EXPECT_EQ(registry.get_or("missing", RoomVersions::V10), RoomVersions::V10);
  EXPECT_THROW((void)registry.at("missing"), std::out_of_range);

  EXPECT_EQ(registry.keys().size(), registry.size());
  EXPECT_EQ(registry.values().size(), registry.size());
  EXPECT_EQ(registry.items().size(), registry.size());
  EXPECT_EQ(registry.keys().back(), "org.matrix.msc4242.12");
}

// ============================================================================
// 3. Ошибки Matrix/Synapse: коды, HTTP-статусы, JSON-сериализация
// ============================================================================

TEST(ErrorsTest, ErrorCodesRoundtripAndEquality) {
  using namespace pcp::api;

  const auto& all_codes = Codes::all();
  EXPECT_FALSE(all_codes.empty());
  for (const auto code_str : all_codes) {
    EXPECT_TRUE(Codes::is_known(code_str));
    const auto parsed = Codes::from_string(code_str);
    ASSERT_TRUE(parsed.has_value()) << "Failed to parse code: " << code_str;
    EXPECT_EQ(Codes::to_string(*parsed), code_str);
    EXPECT_TRUE(*parsed == code_str);
    EXPECT_TRUE(code_str == *parsed);

    const pcp::Json serialized = *parsed;
    EXPECT_EQ(serialized.get<std::string>(), code_str);
    EXPECT_EQ(serialized.get<ErrorCode>(), *parsed);
  }
  EXPECT_FALSE(Codes::is_known("M_NOT_A_REAL_CODE"));
  EXPECT_FALSE(Codes::from_string("M_NOT_A_REAL_CODE").has_value());
}

TEST(ErrorsTest, DefaultHttpStatusMapping) {
  using namespace pcp::api;

  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::BAD_JSON), HttpStatus::BAD_REQUEST);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::INVALID_PARAM), HttpStatus::BAD_REQUEST);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::MISSING_PARAM), HttpStatus::BAD_REQUEST);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::UNRECOGNIZED), HttpStatus::BAD_REQUEST);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::UNAUTHORIZED), HttpStatus::UNAUTHORIZED);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::MISSING_TOKEN), HttpStatus::UNAUTHORIZED);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::UNKNOWN_TOKEN), HttpStatus::UNAUTHORIZED);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::FORBIDDEN), HttpStatus::FORBIDDEN);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::GUEST_ACCESS_FORBIDDEN), HttpStatus::FORBIDDEN);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::USER_DEACTIVATED), HttpStatus::FORBIDDEN);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::CONSENT_NOT_GIVEN), HttpStatus::FORBIDDEN);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::NOT_FOUND), HttpStatus::NOT_FOUND);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::UNKNOWN_DEVICE), HttpStatus::NOT_FOUND);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::CANNOT_OVERWRITE_MEDIA), HttpStatus::CONFLICT);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::TOO_LARGE), HttpStatus::PAYLOAD_TOO_LARGE);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::LIMIT_EXCEEDED), HttpStatus::TOO_MANY_REQUESTS);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::AS_PING_BAD_STATUS), HttpStatus::BAD_GATEWAY);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::NOT_YET_UPLOADED), HttpStatus::GATEWAY_TIMEOUT);
  EXPECT_EQ(default_http_status_for_errcode(ErrorCode::UNKNOWN), HttpStatus::INTERNAL_SERVER_ERROR);

  EXPECT_EQ(default_http_status_for_errcode(Codes::LIMIT_EXCEEDED), 429);
  EXPECT_EQ(default_http_status_for_errcode("M_CUSTOM_UNKNOWN_CODE"), 500);
}

TEST(ErrorsTest, HttpStatusReasonAndHeaderValidation) {
  using namespace pcp::api;

  EXPECT_EQ(http_status_reason(200), "OK");
  EXPECT_EQ(http_status_reason(400), "Bad Request");
  EXPECT_EQ(http_status_reason(404), "Not Found");
  EXPECT_EQ(http_status_reason(429), "Too Many Requests");
  EXPECT_EQ(http_status_reason(500), "Internal Server Error");
  EXPECT_TRUE(http_status_reason(999).empty());

  EXPECT_TRUE(is_valid_http_header_value("application/json; charset=utf-8"));
  EXPECT_TRUE(is_valid_http_header_value("value\twith-tab"));
  EXPECT_FALSE(is_valid_http_header_value("bad\r\nheader"));
  EXPECT_FALSE(is_valid_http_header_value("non-ascii-\xC3\xA9"));

  HttpHeaders valid_headers{{"X-Custom", "ok-value"}};
  EXPECT_NO_THROW(validate_http_headers(valid_headers));
  const auto validated = SynapseError::create_validated(
      HttpStatus::BAD_REQUEST, "Bad input", Codes::INVALID_PARAM, pcp::Json::object(), valid_headers);
  EXPECT_TRUE(validated.has_headers());
  EXPECT_EQ(validated.headers->at("X-Custom"), "ok-value");

  HttpHeaders bad_headers{{"X-Inject", "foo\r\nBar: baz"}};
  EXPECT_THROW(validate_http_headers(bad_headers), std::invalid_argument);
  EXPECT_THROW(
      (void)SynapseError::create_validated(
          HttpStatus::BAD_REQUEST, "Bad", Codes::BAD_JSON, pcp::Json::object(), bad_headers),
      std::invalid_argument);
}

TEST(ErrorsTest, CsErrorAndSynapseErrorSerialization) {
  using namespace pcp::api;

  const pcp::Json extra = {{"retry_after_ms", 1500}};
  const pcp::Json body = cs_error("Slow down", ErrorCode::LIMIT_EXCEEDED, extra);
  EXPECT_EQ(body.at("errcode"), "M_LIMIT_EXCEEDED");
  EXPECT_EQ(body.at("error"), "Slow down");
  EXPECT_EQ(body.at("retry_after_ms"), 1500);

  SynapseError err(
      HttpStatus::FORBIDDEN,
      "Access denied",
      ErrorCode::FORBIDDEN,
      pcp::Json{{"room_id", "!r:example.com"}});
  EXPECT_EQ(err.code, 403);
  EXPECT_EQ(err.msg, "Access denied");
  EXPECT_EQ(err.errcode, "M_FORBIDDEN");

  const pcp::Json dict = err.error_dict();
  EXPECT_EQ(dict.at("errcode"), "M_FORBIDDEN");
  EXPECT_EQ(dict.at("error"), "Access denied");
  EXPECT_EQ(dict.at("room_id"), "!r:example.com");
  EXPECT_EQ(err.to_dict(), dict);
  EXPECT_EQ(err.to_json(), dict);

  const pcp::Json adl_json = err;
  EXPECT_EQ(adl_json, dict);
}

TEST(ErrorsTest, SpecializedSubclassesAndMsc3848Formatting) {
  using namespace pcp::api;

  // UnstableSpecAuthError переключает errcode в зависимости от флага msc3848_enabled.
  UnstableSpecAuthError power_err(
      HttpStatus::FORBIDDEN,
      "Not enough power",
      ErrorCode::INSUFFICIENT_POWER,
      ErrorCode::FORBIDDEN);
  ErrorFormatOptions legacy_opts;
  legacy_opts.msc3848_enabled = false;
  ErrorFormatOptions msc_opts;
  msc_opts.msc3848_enabled = true;
  EXPECT_EQ(power_err.error_dict(legacy_opts).at("errcode").get<std::string>(), Codes::FORBIDDEN);
  EXPECT_FALSE(power_err.error_dict(legacy_opts).contains("org.matrix.msc3848.unstable.errcode"));
  EXPECT_EQ(power_err.error_dict(msc_opts).at("errcode").get<std::string>(), Codes::FORBIDDEN);
  EXPECT_EQ(power_err.error_dict(msc_opts).at("org.matrix.msc3848.unstable.errcode").get<std::string>(), Codes::INSUFFICIENT_POWER);

  // InvalidClientTokenError включает soft_logout только когда он true.
  InvalidClientTokenError soft_err("Expired", true);
  EXPECT_EQ(soft_err.code, HttpStatus::UNAUTHORIZED);
  EXPECT_EQ(soft_err.error_dict().at("errcode").get<std::string>(), Codes::UNKNOWN_TOKEN);
  EXPECT_EQ(soft_err.error_dict().at("soft_logout").get<bool>(), true);

  InvalidClientTokenError hard_err("Unknown", false);
  EXPECT_TRUE(hard_err.error_dict().contains("soft_logout"));
  EXPECT_FALSE(hard_err.error_dict().at("soft_logout").get<bool>());

  MissingClientTokenError missing_tok;
  EXPECT_EQ(missing_tok.code, HttpStatus::UNAUTHORIZED);
  EXPECT_EQ(missing_tok.errcode, Codes::MISSING_TOKEN);

  // LimitExceededError задаёт retry_after_ms и отладочный контекст имени ограничителя.
  LimitExceededError rate_err("rc_message", HttpStatus::TOO_MANY_REQUESTS, 2500);
  EXPECT_EQ(rate_err.code, 429);
  EXPECT_EQ(rate_err.error_dict().at("errcode").get<std::string>(), Codes::LIMIT_EXCEEDED);
  EXPECT_EQ(rate_err.error_dict().at("retry_after_ms").get<std::int64_t>(), 2500LL);
  ASSERT_TRUE(rate_err.debug_context().has_value());
  EXPECT_NE(rate_err.debug_context()->find("rc_message"), std::string::npos);

  ConsentNotGivenError consent_err("Please agree", "https://example.com/consent");
  EXPECT_EQ(consent_err.code, HttpStatus::FORBIDDEN);
  EXPECT_EQ(consent_err.error_dict().at("consent_uri").get<std::string>(), "https://example.com/consent");

  ResourceLimitError res_err(
      HttpStatus::FORBIDDEN,
      "MAU exceeded",
      Codes::RESOURCE_LIMIT_EXCEEDED,
      std::string("mailto:admin@example.com"),
      std::string(LimitBlockingTypes::MONTHLY_ACTIVE_USER));
  const auto res_dict = res_err.error_dict();
  EXPECT_EQ(res_dict.at("admin_contact").get<std::string>(), "mailto:admin@example.com");
  EXPECT_EQ(res_dict.at("limit_type").get<std::string>(), LimitBlockingTypes::MONTHLY_ACTIVE_USER);

  RoomKeysVersionError keys_err("42");
  EXPECT_EQ(keys_err.error_dict().at("current_version").get<std::string>(), "42");

  IncompatibleRoomVersionError incompat_err("12");
  EXPECT_EQ(incompat_err.error_dict().at("room_version").get<std::string>(), "12");

  UnredactedContentDeletedError deleted_err(86400000LL);
  EXPECT_EQ(deleted_err.error_dict().at("errcode").get<std::string>(), Codes::UNREDACTED_CONTENT_DELETED);

  EventSizeError size_err("Event too large", true);
  EXPECT_EQ(size_err.code, HttpStatus::PAYLOAD_TOO_LARGE);
  EXPECT_EQ(size_err.errcode, Codes::TOO_LARGE);
  EXPECT_TRUE(size_err.unpersistable);
}

TEST(ErrorsTest, HttpResponseFederationRedirectAndUiaaErrors) {
  using namespace pcp::api;

  // Внешний 401 M_UNKNOWN_TOKEN маскируется в to_synapse_error(), но сохраняется в verbatim.
  const std::string upstream_body =
      R"({"errcode":"M_UNKNOWN_TOKEN","error":"Upstream token invalid"})";
  HttpResponseException http_err(HttpStatus::UNAUTHORIZED, upstream_body);
  const auto verbatim = http_err.unsafe_to_verbatim_synapse_error();
  EXPECT_EQ(verbatim.code, HttpStatus::UNAUTHORIZED);
  EXPECT_EQ(verbatim.errcode, Codes::UNKNOWN_TOKEN);

  const auto safe = http_err.to_synapse_error();
  EXPECT_NE(safe.errcode, Codes::UNKNOWN_TOKEN);

  FederationError fed_err("ERROR", 403, "Rejected PDU", "$ev1:remote.org", std::string("remote.org"));
  const pcp::Json fed_json = fed_err;
  EXPECT_EQ(fed_json.at("code"), 403);
  EXPECT_EQ(fed_json.at("reason"), "Rejected PDU");

  RedirectException redir("https://example.com/login", HttpStatus::FOUND);
  EXPECT_EQ(redir.code, 302);
  EXPECT_EQ(redir.location, "https://example.com/login");

  InteractiveAuthIncompleteError uiaa("sess-1", pcp::Json{{"session", "sess-1"}});
  EXPECT_EQ(uiaa.http_status(), HttpStatus::UNAUTHORIZED);
  EXPECT_EQ(uiaa.to_json().at("session"), "sess-1");
}

// ============================================================================
// 4. Канонический JSON по спецификации Matrix (pcp/util/canonical_json.hpp)
// ============================================================================

TEST(CanonicalJsonTest, MatrixSpecOfficialTestVectors) {
  using namespace pcp::util;

  // Вектор 1: пустой объект.
  EXPECT_EQ(encode_canonical_json(pcp::Json::object()), "{}");

  // Вектор 2: простой объект без лишних пробелов и с сортировкой ключей.
  EXPECT_EQ(
      encode_canonical_json(pcp::Json{{"two", "Two"}, {"one", 1}}),
      R"({"one":1,"two":"Two"})");

  // Вектор 3: сортировка ключей "b" / "a".
  EXPECT_EQ(
      encode_canonical_json(pcp::Json{{"b", "2"}, {"a", "1"}}),
      R"({"a":"1","b":"2"})");

  // Вектор 4: вложенный объект из спецификации Matrix (раздел Canonical JSON).
  const pcp::Json spec_nested = pcp::Json::parse(R"JSON({
    "auth": {
      "success": true,
      "mxid": "@john.doe:example.com",
      "profile": {
        "display_name": "John Doe",
        "three_pids": [
          {"medium": "email", "address": "john.doe@example.org"},
          {"medium": "msisdn", "address": "123456789"}
        ]
      }
    }
  })JSON");
  const std::string expected_spec =
      R"({"auth":{"mxid":"@john.doe:example.com","profile":{"display_name":"John Doe","three_pids":[{"address":"john.doe@example.org","medium":"email"},{"address":"123456789","medium":"msisdn"}]},"success":true}})";
  EXPECT_EQ(encode_canonical_json(spec_nested), expected_spec);
  EXPECT_TRUE(is_canonical_json_string(expected_spec));
  EXPECT_FALSE(is_canonical_json_string(R"({"b": 1, "a": 2})"));

  // Вектор 5: неэкранированный UTF-8 (спецификация Matrix требует прямой UTF-8 без \uXXXX).
  EXPECT_EQ(
      encode_canonical_json(pcp::Json{{"a", "日本語"}}),
      "{\"a\":\"日本語\"}");
  EXPECT_EQ(
      encode_canonical_json(pcp::Json{{"emoji", "😀"}, {"city", "Москва"}}),
      "{\"city\":\"Москва\",\"emoji\":\"😀\"}");

  // Байтовое представление совпадает со строковым.
  const auto bytes = encode_canonical_json_bytes(pcp::Json{{"b", 2}, {"a", 1}});
  const std::string as_str(bytes.begin(), bytes.end());
  EXPECT_EQ(as_str, R"({"a":1,"b":2})");
  EXPECT_EQ(to_string_canonical(pcp::Json{{"b", 2}, {"a", 1}}), as_str);
  EXPECT_EQ(to_vec_canonical(pcp::Json{{"b", 2}, {"a", 1}}), bytes);
}

TEST(CanonicalJsonTest, KeyOrderingUtf8VsUtf16) {
  using namespace pcp::util;

  // U+E000 (BMP Private Use) vs U+10000 (Supplementary Plane):
  // в порядке кодовых точек UTF-8: U+E000 < U+10000;
  // в порядке кодовых единиц UTF-16: 0xD800 0xDC00 < 0xE000.
  const std::string bmp_e000 = "\xEE\x80\x80";
  const std::string supp_10000 = "\xF0\x90\x80\x80";

  EXPECT_TRUE(compare_keys_utf8(bmp_e000, supp_10000));
  EXPECT_FALSE(compare_keys_utf8(supp_10000, bmp_e000));

  EXPECT_TRUE(compare_keys_utf16(supp_10000, bmp_e000));
  EXPECT_FALSE(compare_keys_utf16(bmp_e000, supp_10000));

  const pcp::Json obj = {{supp_10000, 1}, {bmp_e000, 2}};
  EXPECT_EQ(
      encode_canonical_json(obj, CanonicalizationOptions::strict()),
      "{\"" + bmp_e000 + "\":2,\"" + supp_10000 + "\":1}");

  CanonicalizationOptions utf16_opts = CanonicalizationOptions::strict();
  utf16_opts.key_sort_order = KeySortOrder::Utf16CodeUnit;
  EXPECT_EQ(
      encode_canonical_json(obj, utf16_opts),
      "{\"" + supp_10000 + "\":1,\"" + bmp_e000 + "\":2}");
}

TEST(CanonicalJsonTest, ControlCharacterEscapingAndInvalidUtf8Rejection) {
  using namespace pcp::util;

  // Слеш '/' не экранируется, а управляющие символы, кавычки и обратный слеш экранируются.
  const std::string raw = std::string("a/b\"c\\d\be\ff\ng\rh\ti") + '\0' + '\x1f';
  std::string escaped;
  escape_canonical_string(raw, escaped);
  EXPECT_EQ(escaped, R"("a/b\"c\\d\be\ff\ng\rh\ti\u0000\u001f")");

  // Валидный и невалидный UTF-8 (одиночный байт продолжения, перекодированный 0, суррогат U+D800).
  EXPECT_TRUE(is_valid_utf8("Hello, мир! 😀"));
  EXPECT_FALSE(is_valid_utf8("\x80"));
  EXPECT_FALSE(is_valid_utf8("\xC0\xAF"));
  EXPECT_FALSE(is_valid_utf8("\xED\xA0\x80"));
  EXPECT_FALSE(is_valid_utf8("\xF0\x90\x80"));

  const pcp::Json bad_utf8_json = std::string("\xFF\xFE");
  EXPECT_THROW((void)encode_canonical_json(bad_utf8_json), CanonicalJsonError);
  EXPECT_FALSE(is_valid_canonical_json(bad_utf8_json));
}

TEST(CanonicalJsonTest, StrictIntegerBoundsAndRelaxedMode) {
  using namespace pcp::util;

  EXPECT_TRUE(integer_in_canonical_range(MAX_VALID_INTEGER));
  EXPECT_TRUE(integer_in_canonical_range(MIN_VALID_INTEGER));
  EXPECT_FALSE(integer_in_canonical_range(MAX_VALID_INTEGER + 1));
  EXPECT_FALSE(integer_in_canonical_range(MIN_VALID_INTEGER - 1));
  EXPECT_TRUE(integer_in_canonical_range(static_cast<std::uint64_t>(MAX_VALID_INTEGER)));
  EXPECT_FALSE(integer_in_canonical_range(
      static_cast<std::uint64_t>(static_cast<std::uint64_t>(MAX_VALID_INTEGER) + 1ULL)));

  const pcp::Json max_ok = {{"n", MAX_VALID_INTEGER}};
  const pcp::Json min_ok = {{"n", MIN_VALID_INTEGER}};
  EXPECT_EQ(encode_canonical_json(max_ok), R"({"n":9007199254740991})");
  EXPECT_EQ(encode_canonical_json(min_ok), R"({"n":-9007199254740991})");

  const pcp::Json too_high = {{"n", MAX_VALID_INTEGER + 1}};
  const pcp::Json too_low = {{"n", MIN_VALID_INTEGER - 1}};
  const pcp::Json too_high_u64 = {{"n", static_cast<std::uint64_t>(MAX_VALID_INTEGER) + 1ULL}};

  EXPECT_THROW((void)encode_canonical_json(too_high), CanonicalJsonError);
  EXPECT_THROW((void)encode_canonical_json(too_low), CanonicalJsonError);
  EXPECT_THROW((void)encode_canonical_json(too_high_u64), CanonicalJsonError);
  EXPECT_FALSE(is_valid_canonical_json(too_high));

  // В ослабленном режиме (комнаты <= v5) большие целые числа допускаются.
  EXPECT_EQ(
      encode_canonical_json(too_high, CanonicalizationOptions::relaxed()),
      R"({"n":9007199254740992})");
  EXPECT_TRUE(is_valid_canonical_json(too_low, CanonicalizationOptions::relaxed()));
}

TEST(CanonicalJsonTest, RejectsFloatsNaNAndInfinities) {
  using namespace pcp::util;

  const pcp::Json float_val = {{"x", 1.5}};
  const pcp::Json whole_float = {{"x", 1.0}};
  EXPECT_THROW((void)encode_canonical_json(float_val), CanonicalJsonError);
  EXPECT_THROW((void)encode_canonical_json(whole_float), CanonicalJsonError);
  EXPECT_THROW(validate_canonical_json(float_val), CanonicalJsonError);
  EXPECT_FALSE(is_valid_canonical_json(float_val));

  // Конечный float разрешён при allow_floats == true.
  EXPECT_NO_THROW((void)encode_canonical_json(float_val, CanonicalizationOptions::relaxed()));

  // NaN, +Inf и -Inf запрещены всегда — даже в relaxed-режиме и encode_json.
  const pcp::Json nan_val = std::numeric_limits<double>::quiet_NaN();
  const pcp::Json pos_inf = std::numeric_limits<double>::infinity();
  const pcp::Json neg_inf = -std::numeric_limits<double>::infinity();

  for (const auto& bad : {nan_val, pos_inf, neg_inf}) {
    EXPECT_THROW((void)encode_canonical_json(bad, CanonicalizationOptions::strict()), CanonicalJsonError);
    EXPECT_THROW((void)encode_canonical_json(bad, CanonicalizationOptions::relaxed()), CanonicalJsonError);
    EXPECT_THROW((void)encode_json(bad), CanonicalJsonError);
  }
}

TEST(CanonicalJsonTest, StrictJsonDecoderPrettyPrinterAndAllowMissing) {
  using namespace pcp::util;

  const auto parsed = decode_json(R"({"b": 2, "a": [true, null, "hi"]})");
  EXPECT_EQ(parsed.at("b"), 2);
  EXPECT_EQ(encode_json(pcp::Json{{"a", 1}, {"b", 2}}), R"({"a":1,"b":2})");

  EXPECT_THROW((void)decode_json("NaN"), CanonicalJsonError);
  EXPECT_THROW((void)decode_json("Infinity"), CanonicalJsonError);
  EXPECT_THROW((void)decode_json("-Infinity"), CanonicalJsonError);
  EXPECT_THROW((void)decode_json("{bad json"), CanonicalJsonError);

  const std::string pretty = encode_pretty_printed_json(pcp::Json{{"b", 1}, {"a", 2}}, 2);
  EXPECT_NE(pretty.find('\n'), std::string::npos);
  EXPECT_LT(pretty.find("\"a\""), pretty.find("\"b\""));

  // AllowMissing<std::optional<std::string>> различает absent / null / value.
  const pcp::Json sample = {{"present", "ok"}, {"nullable", nullptr}};
  const auto f_absent = allow_missing_from_json_field<std::optional<std::string>>(sample, "missing");
  const auto f_null = allow_missing_from_json_field<std::optional<std::string>>(sample, "nullable");
  const auto f_present = allow_missing_from_json_field<std::optional<std::string>>(sample, "present");

  EXPECT_TRUE(f_absent.is_absent());
  EXPECT_THROW((void)f_absent.value(), CanonicalJsonError);
  EXPECT_THROW((void)allow_missing_to_json(f_absent), CanonicalJsonError);

  ASSERT_TRUE(f_null.is_some());
  EXPECT_FALSE(f_null.value().has_value());

  ASSERT_TRUE(f_present.is_some());
  ASSERT_TRUE(f_present.value().has_value());
  EXPECT_EQ(*f_present.value(), "ok");

  pcp::Json rebuilt = pcp::Json::object();
  allow_missing_to_json_field(rebuilt, "missing", f_absent);
  allow_missing_to_json_field(rebuilt, "nullable", f_null);
  allow_missing_to_json_field(rebuilt, "present", f_present);
  EXPECT_FALSE(rebuilt.contains("missing"));
  EXPECT_TRUE(rebuilt.contains("nullable"));
  EXPECT_TRUE(rebuilt.at("nullable").is_null());
  EXPECT_EQ(rebuilt.at("present"), "ok");
}

// ============================================================================
// 5. Хеши, HMAC, Base64, CSPRNG, glob_to_regex, валидация server_name
// ============================================================================

TEST(CryptoHashTest, Sha256Sha512AndStreamingHashers) {
  using namespace pcp::util;

  // Стандартные тест-векторы FIPS 180-4 для SHA-256.
  EXPECT_EQ(
      sha256_hex(""),
      "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  EXPECT_EQ(
      sha256_hex("abc"),
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");

  // Base64-дайджесты (стандартный unpadded и URL-safe unpadded).
  EXPECT_EQ(sha256_b64(""), "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU");
  EXPECT_EQ(
      sha256_and_url_safe_base64(""),
      "47DEQpj8HBSa-_TImW-5JCeuQeRkm5NMpJWZG3hSuFU");

  // Инкрементальный Sha256Hasher совпадает с однопроходным вычислением.
  Sha256Hasher hasher;
  hasher.update("ab");
  hasher.update("c");
  EXPECT_EQ(hasher.finalize_hex(), sha256_hex("abc"));

  Sha256Hasher hasher_b64;
  hasher_b64.update("");
  EXPECT_EQ(hasher_b64.finalize_urlsafe_b64(), sha256_and_url_safe_base64(""));

  // Тест-вектор SHA-512 для пустой строки и потоковый Sha512Hasher.
  const std::string expected_sha512_empty =
      "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
      "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e";
  EXPECT_EQ(sha512_hex(""), expected_sha512_empty);

  Sha512Hasher h512;
  h512.update("hello ");
  h512.update("world");
  EXPECT_EQ(h512.finalize_hex(), sha512_hex("hello world"));
}

TEST(CryptoHashTest, HmacRfc4231VectorsAndConstantTimeCompare) {
  using namespace pcp::util;

  // RFC 4231 Test Case 1: ключ из 20 байт 0x0b, данные "Hi There".
  const std::vector<std::uint8_t> key1(20, 0x0b);
  const std::string data1_str = "Hi There";
  const std::vector<std::uint8_t> data1(data1_str.begin(), data1_str.end());
  const auto mac1 = hmac_sha256_bytes(key1, data1);
  EXPECT_EQ(
      bytes_to_hex(mac1.data(), mac1.size()),
      "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");

  // RFC 4231 Test Case 2: ключ "Jefe", данные "what do ya want for nothing?".
  EXPECT_EQ(
      hmac_sha256_hex("Jefe", "what do ya want for nothing?"),
      "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");

  // RFC 2202 Test Case 2 для HMAC-SHA1.
  EXPECT_EQ(
      hmac_sha1_hex("Jefe", "what do ya want for nothing?"),
      "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");

  EXPECT_TRUE(constant_time_compare("secret-token", "secret-token"));
  EXPECT_FALSE(constant_time_compare("secret-token", "secret-tokeX"));
  EXPECT_FALSE(constant_time_compare("short", "longer"));
}

TEST(StringUtilsTest, Base64UnpaddedAndUrlSafe) {
  using namespace pcp::util;

  // Тест-векторы RFC 4648 без символов выравнивания '='.
  EXPECT_EQ(b64encode_unpadded(""), "");
  EXPECT_EQ(b64encode_unpadded("f"), "Zg");
  EXPECT_EQ(b64encode_unpadded("fo"), "Zm8");
  EXPECT_EQ(b64encode_unpadded("foo"), "Zm9v");
  EXPECT_EQ(b64encode_unpadded("foob"), "Zm9vYg");
  EXPECT_EQ(b64encode_unpadded("fooba"), "Zm9vYmE");
  EXPECT_EQ(b64encode_unpadded("foobar"), "Zm9vYmFy");

  EXPECT_EQ(b64decode_unpadded_str("Zg"), "f");
  EXPECT_EQ(b64decode_unpadded_str("Zg=="), "f");
  EXPECT_EQ(b64decode_unpadded_str("Zm9vYmFy"), "foobar");

  // Отличие стандартного ('+', '/') и URL-safe ('-', '_') алфавитов.
  const std::vector<std::uint8_t> binary = {0xFB, 0xFF, 0xFE, 0x3F};
  const std::string std_b64 = b64encode_unpadded(binary);
  const std::string url_b64 = b64encode_urlsafe_unpadded(binary);
  EXPECT_EQ(std_b64, "+//+Pw");
  EXPECT_EQ(url_b64, "-__-Pw");
  EXPECT_EQ(b64decode_unpadded(std_b64), binary);
  EXPECT_EQ(b64decode_urlsafe_unpadded(url_b64), binary);

  // Ошибочные входы: длина % 4 == 1 и недопустимые символы.
  EXPECT_THROW((void)b64decode_unpadded("A"), std::invalid_argument);
  EXPECT_THROW((void)b64decode_unpadded("!!!"), std::invalid_argument);
  EXPECT_THROW((void)b64decode_urlsafe_unpadded("+/=="), std::invalid_argument);
}

TEST(StringUtilsTest, CsprngRandomBytesAndStrings) {
  using namespace pcp::util;

  const auto r1 = random_bytes(32);
  const auto r2 = random_bytes(32);
  EXPECT_EQ(r1.size(), std::size_t{32});
  EXPECT_EQ(r2.size(), std::size_t{32});
  EXPECT_NE(r1, r2);

  const std::string s1 = random_string(64);
  const std::string s2 = random_string(64);
  EXPECT_EQ(s1.size(), std::size_t{64});
  EXPECT_NE(s1, s2);
  for (const char ch : s1) {
    EXPECT_NE(ASCII_LETTERS.find(ch), std::string_view::npos);
  }

  const std::string sym = random_string_with_symbols(64);
  EXPECT_EQ(sym.size(), std::size_t{64});
  for (const char ch : sym) {
    EXPECT_NE(STRING_WITH_SYMBOLS.find(ch), std::string_view::npos);
  }

  const std::string fast = random_string_insecure_fast(32);
  EXPECT_EQ(fast.size(), std::size_t{32});
  for (const char ch : fast) {
    EXPECT_NE(ASCII_LETTERS.find(ch), std::string_view::npos);
  }
}

TEST(StringUtilsTest, GlobToRegexAndGlobMatcher) {
  using namespace pcp::util;

  // Базовые подстановки '*' и '?' + регистронезависимость по умолчанию.
  EXPECT_TRUE(glob_match("*.matrix.org", "sub.matrix.org"));
  EXPECT_TRUE(glob_match("*.matrix.org", "SUB.MATRIX.ORG"));
  EXPECT_FALSE(glob_match("*.matrix.org", "SUB.MATRIX.ORG", GlobMatchType::Whole, false));
  EXPECT_TRUE(glob_match("room_?", "room_7"));
  EXPECT_FALSE(glob_match("room_?", "room_77"));

  // Экранирование спецсимволов регулярных выражений (точка не должна совпадать с произвольным символом).
  EXPECT_FALSE(glob_match("a.b", "axb"));
  EXPECT_TRUE(glob_match("a.b", "a.b"));

  // Сопоставление по границам слов (GlobMatchType::Word).
  EXPECT_TRUE(glob_match("alice", "Hello alice!", GlobMatchType::Word));
  EXPECT_FALSE(glob_match("alice", "malice", GlobMatchType::Word));

  // Кэширующий GlobMatcher и явная компиляция std::regex.
  const GlobMatcher whole_matcher("m.room.*", GlobMatchType::Whole, false);
  EXPECT_TRUE(whole_matcher.is_match("m.room.message"));
  EXPECT_FALSE(whole_matcher.is_match("m.reaction"));

  const std::regex compiled = glob_to_regex("foo***bar??");
  EXPECT_TRUE(std::regex_match("fooXYZbar12", compiled));
  EXPECT_FALSE(std::regex_match("fooXYZbar1", compiled));
  EXPECT_FALSE(glob_to_regex_string("a***b").empty());
}

TEST(StringUtilsTest, ServerNameMxcUriAndMiscHelpers) {
  using namespace pcp::util;

  // Валидные имена Matrix-серверов: домен, IPv4, IPv6, с портом и без.
  {
    const auto [host, port] = parse_and_validate_server_name("matrix.org");
    EXPECT_EQ(host, "matrix.org");
    EXPECT_FALSE(port.has_value());
  }
  {
    const auto [host, port] = parse_and_validate_server_name("example.com:8448");
    EXPECT_EQ(host, "example.com");
    ASSERT_TRUE(port.has_value());
    EXPECT_EQ(*port, 8448);
  }
  {
    const auto [host, port] = parse_and_validate_server_name("127.0.0.1:8008");
    EXPECT_EQ(host, "127.0.0.1");
    ASSERT_TRUE(port.has_value());
    EXPECT_EQ(*port, 8008);
  }
  {
    const auto [host, port] = parse_and_validate_server_name("[2001:db8::1]:8448");
    EXPECT_EQ(host, "[2001:db8::1]");
    ASSERT_TRUE(port.has_value());
    EXPECT_EQ(*port, 8448);
  }
  {
    const auto [host, port] = parse_and_validate_server_name("[::1]");
    EXPECT_EQ(host, "[::1]");
    EXPECT_FALSE(port.has_value());
  }

  // Невалидные имена серверов.
  for (const std::string_view bad : {
           std::string_view{""},
           std::string_view{":8448"},
           std::string_view{"example.com:0"},
           std::string_view{"example.com:65536"},
           std::string_view{"example.com:abc"},
           std::string_view{"example.com:"},
           std::string_view{"bad host.com"},
           std::string_view{"[::1"},
           std::string_view{"[not-ipv6]:8448"},
           std::string_view{"example.com/path"},
       }) {
    EXPECT_THROW((void)parse_and_validate_server_name(bad), std::invalid_argument)
        << "Expected rejection for server_name: " << bad;
  }

  EXPECT_TRUE(is_valid_ipv6("::1"));
  EXPECT_TRUE(is_valid_ipv6("2001:db8::dead:beef"));
  EXPECT_FALSE(is_valid_ipv6("999.999.999.999"));

  // MXC URI и валидация media_id / client_secret / namespaced grammar.
  {
    const auto [host, port, media_id] =
        parse_and_validate_mxc_uri("mxc://example.com:8448/AbCdEf123");
    EXPECT_EQ(host, "example.com");
    ASSERT_TRUE(port.has_value());
    EXPECT_EQ(*port, 8448);
    EXPECT_EQ(media_id, "AbCdEf123");
  }
  EXPECT_THROW((void)parse_and_validate_mxc_uri("https://example.com/abc"), std::invalid_argument);
  EXPECT_THROW((void)parse_and_validate_mxc_uri("mxc://example.com/../etc"), std::invalid_argument);

  EXPECT_TRUE(valid_media_id("AbC_123-xyz"));
  EXPECT_FALSE(valid_media_id("../secret"));
  EXPECT_FALSE(valid_media_id(""));

  EXPECT_TRUE(valid_id_localpart("alice_42.test"));
  EXPECT_FALSE(valid_id_localpart("Alice"));
  EXPECT_FALSE(valid_id_localpart(""));

  EXPECT_TRUE(is_valid_client_secret("abc_123.=-XYZ"));
  EXPECT_FALSE(is_valid_client_secret("bad secret!"));
  EXPECT_THROW(assert_valid_client_secret(""), std::invalid_argument);

  EXPECT_TRUE(is_namespaced_grammar("org.matrix.msc4242"));
  EXPECT_FALSE(is_namespaced_grammar("123invalid"));

  EXPECT_TRUE(strtobool("yes"));
  EXPECT_TRUE(strtobool("TRUE"));
  EXPECT_FALSE(strtobool("off"));
  EXPECT_FALSE(strtobool("0"));
  EXPECT_THROW((void)strtobool("maybe"), std::invalid_argument);

  EXPECT_EQ(base62_encode(0, 3), "000");
  EXPECT_EQ(base62_encode(61, 1), "z");
  EXPECT_EQ(base62_encode(62, 1), "10");

  const std::vector<int> nums = {1, 2, 3, 4, 5, 6};
  EXPECT_EQ(shortstr(nums, 3), "[1, 2, 3, ...]");
  EXPECT_EQ(shortstr(nums, 10), "[1, 2, 3, 4, 5, 6]");
}

// ============================================================================
// 6. Длительности Duration (pcp/util/duration.hpp)
// ============================================================================

TEST(DurationTest, HumanFormatIso8601AndConfigMsParsing) {
  using namespace pcp::util;

  // Человекочитаемый формат Synapse (число без суффикса — миллисекунды).
  EXPECT_EQ(Duration::parse_human("5000").as_millis(), 5000LL);
  EXPECT_EQ(Duration::parse_human("500ms").as_millis(), 500LL);
  EXPECT_EQ(Duration::parse_human("250us").as_micros(), 250LL);
  EXPECT_EQ(Duration::parse_human("1h30m").as_secs_int(), 5400LL);
  EXPECT_EQ(Duration::parse_human("7d").as_secs_int(), 7LL * 86400LL);
  EXPECT_EQ(Duration::parse_human("2w").as_secs_int(), 14LL * 86400LL);
  EXPECT_EQ(Duration::parse_human("1y").as_secs_int(), 365LL * 86400LL);
  EXPECT_EQ(Duration::parse_human("1d 2h 3m 4s").as_secs_int(), 86400LL + 7200LL + 180LL + 4LL);
  EXPECT_EQ(Duration::parse_human("-5m").as_secs_int(), -300LL);

  // ISO 8601 формат.
  EXPECT_EQ(Duration::parse_iso8601("PT2H30M").as_secs_int(), 9000LL);
  EXPECT_EQ(Duration::parse_iso8601("P1DT12H").as_secs_int(), 36LL * 3600LL);
  EXPECT_EQ(Duration::parse_iso8601("PT0.5S").as_millis(), 500LL);
  EXPECT_EQ(Duration::parse_iso8601("-PT5M").as_secs_int(), -300LL);
  EXPECT_EQ(Duration::parse_iso8601("PT0S"), Duration::zero());

  // Автоопределение формата и парсер конфигурации в миллисекунды.
  EXPECT_EQ(Duration::parse("PT1H"), Duration::from_hours(1));
  EXPECT_EQ(Duration::parse("90m"), Duration::from_minutes(90));
  EXPECT_EQ(parse_duration_ms("5m"), 300000LL);
  EXPECT_EQ(parse_duration_ms("2h"), 7200000LL);
  EXPECT_EQ(parse_duration_ms(1234LL), 1234LL);

  // Невалидные строки выбрасывают std::invalid_argument.
  EXPECT_THROW((void)Duration::parse(""), std::invalid_argument);
  EXPECT_THROW((void)Duration::parse_iso8601("P"), std::invalid_argument);
  EXPECT_THROW((void)Duration::parse_human("10fortnights"), std::invalid_argument);

  // Форматирование и обратный разбор.
  Duration::Components comp;
  comp.days = 1.0;
  comp.hours = 2.0;
  comp.minutes = 30.0;
  const auto d = Duration::from_components(comp);
  EXPECT_EQ(Duration::parse_iso8601(d.to_iso8601()), d);
  EXPECT_EQ(Duration::parse_human(d.to_human_string()), d);
}

TEST(DurationTest, ArithmeticFloorDivAndComparisons) {
  using namespace pcp::util;

  const auto a = Duration::from_seconds(10);
  const auto b = Duration::from_seconds(4);

  EXPECT_EQ(a + b, Duration::from_seconds(14));
  EXPECT_EQ(a - b, Duration::from_seconds(6));
  EXPECT_EQ(-b, Duration::from_seconds(-4));
  EXPECT_TRUE((-b).is_negative());
  EXPECT_TRUE(Duration::zero().is_zero());

  EXPECT_EQ(b * std::int64_t{3}, Duration::from_seconds(12));
  EXPECT_EQ(std::int64_t{3} * b, Duration::from_seconds(12));
  EXPECT_EQ(b * 2.5, Duration::from_seconds(10));
  EXPECT_EQ(a / 2.0, Duration::from_seconds(5));
  EXPECT_DOUBLE_EQ(a / b, 2.5);

  // Округление вниз к -infinity (Python __floordiv__).
  EXPECT_EQ(a.floor_div(b), 2LL);
  EXPECT_EQ((-a).floor_div(b), -3LL);
  EXPECT_EQ(Duration::from_microseconds(-7).floor_div(std::int64_t{2}),
            Duration::from_microseconds(-4));

  EXPECT_LT(b, a);
  EXPECT_DOUBLE_EQ(Duration::from_milliseconds(1500).as_secs(), 1.5);
}

// ============================================================================
// 7. Типы Matrix: UserID, RoomID, RoomAlias, EventID, StreamToken
// ============================================================================

TEST(MatrixTypesTest, UserIdParsingValidationAndUsernameMapping) {
  using namespace pcp::types;

  const auto uid = UserID::from_string("@alice:example.com:8448");
  EXPECT_EQ(uid.localpart, "alice");
  EXPECT_EQ(uid.domain, "example.com:8448");
  EXPECT_EQ(uid.server_name(), "example.com:8448");
  EXPECT_EQ(uid.to_string(), "@alice:example.com:8448");
  EXPECT_TRUE(UserID::is_valid("@alice:example.com:8448"));
  EXPECT_TRUE(UserID::is_valid_strict("@alice:example.com"));
  EXPECT_FALSE(UserID::is_valid("alice:example.com"));
  EXPECT_FALSE(UserID::is_valid("@alice"));
  EXPECT_FALSE(UserID::is_valid("@alice:bad host"));

  // Ошибки try_from (Rust-совместимый API без исключений).
  const auto ok_res = UserID::try_from("@bob:matrix.org");
  ASSERT_TRUE(ok_res.is_ok());
  EXPECT_EQ(ok_res.value().localpart, "bob");

  const auto bad_sigil = UserID::try_from("#bob:matrix.org");
  ASSERT_TRUE(bad_sigil.is_err());
  EXPECT_EQ(bad_sigil.error(), IdentifierError::IncorrectSigil);

  const auto no_colon = UserID::try_from("@bob");
  ASSERT_TRUE(no_colon.is_err());
  EXPECT_EQ(no_colon.error(), IdentifierError::MissingColon);

  EXPECT_THROW((void)UserID::from_string("not-a-user"), pcp::api::SynapseError);

  // Хелперы извлечения частей, гостевых ID и отображения имени пользователя.
  EXPECT_EQ(get_domain_from_id("@alice:example.com"), "example.com");
  EXPECT_EQ(get_localpart_from_id("@alice:example.com"), "alice");
  EXPECT_TRUE(is_guest_user_id_localpart("123456"));
  EXPECT_FALSE(is_guest_user_id_localpart("user123"));
  EXPECT_EQ(map_username_to_mxid_localpart("Alice Smith", false), "alice=20smith");

  // JSON roundtrip, упорядочение и std::hash.
  const pcp::Json j = uid;
  EXPECT_EQ(j.get<UserID>(), uid);
  EXPECT_EQ(std::hash<UserID>{}(uid), std::hash<UserID>{}(parse_userid(uid.to_string())));
  EXPECT_TRUE(try_parse_userid("@ok:example.com").has_value());
  EXPECT_FALSE(try_parse_userid("invalid").has_value());
}

TEST(MatrixTypesTest, RoomAliasAndLegacyVsDomainlessRoomId) {
  using namespace pcp::types;

  // RoomAlias.
  const auto alias = RoomAlias::from_string("#general:example.com");
  EXPECT_EQ(alias.localpart, "general");
  EXPECT_EQ(alias.domain, "example.com");
  EXPECT_EQ(alias.to_string(), "#general:example.com");
  EXPECT_TRUE(RoomAlias::is_valid("#general:example.com"));
  EXPECT_FALSE(RoomAlias::is_valid("!general:example.com"));
  EXPECT_THROW((void)RoomAlias::from_string("@general:example.com"), pcp::api::SynapseError);

  // RoomID классического формата с доменом (!localpart:domain).
  const auto legacy_room = RoomID::from_string("!room123:example.com");
  EXPECT_TRUE(RoomID::is_valid("!room123:example.com"));
  EXPECT_EQ(legacy_room.localpart(), "room123");
  ASSERT_TRUE(legacy_room.get_domain().has_value());
  EXPECT_EQ(*legacy_room.get_domain(), "example.com");
  EXPECT_TRUE(legacy_room.room_id_with_domain.has_value());
  EXPECT_EQ(legacy_room.to_string(), "!room123:example.com");

  // RoomID бездоменного формата MSC4291 / v12 (!<43 urlsafe base64 chars>).
  const std::string hash_body = pcp::util::sha256_and_url_safe_base64("create-event");
  ASSERT_EQ(hash_body.size(), std::size_t{43});
  EXPECT_TRUE(is_valid_domainless_room_id_body(hash_body));
  const std::string v12_room_str = "!" + hash_body;
  EXPECT_TRUE(RoomID::is_valid(v12_room_str));

  const auto v12_room = RoomID::from_string(v12_room_str);
  EXPECT_FALSE(v12_room.get_domain().has_value());
  EXPECT_FALSE(v12_room.room_id_with_domain.has_value());
  EXPECT_EQ(v12_room.localpart(), hash_body);
  EXPECT_EQ(v12_room.to_string(), v12_room_str);

  // Невалидные RoomID отклоняются.
  EXPECT_FALSE(RoomID::is_valid(""));
  EXPECT_FALSE(RoomID::is_valid("@user:example.com"));
  EXPECT_FALSE(RoomID::is_valid("!tooshort"));
  EXPECT_FALSE(RoomID::is_valid("!room:bad host"));
  EXPECT_THROW((void)RoomID::from_string("!tooshort"), pcp::api::SynapseError);

  const pcp::Json rj = v12_room;
  EXPECT_EQ(rj.get<RoomID>(), v12_room);
}

TEST(MatrixTypesTest, EventIdOpaqueIdentifierAndRequester) {
  using namespace pcp::types;

  // v1/v2 EventID ($localpart:domain).
  const auto ev_v1 = EventID::from_string("$ev123:example.com");
  EXPECT_EQ(ev_v1.localpart, "ev123");
  EXPECT_EQ(ev_v1.domain, "example.com");
  EXPECT_TRUE(EventID::is_valid("$ev123:example.com"));
  EXPECT_TRUE(EventID::is_valid_any("$ev123:example.com"));

  // v3/v4+ EventID ($<43 base64 chars>).
  const std::string ev_v4 = "$" + pcp::util::sha256_and_url_safe_base64("event-v4");
  EXPECT_TRUE(EventID::is_valid_v3_plus(ev_v4));
  EXPECT_TRUE(EventID::is_valid_any(ev_v4));
  EXPECT_FALSE(EventID::is_valid_v3_plus("$short"));
  ASSERT_TRUE(EventID::try_from_raw(ev_v4).is_ok());
  EXPECT_TRUE(EventID::try_from_raw("!not-event").is_err());

  // OpaqueIdentifier.
  EXPECT_TRUE(OpaqueIdentifier::is_valid("abc_123.-~Z"));
  EXPECT_FALSE(OpaqueIdentifier::is_valid(""));
  EXPECT_FALSE(OpaqueIdentifier::is_valid("bad space"));
  const auto opaque = OpaqueIdentifier::from_string("token_1");
  EXPECT_EQ(opaque.value(), "token_1");

  // Requester: проверка сериализации с проволочным ключом "app_server_id".
  const auto req = create_requester(
      "@alice:example.com",
      std::int64_t{42},
      false,
      {"urn:matrix:org.matrix.msc2967.client:api:*"},
      false,
      std::string("DEV1"),
      std::string("as-bridge-1"));
  const pcp::Json serialized = req.serialize();
  EXPECT_EQ(serialized.at("app_server_id"), "as-bridge-1");
  const auto deserialized = Requester::deserialize(serialized);
  EXPECT_EQ(deserialized, req);

  // RemoteServer.
  const auto srv = RemoteServer::parse("federation.example.com:8448");
  EXPECT_EQ(srv.host, "federation.example.com");
  ASSERT_TRUE(srv.port.has_value());
  EXPECT_EQ(*srv.port, 8448);
  EXPECT_TRUE(RemoteServer::is_valid("example.com"));
  EXPECT_FALSE(RemoteServer::is_valid("bad host"));
}

TEST(MatrixTypesTest, RoomStreamTokenAndMultiWriterStreamToken) {
  using namespace pcp::types;

  InMemoryInstanceMapResolver resolver;
  resolver.register_instance(1, "worker1");
  resolver.register_instance(2, "worker2");

  // Live-токен комнаты "s42" и исторический токен "t10-42".
  const auto live = RoomStreamToken::parse_stream_token("s42");
  EXPECT_EQ(live.stream, 42LL);
  EXPECT_FALSE(live.topological.has_value());
  EXPECT_EQ(live.to_string(), "s42");

  const auto hist = RoomStreamToken::parse_without_resolver("t10-42");
  ASSERT_TRUE(hist.topological.has_value());
  EXPECT_EQ(*hist.topological, 10LL);
  EXPECT_EQ(hist.stream, 42LL);
  EXPECT_EQ(hist.as_historical_tuple(), (std::pair<std::int64_t, std::int64_t>{10, 42}));
  EXPECT_EQ(hist.to_string(), "t10-42");

  // Multi-writer токен комнаты (vector clock).
  const RoomStreamToken mw_room(10, std::nullopt, {{"worker1", 15}, {"worker2", 20}});
  EXPECT_EQ(mw_room.get_max_stream_pos(), 20LL);
  EXPECT_EQ(mw_room.get_stream_pos_for_instance("worker1"), 15LL);
  EXPECT_EQ(mw_room.get_stream_pos_for_instance("master"), 10LL);

  const std::string encoded_mw = mw_room.to_string(resolver);
  EXPECT_EQ(encoded_mw, "m10~1.15~2.20");
  EXPECT_EQ(RoomStreamToken::parse(resolver, encoded_mw), mw_room);

  // Продвижение и ограничение сверху.
  const RoomStreamToken other_mw(12, std::nullopt, {{"worker1", 14}, {"worker2", 25}});
  const auto advanced = mw_room.copy_and_advance(other_mw);
  EXPECT_EQ(advanced.stream, 12LL);
  EXPECT_EQ(advanced.get_stream_pos_for_instance("worker1"), 15LL);
  EXPECT_EQ(advanced.get_stream_pos_for_instance("worker2"), 25LL);
  EXPECT_TRUE(mw_room.is_before_or_eq(advanced));
  EXPECT_FALSE(advanced.is_before_or_eq(mw_room));

  const auto bounded = advanced.bound_stream_token(14);
  EXPECT_EQ(bounded.get_max_stream_pos(), 14LL);

  // MultiWriterStreamToken и проверка попадания в полуинтервал (low, high].
  const MultiWriterStreamToken low(5, {{"worker1", 8}});
  const MultiWriterStreamToken high(10, {{"worker1", 12}});
  EXPECT_TRUE(MultiWriterStreamToken::is_stream_position_in_range(
      &low, &high, std::string("worker1"), 10));
  EXPECT_FALSE(MultiWriterStreamToken::is_stream_position_in_range(
      &low, &high, std::string("worker1"), 8));
  EXPECT_FALSE(MultiWriterStreamToken::is_stream_position_in_range(
      &low, &high, std::string("worker1"), 13));

  const auto bounds_sql = make_multiwriter_sharded_token_bounds_sql(
      "stream_id", "instance_name", low, high, true);
  EXPECT_FALSE(bounds_sql.where_clause.empty());
  EXPECT_FALSE(bounds_sql.args.empty());
}

TEST(MatrixTypesTest, CompositeStreamTokenSlidingSyncAndThreadSubscriptions) {
  using namespace pcp::types;

  InMemoryInstanceMapResolver resolver;
  resolver.register_instance(1, "worker1");

  const StreamToken& start = StreamToken::START();
  EXPECT_EQ(start.room_stream_id(), 0LL);

  const StreamToken t1 = start
                             .copy_and_replace(StreamKeyType::ROOM, RoomStreamToken(100))
                             .copy_and_replace(StreamKeyType::PRESENCE, std::int64_t{17})
                             .copy_and_replace(StreamKeyType::TYPING, std::int64_t{5})
                             .copy_and_replace(
                                 StreamKeyType::RECEIPT,
                                 MultiWriterStreamToken(20, {{"worker1", 25}}))
                             .copy_and_replace(StreamKeyType::ACCOUNT_DATA, std::int64_t{33});

  const std::string encoded = t1.to_string(resolver);
  const StreamToken decoded = StreamToken::from_string(resolver, encoded);
  EXPECT_EQ(decoded, t1);
  EXPECT_TRUE(start.is_before_or_eq(t1));

  // copy_and_advance не откатывает позицию назад.
  const StreamToken not_regressed = t1.copy_and_advance(StreamKeyType::PRESENCE, std::int64_t{10});
  EXPECT_EQ(not_regressed.presence_key, 17LL);
  const StreamToken moved_fwd = t1.copy_and_advance(StreamKeyType::PRESENCE, std::int64_t{25});
  EXPECT_EQ(moved_fwd.presence_key, 25LL);

  const auto diff_fields = moved_fwd.fields_strictly_after_token(t1);
  ASSERT_EQ(diff_fields.size(), std::size_t{1});
  EXPECT_EQ(diff_fields[0], StreamKeyType::PRESENCE);

  // SlidingSyncStreamToken и ThreadSubscriptionsToken.
  const SlidingSyncStreamToken sliding(start.copy_and_replace(StreamKeyType::ROOM, RoomStreamToken(7)), 3);
  EXPECT_EQ(SlidingSyncStreamToken::from_string(sliding.to_string()), sliding);

  const ThreadSubscriptionsToken ts_tok(99);
  EXPECT_EQ(ts_tok.to_string(), "ts99");
  EXPECT_EQ(ThreadSubscriptionsToken::from_string("ts99"), ts_tok);
}

// ============================================================================
// 8. StateFilter (pcp/types/state.hpp)
// ============================================================================

TEST(StateFilterTest, SingletonsCanonicalizationAndFiltering) {
  using namespace pcp::types;

  EXPECT_TRUE(StateFilter::all().is_full());
  EXPECT_TRUE(StateFilter::all().has_wildcards());
  EXPECT_TRUE(static_cast<bool>(StateFilter::all()));

  EXPECT_TRUE(StateFilter::none().empty());
  EXPECT_FALSE(StateFilter::none().is_full());
  EXPECT_FALSE(StateFilter::none().has_wildcards());
  const auto max_none = StateFilter::none().max_entries_returned();
  ASSERT_TRUE(max_none.has_value());
  EXPECT_EQ(*max_none, std::size_t{0});

  EXPECT_FALSE(StateFilter::all_non_member().is_full());
  EXPECT_TRUE(StateFilter::all_non_member().contains("m.room.create", ""));
  EXPECT_FALSE(StateFilter::all_non_member().contains("m.room.member", "@alice:example.com"));

  // Проверка инварианта канонизации:
  // при include_others == true wildcard-записи удаляются; при false пустые множества удаляются.
  const StateFilter canon_true(
      {{"m.room.name", std::nullopt}, {"m.room.member", std::set<std::string>{}}}, true);
  EXPECT_FALSE(canon_true.types().contains("m.room.name"));
  EXPECT_TRUE(canon_true.types().contains("m.room.member"));

  const StateFilter canon_false(
      {{"m.room.name", std::set<std::string>{""}}, {"m.room.topic", std::set<std::string>{}}},
      false);
  EXPECT_TRUE(canon_false.types().contains("m.room.name"));
  EXPECT_FALSE(canon_false.types().contains("m.room.topic"));

  // Конкретный фильтр + wildcard.
  const StateFilter mixed = StateFilter::from_types({
      {std::string("m.room.create"), std::optional<std::string>("")},
      {std::string("m.room.member"), std::nullopt},
  });
  EXPECT_TRUE(mixed.has_wildcards());
  EXPECT_FALSE(mixed.max_entries_returned().has_value());
  EXPECT_EQ(mixed.concrete_types(), (std::vector<StateKey>{{"m.room.create", ""}}));
  EXPECT_EQ(mixed.wildcard_types(), (std::vector<std::string>{"m.room.member"}));

  // Фильтрация StateMap.
  const StateMap<std::string> room_state = {
      {{"m.room.create", ""}, "$ev_create"},
      {{"m.room.name", ""}, "$ev_name"},
      {{"m.room.member", "@alice:example.com"}, "$ev_alice"},
      {{"m.room.member", "@bob:example.com"}, "$ev_bob"},
  };
  const auto filtered = mixed.filter_state(room_state);
  EXPECT_EQ(filtered.size(), std::size_t{3});
  EXPECT_TRUE(filtered.contains({"m.room.create", ""}));
  EXPECT_TRUE(filtered.contains({"m.room.member", "@alice:example.com"}));
  EXPECT_FALSE(filtered.contains({"m.room.name", ""}));
}

TEST(StateFilterTest, LazyLoadSplitDifferenceSqlAndSerialization) {
  using namespace pcp::types;

  const auto ll_filter =
      StateFilter::from_lazy_load_member_list(StrCollection{"@alice:example.com"});
  EXPECT_TRUE(ll_filter.contains("m.room.create", ""));
  EXPECT_TRUE(ll_filter.contains("m.room.member", "@alice:example.com"));
  EXPECT_FALSE(ll_filter.contains("m.room.member", "@bob:example.com"));

  // Разделение на member_filter и non_member_filter.
  const auto [member_part, non_member_part] = ll_filter.get_member_split();
  EXPECT_TRUE(member_part.contains("m.room.member", "@alice:example.com"));
  EXPECT_FALSE(member_part.contains("m.room.create", ""));
  EXPECT_TRUE(non_member_part.contains("m.room.create", ""));
  // В upstream Synapse non_member_part сохраняет include_others=True (фильтр применяется к non-member карте).
  EXPECT_TRUE(non_member_part.is_full());
  EXPECT_TRUE(non_member_part.contains("m.room.member", "@alice:example.com"));

  // Аппроксимация разности множеств: all - all_non_member == только m.room.member.
  const auto diff = StateFilter::all().approx_difference(StateFilter::all_non_member());
  EXPECT_TRUE(diff.contains("m.room.member", "@anyone:example.com"));
  EXPECT_FALSE(diff.contains("m.room.name", ""));

  // SQL-условия для full, none и конкретного фильтра.
  const auto [sql_all, args_all] = StateFilter::all().make_sql_filter_clause();
  EXPECT_TRUE(sql_all.empty());
  EXPECT_TRUE(args_all.empty());

  const auto [sql_none, args_none] = StateFilter::none().make_sql_filter_clause();
  EXPECT_EQ(sql_none, "1 = 2");
  EXPECT_TRUE(args_none.empty());

  const auto concrete = StateFilter::from_types({
      {std::string("m.room.create"), std::optional<std::string>("")},
      {std::string("m.room.power_levels"), std::optional<std::string>("")},
  });
  const auto max_conc = concrete.max_entries_returned();
  ASSERT_TRUE(max_conc.has_value());
  EXPECT_EQ(*max_conc, std::size_t{2});
  const auto [sql_conc, args_conc] = concrete.make_sql_filter_clause();
  EXPECT_FALSE(sql_conc.empty());
  EXPECT_FALSE(args_conc.empty());

  // must_await_full_state: локальный участник не требует ожидания полного состояния, удалённый — требует.
  auto is_mine = [](std::string_view uid) { return uid.ends_with(":local.test"); };
  const auto local_member_only = StateFilter::from_types({
      {std::string("m.room.member"), std::optional<std::string>("@alice:local.test")},
  });
  const auto remote_member_only = StateFilter::from_types({
      {std::string("m.room.member"), std::optional<std::string>("@bob:remote.test")},
  });
  EXPECT_FALSE(local_member_only.must_await_full_state(is_mine));
  EXPECT_TRUE(remote_member_only.must_await_full_state(is_mine));

  // JSON roundtrip и std::hash.
  const pcp::Json j = ll_filter;
  const auto restored = StateFilter::from_json(j);
  EXPECT_EQ(restored, ll_filter);
  EXPECT_EQ(std::hash<StateFilter>{}(restored), std::hash<StateFilter>{}(ll_filter));
}

// ============================================================================
// 9. LruCache: вытеснение, инвалидация, вторичный индекс и TTL
// ============================================================================

TEST(LruCacheTest, BasicOperationsAndLruEvictionOrder) {
  using namespace pcp::util::caches;

  pcp::util::TestClock clock(1000.0, "test.local");
  LruCacheOptions<std::string, int> opts;
  opts.max_size = 3;
  opts.clock = &clock;
  opts.server_name = "test.local";
  opts.cache_name = "test_lru_eviction";
  opts.apply_cache_factor_from_config = false;

  LruCache<std::string, int> cache(opts);
  cache.set("k1", 10);
  cache.set("k2", 20);
  cache.set("k3", 30);
  EXPECT_EQ(cache.len(), std::size_t{3});
  EXPECT_TRUE(cache.contains("k1"));

  // Доступ к k1 перемещает его в голову LRU, поэтому k2 становится самым старым.
  const auto got_k1 = cache.get("k1");
  ASSERT_TRUE(got_k1.has_value());
  EXPECT_EQ(*got_k1, 10);
  // Доступ к k2 с update_last_access == false НЕ должен перемещать его в голову.
  const auto got_k2 = cache.get("k2", std::span<const InvalidationCallback>{}, true, false);
  ASSERT_TRUE(got_k2.has_value());
  EXPECT_EQ(*got_k2, 20);

  cache.set("k4", 40);
  EXPECT_EQ(cache.len(), std::size_t{3});
  EXPECT_FALSE(cache.contains("k2"));
  EXPECT_TRUE(cache.contains("k1"));
  EXPECT_TRUE(cache.contains("k3"));
  EXPECT_TRUE(cache.contains("k4"));

  EXPECT_EQ(cache.get_or("missing", -1), -1);
  EXPECT_THROW((void)cache.at("missing"), std::out_of_range);
  EXPECT_EQ(cache.setdefault("k1", 999), 10);
  EXPECT_EQ(cache.setdefault("k5", 50), 50);

  ASSERT_TRUE(cache.metrics() != nullptr);
  EXPECT_GE(cache.metrics()->hits(), std::int64_t{2});
  EXPECT_GE(cache.metrics()->misses(), std::int64_t{2});
  EXPECT_GE(cache.metrics()->evictions(EvictionReason::Size), std::int64_t{2});
}

TEST(LruCacheTest, WeightedSizeCallbackAndDynamicResize) {
  using namespace pcp::util::caches;

  pcp::util::TestClock clock(1000.0, "test.local");
  LruCacheOptions<std::string, std::vector<int>> opts;
  opts.max_size = 10;
  opts.clock = &clock;
  opts.server_name = "test.local";
  opts.size_callback = [](const std::vector<int>& v) { return v.size(); };
  opts.apply_cache_factor_from_config = false;

  LruCache<std::string, std::vector<int>> cache(opts);
  cache.set("a", {1, 2, 3, 4});        // вес 4
  cache.set("b", {5, 6, 7, 8});        // вес 4 -> всего 8
  EXPECT_EQ(cache.len(), std::size_t{8});

  // Добавление веса 4 (всего 12 > 10) вытесняет "a" (остаётся 8).
  cache.set("c", {9, 10, 11, 12});
  EXPECT_FALSE(cache.contains("a"));
  EXPECT_TRUE(cache.contains("b"));
  EXPECT_TRUE(cache.contains("c"));
  EXPECT_EQ(cache.len(), std::size_t{8});

  // Проверка set_cache_factor на кэше с включённым коэффициентом размера.
  LruCacheOptions<std::string, int> resizable_opts;
  resizable_opts.max_size = 10;
  resizable_opts.clock = &clock;
  resizable_opts.server_name = "test.local";
  resizable_opts.apply_cache_factor_from_config = true;

  LruCache<std::string, int> resizable(resizable_opts);
  resizable.set_cache_factor(1.0);
  EXPECT_EQ(resizable.max_size(), std::size_t{10});
  for (int i = 0; i < 8; ++i) {
    resizable.set("item_" + std::to_string(i), i);
  }
  EXPECT_EQ(resizable.len(), std::size_t{8});
  EXPECT_TRUE(resizable.set_cache_factor(0.5));
  EXPECT_EQ(resizable.max_size(), std::size_t{5});
  EXPECT_EQ(resizable.len(), std::size_t{5});
}

TEST(LruCacheTest, InvalidationCallbacksDeduplicationExtraIndexAndTtl) {
  using namespace pcp::util::caches;

  pcp::util::TestClock clock(1000.0, "test.local");
  LruCacheOptions<std::string, std::string> opts;
  opts.max_size = 10;
  opts.clock = &clock;
  opts.server_name = "test.local";
  opts.apply_cache_factor_from_config = false;
  opts.extra_index_cb = [](const std::string& /*key*/, const std::string& val) {
    return val;
  };

  LruCache<std::string, std::string> cache(opts);
  int cb_count = 0;
  const InvalidationCallback dedup_cb([&cb_count]() { ++cb_count; }, 777);

  cache.set("u1", "roomA", dedup_cb);
  // Повторная регистрация колбэка с тем же dedup_id должна дедуплицироваться.
  const auto got_u1 = cache.get("u1", dedup_cb);
  ASSERT_TRUE(got_u1.has_value());
  EXPECT_EQ(*got_u1, "roomA");

  // Запись того же значения не вызывает колбэк инвалидации.
  cache.set("u1", "roomA");
  EXPECT_EQ(cb_count, 0);

  // Изменение значения вызывает колбэк ровно один раз.
  cache.set("u1", "roomB");
  EXPECT_EQ(cb_count, 1);

  // Вторичный индекс: инвалидация всех ключей со значением "roomB".
  cache.set("u2", "roomB");
  cache.set("u3", "roomC");
  cache.invalidate_on_extra_index("roomB");
  EXPECT_FALSE(cache.contains("u1"));
  EXPECT_FALSE(cache.contains("u2"));
  EXPECT_TRUE(cache.contains("u3"));

  // pop и invalidate вызывают зарегистрированные колбэки.
  int pop_cb = 0;
  cache.set("u4", "roomD", InvalidationCallback([&pop_cb]() { ++pop_cb; }));
  const auto popped_u4 = cache.pop("u4");
  ASSERT_TRUE(popped_u4.has_value());
  EXPECT_EQ(*popped_u4, "roomD");
  EXPECT_EQ(pop_cb, 1);

  // Глобальное вытеснение по TTL через TestClock и expire_old_lru_entries.
  ScopedGlobalLruFlag guard(true);
  LruCacheOptions<std::string, int> ttl_opts;
  ttl_opts.max_size = 10;
  ttl_opts.clock = &clock;
  ttl_opts.server_name = "ttl.test";
  ttl_opts.apply_cache_factor_from_config = false;
  ttl_opts.prune_unread_entries = true;

  LruCache<std::string, int> ttl_cache(ttl_opts);
  ttl_cache.set("old_key", 1);
  clock.advance(50.0);
  ttl_cache.set("fresh_key", 2);
  clock.advance(20.0);

  // Порог устаревания 30 секунд: old_key (возраст 70 с) вытесняется, fresh_key (20 с) остаётся.
  const std::size_t expired = expire_old_lru_entries("ttl.test", clock, 30.0);
  EXPECT_GE(expired, std::size_t{1});
  EXPECT_FALSE(ttl_cache.contains("old_key"));
  EXPECT_TRUE(ttl_cache.contains("fresh_key"));
}

// ============================================================================
// 10. StreamChangeCache (pcp/util/caches/stream_change_cache.hpp)
// ============================================================================

TEST(StreamChangeCacheTest, EntityChangeTrackingAndQueries) {
  using namespace pcp::util::caches;

  StreamChangeCache cache("rooms_stream_test", "test.local", /*current_stream_pos=*/100, /*max_size=*/10);
  cache.set_cache_factor(1.0);
  EXPECT_EQ(cache.earliest_known_position(), 100LL);

  // Позиции до earliest_known всегда считаются потенциально изменёнными.
  EXPECT_TRUE(cache.has_entity_changed("!r1:s", 99));
  EXPECT_FALSE(cache.has_entity_changed("!r1:s", 100));
  EXPECT_FALSE(cache.has_any_entity_changed(100));

  cache.entity_has_changed("!r1:s", 105);
  cache.entity_has_changed("!r2:s", 110);
  cache.entity_has_changed("!r1:s", 115);

  EXPECT_TRUE(cache.has_entity_changed("!r1:s", 105));
  EXPECT_FALSE(cache.has_entity_changed("!r1:s", 115));
  EXPECT_TRUE(cache.has_entity_changed("!r2:s", 105));
  EXPECT_FALSE(cache.has_entity_changed("!r2:s", 110));
  EXPECT_FALSE(cache.has_entity_changed("!r3:s", 100));
  EXPECT_TRUE(cache.has_any_entity_changed(114));
  EXPECT_FALSE(cache.has_any_entity_changed(115));

  const auto max_r1 = cache.get_max_pos_of_last_change("!r1:s");
  ASSERT_TRUE(max_r1.has_value());
  EXPECT_EQ(*max_r1, 115LL);
  const auto max_r2 = cache.get_max_pos_of_last_change("!r2:s");
  ASSERT_TRUE(max_r2.has_value());
  EXPECT_EQ(*max_r2, 110LL);

  const auto changed_subset = cache.get_entities_changed(
      std::vector<std::string>{"!r1:s", "!r2:s", "!r3:s"}, 108);
  EXPECT_EQ(changed_subset, (std::unordered_set<std::string>{"!r1:s", "!r2:s"}));

  // get_all_entities_changed при попадании и промахе.
  const auto all_hit = cache.get_all_entities_changed(105);
  ASSERT_TRUE(all_hit.hit());
  EXPECT_EQ(all_hit.entities(), (std::vector<std::string>{"!r2:s", "!r1:s"}));

  const auto all_miss = cache.get_all_entities_changed(50);
  EXPECT_FALSE(all_miss.hit());
  EXPECT_THROW((void)all_miss.entities(), std::logic_error);
}

TEST(StreamChangeCacheTest, EvictionAdvancesEarliestPositionAndAllEntitiesChanged) {
  using namespace pcp::util::caches;

  StreamChangeCache cache("evict_stream_test", "test.local", 10, 2);
  cache.set_cache_factor(1.0);

  cache.entity_has_changed("!r1:s", 11);
  cache.entity_has_changed("!r2:s", 12);
  EXPECT_EQ(cache.size(), std::size_t{2});
  EXPECT_EQ(cache.earliest_known_position(), 10LL);

  // Добавление третьего элемента при max_size == 2 вытесняет самую старую позицию (11).
  cache.entity_has_changed("!r3:s", 13);
  EXPECT_LE(cache.size(), std::size_t{2});
  EXPECT_GE(cache.earliest_known_position(), 11LL);
  EXPECT_TRUE(cache.has_entity_changed("!unknown:s", 10));
  EXPECT_FALSE(cache.has_entity_changed("!unknown:s", 11));

  // all_entities_changed очищает кэш и переносит earliest_known_position вперёд.
  cache.all_entities_changed(50);
  EXPECT_EQ(cache.size(), std::size_t{0});
  EXPECT_EQ(cache.earliest_known_position(), 50LL);
  EXPECT_TRUE(cache.has_entity_changed("!r3:s", 49));
  EXPECT_FALSE(cache.has_entity_changed("!r3:s", 50));
}

// ============================================================================
// 11. TestClock, таймеры, LoopingCall и VirtualTime (pcp/util/clock.hpp)
// ============================================================================

TEST(TestClockTest, DelayedCallsOrderCancelDelayAndReset) {
  using namespace pcp::util;

  std::vector<std::string> log;
  TestClock clock(100.0, "clock.test");
  EXPECT_DOUBLE_EQ(clock.time(), 100.0);
  EXPECT_EQ(clock.time_msec(), 100000LL);

  auto c_late = clock.call_later(10.0, [&]() { log.push_back("late"); });
  auto c_early = clock.call_later(2.0, [&]() { log.push_back("early"); });
  auto c_cancel = clock.call_later(5.0, [&]() { log.push_back("cancelled"); });
  auto c_reset = clock.call_later(4.0, [&]() { log.push_back("reset"); });

  EXPECT_EQ(clock.pending_calls(), std::size_t{4});
  EXPECT_TRUE(c_cancel->active());
  c_cancel->cancel();
  EXPECT_FALSE(c_cancel->active());
  EXPECT_THROW(c_cancel->cancel(), std::logic_error);

  // Переносим c_reset на 15 секунд от текущего времени (t = 115), а c_early задерживаем на +1 с (t = 103).
  c_reset->reset(15.0);
  c_early->delay(1.0);
  EXPECT_DOUBLE_EQ(c_early->get_time(), 103.0);
  EXPECT_EQ(c_reset->get_time_msec(), 115000LL);

  EXPECT_EQ(clock.advance(2.5), std::size_t{0});
  EXPECT_TRUE(log.empty());

  EXPECT_EQ(clock.advance(1.0), std::size_t{1});
  EXPECT_EQ(log, (std::vector<std::string>{"early"}));

  EXPECT_EQ(clock.advance_to(120.0), std::size_t{2});
  EXPECT_EQ(log, (std::vector<std::string>{"early", "late", "reset"}));
  EXPECT_EQ(clock.pending_calls(), std::size_t{0});
}

TEST(TestClockTest, LoopingCallAndErrorHandling) {
  using namespace pcp::util;

  int ticks = 0;
  int now_ticks = 0;
  int err_count = 0;
  TestClock clock = TestClock::from_msec(10000, "loop.test");
  auto lc = clock.looping_call([&]() { ++ticks; }, 5.0);
  EXPECT_TRUE(lc->running());
  EXPECT_EQ(ticks, 0);

  clock.advance(16.0);
  EXPECT_EQ(ticks, 3);
  EXPECT_EQ(lc->run_count(), std::uint64_t{3});

  lc->stop();
  EXPECT_FALSE(lc->running());
  clock.advance(20.0);
  EXPECT_EQ(ticks, 3);

  // looping_call_now выполняется немедленно, а исключения перехватываются error_callback.
  auto lc_now = clock.looping_call_now(
      [&]() {
        ++now_ticks;
        if (now_ticks == 2) {
          throw std::runtime_error("boom");
        }
      },
      2.0,
      [&](std::exception_ptr ep) {
        if (ep) {
          ++err_count;
        }
      });
  EXPECT_EQ(now_ticks, 1);
  clock.advance(2.5);
  EXPECT_EQ(now_ticks, 2);
  EXPECT_EQ(err_count, 1);
  EXPECT_FALSE(lc_now->running());
  lc_now->stop();
}

TEST(TestClockTest, SleepAsyncSystemTriggersAndVirtualTime) {
  using namespace pcp::util;

  // Объявляем phases до clock, чтобы гарантировать корректный порядок разрушения.
  std::vector<std::string> phases;
  TestClock clock(50.0, "sys.test");
  auto fut = clock.sleep_async(3.0);
  EXPECT_EQ(fut.wait_for(std::chrono::milliseconds(0)), std::future_status::timeout);
  clock.advance(3.0);
  EXPECT_EQ(fut.wait_for(std::chrono::milliseconds(0)), std::future_status::ready);
  fut.get();

  // Системные триггеры выполняются в порядке before -> during -> after.
  clock.add_system_event_trigger("after", "custom_event", [&]() { phases.push_back("after"); });
  const auto removed_id =
      clock.add_system_event_trigger("during", "custom_event", [&]() { phases.push_back("removed"); });
  clock.add_system_event_trigger("before", "custom_event", [&]() { phases.push_back("before"); });
  clock.add_system_event_trigger("during", "custom_event", [&]() { phases.push_back("during"); });
  EXPECT_TRUE(clock.remove_system_event_trigger(removed_id));

  clock.fire_system_event("custom_event");
  EXPECT_EQ(phases, (std::vector<std::string>{"before", "during", "after"}));

  // VirtualTime: разделяемое состояние между копиями.
  VirtualTime vt(1000);
  VirtualTime vt_copy = vt;
  vt.advance_millis(250);
  EXPECT_EQ(vt_copy.now_millis(), 1250LL);
  EXPECT_DOUBLE_EQ(vt_copy.now_secs(), 1.25);
  vt.set_millis(5000);
  EXPECT_EQ(vt_copy.now_millis(), 5000LL);
}

// ============================================================================
// 12. Macaroons: подпись, проверка, V1/V2 сериализация, expiry и генератор
// ============================================================================

TEST(MacaroonsTest, SignVerifyV1V2AndTamperDetection) {
  using namespace pcp::util;

  const std::string secret = "super-secret-macaroon-key";
  Macaroon m("example.com", "key-id-1", secret, MacaroonVersion::V1);
  m.add_first_party_caveat("user_id = @alice:example.com");
  m.add_first_party_caveat("action = read");
  EXPECT_EQ(m.signature().size(), std::size_t{64});

  // Сериализация и десериализация V1 и V2 (Base64 и бинарный формат).
  const std::string s_v1 = m.serialize(MacaroonVersion::V1);
  const std::string s_v2 = m.serialize(MacaroonVersion::V2);
  EXPECT_NE(s_v1, s_v2);

  const Macaroon d_v1 = Macaroon::deserialize(s_v1);
  const Macaroon d_v2 = Macaroon::deserialize(s_v2);
  EXPECT_EQ(d_v1.location(), "example.com");
  EXPECT_EQ(d_v1.identifier(), "key-id-1");
  EXPECT_EQ(d_v1.caveats(), m.caveats());
  EXPECT_EQ(d_v1.signature(), m.signature());
  EXPECT_EQ(d_v2.caveats(), m.caveats());
  EXPECT_EQ(d_v2.signature(), m.signature());

  Verifier v;
  v.satisfy_exact("user_id = @alice:example.com");
  v.satisfy_exact("action = read");
  EXPECT_TRUE(v.verify(d_v1, secret));
  EXPECT_TRUE(v.verify(d_v2, secret));

  // Неверный ключ или неудовлетворённый caveat приводят к отказу проверки.
  EXPECT_THROW((void)v.verify(d_v1, "wrong-secret"), MacaroonVerificationFailedException);

  Verifier incomplete;
  incomplete.satisfy_exact("user_id = @alice:example.com");
  EXPECT_THROW((void)incomplete.verify(d_v1, secret), MacaroonVerificationFailedException);

  // Подмена байтов в сериализованном макаруне.
  auto tampered_bin = m.serialize_binary(MacaroonVersion::V2);
  tampered_bin.back() ^= 0xFFU;
  const auto tampered = Macaroon::deserialize_binary(tampered_bin);
  EXPECT_THROW((void)v.verify(tampered, secret), MacaroonVerificationFailedException);
}

TEST(MacaroonsTest, ThirdPartyCaveatDischargeAndExpiryHelpers) {
  using namespace pcp::util;

  const std::string root_key = "root-secret";
  const std::string caveat_key = "third-party-secret";

  Macaroon root("homeserver.example", "root-id", root_key, MacaroonVersion::V2);
  root.add_third_party_caveat("auth.example", caveat_key, "tp-cid-1");

  Macaroon discharge("auth.example", "tp-cid-1", caveat_key, MacaroonVersion::V2);
  discharge.add_first_party_caveat(gen_caveat_time(20000));
  const Macaroon bound = root.prepare_for_request(discharge);

  std::int64_t current_ms = 15000;
  Verifier verifier;
  satisfy_expiry(verifier, [&]() { return current_ms; });

  // Успешная проверка при current_ms < expiry_ms с привязанным discharge.
  EXPECT_TRUE(verifier.verify(root, root_key, {bound}));

  // Без discharge или с непривязанным discharge проверка падает.
  EXPECT_THROW((void)verifier.verify(root, root_key, {}), MacaroonVerificationFailedException);
  EXPECT_THROW((void)verifier.verify(root, root_key, {discharge}),
               MacaroonVerificationFailedException);

  // После истечения срока действия (current_ms >= 20000) проверка падает.
  current_ms = 20000;
  EXPECT_THROW((void)verifier.verify(root, root_key, {bound}),
               MacaroonVerificationFailedException);

  // Проверка get_value_from_macaroon и обнаружения конфликтующих caveats.
  Macaroon m("example.com", "id", root_key);
  m.add_first_party_caveat(gen_caveat_user_id("@alice:example.com"));
  EXPECT_EQ(get_value_from_macaroon(m, "user_id"), "@alice:example.com");
  m.add_first_party_caveat(gen_caveat_user_id("@bob:example.com"));
  EXPECT_THROW((void)get_value_from_macaroon(m, "user_id"),
               MacaroonVerificationFailedException);
}

TEST(MacaroonsTest, MacaroonGeneratorTokensAndExpiryWithTestClock) {
  using namespace pcp::util;

  TestClock clock(1000.0, "example.com");
  MacaroonGenerator gen(clock, "example.com", "macaroon-generator-secret");

  // Access-токен со сроком действия 60 секунд.
  const std::string access_tok = gen.generate_access_token(
      "@alice:example.com", {}, std::int64_t{60000});
  EXPECT_EQ(gen.verify_access_token(access_tok), "@alice:example.com");
  const auto details = gen.verify_access_token_details(access_tok);
  EXPECT_EQ(details.user_id, "@alice:example.com");
  EXPECT_FALSE(details.is_guest);
  ASSERT_TRUE(details.expiry_ms.has_value());
  EXPECT_EQ(*details.expiry_ms, 1060000LL);

  // После истечения TTL токен отклоняется.
  clock.advance(61.0);
  EXPECT_THROW((void)gen.verify_access_token(access_tok),
               MacaroonVerificationFailedException);

  // Гостевой токен: принимается verify_guest_token и отклоняется при allow_guest == false.
  const std::string guest_tok = gen.generate_guest_access_token("@1001:example.com");
  EXPECT_EQ(gen.verify_guest_token(guest_tok), "@1001:example.com");
  EXPECT_EQ(gen.verify_access_token(guest_tok, true), "@1001:example.com");
  EXPECT_THROW((void)gen.verify_access_token(guest_tok, false),
               MacaroonVerificationFailedException);

  // Краткоживущий токен входа (login_token).
  const std::string login_tok =
      gen.generate_short_term_login_token("@alice:example.com", 5000);
  EXPECT_EQ(gen.verify_short_term_login_token(login_tok), "@alice:example.com");
  clock.advance(6.0);
  EXPECT_THROW((void)gen.verify_short_term_login_token(login_tok),
               MacaroonVerificationFailedException);

  // Токен отписки delete_pusher.
  const std::string pusher_tok =
      gen.generate_delete_pusher_token("@alice:example.com", "m.email", "alice@example.org");
  EXPECT_EQ(
      gen.verify_delete_pusher_token(pusher_tok, "m.email", "alice@example.org"),
      "@alice:example.com");
  EXPECT_THROW(
      (void)gen.verify_delete_pusher_token(pusher_tok, "m.email", "other@example.org"),
      MacaroonVerificationFailedException);

  // Регистрационный токен и OIDC-сессия.
  const std::string reg_tok = gen.generate_registration_token("@newuser:example.com", 10000);
  EXPECT_EQ(gen.verify_registration_token(reg_tok), "@newuser:example.com");

  const OidcSessionData oidc_data{
      .idp_id = "oidc-keycloak",
      .nonce = "nonce-123",
      .client_redirect_url = "https://client.example/cb",
      .ui_auth_session_id = "uiaa-77",
      .code_verifier = "pkce-verifier-xyz",
  };
  const std::string oidc_tok = gen.generate_oidc_session_token("state-abc", oidc_data, 30000);
  EXPECT_EQ(gen.verify_oidc_session_token(oidc_tok, "state-abc"), oidc_data);
  EXPECT_THROW((void)gen.verify_oidc_session_token(oidc_tok, "wrong-state"),
               MacaroonVerificationFailedException);
}

// ============================================================================
// 13. Ratelimiter: leaky-bucket burst, пополнение, переопределения
// ============================================================================

TEST(RatelimiterTest, SettingsParsingAndLeakyBucketBurstRefill) {
  using namespace pcp::api;

  const pcp::Json cfg_json = {
      {"rc_message", {{"per_second", 0.5}, {"burst_count", 3}}},
  };
  const auto settings = RatelimitSettings::parse(cfg_json, "rc_message");
  EXPECT_DOUBLE_EQ(settings.per_second, 0.5);
  EXPECT_EQ(settings.burst_count, 3LL);
  EXPECT_EQ(settings.to_json().at("burst_count"), 3);

  const auto fallback = RatelimitSettings::parse(cfg_json, "rc_missing", 0.25, 5);
  EXPECT_DOUBLE_EQ(fallback.per_second, 0.25);
  EXPECT_EQ(fallback.burst_count, 5LL);

  // TestClock объявляется раньше Ratelimiter для корректного порядка разрушения LoopingCall.
  pcp::util::TestClock clock(1000.0, "rl.test");
  Ratelimiter limiter(nullptr, clock, settings);

  // Первые 3 действия (burst_count == 3) проходят мгновенно.
  // На 3-м действии корзина заполняется полностью, и time_allowed указывает время следующей квоты (+2.0 с).
  for (int i = 0; i < 3; ++i) {
    const auto [allowed, time_allowed] = limiter.can_do_action("user_key");
    EXPECT_TRUE(allowed) << "Action #" << i << " should be allowed";
    if (i < 2) {
      EXPECT_LE(time_allowed, clock.time());
    } else {
      EXPECT_DOUBLE_EQ(time_allowed, clock.time() + 2.0);
    }
  }

  // Четвёртое действие превышает burst и отклоняется с HTTP 429 LimitExceededError.
  {
    const auto [allowed, time_allowed] = limiter.can_do_action("user_key", std::nullopt, std::nullopt, false);
    EXPECT_FALSE(allowed);
    EXPECT_GT(time_allowed, clock.time());
  }
  try {
    limiter.ratelimit("user_key");
    FAIL() << "Expected LimitExceededError on 4th burst action";
  } catch (const LimitExceededError& ex) {
    EXPECT_EQ(ex.code, HttpStatus::TOO_MANY_REQUESTS);
    EXPECT_EQ(ex.errcode, Codes::LIMIT_EXCEEDED);
    ASSERT_TRUE(ex.retry_after_ms.has_value());
    EXPECT_GT(*ex.retry_after_ms, 0LL);
  }

  // При per_second == 0.5 один токен освобождается через 2.0 секунды.
  clock.advance(2.0);
  EXPECT_TRUE(limiter.can_do_action("user_key").first);
  EXPECT_FALSE(limiter.can_do_action("user_key").first);

  // Через 10 секунд корзина полностью опустошается — снова доступен полный burst 3.
  clock.advance(10.0);
  for (int i = 0; i < 3; ++i) {
    EXPECT_TRUE(limiter.can_do_action("user_key").first);
  }
  EXPECT_FALSE(limiter.can_do_action("user_key").first);

  // Возврат квоты через отрицательный record_action освобождает слот.
  limiter.record_action("user_key", -1);
  EXPECT_TRUE(limiter.can_do_action("user_key").first);
}

TEST(RatelimiterTest, StoreOverridesAppServiceExemptionAndRequestRatelimiter) {
  using namespace pcp::api;

  MockRatelimitStore store;
  store.user_overrides["@vip:example.com"] = UserRatelimitOverride{0.0, 0};
  store.appservices_by_id["bridge_1"] = RatelimitAppServiceInfo{"bridge_1", false};

  pcp::util::TestClock clock(2000.0, "rl.test");
  const RatelimitSettings msg_cfg{.key = "rc_message", .per_second = 0.1, .burst_count = 1};
  const RatelimitSettings redaction_cfg{.key = "rc_admin_redaction", .per_second = 10.0, .burst_count = 5};

  RequestRatelimiter req_limiter(&store, clock, msg_cfg, redaction_cfg);

  // Пользователь с messages_per_second == 0 освобождён от лимита.
  const RatelimitRequester vip{
      .user_id = "@vip:example.com",
      .authenticated_entity = "@vip:example.com",
      .app_service_id = std::nullopt,
  };
  for (int i = 0; i < 5; ++i) {
    EXPECT_NO_THROW(req_limiter.ratelimit(vip));
  }

  // Пользователь не-ограничиваемого AppService освобождён от лимита.
  const RatelimitRequester bridge_user{
      .user_id = "@ghost:example.com",
      .authenticated_entity = "@ghost:example.com",
      .app_service_id = std::string("bridge_1"),
  };
  for (int i = 0; i < 5; ++i) {
    EXPECT_NO_THROW(req_limiter.ratelimit(bridge_user));
  }

  // Обычный пользователь ограничен rc_message (burst 1), но для админских редакций имеет burst 5.
  const RatelimitRequester normal{
      .user_id = "@norm:example.com",
      .authenticated_entity = "@norm:example.com",
      .app_service_id = std::nullopt,
  };
  EXPECT_NO_THROW(req_limiter.ratelimit(normal));
  EXPECT_THROW(req_limiter.ratelimit(normal), LimitExceededError);

  for (int i = 0; i < 5; ++i) {
    EXPECT_NO_THROW(req_limiter.ratelimit(normal, true, /*is_admin_redaction=*/true));
  }
  EXPECT_THROW(req_limiter.ratelimit(normal, true, /*is_admin_redaction=*/true), LimitExceededError);
}

// ============================================================================
// 14. Фильтрация событий и комнат (pcp/api/filtering.hpp)
// ============================================================================

TEST(FilteringTest, WildcardsValidatorsAndSchemaValidation) {
  using namespace pcp::api;

  EXPECT_TRUE(matches_wildcard("m.room.message", "m.room.*"));
  EXPECT_TRUE(matches_wildcard("m.room.message", "m.room.message"));
  EXPECT_FALSE(matches_wildcard("m.reaction", "m.room.*"));
  EXPECT_FALSE(matches_wildcard(std::optional<std::string>{}, "*"));

  EXPECT_TRUE(matrix_user_id_validator("@alice:example.com"));
  EXPECT_FALSE(matrix_user_id_validator("alice:example.com"));
  EXPECT_TRUE(matrix_room_id_validator("!abc:example.com"));
  EXPECT_TRUE(matrix_room_id_validator("!" + pcp::util::sha256_and_url_safe_base64("v12-room")));
  EXPECT_FALSE(matrix_room_id_validator("#alias:example.com"));

  const pcp::Json valid_filter = {
      {"event_format", "client"},
      {"room",
       {{"rooms", pcp::Json::array({"!r1:example.com"})},
        {"timeline",
         {{"limit", 20},
          {"types", pcp::Json::array({"m.room.*"})},
          {"not_senders", pcp::Json::array({"@spammer:example.com"})}}}}},
  };
  EXPECT_NO_THROW(check_valid_filter(valid_filter));

  const pcp::Json invalid_sender_filter = {
      {"room", {{"timeline", {{"senders", pcp::Json::array({"not_a_user_id"})}}}}},
  };
  EXPECT_THROW(check_valid_filter(invalid_sender_filter), SynapseError);

  const pcp::Json invalid_format_filter = {{"event_format", "xml"}};
  EXPECT_THROW(check_valid_filter(invalid_format_filter), SynapseError);
}

TEST(FilteringTest, EventFilterMatchingTypesSendersUrlLabelsAndRelations) {
  using namespace pcp::api;

  // Фильтр с типами (wildcard + not_types), отправителями, contains_url, MSC2326 labels и MSC3874 rel_types.
  FilteringOptions opts;
  opts.msc3874_enabled = true;

  const pcp::Json fjson = {
      {"types", pcp::Json::array({"m.room.*"})},
      {"not_types", pcp::Json::array({"m.room.member"})},
      {"not_senders", pcp::Json::array({"@bot:example.com"})},
      {"contains_url", true},
      {"org.matrix.labels", pcp::Json::array({"important"})},
      {"org.matrix.msc3874.rel_types", pcp::Json::array({"m.thread"})},
  };
  const Filter filter(fjson, nullptr, opts);

  auto make_ev = [](std::string type,
                    std::string sender,
                    pcp::Json content) -> FilterableEvent {
    FilterableEvent ev;
    ev.event_id = "$ev1";
    ev.type = std::move(type);
    ev.sender = std::move(sender);
    ev.room_id = "!r1:example.com";
    ev.content = std::move(content);
    ev.is_room_event = true;
    return ev;
  };

  const pcp::Json matching_content = {
      {"body", "photo"},
      {"url", "mxc://example.com/img1"},
      {"org.matrix.labels", pcp::Json::array({"important"})},
      {"m.relates_to", {{"rel_type", "m.thread"}, {"event_id", "$root"}}},
  };
  EXPECT_TRUE(filter.check_event_matches(make_ev("m.room.message", "@alice:example.com", matching_content)));

  // Исключено через not_types даже несмотря на совпадение с m.room.*.
  EXPECT_FALSE(filter.check_event_matches(make_ev("m.room.member", "@alice:example.com", matching_content)));
  // Исключено через not_senders.
  EXPECT_FALSE(filter.check_event_matches(make_ev("m.room.message", "@bot:example.com", matching_content)));

  // Отсутствует url -> не проходит contains_url == true.
  pcp::Json no_url = matching_content;
  no_url.erase("url");
  EXPECT_FALSE(filter.check_event_matches(make_ev("m.room.message", "@alice:example.com", no_url)));

  // Другая метка -> не проходит org.matrix.labels.
  pcp::Json other_label = matching_content;
  other_label["org.matrix.labels"] = pcp::Json::array({"noise"});
  EXPECT_FALSE(filter.check_event_matches(make_ev("m.room.message", "@alice:example.com", other_label)));

  // Другой rel_type -> не проходит MSC3874 rel_types.
  pcp::Json other_rel = matching_content;
  other_rel["m.relates_to"]["rel_type"] = "m.replace";
  EXPECT_FALSE(filter.check_event_matches(make_ev("m.room.message", "@alice:example.com", other_rel)));

  // Проверка фильтрации MSC3440 related_by_senders через FilteringStoreInterface.
  MockFilteringStore store;
  store.events_with_matching_relations.insert("$ev_parent");
  const Filter rel_filter(
      pcp::Json{{"related_by_senders", pcp::Json::array({"@bob:example.com"})}},
      &store);
  FilterableEvent ev_match;
  ev_match.event_id = "$ev_parent";
  ev_match.type = "m.room.message";
  ev_match.sender = "@alice:example.com";
  ev_match.room_id = "!r1:example.com";

  FilterableEvent ev_nomatch = ev_match;
  ev_nomatch.event_id = "$ev_other";

  const auto filtered = rel_filter.filter_events(std::vector<FilterableEvent>{ev_match, ev_nomatch});
  ASSERT_EQ(filtered.size(), std::size_t{1});
  ASSERT_TRUE(filtered[0].event_id.has_value());
  EXPECT_EQ(*filtered[0].event_id, "$ev_parent");

  // Сервис Filtering: сохранение и загрузка фильтра пользователя.
  Filtering service(&store);
  const std::int64_t fid = service.add_user_filter(
      "@alice:example.com", pcp::Json{{"room", {{"include_leave", true}}}});
  const auto loaded_fc = service.get_user_filter("@alice:example.com", fid);
  EXPECT_TRUE(loaded_fc.include_leave());
}

TEST(FilteringTest, FilterCollectionAndEventVisibleToServer) {
  using namespace pcp::api;

  const pcp::Json fc_json = {
      {"event_fields", pcp::Json::array({"type", "content.body"})},
      {"presence", {{"not_senders", pcp::Json::array({"@hidden:example.com"})}}},
      {"room",
       {{"rooms", pcp::Json::array({"!r1:example.com", "!r2:example.com"})},
        {"not_rooms", pcp::Json::array({"!r2:example.com"})},
        {"state", {{"lazy_load_members", true}}},
        {"timeline", {{"limit", 15}, {"types", pcp::Json::array({"m.room.message"})}}}}},
  };
  const FilterCollection fc(fc_json);
  EXPECT_EQ(fc.timeline_limit(), 15LL);
  EXPECT_TRUE(fc.lazy_load_members());
  EXPECT_EQ(
      fc.filter_rooms(std::vector<std::string>{"!r1:example.com", "!r2:example.com", "!r3:example.com"}),
      (std::unordered_set<std::string>{"!r1:example.com"}));

  // Проекция event_fields оставляет только запрошенные поля.
  const pcp::Json full_event = {
      {"type", "m.room.message"},
      {"sender", "@alice:example.com"},
      {"content", {{"body", "hello"}, {"msgtype", "m.text"}}},
  };
  const pcp::Json projected = fc.apply_event_fields(full_event);
  EXPECT_EQ(projected.at("type"), "m.room.message");
  EXPECT_EQ(projected.at("content").at("body"), "hello");
  EXPECT_FALSE(projected.contains("sender"));
  EXPECT_FALSE(projected.at("content").contains("msgtype"));

  // Фильтрация присутствия (UserPresenceState).
  UserPresenceState p_visible = UserPresenceState::default_state("@alice:example.com");
  p_visible.state = std::string(PresenceState::ONLINE);
  UserPresenceState p_hidden = UserPresenceState::default_state("@hidden:example.com");
  p_hidden.state = std::string(PresenceState::ONLINE);
  const auto visible_presence = fc.filter_presence({p_visible, p_hidden});
  ASSERT_EQ(visible_presence.size(), std::size_t{1});
  EXPECT_EQ(visible_presence[0].user_id, "@alice:example.com");

  // Видимость событий для удалённого сервера (rust/src/events/filter.rs).
  const std::unordered_map<std::string, bool> no_erased;
  const std::vector<std::pair<std::string, std::string>> remote_joined = {
      {"@bob:remote.org", std::string(Membership::JOIN)},
  };
  const std::vector<std::pair<std::string, std::string>> remote_invited = {
      {"@bob:remote.org", std::string(Membership::INVITE)},
  };
  const std::vector<std::pair<std::string, std::string>> remote_left = {
      {"@bob:remote.org", std::string(Membership::LEAVE)},
  };

  EXPECT_TRUE(event_visible_to_server(
      "@alice:local.org", "remote.org", HistoryVisibility::WORLD_READABLE, false, no_erased, false, {}));
  EXPECT_TRUE(event_visible_to_server(
      "@alice:local.org", "remote.org", HistoryVisibility::SHARED, false, no_erased, false, {}));
  EXPECT_TRUE(event_visible_to_server(
      "@alice:local.org", "remote.org", HistoryVisibility::JOINED, false, no_erased, false, remote_joined));
  EXPECT_FALSE(event_visible_to_server(
      "@alice:local.org", "remote.org", HistoryVisibility::JOINED, false, no_erased, false, remote_invited));
  EXPECT_TRUE(event_visible_to_server(
      "@alice:local.org", "remote.org", HistoryVisibility::INVITED, false, no_erased, false, remote_invited));
  EXPECT_FALSE(event_visible_to_server(
      "@alice:local.org", "remote.org", HistoryVisibility::INVITED, false, no_erased, false, remote_left));
  // Событие от стёртого пользователя скрыто.
  const std::unordered_map<std::string, bool> erased_alice = {{"@alice:local.org", true}};
  EXPECT_FALSE(event_visible_to_server(
      "@alice:local.org", "remote.org", HistoryVisibility::SHARED, false, erased_alice, false, remote_joined));
}

// ============================================================================
// 15. Конфигурация HomeServerConfig: загрузка YAML, валидация, генерация
// ============================================================================

TEST(HomeServerConfigTest, SectionCountAndCanonicalOrder) {
  using namespace pcp::config;

  EXPECT_EQ(HomeServerConfig::section_names().size(), std::size_t{48});
  EXPECT_EQ(HomeServerConfig::section_names().front(), "modules");
  EXPECT_EQ(HomeServerConfig::section_names().back(), "mas");

  HomeServerConfig cfg;
  EXPECT_EQ(cfg.sections().size(), std::size_t{48});
  EXPECT_TRUE(cfg.has_section("server"));
  EXPECT_TRUE(cfg.has_section("database"));
  EXPECT_TRUE(cfg.has_section("key"));
  EXPECT_TRUE(cfg.has_section("mas"));
}

TEST(HomeServerConfigTest, LoadFromYamlIntrospectionAndValidationErrors) {
  using namespace pcp::config;

  const SigningKey generated_key = generate_signing_key("a_utest");
  const std::string yaml =
      "server_name: \"matrix.unit.test\"\n"
      "report_stats: false\n"
      "public_baseurl: \"https://matrix.unit.test/\"\n"
      "signing_key: \"" + generated_key.format_line() + "\"\n"
      "macaroon_secret_key: \"unit-test-macaroon-secret\"\n"
      "suppress_key_server_warning: true\n"
      "enable_registration: true\n"
      "enable_registration_without_verification: true\n"
      "default_room_version: \"12\"\n"
      "database:\n"
      "  name: sqlite3\n"
      "  args:\n"
      "    database: \":memory:\"\n"
      "listeners:\n"
      "  - port: 8008\n"
      "    tls: false\n"
      "    type: http\n"
      "    x_forwarded: true\n"
      "    resources:\n"
      "      - names: [client, federation]\n"
      "        compress: false\n";

  const auto cfg = HomeServerConfig::from_yaml(yaml);
  ASSERT_NE(cfg, nullptr);
  EXPECT_EQ(cfg->server_name, "matrix.unit.test");
  EXPECT_EQ(cfg->server.server_name, "matrix.unit.test");
  EXPECT_EQ(cfg->server.public_baseurl, "https://matrix.unit.test/");
  EXPECT_FALSE(cfg->report_stats);
  EXPECT_EQ(cfg->server.default_room_version, pcp::api::RoomVersions::V12);
  EXPECT_TRUE(cfg->registration.enable_registration);
  EXPECT_TRUE(cfg->registration.enable_registration_without_verification);
  ASSERT_EQ(cfg->key.signing_key.size(), std::size_t{1});
  EXPECT_EQ(cfg->key.signing_key[0].key_id(), generated_key.key_id());
  EXPECT_EQ(cfg->key.macaroon_secret_key_string(), "unit-test-macaroon-secret");
  EXPECT_TRUE(cfg->database.get_single_database().is_sqlite());
  ASSERT_EQ(cfg->server.listeners.size(), std::size_t{1});
  EXPECT_FALSE(cfg->server.has_tls_listener());

  // Интроспекция через to_json, to_rust_config и read_config_key.
  const auto rust_cfg = cfg->to_rust_config();
  EXPECT_EQ(rust_cfg.server.public_baseurl, "https://matrix.unit.test/");

  const pcp::Json cfg_json = cfg->to_json();
  EXPECT_EQ(cfg_json.at("server").at("server_name").get<std::string>(), "matrix.unit.test");
  const auto key_val = cfg->read_config_key("server.server_name");
  ASSERT_TRUE(key_val.has_value());
  EXPECT_EQ(*key_val, pcp::Json("matrix.unit.test"));
  const auto key_str = cfg->read_config_key_string("server.server_name");
  ASSERT_TRUE(key_str.has_value());
  EXPECT_EQ(*key_str, "matrix.unit.test");
  EXPECT_FALSE(cfg->read_config_key("server.nonexistent_field").has_value());

  // Отсутствие обязательных ключей server_name / report_stats вызывает ConfigError.
  EXPECT_THROW((void)HomeServerConfig::from_yaml("report_stats: false\n"), ConfigError);
  EXPECT_THROW((void)HomeServerConfig::from_yaml("server_name: \"a.test\"\n"), ConfigError);

  // Открытая регистрация без верификации и без enable_registration_without_verification запрещена.
  const std::string unsafe_reg_yaml =
      "server_name: \"unsafe.unit.test\"\n"
      "report_stats: false\n"
      "signing_key: \"" + generated_key.format_line() + "\"\n"
      "suppress_key_server_warning: true\n"
      "enable_registration: true\n";
  EXPECT_THROW((void)HomeServerConfig::from_yaml(unsafe_reg_yaml), ConfigError);
}

TEST(HomeServerConfigTest, GenerateConfigMissingFilesAndReloadFromFile) {
  using namespace pcp::config;

  ScopedTempDir tmp("pcp_cfg_gen");
  const std::string dir_str = tmp.path().string();

  HomeServerConfig generator;
  GenerateConfigOptions opts;
  opts.config_dir_path = dir_str;
  opts.data_dir_path = dir_str;
  opts.server_name = "gen.example.org";
  opts.generate_secrets = true;
  opts.report_stats = false;
  opts.enable_metrics = true;

  const std::string generated_yaml = generator.generate_config(opts);
  ASSERT_FALSE(generated_yaml.empty());
  EXPECT_NE(generated_yaml.find("gen.example.org"), std::string::npos);

  const YAML::Node parsed = parse_yaml_string(generated_yaml, "homeserver.yaml");
  ASSERT_TRUE(parsed.IsMap());
  EXPECT_EQ(parsed["server_name"].as<std::string>(), "gen.example.org");
  EXPECT_FALSE(parsed["report_stats"].as<bool>());

  // Создаём недостающие вспомогательные файлы (ключ подписи и конфиг логгера) на диске.
  generator.generate_missing_files(parsed, dir_str);

  // Сохраняем сгенерированный homeserver.yaml и загружаем его обратно через from_file().
  const auto config_file = tmp.path() / "homeserver.yaml";
  {
    std::ofstream ofs(config_file, std::ios::out | std::ios::binary | std::ios::trunc);
    ASSERT_TRUE(ofs.is_open());
    ofs << generated_yaml;
  }

  const auto loaded = HomeServerConfig::from_file(config_file.string(), dir_str, dir_str);
  ASSERT_NE(loaded, nullptr);
  EXPECT_EQ(loaded->server.server_name, "gen.example.org");
  EXPECT_FALSE(loaded->report_stats);
  EXPECT_FALSE(loaded->key.signing_key.empty());
  EXPECT_FALSE(loaded->key.macaroon_secret_key.empty());
  EXPECT_GE(loaded->server.listeners.size(), std::size_t{2});
}

}  // namespace
