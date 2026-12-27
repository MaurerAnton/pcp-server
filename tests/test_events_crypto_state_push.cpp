// Модульные тесты подсистем криптографии (Ed25519 / signedjson / X-Matrix),
// модели событий и редакции (V1..V11 / Hydra), правил авторизации событий,
// видимости, Server ACL, State Resolution (V1 / V2 / V2.1) и PushRuleEvaluator.

#include <gtest/gtest.h>

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/event_auth.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/push/base_rules.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/state/acl.hpp"
#include "pcp/state/v1.hpp"
#include "pcp/state/v2.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/visibility.hpp"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace {

using pcp::Json;
using pcp::api::AuthError;
using pcp::api::EventFormatVersions;
using pcp::api::RoomVersion;
using pcp::api::RoomVersions;
using pcp::api::SynapseError;
using pcp::events::EventBase;
using pcp::events::EventPtr;
using pcp::events::MutableEventPtr;
using pcp::types::StateKey;

// Вспомогательная функция: извлекает значение параметра `name="..."` из заголовка X-Matrix.
std::optional<std::string> extract_x_matrix_param(std::string_view header,
                                                  std::string_view param_name) {
  const std::string needle = std::string(param_name) + "=\"";
  const std::size_t pos = header.find(needle);
  if (pos == std::string_view::npos) {
    return std::nullopt;
  }
  const std::size_t val_start = pos + needle.size();
  const std::size_t val_end = header.find('"', val_start);
  if (val_end == std::string_view::npos) {
    return std::nullopt;
  }
  return std::string(header.substr(val_start, val_end - val_start));
}

// Вспомогательная функция: строит событие формата V1 (комнаты v1 и v2).
MutableEventPtr make_v1_event(
    const std::string& event_id,
    const std::string& room_id,
    const std::string& type,
    const std::string& sender,
    Json content,
    std::optional<std::string> state_key = std::nullopt,
    const std::vector<std::string>& auth_ids = {},
    const std::vector<std::string>& prev_ids = {},
    std::int64_t depth = 1,
    std::int64_t origin_server_ts = 1000,
    const RoomVersion& rv = RoomVersions::V1) {
  Json auth = Json::array();
  for (const auto& id : auth_ids) {
    auth.push_back(Json::array({id, Json{{"sha256", "dummydigest"}}}));
  }
  Json prev = Json::array();
  for (const auto& id : prev_ids) {
    prev.push_back(Json::array({id, Json{{"sha256", "dummydigest"}}}));
  }

  const std::string origin = pcp::types::get_domain_from_id(sender);
  Json dict = {
      {"event_id", event_id},
      {"room_id", room_id},
      {"type", type},
      {"sender", sender},
      {"origin", origin},
      {"content", std::move(content)},
      {"auth_events", std::move(auth)},
      {"prev_events", std::move(prev)},
      {"depth", depth},
      {"origin_server_ts", origin_server_ts},
      {"hashes", Json{{"sha256", "dummydigest"}}},
      {"signatures", Json{{origin, Json{{"ed25519:1", "dummysig"}}}}},
  };
  if (state_key.has_value()) {
    dict["state_key"] = *state_key;
  }
  return EventBase::from_dict(dict, rv);
}

// Вспомогательная функция: строит событие формата V2/V3 (комнаты v3..v11).
MutableEventPtr make_v3_plus_event(
    const RoomVersion& rv,
    const std::string& room_id,
    const std::string& type,
    const std::string& sender,
    Json content,
    std::optional<std::string> state_key = std::nullopt,
    std::vector<std::string> auth_ids = {},
    std::vector<std::string> prev_ids = {},
    std::int64_t depth = 1,
    std::int64_t origin_server_ts = 1000) {
  const std::string origin = pcp::types::get_domain_from_id(sender);
  Json dict = {
      {"room_id", room_id},
      {"type", type},
      {"sender", sender},
      {"content", std::move(content)},
      {"auth_events", std::move(auth_ids)},
      {"prev_events", std::move(prev_ids)},
      {"depth", depth},
      {"origin_server_ts", origin_server_ts},
      {"hashes", Json{{"sha256", "dummydigest"}}},
      {"signatures", Json{{origin, Json{{"ed25519:1", "dummysig"}}}}},
  };
  if (state_key.has_value()) {
    dict["state_key"] = *state_key;
  }
  return EventBase::from_dict(dict, rv);
}

// Вспомогательная функция: строит событие формата V4 (HydraV11 / V12).
// Для m.room.create поле room_id опускается и вычисляется из event_id.
MutableEventPtr make_hydra_event(
    const RoomVersion& rv,
    std::optional<std::string> room_id,
    const std::string& type,
    const std::string& sender,
    Json content,
    std::optional<std::string> state_key = std::nullopt,
    std::vector<std::string> auth_ids = {},
    std::vector<std::string> prev_ids = {},
    std::int64_t depth = 1,
    std::int64_t origin_server_ts = 1000) {
  const std::string origin = pcp::types::get_domain_from_id(sender);
  Json dict = {
      {"type", type},
      {"sender", sender},
      {"content", std::move(content)},
      {"auth_events", std::move(auth_ids)},
      {"prev_events", std::move(prev_ids)},
      {"depth", depth},
      {"origin_server_ts", origin_server_ts},
      {"hashes", Json{{"sha256", "dummydigest"}}},
      {"signatures", Json{{origin, Json{{"ed25519:1", "dummysig"}}}}},
  };
  if (room_id.has_value()) {
    dict["room_id"] = *room_id;
  }
  if (state_key.has_value()) {
    dict["state_key"] = *state_key;
  }
  return EventBase::from_dict(dict, rv);
}

// Хранилище событий в памяти для тестов State Resolution v2 и v2.1 (MSC4297).
class InMemoryStateResStore final : public pcp::state::StateResolutionStore {
 public:
  void add(const EventPtr& ev) {
    ASSERT_NE(ev, nullptr);
    events_[ev->event_id()] = ev;
  }

  pcp::state::EventMap get_events(const std::vector<std::string>& event_ids,
                                  bool allow_rejected) override {
    pcp::state::EventMap out;
    for (const auto& id : event_ids) {
      const auto it = events_.find(id);
      if (it == events_.end() || !it->second) {
        continue;
      }
      if (!allow_rejected && it->second->rejected_reason().has_value()) {
        continue;
      }
      out.emplace(id, it->second);
    }
    return out;
  }

  pcp::state::StateDifference get_auth_chain_difference(
      const std::string& /*room_id*/,
      const std::vector<std::set<std::string>>& state_sets,
      const std::optional<std::set<std::string>>& conflicted_state,
      const std::optional<std::set<std::string>>&
          additional_backwards_reachable_conflicted_events) override {
    pcp::state::StateDifference diff;
    if (state_sets.empty()) {
      return diff;
    }

    // Вычисляем транзитивную auth-цепочку для каждого набора состояний.
    std::vector<std::set<std::string>> chains;
    chains.reserve(state_sets.size());
    for (const auto& s : state_sets) {
      chains.push_back(compute_auth_chain(s));
    }

    // auth_difference = union(chains) - intersection(chains).
    std::set<std::string> union_all;
    for (const auto& ch : chains) {
      union_all.insert(ch.begin(), ch.end());
    }
    for (const auto& eid : union_all) {
      bool in_all = true;
      for (const auto& ch : chains) {
        if (!ch.contains(eid)) {
          in_all = false;
          break;
        }
      }
      if (!in_all) {
        diff.auth_difference.insert(eid);
      }
    }

    // Для State Resolution v2.1 (MSC4297) дополнительно вычисляем конфликтный подграф.
    if (conflicted_state.has_value()) {
      std::set<std::string> seeds = *conflicted_state;
      if (additional_backwards_reachable_conflicted_events.has_value()) {
        seeds.insert(additional_backwards_reachable_conflicted_events->begin(),
                     additional_backwards_reachable_conflicted_events->end());
      }

      // Назад достижимые события из конфликтных (по ссылкам auth_events).
      const std::set<std::string> backwards = compute_auth_chain(seeds);

      // Строим обратный индекс прямых рёбер (auth_parent -> дети) внутри backwards.
      std::unordered_map<std::string, std::vector<std::string>> forward_edges;
      for (const auto& eid : backwards) {
        const auto it = events_.find(eid);
        if (it == events_.end() || !it->second) {
          continue;
        }
        for (const auto& aid : it->second->auth_event_ids()) {
          if (backwards.contains(aid)) {
            forward_edges[aid].push_back(eid);
          }
        }
      }

      // Вперёд достижимые события из конфликтных (внутри backwards).
      std::set<std::string> forwards;
      std::vector<std::string> stack(conflicted_state->begin(),
                                     conflicted_state->end());
      while (!stack.empty()) {
        std::string cur = std::move(stack.back());
        stack.pop_back();
        if (!forwards.insert(cur).second) {
          continue;
        }
        const auto fit = forward_edges.find(cur);
        if (fit != forward_edges.end()) {
          for (const auto& nxt : fit->second) {
            if (!forwards.contains(nxt)) {
              stack.push_back(nxt);
            }
          }
        }
      }

      std::set<std::string> subgraph;
      for (const auto& eid : backwards) {
        if (forwards.contains(eid)) {
          subgraph.insert(eid);
        }
      }
      diff.conflicted_subgraph = std::move(subgraph);
    }

    return diff;
  }

 private:
  std::set<std::string> compute_auth_chain(const std::set<std::string>& roots) const {
    std::set<std::string> visited;
    std::vector<std::string> stack(roots.begin(), roots.end());
    while (!stack.empty()) {
      std::string cur = std::move(stack.back());
      stack.pop_back();
      if (!visited.insert(cur).second) {
        continue;
      }
      const auto it = events_.find(cur);
      if (it == events_.end() || !it->second) {
        continue;
      }
      for (const auto& aid : it->second->auth_event_ids()) {
        if (!visited.contains(aid)) {
          stack.push_back(aid);
        }
      }
    }
    return visited;
  }

  pcp::state::EventMap events_;
};

// Вспомогательная функция: проверяет, присутствует ли среди действий `notify`.
bool has_notify_action(const std::vector<pcp::push::Action>& actions) {
  return std::any_of(actions.begin(), actions.end(),
                     [](const pcp::push::Action& a) { return a.is_notify(); });
}

// Вспомогательная функция: проверяет, присутствует ли `set_tweak` с заданным именем
// и опциональным значением (отсутствие value в highlight означает highlight=true).
bool has_tweak_action(const std::vector<pcp::push::Action>& actions,
                      std::string_view tweak_name,
                      std::optional<Json> expected_value = std::nullopt) {
  for (const auto& action : actions) {
    const auto* tweak = action.as_set_tweak();
    if (tweak == nullptr || tweak->set_tweak != tweak_name) {
      continue;
    }
    if (!expected_value.has_value()) {
      return true;
    }
    if (tweak->value.has_value()) {
      if (*tweak->value == *expected_value) {
        return true;
      }
    } else if (tweak_name == "highlight" && expected_value->is_boolean() &&
               expected_value->get<bool>()) {
      return true;
    }
  }
  return false;
}

}  // namespace

// ============================================================================
// 1. Криптография: Ed25519 keygen, sign_json, verify_signed_json,
//    add_hashes_and_signatures, check_event_content_hash, X-Matrix signing
// ============================================================================

TEST(CryptoEventSigningTest, Ed25519KeygenSerializationAndVerifyBytes) {
  namespace cr = pcp::crypto;

  const cr::SigningKey key1 = cr::SigningKey::generate("a_k1");
  const cr::SigningKey key2 = cr::SigningKey::generate("a_k2");

  EXPECT_EQ(key1.algorithm, "ed25519");
  EXPECT_EQ(key1.alg(), "ed25519");
  EXPECT_EQ(key1.version, "a_k1");
  EXPECT_EQ(key1.key_id(), "ed25519:a_k1");
  EXPECT_NE(key1.seed, key2.seed);
  EXPECT_NE(key1.public_key, key2.public_key);

  EXPECT_TRUE(cr::is_signing_algorithm_supported("ed25519:a_k1"));
  EXPECT_FALSE(cr::is_signing_algorithm_supported("rsa:1"));
  EXPECT_FALSE(cr::is_signing_algorithm_supported("ed25519"));

  // Проверка восстановления из seed, Base64 и строки файла ключей Synapse.
  const cr::SigningKey from_seed = cr::SigningKey::from_seed("a_k1", key1.seed);
  EXPECT_EQ(from_seed, key1);

  const cr::SigningKey from_b64 =
      cr::SigningKey::from_base64("ed25519", "a_k1", key1.seed_base64());
  EXPECT_EQ(from_b64, key1);

  const std::string key_line = key1.to_synapse_key_file_line();
  const cr::SigningKey parsed = cr::SigningKey::from_synapse_key_file_line(key_line);
  EXPECT_EQ(parsed, key1);

  const cr::VerifyKey vk = key1.verify_key();
  EXPECT_EQ(vk.key_id(), "ed25519:a_k1");
  EXPECT_EQ(cr::VerifyKey::from_base64(vk.key_id(), vk.to_base64()), vk);
  EXPECT_EQ(cr::decode_verify_key_bytes(vk.key_id(), vk.raw_bytes()), vk);

  // Подпись и проверка сырых байтов (корректные, искажённые и чужой ключ).
  const std::string message = "Matrix Synapse Ed25519 test payload";
  const auto sig = key1.sign_bytes(message);
  const std::string sig_b64 = key1.sign_bytes_base64(message);

  EXPECT_TRUE(vk.verify_bytes(message, sig));
  EXPECT_TRUE(vk.verify_bytes(message, sig_b64));
  EXPECT_FALSE(vk.verify_bytes("Matrix Synapse Ed25519 tampered", sig));
  EXPECT_FALSE(key2.verify_key().verify_bytes(message, sig));
}

TEST(CryptoEventSigningTest, SignJsonAndVerifySignedJson) {
  namespace cr = pcp::crypto;

  const cr::SigningKey key_a = cr::SigningKey::generate("a_1");
  const cr::SigningKey key_b = cr::SigningKey::generate("b_2");

  Json obj = {
      {"room_id", "!abc:alice.example"},
      {"type", "m.room.message"},
      {"content", Json{{"body", "hello"}}},
      {"unsigned", Json{{"age", 42}}},
  };

  cr::sign_json(obj, "alice.example", key_a);
  ASSERT_TRUE(obj.contains("signatures"));
  ASSERT_TRUE(obj["signatures"].contains("alice.example"));
  ASSERT_TRUE(obj["signatures"]["alice.example"].contains("ed25519:a_1"));

  const auto ids = cr::signature_ids(obj, "alice.example");
  ASSERT_EQ(ids.size(), 1U);
  EXPECT_EQ(ids[0], "ed25519:a_1");

  // Подпись валидна даже после изменения `unsigned` и добавления второй подписи.
  EXPECT_NO_THROW(cr::verify_signed_json(obj, "alice.example", key_a.verify_key()));
  obj["unsigned"]["age"] = 999;
  cr::sign_json(obj, "bob.example", key_b);
  EXPECT_NO_THROW(cr::verify_signed_json(obj, "alice.example", key_a.verify_key()));
  EXPECT_NO_THROW(cr::verify_signed_json(obj, "bob.example", key_b.verify_key()));

  // Чужой ключ или искажённый контент должны проваливать проверку.
  std::string err;
  EXPECT_FALSE(cr::try_verify_signed_json(obj, "alice.example", key_b.verify_key(), &err));
  EXPECT_FALSE(err.empty());
  EXPECT_THROW(cr::verify_signed_json(obj, "alice.example", key_b.verify_key()),
               cr::SignatureVerifyException);

  obj["content"]["body"] = "tampered";
  EXPECT_THROW(cr::verify_signed_json(obj, "alice.example", key_a.verify_key()),
               cr::SignatureVerifyException);
  EXPECT_FALSE(cr::try_verify_signed_json(obj, "alice.example", key_a.verify_key()));
}

TEST(CryptoEventSigningTest, AddHashesAndSignaturesAndCheckContentHash) {
  namespace cr = pcp::crypto;

  const cr::SigningKey key = cr::SigningKey::generate("k_main");
  const cr::SigningKey new_key = cr::SigningKey::generate("k_new");
  const cr::SigningKey other_srv_key = cr::SigningKey::generate("k_other");

  Json ev = {
      {"room_id", "!room:alice.example"},
      {"type", "m.room.message"},
      {"sender", "@alice:alice.example"},
      {"origin_server_ts", 1700000000000LL},
      {"depth", 5},
      {"auth_events", Json::array({"$create", "$join"})},
      {"prev_events", Json::array({"$prev1"})},
      {"content", Json{{"msgtype", "m.text"}, {"body", "secret message"}}},
      {"unsigned", Json{{"age_ts", 1700000000100LL}}},
  };

  cr::add_hashes_and_signatures(RoomVersions::V10, ev, "alice.example", key);
  ASSERT_TRUE(ev.contains("hashes"));
  ASSERT_TRUE(ev["hashes"].contains("sha256"));
  ASSERT_TRUE(ev.contains("signatures"));
  ASSERT_TRUE(ev["signatures"]["alice.example"].contains("ed25519:k_main"));

  // Проверка content hash на нетронутом событии.
  EXPECT_TRUE(cr::check_event_content_hash(ev));

  // Подпись события покрывает отредактированное (pruned) представление.
  const Json pruned = cr::prune_event_dict(RoomVersions::V10, ev);
  EXPECT_NO_THROW(cr::verify_signed_json(pruned, "alice.example", key.verify_key()));

  // Изменение тела сообщения ломает content hash, но подпись отредактированного
  // события остаётся действительной (так как content.body не входит в pruned-представление).
  Json tampered = ev;
  tampered["content"]["body"] = "modified body";
  EXPECT_FALSE(cr::check_event_content_hash(tampered));
  EXPECT_NO_THROW(cr::verify_signed_json(
      cr::prune_event_dict(RoomVersions::V10, tampered), "alice.example", key.verify_key()));

  // Отсутствие поля hashes приводит к SynapseError(400, M_UNAUTHORIZED).
  Json no_hashes = ev;
  no_hashes.erase("hashes");
  EXPECT_THROW(static_cast<void>(cr::check_event_content_hash(no_hashes)), SynapseError);

  // Повторная подпись новым ключом заменяет подпись своего сервера и сохраняет подписи чужих.
  const Json other_sig =
      cr::compute_event_signature(RoomVersions::V10, ev, "other.example", other_srv_key);
  ev["signatures"]["other.example"] = other_sig["other.example"];

  EXPECT_FALSE(cr::event_needs_resigning(ev, "alice.example", key.verify_key()));
  EXPECT_TRUE(cr::event_needs_resigning(ev, "alice.example", new_key.verify_key()));

  const Json resigned = cr::resign_event(RoomVersions::V10, ev, "alice.example", new_key);
  EXPECT_FALSE(resigned["signatures"]["alice.example"].contains("ed25519:k_main"));
  EXPECT_TRUE(resigned["signatures"]["alice.example"].contains("ed25519:k_new"));
  EXPECT_TRUE(resigned["signatures"].contains("other.example"));
  EXPECT_NO_THROW(cr::verify_signed_json(
      cr::prune_event_dict(RoomVersions::V10, resigned), "alice.example", new_key.verify_key()));
}

TEST(CryptoEventSigningTest, XMatrixFederationRequestSigning) {
  namespace cr = pcp::crypto;

  const cr::SigningKey key = cr::SigningKey::generate("fed_1");
  const std::string origin = "origin.example";
  const std::string destination = "dest.example";

  // 1. Запрос GET без тела content.
  const std::string get_header = cr::sign_federation_request(
      origin, key, "GET", "/_matrix/federation/v1/version", destination);
  EXPECT_TRUE(get_header.starts_with("X-Matrix "));
  EXPECT_EQ(extract_x_matrix_param(get_header, "origin"), origin);
  EXPECT_EQ(extract_x_matrix_param(get_header, "key"), key.key_id());
  EXPECT_EQ(extract_x_matrix_param(get_header, "destination"), destination);

  const auto get_sig = extract_x_matrix_param(get_header, "sig");
  ASSERT_TRUE(get_sig.has_value());

  const Json expected_get_obj = {
      {"destination", destination},
      {"method", "GET"},
      {"origin", origin},
      {"uri", "/_matrix/federation/v1/version"},
  };
  const std::string expected_get_canonical = pcp::util::encode_canonical_json(
      expected_get_obj, pcp::util::CanonicalizationOptions::strict());
  EXPECT_TRUE(key.verify_key().verify_bytes(expected_get_canonical, *get_sig));

  // 2. Запрос PUT с JSON-телом content.
  const Json body = {{"pdus", Json::array()}, {"edus", Json::array()}};
  const std::string put_header = cr::sign_federation_request(
      origin, key, "PUT", "/_matrix/federation/v1/send/txn42", destination, std::optional<Json>(body));
  const auto put_sig = extract_x_matrix_param(put_header, "sig");
  ASSERT_TRUE(put_sig.has_value());

  const Json expected_put_obj = {
      {"content", body},
      {"destination", destination},
      {"method", "PUT"},
      {"origin", origin},
      {"uri", "/_matrix/federation/v1/send/txn42"},
  };
  const std::string expected_put_canonical = pcp::util::encode_canonical_json(
      expected_put_obj, pcp::util::CanonicalizationOptions::strict());
  EXPECT_TRUE(key.verify_key().verify_bytes(expected_put_canonical, *put_sig));

  // 3. Проверка destination_is и ошибочных сценариев RequestSigner.
  cr::RequestSigner signer(origin, key);
  cr::SigningInput dest_is_input;
  dest_is_input.method = "POST";
  dest_is_input.uri = "/_matrix/identity/v2/hash_details";
  dest_is_input.destination_is = "vector.im";
  const std::string is_header = signer.authorization(dest_is_input);
  EXPECT_EQ(extract_x_matrix_param(is_header, "destination"), "vector.im");
  const auto is_sig = extract_x_matrix_param(is_header, "sig");
  ASSERT_TRUE(is_sig.has_value());
  const Json expected_is_obj = {
      {"destination_is", "vector.im"},
      {"method", "POST"},
      {"origin", origin},
      {"uri", "/_matrix/identity/v2/hash_details"},
  };
  EXPECT_TRUE(key.verify_key().verify_bytes(
      pcp::util::encode_canonical_json(expected_is_obj), *is_sig));

  // Отсутствие destination или одновременное задание destination и destination_is -> NoDestination.
  cr::SigningInput missing_dest;
  missing_dest.method = "GET";
  missing_dest.uri = "/test";
  try {
    static_cast<void>(signer.authorization(missing_dest));
    FAIL() << "Expected SigningError(NoDestination)";
  } catch (const cr::SigningError& e) {
    EXPECT_EQ(e.code(), cr::SigningErrorCode::NoDestination);
  }

  cr::SigningInput both_dest;
  both_dest.method = "GET";
  both_dest.uri = "/test";
  both_dest.destination = "a.example";
  both_dest.destination_is = "b.example";
  try {
    static_cast<void>(signer.authorization(both_dest));
    FAIL() << "Expected SigningError(NoDestination) when both destinations are set";
  } catch (const cr::SigningError& e) {
    EXPECT_EQ(e.code(), cr::SigningErrorCode::NoDestination);
  }

  // Непечатные символы в заголовке -> InvalidHeader.
  cr::SigningInput bad_header_input;
  bad_header_input.method = "GET";
  bad_header_input.uri = "/test";
  bad_header_input.destination = "evil.example\r\nX-Injected: 1";
  try {
    static_cast<void>(signer.authorization(bad_header_input));
    FAIL() << "Expected SigningError(InvalidHeader)";
  } catch (const cr::SigningError& e) {
    EXPECT_EQ(e.code(), cr::SigningErrorCode::InvalidHeader);
  }

  // Неверная длина seed Ed25519 -> SigningKeyError.
  const std::array<std::uint8_t, 16> short_seed{};
  EXPECT_THROW(
      (cr::RequestSigner(origin, "ed25519:bad", std::span<const std::uint8_t>(short_seed))),
      cr::SigningKeyError);
}

// ============================================================================
// 2. EventBase (V1/V3/V4+/Hydra), вычисление event_id по reference hash,
//    EventBuilder/create_local_event_from_event_dict и prune_event по V1..V11
// ============================================================================

TEST(EventsModelAndPruningTest, EventCreationAcrossFormatsV1V3V4HydraAndReferenceHash) {
  // V1: явный event_id, пары [event_id, hashes].
  const auto ev_v1 = make_v1_event(
      "$ev1:example.org", "!room:example.org", "m.room.message", "@alice:example.org",
      Json{{"msgtype", "m.text"}, {"body", "v1 text"}}, std::nullopt, {"$create:example.org"},
      {"$prev:example.org"}, 2, 1000, RoomVersions::V1);
  EXPECT_EQ(ev_v1->event_id(), "$ev1:example.org");
  EXPECT_EQ(ev_v1->room_id(), "!room:example.org");
  EXPECT_EQ(ev_v1->format_version(), EventFormatVersions::ROOM_V1_V2);
  EXPECT_FALSE(ev_v1->is_state());
  EXPECT_EQ(ev_v1->auth_event_ids(), (std::vector<std::string>{"$create:example.org"}));
  EXPECT_THROW(static_cast<void>(pcp::events::calculate_event_id(ev_v1->get_dict(), RoomVersions::V1)),
               std::invalid_argument);

  // V3: event_id вычисляется по SHA-256 reference hash в стандартном unpadded Base64.
  const auto ev_v3 = make_v3_plus_event(
      RoomVersions::V3, "!room:example.org", "m.room.message", "@alice:example.org",
      Json{{"msgtype", "m.text"}, {"body", "v3 text"}});
  EXPECT_EQ(ev_v3->format_version(), EventFormatVersions::ROOM_V3);
  EXPECT_TRUE(ev_v3->event_id().starts_with('$'));
  EXPECT_EQ(ev_v3->event_id().find('='), std::string::npos);
  EXPECT_EQ(ev_v3->event_id(), "$" + pcp::events::compute_event_reference_hash(*ev_v3));

  // Явный event_id запрещён в форматах V2/V3 и V4+.
  Json bad_v3 = ev_v3->get_dict();
  bad_v3["event_id"] = "$explicit:example.org";
  EXPECT_THROW(static_cast<void>(EventBase::from_dict(bad_v3, RoomVersions::V3)),
               std::invalid_argument);

  // V4+: event_id вычисляется в URL-safe unpadded Base64 (без '+', '/' и '=').
  const auto ev_v4 = make_v3_plus_event(
      RoomVersions::V4, "!room:example.org", "m.room.message", "@alice:example.org",
      Json{{"msgtype", "m.text"}, {"body", "v4 text"}});
  EXPECT_EQ(ev_v4->format_version(), EventFormatVersions::ROOM_V4_PLUS);
  EXPECT_TRUE(ev_v4->event_id().starts_with('$'));
  EXPECT_EQ(ev_v4->event_id().find('+'), std::string::npos);
  EXPECT_EQ(ev_v4->event_id().find('/'), std::string::npos);
  EXPECT_EQ(ev_v4->event_id().find('='), std::string::npos);
  EXPECT_EQ(ev_v4->event_id(), pcp::events::calculate_event_id(ev_v4->get_dict(), RoomVersions::V4));

  // Проверка расположения поля redacts: верхний уровень в V10 vs content.redacts в V11.
  Json red_v10_dict = {
      {"room_id", "!room:example.org"},
      {"type", "m.room.redaction"},
      {"sender", "@alice:example.org"},
      {"redacts", "$target_event"},
      {"content", Json{{"reason", "cleanup"}}},
      {"auth_events", Json::array({"$create"})},
      {"prev_events", Json::array({"$prev"})},
      {"depth", 3},
      {"origin_server_ts", 2000},
      {"hashes", Json{{"sha256", "dummydigest"}}},
      {"signatures", Json{{"example.org", Json{{"ed25519:1", "dummysig"}}}}},
  };
  const auto red_v10 = EventBase::from_dict(red_v10_dict, RoomVersions::V10);
  EXPECT_EQ(red_v10->redacts(), "$target_event");

  const auto red_v11 = make_v3_plus_event(
      RoomVersions::V11, "!room:example.org", "m.room.redaction", "@alice:example.org",
      Json{{"redacts", "$target_v11"}, {"reason", "cleanup"}});
  EXPECT_EQ(red_v11->redacts(), "$target_v11");

  // HydraV11 / V12 (EventFormatV4): у m.room.create нет room_id, он выводится заменой '$' на '!'.
  const auto hydra_create = make_hydra_event(
      RoomVersions::HydraV11, std::nullopt, "m.room.create", "@alice:example.org",
      Json{{"room_version", "org.matrix.hydra.11"},
           {"additional_creators", Json::array({"@carol:example.org"})}},
      std::string(""), {}, {}, 1, 1000);
  EXPECT_EQ(hydra_create->format_version(), EventFormatVersions::ROOM_V11_HYDRA_PLUS);
  EXPECT_TRUE(hydra_create->event_id().starts_with('$'));
  EXPECT_EQ(hydra_create->room_id(), "!" + hydra_create->event_id().substr(1));
  EXPECT_TRUE(pcp::events::is_creator(*hydra_create, "@alice:example.org"));
  EXPECT_TRUE(pcp::events::is_creator(*hydra_create, "@carol:example.org"));
  EXPECT_FALSE(pcp::events::is_creator(*hydra_create, "@bob:example.org"));

  // Явный room_id в m.room.create для Hydra должен отклоняться.
  EXPECT_THROW(
      static_cast<void>(make_hydra_event(
          RoomVersions::HydraV11, "!forbidden:example.org", "m.room.create",
          "@alice:example.org", Json{{"room_version", "org.matrix.hydra.11"}},
          std::string(""), {}, {}, 1, 1000)),
      std::invalid_argument);

  // Обычное событие в Hydra неявно включает m.room.create в auth_event_ids().
  const auto hydra_join = make_hydra_event(
      RoomVersions::HydraV11, hydra_create->room_id(), "m.room.member",
      "@alice:example.org", Json{{"membership", "join"}}, "@alice:example.org",
      {}, {hydra_create->event_id()}, 2, 1001);
  EXPECT_EQ(hydra_join->auth_event_ids(), (std::vector<std::string>{hydra_create->event_id()}));

  // Явное указание create event_id в auth_events не-create события Hydra запрещено.
  const auto bad_hydra_join = make_hydra_event(
      RoomVersions::HydraV11, hydra_create->room_id(), "m.room.member",
      "@alice:example.org", Json{{"membership", "join"}}, "@alice:example.org",
      {hydra_create->event_id()}, {hydra_create->event_id()}, 2, 1002);
  EXPECT_THROW(static_cast<void>(bad_hydra_join->auth_event_ids()), std::invalid_argument);

  // Локальное создание события с хешированием и подписью через create_local_event_from_event_dict.
  pcp::util::TestClock clock = pcp::util::TestClock::from_msec(1700000005000LL, "example.org");
  const auto signing_key = pcp::crypto::SigningKey::generate("local1");
  Json local_dict = {
      {"room_id", "!local:example.org"},
      {"type", "m.room.message"},
      {"sender", "@alice:example.org"},
      {"content", Json{{"msgtype", "m.text"}, {"body", "signed locally"}}},
      {"auth_events", Json::array({"$create", "$join"})},
      {"prev_events", Json::array({"$prev"})},
      {"depth", 4},
  };
  const auto local_ev = pcp::events::create_local_event_from_event_dict(
      clock, "example.org", signing_key, RoomVersions::V11, std::move(local_dict));
  EXPECT_EQ(local_ev->origin_server_ts(), 1700000005000LL);
  EXPECT_TRUE(pcp::events::check_event_content_hash(*local_ev));
  EXPECT_NO_THROW(pcp::crypto::verify_signed_json(
      local_ev->get_redacted_dict(), "example.org", signing_key.verify_key()));

  pcp::events::EventValidator validator;
  EXPECT_NO_THROW(validator.validate_builder(*local_ev));
  EXPECT_THROW(pcp::events::validate_canonicaljson(Json{{"bad_float", 1.5}}), SynapseError);
}

TEST(EventsModelAndPruningTest, PruneEventAcrossRoomVersionsV1ThroughV11) {
  const std::array<RoomVersion, 11> versions_v1_to_v11 = {
      RoomVersions::V1, RoomVersions::V2, RoomVersions::V3, RoomVersions::V4,
      RoomVersions::V5, RoomVersions::V6, RoomVersions::V7, RoomVersions::V8,
      RoomVersions::V9, RoomVersions::V10, RoomVersions::V11,
  };

  auto make_base_dict = [](const RoomVersion& rv, std::string_view type,
                           std::optional<std::string> state_key, Json content) -> Json {
    Json d = {
        {"room_id", "!room:example.org"},
        {"type", std::string(type)},
        {"sender", "@alice:example.org"},
        {"origin", "example.org"},
        {"prev_state", Json::array()},
        {"membership", "join"},
        {"custom_top_level", "must_be_stripped"},
        {"content", std::move(content)},
        {"depth", 10},
        {"origin_server_ts", 123456789},
        {"hashes", Json{{"sha256", "abc"}}},
        {"signatures", Json{{"example.org", Json{{"ed25519:1", "sig"}}}}},
        {"unsigned",
         Json{{"age_ts", 123456790},
              {"replaces_state", "$old_state"},
              {"transaction_id", "txn_drop"},
              {"prev_content", Json{{"body", "drop"}}}}},
    };
    if (rv.event_format == EventFormatVersions::ROOM_V1_V2) {
      d["event_id"] = "$v1_ev:example.org";
      d["auth_events"] = Json::array({Json::array({"$a:example.org", Json{{"sha256", "h"}}})});
      d["prev_events"] = Json::array({Json::array({"$p:example.org", Json{{"sha256", "h"}}})});
    } else {
      d["auth_events"] = Json::array({"$a"});
      d["prev_events"] = Json::array({"$p"});
    }
    if (state_key.has_value()) {
      d["state_key"] = *state_key;
    }
    return d;
  };

  for (const auto& rv : versions_v1_to_v11) {
    SCOPED_TRACE("RoomVersion " + rv.to_string());

    // 1. m.room.message: верхнеуровневые поля (prev_state/membership/origin в V1..V10 vs V11),
    //    unsigned сохраняет только age_ts и replaces_state, content очищается полностью.
    {
      const Json raw = make_base_dict(
          rv, "m.room.message", std::nullopt,
          Json{{"msgtype", "m.text"}, {"body", "secret"}, {"extra", 123}});
      const Json pruned = pcp::events::prune_event_dict(rv, raw);
      EXPECT_FALSE(pruned.contains("custom_top_level"));
      EXPECT_EQ(pruned.contains("origin"), !rv.updated_redaction_rules);
      if (!rv.updated_redaction_rules) {
        EXPECT_EQ(pruned.at("origin"), "example.org");
      }
      EXPECT_EQ(pruned.contains("prev_state"), !rv.updated_redaction_rules);
      EXPECT_EQ(pruned.contains("membership"), !rv.updated_redaction_rules);
      EXPECT_TRUE(pruned["content"].empty());
      ASSERT_TRUE(pruned.contains("unsigned"));
      EXPECT_TRUE(pruned["unsigned"].contains("age_ts"));
      EXPECT_TRUE(pruned["unsigned"].contains("replaces_state"));
      EXPECT_FALSE(pruned["unsigned"].contains("transaction_id"));
      EXPECT_FALSE(pruned["unsigned"].contains("prev_content"));

      // prune_event(EventBase) помечает событие как redacted и сохраняет тот же event_id.
      const auto ev = EventBase::from_dict(raw, rv);
      const auto pruned_ev = pcp::events::prune_event(*ev);
      EXPECT_TRUE(pruned_ev->is_redacted());
      EXPECT_EQ(pruned_ev->event_id(), ev->event_id());
      EXPECT_TRUE(pruned_ev->content().empty());
    }

    // 2. m.room.create: V1..V10 сохраняют только creator; V11 сохраняет весь content.
    {
      const Json raw = make_base_dict(
          rv, "m.room.create", std::string(""),
          Json{{"creator", "@alice:example.org"},
               {"room_version", rv.to_string()},
               {"m.federate", false},
               {"custom_flag", "keep_in_v11"}});
      const Json pruned = pcp::events::prune_event_dict(rv, raw);
      if (rv.updated_redaction_rules) {
        EXPECT_EQ(pruned["content"]["room_version"], rv.to_string());
        EXPECT_EQ(pruned["content"]["m.federate"], false);
        EXPECT_EQ(pruned["content"]["custom_flag"], "keep_in_v11");
      } else {
        EXPECT_EQ(pruned["content"], Json::object({{"creator", "@alice:example.org"}}));
      }
    }

    // 3. m.room.member:
    //    V1..V8: только membership;
    //    V9..V10: + join_authorised_via_users_server;
    //    V11: + third_party_invite.signed (без остальных полей third_party_invite).
    {
      const Json raw = make_base_dict(
          rv, "m.room.member", std::string("@bob:example.org"),
          Json{{"membership", "join"},
               {"displayname", "Bob"},
               {"join_authorised_via_users_server", "@alice:example.org"},
               {"third_party_invite",
                Json{{"display_name", "bob@email"},
                     {"signed", Json{{"mxid", "@bob:example.org"}, {"token", "tok"}}}}}});
      const Json pruned = pcp::events::prune_event_dict(rv, raw);
      EXPECT_EQ(pruned["content"]["membership"], "join");
      EXPECT_FALSE(pruned["content"].contains("displayname"));
      EXPECT_EQ(pruned["content"].contains("join_authorised_via_users_server"),
                rv.restricted_join_rule_fix);
      if (rv.updated_redaction_rules) {
        ASSERT_TRUE(pruned["content"].contains("third_party_invite"));
        EXPECT_TRUE(pruned["content"]["third_party_invite"].contains("signed"));
        EXPECT_FALSE(pruned["content"]["third_party_invite"].contains("display_name"));
      } else {
        EXPECT_FALSE(pruned["content"].contains("third_party_invite"));
      }
    }

    // 4. m.room.join_rules: V1..V7 только join_rule; V8..V11 сохраняют allow.
    {
      const Json raw = make_base_dict(
          rv, "m.room.join_rules", std::string(""),
          Json{{"join_rule", "restricted"},
               {"allow", Json::array({Json{{"type", "m.room_membership"}, {"room_id", "!space:example.org"}}})},
               {"custom", 1}});
      const Json pruned = pcp::events::prune_event_dict(rv, raw);
      EXPECT_EQ(pruned["content"]["join_rule"], "restricted");
      EXPECT_FALSE(pruned["content"].contains("custom"));
      EXPECT_EQ(pruned["content"].contains("allow"), rv.restricted_join_rule);
    }

    // 5. m.room.power_levels: V1..V10 без invite; V11 сохраняет invite.
    {
      const Json raw = make_base_dict(
          rv, "m.room.power_levels", std::string(""),
          Json{{"users", Json{{"@alice:example.org", 100}}},
               {"users_default", 0},
               {"events", Json{{"m.room.name", 50}}},
               {"events_default", 0},
               {"state_default", 50},
               {"ban", 50},
               {"kick", 50},
               {"redact", 50},
               {"invite", 25},
               {"notifications", Json{{"room", 50}}},
               {"extra_pl", 1}});
      const Json pruned = pcp::events::prune_event_dict(rv, raw);
      EXPECT_TRUE(pruned["content"].contains("users"));
      EXPECT_TRUE(pruned["content"].contains("ban"));
      EXPECT_TRUE(pruned["content"].contains("kick"));
      EXPECT_TRUE(pruned["content"].contains("redact"));
      EXPECT_EQ(pruned["content"].contains("invite"), rv.updated_redaction_rules);
      EXPECT_FALSE(pruned["content"].contains("notifications"));
      EXPECT_FALSE(pruned["content"].contains("extra_pl"));
    }

    // 6. m.room.aliases: V1..V5 сохраняют aliases; V6..V11 очищают.
    {
      const Json raw = make_base_dict(
          rv, "m.room.aliases", std::string("example.org"),
          Json{{"aliases", Json::array({"#test:example.org"})}});
      const Json pruned = pcp::events::prune_event_dict(rv, raw);
      EXPECT_EQ(pruned["content"].contains("aliases"), rv.special_case_aliases_auth);
    }

    // 7. m.room.history_visibility: сохраняет history_visibility во всех версиях.
    {
      const Json raw = make_base_dict(
          rv, "m.room.history_visibility", std::string(""),
          Json{{"history_visibility", "shared"}, {"extra", "drop"}});
      const Json pruned = pcp::events::prune_event_dict(rv, raw);
      EXPECT_EQ(pruned["content"], Json::object({{"history_visibility", "shared"}}));
    }

    // 8. m.room.redaction: V1..V10 очищают content.redacts; V11 сохраняет content.redacts.
    {
      const Json raw = make_base_dict(
          rv, "m.room.redaction", std::nullopt,
          Json{{"redacts", "$victim"}, {"reason", "spam"}});
      const Json pruned = pcp::events::prune_event_dict(rv, raw);
      EXPECT_FALSE(pruned["content"].contains("reason"));
      EXPECT_EQ(pruned["content"].contains("redacts"), rv.updated_redaction_rules);
    }
  }

  // MSC3389v10: редакция сохраняет m.relates_to.rel_type и event_id.
  const Json msc3389_raw = {
      {"room_id", "!room:example.org"},
      {"type", "m.room.message"},
      {"sender", "@alice:example.org"},
      {"content",
       Json{{"body", "secret edit"},
            {"m.relates_to",
             Json{{"rel_type", "m.replace"}, {"event_id", "$orig"}, {"secret", "drop"}}}}},
      {"auth_events", Json::array({"$a"})},
      {"prev_events", Json::array({"$p"})},
      {"depth", 2},
      {"origin_server_ts", 2000},
      {"hashes", Json{{"sha256", "h"}}},
      {"signatures", Json{{"example.org", Json{{"ed25519:1", "s"}}}}},
  };
  const Json msc3389_pruned =
      pcp::events::prune_event_dict(RoomVersions::MSC3389v10, msc3389_raw);
  EXPECT_EQ(msc3389_pruned["content"],
            Json::object({{"m.relates_to",
                           Json::object({{"rel_type", "m.replace"}, {"event_id", "$orig"}})}}));
}

// ============================================================================
// 3. Правила авторизации событий (m.room.create, m.room.member,
//    m.room.power_levels, m.room.redaction) и базовая проверка видимости
// ============================================================================

TEST(EventAuthTest, CreateEventRules) {
  const std::string room_id = "!create_room:example.org";

  // Валидное m.room.create в комнате V10.
  const auto valid_v10 = make_v3_plus_event(
      RoomVersions::V10, room_id, "m.room.create", "@alice:example.org",
      Json{{"creator", "@alice:example.org"}, {"room_version", "10"}},
      std::string(""), {}, {}, 1, 1000);
  EXPECT_NO_THROW(pcp::check_create(*valid_v10));

  // Непустые prev_events в m.room.create -> AuthError.
  const auto with_prev = make_v3_plus_event(
      RoomVersions::V10, room_id, "m.room.create", "@alice:example.org",
      Json{{"creator", "@alice:example.org"}, {"room_version", "10"}},
      std::string(""), {}, {"$prev_not_allowed"}, 2, 1001);
  EXPECT_THROW(pcp::check_create(*with_prev), AuthError);

  // Отсутствие поля creator запрещено в V10, но разрешено в V11 (implicit_room_creator).
  const auto no_creator_v10 = make_v3_plus_event(
      RoomVersions::V10, room_id, "m.room.create", "@alice:example.org",
      Json{{"room_version", "10"}}, std::string(""), {}, {}, 1, 1002);
  EXPECT_THROW(pcp::check_create(*no_creator_v10), AuthError);

  const auto no_creator_v11 = make_v3_plus_event(
      RoomVersions::V11, room_id, "m.room.create", "@alice:example.org",
      Json{{"room_version", "11"}}, std::string(""), {}, {}, 1, 1003);
  EXPECT_NO_THROW(pcp::check_create(*no_creator_v11));

  // Несовпадение домена sender и room_id в V1..V11 -> AuthError.
  const auto wrong_domain = make_v3_plus_event(
      RoomVersions::V11, "!room:other.org", "m.room.create", "@alice:example.org",
      Json{{"room_version", "11"}}, std::string(""), {}, {}, 1, 1004);
  EXPECT_THROW(pcp::check_create(*wrong_domain), AuthError);

  // Неизвестная версия комнаты -> AuthError.
  const auto unknown_ver = make_v3_plus_event(
      RoomVersions::V11, room_id, "m.room.create", "@alice:example.org",
      Json{{"room_version", "999_unknown"}}, std::string(""), {}, {}, 1, 1005);
  EXPECT_THROW(pcp::check_create(*unknown_ver), AuthError);

  // MSC4289 additional_creators в V12: валидный список MXID vs некорректный элемент.
  const auto valid_v12 = make_hydra_event(
      RoomVersions::V12, std::nullopt, "m.room.create", "@alice:example.org",
      Json{{"room_version", "12"},
           {"additional_creators", Json::array({"@co_admin:example.org"})}},
      std::string(""), {}, {}, 1, 1006);
  EXPECT_NO_THROW(pcp::check_create(*valid_v12));

  const auto invalid_v12 = make_hydra_event(
      RoomVersions::V12, std::nullopt, "m.room.create", "@alice:example.org",
      Json{{"room_version", "12"},
           {"additional_creators", Json::array({"not_a_user_id"})}},
      std::string(""), {}, {}, 1, 1007);
  EXPECT_THROW(pcp::check_create(*invalid_v12), AuthError);
}

TEST(EventAuthTest, MembershipJoinInviteKickBanAndFederationRules) {
  const RoomVersion rv = RoomVersions::V10;
  const std::string room_id = "!member_auth:example.org";
  const std::string alice = "@alice:example.org";
  const std::string bob = "@bob:example.org";
  const std::string charlie = "@charlie:example.org";
  const std::string dave = "@dave:example.org";
  const std::string remote = "@eve:remote.org";

  const auto create = make_v3_plus_event(
      rv, room_id, "m.room.create", alice,
      Json{{"creator", alice}, {"room_version", "10"}},
      std::string(""), {}, {}, 1, 1000);

  // Первичный вход создателя комнаты сразу после m.room.create.
  const auto alice_join = make_v3_plus_event(
      rv, room_id, "m.room.member", alice, Json{{"membership", "join"}}, alice,
      {create->event_id()}, {create->event_id()}, 2, 1001);
  pcp::AuthEventsMap auth_only_create = {
      {StateKey{"m.room.create", ""}, create},
  };
  EXPECT_NO_THROW(pcp::check_state_dependent_auth_rules(*alice_join, auth_only_create));

  // Уровни прав: Alice=100, Bob=50, Charlie=0; invite=50, kick=50, ban=50.
  const auto pl = make_v3_plus_event(
      rv, room_id, "m.room.power_levels", alice,
      Json{{"users", Json{{alice, 100}, {bob, 50}, {charlie, 0}}},
           {"users_default", 0},
           {"invite", 50},
           {"kick", 50},
           {"ban", 50},
           {"redact", 50}},
      std::string(""), {create->event_id(), alice_join->event_id()},
      {alice_join->event_id()}, 3, 1002);

  const auto join_rules_invite = make_v3_plus_event(
      rv, room_id, "m.room.join_rules", alice, Json{{"join_rule", "invite"}},
      std::string(""), {create->event_id(), alice_join->event_id(), pl->event_id()},
      {pl->event_id()}, 4, 1003);

  const auto join_rules_public = make_v3_plus_event(
      rv, room_id, "m.room.join_rules", alice, Json{{"join_rule", "public"}},
      std::string(""), {create->event_id(), alice_join->event_id(), pl->event_id()},
      {pl->event_id()}, 4, 1004);

  const auto bob_join = make_v3_plus_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "join"}}, bob,
      {create->event_id(), join_rules_public->event_id(), pl->event_id()},
      {join_rules_public->event_id()}, 5, 1005);

  const auto charlie_join = make_v3_plus_event(
      rv, room_id, "m.room.member", charlie, Json{{"membership", "join"}}, charlie,
      {create->event_id(), join_rules_public->event_id(), pl->event_id()},
      {bob_join->event_id()}, 6, 1006);

  // Вход без приглашения в invite-комнату запрещён; в public-комнату — разрешён.
  pcp::AuthEventsMap invite_room_auth = {
      {StateKey{"m.room.create", ""}, create},
      {StateKey{"m.room.power_levels", ""}, pl},
      {StateKey{"m.room.join_rules", ""}, join_rules_invite},
      {StateKey{"m.room.member", alice}, alice_join},
      {StateKey{"m.room.member", bob}, bob_join},
      {StateKey{"m.room.member", charlie}, charlie_join},
  };
  const auto dave_uninvited_join = make_v3_plus_event(
      rv, room_id, "m.room.member", dave, Json{{"membership", "join"}}, dave,
      {create->event_id(), join_rules_invite->event_id(), pl->event_id()},
      {join_rules_invite->event_id()}, 7, 1007);
  EXPECT_THROW(pcp::check_state_dependent_auth_rules(*dave_uninvited_join, invite_room_auth),
               AuthError);

  pcp::AuthEventsMap public_room_auth = invite_room_auth;
  public_room_auth[StateKey{"m.room.join_rules", ""}] = join_rules_public;
  EXPECT_NO_THROW(pcp::check_state_dependent_auth_rules(*dave_uninvited_join, public_room_auth));

  // Приглашение: Bob (PL 50 >= invite 50) может пригласить Dave; Charlie (PL 0) — не может.
  const auto bob_invites_dave = make_v3_plus_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "invite"}}, dave,
      {create->event_id(), pl->event_id(), bob_join->event_id()},
      {charlie_join->event_id()}, 8, 1008);
  EXPECT_NO_THROW(pcp::check_state_dependent_auth_rules(*bob_invites_dave, invite_room_auth));

  const auto charlie_invites_dave = make_v3_plus_event(
      rv, room_id, "m.room.member", charlie, Json{{"membership", "invite"}}, dave,
      {create->event_id(), pl->event_id(), charlie_join->event_id()},
      {charlie_join->event_id()}, 8, 1009);
  EXPECT_THROW(pcp::check_state_dependent_auth_rules(*charlie_invites_dave, invite_room_auth),
               AuthError);

  // После приглашения Dave может войти в invite-комнату.
  pcp::AuthEventsMap dave_invited_auth = invite_room_auth;
  dave_invited_auth[StateKey{"m.room.member", dave}] = bob_invites_dave;
  EXPECT_NO_THROW(pcp::check_state_dependent_auth_rules(*dave_uninvited_join, dave_invited_auth));

  // Кик (leave от другого пользователя): Bob (50) может кикнуть Charlie (0), но не Alice (100).
  const auto bob_kicks_charlie = make_v3_plus_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "leave"}}, charlie,
      {create->event_id(), pl->event_id(), bob_join->event_id(), charlie_join->event_id()},
      {charlie_join->event_id()}, 9, 1010);
  EXPECT_NO_THROW(pcp::check_state_dependent_auth_rules(*bob_kicks_charlie, invite_room_auth));

  const auto bob_kicks_alice = make_v3_plus_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "leave"}}, alice,
      {create->event_id(), pl->event_id(), bob_join->event_id(), alice_join->event_id()},
      {charlie_join->event_id()}, 9, 1011);
  EXPECT_THROW(pcp::check_state_dependent_auth_rules(*bob_kicks_alice, invite_room_auth),
               AuthError);

  // Самостоятельный выход (self-leave) разрешён любому участнику.
  const auto charlie_leaves = make_v3_plus_event(
      rv, room_id, "m.room.member", charlie, Json{{"membership", "leave"}}, charlie,
      {create->event_id(), pl->event_id(), charlie_join->event_id()},
      {charlie_join->event_id()}, 9, 1012);
  EXPECT_NO_THROW(pcp::check_state_dependent_auth_rules(*charlie_leaves, invite_room_auth));

  // Бан: Bob (50) может забанить Charlie (0), но не Alice (100); забаненный не может вернуться.
  const auto bob_bans_charlie = make_v3_plus_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "ban"}}, charlie,
      {create->event_id(), pl->event_id(), bob_join->event_id(), charlie_join->event_id()},
      {charlie_join->event_id()}, 10, 1013);
  EXPECT_NO_THROW(pcp::check_state_dependent_auth_rules(*bob_bans_charlie, invite_room_auth));

  const auto bob_bans_alice = make_v3_plus_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "ban"}}, alice,
      {create->event_id(), pl->event_id(), bob_join->event_id(), alice_join->event_id()},
      {charlie_join->event_id()}, 10, 1014);
  EXPECT_THROW(pcp::check_state_dependent_auth_rules(*bob_bans_alice, invite_room_auth),
               AuthError);

  pcp::AuthEventsMap charlie_banned_auth = public_room_auth;
  charlie_banned_auth[StateKey{"m.room.member", charlie}] = bob_bans_charlie;
  EXPECT_THROW(pcp::check_state_dependent_auth_rules(*charlie_join, charlie_banned_auth),
               AuthError);

  // Запрет федерации (m.federate: false): удалённый пользователь не может войти.
  const auto no_fed_create = make_v3_plus_event(
      rv, room_id, "m.room.create", alice,
      Json{{"creator", alice}, {"room_version", "10"}, {"m.federate", false}},
      std::string(""), {}, {}, 1, 1000);
  pcp::AuthEventsMap no_fed_auth = public_room_auth;
  no_fed_auth[StateKey{"m.room.create", ""}] = no_fed_create;
  const auto remote_join = make_v3_plus_event(
      rv, room_id, "m.room.member", remote, Json{{"membership", "join"}}, remote,
      {no_fed_create->event_id(), join_rules_public->event_id(), pl->event_id()},
      {join_rules_public->event_id()}, 11, 1015);
  EXPECT_THROW(pcp::check_state_dependent_auth_rules(*remote_join, no_fed_auth), AuthError);
}

TEST(EventAuthTest, PowerLevelsAndRedactionRules) {
  const RoomVersion rv = RoomVersions::V10;
  const std::string room_id = "!pl_redact:example.org";
  const std::string alice = "@alice:example.org";
  const std::string bob = "@bob:example.org";
  const std::string charlie = "@charlie:example.org";

  const auto create = make_v3_plus_event(
      rv, room_id, "m.room.create", alice,
      Json{{"creator", alice}, {"room_version", "10"}},
      std::string(""), {}, {}, 1, 1000);
  const auto alice_join = make_v3_plus_event(
      rv, room_id, "m.room.member", alice, Json{{"membership", "join"}}, alice,
      {create->event_id()}, {create->event_id()}, 2, 1001);
  const auto bob_join = make_v3_plus_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "join"}}, bob,
      {create->event_id()}, {alice_join->event_id()}, 3, 1002);
  const auto charlie_join = make_v3_plus_event(
      rv, room_id, "m.room.member", charlie, Json{{"membership", "join"}}, charlie,
      {create->event_id()}, {bob_join->event_id()}, 4, 1003);

  const auto pl_initial = make_v3_plus_event(
      rv, room_id, "m.room.power_levels", alice,
      Json{{"users", Json{{alice, 100}, {bob, 50}, {charlie, 0}}},
           {"users_default", 0},
           {"events", Json{{"m.room.power_levels", 50}}},
           {"events_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50},
           {"redact", 50}},
      std::string(""), {create->event_id(), alice_join->event_id()},
      {charlie_join->event_id()}, 5, 1004);

  pcp::AuthEventsMap auth = {
      {StateKey{"m.room.create", ""}, create},
      {StateKey{"m.room.power_levels", ""}, pl_initial},
      {StateKey{"m.room.member", alice}, alice_join},
      {StateKey{"m.room.member", bob}, bob_join},
      {StateKey{"m.room.member", charlie}, charlie_join},
  };

  // Bob (PL 50) может поднять Charlie до 50 и снизить свой уровень до 20.
  const auto bob_valid_pl = make_v3_plus_event(
      rv, room_id, "m.room.power_levels", bob,
      Json{{"users", Json{{alice, 100}, {bob, 20}, {charlie, 50}}},
           {"users_default", 0},
           {"events", Json{{"m.room.power_levels", 50}}},
           {"events_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50},
           {"redact", 50}},
      std::string(""), {create->event_id(), pl_initial->event_id(), bob_join->event_id()},
      {pl_initial->event_id()}, 6, 1005);
  EXPECT_NO_THROW(pcp::check_power_levels(rv, *bob_valid_pl, auth));

  // Bob (PL 50) не может поднять Charlie выше собственного уровня (60 > 50).
  const auto bob_escalate_pl = make_v3_plus_event(
      rv, room_id, "m.room.power_levels", bob,
      Json{{"users", Json{{alice, 100}, {bob, 50}, {charlie, 60}}},
           {"users_default", 0},
           {"events", Json{{"m.room.power_levels", 50}}},
           {"events_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50},
           {"redact", 50}},
      std::string(""), {create->event_id(), pl_initial->event_id(), bob_join->event_id()},
      {pl_initial->event_id()}, 6, 1006);
  EXPECT_THROW(pcp::check_power_levels(rv, *bob_escalate_pl, auth), AuthError);

  // Bob (PL 50) не может понизить Alice (PL 100).
  const auto bob_demote_alice = make_v3_plus_event(
      rv, room_id, "m.room.power_levels", bob,
      Json{{"users", Json{{alice, 40}, {bob, 50}, {charlie, 0}}},
           {"users_default", 0},
           {"events", Json{{"m.room.power_levels", 50}}},
           {"events_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50},
           {"redact", 50}},
      std::string(""), {create->event_id(), pl_initial->event_id(), bob_join->event_id()},
      {pl_initial->event_id()}, 6, 1007);
  EXPECT_THROW(pcp::check_power_levels(rv, *bob_demote_alice, auth), AuthError);

  // В V10+ строковые значения уровней прав запрещены (enforce_int_power_levels -> SynapseError).
  const auto string_pl_v10 = make_v3_plus_event(
      rv, room_id, "m.room.power_levels", alice,
      Json{{"users", Json{{alice, 100}, {bob, "50"}}}},
      std::string(""), {create->event_id(), pl_initial->event_id(), alice_join->event_id()},
      {pl_initial->event_id()}, 6, 1008);
  EXPECT_THROW(pcp::check_power_levels(rv, *string_pl_v10, auth), SynapseError);

  // Редакция (m.room.redaction):
  // 1) Модератор (Bob, PL 50 >= redact 50) редактирует без отложенной проверки авторства (false).
  const auto mod_redact = make_v3_plus_event(
      rv, room_id, "m.room.redaction", bob, Json{{"reason", "mod"}}, std::nullopt,
      {create->event_id(), pl_initial->event_id(), bob_join->event_id()},
      {pl_initial->event_id()}, 7, 1010);
  EXPECT_FALSE(pcp::check_redaction(rv, *mod_redact, auth));

  // 2) Обычный пользователь (Charlie, PL 0 < redact 50) в комнате V10:
  //    check_redaction возвращает true и выставляет need_to_check_redaction().
  const auto user_redact = make_v3_plus_event(
      rv, room_id, "m.room.redaction", charlie, Json{{"reason", "typo"}}, std::nullopt,
      {create->event_id(), pl_initial->event_id(), charlie_join->event_id()},
      {pl_initial->event_id()}, 7, 1011);
  EXPECT_TRUE(pcp::check_redaction(rv, *user_redact, auth));
  EXPECT_TRUE(user_redact->internal_metadata().need_to_check_redaction());

  // 3) В комнате V1 обычный пользователь не может редактировать событие чужого домена.
  Json v1_red_dict = {
      {"event_id", "$red1:example.org"},
      {"room_id", room_id},
      {"type", "m.room.redaction"},
      {"sender", charlie},
      {"origin", "example.org"},
      {"redacts", "$victim:other.org"},
      {"content", Json::object()},
      {"auth_events", Json::array()},
      {"prev_events", Json::array()},
      {"depth", 8},
      {"origin_server_ts", 1012},
      {"hashes", Json{{"sha256", "h"}}},
      {"signatures", Json{{"example.org", Json{{"ed25519:1", "s"}}}}},
  };
  const auto v1_cross_domain_redact = EventBase::from_dict(v1_red_dict, RoomVersions::V1);
  EXPECT_THROW(static_cast<void>(pcp::check_redaction(RoomVersions::V1, *v1_cross_domain_redact, auth)),
               AuthError);

  // Пакетная авторизация через InMemoryEventSourceStore.
  pcp::InMemoryEventSourceStore event_store;
  event_store.add_event(create);
  event_store.add_event(alice_join);
  event_store.add_event(pl_initial);
  EXPECT_NO_THROW(pcp::check_auth_rules_for_event(event_store, *alice_join));
}

TEST(VisibilityTest, HistoryVisibilityAndIgnoredUsers) {
  const std::string room_id = "!vis:example.org";
  const std::string alice = "@alice:example.org";
  const std::string bob = "@bob:example.org";

  const auto hv_joined = make_v3_plus_event(
      RoomVersions::V10, room_id, "m.room.history_visibility", alice,
      Json{{"history_visibility", "joined"}}, std::string(""));
  const auto hv_world = make_v3_plus_event(
      RoomVersions::V10, room_id, "m.room.history_visibility", alice,
      Json{{"history_visibility", "world_readable"}}, std::string(""));
  const auto alice_join = make_v3_plus_event(
      RoomVersions::V10, room_id, "m.room.member", alice,
      Json{{"membership", "join"}}, alice);
  const auto msg = make_v3_plus_event(
      RoomVersions::V10, room_id, "m.room.message", alice,
      Json{{"msgtype", "m.text"}, {"body", "visible?"}});

  // При history_visibility = "joined" событие видно только участникам в состоянии join.
  pcp::types::StateMap<EventPtr> state_joined = {
      {StateKey{"m.room.history_visibility", ""}, hv_joined},
      {StateKey{"m.room.member", alice}, alice_join},
  };
  EXPECT_TRUE(pcp::check_visibility(alice, *msg, state_joined).allowed);
  EXPECT_FALSE(pcp::check_visibility(bob, *msg, state_joined).allowed);

  // При history_visibility = "world_readable" событие видно и не-участнику.
  pcp::types::StateMap<EventPtr> state_world = {
      {StateKey{"m.room.history_visibility", ""}, hv_world},
  };
  EXPECT_TRUE(pcp::check_visibility(bob, *msg, state_world, /*is_peeking=*/true).allowed);
}

// ============================================================================
// 4. Server ACL: glob-сопоставление, приоритет deny-wins, блокировка IP-литералов
// ============================================================================

TEST(ServerAclTest, IpLiteralDetection) {
  using pcp::state::is_ip_literal;
  using pcp::state::is_ipv4_literal;
  using pcp::state::is_ipv6_literal;

  EXPECT_TRUE(is_ipv4_literal("127.0.0.1"));
  EXPECT_TRUE(is_ipv4_literal("0.0.0.0"));
  EXPECT_TRUE(is_ipv4_literal("192.168.10.255"));
  EXPECT_FALSE(is_ipv4_literal("01.2.3.4"));       // Ведущий ноль запрещён.
  EXPECT_FALSE(is_ipv4_literal("256.0.0.1"));      // Октет > 255.
  EXPECT_FALSE(is_ipv4_literal("1.2.3"));          // Меньше 4 октетов.
  EXPECT_FALSE(is_ipv4_literal("1.2.3.4:8448"));   // С портом не является чистым IPv4.
  EXPECT_FALSE(is_ipv4_literal("example.org"));

  EXPECT_TRUE(is_ipv6_literal("[::1]"));
  EXPECT_TRUE(is_ipv6_literal("[2001:db8::1]"));
  EXPECT_FALSE(is_ipv6_literal("::1"));
  EXPECT_FALSE(is_ipv6_literal("example.org"));

  EXPECT_TRUE(is_ip_literal("10.0.0.1"));
  EXPECT_TRUE(is_ip_literal("[fe80::1]"));
  EXPECT_FALSE(is_ip_literal("matrix.org"));
}

TEST(ServerAclTest, GlobMatchingDenyWinsAndIpBlocking) {
  using pcp::state::ServerAclEvaluator;

  // Разрешены все серверы, кроме evil-поддоменов, bad?.example.org и IP-литералов.
  const ServerAclEvaluator acl(
      /*allow_ip_literals=*/false,
      /*allow=*/{"*", "bad.example.org"},
      /*deny=*/{"*.evil.org", "bad.example.org", "spam?.net", "a*b?.test"});

  // Обычные домены и регистронезависимость.
  EXPECT_TRUE(acl.server_matches_acl_event("matrix.org"));
  EXPECT_TRUE(acl.server_matches_acl_event("MATRIX.ORG"));
  EXPECT_TRUE(acl.server_matches_acl_event("evil.org"));  // "*.evil.org" требует ведущую точку.

  // Приоритет deny над allow (deny-wins), включая exact, suffix и сложные glob-шаблоны.
  EXPECT_FALSE(acl.server_matches_acl_event("sub.evil.org"));
  EXPECT_FALSE(acl.server_matches_acl_event("SUB.EVIL.ORG"));
  EXPECT_FALSE(acl.server_matches_acl_event("bad.example.org"));
  EXPECT_FALSE(acl.server_matches_acl_event("BAD.EXAMPLE.ORG"));
  EXPECT_FALSE(acl.server_matches_acl_event("spam1.net"));
  EXPECT_TRUE(acl.server_matches_acl_event("spam12.net"));
  EXPECT_FALSE(acl.server_matches_acl_event("a_mid_b9.test"));
  EXPECT_TRUE(acl.server_matches_acl_event("a_mid_b.test"));

  // Блокировка IPv4 и IPv6 литералов при allow_ip_literals == false.
  EXPECT_FALSE(acl.server_matches_acl_event("1.2.3.4"));
  EXPECT_FALSE(acl.server_matches_acl_event("[::1]"));

  // При allow_ip_literals == true IP-литералы разрешены (если не попали в deny).
  const ServerAclEvaluator allow_ip_acl(
      /*allow_ip_literals=*/true,
      /*allow=*/{"*"},
      /*deny=*/{"10.0.0.1"});
  EXPECT_TRUE(allow_ip_acl.server_matches_acl_event("1.2.3.4"));
  EXPECT_TRUE(allow_ip_acl.server_matches_acl_event("[::1]"));
  EXPECT_FALSE(allow_ip_acl.server_matches_acl_event("10.0.0.1"));

  // По умолчанию запрещено всё (пустой allow).
  const ServerAclEvaluator empty_allow(/*allow_ip_literals=*/true, {}, {});
  EXPECT_FALSE(empty_allow.server_matches_acl_event("matrix.org"));

  // Разбор из события m.room.server_acl с устойчивостью к некорректным типам полей.
  const auto acl_event = make_v3_plus_event(
      RoomVersions::V10, "!acl:example.org", "m.room.server_acl", "@alice:example.org",
      Json{{"allow_ip_literals", false},
           {"allow", Json::array({"*.good.org", 42, nullptr})},
           {"deny", Json::array({"blocked.good.org", true})}},
      std::string(""));
  const auto from_ev = pcp::state::server_acl_evaluator_from_event(*acl_event);
  EXPECT_FALSE(from_ev.allow_ip_literals());
  EXPECT_TRUE(from_ev.server_matches_acl_event("chat.good.org"));
  EXPECT_FALSE(from_ev.server_matches_acl_event("blocked.good.org"));
  EXPECT_FALSE(from_ev.server_matches_acl_event("other.org"));
  EXPECT_FALSE(from_ev.server_matches_acl_event("127.0.0.1"));

  // Проверка check_server_matches_acl из visibility.hpp (с автоматическим отрезанием порта).
  const auto vis_acl = pcp::server_acl_evaluator_from_event(*acl_event);
  EXPECT_NO_THROW(pcp::check_server_matches_acl(vis_acl, "chat.good.org:8448"));
  EXPECT_THROW(pcp::check_server_matches_acl(vis_acl, "blocked.good.org:8448"), AuthError);
}

// ============================================================================
// 5. State Resolution V1 и V2 / V2.1 (конфликтующие power_levels и membership)
// ============================================================================

TEST(StateResolutionTest, V1ConflictingPowerLevelsAndMembershipFork) {
  const std::string room_id = "!sr_v1:example.org";
  const std::string alice = "@alice:example.org";
  const std::string bob = "@bob:example.org";
  const std::string charlie = "@charlie:example.org";

  // Базовая цепочка: create -> alice join -> pl0 (Alice=100, Bob=50) -> join_rules -> bob & charlie join.
  const auto create = make_v1_event(
      "$create:example.org", room_id, "m.room.create", alice,
      Json{{"creator", alice}}, std::string(""), {}, {}, 1, 1000);
  const auto alice_join = make_v1_event(
      "$ajoin:example.org", room_id, "m.room.member", alice,
      Json{{"membership", "join"}}, alice, {create->event_id()}, {create->event_id()}, 2, 1001);
  const auto pl0 = make_v1_event(
      "$pl0:example.org", room_id, "m.room.power_levels", alice,
      Json{{"users", Json{{alice, 100}, {bob, 50}, {charlie, 0}}},
           {"users_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50}},
      std::string(""), {create->event_id(), alice_join->event_id()}, {alice_join->event_id()}, 3, 1002);
  const auto jr = make_v1_event(
      "$jr:example.org", room_id, "m.room.join_rules", alice,
      Json{{"join_rule", "public"}}, std::string(""),
      {create->event_id(), alice_join->event_id(), pl0->event_id()}, {pl0->event_id()}, 4, 1003);
  const auto bob_join = make_v1_event(
      "$bjoin:example.org", room_id, "m.room.member", bob,
      Json{{"membership", "join"}}, bob, {create->event_id(), jr->event_id(), pl0->event_id()},
      {jr->event_id()}, 5, 1004);
  const auto charlie_join = make_v1_event(
      "$cjoin:example.org", room_id, "m.room.member", charlie,
      Json{{"membership", "join"}}, charlie, {create->event_id(), jr->event_id(), pl0->event_id()},
      {bob_join->event_id()}, 6, 1005);

  // Ветка A: Alice (PL 100) понижает Bob до PL 0 (depth=10 > depth ветки B).
  const auto pl_demote = make_v1_event(
      "$pl_demote:example.org", room_id, "m.room.power_levels", alice,
      Json{{"users", Json{{alice, 100}, {bob, 0}, {charlie, 0}}},
           {"users_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50}},
      std::string(""), {create->event_id(), alice_join->event_id(), pl0->event_id()},
      {charlie_join->event_id()}, 10, 2000);

  // Ветка B: Bob (по старому PL 50) пытается забанить Charlie (depth=7).
  const auto bob_bans_charlie = make_v1_event(
      "$cban:example.org", room_id, "m.room.member", bob,
      Json{{"membership", "ban"}}, charlie,
      {create->event_id(), pl0->event_id(), bob_join->event_id(), charlie_join->event_id()},
      {charlie_join->event_id()}, 7, 1500);

  const pcp::state::EventMap all_events = {
      {create->event_id(), create},
      {alice_join->event_id(), alice_join},
      {pl0->event_id(), pl0},
      {jr->event_id(), jr},
      {bob_join->event_id(), bob_join},
      {charlie_join->event_id(), charlie_join},
      {pl_demote->event_id(), pl_demote},
      {bob_bans_charlie->event_id(), bob_bans_charlie},
  };

  pcp::state::StateMap branch_a = {
      {StateKey{"m.room.create", ""}, create->event_id()},
      {StateKey{"m.room.join_rules", ""}, jr->event_id()},
      {StateKey{"m.room.power_levels", ""}, pl_demote->event_id()},
      {StateKey{"m.room.member", alice}, alice_join->event_id()},
      {StateKey{"m.room.member", bob}, bob_join->event_id()},
      {StateKey{"m.room.member", charlie}, charlie_join->event_id()},
  };
  pcp::state::StateMap branch_b = {
      {StateKey{"m.room.create", ""}, create->event_id()},
      {StateKey{"m.room.join_rules", ""}, jr->event_id()},
      {StateKey{"m.room.power_levels", ""}, pl0->event_id()},
      {StateKey{"m.room.member", alice}, alice_join->event_id()},
      {StateKey{"m.room.member", bob}, bob_join->event_id()},
      {StateKey{"m.room.member", charlie}, bob_bans_charlie->event_id()},
  };

  const std::vector<pcp::state::StateMap> state_sets = {branch_a, branch_b};
  const auto factory = [&all_events](const std::set<std::string>& ids) {
    pcp::state::EventMap out;
    for (const auto& id : ids) {
      if (const auto it = all_events.find(id); it != all_events.end()) {
        out.emplace(id, it->second);
      }
    }
    return out;
  };

  // В 4-фазном State Resolution v1 сначала разрешается m.room.power_levels (побеждает
  // pl_demote с большей глубиной), а затем при проверке m.room.member бан Charlie от Bob
  // отклоняется из-за пониженных прав Bob — Charlie остаётся в состоянии join!
  const pcp::state::StateMap resolved = pcp::state::v1::resolve_events_with_store(
      room_id, RoomVersions::V1, state_sets, &all_events, factory);

  EXPECT_EQ(resolved.at(StateKey{"m.room.power_levels", ""}), pl_demote->event_id());
  EXPECT_EQ(resolved.at(StateKey{"m.room.member", charlie}), charlie_join->event_id());
}

TEST(StateResolutionTest, V2PowerLevelsAndMembershipForkWithConflictCache) {
  const RoomVersion rv = RoomVersions::V10;
  const std::string room_id = "!sr_v2:example.org";
  const std::string alice = "@alice:example.org";
  const std::string bob = "@bob:example.org";
  const std::string charlie = "@charlie:example.org";

  const auto create = make_v3_plus_event(
      rv, room_id, "m.room.create", alice,
      Json{{"creator", alice}, {"room_version", "10"}},
      std::string(""), {}, {}, 1, 1000);
  const auto alice_join = make_v3_plus_event(
      rv, room_id, "m.room.member", alice, Json{{"membership", "join"}}, alice,
      {create->event_id()}, {create->event_id()}, 2, 1001);
  const auto pl0 = make_v3_plus_event(
      rv, room_id, "m.room.power_levels", alice,
      Json{{"users", Json{{alice, 100}, {bob, 50}, {charlie, 0}}},
           {"users_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50}},
      std::string(""), {create->event_id(), alice_join->event_id()},
      {alice_join->event_id()}, 3, 1002);
  const auto jr = make_v3_plus_event(
      rv, room_id, "m.room.join_rules", alice, Json{{"join_rule", "public"}},
      std::string(""), {create->event_id(), alice_join->event_id(), pl0->event_id()},
      {pl0->event_id()}, 4, 1003);
  const auto bob_join = make_v3_plus_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "join"}}, bob,
      {create->event_id(), jr->event_id(), pl0->event_id()}, {jr->event_id()}, 5, 1004);
  const auto charlie_join = make_v3_plus_event(
      rv, room_id, "m.room.member", charlie, Json{{"membership", "join"}}, charlie,
      {create->event_id(), jr->event_id(), pl0->event_id()}, {bob_join->event_id()}, 6, 1005);

  // Ветка A: Alice (PL 100) понижает Bob до PL 0 в момент ts=2000 (позже по времени!).
  const auto pl_demote = make_v3_plus_event(
      rv, room_id, "m.room.power_levels", alice,
      Json{{"users", Json{{alice, 100}, {bob, 0}, {charlie, 0}}},
           {"users_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50}},
      std::string(""), {create->event_id(), alice_join->event_id(), pl0->event_id()},
      {charlie_join->event_id()}, 7, 2000);

  // Ветка B: Bob (PL 50) банит Charlie (ts=1500) и меняет тему комнаты (ts=1600, требует PL 50).
  const auto bob_bans_charlie = make_v3_plus_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "ban"}}, charlie,
      {create->event_id(), pl0->event_id(), bob_join->event_id(), charlie_join->event_id()},
      {charlie_join->event_id()}, 7, 1500);
  const auto bob_topic = make_v3_plus_event(
      rv, room_id, "m.room.topic", bob, Json{{"topic", "Hijacked by Bob"}},
      std::string(""), {create->event_id(), pl0->event_id(), bob_join->event_id()},
      {bob_bans_charlie->event_id()}, 8, 1600);

  InMemoryStateResStore store;
  for (const auto& ev : {create, alice_join, pl0, jr, bob_join, charlie_join,
                         pl_demote, bob_bans_charlie, bob_topic}) {
    store.add(ev);
  }

  pcp::state::StateMap branch_a = {
      {StateKey{"m.room.create", ""}, create->event_id()},
      {StateKey{"m.room.join_rules", ""}, jr->event_id()},
      {StateKey{"m.room.power_levels", ""}, pl_demote->event_id()},
      {StateKey{"m.room.member", alice}, alice_join->event_id()},
      {StateKey{"m.room.member", bob}, bob_join->event_id()},
      {StateKey{"m.room.member", charlie}, charlie_join->event_id()},
  };
  pcp::state::StateMap branch_b = {
      {StateKey{"m.room.create", ""}, create->event_id()},
      {StateKey{"m.room.join_rules", ""}, jr->event_id()},
      {StateKey{"m.room.power_levels", ""}, pl0->event_id()},
      {StateKey{"m.room.member", alice}, alice_join->event_id()},
      {StateKey{"m.room.member", bob}, bob_join->event_id()},
      {StateKey{"m.room.member", charlie}, bob_bans_charlie->event_id()},
      {StateKey{"m.room.topic", ""}, bob_topic->event_id()},
  };

  // Проверяем, что v2::separate считает отсутствующий в одной из веток ключ конфликтным.
  const std::vector<pcp::state::StateMap> state_sets = {branch_a, branch_b};
  const auto sep = pcp::state::v2::separate(state_sets);
  EXPECT_TRUE(sep.conflicted_state.contains(StateKey{"m.room.topic", ""}));
  EXPECT_TRUE(sep.conflicted_state.contains(StateKey{"m.room.power_levels", ""}));
  EXPECT_TRUE(sep.conflicted_state.contains(StateKey{"m.room.member", charlie}));

  pcp::state::MapConflictCache cache;
  const pcp::state::StateMap resolved = pcp::state::v2::resolve_events_with_store(
      /*clock=*/nullptr, room_id, rv, state_sets, /*event_map=*/nullptr, store, &cache);

  // В State Res v2 pl_demote (PL отправителя 100) сортируется раньше bob_bans_charlie (PL 50),
  // несмотря на более поздний timestamp; поэтому бан и изменение темы от Bob не проходят
  // итеративную проверку авторизации!
  EXPECT_EQ(resolved.at(StateKey{"m.room.power_levels", ""}), pl_demote->event_id());
  EXPECT_EQ(resolved.at(StateKey{"m.room.member", charlie}), charlie_join->event_id());
  EXPECT_FALSE(resolved.contains(StateKey{"m.room.topic", ""}));

  // Повторный вызов попадает в ConflictCache и возвращает идентичный результат.
  EXPECT_EQ(cache.size(), 1U);
  const pcp::state::StateMap resolved_cached = pcp::state::v2::resolve_events_with_store(
      /*clock=*/nullptr, room_id, rv, state_sets, /*event_map=*/nullptr, store, &cache);
  EXPECT_EQ(resolved_cached, resolved);
  EXPECT_EQ(cache.size(), 1U);
}

TEST(StateResolutionTest, V2_1HydraCreatorPowerAndForkResolution) {
  const RoomVersion rv = RoomVersions::V12;
  const std::string alice = "@alice:example.org";
  const std::string bob = "@bob:example.org";
  const std::string charlie = "@charlie:example.org";

  // В V12 / HydraV11: m.room.create без room_id, создатель Alice обладает creator power (MSC4289),
  // и create event неявно входит в auth_events всех остальных событий.
  const auto create = make_hydra_event(
      rv, std::nullopt, "m.room.create", alice, Json{{"room_version", "12"}},
      std::string(""), {}, {}, 1, 1000);
  const std::string room_id = create->room_id();

  const auto alice_join = make_hydra_event(
      rv, room_id, "m.room.member", alice, Json{{"membership", "join"}}, alice,
      {}, {create->event_id()}, 2, 1001);

  // В V12 создатель НЕ указывается в content.users (иначе AuthError); Bob имеет PL 100.
  const auto pl0 = make_hydra_event(
      rv, room_id, "m.room.power_levels", alice,
      Json{{"users", Json{{bob, 100}, {charlie, 0}}},
           {"users_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50}},
      std::string(""), {alice_join->event_id()}, {alice_join->event_id()}, 3, 1002);

  const auto jr = make_hydra_event(
      rv, room_id, "m.room.join_rules", alice, Json{{"join_rule", "public"}},
      std::string(""), {alice_join->event_id(), pl0->event_id()}, {pl0->event_id()}, 4, 1003);

  const auto bob_join = make_hydra_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "join"}}, bob,
      {jr->event_id(), pl0->event_id()}, {jr->event_id()}, 5, 1004);

  const auto charlie_join = make_hydra_event(
      rv, room_id, "m.room.member", charlie, Json{{"membership", "join"}}, charlie,
      {jr->event_id(), pl0->event_id()}, {bob_join->event_id()}, 6, 1005);

  // Ветка A: создатель Alice (creator power = 2^53 > 100) понижает Bob с 100 до 0.
  const auto pl_demote = make_hydra_event(
      rv, room_id, "m.room.power_levels", alice,
      Json{{"users", Json{{bob, 0}, {charlie, 0}}},
           {"users_default", 0},
           {"state_default", 50},
           {"ban", 50},
           {"kick", 50}},
      std::string(""), {alice_join->event_id(), pl0->event_id()},
      {charlie_join->event_id()}, 7, 2500);

  // Ветка B: Bob (PL 100) пытается забанить Charlie и переключить join_rules на invite.
  const auto bob_bans_charlie = make_hydra_event(
      rv, room_id, "m.room.member", bob, Json{{"membership", "ban"}}, charlie,
      {pl0->event_id(), bob_join->event_id(), charlie_join->event_id()},
      {charlie_join->event_id()}, 7, 1500);
  const auto bob_jr_invite = make_hydra_event(
      rv, room_id, "m.room.join_rules", bob, Json{{"join_rule", "invite"}},
      std::string(""), {pl0->event_id(), bob_join->event_id()},
      {bob_bans_charlie->event_id()}, 8, 1600);

  InMemoryStateResStore store;
  for (const auto& ev : {create, alice_join, pl0, jr, bob_join, charlie_join,
                         pl_demote, bob_bans_charlie, bob_jr_invite}) {
    store.add(ev);
  }

  pcp::state::StateMap branch_a = {
      {StateKey{"m.room.create", ""}, create->event_id()},
      {StateKey{"m.room.join_rules", ""}, jr->event_id()},
      {StateKey{"m.room.power_levels", ""}, pl_demote->event_id()},
      {StateKey{"m.room.member", alice}, alice_join->event_id()},
      {StateKey{"m.room.member", bob}, bob_join->event_id()},
      {StateKey{"m.room.member", charlie}, charlie_join->event_id()},
  };
  pcp::state::StateMap branch_b = {
      {StateKey{"m.room.create", ""}, create->event_id()},
      {StateKey{"m.room.join_rules", ""}, bob_jr_invite->event_id()},
      {StateKey{"m.room.power_levels", ""}, pl0->event_id()},
      {StateKey{"m.room.member", alice}, alice_join->event_id()},
      {StateKey{"m.room.member", bob}, bob_join->event_id()},
      {StateKey{"m.room.member", charlie}, bob_bans_charlie->event_id()},
  };

  const std::vector<pcp::state::StateMap> state_sets = {branch_a, branch_b};
  const pcp::state::StateMap resolved = pcp::state::v2::resolve_events_with_store(
      /*clock=*/nullptr, room_id, rv, state_sets, /*event_map=*/nullptr, store);

  // В V2.1 (MSC4297 + MSC4289) событие создателя Alice (pl_demote) обгоняет события Bob (PL 100),
  // поэтому после деградации прав Bob его бан Charlie и смена join_rules отклоняются!
  EXPECT_EQ(resolved.at(StateKey{"m.room.power_levels", ""}), pl_demote->event_id());
  EXPECT_EQ(resolved.at(StateKey{"m.room.member", charlie}), charlie_join->event_id());
  EXPECT_EQ(resolved.at(StateKey{"m.room.join_rules", ""}), jr->event_id());
}

// ============================================================================
// 6. PushRuleEvaluator: базовые правила и пользовательские правила всех классов
// ============================================================================

TEST(PushRuleEvaluatorTest, BaseRulesMasterNoticesInviteMemberRoomnotifAndMentions) {
  namespace pu = pcp::push;

  const std::string room_id = "!push:example.org";
  const std::string alice = "@alice:example.org";
  const std::string bob = "@bob:example.org";
  const std::string charlie = "@charlie:example.org";

  const pu::FilteredPushRules default_rules(
      pu::PushRules{}, /*enabled_map=*/{}, pu::FilteredPushRulesFlags{});

  // 1. Базовое правило .m.rule.master (отключено по умолчанию; при включении гасит всё).
  {
    const auto mention_ev = make_v3_plus_event(
        RoomVersions::V10, room_id, "m.room.message", bob,
        Json{{"msgtype", "m.text"},
             {"body", "Hey Alice"},
             {"m.mentions", Json{{"user_ids", Json::array({alice})}}}});

    const auto actions_normal = pu::PushRuleEvaluator::from_event(*mention_ev, 5, 0)
                                    .run(default_rules, alice, "Alice");
    EXPECT_TRUE(has_notify_action(actions_normal));
    EXPECT_TRUE(has_tweak_action(actions_normal, "highlight", Json(true)));

    const pu::FilteredPushRules master_enabled(
        pu::PushRules{},
        {{"global/override/.m.rule.master", true}},
        pu::FilteredPushRulesFlags{});
    const auto actions_muted = pu::PushRuleEvaluator::from_event(*mention_ev, 5, 0)
                                   .run(master_enabled, alice, "Alice");
    EXPECT_TRUE(actions_muted.empty());
  }

  // 2. .m.rule.suppress_notices: m.notice подавляется, обычный m.text уведомляет.
  {
    const auto notice_ev = make_v3_plus_event(
        RoomVersions::V10, room_id, "m.room.message", bob,
        Json{{"msgtype", "m.notice"}, {"body", "Automated bot notice"}});
    const auto notice_actions = pu::PushRuleEvaluator::from_event(*notice_ev, 5, 0)
                                    .run(default_rules, alice, "Alice");
    EXPECT_TRUE(notice_actions.empty());

    const auto text_ev = make_v3_plus_event(
        RoomVersions::V10, room_id, "m.room.message", bob,
        Json{{"msgtype", "m.text"}, {"body", "Regular chat message"}});
    const auto text_actions = pu::PushRuleEvaluator::from_event(*text_ev, 5, 0)
                                  .run(default_rules, alice, "Alice");
    EXPECT_TRUE(has_notify_action(text_actions));
    EXPECT_FALSE(has_tweak_action(text_actions, "highlight", Json(true)));
  }

  // 3. .m.rule.invite_for_me и .m.rule.member_event:
  //    приглашение адресованное нам -> notify + sound (highlight=false);
  //    приглашение чужого пользователя или join -> подавляется .m.rule.member_event.
  {
    const auto invite_me = make_v3_plus_event(
        RoomVersions::V10, room_id, "m.room.member", bob,
        Json{{"membership", "invite"}}, alice);
    const auto invite_actions = pu::PushRuleEvaluator::from_event(*invite_me, 2, 0)
                                    .run(default_rules, alice, "Alice");
    EXPECT_TRUE(has_notify_action(invite_actions));
    EXPECT_TRUE(has_tweak_action(invite_actions, "sound", Json("default")));
    EXPECT_TRUE(has_tweak_action(invite_actions, "highlight", Json(false)));

    const auto invite_other = make_v3_plus_event(
        RoomVersions::V10, room_id, "m.room.member", bob,
        Json{{"membership", "invite"}}, charlie);
    EXPECT_TRUE(pu::PushRuleEvaluator::from_event(*invite_other, 3, 0)
                    .run(default_rules, alice, "Alice")
                    .empty());

    const auto join_ev = make_v3_plus_event(
        RoomVersions::V10, room_id, "m.room.member", charlie,
        Json{{"membership", "join"}}, charlie);
    EXPECT_TRUE(pu::PushRuleEvaluator::from_event(*join_ev, 3, 0)
                    .run(default_rules, alice, "Alice")
                    .empty());
  }

  // 4. .m.rule.roomnotif (@room в body без m.mentions + проверка sender_notification_permission).
  {
    const auto room_ping = make_v3_plus_event(
        RoomVersions::V10, room_id, "m.room.message", bob,
        Json{{"msgtype", "m.text"}, {"body", "Attention @room please read"}});

    // При PL отправителя 50 >= default notifications.room (50) срабатывает highlight.
    const auto actions_mod = pu::PushRuleEvaluator::from_event(*room_ping, 10, 50)
                                 .run(default_rules, alice, "Alice");
    EXPECT_TRUE(has_notify_action(actions_mod));
    EXPECT_TRUE(has_tweak_action(actions_mod, "highlight", Json(true)));

    // При PL отправителя 0 < 50 правило .m.rule.roomnotif не срабатывает (обычное уведомление без highlight).
    const auto actions_user = pu::PushRuleEvaluator::from_event(*room_ping, 10, 0)
                                  .run(default_rules, alice, "Alice");
    EXPECT_TRUE(has_notify_action(actions_user));
    EXPECT_FALSE(has_tweak_action(actions_user, "highlight", Json(true)));

    // При кастомном пороге notifications.room = 10 отправитель с PL 20 вызывает highlight.
    const auto actions_custom_pl =
        pu::PushRuleEvaluator::from_event(*room_ping, 10, 20, {{"room", 10}})
            .run(default_rules, alice, "Alice");
    EXPECT_TRUE(has_tweak_action(actions_custom_pl, "highlight", Json(true)));
  }

  // 5. .m.rule.is_user_mention (MSC3952 m.mentions.user_ids) и подавление устаревших правил.
  {
    const auto mention_alice = make_v3_plus_event(
        RoomVersions::V10, room_id, "m.room.message", bob,
        Json{{"msgtype", "m.text"},
             {"body", "Ping!"},
             {"m.mentions", Json{{"user_ids", Json::array({alice})}}}});
    const auto alice_actions = pu::PushRuleEvaluator::from_event(*mention_alice, 5, 0)
                                   .run(default_rules, alice, "Alice");
    EXPECT_TRUE(has_notify_action(alice_actions));
    EXPECT_TRUE(has_tweak_action(alice_actions, "highlight", Json(true)));
    EXPECT_TRUE(has_tweak_action(alice_actions, "sound", Json("default")));

    // Для Charlie (не указан в m.mentions.user_ids) подсветки нет.
    const auto charlie_actions = pu::PushRuleEvaluator::from_event(*mention_alice, 5, 0)
                                     .run(default_rules, charlie, "Charlie");
    EXPECT_TRUE(has_notify_action(charlie_actions));
    EXPECT_FALSE(has_tweak_action(charlie_actions, "highlight", Json(true)));

    // Наличие пустого m.mentions отключает устаревшие contains_display_name / roomnotif.
    const auto body_has_name_but_empty_mentions = make_v3_plus_event(
        RoomVersions::V10, room_id, "m.room.message", bob,
        Json{{"msgtype", "m.text"},
             {"body", "Talking about Alice and @room"},
             {"m.mentions", Json::object()}});
    const auto suppressed_legacy =
        pu::PushRuleEvaluator::from_event(*body_has_name_but_empty_mentions, 5, 100)
            .run(default_rules, alice, "Alice");
    EXPECT_TRUE(has_notify_action(suppressed_legacy));
    EXPECT_FALSE(has_tweak_action(suppressed_legacy, "highlight", Json(true)));
  }
}

TEST(PushRuleEvaluatorTest, CustomOverrideContentRoomSenderUnderridePrecedence) {
  namespace pu = pcp::push;

  const std::string normal_room = "!general:example.org";
  const std::string muted_room = "!muted:example.org";
  const std::string alice = "@alice:example.org";
  const std::string boss = "@boss:example.org";
  const std::string bob = "@bob:example.org";

  // 1. Пользовательское правило override: глушит любое сообщение со словом "spamword".
  pu::PushRule custom_override;
  custom_override.rule_id = "global/override/custom.mute_spam";
  custom_override.priority_class = pu::priority_class_for_kind(pu::RuleKind::Override);
  custom_override.conditions = {pu::Condition::event_match("content.body", "spamword")};
  custom_override.actions = {};  // Подавление уведомления.

  // 2. Пользовательское правило content: подсвечивает слово "deploy" звуком "alarm".
  pu::PushRule custom_content;
  custom_content.rule_id = "global/content/custom.deploy";
  custom_content.priority_class = pu::priority_class_for_kind(pu::RuleKind::Content);
  custom_content.conditions = {pu::Condition::event_match("content.body", "deploy")};
  custom_content.actions = {
      pu::Action::notify(),
      pu::highlight_action(),
      pu::Action::make_set_tweak("sound", Json("alarm")),
  };

  // 3. Пользовательское правило room: глушит комнату !muted:example.org.
  pu::PushRule custom_room;
  custom_room.rule_id = "global/room/" + muted_room;
  custom_room.priority_class = pu::priority_class_for_kind(pu::RuleKind::Room);
  custom_room.conditions = {pu::Condition::event_match("room_id", muted_room)};
  custom_room.actions = {};

  // 4. Пользовательское правило sender: особый звук для сообщений от @boss:example.org.
  pu::PushRule custom_sender;
  custom_sender.rule_id = "global/sender/" + boss;
  custom_sender.priority_class = pu::priority_class_for_kind(pu::RuleKind::Sender);
  custom_sender.conditions = {pu::Condition::event_match("sender", boss)};
  custom_sender.actions = {
      pu::Action::notify(),
      pu::Action::make_set_tweak("sound", Json("boss_ring")),
  };

  // 5. Пользовательское правило underride: уведомляет о кастомном типе события com.example.alert.
  pu::PushRule custom_underride;
  custom_underride.rule_id = "global/underride/custom.alert";
  custom_underride.priority_class = pu::priority_class_for_kind(pu::RuleKind::Underride);
  custom_underride.conditions = {pu::Condition::event_match("type", "com.example.alert")};
  custom_underride.actions = {
      pu::Action::notify(),
      pu::Action::make_set_tweak("sound", Json("alert_ping")),
  };

  const pu::FilteredPushRules custom_rules(
      pu::PushRules({custom_override, custom_content, custom_room, custom_sender, custom_underride}),
      /*enabled_map=*/{},
      pu::FilteredPushRulesFlags{});

  // Override перебивает даже прямое упоминание пользователя и content-правило.
  const auto spam_ev = make_v3_plus_event(
      RoomVersions::V10, normal_room, "m.room.message", boss,
      Json{{"msgtype", "m.text"},
           {"body", "spamword deploy now"},
           {"m.mentions", Json{{"user_ids", Json::array({alice})}}}});
  EXPECT_TRUE(pu::PushRuleEvaluator::from_event(*spam_ev, 5, 0)
                  .run(custom_rules, alice, "Alice")
                  .empty());

  // Content имеет приоритет выше Room: "deploy" в приглушённой комнате всё равно уведомляет!
  const auto deploy_in_muted = make_v3_plus_event(
      RoomVersions::V10, muted_room, "m.room.message", bob,
      Json{{"msgtype", "m.text"}, {"body", "Starting production deploy!"}});
  const auto deploy_actions = pu::PushRuleEvaluator::from_event(*deploy_in_muted, 5, 0)
                                  .run(custom_rules, alice, "Alice");
  EXPECT_TRUE(has_notify_action(deploy_actions));
  EXPECT_TRUE(has_tweak_action(deploy_actions, "sound", Json("alarm")));
  EXPECT_TRUE(has_tweak_action(deploy_actions, "highlight", Json(true)));

  // Room имеет приоритет выше Sender: обычное сообщение от @boss в !muted:example.org глушится.
  const auto boss_in_muted = make_v3_plus_event(
      RoomVersions::V10, muted_room, "m.room.message", boss,
      Json{{"msgtype", "m.text"}, {"body", "Status update"}});
  EXPECT_TRUE(pu::PushRuleEvaluator::from_event(*boss_in_muted, 5, 0)
                  .run(custom_rules, alice, "Alice")
                  .empty());

  // Sender имеет приоритет выше Underride: сообщение от @boss в обычной комнате играет "boss_ring".
  const auto boss_in_normal = make_v3_plus_event(
      RoomVersions::V10, normal_room, "m.room.message", boss,
      Json{{"msgtype", "m.text"}, {"body", "Call me later"}});
  const auto boss_actions = pu::PushRuleEvaluator::from_event(*boss_in_normal, 5, 0)
                                .run(custom_rules, alice, "Alice");
  EXPECT_TRUE(has_notify_action(boss_actions));
  EXPECT_TRUE(has_tweak_action(boss_actions, "sound", Json("boss_ring")));

  // Underride срабатывает для нестандартного типа события, если выше ничего не сработало.
  const auto custom_alert_ev = make_v3_plus_event(
      RoomVersions::V10, normal_room, "com.example.alert", bob,
      Json{{"severity", "high"}});
  const auto alert_actions = pu::PushRuleEvaluator::from_event(*custom_alert_ev, 5, 0)
                                 .run(custom_rules, alice, "Alice");
  EXPECT_TRUE(has_notify_action(alert_actions));
  EXPECT_TRUE(has_tweak_action(alert_actions, "sound", Json("alert_ping")));

  // Проверка GlobMatcher (Whole vs Word) и форматирования Client-Server API.
  const auto word_matcher = pu::get_glob_matcher("cat", pu::GlobMatchType::Word);
  EXPECT_TRUE(word_matcher.is_match("The CAT sat on the mat"));
  EXPECT_FALSE(word_matcher.is_match("concatenation"));

  const Json formatted = pu::format_push_rules_for_user(
      pcp::types::UserID::from_string(alice), custom_rules);
  ASSERT_TRUE(formatted.contains("global"));
  EXPECT_TRUE(formatted["global"].contains("override"));
  EXPECT_TRUE(formatted["global"].contains("content"));
  EXPECT_TRUE(formatted["global"].contains("room"));
  EXPECT_TRUE(formatted["global"].contains("sender"));
  EXPECT_TRUE(formatted["global"].contains("underride"));
}
