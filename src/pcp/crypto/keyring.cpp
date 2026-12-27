#include "pcp/crypto/keyring.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cmath>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::crypto {

namespace {

std::shared_ptr<pcp::logging::Logger> keyring_logger() {
  return pcp::logging::get_logger("synapse.crypto.keyring");
}

// Безопасно извлекает целочисленную метку времени (мс) из JSON-поля (допускает конечный float
// ради совместимости с Python/тестами, где valid_until_ts может быть float).
std::int64_t extract_timestamp_ms(const pcp::Json& obj, std::string_view field_name) {
  const std::string key(field_name);
  const auto it = obj.find(key);
  if (it == obj.end()) {
    throw KeyLookupError("Missing required timestamp field '" + key + "'");
  }
  if (it->is_number_integer()) {
    return it->get<std::int64_t>();
  }
  if (it->is_number_unsigned()) {
    const auto u = it->get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return std::numeric_limits<std::int64_t>::max();
    }
    return static_cast<std::int64_t>(u);
  }
  if (it->is_number_float()) {
    const double d = it->get<double>();
    if (!std::isfinite(d)) {
      throw KeyLookupError("Non-finite timestamp field '" + key + "'");
    }
    return static_cast<std::int64_t>(d);
  }
  throw KeyLookupError("Field '" + key + "' must be a number");
}

std::string format_request_list(const std::vector<FetchKeyRequest>& requests) {
  std::ostringstream oss;
  oss << '[';
  for (std::size_t i = 0; i < requests.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << requests[i].to_string();
  }
  oss << ']';
  return oss.str();
}

}  // namespace

// ============================================================================
// FetchKeyRequest и VerifyJsonRequest
// ============================================================================

std::string FetchKeyRequest::to_string() const {
  std::ostringstream oss;
  oss << "_FetchKeyRequest(server_name='" << server_name
      << "', minimum_valid_until_ts=" << minimum_valid_until_ts
      << ", key_ids=" << pcp::util::shortstr(key_ids, 16) << ")";
  return oss.str();
}

VerifyJsonRequest VerifyJsonRequest::from_json_object(
    std::string server_name,
    pcp::Json json_object,
    std::int64_t minimum_valid_until_ms) {
  std::vector<std::string> ids = signature_ids(json_object, server_name);
  auto shared_json = std::make_shared<pcp::Json>(std::move(json_object));

  VerifyJsonRequest req;
  req.server_name = std::move(server_name);
  req.get_json_object = [shared_json]() -> pcp::Json { return *shared_json; };
  req.minimum_valid_until_ts = minimum_valid_until_ms;
  req.key_ids = std::move(ids);
  return req;
}

VerifyJsonRequest VerifyJsonRequest::from_event(
    std::string server_name,
    const pcp::api::RoomVersion& room_version,
    pcp::Json event_dict,
    std::int64_t minimum_valid_until_ms) {
  if (!event_dict.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Not signed by " + server_name,
        pcp::api::Codes::UNAUTHORIZED);
  }

  const auto sigs_it = event_dict.find("signatures");
  if (sigs_it == event_dict.end() || !sigs_it->is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Not signed by " + server_name,
        pcp::api::Codes::UNAUTHORIZED);
  }

  const auto srv_it = sigs_it->find(server_name);
  if (srv_it == sigs_it->end() || !srv_it->is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Not signed by " + server_name,
        pcp::api::Codes::UNAUTHORIZED);
  }

  std::vector<std::string> ids;
  ids.reserve(srv_it->size());
  for (auto it = srv_it->begin(); it != srv_it->end(); ++it) {
    ids.push_back(it.key());
  }

  // Откладываем создание отредактированной копии события до фактической проверки подписи,
  // чтобы снизить потребление памяти при большом числе активных запросов.
  auto shared_event = std::make_shared<pcp::Json>(std::move(event_dict));
  VerifyJsonRequest req;
  req.server_name = std::move(server_name);
  req.get_json_object = [shared_event, rv = room_version]() -> pcp::Json {
    pcp::Json redacted = prune_event_dict(rv, *shared_event);
    redacted.erase("age_ts");
    return redacted;
  };
  req.minimum_valid_until_ts = minimum_valid_until_ms;
  req.key_ids = std::move(ids);
  return req;
}

// ============================================================================
// InMemoryKeyStore
// ============================================================================

std::map<std::pair<std::string, std::string>, KeyLookupResult>
InMemoryKeyStore::get_server_keys_json(
    const std::vector<std::pair<std::string, std::string>>& server_name_and_key_ids) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::map<std::pair<std::string, std::string>, KeyLookupResult> out;

  for (const auto& pair_key : server_name_and_key_ids) {
    const auto it = entries_.find(pair_key);
    if (it == entries_.end() || it->second.empty()) {
      continue;
    }

    // При наличии ответов от нескольких нотариусов выбираем запись с наибольшим
    // valid_until_ts (при равенстве — более свежую по ts_added_ms).
    const StoredEntry* best = &it->second.front();
    for (const auto& entry : it->second) {
      if (entry.valid_until_ts > best->valid_until_ts ||
          (entry.valid_until_ts == best->valid_until_ts &&
           entry.ts_added_ms > best->ts_added_ms)) {
        best = &entry;
      }
    }

    out.insert_or_assign(
        pair_key,
        KeyLookupResult{best->verify_key, best->valid_until_ts});
  }

  return out;
}

void InMemoryKeyStore::store_server_keys_response(
    const std::string& server_name,
    const std::string& from_server,
    std::int64_t ts_added_ms,
    const KeyMap& verify_keys,
    const pcp::Json& response_json) {
  // Кодируем ответ в канонический JSON перед сохранением (как в Synapse).
  const std::string canonical_json = pcp::util::encode_canonical_json(
      response_json, pcp::util::CanonicalizationOptions::relaxed());

  std::lock_guard<std::mutex> lock(mutex_);
  for (const auto& [key_id, key_res] : verify_keys) {
    const auto map_key = std::make_pair(server_name, key_id);
    auto& vec = entries_[map_key];

    auto existing = std::find_if(
        vec.begin(), vec.end(),
        [&](const StoredEntry& e) { return e.from_server == from_server; });

    StoredEntry entry{
        key_res.verify_key,
        from_server,
        ts_added_ms,
        key_res.valid_until_ts,
        canonical_json,
    };

    if (existing != vec.end()) {
      *existing = std::move(entry);
    } else {
      vec.push_back(std::move(entry));
    }
  }
}

std::map<std::string, std::optional<FetchKeyResultForRemote>>
InMemoryKeyStore::get_server_keys_json_for_remote(
    const std::string& server_name,
    const std::vector<std::string>& key_ids) {
  std::lock_guard<std::mutex> lock(mutex_);
  std::map<std::string, std::optional<FetchKeyResultForRemote>> out;

  for (const auto& key_id : key_ids) {
    const auto it = entries_.find(std::make_pair(server_name, key_id));
    if (it == entries_.end() || it->second.empty()) {
      out.emplace(key_id, std::nullopt);
      continue;
    }

    const StoredEntry* best = &it->second.front();
    for (const auto& entry : it->second) {
      if (entry.valid_until_ts > best->valid_until_ts ||
          (entry.valid_until_ts == best->valid_until_ts &&
           entry.ts_added_ms > best->ts_added_ms)) {
        best = &entry;
      }
    }

    out.insert_or_assign(
        key_id,
        FetchKeyResultForRemote{
            best->key_json,
            best->valid_until_ts,
            best->ts_added_ms,
        });
  }

  return out;
}

void InMemoryKeyStore::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  entries_.clear();
}

std::size_t InMemoryKeyStore::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return entries_.size();
}

// ============================================================================
// BaseKeyFetcher
// ============================================================================

BaseKeyFetcher::BaseKeyFetcher(std::string queue_name,
                               std::string server_name,
                               pcp::util::Clock& clock,
                               std::int64_t batch_delay_ms)
    : queue_name_(std::move(queue_name)),
      server_name_(std::move(server_name)),
      queue_(
          queue_name_,
          server_name_,
          clock,
          [this](std::vector<FetchKeyRequest> batch) -> ServerKeyMap {
            return this->fetch_keys(std::move(batch));
          },
          batch_delay_ms) {}

BaseKeyFetcher::~BaseKeyFetcher() {
  queue_.shutdown();
}

void BaseKeyFetcher::shutdown() {
  queue_.shutdown();
}

std::string BaseKeyFetcher::queue_key_for_server(
    const std::string& /*server_name*/) const {
  return "";
}

KeyMap BaseKeyFetcher::get_keys(const std::string& target_server_name,
                                const std::vector<std::string>& key_ids,
                                std::int64_t minimum_valid_until_ts) {
  FetchKeyRequest req{
      target_server_name,
      minimum_valid_until_ts,
      key_ids,
  };
  const ServerKeyMap results = queue_.add_to_queue(
      std::move(req), queue_key_for_server(target_server_name));
  if (const auto it = results.find(target_server_name); it != results.end()) {
    return it->second;
  }
  return {};
}

pcp::util::Deferred<KeyMap> BaseKeyFetcher::get_keys_deferred(
    const std::string& target_server_name,
    const std::vector<std::string>& key_ids,
    std::int64_t minimum_valid_until_ts) {
  FetchKeyRequest req{
      target_server_name,
      minimum_valid_until_ts,
      key_ids,
  };
  auto batch_d = queue_.add_to_queue_deferred(
      std::move(req), queue_key_for_server(target_server_name));
  pcp::util::Deferred<KeyMap> result_d;
  batch_d.add_callbacks(
      [result_d, target_server_name](const ServerKeyMap& results) mutable {
        if (const auto it = results.find(target_server_name); it != results.end()) {
          result_d.try_callback(it->second);
        } else {
          result_d.try_callback(KeyMap{});
        }
      },
      [result_d](std::exception_ptr ex) mutable {
        result_d.try_errback(std::move(ex));
      });
  return result_d;
}

// ============================================================================
// StoreKeyFetcher
// ============================================================================

StoreKeyFetcher::StoreKeyFetcher(std::string server_name,
                                 pcp::util::Clock& clock,
                                 std::shared_ptr<KeyStore> store,
                                 std::int64_t batch_delay_ms)
    : BaseKeyFetcher("StoreKeyFetcher", std::move(server_name), clock, batch_delay_ms),
      store_(std::move(store)) {}

StoreKeyFetcher::~StoreKeyFetcher() {
  BaseKeyFetcher::shutdown();
}

ServerKeyMap StoreKeyFetcher::fetch_keys(std::vector<FetchKeyRequest> keys_to_fetch) {
  if (!store_) {
    return {};
  }

  std::vector<std::pair<std::string, std::string>> pairs;
  for (const auto& req : keys_to_fetch) {
    for (const auto& key_id : req.key_ids) {
      pairs.emplace_back(req.server_name, key_id);
    }
  }
  if (pairs.empty()) {
    return {};
  }

  const auto res = store_->get_server_keys_json(pairs);
  ServerKeyMap keys;
  for (const auto& [srv_and_key, key_result] : res) {
    keys[srv_and_key.first].insert_or_assign(srv_and_key.second, key_result);
  }
  return keys;
}

// ============================================================================
// BaseV2KeyFetcher
// ============================================================================

BaseV2KeyFetcher::BaseV2KeyFetcher(std::string queue_name,
                                   std::string server_name,
                                   pcp::util::Clock& clock,
                                   std::shared_ptr<KeyStore> store,
                                   std::int64_t batch_delay_ms)
    : BaseKeyFetcher(
          std::move(queue_name), std::move(server_name), clock, batch_delay_ms),
      store_(std::move(store)) {}

BaseV2KeyFetcher::~BaseV2KeyFetcher() {
  BaseKeyFetcher::shutdown();
}

KeyMap BaseV2KeyFetcher::process_v2_response(const std::string& from_server,
                                             const pcp::Json& response_json,
                                             std::int64_t time_added_ms) {
  if (!response_json.is_object()) {
    throw KeyLookupError("Key response is not a JSON object");
  }

  const std::int64_t ts_valid_until_ms =
      extract_timestamp_ms(response_json, "valid_until_ts");

  const auto vks_it = response_json.find("verify_keys");
  if (vks_it == response_json.end() || !vks_it->is_object()) {
    throw KeyLookupError("Key response is missing 'verify_keys' object");
  }

  // Сначала извлекаем ключи из verify_keys, поскольку они нужны для проверки подписи ответа.
  KeyMap verify_keys;
  for (auto it = vks_it->begin(); it != vks_it->end(); ++it) {
    const std::string& key_id = it.key();
    if (!is_signing_algorithm_supported(key_id)) {
      continue;
    }
    if (!it->is_object() || !it->contains("key") || !(*it)["key"].is_string()) {
      throw KeyLookupError("Malformed verify_keys entry for key_id '" + key_id + "'");
    }
    const std::string& key_base64 = (*it)["key"].get_ref<const std::string&>();
    try {
      const std::vector<std::uint8_t> key_bytes =
          pcp::util::b64decode_unpadded(key_base64);
      VerifyKey verify_key = decode_verify_key_bytes(
          key_id,
          std::span<const std::uint8_t>(key_bytes.data(), key_bytes.size()));
      verify_keys.insert_or_assign(
          key_id, KeyLookupResult{std::move(verify_key), ts_valid_until_ms});
    } catch (const std::exception& e) {
      throw KeyLookupError(
          "Unable to decode verify key '" + key_id + "': " + e.what());
    }
  }

  const auto srv_it = response_json.find("server_name");
  if (srv_it == response_json.end() || !srv_it->is_string()) {
    throw KeyLookupError("Key response is missing valid 'server_name'");
  }
  const std::string& origin_server_name = srv_it->get_ref<const std::string&>();

  const auto sigs_it = response_json.find("signatures");
  if (sigs_it == response_json.end() || !sigs_it->is_object()) {
    throw KeyLookupError(
        "Key response for " + origin_server_name + " is missing 'signatures'");
  }

  bool verified = false;
  if (const auto origin_sigs_it = sigs_it->find(origin_server_name);
      origin_sigs_it != sigs_it->end() && origin_sigs_it->is_object()) {
    for (auto it = origin_sigs_it->begin(); it != origin_sigs_it->end(); ++it) {
      const std::string& key_id = it.key();
      const auto key_it = verify_keys.find(key_id);
      if (key_it == verify_keys.end()) {
        // Ключ может отсутствовать в verify_keys, если ответ получен от сервера-нотариуса
        // для самого этого нотариуса, и нотариус подписывает ответы нотариата другим ключом.
        continue;
      }

      try {
        verify_signed_json(response_json, origin_server_name, key_it->second.verify_key);
      } catch (const SignatureVerifyException& e) {
        throw KeyLookupError(
            "Invalid origin signature on key response for " + origin_server_name +
            " with key " + key_id + ": " + e.what());
      }
      verified = true;
      break;
    }
  }

  if (!verified) {
    throw KeyLookupError(
        "Key response for " + origin_server_name + " is not signed by the origin server");
  }

  // Добавляем устаревшие ключи (old_verify_keys) с их собственными expired_ts.
  if (const auto old_it = response_json.find("old_verify_keys");
      old_it != response_json.end() && old_it->is_object()) {
    for (auto it = old_it->begin(); it != old_it->end(); ++it) {
      const std::string& key_id = it.key();
      if (!is_signing_algorithm_supported(key_id)) {
        continue;
      }
      if (!it->is_object() || !it->contains("key") || !(*it)["key"].is_string()) {
        throw KeyLookupError(
            "Malformed old_verify_keys entry for key_id '" + key_id + "'");
      }
      const std::string& key_base64 = (*it)["key"].get_ref<const std::string&>();
      const std::int64_t expired_ts = extract_timestamp_ms(*it, "expired_ts");
      try {
        const std::vector<std::uint8_t> key_bytes =
            pcp::util::b64decode_unpadded(key_base64);
        VerifyKey verify_key = decode_verify_key_bytes(
            key_id,
            std::span<const std::uint8_t>(key_bytes.data(), key_bytes.size()));
        verify_keys.insert_or_assign(
            key_id, KeyLookupResult{std::move(verify_key), expired_ts});
      } catch (const std::exception& e) {
        throw KeyLookupError(
            "Unable to decode old verify key '" + key_id + "': " + e.what());
      }
    }
  }

  if (store_) {
    store_->store_server_keys_response(
        origin_server_name, from_server, time_added_ms, verify_keys, response_json);
  }

  return verify_keys;
}

// ============================================================================
// PerspectivesKeyFetcher
// ============================================================================

PerspectivesKeyFetcher::PerspectivesKeyFetcher(
    std::string server_name,
    pcp::util::Clock& clock,
    std::shared_ptr<KeyStore> store,
    std::shared_ptr<FederationKeyHttpClient> http_client,
    std::vector<pcp::config::TrustedKeyServer> key_servers,
    std::int64_t batch_delay_ms)
    : BaseV2KeyFetcher(
          "PerspectivesKeyFetcher",
          std::move(server_name),
          clock,
          std::move(store),
          batch_delay_ms),
      clock_(clock),
      client_(std::move(http_client)),
      key_servers_(std::move(key_servers)) {}

PerspectivesKeyFetcher::~PerspectivesKeyFetcher() {
  BaseKeyFetcher::shutdown();
}

ServerKeyMap PerspectivesKeyFetcher::fetch_keys(
    std::vector<FetchKeyRequest> keys_to_fetch) {
  if (!client_ || key_servers_.empty() || keys_to_fetch.empty()) {
    return {};
  }

  auto log = keyring_logger();
  const auto results = pcp::util::yieldable_gather_results(
      [this, &keys_to_fetch, &log](
          const pcp::config::TrustedKeyServer& key_server) -> ServerKeyMap {
        try {
          return this->get_server_verify_key_v2_indirect(keys_to_fetch, key_server);
        } catch (const KeyLookupError& e) {
          log->warning(
              "Key lookup failed from '" + key_server.server_name + "': " + e.what());
        } catch (const std::exception& e) {
          log->exception(
              "Unable to get key from '" + key_server.server_name + "': " + e.what());
        } catch (...) {
          log->error("Unable to get key from '" + key_server.server_name + "': unknown error");
        }
        return {};
      },
      key_servers_);

  ServerKeyMap union_of_keys;
  for (const auto& result : results) {
    for (const auto& [srv_name, keys] : result) {
      auto& dest = union_of_keys[srv_name];
      for (const auto& [key_id, key_res] : keys) {
        const auto existing = dest.find(key_id);
        if (existing == dest.end() ||
            existing->second.valid_until_ts < key_res.valid_until_ts) {
          dest.insert_or_assign(key_id, key_res);
        }
      }
    }
  }

  return union_of_keys;
}

ServerKeyMap PerspectivesKeyFetcher::get_server_verify_key_v2_indirect(
    const std::vector<FetchKeyRequest>& keys_to_fetch,
    const pcp::config::TrustedKeyServer& key_server) {
  if (!client_) {
    throw KeyLookupError("No federation HTTP client configured for perspectives lookup");
  }

  auto log = keyring_logger();
  const std::string& perspective_name = key_server.server_name;
  log->info(
      "Requesting keys " + format_request_list(keys_to_fetch) +
      " from notary server " + perspective_name);

  // Объединяем запросы к одному серверу в единый словарь server_keys,
  // сохраняя максимальный minimum_valid_until_ts при совпадении key_id.
  pcp::Json request = pcp::Json::object();
  for (const auto& queue_value : keys_to_fetch) {
    auto& server_entry = request[queue_value.server_name];
    if (!server_entry.is_object()) {
      server_entry = pcp::Json::object();
    }
    for (const auto& key_id : queue_value.key_ids) {
      std::int64_t effective_ts = queue_value.minimum_valid_until_ts;
      if (const auto existing = server_entry.find(key_id);
          existing != server_entry.end() && existing->is_object() &&
          existing->contains("minimum_valid_until_ts") &&
          (*existing)["minimum_valid_until_ts"].is_number_integer()) {
        effective_ts = std::max(
            effective_ts,
            (*existing)["minimum_valid_until_ts"].get<std::int64_t>());
      }
      server_entry[key_id] = pcp::Json{{"minimum_valid_until_ts", effective_ts}};
    }
  }

  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug(
        "Request to notary server " + perspective_name + ": " + request.dump());
  }

  pcp::Json query_response;
  try {
    query_response = client_->post_json(
        perspective_name,
        "/_matrix/key/v2/query",
        pcp::Json{{"server_keys", request}});
  } catch (const pcp::util::NotRetryingDestination& e) {
    throw KeyLookupError(e.what());
  } catch (const pcp::api::RequestSendFailed& e) {
    throw KeyLookupError(e.what());
  } catch (const pcp::api::HttpResponseException& e) {
    throw KeyLookupError(std::string("Remote server returned an error: ") + e.what());
  }

  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug(
        "Response from notary server " + perspective_name + ": " + query_response.dump());
  }

  if (!query_response.is_object() || !query_response.contains("server_keys") ||
      !query_response["server_keys"].is_array()) {
    throw KeyLookupError(
        "Malformed response from key notary server " + perspective_name +
        ": missing 'server_keys' array");
  }

  ServerKeyMap keys;
  std::map<std::pair<std::string, std::string>, KeyLookupResult> added_keys;
  const std::int64_t time_now_ms = clock_.time_msec();

  for (const auto& response : query_response["server_keys"]) {
    if (!response.is_object() || !response.contains("server_name") ||
        !response["server_name"].is_string()) {
      throw KeyLookupError(
          "Malformed response from key notary server " + perspective_name +
          ": invalid server_name");
    }
    const std::string& origin_server_name =
        response["server_name"].get_ref<const std::string&>();

    KeyMap processed_response;
    try {
      validate_perspectives_response(key_server, response);
      processed_response =
          process_v2_response(perspective_name, response, time_now_ms);
    } catch (const KeyLookupError& e) {
      log->warning(
          "Error processing response from key notary server " + perspective_name +
          " for origin server " + origin_server_name + ": " + e.what());
      // Продолжаем обработку остальных записей ответа нотариуса.
      continue;
    }

    auto& server_keys_out = keys[origin_server_name];
    for (const auto& [key_id, key_res] : processed_response) {
      const auto dict_key = std::make_pair(origin_server_name, key_id);
      if (const auto existing = added_keys.find(dict_key);
          existing != added_keys.end()) {
        const KeyLookupResult& already_present = existing->second;
        log->warning(
            "Duplicate server keys for " + origin_server_name + " (" + key_id +
            ") from perspective " + perspective_name);
        // Предпочитаем запись с наибольшим valid_until_ts (т.к. old_verify_keys тоже извлекаются).
        if (already_present.valid_until_ts > key_res.valid_until_ts) {
          continue;
        }
      }

      added_keys.insert_or_assign(dict_key, key_res);
      server_keys_out.insert_or_assign(key_id, key_res);
    }
  }

  return keys;
}

void PerspectivesKeyFetcher::validate_perspectives_response(
    const pcp::config::TrustedKeyServer& key_server,
    const pcp::Json& response) const {
  const std::string& perspective_name = key_server.server_name;
  const auto& perspective_keys = key_server.verify_keys;

  if (!perspective_keys.has_value()) {
    // Проверка подписи для данного нотариуса отключена конфигурацией.
    return;
  }

  const auto sigs_it = response.find("signatures");
  if (sigs_it == response.end() || !sigs_it->is_object()) {
    throw KeyLookupError("Response not signed by the notary server");
  }

  const auto notary_sigs_it = sigs_it->find(perspective_name);
  if (notary_sigs_it == sigs_it->end() || !notary_sigs_it->is_object()) {
    throw KeyLookupError("Response not signed by the notary server");
  }

  bool verified = false;
  for (auto it = notary_sigs_it->begin(); it != notary_sigs_it->end(); ++it) {
    const std::string& key_id = it.key();
    const auto known_it = perspective_keys->find(key_id);
    if (known_it != perspective_keys->end()) {
      const VerifyKey vk = VerifyKey::from_config(known_it->second);
      try {
        verify_signed_json(response, perspective_name, vk);
      } catch (const SignatureVerifyException& e) {
        throw KeyLookupError(
            "Invalid notary signature from " + perspective_name + " with key " +
            key_id + ": " + e.what());
      }
      verified = true;
    }
  }

  if (!verified) {
    std::vector<std::string> signed_with;
    signed_with.reserve(notary_sigs_it->size());
    for (auto it = notary_sigs_it->begin(); it != notary_sigs_it->end(); ++it) {
      signed_with.push_back(it.key());
    }
    std::vector<std::string> known_keys;
    known_keys.reserve(perspective_keys->size());
    for (const auto& [kid, _] : *perspective_keys) {
      known_keys.push_back(kid);
    }
    throw KeyLookupError(
        "Response not signed with a known key: signed with: " +
        pcp::util::shortstr(signed_with, 16) +
        ", known keys: " + pcp::util::shortstr(known_keys, 16));
  }
}

// ============================================================================
// DirectKeyFetcher (ServerKeyFetcher)
// ============================================================================

DirectKeyFetcher::DirectKeyFetcher(
    std::string server_name,
    pcp::util::Clock& clock,
    std::shared_ptr<KeyStore> store,
    std::shared_ptr<FederationKeyHttpClient> http_client,
    std::int64_t batch_delay_ms,
    std::int64_t request_timeout_ms)
    : BaseV2KeyFetcher(
          "ServerKeyFetcher",
          std::move(server_name),
          clock,
          std::move(store),
          batch_delay_ms),
      clock_(clock),
      client_(std::move(http_client)),
      request_timeout_ms_(request_timeout_ms) {}

DirectKeyFetcher::~DirectKeyFetcher() {
  BaseKeyFetcher::shutdown();
}

std::string DirectKeyFetcher::queue_key_for_server(
    const std::string& target_server_name) const {
  return target_server_name;
}

ServerKeyMap DirectKeyFetcher::fetch_keys(std::vector<FetchKeyRequest> keys_to_fetch) {
  if (!client_ || keys_to_fetch.empty()) {
    return {};
  }

  // Нам достаточно одного прямого GET /_matrix/key/v2/server на каждый уникальный сервер.
  std::set<std::string> servers_to_fetch;
  for (const auto& req : keys_to_fetch) {
    servers_to_fetch.insert(req.server_name);
  }
  std::vector<std::string> server_list(servers_to_fetch.begin(), servers_to_fetch.end());

  auto log = keyring_logger();
  std::mutex results_mutex;
  ServerKeyMap results;

  pcp::util::yieldable_gather_results(
      [this, &log, &results_mutex, &results](const std::string& target_server) {
        try {
          KeyMap keys = this->get_server_verify_keys_v2_direct(target_server);
          std::lock_guard<std::mutex> lock(results_mutex);
          results.insert_or_assign(target_server, std::move(keys));
        } catch (const KeyLookupError& e) {
          log->warning(
              "Error looking up keys from " + target_server + ": " + e.what());
        } catch (const std::exception&) {
          log->exception("Error getting keys from " + target_server);
        } catch (...) {
          log->error("Error getting keys from " + target_server + ": unknown error");
        }
      },
      server_list);

  return results;
}

KeyMap DirectKeyFetcher::get_server_verify_keys_v2_direct(
    const std::string& target_server_name) {
  if (!client_) {
    throw KeyLookupError("No federation HTTP client configured for direct key lookup");
  }

  const std::int64_t time_now_ms = clock_.time_msec();
  pcp::Json response;
  try {
    response = client_->get_json(
        target_server_name,
        "/_matrix/key/v2/server",
        /*ignore_backoff=*/true,
        /*timeout_ms=*/request_timeout_ms_);
  } catch (const pcp::util::NotRetryingDestination& e) {
    throw KeyLookupError(e.what());
  } catch (const pcp::api::RequestSendFailed& e) {
    throw KeyLookupError(e.what());
  } catch (const pcp::api::HttpResponseException& e) {
    throw KeyLookupError(std::string("Remote server returned an error: ") + e.what());
  }

  if (!response.is_object() || !response.contains("server_name") ||
      !response["server_name"].is_string()) {
    throw KeyLookupError(
        "Malformed direct key response from " + target_server_name +
        ": missing 'server_name'");
  }

  const std::string& resp_server_name =
      response["server_name"].get_ref<const std::string&>();
  if (resp_server_name != target_server_name) {
    throw KeyLookupError(
        "Expected a response for server '" + target_server_name + "' not '" +
        resp_server_name + "'");
  }

  return process_v2_response(target_server_name, response, time_now_ms);
}

// ============================================================================
// KeyringConfig
// ============================================================================

KeyringConfig KeyringConfig::from_homeserver_config(
    const pcp::config::HomeServerConfig& hs_config,
    pcp::util::Clock& clock,
    std::shared_ptr<KeyStore> store,
    std::shared_ptr<FederationKeyHttpClient> http_client) {
  KeyringConfig cfg;
  cfg.server_name = hs_config.server.server_name;
  cfg.clock = &clock;
  cfg.store = std::move(store);
  cfg.http_client = std::move(http_client);
  cfg.key_servers = hs_config.key.key_servers;

  if (!hs_config.key.signing_key.empty()) {
    cfg.signing_key = SigningKey::from_config(hs_config.key.signing_key.front());
  }

  for (const auto& [key_id, old_key] : hs_config.key.old_signing_keys) {
    cfg.old_signing_keys.insert_or_assign(
        key_id,
        KeyLookupResult{
            VerifyKey::from_config(old_key),
            old_key.expired,
        });
  }

  return cfg;
}

// ============================================================================
// Keyring::KeyLruCache
// ============================================================================

Keyring::KeyLruCache::KeyLruCache(std::size_t max_size)
    : max_size_(max_size) {}

std::optional<KeyLookupResult> Keyring::KeyLruCache::get(
    const std::string& server_name,
    const std::string& key_id) const {
  if (max_size_ == 0) {
    return std::nullopt;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = index_.find(std::make_pair(server_name, key_id));
  if (it == index_.end()) {
    return std::nullopt;
  }
  lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
  return it->second->second;
}

void Keyring::KeyLruCache::put(const std::string& server_name,
                               const std::string& key_id,
                               const KeyLookupResult& result) {
  if (max_size_ == 0) {
    return;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  const auto key = std::make_pair(server_name, key_id);
  if (const auto it = index_.find(key); it != index_.end()) {
    // Сохраняем запись с наибольшим сроком действия valid_until_ts.
    if (it->second->second.valid_until_ts <= result.valid_until_ts) {
      it->second->second = result;
    }
    lru_list_.splice(lru_list_.begin(), lru_list_, it->second);
    return;
  }

  while (lru_list_.size() >= max_size_) {
    const auto& oldest = lru_list_.back();
    index_.erase(oldest.first);
    lru_list_.pop_back();
  }

  lru_list_.emplace_front(key, result);
  index_.emplace(key, lru_list_.begin());
}

void Keyring::KeyLruCache::invalidate_server(const std::string& server_name) {
  std::lock_guard<std::mutex> lock(mutex_);
  for (auto it = lru_list_.begin(); it != lru_list_.end();) {
    if (it->first.first == server_name) {
      index_.erase(it->first);
      it = lru_list_.erase(it);
    } else {
      ++it;
    }
  }
}

void Keyring::KeyLruCache::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  index_.clear();
  lru_list_.clear();
}

std::size_t Keyring::KeyLruCache::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return lru_list_.size();
}

// ============================================================================
// Keyring
// ============================================================================

std::string Keyring::normalize_base64_unpadded(std::string_view key_b64) {
  while (!key_b64.empty() && key_b64.back() == '=') {
    key_b64.remove_suffix(1);
  }
  return std::string(key_b64);
}

Keyring::Keyring(KeyringConfig config)
    : server_name_(std::move(config.server_name)),
      enable_key_cache_(config.enable_key_cache),
      key_cache_(config.key_cache_max_size),
      ignored_server_keys_(std::move(config.ignored_server_keys)) {
  if (config.clock != nullptr) {
    clock_ = config.clock;
  } else {
    owned_clock_ = std::make_unique<pcp::util::SystemClock>(
        server_name_.empty() ? "localhost" : server_name_);
    clock_ = owned_clock_.get();
  }

  if (config.is_mine_server_name) {
    is_mine_server_name_ = std::move(config.is_mine_server_name);
  } else {
    const std::string own = server_name_;
    is_mine_server_name_ = [own](std::string_view name) { return name == own; };
  }

  if (config.store) {
    store_ = std::move(config.store);
  } else {
    store_ = std::make_shared<InMemoryKeyStore>();
  }

  // Загружаем список запрещённых серверных ключей (нормализуя padding '=').
  for (const std::string_view banned : BANNED_SERVER_SIGNING_KEYS) {
    banned_server_signing_keys_.insert(normalize_base64_unpadded(banned));
  }

  // Формируем карту собственных ключей (old_signing_keys + текущий signing_key)
  // для быстрого локального обхода загрузчиков.
  for (const auto& [key_id, old_res] : config.old_signing_keys) {
    local_verify_keys_.insert_or_assign(key_id, old_res);
  }
  if (config.signing_key.has_value()) {
    const VerifyKey vk = config.signing_key->verify_key();
    local_verify_keys_.insert_or_assign(
        vk.key_id(),
        KeyLookupResult{
            vk,
            std::numeric_limits<std::int64_t>::max(),
        });
  }

  // Инициализируем цепочку загрузчиков ключей.
  if (!config.custom_key_fetchers.empty()) {
    key_fetchers_ = std::move(config.custom_key_fetchers);
  } else {
    // 1. Всегда сначала ищем ключи в локальном хранилище БД.
    key_fetchers_.push_back(std::make_shared<StoreKeyFetcher>(
        server_name_, *clock_, store_, config.batch_delay_ms));

    // 2. Далее запрашиваем ключи у доверенных серверов-нотариусов, если они настроены.
    if (!config.key_servers.empty() && config.http_client) {
      key_fetchers_.push_back(std::make_shared<PerspectivesKeyFetcher>(
          server_name_,
          *clock_,
          store_,
          config.http_client,
          std::move(config.key_servers),
          config.batch_delay_ms));
    }

    // 3. Наконец, обращаемся напрямую к исходному серверу (DirectKeyFetcher).
    if (config.http_client) {
      key_fetchers_.push_back(std::make_shared<DirectKeyFetcher>(
          server_name_,
          *clock_,
          store_,
          config.http_client,
          config.batch_delay_ms));
    }
  }

  // Пакетная очередь коалесценции запросов ключей, сгруппированная по имени сервера.
  fetch_keys_queue_ = std::make_unique<
      pcp::util::BatchingQueue<FetchKeyRequest, ServerKeyMap, std::string>>(
      "keyring_server",
      server_name_,
      *clock_,
      [this](std::vector<FetchKeyRequest> requests) -> ServerKeyMap {
        return this->inner_fetch_key_requests(std::move(requests));
      },
      config.batch_delay_ms);
}

Keyring::Keyring(const pcp::config::HomeServerConfig& hs_config,
                 pcp::util::Clock& clock,
                 std::shared_ptr<KeyStore> store,
                 std::shared_ptr<FederationKeyHttpClient> http_client,
                 std::vector<std::shared_ptr<BaseKeyFetcher>> custom_key_fetchers)
    : Keyring([&]() {
        auto cfg = KeyringConfig::from_homeserver_config(
            hs_config, clock, std::move(store), std::move(http_client));
        cfg.custom_key_fetchers = std::move(custom_key_fetchers);
        return cfg;
      }()) {}

Keyring::~Keyring() {
  shutdown();
}

void Keyring::shutdown() {
  bool expected = false;
  if (!shutdown_done_.compare_exchange_strong(expected, true)) {
    return;
  }

  if (fetch_keys_queue_) {
    fetch_keys_queue_->shutdown();
  }
  for (auto& fetcher : key_fetchers_) {
    if (fetcher) {
      fetcher->shutdown();
    }
  }
  key_fetchers_.clear();
}

void Keyring::verify_json_for_server(const std::string& target_server_name,
                                     const pcp::Json& json_object,
                                     std::int64_t validity_time) {
  VerifyJsonRequest req = VerifyJsonRequest::from_json_object(
      target_server_name, json_object, validity_time);
  process_request(req);
}

std::vector<pcp::util::Deferred<void>> Keyring::verify_json_objects_for_server(
    const std::vector<std::tuple<std::string, pcp::Json, std::int64_t>>& server_and_json) {
  std::vector<pcp::util::Deferred<void>> results;
  results.reserve(server_and_json.size());

  for (const auto& [target_server, json_obj, validity_time] : server_and_json) {
    VerifyJsonRequest req =
        VerifyJsonRequest::from_json_object(target_server, json_obj, validity_time);
    results.push_back(process_request_deferred(std::move(req)));
  }

  return results;
}

void Keyring::verify_event_for_server(const std::string& target_server_name,
                                      const pcp::api::RoomVersion& room_version,
                                      const pcp::Json& event_dict,
                                      std::int64_t validity_time) {
  VerifyJsonRequest req = VerifyJsonRequest::from_event(
      target_server_name, room_version, event_dict, validity_time);
  process_request(req);
}

void Keyring::process_request(const VerifyJsonRequest& verify_request) {
  process_request_deferred(verify_request).wait();
}

pcp::util::Deferred<void> Keyring::process_request_deferred(
    VerifyJsonRequest verify_request) {
  if (verify_request.key_ids.empty()) {
    return pcp::util::Deferred<void>::fail(pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Not signed by " + verify_request.server_name,
        pcp::api::Codes::UNAUTHORIZED));
  }

  KeyMap found_keys;
  std::set<std::string> key_ids_to_find;

  // Если мы являемся исходным сервером, сразу подставляем собственные известные ключи.
  const bool is_local = is_mine_server_name_ && is_mine_server_name_(verify_request.server_name);
  for (const auto& key_id : verify_request.key_ids) {
    if (is_server_key_ignored(verify_request.server_name, key_id)) {
      continue;
    }

    if (is_local) {
      if (const auto local_it = local_verify_keys_.find(key_id);
          local_it != local_verify_keys_.end()) {
        found_keys.insert_or_assign(key_id, local_it->second);
        continue;
      }
    }

    if (enable_key_cache_) {
      if (const auto cached = key_cache_.get(verify_request.server_name, key_id);
          cached.has_value()) {
        found_keys.insert_or_assign(key_id, *cached);
        if (cached->valid_until_ts >= verify_request.minimum_valid_until_ts) {
          continue;
        }
      }
    }

    key_ids_to_find.insert(key_id);
  }

  if (key_ids_to_find.empty()) {
    try {
      verify_request_with_keys(verify_request, found_keys);
      return pcp::util::Deferred<void>::succeed();
    } catch (...) {
      return pcp::util::Deferred<void>::fail(std::current_exception());
    }
  }

  // Ставим отсутствующие ключи в очередь коалесценции по имени сервера.
  FetchKeyRequest key_request{
      verify_request.server_name,
      verify_request.minimum_valid_until_ts,
      std::vector<std::string>(key_ids_to_find.begin(), key_ids_to_find.end()),
  };

  auto fetch_d = fetch_keys_queue_->add_to_queue_deferred(
      std::move(key_request), verify_request.server_name);

  pcp::util::Deferred<void> out_d;
  fetch_d.add_callbacks(
      [this,
       out_d,
       req = std::move(verify_request),
       initial_keys = std::move(found_keys)](
          const ServerKeyMap& found_keys_by_server) mutable {
        // Пакет может содержать ключи для нескольких серверов — берём только наш.
        if (const auto srv_it = found_keys_by_server.find(req.server_name);
            srv_it != found_keys_by_server.end()) {
          for (const auto& [kid, kres] : srv_it->second) {
            const auto existing = initial_keys.find(kid);
            if (existing == initial_keys.end() ||
                existing->second.valid_until_ts < kres.valid_until_ts) {
              initial_keys.insert_or_assign(kid, kres);
            }
          }
        }

        try {
          this->verify_request_with_keys(req, initial_keys);
          out_d.try_callback();
        } catch (...) {
          out_d.try_errback(std::current_exception());
        }
      },
      [out_d](std::exception_ptr ex) mutable {
        out_d.try_errback(std::move(ex));
      });

  return out_d;
}

void Keyring::verify_request_with_keys(const VerifyJsonRequest& verify_request,
                                       const KeyMap& found_keys) const {
  bool verified = false;
  for (const auto& key_id : verify_request.key_ids) {
    if (is_server_key_ignored(verify_request.server_name, key_id)) {
      continue;
    }

    const auto key_it = found_keys.find(key_id);
    if (key_it == found_keys.end()) {
      continue;
    }

    const KeyLookupResult& key_result = key_it->second;
    if (key_result.valid_until_ts < verify_request.minimum_valid_until_ts) {
      continue;
    }

    const std::string key_b64 = encode_verify_key_base64(key_result.verify_key);
    if (is_banned_server_signing_key(key_b64)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::UNAUTHORIZED,
          "Server signing key " + key_result.verify_key.algorithm + ":" +
              key_result.verify_key.version + " for server " +
              verify_request.server_name + " has been banned by this server",
          pcp::api::Codes::UNAUTHORIZED);
    }

    process_json(key_result.verify_key, verify_request);
    verified = true;
  }

  if (!verified) {
    FetchKeyRequest failed_req{
        verify_request.server_name,
        verify_request.minimum_valid_until_ts,
        verify_request.key_ids,
    };
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Failed to find any key to satisfy: " + failed_req.to_string(),
        pcp::api::Codes::UNAUTHORIZED);
  }
}

void Keyring::process_json(const VerifyKey& verify_key,
                           const VerifyJsonRequest& verify_request) const {
  try {
    verify_signed_json(
        verify_request.get_json_object(),
        verify_request.server_name,
        verify_key);
  } catch (const SignatureVerifyException& e) {
    auto log = keyring_logger();
    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug(
          "Error verifying signature for " + verify_request.server_name + ":" +
          verify_key.algorithm + ":" + verify_key.version + " with key " +
          encode_verify_key_base64(verify_key) + ": " + e.what());
    }
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Invalid signature for server " + verify_request.server_name + " with key " +
            verify_key.algorithm + ":" + verify_key.version + ": " + e.what(),
        pcp::api::Codes::UNAUTHORIZED);
  }
}

KeyMap Keyring::get_keys_for_server(const std::string& target_server_name,
                                    const std::vector<std::string>& key_ids,
                                    std::int64_t minimum_valid_until_ts) {
  KeyMap found_keys;
  std::set<std::string> missing;

  const bool is_local = is_mine_server_name_ && is_mine_server_name_(target_server_name);
  for (const auto& key_id : key_ids) {
    if (is_server_key_ignored(target_server_name, key_id)) {
      continue;
    }
    if (is_local) {
      if (const auto local_it = local_verify_keys_.find(key_id);
          local_it != local_verify_keys_.end()) {
        found_keys.insert_or_assign(key_id, local_it->second);
        continue;
      }
    }
    if (enable_key_cache_) {
      if (const auto cached = key_cache_.get(target_server_name, key_id);
          cached.has_value()) {
        found_keys.insert_or_assign(key_id, *cached);
        if (cached->valid_until_ts >= minimum_valid_until_ts) {
          continue;
        }
      }
    }
    missing.insert(key_id);
  }

  if (missing.empty()) {
    return found_keys;
  }

  FetchKeyRequest req{
      target_server_name,
      minimum_valid_until_ts,
      std::vector<std::string>(missing.begin(), missing.end()),
  };
  const ServerKeyMap fetched =
      fetch_keys_queue_->add_to_queue(std::move(req), target_server_name);

  if (const auto srv_it = fetched.find(target_server_name); srv_it != fetched.end()) {
    for (const auto& [kid, kres] : srv_it->second) {
      const auto existing = found_keys.find(kid);
      if (existing == found_keys.end() ||
          existing->second.valid_until_ts < kres.valid_until_ts) {
        found_keys.insert_or_assign(kid, kres);
      }
    }
  }

  return found_keys;
}

ServerKeyMap Keyring::inner_fetch_key_requests(std::vector<FetchKeyRequest> requests) {
  auto log = keyring_logger();
  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug("Starting fetch for " + format_request_list(requests));
  }

  // Дедуплицируем запросы для одинаковых пар (server_name, key_id), выбирая
  // максимальное значение minimum_valid_until_ts.
  std::map<std::string, std::map<std::string, std::int64_t>> server_to_key_to_ts;
  for (const auto& request : requests) {
    auto& by_server = server_to_key_to_ts[request.server_name];
    for (const auto& key_id : request.key_ids) {
      const auto it = by_server.find(key_id);
      if (it == by_server.end()) {
        by_server.emplace(key_id, request.minimum_valid_until_ts);
      } else {
        it->second = std::max(it->second, request.minimum_valid_until_ts);
      }
    }
  }

  std::vector<FetchKeyRequest> deduped_requests;
  for (const auto& [srv_name, by_server] : server_to_key_to_ts) {
    for (const auto& [key_id, min_valid_ts] : by_server) {
      deduped_requests.push_back(FetchKeyRequest{
          srv_name,
          min_valid_ts,
          std::vector<std::string>{key_id},
      });
    }
  }

  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug("Deduplicated key requests to " + format_request_list(deduped_requests));
  }

  const auto results_per_request = pcp::util::yieldable_gather_results(
      [this](const FetchKeyRequest& req) -> KeyMap {
        return this->inner_fetch_key_request(req);
      },
      deduped_requests);

  ServerKeyMap to_return;
  for (std::size_t i = 0; i < deduped_requests.size(); ++i) {
    const auto& request = deduped_requests[i];
    const auto& results = results_per_request[i];
    auto& to_return_by_server = to_return[request.server_name];
    for (const auto& [key_id, key_result] : results) {
      const auto existing = to_return_by_server.find(key_id);
      if (existing == to_return_by_server.end() ||
          existing->second.valid_until_ts < key_result.valid_until_ts) {
        to_return_by_server.insert_or_assign(key_id, key_result);
      }
    }
  }

  return to_return;
}

KeyMap Keyring::inner_fetch_key_request(const FetchKeyRequest& verify_request) {
  auto log = keyring_logger();
  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug("Starting fetch for " + verify_request.to_string());
  }

  KeyMap found_keys;
  std::set<std::string> missing_key_ids(
      verify_request.key_ids.begin(), verify_request.key_ids.end());

  for (const auto& fetcher : key_fetchers_) {
    if (missing_key_ids.empty()) {
      break;
    }
    if (!fetcher) {
      continue;
    }

    if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      log->debug(
          "Getting keys from " + fetcher->name() + " for " + verify_request.to_string());
    }

    std::vector<std::string> missing_vec(missing_key_ids.begin(), missing_key_ids.end());
    const KeyMap keys = fetcher->get_keys(
        verify_request.server_name,
        missing_vec,
        verify_request.minimum_valid_until_ts);

    for (const auto& [key_id, key_res] : keys) {
      // Если для данного key_id уже найден ключ с большим сроком действия, оставляем его.
      const auto existing = found_keys.find(key_id);
      if (existing != found_keys.end() &&
          existing->second.valid_until_ts > key_res.valid_until_ts) {
        continue;
      }

      // Если ключ удовлетворяет minimum_valid_until_ts, прекращаем опрос последующих загрузчиков.
      if (key_res.valid_until_ts >= verify_request.minimum_valid_until_ts) {
        missing_key_ids.erase(key_id);
      }

      // Всегда сохраняем найденный ключ (даже если он не удовлетворяет максимальному
      // minimum_valid_until_ts в пакете — другие коалесцированные запросы могут принять его).
      found_keys.insert_or_assign(key_id, key_res);

      if (enable_key_cache_) {
        key_cache_.put(verify_request.server_name, key_id, key_res);
      }
    }
  }

  return found_keys;
}

void Keyring::set_banned_server_signing_keys(std::vector<std::string> keys_base64) {
  std::lock_guard<std::mutex> lock(policy_mutex_);
  banned_server_signing_keys_.clear();
  for (const auto& k : keys_base64) {
    banned_server_signing_keys_.insert(normalize_base64_unpadded(k));
  }
}

void Keyring::add_banned_server_signing_key(std::string_view key_base64) {
  std::lock_guard<std::mutex> lock(policy_mutex_);
  banned_server_signing_keys_.insert(normalize_base64_unpadded(key_base64));
}

bool Keyring::is_banned_server_signing_key(std::string_view key_base64) const {
  const std::string normalized = normalize_base64_unpadded(key_base64);
  std::lock_guard<std::mutex> lock(policy_mutex_);
  return banned_server_signing_keys_.contains(normalized);
}

void Keyring::ignore_server_key(std::string target_server_name, std::string key_id) {
  std::lock_guard<std::mutex> lock(policy_mutex_);
  ignored_server_keys_.emplace(std::move(target_server_name), std::move(key_id));
}

void Keyring::unignore_server_key(const std::string& target_server_name,
                                  const std::string& key_id) {
  std::lock_guard<std::mutex> lock(policy_mutex_);
  ignored_server_keys_.erase(std::make_pair(target_server_name, key_id));
}

void Keyring::set_ignored_server_keys(
    std::set<std::pair<std::string, std::string>> ignored_keys) {
  std::lock_guard<std::mutex> lock(policy_mutex_);
  ignored_server_keys_ = std::move(ignored_keys);
}

bool Keyring::is_server_key_ignored(const std::string& target_server_name,
                                    const std::string& key_id) const {
  std::lock_guard<std::mutex> lock(policy_mutex_);
  return ignored_server_keys_.contains(std::make_pair(target_server_name, key_id));
}

std::optional<KeyLookupResult> Keyring::get_cached_key(
    const std::string& target_server_name,
    const std::string& key_id) const {
  if (!enable_key_cache_) {
    return std::nullopt;
  }
  return key_cache_.get(target_server_name, key_id);
}

void Keyring::invalidate_key_cache() {
  key_cache_.clear();
}

void Keyring::invalidate_server_keys(const std::string& target_server_name) {
  key_cache_.invalidate_server(target_server_name);
}

std::size_t Keyring::key_cache_size() const {
  return key_cache_.size();
}

}  // namespace pcp::crypto
