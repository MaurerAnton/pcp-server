// Реализация REST-сервлетов Server Key API v2 (/_matrix/key/v2/server и
// /_matrix/key/v2/query) с Ed25519-подписью и нотариальной подписью ответов.
// Полный перевод synapse/rest/key/v2/{__init__,local_key_resource,remote_key_resource}.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/rest/key/v2/key_resources.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/key.hpp"
#include "pcp/http/matrixfederationclient.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/keys.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/stringutils.hpp"

#include <exception>
#include <set>
#include <stdexcept>
#include <utility>

namespace pcp::rest::key::v2 {

namespace {

std::shared_ptr<pcp::logging::Logger> key_v2_logger() {
  return pcp::logging::get_logger("synapse.rest.key.v2");
}

// Адаптер MatrixFederationHttpClient -> pcp::crypto::FederationKeyHttpClient
// для прямых запросов GET /_matrix/key/v2/server с удалённых серверов.
class RemoteKeyFederationHttpAdapter final
    : public pcp::crypto::FederationKeyHttpClient {
 public:
  explicit RemoteKeyFederationHttpAdapter(
      std::shared_ptr<pcp::http::MatrixFederationHttpClient> client)
      : client_(std::move(client)) {}

  pcp::Json get_json(const std::string& destination,
                     const std::string& path,
                     bool ignore_backoff,
                     std::int64_t timeout_ms) override {
    if (!client_) {
      throw pcp::crypto::KeyLookupError(
          "Federation HTTP client is not available");
    }
    return client_->get_json(
        destination,
        path,
        /*args=*/{},
        /*retry_on_dns_fail=*/true,
        /*timeout_ms=*/timeout_ms,
        /*ignore_backoff=*/ignore_backoff,
        /*try_trailing_slash_on_400=*/false);
  }

  pcp::Json post_json(const std::string& destination,
                      const std::string& path,
                      const pcp::Json& data) override {
    if (!client_) {
      throw pcp::crypto::KeyLookupError(
          "Federation HTTP client is not available");
    }
    return client_->post_json(destination, path, std::optional<pcp::Json>(data));
  }

 private:
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> client_;
};

// Преобразует список ключей подписи из конфигурации в pcp::crypto::SigningKey.
std::vector<pcp::crypto::SigningKey> convert_signing_keys(
    const std::vector<pcp::config::SigningKey>& cfg_keys) {
  std::vector<pcp::crypto::SigningKey> result;
  result.reserve(cfg_keys.size());
  for (const auto& cfg_key : cfg_keys) {
    result.push_back(pcp::crypto::SigningKey::from_config(cfg_key));
  }
  return result;
}

// Проверяет, прошло ли более половины времени жизни кэшированного ключа
// (без риска целочисленного переполнения при сложении added_ts + valid_until_ts).
bool has_half_lifetime_elapsed(std::int64_t added_ts,
                               std::int64_t valid_until_ts,
                               std::int64_t time_now_ms) noexcept {
  const std::int64_t midpoint = added_ts + (valid_until_ts - added_ts) / 2;
  return midpoint < time_now_ms;
}

// Проверяет, что JSON-значение является строгим целым числом (не bool, не float, не string).
bool is_strict_integer(const pcp::Json& val) noexcept {
  return (val.is_number_integer() || val.is_number_unsigned()) &&
         !val.is_boolean();
}

}  // namespace

// ============================================================================
// LocalKey
// ============================================================================

LocalKey::LocalKey(pcp::HomeServer& hs)
    : hs_(&hs),
      server_name_(hs.get_hostname()),
      key_refresh_interval_ms_(hs.get_config().key.key_refresh_interval),
      signing_keys_(convert_signing_keys(hs.get_config().key.signing_key)) {
  PATTERN = {
      pcp::http::CompiledRoutePattern(
          "^/_matrix/key/v2/server(?:/(?P<key_id>[^/]*))?$"),
  };
}

pcp::Json LocalKey::build_signed_key_response(std::int64_t time_now_ms) const {
  const auto& key_cfg = hs_->get_config().key;
  const std::int64_t valid_until_ts = time_now_ms + key_refresh_interval_ms_;

  pcp::Json verify_keys = pcp::Json::object();
  for (const auto& key : signing_keys_) {
    verify_keys[key.key_id()] = pcp::Json{
        {"key", key.verify_key().to_base64()},
    };
  }

  pcp::Json old_verify_keys = pcp::Json::object();
  for (const auto& [key_id, old_key] : key_cfg.old_signing_keys) {
    old_verify_keys[key_id] = pcp::Json{
        {"key", old_key.encode_base64()},
        {"expired_ts", old_key.expired},
    };
  }

  pcp::Json response = {
      {"valid_until_ts", valid_until_ts},
      {"server_name", server_name_},
      {"verify_keys", std::move(verify_keys)},
      {"old_verify_keys", std::move(old_verify_keys)},
  };

  for (const auto& key : signing_keys_) {
    pcp::crypto::sign_json(response, server_name_, key);
  }

  return response;
}

void LocalKey::update_response_body(std::int64_t time_now_ms) {
  const pcp::Json signed_doc = build_signed_key_response(time_now_ms);
  const std::string encoded = pcp::util::encode_canonical_json(signed_doc);
  const std::int64_t valid_until_ts = time_now_ms + key_refresh_interval_ms_;
  const std::int64_t next_update_ts = time_now_ms + key_refresh_interval_ms_ / 2;

  std::lock_guard<std::mutex> lock(cache_mutex_);
  valid_until_ts_ = valid_until_ts;
  update_response_body_ts_ = next_update_ts;
  response_body_bytes_ = encoded;
}

std::string LocalKey::response_body(std::int64_t time_now_ms) {
  {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    if (!response_body_bytes_.empty() && time_now_ms <= update_response_body_ts_) {
      return response_body_bytes_;
    }
  }
  update_response_body(time_now_ms);
  std::lock_guard<std::mutex> lock(cache_mutex_);
  return response_body_bytes_;
}

pcp::http::ServletResult LocalKey::on_GET(pcp::http::SynapseRequest& request) {
  const std::int64_t time_now_ms = hs_->get_clock().time_msec();
  const std::string body = response_body(time_now_ms);
  pcp::http::respond_with_json_bytes(
      request, pcp::api::HttpStatus::OK, body, /*send_cors=*/false);
  return std::nullopt;
}

// ============================================================================
// RemoteKey
// ============================================================================

RemoteKey::RemoteKey(pcp::HomeServer& hs)
    : hs_(&hs),
      server_name_(hs.get_hostname()),
      key_store_(hs.get_datastore()->keys),
      key_http_client_(std::make_shared<RemoteKeyFederationHttpAdapter>(
          hs.get_federation_http_client())),
      fetcher_(std::make_unique<pcp::crypto::DirectKeyFetcher>(
          hs.get_hostname(),
          hs.get_clock(),
          key_store_,
          key_http_client_)),
      local_key_(std::make_shared<LocalKey>(hs)) {
  const auto& key_cfg = hs.get_config().key;
  if (!key_cfg.key_server_signing_keys.empty()) {
    notary_signing_keys_ = convert_signing_keys(key_cfg.key_server_signing_keys);
  } else {
    notary_signing_keys_ = convert_signing_keys(key_cfg.signing_key);
  }

  PATTERN = {
      pcp::http::CompiledRoutePattern("^/_matrix/key/v2/query$"),
      pcp::http::CompiledRoutePattern(
          "^/_matrix/key/v2/query/(?P<server>[^/]+)(?:/(?P<key_id>[^/]*))?$"),
  };
}

RemoteKey::~RemoteKey() {
  if (fetcher_) {
    fetcher_->shutdown();
  }
}

ServerKeysQuery RemoteKey::parse_post_query_body(const pcp::Json& body) {
  if (!body.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Request body must be a JSON object",
        pcp::api::Codes::BAD_JSON);
  }

  const auto sk_it = body.find("server_keys");
  if (sk_it == body.end() || !sk_it->is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing or invalid 'server_keys' JSON object",
        pcp::api::Codes::BAD_JSON);
  }

  ServerKeysQuery parsed;
  for (const auto& [server_name, key_map_json] : sk_it->items()) {
    if (!key_map_json.is_object()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Value for server '" + server_name + "' must be a JSON object",
          pcp::api::Codes::BAD_JSON);
    }

    auto& server_entry = parsed[server_name];
    for (const auto& [key_id, criteria_json] : key_map_json.items()) {
      if (!criteria_json.is_object()) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Criteria for key '" + key_id + "' must be a JSON object",
            pcp::api::Codes::BAD_JSON);
      }

      KeyQueryCriteria criteria;
      if (const auto min_ts_it = criteria_json.find("minimum_valid_until_ts");
          min_ts_it != criteria_json.end() && !min_ts_it->is_null()) {
        if (!is_strict_integer(*min_ts_it)) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::BAD_REQUEST,
              "'minimum_valid_until_ts' must be an integer",
              pcp::api::Codes::BAD_JSON);
        }
        criteria.minimum_valid_until_ts = min_ts_it->get<std::int64_t>();
      }

      server_entry.emplace(key_id, criteria);
    }
  }

  return parsed;
}

void RemoteKey::store_own_server_keys(std::int64_t time_now_ms) {
  if (!fetcher_ || !local_key_) {
    return;
  }
  const pcp::Json own_doc = local_key_->build_signed_key_response(time_now_ms);
  (void)fetcher_->process_v2_response(server_name_, own_doc, time_now_ms);
}

pcp::Json RemoteKey::query_keys(const ServerKeysQuery& query,
                                bool query_remote_on_cache_miss) {
  const std::int64_t time_now_ms = hs_->get_clock().time_msec();
  const auto& fed_config = hs_->get_config().federation;

  // Уникальные канонические JSON-документы ключей (исключаем дубликаты для одного сервера).
  std::set<std::string> results;

  // Серверы и идентификаторы ключей, отсутствующие в кэше или требующие обновления.
  std::map<std::string, std::vector<std::string>> cache_misses;

  for (const auto& [server_name, key_ids_map] : query) {
    if (key_ids_map.empty()) {
      // Пустой словарь ключей: возвращаем все кэшированные ключи сервера.
      const auto all_cached =
          key_store_->get_all_server_keys_json_for_remote(server_name);
      if (all_cached.empty()) {
        cache_misses[server_name] = {};
      } else {
        for (const auto& [kid, key_res] : all_cached) {
          (void)kid;
          if (query_remote_on_cache_miss &&
              has_half_lifetime_elapsed(
                  key_res.added_ts, key_res.valid_until_ts, time_now_ms)) {
            cache_misses[server_name].push_back(kid);
          } else {
            results.insert(key_res.key_json);
          }
        }
      }
    } else {
      std::vector<std::string> requested_key_ids;
      requested_key_ids.reserve(key_ids_map.size());
      for (const auto& [key_id, _criteria] : key_ids_map) {
        (void)_criteria;
        requested_key_ids.push_back(key_id);
      }

      const auto cached = key_store_->get_server_keys_json_for_remote(
          server_name, requested_key_ids);

      for (const auto& [key_id, criteria] : key_ids_map) {
        const auto it = cached.find(key_id);
        if (it == cached.end() || !it->second.has_value()) {
          cache_misses[server_name].push_back(key_id);
          continue;
        }

        const auto& key_result = *it->second;
        const bool fails_min_valid =
            criteria.minimum_valid_until_ts.has_value() &&
            key_result.valid_until_ts < *criteria.minimum_valid_until_ts;
        const bool stale = has_half_lifetime_elapsed(
            key_result.added_ts, key_result.valid_until_ts, time_now_ms);

        if (query_remote_on_cache_miss && (fails_min_valid || stale)) {
          cache_misses[server_name].push_back(key_id);
        } else {
          results.insert(key_result.key_json);
        }
      }
    }
  }

  if (!cache_misses.empty() && query_remote_on_cache_miss) {
    for (const auto& [server_name, missing_key_ids] : cache_misses) {
      (void)missing_key_ids;

      if (server_name == server_name_) {
        try {
          store_own_server_keys(time_now_ms);
        } catch (const std::exception& e) {
          key_v2_logger()->warningf(
              "Failed to refresh local server keys for '%s': %s",
              server_name.c_str(),
              e.what());
        }
        continue;
      }

      if (!fed_config.is_domain_allowed_according_to_federation_whitelist(
              server_name)) {
        key_v2_logger()->infof(
            "Skipping key lookup for '%s': domain is not in federation_domain_whitelist",
            server_name.c_str());
        continue;
      }

      try {
        (void)pcp::util::parse_and_validate_server_name(server_name);
      } catch (const std::invalid_argument&) {
        key_v2_logger()->warningf(
            "Ignoring invalid server name '%s' in remote key query",
            server_name.c_str());
        continue;
      }

      try {
        (void)fetcher_->get_server_verify_keys_v2_direct(server_name);
      } catch (const std::exception& e) {
        key_v2_logger()->warningf(
            "Failed to fetch remote server keys directly from '%s': %s",
            server_name.c_str(),
            e.what());
      }
    }

    // Повторный проход по хранилищу без дополнительных сетевых обращений.
    return query_keys(query, /*query_remote_on_cache_miss=*/false);
  }

  pcp::Json server_keys = pcp::Json::array();
  for (const auto& key_json_str : results) {
    try {
      pcp::Json key_doc = pcp::Json::parse(key_json_str);
      if (!key_doc.is_object()) {
        continue;
      }
      // Добавляем нотариальную подпись (perspective signature) всеми ключами key_server_signing_keys.
      for (const auto& signing_key : notary_signing_keys_) {
        pcp::crypto::sign_json(key_doc, server_name_, signing_key);
      }
      server_keys.push_back(std::move(key_doc));
    } catch (const std::exception& e) {
      key_v2_logger()->warningf(
          "Skipping malformed cached server_keys JSON: %s", e.what());
    }
  }

  return pcp::Json{
      {"server_keys", std::move(server_keys)},
  };
}

pcp::http::ServletResult RemoteKey::on_GET(pcp::http::SynapseRequest& request) {
  const auto server_it = request.path_captures.find("server");
  if (server_it == request.path_captures.end() || server_it->second.empty()) {
    throw pcp::api::NotFoundError("Not found", pcp::api::Codes::NOT_FOUND);
  }

  const std::string& server = server_it->second;
  if (!pcp::util::is_ascii(server)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Invalid server name",
        pcp::api::Codes::INVALID_PARAM);
  }

  std::optional<std::string> key_id;
  if (const auto kid_it = request.path_captures.find("key_id");
      kid_it != request.path_captures.end() && !kid_it->second.empty()) {
    if (!pcp::util::is_ascii(kid_it->second)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Invalid key_id parameter",
          pcp::api::Codes::INVALID_PARAM);
    }
    key_id = kid_it->second;
  }

  const auto minimum_valid_until_ts =
      pcp::http::parse_integer(request, "minimum_valid_until_ts");

  ServerKeysQuery query;
  if (key_id.has_value()) {
    KeyQueryCriteria criteria;
    criteria.minimum_valid_until_ts = minimum_valid_until_ts;
    query[server][*key_id] = criteria;
  } else {
    query[server] = {};
  }

  const pcp::Json response =
      query_keys(query, /*query_remote_on_cache_miss=*/true);
  pcp::http::respond_with_json(
      request,
      pcp::api::HttpStatus::OK,
      response,
      /*send_cors=*/false,
      /*canonical_json=*/true);
  return std::nullopt;
}

pcp::http::ServletResult RemoteKey::on_POST(pcp::http::SynapseRequest& request) {
  // POST разрешён только на базовый путь /_matrix/key/v2/query.
  if (request.path_captures.contains("server") &&
      !request.path_captures.at("server").empty()) {
    throw pcp::api::UnrecognizedRequestError(
        "Unrecognized request", pcp::api::HttpStatus::METHOD_NOT_ALLOWED);
  }

  const pcp::Json content = pcp::http::parse_json_object_from_request(request);
  const ServerKeysQuery query = parse_post_query_body(content);

  const pcp::Json response =
      query_keys(query, /*query_remote_on_cache_miss=*/true);
  pcp::http::respond_with_json(
      request,
      pcp::api::HttpStatus::OK,
      response,
      /*send_cors=*/false,
      /*canonical_json=*/true);
  return std::nullopt;
}

// ============================================================================
// KeyResource
// ============================================================================

KeyResource::KeyResource(pcp::HomeServer& hs)
    : pcp::http::JsonResource(
          &hs.get_clock(), &hs.get_config(), /*canonical_json=*/true),
      local_key_(std::make_shared<LocalKey>(hs)),
      remote_key_(std::make_shared<RemoteKey>(hs)) {
  local_key_->register_servlet(*this);
  remote_key_->register_servlet(*this);
}

// ============================================================================
// Функции регистрации сервлетов
// ============================================================================

void register_servlets(pcp::HomeServer& hs, pcp::http::HttpServer& http_server) {
  std::make_shared<LocalKey>(hs)->register_servlet(http_server);
  std::make_shared<RemoteKey>(hs)->register_servlet(http_server);
}

void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server) {
  register_servlets(hs, static_cast<pcp::http::HttpServer&>(http_server));
}

}  // namespace pcp::rest::key::v2
