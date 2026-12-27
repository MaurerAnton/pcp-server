#pragma once

// REST-сервлеты Server Key API v2 (/_matrix/key/v2/server и /_matrix/key/v2/query)
// с криптографической подписью Ed25519 и поддержкой нотариальной (perspective) подписи.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/rest/key/v2/__init__.py
// - synapse/rest/key/v2/local_key_resource.py
// - synapse/rest/key/v2/remote_key_resource.py

#include "pcp/pch.hpp"

#include "pcp/crypto/event_signing.hpp"
#include "pcp/crypto/keyring.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::storage::main {
class KeyStore;
}  // namespace pcp::storage::main

namespace pcp::rest::key::v2 {

// ============================================================================
// Модели запроса нотариальных ключей (synapse/rest/key/v2/remote_key_resource.py)
// ============================================================================

// Критерии запроса одного ключа удалённого сервера (`_Criteria` в remote_key_resource.py).
struct KeyQueryCriteria {
  std::optional<std::int64_t> minimum_valid_until_ts;

  [[nodiscard]] bool operator==(const KeyQueryCriteria&) const = default;
};

// Словарь запроса ключей: server_name -> (key_id -> KeyQueryCriteria).
// Пустой вложенный словарь означает запрос всех кэшированных ключей указанного сервера.
using ServerKeysQuery =
    std::map<std::string, std::map<std::string, KeyQueryCriteria>>;

// ============================================================================
// LocalKey — GET /_matrix/key/v2/server и GET /_matrix/key/v2/server/{keyId}
// (перевод synapse/rest/key/v2/local_key_resource.py)
// ============================================================================

class LocalKey final : public pcp::http::RestServlet {
 public:
  explicit LocalKey(pcp::HomeServer& hs);

  [[nodiscard]] std::string servlet_name() const override {
    return "LocalKey";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  // Возвращает подписанный документ ключей локального сервера в виде JSON-объекта
  // с вычисленным valid_until_ts и Ed25519-подписями всеми signing_key.
  [[nodiscard]] pcp::Json build_signed_key_response(
      std::int64_t time_now_ms) const;

  // Возвращает кэшированный канонический JSON документа ключей,
  // автоматически обновляя его по истечении половины key_refresh_interval.
  [[nodiscard]] std::string response_body(std::int64_t time_now_ms);

  // Принудительно пересобирает кэшированный канонический JSON документа ключей.
  void update_response_body(std::int64_t time_now_ms);

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  pcp::HomeServer* hs_ = nullptr;
  std::string server_name_;
  std::int64_t key_refresh_interval_ms_ = 0;
  std::vector<pcp::crypto::SigningKey> signing_keys_;

  mutable std::mutex cache_mutex_;
  std::int64_t valid_until_ts_ = 0;
  std::int64_t update_response_body_ts_ = 0;
  std::string response_body_bytes_;
};

// ============================================================================
// RemoteKey — GET /_matrix/key/v2/query/{serverName}[/{keyId}]
//             POST /_matrix/key/v2/query
// (перевод synapse/rest/key/v2/remote_key_resource.py)
// ============================================================================

class RemoteKey final : public pcp::http::RestServlet {
 public:
  explicit RemoteKey(pcp::HomeServer& hs);
  ~RemoteKey() override;

  RemoteKey(const RemoteKey&) = delete;
  RemoteKey& operator=(const RemoteKey&) = delete;

  [[nodiscard]] std::string servlet_name() const override {
    return "RemoteKey";
  }

  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET", "POST"};
  }

  // Выполняет строгую валидацию тела POST /_matrix/key/v2/query (как _PostBody).
  [[nodiscard]] static ServerKeysQuery parse_post_query_body(
      const pcp::Json& body);

  // Выполняет поиск запрошенных серверных ключей в KeyStore, дозагружает
  // отсутствующие/устаревшие ключи с удалённых серверов (с учётом federation_domain_whitelist)
  // и подписывает каждый уникальный ответ ключами key_server_signing_keys (notary perspective).
  [[nodiscard]] pcp::Json query_keys(
      const ServerKeysQuery& query,
      bool query_remote_on_cache_miss = true);

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;
  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  // Строит и кэширует локальный подписанный документ ключей при запросе нашего сервера.
  void store_own_server_keys(std::int64_t time_now_ms);

  pcp::HomeServer* hs_ = nullptr;
  std::string server_name_;
  std::shared_ptr<pcp::storage::main::KeyStore> key_store_;
  std::shared_ptr<pcp::crypto::FederationKeyHttpClient> key_http_client_;
  std::unique_ptr<pcp::crypto::DirectKeyFetcher> fetcher_;
  std::vector<pcp::crypto::SigningKey> notary_signing_keys_;
  std::shared_ptr<LocalKey> local_key_;
};

// ============================================================================
// KeyResource — корневой HTTP-ресурс `/_matrix/key/v2`
// (перевод synapse/rest/key/v2/__init__.py)
// ============================================================================

class KeyResource final : public pcp::http::JsonResource {
 public:
  explicit KeyResource(pcp::HomeServer& hs);

  [[nodiscard]] std::string resource_name() const override {
    return "KeyResource";
  }

  [[nodiscard]] const std::shared_ptr<LocalKey>& local_key() const noexcept {
    return local_key_;
  }
  [[nodiscard]] const std::shared_ptr<RemoteKey>& remote_key() const noexcept {
    return remote_key_;
  }

 private:
  std::shared_ptr<LocalKey> local_key_;
  std::shared_ptr<RemoteKey> remote_key_;
};

// ============================================================================
// Функции регистрации сервлетов Server Key API v2
// ============================================================================

void register_servlets(pcp::HomeServer& hs, pcp::http::HttpServer& http_server);
void register_servlets(pcp::HomeServer& hs,
                       pcp::http::JsonResource& http_server);

}  // namespace pcp::rest::key::v2
