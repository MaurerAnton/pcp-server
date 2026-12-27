#pragma once

// Хранилище серверных ключей проверки подписей федерации (KeyStore),
// ссылочных хешей событий (SignatureWorkerStore / SignatureStore)
// и токенов OpenID (OpenIdStore).
// Перевод synapse/storage/databases/main/{keys.py,signatures.py,openid.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/crypto/keyring.hpp"
#include "pcp/events/event.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/clock.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// KeyStore — хранилище ключей проверки подписей серверов федерации
// (перевод synapse/storage/databases/main/keys.py, реализует pcp::crypto::KeyStore)
// ============================================================================

class KeyStore : public virtual pcp::storage::SQLBaseStore,
                 public pcp::crypto::KeyStore {
 public:
  KeyStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  KeyStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  KeyStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~KeyStore() override = default;

  // Обработка входящих строк репликации кэша ключей серверов.
  void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      int64_t token,
      const std::vector<ReplicationRow>& rows) override;

  // Сохраняет подписанный ответ сервера ключей (в таблицы `server_signature_keys`
  // и `server_keys_json`) и инвалидирует локальные и реплицируемые кэши.
  void store_server_keys_response(
      const std::string& server_name,
      const std::string& from_server,
      std::int64_t ts_added_ms,
      const pcp::crypto::KeyMap& verify_keys,
      const pcp::Json& response_json) override;

  // Возвращает декодированные ключи проверки для запрошенных пар (server_name, key_id).
  // При наличии ответов от нескольких серверов-нотариусов приоритет имеет запись
  // с наибольшим ts_valid_until_ms, а при равенстве — с наибольшим ts_added_ms.
  [[nodiscard]] std::map<std::pair<std::string, std::string>,
                         pcp::crypto::KeyLookupResult>
  get_server_keys_json(
      const std::vector<std::pair<std::string, std::string>>&
          server_name_and_key_ids) override;

  // Возвращает сохранённые JSON-ответы ключей для выдачи удалённым серверам (нотариат).
  // Для неизвестных key_id возвращает std::nullopt; при нескольких ответах — самый свежий.
  [[nodiscard]] std::map<std::string,
                         std::optional<pcp::crypto::FetchKeyResultForRemote>>
  get_server_keys_json_for_remote(
      const std::string& server_name,
      const std::vector<std::string>& key_ids) override;

  // Возвращает все кэшированные ключи указанного сервера (для каждого key_id — самый свежий).
  [[nodiscard]] std::map<std::string, pcp::crypto::FetchKeyResultForRemote>
  get_all_server_keys_json_for_remote(const std::string& server_name);

 protected:
  void register_key_caches();

  // Кэш `_get_server_keys_json` (@cached + @cachedList).
  pcp::util::caches::DeferredCache<std::pair<std::string, std::string>,
                                   std::optional<pcp::crypto::FetchKeyResult>>
      server_keys_json_cache_;

  // Кэш `get_server_key_json_for_remote` (@cached + @cachedList).
  pcp::util::caches::DeferredCache<
      std::pair<std::string, std::string>,
      std::optional<pcp::crypto::FetchKeyResultForRemote>>
      server_key_json_for_remote_cache_;
};

// ============================================================================
// SignatureWorkerStore и SignatureStore — кэшируемые ссылочные хеши событий
// (перевод synapse/storage/databases/main/signatures.py)
// ============================================================================

// Карта algorithm -> сырые байты хеша (например, "sha256" -> 32 байта).
using EventReferenceHashMap = std::map<std::string, std::vector<uint8_t>>;

class SignatureWorkerStore : public virtual pcp::storage::SQLBaseStore {
 public:
  // Колбэк загрузки событий (аналог EventsWorkerStore::get_events с
  // redact_behaviour=as_is и allow_rejected=true).
  using EventFetcher = std::function<
      std::map<std::string, pcp::events::EventPtr>(const std::vector<std::string>&)>;

  SignatureWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  SignatureWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  SignatureWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~SignatureWorkerStore() override = default;

  // Устанавливает внешний загрузчик событий (например, EventsWorkerStore::get_events).
  // При отсутствии загрузчика события читаются напрямую из таблиц event_json/events/rooms.
  void set_event_fetcher(EventFetcher fetcher) {
    event_fetcher_ = std::move(fetcher);
  }

  // Возвращает сырые ссылочные хеши (algorithm -> bytes) для заданных event_ids.
  // Для неизвестных event_id возвращает пустой словарь {}.
  [[nodiscard]] std::map<std::string, EventReferenceHashMap>
  get_event_reference_hashes(const std::vector<std::string>& event_ids);

  // Возвращает список пар (event_id, {"sha256": base64_hash}) для формата событий v1/v2.
  [[nodiscard]] std::vector<pcp::events::EventHashReference> add_event_hashes(
      const std::vector<std::string>& event_ids);

 protected:
  void register_signature_caches();

  // Загружает события для вычисления reference hash (as_is, включая rejected).
  // Может быть переопределён в DataStore для делегирования EventsWorkerStore::get_events.
  [[nodiscard]] virtual std::map<std::string, pcp::events::EventPtr>
  fetch_events_for_reference_hashes(const std::vector<std::string>& event_ids);

  EventFetcher event_fetcher_;

  // Кэш `get_event_reference_hash` (@cached + @cachedList).
  pcp::util::caches::DeferredCache<std::string, EventReferenceHashMap>
      event_ref_hash_cache_;
};

// Хранилище подписей и хешей событий (перевод SignatureStore из signatures.py).
class SignatureStore : public SignatureWorkerStore {
 public:
  SignatureStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  SignatureStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  SignatureStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~SignatureStore() override = default;
};

// ============================================================================
// OpenIdStore — хранилище временных токенов OpenID
// (перевод synapse/storage/databases/main/openid.py)
// ============================================================================

class OpenIdStore : public virtual pcp::storage::SQLBaseStore {
 public:
  OpenIdStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  OpenIdStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  OpenIdStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~OpenIdStore() override = default;

  // Сохраняет новый OpenID-токен в таблицу `open_id_tokens`.
  void insert_open_id_token(const std::string& token,
                            int64_t ts_valid_until_ms,
                            const std::string& user_id);

  // Возвращает user_id для действительного на момент ts_now_ms OpenID-токена
  // (или std::nullopt, если токен не найден либо истёк).
  [[nodiscard]] std::optional<std::string> get_user_id_for_open_id_token(
      const std::string& token, int64_t ts_now_ms);
};

}  // namespace pcp::storage::main
