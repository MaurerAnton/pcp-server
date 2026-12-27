#pragma once

// Кольцо ключей Matrix (Keyring), загрузчики ключей (Store, Perspectives/Notary, Direct)
// и пакетная коалесценция/кэширование запросов ключей серверов федерации
// (перевод synapse/crypto/keyring.py и synapse/storage/keys.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/key.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <limits>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::crypto {

// ============================================================================
// Запрещённые ключи подписи серверов (ELEMENTSEC-2025-1670)
// ============================================================================

// Список известных уязвимых серверных ключей подписи (Base64).
// Входящие запросы и события, подписанные этими ключами, должны отклоняться.
inline constexpr std::array<std::string_view, 1> BANNED_SERVER_SIGNING_KEYS = {
    // ELEMENTSEC-2025-1670
    "l/O9hxMVKB6Lg+3Hqf0FQQZhVESQcMzbPN1Cz2nM3og=",
};

// ============================================================================
// Исключение KeyLookupError и структуры результатов / запросов ключей
// ============================================================================

// Исключение ошибки поиска, получения или проверки ответа сервера ключей (KeyLookupError(ValueError)).
class KeyLookupError : public std::invalid_argument {
 public:
  using std::invalid_argument::invalid_argument;
};

// Результат поиска серверного ключа проверки (перевод FetchKeyResult из synapse/storage/keys.py).
struct KeyLookupResult {
  // Публичный ключ проверки подписи.
  VerifyKey verify_key;
  // Метка времени (мс эпохи Unix), до которой ключ считается действительным.
  std::int64_t valid_until_ts = 0;

  [[nodiscard]] bool is_valid_at(std::int64_t min_valid_until_ts) const noexcept {
    return valid_until_ts >= min_valid_until_ts;
  }

  [[nodiscard]] bool operator==(const KeyLookupResult&) const = default;
};

// Псевдоним с точным именем из synapse/storage/keys.py.
using FetchKeyResult = KeyLookupResult;

// Сохранённый JSON-ответ ключей сервера для выдачи удалённым серверам
// (перевод FetchKeyResultForRemote из synapse/storage/keys.py).
struct FetchKeyResultForRemote {
  // Полный канонический JSON ответа сервера ключей (в UTF-8).
  std::string key_json;
  // Метка времени окончания действия ключа (мс эпохи Unix).
  std::int64_t valid_until_ts = 0;
  // Метка времени сохранения ответа в хранилище (мс эпохи Unix).
  std::int64_t added_ts = 0;

  [[nodiscard]] bool operator==(const FetchKeyResultForRemote&) const = default;
};

// Карта key_id -> KeyLookupResult.
using KeyMap = std::map<std::string, KeyLookupResult>;

// Карта server_name -> (key_id -> KeyLookupResult).
using ServerKeyMap = std::map<std::string, KeyMap>;

// Запрос на получение ключей для указанного сервера (перевод _FetchKeyRequest).
struct FetchKeyRequest {
  std::string server_name;
  std::int64_t minimum_valid_until_ts = 0;
  std::vector<std::string> key_ids;

  [[nodiscard]] std::int64_t min_valid_until_ts() const noexcept {
    return minimum_valid_until_ts;
  }

  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] bool operator==(const FetchKeyRequest&) const = default;
};

// Запрос на проверку подписи JSON-объекта или события Matrix (перевод VerifyJsonRequest).
struct VerifyJsonRequest {
  // Имя сервера, подпись которого необходимо проверить.
  std::string server_name;

  // Ленивая функция извлечения JSON-объекта (позволяет отложить редакцию события до момента проверки).
  std::function<pcp::Json()> get_json_object;

  // Минимальная метка времени (мс), на которую ключ должен быть действителен (0 — без ограничения).
  std::int64_t minimum_valid_until_ts = 0;

  // Список идентификаторов ключей, подходящих для проверки подписи данного сервера.
  std::vector<std::string> key_ids;

  [[nodiscard]] std::int64_t min_valid_until_ts() const noexcept {
    return minimum_valid_until_ts;
  }

  // Создаёт VerifyJsonRequest для подписанного JSON-объекта.
  [[nodiscard]] static VerifyJsonRequest from_json_object(
      std::string server_name,
      pcp::Json json_object,
      std::int64_t minimum_valid_until_ms = 0);

  // Создаёт VerifyJsonRequest для события Matrix с отложенной редакцией по правилам room_version.
  // Немедленно выбрасывает pcp::api::SynapseError(400, ..., Codes::UNAUTHORIZED),
  // если в событии нет подписей от server_name.
  [[nodiscard]] static VerifyJsonRequest from_event(
      std::string server_name,
      const pcp::api::RoomVersion& room_version,
      pcp::Json event_dict,
      std::int64_t minimum_valid_until_ms = 0);
};

// ============================================================================
// Абстрактные интерфейсы хранилища ключей и HTTP-клиента федерации
// ============================================================================

// Абстрактное хранилище серверных ключей (устраняет прямую зависимость pcp::crypto от DataStore).
class KeyStore {
 public:
  virtual ~KeyStore() = default;

  // Возвращает ключи для запрошенных пар (server_name, key_id).
  // При наличии нескольких ответов от разных нотариусов приоритет имеет запись
  // с наибольшим valid_until_ts (см. issue #20358 в Synapse).
  [[nodiscard]] virtual std::map<std::pair<std::string, std::string>, KeyLookupResult>
  get_server_keys_json(
      const std::vector<std::pair<std::string, std::string>>& server_name_and_key_ids) = 0;

  // Сохраняет проверенный ответ /_matrix/key/v2/server или /_matrix/key/v2/query.
  virtual void store_server_keys_response(
      const std::string& server_name,
      const std::string& from_server,
      std::int64_t ts_added_ms,
      const KeyMap& verify_keys,
      const pcp::Json& response_json) = 0;

  // Возвращает сырые канонические JSON-ответы ключей для выдачи удалённым серверам (нотариат).
  [[nodiscard]] virtual std::map<std::string, std::optional<FetchKeyResultForRemote>>
  get_server_keys_json_for_remote(
      const std::string& server_name,
      const std::vector<std::string>& key_ids) = 0;
};

// Потокобезопасная реализация KeyStore в памяти с точной семантикой Synapse.
class InMemoryKeyStore final : public KeyStore {
 public:
  [[nodiscard]] std::map<std::pair<std::string, std::string>, KeyLookupResult>
  get_server_keys_json(
      const std::vector<std::pair<std::string, std::string>>& server_name_and_key_ids)
      override;

  void store_server_keys_response(
      const std::string& server_name,
      const std::string& from_server,
      std::int64_t ts_added_ms,
      const KeyMap& verify_keys,
      const pcp::Json& response_json) override;

  [[nodiscard]] std::map<std::string, std::optional<FetchKeyResultForRemote>>
  get_server_keys_json_for_remote(
      const std::string& server_name,
      const std::vector<std::string>& key_ids) override;

  void clear();
  [[nodiscard]] std::size_t size() const;

 private:
  struct StoredEntry {
    VerifyKey verify_key;
    std::string from_server;
    std::int64_t ts_added_ms = 0;
    std::int64_t valid_until_ts = 0;
    std::string key_json;
  };

  mutable std::mutex mutex_;
  // (server_name, key_id) -> список записей (по одной на каждый from_server).
  std::map<std::pair<std::string, std::string>, std::vector<StoredEntry>> entries_;
};

// Абстрактный HTTP-клиент федерации для запросов /_matrix/key/v2/server и /_matrix/key/v2/query.
class FederationKeyHttpClient {
 public:
  virtual ~FederationKeyHttpClient() = default;

  [[nodiscard]] virtual pcp::Json get_json(
      const std::string& destination,
      const std::string& path,
      bool ignore_backoff = true,
      std::int64_t timeout_ms = 10000) = 0;

  [[nodiscard]] virtual pcp::Json post_json(
      const std::string& destination,
      const std::string& path,
      const pcp::Json& data) = 0;
};

// ============================================================================
// Иерархия загрузчиков ключей: BaseKeyFetcher, StoreKeyFetcher,
// BaseV2KeyFetcher, PerspectivesKeyFetcher, DirectKeyFetcher (ServerKeyFetcher)
// ============================================================================

// Базовый класс загрузчика ключей с пакетной очередью BatchingQueue (перевод KeyFetcher).
class BaseKeyFetcher {
 public:
  BaseKeyFetcher(std::string queue_name,
                 std::string server_name,
                 pcp::util::Clock& clock,
                 std::int64_t batch_delay_ms = 0);
  virtual ~BaseKeyFetcher();

  BaseKeyFetcher(const BaseKeyFetcher&) = delete;
  BaseKeyFetcher& operator=(const BaseKeyFetcher&) = delete;

  // Завершает работу пакетной очереди и освобождает ресурсы.
  virtual void shutdown();

  // Ставит запрос в пакетную очередь и возвращает найденные ключи для server_name.
  [[nodiscard]] virtual KeyMap get_keys(
      const std::string& server_name,
      const std::vector<std::string>& key_ids,
      std::int64_t minimum_valid_until_ts);

  // Неблокирующий вариант get_keys, возвращающий Deferred<KeyMap>.
  [[nodiscard]] virtual pcp::util::Deferred<KeyMap> get_keys_deferred(
      const std::string& server_name,
      const std::vector<std::string>& key_ids,
      std::int64_t minimum_valid_until_ts);

  [[nodiscard]] const std::string& server_name() const noexcept { return server_name_; }
  [[nodiscard]] const std::string& name() const noexcept { return queue_name_; }

 protected:
  // Ключ группировки в BatchingQueue (по умолчанию общий пустой ключ — объединяет все серверы).
  [[nodiscard]] virtual std::string queue_key_for_server(
      const std::string& server_name) const;

  // Пакетная обработка накопленных запросов (перевод KeyFetcher._fetch_keys).
  [[nodiscard]] virtual ServerKeyMap fetch_keys(
      std::vector<FetchKeyRequest> keys_to_fetch) = 0;

  std::string queue_name_;
  std::string server_name_;
  pcp::util::BatchingQueue<FetchKeyRequest, ServerKeyMap, std::string> queue_;
};

// Псевдоним с точным именем из synapse/crypto/keyring.py.
using KeyFetcher = BaseKeyFetcher;

// Загрузчик ключей из локального хранилища БД (перевод StoreKeyFetcher).
class StoreKeyFetcher final : public BaseKeyFetcher {
 public:
  StoreKeyFetcher(std::string server_name,
                  pcp::util::Clock& clock,
                  std::shared_ptr<KeyStore> store,
                  std::int64_t batch_delay_ms = 0);
  ~StoreKeyFetcher() override;

 protected:
  [[nodiscard]] ServerKeyMap fetch_keys(
      std::vector<FetchKeyRequest> keys_to_fetch) override;

 private:
  std::shared_ptr<KeyStore> store_;
};

// Базовый загрузчик протокола Matrix Key API v2 (перевод BaseV2KeyFetcher).
// Разбирает ответы /_matrix/key/v2/server и /_matrix/key/v2/query, проверяет подпись
// исходного сервера и сохраняет результат в KeyStore.
class BaseV2KeyFetcher : public BaseKeyFetcher {
 public:
  BaseV2KeyFetcher(std::string queue_name,
                   std::string server_name,
                   pcp::util::Clock& clock,
                   std::shared_ptr<KeyStore> store,
                   std::int64_t batch_delay_ms = 0);
  ~BaseV2KeyFetcher() override;

  // Разбирает объект Server Keys, проверяет подпись исходного сервера и сохраняет его в store_.
  [[nodiscard]] KeyMap process_v2_response(
      const std::string& from_server,
      const pcp::Json& response_json,
      std::int64_t time_added_ms);

 protected:
  std::shared_ptr<KeyStore> store_;
};

// Загрузчик ключей через доверенные серверы-нотариусы (perspectives)
// (перевод PerspectivesKeyFetcher).
class PerspectivesKeyFetcher final : public BaseV2KeyFetcher {
 public:
  PerspectivesKeyFetcher(
      std::string server_name,
      pcp::util::Clock& clock,
      std::shared_ptr<KeyStore> store,
      std::shared_ptr<FederationKeyHttpClient> http_client,
      std::vector<pcp::config::TrustedKeyServer> key_servers,
      std::int64_t batch_delay_ms = 0);
  ~PerspectivesKeyFetcher() override;

  // Выполняет POST /_matrix/key/v2/query к конкретному серверу-нотариусу,
  // проверяет подписи нотариуса и исходных серверов и сохраняет ответы в хранилище.
  [[nodiscard]] ServerKeyMap get_server_verify_key_v2_indirect(
      const std::vector<FetchKeyRequest>& keys_to_fetch,
      const pcp::config::TrustedKeyServer& key_server);

  // Проверяет подпись сервера-нотариуса на отдельном объекте ответа (если verify_keys настроены).
  void validate_perspectives_response(
      const pcp::config::TrustedKeyServer& key_server,
      const pcp::Json& response) const;

 protected:
  [[nodiscard]] ServerKeyMap fetch_keys(
      std::vector<FetchKeyRequest> keys_to_fetch) override;

 private:
  pcp::util::Clock& clock_;
  std::shared_ptr<FederationKeyHttpClient> client_;
  std::vector<pcp::config::TrustedKeyServer> key_servers_;
};

// Прямой загрузчик ключей с исходного удалённого сервера через GET /_matrix/key/v2/server
// (перевод ServerKeyFetcher из synapse/crypto/keyring.py).
class DirectKeyFetcher final : public BaseV2KeyFetcher {
 public:
  static constexpr std::int64_t kDefaultDirectTimeoutMs = 10000;

  DirectKeyFetcher(std::string server_name,
                   pcp::util::Clock& clock,
                   std::shared_ptr<KeyStore> store,
                   std::shared_ptr<FederationKeyHttpClient> http_client,
                   std::int64_t batch_delay_ms = 0,
                   std::int64_t request_timeout_ms = kDefaultDirectTimeoutMs);
  ~DirectKeyFetcher() override;

  // Запрашивает ключи напрямую у origin server по /_matrix/key/v2/server.
  [[nodiscard]] KeyMap get_server_verify_keys_v2_direct(
      const std::string& target_server_name);

 protected:
  // Группируем запросы в очереди по имени целевого сервера (один запрос на сервер).
  [[nodiscard]] std::string queue_key_for_server(
      const std::string& target_server_name) const override;

  [[nodiscard]] ServerKeyMap fetch_keys(
      std::vector<FetchKeyRequest> keys_to_fetch) override;

 private:
  pcp::util::Clock& clock_;
  std::shared_ptr<FederationKeyHttpClient> client_;
  std::int64_t request_timeout_ms_ = kDefaultDirectTimeoutMs;
};

// Псевдоним с точным именем из synapse/crypto/keyring.py.
using ServerKeyFetcher = DirectKeyFetcher;

// ============================================================================
// Конфигурация и класс Keyring (перевод synapse/crypto/keyring.py)
// ============================================================================

// Параметры инициализации Keyring.
struct KeyringConfig {
  // Имя локального сервера (hs.hostname).
  std::string server_name;

  // Текущий локальный ключ подписи сервера (используется для short-circuit проверки своих подписей).
  std::optional<SigningKey> signing_key;

  // Устаревшие локальные ключи проверки с временем истечения (old_signing_keys).
  std::map<std::string, KeyLookupResult> old_signing_keys;

  // Доверенные серверы-нотариусы (trusted_key_servers / perspectives).
  std::vector<pcp::config::TrustedKeyServer> key_servers;

  // Предикат принадлежности имени сервера данному хоумсерверу (по умолчанию == server_name).
  std::function<bool(std::string_view)> is_mine_server_name;

  // Часы сервера (если nullptr, Keyring создаёт собственный SystemClock).
  pcp::util::Clock* clock = nullptr;

  // Хранилище ключей (если nullptr, используется InMemoryKeyStore).
  std::shared_ptr<KeyStore> store;

  // HTTP-клиент федерации для PerspectivesKeyFetcher и DirectKeyFetcher.
  std::shared_ptr<FederationKeyHttpClient> http_client;

  // Загрузчики ключей для внедрения зависимостей (аналог test_only_key_fetchers).
  // Если непустой, используются строго указанные загрузчики вместо стандартной цепочки.
  std::vector<std::shared_ptr<BaseKeyFetcher>> custom_key_fetchers;

  // Включить локальный потокобезопасный LRU-кэш проверенных ключей в памяти.
  bool enable_key_cache = true;
  std::size_t key_cache_max_size = 4096;

  // Необязательная задержка накопления пакета в BatchingQueue (мс).
  std::int64_t batch_delay_ms = 0;

  // Набор игнорируемых серверных ключей (server_name, key_id), пропускаемых при проверке.
  std::set<std::pair<std::string, std::string>> ignored_server_keys;

  // Строит KeyringConfig из корневой конфигурации HomeServerConfig.
  [[nodiscard]] static KeyringConfig from_homeserver_config(
      const pcp::config::HomeServerConfig& hs_config,
      pcp::util::Clock& clock,
      std::shared_ptr<KeyStore> store = nullptr,
      std::shared_ptr<FederationKeyHttpClient> http_client = nullptr);
};

// Кольцо ключей, отвечающее за получение ключей серверов федерации,
// кэширование, коалесценцию параллельных запросов и проверку подписей JSON и событий.
class Keyring {
 public:
  explicit Keyring(KeyringConfig config);

  Keyring(const pcp::config::HomeServerConfig& hs_config,
          pcp::util::Clock& clock,
          std::shared_ptr<KeyStore> store = nullptr,
          std::shared_ptr<FederationKeyHttpClient> http_client = nullptr,
          std::vector<std::shared_ptr<BaseKeyFetcher>> custom_key_fetchers = {});

  ~Keyring();

  Keyring(const Keyring&) = delete;
  Keyring& operator=(const Keyring&) = delete;

  // Завершает работу пакетных очередей Keyring и всех его загрузчиков ключей.
  void shutdown();

  // Проверяет, что JSON-объект подписан сервером server_name ключом,
  // действительным не менее чем до validity_time (0 — без проверки срока действия).
  // Выбрасывает pcp::api::SynapseError при ошибке.
  void verify_json_for_server(const std::string& server_name,
                              const pcp::Json& json_object,
                              std::int64_t validity_time = 0);

  // Массово проверяет подписи JSON-объектов с коалесценцией запросов ключей.
  // Возвращает Deferred<void> для каждого входного кортежа (server_name, json_object, validity_time).
  [[nodiscard]] std::vector<pcp::util::Deferred<void>> verify_json_objects_for_server(
      const std::vector<std::tuple<std::string, pcp::Json, std::int64_t>>& server_and_json);

  // Проверяет подпись события Matrix сервером server_name по правилам редакции room_version.
  void verify_event_for_server(const std::string& server_name,
                               const pcp::api::RoomVersion& room_version,
                               const pcp::Json& event_dict,
                               std::int64_t validity_time = 0);

  // Обрабатывает готовый VerifyJsonRequest (синхронно ожидая получения ключей при необходимости).
  void process_request(const VerifyJsonRequest& verify_request);

  // Асинхронно обрабатывает VerifyJsonRequest, возвращая Deferred<void>.
  // Запросы без подписей отклоняются немедленно (returned.called() == true).
  [[nodiscard]] pcp::util::Deferred<void> process_request_deferred(
      VerifyJsonRequest verify_request);

  // Выполняет криптографическую проверку verify_request указанным ключом verify_key;
  // при несоответствии выбрасывает SynapseError(401, ..., Codes::UNAUTHORIZED).
  void process_json(const VerifyKey& verify_key,
                    const VerifyJsonRequest& verify_request) const;

  // Запрашивает ключи для сервера через очередь коалесценции и кэш Keyring.
  [[nodiscard]] KeyMap get_keys_for_server(
      const std::string& server_name,
      const std::vector<std::string>& key_ids,
      std::int64_t minimum_valid_until_ts = 0);

  // Управление списком запрещённых (banned) публичных ключей (Base64, нормализуется без '=').
  void set_banned_server_signing_keys(std::vector<std::string> keys_base64);
  void add_banned_server_signing_key(std::string_view key_base64);
  [[nodiscard]] bool is_banned_server_signing_key(std::string_view key_base64) const;

  // Управление списком игнорируемых ключей серверов (server_name, key_id).
  void ignore_server_key(std::string server_name, std::string key_id);
  void unignore_server_key(const std::string& server_name, const std::string& key_id);
  void set_ignored_server_keys(
      std::set<std::pair<std::string, std::string>> ignored_keys);
  [[nodiscard]] bool is_server_key_ignored(const std::string& server_name,
                                           const std::string& key_id) const;

  // Управление локальным кэшем ключей в памяти.
  [[nodiscard]] std::optional<KeyLookupResult> get_cached_key(
      const std::string& server_name,
      const std::string& key_id) const;
  void invalidate_key_cache();
  void invalidate_server_keys(const std::string& server_name);
  [[nodiscard]] std::size_t key_cache_size() const;

  [[nodiscard]] const std::string& server_name() const noexcept { return server_name_; }
  [[nodiscard]] std::shared_ptr<KeyStore> store() const noexcept { return store_; }

 private:
  // Внутренний потокобезопасный LRU-кэш пар (server_name, key_id) -> KeyLookupResult.
  class KeyLruCache {
   public:
    explicit KeyLruCache(std::size_t max_size);

    [[nodiscard]] std::optional<KeyLookupResult> get(const std::string& server_name,
                                                     const std::string& key_id) const;
    void put(const std::string& server_name,
             const std::string& key_id,
             const KeyLookupResult& result);
    void invalidate_server(const std::string& server_name);
    void clear();
    [[nodiscard]] std::size_t size() const;

   private:
    using CacheKey = std::pair<std::string, std::string>;
    using ListEntry = std::pair<CacheKey, KeyLookupResult>;

    struct CacheKeyHash {
      std::size_t operator()(const CacheKey& k) const noexcept {
        const std::size_t h1 = std::hash<std::string>{}(k.first);
        const std::size_t h2 = std::hash<std::string>{}(k.second);
        return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6U) + (h1 >> 2U));
      }
    };

    std::size_t max_size_ = 4096;
    mutable std::mutex mutex_;
    mutable std::list<ListEntry> lru_list_;
    std::unordered_map<CacheKey, std::list<ListEntry>::iterator, CacheKeyHash> index_;
  };

  void verify_request_with_keys(const VerifyJsonRequest& verify_request,
                                const KeyMap& found_keys) const;

  // Пакетный обработчик очереди _fetch_keys_queue (дедупликация с max minimum_valid_until_ts).
  [[nodiscard]] ServerKeyMap inner_fetch_key_requests(
      std::vector<FetchKeyRequest> requests);

  // Последовательный опрос цепочки key_fetchers_ для одного дедуплицированного запроса.
  [[nodiscard]] KeyMap inner_fetch_key_request(const FetchKeyRequest& verify_request);

  static std::string normalize_base64_unpadded(std::string_view key_b64);

  // owned_clock_ объявляется раньше очередей и загрузчиков для безопасного порядка разрушения.
  std::unique_ptr<pcp::util::SystemClock> owned_clock_;
  pcp::util::Clock* clock_ = nullptr;

  std::string server_name_;
  std::function<bool(std::string_view)> is_mine_server_name_;
  std::shared_ptr<KeyStore> store_;

  // Локальные ключи собственного сервера (old_signing_keys + текущий signing_key).
  KeyMap local_verify_keys_;

  bool enable_key_cache_ = true;
  KeyLruCache key_cache_;

  mutable std::mutex policy_mutex_;
  std::unordered_set<std::string> banned_server_signing_keys_;
  std::set<std::pair<std::string, std::string>> ignored_server_keys_;

  std::vector<std::shared_ptr<BaseKeyFetcher>> key_fetchers_;
  std::unique_ptr<
      pcp::util::BatchingQueue<FetchKeyRequest, ServerKeyMap, std::string>>
      fetch_keys_queue_;
  std::atomic<bool> shutdown_done_{false};
};

}  // namespace pcp::crypto
