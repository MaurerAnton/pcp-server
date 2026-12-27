#pragma once

// Хранилище ключей сквозного шифрования устройств (E2EE), одноразовых ключей (OTK),
// резервных ключей (fallback keys) и ключей/подписей кросс-подписи (cross-signing).
// Перевод synapse/storage/databases/main/end_to_end_keys.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/clock.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Вспомогательные типы данных E2EE (end_to_end_keys.py + handlers/e2e_keys.py)
// ============================================================================

// Результат поиска ключей устройства (перевод DeviceKeyLookupResult).
struct DeviceKeyLookupResult {
  // Отображаемое имя устройства из таблицы `devices` (может отсутствовать).
  std::optional<std::string> display_name;

  // JSON-объект ключей устройства из `e2e_device_keys_json` (включая `algorithms`,
  // `keys` и `signatures`, дополненные локальными кросс-подписями владельца).
  std::optional<pcp::Json> keys;

  [[nodiscard]] bool operator==(const DeviceKeyLookupResult&) const = default;
};

// Элемент списка кросс-подписей для сохранения (перевод SignatureListItem).
struct SignatureListItem {
  std::string signing_key_id;
  std::string target_user_id;
  std::string target_device_id;
  std::string signature;

  [[nodiscard]] bool operator==(const SignatureListItem&) const = default;
};

// Одноразовый ключ (OTK) для добавления в `e2e_one_time_keys_json`.
// Поле `key_json` должно быть закодировано в каноническом JSON.
struct OneTimeKeyEntry {
  std::string algorithm;
  std::string key_id;
  std::string key_json;

  [[nodiscard]] bool operator==(const OneTimeKeyEntry&) const = default;
};

// Запрос на получение (claim) одноразовых ключей: (user_id, device_id, algorithm, count).
struct OneTimeKeyClaimQuery {
  std::string user_id;
  std::string device_id;
  std::string algorithm;
  int64_t count = 1;

  [[nodiscard]] bool operator==(const OneTimeKeyClaimQuery&) const = default;
};

// Результат claim_e2e_one_time_keys:
// - results: user_id -> device_id -> ("<algorithm>:<key_id>" -> key_json)
// - missing: невыполненные (полностью или частично) запросы с остатком count.
struct ClaimOneTimeKeysResult {
  std::map<std::string, std::map<std::string, std::map<std::string, pcp::Json>>>
      results;
  std::vector<OneTimeKeyClaimQuery> missing;

  [[nodiscard]] bool operator==(const ClaimOneTimeKeysResult&) const = default;
};

// Запрос на получение (claim) fallback-ключа:
// (user_id, device_id, algorithm, mark_as_used).
struct FallbackKeyClaimQuery {
  std::string user_id;
  std::string device_id;
  std::string algorithm;
  bool mark_as_used = true;

  [[nodiscard]] bool operator==(const FallbackKeyClaimQuery&) const = default;
};

// Счётчики неиспользованных OTK для транзакций AppService (MSC3202):
// user_id -> device_id -> algorithm -> count.
using TransactionOneTimeKeysCount =
    std::map<std::string, std::map<std::string, std::map<std::string, int64_t>>>;

// Списки алгоритмов неиспользованных fallback-ключей для транзакций AppService (MSC3202):
// user_id -> device_id -> [algorithm].
using TransactionUnusedFallbackKeys =
    std::map<std::string, std::map<std::string, std::vector<std::string>>>;

// Результат чтения изменений потока подписей пользователей для репликации.
struct UserSignatureChangesResult {
  // Список пар (stream_id, from_user_id).
  std::vector<std::pair<int64_t, std::string>> updates;
  // Новый токен для продолжения чтения потока.
  int64_t upto_token = 0;
  // true, если выборка была усечена по параметру limit.
  bool limited = false;

  [[nodiscard]] bool operator==(const UserSignatureChangesResult&) const = default;
};

// Пара (user_id, optional<device_id>) для запросов ключей устройств.
// device_id == std::nullopt означает «все устройства пользователя».
using DeviceKeyQuery = std::pair<std::string, std::optional<std::string>>;

// ============================================================================
// EndToEndKeyBackgroundStore — фоновые обновления таблиц E2EE
// (перевод synapse/storage/databases/main/end_to_end_keys.py)
// ============================================================================

class EndToEndKeyBackgroundStore : public virtual pcp::storage::SQLBaseStore {
 public:
  static constexpr std::string_view CROSS_SIGNING_KEYS_REMOVE_DUPLICATES_NAME =
      "e2e_cross_signing_signatures_remove_duplicates";

  EndToEndKeyBackgroundStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  EndToEndKeyBackgroundStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  EndToEndKeyBackgroundStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  ~EndToEndKeyBackgroundStore() override = default;

  // Регистрирует все фоновые обновления и индексы E2EE в указанном BackgroundUpdater.
  void register_e2e_background_updates(BackgroundUpdater& updates);

  // Обработчик фонового обновления удаления дубликатов в e2e_cross_signing_signatures.
  [[nodiscard]] int64_t background_cross_signing_signatures_remove_duplicates(
      const pcp::Json& progress, int64_t batch_size);

 protected:
  BackgroundUpdater* background_updates_ = nullptr;
};

// ============================================================================
// EndToEndKeyWorkerStore — основная логика чтения/записи и кэширования E2EE
// ============================================================================

class EndToEndKeyWorkerStore : public EndToEndKeyBackgroundStore {
 public:
  using DeviceStreamTokenProvider =
      std::function<pcp::types::MultiWriterStreamToken()>;

  EndToEndKeyWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  EndToEndKeyWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  EndToEndKeyWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      bool allow_device_name_lookup_over_federation = false,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  ~EndToEndKeyWorkerStore() override = default;

  // Устанавливает внешний провайдер текущего токена потока списков устройств
  // (для автономного использования без полного DeviceWorkerStore).
  void set_device_stream_token_provider(DeviceStreamTokenProvider provider) {
    device_stream_token_provider_ = std::move(provider);
  }

  // Возвращает текущий токен потока device_lists (переопределяется в DataStore).
  [[nodiscard]] virtual pcp::types::MultiWriterStreamToken
  get_device_stream_token() const;

  // Проверяет, принадлежит ли идентификатор (например, user_id) локальному серверу.
  [[nodiscard]] virtual bool is_mine_id(std::string_view user_id) const;

  // Обработка входящих строк репликации (инвалидация кэшей device_lists / caches).
  void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      int64_t token,
      const std::vector<ReplicationRow>& rows) override;

  // --- Ключи устройств (device keys) ---

  // Возвращает (stream_id, список устройств с ключами) для федеративного запроса /user/devices.
  [[nodiscard]] std::pair<int64_t, std::vector<pcp::Json>>
  get_e2e_device_keys_for_federation_query(const std::string& user_id);

  // Возвращает ключи устройств в формате Client-Server API (/keys/query) с секцией `unsigned`.
  [[nodiscard]] std::map<std::string, std::map<std::string, pcp::Json>>
  get_e2e_device_keys_for_cs_api(
      const std::vector<DeviceKeyQuery>& query_list,
      bool include_displaynames = true);

  // Возвращает ключи устройств и подписи кросс-подписи владельца.
  // При include_all_devices == true включаются устройства без ключей.
  // При include_deleted_devices == true (требует include_all_devices == true)
  // для удалённых запрошенных устройств возвращается std::nullopt.
  [[nodiscard]] std::map<
      std::string,
      std::map<std::string, std::optional<DeviceKeyLookupResult>>>
  get_e2e_device_keys_and_signatures(
      const std::vector<DeviceKeyQuery>& query_list,
      bool include_all_devices = false,
      bool include_deleted_devices = false);

  // Сохраняет ключи устройства в каноническом JSON.
  // Возвращает true, если ключи изменились, и false, если такие же ключи уже хранятся.
  [[nodiscard]] bool set_e2e_device_keys(
      const std::string& user_id,
      const std::string& device_id,
      int64_t time_now,
      const pcp::Json& device_keys);

  [[nodiscard]] bool set_e2e_device_keys_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::string& device_id,
      int64_t time_now,
      const pcp::Json& device_keys);

  // Удаляет все E2EE-ключи устройства (device keys, OTK, dehydrated, fallback keys).
  void delete_e2e_keys_by_device(const std::string& user_id,
                                 const std::string& device_id);

  // --- Одноразовые ключи (one-time keys, OTK) ---

  // Возвращает карту (algorithm, key_id) -> key_json для указанных key_ids устройства.
  [[nodiscard]] std::map<std::pair<std::string, std::string>, std::string>
  get_e2e_one_time_keys(const std::string& user_id,
                        const std::string& device_id,
                        const std::vector<std::string>& key_ids);

  // Вставляет новые одноразовые ключи устройства (ошибка целостности при дубликате).
  void add_e2e_one_time_keys(const std::string& user_id,
                             const std::string& device_id,
                             int64_t time_now,
                             const std::vector<OneTimeKeyEntry>& new_keys);

  void add_e2e_one_time_keys(
      const std::string& user_id,
      const std::string& device_id,
      int64_t time_now,
      const std::vector<std::tuple<std::string, std::string, std::string>>& new_keys);

  void add_e2e_one_time_keys_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::string& device_id,
      int64_t time_now,
      const std::vector<OneTimeKeyEntry>& new_keys);

  // Подсчитывает количество OTK по алгоритмам (всегда включает signed_curve25519 >= 0).
  [[nodiscard]] std::map<std::string, int64_t> count_e2e_one_time_keys(
      const std::string& user_id, const std::string& device_id);

  // Массовый подсчёт OTK для списка пользователей (для транзакций AppService).
  [[nodiscard]] TransactionOneTimeKeysCount count_bulk_e2e_one_time_keys_for_as(
      const std::vector<std::string>& user_ids);

  // Атомарно забирает (удаляет и возвращает) самые старые OTK согласно query_list.
  [[nodiscard]] ClaimOneTimeKeysResult claim_e2e_one_time_keys(
      const std::vector<OneTimeKeyClaimQuery>& query_list);

  // Удаляет устаревшие (> 7 дней) 6-символьные libolm OTK для очередного пакета пользователей.
  [[nodiscard]] std::pair<std::vector<std::string>, int64_t>
  delete_old_otks_for_next_user_batch(const std::string& after_user_id,
                                      int64_t number_of_users);

  // --- Резервные ключи (fallback keys) ---

  // Устанавливает резервные (fallback) ключи устройства (ключ словаря — "algorithm:key_id").
  void set_e2e_fallback_keys(const std::string& user_id,
                             const std::string& device_id,
                             const pcp::Json& fallback_keys);

  void set_e2e_fallback_keys_txn(LoggingTransaction& txn,
                                 const std::string& user_id,
                                 const std::string& device_id,
                                 const pcp::Json& fallback_keys);

  // Возвращает список алгоритмов неиспользованных fallback-ключей устройства.
  [[nodiscard]] std::vector<std::string> get_e2e_unused_fallback_key_types(
      const std::string& user_id, const std::string& device_id);

  // Псевдоним для get_e2e_unused_fallback_key_types.
  [[nodiscard]] std::vector<std::string> get_e2e_fallback_key_types(
      const std::string& user_id, const std::string& device_id) {
    return get_e2e_unused_fallback_key_types(user_id, device_id);
  }

  // Массовый поиск типов неиспользованных fallback-ключей для списка пользователей (MSC3202).
  [[nodiscard]] TransactionUnusedFallbackKeys
  get_e2e_bulk_unused_fallback_key_types(
      const std::vector<std::string>& user_ids);

  // Забирает fallback-ключи (опционально помечая их как использованные).
  [[nodiscard]] std::map<
      std::string,
      std::map<std::string, std::map<std::string, pcp::Json>>>
  claim_e2e_fallback_keys(const std::vector<FallbackKeyClaimQuery>& query_list);

  // --- Ключи и подписи кросс-подписи (cross-signing) ---

  // Сохраняет новый ключ кросс-подписи пользователя ('master', 'self_signing', 'user_signing').
  void set_e2e_cross_signing_key(const std::string& user_id,
                                 const std::string& key_type,
                                 const pcp::Json& key);

  void set_e2e_cross_signing_key_txn(LoggingTransaction& txn,
                                     const std::string& user_id,
                                     const std::string& key_type,
                                     const pcp::Json& key,
                                     int64_t stream_id);

  // Возвращает ключ кросс-подписи заданного типа (с подписями от from_user_id при указании).
  [[nodiscard]] std::optional<pcp::Json> get_e2e_cross_signing_key(
      const std::string& user_id,
      const std::string& key_type,
      const std::optional<std::string>& from_user_id = std::nullopt);

  // Массово возвращает ключи кросс-подписи для списка пользователей.
  [[nodiscard]] std::map<std::string, std::optional<std::map<std::string, pcp::Json>>>
  get_e2e_cross_signing_keys_bulk(
      const std::vector<std::string>& user_ids,
      const std::optional<std::string>& from_user_id = std::nullopt);

  // Сохраняет кросс-подписи, созданные пользователем user_id.
  void store_e2e_cross_signing_signatures(
      const std::string& user_id,
      const std::vector<SignatureListItem>& signatures);

  // Псевдоним для store_e2e_cross_signing_signatures.
  void add_e2e_cross_signing_signatures(
      const std::string& user_id,
      const std::vector<SignatureListItem>& signatures) {
    store_e2e_cross_signing_signatures(user_id, signatures);
  }

  // Возвращает (существует_ли_master_key, updatable_without_uia_before_ms).
  [[nodiscard]] std::pair<bool, std::optional<int64_t>>
  get_master_cross_signing_key_updatable_before(const std::string& user_id);

  // Разрешает замену текущего master-ключа без UIA на duration_ms миллисекунд.
  // Возвращает новую метку времени истечения или std::nullopt, если master-ключа нет.
  [[nodiscard]] std::optional<int64_t>
  allow_master_cross_signing_key_replacement_without_uia(
      const std::string& user_id, int64_t duration_ms);

  // Возвращает обновления потока user_signature_stream для репликации.
  [[nodiscard]] UserSignatureChangesResult
  get_all_user_signature_changes_for_remotes(const std::string& instance_name,
                                             int64_t last_id,
                                             int64_t current_id,
                                             int64_t limit);

  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }

  [[nodiscard]] bool allow_device_name_lookup_over_federation() const noexcept {
    return allow_device_name_lookup_over_federation_;
  }

 protected:
  void init_worker_store(
      LoggingDatabaseConnection* db_conn,
      pcp::storage::util::NotifyReplicationCallback notify_replication);
  void register_caches();

  // Внутренний кэшируемый запрос устройств пользователя для федерации.
  [[nodiscard]] std::vector<pcp::Json>
  get_e2e_device_keys_for_federation_query_inner(const std::string& user_id);

  // Читает записи устройств и их ключи из БД без кросс-подписей.
  [[nodiscard]] std::map<
      std::string,
      std::map<std::string, std::optional<DeviceKeyLookupResult>>>
  get_e2e_device_keys_raw(const std::vector<DeviceKeyQuery>& query_list,
                          bool include_all_devices,
                          bool include_deleted_devices);

  // Пакетно получает кэшированные кросс-подписи для списка (user_id, device_id).
  [[nodiscard]] std::map<
      std::pair<std::string, std::string>,
      std::vector<std::pair<std::string, std::string>>>
  get_e2e_cross_signing_signatures_for_devices(
      const std::vector<std::pair<std::string, std::string>>& device_query);

  // Пакетно получает кэшированные «голые» ключи кросс-подписи без доп. подписей.
  [[nodiscard]] std::map<std::string, std::optional<std::map<std::string, pcp::Json>>>
  get_bare_e2e_cross_signing_keys_bulk(const std::vector<std::string>& user_ids);

  [[nodiscard]] std::map<std::string, std::map<std::string, pcp::Json>>
  get_bare_e2e_cross_signing_keys_bulk_txn(
      LoggingTransaction& txn, const std::vector<std::string>& user_ids);

  // Дополняет словарь ключей кросс-подписи подписями, созданными from_user_id.
  void get_e2e_cross_signing_signatures_txn(
      LoggingTransaction& txn,
      std::map<std::string, std::optional<std::map<std::string, pcp::Json>>>& keys,
      const std::string& from_user_id);

  // Реализации claim_e2e_one_time_keys для SQLite и PostgreSQL.
  [[nodiscard]] std::vector<std::pair<std::string, std::string>>
  claim_e2e_one_time_key_simple_txn(LoggingTransaction& txn,
                                    const std::string& user_id,
                                    const std::string& device_id,
                                    const std::string& algorithm,
                                    int64_t count);

  [[nodiscard]] std::vector<
      std::tuple<std::string, std::string, std::string, std::string, std::string>>
  claim_e2e_one_time_keys_bulk_txn(
      LoggingTransaction& txn,
      const std::vector<OneTimeKeyClaimQuery>& query_list);

  // Реализации claim_e2e_fallback_keys для PostgreSQL и SQLite.
  [[nodiscard]] std::map<
      std::string,
      std::map<std::string, std::map<std::string, pcp::Json>>>
  claim_e2e_fallback_keys_bulk_txn(
      LoggingTransaction& txn,
      const std::vector<FallbackKeyClaimQuery>& query_list);

  [[nodiscard]] std::map<
      std::string,
      std::map<std::string, std::map<std::string, pcp::Json>>>
  claim_e2e_fallback_keys_simple(
      const std::vector<FallbackKeyClaimQuery>& query_list);

  // Инвалидирует локальный кэш и публикует событие инвалидации после коммита транзакции.
  void invalidate_cache_and_stream(LoggingTransaction& txn,
                                   const std::string& cache_name,
                                   const CacheKey& key);

  void invalidate_cache_and_stream_bulk(LoggingTransaction& txn,
                                        const std::string& cache_name,
                                        const std::vector<CacheKey>& keys);

  void invalidate_cache_and_stream_now(const std::string& cache_name,
                                       const CacheKey& key);

  bool allow_device_name_lookup_over_federation_ = false;
  std::string instance_name_ = "master";

  std::unique_ptr<pcp::storage::util::MultiWriterIdGenerator>
      cross_signing_id_gen_;
  DeviceStreamTokenProvider device_stream_token_provider_;

  // Кэш `_get_e2e_device_keys_for_federation_query_inner` (@cached(iterable=True)).
  pcp::util::caches::DeferredCache<std::string, std::vector<pcp::Json>>
      federation_device_keys_cache_;

  // Кэш `_get_e2e_cross_signing_signatures_for_device` (@cached + @cachedList).
  pcp::util::caches::DeferredCache<
      std::pair<std::string, std::string>,
      std::vector<std::pair<std::string, std::string>>>
      cross_signing_sigs_cache_;

  // Древовидный кэш `count_e2e_one_time_keys` (@cached(max_entries=10000, tree=True)).
  pcp::util::caches::TreeDeferredCache<std::map<std::string, int64_t>, std::string>
      count_otk_cache_;

  // Древовидный кэш `get_e2e_unused_fallback_key_types` (@cached(max_entries=10000, tree=True)).
  pcp::util::caches::TreeDeferredCache<std::vector<std::string>, std::string>
      unused_fallback_keys_cache_;

  // Кэш `_get_bare_e2e_cross_signing_keys` (@cached(num_args=1) + @cachedList).
  pcp::util::caches::DeferredCache<
      std::string,
      std::optional<std::map<std::string, pcp::Json>>>
      bare_cross_signing_keys_cache_;
};

// ============================================================================
// EndToEndKeyStore — полное хранилище ключей E2EE (для главного процесса)
// ============================================================================

class EndToEndKeyStore : public EndToEndKeyWorkerStore {
 public:
  EndToEndKeyStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  EndToEndKeyStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  EndToEndKeyStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      bool allow_device_name_lookup_over_federation = false,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr,
      pcp::storage::util::NotifyReplicationCallback notify_replication = {});

  ~EndToEndKeyStore() override = default;
};

}  // namespace pcp::storage::main
