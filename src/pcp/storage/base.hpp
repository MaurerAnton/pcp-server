#pragma once

// Базовый класс хранилища SQLBaseStore, хук инвалидации кэшей,
// типы правил приглашений, ключей, push-исключений и членства в комнатах.
// Перевод synapse/storage/{_base.py,invite_rule.py,keys.py,push_rule.py,roommember.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/keyring.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::storage {

// ============================================================================
// Правила фильтрации приглашений (перевод synapse/storage/invite_rule.py)
// ============================================================================

using pcp::push::AllowAllInviteRulesConfig;
using pcp::push::InviteRule;
using pcp::push::InviteRulesConfig;
using pcp::push::MSC4155InviteRulesConfig;
using pcp::push::MSC4380InviteRulesConfig;

// Преобразования InviteRule <-> строковое представление ("allow", "block", "ignore").
[[nodiscard]] std::string_view invite_rule_to_string(InviteRule rule) noexcept;
[[nodiscard]] std::optional<InviteRule> invite_rule_from_string(
    std::string_view value) noexcept;

// ============================================================================
// Результаты поиска серверных ключей (перевод synapse/storage/keys.py)
// ============================================================================

using pcp::crypto::FetchKeyResult;
using pcp::crypto::FetchKeyResultForRemote;

// ============================================================================
// Исключения push-правил хранилища (перевод synapse/storage/push_rule.py)
// ============================================================================

class RuleNotFoundException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

class InconsistentRuleException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// ============================================================================
// Структуры членства пользователей в комнатах (synapse/storage/roommember.py)
// ============================================================================

// Запись членства пользователя в комнате (RoomsForUser).
struct RoomsForUser {
  std::string room_id;
  std::string sender;
  std::string membership;
  std::string event_id;
  pcp::types::PersistedEventPosition event_pos;
  std::string room_version_id;

  [[nodiscard]] bool operator==(const RoomsForUser&) const = default;
};

// Расширенная запись членства для Sliding Sync (RoomsForUserSlidingSync).
struct RoomsForUserSlidingSync {
  std::string room_id;
  std::optional<std::string> sender;
  std::string membership;
  std::optional<std::string> event_id;
  pcp::types::PersistedEventPosition event_pos;
  std::string room_version_id;
  bool has_known_state = false;
  std::optional<std::string> room_type;
  bool is_encrypted = false;

  [[nodiscard]] bool operator==(const RoomsForUserSlidingSync&) const = default;
};

// Запись членства с опциональными sender/event_id для обработки state reset.
struct RoomsForUserStateReset {
  std::string room_id;
  std::optional<std::string> sender;
  std::string membership;
  std::optional<std::string> event_id;
  pcp::types::PersistedEventPosition event_pos;
  std::string room_version_id;

  [[nodiscard]] bool operator==(const RoomsForUserStateReset&) const = default;
};

// Пара (room_id, event_pos) для потокового чтения членств пользователя.
struct GetRoomsForUserWithStreamOrdering {
  std::string room_id;
  pcp::types::PersistedEventPosition event_pos;

  [[nodiscard]] bool operator==(
      const GetRoomsForUserWithStreamOrdering&) const = default;
};

// Профиль участника комнаты (avatar_url, display_name).
using pcp::push::ProfileInfo;

// Сводка участников комнаты по типу членства (для вычисления heroes).
struct MemberSummary {
  // Усечённый список пар (user_id, event_id).
  std::vector<std::pair<std::string, std::string>> members;
  // Общее количество участников данного типа членства.
  int64_t count = 0;

  [[nodiscard]] bool operator==(const MemberSummary&) const = default;
};

// ============================================================================
// Преобразование данных БД в JSON (перевод synapse/storage/_base.py:db_to_json)
// ============================================================================

[[nodiscard]] pcp::Json db_to_json(const SqlValue& db_content);
[[nodiscard]] pcp::Json db_to_json(std::string_view db_content);
inline pcp::Json db_to_json(const std::string& db_content) {
  return db_to_json(std::string_view(db_content));
}
[[nodiscard]] pcp::Json db_to_json(const std::vector<uint8_t>& db_content);
[[nodiscard]] pcp::Json db_to_json(const pcp::Json& db_content);

// ============================================================================
// Инвалидация кэшей, поток CacheInvalidationStream и строки репликации
// ============================================================================

// Составной ключ кэша (аналог tuple[Any, ...] в Synapse).
using CacheKey = std::vector<SqlValue>;

// Интерфейс локального или внешнего кэша, регистрируемого в SQLBaseStore.
struct CacheInvalidator {
  // Инвалидирует одну запись локального кэша (invalidate_local / invalidate).
  std::function<void(const CacheKey&)> invalidate_local;
  // Инвалидирует все записи локального кэша (invalidate_all).
  std::function<void()> invalidate_all;
};

// ============================================================================
// SharedCacheRegistry — единый потокобезопасный реестр кэшей всех под-сторов
// DataStore (эквивалент единого пространства имён кэшей в Python DataStore).
// ============================================================================

class SharedCacheRegistry {
 public:
  void register_local(const void* owner,
                      const std::string& cache_name,
                      CacheInvalidator invalidator);
  void register_external(const void* owner,
                         const std::string& cache_name,
                         CacheInvalidator invalidator);
  void unregister_owner(const void* owner) noexcept;

  // Инвалидирует все зарегистрированные кэши с именем `cache_name` по ключу
  // (или целиком, если `key == std::nullopt`). Возвращает true, если найден
  // хотя бы один обработчик.
  bool attempt_invalidate(const std::string& cache_name,
                          const std::optional<CacheKey>& key) const;

 private:
  struct Entry {
    const void* owner = nullptr;
    CacheInvalidator invalidator;
  };

  mutable std::mutex mutex_;
  std::unordered_map<std::string, std::vector<Entry>> local_entries_;
  std::unordered_map<std::string, std::vector<Entry>> external_entries_;
};

// Событие инвалидации кэша, передаваемое по потоку CacheInvalidationStream.
struct CacheInvalidationEvent {
  int64_t stream_id = 0;
  std::string cache_name;
  // std::nullopt означает полную очистку кэша (invalidate_all).
  std::optional<CacheKey> keys;
  int64_t invalidation_ts = 0;
};

// Потокобезопасный хук потока инвалидации кэшей для репликации и локальных слушателей.
class CacheInvalidationStream {
 public:
  using SubscriptionId = uint64_t;
  using Listener = std::function<void(const CacheInvalidationEvent&)>;

  explicit CacheInvalidationStream(std::size_t max_history = 10000);

  // Подписывает обработчик на события инвалидации кэшей.
  SubscriptionId subscribe(Listener listener);

  // Отменяет подписку по идентификатору.
  void unsubscribe(SubscriptionId id);

  // Публикует событие инвалидации (по ключу или для всего кэша) и уведомляет подписчиков.
  int64_t notify_invalidation(std::string cache_name,
                              std::optional<CacheKey> keys,
                              int64_t invalidation_ts = 0);

  int64_t notify_invalidation_all(std::string cache_name,
                                  int64_t invalidation_ts = 0);

  // Возвращает текущий монотонный токен потока инвалидации кэшей.
  [[nodiscard]] int64_t current_token() const noexcept {
    return current_token_.load(std::memory_order_acquire);
  }

  // Возвращает события из буфера истории со stream_id > since_token.
  [[nodiscard]] std::vector<CacheInvalidationEvent> events_since(
      int64_t since_token) const;

 private:
  std::size_t max_history_ = 10000;
  std::atomic<int64_t> current_token_{0};
  mutable std::mutex mutex_;
  SubscriptionId next_subscription_id_ = 1;
  std::map<SubscriptionId, Listener> listeners_;
  std::deque<CacheInvalidationEvent> history_;
};

// Универсальная строка входящего потока репликации для process_replication_rows.
struct ReplicationRow {
  SqlRow values;
  pcp::Json data = pcp::Json::object();
};

// ============================================================================
// SQLBaseStore — базовый класс всех хранилищ данных (synapse/storage/_base.py)
// ============================================================================

class SQLBaseStore {
 public:
  SQLBaseStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  SQLBaseStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  SQLBaseStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  virtual ~SQLBaseStore();

  SQLBaseStore(const SQLBaseStore&) = delete;
  SQLBaseStore& operator=(const SQLBaseStore&) = delete;

  // --- Доступ к базовым компонентам ---

  [[nodiscard]] DatabasePool& db_pool() noexcept { return *db_pool_; }
  [[nodiscard]] const DatabasePool& db_pool() const noexcept { return *db_pool_; }
  [[nodiscard]] std::shared_ptr<DatabasePool> db_pool_ptr() const noexcept {
    return db_pool_;
  }

  [[nodiscard]] pcp::util::Clock& clock() noexcept { return *clock_; }
  [[nodiscard]] const pcp::util::Clock& clock() const noexcept { return *clock_; }

  [[nodiscard]] const config::HomeServerConfig& config() const;
  [[nodiscard]] const config::HomeServerConfig* config_ptr() const noexcept {
    return config_;
  }

  [[nodiscard]] DatabaseEngine& database_engine() noexcept {
    return *database_engine_;
  }
  [[nodiscard]] const DatabaseEngine& database_engine() const noexcept {
    return *database_engine_;
  }
  [[nodiscard]] std::shared_ptr<DatabaseEngine> database_engine_ptr()
      const noexcept {
    return database_engine_;
  }

  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }

  [[nodiscard]] std::shared_ptr<CacheInvalidationStream>
  cache_invalidation_stream() const noexcept {
    return cache_invalidation_stream_;
  }

  void set_cache_invalidation_stream(
      std::shared_ptr<CacheInvalidationStream> stream) {
    cache_invalidation_stream_ = std::move(stream);
  }

  // --- Хуки обработки репликации (synapse/storage/_base.py:65-88) ---

  // Инвалидирует кэши хранилища на основе входящих строк репликации (no-op по умолчанию).
  virtual void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      int64_t token,
      const std::vector<ReplicationRow>& rows);

  // Продвигает генераторы идентификаторов после инвалидации кэшей (no-op по умолчанию).
  virtual void process_replication_position(std::string_view stream_name,
                                            std::string_view instance_name,
                                            int64_t token);

  // --- Регистрация и инвалидация кэшей ---

  // Регистрирует локальный кэш хранилища по имени (аналог атрибута @cached метода).
  void register_cache(const std::string& cache_name, CacheInvalidator invalidator);

  // Регистрирует внешний кэш модуля (перевод register_external_cached_function).
  void register_external_cached_function(const std::string& cache_name,
                                         CacheInvalidator invalidator);

  // Подключает под-стор к общему реестру кэшей DataStore, чтобы вызовы
  // attempt_to_invalidate_cache из любого под-стора находили кэши других под-сторов.
  void attach_shared_cache_registry(
      std::shared_ptr<SharedCacheRegistry> registry);

  [[nodiscard]] const std::shared_ptr<SharedCacheRegistry>&
  shared_cache_registry() const noexcept {
    return shared_cache_registry_;
  }

  // Пытается инвалидировать кэш по имени (если key == nullopt — очищает весь кэш).
  // Возвращает true, если кэш с таким именем зарегистрирован.
  bool attempt_to_invalidate_cache(
      const std::string& cache_name,
      const std::optional<CacheKey>& key = std::nullopt);

  // Публикует уведомление об инвалидации в подключённый CacheInvalidationStream.
  void stream_cache_invalidation(
      const std::string& cache_name,
      const std::optional<CacheKey>& keys = std::nullopt);

  // Загружает словарь последних изменений потоковой таблицы через DatabasePool::get_cache_dict.
  [[nodiscard]] std::pair<std::unordered_map<std::string, int64_t>, int64_t>
  get_cache_dict(LoggingDatabaseConnection& db_conn,
                 std::string_view table,
                 std::string_view entity_column,
                 std::string_view stream_column,
                 int64_t max_value,
                 int64_t limit = 100000) const;

  [[nodiscard]] std::pair<std::unordered_map<std::string, int64_t>, int64_t>
  get_cache_dict(std::string_view table,
                 std::string_view entity_column,
                 std::string_view stream_column,
                 int64_t max_value,
                 int64_t limit = 100000) const;

  [[nodiscard]] std::pair<std::map<SqlValue, int64_t>, int64_t>
  get_cache_dict_raw(LoggingDatabaseConnection& db_conn,
                     std::string_view table,
                     std::string_view entity_column,
                     std::string_view stream_column,
                     int64_t max_value,
                     int64_t limit = 100000) const;

  // --- Инвалидация кэшей состояния комнаты (synapse/storage/_base.py:89-178) ---

  void invalidate_state_caches(const std::string& room_id,
                               const std::vector<std::string>& members_changed);

  void invalidate_state_caches_all(const std::string& room_id);

 protected:
  // Основные члены базового хранилища, доступные всем подклассам DataStore.
  std::shared_ptr<DatabasePool> db_pool_;
  pcp::util::Clock* clock_ = nullptr;
  const config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<DatabaseEngine> database_engine_;
  std::string server_name_;
  std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream_;

  mutable std::mutex caches_mutex_;
  std::unordered_map<std::string, CacheInvalidator> local_caches_;
  std::unordered_map<std::string, CacheInvalidator> external_cached_functions_;
  std::shared_ptr<SharedCacheRegistry> shared_cache_registry_;
};

}  // namespace pcp::storage
