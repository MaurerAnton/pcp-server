#pragma once

// Хранилища каталога псевдонимов комнат и отклонённых событий.
// Перевод synapse/storage/databases/main/directory.py и
// synapse/storage/databases/main/rejections.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"

#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Отображение псевдонима комнаты в идентификатор комнаты и список серверов
// (перевод RoomAliasMapping из directory.py)
// ============================================================================

struct RoomAliasMapping {
  std::string room_id;
  std::string room_alias;
  std::vector<std::string> servers;

  [[nodiscard]] bool operator==(const RoomAliasMapping&) const = default;
};

// ============================================================================
// DirectoryWorkerStore и DirectoryStore (перевод directory.py)
// ============================================================================

class DirectoryWorkerStore : virtual public pcp::storage::SQLBaseStore {
 public:
  DirectoryWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DirectoryWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DirectoryWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~DirectoryWorkerStore() override = default;

  DirectoryWorkerStore(const DirectoryWorkerStore&) = delete;
  DirectoryWorkerStore& operator=(const DirectoryWorkerStore&) = delete;

  // Возвращает room_id и список серверов для указанного псевдонима комнаты
  // или std::nullopt, если сопоставление не найдено.
  [[nodiscard]] std::optional<RoomAliasMapping> get_association_from_room_alias(
      const pcp::types::RoomAlias& room_alias);

  // Перегрузка для строкового представления псевдонима комнаты.
  [[nodiscard]] std::optional<RoomAliasMapping> get_association_from_room_alias(
      std::string_view room_alias);

  // Возвращает user_id создателя псевдонима комнаты (или std::nullopt при NULL).
  // Выбрасывает pcp::api::StoreError(404), если псевдоним не существует.
  [[nodiscard]] std::optional<std::string> get_room_alias_creator(
      const std::string& room_alias);

  // Возвращает кэшированный список псевдонимов для комнаты (LRU, 5000 записей).
  [[nodiscard]] std::vector<std::string> get_aliases_for_room(
      const std::string& room_id);

  // Создаёт связь между псевдонимом комнаты, room_id и списком серверов.
  // При конфликте уникальности выбрасывает SynapseError(409).
  void create_room_alias_association(
      const pcp::types::RoomAlias& room_alias,
      const std::string& room_id,
      const std::vector<std::string>& servers,
      const std::optional<std::string>& creator = std::nullopt);

  // Удаляет псевдоним комнаты и связанные серверы.
  // Возвращает room_id, на который указывал псевдоним, или std::nullopt.
  std::optional<std::string> delete_room_alias(
      const pcp::types::RoomAlias& room_alias);

  // Транзакционная версия удаления псевдонима комнаты (_delete_room_alias_txn).
  std::optional<std::string> delete_room_alias_txn(
      LoggingTransaction& txn, const pcp::types::RoomAlias& room_alias);

  // Перенаправляет все псевдонимы комнаты old_room_id на new_room_id.
  // Если creator задан и непуст, обновляет поле creator.
  void update_aliases_for_room(
      const std::string& old_room_id,
      const std::string& new_room_id,
      const std::optional<std::string>& creator = std::nullopt);

  // Инвалидирует локальный кэш и публикует событие в CacheInvalidationStream
  // после успешной фиксации транзакции.
  void invalidate_cache_and_stream(LoggingTransaction& txn,
                                   const std::string& cache_name,
                                   const std::optional<CacheKey>& keys);

 protected:
  void init_directory_caches();

  std::unique_ptr<pcp::util::caches::LruCache<std::string, std::vector<std::string>>>
      get_aliases_for_room_cache_;
};

class DirectoryStore : public DirectoryWorkerStore {
 public:
  DirectoryStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DirectoryStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  DirectoryStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~DirectoryStore() override = default;
};

// ============================================================================
// RejectionsStore (перевод rejections.py)
// ============================================================================

class RejectionsStore : virtual public pcp::storage::SQLBaseStore {
 public:
  RejectionsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  RejectionsStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  RejectionsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~RejectionsStore() override = default;

  RejectionsStore(const RejectionsStore&) = delete;
  RejectionsStore& operator=(const RejectionsStore&) = delete;

  // Возвращает причину отклонения события (таблица rejections) или std::nullopt.
  [[nodiscard]] std::optional<std::string> get_rejection_reason(
      const std::string& event_id);

  // Фильтрует переданные event_ids, возвращая только те, которые присутствуют
  // в таблице rejections. Не проверяет факт сохранения события в БД.
  [[nodiscard]] std::set<std::string> has_rejected_event_ids(
      const std::set<std::string>& event_ids);

  // Удобная перегрузка для вектора event_ids.
  [[nodiscard]] std::set<std::string> has_rejected_event_ids(
      const std::vector<std::string>& event_ids);
};

}  // namespace pcp::storage::main
