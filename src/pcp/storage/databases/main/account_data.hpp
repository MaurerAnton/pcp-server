#pragma once

// Хранилище глобальных и комнатных данных аккаунта (account_data),
// потоковой упорядоченности изменений, списка игнорируемых пользователей,
// правил фильтрации приглашений и настроек клиентского Admin API.
// Перевод synapse/storage/databases/main/account_data.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/visibility.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::storage::main {

// Имя потока репликации данных аккаунта и тегов (AccountDataStream.NAME).
inline constexpr std::string_view ACCOUNT_DATA_STREAM_NAME = "account_data";

// Отображение глобальных данных аккаунта: account_data_type -> content JSON.
using GlobalAccountDataMap = std::map<std::string, pcp::Json>;

// Отображение комнатных данных аккаунта: room_id -> (account_data_type -> content JSON).
using RoomAccountDataMap = std::map<std::string, GlobalAccountDataMap>;

// Совместный результат обновлённых глобальных и комнатных данных аккаунта пользователя.
struct UpdatedUserAccountData {
  GlobalAccountDataMap global;
  RoomAccountDataMap rooms;

  [[nodiscard]] bool operator==(const UpdatedUserAccountData&) const = default;
};

// Запись потока обновлённых глобальных данных аккаунта (stream_id, user_id, account_data_type).
struct UpdatedGlobalAccountDataEntry {
  int64_t stream_id = 0;
  std::string user_id;
  std::string account_data_type;

  [[nodiscard]] bool operator==(const UpdatedGlobalAccountDataEntry&) const = default;
};

// Запись потока обновлённых комнатных данных аккаунта (stream_id, user_id, room_id, account_data_type).
struct UpdatedRoomAccountDataEntry {
  int64_t stream_id = 0;
  std::string user_id;
  std::string room_id;
  std::string account_data_type;

  [[nodiscard]] bool operator==(const UpdatedRoomAccountDataEntry&) const = default;
};

// Строка входящего потока репликации AccountDataStream (AccountDataStreamRow).
struct AccountDataStreamRow {
  std::string user_id;
  // Пустая строка означает глобальные данные аккаунта (аналог None / "" в Synapse).
  std::string room_id;
  std::string data_type;

  [[nodiscard]] bool operator==(const AccountDataStreamRow&) const = default;
};

// ============================================================================
// AccountDataWorkerStore (перевод synapse/storage/databases/main/account_data.py)
// ============================================================================

class AccountDataWorkerStore : public virtual SQLBaseStore {
 public:
  AccountDataWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  AccountDataWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~AccountDataWorkerStore() override = default;

  // Регистрирует фоновые обновления индекса и очистки данных деактивированных пользователей.
  void register_background_updates(BackgroundUpdater& updates);

  // Привязывает планировщик фоновых обновлений и регистрирует в нём обработчики.
  void set_background_updater(std::shared_ptr<BackgroundUpdater> updates);

  // --- Позиция потока и генератор ID ---

  [[nodiscard]] int64_t get_max_account_data_stream_id() const;

  [[nodiscard]] util::MultiWriterIdGenerator& get_account_data_id_generator() noexcept {
    return *account_data_id_gen_;
  }
  [[nodiscard]] const util::MultiWriterIdGenerator&
  get_account_data_id_generator() const noexcept {
    return *account_data_id_gen_;
  }

  [[nodiscard]] pcp::util::caches::StreamChangeCache&
  account_data_stream_cache() noexcept {
    return *account_data_stream_cache_;
  }
  [[nodiscard]] const pcp::util::caches::StreamChangeCache&
  account_data_stream_cache() const noexcept {
    return *account_data_stream_cache_;
  }

  [[nodiscard]] bool can_write_to_account_data() const noexcept {
    return can_write_to_account_data_;
  }

  // --- Чтение глобальных и комнатных данных аккаунта ---

  // Возвращает все глобальные данные аккаунта пользователя.
  // При включённом MSC3391 записи с пустым телом '{}' исключаются как удалённые.
  [[nodiscard]] GlobalAccountDataMap get_global_account_data_for_user(
      const std::string& user_id);

  // Возвращает все комнатные данные аккаунта пользователя (room_id -> type -> content).
  // При включённом MSC3391 записи с пустым телом '{}' исключаются как удалённые.
  [[nodiscard]] RoomAccountDataMap get_room_account_data_for_user(
      const std::string& user_id);

  // Возвращает глобальные данные аккаунта пользователя конкретного типа (или nullopt).
  [[nodiscard]] std::optional<pcp::Json> get_global_account_data_by_type_for_user(
      const std::string& user_id, const std::string& data_type);

  // Возвращает последний stream_id глобальных данных аккаунта пользователя указанного типа.
  [[nodiscard]] std::optional<int64_t>
  get_latest_stream_id_for_global_account_data_by_type_for_user(
      const std::string& user_id, const std::string& data_type);

  // Возвращает все данные аккаунта пользователя для указанной комнаты.
  [[nodiscard]] GlobalAccountDataMap get_account_data_for_room(
      const std::string& user_id, const std::string& room_id);

  // Возвращает данные аккаунта пользователя для комнаты и типа (или nullopt).
  [[nodiscard]] std::optional<pcp::Json> get_account_data_for_room_and_type(
      const std::string& user_id,
      const std::string& room_id,
      const std::string& account_data_type);

  // --- Потоковые выборки обновлений account_data ---

  // Возвращает изменившиеся глобальные записи в диапазоне (last_id, current_id] с лимитом.
  [[nodiscard]] std::vector<UpdatedGlobalAccountDataEntry>
  get_updated_global_account_data(int64_t last_id,
                                  int64_t current_id,
                                  int64_t limit);

  // Возвращает изменившиеся комнатные записи в диапазоне (last_id, current_id] с лимитом.
  [[nodiscard]] std::vector<UpdatedRoomAccountDataEntry>
  get_updated_room_account_data(int64_t last_id,
                                int64_t current_id,
                                int64_t limit);

  // Возвращает глобальные данные аккаунта пользователя, изменившиеся после stream_id.
  [[nodiscard]] GlobalAccountDataMap get_updated_global_account_data_for_user(
      const std::string& user_id, int64_t stream_id);

  // Возвращает комнатные данные аккаунта пользователя, изменившиеся после stream_id.
  [[nodiscard]] RoomAccountDataMap get_updated_room_account_data_for_user(
      const std::string& user_id, int64_t stream_id);

  // Возвращает объединённые обновлённые глобальные и комнатные данные пользователя после stream_id.
  [[nodiscard]] UpdatedUserAccountData get_updated_account_data_for_user(
      const std::string& user_id, int64_t stream_id);

  // Возвращает комнатные данные аккаунта пользователя в комнате в диапазоне (from_stream_id, to_stream_id].
  [[nodiscard]] GlobalAccountDataMap
  get_updated_room_account_data_for_user_for_room(const std::string& user_id,
                                                  const std::string& room_id,
                                                  int64_t from_stream_id,
                                                  int64_t to_stream_id);

  // --- Игнорируемые пользователи, фильтрация приглашений и клиентский Admin-конфиг ---

  // Возвращает множество пользователей, игнорирующих данного пользователя.
  [[nodiscard]] std::set<std::string> ignored_by(const std::string& user_id);

  // Возвращает множество пользователей, которых игнорирует данный пользователь.
  [[nodiscard]] std::set<std::string> ignored_users(const std::string& user_id);

  // Возвращает конфигурацию фильтрации приглашений (MSC4380 -> MSC4155 -> AllowAll).
  [[nodiscard]] std::shared_ptr<const InviteRulesConfig>
  get_invite_config_for_user(const std::string& user_id);

  // Возвращает Synapse-специфичные клиентские настройки администратора из account_data.
  [[nodiscard]] pcp::AdminClientConfig get_admin_client_config_for_user(
      const std::string& user_id);

  // --- Обработка репликации ---

  void process_replication_rows(std::string_view stream_name,
                                std::string_view instance_name,
                                int64_t token,
                                const std::vector<ReplicationRow>& rows) override;

  void process_account_data_replication_rows(
      int64_t token, const std::vector<AccountDataStreamRow>& rows);

  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    int64_t token) override;

  // --- Изменение, удаление и полная очистка данных аккаунта ---

  // Добавляет или обновляет комнатные данные аккаунта; возвращает актуальный max stream_id.
  int64_t add_account_data_to_room(const std::string& user_id,
                                   const std::string& room_id,
                                   const std::string& account_data_type,
                                   const pcp::Json& content);

  // Удаляет комнатные данные аккаунта (обнуляет content до '{}'); возвращает max stream_id.
  int64_t remove_account_data_for_room(const std::string& user_id,
                                       const std::string& room_id,
                                       const std::string& account_data_type);

  // Добавляет или обновляет глобальные данные аккаунта (включая синхронизацию ignored_users).
  int64_t add_account_data_for_user(const std::string& user_id,
                                    const std::string& account_data_type,
                                    const pcp::Json& content);

  // Удаляет глобальные данные аккаунта (обнуляет content до '{}' и очищает ignored_users).
  int64_t remove_account_data_for_user(const std::string& user_id,
                                       const std::string& account_data_type);

  // Полностью удаляет все данные аккаунта, ignored_users и push_rules при деактивации пользователя.
  void purge_account_data_for_user(const std::string& user_id);

  // Транзакционная реализация полной очистки данных аккаунта пользователя.
  void purge_account_data_for_user_txn(LoggingTransaction& txn,
                                       const std::string& user_id);

  // Фоновое обновление: ретроактивная очистка данных аккаунта деактивированных пользователей.
  int64_t delete_account_data_for_deactivated_users(const pcp::Json& progress,
                                                    int64_t batch_size);

 protected:
  // Внутренняя транзакция записи глобальных данных аккаунта и обновления таблицы ignored_users.
  void add_account_data_for_user_txn(LoggingTransaction& txn,
                                     int64_t next_id,
                                     const std::string& user_id,
                                     const std::string& account_data_type,
                                     const pcp::Json& content);

  // Хук инвалидации кэша и отправки уведомления в поток инвалидации после коммита транзакции.
  virtual void invalidate_cache_and_stream_txn(LoggingTransaction& txn,
                                               std::string cache_name,
                                               CacheKey keys);

  virtual void invalidate_cache_and_stream_bulk_txn(
      LoggingTransaction& txn,
      std::string cache_name,
      std::vector<CacheKey> key_tuples);

  virtual void invalidate_all_cache_and_stream_txn(LoggingTransaction& txn,
                                                   std::string cache_name);

  // Разбирает универсальную строку репликации ReplicationRow в AccountDataStreamRow.
  [[nodiscard]] static std::optional<AccountDataStreamRow>
  parse_account_data_replication_row(const ReplicationRow& row);

  std::string instance_name_;
  bool can_write_to_account_data_ = true;
  bool msc3391_enabled_ = false;
  bool msc4155_enabled_ = false;
  std::shared_ptr<BackgroundUpdater> updates_;

  std::unique_ptr<util::MultiWriterIdGenerator> account_data_id_gen_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> account_data_stream_cache_;

  // Локальные LRU- и древовидные кэши, 1:1 соответствующие @cached в account_data.py.
  pcp::util::caches::LruCache<std::string, GlobalAccountDataMap>
      global_account_data_cache_;
  pcp::util::caches::LruCache<std::string, RoomAccountDataMap>
      room_account_data_cache_;
  pcp::util::caches::TreeLruCache<std::optional<pcp::Json>, std::string>
      global_account_data_by_type_cache_;
  pcp::util::caches::TreeLruCache<GlobalAccountDataMap, std::string>
      account_data_for_room_cache_;
  pcp::util::caches::TreeLruCache<std::optional<pcp::Json>, std::string>
      account_data_for_room_and_type_cache_;
  pcp::util::caches::LruCache<std::string, std::set<std::string>>
      ignored_by_cache_;
  pcp::util::caches::LruCache<std::string, std::set<std::string>>
      ignored_users_cache_;

 private:
  void register_account_data_caches();
};

// Полное хранилище данных аккаунта для главного процесса (AccountDataStore).
class AccountDataStore : public virtual AccountDataWorkerStore {
 public:
  AccountDataStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  AccountDataStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~AccountDataStore() override = default;
};

}  // namespace pcp::storage::main
