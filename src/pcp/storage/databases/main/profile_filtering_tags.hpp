#pragma once

// Хранилища профилей пользователей (включая пользовательские поля MSC4133 и поток
// обновлений профилей profile_updates), фильтров синхронизации (user_filters)
// и тегов комнат (room_tags / room_tags_revisions).
// Перевод synapse/storage/databases/main/{profile.py,filtering.py,tags.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Часть 1: ProfileWorkerStore и ProfileStore (synapse/storage/databases/main/profile.py)
// ============================================================================

// Максимальный размер сериализованного профиля пользователя в байтах (MSC4133).
inline constexpr std::size_t MAX_PROFILE_SIZE = 65536;

// Имя потока репликации обновлений профилей (ProfileUpdatesStream.NAME).
inline constexpr std::string_view PROFILE_UPDATES_STREAM_NAME = "profile_updates";

// Запись потока обновлений профиля пользователя (перевод ProfileUpdate из profile.py).
struct ProfileUpdate {
  int64_t stream_id = 0;
  std::string user_id;
  std::string action;
  // Множество затронутых полей профиля (задано только при action == "update").
  std::optional<std::set<std::string>> affected_fields;

  [[nodiscard]] bool operator==(const ProfileUpdate&) const = default;
};

class ProfileWorkerStore : public virtual SQLBaseStore {
 public:
  ProfileWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ProfileWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~ProfileWorkerStore() override = default;

  // Регистрирует фоновое создание индекса profiles_full_user_id_key и миграцию full_user_id.
  void register_background_updates(BackgroundUpdater& updates);
  void set_background_updater(std::shared_ptr<BackgroundUpdater> updates);

  // Фоновое обновление заполнения столбца full_user_id в таблице profiles.
  int64_t populate_full_user_id_profiles(pcp::Json progress, int64_t batch_size);

  // Продвигает генератор потока profile_updates при получении позиции репликации.
  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    int64_t token) override;

  // --- Чтение профиля и пользовательских полей MSC4133 ---

  // Возвращает displayname и avatar_url пользователя (или {nullopt, nullopt}, если профиля нет).
  [[nodiscard]] ProfileInfo get_profileinfo(const pcp::types::UserID& user_id);

  // Возвращает displayname пользователя; выбрасывает StoreError(404), если профиля нет.
  [[nodiscard]] std::optional<std::string> get_profile_displayname(
      const pcp::types::UserID& user_id);

  // Возвращает avatar_url пользователя; выбрасывает StoreError(404), если профиля нет.
  [[nodiscard]] std::optional<std::string> get_profile_avatar_url(
      const pcp::types::UserID& user_id);

  // Возвращает значение пользовательского поля профиля (MSC4133); выбрасывает StoreError(404)
  // при отсутствии профиля или поля.
  [[nodiscard]] pcp::Json get_profile_field(const pcp::types::UserID& user_id,
                                            const std::string& field_name);

  // Возвращает JSON-объект со всеми пользовательскими полями профиля (MSC4133);
  // выбрасывает StoreError(404), если строки профиля нет.
  [[nodiscard]] pcp::Json get_profile_fields(const pcp::types::UserID& user_id);

  // --- Поток обновлений профилей (profile_updates / profile_updates_per_user) ---

  [[nodiscard]] int64_t get_max_profile_updates_stream_id() const;

  [[nodiscard]] util::MultiWriterIdGenerator&
  get_profile_updates_stream_id_generator() noexcept {
    return *profile_updates_id_gen_;
  }
  [[nodiscard]] const util::MultiWriterIdGenerator&
  get_profile_updates_stream_id_generator() const noexcept {
    return *profile_updates_id_gen_;
  }

  // Возвращает обновления профилей в диапазоне (from_id, to_id] с ограничением limit.
  [[nodiscard]] std::vector<ProfileUpdate> get_updated_profile_updates(
      int64_t from_id, int64_t to_id, int64_t limit);

  // Возвращает маркеры обновлений профилей для указанных полей в диапазоне (from_id, to_id].
  [[nodiscard]] std::vector<ProfileUpdate> get_profile_updates_for_fields(
      int64_t from_id,
      int64_t to_id,
      const std::set<std::string>& field_names);

  // Возвращает маркеры обновлений профилей для синхронизирующегося пользователя user_id
  // с учётом таблицы profile_updates_per_user, фильтра полей и списка include_users.
  [[nodiscard]] std::vector<ProfileUpdate>
  get_profile_updates_for_user_and_fields(
      int64_t from_id,
      int64_t to_id,
      const std::string& user_id,
      const std::optional<std::set<std::string>>& field_names,
      const std::optional<std::set<std::string>>& include_users = std::nullopt);

  // Загружает displayname, avatar_url и пользовательские поля для набора локальных пользователей.
  [[nodiscard]] std::map<std::string, pcp::Json> get_profile_data_for_users(
      const std::set<std::string>& user_ids,
      const std::optional<std::set<std::string>>& field_names = std::nullopt);

  // --- Создание, изменение и удаление профиля ---

  // Создаёт пустую запись профиля для пользователя, если она ещё не существует.
  void create_profile(const pcp::types::UserID& user_id);

  // Записывает события обновления профилей для пользователей, вошедших/приглашённых в комнату.
  void record_profile_updates_for_user_joined_room_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::set<std::string>& joined_users);

  // Записывает события обновлений профилей в profile_updates и profile_updates_per_user.
  std::optional<int64_t> record_profile_updates_txn(
      LoggingTransaction& txn,
      const std::set<std::string>& users,
      pcp::api::ProfileUpdateAction action,
      const std::optional<std::vector<std::string>>& field_names,
      const std::optional<std::set<std::string>>& target_users = std::nullopt,
      const std::optional<std::set<std::string>>& user_rooms = std::nullopt);

  // Устанавливает стандартное (displayname / avatar_url) или пользовательское (MSC4133) поле профиля.
  std::optional<int64_t> set_profile_field(const pcp::types::UserID& user_id,
                                           const std::string& field_name,
                                           const pcp::Json& new_value);

  // Удобные обёртки для установки displayname и avatar_url.
  std::optional<int64_t> set_profile_displayname(
      const pcp::types::UserID& user_id,
      const std::optional<std::string>& new_displayname);

  std::optional<int64_t> set_profile_avatar_url(
      const pcp::types::UserID& user_id,
      const std::optional<std::string>& new_avatar_url);

  // Удаляет пользовательское поле профиля (MSC4133) и при необходимости пишет в поток обновлений.
  std::optional<int64_t> delete_profile_field(const pcp::types::UserID& user_id,
                                              const std::string& field_name);

  // Полностью удаляет профиль пользователя (используется при деактивации с erasure).
  void delete_profile(const pcp::types::UserID& user_id);

 protected:
  // Проверяет, принадлежит ли user_id локальному хоумсерверу.
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;

  // Проверяет ограничение размера сериализованного профиля (MAX_PROFILE_SIZE = 65536 байт).
  void check_profile_size_txn(LoggingTransaction& txn,
                              const pcp::types::UserID& user_id,
                              const std::string& new_field_name,
                              const pcp::Json& new_value);

  // Транзакционная установка поля профиля с проверкой размера и записью в profile_updates.
  std::optional<int64_t> set_profile_field_txn(LoggingTransaction& txn,
                                               const pcp::types::UserID& user_id,
                                               const std::string& field_name,
                                               const pcp::Json& new_value);

  std::string instance_name_;
  bool include_profile_updates_in_sync_ = false;
  bool is_events_writer_ = true;
  std::shared_ptr<BackgroundUpdater> updates_;
  std::unique_ptr<util::MultiWriterIdGenerator> profile_updates_id_gen_;
};

class ProfileStore : public ProfileWorkerStore {
 public:
  ProfileStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ProfileStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~ProfileStore() override = default;
};

// ============================================================================
// Часть 2: FilteringWorkerStore и FilteringStore (synapse/storage/databases/main/filtering.py)
// ============================================================================

class FilteringWorkerStore : public virtual SQLBaseStore {
 public:
  FilteringWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  FilteringWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~FilteringWorkerStore() override = default;

  // Регистрирует фоновый индекс full_users_unique_idx и миграцию full_user_id.
  void register_background_updates(BackgroundUpdater& updates);
  void set_background_updater(std::shared_ptr<BackgroundUpdater> updates);

  // Фоновое обновление заполнения столбца full_user_id в таблице user_filters.
  int64_t populate_full_user_id_user_filters(pcp::Json progress,
                                             int64_t batch_size);

  // Возвращает JSON-определение фильтра пользователя (с LRU-кэшированием).
  // При нечисловом filter_id выбрасывает SynapseError(400, ..., INVALID_PARAM),
  // при отсутствии фильтра — StoreError(404).
  [[nodiscard]] pcp::Json get_user_filter(const pcp::types::UserID& user_id,
                                          int64_t filter_id);
  [[nodiscard]] pcp::Json get_user_filter(const pcp::types::UserID& user_id,
                                          std::string_view filter_id);
  [[nodiscard]] pcp::Json get_user_filter(const std::string& user_id,
                                          std::string_view filter_id);

  // Сохраняет канонический JSON фильтра пользователя (или возвращает ID существующего
  // эквивалентного фильтра) с до 5 попытками при гонке IntegrityError.
  int64_t add_user_filter(const pcp::types::UserID& user_id,
                          const pcp::Json& user_filter);
  int64_t add_user_filter(const std::string& user_id,
                          const pcp::Json& user_filter);

 protected:
  std::shared_ptr<BackgroundUpdater> updates_;
  pcp::util::caches::LruCache<std::pair<std::string, int64_t>, pcp::Json>
      user_filter_cache_;

 private:
  void register_filtering_caches();
};

class FilteringStore : public FilteringWorkerStore {
 public:
  FilteringStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  FilteringStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~FilteringStore() override = default;
};

// ============================================================================
// Часть 3: TagsWorkerStore и TagsStore (synapse/storage/databases/main/tags.py)
// ============================================================================

// Отображение тегов комнаты: tag -> content JSON.
using RoomTagsMap = std::map<std::string, pcp::Json>;

// Отображение тегов всех комнат пользователя: room_id -> (tag -> content JSON).
using UserTagsByRoomMap = std::map<std::string, RoomTagsMap>;

// Запись репликации обновлённых тегов (stream_id, user_id, room_id).
struct UpdatedTagEntry {
  int64_t stream_id = 0;
  std::string user_id;
  std::string room_id;

  [[nodiscard]] bool operator==(const UpdatedTagEntry&) const = default;
};

// Результат get_all_updated_tags: список обновлений, новый токен и флаг limited.
struct AllUpdatedTagsResult {
  std::vector<UpdatedTagEntry> updates;
  int64_t upto_token = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(const AllUpdatedTagsResult&) const = default;
};

class TagsWorkerStore : public virtual AccountDataWorkerStore {
 public:
  TagsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  TagsWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~TagsWorkerStore() override = default;

  // Возвращает все теги пользователя по всем комнатам (с кэшированием).
  [[nodiscard]] UserTagsByRoomMap get_tags_for_user(const std::string& user_id);

  // Возвращает обновления для потока репликации тегов в диапазоне (last_id, current_id].
  [[nodiscard]] AllUpdatedTagsResult get_all_updated_tags(
      const std::string& instance_name,
      int64_t last_id,
      int64_t current_id,
      int64_t limit);

  // Возвращает теги всех комнат пользователя, чьи теги изменились после stream_id.
  [[nodiscard]] UserTagsByRoomMap get_updated_tags(const std::string& user_id,
                                                   int64_t stream_id);

  // Проверяет, обновлялись ли теги пользователя в комнате в диапазоне (from_stream_id, to_stream_id].
  [[nodiscard]] bool has_tags_changed_for_room(const std::string& user_id,
                                               const std::string& room_id,
                                               int64_t from_stream_id,
                                               int64_t to_stream_id);

  // Возвращает все теги пользователя в конкретной комнате (с древовидным кэшированием).
  [[nodiscard]] RoomTagsMap get_tags_for_room(const std::string& user_id,
                                              const std::string& room_id);

  // Добавляет или обновляет тег комнаты для пользователя; возвращает max account_data stream_id.
  int64_t add_tag_to_room(const std::string& user_id,
                          const std::string& room_id,
                          const std::string& tag,
                          const pcp::Json& content);

  // Удаляет тег комнаты для пользователя; возвращает max account_data stream_id.
  int64_t remove_tag_from_room(const std::string& user_id,
                               const std::string& room_id,
                               const std::string& tag);

  // Инвалидирует кэши тегов при получении строк репликации AccountDataStream с типом m.tag.
  void process_replication_rows(std::string_view stream_name,
                                std::string_view instance_name,
                                int64_t token,
                                const std::vector<ReplicationRow>& rows) override;

 protected:
  // Обновляет ревизию тегов в room_tags_revisions и помечает StreamChangeCache после коммита.
  void update_revision_txn(LoggingTransaction& txn,
                           const std::string& user_id,
                           const std::string& room_id,
                           int64_t next_id);

  pcp::util::caches::LruCache<std::string, UserTagsByRoomMap> tags_for_user_cache_;
  pcp::util::caches::TreeLruCache<RoomTagsMap, std::string> tags_for_room_cache_;

 private:
  void register_tags_caches();
};

class TagsStore : public TagsWorkerStore {
 public:
  TagsStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  TagsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~TagsStore() override = default;
};

}  // namespace pcp::storage::main
