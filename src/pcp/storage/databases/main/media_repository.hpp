#pragma once

// Хранилище метаданных локального и удалённого репозитория медиафайлов,
// миниатюр, кэша предпросмотра URL, отложенных загрузок (MSC2246),
// карантина и квот пользователей.
// Перевод synapse/storage/databases/main/media_repository.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// Имя фонового обновления удаления устаревших уникальных ограничений миниатюр без method.
inline constexpr std::string_view
    BG_UPDATE_REMOVE_MEDIA_REPO_INDEX_WITHOUT_METHOD_2 =
        "media_repository_drop_index_wo_method_2";

// ============================================================================
// Модели данных репозитория медиафайлов
// ============================================================================

// Сведения о сгенерированной миниатюре (перевод synapse.media._base.ThumbnailInfo).
struct ThumbnailInfo {
  int64_t width = 0;
  int64_t height = 0;
  std::string method;
  // MIME-тип миниатюры, например "image/png".
  std::string type;
  // Размер файла миниатюры в байтах.
  int64_t length = 0;

  [[nodiscard]] bool operator==(const ThumbnailInfo&) const = default;
};

// Метаданные локального медиафайла из таблицы local_media_repository.
struct LocalMedia {
  std::string media_id;
  std::optional<std::string> media_type;
  std::optional<int64_t> media_length;
  std::optional<std::string> upload_name;
  int64_t created_ts = 0;
  std::optional<std::string> url_cache;
  std::optional<int64_t> last_access_ts;
  std::optional<std::string> quarantined_by;
  bool safe_from_quarantine = false;
  std::optional<std::string> user_id;
  std::optional<bool> authenticated;
  std::optional<std::string> sha256;

  [[nodiscard]] bool operator==(const LocalMedia&) const = default;
};

// Метаданные кэшированного удалённого медиафайла из таблицы remote_media_cache.
struct RemoteMedia {
  std::string media_origin;
  std::string media_id;
  std::string media_type;
  int64_t media_length = 0;
  std::optional<std::string> upload_name;
  std::string filesystem_id;
  int64_t created_ts = 0;
  int64_t last_access_ts = 0;
  std::optional<std::string> quarantined_by;
  std::optional<bool> authenticated;
  std::optional<std::string> sha256;

  [[nodiscard]] bool operator==(const RemoteMedia&) const = default;
};

// Запись кэша предпросмотра URL (OpenGraph) из local_media_repository_url_cache.
struct UrlCache {
  int64_t response_code = 0;
  int64_t expires_ts = 0;
  std::string og;

  [[nodiscard]] bool operator==(const UrlCache&) const = default;
};

// Порядок сортировки списка локальных медиафайлов пользователя
// (используется в get_local_media_by_user_paginate).
enum class MediaSortOrder {
  MEDIA_ID,
  UPLOAD_NAME,
  CREATED_TS,
  LAST_ACCESS_TS,
  MEDIA_LENGTH,
  MEDIA_TYPE,
  QUARANTINED_BY,
  SAFE_FROM_QUARANTINE,
};

[[nodiscard]] std::string_view media_sort_order_to_string(
    MediaSortOrder order) noexcept;
[[nodiscard]] std::optional<MediaSortOrder> media_sort_order_from_string(
    std::string_view value) noexcept;

// ============================================================================
// MediaRepositoryBackgroundUpdateStore
// ============================================================================

class MediaRepositoryBackgroundUpdateStore : public virtual SQLBaseStore {
 public:
  MediaRepositoryBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  MediaRepositoryBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~MediaRepositoryBackgroundUpdateStore() override = default;

  // Регистрирует все фоновые обновления индексов и ограничений медиа-репозитория.
  void register_background_updates(BackgroundUpdater& updates);

  // Обработчик фонового обновления удаления старых ограничений миниатюр без method (PostgreSQL).
  int64_t drop_media_index_without_method(const pcp::Json& progress,
                                          int64_t batch_size);

  [[nodiscard]] std::optional<int64_t> unused_expiration_time() const noexcept {
    return unused_expiration_time_;
  }

  void set_unused_expiration_time(std::optional<int64_t> expiration_ms) noexcept {
    unused_expiration_time_ = expiration_ms;
  }

  [[nodiscard]] std::shared_ptr<BackgroundUpdater> background_updater()
      const noexcept {
    return updates_;
  }

  void set_background_updater(std::shared_ptr<BackgroundUpdater> updates) {
    updates_ = std::move(updates);
  }

 protected:
  void init_media_background_updates();

  std::shared_ptr<BackgroundUpdater> updates_;
  std::optional<int64_t> unused_expiration_time_;
};

// ============================================================================
// MediaRepositoryStore — хранилище вложений, аватаров, миниатюр и URL-кэша
// ============================================================================

class MediaRepositoryStore : public MediaRepositoryBackgroundUpdateStore {
 public:
  MediaRepositoryStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  MediaRepositoryStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~MediaRepositoryStore() override = default;

  // --- Локальные медиафайлы ---

  [[nodiscard]] std::optional<LocalMedia> get_local_media(
      const std::string& media_id);

  [[nodiscard]] std::pair<std::vector<LocalMedia>, int64_t>
  get_local_media_by_user_paginate(
      int64_t start,
      int64_t limit,
      const std::string& user_id,
      MediaSortOrder order_by = MediaSortOrder::CREATED_TS,
      pcp::api::Direction direction = pcp::api::Direction::FORWARDS);

  [[nodiscard]] std::pair<std::vector<LocalMedia>, int64_t>
  get_local_media_by_user_paginate(
      int64_t start,
      int64_t limit,
      const std::string& user_id,
      std::string_view order_by,
      pcp::api::Direction direction = pcp::api::Direction::FORWARDS);

  [[nodiscard]] std::vector<std::string> get_local_media_ids(
      int64_t before_ts,
      int64_t size_gt,
      bool keep_profiles,
      bool include_quarantined_media,
      bool include_protected_media);

  // Резервирует локальный media_id для асинхронной загрузки (MSC2246).
  void store_local_media_id(const std::string& media_id,
                            int64_t time_now_ms,
                            const pcp::types::UserID& user_id);

  void store_local_media(
      const std::string& media_id,
      const std::string& media_type,
      int64_t time_now_ms,
      const std::optional<std::string>& upload_name,
      int64_t media_length,
      const pcp::types::UserID& user_id,
      const std::optional<std::string>& url_cache = std::nullopt,
      const std::optional<std::string>& sha256 = std::nullopt,
      const std::optional<std::string>& quarantined_by = std::nullopt);

  void update_local_media(
      const std::string& media_id,
      const std::string& media_type,
      const std::optional<std::string>& upload_name,
      int64_t media_length,
      const pcp::types::UserID& user_id,
      const std::string& sha256,
      const std::optional<std::string>& url_cache = std::nullopt,
      const std::optional<std::string>& quarantined_by = std::nullopt);

  void mark_local_media_as_safe(const std::string& media_id, bool safe = true);

  // Возвращает (число ожидающих загрузок, ближайшая метка истечения в мс).
  [[nodiscard]] std::pair<int64_t, int64_t> count_pending_media(
      const pcp::types::UserID& user_id);

  // --- Кэш предпросмотра URL ---

  [[nodiscard]] std::optional<UrlCache> get_url_cache(const std::string& url,
                                                      int64_t ts);

  void store_url_cache(const std::string& url,
                       int64_t response_code,
                       const std::optional<std::string>& etag,
                       int64_t expires_ts,
                       const std::string& og,
                       const std::string& media_id,
                       int64_t download_ts);

  [[nodiscard]] std::vector<std::string> get_expired_url_cache(int64_t now_ts);

  void delete_url_cache(const std::vector<std::string>& media_ids);

  [[nodiscard]] std::vector<std::string> get_url_cache_media_before(
      int64_t before_ts);

  void delete_url_cache_media(const std::vector<std::string>& media_ids);

  // --- Локальные миниатюры ---

  [[nodiscard]] std::vector<ThumbnailInfo> get_local_media_thumbnails(
      const std::string& media_id);

  void store_local_thumbnail(const std::string& media_id,
                             int64_t thumbnail_width,
                             int64_t thumbnail_height,
                             const std::string& thumbnail_type,
                             const std::string& thumbnail_method,
                             int64_t thumbnail_length);

  // --- Кэш удалённых медиафайлов и миниатюр ---

  [[nodiscard]] std::optional<RemoteMedia> get_cached_remote_media(
      const std::string& origin,
      const std::string& media_id);

  void store_cached_remote_media(
      const std::string& origin,
      const std::string& media_id,
      const std::string& media_type,
      int64_t media_length,
      int64_t time_now_ms,
      const std::optional<std::string>& upload_name,
      const std::string& filesystem_id,
      const std::optional<std::string>& sha256);

  void update_cached_last_access_time(
      const std::vector<std::string>& local_media,
      const std::vector<std::pair<std::string, std::string>>& remote_media,
      int64_t time_ms);

  [[nodiscard]] std::vector<ThumbnailInfo> get_remote_media_thumbnails(
      const std::string& origin,
      const std::string& media_id);

  [[nodiscard]] std::optional<ThumbnailInfo> get_remote_media_thumbnail(
      const std::string& origin,
      const std::string& media_id,
      int64_t t_width,
      int64_t t_height,
      const std::string& t_type);

  void store_remote_media_thumbnail(const std::string& origin,
                                    const std::string& media_id,
                                    const std::string& filesystem_id,
                                    int64_t thumbnail_width,
                                    int64_t thumbnail_height,
                                    const std::string& thumbnail_type,
                                    const std::string& thumbnail_method,
                                    int64_t thumbnail_length);

  [[nodiscard]] std::vector<std::tuple<std::string, std::string, std::string>>
  get_remote_media_ids(int64_t before_ts, bool include_quarantined_media);

  void delete_remote_media(const std::string& media_origin,
                           const std::string& media_id);

  // --- Карантин по SHA-256 и квота загрузок пользователя ---

  [[nodiscard]] bool get_is_hash_quarantined(const std::string& sha256);

  [[nodiscard]] int64_t get_media_uploaded_size_for_user(
      const std::string& user_id,
      int64_t time_period_ms);
};

}  // namespace pcp::storage::main
