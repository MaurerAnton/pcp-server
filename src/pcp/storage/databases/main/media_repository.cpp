#include "pcp/storage/databases/main/media_repository.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"

#include <stdexcept>
#include <variant>

namespace pcp::storage::main {

namespace {

inline SqlValue to_sql_opt_str(const std::optional<std::string>& value) {
  return value.has_value() ? SqlValue(*value) : SqlValue(SQL_NULL);
}

inline std::string sql_as_str_or_bytes(const SqlValue& value) {
  if (const auto* bytes = std::get_if<std::vector<uint8_t>>(&value)) {
    return std::string(reinterpret_cast<const char*>(bytes->data()),
                       bytes->size());
  }
  return sql_as_str(value);
}

}  // namespace

// ============================================================================
// MediaSortOrder
// ============================================================================

std::string_view media_sort_order_to_string(MediaSortOrder order) noexcept {
  switch (order) {
    case MediaSortOrder::MEDIA_ID:
      return "media_id";
    case MediaSortOrder::UPLOAD_NAME:
      return "upload_name";
    case MediaSortOrder::CREATED_TS:
      return "created_ts";
    case MediaSortOrder::LAST_ACCESS_TS:
      return "last_access_ts";
    case MediaSortOrder::MEDIA_LENGTH:
      return "media_length";
    case MediaSortOrder::MEDIA_TYPE:
      return "media_type";
    case MediaSortOrder::QUARANTINED_BY:
      return "quarantined_by";
    case MediaSortOrder::SAFE_FROM_QUARANTINE:
      return "safe_from_quarantine";
  }
  return "created_ts";
}

std::optional<MediaSortOrder> media_sort_order_from_string(
    std::string_view value) noexcept {
  if (value == "media_id") {
    return MediaSortOrder::MEDIA_ID;
  }
  if (value == "upload_name") {
    return MediaSortOrder::UPLOAD_NAME;
  }
  if (value == "created_ts") {
    return MediaSortOrder::CREATED_TS;
  }
  if (value == "last_access_ts") {
    return MediaSortOrder::LAST_ACCESS_TS;
  }
  if (value == "media_length") {
    return MediaSortOrder::MEDIA_LENGTH;
  }
  if (value == "media_type") {
    return MediaSortOrder::MEDIA_TYPE;
  }
  if (value == "quarantined_by") {
    return MediaSortOrder::QUARANTINED_BY;
  }
  if (value == "safe_from_quarantine") {
    return MediaSortOrder::SAFE_FROM_QUARANTINE;
  }
  return std::nullopt;
}

// ============================================================================
// MediaRepositoryBackgroundUpdateStore
// ============================================================================

MediaRepositoryBackgroundUpdateStore::MediaRepositoryBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      updates_(std::move(updates)) {
  init_media_background_updates();
}

MediaRepositoryBackgroundUpdateStore::MediaRepositoryBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      updates_(std::move(updates)) {
  init_media_background_updates();
}

void MediaRepositoryBackgroundUpdateStore::init_media_background_updates() {
  if (updates_) {
    register_background_updates(*updates_);
  }

  if (config_ != nullptr && config_->media.can_load_media_repo) {
    unused_expiration_time_ = config_->media.unused_expiration_time;
  } else {
    unused_expiration_time_ = std::nullopt;
  }
}

void MediaRepositoryBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updates) {
  updates.register_background_index_update(
      "local_media_repository_url_idx",
      "local_media_repository_url_idx",
      "local_media_repository",
      {"created_ts"},
      std::string("url_cache IS NOT NULL"));

  // Следующие обновления добавляют thumbnail_method в уникальное ограничение
  // таблиц миниатюр, чтобы миниатюры одного разрешения с разными методами не
  // перезаписывали друг друга.
  updates.register_background_index_update(
      "local_media_repository_thumbnails_method_idx",
      "local_media_repository_thumbn_media_id_width_height_method_key",
      "local_media_repository_thumbnails",
      {
          "media_id",
          "thumbnail_width",
          "thumbnail_height",
          "thumbnail_type",
          "thumbnail_method",
      },
      std::nullopt,
      /*unique=*/true);

  updates.register_background_index_update(
      "remote_media_repository_thumbnails_method_idx",
      "remote_media_repository_thumbn_media_origin_id_width_height_method_key",
      "remote_media_cache_thumbnails",
      {
          "media_origin",
          "media_id",
          "thumbnail_width",
          "thumbnail_height",
          "thumbnail_type",
          "thumbnail_method",
      },
      std::nullopt,
      /*unique=*/true);

  updates.register_background_index_update(
      "local_media_repository_sha256_idx",
      "local_media_repository_sha256",
      "local_media_repository",
      {"sha256"},
      std::string("sha256 IS NOT NULL"));

  updates.register_background_index_update(
      "remote_media_cache_sha256_idx",
      "remote_media_cache_sha256",
      "remote_media_cache",
      {"sha256"},
      std::string("sha256 IS NOT NULL"));

  updates.register_background_update_handler(
      std::string(BG_UPDATE_REMOVE_MEDIA_REPO_INDEX_WITHOUT_METHOD_2),
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return drop_media_index_without_method(progress, batch_size);
      });
}

int64_t MediaRepositoryBackgroundUpdateStore::drop_media_index_without_method(
    const pcp::Json& /*progress*/,
    int64_t /*batch_size*/) {
  // Обработчик фонового обновления удаления старых ограничений миниатюр (PostgreSQL).
  db_pool_->run_interaction(
      "drop_media_indices_without_method",
      [](LoggingTransaction& txn) {
        txn.execute(
            "ALTER TABLE local_media_repository_thumbnails DROP CONSTRAINT IF "
            "EXISTS "
            "local_media_repository_thumbn_media_id_thumbnail_width_thum_key");
        txn.execute(
            "ALTER TABLE remote_media_cache_thumbnails DROP CONSTRAINT IF "
            "EXISTS "
            "remote_media_cache_thumbnails_media_origin_media_id_thumbna_key");
      });

  if (updates_) {
    updates_->end_background_update(
        BG_UPDATE_REMOVE_MEDIA_REPO_INDEX_WITHOUT_METHOD_2);
  } else {
    db_pool_->simple_delete(
        "background_updates",
        {{"update_name",
          SqlValue(std::string(
              BG_UPDATE_REMOVE_MEDIA_REPO_INDEX_WITHOUT_METHOD_2))}},
        "end_background_update");
  }
  return 1;
}

// ============================================================================
// MediaRepositoryStore
// ============================================================================

MediaRepositoryStore::MediaRepositoryStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      MediaRepositoryBackgroundUpdateStore(std::move(database),
                                           clock,
                                           config,
                                           std::move(updates),
                                           std::move(cache_invalidation_stream)) {}

MediaRepositoryStore::MediaRepositoryStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      MediaRepositoryBackgroundUpdateStore(std::move(database),
                                           db_conn,
                                           clock,
                                           config,
                                           std::move(updates),
                                           std::move(cache_invalidation_stream)) {}

std::optional<LocalMedia> MediaRepositoryStore::get_local_media(
    const std::string& media_id) {
  auto row = db_pool_->simple_select_one(
      "local_media_repository",
      {{"media_id", SqlValue(media_id)}},
      {
          "media_type",
          "media_length",
          "upload_name",
          "created_ts",
          "quarantined_by",
          "url_cache",
          "last_access_ts",
          "safe_from_quarantine",
          "user_id",
          "authenticated",
          "sha256",
      },
      /*allow_none=*/true,
      "get_local_media");
  if (!row.has_value()) {
    return std::nullopt;
  }

  return LocalMedia{
      .media_id = media_id,
      .media_type = sql_as_opt_str((*row)[0]),
      .media_length = sql_as_opt_int((*row)[1]),
      .upload_name = sql_as_opt_str((*row)[2]),
      .created_ts = sql_as_int((*row)[3]),
      .url_cache = sql_as_opt_str((*row)[5]),
      .last_access_ts = sql_as_opt_int((*row)[6]),
      .quarantined_by = sql_as_opt_str((*row)[4]),
      .safe_from_quarantine = sql_as_bool((*row)[7]),
      .user_id = sql_as_opt_str((*row)[8]),
      .authenticated = sql_as_opt_bool((*row)[9]),
      .sha256 = sql_as_opt_str((*row)[10]),
  };
}

std::pair<std::vector<LocalMedia>, int64_t>
MediaRepositoryStore::get_local_media_by_user_paginate(
    int64_t start,
    int64_t limit,
    const std::string& user_id,
    MediaSortOrder order_by,
    pcp::api::Direction direction) {
  const std::string_view order_by_column = media_sort_order_to_string(order_by);
  const std::string_view order =
      (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

  return db_pool_->run_interaction(
      "get_local_media_by_user_paginate_txn",
      [&](LoggingTransaction& txn)
          -> std::pair<std::vector<LocalMedia>, int64_t> {
        txn.execute(
            "SELECT COUNT(*) as total_media "
            "FROM local_media_repository "
            "WHERE user_id = ?",
            {SqlValue(user_id)});
        auto count_row = txn.fetchone();
        const int64_t count =
            (count_row.has_value() && !count_row->empty())
                ? sql_as_int((*count_row)[0])
                : 0;

        // Имя столбца и направление строго ограничены перечислением MediaSortOrder / Direction.
        const std::string sql =
            "SELECT "
            "media_id, media_type, media_length, upload_name, created_ts, "
            "url_cache, last_access_ts, quarantined_by, safe_from_quarantine, "
            "user_id, authenticated, sha256 "
            "FROM local_media_repository "
            "WHERE user_id = ? "
            "ORDER BY " +
            std::string(order_by_column) + " " + std::string(order) +
            ", media_id ASC "
            "LIMIT ? OFFSET ?";

        txn.execute(sql, {SqlValue(user_id), SqlValue(limit), SqlValue(start)});
        auto rows = txn.fetchall();

        std::vector<LocalMedia> media;
        media.reserve(rows.size());
        for (const auto& row : rows) {
          media.push_back(LocalMedia{
              .media_id = sql_as_str(row[0]),
              .media_type = sql_as_opt_str(row[1]),
              .media_length = sql_as_opt_int(row[2]),
              .upload_name = sql_as_opt_str(row[3]),
              .created_ts = sql_as_int(row[4]),
              .url_cache = sql_as_opt_str(row[5]),
              .last_access_ts = sql_as_opt_int(row[6]),
              .quarantined_by = sql_as_opt_str(row[7]),
              .safe_from_quarantine = sql_as_bool(row[8]),
              .user_id = sql_as_opt_str(row[9]),
              .authenticated = sql_as_opt_bool(row[10]),
              .sha256 = sql_as_opt_str(row[11]),
          });
        }
        return {std::move(media), count};
      });
}

std::pair<std::vector<LocalMedia>, int64_t>
MediaRepositoryStore::get_local_media_by_user_paginate(
    int64_t start,
    int64_t limit,
    const std::string& user_id,
    std::string_view order_by,
    pcp::api::Direction direction) {
  auto parsed = media_sort_order_from_string(order_by);
  if (!parsed.has_value()) {
    throw std::invalid_argument("Invalid MediaSortOrder: " +
                                std::string(order_by));
  }
  return get_local_media_by_user_paginate(
      start, limit, user_id, *parsed, direction);
}

std::vector<std::string> MediaRepositoryStore::get_local_media_ids(
    int64_t before_ts,
    int64_t size_gt,
    bool keep_profiles,
    bool include_quarantined_media,
    bool include_protected_media) {
  // Для файлов, к которым никогда не обращались (last_access_ts IS NULL),
  // сравниваем метку создания created_ts.
  std::string sql =
      "SELECT media_id "
      "FROM local_media_repository AS lmr "
      "WHERE (last_access_ts < ? "
      "OR (created_ts < ? AND last_access_ts IS NULL)) "
      "AND media_length > ?";

  SqlParams args = {SqlValue(before_ts), SqlValue(before_ts), SqlValue(size_gt)};

  if (keep_profiles) {
    // Префикс MXC передаётся параметром (?), без строковой интерполяции в SQL.
    const std::string media_prefix = "mxc://" + server_name_ + "/";
    sql +=
        " AND ("
        "NOT EXISTS (SELECT 1 FROM profiles WHERE profiles.avatar_url = ? || lmr.media_id) "
        "AND NOT EXISTS (SELECT 1 FROM room_memberships WHERE room_memberships.avatar_url = ? || lmr.media_id) "
        "AND NOT EXISTS (SELECT 1 FROM user_directory WHERE user_directory.avatar_url = ? || lmr.media_id) "
        "AND NOT EXISTS (SELECT 1 FROM room_stats_state WHERE room_stats_state.avatar = ? || lmr.media_id)"
        ")";
    args.emplace_back(media_prefix);
    args.emplace_back(media_prefix);
    args.emplace_back(media_prefix);
    args.emplace_back(media_prefix);
  }

  if (!include_quarantined_media) {
    sql += " AND quarantined_by IS NULL";
  }

  if (!include_protected_media) {
    sql += " AND NOT safe_from_quarantine";
  }

  return db_pool_->run_interaction(
      "get_local_media_ids",
      [&](LoggingTransaction& txn) -> std::vector<std::string> {
        txn.execute(sql, args);
        auto rows = txn.fetchall();
        std::vector<std::string> result;
        result.reserve(rows.size());
        for (const auto& row : rows) {
          result.push_back(sql_as_str(row[0]));
        }
        return result;
      });
}

void MediaRepositoryStore::store_local_media_id(
    const std::string& media_id,
    int64_t time_now_ms,
    const pcp::types::UserID& user_id) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("store_local_media_id");
  }

  const bool authenticated =
      (config_ != nullptr) ? config_->media.enable_authenticated_media : true;

  db_pool_->simple_insert(
      "local_media_repository",
      {
          {"media_id", SqlValue(media_id)},
          {"created_ts", SqlValue(time_now_ms)},
          {"user_id", SqlValue(user_id.to_string())},
          {"authenticated", SqlValue(authenticated)},
      },
      "store_local_media_id");
}

void MediaRepositoryStore::store_local_media(
    const std::string& media_id,
    const std::string& media_type,
    int64_t time_now_ms,
    const std::optional<std::string>& upload_name,
    int64_t media_length,
    const pcp::types::UserID& user_id,
    const std::optional<std::string>& url_cache,
    const std::optional<std::string>& sha256,
    const std::optional<std::string>& quarantined_by) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("store_local_media");
  }

  const bool authenticated =
      (config_ != nullptr) ? config_->media.enable_authenticated_media : true;

  db_pool_->simple_insert(
      "local_media_repository",
      {
          {"media_id", SqlValue(media_id)},
          {"media_type", SqlValue(media_type)},
          {"created_ts", SqlValue(time_now_ms)},
          {"upload_name", to_sql_opt_str(upload_name)},
          {"media_length", SqlValue(media_length)},
          {"user_id", SqlValue(user_id.to_string())},
          {"url_cache", to_sql_opt_str(url_cache)},
          {"authenticated", SqlValue(authenticated)},
          {"sha256", to_sql_opt_str(sha256)},
          {"quarantined_by", to_sql_opt_str(quarantined_by)},
      },
      "store_local_media");
}

void MediaRepositoryStore::update_local_media(
    const std::string& media_id,
    const std::string& media_type,
    const std::optional<std::string>& upload_name,
    int64_t media_length,
    const pcp::types::UserID& /*user_id*/,
    const std::string& sha256,
    const std::optional<std::string>& url_cache,
    const std::optional<std::string>& quarantined_by) {
  SqlKeyValues updatevalues = {
      {"media_type", SqlValue(media_type)},
      {"upload_name", to_sql_opt_str(upload_name)},
      {"media_length", SqlValue(media_length)},
      {"url_cache", to_sql_opt_str(url_cache)},
      {"sha256", SqlValue(sha256)},
  };

  // Эта функция никогда не должна сбрасывать уже установленный quarantined_by.
  if (quarantined_by.has_value()) {
    updatevalues["quarantined_by"] = SqlValue(*quarantined_by);
  }

  db_pool_->simple_update_one(
      "local_media_repository",
      {{"media_id", SqlValue(media_id)}},
      updatevalues,
      "update_local_media");
}

void MediaRepositoryStore::mark_local_media_as_safe(
    const std::string& media_id,
    bool safe) {
  db_pool_->simple_update_one(
      "local_media_repository",
      {{"media_id", SqlValue(media_id)}},
      {{"safe_from_quarantine", SqlValue(safe)}},
      "mark_local_media_as_safe");
}

std::pair<int64_t, int64_t> MediaRepositoryStore::count_pending_media(
    const pcp::types::UserID& user_id) {
  if (!unused_expiration_time_.has_value()) {
    throw std::logic_error(
        "unused_expiration_time is not configured for media repository");
  }
  const int64_t expiration = *unused_expiration_time_;

  return db_pool_->run_interaction(
      "get_pending_media",
      [&](LoggingTransaction& txn) -> std::pair<int64_t, int64_t> {
        constexpr std::string_view sql =
            "SELECT COUNT(*), MIN(created_ts) "
            "FROM local_media_repository "
            "WHERE user_id = ? "
            "AND created_ts > ? "
            "AND media_length IS NULL";
        txn.execute(sql,
                    {SqlValue(user_id.to_string()),
                     SqlValue(clock_->time_msec() - expiration)});
        auto row = txn.fetchone();
        if (!row.has_value()) {
          return {0, 0};
        }
        const int64_t count = sql_as_int((*row)[0]);
        const auto min_created = sql_as_opt_int((*row)[1]);
        const int64_t earliest_expiry =
            (min_created.has_value() && *min_created != 0)
                ? (*min_created + expiration)
                : 0;
        return {count, earliest_expiry};
      });
}

std::optional<UrlCache> MediaRepositoryStore::get_url_cache(
    const std::string& url,
    int64_t ts) {
  return db_pool_->run_interaction(
      "get_url_cache",
      [&](LoggingTransaction& txn) -> std::optional<UrlCache> {
        // Сначала ищем самый свежий кэшированный результат не новее ts.
        txn.execute(
            "SELECT response_code, expires_ts, og "
            "FROM local_media_repository_url_cache "
            "WHERE url = ? AND download_ts <= ? "
            "ORDER BY download_ts DESC LIMIT 1",
            {SqlValue(url), SqlValue(ts)});
        auto row = txn.fetchone();

        if (!row.has_value()) {
          // Если запрошенная метка времени старше самой старой копии в кэше,
          // возвращаем самую раннюю имеющуюся запись.
          txn.execute(
              "SELECT response_code, expires_ts, og "
              "FROM local_media_repository_url_cache "
              "WHERE url = ? AND download_ts > ? "
              "ORDER BY download_ts ASC LIMIT 1",
              {SqlValue(url), SqlValue(ts)});
          row = txn.fetchone();
        }

        if (!row.has_value()) {
          return std::nullopt;
        }

        return UrlCache{
            .response_code = sql_as_int((*row)[0]),
            .expires_ts = sql_as_int((*row)[1]),
            .og = sql_as_str_or_bytes((*row)[2]),
        };
      });
}

void MediaRepositoryStore::store_url_cache(
    const std::string& url,
    int64_t response_code,
    const std::optional<std::string>& etag,
    int64_t expires_ts,
    const std::string& og,
    const std::string& media_id,
    int64_t download_ts) {
  db_pool_->simple_insert(
      "local_media_repository_url_cache",
      {
          {"url", SqlValue(url)},
          {"response_code", SqlValue(response_code)},
          {"etag", to_sql_opt_str(etag)},
          {"expires_ts", SqlValue(expires_ts)},
          {"og", SqlValue(og)},
          {"media_id", SqlValue(media_id)},
          {"download_ts", SqlValue(download_ts)},
      },
      "store_url_cache");
}

std::vector<ThumbnailInfo> MediaRepositoryStore::get_local_media_thumbnails(
    const std::string& media_id) {
  auto rows = db_pool_->simple_select_list(
      "local_media_repository_thumbnails",
      {{"media_id", SqlValue(media_id)}},
      {
          "thumbnail_width",
          "thumbnail_height",
          "thumbnail_method",
          "thumbnail_type",
          "thumbnail_length",
      },
      "get_local_media_thumbnails");

  std::vector<ThumbnailInfo> result;
  result.reserve(rows.size());
  for (const auto& row : rows) {
    result.push_back(ThumbnailInfo{
        .width = sql_as_int(row[0]),
        .height = sql_as_int(row[1]),
        .method = sql_as_str(row[2]),
        .type = sql_as_str(row[3]),
        .length = sql_as_int(row[4]),
    });
  }
  return result;
}

void MediaRepositoryStore::store_local_thumbnail(
    const std::string& media_id,
    int64_t thumbnail_width,
    int64_t thumbnail_height,
    const std::string& thumbnail_type,
    const std::string& thumbnail_method,
    int64_t thumbnail_length) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("store_local_thumbnail");
  }

  db_pool_->simple_upsert(
      "local_media_repository_thumbnails",
      {
          {"media_id", SqlValue(media_id)},
          {"thumbnail_width", SqlValue(thumbnail_width)},
          {"thumbnail_height", SqlValue(thumbnail_height)},
          {"thumbnail_method", SqlValue(thumbnail_method)},
          {"thumbnail_type", SqlValue(thumbnail_type)},
      },
      {{"thumbnail_length", SqlValue(thumbnail_length)}},
      {},
      "",
      "store_local_thumbnail");
}

std::optional<RemoteMedia> MediaRepositoryStore::get_cached_remote_media(
    const std::string& origin,
    const std::string& media_id) {
  auto row = db_pool_->simple_select_one(
      "remote_media_cache",
      {
          {"media_origin", SqlValue(origin)},
          {"media_id", SqlValue(media_id)},
      },
      {
          "media_type",
          "media_length",
          "upload_name",
          "created_ts",
          "filesystem_id",
          "last_access_ts",
          "quarantined_by",
          "authenticated",
          "sha256",
      },
      /*allow_none=*/true,
      "get_cached_remote_media");
  if (!row.has_value()) {
    return std::nullopt;
  }

  return RemoteMedia{
      .media_origin = origin,
      .media_id = media_id,
      .media_type = sql_as_str((*row)[0]),
      .media_length = sql_as_int((*row)[1]),
      .upload_name = sql_as_opt_str((*row)[2]),
      .filesystem_id = sql_as_str((*row)[4]),
      .created_ts = sql_as_int((*row)[3]),
      .last_access_ts = sql_as_int((*row)[5]),
      .quarantined_by = sql_as_opt_str((*row)[6]),
      .authenticated = sql_as_opt_bool((*row)[7]),
      .sha256 = sql_as_opt_str((*row)[8]),
  };
}

void MediaRepositoryStore::store_cached_remote_media(
    const std::string& origin,
    const std::string& media_id,
    const std::string& media_type,
    int64_t media_length,
    int64_t time_now_ms,
    const std::optional<std::string>& upload_name,
    const std::string& filesystem_id,
    const std::optional<std::string>& sha256) {
  const bool authenticated =
      (config_ != nullptr) ? config_->media.enable_authenticated_media : true;

  db_pool_->simple_insert(
      "remote_media_cache",
      {
          {"media_origin", SqlValue(origin)},
          {"media_id", SqlValue(media_id)},
          {"media_type", SqlValue(media_type)},
          {"media_length", SqlValue(media_length)},
          {"created_ts", SqlValue(time_now_ms)},
          {"upload_name", to_sql_opt_str(upload_name)},
          {"filesystem_id", SqlValue(filesystem_id)},
          {"last_access_ts", SqlValue(time_now_ms)},
          {"authenticated", SqlValue(authenticated)},
          {"sha256", to_sql_opt_str(sha256)},
      },
      "store_cached_remote_media");
}

void MediaRepositoryStore::update_cached_last_access_time(
    const std::vector<std::string>& local_media,
    const std::vector<std::pair<std::string, std::string>>& remote_media,
    int64_t time_ms) {
  db_pool_->run_interaction(
      "update_cached_last_access_time",
      [&](LoggingTransaction& txn) {
        if (!remote_media.empty()) {
          std::vector<SqlParams> remote_params;
          remote_params.reserve(remote_media.size());
          for (const auto& [media_origin, media_id] : remote_media) {
            remote_params.push_back(
                {SqlValue(time_ms), SqlValue(media_origin), SqlValue(media_id)});
          }
          txn.execute_batch(
              "UPDATE remote_media_cache SET last_access_ts = ? "
              "WHERE media_origin = ? AND media_id = ?",
              remote_params);
        }

        if (!local_media.empty()) {
          std::vector<SqlParams> local_params;
          local_params.reserve(local_media.size());
          for (const auto& media_id : local_media) {
            local_params.push_back({SqlValue(time_ms), SqlValue(media_id)});
          }
          txn.execute_batch(
              "UPDATE local_media_repository SET last_access_ts = ? "
              "WHERE media_id = ?",
              local_params);
        }
      });
}

std::vector<ThumbnailInfo> MediaRepositoryStore::get_remote_media_thumbnails(
    const std::string& origin,
    const std::string& media_id) {
  auto rows = db_pool_->simple_select_list(
      "remote_media_cache_thumbnails",
      {
          {"media_origin", SqlValue(origin)},
          {"media_id", SqlValue(media_id)},
      },
      {
          "thumbnail_width",
          "thumbnail_height",
          "thumbnail_method",
          "thumbnail_type",
          "thumbnail_length",
      },
      "get_remote_media_thumbnails");

  std::vector<ThumbnailInfo> result;
  result.reserve(rows.size());
  for (const auto& row : rows) {
    result.push_back(ThumbnailInfo{
        .width = sql_as_int(row[0]),
        .height = sql_as_int(row[1]),
        .method = sql_as_str(row[2]),
        .type = sql_as_str(row[3]),
        .length = sql_as_int(row[4]),
    });
  }
  return result;
}

std::optional<ThumbnailInfo> MediaRepositoryStore::get_remote_media_thumbnail(
    const std::string& origin,
    const std::string& media_id,
    int64_t t_width,
    int64_t t_height,
    const std::string& t_type) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("get_remote_media_thumbnail");
  }

  auto row = db_pool_->simple_select_one(
      "remote_media_cache_thumbnails",
      {
          {"media_origin", SqlValue(origin)},
          {"media_id", SqlValue(media_id)},
          {"thumbnail_width", SqlValue(t_width)},
          {"thumbnail_height", SqlValue(t_height)},
          {"thumbnail_type", SqlValue(t_type)},
      },
      {
          "thumbnail_width",
          "thumbnail_height",
          "thumbnail_method",
          "thumbnail_type",
          "thumbnail_length",
      },
      /*allow_none=*/true,
      "get_remote_media_thumbnail");
  if (!row.has_value()) {
    return std::nullopt;
  }

  return ThumbnailInfo{
      .width = sql_as_int((*row)[0]),
      .height = sql_as_int((*row)[1]),
      .method = sql_as_str((*row)[2]),
      .type = sql_as_str((*row)[3]),
      .length = sql_as_int((*row)[4]),
  };
}

void MediaRepositoryStore::store_remote_media_thumbnail(
    const std::string& origin,
    const std::string& media_id,
    const std::string& filesystem_id,
    int64_t thumbnail_width,
    int64_t thumbnail_height,
    const std::string& thumbnail_type,
    const std::string& thumbnail_method,
    int64_t thumbnail_length) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("store_remote_media_thumbnail");
  }

  db_pool_->simple_upsert(
      "remote_media_cache_thumbnails",
      {
          {"media_origin", SqlValue(origin)},
          {"media_id", SqlValue(media_id)},
          {"thumbnail_width", SqlValue(thumbnail_width)},
          {"thumbnail_height", SqlValue(thumbnail_height)},
          {"thumbnail_method", SqlValue(thumbnail_method)},
          {"thumbnail_type", SqlValue(thumbnail_type)},
      },
      {{"thumbnail_length", SqlValue(thumbnail_length)}},
      {{"filesystem_id", SqlValue(filesystem_id)}},
      "",
      "store_remote_media_thumbnail");
}

std::vector<std::tuple<std::string, std::string, std::string>>
MediaRepositoryStore::get_remote_media_ids(int64_t before_ts,
                                           bool include_quarantined_media) {
  std::string sql =
      "SELECT media_origin, media_id, filesystem_id "
      "FROM remote_media_cache "
      "WHERE last_access_ts < ?";

  if (!include_quarantined_media) {
    sql += " AND quarantined_by IS NULL";
  }

  auto rows =
      db_pool_->execute("get_remote_media_ids", sql, {SqlValue(before_ts)});

  std::vector<std::tuple<std::string, std::string, std::string>> result;
  result.reserve(rows.size());
  for (const auto& row : rows) {
    result.emplace_back(
        sql_as_str(row[0]), sql_as_str(row[1]), sql_as_str(row[2]));
  }
  return result;
}

void MediaRepositoryStore::delete_remote_media(const std::string& media_origin,
                                               const std::string& media_id) {
  db_pool_->run_interaction(
      "delete_remote_media",
      [&](LoggingTransaction& txn) {
        const SqlKeyValues keyvalues = {
            {"media_origin", SqlValue(media_origin)},
            {"media_id", SqlValue(media_id)},
        };
        DatabasePool::simple_delete_txn(txn, "remote_media_cache", keyvalues);
        DatabasePool::simple_delete_txn(
            txn, "remote_media_cache_thumbnails", keyvalues);
      });
}

std::vector<std::string> MediaRepositoryStore::get_expired_url_cache(
    int64_t now_ts) {
  constexpr std::string_view sql =
      "SELECT media_id FROM local_media_repository_url_cache "
      "WHERE expires_ts < ? "
      "ORDER BY expires_ts ASC "
      "LIMIT 500";

  return db_pool_->run_interaction(
      "get_expired_url_cache",
      [&](LoggingTransaction& txn) -> std::vector<std::string> {
        txn.execute(sql, {SqlValue(now_ts)});
        auto rows = txn.fetchall();
        std::vector<std::string> result;
        result.reserve(rows.size());
        for (const auto& row : rows) {
          result.push_back(sql_as_str(row[0]));
        }
        return result;
      });
}

void MediaRepositoryStore::delete_url_cache(
    const std::vector<std::string>& media_ids) {
  if (media_ids.empty()) {
    return;
  }

  db_pool_->run_interaction(
      "delete_url_cache",
      [&](LoggingTransaction& txn) {
        std::vector<SqlParams> batch;
        batch.reserve(media_ids.size());
        for (const auto& media_id : media_ids) {
          batch.push_back({SqlValue(media_id)});
        }
        txn.execute_batch(
            "DELETE FROM local_media_repository_url_cache WHERE media_id = ?",
            batch);
      });
}

std::vector<std::string> MediaRepositoryStore::get_url_cache_media_before(
    int64_t before_ts) {
  constexpr std::string_view sql =
      "SELECT media_id FROM local_media_repository "
      "WHERE created_ts < ? AND url_cache IS NOT NULL "
      "ORDER BY created_ts ASC "
      "LIMIT 500";

  return db_pool_->run_interaction(
      "get_url_cache_media_before",
      [&](LoggingTransaction& txn) -> std::vector<std::string> {
        txn.execute(sql, {SqlValue(before_ts)});
        auto rows = txn.fetchall();
        std::vector<std::string> result;
        result.reserve(rows.size());
        for (const auto& row : rows) {
          result.push_back(sql_as_str(row[0]));
        }
        return result;
      });
}

void MediaRepositoryStore::delete_url_cache_media(
    const std::vector<std::string>& media_ids) {
  if (media_ids.empty()) {
    return;
  }

  db_pool_->run_interaction(
      "delete_url_cache_media",
      [&](LoggingTransaction& txn) {
        std::vector<SqlParams> batch;
        batch.reserve(media_ids.size());
        for (const auto& media_id : media_ids) {
          batch.push_back({SqlValue(media_id)});
        }
        txn.execute_batch(
            "DELETE FROM local_media_repository WHERE media_id = ?", batch);
        txn.execute_batch(
            "DELETE FROM local_media_repository_thumbnails WHERE media_id = ?",
            batch);
      });
}

bool MediaRepositoryStore::get_is_hash_quarantined(const std::string& sha256) {
  // Без индекса remote_media_cache_sha256_idx запрос слишком медленный, поэтому
  // возвращаем false (remote_media_cache_sha256_idx создаётся после
  // local_media_repository_sha256_idx).
  bool index_ready = false;
  if (updates_) {
    index_ready = updates_->has_completed_background_update(
        "remote_media_cache_sha256_idx");
  } else {
    auto pending = db_pool_->simple_select_one_onecol(
        "background_updates",
        {{"update_name", SqlValue(std::string("remote_media_cache_sha256_idx"))}},
        "update_name",
        /*allow_none=*/true,
        "has_completed_remote_media_sha256_idx");
    index_ready = !pending.has_value();
  }

  if (!index_ready) {
    return false;
  }

  return db_pool_->run_interaction(
      "get_matching_media_txn",
      [&](LoggingTransaction& txn) -> bool {
        constexpr std::string_view sql =
            "SELECT 1 "
            "FROM local_media_repository "
            "WHERE sha256 = ? AND quarantined_by IS NOT NULL "
            "UNION ALL "
            "SELECT 1 "
            "FROM remote_media_cache "
            "WHERE sha256 = ? AND quarantined_by IS NOT NULL "
            "LIMIT 1";
        txn.execute(sql, {SqlValue(sha256), SqlValue(sha256)});
        return txn.fetchone().has_value();
      });
}

int64_t MediaRepositoryStore::get_media_uploaded_size_for_user(
    const std::string& user_id,
    int64_t time_period_ms) {
  constexpr std::string_view sql =
      "SELECT COALESCE(SUM(media_length), 0) "
      "FROM local_media_repository "
      "WHERE user_id = ? AND created_ts > ?";

  return db_pool_->run_interaction(
      "get_media_uploaded_size_for_user",
      [&](LoggingTransaction& txn) -> int64_t {
        const int64_t start_ts = clock_->time_msec() - time_period_ms;
        txn.execute(sql, {SqlValue(user_id), SqlValue(start_ts)});
        auto row = txn.fetchone();
        if (!row.has_value() || row->empty()) {
          return 0;
        }
        return sql_as_int((*row)[0]);
      });
}

}  // namespace pcp::storage::main
