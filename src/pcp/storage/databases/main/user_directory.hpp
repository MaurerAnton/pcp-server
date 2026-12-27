#pragma once

// Хранилище каталога пользователей (поиск по SQLite FTS4/FTS5 и PostgreSQL tsvector,
// фоновая перестройка индекса, общие публичные и приватные комнаты, устаревшие
// удалённые профили) и хранилище статуса удаления истории пользователей (erasure).
// Перевод synapse/storage/databases/main/{user_directory.py,user_erasure_store.py}
// и rust/src/segmenter.rs Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/stringutils.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// Имя префикса временных таблиц фоновой перестройки каталога пользователей.
inline constexpr std::string_view USER_DIR_TEMP_TABLE =
    "_temp_populate_user_directory";

// ============================================================================
// Нормализация текста и разбор поисковых запросов каталога пользователей
// (перевод _filter_text_for_index, _parse_query_sqlite, _parse_query_postgres,
// _parse_words, _parse_words_with_icu и rust/src/segmenter.rs)
// ============================================================================

// Результат разбора поискового запроса для PostgreSQL tsquery.
struct PostgresSearchQueries {
  // Комбинированный запрос (префикс | точное совпадение) для отбора кандидатов.
  std::string full_query;
  // Запрос точных совпадений для повышенного веса ранжирования.
  std::string exact_query;
  // Запрос префиксных совпадений для дополнительного ранжирования.
  std::string prefix_query;

  [[nodiscard]] bool operator==(const PostgresSearchQueries&) const = default;
};

// Приводит текст к нижнему регистру (Unicode) и нормализует по NFKC перед
// индексацией или поиском в каталоге пользователей.
[[nodiscard]] std::string filter_text_for_index(std::string_view text);

// Разбивает поисковую строку на слова с учётом правил Matrix MXID (@, :, -, ., _).
[[nodiscard]] std::vector<std::string> parse_words_with_icu(
    std::string_view search_term);
[[nodiscard]] std::vector<std::string> parse_words(std::string_view search_term);

// Строит поисковое выражение для SQLite FTS3/FTS4: "(w1* OR w1) & (w2* OR w2)".
[[nodiscard]] std::string parse_query_sqlite(std::string_view search_term);

// Строит экранированное поисковое выражение для SQLite FTS5: '("w1"* OR "w1") AND ...'.
[[nodiscard]] std::string parse_query_sqlite_fts5(std::string_view search_term);

// Строит тройку выражений tsquery (full, exact, prefix) для PostgreSQL (до 10 слов).
[[nodiscard]] PostgresSearchQueries parse_query_postgres(
    std::string_view search_term);

// ============================================================================
// Структуры данных каталога пользователей
// ============================================================================

// Запись профиля пользователя для вставки в каталог (_UserDirProfile).
// Поля display_name и avatar_url очищаются через non_null_str_or_none.
struct UserDirProfile {
  std::string user_id;
  std::optional<std::string> display_name;
  std::optional<std::string> avatar_url;

  // Создаёт профиль с валидацией отсутствия NUL-байтов (non_null_str_or_none).
  [[nodiscard]] static UserDirProfile make(
      std::string user_id_in,
      const std::optional<std::string>& display_name_in = std::nullopt,
      const std::optional<std::string>& avatar_url_in = std::nullopt);

  [[nodiscard]] static UserDirProfile make_from_json(
      std::string user_id_in,
      const pcp::Json& display_name_json,
      const pcp::Json& avatar_url_json);

  [[nodiscard]] bool operator==(const UserDirProfile&) const = default;
};

// Запись удалённого пользователя с устаревшим профилем для повторного обновления.
struct RemoteUserToRefresh {
  std::string user_id;
  int64_t retry_counter = 0;
  int64_t next_try_at_ts = 0;

  [[nodiscard]] bool operator==(const RemoteUserToRefresh&) const = default;
};

// Результат поиска в каталоге пользователей (перевод SearchResult TypedDict).
struct SearchResult {
  bool limited = false;
  std::vector<pcp::types::UserProfile> results;

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const SearchResult&) const = default;
};

// ============================================================================
// UserDirectoryBackgroundUpdateStore (synapse/storage/databases/main/user_directory.py)
// ============================================================================

class UserDirectoryBackgroundUpdateStore : public virtual SQLBaseStore {
 public:
  // Максимальный размер пакета пар перед записью в users_who_share_private_rooms.
  static constexpr std::size_t SHARE_PRIVATE_WORKING_SET = 500;

  UserDirectoryBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      std::vector<config::ApplicationService> app_services = {});

  UserDirectoryBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      std::vector<config::ApplicationService> app_services = {});

  ~UserDirectoryBackgroundUpdateStore() override = default;

  // Регистрирует все 4 обработчика фоновой перестройки каталога пользователей.
  void register_background_updates(BackgroundUpdater& updates);
  void set_background_updater(std::shared_ptr<BackgroundUpdater> updates);

  // Обновляет список сервисов приложений, чьи пользователи исключаются из каталога.
  void set_app_services(std::vector<config::ApplicationService> app_services);

  // --- Фоновые обработчики перестройки каталога пользователей ---

  int64_t populate_user_directory_createtables(const pcp::Json& progress,
                                               int64_t batch_size);

  int64_t populate_user_directory_cleanup(const pcp::Json& progress,
                                          int64_t batch_size);

  int64_t populate_user_directory_process_rooms(pcp::Json progress,
                                                int64_t batch_size);

  int64_t populate_user_directory_process_users(pcp::Json progress,
                                                int64_t batch_size);

  // --- Правила фильтрации пользователей и комнат ---

  // Проверяет, должен ли локальный пользователь отображаться в каталоге пользователей.
  [[nodiscard]] bool should_include_local_user_in_dir(const std::string& user);

  // Пакетная транзакционная версия should_include_local_user_in_dir.
  [[nodiscard]] std::vector<std::string> filter_local_users_for_dir_txn(
      LoggingTransaction& txn, const std::vector<std::string>& users);

  // Проверяет, является ли комната world_readable или публично доступной для входа.
  [[nodiscard]] bool is_room_world_readable_or_publicly_joinable(
      const std::string& room_id);

  // --- Отслеживание устаревших профилей удалённых пользователей ---

  void set_remote_user_profile_in_user_dir_stale(const std::string& user_id,
                                                 int64_t next_try_at_ms,
                                                 int64_t retry_counter);

  void clear_remote_user_profile_in_user_dir_stale(const std::string& user_id);

  [[nodiscard]] std::vector<std::string>
  get_remote_servers_with_profiles_to_refresh(int64_t now_ts, int64_t limit);

  [[nodiscard]] std::vector<RemoteUserToRefresh>
  get_remote_users_to_refresh_on_server(const std::string& server_name,
                                        int64_t now_ts,
                                        int64_t limit);

  // --- Запись и обновление индекса каталога пользователей ---

  // Добавляет или обновляет профиль пользователя в user_directory и user_directory_search.
  // Для удалённого пользователя снимает отметку устаревшего профиля.
  void update_profile_in_user_dir(
      const std::string& user_id,
      const std::optional<std::string>& display_name,
      const std::optional<std::string>& avatar_url);

  // Пакетное транзакционное обновление профилей и поискового индекса (FTS / tsvector).
  void update_profiles_in_user_dir_txn(
      LoggingTransaction& txn, const std::vector<UserDirProfile>& profiles);

  // Регистрирует пары пользователей (local_user_id, other_user_id), делящих приватную комнату.
  void add_users_who_share_private_room(
      const std::string& room_id,
      const std::vector<std::pair<std::string, std::string>>& user_id_tuples);

  void add_users_who_share_private_room(
      const std::string& room_id,
      const std::set<std::pair<std::string, std::string>>& user_id_tuples);

  // Регистрирует пользователей, состоящих в публичной комнате.
  void add_users_in_public_rooms(const std::string& room_id,
                                 const std::vector<std::string>& user_ids);

  void add_users_in_public_rooms(const std::string& room_id,
                                 const std::set<std::string>& user_ids);

  // Полностью очищает все 4 таблицы каталога пользователей.
  void delete_all_from_user_dir();

  // Возвращает (display_name, avatar_url) пользователя в каталоге, или nullopt если неизвестен.
  [[nodiscard]] std::optional<
      std::pair<std::optional<std::string>, std::optional<std::string>>>
  get_user_in_directory(const std::string& user_id);

  // Обновляет сохранённую позицию потока каталога пользователей.
  void update_user_directory_stream_pos(std::optional<int64_t> stream_id);

 protected:
  // Проверяет принадлежность user_id текущему хоумсерверу.
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;

  // Виртуальные межмодульные хуки (с полноценной SQL-реализацией по умолчанию;
  // могут переопределяться в составном DataStore для использования общих кэшей).
  [[nodiscard]] virtual int64_t get_max_stream_id_in_current_state_deltas();
  [[nodiscard]] virtual bool is_host_joined(const std::string& room_id,
                                            const std::string& host);
  [[nodiscard]] virtual std::map<std::string, ProfileInfo>
  get_users_in_room_with_profiles(const std::string& room_id);
  [[nodiscard]] virtual bool is_app_service_user_excluded(
      const std::string& user_id) const;
  [[nodiscard]] virtual bool is_support_user(const std::string& user_id);
  [[nodiscard]] virtual bool get_user_deactivated_status(
      const std::string& user_id);
  [[nodiscard]] virtual pcp::types::StateMap<std::string>
  get_partial_filtered_current_state_ids(
      const std::string& room_id, const pcp::types::StateFilter& state_filter);
  [[nodiscard]] virtual std::optional<pcp::Json> get_event_content_for_user_dir(
      const std::string& event_id);

  std::shared_ptr<BackgroundUpdater> updates_;
  mutable std::mutex app_services_mutex_;
  std::vector<config::ApplicationService> app_services_;
};

// ============================================================================
// UserDirectoryStore — поиск и поддержка каталога пользователей
// ============================================================================

class UserDirectoryStore : public UserDirectoryBackgroundUpdateStore {
 public:
  UserDirectoryStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      std::vector<config::ApplicationService> app_services = {});

  UserDirectoryStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      std::vector<config::ApplicationService> app_services = {});

  ~UserDirectoryStore() override = default;

  // Удаляет пользователя из всех таблиц каталога пользователей.
  void remove_from_user_dir(const std::string& user_id);

  // Возвращает множество пользователей, находящихся в каталоге благодаря комнате room_id.
  [[nodiscard]] std::set<std::string> get_users_in_dir_due_to_room(
      const std::string& room_id);

  // Удаляет записи об участии пользователя в публичной/приватной комнате каталога.
  void remove_user_who_share_room(const std::string& user_id,
                                  const std::string& room_id);

  // Возвращает список комнат каталога, в которых числится локальный пользователь.
  [[nodiscard]] std::vector<std::string> get_user_dir_rooms_user_is_in(
      const std::string& user_id);

  // Возвращает текущую позицию потока каталога пользователей (или nullopt).
  [[nodiscard]] std::optional<int64_t> get_user_directory_stream_pos();

  // Выполняет полнотекстовый поиск пользователей в каталоге с поддержкой
  // PostgreSQL tsvector/ts_rank_cd и SQLite FTS4/FTS5 (rank(matchinfo) / bm25).
  [[nodiscard]] SearchResult search_user_dir(const std::string& user_id,
                                             const std::string& search_term,
                                             int64_t limit,
                                             bool show_locked_users = false);

 private:
  // Определяет на SQLite, создана ли таблица user_directory_search как FTS5 (иначе FTS4).
  [[nodiscard]] bool is_sqlite_fts5_table();

  bool prefer_local_users_in_search_ = false;
  bool search_all_users_ = false;
  bool exclude_remote_users_ = false;

  mutable std::mutex fts_detect_mutex_;
  std::optional<bool> sqlite_is_fts5_;
};

// ============================================================================
// UserErasureWorkerStore и UserErasureStore
// (перевод synapse/storage/databases/main/user_erasure_store.py)
// ============================================================================

class UserErasureWorkerStore : public virtual SQLBaseStore {
 public:
  UserErasureWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  UserErasureWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~UserErasureWorkerStore() override = default;

  // Проверяет, запросил ли пользователь стирание истории сообщений (с кэшированием).
  [[nodiscard]] bool is_user_erased(const std::string& user_id);

  // Пакетная проверка статуса стирания списка пользователей (аналог @cachedList).
  [[nodiscard]] std::map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids);

  [[nodiscard]] std::map<std::string, bool> are_users_erased(
      const std::set<std::string>& user_ids);

  // Помечает пользователя как запросившего стирание истории (идемпотентно).
  void mark_user_erased(const std::string& user_id);

  // Снимает отметку стирания истории пользователя (идемпотентно).
  void mark_user_not_erased(const std::string& user_id);

 protected:
  // Инвалидирует локальный кэш и публикует событие инвалидации после коммита транзакции.
  virtual void invalidate_cache_and_stream_txn(LoggingTransaction& txn,
                                               std::string cache_name,
                                               CacheKey keys);

  pcp::util::caches::LruCache<std::string, bool> is_user_erased_cache_;

 private:
  void register_erasure_caches();
};

class UserErasureStore : public UserErasureWorkerStore {
 public:
  UserErasureStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  UserErasureStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~UserErasureStore() override = default;
};

}  // namespace pcp::storage::main
