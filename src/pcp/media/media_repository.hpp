#pragma once

// Репозиторий медиафайлов, HTML/OpenGraph-парсер предпросмотра ссылок,
// провайдер oEmbed, UrlPreviewer с защитой от SSRF и HTTP-ресурсы
// MediaRepositoryResource PCP Server.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/media/preview_html.py
// - synapse/media/oembed.py
// - synapse/media/url_previewer.py
// - synapse/media/media_repository.py
// - synapse/rest/media/{media_repository_resource,create_resource,upload_resource,
//   download_resource,thumbnail_resource,preview_url_resource,config_resource}.py

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/repository.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/matrixfederationclient.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/media/media_storage.hpp"
#include "pcp/media/thumbnailer.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/media_repository.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <istream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <regex>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::media {

// ============================================================================
// Часть 1: Разбор HTML и извлечение Open Graph (synapse/media/preview_html.py)
// ============================================================================

// ARIA-роли элементов, игнорируемых при извлечении текстового описания страницы.
inline constexpr std::array<std::string_view, 4> ARIA_ROLES_TO_IGNORE = {
    "directory",
    "menu",
    "menubar",
    "toolbar",
};

// HTML-теги, содержимое которых пропускается при генерации текстового описания.
inline constexpr std::array<std::string_view, 14> HTML_TAGS_TO_REMOVE = {
    "head",
    "header",
    "nav",
    "aside",
    "footer",
    "script",
    "noscript",
    "style",
    "svg",
    "iframe",
    "video",
    "canvas",
    "img",
    "picture",
};

// Узел разобранного HTML-дерева (документ, элемент, текст или комментарий).
struct HtmlNode {
  enum class Type : std::uint8_t {
    Document = 0,
    Element,
    Text,
    Comment,
  };

  Type type = Type::Document;
  // Имя тега в нижнем регистре (для Type::Element).
  std::string name;
  // Атрибуты элемента (ключи в нижнем регистре, значения с декодированными HTML-сущностями).
  std::map<std::string, std::string> attrs;
  // Текстовое содержимое (для Type::Text / Type::Comment).
  std::string text;
  // Дочерние узлы в порядке следования в документе.
  std::vector<std::shared_ptr<HtmlNode>> children;

  [[nodiscard]] bool is_document() const noexcept { return type == Type::Document; }
  [[nodiscard]] bool is_element() const noexcept { return type == Type::Element; }
  [[nodiscard]] bool is_text() const noexcept { return type == Type::Text; }
  [[nodiscard]] bool is_comment() const noexcept { return type == Type::Comment; }

  [[nodiscard]] bool has_attr(std::string_view attr_name) const;
  [[nodiscard]] std::optional<std::string> get_attr(std::string_view attr_name) const;

  // Возвращает текст элемента по семантике BeautifulSoup Tag.string
  // (один текстовый потомок либо единственная цепочка вложенных элементов с текстом).
  [[nodiscard]] std::optional<std::string> direct_string() const;

  // Поиск первого элемента (или всех элементов) в глубину с заданным предикатом.
  [[nodiscard]] std::shared_ptr<const HtmlNode> find(
      const std::function<bool(const HtmlNode&)>& predicate) const;

  [[nodiscard]] std::vector<std::shared_ptr<const HtmlNode>> find_all(
      const std::function<bool(const HtmlNode&)>& predicate,
      std::size_t limit = 0) const;
};

// Декодирует HTML5-сущности (именованные, десятичные &#...; и шестнадцатеричные &#x...;).
[[nodiscard]] std::string html_unescape(std::string_view input);

// Декодирует байты HTML (с определением BOM / <meta charset> -> UTF-8) и строит DOM-дерево.
// Возвращает nullptr, если тело пусто или документ не содержит узлов.
[[nodiscard]] std::shared_ptr<HtmlNode> decode_body(
    std::string_view body, std::string_view uri = "");

// Возвращает строковое значение атрибута элемента (пустую строку при отсутствии).
[[nodiscard]] std::string get_attribute(const HtmlNode& tag,
                                        std::string_view attribute_name);

// Разбирает значение атрибута как число с плавающей точкой (или 0.0 при ошибке).
[[nodiscard]] double get_float_attribute(const HtmlNode& tag,
                                         std::string_view attribute_name) noexcept;

// Отображает имя Twitter Card мета-тега в соответствующее свойство Open Graph
// (возвращает std::nullopt для игнорируемых twitter:card и twitter:creator).
[[nodiscard]] std::optional<std::string> map_twitter_to_open_graph(
    std::string_view key);

// Извлекает метаданные Open Graph (og:*, article:*, profile:*, twitter:* + фоллбэки
// заголовка, изображения и описания) из разобранного HTML-документа.
[[nodiscard]] pcp::Json parse_html_to_open_graph(const HtmlNode& soup);

// Перегрузка для прямого разбора сырого HTML-документа в Open Graph JSON.
[[nodiscard]] pcp::Json parse_html_to_open_graph(std::string_view html_body,
                                                 std::string_view uri = "");

// Извлекает текстовое описание из видимой части HTML-документа (игнорируя служебные теги и ARIA-роли).
[[nodiscard]] std::optional<std::string> parse_html_description(const HtmlNode& soup);

// Формирует краткое текстовое описание из последовательности абзацев с учётом границ слов
// и Unicode-символов (перевод summarize_paragraphs из preview_html.py).
[[nodiscard]] std::optional<std::string> summarize_paragraphs(
    const std::vector<std::string>& text_nodes,
    std::size_t min_size = 200,
    std::size_t max_size = 500);

// ============================================================================
// Часть 2: Провайдер oEmbed (synapse/media/oembed.py)
// ============================================================================

// Результат разбора ответа oEmbed (перевод OEmbedResult).
struct OEmbedResult {
  // Преобразованные в Open Graph метаданные.
  pcp::Json open_graph_result = pcp::Json::object();
  // Имя автора (author_name), если присутствует в ответе oEmbed.
  std::optional<std::string> author_name;
  // Время кэширования в миллисекундах (cache_age * 1000), если задано корректно.
  std::optional<std::int64_t> cache_age;

  [[nodiscard]] bool operator==(const OEmbedResult&) const = default;
};

// Дополняет open_graph_response изображением, видео и текстовым описанием из HTML-фрагмента oEmbed.
void calc_description_and_urls(pcp::Json& open_graph_response,
                               std::string_view html_body,
                               std::string_view url);

// Помощник обнаружения и разбора oEmbed JSON API (перевод OEmbedProvider).
class OEmbedProvider {
 public:
  explicit OEmbedProvider(const pcp::config::OembedConfig& config);
  explicit OEmbedProvider(const pcp::config::HomeServerConfig& config);

  // Проверяет, соответствует ли URL известному шаблону oEmbed-провайдера.
  // Возвращает URL oEmbed-запроса (format=json) либо std::nullopt.
  [[nodiscard]] std::optional<std::string> get_oembed_url(
      std::string_view url) const;

  // Ищет ссылку <link rel="alternate|alternative" type="application/json+oembed" href="..."> в HTML.
  [[nodiscard]] std::optional<std::string> autodiscover_from_html(
      const HtmlNode& soup) const;

  // Разбирает UTF-8 JSON ответ oEmbed в OEmbedResult (Open Graph + author_name + cache_age).
  [[nodiscard]] OEmbedResult parse_oembed_response(
      std::string_view url, std::string_view raw_body) const;

 private:
  struct PatternEntry {
    std::regex pattern;
    std::string api_endpoint;
  };

  std::vector<PatternEntry> oembed_patterns_;
};

// ============================================================================
// Часть 3: Предпросмотр URL с защитой от SSRF и кэшем (synapse/media/url_previewer.py)
// ============================================================================

inline constexpr std::size_t OG_TAG_NAME_MAXLEN = 50;
inline constexpr std::size_t OG_TAG_VALUE_MAXLEN = 1000;

inline constexpr std::int64_t ONE_HOUR_MS = 60LL * 60 * 1000;
inline constexpr std::int64_t ONE_DAY_MS = 24LL * ONE_HOUR_MS;
inline constexpr std::int64_t IMAGE_CACHE_EXPIRY_MS = 2LL * ONE_DAY_MS;

// Результат скачивания URL или разбора data: URL (перевод DownloadResult).
struct DownloadResult {
  std::int64_t length = 0;
  std::string uri;
  int response_code = 0;
  std::string media_type;
  std::optional<std::string> download_name;
  std::int64_t expires = ONE_HOUR_MS;
  std::optional<std::string> etag;

  [[nodiscard]] bool operator==(const DownloadResult&) const = default;
};

// Метаданные загруженного для предпросмотра ресурса (перевод MediaInfo из url_previewer.py).
struct UrlPreviewMediaInfo {
  std::string media_type;
  std::int64_t media_length = 0;
  std::optional<std::string> download_name;
  std::int64_t created_ts_ms = 0;
  std::string filesystem_id;
  std::string filename;
  std::string uri;
  int response_code = 0;
  std::int64_t expires = ONE_HOUR_MS;
  std::optional<std::string> etag;

  [[nodiscard]] bool operator==(const UrlPreviewMediaInfo&) const = default;
};

// Предикаты поддерживаемых Content-Type для предпросмотра URL.
[[nodiscard]] bool is_media_content_type(std::string_view content_type) noexcept;
[[nodiscard]] bool is_html_content_type(std::string_view content_type) noexcept;
[[nodiscard]] bool is_json_content_type(std::string_view content_type) noexcept;
[[nodiscard]] bool is_previewable_content_type(std::string_view content_type) noexcept;

// Разбирает RFC 2397 data: URL и записывает декодированные байты в output_stream
// с соблюдением максимального размера max_size.
[[nodiscard]] DownloadResult parse_data_url(
    std::string_view url,
    std::ostream& output_stream,
    std::size_t max_size = 10ULL * 1024 * 1024);

class MediaRepository;

// Генератор Open Graph предпросмотров URL с защитой от SSRF, кэшированием
// (в памяти и в БД), поддержкой oEmbed, карантином по SHA-256 и очисткой кэша.
class UrlPreviewer {
 public:
  UrlPreviewer(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::storage::main::MediaRepositoryStore> store,
      MediaRepository& media_repo,
      MediaStorage& media_storage,
      std::shared_ptr<pcp::http::BaseHttpClient> http_client_override = nullptr,
      bool start_background_jobs = true);

  ~UrlPreviewer();

  UrlPreviewer(const UrlPreviewer&) = delete;
  UrlPreviewer& operator=(const UrlPreviewer&) = delete;

  // Останавливает фоновую задачу очистки кэша URL-предпросмотров.
  void shutdown();

  // Проверяет, заблокирован ли URL правилами url_preview_url_blacklist.
  [[nodiscard]] bool is_url_blocked(std::string_view url) const;

  // Выполняет предпросмотр URL (с дедупликацией конкурентных запросов через ObservableDeferred)
  // и возвращает JSON-строку Open Graph в UTF-8.
  [[nodiscard]] std::string preview(const std::string& url,
                                    const pcp::types::UserID& user,
                                    std::int64_t ts);

  // Удаляет просроченные записи кэша URL и устаревшие кэшированные изображения и миниатюры.
  void expire_url_cache_data();

  [[nodiscard]] const OEmbedProvider& oembed_provider() const noexcept {
    return oembed_;
  }

 private:
  [[nodiscard]] std::string do_preview(const std::string& url,
                                       const pcp::types::UserID& user,
                                       std::int64_t ts);

  [[nodiscard]] DownloadResult download_url(const std::string& url,
                                            std::ostream& output_stream);

  [[nodiscard]] UrlPreviewMediaInfo handle_url(const std::string& url,
                                               const pcp::types::UserID& user,
                                               bool allow_data_urls = false);

  void delete_url_cache_file(const std::string& file_id) const;

  void precache_image_url(const pcp::types::UserID& user,
                          const UrlPreviewMediaInfo& media_info,
                          pcp::Json& og);

  [[nodiscard]] std::tuple<pcp::Json, std::optional<std::string>, std::int64_t>
  handle_oembed_response(const std::string& url,
                         const UrlPreviewMediaInfo& media_info,
                         std::int64_t expiration_ms) const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::MediaRepositoryStore> store_;
  MediaRepository* media_repo_ = nullptr;
  MediaStorage* media_storage_ = nullptr;
  MediaFilePaths filepaths_;
  std::string server_name_;
  std::string primary_base_path_;
  std::int64_t max_spider_size_ = 10LL * 1024 * 1024;
  std::shared_ptr<pcp::http::BaseHttpClient> client_;
  OEmbedProvider oembed_;
  bool worker_run_media_background_jobs_ = true;
  std::vector<pcp::Json> url_preview_url_blocklist_;
  std::vector<std::string> url_preview_accept_language_;

  using PreviewDeferredPtr =
      std::shared_ptr<pcp::util::ObservableDeferred<std::string>>;
  mutable std::mutex cache_mutex_;
  pcp::util::caches::ExpiringCache<std::string, PreviewDeferredPtr> cache_;

  std::shared_ptr<pcp::util::LoopingCall> expire_loop_;
  std::atomic<bool> shutdown_called_{false};
};

// ============================================================================
// Часть 4: MediaRepository (перевод synapse/media/media_repository.py)
// ============================================================================

// Периодичность обновления last_access_ts (1 минута) и правил хранения медиа (1 час).
inline constexpr std::int64_t UPDATE_RECENTLY_ACCESSED_TS_SEC = 60;
inline constexpr std::int64_t MEDIA_RETENTION_CHECK_PERIOD_SEC = 3600;

// Интерфейс колбэков модулей расширения для медиа-репозитория
// (перевод MediaRepositoryModuleApiCallbacks).
class MediaRepositoryModuleCallbacks {
 public:
  virtual ~MediaRepositoryModuleCallbacks() = default;

  // Возвращает индивидуальные лимиты загрузки медиа для пользователя,
  // либо std::nullopt для использования глобальных лимитов из конфигурации.
  [[nodiscard]] virtual std::optional<std::vector<pcp::config::MediaUploadLimit>>
  get_media_upload_limits_for_user(const std::string& user_id) {
    (void)user_id;
    return std::nullopt;
  }

  // Уведомляет модули о превышении лимита загрузки медиафайлов пользователем.
  virtual void on_media_upload_limit_exceeded(
      const std::string& user_id,
      const pcp::config::MediaUploadLimit& limit,
      std::int64_t sent_bytes,
      std::int64_t attempted_bytes) {
    (void)user_id;
    (void)limit;
    (void)sent_bytes;
    (void)attempted_bytes;
  }

  // Проверяет, разрешено ли пользователю загрузить медиафайл указанного размера.
  [[nodiscard]] virtual bool is_user_allowed_to_upload_media_of_size(
      const std::string& user_id, std::int64_t content_length) {
    (void)user_id;
    (void)content_length;
    return true;
  }

  // Возвращает индивидуальный ответ /_matrix/media/v3/config для пользователя (или nullopt).
  [[nodiscard]] virtual std::optional<pcp::Json> get_media_config_for_user(
      const std::string& user_id) {
    (void)user_id;
    return std::nullopt;
  }
};

// Параметры инициализации MediaRepository (композиция без зависимости от несуществующего HomeServer).
struct MediaRepositoryOptions {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  // Можно передать целиком DataStore (автоматически заполнит store, room_store, lock_store)
  // либо отдельные хранилища по отдельности.
  std::shared_ptr<pcp::storage::main::DataStore> datastore;
  std::shared_ptr<pcp::storage::main::MediaRepositoryStore> store;
  std::shared_ptr<pcp::storage::main::RoomWorkerStore> room_store;
  std::shared_ptr<pcp::storage::main::LockStore> lock_store;
  pcp::api::RatelimitStoreInterface* ratelimit_store = nullptr;
  pcp::api::BaseAuth* auth = nullptr;
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> federation_client;
  std::shared_ptr<MediaSpamCheckerInterface> spam_checker;
  std::shared_ptr<MediaRepositoryModuleCallbacks> module_callbacks;
  std::vector<std::shared_ptr<StorageProvider>> extra_storage_providers;
  std::shared_ptr<pcp::http::BaseHttpClient> url_preview_http_client;
  bool start_background_jobs = true;
};

// Размеры исходного изображения, возвращаемые generate_thumbnails.
struct ImageDimensions {
  std::int64_t width = 0;
  std::int64_t height = 0;

  [[nodiscard]] bool operator==(const ImageDimensions&) const = default;
};

// Главный класс репозитория медиафайлов Matrix Synapse (перевод MediaRepository).
class MediaRepository {
 public:
  explicit MediaRepository(MediaRepositoryOptions options);
  ~MediaRepository();

  MediaRepository(const MediaRepository&) = delete;
  MediaRepository& operator=(const MediaRepository&) = delete;

  // Останавливает все периодические фоновые задачи репозитория и UrlPreviewer.
  void shutdown();

  // --- Учёт недавнего доступа ---
  void mark_recently_accessed(const std::optional<std::string>& server_name,
                              const std::string& media_id);
  void update_recently_accessed();

  // --- Резервирование и загрузка медиафайлов (MSC2246 и синхронная загрузка) ---

  // Создаёт локальный media_id для отложенной загрузки; возвращает (mxc_uri, expires_at_ms).
  [[nodiscard]] std::pair<std::string, std::int64_t> create_media_id(
      const pcp::types::UserID& auth_user);

  // Проверяет, достиг ли пользователь лимита ожидающих загрузок;
  // возвращает (reached_limit, first_expiration_ts_ms).
  [[nodiscard]] std::pair<bool, std::int64_t> reached_pending_media_limit(
      const pcp::types::UserID& auth_user);

  // Проверяет, что media_id существует, принадлежит auth_user, пуст и не истёк.
  void verify_can_upload(const std::string& media_id,
                         const pcp::types::UserID& auth_user);

  // Создаёт новый медиафайл или заполняет предварительно зарезервированный media_id.
  // Возвращает MXC URI "mxc://<server_name>/<media_id>".
  [[nodiscard]] std::string create_or_update_content(
      const std::string& media_type,
      const std::optional<std::string>& upload_name,
      std::istream& content,
      std::int64_t content_length,
      const pcp::types::UserID& auth_user,
      const std::optional<std::string>& media_id = std::nullopt);

  // Удобная обёртка синхронной загрузки нового медиафайла (media_id генерируется автоматически).
  [[nodiscard]] std::string create_content(
      const std::string& media_type,
      const std::optional<std::string>& upload_name,
      std::istream& content,
      std::int64_t content_length,
      const pcp::types::UserID& auth_user);

  // Выполняет защищённую блокировкой асинхронную загрузку в зарезервированный media_id (MSC2246).
  void create_content_async_upload(
      const std::string& server_name,
      const std::string& media_id,
      const std::string& media_type,
      const std::optional<std::string>& upload_name,
      std::istream& content,
      std::int64_t content_length,
      const pcp::types::UserID& auth_user);

  // --- Получение локальных и удалённых медиафайлов и миниатюр ---

  void respond_not_yet_uploaded(pcp::http::SynapseRequest& request) const;

  [[nodiscard]] std::optional<pcp::storage::main::RemoteMedia>
  get_cached_remote_media_info(const std::string& origin,
                               const std::string& media_id);

  [[nodiscard]] std::optional<pcp::storage::main::LocalMedia> get_local_media_info(
      pcp::http::SynapseRequest& request,
      const std::string& media_id,
      std::int64_t max_timeout_ms,
      bool bypass_quarantine = false);

  void get_local_media(
      pcp::http::SynapseRequest& request,
      const std::string& media_id,
      const std::optional<std::string>& name,
      std::int64_t max_timeout_ms,
      bool allow_authenticated = true,
      bool federation = false,
      bool bypass_quarantine = false);

  void get_remote_media(
      pcp::http::SynapseRequest& request,
      const std::string& server_name,
      const std::string& media_id,
      const std::optional<std::string>& name,
      std::int64_t max_timeout_ms,
      const std::string& ip_address,
      bool use_federation_endpoint,
      bool allow_authenticated = true,
      bool bypass_quarantine = false);

  [[nodiscard]] std::optional<pcp::storage::main::RemoteMedia>
  get_remote_media_info(
      const std::string& server_name,
      const std::string& media_id,
      std::int64_t max_timeout_ms,
      const std::string& ip_address,
      bool use_federation,
      bool allow_authenticated);

  // Высокоуровневая отдача миниатюры (маршрутизирует local/remote и dynamic/static).
  void get_thumbnail(
      pcp::http::SynapseRequest& request,
      const std::string& server_name,
      const std::string& media_id,
      std::int64_t width,
      std::int64_t height,
      const std::string& method,
      const std::string& m_type,
      std::int64_t max_timeout_ms,
      const std::string& ip_address,
      bool use_federation = false,
      bool allow_authenticated = true,
      bool animated = false);

  // --- Генерация миниатюр ---

  [[nodiscard]] std::optional<std::pair<std::string, FileInfo>>
  generate_local_exact_thumbnail(
      const std::string& media_id,
      std::int64_t t_width,
      std::int64_t t_height,
      const std::string& t_method,
      const std::string& t_type,
      bool url_cache,
      bool animated = false);

  [[nodiscard]] std::optional<std::string> generate_remote_exact_thumbnail(
      const std::string& server_name,
      const std::string& file_id,
      const std::string& media_id,
      std::int64_t t_width,
      std::int64_t t_height,
      const std::string& t_method,
      const std::string& t_type,
      bool animated = false);

  [[nodiscard]] std::optional<ImageDimensions> generate_thumbnails(
      const std::optional<std::string>& server_name,
      const std::string& media_id,
      const std::string& file_id,
      const std::string& media_type,
      bool url_cache = false);

  // --- Политики хранения, очистка кэша и карантин медиа ---

  void apply_media_retention_rules();

  // Удаляет устаревший кэш удалённых медиафайлов (возвращает {"deleted": N}).
  [[nodiscard]] pcp::Json delete_old_remote_media(std::int64_t before_ts);

  // Псевдоним для административной очистки кэша удалённых медиа (purge_media_cache).
  [[nodiscard]] pcp::Json purge_media_cache(std::int64_t before_ts);

  // Удаляет указанные локальные медиафайлы, их миниатюры и записи URL-кэша.
  // Возвращает (список удалённых media_id, общее количество).
  [[nodiscard]] std::pair<std::vector<std::string>, std::size_t>
  delete_local_media_ids(const std::vector<std::string>& media_ids);

  // Удаляет локальные медиафайлы по сроку и размеру.
  [[nodiscard]] std::pair<std::vector<std::string>, std::size_t>
  delete_old_local_media(std::int64_t before_ts,
                         std::int64_t size_gt = 0,
                         bool keep_profiles = true,
                         bool delete_quarantined_media = false,
                         bool delete_protected_media = false);

  // Помещает медиафайл в карантин (или снимает карантин, если quarantined_by == nullopt).
  // Возвращает количество обновлённых записей.
  std::int64_t quarantine_media(
      const std::string& server_name,
      const std::string& media_id,
      const std::optional<std::string>& quarantined_by);

  // Помещает в карантин все медиафайлы, упомянутые в комнате.
  std::int64_t quarantine_media_in_room(const std::string& room_id,
                                        const std::string& quarantined_by);

  // Помещает в карантин все локальные медиафайлы пользователя.
  std::int64_t quarantine_media_by_user(const std::string& user_id,
                                        const std::string& quarantined_by);

  // Помечает локальный медиафайл защищённым от карантина (safe_from_quarantine).
  void mark_local_media_as_safe(const std::string& media_id, bool safe = true);

  // --- Геттеры состояния и дочерних компонентов ---

  [[nodiscard]] const pcp::config::HomeServerConfig& config() const noexcept {
    return *config_;
  }
  [[nodiscard]] pcp::util::Clock& clock() const noexcept { return *clock_; }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] bool is_mine_server_name(std::string_view name) const noexcept {
    return name == server_name_;
  }
  [[nodiscard]] const std::string& primary_base_path() const noexcept {
    return primary_base_path_;
  }
  [[nodiscard]] const MediaFilePaths& filepaths() const noexcept {
    return filepaths_;
  }
  [[nodiscard]] MediaStorage& media_storage() noexcept { return *media_storage_; }
  [[nodiscard]] const MediaStorage& media_storage() const noexcept {
    return *media_storage_;
  }
  [[nodiscard]] ThumbnailProvider& thumbnail_provider() noexcept {
    return *thumbnail_provider_;
  }
  [[nodiscard]] UrlPreviewer* url_previewer() noexcept {
    return url_previewer_.get();
  }
  [[nodiscard]] const UrlPreviewer* url_previewer() const noexcept {
    return url_previewer_.get();
  }
  [[nodiscard]] const std::shared_ptr<pcp::storage::main::MediaRepositoryStore>&
  store() const noexcept {
    return store_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::storage::main::LockStore>&
  lock_store() const noexcept {
    return lock_store_;
  }
  [[nodiscard]] pcp::api::BaseAuth* auth() const noexcept { return auth_; }
  [[nodiscard]] pcp::api::RatelimitStoreInterface* ratelimit_store() const noexcept {
    return ratelimit_store_;
  }
  [[nodiscard]] const std::shared_ptr<MediaRepositoryModuleCallbacks>&
  module_callbacks() const noexcept {
    return module_callbacks_;
  }
  [[nodiscard]] std::int64_t max_upload_size() const noexcept {
    return max_upload_size_;
  }
  [[nodiscard]] bool dynamic_thumbnails() const noexcept {
    return dynamic_thumbnails_;
  }

 private:
  struct PairStringHash {
    std::size_t operator()(
        const std::pair<std::string, std::string>& p) const noexcept {
      const std::size_t h1 = std::hash<std::string>{}(p.first);
      const std::size_t h2 = std::hash<std::string>{}(p.second);
      return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6) + (h1 >> 2));
    }
  };

  [[nodiscard]] std::pair<std::shared_ptr<Responder>, pcp::storage::main::RemoteMedia>
  get_remote_media_impl(
      const std::string& server_name,
      const std::string& media_id,
      std::int64_t max_timeout_ms,
      pcp::api::Ratelimiter& download_ratelimiter,
      const std::string& ip_address,
      bool use_federation_endpoint,
      bool allow_authenticated,
      bool bypass_quarantine = false);

  void store_remote_media_with_cleanup(
      const std::string& server_name,
      const std::string& media_id,
      const std::string& media_type,
      std::int64_t time_now_ms,
      const std::optional<std::string>& upload_name,
      std::int64_t media_length,
      const std::string& filesystem_id,
      const std::string& sha256,
      const std::string& fname);

  [[nodiscard]] pcp::storage::main::RemoteMedia download_remote_file(
      const std::string& server_name,
      const std::string& media_id,
      std::int64_t max_timeout_ms,
      pcp::api::Ratelimiter& download_ratelimiter,
      const std::string& ip_address);

  [[nodiscard]] pcp::storage::main::RemoteMedia federation_download_remote_file(
      const std::string& server_name,
      const std::string& media_id,
      std::int64_t max_timeout_ms,
      pcp::api::Ratelimiter& download_ratelimiter,
      const std::string& ip_address);

  [[nodiscard]] std::vector<pcp::config::ThumbnailRequirement>
  get_thumbnail_requirements(std::string_view media_type) const;

  [[nodiscard]] std::optional<std::vector<std::uint8_t>> generate_single_thumbnail(
      Thumbnailer& thumbnailer,
      std::int64_t t_width,
      std::int64_t t_height,
      std::string_view t_method,
      std::string_view t_type,
      bool animated = false) const;

  void store_thumbnail(
      const std::optional<std::string>& server_name,
      const std::string& media_id,
      const std::string& file_id,
      bool url_cache,
      std::int64_t t_width,
      std::int64_t t_height,
      const std::string& t_method,
      const std::string& t_type,
      std::span<const std::uint8_t> t_bytes);

  [[nodiscard]] std::pair<std::vector<std::string>, std::size_t>
  remove_local_media_from_disk(const std::vector<std::string>& media_ids);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::MediaRepositoryStore> store_;
  std::shared_ptr<pcp::storage::main::RoomWorkerStore> room_store_;
  std::shared_ptr<pcp::storage::main::LockStore> lock_store_;
  pcp::api::RatelimitStoreInterface* ratelimit_store_ = nullptr;
  pcp::api::BaseAuth* auth_ = nullptr;
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> federation_client_;
  std::shared_ptr<MediaRepositoryModuleCallbacks> module_callbacks_;

  std::string server_name_;
  std::int64_t max_upload_size_ = 50LL * 1024 * 1024;
  std::int64_t max_image_pixels_ = 32LL * 1024 * 1024;
  std::int64_t unused_expiration_time_ = 24LL * 60 * 60 * 1000;
  std::int64_t max_pending_media_uploads_ = 5;

  std::string primary_base_path_;
  MediaFilePaths filepaths_;

  bool dynamic_thumbnails_ = false;
  std::map<std::string, std::vector<pcp::config::ThumbnailRequirement>>
      thumbnail_requirements_;

  pcp::util::KeyedLinearizer<std::pair<std::string, std::string>, PairStringHash>
      remote_media_linearizer_;

  mutable std::mutex accessed_mutex_;
  std::set<std::pair<std::string, std::string>> recently_accessed_remotes_;
  std::set<std::string> recently_accessed_locals_;

  std::optional<std::set<std::string>> federation_domain_whitelist_;
  std::vector<std::string> prevent_media_downloads_from_;
  std::vector<pcp::config::MediaUploadLimit> default_media_upload_limits_;

  std::optional<std::int64_t> media_retention_local_media_lifetime_ms_;
  std::optional<std::int64_t> media_retention_remote_media_lifetime_ms_;

  std::unique_ptr<pcp::api::Ratelimiter> download_ratelimiter_;
  std::unique_ptr<MediaStorage> media_storage_;
  std::unique_ptr<ThumbnailProvider> thumbnail_provider_;
  std::unique_ptr<UrlPreviewer> url_previewer_;

  std::shared_ptr<pcp::util::LoopingCall> recently_accessed_loop_;
  std::shared_ptr<pcp::util::LoopingCall> retention_loop_;
  std::atomic<bool> shutdown_called_{false};
};

// ============================================================================
// Часть 5: REST-сервлеты и MediaRepositoryResource (synapse/rest/media/*)
// ============================================================================

// Базовый сервлет загрузки медиа (разбор Content-Length, filename, Content-Type).
class BaseUploadServlet : public pcp::http::RestServlet {
 public:
  explicit BaseUploadServlet(MediaRepository& media_repo);

 protected:
  struct UploadMetadata {
    std::int64_t content_length = 0;
    std::optional<std::string> upload_name;
    std::string media_type;
  };

  [[nodiscard]] UploadMetadata get_file_metadata(
      const pcp::http::SynapseRequest& request,
      const std::string& user_id) const;

  [[nodiscard]] pcp::api::AuthRequester authenticate(
      const pcp::http::SynapseRequest& request) const;

  MediaRepository* media_repo_ = nullptr;
};

// POST /_matrix/media/(r0|v3|v1)/upload
class UploadServlet final : public BaseUploadServlet {
 public:
  explicit UploadServlet(MediaRepository& media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "UploadServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;
};

// PUT /_matrix/media/v3/upload/<server_name>/<media_id> (MSC2246)
class AsyncUploadServlet final : public BaseUploadServlet {
 public:
  explicit AsyncUploadServlet(MediaRepository& media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "AsyncUploadServlet";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"PUT"};
  }

  pcp::http::ServletResult on_PUT(pcp::http::SynapseRequest& request) override;
};

// POST /_matrix/media/v1/create (MSC2246)
class CreateResource final : public pcp::http::RestServlet {
 public:
  explicit CreateResource(MediaRepository& media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "CreateResource";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"POST"};
  }

  pcp::http::ServletResult on_POST(pcp::http::SynapseRequest& request) override;

 private:
  MediaRepository* media_repo_ = nullptr;
  std::unique_ptr<pcp::api::Ratelimiter> create_media_rate_limiter_;
};

// GET /_matrix/media/(r0|v3|v1)/download/<server_name>/<media_id>[/<file_name>]
class DownloadResource final : public pcp::http::RestServlet {
 public:
  explicit DownloadResource(MediaRepository& media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "DownloadResource";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  MediaRepository* media_repo_ = nullptr;
};

// GET /_matrix/media/(r0|v3|v1)/thumbnail/<server_name>/<media_id>
class ThumbnailResource final : public pcp::http::RestServlet {
 public:
  explicit ThumbnailResource(MediaRepository& media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "ThumbnailResource";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  MediaRepository* media_repo_ = nullptr;
};

// GET /_matrix/media/(r0|v3|v1)/preview_url
class PreviewUrlResource final : public pcp::http::RestServlet {
 public:
  explicit PreviewUrlResource(MediaRepository& media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "PreviewUrlResource";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  MediaRepository* media_repo_ = nullptr;
};

// GET /_matrix/media/(r0|v3|v1)/config
class MediaConfigResource final : public pcp::http::RestServlet {
 public:
  explicit MediaConfigResource(MediaRepository& media_repo);

  [[nodiscard]] std::string servlet_name() const override {
    return "MediaConfigResource";
  }
  [[nodiscard]] std::vector<std::string> supported_methods() const override {
    return {"GET"};
  }

  pcp::http::ServletResult on_GET(pcp::http::SynapseRequest& request) override;

 private:
  MediaRepository* media_repo_ = nullptr;
  pcp::Json limits_dict_;
};

// Корневой HTTP-ресурс медиа-репозитория (перевод MediaRepositoryResource).
class MediaRepositoryResource : public pcp::http::JsonResource {
 public:
  explicit MediaRepositoryResource(MediaRepository& media_repo);

  [[nodiscard]] std::string resource_name() const override {
    return "MediaRepositoryResource";
  }

  // Регистрирует все 7 REST-сервлетов медиа на произвольном HttpServer.
  static void register_servlets(pcp::http::HttpServer& http_server,
                                MediaRepository& media_repo);

  [[nodiscard]] MediaRepository& media_repository() noexcept {
    return *media_repo_;
  }

 private:
  MediaRepository* media_repo_ = nullptr;
};

}  // namespace pcp::media
