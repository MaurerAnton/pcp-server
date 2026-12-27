#pragma once

// Конфигурация репозитория медиафайлов и провайдеров oEmbed PCP Server
// (перевод synapse/config/repository.py и synapse/config/oembed.py
// Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/config/base.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <yaml-cpp/yaml.h>

#include <array>
#include <compare>
#include <cstdint>
#include <map>
#include <optional>
#include <regex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::config {

// ============================================================================
// Константы репозитория медиафайлов (synapse/config/repository.py)
// ============================================================================

// Путь статической fallback-страницы превышения лимита загрузок медиа
// (synapse/rest/synapse/client/media_upload_limit_exceeded.py).
inline constexpr std::string_view MEDIA_UPLOAD_LIMIT_EXCEEDED_PATH =
    "/_synapse/client/media_upload_limit_exceeded";

// Шаблон YAML-комментария для размера миниатюры.
inline constexpr std::string_view THUMBNAIL_SIZE_YAML =
    "        #  - width: %(width)i\n"
    "        #    height: %(height)i\n"
    "        #    method: %(method)s\n";

// Предупреждение о том, что url_preview_ip_range_blacklist игнорируется при настроенном прокси.
inline constexpr std::string_view
    URL_PREVIEW_BLACKLIST_IGNORED_BECAUSE_HTTP_PROXY_SET_WARNING =
        "The Synapse config url_preview_ip_range_blacklist will be ignored as an "
        "HTTP(s) proxy is configured.";

// Спецификация одного размера миниатюры из thumbnail_sizes.
struct ThumbnailSizeSpec {
  std::int64_t width = 0;
  std::int64_t height = 0;
  std::string_view method;
};

// Стандартный набор размеров миниатюр (DEFAULT_THUMBNAIL_SIZES из repository.py).
inline constexpr std::array<ThumbnailSizeSpec, 5> DEFAULT_THUMBNAIL_SIZES = {{
    {32, 32, "crop"},
    {96, 96, "crop"},
    {320, 240, "scale"},
    {640, 480, "scale"},
    {800, 600, "scale"},
}};

// Соответствие исходного MIME-типа изображения целевому формату миниатюры
// (THUMBNAIL_SUPPORTED_MEDIA_FORMAT_MAP из repository.py).
// Для GIF выбирается PNG из-за поддержки прозрачности.
inline constexpr std::array<std::pair<std::string_view, std::string_view>, 5>
    THUMBNAIL_SUPPORTED_MEDIA_FORMAT_MAP = {{
        {"image/jpeg", "jpeg"},
        {"image/jpg", "jpeg"},
        {"image/webp", "jpeg"},
        {"image/gif", "png"},
        {"image/png", "png"},
    }};

// ============================================================================
// Модели данных репозитория медиафайлов (synapse/config/repository.py)
// ============================================================================

// Требование к предварительно генерируемой миниатюре (ThumbnailRequirement).
struct ThumbnailRequirement {
  std::int64_t width = 0;
  std::int64_t height = 0;
  std::string method;
  std::string media_type;

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const ThumbnailRequirement&) const = default;
  [[nodiscard]] auto operator<=>(const ThumbnailRequirement&) const = default;
};

// Параметры обёртки внешнего провайдера хранения медиафайлов (MediaStorageProviderConfig).
struct MediaStorageProviderConfig {
  // Сохранять ли вновь загружаемые локальные файлы.
  bool store_local = false;
  // Сохранять ли вновь скачиваемые удалённые файлы.
  bool store_remote = false;
  // Ожидать ли синхронного сохранения локальных загрузок перед ответом.
  bool store_synchronous = false;

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const MediaStorageProviderConfig&) const = default;
};

// Запись о загруженном провайдере хранения медиа и его параметрах.
struct ConfiguredMediaStorageProvider {
  std::string module_name;
  pcp::util::LoadedModule module;
  MediaStorageProviderConfig wrapper_config;
};

// Лимит объёма загружаемых пользователем медиафайлов за период времени (MediaUploadLimit).
struct MediaUploadLimit {
  // Максимальное количество байт за указанный период.
  std::int64_t max_bytes = 0;
  // Длительность периода в миллисекундах.
  std::int64_t time_period_ms = 0;
  // Опциональный URI для поля info_uri ошибки M_USER_LIMIT_EXCEEDED.
  std::optional<std::string> info_uri;
  // Может ли пользователь повысить тариф для увеличения лимита.
  bool can_upgrade = false;

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const MediaUploadLimit&) const = default;
};

// Преобразует список спецификаций миниатюр (width, height, method) в отображение
// MIME-типа исходного изображения на список ThumbnailRequirement.
[[nodiscard]] std::map<std::string, std::vector<ThumbnailRequirement>>
parse_thumbnail_requirements(const YAML::Node& thumbnail_sizes);

[[nodiscard]] std::map<std::string, std::vector<ThumbnailRequirement>>
parse_thumbnail_requirements(const pcp::Json& thumbnail_sizes);

[[nodiscard]] std::map<std::string, std::vector<ThumbnailRequirement>>
default_thumbnail_requirements();

// Конфигурация репозитория медиафайлов (перевод ContentRepositoryConfig).
class ContentRepositoryConfig final : public Config {
 public:
  explicit ContentRepositoryConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "media";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;

  void reset() override;

  // Включены ли предпросмотры URL (экспонируется в /capabilities на всех воркерах).
  bool url_preview_enabled = false;

  // Шаблон fallback-страницы превышения лимита загрузки медиафайлов.
  LoadedTemplate media_upload_limit_exceeded_template;

  // Разрешено ли текущему процессу/воркеру загружать медиа-репозиторий.
  bool can_load_media_repo = true;

  // Имя воркера, выполняющего фоновые задачи медиа-репозитория (очистка кэша URL-превью и т.д.).
  std::optional<std::string> media_instance_running_background_jobs;

  // Ограничения размеров медиафайлов и предпросмотров (байты / пиксели).
  std::int64_t max_upload_size = 50LL * 1024 * 1024;
  std::int64_t max_image_pixels = 32LL * 1024 * 1024;
  std::int64_t max_spider_size = 10LL * 1024 * 1024;

  // Список доменов, с которых запрещено скачивание удалённых медиафайлов.
  std::vector<std::string> prevent_media_downloads_from;

  // Время истечения неиспользованных асинхронных загрузок медиа (MSC2246, мс).
  std::int64_t unused_expiration_time = 24LL * 60 * 60 * 1000;

  // Максимальное количество ожидающих асинхронных загрузок на пользователя.
  std::int64_t max_pending_media_uploads = 5;

  // Абсолютный путь каталога локального хранилища медиафайлов.
  std::string media_store_path;

  // Включено ли локальное хранилище медиафайлов.
  bool enable_local_media_storage = true;

  // Настроенные внешние провайдеры хранения медиафайлов.
  std::vector<ConfiguredMediaStorageProvider> media_storage_providers;

  // Разрешена ли динамическая генерация миниатюр по запросу.
  bool dynamic_thumbnails = false;

  // Карта MIME-тип -> список предварительно генерируемых миниатюр.
  std::map<std::string, std::vector<ThumbnailRequirement>> thumbnail_requirements;

  // Сетевые и URL-фильтры предпросмотра ссылок (заполняются при url_preview_enabled == true).
  IpSet url_preview_ip_range_blocklist;
  IpSet url_preview_ip_range_allowlist;
  std::vector<pcp::Json> url_preview_url_blocklist;
  std::vector<std::string> url_preview_accept_language;

  // Политика хранения локальных и удалённых медиафайлов (в миллисекундах).
  std::optional<std::int64_t> media_retention_local_media_lifetime_ms;
  std::optional<std::int64_t> media_retention_remote_media_lifetime_ms;

  // Включены ли аутентифицированные эндпоинты медиа (MSC3916).
  bool enable_authenticated_media = true;

  // Настроенные лимиты объёма загружаемых медиафайлов.
  std::vector<MediaUploadLimit> media_upload_limits;

  // Абсолютный URI статической fallback-страницы превышения лимита загрузок.
  std::string media_upload_limit_fallback_info_uri;
};

// ============================================================================
// Конфигурация провайдеров oEmbed (synapse/config/oembed.py)
// ============================================================================

// Описание одного API-эндпоинта oEmbed и скомпилированных шаблонов URL.
struct OembedEndpointConfig {
  // HTTP(S)-эндпоинт oEmbed API.
  std::string api_endpoint;
  // Скомпилированные регулярные выражения для сопоставления URL.
  std::vector<std::regex> url_patterns;
  // Исходные строки регулярных выражений (для диагностики и сериализации).
  std::vector<std::string> url_pattern_strings;
  // Опциональный список поддерживаемых форматов ("json", "xml" и т.п.).
  std::optional<std::vector<std::string>> formats;

  // Проверяет, соответствует ли URL хотя бы одному шаблону эндпоинта
  // (сопоставление от начала строки, как re.Pattern.match в Python).
  [[nodiscard]] bool matches_url(std::string_view url) const;
};

// Псевдоним с точным регистром из upstream synapse/config/oembed.py.
using OEmbedEndpointConfig = OembedEndpointConfig;

// JSON Schema для валидации файлов провайдеров oEmbed (_OEMBED_PROVIDER_SCHEMA).
[[nodiscard]] const pcp::Json& oembed_provider_schema();

// Конфигурация oEmbed (перевод OembedConfig из synapse/config/oembed.py).
class OembedConfig final : public Config {
 public:
  explicit OembedConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "oembed";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Преобразует glob-шаблон URL oEmbed в строку регулярного выражения и std::regex.
  [[nodiscard]] static std::pair<std::string, std::regex> glob_to_pattern(
      std::string_view glob,
      const std::vector<std::string>& config_path = {});

  // Валидирует JSON-массив провайдеров oEmbed и разбирает его в список OembedEndpointConfig.
  [[nodiscard]] static std::vector<OembedEndpointConfig> parse_and_validate_provider(
      const pcp::Json& providers,
      const std::vector<std::string>& config_path = {});

  // Список всех загруженных эндпоинтов oEmbed (встроенных и дополнительных).
  std::vector<OembedEndpointConfig> oembed_patterns;

  // Опциональный путь переопределения встроенного providers.json (для тестов и пакетов).
  std::optional<std::string> default_providers_path;
};

}  // namespace pcp::config
