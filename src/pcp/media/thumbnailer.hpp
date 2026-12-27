#pragma once

// Подсистема генерации и выбора миниатюр изображений PCP Server
// (перевод synapse/media/thumbnailer.py Matrix Synapse v1.167.1 в C++23).
//
// Поддерживает:
// - Декодирование и кодирование JPEG (libjpeg при PCP_HAS_JPEG),
//   PNG/APNG (libpng при PCP_HAS_PNG + встроенный zlib fallback),
//   WebP (статический и анимированный RFC 9649 через libwebp при PCP_HAS_WEBP)
//   и GIF87a/GIF89a (встроенный LZW-декодер с поддержкой анимации и прозрачности).
// - Разбор EXIF-ориентации (JPEG APP1, PNG eXIf, WebP EXIF) и транспонирование.
// - Двухпроходный ресемплинг Lanczos-3 с предварительным умножением альфа-канала.
// - Защиту от decompression bomb (max_image_pixels до выделения буферов пикселей).
// - Выбор и генерацию локальных/удалённых миниатюр в ThumbnailProvider.

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/repository.hpp"
#include "pcp/http/site.hpp"
#include "pcp/media/media_storage.hpp"
#include "pcp/storage/databases/main/media_repository.hpp"
#include "pcp/util/clock.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::media {

class MediaRepository;

// ============================================================================
// Константы, форматы и исключения миниатюр (synapse/media/thumbnailer.py)
// ============================================================================

// MIME-тип, используемый для анимированных миниатюр (Matrix Spec v1.19).
inline constexpr std::string_view ANIMATED_THUMBNAIL_TYPE = "image/webp";

// Идентификатор тега EXIF Orientation (IFD0).
inline constexpr std::uint16_t EXIF_ORIENTATION_TAG = 0x0112;

// Качество сжатия JPEG / WebP миниатюр по умолчанию (совпадает с quality=80 в Synapse).
inline constexpr int DEFAULT_THUMBNAIL_QUALITY = 80;

// Длительность кадра анимации по умолчанию (100 мс, как в libwebp и Synapse).
inline constexpr std::uint32_t DEFAULT_ANIMATION_FRAME_DURATION_MS = 100;

// Максимальное число пикселей изображения по умолчанию (32 мегапикселя).
inline constexpr std::int64_t DEFAULT_MAX_IMAGE_PIXELS = 32LL * 1024 * 1024;

// Строгий перечень поддерживаемых входных форматов изображений (PILLOW_FORMATS).
inline constexpr std::array<std::string_view, 4> SUPPORTED_INPUT_FORMATS = {
    "jpeg",
    "png",
    "webp",
    "gif",
};

// Перечень форматов, которые могут быть анимированными (ANIMATED_FORMATS).
// JPEG / MPO намеренно исключён.
inline constexpr std::array<std::string_view, 3> ANIMATED_IMAGE_FORMATS = {
    "GIF",
    "PNG",
    "WEBP",
};

// Идентификатор распознанного входного формата изображения.
enum class ImageFormat : std::uint8_t {
  Unknown = 0,
  Jpeg,
  Png,
  Webp,
  Gif,
};

// Преобразования ориентации изображения по EXIF-тегу 0x0112 (значения 2..8).
enum class TransposeMethod : std::uint8_t {
  None = 0,
  FlipLeftRight = 2,  // Отражение по горизонтали (PIL.Image.FLIP_LEFT_RIGHT)
  Rotate180 = 3,      // Поворот на 180 градусов (PIL.Image.ROTATE_180)
  FlipTopBottom = 4,  // Отражение по вертикали (PIL.Image.FLIP_TOP_BOTTOM)
  Transpose = 5,      // Транспонирование (PIL.Image.TRANSPOSE)
  Rotate270 = 6,      // Поворот на 90° по часовой стрелке (PIL.Image.ROTATE_270)
  Transverse = 7,     // Побочная диагональ (PIL.Image.TRANSVERSE)
  Rotate90 = 8,       // Поворот на 90° против часовой стрелки (PIL.Image.ROTATE_90)
};

// Исключение ошибки создания или декодирования миниатюры (перевод ThumbnailError).
class ThumbnailError : public std::runtime_error {
 public:
  explicit ThumbnailError(const std::string& msg = "Error generating thumbnail")
      : std::runtime_error(msg) {}
};

// Один декодированный RGBA8-кадр изображения (4 байта на пиксель: R, G, B, A).
struct ImageFrame {
  std::int64_t width = 0;
  std::int64_t height = 0;
  // Плоский массив размером width * height * 4 байт (построчно сверху вниз).
  std::vector<std::uint8_t> rgba;
  // Явно заданная длительность кадра в миллисекундах (0 — валидное значение по RFC 9649).
  std::optional<std::uint32_t> duration_ms;

  [[nodiscard]] bool empty() const noexcept {
    return width <= 0 || height <= 0 || rgba.empty();
  }
};

// Преобразует ImageFormat в каноническое строковое имя ("JPEG", "PNG", "WEBP", "GIF").
[[nodiscard]] std::string_view image_format_name(ImageFormat fmt) noexcept;

// Определяет входной формат изображения по магическим байтам заголовка.
[[nodiscard]] ImageFormat detect_image_format(
    std::span<const std::uint8_t> data) noexcept;

// Разбирает EXIF-тег Orientation (0x0112) из сырых данных TIFF/EXIF (с префиксом "Exif\0\0" или без).
[[nodiscard]] std::optional<TransposeMethod> parse_exif_orientation(
    std::span<const std::uint8_t> exif_bytes) noexcept;

// ============================================================================
// Thumbnailer — декодирование, EXIF-поворот, Lanczos-3 ресемплинг и кодирование
// ============================================================================

class Thumbnailer {
 public:
  // Глобальный лимит максимального числа пикселей для защиты от decompression bomb.
  static void set_limits(std::int64_t max_image_pixels) noexcept;
  [[nodiscard]] static std::int64_t get_limits() noexcept;

  // Проверяет, поддерживается ли указанный MIME-тип для выходной миниатюры.
  [[nodiscard]] static bool is_supported_output_type(
      std::string_view output_type) noexcept;

  // Открывает и декодирует изображение с диска (выбрасывает ThumbnailError при сбое
  // или превышении max_image_pixels).
  explicit Thumbnailer(const std::string& input_path);

  // Декодирует изображение непосредственно из буфера байтов в памяти.
  explicit Thumbnailer(std::span<const std::uint8_t> image_bytes);

  ~Thumbnailer() noexcept;

  Thumbnailer(const Thumbnailer&) = delete;
  Thumbnailer& operator=(const Thumbnailer&) = delete;
  Thumbnailer(Thumbnailer&& other) noexcept = default;
  Thumbnailer& operator=(Thumbnailer&& other) noexcept = default;

  // Применяет EXIF-ориентацию (если присутствует), обновляет width/height и очищает EXIF.
  // Возвращает новые размеры изображения (width, height).
  std::pair<std::int64_t, std::int64_t> transpose();

  // Вычисляет наибольшие размеры с сохранением пропорций, вписывающиеся в (max_width, max_height).
  [[nodiscard]] std::pair<std::int64_t, std::int64_t> aspect(
      std::int64_t max_width, std::int64_t max_height) const;

  // Возвращает true, если текущий кадр фактически содержит прозрачные пиксели (alpha < 255).
  [[nodiscard]] bool has_transparency() const noexcept;

  // Возвращает true, если изображение является корректной многокадровой анимацией.
  [[nodiscard]] bool is_animated() const noexcept;

  // Масштабирует изображение до (width, height) и кодирует в output_type.
  // При animated == true и анимированном исходнике кодирует все кадры в animated WebP.
  [[nodiscard]] std::vector<std::uint8_t> scale(
      std::int64_t width,
      std::int64_t height,
      std::string_view output_type,
      bool animated = false);

  // Масштабирует с сохранением пропорций и центрированно обрезает до (width, height).
  [[nodiscard]] std::vector<std::uint8_t> crop(
      std::int64_t width,
      std::int64_t height,
      std::string_view output_type,
      bool animated = false);

  // Освобождает декодированные буферы пикселей (идемпотентно).
  void close() noexcept;

  [[nodiscard]] std::int64_t width() const noexcept { return width_; }
  [[nodiscard]] std::int64_t height() const noexcept { return height_; }
  [[nodiscard]] ImageFormat format() const noexcept { return format_; }
  [[nodiscard]] std::optional<TransposeMethod> transpose_method() const noexcept {
    return transpose_method_;
  }
  [[nodiscard]] std::size_t frame_count() const noexcept { return frames_.size(); }
  [[nodiscard]] std::uint16_t loop_count() const noexcept { return loop_count_; }
  [[nodiscard]] bool is_closed() const noexcept { return closed_; }

  // Низкоуровневые операции ресемплинга и обрезки (открыты для модульных тестов).
  [[nodiscard]] static ImageFrame resize_frame_lanczos(
      const ImageFrame& src,
      std::int64_t dst_width,
      std::int64_t dst_height);

  [[nodiscard]] static ImageFrame crop_frame(
      const ImageFrame& src,
      std::int64_t left,
      std::int64_t top,
      std::int64_t right,
      std::int64_t bottom);

  [[nodiscard]] static ImageFrame transpose_frame(
      const ImageFrame& src, TransposeMethod method);

 private:
  void load_from_bytes(std::span<const std::uint8_t> bytes);
  void ensure_open() const;

  [[nodiscard]] std::vector<std::uint8_t> encode_static_image(
      const ImageFrame& frame, std::string_view output_type) const;

  [[nodiscard]] std::optional<std::vector<std::uint8_t>> encode_animated_from(
      const std::function<ImageFrame(const ImageFrame&)>& transform);

  [[nodiscard]] std::vector<std::uint8_t> encode_animated_webp(
      const std::vector<ImageFrame>& frames,
      const std::vector<std::uint32_t>& durations_ms,
      std::uint16_t loop) const;

  std::int64_t width_ = 0;
  std::int64_t height_ = 0;
  ImageFormat format_ = ImageFormat::Unknown;
  bool has_alpha_channel_ = false;
  std::optional<TransposeMethod> transpose_method_;
  std::uint16_t loop_count_ = 0;
  std::uint32_t default_duration_ms_ = DEFAULT_ANIMATION_FRAME_DURATION_MS;
  std::vector<ImageFrame> frames_;
  bool animation_broken_ = false;
  bool closed_ = false;

  static std::atomic<std::int64_t> max_image_pixels_;
};

// ============================================================================
// ThumbnailProvider — выбор, регенерация и HTTP-отдача миниатюр
// (перевод ThumbnailProvider из synapse/media/thumbnailer.py)
// ============================================================================

class ThumbnailProvider {
 public:
  ThumbnailProvider(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::storage::main::MediaRepositoryStore> store,
      MediaRepository& media_repo,
      MediaStorage& media_storage);

  // Отдаёт наилучшую предварительно сгенерированную локальную миниатюру
  // (при отсутствии на диске, но наличии в БД — регенерирует её).
  void respond_local_thumbnail(
      pcp::http::SynapseRequest& request,
      const std::string& media_id,
      std::int64_t width,
      std::int64_t height,
      const std::string& method,
      const std::string& m_type,
      std::int64_t max_timeout_ms,
      bool for_federation,
      bool allow_authenticated = true);

  // Ищет точную локальную миниатюру, а при отсутствии — динамически генерирует её.
  void select_or_generate_local_thumbnail(
      pcp::http::SynapseRequest& request,
      const std::string& media_id,
      std::int64_t desired_width,
      std::int64_t desired_height,
      const std::string& desired_method,
      const std::string& desired_type,
      std::int64_t max_timeout_ms,
      bool for_federation,
      bool allow_authenticated = true,
      bool animated = false);

  // Ищет точную удалённую миниатюру, а при отсутствии — динамически генерирует её.
  void select_or_generate_remote_thumbnail(
      pcp::http::SynapseRequest& request,
      const std::string& server_name,
      const std::string& media_id,
      std::int64_t desired_width,
      std::int64_t desired_height,
      const std::string& desired_method,
      const std::string& desired_type,
      std::int64_t max_timeout_ms,
      const std::string& ip_address,
      bool use_federation,
      bool allow_authenticated = true,
      bool animated = false);

  // Отдаёт наилучшую предварительно сгенерированную удалённую миниатюру.
  void respond_remote_thumbnail(
      pcp::http::SynapseRequest& request,
      const std::string& server_name,
      const std::string& media_id,
      std::int64_t width,
      std::int64_t height,
      const std::string& method,
      const std::string& m_type,
      std::int64_t max_timeout_ms,
      const std::string& ip_address,
      bool use_federation,
      bool allow_authenticated = true);

  // Выбирает наилучшую миниатюру из списка кандидатов (точный алгоритм _select_thumbnail).
  [[nodiscard]] std::optional<FileInfo> select_thumbnail(
      std::int64_t desired_width,
      std::int64_t desired_height,
      std::string_view desired_method,
      std::string_view desired_type,
      const std::vector<ThumbnailInfo>& thumbnail_infos,
      const std::string& file_id,
      bool url_cache,
      const std::optional<std::string>& server_name) const;

 private:
  void select_and_respond_with_thumbnail(
      pcp::http::SynapseRequest& request,
      std::int64_t desired_width,
      std::int64_t desired_height,
      const std::string& desired_method,
      const std::string& desired_type,
      const std::vector<ThumbnailInfo>& thumbnail_infos,
      const std::string& media_id,
      const std::string& file_id,
      bool url_cache,
      bool for_federation,
      const std::optional<pcp::storage::main::LocalMedia>& media_info = std::nullopt,
      const std::optional<std::string>& server_name = std::nullopt);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::MediaRepositoryStore> store_;
  MediaRepository* media_repo_ = nullptr;
  MediaStorage* media_storage_ = nullptr;
  bool dynamic_thumbnails_ = false;
};

}  // namespace pcp::media
