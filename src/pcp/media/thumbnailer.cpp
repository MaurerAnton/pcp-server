// Реализация декодирования, EXIF-поворота, ресемплинга Lanczos-3, кодирования
// и выбора миниатюр изображений PCP Server (перевод synapse/media/thumbnailer.py).

#include "pcp/media/thumbnailer.hpp"

#include "pcp/http/server.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/media/media_repository.hpp"

#include <zlib.h>

#ifdef PCP_HAS_JPEG
#include <csetjmp>
#include <cstdio>
#include <jpeglib.h>
#endif

#ifdef PCP_HAS_PNG
#include <csetjmp>
#include <png.h>
#endif

#ifdef PCP_HAS_WEBP
#include <webp/decode.h>
#include <webp/encode.h>
#endif

#include <algorithm>
#include <array>
#include <cassert>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include <numbers>
#include <sstream>
#include <tuple>

namespace pcp::media {

namespace {

std::shared_ptr<pcp::logging::Logger> thumb_logger() {
  return pcp::logging::get_logger("synapse.media.thumbnailer");
}

// Максимальное число кадров, декодируемых из одного анимированного файла
// (защита от исчерпания памяти на вредоносных файлах с тысячами кадров).
constexpr std::size_t kMaxAnimationFrames = 2000;

// Максимальное суммарное число пикселей всех декодированных кадров анимации.
[[nodiscard]] std::int64_t max_animation_total_pixels(
    std::int64_t max_image_pixels) noexcept {
  if (max_image_pixels <= 0) {
    return 256LL * 1024 * 1024;
  }
  const std::int64_t limit = std::numeric_limits<std::int64_t>::max() / 8;
  const std::int64_t scaled =
      (max_image_pixels > limit) ? std::numeric_limits<std::int64_t>::max()
                                 : (max_image_pixels * 8);
  return std::max<std::int64_t>(scaled, 256LL * 1024 * 1024);
}

[[nodiscard]] std::string to_lower_ascii(std::string_view input) {
  std::string out(input.size(), '\0');
  for (std::size_t i = 0; i < input.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(input[i]);
    out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a')
                                    : static_cast<char>(c);
  }
  return out;
}

[[nodiscard]] std::uint16_t read_u16_le(const std::uint8_t* p) noexcept {
  return static_cast<std::uint16_t>(p[0]) |
         static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[1]) << 8);
}

[[nodiscard]] std::uint16_t read_u16_be(const std::uint8_t* p) noexcept {
  return static_cast<std::uint16_t>(static_cast<std::uint16_t>(p[0]) << 8) |
         static_cast<std::uint16_t>(p[1]);
}

#ifdef PCP_HAS_WEBP
[[nodiscard]] std::uint32_t read_u24_le(const std::uint8_t* p) noexcept {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16);
}
#endif

// Безопасное умножение с делением (a * b) / c без 64-битного переполнения.
[[nodiscard]] std::int64_t mul_div_i64(std::int64_t a,
                                       std::int64_t b,
                                       std::int64_t c) noexcept {
#ifdef __SIZEOF_INT128__
  __extension__ using Int128 = __int128;
  return static_cast<std::int64_t>((static_cast<Int128>(a) *
                                    static_cast<Int128>(b)) /
                                   static_cast<Int128>(c));
#else
  return static_cast<std::int64_t>(
      (static_cast<long double>(a) * static_cast<long double>(b)) /
      static_cast<long double>(c));
#endif
}

// Безопасное сравнение a * b > c * d без 64-битного переполнения.
[[nodiscard]] bool mul_gt_i64(std::int64_t a,
                              std::int64_t b,
                              std::int64_t c,
                              std::int64_t d) noexcept {
#ifdef __SIZEOF_INT128__
  __extension__ using Int128 = __int128;
  return static_cast<Int128>(a) * static_cast<Int128>(b) >
         static_cast<Int128>(c) * static_cast<Int128>(d);
#else
  return static_cast<long double>(a) * static_cast<long double>(b) >
         static_cast<long double>(c) * static_cast<long double>(d);
#endif
}

[[nodiscard]] std::uint32_t read_u32_le(const std::uint8_t* p) noexcept {
  return static_cast<std::uint32_t>(p[0]) |
         (static_cast<std::uint32_t>(p[1]) << 8) |
         (static_cast<std::uint32_t>(p[2]) << 16) |
         (static_cast<std::uint32_t>(p[3]) << 24);
}

[[nodiscard]] std::uint32_t read_u32_be(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

void write_u32_be(std::vector<std::uint8_t>& out, std::uint32_t v) {
  out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}

#ifdef PCP_HAS_WEBP
void write_u16_le(std::vector<std::uint8_t>& out, std::uint16_t v) {
  out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFU));
}

void write_u24_le(std::vector<std::uint8_t>& out, std::uint32_t v) {
  out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFU));
}

void write_u32_le(std::vector<std::uint8_t>& out, std::uint32_t v) {
  out.push_back(static_cast<std::uint8_t>(v & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 8) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 16) & 0xFFU));
  out.push_back(static_cast<std::uint8_t>((v >> 24) & 0xFFU));
}
#endif

// Проверяет корректность размеров изображения и защиту от decompression bomb
// ДО выделения буферов пикселей.
void validate_image_dimensions(std::int64_t width,
                               std::int64_t height,
                               std::int64_t max_pixels) {
  if (width <= 0 || height <= 0) {
    throw ThumbnailError("Invalid image dimensions");
  }
  // Проверяем переполнение при вычислении width * height * 4.
  constexpr std::uint64_t kMaxSizeBytes =
      static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) / 4ULL;
  if (static_cast<std::uint64_t>(width) >
      kMaxSizeBytes / static_cast<std::uint64_t>(height)) {
    throw ThumbnailError("Image dimensions overflow buffer size");
  }
  if (max_pixels > 0 && width > max_pixels / height) {
    throw ThumbnailError(
        "Image size (" + std::to_string(width) + "x" + std::to_string(height) +
        ") exceeds limit of " + std::to_string(max_pixels) + " pixels");
  }
}

// Альфа-композиция пикселя src поверх dst (Портер-Дафф Source-Over, непреумноженный RGBA8).
void blend_pixel_over(std::uint8_t* dst,
                      std::uint8_t sr,
                      std::uint8_t sg,
                      std::uint8_t sb,
                      std::uint8_t sa) noexcept {
  if (sa == 0) {
    return;
  }
  if (sa == 255 || dst[3] == 0) {
    dst[0] = sr;
    dst[1] = sg;
    dst[2] = sb;
    dst[3] = sa;
    return;
  }
  const std::uint32_t da = dst[3];
  const std::uint32_t inv_sa = 255U - sa;
  const std::uint32_t out_a = sa + (da * inv_sa + 127U) / 255U;
  if (out_a == 0) {
    dst[0] = dst[1] = dst[2] = dst[3] = 0;
    return;
  }
  const std::uint32_t da_term = da * inv_sa;
  dst[0] = static_cast<std::uint8_t>(
      (static_cast<std::uint32_t>(sr) * sa * 255U +
       static_cast<std::uint32_t>(dst[0]) * da_term + (out_a * 255U) / 2U) /
      (out_a * 255U));
  dst[1] = static_cast<std::uint8_t>(
      (static_cast<std::uint32_t>(sg) * sa * 255U +
       static_cast<std::uint32_t>(dst[1]) * da_term + (out_a * 255U) / 2U) /
      (out_a * 255U));
  dst[2] = static_cast<std::uint8_t>(
      (static_cast<std::uint32_t>(sb) * sa * 255U +
       static_cast<std::uint32_t>(dst[2]) * da_term + (out_a * 255U) / 2U) /
      (out_a * 255U));
  dst[3] = static_cast<std::uint8_t>(out_a);
}

// Проверяет, есть ли хотя бы один пиксель с alpha < 255.
[[nodiscard]] bool frame_has_transparency(const ImageFrame& frame) noexcept {
  const std::size_t n = frame.rgba.size();
  for (std::size_t i = 3; i < n; i += 4) {
    if (frame.rgba[i] < 255U) {
      return true;
    }
  }
  return false;
}

// Вспомогательная структура результата декодирования изображения.
struct DecodedImage {
  std::int64_t width = 0;
  std::int64_t height = 0;
  bool has_alpha_channel = false;
  std::optional<TransposeMethod> transpose_method;
  std::uint16_t loop_count = 0;
  std::vector<ImageFrame> frames;
};

// ============================================================================
// Извлечение EXIF из JPEG-сегментов APP1
// ============================================================================

[[nodiscard]] std::optional<TransposeMethod> extract_jpeg_exif_orientation(
    std::span<const std::uint8_t> data) noexcept {
  if (data.size() < 4 || data[0] != 0xFF || data[1] != 0xD8) {
    return std::nullopt;
  }
  std::size_t pos = 2;
  while (pos + 4 <= data.size()) {
    // Пропускаем возможные заполняющие байты 0xFF.
    while (pos < data.size() && data[pos] == 0xFF) {
      ++pos;
    }
    if (pos >= data.size()) {
      break;
    }
    const std::uint8_t marker = data[pos++];
    if (marker == 0xD9 || marker == 0xDA) {
      // EOI или SOS: заголовок метаданных завершён.
      break;
    }
    if (marker == 0x01 || (marker >= 0xD0 && marker <= 0xD7)) {
      // Маркеры без длины (TEM, RST0..RST7).
      continue;
    }
    if (pos + 2 > data.size()) {
      break;
    }
    const std::uint16_t seg_len = read_u16_be(data.data() + pos);
    if (seg_len < 2 || pos + seg_len > data.size()) {
      break;
    }
    if (marker == 0xE1 && seg_len >= 8) {
      const auto payload = data.subspan(pos + 2, seg_len - 2);
      if (payload.size() >= 6 &&
          std::memcmp(payload.data(), "Exif\0\0", 6) == 0) {
        if (auto orient = parse_exif_orientation(payload)) {
          return orient;
        }
      }
    }
    pos += seg_len;
  }
  return std::nullopt;
}

// ============================================================================
// Декодирование и кодирование JPEG через libjpeg (при PCP_HAS_JPEG)
// ============================================================================

#ifdef PCP_HAS_JPEG

struct JpegErrorMgr {
  jpeg_error_mgr pub;
  std::jmp_buf setjmp_buffer;
  char message[JMSG_LENGTH_MAX];
};

void jpeg_error_exit_cb(j_common_ptr cinfo) {
  auto* err = reinterpret_cast<JpegErrorMgr*>(cinfo->err);
  (*cinfo->err->format_message)(cinfo, err->message);
  std::longjmp(err->setjmp_buffer, 1);
}

void jpeg_output_message_cb(j_common_ptr /*cinfo*/) {
  // Подавляем вывод предупреждений libjpeg в stderr.
}

// C-совместимый декодер без нетривиальных C++-объектов на стеке, чтобы longjmp
// был полностью свободен от UB и предупреждений -Wclobbered.
bool jpeg_decode_raw(const std::uint8_t* src,
                     std::size_t src_len,
                     std::int64_t max_pixels,
                     std::uint8_t** rgba_out,
                     std::int64_t* width_out,
                     std::int64_t* height_out,
                     char* err_buf,
                     std::size_t err_buf_size) noexcept {
  *rgba_out = nullptr;
  *width_out = 0;
  *height_out = 0;

  jpeg_decompress_struct cinfo{};
  JpegErrorMgr jerr{};
  jerr.message[0] = '\0';

  std::uint8_t* volatile rgba_buf = nullptr;
  std::uint8_t* volatile row_buf = nullptr;

  cinfo.err = jpeg_std_error(&jerr.pub);
  jerr.pub.error_exit = jpeg_error_exit_cb;
  jerr.pub.output_message = jpeg_output_message_cb;

  if (setjmp(jerr.setjmp_buffer)) {
    jpeg_destroy_decompress(&cinfo);
    std::free(rgba_buf);
    std::free(row_buf);
    std::snprintf(err_buf, err_buf_size, "JPEG decode error: %s",
                  jerr.message[0] != '\0' ? jerr.message : "corrupt stream");
    return false;
  }

  jpeg_create_decompress(&cinfo);
  jpeg_mem_src(&cinfo, const_cast<unsigned char*>(src),
               static_cast<unsigned long>(src_len));

  if (jpeg_read_header(&cinfo, TRUE) != JPEG_HEADER_OK) {
    jpeg_destroy_decompress(&cinfo);
    std::snprintf(err_buf, err_buf_size, "Invalid JPEG header");
    return false;
  }

  const std::int64_t w = static_cast<std::int64_t>(cinfo.image_width);
  const std::int64_t h = static_cast<std::int64_t>(cinfo.image_height);
  if (w <= 0 || h <= 0 ||
      (max_pixels > 0 && w > max_pixels / h) ||
      static_cast<std::uint64_t>(w) >
          (static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) / 4ULL) /
              static_cast<std::uint64_t>(h)) {
    jpeg_destroy_decompress(&cinfo);
    std::snprintf(err_buf, err_buf_size,
                  "JPEG dimensions exceed max_image_pixels limit");
    return false;
  }

  const bool is_cmyk =
      (cinfo.jpeg_color_space == JCS_CMYK || cinfo.jpeg_color_space == JCS_YCCK);
  cinfo.out_color_space = is_cmyk ? JCS_CMYK : JCS_RGB;

  jpeg_start_decompress(&cinfo);

  const std::size_t out_w = static_cast<std::size_t>(cinfo.output_width);
  const std::size_t out_h = static_cast<std::size_t>(cinfo.output_height);
  const std::size_t out_comp = static_cast<std::size_t>(cinfo.output_components);

  if (out_w == 0 || out_h == 0 || (is_cmyk && out_comp != 4) ||
      (!is_cmyk && out_comp != 3)) {
    jpeg_destroy_decompress(&cinfo);
    std::snprintf(err_buf, err_buf_size, "Unsupported JPEG output format");
    return false;
  }

  rgba_buf = static_cast<std::uint8_t*>(std::malloc(out_w * out_h * 4U));
  row_buf = static_cast<std::uint8_t*>(std::malloc(out_w * out_comp));
  if (rgba_buf == nullptr || row_buf == nullptr) {
    jpeg_destroy_decompress(&cinfo);
    std::free(rgba_buf);
    std::free(row_buf);
    std::snprintf(err_buf, err_buf_size, "Out of memory decoding JPEG");
    return false;
  }

  while (cinfo.output_scanline < cinfo.output_height) {
    const std::size_t y = static_cast<std::size_t>(cinfo.output_scanline);
    JSAMPROW row_ptr = reinterpret_cast<JSAMPROW>(row_buf);
    jpeg_read_scanlines(&cinfo, &row_ptr, 1);

    std::uint8_t* dst = rgba_buf + y * out_w * 4U;
    const std::uint8_t* row = row_buf;
    if (is_cmyk) {
      // В Adobe CMYK/YCCK libjpeg каналы инвертированы: R = (C * K) / 255.
      for (std::size_t x = 0; x < out_w; ++x) {
        const std::uint32_t c = row[x * 4U + 0];
        const std::uint32_t m = row[x * 4U + 1];
        const std::uint32_t yv = row[x * 4U + 2];
        const std::uint32_t k = row[x * 4U + 3];
        dst[x * 4U + 0] = static_cast<std::uint8_t>((c * k + 127U) / 255U);
        dst[x * 4U + 1] = static_cast<std::uint8_t>((m * k + 127U) / 255U);
        dst[x * 4U + 2] = static_cast<std::uint8_t>((yv * k + 127U) / 255U);
        dst[x * 4U + 3] = 255U;
      }
    } else {
      for (std::size_t x = 0; x < out_w; ++x) {
        dst[x * 4U + 0] = row[x * 3U + 0];
        dst[x * 4U + 1] = row[x * 3U + 1];
        dst[x * 4U + 2] = row[x * 3U + 2];
        dst[x * 4U + 3] = 255U;
      }
    }
  }

  jpeg_finish_decompress(&cinfo);
  jpeg_destroy_decompress(&cinfo);
  std::free(row_buf);

  *rgba_out = rgba_buf;
  *width_out = static_cast<std::int64_t>(out_w);
  *height_out = static_cast<std::int64_t>(out_h);
  return true;
}

struct JpegMemDest {
  unsigned char* buf = nullptr;
  unsigned long size = 0;
};

bool jpeg_encode_raw(const std::uint8_t* rgba,
                     std::int64_t width,
                     std::int64_t height,
                     int quality,
                     unsigned char** out_buf,
                     unsigned long* out_size,
                     char* err_buf,
                     std::size_t err_buf_size) noexcept {
  *out_buf = nullptr;
  *out_size = 0;

  jpeg_compress_struct cinfo{};
  JpegErrorMgr jerr{};
  jerr.message[0] = '\0';

  JpegMemDest* volatile dest =
      static_cast<JpegMemDest*>(std::calloc(1, sizeof(JpegMemDest)));
  if (dest == nullptr) {
    std::snprintf(err_buf, err_buf_size, "Out of memory encoding JPEG");
    return false;
  }
  std::uint8_t* volatile rgb_row = nullptr;

  cinfo.err = jpeg_std_error(&jerr.pub);
  jerr.pub.error_exit = jpeg_error_exit_cb;
  jerr.pub.output_message = jpeg_output_message_cb;

  if (setjmp(jerr.setjmp_buffer)) {
    jpeg_destroy_compress(&cinfo);
    std::free(rgb_row);
    std::free(dest->buf);
    std::free(dest);
    std::snprintf(err_buf, err_buf_size, "JPEG encode error: %s",
                  jerr.message[0] != '\0' ? jerr.message : "encode failed");
    return false;
  }

  jpeg_create_compress(&cinfo);
  jpeg_mem_dest(&cinfo, &dest->buf, &dest->size);

  cinfo.image_width = static_cast<JDIMENSION>(width);
  cinfo.image_height = static_cast<JDIMENSION>(height);
  cinfo.input_components = 3;
  cinfo.in_color_space = JCS_RGB;

  jpeg_set_defaults(&cinfo);
  jpeg_set_quality(&cinfo, quality, TRUE);
  jpeg_start_compress(&cinfo, TRUE);

  const std::size_t w = static_cast<std::size_t>(width);
  rgb_row = static_cast<std::uint8_t*>(std::malloc(w * 3U));
  if (rgb_row == nullptr) {
    jpeg_destroy_compress(&cinfo);
    std::free(dest->buf);
    std::free(dest);
    std::snprintf(err_buf, err_buf_size, "Out of memory encoding JPEG");
    return false;
  }

  while (cinfo.next_scanline < cinfo.image_height) {
    const std::size_t y = static_cast<std::size_t>(cinfo.next_scanline);
    const std::uint8_t* src = rgba + y * w * 4U;
    std::uint8_t* dst = rgb_row;
    for (std::size_t x = 0; x < w; ++x) {
      dst[x * 3U + 0] = src[x * 4U + 0];
      dst[x * 3U + 1] = src[x * 4U + 1];
      dst[x * 3U + 2] = src[x * 4U + 2];
    }
    JSAMPROW row_ptr = reinterpret_cast<JSAMPROW>(rgb_row);
    jpeg_write_scanlines(&cinfo, &row_ptr, 1);
  }

  jpeg_finish_compress(&cinfo);
  jpeg_destroy_compress(&cinfo);
  std::free(rgb_row);

  *out_buf = dest->buf;
  *out_size = dest->size;
  std::free(dest);
  return true;
}

DecodedImage decode_jpeg(std::span<const std::uint8_t> data,
                         std::int64_t max_pixels) {
  std::uint8_t* rgba_ptr = nullptr;
  std::int64_t w = 0;
  std::int64_t h = 0;
  char err_buf[256]{};
  if (!jpeg_decode_raw(data.data(), data.size(), max_pixels, &rgba_ptr, &w, &h,
                       err_buf, sizeof(err_buf))) {
    throw ThumbnailError(err_buf);
  }

  DecodedImage result;
  result.width = w;
  result.height = h;
  result.has_alpha_channel = false;
  result.transpose_method = extract_jpeg_exif_orientation(data);

  ImageFrame frame;
  frame.width = w;
  frame.height = h;
  const std::size_t byte_count =
      static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4U;
  frame.rgba.assign(rgba_ptr, rgba_ptr + byte_count);
  std::free(rgba_ptr);

  result.frames.push_back(std::move(frame));
  return result;
}

std::vector<std::uint8_t> encode_jpeg(const ImageFrame& frame, int quality) {
  unsigned char* out_buf = nullptr;
  unsigned long out_size = 0;
  char err_buf[256]{};
  if (!jpeg_encode_raw(frame.rgba.data(), frame.width, frame.height, quality,
                       &out_buf, &out_size, err_buf, sizeof(err_buf))) {
    throw ThumbnailError(err_buf);
  }
  std::vector<std::uint8_t> out(out_buf, out_buf + out_size);
  std::free(out_buf);
  return out;
}

#else

DecodedImage decode_jpeg(std::span<const std::uint8_t> /*data*/,
                         std::int64_t /*max_pixels*/) {
  throw ThumbnailError("JPEG support is not compiled in (PCP_HAS_JPEG not defined)");
}

std::vector<std::uint8_t> encode_jpeg(const ImageFrame& /*frame*/, int /*quality*/) {
  throw ThumbnailError("JPEG encoding is not compiled in (PCP_HAS_JPEG not defined)");
}

#endif  // PCP_HAS_JPEG

// ============================================================================
// Декодирование и кодирование PNG / APNG (libpng при PCP_HAS_PNG + zlib fallback)
// ============================================================================

void append_png_chunk(std::vector<std::uint8_t>& out,
                      const char type[4],
                      std::span<const std::uint8_t> payload) {
  write_u32_be(out, static_cast<std::uint32_t>(payload.size()));
  const std::size_t type_offset = out.size();
  out.insert(out.end(), type, type + 4);
  out.insert(out.end(), payload.begin(), payload.end());
  const uLong crc = ::crc32(
      0L, reinterpret_cast<const Bytef*>(out.data() + type_offset),
      static_cast<uInt>(4U + payload.size()));
  write_u32_be(out, static_cast<std::uint32_t>(crc));
}

#ifdef PCP_HAS_PNG

struct PngMemReader {
  const std::uint8_t* data = nullptr;
  std::size_t size = 0;
  std::size_t offset = 0;
};

void png_read_mem_cb(png_structp png_ptr, png_bytep out_bytes, png_size_t count) {
  auto* reader = static_cast<PngMemReader*>(png_get_io_ptr(png_ptr));
  if (reader == nullptr || reader->offset + count > reader->size) {
    png_error(png_ptr, "Unexpected end of PNG stream");
    return;
  }
  std::memcpy(out_bytes, reader->data + reader->offset, count);
  reader->offset += count;
}

struct PngErrorState {
  char message[256];
};

void png_error_cb(png_structp png_ptr, png_const_charp error_msg) {
  auto* state = static_cast<PngErrorState*>(png_get_error_ptr(png_ptr));
  if (state != nullptr) {
    std::snprintf(state->message, sizeof(state->message), "%s",
                  error_msg != nullptr ? error_msg : "libpng error");
  }
  png_longjmp(png_ptr, 1);
}

void png_warn_cb(png_structp /*png_ptr*/, png_const_charp /*msg*/) {
  // Подавляем вывод предупреждений libpng в stderr.
}

bool png_decode_raw(const std::uint8_t* src,
                    std::size_t src_len,
                    std::int64_t max_pixels,
                    std::uint8_t** rgba_out,
                    std::int64_t* width_out,
                    std::int64_t* height_out,
                    char* err_buf,
                    std::size_t err_buf_size) noexcept {
  *rgba_out = nullptr;
  *width_out = 0;
  *height_out = 0;

  PngErrorState err_state{};
  err_state.message[0] = '\0';

  png_structp png_ptr = png_create_read_struct(
      PNG_LIBPNG_VER_STRING, &err_state, png_error_cb, png_warn_cb);
  if (png_ptr == nullptr) {
    std::snprintf(err_buf, err_buf_size, "Failed to create libpng read struct");
    return false;
  }

  png_infop info_ptr = png_create_info_struct(png_ptr);
  if (info_ptr == nullptr) {
    png_destroy_read_struct(&png_ptr, nullptr, nullptr);
    std::snprintf(err_buf, err_buf_size, "Failed to create libpng info struct");
    return false;
  }

  std::uint8_t* volatile rgba_buf = nullptr;
  png_bytep* volatile row_ptrs = nullptr;
  PngMemReader reader{src, src_len, 0};

  if (setjmp(png_jmpbuf(png_ptr))) {
    png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
    std::free(row_ptrs);
    std::free(rgba_buf);
    std::snprintf(err_buf, err_buf_size, "PNG decode error: %s",
                  err_state.message[0] != '\0' ? err_state.message
                                               : "corrupt PNG");
    return false;
  }

  png_set_read_fn(png_ptr, &reader, png_read_mem_cb);
  png_read_info(png_ptr, info_ptr);

  const png_uint_32 w = png_get_image_width(png_ptr, info_ptr);
  const png_uint_32 h = png_get_image_height(png_ptr, info_ptr);
  const png_byte color_type = png_get_color_type(png_ptr, info_ptr);
  const png_byte bit_depth = png_get_bit_depth(png_ptr, info_ptr);

  if (w == 0 || h == 0 ||
      (max_pixels > 0 && static_cast<std::int64_t>(w) >
                             max_pixels / static_cast<std::int64_t>(h)) ||
      static_cast<std::uint64_t>(w) >
          (static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) / 4ULL) /
              static_cast<std::uint64_t>(h)) {
    png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
    std::snprintf(err_buf, err_buf_size,
                  "PNG dimensions exceed max_image_pixels limit");
    return false;
  }

  if (bit_depth == 16) {
    png_set_strip_16(png_ptr);
  }
  if (color_type == PNG_COLOR_TYPE_PALETTE) {
    png_set_palette_to_rgb(png_ptr);
  }
  if (color_type == PNG_COLOR_TYPE_GRAY && bit_depth < 8) {
    png_set_expand_gray_1_2_4_to_8(png_ptr);
  }
  if (png_get_valid(png_ptr, info_ptr, PNG_INFO_tRNS)) {
    png_set_tRNS_to_alpha(png_ptr);
  }
  if (color_type == PNG_COLOR_TYPE_GRAY ||
      color_type == PNG_COLOR_TYPE_GRAY_ALPHA) {
    png_set_gray_to_rgb(png_ptr);
  }
  if (color_type == PNG_COLOR_TYPE_RGB ||
      color_type == PNG_COLOR_TYPE_GRAY ||
      color_type == PNG_COLOR_TYPE_PALETTE) {
    png_set_filler(png_ptr, 0xFF, PNG_FILLER_AFTER);
  }

  png_read_update_info(png_ptr, info_ptr);

  const std::size_t rowbytes = static_cast<std::size_t>(w) * 4U;
  rgba_buf = static_cast<std::uint8_t*>(
      std::malloc(rowbytes * static_cast<std::size_t>(h)));
  row_ptrs = static_cast<png_bytep*>(
      std::malloc(sizeof(png_bytep) * static_cast<std::size_t>(h)));
  if (rgba_buf == nullptr || row_ptrs == nullptr) {
    png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
    std::free(row_ptrs);
    std::free(rgba_buf);
    std::snprintf(err_buf, err_buf_size, "Out of memory decoding PNG");
    return false;
  }

  for (std::size_t y = 0; y < static_cast<std::size_t>(h); ++y) {
    row_ptrs[y] = rgba_buf + y * rowbytes;
  }

  png_read_image(png_ptr, row_ptrs);
  png_read_end(png_ptr, nullptr);

  png_destroy_read_struct(&png_ptr, &info_ptr, nullptr);
  std::free(row_ptrs);

  *rgba_out = rgba_buf;
  *width_out = static_cast<std::int64_t>(w);
  *height_out = static_cast<std::int64_t>(h);
  return true;
}

struct PngMemWriter {
  std::uint8_t* data = nullptr;
  std::size_t size = 0;
  std::size_t capacity = 0;
};

void png_write_mem_cb(png_structp png_ptr, png_bytep bytes, png_size_t count) {
  auto* writer = static_cast<PngMemWriter*>(png_get_io_ptr(png_ptr));
  if (writer == nullptr) {
    png_error(png_ptr, "Invalid PNG writer");
    return;
  }
  if (writer->size + count > writer->capacity) {
    std::size_t new_cap = writer->capacity == 0 ? 4096U : writer->capacity * 2U;
    while (new_cap < writer->size + count) {
      new_cap *= 2U;
    }
    auto* next = static_cast<std::uint8_t*>(std::realloc(writer->data, new_cap));
    if (next == nullptr) {
      png_error(png_ptr, "Out of memory encoding PNG");
      return;
    }
    writer->data = next;
    writer->capacity = new_cap;
  }
  std::memcpy(writer->data + writer->size, bytes, count);
  writer->size += count;
}

void png_flush_mem_cb(png_structp /*png_ptr*/) {}

bool png_encode_raw(const std::uint8_t* rgba,
                    std::int64_t width,
                    std::int64_t height,
                    bool include_alpha,
                    std::uint8_t** out_buf,
                    std::size_t* out_size,
                    char* err_buf,
                    std::size_t err_buf_size) noexcept {
  *out_buf = nullptr;
  *out_size = 0;

  PngErrorState err_state{};
  err_state.message[0] = '\0';

  png_structp png_ptr = png_create_write_struct(
      PNG_LIBPNG_VER_STRING, &err_state, png_error_cb, png_warn_cb);
  if (png_ptr == nullptr) {
    std::snprintf(err_buf, err_buf_size, "Failed to create libpng write struct");
    return false;
  }
  png_infop info_ptr = png_create_info_struct(png_ptr);
  if (info_ptr == nullptr) {
    png_destroy_write_struct(&png_ptr, nullptr);
    std::snprintf(err_buf, err_buf_size, "Failed to create libpng info struct");
    return false;
  }

  PngMemWriter* volatile writer =
      static_cast<PngMemWriter*>(std::calloc(1, sizeof(PngMemWriter)));
  if (writer == nullptr) {
    png_destroy_write_struct(&png_ptr, &info_ptr);
    std::snprintf(err_buf, err_buf_size, "Out of memory encoding PNG");
    return false;
  }
  std::uint8_t* volatile rgb_row = nullptr;

  if (setjmp(png_jmpbuf(png_ptr))) {
    png_destroy_write_struct(&png_ptr, &info_ptr);
    std::free(rgb_row);
    std::free(writer->data);
    std::free(writer);
    std::snprintf(err_buf, err_buf_size, "PNG encode error: %s",
                  err_state.message[0] != '\0' ? err_state.message
                                               : "encode failed");
    return false;
  }

  png_set_write_fn(png_ptr, writer, png_write_mem_cb, png_flush_mem_cb);
  png_set_IHDR(png_ptr, info_ptr, static_cast<png_uint_32>(width),
               static_cast<png_uint_32>(height), 8,
               include_alpha ? PNG_COLOR_TYPE_RGBA : PNG_COLOR_TYPE_RGB,
               PNG_INTERLACE_NONE, PNG_COMPRESSION_TYPE_DEFAULT,
               PNG_FILTER_TYPE_DEFAULT);
  png_write_info(png_ptr, info_ptr);

  const std::size_t w = static_cast<std::size_t>(width);
  const std::size_t h = static_cast<std::size_t>(height);

  if (include_alpha) {
    for (std::size_t y = 0; y < h; ++y) {
      png_write_row(png_ptr, const_cast<png_bytep>(rgba + y * w * 4U));
    }
  } else {
    rgb_row = static_cast<std::uint8_t*>(std::malloc(w * 3U));
    if (rgb_row == nullptr) {
      png_error(png_ptr, "Out of memory allocating PNG row");
    }
    for (std::size_t y = 0; y < h; ++y) {
      const std::uint8_t* src = rgba + y * w * 4U;
      std::uint8_t* dst = rgb_row;
      for (std::size_t x = 0; x < w; ++x) {
        dst[x * 3U + 0] = src[x * 4U + 0];
        dst[x * 3U + 1] = src[x * 4U + 1];
        dst[x * 3U + 2] = src[x * 4U + 2];
      }
      png_write_row(png_ptr, rgb_row);
    }
  }

  png_write_end(png_ptr, nullptr);
  png_destroy_write_struct(&png_ptr, &info_ptr);
  std::free(rgb_row);

  *out_buf = writer->data;
  *out_size = writer->size;
  std::free(writer);
  return true;
}

ImageFrame decode_single_png(std::span<const std::uint8_t> data,
                             std::int64_t max_pixels) {
  std::uint8_t* rgba_ptr = nullptr;
  std::int64_t w = 0;
  std::int64_t h = 0;
  char err_buf[256]{};
  if (!png_decode_raw(data.data(), data.size(), max_pixels, &rgba_ptr, &w, &h,
                      err_buf, sizeof(err_buf))) {
    throw ThumbnailError(err_buf);
  }
  ImageFrame frame;
  frame.width = w;
  frame.height = h;
  const std::size_t n =
      static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4U;
  frame.rgba.assign(rgba_ptr, rgba_ptr + n);
  std::free(rgba_ptr);
  return frame;
}

std::vector<std::uint8_t> encode_png(const ImageFrame& frame) {
  const bool alpha = frame_has_transparency(frame);
  std::uint8_t* out_buf = nullptr;
  std::size_t out_size = 0;
  char err_buf[256]{};
  if (!png_encode_raw(frame.rgba.data(), frame.width, frame.height, alpha,
                      &out_buf, &out_size, err_buf, sizeof(err_buf))) {
    throw ThumbnailError(err_buf);
  }
  std::vector<std::uint8_t> out(out_buf, out_buf + out_size);
  std::free(out_buf);
  return out;
}

#else

// Встроенный C++23 декодер/кодировщик PNG поверх zlib на случай сборки без libpng.
std::uint8_t paeth_predictor(int a, int b, int c) noexcept {
  const int p = a + b - c;
  const int pa = std::abs(p - a);
  const int pb = std::abs(p - b);
  const int pc = std::abs(p - c);
  if (pa <= pb && pa <= pc) {
    return static_cast<std::uint8_t>(a);
  }
  if (pb <= pc) {
    return static_cast<std::uint8_t>(b);
  }
  return static_cast<std::uint8_t>(c);
}

std::vector<std::uint8_t> zlib_inflate_bounded(
    std::span<const std::uint8_t> compressed,
    std::size_t expected_max) {
  z_stream zs{};
  if (inflateInit(&zs) != Z_OK) {
    throw ThumbnailError("Failed to initialize zlib inflate");
  }
  zs.next_in = const_cast<Bytef*>(compressed.data());
  zs.avail_in = static_cast<uInt>(compressed.size());

  std::vector<std::uint8_t> out;
  out.reserve(std::min<std::size_t>(expected_max, 65536U));
  std::array<std::uint8_t, 16384> chunk{};

  int ret = Z_OK;
  while (ret != Z_STREAM_END) {
    zs.next_out = chunk.data();
    zs.avail_out = static_cast<uInt>(chunk.size());
    ret = inflate(&zs, Z_NO_FLUSH);
    if (ret != Z_OK && ret != Z_STREAM_END) {
      inflateEnd(&zs);
      throw ThumbnailError("PNG zlib decompression failed");
    }
    const std::size_t have = chunk.size() - static_cast<std::size_t>(zs.avail_out);
    if (out.size() + have > expected_max) {
      inflateEnd(&zs);
      throw ThumbnailError("PNG decompressed data exceeds expected size");
    }
    out.insert(out.end(), chunk.data(), chunk.data() + have);
    if (ret == Z_OK && zs.avail_in == 0 && have == 0) {
      break;
    }
  }
  inflateEnd(&zs);
  return out;
}

ImageFrame decode_single_png(std::span<const std::uint8_t> data,
                             std::int64_t max_pixels) {
  static constexpr std::array<std::uint8_t, 8> kPngSig = {
      0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
  if (data.size() < 33 || std::memcmp(data.data(), kPngSig.data(), 8) != 0) {
    throw ThumbnailError("Invalid PNG signature");
  }

  std::int64_t w = 0;
  std::int64_t h = 0;
  std::uint8_t bit_depth = 0;
  std::uint8_t color_type = 0;
  std::uint8_t interlace = 0;
  bool seen_ihdr = false;
  std::vector<std::uint8_t> idat;
  std::vector<std::uint8_t> plte;
  std::vector<std::uint8_t> trns;

  std::size_t pos = 8;
  while (pos + 12 <= data.size()) {
    const std::uint32_t len = read_u32_be(data.data() + pos);
    const char* type = reinterpret_cast<const char*>(data.data() + pos + 4);
    if (pos + 12ULL + len > data.size()) {
      throw ThumbnailError("Truncated PNG chunk");
    }
    const auto payload = data.subspan(pos + 8, len);
    if (std::memcmp(type, "IHDR", 4) == 0) {
      if (len < 13) {
        throw ThumbnailError("Invalid PNG IHDR chunk");
      }
      w = static_cast<std::int64_t>(read_u32_be(payload.data()));
      h = static_cast<std::int64_t>(read_u32_be(payload.data() + 4));
      bit_depth = payload[8];
      color_type = payload[9];
      interlace = payload[12];
      validate_image_dimensions(w, h, max_pixels);
      seen_ihdr = true;
    } else if (std::memcmp(type, "PLTE", 4) == 0) {
      plte.assign(payload.begin(), payload.end());
    } else if (std::memcmp(type, "tRNS", 4) == 0) {
      trns.assign(payload.begin(), payload.end());
    } else if (std::memcmp(type, "IDAT", 4) == 0) {
      idat.insert(idat.end(), payload.begin(), payload.end());
    } else if (std::memcmp(type, "IEND", 4) == 0) {
      break;
    }
    pos += 12ULL + len;
  }

  if (!seen_ihdr || idat.empty()) {
    throw ThumbnailError("Incomplete PNG image");
  }

  std::size_t channels = 0;
  switch (color_type) {
    case 0: channels = 1; break;
    case 2: channels = 3; break;
    case 3: channels = 1; break;
    case 4: channels = 2; break;
    case 6: channels = 4; break;
    default: throw ThumbnailError("Unsupported PNG color type");
  }
  if (bit_depth != 1 && bit_depth != 2 && bit_depth != 4 &&
      bit_depth != 8 && bit_depth != 16) {
    throw ThumbnailError("Unsupported PNG bit depth");
  }

  const std::size_t bpp = std::max<std::size_t>(1U, (channels * bit_depth + 7U) / 8U);
  const auto row_byte_count = [&](std::int64_t pw) -> std::size_t {
    return (static_cast<std::size_t>(pw) * channels * bit_depth + 7U) / 8U;
  };

  std::size_t expected_raw = 0;
  if (interlace == 0) {
    expected_raw = static_cast<std::size_t>(h) * (1U + row_byte_count(w));
  } else if (interlace == 1) {
    static constexpr int kX0[7] = {0, 4, 0, 2, 0, 1, 0};
    static constexpr int kY0[7] = {0, 0, 4, 0, 2, 0, 1};
    static constexpr int kDx[7] = {8, 8, 4, 4, 2, 2, 1};
    static constexpr int kDy[7] = {8, 8, 8, 4, 4, 2, 2};
    for (int p = 0; p < 7; ++p) {
      const std::int64_t pw = (w - kX0[p] + kDx[p] - 1) / kDx[p];
      const std::int64_t ph = (h - kY0[p] + kDy[p] - 1) / kDy[p];
      if (pw > 0 && ph > 0) {
        expected_raw += static_cast<std::size_t>(ph) * (1U + row_byte_count(pw));
      }
    }
  } else {
    throw ThumbnailError("Unsupported PNG interlace method");
  }

  const auto raw = zlib_inflate_bounded(idat, expected_raw + 64U);
  if (raw.size() < expected_raw) {
    throw ThumbnailError("Truncated decompressed PNG data");
  }

  ImageFrame frame;
  frame.width = w;
  frame.height = h;
  frame.rgba.assign(
      static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4U, 0U);

  const auto decode_pass = [&](std::size_t& raw_off, std::int64_t x0,
                               std::int64_t y0, std::int64_t dx,
                               std::int64_t dy) {
    const std::int64_t pw = (w - x0 + dx - 1) / dx;
    const std::int64_t ph = (h - y0 + dy - 1) / dy;
    if (pw <= 0 || ph <= 0) {
      return;
    }
    const std::size_t stride = row_byte_count(pw);
    std::vector<std::uint8_t> prev(stride, 0U);
    std::vector<std::uint8_t> cur(stride, 0U);

    for (std::int64_t py = 0; py < ph; ++py) {
      const std::uint8_t filter = raw[raw_off++];
      const std::uint8_t* src_row = raw.data() + raw_off;
      raw_off += stride;

      for (std::size_t i = 0; i < stride; ++i) {
        const std::uint8_t a = (i >= bpp) ? cur[i - bpp] : 0U;
        const std::uint8_t b = prev[i];
        const std::uint8_t c = (i >= bpp) ? prev[i - bpp] : 0U;
        switch (filter) {
          case 0: cur[i] = src_row[i]; break;
          case 1: cur[i] = static_cast<std::uint8_t>(src_row[i] + a); break;
          case 2: cur[i] = static_cast<std::uint8_t>(src_row[i] + b); break;
          case 3:
            cur[i] = static_cast<std::uint8_t>(
                src_row[i] + static_cast<std::uint8_t>((a + b) / 2));
            break;
          case 4:
            cur[i] = static_cast<std::uint8_t>(src_row[i] + paeth_predictor(a, b, c));
            break;
          default:
            throw ThumbnailError("Invalid PNG scanline filter");
        }
      }

      const std::int64_t dst_y = y0 + py * dy;
      for (std::int64_t px = 0; px < pw; ++px) {
        const std::int64_t dst_x = x0 + px * dx;
        std::uint8_t* out_px =
            frame.rgba.data() +
            (static_cast<std::size_t>(dst_y) * static_cast<std::size_t>(w) +
             static_cast<std::size_t>(dst_x)) *
                4U;

        auto read_subbyte = [&](std::size_t idx) -> std::uint8_t {
          const std::size_t bit_pos = idx * bit_depth;
          const std::uint8_t byte = cur[bit_pos / 8U];
          const unsigned shift = 8U - bit_depth - static_cast<unsigned>(bit_pos % 8U);
          return static_cast<std::uint8_t>((byte >> shift) & ((1U << bit_depth) - 1U));
        };

        std::uint8_t r = 0, g = 0, b_ch = 0, a_ch = 255U;
        if (color_type == 3) {
          const std::size_t idx =
              (bit_depth < 8) ? read_subbyte(static_cast<std::size_t>(px))
                              : cur[static_cast<std::size_t>(px)];
          if (idx * 3U + 2U < plte.size()) {
            r = plte[idx * 3U + 0U];
            g = plte[idx * 3U + 1U];
            b_ch = plte[idx * 3U + 2U];
          }
          if (idx < trns.size()) {
            a_ch = trns[idx];
          }
        } else if (color_type == 0) {
          std::uint16_t raw_g = 0;
          if (bit_depth < 8) {
            const std::uint8_t v = read_subbyte(static_cast<std::size_t>(px));
            raw_g = v;
            const std::uint8_t scaled = static_cast<std::uint8_t>(
                (static_cast<std::uint32_t>(v) * 255U) / ((1U << bit_depth) - 1U));
            r = g = b_ch = scaled;
          } else if (bit_depth == 8) {
            raw_g = cur[static_cast<std::size_t>(px)];
            r = g = b_ch = static_cast<std::uint8_t>(raw_g);
          } else {
            raw_g = read_u16_be(cur.data() + static_cast<std::size_t>(px) * 2U);
            r = g = b_ch = static_cast<std::uint8_t>(raw_g >> 8);
          }
          if (trns.size() >= 2 && read_u16_be(trns.data()) == raw_g) {
            a_ch = 0U;
          }
        } else if (color_type == 2) {
          if (bit_depth == 8) {
            const std::size_t off = static_cast<std::size_t>(px) * 3U;
            r = cur[off];
            g = cur[off + 1U];
            b_ch = cur[off + 2U];
            if (trns.size() >= 6 && read_u16_be(trns.data()) == r &&
                read_u16_be(trns.data() + 2) == g &&
                read_u16_be(trns.data() + 4) == b_ch) {
              a_ch = 0U;
            }
          } else {
            const std::size_t off = static_cast<std::size_t>(px) * 6U;
            const std::uint16_t r16 = read_u16_be(cur.data() + off);
            const std::uint16_t g16 = read_u16_be(cur.data() + off + 2U);
            const std::uint16_t b16 = read_u16_be(cur.data() + off + 4U);
            r = static_cast<std::uint8_t>(r16 >> 8);
            g = static_cast<std::uint8_t>(g16 >> 8);
            b_ch = static_cast<std::uint8_t>(b16 >> 8);
            if (trns.size() >= 6 && read_u16_be(trns.data()) == r16 &&
                read_u16_be(trns.data() + 2) == g16 &&
                read_u16_be(trns.data() + 4) == b16) {
              a_ch = 0U;
            }
          }
        } else if (color_type == 4) {
          if (bit_depth == 8) {
            const std::size_t off = static_cast<std::size_t>(px) * 2U;
            r = g = b_ch = cur[off];
            a_ch = cur[off + 1U];
          } else {
            const std::size_t off = static_cast<std::size_t>(px) * 4U;
            r = g = b_ch = cur[off];
            a_ch = cur[off + 2U];
          }
        } else if (color_type == 6) {
          if (bit_depth == 8) {
            const std::size_t off = static_cast<std::size_t>(px) * 4U;
            r = cur[off];
            g = cur[off + 1U];
            b_ch = cur[off + 2U];
            a_ch = cur[off + 3U];
          } else {
            const std::size_t off = static_cast<std::size_t>(px) * 8U;
            r = cur[off];
            g = cur[off + 2U];
            b_ch = cur[off + 4U];
            a_ch = cur[off + 6U];
          }
        }
        out_px[0] = r;
        out_px[1] = g;
        out_px[2] = b_ch;
        out_px[3] = a_ch;
      }
      prev.swap(cur);
    }
  };

  std::size_t raw_off = 0;
  if (interlace == 0) {
    decode_pass(raw_off, 0, 0, 1, 1);
  } else {
    static constexpr int kX0[7] = {0, 4, 0, 2, 0, 1, 0};
    static constexpr int kY0[7] = {0, 0, 4, 0, 2, 0, 1};
    static constexpr int kDx[7] = {8, 8, 4, 4, 2, 2, 1};
    static constexpr int kDy[7] = {8, 8, 8, 4, 4, 2, 2};
    for (int p = 0; p < 7; ++p) {
      decode_pass(raw_off, kX0[p], kY0[p], kDx[p], kDy[p]);
    }
  }
  return frame;
}

std::vector<std::uint8_t> encode_png(const ImageFrame& frame) {
  const bool alpha = frame_has_transparency(frame);
  const std::size_t w = static_cast<std::size_t>(frame.width);
  const std::size_t h = static_cast<std::size_t>(frame.height);
  const std::size_t channels = alpha ? 4U : 3U;

  std::vector<std::uint8_t> raw;
  raw.reserve(h * (1U + w * channels));
  for (std::size_t y = 0; y < h; ++y) {
    raw.push_back(0U);  // Фильтр None.
    const std::uint8_t* row = frame.rgba.data() + y * w * 4U;
    if (alpha) {
      raw.insert(raw.end(), row, row + w * 4U);
    } else {
      for (std::size_t x = 0; x < w; ++x) {
        raw.push_back(row[x * 4U + 0U]);
        raw.push_back(row[x * 4U + 1U]);
        raw.push_back(row[x * 4U + 2U]);
      }
    }
  }

  uLongf comp_bound = ::compressBound(static_cast<uLong>(raw.size()));
  std::vector<std::uint8_t> comp(comp_bound);
  if (::compress2(comp.data(), &comp_bound, raw.data(),
                  static_cast<uLong>(raw.size()), Z_DEFAULT_COMPRESSION) != Z_OK) {
    throw ThumbnailError("PNG zlib compression failed");
  }
  comp.resize(static_cast<std::size_t>(comp_bound));

  std::vector<std::uint8_t> out = {0x89, 0x50, 0x4E, 0x47,
                                   0x0D, 0x0A, 0x1A, 0x0A};
  std::vector<std::uint8_t> ihdr;
  ihdr.reserve(13);
  write_u32_be(ihdr, static_cast<std::uint32_t>(w));
  write_u32_be(ihdr, static_cast<std::uint32_t>(h));
  ihdr.push_back(8U);
  ihdr.push_back(alpha ? 6U : 2U);
  ihdr.push_back(0U);
  ihdr.push_back(0U);
  ihdr.push_back(0U);
  append_png_chunk(out, "IHDR", ihdr);
  append_png_chunk(out, "IDAT", comp);
  append_png_chunk(out, "IEND", {});
  return out;
}

#endif  // PCP_HAS_PNG

// Декодирует PNG или анимированный APNG (с учётом eXIf, acTL, fcTL, fdAT).
DecodedImage decode_png_or_apng(std::span<const std::uint8_t> data,
                                std::int64_t max_pixels) {
  static constexpr std::array<std::uint8_t, 8> kPngSig = {
      0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A};
  if (data.size() < 33 || std::memcmp(data.data(), kPngSig.data(), 8) != 0) {
    throw ThumbnailError("Invalid PNG header");
  }

  struct ApngFrameSpec {
    std::uint32_t width = 0;
    std::uint32_t height = 0;
    std::uint32_t x_offset = 0;
    std::uint32_t y_offset = 0;
    std::uint16_t delay_num = 0;
    std::uint16_t delay_den = 100;
    std::uint8_t dispose_op = 0;
    std::uint8_t blend_op = 0;
    std::vector<std::uint8_t> idat_bytes;
  };

  std::int64_t canvas_w = 0;
  std::int64_t canvas_h = 0;
  std::array<std::uint8_t, 13> ihdr_payload{};
  bool seen_ihdr = false;
  bool has_alpha = false;
  std::optional<TransposeMethod> orient;
  bool seen_actl = false;
  std::uint32_t actl_num_frames = 0;
  std::uint32_t actl_num_plays = 0;

  std::vector<std::uint8_t> plte_chunk;
  std::vector<std::uint8_t> trns_chunk;
  std::vector<ApngFrameSpec> apng_frames;
  bool seen_idat = false;

  std::size_t pos = 8;
  while (pos + 12 <= data.size()) {
    const std::uint32_t len = read_u32_be(data.data() + pos);
    const char* type = reinterpret_cast<const char*>(data.data() + pos + 4);
    if (pos + 12ULL + len > data.size()) {
      break;
    }
    const auto payload = data.subspan(pos + 8, len);

    if (std::memcmp(type, "IHDR", 4) == 0 && len >= 13) {
      canvas_w = static_cast<std::int64_t>(read_u32_be(payload.data()));
      canvas_h = static_cast<std::int64_t>(read_u32_be(payload.data() + 4));
      validate_image_dimensions(canvas_w, canvas_h, max_pixels);
      std::memcpy(ihdr_payload.data(), payload.data(), 13);
      const std::uint8_t color_type = payload[9];
      if (color_type == 4 || color_type == 6) {
        has_alpha = true;
      }
      seen_ihdr = true;
    } else if (std::memcmp(type, "tRNS", 4) == 0) {
      has_alpha = true;
      trns_chunk.assign(payload.begin(), payload.end());
    } else if (std::memcmp(type, "PLTE", 4) == 0) {
      plte_chunk.assign(payload.begin(), payload.end());
    } else if (std::memcmp(type, "eXIf", 4) == 0) {
      if (!orient) {
        orient = parse_exif_orientation(payload);
      }
    } else if (std::memcmp(type, "acTL", 4) == 0 && len >= 8) {
      seen_actl = true;
      actl_num_frames = read_u32_be(payload.data());
      actl_num_plays = read_u32_be(payload.data() + 4);
    } else if (std::memcmp(type, "fcTL", 4) == 0 && len >= 26) {
      if (apng_frames.size() < kMaxAnimationFrames) {
        ApngFrameSpec spec;
        spec.width = read_u32_be(payload.data() + 4);
        spec.height = read_u32_be(payload.data() + 8);
        spec.x_offset = read_u32_be(payload.data() + 12);
        spec.y_offset = read_u32_be(payload.data() + 16);
        spec.delay_num = read_u16_be(payload.data() + 20);
        spec.delay_den = read_u16_be(payload.data() + 22);
        spec.dispose_op = payload[24];
        spec.blend_op = payload[25];
        apng_frames.push_back(std::move(spec));
      }
    } else if (std::memcmp(type, "IDAT", 4) == 0) {
      seen_idat = true;
      // Если fcTL пришёл до IDAT, первый кадр анимации использует данные IDAT.
      if (!apng_frames.empty() && apng_frames.size() == 1) {
        apng_frames.back().idat_bytes.insert(
            apng_frames.back().idat_bytes.end(), payload.begin(), payload.end());
      }
    } else if (std::memcmp(type, "fdAT", 4) == 0 && len > 4) {
      if (!apng_frames.empty()) {
        apng_frames.back().idat_bytes.insert(
            apng_frames.back().idat_bytes.end(),
            payload.begin() + 4, payload.end());
      }
    } else if (std::memcmp(type, "IEND", 4) == 0) {
      break;
    }

    pos += 12ULL + len;
  }

  if (!seen_ihdr || !seen_idat) {
    throw ThumbnailError("Incomplete PNG data");
  }

  DecodedImage result;
  result.width = canvas_w;
  result.height = canvas_h;
  result.has_alpha_channel = has_alpha;
  result.transpose_method = orient;
  result.loop_count = static_cast<std::uint16_t>(
      std::min<std::uint32_t>(actl_num_plays, 65535U));

  // Проверяем, является ли изображение многокадровым APNG.
  if (seen_actl && actl_num_frames > 1 && apng_frames.size() > 1) {
    const std::int64_t total_pixel_budget = max_animation_total_pixels(max_pixels);
    const std::int64_t frame_pixels = canvas_w * canvas_h;
    std::int64_t used_pixels = 0;

    std::vector<std::uint8_t> canvas(
        static_cast<std::size_t>(canvas_w) * static_cast<std::size_t>(canvas_h) * 4U,
        0U);
    std::vector<std::uint8_t> saved_canvas;
    bool apng_ok = true;

    for (const auto& spec : apng_frames) {
      if (spec.idat_bytes.empty() || spec.width == 0 || spec.height == 0 ||
          static_cast<std::int64_t>(spec.x_offset) + spec.width > canvas_w ||
          static_cast<std::int64_t>(spec.y_offset) + spec.height > canvas_h) {
        apng_ok = false;
        break;
      }
      if (used_pixels + frame_pixels > total_pixel_budget) {
        break;
      }
      used_pixels += frame_pixels;

      // Собираем синтетический однокадровый PNG для данного кадра APNG.
      std::vector<std::uint8_t> sub_png(kPngSig.begin(), kPngSig.end());
      std::array<std::uint8_t, 13> sub_ihdr = ihdr_payload;
      sub_ihdr[0] = static_cast<std::uint8_t>((spec.width >> 24) & 0xFFU);
      sub_ihdr[1] = static_cast<std::uint8_t>((spec.width >> 16) & 0xFFU);
      sub_ihdr[2] = static_cast<std::uint8_t>((spec.width >> 8) & 0xFFU);
      sub_ihdr[3] = static_cast<std::uint8_t>(spec.width & 0xFFU);
      sub_ihdr[4] = static_cast<std::uint8_t>((spec.height >> 24) & 0xFFU);
      sub_ihdr[5] = static_cast<std::uint8_t>((spec.height >> 16) & 0xFFU);
      sub_ihdr[6] = static_cast<std::uint8_t>((spec.height >> 8) & 0xFFU);
      sub_ihdr[7] = static_cast<std::uint8_t>(spec.height & 0xFFU);
      append_png_chunk(sub_png, "IHDR", sub_ihdr);
      if (!plte_chunk.empty()) {
        append_png_chunk(sub_png, "PLTE", plte_chunk);
      }
      if (!trns_chunk.empty()) {
        append_png_chunk(sub_png, "tRNS", trns_chunk);
      }
      append_png_chunk(sub_png, "IDAT", spec.idat_bytes);
      append_png_chunk(sub_png, "IEND", {});

      ImageFrame sub_frame;
      try {
        sub_frame = decode_single_png(sub_png, max_pixels);
      } catch (const ThumbnailError&) {
        apng_ok = false;
        break;
      }

      if (spec.dispose_op == 2) {
        saved_canvas = canvas;
      }

      for (std::uint32_t fy = 0; fy < spec.height; ++fy) {
        const std::size_t cy = static_cast<std::size_t>(spec.y_offset + fy);
        for (std::uint32_t fx = 0; fx < spec.width; ++fx) {
          const std::size_t cx = static_cast<std::size_t>(spec.x_offset + fx);
          const std::uint8_t* sp =
              sub_frame.rgba.data() +
              (static_cast<std::size_t>(fy) * spec.width + fx) * 4U;
          std::uint8_t* dp =
              canvas.data() +
              (cy * static_cast<std::size_t>(canvas_w) + cx) * 4U;
          if (spec.blend_op == 0) {
            std::memcpy(dp, sp, 4);
          } else {
            blend_pixel_over(dp, sp[0], sp[1], sp[2], sp[3]);
          }
        }
      }

      ImageFrame out_frame;
      out_frame.width = canvas_w;
      out_frame.height = canvas_h;
      out_frame.rgba = canvas;
      const double den = (spec.delay_den == 0) ? 100.0 : static_cast<double>(spec.delay_den);
      out_frame.duration_ms = static_cast<std::uint32_t>(
          std::lround((static_cast<double>(spec.delay_num) * 1000.0) / den));
      result.frames.push_back(std::move(out_frame));

      if (spec.dispose_op == 1) {
        for (std::uint32_t fy = 0; fy < spec.height; ++fy) {
          const std::size_t cy = static_cast<std::size_t>(spec.y_offset + fy);
          std::memset(canvas.data() +
                          (cy * static_cast<std::size_t>(canvas_w) +
                           static_cast<std::size_t>(spec.x_offset)) *
                              4U,
                      0, static_cast<std::size_t>(spec.width) * 4U);
        }
      } else if (spec.dispose_op == 2 && !saved_canvas.empty()) {
        canvas = saved_canvas;
      }
    }

    if (apng_ok && result.frames.size() > 1) {
      return result;
    }
    result.frames.clear();
  }

  result.frames.push_back(decode_single_png(data, max_pixels));
  return result;
}

// ============================================================================
// Декодирование и кодирование WebP (статический и анимированный RFC 9649)
// Использует ТОЛЬКО libwebp (<webp/decode.h> и <webp/encode.h>)
// ============================================================================

#ifdef PCP_HAS_WEBP

DecodedImage decode_webp(std::span<const std::uint8_t> data,
                         std::int64_t max_pixels) {
  if (data.size() < 12 || std::memcmp(data.data(), "RIFF", 4) != 0 ||
      std::memcmp(data.data() + 8, "WEBP", 4) != 0) {
    throw ThumbnailError("Invalid WebP RIFF header");
  }

  bool has_vp8x = false;
  bool is_anim = false;
  bool has_alpha = false;
  std::int64_t canvas_w = 0;
  std::int64_t canvas_h = 0;
  std::uint16_t loop_count = 0;
  std::array<std::uint8_t, 4> bg_rgba{0, 0, 0, 0};
  std::optional<TransposeMethod> orient;
  std::vector<std::span<const std::uint8_t>> anmf_chunks;

  std::size_t pos = 12;
  while (pos + 8 <= data.size()) {
    const char* fourcc = reinterpret_cast<const char*>(data.data() + pos);
    const std::uint32_t chunk_size = read_u32_le(data.data() + pos + 4);
    if (pos + 8ULL + chunk_size > data.size()) {
      break;
    }
    const auto payload = data.subspan(pos + 8, chunk_size);
    if (std::memcmp(fourcc, "VP8X", 4) == 0 && chunk_size >= 10) {
      has_vp8x = true;
      const std::uint8_t flags = payload[0];
      is_anim = (flags & 0x02U) != 0;
      has_alpha = (flags & 0x10U) != 0;
      canvas_w = static_cast<std::int64_t>(read_u24_le(payload.data() + 4) + 1U);
      canvas_h = static_cast<std::int64_t>(read_u24_le(payload.data() + 7) + 1U);
      validate_image_dimensions(canvas_w, canvas_h, max_pixels);
    } else if (std::memcmp(fourcc, "VP8L", 4) == 0 ||
               std::memcmp(fourcc, "ALPH", 4) == 0) {
      has_alpha = true;
    } else if (std::memcmp(fourcc, "EXIF", 4) == 0) {
      if (!orient) {
        orient = parse_exif_orientation(payload);
      }
    } else if (std::memcmp(fourcc, "ANIM", 4) == 0 && chunk_size >= 6) {
      // ANIM хранит цвет фона в порядке BGRA.
      bg_rgba = {payload[2], payload[1], payload[0], payload[3]};
      loop_count = read_u16_le(payload.data() + 4);
    } else if (std::memcmp(fourcc, "ANMF", 4) == 0 && chunk_size > 16) {
      if (anmf_chunks.size() < kMaxAnimationFrames) {
        anmf_chunks.push_back(payload);
      }
    }
    pos += 8ULL + chunk_size + (chunk_size & 1U);
  }

  DecodedImage result;
  result.transpose_method = orient;
  result.has_alpha_channel = has_alpha;
  result.loop_count = loop_count;

  if (has_vp8x && is_anim && !anmf_chunks.empty()) {
    result.width = canvas_w;
    result.height = canvas_h;
    const std::int64_t total_pixel_budget = max_animation_total_pixels(max_pixels);
    const std::int64_t frame_pixels = canvas_w * canvas_h;
    std::int64_t used_pixels = 0;

    std::vector<std::uint8_t> canvas(
        static_cast<std::size_t>(canvas_w) * static_cast<std::size_t>(canvas_h) * 4U,
        0U);

    for (const auto& anmf : anmf_chunks) {
      if (used_pixels + frame_pixels > total_pixel_budget) {
        break;
      }
      const std::int64_t fx = static_cast<std::int64_t>(read_u24_le(anmf.data())) * 2;
      const std::int64_t fy = static_cast<std::int64_t>(read_u24_le(anmf.data() + 3)) * 2;
      const std::int64_t fw = static_cast<std::int64_t>(read_u24_le(anmf.data() + 6) + 1U);
      const std::int64_t fh = static_cast<std::int64_t>(read_u24_le(anmf.data() + 9) + 1U);
      const std::uint32_t dur_ms = read_u24_le(anmf.data() + 12);
      const std::uint8_t flags = anmf[15];
      const bool no_blend = (flags & 0x02U) != 0;
      const bool dispose_bg = (flags & 0x01U) != 0;

      if (fw <= 0 || fh <= 0 || fx < 0 || fy < 0 ||
          fx + fw > canvas_w || fy + fh > canvas_h) {
        throw ThumbnailError("Invalid WebP ANMF frame geometry");
      }

      // Оборачиваем подпоток кадра в минимальный контейнер RIFF/WEBP для WebPDecodeRGBA.
      const auto sub_data = anmf.subspan(16);
      std::vector<std::uint8_t> frame_riff;
      frame_riff.reserve(12U + sub_data.size());
      frame_riff.insert(frame_riff.end(), {'R', 'I', 'F', 'F'});
      write_u32_le(frame_riff, static_cast<std::uint32_t>(4U + sub_data.size()));
      frame_riff.insert(frame_riff.end(), {'W', 'E', 'B', 'P'});
      frame_riff.insert(frame_riff.end(), sub_data.begin(), sub_data.end());

      int dec_w = 0;
      int dec_h = 0;
      if (!WebPGetInfo(frame_riff.data(), frame_riff.size(), &dec_w, &dec_h) ||
          dec_w != fw || dec_h != fh) {
        throw ThumbnailError("Failed to inspect WebP animation frame");
      }

      std::uint8_t* decoded = WebPDecodeRGBA(
          frame_riff.data(), frame_riff.size(), &dec_w, &dec_h);
      if (decoded == nullptr) {
        throw ThumbnailError("Failed to decode WebP animation frame");
      }

      for (std::int64_t y = 0; y < fh; ++y) {
        const std::size_t cy = static_cast<std::size_t>(fy + y);
        for (std::int64_t x = 0; x < fw; ++x) {
          const std::size_t cx = static_cast<std::size_t>(fx + x);
          const std::uint8_t* sp =
              decoded + (static_cast<std::size_t>(y) * static_cast<std::size_t>(fw) +
                         static_cast<std::size_t>(x)) *
                            4U;
          std::uint8_t* dp =
              canvas.data() + (cy * static_cast<std::size_t>(canvas_w) + cx) * 4U;
          if (no_blend) {
            std::memcpy(dp, sp, 4);
          } else {
            blend_pixel_over(dp, sp[0], sp[1], sp[2], sp[3]);
          }
        }
      }
      WebPFree(decoded);

      used_pixels += frame_pixels;

      ImageFrame frame;
      frame.width = canvas_w;
      frame.height = canvas_h;
      frame.rgba = canvas;
      frame.duration_ms = dur_ms;
      result.frames.push_back(std::move(frame));

      if (dispose_bg) {
        for (std::int64_t y = 0; y < fh; ++y) {
          const std::size_t cy = static_cast<std::size_t>(fy + y);
          for (std::int64_t x = 0; x < fw; ++x) {
            const std::size_t cx = static_cast<std::size_t>(fx + x);
            std::uint8_t* dp =
                canvas.data() + (cy * static_cast<std::size_t>(canvas_w) + cx) * 4U;
            std::memcpy(dp, bg_rgba.data(), 4);
          }
        }
      }
    }

    if (!result.frames.empty()) {
      return result;
    }
  }

  // Статический WebP.
  int w = 0;
  int h = 0;
  if (!WebPGetInfo(data.data(), data.size(), &w, &h)) {
    throw ThumbnailError("Invalid WebP image");
  }
  validate_image_dimensions(w, h, max_pixels);

  std::uint8_t* decoded = WebPDecodeRGBA(data.data(), data.size(), &w, &h);
  if (decoded == nullptr) {
    throw ThumbnailError("Failed to decode WebP image");
  }

  result.width = w;
  result.height = h;

  ImageFrame frame;
  frame.width = w;
  frame.height = h;
  const std::size_t n =
      static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 4U;
  frame.rgba.assign(decoded, decoded + n);
  WebPFree(decoded);

  if (!result.has_alpha_channel && frame_has_transparency(frame)) {
    result.has_alpha_channel = true;
  }
  result.frames.push_back(std::move(frame));
  return result;
}

std::vector<std::uint8_t> encode_static_webp(const ImageFrame& frame,
                                             int quality) {
  std::uint8_t* out_ptr = nullptr;
  std::size_t out_size = 0;
  const int w = static_cast<int>(frame.width);
  const int h = static_cast<int>(frame.height);

  if (frame_has_transparency(frame)) {
    out_size = WebPEncodeRGBA(frame.rgba.data(), w, h, w * 4,
                              static_cast<float>(quality), &out_ptr);
  } else {
    std::vector<std::uint8_t> rgb(
        static_cast<std::size_t>(w) * static_cast<std::size_t>(h) * 3U);
    for (std::size_t i = 0, n = static_cast<std::size_t>(w) * h; i < n; ++i) {
      rgb[i * 3U + 0U] = frame.rgba[i * 4U + 0U];
      rgb[i * 3U + 1U] = frame.rgba[i * 4U + 1U];
      rgb[i * 3U + 2U] = frame.rgba[i * 4U + 2U];
    }
    out_size = WebPEncodeRGB(rgb.data(), w, h, w * 3,
                             static_cast<float>(quality), &out_ptr);
  }

  if (out_ptr == nullptr || out_size == 0) {
    if (out_ptr != nullptr) {
      WebPFree(out_ptr);
    }
    throw ThumbnailError("Failed to encode WebP image");
  }
  std::vector<std::uint8_t> result(out_ptr, out_ptr + out_size);
  WebPFree(out_ptr);
  return result;
}

// Извлекает полезные чанки кадра ([ALPH], VP8 / VP8L) из однокадрового RIFF/WEBP
// (пропуская заголовок RIFF и возможный VP8X, согласно RFC 9649 §2.7.1).
std::vector<std::uint8_t> extract_webp_anmf_bitstream(
    std::span<const std::uint8_t> single_webp,
    bool& frame_used_alpha) {
  if (single_webp.size() < 12 ||
      std::memcmp(single_webp.data(), "RIFF", 4) != 0 ||
      std::memcmp(single_webp.data() + 8, "WEBP", 4) != 0) {
    throw ThumbnailError("Unexpected WebP encoder output");
  }
  std::vector<std::uint8_t> sub;
  std::size_t pos = 12;
  while (pos + 8 <= single_webp.size()) {
    const char* fourcc = reinterpret_cast<const char*>(single_webp.data() + pos);
    const std::uint32_t sz = read_u32_le(single_webp.data() + pos + 4);
    const std::size_t padded = static_cast<std::size_t>(sz) + (sz & 1U);
    if (pos + 8U + sz > single_webp.size()) {
      break;
    }
    if (std::memcmp(fourcc, "ALPH", 4) == 0 ||
        std::memcmp(fourcc, "VP8 ", 4) == 0 ||
        std::memcmp(fourcc, "VP8L", 4) == 0) {
      if (std::memcmp(fourcc, "ALPH", 4) == 0 ||
          std::memcmp(fourcc, "VP8L", 4) == 0) {
        frame_used_alpha = true;
      }
      const std::size_t copy_len =
          std::min<std::size_t>(8U + padded, single_webp.size() - pos);
      sub.insert(sub.end(), single_webp.data() + pos,
                 single_webp.data() + pos + copy_len);
      if ((sz & 1U) != 0 && copy_len == 8U + sz) {
        sub.push_back(0U);
      }
    }
    pos += 8U + padded;
  }
  if (sub.empty()) {
    throw ThumbnailError("Encoded WebP frame contained no bitstream chunks");
  }
  return sub;
}

#else

DecodedImage decode_webp(std::span<const std::uint8_t> /*data*/,
                         std::int64_t /*max_pixels*/) {
  throw ThumbnailError("WebP support is not compiled in (PCP_HAS_WEBP not defined)");
}

std::vector<std::uint8_t> encode_static_webp(const ImageFrame& /*frame*/,
                                             int /*quality*/) {
  throw ThumbnailError("WebP encoding is not compiled in (PCP_HAS_WEBP not defined)");
}

#endif  // PCP_HAS_WEBP

// ============================================================================
// Встроенный C++23 декодер GIF87a / GIF89a (LZW + GCE + анимация)
// ============================================================================

std::vector<std::uint8_t> gif_lzw_decode(std::span<const std::uint8_t> packed,
                                         std::uint8_t min_code_size,
                                         std::size_t expected_pixels) {
  if (min_code_size < 2 || min_code_size > 8) {
    throw ThumbnailError("Invalid GIF LZW minimum code size");
  }

  const std::uint32_t clear_code = 1U << min_code_size;
  const std::uint32_t eoi_code = clear_code + 1U;
  std::uint32_t code_size = static_cast<std::uint32_t>(min_code_size) + 1U;
  std::uint32_t next_code = eoi_code + 1U;

  std::array<std::uint16_t, 4096> prefix{};
  std::array<std::uint8_t, 4096> suffix{};
  std::array<std::uint8_t, 4096> stack{};

  for (std::uint32_t i = 0; i < clear_code; ++i) {
    prefix[i] = 0;
    suffix[i] = static_cast<std::uint8_t>(i);
  }

  std::vector<std::uint8_t> out;
  out.reserve(expected_pixels);

  std::size_t bit_pos = 0;
  const std::size_t total_bits = packed.size() * 8U;
  std::uint32_t prev_code = 0xFFFFFFFFU;
  std::uint8_t first_char = 0;

  auto read_code = [&](std::uint32_t width) -> std::optional<std::uint32_t> {
    if (bit_pos + width > total_bits) {
      return std::nullopt;
    }
    std::uint32_t val = 0;
    for (std::uint32_t b = 0; b < width; ++b) {
      const std::size_t idx = bit_pos + b;
      const std::uint32_t bit = (packed[idx >> 3] >> (idx & 7U)) & 1U;
      val |= (bit << b);
    }
    bit_pos += width;
    return val;
  };

  while (out.size() < expected_pixels) {
    const auto opt_code = read_code(code_size);
    if (!opt_code.has_value()) {
      break;
    }
    const std::uint32_t code = *opt_code;

    if (code == clear_code) {
      code_size = static_cast<std::uint32_t>(min_code_size) + 1U;
      next_code = eoi_code + 1U;
      prev_code = 0xFFFFFFFFU;
      continue;
    }
    if (code == eoi_code) {
      break;
    }

    std::size_t stack_top = 0;
    std::uint32_t cur = code;

    if (prev_code == 0xFFFFFFFFU) {
      if (cur >= clear_code) {
        // Некорректный первый код после CLEAR — пропускаем.
        continue;
      }
      first_char = static_cast<std::uint8_t>(cur);
      out.push_back(first_char);
      prev_code = cur;
      continue;
    }

    if (cur == next_code) {
      if (stack_top < stack.size()) {
        stack[stack_top++] = first_char;
      }
      cur = prev_code;
    } else if (cur > next_code) {
      // Повреждённый код в потоке — прекращаем чтение текущего кадра.
      break;
    }

    while (cur >= clear_code && stack_top < stack.size()) {
      stack[stack_top++] = suffix[cur];
      cur = prefix[cur];
    }
    first_char = suffix[cur];
    if (stack_top < stack.size()) {
      stack[stack_top++] = first_char;
    }

    while (stack_top > 0 && out.size() < expected_pixels) {
      out.push_back(stack[--stack_top]);
    }

    if (next_code < 4096U) {
      prefix[next_code] = static_cast<std::uint16_t>(prev_code);
      suffix[next_code] = first_char;
      ++next_code;
      if (next_code == (1U << code_size) && code_size < 12U) {
        ++code_size;
      }
    }
    prev_code = code;
  }

  return out;
}

DecodedImage decode_gif(std::span<const std::uint8_t> data,
                        std::int64_t max_pixels) {
  if (data.size() < 13 ||
      (std::memcmp(data.data(), "GIF87a", 6) != 0 &&
       std::memcmp(data.data(), "GIF89a", 6) != 0)) {
    throw ThumbnailError("Invalid GIF header");
  }

  const std::int64_t canvas_w = static_cast<std::int64_t>(read_u16_le(data.data() + 6));
  const std::int64_t canvas_h = static_cast<std::int64_t>(read_u16_le(data.data() + 8));
  validate_image_dimensions(canvas_w, canvas_h, max_pixels);

  const std::uint8_t lsd_packed = data[10];
  std::size_t pos = 13;

  std::vector<std::uint8_t> gct;
  if ((lsd_packed & 0x80U) != 0) {
    const std::size_t gct_entries = std::size_t{1} << ((lsd_packed & 0x07U) + 1U);
    const std::size_t gct_bytes = gct_entries * 3U;
    if (pos + gct_bytes > data.size()) {
      throw ThumbnailError("Truncated GIF global color table");
    }
    gct.assign(data.data() + pos, data.data() + pos + gct_bytes);
    pos += gct_bytes;
  }

  DecodedImage result;
  result.width = canvas_w;
  result.height = canvas_h;
  result.has_alpha_channel = false;

  const std::int64_t total_pixel_budget = max_animation_total_pixels(max_pixels);
  const std::int64_t frame_pixels = canvas_w * canvas_h;
  std::int64_t used_pixels = 0;

  std::vector<std::uint8_t> canvas(
      static_cast<std::size_t>(canvas_w) * static_cast<std::size_t>(canvas_h) * 4U,
      0U);
  std::vector<std::uint8_t> prev_canvas;

  bool has_gce = false;
  std::uint8_t gce_disposal = 0;
  bool gce_has_transparent = false;
  std::uint8_t gce_transparent_idx = 0;
  std::uint32_t gce_delay_ms = 0;

  auto skip_subblocks = [&]() {
    while (pos < data.size()) {
      const std::uint8_t block_len = data[pos++];
      if (block_len == 0) {
        break;
      }
      if (pos + block_len > data.size()) {
        pos = data.size();
        break;
      }
      pos += block_len;
    }
  };

  while (pos < data.size()) {
    const std::uint8_t introducer = data[pos++];
    if (introducer == 0x3B) {
      // GIF Trailer.
      break;
    }

    if (introducer == 0x21) {
      // Extension block.
      if (pos >= data.size()) {
        break;
      }
      const std::uint8_t label = data[pos++];
      if (label == 0xF9 && pos + 6 <= data.size() && data[pos] == 4) {
        const std::uint8_t packed = data[pos + 1];
        gce_disposal = static_cast<std::uint8_t>((packed >> 2) & 0x07U);
        gce_has_transparent = (packed & 0x01U) != 0;
        gce_delay_ms = static_cast<std::uint32_t>(read_u16_le(data.data() + pos + 2)) * 10U;
        gce_transparent_idx = data[pos + 4];
        has_gce = true;
        if (gce_has_transparent) {
          result.has_alpha_channel = true;
        }
        pos += 5;
        skip_subblocks();
      } else if (label == 0xFF && pos + 12 <= data.size() && data[pos] == 11) {
        const bool is_netscape =
            std::memcmp(data.data() + pos + 1, "NETSCAPE2.0", 11) == 0 ||
            std::memcmp(data.data() + pos + 1, "ANIMEXTS1.0", 11) == 0;
        pos += 12;
        if (is_netscape && pos + 4 <= data.size() && data[pos] == 3 &&
            data[pos + 1] == 1) {
          result.loop_count = read_u16_le(data.data() + pos + 2);
          pos += 4;
        }
        skip_subblocks();
      } else {
        skip_subblocks();
      }
      continue;
    }

    if (introducer == 0x2C) {
      // Image Descriptor.
      if (pos + 9 > data.size()) {
        break;
      }
      const std::int64_t left = static_cast<std::int64_t>(read_u16_le(data.data() + pos));
      const std::int64_t top = static_cast<std::int64_t>(read_u16_le(data.data() + pos + 2));
      const std::int64_t img_w = static_cast<std::int64_t>(read_u16_le(data.data() + pos + 4));
      const std::int64_t img_h = static_cast<std::int64_t>(read_u16_le(data.data() + pos + 6));
      const std::uint8_t img_packed = data[pos + 8];
      pos += 9;

      const bool has_lct = (img_packed & 0x80U) != 0;
      const bool interlaced = (img_packed & 0x40U) != 0;

      std::vector<std::uint8_t> lct;
      if (has_lct) {
        const std::size_t lct_entries = std::size_t{1} << ((img_packed & 0x07U) + 1U);
        const std::size_t lct_bytes = lct_entries * 3U;
        if (pos + lct_bytes > data.size()) {
          throw ThumbnailError("Truncated GIF local color table");
        }
        lct.assign(data.data() + pos, data.data() + pos + lct_bytes);
        pos += lct_bytes;
      }

      if (pos >= data.size()) {
        break;
      }
      const std::uint8_t min_code_size = data[pos++];

      std::vector<std::uint8_t> lzw_data;
      while (pos < data.size()) {
        const std::uint8_t block_len = data[pos++];
        if (block_len == 0) {
          break;
        }
        if (pos + block_len > data.size()) {
          lzw_data.insert(lzw_data.end(), data.data() + pos, data.data() + data.size());
          pos = data.size();
          break;
        }
        lzw_data.insert(lzw_data.end(), data.data() + pos, data.data() + pos + block_len);
        pos += block_len;
      }

      if (img_w <= 0 || img_h <= 0 || result.frames.size() >= kMaxAnimationFrames ||
          used_pixels + frame_pixels > total_pixel_budget) {
        has_gce = false;
        continue;
      }

      const std::vector<std::uint8_t>& palette = has_lct ? lct : gct;
      const std::size_t expected_px =
          static_cast<std::size_t>(img_w) * static_cast<std::size_t>(img_h);
      const auto indices = gif_lzw_decode(lzw_data, min_code_size, expected_px);

      if (gce_disposal == 3) {
        prev_canvas = canvas;
      }

      if (left > 0 || top > 0 || left + img_w < canvas_w || top + img_h < canvas_h) {
        result.has_alpha_channel = true;
      }

      auto write_row = [&](std::int64_t src_row, std::int64_t dst_local_y) {
        const std::int64_t cy = top + dst_local_y;
        if (cy < 0 || cy >= canvas_h) {
          return;
        }
        for (std::int64_t x = 0; x < img_w; ++x) {
          const std::int64_t cx = left + x;
          if (cx < 0 || cx >= canvas_w) {
            continue;
          }
          const std::size_t idx_pos =
              static_cast<std::size_t>(src_row) * static_cast<std::size_t>(img_w) +
              static_cast<std::size_t>(x);
          if (idx_pos >= indices.size()) {
            continue;
          }
          const std::uint8_t color_idx = indices[idx_pos];
          if (gce_has_transparent && color_idx == gce_transparent_idx) {
            continue;
          }
          std::uint8_t* dp =
              canvas.data() +
              (static_cast<std::size_t>(cy) * static_cast<std::size_t>(canvas_w) +
               static_cast<std::size_t>(cx)) *
                  4U;
          if (static_cast<std::size_t>(color_idx) * 3U + 2U < palette.size()) {
            dp[0] = palette[static_cast<std::size_t>(color_idx) * 3U + 0U];
            dp[1] = palette[static_cast<std::size_t>(color_idx) * 3U + 1U];
            dp[2] = palette[static_cast<std::size_t>(color_idx) * 3U + 2U];
            dp[3] = 255U;
          } else {
            dp[0] = dp[1] = dp[2] = 0U;
            dp[3] = 255U;
          }
        }
      };

      if (!interlaced) {
        for (std::int64_t y = 0; y < img_h; ++y) {
          write_row(y, y);
        }
      } else {
        static constexpr std::int64_t kPassStart[4] = {0, 4, 2, 1};
        static constexpr std::int64_t kPassStep[4] = {8, 8, 4, 2};
        std::int64_t src_row = 0;
        for (int pass = 0; pass < 4; ++pass) {
          for (std::int64_t y = kPassStart[pass]; y < img_h; y += kPassStep[pass]) {
            write_row(src_row++, y);
          }
        }
      }

      used_pixels += frame_pixels;

      ImageFrame frame;
      frame.width = canvas_w;
      frame.height = canvas_h;
      frame.rgba = canvas;
      if (has_gce) {
        frame.duration_ms = gce_delay_ms;
      }
      result.frames.push_back(std::move(frame));

      if (gce_disposal == 2) {
        // Restore to background (прозрачный фон в современных декодерах GIF).
        result.has_alpha_channel = true;
        for (std::int64_t y = 0; y < img_h; ++y) {
          const std::int64_t cy = top + y;
          if (cy < 0 || cy >= canvas_h) {
            continue;
          }
          const std::int64_t x_begin = std::max<std::int64_t>(0, left);
          const std::int64_t x_end = std::min<std::int64_t>(canvas_w, left + img_w);
          if (x_end > x_begin) {
            std::memset(
                canvas.data() +
                    (static_cast<std::size_t>(cy) * static_cast<std::size_t>(canvas_w) +
                     static_cast<std::size_t>(x_begin)) *
                        4U,
                0, static_cast<std::size_t>(x_end - x_begin) * 4U);
          }
        }
      } else if (gce_disposal == 3 && !prev_canvas.empty()) {
        canvas = prev_canvas;
      }

      has_gce = false;
      gce_disposal = 0;
      gce_has_transparent = false;
      gce_transparent_idx = 0;
      gce_delay_ms = 0;
      continue;
    }

    // Неизвестный байт — завершаем разбор, если уже декодирован хотя бы один кадр.
    if (!result.frames.empty()) {
      break;
    }
    throw ThumbnailError("Corrupt GIF block stream");
  }

  if (result.frames.empty()) {
    throw ThumbnailError("GIF image contains no frames");
  }
  return result;
}

// ============================================================================
// Двухпроходный ресемплинг Lanczos-3 (преумноженный RGBA)
// ============================================================================

inline double lanczos3_weight(double x) noexcept {
  const double ax = std::abs(x);
  if (ax >= 3.0) {
    return 0.0;
  }
  if (ax < 1e-12) {
    return 1.0;
  }
  const double pix = std::numbers::pi * ax;
  const double pix3 = pix / 3.0;
  return (std::sin(pix) / pix) * (std::sin(pix3) / pix3);
}

struct ResampleTap {
  std::int64_t start = 0;
  std::int64_t count = 0;
  std::size_t weights_offset = 0;
};

struct ResamplePlan {
  std::vector<ResampleTap> taps;
  std::vector<double> weights;
};

ResamplePlan build_lanczos3_plan(std::int64_t src_len, std::int64_t dst_len) {
  ResamplePlan plan;
  plan.taps.resize(static_cast<std::size_t>(dst_len));

  const double scale = static_cast<double>(src_len) / static_cast<double>(dst_len);
  const double filter_scale = std::max(1.0, scale);
  const double support = 3.0 * filter_scale;

  for (std::int64_t i = 0; i < dst_len; ++i) {
    const double center = (static_cast<double>(i) + 0.5) * scale;
    const std::int64_t left = std::max<std::int64_t>(
        0, static_cast<std::int64_t>(std::floor(center - support)));
    const std::int64_t right = std::min<std::int64_t>(
        src_len, static_cast<std::int64_t>(std::ceil(center + support)));

    ResampleTap tap;
    tap.start = left;
    tap.count = std::max<std::int64_t>(0, right - left);
    tap.weights_offset = plan.weights.size();

    double sum = 0.0;
    for (std::int64_t s = left; s < right; ++s) {
      const double dist = ((static_cast<double>(s) + 0.5) - center) / filter_scale;
      const double w = lanczos3_weight(dist);
      plan.weights.push_back(w);
      sum += w;
    }

    if (sum != 0.0) {
      const double inv_sum = 1.0 / sum;
      for (std::int64_t k = 0; k < tap.count; ++k) {
        plan.weights[tap.weights_offset + static_cast<std::size_t>(k)] *= inv_sum;
      }
    } else if (tap.count > 0) {
      plan.weights[tap.weights_offset] = 1.0;
    }
    plan.taps[static_cast<std::size_t>(i)] = tap;
  }

  return plan;
}

[[nodiscard]] std::uint8_t clamp_u8(double v) noexcept {
  if (v <= 0.0) {
    return 0U;
  }
  if (v >= 255.0) {
    return 255U;
  }
  return static_cast<std::uint8_t>(std::lround(v));
}

}  // namespace

// ============================================================================
// Свободные функции форматов и EXIF
// ============================================================================

std::string_view image_format_name(ImageFormat fmt) noexcept {
  switch (fmt) {
    case ImageFormat::Jpeg: return "JPEG";
    case ImageFormat::Png: return "PNG";
    case ImageFormat::Webp: return "WEBP";
    case ImageFormat::Gif: return "GIF";
    case ImageFormat::Unknown:
    default: return "UNKNOWN";
  }
}

ImageFormat detect_image_format(std::span<const std::uint8_t> data) noexcept {
  if (data.size() >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) {
    return ImageFormat::Jpeg;
  }
  if (data.size() >= 8 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E &&
      data[3] == 0x47 && data[4] == 0x0D && data[5] == 0x0A && data[6] == 0x1A &&
      data[7] == 0x0A) {
    return ImageFormat::Png;
  }
  if (data.size() >= 12 && std::memcmp(data.data(), "RIFF", 4) == 0 &&
      std::memcmp(data.data() + 8, "WEBP", 4) == 0) {
    return ImageFormat::Webp;
  }
  if (data.size() >= 6 && (std::memcmp(data.data(), "GIF87a", 6) == 0 ||
                           std::memcmp(data.data(), "GIF89a", 6) == 0)) {
    return ImageFormat::Gif;
  }
  return ImageFormat::Unknown;
}

std::optional<TransposeMethod> parse_exif_orientation(
    std::span<const std::uint8_t> exif_bytes) noexcept {
  if (exif_bytes.size() >= 6 &&
      std::memcmp(exif_bytes.data(), "Exif\0\0", 6) == 0) {
    exif_bytes = exif_bytes.subspan(6);
  }
  if (exif_bytes.size() < 8) {
    return std::nullopt;
  }

  bool little_endian = false;
  if (exif_bytes[0] == 'I' && exif_bytes[1] == 'I') {
    little_endian = true;
  } else if (exif_bytes[0] == 'M' && exif_bytes[1] == 'M') {
    little_endian = false;
  } else {
    return std::nullopt;
  }

  auto get_u16 = [&](std::size_t off) -> std::uint16_t {
    return little_endian ? read_u16_le(exif_bytes.data() + off)
                         : read_u16_be(exif_bytes.data() + off);
  };
  auto get_u32 = [&](std::size_t off) -> std::uint32_t {
    return little_endian ? read_u32_le(exif_bytes.data() + off)
                         : read_u32_be(exif_bytes.data() + off);
  };

  if (get_u16(2) != 42U) {
    return std::nullopt;
  }

  const std::uint32_t ifd_offset = get_u32(4);
  if (ifd_offset < 8U || static_cast<std::size_t>(ifd_offset) + 2U > exif_bytes.size()) {
    return std::nullopt;
  }

  const std::uint16_t num_entries = get_u16(ifd_offset);
  const std::size_t capped_entries = std::min<std::size_t>(num_entries, 512U);
  std::size_t entry_pos = static_cast<std::size_t>(ifd_offset) + 2U;

  for (std::size_t i = 0; i < capped_entries; ++i) {
    if (entry_pos + 12U > exif_bytes.size()) {
      break;
    }
    const std::uint16_t tag = get_u16(entry_pos);
    const std::uint16_t field_type = get_u16(entry_pos + 2U);
    const std::uint32_t count = get_u32(entry_pos + 4U);
    if (tag == EXIF_ORIENTATION_TAG && count >= 1U) {
      std::uint32_t orientation = 0;
      if (field_type == 3U) {
        // TIFF SHORT: хранится в первых 2 байтах поля value/offset.
        orientation = get_u16(entry_pos + 8U);
      } else if (field_type == 4U) {
        // TIFF LONG.
        orientation = get_u32(entry_pos + 8U);
      }
      if (orientation >= 2U && orientation <= 8U) {
        return static_cast<TransposeMethod>(orientation);
      }
      return std::nullopt;
    }
    entry_pos += 12U;
  }

  return std::nullopt;
}

// ============================================================================
// Thumbnailer
// ============================================================================

std::atomic<std::int64_t> Thumbnailer::max_image_pixels_{DEFAULT_MAX_IMAGE_PIXELS};

void Thumbnailer::set_limits(std::int64_t max_image_pixels) noexcept {
  max_image_pixels_.store(max_image_pixels, std::memory_order_release);
}

std::int64_t Thumbnailer::get_limits() noexcept {
  return max_image_pixels_.load(std::memory_order_acquire);
}

bool Thumbnailer::is_supported_output_type(std::string_view output_type) noexcept {
  const std::string lower = to_lower_ascii(output_type);
  return lower == "image/jpeg" || lower == "image/png" || lower == "image/webp";
}

Thumbnailer::Thumbnailer(const std::string& input_path) {
  std::ifstream in(input_path, std::ios::binary | std::ios::ate);
  if (!in.is_open()) {
    throw ThumbnailError("Cannot open image file: " + input_path);
  }
  const std::streamoff file_size = in.tellg();
  if (file_size <= 0) {
    throw ThumbnailError("Image file is empty: " + input_path);
  }
  in.seekg(0, std::ios::beg);
  std::vector<std::uint8_t> bytes(static_cast<std::size_t>(file_size));
  if (!in.read(reinterpret_cast<char*>(bytes.data()), file_size)) {
    throw ThumbnailError("Failed to read image file: " + input_path);
  }
  load_from_bytes(bytes);
}

Thumbnailer::Thumbnailer(std::span<const std::uint8_t> image_bytes) {
  load_from_bytes(image_bytes);
}

Thumbnailer::~Thumbnailer() noexcept { close(); }

void Thumbnailer::load_from_bytes(std::span<const std::uint8_t> bytes) {
  if (bytes.empty()) {
    throw ThumbnailError("Empty image data");
  }

  format_ = detect_image_format(bytes);
  if (format_ == ImageFormat::Unknown) {
    throw ThumbnailError("Unsupported or unrecognized image format");
  }

  const std::int64_t max_pixels = get_limits();
  DecodedImage decoded;
  switch (format_) {
    case ImageFormat::Jpeg:
      decoded = decode_jpeg(bytes, max_pixels);
      break;
    case ImageFormat::Png:
      decoded = decode_png_or_apng(bytes, max_pixels);
      break;
    case ImageFormat::Webp:
      decoded = decode_webp(bytes, max_pixels);
      break;
    case ImageFormat::Gif:
      decoded = decode_gif(bytes, max_pixels);
      break;
    case ImageFormat::Unknown:
    default:
      throw ThumbnailError("Unsupported image format");
  }

  if (decoded.frames.empty() || decoded.width <= 0 || decoded.height <= 0) {
    throw ThumbnailError("Decoded image has no valid frames");
  }

  width_ = decoded.width;
  height_ = decoded.height;
  has_alpha_channel_ = decoded.has_alpha_channel;
  transpose_method_ = decoded.transpose_method;
  loop_count_ = decoded.loop_count;
  frames_ = std::move(decoded.frames);
}

void Thumbnailer::ensure_open() const {
  if (closed_ || frames_.empty()) {
    throw ThumbnailError("Thumbnailer has been closed");
  }
}

ImageFrame Thumbnailer::transpose_frame(const ImageFrame& src,
                                        TransposeMethod method) {
  if (method == TransposeMethod::None || src.empty()) {
    return src;
  }

  const std::int64_t sw = src.width;
  const std::int64_t sh = src.height;
  const bool swaps_axes =
      method == TransposeMethod::Transpose ||
      method == TransposeMethod::Rotate270 ||
      method == TransposeMethod::Transverse ||
      method == TransposeMethod::Rotate90;

  ImageFrame dst;
  dst.width = swaps_axes ? sh : sw;
  dst.height = swaps_axes ? sw : sh;
  dst.duration_ms = src.duration_ms;
  dst.rgba.resize(src.rgba.size());

  const std::size_t sw_u = static_cast<std::size_t>(sw);
  const std::size_t dw_u = static_cast<std::size_t>(dst.width);

  for (std::int64_t y = 0; y < sh; ++y) {
    for (std::int64_t x = 0; x < sw; ++x) {
      std::int64_t dx = x;
      std::int64_t dy = y;
      switch (method) {
        case TransposeMethod::FlipLeftRight:
          dx = sw - 1 - x;
          dy = y;
          break;
        case TransposeMethod::Rotate180:
          dx = sw - 1 - x;
          dy = sh - 1 - y;
          break;
        case TransposeMethod::FlipTopBottom:
          dx = x;
          dy = sh - 1 - y;
          break;
        case TransposeMethod::Transpose:
          dx = y;
          dy = x;
          break;
        case TransposeMethod::Rotate270:
          // 90° по часовой стрелке (EXIF orientation 6).
          dx = sh - 1 - y;
          dy = x;
          break;
        case TransposeMethod::Transverse:
          dx = sh - 1 - y;
          dy = sw - 1 - x;
          break;
        case TransposeMethod::Rotate90:
          // 90° против часовой стрелки (EXIF orientation 8).
          dx = y;
          dy = sw - 1 - x;
          break;
        case TransposeMethod::None:
        default:
          break;
      }

      const std::size_t src_off =
          (static_cast<std::size_t>(y) * sw_u + static_cast<std::size_t>(x)) * 4U;
      const std::size_t dst_off =
          (static_cast<std::size_t>(dy) * dw_u + static_cast<std::size_t>(dx)) * 4U;
      std::memcpy(dst.rgba.data() + dst_off, src.rgba.data() + src_off, 4);
    }
  }
  return dst;
}

std::pair<std::int64_t, std::int64_t> Thumbnailer::transpose() {
  auto span = pcp::logging::start_active_span("Thumbnailer.transpose");
  ensure_open();

  if (transpose_method_.has_value() && *transpose_method_ != TransposeMethod::None) {
    const TransposeMethod method = *transpose_method_;
    for (auto& frame : frames_) {
      frame = transpose_frame(frame, method);
    }
    width_ = frames_.front().width;
    height_ = frames_.front().height;
    transpose_method_.reset();
  }
  return {width_, height_};
}

std::pair<std::int64_t, std::int64_t> Thumbnailer::aspect(
    std::int64_t max_width, std::int64_t max_height) const {
  ensure_open();
  if (max_width <= 0 || max_height <= 0) {
    throw ThumbnailError("Thumbnail dimensions must be positive");
  }
  // Используем безопасную арифметику повышенной точности для исключения переполнения.
  if (mul_gt_i64(max_height, width_, max_width, height_)) {
    const std::int64_t out_h =
        std::max<std::int64_t>(1, mul_div_i64(max_width, height_, width_));
    return {max_width, out_h};
  }
  const std::int64_t out_w =
      std::max<std::int64_t>(1, mul_div_i64(max_height, width_, height_));
  return {out_w, max_height};
}

bool Thumbnailer::has_transparency() const noexcept {
  if (closed_ || frames_.empty() || !has_alpha_channel_) {
    return false;
  }
  return frame_has_transparency(frames_.front());
}

bool Thumbnailer::is_animated() const noexcept {
  if (closed_ || animation_broken_) {
    return false;
  }
  // JPEG (в т.ч. MPO) не считается анимированным форматом.
  if (format_ != ImageFormat::Gif && format_ != ImageFormat::Png &&
      format_ != ImageFormat::Webp) {
    return false;
  }
  return frames_.size() > 1;
}

ImageFrame Thumbnailer::resize_frame_lanczos(const ImageFrame& src,
                                             std::int64_t dst_width,
                                             std::int64_t dst_height) {
  if (src.empty() || dst_width <= 0 || dst_height <= 0) {
    throw ThumbnailError("Invalid resize parameters");
  }
  if (src.width == dst_width && src.height == dst_height) {
    return src;
  }

  const std::int64_t sw = src.width;
  const std::int64_t sh = src.height;
  const std::size_t sw_u = static_cast<std::size_t>(sw);
  const std::size_t sh_u = static_cast<std::size_t>(sh);
  const std::size_t dw_u = static_cast<std::size_t>(dst_width);
  const std::size_t dh_u = static_cast<std::size_t>(dst_height);

  // Проход 1: горизонтальный ресемплинг (sw x sh -> dst_width x sh) в преумноженном float RGBA.
  const ResamplePlan h_plan = build_lanczos3_plan(sw, dst_width);
  std::vector<double> tmp(dw_u * sh_u * 4U, 0.0);

  for (std::size_t y = 0; y < sh_u; ++y) {
    const std::uint8_t* src_row = src.rgba.data() + y * sw_u * 4U;
    double* tmp_row = tmp.data() + y * dw_u * 4U;

    for (std::size_t dx = 0; dx < dw_u; ++dx) {
      const auto& tap = h_plan.taps[dx];
      double acc_r = 0.0;
      double acc_g = 0.0;
      double acc_b = 0.0;
      double acc_a = 0.0;

      for (std::int64_t k = 0; k < tap.count; ++k) {
        const double w = h_plan.weights[tap.weights_offset + static_cast<std::size_t>(k)];
        const std::size_t sx = static_cast<std::size_t>(tap.start + k);
        const std::uint8_t* px = src_row + sx * 4U;
        const double a = static_cast<double>(px[3]) / 255.0;
        acc_r += w * static_cast<double>(px[0]) * a;
        acc_g += w * static_cast<double>(px[1]) * a;
        acc_b += w * static_cast<double>(px[2]) * a;
        acc_a += w * static_cast<double>(px[3]);
      }

      tmp_row[dx * 4U + 0U] = acc_r;
      tmp_row[dx * 4U + 1U] = acc_g;
      tmp_row[dx * 4U + 2U] = acc_b;
      tmp_row[dx * 4U + 3U] = acc_a;
    }
  }

  // Проход 2: вертикальный ресемплинг (dst_width x sh -> dst_width x dst_height).
  const ResamplePlan v_plan = build_lanczos3_plan(sh, dst_height);
  ImageFrame dst;
  dst.width = dst_width;
  dst.height = dst_height;
  dst.duration_ms = src.duration_ms;
  dst.rgba.resize(dw_u * dh_u * 4U);

  for (std::size_t dy = 0; dy < dh_u; ++dy) {
    const auto& tap = v_plan.taps[dy];
    std::uint8_t* dst_row = dst.rgba.data() + dy * dw_u * 4U;

    for (std::size_t dx = 0; dx < dw_u; ++dx) {
      double acc_r = 0.0;
      double acc_g = 0.0;
      double acc_b = 0.0;
      double acc_a = 0.0;

      for (std::int64_t k = 0; k < tap.count; ++k) {
        const double w = v_plan.weights[tap.weights_offset + static_cast<std::size_t>(k)];
        const std::size_t sy = static_cast<std::size_t>(tap.start + k);
        const double* px = tmp.data() + (sy * dw_u + dx) * 4U;
        acc_r += w * px[0];
        acc_g += w * px[1];
        acc_b += w * px[2];
        acc_a += w * px[3];
      }

      const std::uint8_t out_a = clamp_u8(acc_a);
      if (out_a == 0U) {
        dst_row[dx * 4U + 0U] = 0U;
        dst_row[dx * 4U + 1U] = 0U;
        dst_row[dx * 4U + 2U] = 0U;
        dst_row[dx * 4U + 3U] = 0U;
      } else {
        const double alpha_norm = std::clamp(acc_a / 255.0, 1.0 / 255.0, 1.0);
        dst_row[dx * 4U + 0U] = clamp_u8(acc_r / alpha_norm);
        dst_row[dx * 4U + 1U] = clamp_u8(acc_g / alpha_norm);
        dst_row[dx * 4U + 2U] = clamp_u8(acc_b / alpha_norm);
        dst_row[dx * 4U + 3U] = out_a;
      }
    }
  }

  return dst;
}

ImageFrame Thumbnailer::crop_frame(const ImageFrame& src,
                                   std::int64_t left,
                                   std::int64_t top,
                                   std::int64_t right,
                                   std::int64_t bottom) {
  if (src.empty() || right <= left || bottom <= top) {
    throw ThumbnailError("Invalid crop rectangle");
  }

  const std::int64_t cw = right - left;
  const std::int64_t ch = bottom - top;
  ImageFrame dst;
  dst.width = cw;
  dst.height = ch;
  dst.duration_ms = src.duration_ms;
  dst.rgba.assign(static_cast<std::size_t>(cw) * static_cast<std::size_t>(ch) * 4U, 0U);

  for (std::int64_t y = 0; y < ch; ++y) {
    const std::int64_t sy = top + y;
    if (sy < 0 || sy >= src.height) {
      continue;
    }
    const std::int64_t src_x0 = std::max<std::int64_t>(0, left);
    const std::int64_t src_x1 = std::min<std::int64_t>(src.width, right);
    if (src_x1 <= src_x0) {
      continue;
    }
    const std::int64_t dst_x0 = src_x0 - left;
    const std::size_t copy_bytes = static_cast<std::size_t>(src_x1 - src_x0) * 4U;
    std::memcpy(
        dst.rgba.data() +
            (static_cast<std::size_t>(y) * static_cast<std::size_t>(cw) +
             static_cast<std::size_t>(dst_x0)) *
                4U,
        src.rgba.data() +
            (static_cast<std::size_t>(sy) * static_cast<std::size_t>(src.width) +
             static_cast<std::size_t>(src_x0)) *
                4U,
        copy_bytes);
  }
  return dst;
}

std::vector<std::uint8_t> Thumbnailer::encode_static_image(
    const ImageFrame& frame, std::string_view output_type) const {
  const std::string lower = to_lower_ascii(output_type);
  if (lower == "image/jpeg") {
    return encode_jpeg(frame, DEFAULT_THUMBNAIL_QUALITY);
  }
  if (lower == "image/png") {
    return encode_png(frame);
  }
  if (lower == "image/webp") {
    return encode_static_webp(frame, DEFAULT_THUMBNAIL_QUALITY);
  }
  throw ThumbnailError("Unsupported output thumbnail format: " +
                       std::string(output_type));
}

std::vector<std::uint8_t> Thumbnailer::encode_animated_webp(
    const std::vector<ImageFrame>& frames,
    const std::vector<std::uint32_t>& durations_ms,
    std::uint16_t loop) const {
  if (frames.empty()) {
    throw ThumbnailError("No frames to encode for animated thumbnail");
  }
#ifdef PCP_HAS_WEBP
  const std::uint32_t canvas_w = static_cast<std::uint32_t>(frames.front().width);
  const std::uint32_t canvas_h = static_cast<std::uint32_t>(frames.front().height);

  bool any_alpha = false;
  std::vector<std::vector<std::uint8_t>> encoded_anmf_chunks;
  encoded_anmf_chunks.reserve(frames.size());

  for (std::size_t i = 0; i < frames.size(); ++i) {
    const auto single_webp =
        encode_static_webp(frames[i], DEFAULT_THUMBNAIL_QUALITY);
    bool frame_alpha = false;
    auto bitstream = extract_webp_anmf_bitstream(single_webp, frame_alpha);
    if (frame_alpha) {
      any_alpha = true;
    }

    const std::uint32_t dur =
        (i < durations_ms.size()) ? std::min<std::uint32_t>(durations_ms[i], 0xFFFFFFU)
                                  : DEFAULT_ANIMATION_FRAME_DURATION_MS;

    std::vector<std::uint8_t> anmf;
    const std::uint32_t payload_size =
        static_cast<std::uint32_t>(16U + bitstream.size());
    anmf.reserve(8U + payload_size + 1U);
    anmf.insert(anmf.end(), {'A', 'N', 'M', 'F'});
    write_u32_le(anmf, payload_size);
    // Frame X / 2 (0), Frame Y / 2 (0), Frame Width - 1, Frame Height - 1, Duration.
    write_u24_le(anmf, 0U);
    write_u24_le(anmf, 0U);
    write_u24_le(anmf, canvas_w - 1U);
    write_u24_le(anmf, canvas_h - 1U);
    write_u24_le(anmf, dur);
    // Флаги RFC 9649: bit 1 = 1 (не смешивать, перезаписывать кадр целиком), bit 0 = 0 (не очищать).
    anmf.push_back(0x02U);
    anmf.insert(anmf.end(), bitstream.begin(), bitstream.end());
    if ((payload_size & 1U) != 0) {
      anmf.push_back(0U);
    }
    encoded_anmf_chunks.push_back(std::move(anmf));
  }

  // Собираем итоговый RIFF WEBP (VP8X + ANIM + ANMF...).
  std::vector<std::uint8_t> body;
  // Чанк VP8X (8 + 10 байт).
  body.insert(body.end(), {'V', 'P', '8', 'X'});
  write_u32_le(body, 10U);
  const std::uint8_t vp8x_flags = static_cast<std::uint8_t>(0x02U | (any_alpha ? 0x10U : 0x00U));
  body.push_back(vp8x_flags);
  body.push_back(0U);
  body.push_back(0U);
  body.push_back(0U);
  write_u24_le(body, canvas_w - 1U);
  write_u24_le(body, canvas_h - 1U);

  // Чанк ANIM (8 + 6 байт).
  body.insert(body.end(), {'A', 'N', 'I', 'M'});
  write_u32_le(body, 6U);
  // Фон BGRA = 0,0,0,0.
  body.push_back(0U);
  body.push_back(0U);
  body.push_back(0U);
  body.push_back(0U);
  write_u16_le(body, loop);

  for (const auto& chunk : encoded_anmf_chunks) {
    body.insert(body.end(), chunk.begin(), chunk.end());
  }

  std::vector<std::uint8_t> out;
  out.reserve(12U + body.size());
  out.insert(out.end(), {'R', 'I', 'F', 'F'});
  write_u32_le(out, static_cast<std::uint32_t>(4U + body.size()));
  out.insert(out.end(), {'W', 'E', 'B', 'P'});
  out.insert(out.end(), body.begin(), body.end());
  return out;
#else
  (void)durations_ms;
  (void)loop;
  throw ThumbnailError("Animated WebP encoding requires libwebp (PCP_HAS_WEBP)");
#endif
}

std::optional<std::vector<std::uint8_t>> Thumbnailer::encode_animated_from(
    const std::function<ImageFrame(const ImageFrame&)>& transform) {
  std::vector<ImageFrame> out_frames;
  std::vector<std::uint32_t> durations;
  out_frames.reserve(frames_.size());
  durations.reserve(frames_.size());

  try {
    for (const auto& frame : frames_) {
      out_frames.push_back(transform(frame));
      // Нулевая длительность валидна по RFC 9649; значение по умолчанию (100 мс)
      // применяется только когда duration_ms вообще не указана.
      durations.push_back(frame.duration_ms.value_or(default_duration_ms_));
    }
    return encode_animated_webp(out_frames, durations, loop_count_);
  } catch (const std::exception& e) {
    thumb_logger()->warningf(
        "Failed to generate an animated thumbnail, falling back to a static one: %s",
        e.what());
    animation_broken_ = true;
    return std::nullopt;
  }
}

std::vector<std::uint8_t> Thumbnailer::scale(std::int64_t width,
                                             std::int64_t height,
                                             std::string_view output_type,
                                             bool animated) {
  auto span = pcp::logging::start_active_span("Thumbnailer.scale");
  ensure_open();
  if (width <= 0 || height <= 0) {
    throw ThumbnailError("Thumbnail dimensions must be positive");
  }

  if (animated && is_animated()) {
    auto out = encode_animated_from([width, height](const ImageFrame& f) {
      return resize_frame_lanczos(f, width, height);
    });
    if (out.has_value()) {
      return std::move(*out);
    }
  }

  const ImageFrame scaled = resize_frame_lanczos(frames_.front(), width, height);
  return encode_static_image(scaled, output_type);
}

std::vector<std::uint8_t> Thumbnailer::crop(std::int64_t width,
                                            std::int64_t height,
                                            std::string_view output_type,
                                            bool animated) {
  auto span = pcp::logging::start_active_span("Thumbnailer.crop");
  ensure_open();
  if (width <= 0 || height <= 0) {
    throw ThumbnailError("Thumbnail dimensions must be positive");
  }

  std::int64_t scaled_width = 0;
  std::int64_t scaled_height = 0;
  std::int64_t crop_left = 0;
  std::int64_t crop_top = 0;
  std::int64_t crop_right = 0;
  std::int64_t crop_bottom = 0;

  if (mul_gt_i64(width, height_, height, width_)) {
    scaled_width = width;
    scaled_height =
        std::max<std::int64_t>(height, mul_div_i64(width, height_, width_));
    crop_top = (scaled_height - height) / 2;
    crop_bottom = height + crop_top;
    crop_left = 0;
    crop_right = width;
  } else {
    scaled_width =
        std::max<std::int64_t>(width, mul_div_i64(height, width_, height_));
    scaled_height = height;
    crop_left = (scaled_width - width) / 2;
    crop_right = width + crop_left;
    crop_top = 0;
    crop_bottom = height;
  }

  if (animated && is_animated()) {
    auto out = encode_animated_from(
        [scaled_width, scaled_height, crop_left, crop_top, crop_right,
         crop_bottom](const ImageFrame& f) {
          const ImageFrame scaled =
              resize_frame_lanczos(f, scaled_width, scaled_height);
          return crop_frame(scaled, crop_left, crop_top, crop_right, crop_bottom);
        });
    if (out.has_value()) {
      return std::move(*out);
    }
  }

  const ImageFrame scaled =
      resize_frame_lanczos(frames_.front(), scaled_width, scaled_height);
  const ImageFrame cropped =
      crop_frame(scaled, crop_left, crop_top, crop_right, crop_bottom);
  return encode_static_image(cropped, output_type);
}

void Thumbnailer::close() noexcept {
  if (closed_) {
    return;
  }
  closed_ = true;
  frames_.clear();
  frames_.shrink_to_fit();
}

// ============================================================================
// ThumbnailProvider (перевод ThumbnailProvider из synapse/media/thumbnailer.py)
// ============================================================================

ThumbnailProvider::ThumbnailProvider(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::storage::main::MediaRepositoryStore> store,
    MediaRepository& media_repo,
    MediaStorage& media_storage)
    : config_(&config),
      clock_(&clock),
      store_(std::move(store)),
      media_repo_(&media_repo),
      media_storage_(&media_storage),
      dynamic_thumbnails_(config.media.dynamic_thumbnails) {}

void ThumbnailProvider::respond_local_thumbnail(
    pcp::http::SynapseRequest& request,
    const std::string& media_id,
    std::int64_t width,
    std::int64_t height,
    const std::string& method,
    const std::string& m_type,
    std::int64_t max_timeout_ms,
    bool for_federation,
    bool allow_authenticated) {
  auto media_info =
      media_repo_->get_local_media_info(request, media_id, max_timeout_ms);
  if (!media_info.has_value()) {
    return;
  }

  // Если исходный файл требует аутентификации, не отдаём миниатюру через неаутентифицированный эндпоинт.
  if (config_->media.enable_authenticated_media && !allow_authenticated) {
    if (media_info->authenticated.value_or(false)) {
      throw pcp::api::NotFoundError();
    }
  }

  // После проверки авторизации можем сразу вернуть 304 Not Modified при совпадении ETag.
  if (check_for_cached_entry_and_respond(request)) {
    return;
  }

  const auto thumbnail_infos = store_->get_local_media_thumbnails(media_id);
  select_and_respond_with_thumbnail(
      request, width, height, method, m_type, thumbnail_infos, media_id,
      media_id, media_info->url_cache.has_value() && !media_info->url_cache->empty(),
      for_federation, media_info, std::nullopt);
}

void ThumbnailProvider::select_or_generate_local_thumbnail(
    pcp::http::SynapseRequest& request,
    const std::string& media_id,
    std::int64_t desired_width,
    std::int64_t desired_height,
    const std::string& desired_method,
    const std::string& desired_type,
    std::int64_t max_timeout_ms,
    bool for_federation,
    bool allow_authenticated,
    bool animated) {
  auto media_info =
      media_repo_->get_local_media_info(request, media_id, max_timeout_ms);
  if (!media_info.has_value()) {
    return;
  }

  if (config_->media.enable_authenticated_media && !allow_authenticated) {
    if (media_info->authenticated.value_or(false)) {
      throw pcp::api::NotFoundError();
    }
  }

  if (check_for_cached_entry_and_respond(request)) {
    return;
  }

  const bool is_url_cache =
      media_info->url_cache.has_value() && !media_info->url_cache->empty();

  const auto thumbnail_infos = store_->get_local_media_thumbnails(media_id);
  for (const auto& info : thumbnail_infos) {
    if (info.width == desired_width && info.height == desired_height &&
        info.method == desired_method && info.type == desired_type) {
      FileInfo file_info(std::nullopt, media_id, is_url_cache, info);
      auto responder = media_storage_->fetch_media(file_info);
      if (responder) {
        if (for_federation) {
          respond_with_multipart_responder(
              clock_, request, std::move(responder), info.type, info.length,
              std::nullopt);
        } else {
          respond_with_responder(request, std::move(responder), info.type,
                                 info.length);
        }
        return;
      }
    }
  }

  thumb_logger()->debug("We don't have a thumbnail of that size. Generating");

  auto thumbnail_result = media_repo_->generate_local_exact_thumbnail(
      media_id, desired_width, desired_height, desired_method, desired_type,
      is_url_cache, animated);

  if (thumbnail_result.has_value()) {
    const auto& [file_path, file_info] = *thumbnail_result;
    assert(file_info.thumbnail.has_value());
    if (for_federation) {
      auto responder = std::make_shared<FileResponder>(file_path, clock_);
      respond_with_multipart_responder(
          clock_, request, std::move(responder), file_info.thumbnail->type,
          file_info.thumbnail->length, std::nullopt);
    } else {
      respond_with_file(request, desired_type, file_path, std::nullopt,
                        std::nullopt, clock_);
    }
  } else {
    thumb_logger()->warning("Failed to generate thumbnail");
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Failed to generate thumbnail.");
  }
}

void ThumbnailProvider::select_or_generate_remote_thumbnail(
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
    bool allow_authenticated,
    bool animated) {
  auto media_info = media_repo_->get_remote_media_info(
      server_name, media_id, max_timeout_ms, ip_address, use_federation,
      allow_authenticated);
  if (!media_info.has_value()) {
    respond_404(request);
    return;
  }

  if (config_->media.enable_authenticated_media && !allow_authenticated) {
    if (media_info->authenticated.value_or(false)) {
      respond_404(request);
      return;
    }
  }

  if (check_for_cached_entry_and_respond(request)) {
    return;
  }

  const auto thumbnail_infos =
      store_->get_remote_media_thumbnails(server_name, media_id);
  const std::string& file_id = media_info->filesystem_id;

  for (const auto& info : thumbnail_infos) {
    if (info.width == desired_width && info.height == desired_height &&
        info.method == desired_method && info.type == desired_type) {
      FileInfo file_info(server_name, file_id, false, info);
      auto responder = media_storage_->fetch_media(file_info);
      if (responder) {
        respond_with_responder(request, std::move(responder), info.type,
                               info.length);
        return;
      }
    }
  }

  thumb_logger()->debug("We don't have a thumbnail of that size. Generating");

  auto file_path = media_repo_->generate_remote_exact_thumbnail(
      server_name, file_id, media_id, desired_width, desired_height,
      desired_method, desired_type, animated);

  if (file_path.has_value()) {
    respond_with_file(request, desired_type, *file_path, std::nullopt,
                      std::nullopt, clock_);
  } else {
    thumb_logger()->warning("Failed to generate thumbnail");
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Failed to generate thumbnail.");
  }
}

void ThumbnailProvider::respond_remote_thumbnail(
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
    bool allow_authenticated) {
  auto media_info = media_repo_->get_remote_media_info(
      server_name, media_id, max_timeout_ms, ip_address, use_federation,
      allow_authenticated);
  if (!media_info.has_value()) {
    return;
  }

  if (config_->media.enable_authenticated_media && !allow_authenticated) {
    if (media_info->authenticated.value_or(false)) {
      throw pcp::api::NotFoundError();
    }
  }

  if (check_for_cached_entry_and_respond(request)) {
    return;
  }

  const auto thumbnail_infos =
      store_->get_remote_media_thumbnails(server_name, media_id);
  select_and_respond_with_thumbnail(
      request, width, height, method, m_type, thumbnail_infos, media_id,
      media_info->filesystem_id, false, false, std::nullopt, server_name);
}

void ThumbnailProvider::select_and_respond_with_thumbnail(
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
    const std::optional<pcp::storage::main::LocalMedia>& media_info,
    const std::optional<std::string>& server_name) {
  thumb_logger()->debugf(
      "_select_and_respond_with_thumbnail: media_id=%s desired=%lldx%lld (%s) count=%zu",
      media_id.c_str(), static_cast<long long>(desired_width),
      static_cast<long long>(desired_height), desired_method.c_str(),
      thumbnail_infos.size());

  assert(!dynamic_thumbnails_);

  if (!thumbnail_infos.empty()) {
    auto file_info = select_thumbnail(
        desired_width, desired_height, desired_method, desired_type,
        thumbnail_infos, file_id, url_cache, server_name);
    if (!file_info.has_value()) {
      thumb_logger()->info("Couldn't find a thumbnail matching the desired inputs");
      respond_404(request);
      return;
    }

    assert(file_info->thumbnail.has_value());

    auto responder = media_storage_->fetch_media(*file_info);
    if (responder) {
      if (for_federation) {
        assert(media_info.has_value());
        respond_with_multipart_responder(
            clock_, request, std::move(responder), file_info->thumbnail->type,
            file_info->thumbnail->length, std::nullopt);
      } else {
        respond_with_responder(request, std::move(responder),
                               file_info->thumbnail->type,
                               file_info->thumbnail->length);
      }
      return;
    }

    // Если запись о миниатюре есть в БД, но файл отсутствует на диске, регенерируем её.
    const bool regen_animated =
        file_info->thumbnail->type == ANIMATED_THUMBNAIL_TYPE;
    if (server_name.has_value()) {
      (void)media_repo_->generate_remote_exact_thumbnail(
          *server_name, file_id, media_id, file_info->thumbnail->width,
          file_info->thumbnail->height, file_info->thumbnail->method,
          file_info->thumbnail->type, regen_animated);
    } else {
      (void)media_repo_->generate_local_exact_thumbnail(
          media_id, file_info->thumbnail->width, file_info->thumbnail->height,
          file_info->thumbnail->method, file_info->thumbnail->type, url_cache,
          regen_animated);
    }

    responder = media_storage_->fetch_media(*file_info);
    if (for_federation) {
      assert(media_info.has_value());
      respond_with_multipart_responder(
          clock_, request, std::move(responder), file_info->thumbnail->type,
          file_info->thumbnail->length, std::nullopt);
    } else {
      respond_with_responder(request, std::move(responder),
                             file_info->thumbnail->type,
                             file_info->thumbnail->length);
    }
    return;
  }

  thumb_logger()->info("Failed to find any generated thumbnails");

  std::string formats_joined;
  for (std::size_t i = 0; i < pcp::config::THUMBNAIL_SUPPORTED_MEDIA_FORMAT_MAP.size(); ++i) {
    if (i > 0) {
      formats_joined += ", ";
    }
    formats_joined += pcp::config::THUMBNAIL_SUPPORTED_MEDIA_FORMAT_MAP[i].first;
  }

  pcp::http::respond_with_json(
      request, pcp::api::HttpStatus::BAD_REQUEST,
      pcp::api::cs_error(
          "Cannot find any thumbnails for the requested media ('" + request.path +
              "'). This might mean the media is not a supported_media_format=(" +
              formats_joined +
              ") or that thumbnailing failed for some other reason. (Dynamic thumbnails are disabled on this server.)",
          pcp::api::Codes::UNKNOWN),
      /*send_cors=*/true);
}

std::optional<FileInfo> ThumbnailProvider::select_thumbnail(
    std::int64_t desired_width,
    std::int64_t desired_height,
    std::string_view desired_method,
    std::string_view desired_type,
    const std::vector<ThumbnailInfo>& thumbnail_infos,
    const std::string& file_id,
    bool url_cache,
    const std::optional<std::string>& server_name) const {
  const std::string method_lower = to_lower_ascii(desired_method);
  const std::int64_t d_w = desired_width;
  const std::int64_t d_h = desired_height;

  std::optional<ThumbnailInfo> chosen;

  if (method_lower == "crop") {
    using CropKey =
        std::tuple<std::int64_t, int, std::int64_t, bool, std::int64_t>;
    std::vector<std::pair<CropKey, ThumbnailInfo>> crop_list;
    std::vector<std::pair<CropKey, ThumbnailInfo>> crop_list2;

    for (const auto& info : thumbnail_infos) {
      if (info.method != "crop") {
        continue;
      }
      const std::int64_t t_w = info.width;
      const std::int64_t t_h = info.height;
      const std::int64_t aspect_quality = std::abs(d_w * t_h - d_h * t_w);
      const int min_quality = (d_w <= t_w && d_h <= t_h) ? 0 : 1;
      const std::int64_t size_quality = std::abs((d_w - t_w) * (d_h - t_h));
      const bool type_quality = (desired_type != info.type);
      const std::int64_t length_quality = info.length;

      CropKey key{aspect_quality, min_quality, size_quality, type_quality,
                  length_quality};
      if (t_w >= d_w || t_h >= d_h) {
        crop_list.emplace_back(key, info);
      } else {
        crop_list2.emplace_back(key, info);
      }
    }

    const auto& candidates = !crop_list.empty() ? crop_list : crop_list2;
    if (!candidates.empty()) {
      // При равенстве ключей выбираем первого кандидата (как Python min(..., key=...)).
      auto best_it = candidates.begin();
      for (auto it = std::next(candidates.begin()); it != candidates.end(); ++it) {
        if (it->first < best_it->first) {
          best_it = it;
        }
      }
      chosen = best_it->second;
    }
  } else if (method_lower == "scale") {
    using ScaleKey = std::tuple<std::int64_t, bool, std::int64_t>;
    std::vector<std::pair<ScaleKey, ThumbnailInfo>> info_list;
    std::vector<std::pair<ScaleKey, ThumbnailInfo>> info_list2;

    for (const auto& info : thumbnail_infos) {
      if (info.method != "scale") {
        continue;
      }
      const std::int64_t t_w = info.width;
      const std::int64_t t_h = info.height;
      const std::int64_t size_quality = std::abs((d_w - t_w) * (d_h - t_h));
      const bool type_quality = (desired_type != info.type);
      const std::int64_t length_quality = info.length;

      ScaleKey key{size_quality, type_quality, length_quality};
      if (t_w >= d_w || t_h >= d_h) {
        info_list.emplace_back(key, info);
      } else {
        info_list2.emplace_back(key, info);
      }
    }

    const auto& candidates = !info_list.empty() ? info_list : info_list2;
    if (!candidates.empty()) {
      auto best_it = candidates.begin();
      for (auto it = std::next(candidates.begin()); it != candidates.end(); ++it) {
        if (it->first < best_it->first) {
          best_it = it;
        }
      }
      chosen = best_it->second;
    }
  }

  if (chosen.has_value()) {
    return FileInfo(server_name, file_id, url_cache, *chosen);
  }
  return std::nullopt;
}

}  // namespace pcp::media
