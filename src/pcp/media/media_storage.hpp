#pragma once

// Подсистема хранения, потоковой передачи и формирования HTTP-заголовков
// медиафайлов PCP Server (перевод synapse/media/_base.py,
// synapse/media/filepath.py, synapse/media/storage_provider.py и
// synapse/media/media_storage.py Matrix Synapse v1.167.1 в C++23).

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/site.hpp"
#include "pcp/storage/databases/main/media_repository.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <istream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <span>
#include <stdexcept>
#include <streambuf>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace pcp::media {

// ============================================================================
// Константы HTTP-заголовков, MIME-типов и таймаутов (synapse/media/_base.py)
// ============================================================================

// Список текстовых MIME-типов, для которых при отсутствии charset добавляется `; charset=UTF-8`.
inline constexpr std::array<std::string_view, 11> TEXT_CONTENT_TYPES = {
    "text/css",
    "text/csv",
    "text/html",
    "text/calendar",
    "text/plain",
    "text/javascript",
    "application/json",
    "application/ld+json",
    "application/rtf",
    "image/svg+xml",
    "text/xml",
};

// Список MIME-типов, безопасных для отображения inline в браузере.
// SVG намеренно исключён во избежание XSS.
inline constexpr std::array<std::string_view, 26> INLINE_CONTENT_TYPES = {
    "text/css",
    "text/plain",
    "text/csv",
    "application/json",
    "application/ld+json",
    "image/jpeg",
    "image/gif",
    "image/png",
    "image/apng",
    "image/webp",
    "image/avif",
    "video/mp4",
    "video/webm",
    "video/ogg",
    "video/quicktime",
    "audio/mp4",
    "audio/webm",
    "audio/aac",
    "audio/mpeg",
    "audio/ogg",
    "audio/wave",
    "audio/wav",
    "audio/x-wav",
    "audio/x-pn-wav",
    "audio/flac",
    "audio/x-flac",
};

// Таймаут ожидания загрузки медиа по умолчанию (20 секунд) и верхний предел (60 секунд).
inline constexpr std::int64_t DEFAULT_MAX_TIMEOUT_MS = 20'000;
inline constexpr std::int64_t MAXIMUM_ALLOWED_MAX_TIMEOUT_MS = 60'000;

// Постоянное значение заголовка ETag для неизменяемых медиафайлов.
inline constexpr std::string_view IMMUTABLE_ETAG = "1";
inline constexpr std::string_view _IMMUTABLE_ETAG = IMMUTABLE_ETAG;

// Конец строки HTTP / MIME multipart.
inline constexpr std::string_view CRLF = "\r\n";

// Проверяет, входит ли MIME-тип (без учёта регистра) в TEXT_CONTENT_TYPES.
[[nodiscard]] bool is_text_content_type(std::string_view media_type) noexcept;

// Проверяет, безопасен ли базовый MIME-тип (до `;`, без учёта регистра) для inline-выдачи.
[[nodiscard]] bool is_inline_content_type(std::string_view media_type) noexcept;

// Проверяет, можно ли закодировать имя файла как RFC 2616 token (без кавычек и %-кодирования).
[[nodiscard]] bool can_encode_filename_as_token(std::string_view filename) noexcept;

// Формирует безопасное значение заголовка Content-Disposition (RFC 6266 / RFC 5987).
[[nodiscard]] std::string build_content_disposition(
    std::string_view media_type,
    const std::optional<std::string>& upload_name = std::nullopt);

// ============================================================================
// Модели метаданных: ThumbnailInfo, FileInfo (synapse/media/_base.py)
// ============================================================================

// Используем каноническую структуру ThumbnailInfo из слоя хранилища БД без дублирования.
using ThumbnailInfo = pcp::storage::main::ThumbnailInfo;

// Сведения о запрашиваемом или загружаемом медиафайле (перевод FileInfo).
struct FileInfo {
  // Имя удалённого сервера-источника либо std::nullopt для локального файла.
  std::optional<std::string> server_name;
  // Локальный идентификатор файла (для локального медиа совпадает с media_id).
  std::string file_id;
  // Признак файла из кэша предпросмотра URL.
  bool url_cache = false;
  // Сведения о миниатюре (если файл является миниатюрой).
  std::optional<ThumbnailInfo> thumbnail;

  FileInfo() = default;
  FileInfo(std::optional<std::string> server_name_in,
           std::string file_id_in,
           bool url_cache_in = false,
           std::optional<ThumbnailInfo> thumbnail_in = std::nullopt)
      : server_name(std::move(server_name_in)),
        file_id(std::move(file_id_in)),
        url_cache(url_cache_in),
        thumbnail(std::move(thumbnail_in)) {}

  // Свойства совместимости со сторонними модулями (synapse/media/_base.py:555-584).
  [[nodiscard]] std::optional<std::int64_t> thumbnail_width() const noexcept {
    return thumbnail ? std::optional<std::int64_t>(thumbnail->width) : std::nullopt;
  }
  [[nodiscard]] std::optional<std::int64_t> thumbnail_height() const noexcept {
    return thumbnail ? std::optional<std::int64_t>(thumbnail->height) : std::nullopt;
  }
  [[nodiscard]] std::optional<std::string> thumbnail_method() const {
    return thumbnail ? std::optional<std::string>(thumbnail->method) : std::nullopt;
  }
  [[nodiscard]] std::optional<std::string> thumbnail_type() const {
    return thumbnail ? std::optional<std::string>(thumbnail->type) : std::nullopt;
  }
  [[nodiscard]] std::optional<std::int64_t> thumbnail_length() const noexcept {
    return thumbnail ? std::optional<std::int64_t>(thumbnail->length) : std::nullopt;
  }

  [[nodiscard]] bool operator==(const FileInfo&) const = default;
};

// ============================================================================
// Исключения подсистемы хранения медиа
// ============================================================================

// Потребитель запросил остановку передачи данных (аналог ConsumerRequestedStopError).
class ConsumerRequestedStopError : public std::runtime_error {
 public:
  explicit ConsumerRequestedStopError(
      const std::string& msg = "Consumer asked us to stop producing")
      : std::runtime_error(msg) {}
};

// Медиафайл заблокирован модулем проверки на спам -> возвращается 404 (как при карантине).
class SpamMediaException : public pcp::api::NotFoundError {
 public:
  explicit SpamMediaException(
      std::string_view errcode = pcp::api::Codes::NOT_FOUND,
      std::string_view msg = "Not found")
      : pcp::api::NotFoundError(msg, errcode) {}
};

// Хеш SHA-256 медиафайла совпадает с уже помещённым в карантин -> 404.
class QuarantinedMediaException : public pcp::api::NotFoundError {
 public:
  explicit QuarantinedMediaException(std::string_view msg = "Not found")
      : pcp::api::NotFoundError(msg) {}
};

// ============================================================================
// Потребители, потоковый отправитель файлов и Responder (synapse/media/_base.py)
// ============================================================================

// Абстрактный потребитель потоковых байтов медиафайла (аналог twisted.internet.interfaces.IConsumer).
class MediaConsumer {
 public:
  virtual ~MediaConsumer() = default;

  virtual void write(std::span<const std::uint8_t> data) = 0;

  void write(std::string_view data) {
    write(std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(data.data()), data.size()));
  }

  virtual void register_producer(std::shared_ptr<pcp::util::Producer> producer,
                                 bool streaming) {
    (void)producer;
    (void)streaming;
  }

  virtual void unregister_producer() {}

  [[nodiscard]] virtual bool is_disconnected() const noexcept { return false; }
};

// Адаптер потребителя поверх pcp::http::SynapseRequest.
class RequestMediaConsumer final : public MediaConsumer {
 public:
  explicit RequestMediaConsumer(pcp::http::SynapseRequest& request) noexcept
      : request_(request) {}

  void write(std::span<const std::uint8_t> data) override;
  void register_producer(std::shared_ptr<pcp::util::Producer> producer,
                         bool streaming) override;
  void unregister_producer() override;
  [[nodiscard]] bool is_disconnected() const noexcept override;

  [[nodiscard]] bool has_producer() const noexcept { return producer_ != nullptr; }

 private:
  pcp::http::SynapseRequest& request_;
  std::shared_ptr<pcp::util::Producer> producer_;
};

// Адаптер потребителя поверх произвольного std::ostream.
class StreamMediaConsumer final : public MediaConsumer {
 public:
  explicit StreamMediaConsumer(std::ostream& stream) noexcept : stream_(stream) {}

  void write(std::span<const std::uint8_t> data) override;
  [[nodiscard]] std::size_t bytes_written() const noexcept { return bytes_written_; }

 private:
  std::ostream& stream_;
  std::size_t bytes_written_ = 0;
};

// Адаптер потребителя поверх асинхронного pcp::util::BackgroundFileConsumer.
class BackgroundFileMediaConsumer final : public MediaConsumer {
 public:
  explicit BackgroundFileMediaConsumer(
      pcp::util::BackgroundFileConsumer& consumer) noexcept
      : consumer_(consumer) {}

  void write(std::span<const std::uint8_t> data) override;
  void register_producer(std::shared_ptr<pcp::util::Producer> producer,
                         bool streaming) override;
  void unregister_producer() override;

 private:
  pcp::util::BackgroundFileConsumer& consumer_;
  bool producer_registered_ = false;
};

// Потоковый производитель чтения файла чанками с поддержкой паузы/возобновления
// и таймаута ожидания потребителя (перевод ThreadedFileSender из _base.py).
class ThreadedFileSender
    : public pcp::util::Producer,
      public std::enable_shared_from_this<ThreadedFileSender> {
 public:
  static constexpr std::size_t CHUNK_SIZE = 16384;  // 2^14 байт.
  static constexpr double TIMEOUT_SECONDS = 90.0;

  explicit ThreadedFileSender(pcp::util::Clock* clock = nullptr);
  ~ThreadedFileSender() override = default;

  // Передаёт всё содержимое потока file в consumer чанками по CHUNK_SIZE байт.
  void begin_file_transfer(std::istream& file, MediaConsumer& consumer);

  void resume_producing() override;
  void pause_producing() override;
  void stop_producing() override;

  [[nodiscard]] bool is_stopped() const noexcept {
    return stop_writing_.load(std::memory_order_acquire);
  }

 private:
  pcp::util::DeferredEvent wakeup_event_;
  std::atomic<bool> stop_writing_{false};
  std::mutex consumer_mutex_;
  MediaConsumer* consumer_ = nullptr;
};

// Абстрактный ответчик потоковой отдачи медиафайла (перевод Responder из _base.py).
// Использование через RAII-обёртку ScopedResponder или явный close() гарантирует освобождение ресурсов.
class Responder {
 public:
  virtual ~Responder() = default;

  // Записывает содержимое медиафайла в указанный потребитель.
  virtual void write_to_consumer(MediaConsumer& consumer) = 0;

  // Удобные перегрузки для прямой записи в SynapseRequest и std::ostream.
  void write_to_request(pcp::http::SynapseRequest& request);
  void write_to_stream(std::ostream& out);

  // Освобождает дескрипторы файлов и иные ресурсы (идемпотентно).
  virtual void close() noexcept {}
};

// RAII-охранник жизненного цикла Responder (эквивалент `with responder:`).
class ScopedResponder {
 public:
  explicit ScopedResponder(std::shared_ptr<Responder> responder) noexcept
      : responder_(std::move(responder)) {}
  ~ScopedResponder() noexcept { close(); }

  ScopedResponder(const ScopedResponder&) = delete;
  ScopedResponder& operator=(const ScopedResponder&) = delete;
  ScopedResponder(ScopedResponder&& other) noexcept = default;
  ScopedResponder& operator=(ScopedResponder&& other) noexcept = default;

  void close() noexcept {
    if (responder_) {
      responder_->close();
      responder_.reset();
    }
  }

  [[nodiscard]] Responder* get() const noexcept { return responder_.get(); }
  [[nodiscard]] Responder* operator->() const noexcept { return responder_.get(); }
  [[nodiscard]] explicit operator bool() const noexcept { return responder_ != nullptr; }

 private:
  std::shared_ptr<Responder> responder_;
};

// Реализация Responder, читающая открытый бинарный файл с диска (перевод FileResponder).
class FileResponder final : public Responder {
 public:
  explicit FileResponder(std::string file_path,
                         pcp::util::Clock* clock = nullptr);
  explicit FileResponder(std::shared_ptr<std::ifstream> open_file,
                         pcp::util::Clock* clock = nullptr);
  ~FileResponder() override;

  void write_to_consumer(MediaConsumer& consumer) override;
  void close() noexcept override;

  [[nodiscard]] const std::string& file_path() const noexcept { return file_path_; }

 private:
  std::string file_path_;
  std::shared_ptr<std::ifstream> open_file_;
  pcp::util::Clock* clock_ = nullptr;
};

// Реализация Responder для буфера в памяти (для сторонних провайдеров и тестов).
class MemoryResponder final : public Responder {
 public:
  explicit MemoryResponder(std::vector<std::uint8_t> data);
  explicit MemoryResponder(std::string_view data);

  void write_to_consumer(MediaConsumer& consumer) override;
  void close() noexcept override;

 private:
  std::vector<std::uint8_t> data_;
};

// ============================================================================
// HTTP-утилиты ответов медиа и разбора Content-Disposition (_base.py)
// ============================================================================

// Отправляет JSON-ответ 404 M_NOT_FOUND с заголовками CORS.
void respond_404(pcp::http::SynapseRequest& request);

// Добавляет заголовки кэширования Cache-Control и ETag для неизменяемых медиафайлов.
void add_cache_headers(pcp::http::SynapseRequest& request);

// Выставляет Content-Type (с UTF-8 для текстовых типов), Content-Disposition,
// Cache-Control, ETag, Content-Length и X-Robots-Tag.
void add_file_headers(
    pcp::http::SynapseRequest& request,
    std::string_view media_type,
    std::optional<std::int64_t> file_size,
    const std::optional<std::string>& upload_name = std::nullopt);

// Отправляет ответ 304 Not Modified с заголовками кэширования.
void respond_with_304(pcp::http::SynapseRequest& request);

// Проверяет заголовок If-None-Match; если совпадает с IMMUTABLE_ETAG, отвечает 304 и возвращает true.
[[nodiscard]] bool check_for_cached_entry_and_respond(
    pcp::http::SynapseRequest& request);

// Отдаёт файл с диска в HTTP-запрос (учитывая HEAD и 404 при отсутствии файла).
void respond_with_file(
    pcp::http::SynapseRequest& request,
    std::string_view media_type,
    const std::string& file_path,
    std::optional<std::int64_t> file_size = std::nullopt,
    const std::optional<std::string>& upload_name = std::nullopt,
    pcp::util::Clock* clock = nullptr);

// Отдаёт ответ через Responder (либо 404, если responder == nullptr).
void respond_with_responder(
    pcp::http::SynapseRequest& request,
    std::shared_ptr<Responder> responder,
    std::string_view media_type,
    std::optional<std::int64_t> file_size,
    const std::optional<std::string>& upload_name = std::nullopt);

// Отдаёт федеративный MSC3916 multipart/mixed ответ через MultipartFileConsumer.
void respond_with_multipart_responder(
    pcp::util::Clock* clock,
    pcp::http::SynapseRequest& request,
    std::shared_ptr<Responder> responder,
    std::string_view media_type,
    std::optional<std::int64_t> media_length,
    const std::optional<std::string>& upload_name = std::nullopt);

// Разбирает заголовок вида Content-Type / Content-Disposition на основное значение и параметры
// (перевод _parse_header / _parseparam из _base.py).
[[nodiscard]] std::pair<std::string, std::map<std::string, std::string>>
parse_header(std::string_view line);

// Извлекает имя файла из заголовка Content-Disposition (RFC 5987 filename* UTF-8 или ASCII filename).
[[nodiscard]] std::optional<std::string> get_filename_from_headers(
    const pcp::http::RawHeaders& headers);
[[nodiscard]] std::optional<std::string> get_filename_from_headers(
    const pcp::http::Headers& headers);
[[nodiscard]] std::optional<std::string> get_filename_from_headers(
    const pcp::http::HttpHeaders& headers);

// ============================================================================
// Безопасное построение путей на диске: MediaFilePaths (synapse/media/filepath.py)
// ============================================================================

// Проверяет, что строка безопасна для использования как отдельный компонент пути
// (разрешены только [A-Za-z0-9_.\[\]:-], запрещены "", ".", "..").
// Выбрасывает std::invalid_argument при нарушении.
[[nodiscard]] std::string validate_path_component(std::string_view name);

// Проверяет, соответствует ли media_id новому формату URL-кэша (YYYY-MM-DD...).
[[nodiscard]] bool is_new_format_url_cache_id(std::string_view media_id) noexcept;

// Управляет путями хранения локальных, удалённых файлов, миниатюр и URL-кэша на диске
// с обязательной проверкой выхода за пределы каталога хранилища (jail check).
class MediaFilePaths {
 public:
  explicit MediaFilePaths(std::string primary_base_path);

  [[nodiscard]] const std::string& base_path() const noexcept { return base_path_; }
  [[nodiscard]] const std::string& normalized_base_path() const noexcept {
    return normalized_base_path_;
  }

  // --- Локальные медиафайлы и миниатюры ---
  [[nodiscard]] std::string local_media_filepath_rel(std::string_view media_id) const;
  [[nodiscard]] std::string local_media_filepath(std::string_view media_id) const;

  [[nodiscard]] std::string local_media_thumbnail_rel(
      std::string_view media_id,
      std::int64_t width,
      std::int64_t height,
      std::string_view content_type,
      std::string_view method) const;
  [[nodiscard]] std::string local_media_thumbnail(
      std::string_view media_id,
      std::int64_t width,
      std::int64_t height,
      std::string_view content_type,
      std::string_view method) const;

  [[nodiscard]] std::string local_media_thumbnail_dir(std::string_view media_id) const;

  // --- Удалённые медиафайлы и миниатюры ---
  [[nodiscard]] std::string remote_media_filepath_rel(
      std::string_view server_name, std::string_view file_id) const;
  [[nodiscard]] std::string remote_media_filepath(
      std::string_view server_name, std::string_view file_id) const;

  [[nodiscard]] std::string remote_media_thumbnail_rel(
      std::string_view server_name,
      std::string_view file_id,
      std::int64_t width,
      std::int64_t height,
      std::string_view content_type,
      std::string_view method) const;
  [[nodiscard]] std::string remote_media_thumbnail(
      std::string_view server_name,
      std::string_view file_id,
      std::int64_t width,
      std::int64_t height,
      std::string_view content_type,
      std::string_view method) const;

  // Устаревший формат пути удалённой миниатюры без суффикса method (для совместимости).
  [[nodiscard]] std::string remote_media_thumbnail_rel_legacy(
      std::string_view server_name,
      std::string_view file_id,
      std::int64_t width,
      std::int64_t height,
      std::string_view content_type) const;

  [[nodiscard]] std::string remote_media_thumbnail_dir(
      std::string_view server_name, std::string_view file_id) const;

  // --- Кэш предпросмотра URL ---
  [[nodiscard]] std::string url_cache_filepath_rel(std::string_view media_id) const;
  [[nodiscard]] std::string url_cache_filepath(std::string_view media_id) const;
  [[nodiscard]] std::vector<std::string> url_cache_filepath_dirs_to_delete(
      std::string_view media_id) const;

  [[nodiscard]] std::string url_cache_thumbnail_rel(
      std::string_view media_id,
      std::int64_t width,
      std::int64_t height,
      std::string_view content_type,
      std::string_view method) const;
  [[nodiscard]] std::string url_cache_thumbnail(
      std::string_view media_id,
      std::int64_t width,
      std::int64_t height,
      std::string_view content_type,
      std::string_view method) const;

  [[nodiscard]] std::string url_cache_thumbnail_directory_rel(
      std::string_view media_id) const;
  [[nodiscard]] std::string url_cache_thumbnail_directory(
      std::string_view media_id) const;
  [[nodiscard]] std::vector<std::string> url_cache_thumbnail_dirs_to_delete(
      std::string_view media_id) const;

 private:
  void verify_in_jail(const std::string& path, bool relative) const;
  void verify_all_in_jail(const std::vector<std::string>& paths, bool relative) const;
  [[nodiscard]] std::string join_with_base(const std::string& rel_path) const;

  std::string base_path_;
  std::string normalized_base_path_;
};

// ============================================================================
// Потоковые обёртки вычисления SHA-256 и чтения файла чанками (media_storage.py)
// ============================================================================

// Прозрачная обёртка над std::ostream, попутно вычисляющая SHA-256 записываемых данных.
class SHA256TransparentIOWriter {
 public:
  explicit SHA256TransparentIOWriter(std::ostream& sink);

  std::size_t write(const void* buffer, std::size_t size);
  std::size_t write(std::string_view data);
  std::size_t write(std::span<const std::uint8_t> data);

  void flush();

  // Возвращает std::ostream&, который можно передавать в HTTP-клиенты и парсеры.
  [[nodiscard]] std::ostream& stream() noexcept { return stream_; }

  // Возвращает SHA-256 в нижнем шестнадцатеричном регистре (финализирует хеш один раз).
  [[nodiscard]] std::string hexdigest();

  [[nodiscard]] std::size_t bytes_written() const noexcept { return bytes_written_; }

 private:
  class Streambuf final : public std::streambuf {
   public:
    explicit Streambuf(SHA256TransparentIOWriter& owner) noexcept : owner_(owner) {}

   protected:
    int_type overflow(int_type ch) override;
    std::streamsize xsputn(const char* s, std::streamsize count) override;
    int sync() override;

   private:
    SHA256TransparentIOWriter& owner_;
  };

  std::ostream& sink_;
  pcp::util::Sha256Hasher hasher_;
  std::size_t bytes_written_ = 0;
  std::optional<std::string> cached_digest_;
  Streambuf streambuf_;
  std::ostream stream_;
};

// Прозрачная обёртка над std::istream, попутно вычисляющая SHA-256 читаемых данных.
class SHA256TransparentIOReader {
 public:
  explicit SHA256TransparentIOReader(std::istream& source);

  std::size_t read(void* buffer, std::size_t max_bytes);
  [[nodiscard]] std::string read_all();

  // Возвращает std::istream&, который можно передавать в MediaStorage::store_file.
  [[nodiscard]] std::istream& stream() noexcept { return stream_; }

  // Возвращает SHA-256 в нижнем шестнадцатеричном регистре.
  [[nodiscard]] std::string hexdigest();

  [[nodiscard]] std::size_t bytes_read() const noexcept { return bytes_read_; }

 private:
  class Streambuf final : public std::streambuf {
   public:
    explicit Streambuf(SHA256TransparentIOReader& owner) noexcept : owner_(owner) {}

   protected:
    int_type underflow() override;
    std::streamsize xsgetn(char* s, std::streamsize count) override;

   private:
    static constexpr std::size_t kBufSize = 16384;
    SHA256TransparentIOReader& owner_;
    std::array<char, kBufSize> buf_{};
  };

  std::istream& source_;
  pcp::util::Sha256Hasher hasher_;
  std::size_t bytes_read_ = 0;
  std::optional<std::string> cached_digest_;
  Streambuf streambuf_;
  std::istream stream_;
};

// Обёртка для поблочного чтения файла (перевод ReadableFileWrapper для spam checker).
class ReadableFileWrapper {
 public:
  static constexpr std::size_t CHUNK_SIZE = 16384;

  ReadableFileWrapper(pcp::util::Clock* clock, std::string path);

  void write_chunks_to(
      const std::function<void(std::span<const std::uint8_t>)>& callback) const;

  [[nodiscard]] const std::string& path() const noexcept { return path_; }

 private:
  pcp::util::Clock* clock_ = nullptr;
  std::string path_;
};

// ============================================================================
// Заголовок MIME и MultipartFileConsumer (MSC3916, media_storage.py)
// ============================================================================

// Очищает значение заголовка от CR/LF и экранирует двойные кавычки (escape из media_storage.py).
[[nodiscard]] std::string escape_header_value(std::string_view value);

// Форматирует MIME-заголовок с сырыми UTF-8 байтами без RFC 2047 (перевод Header).
class MimeHeader {
 public:
  MimeHeader(std::string name,
             std::string value,
             std::vector<std::pair<std::string, std::string>> params = {});

  void add_param(std::string name, std::string value);

  [[nodiscard]] std::string to_bytes() const;

 private:
  std::string name_;
  std::string value_;
  std::vector<std::pair<std::string, std::string>> params_;
};

// Оборачивает потребителя, упаковывая записываемый файл в MSC3916 multipart/mixed
// (часть 1: application/json метаданные, часть 2: бинарный файл).
class MultipartFileConsumer final
    : public MediaConsumer,
      public pcp::util::Producer,
      public std::enable_shared_from_this<MultipartFileConsumer> {
 public:
  MultipartFileConsumer(pcp::util::Clock* clock,
                        MediaConsumer& wrapped_consumer,
                        std::string file_content_type,
                        pcp::Json json_object,
                        std::string disposition,
                        std::optional<std::int64_t> content_length);

  // MediaConsumer API.
  void register_producer(std::shared_ptr<pcp::util::Producer> producer,
                         bool streaming) override;
  void unregister_producer() override;
  void write(std::span<const std::uint8_t> data) override;
  [[nodiscard]] bool is_disconnected() const noexcept override;

  // Producer API.
  void stop_producing() override;
  void pause_producing() override;
  void resume_producing() override;

  // Завершает multipart-тело финальной границей, если оно ещё не закрыто.
  void finish();

  // Вычисляет точный Content-Length всего multipart/mixed ответа (если известен размер файла).
  [[nodiscard]] std::optional<std::int64_t> content_length() const;

  [[nodiscard]] const std::string& boundary() const noexcept { return boundary_; }

 private:
  void ensure_preamble_written();

  pcp::util::Clock* clock_ = nullptr;
  MediaConsumer& wrapped_consumer_;
  std::string file_content_type_;
  pcp::Json json_field_;
  std::string disposition_;
  std::optional<std::int64_t> file_length_;
  std::string boundary_;

  bool json_field_written_ = false;
  bool file_headers_written_ = false;
  bool finished_ = false;
  std::shared_ptr<pcp::util::Producer> producer_;
  bool streaming_ = true;
  bool paused_ = false;
};

// ============================================================================
// Интерфейс провайдеров хранения и локальный бэкенд (storage_provider.py)
// ============================================================================

// Абстрактный интерфейс провайдера хранения медиафайлов (перевод StorageProvider).
class StorageProvider {
 public:
  virtual ~StorageProvider() = default;

  // Сохраняет файл по относительному пути `path` из первичного хранилища.
  virtual void store_file(const std::string& path, const FileInfo& file_info) = 0;

  // Пытается получить файл по относительному пути `path`; возвращает nullptr, если не найден.
  [[nodiscard]] virtual std::shared_ptr<Responder> fetch(
      const std::string& path, const FileInfo& file_info) = 0;

  [[nodiscard]] virtual std::string to_string() const { return "StorageProvider"; }
};

// Обёртка над StorageProvider с фильтрацией local/remote/url_cache и
// поддержкой асинхронного фонового копирования (перевод StorageProviderWrapper).
class StorageProviderWrapper final : public StorageProvider {
 public:
  StorageProviderWrapper(std::shared_ptr<StorageProvider> backend,
                         bool store_local,
                         bool store_synchronous,
                         bool store_remote);
  ~StorageProviderWrapper() override;

  StorageProviderWrapper(const StorageProviderWrapper&) = delete;
  StorageProviderWrapper& operator=(const StorageProviderWrapper&) = delete;

  void store_file(const std::string& path, const FileInfo& file_info) override;

  [[nodiscard]] std::shared_ptr<Responder> fetch(
      const std::string& path, const FileInfo& file_info) override;

  [[nodiscard]] std::string to_string() const override;

  // Ожидает завершения всех фоновых операций загрузки (для корректного shutdown и тестов).
  void wait_for_background_uploads();

  [[nodiscard]] bool store_local() const noexcept { return store_local_; }
  [[nodiscard]] bool store_synchronous() const noexcept { return store_synchronous_; }
  [[nodiscard]] bool store_remote() const noexcept { return store_remote_; }

 private:
  void reap_finished_threads_locked();

  std::shared_ptr<StorageProvider> backend_;
  bool store_local_ = false;
  bool store_synchronous_ = false;
  bool store_remote_ = false;

  std::mutex bg_mutex_;
  std::vector<std::thread> bg_threads_;
};

// Провайдер хранения файлов в каталоге локальной файловой системы с атомарным копированием
// (перевод FileStorageProviderBackend из storage_provider.py).
class FileStorageProviderBackend final : public StorageProvider {
 public:
  FileStorageProviderBackend(std::string cache_directory,
                             std::string base_directory,
                             pcp::util::Clock* clock = nullptr);

  void store_file(const std::string& path, const FileInfo& file_info) override;

  [[nodiscard]] std::shared_ptr<Responder> fetch(
      const std::string& path, const FileInfo& file_info) override;

  [[nodiscard]] std::string to_string() const override;

  // Валидирует конфигурацию {"directory": "..."} и гарантирует существование каталога.
  [[nodiscard]] static std::string parse_config(const pcp::Json& config);

  [[nodiscard]] const std::string& base_directory() const noexcept {
    return base_directory_;
  }
  [[nodiscard]] const std::string& cache_directory() const noexcept {
    return cache_directory_;
  }

 private:
  std::string cache_directory_;
  std::string base_directory_;
  pcp::util::Clock* clock_ = nullptr;
};

// ============================================================================
// Интерфейс проверки медиафайлов на спам и главный класс MediaStorage
// ============================================================================

// Абстрактный колбэк модуля проверки медиа на спам (замена прямой зависимости от module_api).
class MediaSpamCheckerInterface {
 public:
  virtual ~MediaSpamCheckerInterface() = default;

  // Возвращает std::nullopt (NOT_SPAM), если файл разрешён, либо Matrix errcode (например,
  // "M_FORBIDDEN") при блокировке спам-чекером.
  [[nodiscard]] virtual std::optional<std::string> check_media_file_for_spam(
      const ReadableFileWrapper& file_wrapper,
      const FileInfo& file_info) = 0;
};

// Менеджер записи, атомарного сохранения, спам-проверки, локального кэширования и
// потокового чтения медиафайлов через цепочку провайдеров (перевод MediaStorage).
class MediaStorage {
 public:
  // RAII-сессия записи файла (аналог `async with media_storage.store_into_file(info)`).
  // Обеспечивает атомарную запись во временный файл, переименование на commit(),
  // проверку спам-чекером, репликацию во внешние провайдеры и автоочистку при ошибке.
  class StoreIntoFileGuard {
   public:
    StoreIntoFileGuard(MediaStorage& storage, FileInfo file_info);
    ~StoreIntoFileGuard() noexcept;

    StoreIntoFileGuard(const StoreIntoFileGuard&) = delete;
    StoreIntoFileGuard& operator=(const StoreIntoFileGuard&) = delete;
    StoreIntoFileGuard(StoreIntoFileGuard&& other) noexcept;
    StoreIntoFileGuard& operator=(StoreIntoFileGuard&& other) noexcept;

    // Поток для записи содержимого файла.
    [[nodiscard]] std::ostream& stream();

    // Путь, по которому сейчас записываются данные (временный файл до commit()).
    [[nodiscard]] const std::string& temp_path() const noexcept { return temp_path_; }

    // Итоговый путь файла после commit() (в локальном хранилище либо временный путь).
    [[nodiscard]] const std::string& final_path() const noexcept { return final_path_; }

    // Закрывает и сбрасывает поток записи (вызывается автоматически внутри commit()).
    void close_stream();

    // Завершает запись: закрывает файл, атомарно публикует на диск (если есть local_provider),
    // выполняет проверку спам-чекером и выгрузку в дополнительные провайдеры.
    // Возвращает итоговый путь файла (для чтения/миниатюр).
    std::string commit();

    // Удаляет опубликованный или временный файл (используется при ошибке записи в БД).
    void rollback() noexcept;

    [[nodiscard]] bool is_committed() const noexcept { return committed_; }

   private:
    MediaStorage* storage_ = nullptr;
    FileInfo file_info_;
    std::string rel_path_;
    std::string temp_path_;
    std::string final_path_;
    bool is_temp_only_ = false;
    bool stream_closed_ = false;
    bool published_to_final_ = false;
    bool committed_ = false;
    std::ofstream file_stream_;
  };

  // RAII-дескриптор гарантированно доступного локального файла
  // (аналог `async with media_storage.ensure_media_is_in_local_cache(file_info)`).
  // Если локального провайдера нет, временный файл автоматически удаляется в деструкторе.
  class LocalCacheHandle {
   public:
    LocalCacheHandle(std::string path, bool delete_on_exit) noexcept
        : path_(std::move(path)), delete_on_exit_(delete_on_exit) {}
    ~LocalCacheHandle() noexcept;

    LocalCacheHandle(const LocalCacheHandle&) = delete;
    LocalCacheHandle& operator=(const LocalCacheHandle&) = delete;
    LocalCacheHandle(LocalCacheHandle&& other) noexcept;
    LocalCacheHandle& operator=(LocalCacheHandle&& other) noexcept;

    [[nodiscard]] const std::string& path() const noexcept { return path_; }

   private:
    std::string path_;
    bool delete_on_exit_ = false;
  };

  MediaStorage(
      MediaFilePaths filepaths,
      std::vector<std::shared_ptr<StorageProvider>> storage_providers,
      std::shared_ptr<FileStorageProviderBackend> local_provider = nullptr,
      pcp::util::Clock* clock = nullptr,
      std::shared_ptr<MediaSpamCheckerInterface> spam_checker = nullptr);

  // Записывает поток source в локальное хранилище и все внешние провайдеры.
  // Возвращает путь к записанному файлу.
  [[nodiscard]] std::string store_file(std::istream& source, const FileInfo& file_info);
  [[nodiscard]] std::string store_file(std::span<const std::uint8_t> data,
                                       const FileInfo& file_info);

  // Копирует данные из source в output (с перемоткой source в начало, если поддерживается).
  static void write_to_file(std::istream& source, std::ostream& output);

  // Открывает RAII-сессию атомарной записи файла.
  [[nodiscard]] StoreIntoFileGuard store_into_file(const FileInfo& file_info);

  // Удобная форма store_into_file с колбэком записи (автоматически вызывает commit()).
  [[nodiscard]] std::string store_into_file(
      const FileInfo& file_info,
      const std::function<void(std::ostream&, const std::string&)>& writer);

  // Ищет медиафайл в локальном провайдере и затем во всех внешних провайдерах.
  // Для удалённых миниатюр проверяет также legacy-путь без method.
  [[nodiscard]] std::shared_ptr<Responder> fetch_media(const FileInfo& file_info);

  // Гарантирует наличие файла на локальном диске (при необходимости скачивая из провайдеров).
  // Выбрасывает pcp::api::NotFoundError, если файл отсутствует у всех провайдеров.
  [[nodiscard]] LocalCacheHandle ensure_media_is_in_local_cache(
      const FileInfo& file_info);

  // Преобразует FileInfo в относительный путь внутри каталога медиа-репозитория.
  [[nodiscard]] std::string file_info_to_path(const FileInfo& file_info) const;

  void set_spam_checker(std::shared_ptr<MediaSpamCheckerInterface> spam_checker) {
    spam_checker_ = std::move(spam_checker);
  }

  [[nodiscard]] const MediaFilePaths& filepaths() const noexcept { return filepaths_; }
  [[nodiscard]] const std::vector<std::shared_ptr<StorageProvider>>&
  storage_providers() const noexcept {
    return storage_providers_;
  }
  [[nodiscard]] const std::shared_ptr<FileStorageProviderBackend>&
  local_provider() const noexcept {
    return local_provider_;
  }
  [[nodiscard]] const std::optional<std::string>& local_media_directory()
      const noexcept {
    return local_media_directory_;
  }

 private:
  MediaFilePaths filepaths_;
  std::vector<std::shared_ptr<StorageProvider>> storage_providers_;
  std::shared_ptr<FileStorageProviderBackend> local_provider_;
  std::optional<std::string> local_media_directory_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<MediaSpamCheckerInterface> spam_checker_;
};

// Атомарно копирует файл source_path -> dest_path (через временный файл + rename).
void atomic_copy_file(const std::filesystem::path& source_path,
                      const std::filesystem::path& dest_path);

}  // namespace pcp::media
