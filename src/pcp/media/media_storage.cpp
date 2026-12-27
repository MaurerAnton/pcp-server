#include "pcp/media/media_storage.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/config/base.hpp"
#include "pcp/http/server.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cctype>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <system_error>

namespace pcp::media {

namespace {

std::shared_ptr<pcp::logging::Logger> media_base_logger() {
  return pcp::logging::get_logger("synapse.media._base");
}

std::shared_ptr<pcp::logging::Logger> media_storage_logger() {
  return pcp::logging::get_logger("synapse.media.media_storage");
}

std::shared_ptr<pcp::logging::Logger> storage_provider_logger() {
  return pcp::logging::get_logger("synapse.media.storage_provider");
}

std::string to_lower_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    out.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
  }
  return out;
}

std::string_view trim_ascii(std::string_view input) noexcept {
  while (!input.empty() &&
         std::isspace(static_cast<unsigned char>(input.front())) != 0) {
    input.remove_prefix(1);
  }
  while (!input.empty() &&
         std::isspace(static_cast<unsigned char>(input.back())) != 0) {
    input.remove_suffix(1);
  }
  return input;
}

// Срез строки в семантике Python s[start:end] без выброса std::out_of_range.
std::string_view py_slice(std::string_view s,
                          std::size_t start,
                          std::size_t end = std::string_view::npos) noexcept {
  if (start >= s.size()) {
    return {};
  }
  if (end == std::string_view::npos || end >= s.size()) {
    return s.substr(start);
  }
  if (end <= start) {
    return {};
  }
  return s.substr(start, end - start);
}

// Разделяет MIME-тип вида "image/png" ровно на две части (top_level_type, sub_type).
std::pair<std::string_view, std::string_view> split_content_type_strict(
    std::string_view content_type) {
  const std::size_t first_slash = content_type.find('/');
  if (first_slash == std::string_view::npos) {
    throw std::invalid_argument("Invalid content_type (missing '/'): " +
                                std::string(content_type));
  }
  if (content_type.find('/', first_slash + 1) != std::string_view::npos) {
    throw std::invalid_argument("Invalid content_type (multiple '/'): " +
                                std::string(content_type));
  }
  return {content_type.substr(0, first_slash),
          content_type.substr(first_slash + 1)};
}

// Символы-разделители RFC 2616 (SP и HT проверяются через <= 32).
bool is_filename_separator(unsigned char ch) noexcept {
  switch (ch) {
    case '(':
    case ')':
    case '<':
    case '>':
    case '@':
    case ',':
    case ';':
    case ':':
    case '\\':
    case '"':
    case '/':
    case '[':
    case ']':
    case '?':
    case '=':
    case '{':
    case '}':
      return true;
    default:
      return false;
  }
}

// Проверяет, допустим ли символ в компоненте пути MediaFilePaths.
bool is_allowed_path_char(unsigned char ch) noexcept {
  if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
      (ch >= '0' && ch <= '9')) {
    return true;
  }
  return ch == '_' || ch == '-' || ch == '.' || ch == '[' || ch == ']' ||
         ch == ':';
}

// Эквивалент urllib.parse.quote(x.encode("utf-8")) с safe="/" (как в _base.py).
std::string rfc5987_quote(std::string_view value) {
  return pcp::api::url_quote(value, "/");
}

// Подсчитывает количество неэкранированных двойных кавычек в [0, end).
std::size_t count_unescaped_quotes(std::string_view s, std::size_t end) noexcept {
  std::size_t quotes = 0;
  std::size_t escaped_quotes = 0;
  for (std::size_t i = 0; i < end && i < s.size(); ++i) {
    if (s[i] == '"') {
      ++quotes;
      if (i > 0 && s[i - 1] == '\\') {
        ++escaped_quotes;
      }
    }
  }
  return quotes - escaped_quotes;
}

// Разбивает заголовок по ';' с учётом двойных кавычек (перевод _parseparam).
std::vector<std::string> parse_header_params(std::string_view input) {
  std::vector<std::string> parts;
  std::string buf = ";";
  buf.append(input);
  std::string_view s = buf;

  while (!s.empty() && s.front() == ';') {
    s.remove_prefix(1);
    std::size_t end = s.find(';');
    while (end != std::string_view::npos && end > 0 &&
           (count_unescaped_quotes(s, end) % 2U) != 0U) {
      end = s.find(';', end + 1);
    }
    if (end == std::string_view::npos) {
      end = s.size();
    }
    parts.emplace_back(trim_ascii(s.substr(0, end)));
    s.remove_prefix(end);
  }
  return parts;
}

// Генерирует случайный 32-символьный hex идентификатор (аналог uuid4().hex).
std::string generate_uuid4_hex() {
  auto bytes = pcp::util::random_bytes(16);
  // Устанавливаем биты версии 4 и варианта RFC 4122.
  bytes[6] = static_cast<std::uint8_t>((bytes[6] & 0x0FU) | 0x40U);
  bytes[8] = static_cast<std::uint8_t>((bytes[8] & 0x3FU) | 0x80U);
  return pcp::util::bytes_to_hex(bytes);
}

// Нормализует путь в стиле POSIX os.path.normpath (сворачивая `.` и `..`).
std::string posix_normpath(const std::string& path) {
  if (path.empty()) {
    return ".";
  }
  std::filesystem::path normalized = std::filesystem::path(path).lexically_normal();
  std::string s = normalized.generic_string();
  // Удаляем завершающий '/' кроме корневого "/".
  while (s.size() > 1 && s.back() == '/') {
    s.pop_back();
  }
  return s.empty() ? "." : s;
}

// Проверяет, лежит ли normalized_path внутри normalized_base_path (эквивалент os.path.commonpath).
bool is_path_within_base(const std::string& normalized_path,
                         const std::string& normalized_base_path) {
  if (normalized_base_path == ".") {
    // Относительный путь без ведущего ".." и без ведущего "/".
    if (normalized_path.empty() || normalized_path.front() == '/') {
      return false;
    }
    if (normalized_path == ".." || normalized_path.starts_with("../")) {
      return false;
    }
    return true;
  }

  if (normalized_base_path == "/") {
    return !normalized_path.empty() && normalized_path.front() == '/';
  }

  if (normalized_path == normalized_base_path) {
    return true;
  }
  if (normalized_path.size() > normalized_base_path.size() &&
      normalized_path.compare(0, normalized_base_path.size(),
                              normalized_base_path) == 0 &&
      normalized_path[normalized_base_path.size()] == '/') {
    return true;
  }
  return false;
}

// Создаёт уникальное имя временного файла в том же каталоге для атомарного rename.
std::filesystem::path make_temp_sibling_path(const std::filesystem::path& target) {
  const std::string suffix = ".tmp." + pcp::util::random_string(12);
  std::filesystem::path tmp = target;
  tmp += suffix;
  return tmp;
}

std::filesystem::path make_system_temp_path(std::string_view extension) {
  const std::filesystem::path dir = std::filesystem::temp_directory_path();
  std::string filename = "pcp-media-" + pcp::util::random_string(16);
  filename.append(extension);
  return dir / filename;
}

class NoopPushProducer final : public pcp::util::Producer {
 public:
  void resume_producing() override {}
  void stop_producing() override {}
};

}  // namespace

// ============================================================================
// Проверка MIME-типов и формирование Content-Disposition
// ============================================================================

bool is_text_content_type(std::string_view media_type) noexcept {
  const std::string lower = to_lower_ascii(media_type);
  for (const auto allowed : TEXT_CONTENT_TYPES) {
    if (lower == allowed) {
      return true;
    }
  }
  return false;
}

bool is_inline_content_type(std::string_view media_type) noexcept {
  const std::size_t semi = media_type.find(';');
  const std::string_view base =
      (semi == std::string_view::npos) ? media_type : media_type.substr(0, semi);
  const std::string lower = to_lower_ascii(base);
  for (const auto allowed : INLINE_CONTENT_TYPES) {
    if (lower == allowed) {
      return true;
    }
  }
  return false;
}

bool can_encode_filename_as_token(std::string_view filename) noexcept {
  for (const char ch : filename) {
    const auto uc = static_cast<unsigned char>(ch);
    if (uc >= 127U || uc <= 32U || is_filename_separator(uc)) {
      return false;
    }
  }
  return true;
}

std::string build_content_disposition(
    std::string_view media_type,
    const std::optional<std::string>& upload_name) {
  std::string disposition =
      is_inline_content_type(media_type) ? "inline" : "attachment";

  if (upload_name.has_value() && !upload_name->empty()) {
    if (can_encode_filename_as_token(*upload_name)) {
      disposition += "; filename=";
      disposition += *upload_name;
    } else {
      disposition += "; filename*=utf-8''";
      disposition += rfc5987_quote(*upload_name);
    }
  }

  return disposition;
}

// ============================================================================
// Адаптеры MediaConsumer
// ============================================================================

void RequestMediaConsumer::write(std::span<const std::uint8_t> data) {
  if (request_.disconnected) {
    throw ConsumerRequestedStopError("Client disconnected while streaming media");
  }
  request_.write(data);
}

void RequestMediaConsumer::register_producer(
    std::shared_ptr<pcp::util::Producer> producer, bool /*streaming*/) {
  producer_ = std::move(producer);
}

void RequestMediaConsumer::unregister_producer() {
  producer_.reset();
}

bool RequestMediaConsumer::is_disconnected() const noexcept {
  return request_.disconnected;
}

void StreamMediaConsumer::write(std::span<const std::uint8_t> data) {
  if (data.empty()) {
    return;
  }
  stream_.write(reinterpret_cast<const char*>(data.data()),
                static_cast<std::streamsize>(data.size()));
  if (!stream_) {
    throw std::runtime_error("Failed to write media chunk to output stream");
  }
  bytes_written_ += data.size();
}

void BackgroundFileMediaConsumer::write(std::span<const std::uint8_t> data) {
  if (data.empty()) {
    return;
  }
  if (!producer_registered_) {
    // BackgroundFileConsumer запускает фоновый поток записи только после
    // register_producer; для Responder без собственного Producer регистрируем
    // фиктивный push-производитель.
    consumer_.register_producer(std::make_shared<NoopPushProducer>(),
                                /*streaming=*/true);
    producer_registered_ = true;
  }
  consumer_.write(std::vector<std::uint8_t>(data.begin(), data.end()));
}

void BackgroundFileMediaConsumer::register_producer(
    std::shared_ptr<pcp::util::Producer> producer, bool streaming) {
  producer_registered_ = true;
  consumer_.register_producer(std::move(producer), streaming);
}

void BackgroundFileMediaConsumer::unregister_producer() {
  if (producer_registered_) {
    producer_registered_ = false;
    consumer_.unregister_producer();
  }
}

// ============================================================================
// ThreadedFileSender (synapse/media/_base.py)
// ============================================================================

ThreadedFileSender::ThreadedFileSender(pcp::util::Clock* clock)
    : wakeup_event_(clock) {}

void ThreadedFileSender::begin_file_transfer(std::istream& file,
                                             MediaConsumer& consumer) {
  {
    std::lock_guard<std::mutex> lock(consumer_mutex_);
    consumer_ = &consumer;
  }
  stop_writing_.store(false, std::memory_order_release);
  wakeup_event_.set();

  auto self = weak_from_this().lock();
  if (self) {
    consumer.register_producer(self, /*streaming=*/true);
  }

  std::array<std::uint8_t, CHUNK_SIZE> buffer{};

  try {
    while (!stop_writing_.load(std::memory_order_acquire)) {
      if (!wakeup_event_.is_set()) {
        const bool resumed = wakeup_event_.wait(TIMEOUT_SECONDS);
        if (!resumed && !stop_writing_.load(std::memory_order_acquire)) {
          throw std::runtime_error("Timed out waiting to resume");
        }
        if (stop_writing_.load(std::memory_order_acquire)) {
          throw ConsumerRequestedStopError("Consumer asked us to stop producing");
        }
      }

      if (consumer.is_disconnected()) {
        stop_producing();
        throw ConsumerRequestedStopError("Consumer disconnected");
      }

      file.read(reinterpret_cast<char*>(buffer.data()),
                static_cast<std::streamsize>(buffer.size()));
      const std::streamsize nread = file.gcount();
      if (nread <= 0) {
        if (file.bad()) {
          throw std::runtime_error("I/O error reading media file");
        }
        break;
      }

      MediaConsumer* active_consumer = nullptr;
      {
        std::lock_guard<std::mutex> lock(consumer_mutex_);
        active_consumer = consumer_;
      }
      if (active_consumer == nullptr) {
        throw ConsumerRequestedStopError("Consumer asked us to stop producing");
      }

      active_consumer->write(
          std::span<const std::uint8_t>(buffer.data(), static_cast<std::size_t>(nread)));
    }
  } catch (...) {
    MediaConsumer* active_consumer = nullptr;
    {
      std::lock_guard<std::mutex> lock(consumer_mutex_);
      active_consumer = consumer_;
      consumer_ = nullptr;
    }
    if (active_consumer != nullptr) {
      active_consumer->unregister_producer();
    }
    throw;
  }

  MediaConsumer* active_consumer = nullptr;
  {
    std::lock_guard<std::mutex> lock(consumer_mutex_);
    active_consumer = consumer_;
    consumer_ = nullptr;
  }
  if (active_consumer != nullptr) {
    active_consumer->unregister_producer();
  }
}

void ThreadedFileSender::resume_producing() {
  wakeup_event_.set();
}

void ThreadedFileSender::pause_producing() {
  wakeup_event_.clear();
}

void ThreadedFileSender::stop_producing() {
  MediaConsumer* active_consumer = nullptr;
  {
    std::lock_guard<std::mutex> lock(consumer_mutex_);
    active_consumer = consumer_;
    consumer_ = nullptr;
  }
  if (active_consumer != nullptr) {
    active_consumer->unregister_producer();
  }
  stop_writing_.store(true, std::memory_order_release);
  wakeup_event_.set();
}

// ============================================================================
// Responder, FileResponder, MemoryResponder
// ============================================================================

void Responder::write_to_request(pcp::http::SynapseRequest& request) {
  RequestMediaConsumer consumer(request);
  write_to_consumer(consumer);
}

void Responder::write_to_stream(std::ostream& out) {
  StreamMediaConsumer consumer(out);
  write_to_consumer(consumer);
}

FileResponder::FileResponder(std::string file_path, pcp::util::Clock* clock)
    : file_path_(std::move(file_path)), clock_(clock) {
  auto stream = std::make_shared<std::ifstream>(file_path_, std::ios::binary);
  if (!stream->is_open()) {
    throw std::runtime_error("Failed to open media file: " + file_path_);
  }
  open_file_ = std::move(stream);
}

FileResponder::FileResponder(std::shared_ptr<std::ifstream> open_file,
                             pcp::util::Clock* clock)
    : open_file_(std::move(open_file)), clock_(clock) {}

FileResponder::~FileResponder() {
  close();
}

void FileResponder::write_to_consumer(MediaConsumer& consumer) {
  if (!open_file_ || !open_file_->is_open()) {
    throw std::runtime_error("FileResponder stream is closed");
  }
  auto sender = std::make_shared<ThreadedFileSender>(clock_);
  sender->begin_file_transfer(*open_file_, consumer);
}

void FileResponder::close() noexcept {
  if (open_file_) {
    if (open_file_->is_open()) {
      open_file_->close();
    }
    open_file_.reset();
  }
}

MemoryResponder::MemoryResponder(std::vector<std::uint8_t> data)
    : data_(std::move(data)) {}

MemoryResponder::MemoryResponder(std::string_view data)
    : data_(reinterpret_cast<const std::uint8_t*>(data.data()),
            reinterpret_cast<const std::uint8_t*>(data.data()) + data.size()) {}

void MemoryResponder::write_to_consumer(MediaConsumer& consumer) {
  constexpr std::size_t kChunk = ThreadedFileSender::CHUNK_SIZE;
  std::size_t offset = 0;
  if (data_.empty()) {
    consumer.write(std::span<const std::uint8_t>{});
    return;
  }
  while (offset < data_.size()) {
    if (consumer.is_disconnected()) {
      throw ConsumerRequestedStopError("Consumer disconnected");
    }
    const std::size_t len = std::min(kChunk, data_.size() - offset);
    consumer.write(std::span<const std::uint8_t>(data_.data() + offset, len));
    offset += len;
  }
}

void MemoryResponder::close() noexcept {
  data_.clear();
}

// ============================================================================
// HTTP-утилиты ответов медиа и разбора заголовков (_base.py)
// ============================================================================

void respond_404(pcp::http::SynapseRequest& request) {
  pcp::http::respond_with_json(
      request,
      pcp::api::HttpStatus::NOT_FOUND,
      pcp::api::cs_error("Not found '" + request.path + "'",
                         pcp::api::Codes::NOT_FOUND),
      /*send_cors=*/true);
}

void add_cache_headers(pcp::http::SynapseRequest& request) {
  request.set_response_header("Cache-Control",
                              "public,max-age=86400,s-maxage=0,proxy-revalidate");
  request.set_response_header("ETag", std::string(IMMUTABLE_ETAG));
}

void add_file_headers(pcp::http::SynapseRequest& request,
                      std::string_view media_type,
                      std::optional<std::int64_t> file_size,
                      const std::optional<std::string>& upload_name) {
  std::string content_type(media_type);
  if (is_text_content_type(media_type)) {
    content_type += "; charset=UTF-8";
  }
  request.set_response_header("Content-Type", std::move(content_type));

  request.set_response_header(
      "Content-Disposition",
      build_content_disposition(media_type, upload_name));

  add_cache_headers(request);

  if (file_size.has_value()) {
    request.set_response_header("Content-Length", std::to_string(*file_size));
  }

  request.set_response_header("X-Robots-Tag",
                              "noindex, nofollow, noarchive, noimageindex");
}

void respond_with_304(pcp::http::SynapseRequest& request) {
  request.set_response_code(pcp::api::HttpStatus::NOT_MODIFIED);

  if (request.disconnected) {
    media_base_logger()->warningf(
        "Not sending response to request %s, already disconnected.",
        request.repr().c_str());
    return;
  }

  add_cache_headers(request);
  request.finish();
}

bool check_for_cached_entry_and_respond(pcp::http::SynapseRequest& request) {
  const auto etag = request.get_header("If-None-Match");
  if (etag.has_value() && *etag == IMMUTABLE_ETAG) {
    respond_with_304(request);
    return true;
  }
  return false;
}

void respond_with_file(pcp::http::SynapseRequest& request,
                       std::string_view media_type,
                       const std::string& file_path,
                       std::optional<std::int64_t> file_size,
                       const std::optional<std::string>& upload_name,
                       pcp::util::Clock* clock) {
  media_base_logger()->debugf("Responding with '%s'", file_path.c_str());

  std::error_code ec;
  if (!std::filesystem::is_regular_file(file_path, ec) || ec) {
    respond_404(request);
    return;
  }

  if (!file_size.has_value()) {
    const auto sz = std::filesystem::file_size(file_path, ec);
    if (!ec) {
      file_size = static_cast<std::int64_t>(sz);
    }
  }

  add_file_headers(request, media_type, file_size, upload_name);

  if (request.get_method() == "HEAD") {
    pcp::http::finish_request(request);
    return;
  }

  std::ifstream f(file_path, std::ios::binary);
  if (!f.is_open()) {
    respond_404(request);
    return;
  }

  RequestMediaConsumer consumer(request);
  auto sender = std::make_shared<ThreadedFileSender>(clock);
  sender->begin_file_transfer(f, consumer);
  pcp::http::finish_request(request);
}

void respond_with_responder(pcp::http::SynapseRequest& request,
                            std::shared_ptr<Responder> responder,
                            std::string_view media_type,
                            std::optional<std::int64_t> file_size,
                            const std::optional<std::string>& upload_name) {
  if (!responder) {
    respond_404(request);
    return;
  }

  ScopedResponder guard(std::move(responder));

  if (request.disconnected) {
    media_base_logger()->warningf(
        "Not sending response to request %s, already disconnected.",
        request.repr().c_str());
    return;
  }

  media_base_logger()->debug("Responding to media request with responder");
  add_file_headers(request, media_type, file_size, upload_name);

  if (request.get_method() == "HEAD") {
    pcp::http::finish_request(request);
    return;
  }

  RequestMediaConsumer consumer(request);
  try {
    guard->write_to_consumer(consumer);
  } catch (const ConsumerRequestedStopError& e) {
    media_base_logger()->debugf("Failed to write to consumer: %s", e.what());
    if (consumer.has_producer()) {
      consumer.unregister_producer();
    }
  } catch (const std::exception& e) {
    media_base_logger()->warningf("Failed to write to consumer: %s", e.what());
    if (consumer.has_producer()) {
      consumer.unregister_producer();
    }
  }

  guard.close();
  pcp::http::finish_request(request);
}

void respond_with_multipart_responder(
    pcp::util::Clock* clock,
    pcp::http::SynapseRequest& request,
    std::shared_ptr<Responder> responder,
    std::string_view media_type,
    std::optional<std::int64_t> media_length,
    const std::optional<std::string>& upload_name) {
  if (!responder) {
    respond_404(request);
    return;
  }

  ScopedResponder guard(std::move(responder));

  if (request.disconnected) {
    media_base_logger()->warningf(
        "Not sending response to request %s, already disconnected.",
        request.repr().c_str());
    return;
  }

  const std::string disposition =
      build_content_disposition(media_type, upload_name);

  add_cache_headers(request);

  RequestMediaConsumer req_consumer(request);
  auto multipart_consumer = std::make_shared<MultipartFileConsumer>(
      clock,
      req_consumer,
      std::string(media_type),
      pcp::Json::object(),
      disposition,
      media_length);

  media_base_logger()->debug("Responding to media request with multipart responder");
  if (media_length.has_value()) {
    const auto cl = multipart_consumer->content_length();
    if (cl.has_value()) {
      request.set_response_header("Content-Length", std::to_string(*cl));
    }
  }

  request.set_response_header(
      "Content-Type",
      "multipart/mixed; boundary=" + multipart_consumer->boundary());

  if (request.get_method() == "HEAD") {
    pcp::http::finish_request(request);
    return;
  }

  try {
    guard->write_to_consumer(*multipart_consumer);
    multipart_consumer->finish();
  } catch (const ConsumerRequestedStopError& e) {
    media_base_logger()->debugf("Failed to write to consumer: %s", e.what());
    if (req_consumer.has_producer()) {
      req_consumer.unregister_producer();
    }
  } catch (const std::exception& e) {
    media_base_logger()->warningf("Failed to write to consumer: %s", e.what());
    if (req_consumer.has_producer()) {
      req_consumer.unregister_producer();
    }
  }

  guard.close();
  pcp::http::finish_request(request);
}

std::pair<std::string, std::map<std::string, std::string>> parse_header(
    std::string_view line) {
  auto parts = parse_header_params(line);
  std::string key = parts.empty() ? std::string{} : std::move(parts[0]);
  std::map<std::string, std::string> pdict;

  for (std::size_t idx = 1; idx < parts.size(); ++idx) {
    const std::string& p = parts[idx];
    const std::size_t eq = p.find('=');
    if (eq == std::string::npos) {
      continue;
    }

    std::string name = to_lower_ascii(trim_ascii(std::string_view(p).substr(0, eq)));
    std::string value(trim_ascii(std::string_view(p).substr(eq + 1)));

    // Снимаем обрамляющие двойные кавычки и разворачиваем \\ и \".
    if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
      value = value.substr(1, value.size() - 2);
      std::string unescaped;
      unescaped.reserve(value.size());
      for (std::size_t i = 0; i < value.size(); ++i) {
        if (value[i] == '\\' && i + 1 < value.size() &&
            (value[i + 1] == '\\' || value[i + 1] == '"')) {
          unescaped.push_back(value[i + 1]);
          ++i;
        } else {
          unescaped.push_back(value[i]);
        }
      }
      value = std::move(unescaped);
    }

    pdict[std::move(name)] = std::move(value);
  }

  return {std::move(key), std::move(pdict)};
}

namespace {

std::optional<std::string> extract_filename_from_disposition(
    std::string_view disposition) {
  if (disposition.empty()) {
    return std::nullopt;
  }

  const auto [main_type, params] = parse_header(disposition);
  (void)main_type;

  std::optional<std::string> upload_name;

  // Сначала проверяем RFC 5987 filename*=utf-8''...
  if (const auto it = params.find("filename*");
      it != params.end() && !it->second.empty()) {
    const std::string& raw = it->second;
    if (raw.size() >= 7 &&
        to_lower_ascii(std::string_view(raw).substr(0, 7)) == "utf-8''") {
      const std::string_view encoded = std::string_view(raw).substr(7);
      // Раздел filename* обязан содержать исключительно ASCII с %-кодированием UTF-8.
      if (pcp::util::is_ascii(encoded)) {
        std::string decoded = pcp::http::url_unquote(encoded);
        if (pcp::util::is_valid_utf8(decoded)) {
          upload_name = std::move(decoded);
        }
      }
    }
  }

  // Если не найдено, проверяем ASCII-параметр filename=...
  if (!upload_name.has_value() || upload_name->empty()) {
    if (const auto it = params.find("filename");
        it != params.end() && !it->second.empty() &&
        pcp::util::is_ascii(it->second)) {
      upload_name = it->second;
    }
  }

  return upload_name;
}

}  // namespace

std::optional<std::string> get_filename_from_headers(
    const pcp::http::RawHeaders& headers) {
  for (const auto& [name, values] : headers) {
    if (to_lower_ascii(name) == "content-disposition" && !values.empty()) {
      return extract_filename_from_disposition(values.front());
    }
  }
  return std::nullopt;
}

std::optional<std::string> get_filename_from_headers(
    const pcp::http::Headers& headers) {
  const auto val = headers.get_first_header("Content-Disposition");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return extract_filename_from_disposition(*val);
}

std::optional<std::string> get_filename_from_headers(
    const pcp::http::HttpHeaders& headers) {
  const auto val = headers.get_first("Content-Disposition");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return extract_filename_from_disposition(*val);
}

// ============================================================================
// MediaFilePaths (synapse/media/filepath.py)
// ============================================================================

std::string validate_path_component(std::string_view name) {
  if (name.empty() || name == "." || name == "..") {
    throw std::invalid_argument("Invalid path component: '" + std::string(name) + "'");
  }
  for (const char ch : name) {
    if (!is_allowed_path_char(static_cast<unsigned char>(ch))) {
      throw std::invalid_argument("Invalid path component: '" + std::string(name) + "'");
    }
  }
  return std::string(name);
}

bool is_new_format_url_cache_id(std::string_view media_id) noexcept {
  // Регулярное выражение ^\d\d\d\d-\d\d-\d\d.
  if (media_id.size() < 10) {
    return false;
  }
  auto is_digit = [](char c) noexcept { return c >= '0' && c <= '9'; };
  return is_digit(media_id[0]) && is_digit(media_id[1]) &&
         is_digit(media_id[2]) && is_digit(media_id[3]) &&
         media_id[4] == '-' && is_digit(media_id[5]) &&
         is_digit(media_id[6]) && media_id[7] == '-' &&
         is_digit(media_id[8]) && is_digit(media_id[9]);
}

MediaFilePaths::MediaFilePaths(std::string primary_base_path)
    : base_path_(std::move(primary_base_path)),
      normalized_base_path_(posix_normpath(base_path_)) {}

void MediaFilePaths::verify_in_jail(const std::string& path, bool relative) const {
  std::string full_path = relative ? join_with_base(path) : path;
  const std::string normalized_path = posix_normpath(full_path);
  if (!is_path_within_base(normalized_path, normalized_base_path_)) {
    throw std::invalid_argument("Invalid media store path: '" + full_path + "'");
  }
}

void MediaFilePaths::verify_all_in_jail(const std::vector<std::string>& paths,
                                        bool relative) const {
  for (const auto& p : paths) {
    verify_in_jail(p, relative);
  }
}

std::string MediaFilePaths::join_with_base(const std::string& rel_path) const {
  if (base_path_.empty()) {
    return rel_path;
  }
  return (std::filesystem::path(base_path_) / rel_path).generic_string();
}

std::string MediaFilePaths::local_media_filepath_rel(std::string_view media_id) const {
  const std::string p =
      (std::filesystem::path("local_content") /
       validate_path_component(py_slice(media_id, 0, 2)) /
       validate_path_component(py_slice(media_id, 2, 4)) /
       validate_path_component(py_slice(media_id, 4)))
          .generic_string();
  verify_in_jail(p, /*relative=*/true);
  return p;
}

std::string MediaFilePaths::local_media_filepath(std::string_view media_id) const {
  return join_with_base(local_media_filepath_rel(media_id));
}

std::string MediaFilePaths::local_media_thumbnail_rel(
    std::string_view media_id,
    std::int64_t width,
    std::int64_t height,
    std::string_view content_type,
    std::string_view method) const {
  const auto [top_level, sub_type] = split_content_type_strict(content_type);
  const std::string file_name = std::to_string(width) + "-" +
                                std::to_string(height) + "-" +
                                std::string(top_level) + "-" +
                                std::string(sub_type) + "-" +
                                std::string(method);
  const std::string p =
      (std::filesystem::path("local_thumbnails") /
       validate_path_component(py_slice(media_id, 0, 2)) /
       validate_path_component(py_slice(media_id, 2, 4)) /
       validate_path_component(py_slice(media_id, 4)) /
       validate_path_component(file_name))
          .generic_string();
  verify_in_jail(p, /*relative=*/true);
  return p;
}

std::string MediaFilePaths::local_media_thumbnail(
    std::string_view media_id,
    std::int64_t width,
    std::int64_t height,
    std::string_view content_type,
    std::string_view method) const {
  return join_with_base(
      local_media_thumbnail_rel(media_id, width, height, content_type, method));
}

std::string MediaFilePaths::local_media_thumbnail_dir(
    std::string_view media_id) const {
  const std::string p =
      (std::filesystem::path(base_path_) / "local_thumbnails" /
       validate_path_component(py_slice(media_id, 0, 2)) /
       validate_path_component(py_slice(media_id, 2, 4)) /
       validate_path_component(py_slice(media_id, 4)))
          .generic_string();
  verify_in_jail(p, /*relative=*/false);
  return p;
}

std::string MediaFilePaths::remote_media_filepath_rel(
    std::string_view server_name, std::string_view file_id) const {
  const std::string p =
      (std::filesystem::path("remote_content") /
       validate_path_component(server_name) /
       validate_path_component(py_slice(file_id, 0, 2)) /
       validate_path_component(py_slice(file_id, 2, 4)) /
       validate_path_component(py_slice(file_id, 4)))
          .generic_string();
  verify_in_jail(p, /*relative=*/true);
  return p;
}

std::string MediaFilePaths::remote_media_filepath(
    std::string_view server_name, std::string_view file_id) const {
  return join_with_base(remote_media_filepath_rel(server_name, file_id));
}

std::string MediaFilePaths::remote_media_thumbnail_rel(
    std::string_view server_name,
    std::string_view file_id,
    std::int64_t width,
    std::int64_t height,
    std::string_view content_type,
    std::string_view method) const {
  const auto [top_level, sub_type] = split_content_type_strict(content_type);
  const std::string file_name = std::to_string(width) + "-" +
                                std::to_string(height) + "-" +
                                std::string(top_level) + "-" +
                                std::string(sub_type) + "-" +
                                std::string(method);
  const std::string p =
      (std::filesystem::path("remote_thumbnail") /
       validate_path_component(server_name) /
       validate_path_component(py_slice(file_id, 0, 2)) /
       validate_path_component(py_slice(file_id, 2, 4)) /
       validate_path_component(py_slice(file_id, 4)) /
       validate_path_component(file_name))
          .generic_string();
  verify_in_jail(p, /*relative=*/true);
  return p;
}

std::string MediaFilePaths::remote_media_thumbnail(
    std::string_view server_name,
    std::string_view file_id,
    std::int64_t width,
    std::int64_t height,
    std::string_view content_type,
    std::string_view method) const {
  return join_with_base(remote_media_thumbnail_rel(
      server_name, file_id, width, height, content_type, method));
}

std::string MediaFilePaths::remote_media_thumbnail_rel_legacy(
    std::string_view server_name,
    std::string_view file_id,
    std::int64_t width,
    std::int64_t height,
    std::string_view content_type) const {
  const auto [top_level, sub_type] = split_content_type_strict(content_type);
  const std::string file_name = std::to_string(width) + "-" +
                                std::to_string(height) + "-" +
                                std::string(top_level) + "-" +
                                std::string(sub_type);
  const std::string p =
      (std::filesystem::path("remote_thumbnail") /
       validate_path_component(server_name) /
       validate_path_component(py_slice(file_id, 0, 2)) /
       validate_path_component(py_slice(file_id, 2, 4)) /
       validate_path_component(py_slice(file_id, 4)) /
       validate_path_component(file_name))
          .generic_string();
  verify_in_jail(p, /*relative=*/true);
  return p;
}

std::string MediaFilePaths::remote_media_thumbnail_dir(
    std::string_view server_name, std::string_view file_id) const {
  const std::string p =
      (std::filesystem::path(base_path_) / "remote_thumbnail" /
       validate_path_component(server_name) /
       validate_path_component(py_slice(file_id, 0, 2)) /
       validate_path_component(py_slice(file_id, 2, 4)) /
       validate_path_component(py_slice(file_id, 4)))
          .generic_string();
  verify_in_jail(p, /*relative=*/false);
  return p;
}

std::string MediaFilePaths::url_cache_filepath_rel(std::string_view media_id) const {
  std::string p;
  if (is_new_format_url_cache_id(media_id)) {
    p = (std::filesystem::path("url_cache") /
         validate_path_component(py_slice(media_id, 0, 10)) /
         validate_path_component(py_slice(media_id, 11)))
            .generic_string();
  } else {
    p = (std::filesystem::path("url_cache") /
         validate_path_component(py_slice(media_id, 0, 2)) /
         validate_path_component(py_slice(media_id, 2, 4)) /
         validate_path_component(py_slice(media_id, 4)))
            .generic_string();
  }
  verify_in_jail(p, /*relative=*/true);
  return p;
}

std::string MediaFilePaths::url_cache_filepath(std::string_view media_id) const {
  return join_with_base(url_cache_filepath_rel(media_id));
}

std::vector<std::string> MediaFilePaths::url_cache_filepath_dirs_to_delete(
    std::string_view media_id) const {
  std::vector<std::string> dirs;
  if (is_new_format_url_cache_id(media_id)) {
    dirs.push_back((std::filesystem::path(base_path_) / "url_cache" /
                    validate_path_component(py_slice(media_id, 0, 10)))
                       .generic_string());
  } else {
    dirs.push_back((std::filesystem::path(base_path_) / "url_cache" /
                    validate_path_component(py_slice(media_id, 0, 2)) /
                    validate_path_component(py_slice(media_id, 2, 4)))
                       .generic_string());
    dirs.push_back((std::filesystem::path(base_path_) / "url_cache" /
                    validate_path_component(py_slice(media_id, 0, 2)))
                       .generic_string());
  }
  verify_all_in_jail(dirs, /*relative=*/false);
  return dirs;
}

std::string MediaFilePaths::url_cache_thumbnail_rel(
    std::string_view media_id,
    std::int64_t width,
    std::int64_t height,
    std::string_view content_type,
    std::string_view method) const {
  const auto [top_level, sub_type] = split_content_type_strict(content_type);
  const std::string file_name = std::to_string(width) + "-" +
                                std::to_string(height) + "-" +
                                std::string(top_level) + "-" +
                                std::string(sub_type) + "-" +
                                std::string(method);
  std::string p;
  if (is_new_format_url_cache_id(media_id)) {
    p = (std::filesystem::path("url_cache_thumbnails") /
         validate_path_component(py_slice(media_id, 0, 10)) /
         validate_path_component(py_slice(media_id, 11)) /
         validate_path_component(file_name))
            .generic_string();
  } else {
    p = (std::filesystem::path("url_cache_thumbnails") /
         validate_path_component(py_slice(media_id, 0, 2)) /
         validate_path_component(py_slice(media_id, 2, 4)) /
         validate_path_component(py_slice(media_id, 4)) /
         validate_path_component(file_name))
            .generic_string();
  }
  verify_in_jail(p, /*relative=*/true);
  return p;
}

std::string MediaFilePaths::url_cache_thumbnail(
    std::string_view media_id,
    std::int64_t width,
    std::int64_t height,
    std::string_view content_type,
    std::string_view method) const {
  return join_with_base(
      url_cache_thumbnail_rel(media_id, width, height, content_type, method));
}

std::string MediaFilePaths::url_cache_thumbnail_directory_rel(
    std::string_view media_id) const {
  std::string p;
  if (is_new_format_url_cache_id(media_id)) {
    p = (std::filesystem::path("url_cache_thumbnails") /
         validate_path_component(py_slice(media_id, 0, 10)) /
         validate_path_component(py_slice(media_id, 11)))
            .generic_string();
  } else {
    p = (std::filesystem::path("url_cache_thumbnails") /
         validate_path_component(py_slice(media_id, 0, 2)) /
         validate_path_component(py_slice(media_id, 2, 4)) /
         validate_path_component(py_slice(media_id, 4)))
            .generic_string();
  }
  verify_in_jail(p, /*relative=*/true);
  return p;
}

std::string MediaFilePaths::url_cache_thumbnail_directory(
    std::string_view media_id) const {
  return join_with_base(url_cache_thumbnail_directory_rel(media_id));
}

std::vector<std::string> MediaFilePaths::url_cache_thumbnail_dirs_to_delete(
    std::string_view media_id) const {
  std::vector<std::string> dirs;
  if (is_new_format_url_cache_id(media_id)) {
    dirs.push_back((std::filesystem::path(base_path_) / "url_cache_thumbnails" /
                    validate_path_component(py_slice(media_id, 0, 10)) /
                    validate_path_component(py_slice(media_id, 11)))
                       .generic_string());
    dirs.push_back((std::filesystem::path(base_path_) / "url_cache_thumbnails" /
                    validate_path_component(py_slice(media_id, 0, 10)))
                       .generic_string());
  } else {
    dirs.push_back((std::filesystem::path(base_path_) / "url_cache_thumbnails" /
                    validate_path_component(py_slice(media_id, 0, 2)) /
                    validate_path_component(py_slice(media_id, 2, 4)) /
                    validate_path_component(py_slice(media_id, 4)))
                       .generic_string());
    dirs.push_back((std::filesystem::path(base_path_) / "url_cache_thumbnails" /
                    validate_path_component(py_slice(media_id, 0, 2)) /
                    validate_path_component(py_slice(media_id, 2, 4)))
                       .generic_string());
    dirs.push_back((std::filesystem::path(base_path_) / "url_cache_thumbnails" /
                    validate_path_component(py_slice(media_id, 0, 2)))
                       .generic_string());
  }
  verify_all_in_jail(dirs, /*relative=*/false);
  return dirs;
}

// ============================================================================
// SHA256TransparentIOWriter & SHA256TransparentIOReader (media_storage.py)
// ============================================================================

SHA256TransparentIOWriter::SHA256TransparentIOWriter(std::ostream& sink)
    : sink_(sink), streambuf_(*this), stream_(&streambuf_) {}

std::size_t SHA256TransparentIOWriter::write(const void* buffer, std::size_t size) {
  if (size == 0) {
    return 0;
  }
  sink_.write(static_cast<const char*>(buffer), static_cast<std::streamsize>(size));
  if (!sink_) {
    return 0;
  }
  hasher_.update(static_cast<const std::uint8_t*>(buffer), size);
  bytes_written_ += size;
  return size;
}

std::size_t SHA256TransparentIOWriter::write(std::string_view data) {
  return write(data.data(), data.size());
}

std::size_t SHA256TransparentIOWriter::write(std::span<const std::uint8_t> data) {
  return write(data.data(), data.size());
}

void SHA256TransparentIOWriter::flush() {
  sink_.flush();
}

std::string SHA256TransparentIOWriter::hexdigest() {
  if (!cached_digest_.has_value()) {
    cached_digest_ = hasher_.finalize_hex();
  }
  return *cached_digest_;
}

SHA256TransparentIOWriter::Streambuf::int_type
SHA256TransparentIOWriter::Streambuf::overflow(int_type ch) {
  if (traits_type::eq_int_type(ch, traits_type::eof())) {
    return traits_type::not_eof(ch);
  }
  const char c = traits_type::to_char_type(ch);
  return owner_.write(&c, 1) == 1 ? ch : traits_type::eof();
}

std::streamsize SHA256TransparentIOWriter::Streambuf::xsputn(
    const char* s, std::streamsize count) {
  if (count <= 0) {
    return 0;
  }
  return static_cast<std::streamsize>(
      owner_.write(s, static_cast<std::size_t>(count)));
}

int SHA256TransparentIOWriter::Streambuf::sync() {
  owner_.flush();
  return owner_.sink_.good() ? 0 : -1;
}

SHA256TransparentIOReader::SHA256TransparentIOReader(std::istream& source)
    : source_(source), streambuf_(*this), stream_(&streambuf_) {}

std::size_t SHA256TransparentIOReader::read(void* buffer, std::size_t max_bytes) {
  if (max_bytes == 0) {
    return 0;
  }
  source_.read(static_cast<char*>(buffer), static_cast<std::streamsize>(max_bytes));
  const std::streamsize got = source_.gcount();
  if (got > 0) {
    const auto sz = static_cast<std::size_t>(got);
    hasher_.update(static_cast<const std::uint8_t*>(buffer), sz);
    bytes_read_ += sz;
    return sz;
  }
  return 0;
}

std::string SHA256TransparentIOReader::read_all() {
  std::string out;
  std::array<char, 16384> tmp{};
  while (true) {
    const std::size_t n = read(tmp.data(), tmp.size());
    if (n == 0) {
      break;
    }
    out.append(tmp.data(), n);
  }
  return out;
}

std::string SHA256TransparentIOReader::hexdigest() {
  if (!cached_digest_.has_value()) {
    cached_digest_ = hasher_.finalize_hex();
  }
  return *cached_digest_;
}

SHA256TransparentIOReader::Streambuf::int_type
SHA256TransparentIOReader::Streambuf::underflow() {
  if (gptr() < egptr()) {
    return traits_type::to_int_type(*gptr());
  }
  const std::size_t n = owner_.read(buf_.data(), buf_.size());
  if (n == 0) {
    return traits_type::eof();
  }
  setg(buf_.data(), buf_.data(), buf_.data() + n);
  return traits_type::to_int_type(*gptr());
}

std::streamsize SHA256TransparentIOReader::Streambuf::xsgetn(
    char* s, std::streamsize count) {
  if (count <= 0) {
    return 0;
  }
  std::streamsize total = 0;
  // Сначала дочитываем то, что уже в буфере streambuf.
  const std::streamsize avail = egptr() - gptr();
  if (avail > 0) {
    const std::streamsize take = std::min(avail, count);
    std::memcpy(s, gptr(), static_cast<std::size_t>(take));
    gbump(static_cast<int>(take));
    s += take;
    count -= take;
    total += take;
  }
  if (count > 0) {
    total += static_cast<std::streamsize>(
        owner_.read(s, static_cast<std::size_t>(count)));
  }
  return total;
}

// ============================================================================
// ReadableFileWrapper
// ============================================================================

ReadableFileWrapper::ReadableFileWrapper(pcp::util::Clock* clock, std::string path)
    : clock_(clock), path_(std::move(path)) {}

void ReadableFileWrapper::write_chunks_to(
    const std::function<void(std::span<const std::uint8_t>)>& callback) const {
  std::ifstream file(path_, std::ios::binary);
  if (!file.is_open()) {
    throw std::runtime_error("Failed to open file for chunked reading: " + path_);
  }

  std::array<std::uint8_t, CHUNK_SIZE> buf{};
  while (true) {
    file.read(reinterpret_cast<char*>(buf.data()),
              static_cast<std::streamsize>(buf.size()));
    const std::streamsize n = file.gcount();
    if (n <= 0) {
      break;
    }
    if (callback) {
      callback(std::span<const std::uint8_t>(buf.data(), static_cast<std::size_t>(n)));
    }
    // Уступаем квант времени другим потокам (аналог clock.sleep(0)).
    if (clock_ != nullptr) {
      std::this_thread::yield();
    }
  }
}

// ============================================================================
// MimeHeader & MultipartFileConsumer (MSC3916, media_storage.py)
// ============================================================================

std::string escape_header_value(std::string_view value) {
  std::string out;
  out.reserve(value.size());
  for (const char ch : value) {
    if (ch == '\r' || ch == '\n') {
      continue;
    }
    if (ch == '"') {
      out += "\\\"";
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

MimeHeader::MimeHeader(std::string name,
                       std::string value,
                       std::vector<std::pair<std::string, std::string>> params)
    : name_(std::move(name)),
      value_(std::move(value)),
      params_(std::move(params)) {}

void MimeHeader::add_param(std::string name, std::string value) {
  params_.emplace_back(std::move(name), std::move(value));
}

std::string MimeHeader::to_bytes() const {
  std::string out;
  out.reserve(name_.size() + value_.size() + 32);
  out += name_;
  out += ": ";
  out += escape_header_value(value_);
  for (const auto& [pname, pval] : params_) {
    out += "; ";
    out += escape_header_value(pname);
    out += "=\"";
    out += escape_header_value(pval);
    out += '"';
  }
  return out;
}

MultipartFileConsumer::MultipartFileConsumer(
    pcp::util::Clock* clock,
    MediaConsumer& wrapped_consumer,
    std::string file_content_type,
    pcp::Json json_object,
    std::string disposition,
    std::optional<std::int64_t> content_length)
    : clock_(clock),
      wrapped_consumer_(wrapped_consumer),
      file_content_type_(std::move(file_content_type)),
      json_field_(std::move(json_object)),
      disposition_(std::move(disposition)),
      file_length_(content_length),
      boundary_(generate_uuid4_hex()) {}

void MultipartFileConsumer::register_producer(
    std::shared_ptr<pcp::util::Producer> producer, bool streaming) {
  producer_ = std::move(producer);
  streaming_ = streaming;
  auto self = weak_from_this().lock();
  if (self) {
    wrapped_consumer_.register_producer(self, /*streaming=*/true);
  }
  if (!streaming && producer_) {
    resume_producing();
  }
}

void MultipartFileConsumer::unregister_producer() {
  finish();
  wrapped_consumer_.unregister_producer();
  paused_ = true;
}

void MultipartFileConsumer::ensure_preamble_written() {
  if (!json_field_written_) {
    wrapped_consumer_.write(std::string(CRLF) + "--" + boundary_ + std::string(CRLF));

    const MimeHeader ct("Content-Type", "application/json");
    wrapped_consumer_.write(ct.to_bytes() + std::string(CRLF));

    const std::string json_bytes = json_field_.dump();
    wrapped_consumer_.write(std::string(CRLF) + json_bytes);
    wrapped_consumer_.write(std::string(CRLF) + "--" + boundary_ + std::string(CRLF));

    json_field_written_ = true;
  }

  if (!file_headers_written_) {
    const MimeHeader file_ct("Content-Type", file_content_type_);
    wrapped_consumer_.write(file_ct.to_bytes() + std::string(CRLF));

    const MimeHeader disp("Content-Disposition", disposition_);
    wrapped_consumer_.write(disp.to_bytes() + std::string(CRLF) + std::string(CRLF));

    file_headers_written_ = true;
  }
}

void MultipartFileConsumer::write(std::span<const std::uint8_t> data) {
  ensure_preamble_written();
  if (!data.empty()) {
    wrapped_consumer_.write(data);
  }
}

bool MultipartFileConsumer::is_disconnected() const noexcept {
  return wrapped_consumer_.is_disconnected();
}

void MultipartFileConsumer::stop_producing() {
  paused_ = true;
  if (producer_) {
    producer_->stop_producing();
  }
}

void MultipartFileConsumer::pause_producing() {
  paused_ = true;
  if (streaming_ && producer_) {
    producer_->pause_producing();
  }
}

void MultipartFileConsumer::resume_producing() {
  if (!producer_) {
    return;
  }
  if (streaming_) {
    producer_->resume_producing();
  } else {
    paused_ = false;
    while (!paused_ && producer_) {
      producer_->resume_producing();
      if (clock_ != nullptr) {
        std::this_thread::yield();
      }
    }
  }
}

void MultipartFileConsumer::finish() {
  if (finished_) {
    return;
  }
  ensure_preamble_written();
  wrapped_consumer_.write(std::string(CRLF) + "--" + boundary_ + "--" +
                          std::string(CRLF));
  finished_ = true;
}

std::optional<std::int64_t> MultipartFileConsumer::content_length() const {
  if (!file_length_.has_value()) {
    return std::nullopt;
  }

  const std::string json_bytes = json_field_.dump();
  const MimeHeader json_ct("Content-Type", "application/json");
  const MimeHeader file_ct("Content-Type", file_content_type_);
  const MimeHeader disp("Content-Disposition", disposition_);

  // Суммируем точную длину всех разделителей, заголовков и тела:
  // "\r\n--" + boundary + "\r\n" + json_ct + "\r\n\r\n" + json_bytes
  // + "\r\n--" + boundary + "\r\n" + file_ct + "\r\n" + disp + "\r\n\r\n"
  // + file_bytes + "\r\n--" + boundary + "--\r\n"
  const std::int64_t b = static_cast<std::int64_t>(boundary_.size());
  const std::int64_t part1_overhead =
      (2 + 2 + b + 2) + static_cast<std::int64_t>(json_ct.to_bytes().size()) + 2 +
      2 + static_cast<std::int64_t>(json_bytes.size());
  const std::int64_t part2_overhead =
      (2 + 2 + b + 2) + static_cast<std::int64_t>(file_ct.to_bytes().size()) + 2 +
      static_cast<std::int64_t>(disp.to_bytes().size()) + 4;
  const std::int64_t closing_overhead = 2 + 2 + b + 2 + 2;

  return part1_overhead + part2_overhead + *file_length_ + closing_overhead;
}

// ============================================================================
// Атомарное копирование и StorageProvider реализации (storage_provider.py)
// ============================================================================

void atomic_copy_file(const std::filesystem::path& source_path,
                      const std::filesystem::path& dest_path) {
  std::error_code ec;
  if (std::filesystem::exists(dest_path, ec) &&
      std::filesystem::equivalent(source_path, dest_path, ec)) {
    return;
  }

  if (dest_path.has_parent_path()) {
    std::filesystem::create_directories(dest_path.parent_path());
  }

  const std::filesystem::path tmp_path = make_temp_sibling_path(dest_path);
  try {
    std::ifstream in(source_path, std::ios::binary);
    if (!in.is_open()) {
      throw std::runtime_error("Failed to open source file for copy: " +
                               source_path.string());
    }
    std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
    if (!out.is_open()) {
      throw std::runtime_error("Failed to open temp destination file: " +
                               tmp_path.string());
    }

    std::array<char, 65536> buf{};
    while (in) {
      in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
      const std::streamsize n = in.gcount();
      if (n > 0) {
        out.write(buf.data(), n);
        if (!out) {
          throw std::runtime_error("Write failed while copying to: " +
                                   tmp_path.string());
        }
      }
    }
    if (in.bad()) {
      throw std::runtime_error("Read failed while copying from: " +
                               source_path.string());
    }

    out.flush();
    out.close();
    if (!out) {
      throw std::runtime_error("Flush/close failed for temp file: " +
                               tmp_path.string());
    }

    std::filesystem::rename(tmp_path, dest_path);
  } catch (...) {
    std::error_code rm_ec;
    std::filesystem::remove(tmp_path, rm_ec);
    throw;
  }
}

StorageProviderWrapper::StorageProviderWrapper(
    std::shared_ptr<StorageProvider> backend,
    bool store_local,
    bool store_synchronous,
    bool store_remote)
    : backend_(std::move(backend)),
      store_local_(store_local),
      store_synchronous_(store_synchronous),
      store_remote_(store_remote) {}

StorageProviderWrapper::~StorageProviderWrapper() {
  wait_for_background_uploads();
}

void StorageProviderWrapper::reap_finished_threads_locked() {
  // Удаляем только уже неjoinable записи; активные потоки дожидаемся в деструкторе.
  bg_threads_.erase(
      std::remove_if(bg_threads_.begin(),
                     bg_threads_.end(),
                     [](const std::thread& t) { return !t.joinable(); }),
      bg_threads_.end());
}

void StorageProviderWrapper::wait_for_background_uploads() {
  std::vector<std::thread> to_join;
  {
    std::lock_guard<std::mutex> lock(bg_mutex_);
    to_join.swap(bg_threads_);
  }
  for (auto& t : to_join) {
    if (t.joinable()) {
      t.join();
    }
  }
}

void StorageProviderWrapper::store_file(const std::string& path,
                                        const FileInfo& file_info) {
  auto span = pcp::logging::start_active_span("StorageProviderWrapper.store_file");

  if (!file_info.server_name.has_value() && !store_local_) {
    return;
  }
  if (file_info.server_name.has_value() && !store_remote_) {
    return;
  }
  if (file_info.url_cache) {
    // Кэш предпросмотра URL краткоживущий и не выгружается во внешние хранилища.
    return;
  }

  if (store_synchronous_) {
    backend_->store_file(path, file_info);
  } else {
    auto backend = backend_;
    std::lock_guard<std::mutex> lock(bg_mutex_);
    reap_finished_threads_locked();
    bg_threads_.emplace_back([backend = std::move(backend), path, file_info]() {
      try {
        backend->store_file(path, file_info);
      } catch (const std::exception& e) {
        storage_provider_logger()->errorf("Error storing file '%s': %s",
                                          path.c_str(), e.what());
      } catch (...) {
        storage_provider_logger()->errorf("Unknown error storing file '%s'",
                                          path.c_str());
      }
    });
  }
}

std::shared_ptr<Responder> StorageProviderWrapper::fetch(
    const std::string& path, const FileInfo& file_info) {
  auto span = pcp::logging::start_active_span("StorageProviderWrapper.fetch");

  if (file_info.url_cache) {
    return nullptr;
  }
  return backend_->fetch(path, file_info);
}

std::string StorageProviderWrapper::to_string() const {
  return "StorageProviderWrapper[" +
         (backend_ ? backend_->to_string() : std::string("null")) + "]";
}

FileStorageProviderBackend::FileStorageProviderBackend(
    std::string cache_directory,
    std::string base_directory,
    pcp::util::Clock* clock)
    : cache_directory_(std::move(cache_directory)),
      base_directory_(std::move(base_directory)),
      clock_(clock) {}

void FileStorageProviderBackend::store_file(const std::string& path,
                                            const FileInfo& /*file_info*/) {
  auto span =
      pcp::logging::start_active_span("FileStorageProviderBackend.store_file");

  const std::filesystem::path primary_fname =
      std::filesystem::path(cache_directory_) / path;
  const std::filesystem::path backup_fname =
      std::filesystem::path(base_directory_) / path;

  if (backup_fname.has_parent_path()) {
    std::filesystem::create_directories(backup_fname.parent_path());
  }

  auto copy_span = pcp::logging::start_active_span("shutil_copyfile");
  atomic_copy_file(primary_fname, backup_fname);
}

std::shared_ptr<Responder> FileStorageProviderBackend::fetch(
    const std::string& path, const FileInfo& /*file_info*/) {
  auto span = pcp::logging::start_active_span("FileStorageProviderBackend.fetch");

  const std::filesystem::path backup_fname =
      std::filesystem::path(base_directory_) / path;
  std::error_code ec;
  if (std::filesystem::is_regular_file(backup_fname, ec) && !ec) {
    return std::make_shared<FileResponder>(backup_fname.string(), clock_);
  }
  return nullptr;
}

std::string FileStorageProviderBackend::to_string() const {
  return "FileStorageProviderBackend[" + base_directory_ + "]";
}

std::string FileStorageProviderBackend::parse_config(const pcp::Json& config) {
  if (!config.is_object() || !config.contains("directory") ||
      !config.at("directory").is_string()) {
    throw pcp::config::ConfigError("Missing or invalid 'directory' option",
                                   {"directory"});
  }
  return pcp::config::Config::ensure_directory(
      config.at("directory").get<std::string>());
}

// ============================================================================
// MediaStorage (synapse/media/media_storage.py)
// ============================================================================

MediaStorage::StoreIntoFileGuard::StoreIntoFileGuard(MediaStorage& storage,
                                                     FileInfo file_info)
    : storage_(&storage), file_info_(std::move(file_info)) {
  rel_path_ = storage_->file_info_to_path(file_info_);

  if (storage_->local_provider_ && storage_->local_media_directory_.has_value()) {
    const std::filesystem::path target =
        std::filesystem::path(*storage_->local_media_directory_) / rel_path_;
    if (target.has_parent_path()) {
      std::filesystem::create_directories(target.parent_path());
    }
    final_path_ = target.generic_string();
    temp_path_ = make_temp_sibling_path(target).generic_string();
    is_temp_only_ = false;
  } else {
    is_temp_only_ = true;
    temp_path_ = make_system_temp_path("").generic_string();
    final_path_ = temp_path_;
  }

  file_stream_.open(temp_path_, std::ios::binary | std::ios::trunc);
  if (!file_stream_.is_open()) {
    throw std::runtime_error("Failed to create temporary media file: " +
                             temp_path_);
  }
}

MediaStorage::StoreIntoFileGuard::~StoreIntoFileGuard() noexcept {
  if (!committed_) {
    rollback();
  }
}

MediaStorage::StoreIntoFileGuard::StoreIntoFileGuard(
    StoreIntoFileGuard&& other) noexcept
    : storage_(other.storage_),
      file_info_(std::move(other.file_info_)),
      rel_path_(std::move(other.rel_path_)),
      temp_path_(std::move(other.temp_path_)),
      final_path_(std::move(other.final_path_)),
      is_temp_only_(other.is_temp_only_),
      stream_closed_(other.stream_closed_),
      published_to_final_(other.published_to_final_),
      committed_(other.committed_),
      file_stream_(std::move(other.file_stream_)) {
  other.storage_ = nullptr;
  other.committed_ = true;
  other.stream_closed_ = true;
}

MediaStorage::StoreIntoFileGuard& MediaStorage::StoreIntoFileGuard::operator=(
    StoreIntoFileGuard&& other) noexcept {
  if (this != &other) {
    if (!committed_) {
      rollback();
    }
    storage_ = other.storage_;
    file_info_ = std::move(other.file_info_);
    rel_path_ = std::move(other.rel_path_);
    temp_path_ = std::move(other.temp_path_);
    final_path_ = std::move(other.final_path_);
    is_temp_only_ = other.is_temp_only_;
    stream_closed_ = other.stream_closed_;
    published_to_final_ = other.published_to_final_;
    committed_ = other.committed_;
    file_stream_ = std::move(other.file_stream_);

    other.storage_ = nullptr;
    other.committed_ = true;
    other.stream_closed_ = true;
  }
  return *this;
}

std::ostream& MediaStorage::StoreIntoFileGuard::stream() {
  if (stream_closed_) {
    throw std::logic_error("StoreIntoFileGuard stream already closed");
  }
  return file_stream_;
}

void MediaStorage::StoreIntoFileGuard::close_stream() {
  if (stream_closed_) {
    return;
  }
  file_stream_.flush();
  const bool ok = file_stream_.good();
  file_stream_.close();
  stream_closed_ = true;
  if (!ok) {
    throw std::runtime_error("Failed to flush media file: " + temp_path_);
  }
}

std::string MediaStorage::StoreIntoFileGuard::commit() {
  if (committed_) {
    return final_path_;
  }
  if (storage_ == nullptr) {
    throw std::logic_error("Cannot commit moved-from StoreIntoFileGuard");
  }

  try {
    close_stream();

    // Проверка на спам выполняется до публикации файла в целевое расположение
    // и до отправки во внешние провайдеры.
    auto span = pcp::logging::start_active_span(
        "spam checking and writing to storage providers");

    if (storage_->spam_checker_) {
      const ReadableFileWrapper wrapper(storage_->clock_, temp_path_);
      const auto spam_errcode =
          storage_->spam_checker_->check_media_file_for_spam(wrapper, file_info_);
      if (spam_errcode.has_value()) {
        media_storage_logger()->info("Blocking media due to spam checker");
        throw SpamMediaException(*spam_errcode);
      }
    }

    if (!is_temp_only_) {
      // Атомарная публикация во избежание наблюдения частично записанного файла.
      std::filesystem::rename(temp_path_, final_path_);
      published_to_final_ = true;
    }

    for (const auto& provider : storage_->storage_providers_) {
      if (!provider) {
        continue;
      }
      auto provider_span = pcp::logging::start_active_span(provider->to_string());
      provider->store_file(rel_path_, file_info_);
    }

    if (is_temp_only_) {
      std::error_code ec;
      std::filesystem::remove(temp_path_, ec);
    }

    committed_ = true;
    return final_path_;
  } catch (...) {
    rollback();
    throw;
  }
}

void MediaStorage::StoreIntoFileGuard::rollback() noexcept {
  if (!stream_closed_ && file_stream_.is_open()) {
    file_stream_.close();
    stream_closed_ = true;
  }
  std::error_code ec;
  if (!temp_path_.empty()) {
    std::filesystem::remove(temp_path_, ec);
  }
  if (published_to_final_ && !final_path_.empty()) {
    std::filesystem::remove(final_path_, ec);
    published_to_final_ = false;
  }
  committed_ = true;
}

MediaStorage::LocalCacheHandle::~LocalCacheHandle() noexcept {
  if (delete_on_exit_ && !path_.empty()) {
    std::error_code ec;
    std::filesystem::remove(path_, ec);
  }
}

MediaStorage::LocalCacheHandle::LocalCacheHandle(
    LocalCacheHandle&& other) noexcept
    : path_(std::move(other.path_)), delete_on_exit_(other.delete_on_exit_) {
  other.delete_on_exit_ = false;
  other.path_.clear();
}

MediaStorage::LocalCacheHandle& MediaStorage::LocalCacheHandle::operator=(
    LocalCacheHandle&& other) noexcept {
  if (this != &other) {
    if (delete_on_exit_ && !path_.empty()) {
      std::error_code ec;
      std::filesystem::remove(path_, ec);
    }
    path_ = std::move(other.path_);
    delete_on_exit_ = other.delete_on_exit_;
    other.delete_on_exit_ = false;
    other.path_.clear();
  }
  return *this;
}

MediaStorage::MediaStorage(
    MediaFilePaths filepaths,
    std::vector<std::shared_ptr<StorageProvider>> storage_providers,
    std::shared_ptr<FileStorageProviderBackend> local_provider,
    pcp::util::Clock* clock,
    std::shared_ptr<MediaSpamCheckerInterface> spam_checker)
    : filepaths_(std::move(filepaths)),
      storage_providers_(std::move(storage_providers)),
      local_provider_(std::move(local_provider)),
      clock_(clock),
      spam_checker_(std::move(spam_checker)) {
  if (local_provider_) {
    local_media_directory_ = local_provider_->base_directory();
  }
}

std::string MediaStorage::store_file(std::istream& source,
                                     const FileInfo& file_info) {
  auto span = pcp::logging::start_active_span("MediaStorage.store_file");
  auto guard = store_into_file(file_info);
  write_to_file(source, guard.stream());
  return guard.commit();
}

std::string MediaStorage::store_file(std::span<const std::uint8_t> data,
                                     const FileInfo& file_info) {
  auto span = pcp::logging::start_active_span("MediaStorage.store_file");
  auto guard = store_into_file(file_info);
  if (!data.empty()) {
    guard.stream().write(reinterpret_cast<const char*>(data.data()),
                         static_cast<std::streamsize>(data.size()));
    if (!guard.stream()) {
      throw std::runtime_error("Failed to write media bytes into storage");
    }
  }
  return guard.commit();
}

void MediaStorage::write_to_file(std::istream& source, std::ostream& output) {
  auto span = pcp::logging::start_active_span("MediaStorage.write_to_file");
  // Пытаемся перемотать поток в начало (как source.seek(0) в Python);
  // для неперематываемых потоков (например, SHA256TransparentIOReader) очищаем failbit.
  source.clear();
  source.seekg(0, std::ios::beg);
  if (source.fail()) {
    source.clear();
  }

  std::array<char, 65536> buf{};
  while (source) {
    source.read(buf.data(), static_cast<std::streamsize>(buf.size()));
    const std::streamsize n = source.gcount();
    if (n > 0) {
      output.write(buf.data(), n);
      if (!output) {
        throw std::runtime_error("Failed writing media stream to destination");
      }
    }
  }
  if (source.bad()) {
    throw std::runtime_error("I/O error reading source media stream");
  }
}

MediaStorage::StoreIntoFileGuard MediaStorage::store_into_file(
    const FileInfo& file_info) {
  auto span = pcp::logging::start_active_span("MediaStorage.store_into_file");
  return StoreIntoFileGuard(*this, file_info);
}

std::string MediaStorage::store_into_file(
    const FileInfo& file_info,
    const std::function<void(std::ostream&, const std::string&)>& writer) {
  auto guard = store_into_file(file_info);
  writer(guard.stream(), guard.final_path());
  return guard.commit();
}

std::shared_ptr<Responder> MediaStorage::fetch_media(const FileInfo& file_info) {
  // Файлы URL-кэша хранятся только локально и не делегируются внешним провайдерам.
  if (file_info.url_cache) {
    const std::string path = file_info_to_path(file_info);
    if (local_provider_ && local_media_directory_.has_value()) {
      const std::filesystem::path local_path =
          std::filesystem::path(*local_media_directory_) / path;
      std::error_code ec;
      if (std::filesystem::is_regular_file(local_path, ec) && !ec) {
        return std::make_shared<FileResponder>(local_path.string(), clock_);
      }
    }
    return nullptr;
  }

  std::vector<std::string> paths;
  paths.push_back(file_info_to_path(file_info));

  // Fallback для старых удалённых миниатюр без имени метода в имени файла.
  if (file_info.thumbnail.has_value() && file_info.server_name.has_value()) {
    paths.push_back(filepaths_.remote_media_thumbnail_rel_legacy(
        *file_info.server_name,
        file_info.file_id,
        file_info.thumbnail->width,
        file_info.thumbnail->height,
        file_info.thumbnail->type));
  }

  if (local_provider_) {
    for (const auto& path : paths) {
      auto res = local_provider_->fetch(path, file_info);
      if (res) {
        media_storage_logger()->debugf("Streaming %s from %s",
                                       path.c_str(),
                                       local_provider_->to_string().c_str());
        return res;
      }
      media_storage_logger()->debugf("%s not found on %s",
                                     path.c_str(),
                                     local_provider_->to_string().c_str());
    }
  }

  for (const auto& provider : storage_providers_) {
    if (!provider) {
      continue;
    }
    for (const auto& path : paths) {
      auto res = provider->fetch(path, file_info);
      if (res) {
        media_storage_logger()->debugf("Streaming %s from %s",
                                       path.c_str(),
                                       provider->to_string().c_str());
        return res;
      }
      media_storage_logger()->debugf("%s not found on %s",
                                     path.c_str(),
                                     provider->to_string().c_str());
    }
  }

  return nullptr;
}

MediaStorage::LocalCacheHandle MediaStorage::ensure_media_is_in_local_cache(
    const FileInfo& file_info) {
  auto span =
      pcp::logging::start_active_span("MediaStorage.ensure_media_is_in_local_cache");
  const std::string path = file_info_to_path(file_info);

  if (local_provider_ && local_media_directory_.has_value()) {
    const std::filesystem::path local_path =
        std::filesystem::path(*local_media_directory_) / path;
    std::error_code ec;
    if (std::filesystem::exists(local_path, ec) && !ec) {
      return LocalCacheHandle(local_path.generic_string(),
                              /*delete_on_exit=*/false);
    }

    // Fallback для legacy-путей удалённых миниатюр без method.
    if (file_info.thumbnail.has_value() && file_info.server_name.has_value()) {
      const std::string legacy_rel = filepaths_.remote_media_thumbnail_rel_legacy(
          *file_info.server_name,
          file_info.file_id,
          file_info.thumbnail->width,
          file_info.thumbnail->height,
          file_info.thumbnail->type);
      const std::filesystem::path legacy_local_path =
          std::filesystem::path(*local_media_directory_) / legacy_rel;
      if (std::filesystem::exists(legacy_local_path, ec) && !ec) {
        return LocalCacheHandle(legacy_local_path.generic_string(),
                                /*delete_on_exit=*/false);
      }
    }

    if (local_path.has_parent_path()) {
      std::filesystem::create_directories(local_path.parent_path());
    }

    for (const auto& provider : storage_providers_) {
      if (!provider) {
        continue;
      }
      auto remote_res = provider->fetch(path, file_info);
      if (remote_res) {
        const std::filesystem::path tmp_path = make_temp_sibling_path(local_path);
        try {
          {
            ScopedResponder guard(std::move(remote_res));
            pcp::util::BackgroundFileConsumer file_consumer(tmp_path);
            BackgroundFileMediaConsumer adapter(file_consumer);
            guard->write_to_consumer(adapter);
            adapter.unregister_producer();
            file_consumer.wait();
          }
          std::filesystem::rename(tmp_path, local_path);
        } catch (...) {
          std::error_code rm_ec;
          std::filesystem::remove(tmp_path, rm_ec);
          throw;
        }
        return LocalCacheHandle(local_path.generic_string(),
                                /*delete_on_exit=*/false);
      }
    }

    throw pcp::api::NotFoundError();
  }

  // Без локального провайдера загружаем во временный файл с автоудалением при выходе.
  const std::string ext = std::filesystem::path(path).extension().string();
  for (const auto& provider : storage_providers_) {
    if (!provider) {
      continue;
    }
    auto res = provider->fetch(path, file_info);
    if (res) {
      const std::filesystem::path temp_path = make_system_temp_path(ext);
      try {
        ScopedResponder guard(std::move(res));
        pcp::util::BackgroundFileConsumer file_consumer(temp_path);
        BackgroundFileMediaConsumer adapter(file_consumer);
        guard->write_to_consumer(adapter);
        adapter.unregister_producer();
        file_consumer.wait();
      } catch (...) {
        std::error_code rm_ec;
        std::filesystem::remove(temp_path, rm_ec);
        throw;
      }
      return LocalCacheHandle(temp_path.generic_string(),
                              /*delete_on_exit=*/true);
    }
  }

  throw pcp::api::NotFoundError();
}

std::string MediaStorage::file_info_to_path(const FileInfo& file_info) const {
  if (file_info.url_cache) {
    if (file_info.thumbnail.has_value()) {
      return filepaths_.url_cache_thumbnail_rel(
          file_info.file_id,
          file_info.thumbnail->width,
          file_info.thumbnail->height,
          file_info.thumbnail->type,
          file_info.thumbnail->method);
    }
    return filepaths_.url_cache_filepath_rel(file_info.file_id);
  }

  if (file_info.server_name.has_value()) {
    if (file_info.thumbnail.has_value()) {
      return filepaths_.remote_media_thumbnail_rel(
          *file_info.server_name,
          file_info.file_id,
          file_info.thumbnail->width,
          file_info.thumbnail->height,
          file_info.thumbnail->type,
          file_info.thumbnail->method);
    }
    return filepaths_.remote_media_filepath_rel(*file_info.server_name,
                                                file_info.file_id);
  }

  if (file_info.thumbnail.has_value()) {
    return filepaths_.local_media_thumbnail_rel(
        file_info.file_id,
        file_info.thumbnail->width,
        file_info.thumbnail->height,
        file_info.thumbnail->type,
        file_info.thumbnail->method);
  }
  return filepaths_.local_media_filepath_rel(file_info.file_id);
}

}  // namespace pcp::media
