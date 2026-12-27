// Реализация HTML/OpenGraph-парсера, провайдера oEmbed, UrlPreviewer,
// MediaRepository и REST-ресурса MediaRepositoryResource PCP Server.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/media/preview_html.py
// - synapse/media/oembed.py
// - synapse/media/url_previewer.py
// - synapse/media/media_repository.py
// - synapse/rest/media/{media_repository_resource,create_resource,upload_resource,
//   download_resource,thumbnail_resource,preview_url_resource,config_resource}.py

#include "pcp/media/media_repository.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/config/base.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <fnmatch.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <tuple>
#include <unordered_map>
#include <unordered_set>

namespace pcp::media {

namespace {

std::shared_ptr<pcp::logging::Logger> preview_html_logger() {
  return pcp::logging::get_logger("synapse.media.preview_html");
}

std::shared_ptr<pcp::logging::Logger> oembed_logger() {
  return pcp::logging::get_logger("synapse.media.oembed");
}

std::shared_ptr<pcp::logging::Logger> previewer_logger() {
  return pcp::logging::get_logger("synapse.media.url_previewer");
}

std::shared_ptr<pcp::logging::Logger> repo_logger() {
  return pcp::logging::get_logger("synapse.media.media_repository");
}

std::shared_ptr<pcp::logging::Logger> rest_media_logger() {
  return pcp::logging::get_logger("synapse.rest.media");
}

// Имя распределённой блокировки для асинхронной загрузки медиа (MSC2246).
constexpr const char* kUploadMediaLockName = "upload_media";

// Максимальные лимиты безопасности при построении HTML DOM.
constexpr std::size_t kMaxHtmlDepth = 256;
constexpr std::size_t kMaxHtmlNodes = 200'000;
constexpr std::size_t kHtmlDescriptionStackLimit = 1024;

// ============================================================================
// Базовые строковые и Unicode-утилиты для HTML / URL / заголовков
// ============================================================================

[[nodiscard]] std::string to_lower_ascii(std::string_view input) {
  std::string out(input.size(), '\0');
  for (std::size_t i = 0; i < input.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(input[i]);
    out[i] = (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a')
                                    : static_cast<char>(c);
  }
  return out;
}

[[nodiscard]] bool is_ascii_space(unsigned char c) noexcept {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v';
}

[[nodiscard]] std::string trim_whitespace(std::string_view s) {
  std::size_t start = 0;
  while (start < s.size() && is_ascii_space(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start && is_ascii_space(static_cast<unsigned char>(s[end - 1]))) {
    --end;
  }
  return std::string(s.substr(start, end - start));
}

[[nodiscard]] bool icase_contains(std::string_view haystack,
                                  std::string_view needle) noexcept {
  if (needle.empty()) {
    return true;
  }
  if (haystack.size() < needle.size()) {
    return false;
  }
  for (std::size_t i = 0; i + needle.size() <= haystack.size(); ++i) {
    bool ok = true;
    for (std::size_t j = 0; j < needle.size(); ++j) {
      unsigned char a = static_cast<unsigned char>(haystack[i + j]);
      unsigned char b = static_cast<unsigned char>(needle[j]);
      if (a >= 'A' && a <= 'Z') a = static_cast<unsigned char>(a - 'A' + 'a');
      if (b >= 'A' && b <= 'Z') b = static_cast<unsigned char>(b - 'A' + 'a');
      if (a != b) {
        ok = false;
        break;
      }
    }
    if (ok) {
      return true;
    }
  }
  return false;
}

[[nodiscard]] bool attr_contains_token_icase(std::string_view attr_val,
                                             std::string_view token) {
  std::size_t i = 0;
  while (i < attr_val.size()) {
    while (i < attr_val.size() && is_ascii_space(static_cast<unsigned char>(attr_val[i]))) {
      ++i;
    }
    const std::size_t start = i;
    while (i < attr_val.size() && !is_ascii_space(static_cast<unsigned char>(attr_val[i]))) {
      ++i;
    }
    if (i > start) {
      if (to_lower_ascii(attr_val.substr(start, i - start)) == to_lower_ascii(token)) {
        return true;
      }
    }
  }
  return false;
}

// Записывает кодовую точку Unicode (U+0000..U+10FFFF) в UTF-8 строку.
void append_utf8_codepoint(std::string& out, std::uint32_t cp) {
  if (cp == 0 || cp > 0x10FFFFU || (cp >= 0xD800U && cp <= 0xDFFFU)) {
    cp = 0xFFFDU;
  }
  if (cp < 0x80U) {
    out.push_back(static_cast<char>(cp));
  } else if (cp < 0x800U) {
    out.push_back(static_cast<char>(0xC0U | (cp >> 6)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else if (cp < 0x10000U) {
    out.push_back(static_cast<char>(0xE0U | (cp >> 12)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  } else {
    out.push_back(static_cast<char>(0xF0U | (cp >> 18)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 12) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | ((cp >> 6) & 0x3FU)));
    out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
  }
}

// Таблица отображения Windows-1252 (0x80..0x9F) в кодовые точки Unicode (HTML5 spec).
constexpr std::array<std::uint32_t, 32> kWin1252C1Table = {
    0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
    0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
    0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
    0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178,
};

// Преобразует однобайтовую кодировку Windows-1252 / Latin-1 в UTF-8.
[[nodiscard]] std::string decode_win1252_to_utf8(std::string_view input,
                                                 bool is_latin1_strict) {
  std::string out;
  out.reserve(input.size() + input.size() / 4);
  for (unsigned char c : input) {
    if (c < 0x80U) {
      out.push_back(static_cast<char>(c));
    } else if (!is_latin1_strict && c >= 0x80U && c <= 0x9FU) {
      append_utf8_codepoint(out, kWin1252C1Table[c - 0x80U]);
    } else {
      append_utf8_codepoint(out, c);
    }
  }
  return out;
}

// Преобразует UTF-16LE / UTF-16BE байты в UTF-8.
[[nodiscard]] std::string decode_utf16_to_utf8(std::string_view input,
                                               bool little_endian) {
  std::string out;
  out.reserve(input.size());
  auto read_u16 = [&](std::size_t off) -> std::uint16_t {
    const auto b0 = static_cast<std::uint8_t>(input[off]);
    const auto b1 = static_cast<std::uint8_t>(input[off + 1]);
    return little_endian
               ? static_cast<std::uint16_t>(b0 | (static_cast<std::uint16_t>(b1) << 8))
               : static_cast<std::uint16_t>((static_cast<std::uint16_t>(b0) << 8) | b1);
  };
  for (std::size_t i = 0; i + 1 < input.size(); i += 2) {
    std::uint32_t unit = read_u16(i);
    if (unit >= 0xD800U && unit <= 0xDBFFU && i + 3 < input.size()) {
      const std::uint32_t low = read_u16(i + 2);
      if (low >= 0xDC00U && low <= 0xDFFFU) {
        unit = 0x10000U + (((unit - 0xD800U) << 10) | (low - 0xDC00U));
        i += 2;
      }
    }
    append_utf8_codepoint(out, unit);
  }
  return out;
}

// Очищает/приводит произвольные байты HTML к валидному UTF-8 с учётом BOM и <meta charset>.
[[nodiscard]] std::string normalize_html_to_utf8(std::string_view raw) {
  if (raw.size() >= 3 &&
      static_cast<unsigned char>(raw[0]) == 0xEF &&
      static_cast<unsigned char>(raw[1]) == 0xBB &&
      static_cast<unsigned char>(raw[2]) == 0xBF) {
    raw.remove_prefix(3);
    if (pcp::util::is_valid_utf8(raw)) {
      return std::string(raw);
    }
  } else if (raw.size() >= 2 &&
             static_cast<unsigned char>(raw[0]) == 0xFF &&
             static_cast<unsigned char>(raw[1]) == 0xFE) {
    return decode_utf16_to_utf8(raw.substr(2), true);
  } else if (raw.size() >= 2 &&
             static_cast<unsigned char>(raw[0]) == 0xFE &&
             static_cast<unsigned char>(raw[1]) == 0xFF) {
    return decode_utf16_to_utf8(raw.substr(2), false);
  }

  // Сканируем первые 4 КиБ на предмет <meta charset="..."> или charset=... в content-type.
  std::string detected_charset;
  const std::string_view head_probe = raw.substr(0, std::min<std::size_t>(raw.size(), 4096U));
  const std::string head_lower = to_lower_ascii(head_probe);
  const std::size_t cs_pos = head_lower.find("charset");
  if (cs_pos != std::string::npos) {
    std::size_t p = cs_pos + 7;
    while (p < head_lower.size() &&
           (head_lower[p] == ' ' || head_lower[p] == '\t' || head_lower[p] == '=' ||
            head_lower[p] == '"' || head_lower[p] == '\'')) {
      ++p;
    }
    const std::size_t cs_start = p;
    while (p < head_lower.size()) {
      const char c = head_lower[p];
      if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
        ++p;
      } else {
        break;
      }
    }
    if (p > cs_start) {
      detected_charset = head_lower.substr(cs_start, p - cs_start);
    }
  }

  if (detected_charset == "iso-8859-1" || detected_charset == "latin1" ||
      detected_charset == "latin-1") {
    return decode_win1252_to_utf8(raw, /*is_latin1_strict=*/false);
  }
  if (detected_charset == "windows-1252" || detected_charset == "cp1252") {
    return decode_win1252_to_utf8(raw, /*is_latin1_strict=*/false);
  }

  if (pcp::util::is_valid_utf8(raw)) {
    return std::string(raw);
  }
  // Фоллбэк: трактуем не-UTF-8 байты как Windows-1252 (как браузеры и BeautifulSoup).
  return decode_win1252_to_utf8(raw, /*is_latin1_strict=*/false);
}

// Считает число кодовых точек Unicode в валидной UTF-8 строке (аналог Python len(str)).
[[nodiscard]] std::size_t utf8_codepoint_length(std::string_view s) noexcept {
  std::size_t count = 0;
  for (unsigned char c : s) {
    if ((c & 0xC0U) != 0x80U) {
      ++count;
    }
  }
  return count;
}

// Усекает UTF-8 строку до max_codepoints кодовых точек (никогда не разрезая символ).
[[nodiscard]] std::string utf8_truncate_codepoints(std::string_view s,
                                                   std::size_t max_codepoints) {
  std::size_t cp = 0;
  std::size_t i = 0;
  while (i < s.size()) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if ((c & 0xC0U) != 0x80U) {
      if (cp == max_codepoints) {
        break;
      }
      ++cp;
    }
    ++i;
  }
  return std::string(s.substr(0, i));
}

// Находит первое значение заголовка без учёта регистра в pcp::http::RawHeaders.
[[nodiscard]] std::optional<std::string> get_first_raw_header_ci(
    const pcp::http::RawHeaders& headers, std::string_view name) {
  const std::string target = to_lower_ascii(name);
  for (const auto& [k, vals] : headers) {
    if (!vals.empty() && to_lower_ascii(k) == target) {
      return vals.front();
    }
  }
  return std::nullopt;
}

// Пытается удалить цепочку пустых родительских каталогов (перевод _try_remove_parent_dirs).
void try_remove_parent_dirs(const std::vector<std::string>& dirs) {
  for (const auto& dir : dirs) {
    std::error_code ec;
    const bool removed = std::filesystem::remove(dir, ec);
    if (removed) {
      continue;
    }
    if (!ec || ec == std::errc::no_such_file_or_directory) {
      continue;
    }
    if (ec != std::errc::directory_not_empty) {
      previewer_logger()->warningf(
          "Failed to remove media directory while clearing url preview cache: '%s': %s",
          dir.c_str(), ec.message().c_str());
    }
    break;
  }
}

// Возвращает текущую дату UTC в формате YYYY-MM-DD (для префикса file_id URL-кэша).
[[nodiscard]] std::string current_iso_date_utc(pcp::util::Clock* clock) {
  std::time_t t = 0;
  if (clock != nullptr) {
    t = static_cast<std::time_t>(clock->time_msec() / 1000);
  } else {
    t = std::time(nullptr);
  }
  std::tm utc_tm{};
  ::gmtime_r(&t, &utc_tm);
  char buf[16]{};
  std::snprintf(buf, sizeof(buf), "%04d-%02d-%02d",
                utc_tm.tm_year + 1900, utc_tm.tm_mon + 1, utc_tm.tm_mday);
  return std::string(buf);
}

// Разбирает URL по аналогии с urllib.parse.urlsplit для проверки url_preview_url_blacklist.
struct SplitUrl {
  std::string scheme;
  std::string netloc;
  std::string path;
  std::string query;
  std::string fragment;
  std::optional<std::string> username;
  std::optional<std::string> password;
  std::optional<std::string> hostname;
  std::optional<std::int64_t> port;
};

[[nodiscard]] SplitUrl split_url_for_blocklist(std::string_view url) {
  SplitUrl res;
  try {
    const auto parsed = pcp::http::parse_uri(url);
    res.scheme = to_lower_ascii(parsed.scheme);
    res.netloc = parsed.userinfo.empty()
                     ? parsed.netloc
                     : (parsed.userinfo + "@" + parsed.netloc);
    res.path = parsed.path;
    res.query = parsed.query;
    res.fragment = parsed.fragment;
    res.username = parsed.username;
    res.password = parsed.password;
    if (!parsed.host.empty()) {
      res.hostname = to_lower_ascii(parsed.host);
    }
    if (parsed.port.has_value()) {
      res.port = static_cast<std::int64_t>(*parsed.port);
    }
    return res;
  } catch (const std::exception&) {
    // Фоллбэк-разбор нестандартных/data URI без выброса исключения.
  }

  std::string_view rem = url;
  const std::size_t hash_pos = rem.find('#');
  if (hash_pos != std::string_view::npos) {
    res.fragment = std::string(rem.substr(hash_pos + 1));
    rem = rem.substr(0, hash_pos);
  }
  const std::size_t q_pos = rem.find('?');
  if (q_pos != std::string_view::npos) {
    res.query = std::string(rem.substr(q_pos + 1));
    rem = rem.substr(0, q_pos);
  }
  const std::size_t colon_pos = rem.find(':');
  if (colon_pos != std::string_view::npos && colon_pos > 0) {
    bool valid_scheme = true;
    for (std::size_t i = 0; i < colon_pos; ++i) {
      const unsigned char c = static_cast<unsigned char>(rem[i]);
      const bool ok = (i == 0) ? std::isalpha(c)
                               : (std::isalnum(c) || c == '+' || c == '-' || c == '.');
      if (!ok) {
        valid_scheme = false;
        break;
      }
    }
    if (valid_scheme) {
      res.scheme = to_lower_ascii(rem.substr(0, colon_pos));
      rem.remove_prefix(colon_pos + 1);
    }
  }
  if (rem.starts_with("//")) {
    rem.remove_prefix(2);
    const std::size_t slash_pos = rem.find('/');
    std::string_view authority =
        (slash_pos == std::string_view::npos) ? rem : rem.substr(0, slash_pos);
    res.path =
        (slash_pos == std::string_view::npos) ? std::string{} : std::string(rem.substr(slash_pos));
    res.netloc = std::string(authority);

    std::string_view hostport = authority;
    const std::size_t at_pos = authority.rfind('@');
    if (at_pos != std::string_view::npos) {
      const std::string_view userinfo = authority.substr(0, at_pos);
      hostport = authority.substr(at_pos + 1);
      const std::size_t p_colon = userinfo.find(':');
      if (p_colon == std::string_view::npos) {
        res.username = std::string(userinfo);
      } else {
        res.username = std::string(userinfo.substr(0, p_colon));
        res.password = std::string(userinfo.substr(p_colon + 1));
      }
    }

    if (!hostport.empty() && hostport.front() == '[') {
      const std::size_t close_b = hostport.find(']');
      if (close_b != std::string_view::npos) {
        res.hostname = to_lower_ascii(hostport.substr(1, close_b - 1));
        if (close_b + 1 < hostport.size() && hostport[close_b + 1] == ':') {
          std::int64_t port_val = 0;
          const auto port_sv = hostport.substr(close_b + 2);
          const auto [ptr, ec] =
              std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port_val);
          if (ec == std::errc{} && ptr == port_sv.data() + port_sv.size()) {
            res.port = port_val;
          }
        }
      }
    } else {
      const std::size_t p_colon = hostport.rfind(':');
      if (p_colon != std::string_view::npos) {
        res.hostname = to_lower_ascii(hostport.substr(0, p_colon));
        std::int64_t port_val = 0;
        const auto port_sv = hostport.substr(p_colon + 1);
        const auto [ptr, ec] =
            std::from_chars(port_sv.data(), port_sv.data() + port_sv.size(), port_val);
        if (ec == std::errc{} && ptr == port_sv.data() + port_sv.size()) {
          res.port = port_val;
        }
      } else if (!hostport.empty()) {
        res.hostname = to_lower_ascii(hostport);
      }
    }
  } else {
    res.path = std::string(rem);
  }
  return res;
}

[[nodiscard]] std::optional<std::string> get_split_url_attrib(
    const SplitUrl& u, std::string_view attrib) {
  if (attrib == "scheme") return u.scheme;
  if (attrib == "netloc") return u.netloc;
  if (attrib == "path") return u.path;
  if (attrib == "query") return u.query;
  if (attrib == "fragment") return u.fragment;
  if (attrib == "username") return u.username;
  if (attrib == "password") return u.password;
  if (attrib == "hostname") return u.hostname;
  if (attrib == "port") {
    return u.port.has_value() ? std::optional<std::string>(std::to_string(*u.port))
                              : std::nullopt;
  }
  return std::nullopt;
}

// ============================================================================
// Вспомогательные структуры HTML5-парсера
// ============================================================================

[[nodiscard]] bool is_html_void_tag(std::string_view tag) noexcept {
  static constexpr std::array<std::string_view, 14> kVoidTags = {
      "area", "base", "br", "col", "embed", "hr", "img",
      "input", "link", "meta", "param", "source", "track", "wbr",
  };
  return std::find(kVoidTags.begin(), kVoidTags.end(), tag) != kVoidTags.end();
}

[[nodiscard]] bool is_html_raw_text_tag(std::string_view tag) noexcept {
  return tag == "script" || tag == "style";
}

[[nodiscard]] bool is_html_rcdata_tag(std::string_view tag) noexcept {
  return tag == "title" || tag == "textarea";
}

[[nodiscard]] const std::unordered_map<std::string_view, std::string_view>&
html_named_entities() {
  static const std::unordered_map<std::string_view, std::string_view> kEntities = {
      {"amp", "&"},       {"AMP", "&"},       {"lt", "<"},        {"LT", "<"},
      {"gt", ">"},        {"GT", ">"},        {"quot", "\""},     {"QUOT", "\""},
      {"apos", "'"},      {"nbsp", "\xC2\xA0"},
      {"iexcl", "\xC2\xA1"}, {"cent", "\xC2\xA2"}, {"pound", "\xC2\xA3"},
      {"curren", "\xC2\xA4"}, {"yen", "\xC2\xA5"}, {"brvbar", "\xC2\xA6"},
      {"sect", "\xC2\xA7"}, {"uml", "\xC2\xA8"}, {"copy", "\xC2\xA9"},
      {"COPY", "\xC2\xA9"}, {"ordf", "\xC2\xAA"}, {"laquo", "\xC2\xAB"},
      {"not", "\xC2\xAC"}, {"shy", "\xC2\xAD"}, {"reg", "\xC2\xAE"},
      {"REG", "\xC2\xAE"}, {"macr", "\xC2\xAF"}, {"deg", "\xC2\xB0"},
      {"plusmn", "\xC2\xB1"}, {"sup2", "\xC2\xB2"}, {"sup3", "\xC2\xB3"},
      {"acute", "\xC2\xB4"}, {"micro", "\xC2\xB5"}, {"para", "\xC2\xB6"},
      {"middot", "\xC2\xB7"}, {"cedil", "\xC2\xB8"}, {"sup1", "\xC2\xB9"},
      {"ordm", "\xC2\xBA"}, {"raquo", "\xC2\xBB"}, {"frac14", "\xC2\xBC"},
      {"frac12", "\xC2\xBD"}, {"frac34", "\xC2\xBE"}, {"iquest", "\xC2\xBF"},
      {"times", "\xC3\x97"}, {"divide", "\xC3\xB7"},
      {"Agrave", "\xC3\x80"}, {"Aacute", "\xC3\x81"}, {"Acirc", "\xC3\x82"},
      {"Atilde", "\xC3\x83"}, {"Auml", "\xC3\x84"}, {"Aring", "\xC3\x85"},
      {"AElig", "\xC3\x86"}, {"Ccedil", "\xC3\x87"}, {"Egrave", "\xC3\x88"},
      {"Eacute", "\xC3\x89"}, {"Ecirc", "\xC3\x8A"}, {"Euml", "\xC3\x8B"},
      {"Igrave", "\xC3\x8C"}, {"Iacute", "\xC3\x8D"}, {"Icirc", "\xC3\x8E"},
      {"Iuml", "\xC3\x8F"}, {"Ntilde", "\xC3\x91"}, {"Ograve", "\xC3\x92"},
      {"Oacute", "\xC3\x93"}, {"Ocirc", "\xC3\x94"}, {"Otilde", "\xC3\x95"},
      {"Ouml", "\xC3\x96"}, {"Oslash", "\xC3\x98"}, {"Ugrave", "\xC3\x99"},
      {"Uacute", "\xC3\x9A"}, {"Ucirc", "\xC3\x9B"}, {"Uuml", "\xC3\x9C"},
      {"Yacute", "\xC3\x9D"}, {"szlig", "\xC3\x9F"},
      {"agrave", "\xC3\xA0"}, {"aacute", "\xC3\xA1"}, {"acirc", "\xC3\xA2"},
      {"atilde", "\xC3\xA3"}, {"auml", "\xC3\xA4"}, {"aring", "\xC3\xA5"},
      {"aelig", "\xC3\xA6"}, {"ccedil", "\xC3\xA7"}, {"egrave", "\xC3\xA8"},
      {"eacute", "\xC3\xA9"}, {"ecirc", "\xC3\xAA"}, {"euml", "\xC3\xAB"},
      {"igrave", "\xC3\xAC"}, {"iacute", "\xC3\xAD"}, {"icirc", "\xC3\xAE"},
      {"iuml", "\xC3\xAF"}, {"ntilde", "\xC3\xB1"}, {"ograve", "\xC3\xB2"},
      {"oacute", "\xC3\xB3"}, {"ocirc", "\xC3\xB4"}, {"otilde", "\xC3\xB5"},
      {"ouml", "\xC3\xB6"}, {"oslash", "\xC3\xB8"}, {"ugrave", "\xC3\xB9"},
      {"uacute", "\xC3\xBA"}, {"ucirc", "\xC3\xBB"}, {"uuml", "\xC3\xBC"},
      {"yacute", "\xC3\xBD"}, {"yuml", "\xC3\xBF"},
      {"OElig", "\xC5\x92"}, {"oelig", "\xC5\x93"}, {"Scaron", "\xC5\xA0"},
      {"scaron", "\xC5\xA1"}, {"Yuml", "\xC5\xB8"},
      {"ensp", "\xE2\x80\x82"}, {"emsp", "\xE2\x80\x83"}, {"thinsp", "\xE2\x80\x89"},
      {"zwnj", "\xE2\x80\x8C"}, {"zwj", "\xE2\x80\x8D"},
      {"ndash", "\xE2\x80\x93"}, {"mdash", "\xE2\x80\x94"},
      {"lsquo", "\xE2\x80\x98"}, {"rsquo", "\xE2\x80\x99"}, {"sbquo", "\xE2\x80\x9A"},
      {"ldquo", "\xE2\x80\x9C"}, {"rdquo", "\xE2\x80\x9D"}, {"bdquo", "\xE2\x80\x9E"},
      {"dagger", "\xE2\x80\xA0"}, {"Dagger", "\xE2\x80\xA1"}, {"bull", "\xE2\x80\xA2"},
      {"hellip", "\xE2\x80\xA6"}, {"permil", "\xE2\x80\xB0"},
      {"lsaquo", "\xE2\x80\xB9"}, {"rsaquo", "\xE2\x80\xBA"},
      {"euro", "\xE2\x82\xAC"}, {"trade", "\xE2\x84\xA2"},
      {"larr", "\xE2\x86\x90"}, {"uarr", "\xE2\x86\x91"},
      {"rarr", "\xE2\x86\x92"}, {"darr", "\xE2\x86\x93"},
      {"harr", "\xE2\x86\x94"},
      {"minus", "\xE2\x88\x92"}, {"infin", "\xE2\x88\x9E"},
      {"ne", "\xE2\x89\xA0"}, {"le", "\xE2\x89\xA4"}, {"ge", "\xE2\x89\xA5"},
  };
  return kEntities;
}

// Собирает мета-теги <meta {property_attr}="{prefix}:*" content="..."> (лимит 50 тегов).
[[nodiscard]] std::map<std::string, std::string> get_meta_tags(
    const HtmlNode& soup,
    std::string_view property_attr,
    std::string_view prefix,
    const std::function<std::optional<std::string>(std::string_view)>& mapper = nullptr) {
  std::map<std::string, std::string> results;
  const std::string required_prefix = std::string(prefix) + ":";

  const auto metas = soup.find_all([&](const HtmlNode& node) {
    if (!node.is_element() || node.name != "meta") {
      return false;
    }
    const auto prop = node.get_attr(property_attr);
    const auto content = node.get_attr("content");
    return prop.has_value() && prop->starts_with(required_prefix) &&
           content.has_value() && !content->empty();
  });

  for (const auto& tag : metas) {
    if (results.size() >= 50) {
      preview_html_logger()->warningf(
          "Skipping parsing of Open Graph for page with too many '%s:' tags",
          std::string(prefix).c_str());
      return {};
    }

    std::string key = get_attribute(*tag, property_attr);
    if (mapper) {
      auto mapped = mapper(key);
      if (!mapped.has_value()) {
        continue;
      }
      key = std::move(*mapped);
    }
    results[key] = get_attribute(*tag, "content");
  }
  return results;
}

// Вспомогательная функция поиска атрибута src для oEmbed HTML (oembed.py:_fetch_url).
[[nodiscard]] std::optional<std::string> fetch_src_url(const HtmlNode& soup,
                                                       std::string_view tag_name) {
  auto tag = soup.find([tag_name](const HtmlNode& node) {
    if (!node.is_element() || node.name != tag_name) {
      return false;
    }
    const auto src = node.get_attr("src");
    return src.has_value() && !src->empty();
  });
  return tag ? std::optional<std::string>(get_attribute(*tag, "src")) : std::nullopt;
}

// Формирует строковое представление значения JSON-тега Open Graph для проверки длины.
[[nodiscard]] std::string json_value_as_og_str(const pcp::Json& v) {
  if (v.is_string()) {
    return v.get<std::string>();
  }
  if (v.is_null()) {
    return "None";
  }
  return v.dump();
}

}  // namespace

// ============================================================================
// Часть 1: HtmlNode и функции preview_html.py
// ============================================================================

bool HtmlNode::has_attr(std::string_view attr_name) const {
  return attrs.find(to_lower_ascii(attr_name)) != attrs.end();
}

std::optional<std::string> HtmlNode::get_attr(std::string_view attr_name) const {
  const auto it = attrs.find(to_lower_ascii(attr_name));
  if (it == attrs.end()) {
    return std::nullopt;
  }
  return it->second;
}

std::optional<std::string> HtmlNode::direct_string() const {
  if (is_text()) {
    return text;
  }
  if (!is_element() && !is_document()) {
    return std::nullopt;
  }
  if (children.size() != 1) {
    return std::nullopt;
  }
  return children.front()->direct_string();
}

std::shared_ptr<const HtmlNode> HtmlNode::find(
    const std::function<bool(const HtmlNode&)>& predicate) const {
  auto all = find_all(predicate, 1);
  if (all.empty()) {
    return nullptr;
  }
  return std::move(all.front());
}

std::vector<std::shared_ptr<const HtmlNode>> HtmlNode::find_all(
    const std::function<bool(const HtmlNode&)>& predicate,
    std::size_t limit) const {
  std::vector<std::shared_ptr<const HtmlNode>> out;
  std::vector<std::shared_ptr<const HtmlNode>> stack;
  // Добавляем дочерние узлы в обратном порядке для прямого обхода в глубину.
  for (auto it = children.rbegin(); it != children.rend(); ++it) {
    stack.push_back(*it);
  }
  while (!stack.empty()) {
    auto node = std::move(stack.back());
    stack.pop_back();
    if (!node) {
      continue;
    }
    if (predicate(*node)) {
      out.push_back(node);
      if (limit > 0 && out.size() >= limit) {
        break;
      }
    }
    for (auto it = node->children.rbegin(); it != node->children.rend(); ++it) {
      stack.push_back(*it);
    }
  }
  return out;
}

std::string html_unescape(std::string_view input) {
  std::string out;
  out.reserve(input.size());

  const auto& entities = html_named_entities();
  std::size_t i = 0;
  while (i < input.size()) {
    if (input[i] != '&') {
      out.push_back(input[i++]);
      continue;
    }

    const std::size_t semi = input.find(';', i + 1);
    if (semi == std::string_view::npos || semi - i > 32) {
      out.push_back(input[i++]);
      continue;
    }

    const std::string_view ref = input.substr(i + 1, semi - i - 1);
    if (ref.empty()) {
      out.push_back(input[i++]);
      continue;
    }

    if (ref[0] == '#') {
      std::uint32_t cp = 0;
      bool parsed = false;
      if (ref.size() >= 2 && (ref[1] == 'x' || ref[1] == 'X')) {
        const std::string_view hex = ref.substr(2);
        if (!hex.empty()) {
          const auto [ptr, ec] =
              std::from_chars(hex.data(), hex.data() + hex.size(), cp, 16);
          parsed = (ec == std::errc{} && ptr == hex.data() + hex.size());
        }
      } else if (ref.size() >= 2) {
        const std::string_view dec = ref.substr(1);
        const auto [ptr, ec] =
            std::from_chars(dec.data(), dec.data() + dec.size(), cp, 10);
        parsed = (ec == std::errc{} && ptr == dec.data() + dec.size());
      }

      if (parsed) {
        if (cp >= 0x80U && cp <= 0x9FU) {
          cp = kWin1252C1Table[cp - 0x80U];
        }
        append_utf8_codepoint(out, cp);
        i = semi + 1;
        continue;
      }
    } else {
      const auto it = entities.find(ref);
      if (it != entities.end()) {
        out.append(it->second);
        i = semi + 1;
        continue;
      }
    }

    out.push_back(input[i++]);
  }
  return out;
}

std::shared_ptr<HtmlNode> decode_body(std::string_view body,
                                      std::string_view /*uri*/) {
  if (body.empty()) {
    return nullptr;
  }

  const std::string html = normalize_html_to_utf8(body);
  auto root = std::make_shared<HtmlNode>();
  root->type = HtmlNode::Type::Document;

  std::vector<std::shared_ptr<HtmlNode>> open_stack;
  open_stack.push_back(root);
  std::size_t node_count = 1;

  auto append_text = [&](std::string_view raw_text, bool unescape) {
    if (raw_text.empty() || node_count >= kMaxHtmlNodes) {
      return;
    }
    std::string decoded = unescape ? html_unescape(raw_text) : std::string(raw_text);
    if (decoded.empty()) {
      return;
    }
    auto& parent = open_stack.back();
    if (!parent->children.empty() && parent->children.back()->is_text()) {
      parent->children.back()->text += decoded;
    } else {
      auto txt = std::make_shared<HtmlNode>();
      txt->type = HtmlNode::Type::Text;
      txt->text = std::move(decoded);
      parent->children.push_back(std::move(txt));
      ++node_count;
    }
  };

  std::size_t pos = 0;
  const std::size_t len = html.size();
  while (pos < len && node_count < kMaxHtmlNodes) {
    const std::size_t lt = html.find('<', pos);
    if (lt == std::string::npos) {
      append_text(std::string_view(html).substr(pos), true);
      break;
    }
    if (lt > pos) {
      append_text(std::string_view(html).substr(pos, lt - pos), true);
    }

    if (lt + 1 >= len) {
      append_text("<", false);
      break;
    }

    // Комментарий <!-- ... -->.
    if (std::string_view(html).substr(lt, 4) == "<!--") {
      const std::size_t close = html.find("-->", lt + 4);
      const std::size_t content_end = (close == std::string::npos) ? len : close;
      auto comment = std::make_shared<HtmlNode>();
      comment->type = HtmlNode::Type::Comment;
      comment->text = html.substr(lt + 4, content_end - (lt + 4));
      open_stack.back()->children.push_back(std::move(comment));
      ++node_count;
      pos = (close == std::string::npos) ? len : (close + 3);
      continue;
    }

    // CDATA <![CDATA[ ... ]]>.
    if (std::string_view(html).substr(lt, 9) == "<![CDATA[") {
      const std::size_t close = html.find("]]>", lt + 9);
      const std::size_t content_end = (close == std::string::npos) ? len : close;
      append_text(std::string_view(html).substr(lt + 9, content_end - (lt + 9)), false);
      pos = (close == std::string::npos) ? len : (close + 3);
      continue;
    }

    // DOCTYPE / декларации <! ... > и инструкции обработки <? ... >.
    if (html[lt + 1] == '!' || html[lt + 1] == '?') {
      const std::size_t gt = html.find('>', lt + 2);
      pos = (gt == std::string::npos) ? len : (gt + 1);
      continue;
    }

    // Закрывающий тег </name>.
    if (html[lt + 1] == '/') {
      std::size_t p = lt + 2;
      while (p < len && is_ascii_space(static_cast<unsigned char>(html[p]))) {
        ++p;
      }
      const std::size_t name_start = p;
      while (p < len && !is_ascii_space(static_cast<unsigned char>(html[p])) &&
             html[p] != '>' && html[p] != '/') {
        ++p;
      }
      const std::string close_name =
          to_lower_ascii(std::string_view(html).substr(name_start, p - name_start));
      const std::size_t gt = html.find('>', p);
      pos = (gt == std::string::npos) ? len : (gt + 1);

      if (!close_name.empty()) {
        for (std::size_t idx = open_stack.size(); idx > 1; --idx) {
          if (open_stack[idx - 1]->name == close_name) {
            open_stack.resize(idx - 1);
            break;
          }
        }
      }
      continue;
    }

    // Открывающий тег: имя должно начинаться с ASCII-буквы.
    if (!std::isalpha(static_cast<unsigned char>(html[lt + 1]))) {
      append_text("<", false);
      pos = lt + 1;
      continue;
    }

    std::size_t p = lt + 1;
    while (p < len && !is_ascii_space(static_cast<unsigned char>(html[p])) &&
           html[p] != '>' && html[p] != '/') {
      ++p;
    }
    const std::string tag_name =
        to_lower_ascii(std::string_view(html).substr(lt + 1, p - (lt + 1)));

    auto elem = std::make_shared<HtmlNode>();
    elem->type = HtmlNode::Type::Element;
    elem->name = tag_name;

    bool self_closing = false;
    while (p < len) {
      while (p < len && is_ascii_space(static_cast<unsigned char>(html[p]))) {
        ++p;
      }
      if (p >= len) {
        break;
      }
      if (html[p] == '>') {
        ++p;
        break;
      }
      if (html[p] == '/') {
        self_closing = true;
        ++p;
        if (p < len && html[p] == '>') {
          ++p;
          break;
        }
        continue;
      }

      // Имя атрибута.
      const std::size_t attr_start = p;
      while (p < len && !is_ascii_space(static_cast<unsigned char>(html[p])) &&
             html[p] != '=' && html[p] != '>' && html[p] != '/') {
        ++p;
      }
      const std::string attr_name =
          to_lower_ascii(std::string_view(html).substr(attr_start, p - attr_start));

      while (p < len && is_ascii_space(static_cast<unsigned char>(html[p]))) {
        ++p;
      }

      std::string attr_val;
      if (p < len && html[p] == '=') {
        ++p;
        while (p < len && is_ascii_space(static_cast<unsigned char>(html[p]))) {
          ++p;
        }
        if (p < len && (html[p] == '"' || html[p] == '\'')) {
          const char quote = html[p++];
          const std::size_t val_start = p;
          const std::size_t q_end = html.find(quote, p);
          if (q_end == std::string::npos) {
            attr_val = html_unescape(std::string_view(html).substr(val_start));
            p = len;
          } else {
            attr_val = html_unescape(
                std::string_view(html).substr(val_start, q_end - val_start));
            p = q_end + 1;
          }
        } else {
          const std::size_t val_start = p;
          while (p < len && !is_ascii_space(static_cast<unsigned char>(html[p])) &&
                 html[p] != '>') {
            ++p;
          }
          attr_val = html_unescape(
              std::string_view(html).substr(val_start, p - val_start));
        }
      }

      if (!attr_name.empty() && elem->attrs.find(attr_name) == elem->attrs.end()) {
        elem->attrs.emplace(attr_name, std::move(attr_val));
      }
    }

    pos = p;
    open_stack.back()->children.push_back(elem);
    ++node_count;

    // Особый разбор содержимого raw text (<script>, <style>) и RCDATA (<title>, <textarea>).
    if (!self_closing && (is_html_raw_text_tag(tag_name) || is_html_rcdata_tag(tag_name))) {
      const std::string end_needle = "</" + tag_name;
      std::size_t search = pos;
      std::size_t close_tag_pos = std::string::npos;
      std::size_t after_close_pos = len;

      while (search < len) {
        const std::size_t cand = html.find("</", search);
        if (cand == std::string::npos) {
          break;
        }
        if (cand + end_needle.size() <= len &&
            to_lower_ascii(std::string_view(html).substr(cand, end_needle.size())) ==
                end_needle) {
          const std::size_t after_name = cand + end_needle.size();
          if (after_name == len ||
              is_ascii_space(static_cast<unsigned char>(html[after_name])) ||
              html[after_name] == '>' || html[after_name] == '/') {
            close_tag_pos = cand;
            const std::size_t gt = html.find('>', after_name);
            after_close_pos = (gt == std::string::npos) ? len : (gt + 1);
            break;
          }
        }
        search = cand + 2;
      }

      const std::size_t text_end = (close_tag_pos == std::string::npos) ? len : close_tag_pos;
      const std::string_view inner = std::string_view(html).substr(pos, text_end - pos);
      if (!inner.empty() && node_count < kMaxHtmlNodes) {
        auto txt = std::make_shared<HtmlNode>();
        txt->type = HtmlNode::Type::Text;
        txt->text = is_html_rcdata_tag(tag_name) ? html_unescape(inner) : std::string(inner);
        elem->children.push_back(std::move(txt));
        ++node_count;
      }
      pos = (close_tag_pos == std::string::npos) ? len : after_close_pos;
      continue;
    }

    if (!self_closing && !is_html_void_tag(tag_name) &&
        open_stack.size() < kMaxHtmlDepth) {
      open_stack.push_back(elem);
    }
  }

  if (root->children.empty()) {
    return nullptr;
  }
  return root;
}

std::string get_attribute(const HtmlNode& tag, std::string_view attribute_name) {
  auto val = tag.get_attr(attribute_name);
  return val.value_or(std::string{});
}

double get_float_attribute(const HtmlNode& tag,
                           std::string_view attribute_name) noexcept {
  const auto val = tag.get_attr(attribute_name);
  if (!val.has_value() || val->empty()) {
    return 0.0;
  }
  try {
    std::size_t parsed_len = 0;
    const double d = std::stod(*val, &parsed_len);
    // Убеждаемся, что после числа только пробелы (как float() в Python).
    while (parsed_len < val->size() &&
           is_ascii_space(static_cast<unsigned char>((*val)[parsed_len]))) {
      ++parsed_len;
    }
    if (parsed_len != val->size() || !std::isfinite(d)) {
      return 0.0;
    }
    return d;
  } catch (...) {
    return 0.0;
  }
}

std::optional<std::string> map_twitter_to_open_graph(std::string_view key) {
  if (key == "twitter:card" || key == "twitter:creator") {
    return std::nullopt;
  }
  if (key == "twitter:site") {
    return std::string("og:site_name");
  }
  if (key.size() >= 7 && key.starts_with("twitter")) {
    return std::string("og") + std::string(key.substr(7));
  }
  return std::nullopt;
}

pcp::Json parse_html_to_open_graph(const HtmlNode& soup) {
  const auto og_root = get_meta_tags(soup, "property", "og");
  const auto og_article = get_meta_tags(soup, "property", "article");
  const auto og_profile = get_meta_tags(soup, "property", "profile");

  pcp::Json og = pcp::Json::object();
  for (const auto& [k, v] : og_root) og[k] = v;
  for (const auto& [k, v] : og_article) og[k] = v;
  for (const auto& [k, v] : og_profile) og[k] = v;

  const auto twitter =
      get_meta_tags(soup, "name", "twitter", map_twitter_to_open_graph);
  for (const auto& [k, v] : twitter) {
    if (!og.contains(k)) {
      og[k] = v;
    }
  }

  // Фоллбэк og:title -> <title>, <h1>, <h2>, <h3>.
  if (!og.contains("og:title")) {
    auto title_tag = soup.find([](const HtmlNode& node) {
      if (!node.is_element()) {
        return false;
      }
      if (node.name != "title" && node.name != "h1" &&
          node.name != "h2" && node.name != "h3") {
        return false;
      }
      const auto s = node.direct_string();
      return s.has_value() && !s->empty();
    });
    if (title_tag) {
      const auto s = title_tag->direct_string();
      if (s.has_value() && !s->empty()) {
        og["og:title"] = trim_whitespace(*s);
      } else {
        og["og:title"] = nullptr;
      }
    } else {
      og["og:title"] = nullptr;
    }
  }

  // Фоллбэк og:image -> meta[itemprop*=image], <img> с наибольшей площадью >10x10,
  // первый <img src=...>, <link rel="icon" href=...>.
  if (!og.contains("og:image")) {
    auto meta_image = soup.find([](const HtmlNode& node) {
      if (!node.is_element() || node.name != "meta") {
        return false;
      }
      const auto itemprop = node.get_attr("itemprop");
      const auto content = node.get_attr("content");
      return itemprop.has_value() && icase_contains(*itemprop, "image") &&
             content.has_value() && !content->empty();
    });

    if (meta_image) {
      og["og:image"] = get_attribute(*meta_image, "content");
    } else {
      auto raw_images = soup.find_all([](const HtmlNode& node) {
        if (!node.is_element() || node.name != "img") {
          return false;
        }
        const auto src = node.get_attr("src");
        const auto w = node.get_attr("width");
        const auto h = node.get_attr("height");
        return src.has_value() && !src->empty() &&
               w.has_value() && !w->empty() &&
               h.has_value() && !h->empty();
      });

      std::vector<std::shared_ptr<const HtmlNode>> images;
      for (const auto& img : raw_images) {
        if (get_float_attribute(*img, "width") > 10.0 &&
            get_float_attribute(*img, "height") > 10.0) {
          images.push_back(img);
        }
      }
      std::stable_sort(
          images.begin(), images.end(),
          [](const std::shared_ptr<const HtmlNode>& a,
             const std::shared_ptr<const HtmlNode>& b) {
            const double area_a =
                get_float_attribute(*a, "width") * get_float_attribute(*a, "height");
            const double area_b =
                get_float_attribute(*b, "width") * get_float_attribute(*b, "height");
            return area_a > area_b;
          });

      if (images.empty()) {
        images = soup.find_all(
            [](const HtmlNode& node) {
              if (!node.is_element() || node.name != "img") {
                return false;
              }
              const auto src = node.get_attr("src");
              return src.has_value() && !src->empty();
            },
            1);
      }

      if (!images.empty()) {
        og["og:image"] = get_attribute(*images.front(), "src");
      } else {
        auto favicon = soup.find([](const HtmlNode& node) {
          if (!node.is_element() || node.name != "link") {
            return false;
          }
          const auto href = node.get_attr("href");
          const auto rel = node.get_attr("rel");
          return href.has_value() && !href->empty() &&
                 rel.has_value() && attr_contains_token_icase(*rel, "icon");
        });
        if (favicon) {
          og["og:image"] = get_attribute(*favicon, "href");
        }
      }
    }
  }

  // Фоллбэк og:description -> <meta name="*description*" content="..."> либо parse_html_description.
  if (!og.contains("og:description")) {
    auto meta_desc = soup.find([](const HtmlNode& node) {
      if (!node.is_element() || node.name != "meta") {
        return false;
      }
      const auto name = node.get_attr("name");
      const auto content = node.get_attr("content");
      return name.has_value() && icase_contains(*name, "description") &&
             content.has_value() && !content->empty();
    });
    if (meta_desc) {
      og["og:description"] = get_attribute(*meta_desc, "content");
    } else {
      const auto desc = parse_html_description(soup);
      if (desc.has_value()) {
        og["og:description"] = *desc;
      } else {
        og["og:description"] = nullptr;
      }
    }
  } else if (og["og:description"].is_string() &&
             !og["og:description"].get<std::string>().empty()) {
    const auto summarized =
        summarize_paragraphs({og["og:description"].get<std::string>()});
    if (summarized.has_value()) {
      og["og:description"] = *summarized;
    } else {
      og["og:description"] = nullptr;
    }
  }

  return og;
}

pcp::Json parse_html_to_open_graph(std::string_view html_body,
                                   std::string_view uri) {
  auto soup = decode_body(html_body, uri);
  if (!soup) {
    return pcp::Json::object();
  }
  return parse_html_to_open_graph(*soup);
}

std::optional<std::string> parse_html_description(const HtmlNode& soup) {
  auto is_ignored_tag = [](std::string_view name) noexcept {
    return std::find(HTML_TAGS_TO_REMOVE.begin(), HTML_TAGS_TO_REMOVE.end(), name) !=
           HTML_TAGS_TO_REMOVE.end();
  };
  auto is_ignored_role = [](std::string_view role) noexcept {
    const std::string lower = to_lower_ascii(role);
    return std::find(ARIA_ROLES_TO_IGNORE.begin(), ARIA_ROLES_TO_IGNORE.end(), lower) !=
           ARIA_ROLES_TO_IGNORE.end();
  };

  std::vector<const HtmlNode*> stack;
  stack.push_back(&soup);
  std::vector<std::string> text_nodes;

  while (!stack.empty()) {
    const HtmlNode* el = stack.back();
    stack.pop_back();

    if (el->is_text()) {
      // Заменяем пробельные последовательности на '\n' и обрезаем края (preview_html.py:343).
      std::string collapsed;
      collapsed.reserve(el->text.size());
      bool in_ws = false;
      for (unsigned char c : el->text) {
        if (is_ascii_space(c)) {
          if (!in_ws) {
            collapsed.push_back('\n');
            in_ws = true;
          }
        } else {
          collapsed.push_back(static_cast<char>(c));
          in_ws = false;
        }
      }
      text_nodes.push_back(trim_whitespace(collapsed));
    } else if ((el->is_element() || el->is_document()) &&
               (!el->is_element() || !is_ignored_tag(el->name))) {
      if (el->is_element()) {
        const auto role = el->get_attr("role");
        if (role.has_value() && is_ignored_role(*role)) {
          continue;
        }
      }
      for (auto it = el->children.rbegin(); it != el->children.rend(); ++it) {
        if (stack.size() > kHtmlDescriptionStackLimit) {
          break;
        }
        if (*it) {
          stack.push_back(it->get());
        }
      }
    }
  }

  return summarize_paragraphs(text_nodes);
}

std::optional<std::string> summarize_paragraphs(
    const std::vector<std::string>& text_nodes,
    std::size_t min_size,
    std::size_t max_size) {
  std::string description;
  std::size_t desc_cp_len = 0;

  for (const auto& node : text_nodes) {
    if (desc_cp_len < min_size) {
      // re.sub(r"[\t \r\n]+", " ", text_node)
      std::string normalized;
      normalized.reserve(node.size());
      bool in_ws = false;
      for (unsigned char c : node) {
        if (c == '\t' || c == ' ' || c == '\r' || c == '\n') {
          if (!in_ws) {
            normalized.push_back(' ');
            in_ws = true;
          }
        } else {
          normalized.push_back(static_cast<char>(c));
          in_ws = false;
        }
      }
      description += normalized;
      description += "\n\n";
      desc_cp_len = utf8_codepoint_length(description);
    } else {
      break;
    }
  }

  description = trim_whitespace(description);

  // re.sub(r"[\t ]+", " ", description)
  {
    std::string tmp;
    tmp.reserve(description.size());
    bool in_hws = false;
    for (char c : description) {
      if (c == '\t' || c == ' ') {
        if (!in_hws) {
          tmp.push_back(' ');
          in_hws = true;
        }
      } else {
        tmp.push_back(c);
        in_hws = false;
      }
    }
    description = std::move(tmp);
  }

  // re.sub(r"[\t \r\n]*[\r\n]+", "\n\n", description)
  {
    std::string tmp;
    tmp.reserve(description.size());
    std::size_t i = 0;
    while (i < description.size()) {
      std::size_t j = i;
      bool saw_newline = false;
      while (j < description.size() &&
             (description[j] == '\t' || description[j] == ' ' ||
              description[j] == '\r' || description[j] == '\n')) {
        if (description[j] == '\r' || description[j] == '\n') {
          saw_newline = true;
        }
        ++j;
      }
      if (saw_newline) {
        // Откатываемся до последнего \r или \n, чтобы хвостовые пробелы после перевода строки сохранились.
        std::size_t nl_end = j;
        while (nl_end > i &&
               description[nl_end - 1] != '\r' && description[nl_end - 1] != '\n') {
          --nl_end;
        }
        tmp += "\n\n";
        i = nl_end;
      } else {
        tmp.push_back(description[i++]);
      }
    }
    description = std::move(tmp);
  }

  if (utf8_codepoint_length(description) > max_size) {
    std::string new_desc;
    std::size_t new_desc_len = 0;

    // Разбиваем по паттерну \s*\S+ с сохранением ведущих пробелов.
    std::size_t i = 0;
    while (i < description.size()) {
      const std::size_t tok_start = i;
      while (i < description.size() &&
             is_ascii_space(static_cast<unsigned char>(description[i]))) {
        ++i;
      }
      const std::size_t word_start = i;
      while (i < description.size() &&
             !is_ascii_space(static_cast<unsigned char>(description[i]))) {
        ++i;
      }
      if (i == word_start) {
        break;
      }
      const std::string_view token =
          std::string_view(description).substr(tok_start, i - tok_start);
      const std::size_t tok_len = utf8_codepoint_length(token);
      if (tok_len + new_desc_len < max_size) {
        new_desc.append(token);
        new_desc_len += tok_len;
      } else {
        if (new_desc_len < min_size) {
          new_desc.append(token);
          new_desc_len += tok_len;
        }
        break;
      }
    }

    if (new_desc_len > max_size) {
      new_desc = utf8_truncate_codepoints(new_desc, max_size);
    }

    description = trim_whitespace(new_desc) + "\xE2\x80\xA6";
  }

  if (description.empty()) {
    return std::nullopt;
  }
  return description;
}

// ============================================================================
// Часть 2: OEmbedProvider и calc_description_and_urls (synapse/media/oembed.py)
// ============================================================================

OEmbedProvider::OEmbedProvider(const pcp::config::OembedConfig& config) {
  for (const auto& endpoint : config.oembed_patterns) {
    const std::string& api_endpoint = endpoint.api_endpoint;

    bool supports_json = true;
    if (endpoint.formats.has_value()) {
      supports_json = std::find(endpoint.formats->begin(),
                                endpoint.formats->end(),
                                "json") != endpoint.formats->end();
    }
    if (!supports_json || api_endpoint.ends_with(".xml")) {
      oembed_logger()->infof(
          "Ignoring oEmbed endpoint due to not supporting JSON: %s",
          api_endpoint.c_str());
      continue;
    }

    for (const auto& pattern : endpoint.url_patterns) {
      oembed_patterns_.push_back(PatternEntry{pattern, api_endpoint});
    }
  }
}

OEmbedProvider::OEmbedProvider(const pcp::config::HomeServerConfig& config)
    : OEmbedProvider(config.oembed) {}

std::optional<std::string> OEmbedProvider::get_oembed_url(
    std::string_view url) const {
  const std::string url_str(url);
  for (const auto& entry : oembed_patterns_) {
    if (std::regex_match(url_str, entry.pattern)) {
      std::string endpoint = entry.api_endpoint;
      const std::string_view placeholder = "{format}";
      std::size_t pos = 0;
      while ((pos = endpoint.find(placeholder, pos)) != std::string::npos) {
        endpoint.replace(pos, placeholder.size(), "json");
        pos += 4;
      }
      const std::string query = pcp::api::url_encode_query({
          {"url", url_str},
          {"format", "json"},
      });
      return endpoint + "?" + query;
    }
  }
  return std::nullopt;
}

std::optional<std::string> OEmbedProvider::autodiscover_from_html(
    const HtmlNode& soup) const {
  auto tag = soup.find([](const HtmlNode& node) {
    if (!node.is_element() || node.name != "link") {
      return false;
    }
    const auto rel = node.get_attr("rel");
    const auto type = node.get_attr("type");
    const auto href = node.get_attr("href");
    if (!rel.has_value() || !type.has_value() || !href.has_value() || href->empty()) {
      return false;
    }
    const bool rel_ok = attr_contains_token_icase(*rel, "alternate") ||
                        attr_contains_token_icase(*rel, "alternative");
    return rel_ok && *type == "application/json+oembed";
  });
  return tag ? std::optional<std::string>(get_attribute(*tag, "href")) : std::nullopt;
}

OEmbedResult OEmbedProvider::parse_oembed_response(
    std::string_view url, std::string_view raw_body) const {
  if (!pcp::util::is_valid_utf8(raw_body)) {
    return OEmbedResult{pcp::Json::object(), std::nullopt, std::nullopt};
  }

  pcp::Json oembed;
  try {
    oembed = pcp::util::decode_json(raw_body);
  } catch (const std::exception&) {
    return OEmbedResult{pcp::Json::object(), std::nullopt, std::nullopt};
  }

  if (!oembed.is_object()) {
    return OEmbedResult{pcp::Json::object(), std::nullopt, std::nullopt};
  }

  // Версия oEmbed должна быть "1.0" или числом 1 (по умолчанию "1.0").
  if (const auto it = oembed.find("version"); it != oembed.end()) {
    const bool valid_version =
        (it->is_string() && it->get<std::string>() == "1.0") ||
        (it->is_number_integer() && it->get<std::int64_t>() == 1) ||
        (it->is_number_float() && it->get<double>() == 1.0);
    if (!valid_version) {
      return OEmbedResult{pcp::Json::object(), std::nullopt, std::nullopt};
    }
  }

  std::optional<std::int64_t> cache_age;
  if (const auto it = oembed.find("cache_age"); it != oembed.end()) {
    if (it->is_number_integer()) {
      cache_age = it->get<std::int64_t>() * 1000LL;
    } else if (it->is_string()) {
      const std::string s = trim_whitespace(it->get<std::string>());
      std::int64_t secs = 0;
      const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), secs);
      if (ec == std::errc{} && ptr == s.data() + s.size()) {
        cache_age = secs * 1000LL;
      }
    }
  }

  pcp::Json og = pcp::Json::object();
  og["og:url"] = std::string(url);

  if (const auto it = oembed.find("title");
      it != oembed.end() && it->is_string() && !it->get<std::string>().empty()) {
    og["og:title"] = html_unescape(it->get<std::string>());
  }

  std::optional<std::string> author_name;
  if (const auto it = oembed.find("author_name");
      it != oembed.end() && it->is_string()) {
    author_name = it->get<std::string>();
  }

  if (const auto it = oembed.find("provider_name");
      it != oembed.end() && it->is_string() && !it->get<std::string>().empty()) {
    og["og:site_name"] = it->get<std::string>();
  }

  if (const auto it = oembed.find("thumbnail_url");
      it != oembed.end() && it->is_string() && !it->get<std::string>().empty()) {
    og["og:image"] = it->get<std::string>();
  }

  std::string oembed_type;
  if (const auto it = oembed.find("type"); it != oembed.end() && it->is_string()) {
    oembed_type = it->get<std::string>();
  }

  if (oembed_type == "rich") {
    if (const auto it = oembed.find("html"); it != oembed.end() && it->is_string()) {
      calc_description_and_urls(og, it->get<std::string>(), url);
    }
  } else if (oembed_type == "photo") {
    if (const auto it = oembed.find("url");
        it != oembed.end() && it->is_string() && !it->get<std::string>().empty()) {
      og["og:image"] = it->get<std::string>();
    }
  } else if (oembed_type == "video") {
    og["og:type"] = "video.other";
    if (const auto it = oembed.find("html");
        it != oembed.end() && it->is_string() && !it->get<std::string>().empty()) {
      calc_description_and_urls(og, it->get<std::string>(), url);
    }
    for (const char* size_key : {"width", "height"}) {
      if (const auto it = oembed.find(size_key);
          it != oembed.end() && it->is_number_integer() && !it->is_boolean()) {
        og[std::string("og:video:") + size_key] = it->get<std::int64_t>();
      }
    }
  } else if (oembed_type == "link") {
    og["og:type"] = "website";
  } else {
    oembed_logger()->warningf("Unknown oEmbed type: %s", oembed_type.c_str());
  }

  return OEmbedResult{std::move(og), std::move(author_name), cache_age};
}

void calc_description_and_urls(pcp::Json& open_graph_response,
                               std::string_view html_body,
                               std::string_view url) {
  auto soup = decode_body(html_body, url);
  if (!soup) {
    return;
  }

  if (!open_graph_response.contains("og:image")) {
    if (auto image_url = fetch_src_url(*soup, "img"); image_url.has_value()) {
      open_graph_response["og:image"] = *image_url;
    }
  }

  if (auto video_url = fetch_src_url(*soup, "video"); video_url.has_value()) {
    open_graph_response["og:video"] = *video_url;
  } else if (auto embed_url = fetch_src_url(*soup, "embed"); embed_url.has_value()) {
    open_graph_response["og:video"] = *embed_url;
  }

  if (auto description = parse_html_description(*soup); description.has_value()) {
    open_graph_response["og:description"] = *description;
  }
}

// ============================================================================
// Часть 3: Утилиты Content-Type, data: URL и UrlPreviewer (url_previewer.py)
// ============================================================================

bool is_media_content_type(std::string_view content_type) noexcept {
  return to_lower_ascii(content_type).starts_with("image/");
}

bool is_html_content_type(std::string_view content_type) noexcept {
  const std::string lower = to_lower_ascii(content_type);
  return lower.starts_with("text/html") || lower.starts_with("application/xhtml");
}

bool is_json_content_type(std::string_view content_type) noexcept {
  return to_lower_ascii(content_type).starts_with("application/json");
}

bool is_previewable_content_type(std::string_view content_type) noexcept {
  return is_html_content_type(content_type) ||
         is_media_content_type(content_type) ||
         is_json_content_type(content_type);
}

DownloadResult parse_data_url(std::string_view url,
                              std::ostream& output_stream,
                              std::size_t max_size) {
  if (!to_lower_ascii(url.substr(0, std::min<std::size_t>(url.size(), 5)))
           .starts_with("data:")) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Failed to parse data URL: missing data: prefix",
        pcp::api::Codes::UNKNOWN);
  }

  const std::size_t comma = url.find(',', 5);
  if (comma == std::string_view::npos) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "Failed to parse data URL: missing comma separator",
        pcp::api::Codes::UNKNOWN);
  }

  const std::string_view meta = url.substr(5, comma - 5);
  const std::string_view raw_payload = url.substr(comma + 1);

  bool is_base64 = false;
  std::string media_type = "text/plain";
  if (!meta.empty()) {
    std::string_view rest = meta;
    // Извлекаем медиатип и параметры, разделённые ';'.
    std::vector<std::string_view> parts;
    std::size_t p = 0;
    while (p <= rest.size()) {
      const std::size_t semi = rest.find(';', p);
      if (semi == std::string_view::npos) {
        parts.push_back(rest.substr(p));
        break;
      }
      parts.push_back(rest.substr(p, semi - p));
      p = semi + 1;
    }

    if (!parts.empty() && !parts.front().empty() &&
        parts.front().find('=') == std::string_view::npos &&
        to_lower_ascii(parts.front()) != "base64") {
      media_type = trim_whitespace(parts.front());
    }
    if (!parts.empty() && to_lower_ascii(trim_whitespace(parts.back())) == "base64") {
      is_base64 = true;
    }
  }

  std::string decoded_bytes;
  try {
    if (is_base64) {
      // В data: URL Base64 может содержать percent-кодированные символы и пробелы.
      std::string unquoted = pcp::http::url_unquote(raw_payload);
      std::string cleaned;
      cleaned.reserve(unquoted.size());
      for (char c : unquoted) {
        if (!is_ascii_space(static_cast<unsigned char>(c))) {
          cleaned.push_back(c);
        }
      }
      const auto vec = pcp::util::b64decode_unpadded(cleaned);
      if (vec.size() > max_size) {
        throw pcp::http::BodyExceededMaxSize("data: URL exceeded max_spider_size");
      }
      decoded_bytes.assign(reinterpret_cast<const char*>(vec.data()), vec.size());
    } else {
      decoded_bytes = pcp::http::url_unquote(raw_payload);
      if (decoded_bytes.size() > max_size) {
        throw pcp::http::BodyExceededMaxSize("data: URL exceeded max_spider_size");
      }
    }
  } catch (const std::exception& e) {
    previewer_logger()->warningf("Error parsing data: URL %s: %s",
                                std::string(url).c_str(), e.what());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        std::string("Failed to parse data URL: ") + e.what(),
        pcp::api::Codes::UNKNOWN);
  }

  if (!decoded_bytes.empty()) {
    output_stream.write(decoded_bytes.data(),
                        static_cast<std::streamsize>(decoded_bytes.size()));
    if (!output_stream.good()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
          "Failed to write decoded data URL to storage",
          pcp::api::Codes::UNKNOWN);
    }
  }

  return DownloadResult{
      .length = static_cast<std::int64_t>(decoded_bytes.size()),
      .uri = std::string(url),
      .response_code = pcp::api::HttpStatus::OK,
      .media_type = std::move(media_type),
      .download_name = std::nullopt,
      .expires = ONE_HOUR_MS,
      .etag = std::nullopt,
  };
}

UrlPreviewer::UrlPreviewer(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::storage::main::MediaRepositoryStore> store,
    MediaRepository& media_repo,
    MediaStorage& media_storage,
    std::shared_ptr<pcp::http::BaseHttpClient> http_client_override,
    bool start_background_jobs)
    : config_(&config),
      clock_(&clock),
      store_(std::move(store)),
      media_repo_(&media_repo),
      media_storage_(&media_storage),
      filepaths_(media_repo.filepaths()),
      server_name_(config.server.server_name),
      primary_base_path_(media_repo.primary_base_path()),
      max_spider_size_(config.media.max_spider_size),
      client_(http_client_override
                  ? std::move(http_client_override)
                  : std::make_shared<pcp::http::SimpleHttpClient>(
                        config,
                        clock,
                        config.media.url_preview_ip_range_allowlist.empty()
                            ? std::nullopt
                            : std::optional<pcp::util::IpSet>(
                                  config.media.url_preview_ip_range_allowlist),
                        config.media.url_preview_ip_range_blocklist,
                        /*use_proxy=*/true,
                        /*tls_factory=*/nullptr,
                        /*follow_redirects=*/true)),
      oembed_(config.oembed),
      url_preview_url_blocklist_(config.media.url_preview_url_blocklist),
      url_preview_accept_language_(config.media.url_preview_accept_language),
      cache_("url_previews",
             config.server.server_name,
             clock,
             /*max_len=*/0,
             /*expiry_ms=*/ONE_HOUR_MS) {
  const auto& instance_running_jobs =
      config.media.media_instance_running_background_jobs;
  worker_run_media_background_jobs_ =
      !instance_running_jobs.has_value() ||
      *instance_running_jobs == config.worker.instance_name;

  if (start_background_jobs && worker_run_media_background_jobs_) {
    expire_loop_ = clock_->looping_call(
        [this]() {
          pcp::metrics::run_as_background_process(
              "expire_url_cache_data", server_name_,
              [this]() { this->expire_url_cache_data(); });
        },
        10.0);
  }
}

UrlPreviewer::~UrlPreviewer() { shutdown(); }

void UrlPreviewer::shutdown() {
  if (shutdown_called_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  if (expire_loop_) {
    expire_loop_->stop();
    expire_loop_.reset();
  }
}

bool UrlPreviewer::is_url_blocked(std::string_view url) const {
  const SplitUrl split = split_url_for_blocklist(url);
  for (const auto& entry : url_preview_url_blocklist_) {
    if (!entry.is_object()) {
      continue;
    }
    bool match = true;
    for (auto it = entry.begin(); it != entry.end(); ++it) {
      const std::string& attrib = it.key();
      const std::string pattern =
          it.value().is_string() ? it.value().get<std::string>() : it.value().dump();
      const auto val = get_split_url_attrib(split, attrib);
      if (!val.has_value()) {
        match = false;
        break;
      }

      if (pattern.starts_with("^")) {
        try {
          std::regex rx(pattern);
          if (!std::regex_search(*val, rx)) {
            match = false;
            break;
          }
        } catch (const std::regex_error&) {
          match = false;
          break;
        }
      } else {
        if (::fnmatch(pattern.c_str(), val->c_str(), 0) != 0) {
          match = false;
          break;
        }
      }
    }

    if (match) {
      previewer_logger()->warningf("URL %s blocked by entry %s",
                                  std::string(url).c_str(), entry.dump().c_str());
      return true;
    }
  }
  return false;
}

std::string UrlPreviewer::preview(const std::string& url,
                                  const pcp::types::UserID& user,
                                  std::int64_t ts) {
  PreviewDeferredPtr observable;
  bool is_leader = false;
  pcp::util::Deferred<std::string> leader_deferred;

  {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    auto cached = cache_.get(url);
    if (cached.has_value() && *cached) {
      observable = *cached;
      previewer_logger()->info("Returning cached response");
    } else {
      observable = std::make_shared<pcp::util::ObservableDeferred<std::string>>(
          leader_deferred, /*consume_errors=*/true);
      cache_.set(url, observable);
      is_leader = true;
    }
  }

  if (is_leader) {
    try {
      std::string result = do_preview(url, user, ts);
      leader_deferred.callback(std::move(result));
    } catch (...) {
      leader_deferred.errback(std::current_exception());
    }
  }

  return observable->observe().wait();
}

std::string UrlPreviewer::do_preview(const std::string& url,
                                     const pcp::types::UserID& user,
                                     std::int64_t ts) {
  auto cache_result = store_->get_url_cache(url, ts);
  if (cache_result.has_value() && cache_result->expires_ts > ts &&
      cache_result->response_code / 100 == 2) {
    return cache_result->og;
  }

  std::string url_to_download = url;
  auto oembed_url = oembed_.get_oembed_url(url);
  if (oembed_url.has_value()) {
    url_to_download = *oembed_url;
  }

  const UrlPreviewMediaInfo media_info = handle_url(url_to_download, user);

  std::int64_t expiration_ms = media_info.expires;
  std::optional<std::string> author_name;
  pcp::Json og = pcp::Json::object();

  if (is_media_content_type(media_info.media_type)) {
    const std::string& file_id = media_info.filesystem_id;
    const auto dims = media_repo_->generate_thumbnails(
        std::nullopt, file_id, file_id, media_info.media_type, /*url_cache=*/true);

    og["og:description"] =
        media_info.download_name.has_value() ? pcp::Json(*media_info.download_name)
                                             : pcp::Json(nullptr);
    og["og:image"] = "mxc://" + server_name_ + "/" + media_info.filesystem_id;
    og["og:image:type"] = media_info.media_type;
    og["matrix:image:size"] = media_info.media_length;

    if (dims.has_value()) {
      og["og:image:width"] = dims->width;
      og["og:image:height"] = dims->height;
    } else {
      previewer_logger()->warningf("Couldn't get dims for %s", url.c_str());
    }
  } else if (is_html_content_type(media_info.media_type)) {
    std::ifstream in(media_info.filename, std::ios::binary);
    std::ostringstream oss;
    oss << in.rdbuf();
    const std::string body = oss.str();

    auto soup = decode_body(body, media_info.uri);
    if (soup) {
      const auto discovered_oembed = oembed_.autodiscover_from_html(*soup);
      pcp::Json og_from_oembed = pcp::Json::object();
      if (discovered_oembed.has_value()) {
        try {
          const auto oembed_info =
              handle_url(*discovered_oembed, user, /*allow_data_urls=*/true);
          auto [oe_og, oe_author, oe_exp] =
              handle_oembed_response(url, oembed_info, expiration_ms);
          og_from_oembed = std::move(oe_og);
          author_name = std::move(oe_author);
          expiration_ms = oe_exp;
        } catch (const std::exception& e) {
          previewer_logger()->warningf(
              "oEmbed fetch failed during URL preview: %s errored with %s",
              discovered_oembed->c_str(), e.what());
        }
      }

      const pcp::Json og_from_html = parse_html_to_open_graph(*soup);

      // Объединяем: приоритет отдаётся данным из HTML (как og_from_oembed | og_from_html).
      og = og_from_oembed;
      for (auto it = og_from_html.begin(); it != og_from_html.end(); ++it) {
        og[it.key()] = it.value();
      }

      precache_image_url(user, media_info, og);
    }
  } else if (oembed_url.has_value()) {
    auto [oe_og, oe_author, oe_exp] =
        handle_oembed_response(url, media_info, expiration_ms);
    og = std::move(oe_og);
    author_name = std::move(oe_author);
    expiration_ms = oe_exp;
    precache_image_url(user, media_info, og);
  } else {
    previewer_logger()->warningf("Failed to find any OG data in %s", url.c_str());
  }

  // Если заголовок отсутствует или пуст, подставляем author_name из oEmbed.
  const bool has_title = og.contains("og:title") && og["og:title"].is_string() &&
                         !og["og:title"].get<std::string>().empty();
  if (!has_title && author_name.has_value() && !author_name->empty()) {
    og["og:title"] = *author_name;
  }

  // Удаляем чрезмерно длинные имена и значения Open Graph тегов.
  std::vector<std::string> keys_to_remove;
  for (auto it = og.begin(); it != og.end(); ++it) {
    const std::string& k = it.key();
    const std::string v_str = json_value_as_og_str(it.value());
    if (utf8_codepoint_length(k) > OG_TAG_NAME_MAXLEN ||
        utf8_codepoint_length(v_str) > OG_TAG_VALUE_MAXLEN) {
      previewer_logger()->warningf(
          "Pruning overlong tag %s from OG data",
          utf8_truncate_codepoints(k, OG_TAG_NAME_MAXLEN).c_str());
      keys_to_remove.push_back(k);
    }
  }
  for (const auto& k : keys_to_remove) {
    og.erase(k);
  }

  const std::string jsonog = pcp::util::encode_json(og);
  expiration_ms = std::min(expiration_ms, ONE_DAY_MS);

  store_->store_url_cache(url, media_info.response_code, media_info.etag,
                          media_info.created_ts_ms + expiration_ms, jsonog,
                          media_info.filesystem_id, media_info.created_ts_ms);

  return jsonog;
}

DownloadResult UrlPreviewer::download_url(const std::string& url,
                                          std::ostream& output_stream) {
  pcp::http::GetFileResult res;
  try {
    previewer_logger()->debugf("Trying to get preview for url '%s'", url.c_str());
    pcp::http::RawHeaders req_headers;
    if (!url_preview_accept_language_.empty()) {
      req_headers["Accept-Language"] = url_preview_accept_language_;
    }
    req_headers["User-Agent"] = {
        "Synapse (bot; +https://github.com/matrix-org/synapse)"};

    res = client_->get_file(
        url, output_stream, static_cast<std::size_t>(max_spider_size_),
        req_headers,
        [](const std::string& ct) { return is_previewable_content_type(ct); });
  } catch (const pcp::api::SynapseError&) {
    throw;
  } catch (const pcp::http::DnsLookupError&) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "DNS resolution failure during URL preview generation",
        pcp::api::Codes::UNKNOWN);
  } catch (const std::exception& e) {
    previewer_logger()->warningf("Error downloading %s: %s", url.c_str(), e.what());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        std::string("Failed to download content: ") + e.what(),
        pcp::api::Codes::UNKNOWN);
  }

  const std::string media_type =
      get_first_raw_header_ci(res.headers, "Content-Type")
          .value_or("application/octet-stream");
  const auto download_name = get_filename_from_headers(res.headers);
  const auto etag = get_first_raw_header_ci(res.headers, "ETag");

  return DownloadResult{
      .length = static_cast<std::int64_t>(res.length),
      .uri = res.absolute_uri.empty() ? url : res.absolute_uri,
      .response_code = res.code,
      .media_type = media_type,
      .download_name = download_name,
      .expires = ONE_HOUR_MS,
      .etag = etag,
  };
}

UrlPreviewMediaInfo UrlPreviewer::handle_url(const std::string& url,
                                             const pcp::types::UserID& user,
                                             bool allow_data_urls) {
  if (is_url_blocked(url)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "URL blocked by url pattern blocklist entry",
        pcp::api::Codes::UNKNOWN);
  }

  const std::string file_id =
      current_iso_date_utc(clock_) + "_" + pcp::util::random_string(16);
  const FileInfo file_info(std::nullopt, file_id, /*url_cache=*/true);

  DownloadResult download_result;
  std::string sha256;
  std::string fname;
  {
    auto guard = media_storage_->store_into_file(file_info);
    SHA256TransparentIOWriter sha256_writer(guard.stream());
    if (url.starts_with("data:")) {
      if (!allow_data_urls) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
            "Previewing of data: URLs is forbidden",
            pcp::api::Codes::UNKNOWN);
      }
      download_result = parse_data_url(
          url, sha256_writer.stream(), static_cast<std::size_t>(max_spider_size_));
    } else {
      download_result = download_url(url, sha256_writer.stream());
    }
    sha256_writer.flush();
    sha256 = sha256_writer.hexdigest();
    fname = guard.commit();
  }

  if (store_->get_is_hash_quarantined(sha256)) {
    previewer_logger()->warningf(
        "Discarding %s from URL preview as it matched existing quarantined media",
        url.c_str());
    delete_url_cache_file(file_id);
    throw QuarantinedMediaException();
  }

  const std::int64_t time_now_ms = clock_->time_msec();
  try {
    store_->store_local_media(file_id, download_result.media_type, time_now_ms,
                              download_result.download_name,
                              download_result.length, user, url, sha256);
  } catch (const std::exception& e) {
    previewer_logger()->errorf("Error handling downloaded %s: %s",
                              url.c_str(), e.what());
    delete_url_cache_file(file_id);
    throw;
  }

  return UrlPreviewMediaInfo{
      .media_type = std::move(download_result.media_type),
      .media_length = download_result.length,
      .download_name = std::move(download_result.download_name),
      .created_ts_ms = time_now_ms,
      .filesystem_id = file_id,
      .filename = std::move(fname),
      .uri = std::move(download_result.uri),
      .response_code = download_result.response_code,
      .expires = download_result.expires,
      .etag = std::move(download_result.etag),
  };
}

void UrlPreviewer::delete_url_cache_file(const std::string& file_id) const {
  const std::string fname = filepaths_.url_cache_filepath(file_id);
  std::error_code ec;
  std::filesystem::remove(fname, ec);
  if (ec && ec != std::errc::no_such_file_or_directory) {
    previewer_logger()->warningf(
        "Failed to remove media from url preview cache: '%s': %s",
        fname.c_str(), ec.message().c_str());
    return;
  }
  try_remove_parent_dirs(filepaths_.url_cache_filepath_dirs_to_delete(file_id));
}

void UrlPreviewer::precache_image_url(const pcp::types::UserID& user,
                                      const UrlPreviewMediaInfo& media_info,
                                      pcp::Json& og) {
  if (!og.contains("og:image")) {
    return;
  }
  std::string image_url;
  if (og["og:image"].is_string()) {
    image_url = og["og:image"].get<std::string>();
  }
  og.erase("og:image");
  if (image_url.empty()) {
    return;
  }

  const bool is_data_url =
      to_lower_ascii(image_url.substr(0, std::min<std::size_t>(image_url.size(), 5)))
          .starts_with("data:");
  if (!is_data_url) {
    image_url = pcp::api::url_join(media_info.uri, image_url);
  }

  UrlPreviewMediaInfo image_info;
  try {
    image_info = handle_url(image_url, user, /*allow_data_urls=*/true);
  } catch (const std::exception& e) {
    previewer_logger()->warningf(
        "Pre-caching image failed during URL preview: %s errored with %s",
        image_url.c_str(), e.what());
    return;
  }

  if (is_media_content_type(image_info.media_type)) {
    const std::string& file_id = image_info.filesystem_id;
    const auto dims = media_repo_->generate_thumbnails(
        std::nullopt, file_id, file_id, image_info.media_type, /*url_cache=*/true);
    if (dims.has_value()) {
      og["og:image:width"] = dims->width;
      og["og:image:height"] = dims->height;
    } else {
      previewer_logger()->warningf("Couldn't get dims for %s", image_url.c_str());
    }
    og["og:image"] = "mxc://" + server_name_ + "/" + image_info.filesystem_id;
    og["og:image:type"] = image_info.media_type;
    og["matrix:image:size"] = image_info.media_length;
  }
}

std::tuple<pcp::Json, std::optional<std::string>, std::int64_t>
UrlPreviewer::handle_oembed_response(const std::string& url,
                                     const UrlPreviewMediaInfo& media_info,
                                     std::int64_t expiration_ms) const {
  if (!is_json_content_type(media_info.media_type)) {
    return {pcp::Json::object(), std::nullopt, expiration_ms};
  }

  std::ifstream in(media_info.filename, std::ios::binary);
  std::ostringstream oss;
  oss << in.rdbuf();
  const std::string body = oss.str();

  const OEmbedResult oembed_res = oembed_.parse_oembed_response(url, body);
  if (!oembed_res.open_graph_result.empty() && oembed_res.cache_age.has_value()) {
    expiration_ms = *oembed_res.cache_age;
  }
  return {oembed_res.open_graph_result, oembed_res.author_name, expiration_ms};
}

void UrlPreviewer::expire_url_cache_data() {
  if (!worker_run_media_background_jobs_) {
    return;
  }
  const std::int64_t now = clock_->time_msec();
  previewer_logger()->debug("Running url preview cache expiry");

  // Шаг 1: удаляем просроченные записи URL-кэша.
  const auto expired_ids = store_->get_expired_url_cache(now);
  std::vector<std::string> removed_media;
  for (const auto& media_id : expired_ids) {
    const std::string fname = filepaths_.url_cache_filepath(media_id);
    std::error_code ec;
    std::filesystem::remove(fname, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) {
      previewer_logger()->warningf(
          "Failed to remove media while clearing url preview cache: '%s': %s",
          media_id.c_str(), ec.message().c_str());
      continue;
    }
    removed_media.push_back(media_id);
    try_remove_parent_dirs(filepaths_.url_cache_filepath_dirs_to_delete(media_id));
  }
  store_->delete_url_cache(removed_media);

  // Шаг 2: удаляем изображения URL-кэша старше IMAGE_CACHE_EXPIRY_MS (2 суток) и их миниатюры.
  const std::int64_t expire_before = now - IMAGE_CACHE_EXPIRY_MS;
  const auto old_image_ids = store_->get_url_cache_media_before(expire_before);
  std::vector<std::string> removed_images;
  for (const auto& media_id : old_image_ids) {
    const std::string fname = filepaths_.url_cache_filepath(media_id);
    std::error_code ec;
    std::filesystem::remove(fname, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) {
      previewer_logger()->warningf(
          "Failed to remove media from url preview cache: '%s': %s",
          media_id.c_str(), ec.message().c_str());
      continue;
    }
    try_remove_parent_dirs(filepaths_.url_cache_filepath_dirs_to_delete(media_id));

    const std::string thumb_dir = filepaths_.url_cache_thumbnail_directory(media_id);
    ec.clear();
    std::filesystem::remove_all(thumb_dir, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) {
      previewer_logger()->warningf(
          "Failed to remove thumbnails from url preview cache: '%s': %s",
          media_id.c_str(), ec.message().c_str());
      continue;
    }

    removed_images.push_back(media_id);
    try_remove_parent_dirs(filepaths_.url_cache_thumbnail_dirs_to_delete(media_id));
  }
  store_->delete_url_cache_media(removed_images);
}

// ============================================================================
// Часть 4: MediaRepository (перевод synapse/media/media_repository.py)
// ============================================================================

MediaRepository::MediaRepository(MediaRepositoryOptions options)
    : config_(options.config),
      clock_(options.clock),
      store_(options.store ? std::move(options.store)
                           : (options.datastore ? options.datastore->media : nullptr)),
      room_store_(options.room_store
                      ? std::move(options.room_store)
                      : (options.datastore
                             ? std::static_pointer_cast<pcp::storage::main::RoomWorkerStore>(
                                   options.datastore->room)
                             : nullptr)),
      lock_store_(options.lock_store
                      ? std::move(options.lock_store)
                      : (options.datastore ? options.datastore->locks : nullptr)),
      ratelimit_store_(options.ratelimit_store),
      auth_(options.auth),
      federation_client_(std::move(options.federation_client)),
      module_callbacks_(
          options.module_callbacks
              ? std::move(options.module_callbacks)
              : std::make_shared<MediaRepositoryModuleCallbacks>()),
      server_name_(config_ ? config_->server.server_name : ""),
      max_upload_size_(config_ ? config_->media.max_upload_size : 50LL * 1024 * 1024),
      max_image_pixels_(config_ ? config_->media.max_image_pixels : 32LL * 1024 * 1024),
      unused_expiration_time_(config_ ? config_->media.unused_expiration_time
                                      : 24LL * 60 * 60 * 1000),
      max_pending_media_uploads_(config_ ? config_->media.max_pending_media_uploads : 5),
      primary_base_path_(config_ ? config_->media.media_store_path : ""),
      filepaths_(primary_base_path_.empty() ? "." : primary_base_path_),
      dynamic_thumbnails_(config_ ? config_->media.dynamic_thumbnails : false),
      thumbnail_requirements_(config_ ? config_->media.thumbnail_requirements
                                      : pcp::config::default_thumbnail_requirements()),
      remote_media_linearizer_("media_remote", clock_),
      federation_domain_whitelist_(
          config_ ? config_->federation.federation_domain_whitelist : std::nullopt),
      prevent_media_downloads_from_(
          config_ ? config_->media.prevent_media_downloads_from
                  : std::vector<std::string>{}),
      default_media_upload_limits_(
          config_ ? config_->media.media_upload_limits
                  : std::vector<pcp::config::MediaUploadLimit>{}),
      media_retention_local_media_lifetime_ms_(
          config_ ? config_->media.media_retention_local_media_lifetime_ms
                  : std::nullopt),
      media_retention_remote_media_lifetime_ms_(
          config_ ? config_->media.media_retention_remote_media_lifetime_ms
                  : std::nullopt) {
  if (config_ == nullptr || clock_ == nullptr || !store_) {
    throw std::invalid_argument(
        "MediaRepository requires non-null config, clock, and MediaRepositoryStore");
  }

  Thumbnailer::set_limits(max_image_pixels_);

  download_ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      ratelimit_store_, *clock_, config_->ratelimiting.remote_media_downloads);

  std::shared_ptr<FileStorageProviderBackend> local_provider;
  if (config_->media.enable_local_media_storage && !primary_base_path_.empty()) {
    local_provider = std::make_shared<FileStorageProviderBackend>(
        primary_base_path_, primary_base_path_, clock_);
  }

  media_storage_ = std::make_unique<MediaStorage>(
      filepaths_, std::move(options.extra_storage_providers), local_provider,
      clock_, std::move(options.spam_checker));

  if (!config_->media.enable_local_media_storage &&
      media_storage_->storage_providers().empty()) {
    repo_logger()->warning(
        "Local media storage is disabled and no media_storage_providers are "
        "configured. All media requests will return 404 errors as there is "
        "no storage backend available.");
  }

  thumbnail_provider_ = std::make_unique<ThumbnailProvider>(
      *config_, *clock_, store_, *this, *media_storage_);

  if (config_->media.url_preview_enabled) {
    url_previewer_ = std::make_unique<UrlPreviewer>(
        *config_, *clock_, store_, *this, *media_storage_,
        std::move(options.url_preview_http_client),
        options.start_background_jobs);
  }

  // Сортируем лимиты загрузок по убыванию периода (оптимизация из media_repository.py:203).
  std::sort(default_media_upload_limits_.begin(),
            default_media_upload_limits_.end(),
            [](const pcp::config::MediaUploadLimit& a,
               const pcp::config::MediaUploadLimit& b) {
              return a.time_period_ms > b.time_period_ms;
            });

  if (options.start_background_jobs) {
    recently_accessed_loop_ = clock_->looping_call(
        [this]() {
          pcp::metrics::run_as_background_process(
              "update_recently_accessed_media", server_name_,
              [this]() { this->update_recently_accessed(); });
        },
        static_cast<double>(UPDATE_RECENTLY_ACCESSED_TS_SEC));

    if (media_retention_local_media_lifetime_ms_.has_value() ||
        media_retention_remote_media_lifetime_ms_.has_value()) {
      retention_loop_ = clock_->looping_call(
          [this]() {
            pcp::metrics::run_as_background_process(
                "apply_media_retention_rules", server_name_,
                [this]() { this->apply_media_retention_rules(); });
          },
          static_cast<double>(MEDIA_RETENTION_CHECK_PERIOD_SEC));
    }
  }
}

MediaRepository::~MediaRepository() { shutdown(); }

void MediaRepository::shutdown() {
  if (shutdown_called_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  if (recently_accessed_loop_) {
    recently_accessed_loop_->stop();
    recently_accessed_loop_.reset();
  }
  if (retention_loop_) {
    retention_loop_->stop();
    retention_loop_.reset();
  }
  if (url_previewer_) {
    url_previewer_->shutdown();
  }
}

void MediaRepository::mark_recently_accessed(
    const std::optional<std::string>& server_name,
    const std::string& media_id) {
  std::lock_guard<std::mutex> lock(accessed_mutex_);
  if (server_name.has_value() && !server_name->empty()) {
    recently_accessed_remotes_.emplace(*server_name, media_id);
  } else {
    recently_accessed_locals_.insert(media_id);
  }
}

void MediaRepository::update_recently_accessed() {
  std::vector<std::string> locals;
  std::vector<std::pair<std::string, std::string>> remotes;
  {
    std::lock_guard<std::mutex> lock(accessed_mutex_);
    locals.assign(recently_accessed_locals_.begin(),
                  recently_accessed_locals_.end());
    recently_accessed_locals_.clear();

    remotes.assign(recently_accessed_remotes_.begin(),
                   recently_accessed_remotes_.end());
    recently_accessed_remotes_.clear();
  }
  if (locals.empty() && remotes.empty()) {
    return;
  }
  store_->update_cached_last_access_time(locals, remotes, clock_->time_msec());
}

std::pair<std::string, std::int64_t> MediaRepository::create_media_id(
    const pcp::types::UserID& auth_user) {
  auto span = pcp::logging::start_active_span("MediaRepository.create_media_id");
  const std::string media_id = pcp::util::random_string(24);
  const std::int64_t now = clock_->time_msec();
  store_->store_local_media_id(media_id, now, auth_user);
  return {"mxc://" + server_name_ + "/" + media_id,
          now + unused_expiration_time_};
}

std::pair<bool, std::int64_t> MediaRepository::reached_pending_media_limit(
    const pcp::types::UserID& auth_user) {
  auto span = pcp::logging::start_active_span(
      "MediaRepository.reached_pending_media_limit");
  const auto [pending, first_expiration_ts] = store_->count_pending_media(auth_user);
  return {pending >= max_pending_media_uploads_, first_expiration_ts};
}

void MediaRepository::verify_can_upload(const std::string& media_id,
                                        const pcp::types::UserID& auth_user) {
  auto span = pcp::logging::start_active_span("MediaRepository.verify_can_upload");
  const auto media = store_->get_local_media(media_id);
  if (!media.has_value()) {
    throw pcp::api::NotFoundError("Unknown media ID");
  }
  if (!media->user_id.has_value() || *media->user_id != auth_user.to_string()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Only the creator of the media ID can upload to it",
        pcp::api::Codes::FORBIDDEN);
  }
  if (media->media_length.has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::CONFLICT,
        "Media ID already has content",
        pcp::api::Codes::CANNOT_OVERWRITE_MEDIA);
  }
  const std::int64_t expired_time_ms = clock_->time_msec() - unused_expiration_time_;
  if (media->created_ts < expired_time_ms) {
    throw pcp::api::NotFoundError("Media ID has expired");
  }
}

std::string MediaRepository::create_or_update_content(
    const std::string& media_type,
    const std::optional<std::string>& upload_name,
    std::istream& content,
    std::int64_t content_length,
    const pcp::types::UserID& auth_user,
    const std::optional<std::string>& media_id_opt) {
  auto span =
      pcp::logging::start_active_span("MediaRepository.create_or_update_content");

  const bool is_new_media = !media_id_opt.has_value();
  const std::string media_id =
      is_new_media ? pcp::util::random_string(24) : *media_id_opt;

  // Проверяем лимиты объёма загружаемых медиафайлов до записи на диск.
  auto custom_limits =
      module_callbacks_->get_media_upload_limits_for_user(auth_user.to_string());
  const auto& limits =
      custom_limits.has_value() ? *custom_limits : default_media_upload_limits_;

  std::optional<std::int64_t> uploaded_media_size;
  for (const auto& limit : limits) {
    if (!uploaded_media_size.has_value() ||
        *uploaded_media_size + content_length > limit.max_bytes) {
      uploaded_media_size = store_->get_media_uploaded_size_for_user(
          auth_user.to_string(), limit.time_period_ms);
    }
    if (*uploaded_media_size + content_length > limit.max_bytes) {
      module_callbacks_->on_media_upload_limit_exceeded(
          auth_user.to_string(), limit, *uploaded_media_size, content_length);
      const std::string info_uri =
          (limit.info_uri.has_value() && !limit.info_uri->empty())
              ? *limit.info_uri
              : config_->media.media_upload_limit_fallback_info_uri;
      throw pcp::api::UserLimitExceededError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Media upload limit exceeded",
          info_uri,
          limit.can_upgrade);
    }
  }

  const FileInfo file_info(std::nullopt, media_id);
  SHA256TransparentIOReader sha256_reader(content);
  const std::string fname =
      media_storage_->store_file(sha256_reader.stream(), file_info);
  const std::string sha256 = sha256_reader.hexdigest();
  const bool should_quarantine = store_->get_is_hash_quarantined(sha256);

  repo_logger()->infof("Stored local media in file '%s'", fname.c_str());

  if (should_quarantine) {
    repo_logger()->warning(
        "Media has been automatically quarantined as it matched existing quarantined media");
  }

  const std::optional<std::string> quarantined_by =
      should_quarantine ? std::optional<std::string>("system") : std::nullopt;

  if (is_new_media) {
    store_->store_local_media(media_id, media_type, clock_->time_msec(),
                              upload_name, content_length, auth_user,
                              std::nullopt, sha256, quarantined_by);
  } else {
    store_->update_local_media(media_id, media_type, upload_name, content_length,
                               auth_user, sha256, std::nullopt, quarantined_by);
  }

  try {
    (void)generate_thumbnails(std::nullopt, media_id, media_id, media_type);
  } catch (const std::exception& e) {
    repo_logger()->infof("Failed to generate thumbnails: %s", e.what());
  }

  return "mxc://" + server_name_ + "/" + media_id;
}

std::string MediaRepository::create_content(
    const std::string& media_type,
    const std::optional<std::string>& upload_name,
    std::istream& content,
    std::int64_t content_length,
    const pcp::types::UserID& auth_user) {
  return create_or_update_content(media_type, upload_name, content,
                                  content_length, auth_user, std::nullopt);
}

void MediaRepository::create_content_async_upload(
    const std::string& server_name,
    const std::string& media_id,
    const std::string& media_type,
    const std::optional<std::string>& upload_name,
    std::istream& content,
    std::int64_t content_length,
    const pcp::types::UserID& auth_user) {
  if (server_name != server_name_) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::NOT_FOUND,
        "Non-local server name specified",
        pcp::api::Codes::NOT_FOUND);
  }

  pcp::storage::main::ScopedLock scoped_lock;
  if (lock_store_) {
    auto lock = lock_store_->try_acquire_lock(kUploadMediaLockName, media_id);
    if (!lock) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::CONFLICT,
          "Media ID cannot be overwritten",
          pcp::api::Codes::CANNOT_OVERWRITE_MEDIA);
    }
    scoped_lock = pcp::storage::main::ScopedLock(std::move(lock));
  }

  verify_can_upload(media_id, auth_user);
  (void)create_or_update_content(media_type, upload_name, content,
                                 content_length, auth_user, media_id);
}

void MediaRepository::respond_not_yet_uploaded(
    pcp::http::SynapseRequest& request) const {
  pcp::http::respond_with_json(
      request, pcp::api::HttpStatus::GATEWAY_TIMEOUT,
      pcp::api::cs_error("Media has not been uploaded yet",
                         pcp::api::Codes::NOT_YET_UPLOADED),
      /*send_cors=*/true);
}

std::optional<pcp::storage::main::RemoteMedia>
MediaRepository::get_cached_remote_media_info(const std::string& origin,
                                              const std::string& media_id) {
  return store_->get_cached_remote_media(origin, media_id);
}

std::optional<pcp::storage::main::LocalMedia>
MediaRepository::get_local_media_info(pcp::http::SynapseRequest& request,
                                      const std::string& media_id,
                                      std::int64_t max_timeout_ms,
                                      bool bypass_quarantine) {
  const std::int64_t wait_until = clock_->time_msec() + max_timeout_ms;
  while (true) {
    auto media_info = store_->get_local_media(media_id);
    if (!media_info.has_value()) {
      repo_logger()->infof("Media %s is unknown", media_id.c_str());
      respond_404(request);
      return std::nullopt;
    }

    if (media_info->quarantined_by.has_value() && !bypass_quarantine) {
      repo_logger()->infof("Media %s is quarantined", media_id.c_str());
      respond_404(request);
      return std::nullopt;
    }

    if (media_info->media_length.has_value()) {
      return media_info;
    }

    const std::int64_t now = clock_->time_msec();
    const std::int64_t expired_time_ms = now - unused_expiration_time_;
    if (media_info->created_ts < expired_time_ms) {
      repo_logger()->infof("Media %s has expired without being uploaded",
                          media_id.c_str());
      respond_404(request);
      return std::nullopt;
    }

    if (now >= wait_until) {
      break;
    }

    clock_->sleep(0.5);
  }

  repo_logger()->infof("Media %s has not yet been uploaded", media_id.c_str());
  respond_not_yet_uploaded(request);
  return std::nullopt;
}

void MediaRepository::get_local_media(pcp::http::SynapseRequest& request,
                                      const std::string& media_id,
                                      const std::optional<std::string>& name,
                                      std::int64_t max_timeout_ms,
                                      bool allow_authenticated,
                                      bool federation,
                                      bool bypass_quarantine) {
  auto media_info = get_local_media_info(request, media_id, max_timeout_ms,
                                         bypass_quarantine);
  if (!media_info.has_value()) {
    return;
  }

  if (config_->media.enable_authenticated_media && !allow_authenticated) {
    if (media_info->authenticated.value_or(false)) {
      throw pcp::api::NotFoundError();
    }
  }

  mark_recently_accessed(std::nullopt, media_id);

  if (check_for_cached_entry_and_respond(request)) {
    return;
  }

  const std::string media_type =
      (media_info->media_type.has_value() && !media_info->media_type->empty())
          ? *media_info->media_type
          : std::string("application/octet-stream");
  const std::optional<std::string> upload_name =
      (name.has_value() && !name->empty()) ? name : media_info->upload_name;
  const bool is_url_cache =
      media_info->url_cache.has_value() && !media_info->url_cache->empty();

  const FileInfo file_info(std::nullopt, media_id, is_url_cache);
  auto responder = media_storage_->fetch_media(file_info);
  if (federation) {
    respond_with_multipart_responder(clock_, request, std::move(responder),
                                     media_type, media_info->media_length,
                                     upload_name);
  } else {
    respond_with_responder(request, std::move(responder), media_type,
                           media_info->media_length, upload_name);
  }
}

void MediaRepository::get_remote_media(pcp::http::SynapseRequest& request,
                                       const std::string& server_name,
                                       const std::string& media_id,
                                       const std::optional<std::string>& name,
                                       std::int64_t max_timeout_ms,
                                       const std::string& ip_address,
                                       bool use_federation_endpoint,
                                       bool allow_authenticated,
                                       bool bypass_quarantine) {
  if (federation_domain_whitelist_.has_value() &&
      federation_domain_whitelist_->find(server_name) ==
          federation_domain_whitelist_->end()) {
    throw pcp::api::FederationDeniedError(server_name);
  }

  if (std::find(prevent_media_downloads_from_.begin(),
                prevent_media_downloads_from_.end(),
                server_name) != prevent_media_downloads_from_.end()) {
    respond_404(request);
    return;
  }

  mark_recently_accessed(server_name, media_id);

  std::shared_ptr<Responder> responder;
  pcp::storage::main::RemoteMedia media_info;
  {
    auto guard = remote_media_linearizer_.queue({server_name, media_id});
    auto [resp, info] = get_remote_media_impl(
        server_name, media_id, max_timeout_ms, *download_ratelimiter_,
        ip_address, use_federation_endpoint, allow_authenticated,
        bypass_quarantine);
    responder = std::move(resp);
    media_info = std::move(info);
  }

  if (check_for_cached_entry_and_respond(request)) {
    if (responder) {
      ScopedResponder scoped(std::move(responder));
    }
    return;
  }

  if (responder) {
    const std::optional<std::string> upload_name =
        (name.has_value() && !name->empty()) ? name : media_info.upload_name;
    respond_with_responder(request, std::move(responder), media_info.media_type,
                           media_info.media_length, upload_name);
  } else {
    respond_404(request);
  }
}

std::optional<pcp::storage::main::RemoteMedia>
MediaRepository::get_remote_media_info(const std::string& server_name,
                                       const std::string& media_id,
                                       std::int64_t max_timeout_ms,
                                       const std::string& ip_address,
                                       bool use_federation,
                                       bool allow_authenticated) {
  if (federation_domain_whitelist_.has_value() &&
      federation_domain_whitelist_->find(server_name) ==
          federation_domain_whitelist_->end()) {
    throw pcp::api::FederationDeniedError(server_name);
  }

  std::shared_ptr<Responder> responder;
  pcp::storage::main::RemoteMedia media_info;
  {
    auto guard = remote_media_linearizer_.queue({server_name, media_id});
    auto [resp, info] = get_remote_media_impl(
        server_name, media_id, max_timeout_ms, *download_ratelimiter_,
        ip_address, use_federation, allow_authenticated);
    responder = std::move(resp);
    media_info = std::move(info);
  }

  if (responder) {
    ScopedResponder scoped(std::move(responder));
  }
  return media_info;
}

void MediaRepository::get_thumbnail(pcp::http::SynapseRequest& request,
                                    const std::string& server_name,
                                    const std::string& media_id,
                                    std::int64_t width,
                                    std::int64_t height,
                                    const std::string& method,
                                    const std::string& m_type,
                                    std::int64_t max_timeout_ms,
                                    const std::string& ip_address,
                                    bool use_federation,
                                    bool allow_authenticated,
                                    bool animated) {
  if (is_mine_server_name(server_name)) {
    if (dynamic_thumbnails_) {
      thumbnail_provider_->select_or_generate_local_thumbnail(
          request, media_id, width, height, method, m_type, max_timeout_ms,
          use_federation, allow_authenticated, animated);
    } else {
      thumbnail_provider_->respond_local_thumbnail(
          request, media_id, width, height, method, m_type, max_timeout_ms,
          use_federation, allow_authenticated);
    }
    mark_recently_accessed(std::nullopt, media_id);
  } else {
    if (std::find(prevent_media_downloads_from_.begin(),
                  prevent_media_downloads_from_.end(),
                  server_name) != prevent_media_downloads_from_.end()) {
      respond_404(request);
      return;
    }

    if (dynamic_thumbnails_) {
      thumbnail_provider_->select_or_generate_remote_thumbnail(
          request, server_name, media_id, width, height, method, m_type,
          max_timeout_ms, ip_address, use_federation, allow_authenticated,
          animated);
    } else {
      thumbnail_provider_->respond_remote_thumbnail(
          request, server_name, media_id, width, height, method, m_type,
          max_timeout_ms, ip_address, use_federation, allow_authenticated);
    }
    mark_recently_accessed(server_name, media_id);
  }
}

std::pair<std::shared_ptr<Responder>, pcp::storage::main::RemoteMedia>
MediaRepository::get_remote_media_impl(
    const std::string& server_name,
    const std::string& media_id,
    std::int64_t max_timeout_ms,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address,
    bool use_federation_endpoint,
    bool allow_authenticated,
    bool bypass_quarantine) {
  auto media_info = store_->get_cached_remote_media(server_name, media_id);

  if (config_->media.enable_authenticated_media && !allow_authenticated) {
    if (!media_info.has_value() || media_info->authenticated.value_or(false)) {
      throw pcp::api::NotFoundError();
    }
  }

  if (media_info.has_value()) {
    const std::string& file_id = media_info->filesystem_id;
    const FileInfo file_info(server_name, file_id);

    if (media_info->quarantined_by.has_value() && !bypass_quarantine) {
      repo_logger()->info("Media is quarantined");
      throw pcp::api::NotFoundError();
    }

    if (media_info->media_type.empty()) {
      media_info->media_type = "application/octet-stream";
    }

    auto responder = media_storage_->fetch_media(file_info);
    if (responder) {
      return {std::move(responder), std::move(*media_info)};
    }
  }

  // Файл отсутствует в кэше — скачиваем с удалённого сервера.
  pcp::storage::main::RemoteMedia downloaded;
  try {
    if (!use_federation_endpoint) {
      downloaded = download_remote_file(server_name, media_id, max_timeout_ms,
                                        download_ratelimiter, ip_address);
    } else {
      downloaded = federation_download_remote_file(
          server_name, media_id, max_timeout_ms, download_ratelimiter,
          ip_address);
    }
  } catch (const pcp::api::SynapseError&) {
    throw;
  } catch (const pcp::storage::IntegrityError&) {
    // Другой воркер успел скачать тот же медиафайл первым.
    auto existing = store_->get_cached_remote_media(server_name, media_id);
    if (!existing.has_value()) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
                                   "Failed to fetch remote media");
    }
    downloaded = std::move(*existing);
  }

  if (downloaded.media_type.empty()) {
    downloaded.media_type = "application/octet-stream";
  }

  const std::string& file_id = downloaded.filesystem_id;
  const FileInfo file_info(server_name, file_id);

  (void)generate_thumbnails(server_name, media_id, file_id, downloaded.media_type);

  auto responder = media_storage_->fetch_media(file_info);
  return {std::move(responder), std::move(downloaded)};
}

void MediaRepository::store_remote_media_with_cleanup(
    const std::string& server_name,
    const std::string& media_id,
    const std::string& media_type,
    std::int64_t time_now_ms,
    const std::optional<std::string>& upload_name,
    std::int64_t media_length,
    const std::string& filesystem_id,
    const std::string& sha256,
    const std::string& fname) {
  try {
    store_->store_cached_remote_media(server_name, media_id, media_type,
                                      media_length, time_now_ms, upload_name,
                                      filesystem_id, sha256);
  } catch (const pcp::storage::IntegrityError&) {
    std::error_code ec;
    std::filesystem::remove(fname, ec);
    throw;
  }
}

pcp::storage::main::RemoteMedia MediaRepository::download_remote_file(
    const std::string& server_name,
    const std::string& media_id,
    std::int64_t max_timeout_ms,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address) {
  if (!federation_client_) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                 "Failed to fetch remote media");
  }

  const std::string file_id = pcp::util::random_string(24);
  const FileInfo file_info(server_name, file_id);

  std::size_t length = 0;
  pcp::http::RawHeaders headers;
  std::string media_type;
  std::optional<std::string> upload_name;
  std::int64_t time_now_ms = 0;
  std::string sha256;
  std::string fname;

  {
    auto guard = media_storage_->store_into_file(file_info);
    SHA256TransparentIOWriter sha256_writer(guard.stream());

    const std::string quoted_dest = pcp::api::url_quote(server_name, "");
    const std::string quoted_id = pcp::api::url_quote(media_id, "");
    const std::string v3_path =
        "/_matrix/media/v3/download/" + quoted_dest + "/" + quoted_id;
    const std::string r0_path =
        "/_matrix/media/r0/download/" + quoted_dest + "/" + quoted_id;

    const pcp::http::QueryParams v3_args{
        {"allow_remote", {"false"}},
        {"timeout_ms", {std::to_string(max_timeout_ms)}},
        {"allow_redirect", {"true"}},
    };
    const pcp::http::QueryParams r0_args{
        {"allow_remote", {"false"}},
        {"timeout_ms", {std::to_string(max_timeout_ms)}},
    };

    try {
      try {
        auto res = federation_client_->get_file(
            server_name, v3_path, sha256_writer.stream(), download_ratelimiter,
            ip_address, static_cast<std::size_t>(max_upload_size_), v3_args,
            /*retry_on_dns_fail=*/true, /*ignore_backoff=*/false,
            /*follow_redirects=*/true);
        length = res.length;
        headers = std::move(res.headers);
      } catch (const pcp::api::HttpResponseException& e) {
        if (!pcp::http::is_unknown_endpoint(e)) {
          throw;
        }
        repo_logger()->debugf(
            "Couldn't download media %s/%s with the v3 API, falling back to the r0 API",
            server_name.c_str(), media_id.c_str());
        auto res = federation_client_->get_file(
            server_name, r0_path, sha256_writer.stream(), download_ratelimiter,
            ip_address, static_cast<std::size_t>(max_upload_size_), r0_args,
            /*retry_on_dns_fail=*/true, /*ignore_backoff=*/false,
            /*follow_redirects=*/false);
        length = res.length;
        headers = std::move(res.headers);
      }
    } catch (const pcp::api::RequestSendFailed& e) {
      repo_logger()->warningf("Request failed fetching remote media %s/%s: %s",
                             server_name.c_str(), media_id.c_str(), e.what());
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                   "Failed to fetch remote media");
    } catch (const pcp::api::HttpResponseException& e) {
      repo_logger()->warningf("HTTP error fetching remote media %s/%s: %s",
                             server_name.c_str(), media_id.c_str(),
                             e.response.c_str());
      if (e.code == pcp::api::HttpStatus::NOT_FOUND) {
        throw e.to_synapse_error();
      }
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                   "Failed to fetch remote media");
    } catch (const pcp::api::SynapseError&) {
      repo_logger()->warningf("Failed to fetch remote media %s/%s",
                             server_name.c_str(), media_id.c_str());
      throw;
    } catch (const pcp::util::NotRetryingDestination&) {
      repo_logger()->warningf("Not retrying destination '%s'", server_name.c_str());
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                   "Failed to fetch remote media");
    } catch (const std::exception& e) {
      repo_logger()->errorf("Failed to fetch remote media %s/%s: %s",
                           server_name.c_str(), media_id.c_str(), e.what());
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                   "Failed to fetch remote media");
    }

    media_type = get_first_raw_header_ci(headers, "Content-Type")
                     .value_or("application/octet-stream");
    upload_name = get_filename_from_headers(headers);
    time_now_ms = clock_->time_msec();
    sha256_writer.flush();
    sha256 = sha256_writer.hexdigest();
    fname = guard.commit();
  }

  store_remote_media_with_cleanup(server_name, media_id, media_type, time_now_ms,
                                  upload_name, static_cast<std::int64_t>(length),
                                  file_id, sha256, fname);

  repo_logger()->infof("Stored remote media in file '%s'", fname.c_str());

  return pcp::storage::main::RemoteMedia{
      .media_origin = server_name,
      .media_id = media_id,
      .media_type = media_type,
      .media_length = static_cast<std::int64_t>(length),
      .upload_name = upload_name,
      .filesystem_id = file_id,
      .created_ts = time_now_ms,
      .last_access_ts = time_now_ms,
      .quarantined_by = std::nullopt,
      .authenticated = config_->media.enable_authenticated_media,
      .sha256 = sha256,
  };
}

pcp::storage::main::RemoteMedia MediaRepository::federation_download_remote_file(
    const std::string& server_name,
    const std::string& media_id,
    std::int64_t max_timeout_ms,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address) {
  if (!federation_client_) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                 "Failed to fetch remote media");
  }

  const std::string file_id = pcp::util::random_string(24);
  const FileInfo file_info(server_name, file_id);

  std::size_t length = 0;
  pcp::http::RawHeaders headers;
  std::string media_type;
  std::optional<std::string> upload_name;
  std::int64_t time_now_ms = 0;
  std::string sha256;
  std::string fname;

  {
    auto guard = media_storage_->store_into_file(file_info);
    SHA256TransparentIOWriter sha256_writer(guard.stream());

    const std::string quoted_dest = pcp::api::url_quote(server_name, "");
    const std::string quoted_id = pcp::api::url_quote(media_id, "");
    const std::string fed_path = "/_matrix/federation/v1/media/download/" + quoted_id;
    const std::string v3_path =
        "/_matrix/media/v3/download/" + quoted_dest + "/" + quoted_id;

    const pcp::http::QueryParams fed_args{
        {"timeout_ms", {std::to_string(max_timeout_ms)}},
    };
    const pcp::http::QueryParams v3_args{
        {"allow_remote", {"false"}},
        {"timeout_ms", {std::to_string(max_timeout_ms)}},
        {"allow_redirect", {"true"}},
    };

    try {
      try {
        auto res = federation_client_->federation_get_file(
            server_name, fed_path, sha256_writer.stream(), download_ratelimiter,
            ip_address, static_cast<std::size_t>(max_upload_size_), fed_args,
            /*retry_on_dns_fail=*/true, /*ignore_backoff=*/false);
        length = res.length;
        headers = std::move(res.headers);
      } catch (const pcp::api::HttpResponseException& e) {
        if (!pcp::http::is_unknown_endpoint(e)) {
          throw;
        }
        repo_logger()->debugf(
            "Couldn't download media %s/%s over _matrix/federation/v1/media/download, "
            "falling back to _matrix/media/v3/download path",
            server_name.c_str(), media_id.c_str());
        auto res = federation_client_->get_file(
            server_name, v3_path, sha256_writer.stream(), download_ratelimiter,
            ip_address, static_cast<std::size_t>(max_upload_size_), v3_args,
            /*retry_on_dns_fail=*/true, /*ignore_backoff=*/false,
            /*follow_redirects=*/true);
        length = res.length;
        headers = std::move(res.headers);
      }
    } catch (const pcp::api::RequestSendFailed& e) {
      repo_logger()->warningf("Request failed fetching remote media %s/%s: %s",
                             server_name.c_str(), media_id.c_str(), e.what());
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                   "Failed to fetch remote media");
    } catch (const pcp::api::HttpResponseException& e) {
      repo_logger()->warningf("HTTP error fetching remote media %s/%s: %s",
                             server_name.c_str(), media_id.c_str(),
                             e.response.c_str());
      if (e.code == pcp::api::HttpStatus::NOT_FOUND) {
        throw e.to_synapse_error();
      }
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                   "Failed to fetch remote media");
    } catch (const pcp::api::SynapseError&) {
      repo_logger()->warningf("Failed to fetch remote media %s/%s",
                             server_name.c_str(), media_id.c_str());
      throw;
    } catch (const pcp::util::NotRetryingDestination&) {
      repo_logger()->warningf("Not retrying destination '%s'", server_name.c_str());
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                   "Failed to fetch remote media");
    } catch (const std::exception& e) {
      repo_logger()->errorf("Failed to fetch remote media %s/%s: %s",
                           server_name.c_str(), media_id.c_str(), e.what());
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY,
                                   "Failed to fetch remote media");
    }

    media_type = get_first_raw_header_ci(headers, "Content-Type")
                     .value_or("application/octet-stream");
    upload_name = get_filename_from_headers(headers);
    time_now_ms = clock_->time_msec();
    sha256_writer.flush();
    sha256 = sha256_writer.hexdigest();
    fname = guard.commit();
  }

  store_remote_media_with_cleanup(server_name, media_id, media_type, time_now_ms,
                                  upload_name, static_cast<std::int64_t>(length),
                                  file_id, sha256, fname);

  repo_logger()->debugf("Stored remote media in file '%s'", fname.c_str());

  return pcp::storage::main::RemoteMedia{
      .media_origin = server_name,
      .media_id = media_id,
      .media_type = media_type,
      .media_length = static_cast<std::int64_t>(length),
      .upload_name = upload_name,
      .filesystem_id = file_id,
      .created_ts = time_now_ms,
      .last_access_ts = time_now_ms,
      .quarantined_by = std::nullopt,
      .authenticated = config_->media.enable_authenticated_media,
      .sha256 = sha256,
  };
}

std::vector<pcp::config::ThumbnailRequirement>
MediaRepository::get_thumbnail_requirements(std::string_view media_type) const {
  const std::size_t scpos = media_type.find(';');
  if (scpos != std::string_view::npos && scpos > 0) {
    media_type = media_type.substr(0, scpos);
  }
  const auto it = thumbnail_requirements_.find(std::string(media_type));
  if (it == thumbnail_requirements_.end()) {
    return {};
  }
  return it->second;
}

std::optional<std::vector<std::uint8_t>>
MediaRepository::generate_single_thumbnail(Thumbnailer& thumbnailer,
                                           std::int64_t t_width,
                                           std::int64_t t_height,
                                           std::string_view t_method,
                                           std::string_view t_type,
                                           bool animated) const {
  std::int64_t m_width = thumbnailer.width();
  std::int64_t m_height = thumbnailer.height();

  if (max_image_pixels_ > 0 && m_width > 0 &&
      m_height >= (max_image_pixels_ + m_width - 1) / m_width) {
    repo_logger()->infof("Image too large to thumbnail %lld x %lld > %lld",
                        static_cast<long long>(m_width),
                        static_cast<long long>(m_height),
                        static_cast<long long>(max_image_pixels_));
    return std::nullopt;
  }

  if (thumbnailer.transpose_method().has_value()) {
    std::tie(m_width, m_height) = thumbnailer.transpose();
  }

  if (t_method == "crop") {
    return thumbnailer.crop(t_width, t_height, t_type, animated);
  }
  if (t_method == "scale") {
    auto [scaled_w, scaled_h] = thumbnailer.aspect(t_width, t_height);
    scaled_w = std::min(m_width, scaled_w);
    scaled_h = std::min(m_height, scaled_h);
    return thumbnailer.scale(scaled_w, scaled_h, t_type, animated);
  }

  return std::nullopt;
}

std::optional<std::pair<std::string, FileInfo>>
MediaRepository::generate_local_exact_thumbnail(const std::string& media_id,
                                                std::int64_t t_width,
                                                std::int64_t t_height,
                                                const std::string& t_method,
                                                const std::string& t_type,
                                                bool url_cache,
                                                bool animated) {
  std::optional<std::vector<std::uint8_t>> t_bytes;
  {
    auto local_cache = media_storage_->ensure_media_is_in_local_cache(
        FileInfo(std::nullopt, media_id, url_cache));
    try {
      Thumbnailer thumbnailer(local_cache.path());
      t_bytes = generate_single_thumbnail(thumbnailer, t_width, t_height,
                                          t_method, t_type, animated);
    } catch (const ThumbnailError& e) {
      repo_logger()->warningf(
          "Unable to generate a thumbnail for local media %s using a method of %s "
          "and type of %s: %s",
          media_id.c_str(), t_method.c_str(), t_type.c_str(), e.what());
      return std::nullopt;
    }
  }

  if (!t_bytes.has_value() || t_bytes->empty()) {
    return std::nullopt;
  }

  FileInfo file_info(
      std::nullopt, media_id, url_cache,
      ThumbnailInfo{t_width, t_height, t_method, t_type,
                    static_cast<std::int64_t>(t_bytes->size())});
  const std::string output_path = media_storage_->store_file(*t_bytes, file_info);

  repo_logger()->infof("Stored thumbnail in file '%s'", output_path.c_str());

  std::error_code ec;
  const auto disk_size = std::filesystem::file_size(output_path, ec);
  const std::int64_t t_len =
      ec ? static_cast<std::int64_t>(t_bytes->size())
         : static_cast<std::int64_t>(disk_size);
  file_info.thumbnail->length = t_len;

  store_->store_local_thumbnail(media_id, t_width, t_height, t_type, t_method,
                                t_len);
  return std::make_pair(output_path, std::move(file_info));
}

std::optional<std::string> MediaRepository::generate_remote_exact_thumbnail(
    const std::string& server_name,
    const std::string& file_id,
    const std::string& media_id,
    std::int64_t t_width,
    std::int64_t t_height,
    const std::string& t_method,
    const std::string& t_type,
    bool animated) {
  std::optional<std::vector<std::uint8_t>> t_bytes;
  {
    auto local_cache = media_storage_->ensure_media_is_in_local_cache(
        FileInfo(server_name, file_id));
    try {
      Thumbnailer thumbnailer(local_cache.path());
      t_bytes = generate_single_thumbnail(thumbnailer, t_width, t_height,
                                          t_method, t_type, animated);
    } catch (const ThumbnailError& e) {
      repo_logger()->warningf(
          "Unable to generate a thumbnail for remote media %s from %s using a method "
          "of %s and type of %s: %s",
          media_id.c_str(), server_name.c_str(), t_method.c_str(), t_type.c_str(),
          e.what());
      return std::nullopt;
    }
  }

  if (!t_bytes.has_value() || t_bytes->empty()) {
    return std::nullopt;
  }

  const FileInfo file_info(
      server_name, file_id, false,
      ThumbnailInfo{t_width, t_height, t_method, t_type,
                    static_cast<std::int64_t>(t_bytes->size())});
  const std::string output_path = media_storage_->store_file(*t_bytes, file_info);

  repo_logger()->infof("Stored thumbnail in file '%s'", output_path.c_str());

  std::error_code ec;
  const auto disk_size = std::filesystem::file_size(output_path, ec);
  const std::int64_t t_len =
      ec ? static_cast<std::int64_t>(t_bytes->size())
         : static_cast<std::int64_t>(disk_size);

  store_->store_remote_media_thumbnail(server_name, media_id, file_id, t_width,
                                       t_height, t_type, t_method, t_len);
  return output_path;
}

std::optional<ImageDimensions> MediaRepository::generate_thumbnails(
    const std::optional<std::string>& server_name,
    const std::string& media_id,
    const std::string& file_id,
    const std::string& media_type,
    bool url_cache) {
  auto span = pcp::logging::start_active_span("MediaRepository.generate_thumbnails");
  const auto requirements = get_thumbnail_requirements(media_type);
  if (requirements.empty()) {
    return std::nullopt;
  }

  std::int64_t m_width = 0;
  std::int64_t m_height = 0;

  auto local_cache = media_storage_->ensure_media_is_in_local_cache(
      FileInfo(server_name, file_id, url_cache));

  std::unique_ptr<Thumbnailer> thumbnailer;
  try {
    thumbnailer = std::make_unique<Thumbnailer>(local_cache.path());
  } catch (const ThumbnailError& e) {
    repo_logger()->warningf(
        "Unable to generate thumbnails for media %s from %s of type %s: %s",
        media_id.c_str(),
        server_name.has_value() ? server_name->c_str() : "local",
        media_type.c_str(), e.what());
    return std::nullopt;
  }

  m_width = thumbnailer->width();
  m_height = thumbnailer->height();

  if (max_image_pixels_ > 0 && m_width > 0 &&
      m_height >= (max_image_pixels_ + m_width - 1) / m_width) {
    repo_logger()->infof("Image too large to thumbnail %lld x %lld > %lld",
                        static_cast<long long>(m_width),
                        static_cast<long long>(m_height),
                        static_cast<long long>(max_image_pixels_));
    return std::nullopt;
  }

  if (thumbnailer->transpose_method().has_value()) {
    std::tie(m_width, m_height) = thumbnailer->transpose();
  }

  // Прозрачные изображения нельзя сжимать в JPEG без потери альфа-канала.
  const bool needs_alpha = thumbnailer->has_transparency();

  // Дедупликация размеров: если scale совпадает по размерам с crop, оставляем scale.
  using ThumbKey = std::tuple<std::int64_t, std::int64_t, std::string>;
  std::map<ThumbKey, std::string> thumbnails;
  for (const auto& req : requirements) {
    std::string t_type = req.media_type;
    if (needs_alpha && t_type == "image/jpeg") {
      t_type = "image/png";
    }
    if (req.method == "crop") {
      thumbnails.try_emplace(ThumbKey{req.width, req.height, t_type}, req.method);
    } else if (req.method == "scale") {
      auto [t_w, t_h] = thumbnailer->aspect(req.width, req.height);
      t_w = std::min(m_width, t_w);
      t_h = std::min(m_height, t_h);
      thumbnails[ThumbKey{t_w, t_h, t_type}] = req.method;
    }
  }

  std::set<std::tuple<std::int64_t, std::int64_t, std::string>> animated_done;
  for (const auto& [key, t_method] : thumbnails) {
    const auto& [t_width, t_height, t_type] = key;
    std::vector<std::uint8_t> t_bytes;
    if (t_method == "crop") {
      t_bytes = thumbnailer->crop(t_width, t_height, t_type, /*animated=*/false);
    } else if (t_method == "scale") {
      t_bytes = thumbnailer->scale(t_width, t_height, t_type, /*animated=*/false);
    } else {
      repo_logger()->errorf("Unrecognized method: '%s'", t_method.c_str());
      continue;
    }

    if (!t_bytes.empty()) {
      store_thumbnail(server_name, media_id, file_id, url_cache, t_width,
                      t_height, t_method, t_type, t_bytes);
    }

    // Для анимированных исходников генерируем и кэшируем анимированный WebP.
    const auto anim_key = std::make_tuple(t_width, t_height, t_method);
    if (thumbnailer->is_animated() &&
        animated_done.find(anim_key) == animated_done.end()) {
      animated_done.insert(anim_key);
      const std::string anim_type(ANIMATED_THUMBNAIL_TYPE);
      std::vector<std::uint8_t> a_bytes =
          (t_method == "crop")
              ? thumbnailer->crop(t_width, t_height, anim_type, /*animated=*/true)
              : thumbnailer->scale(t_width, t_height, anim_type, /*animated=*/true);
      if (!a_bytes.empty()) {
        store_thumbnail(server_name, media_id, file_id, url_cache, t_width,
                        t_height, t_method, anim_type, a_bytes);
      }
    }
  }

  return ImageDimensions{m_width, m_height};
}

void MediaRepository::store_thumbnail(
    const std::optional<std::string>& server_name,
    const std::string& media_id,
    const std::string& file_id,
    bool url_cache,
    std::int64_t t_width,
    std::int64_t t_height,
    const std::string& t_method,
    const std::string& t_type,
    std::span<const std::uint8_t> t_bytes) {
  const FileInfo file_info(
      server_name, file_id, url_cache,
      ThumbnailInfo{t_width, t_height, t_method, t_type,
                    static_cast<std::int64_t>(t_bytes.size())});

  auto guard = media_storage_->store_into_file(file_info);
  guard.stream().write(reinterpret_cast<const char*>(t_bytes.data()),
                       static_cast<std::streamsize>(t_bytes.size()));
  const std::string fname = guard.commit();

  std::error_code ec;
  const auto disk_size = std::filesystem::file_size(fname, ec);
  const std::int64_t t_len =
      ec ? static_cast<std::int64_t>(t_bytes.size())
         : static_cast<std::int64_t>(disk_size);

  if (server_name.has_value() && !server_name->empty()) {
    try {
      store_->store_remote_media_thumbnail(*server_name, media_id, file_id,
                                           t_width, t_height, t_type, t_method,
                                           t_len);
    } catch (const std::exception&) {
      const auto exists = store_->get_remote_media_thumbnail(
          *server_name, media_id, t_width, t_height, t_type);
      if (!exists.has_value()) {
        guard.rollback();
        throw;
      }
    }
  } else {
    store_->store_local_thumbnail(media_id, t_width, t_height, t_type, t_method,
                                  t_len);
  }
}

void MediaRepository::apply_media_retention_rules() {
  if (media_retention_remote_media_lifetime_ms_.has_value()) {
    const std::int64_t threshold_ms =
        clock_->time_msec() - *media_retention_remote_media_lifetime_ms_;
    repo_logger()->infof("Purging remote media last accessed before %lld",
                        static_cast<long long>(threshold_ms));
    (void)delete_old_remote_media(threshold_ms);
  }

  if (media_retention_local_media_lifetime_ms_.has_value()) {
    const std::int64_t threshold_ms =
        clock_->time_msec() - *media_retention_local_media_lifetime_ms_;
    repo_logger()->infof("Purging local media last accessed before %lld",
                        static_cast<long long>(threshold_ms));
    (void)delete_old_local_media(threshold_ms, /*size_gt=*/0,
                                 /*keep_profiles=*/true,
                                 /*delete_quarantined_media=*/false,
                                 /*delete_protected_media=*/false);
  }
}

pcp::Json MediaRepository::delete_old_remote_media(std::int64_t before_ts) {
  const auto old_media =
      store_->get_remote_media_ids(before_ts, /*include_quarantined_media=*/false);

  std::int64_t deleted = 0;
  for (const auto& [origin, media_id, file_id] : old_media) {
    repo_logger()->infof("Deleting remote media: (%s, %s)",
                        origin.c_str(), media_id.c_str());

    auto guard = remote_media_linearizer_.queue({origin, media_id});
    const std::string full_path = filepaths_.remote_media_filepath(origin, file_id);
    std::error_code ec;
    std::filesystem::remove(full_path, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) {
      repo_logger()->warningf("Failed to remove file: '%s': %s",
                             full_path.c_str(), ec.message().c_str());
      continue;
    }

    const std::string thumb_dir =
        filepaths_.remote_media_thumbnail_dir(origin, file_id);
    ec.clear();
    std::filesystem::remove_all(thumb_dir, ec);

    store_->delete_remote_media(origin, media_id);
    ++deleted;
  }

  return pcp::Json{{"deleted", deleted}};
}

pcp::Json MediaRepository::purge_media_cache(std::int64_t before_ts) {
  return delete_old_remote_media(before_ts);
}

std::pair<std::vector<std::string>, std::size_t>
MediaRepository::delete_local_media_ids(
    const std::vector<std::string>& media_ids) {
  return remove_local_media_from_disk(media_ids);
}

std::pair<std::vector<std::string>, std::size_t>
MediaRepository::delete_old_local_media(std::int64_t before_ts,
                                        std::int64_t size_gt,
                                        bool keep_profiles,
                                        bool delete_quarantined_media,
                                        bool delete_protected_media) {
  const auto old_media = store_->get_local_media_ids(
      before_ts, size_gt, keep_profiles, delete_quarantined_media,
      delete_protected_media);
  return remove_local_media_from_disk(old_media);
}

std::pair<std::vector<std::string>, std::size_t>
MediaRepository::remove_local_media_from_disk(
    const std::vector<std::string>& media_ids) {
  std::vector<std::string> removed_media;
  for (const auto& media_id : media_ids) {
    repo_logger()->infof("Deleting media with ID '%s'", media_id.c_str());
    const std::string full_path = filepaths_.local_media_filepath(media_id);
    std::error_code ec;
    std::filesystem::remove(full_path, ec);
    if (ec && ec != std::errc::no_such_file_or_directory) {
      repo_logger()->warningf("Failed to remove file: '%s': %s",
                             full_path.c_str(), ec.message().c_str());
      continue;
    }

    const std::string thumb_dir = filepaths_.local_media_thumbnail_dir(media_id);
    ec.clear();
    std::filesystem::remove_all(thumb_dir, ec);

    store_->delete_remote_media(server_name_, media_id);
    store_->delete_url_cache({media_id});
    store_->delete_url_cache_media({media_id});

    removed_media.push_back(media_id);
  }
  const std::size_t count = removed_media.size();
  return {std::move(removed_media), count};
}

std::int64_t MediaRepository::quarantine_media(
    const std::string& server_name,
    const std::string& media_id,
    const std::optional<std::string>& quarantined_by) {
  if (!room_store_) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "RoomStore is not configured for media quarantine operations");
  }
  return room_store_->quarantine_media_by_id(server_name, media_id,
                                             quarantined_by);
}

std::int64_t MediaRepository::quarantine_media_in_room(
    const std::string& room_id, const std::string& quarantined_by) {
  if (!room_store_) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "RoomStore is not configured for media quarantine operations");
  }
  return room_store_->quarantine_media_ids_in_room(room_id, quarantined_by);
}

std::int64_t MediaRepository::quarantine_media_by_user(
    const std::string& user_id, const std::string& quarantined_by) {
  if (!room_store_) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "RoomStore is not configured for media quarantine operations");
  }
  return room_store_->quarantine_media_ids_by_user(user_id, quarantined_by);
}

void MediaRepository::mark_local_media_as_safe(const std::string& media_id,
                                               bool safe) {
  store_->mark_local_media_as_safe(media_id, safe);
}

// ============================================================================
// Часть 5: REST-сервлеты и MediaRepositoryResource (synapse/rest/media/*)
// ============================================================================

namespace {

pcp::api::AuthRequester require_authenticated_user(
    const MediaRepository& media_repo,
    const pcp::http::SynapseRequest& request) {
  auto* auth = media_repo.auth();
  if (auth == nullptr) {
    throw pcp::api::MissingClientTokenError(
        "Authentication provider is not configured");
  }
  auto auth_req = request.to_auth_http_request();
  return auth->get_user_by_req(auth_req);
}

}  // namespace

BaseUploadServlet::BaseUploadServlet(MediaRepository& media_repo)
    : media_repo_(&media_repo) {}

pcp::api::AuthRequester BaseUploadServlet::authenticate(
    const pcp::http::SynapseRequest& request) const {
  return require_authenticated_user(*media_repo_, request);
}

BaseUploadServlet::UploadMetadata BaseUploadServlet::get_file_metadata(
    const pcp::http::SynapseRequest& request,
    const std::string& user_id) const {
  const auto raw_content_length = request.get_header("Content-Length");
  if (!raw_content_length.has_value()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Request must specify a Content-Length");
  }

  std::int64_t content_length = 0;
  const std::string trimmed_cl = trim_whitespace(*raw_content_length);
  const auto [ptr, ec] = std::from_chars(
      trimmed_cl.data(), trimmed_cl.data() + trimmed_cl.size(), content_length);
  if (ec != std::errc{} || ptr != trimmed_cl.data() + trimmed_cl.size() ||
      content_length < 0) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Content-Length value is invalid");
  }

  if (content_length > media_repo_->max_upload_size()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::PAYLOAD_TOO_LARGE,
                                 "Upload request body is too large",
                                 pcp::api::Codes::TOO_LARGE);
  }

  if (!media_repo_->module_callbacks()->is_user_allowed_to_upload_media_of_size(
          user_id, content_length)) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::PAYLOAD_TOO_LARGE,
                                 "Upload request body is too large",
                                 pcp::api::Codes::TOO_LARGE);
  }

  std::optional<std::string> upload_name;
  const auto raw_filename = pcp::http::parse_bytes(request, "filename");
  if (raw_filename.has_value() && !raw_filename->empty()) {
    std::string candidate(reinterpret_cast<const char*>(raw_filename->data()),
                          raw_filename->size());
    if (!pcp::util::is_valid_utf8(candidate)) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                   "Invalid UTF-8 filename parameter");
    }
    upload_name = std::move(candidate);
  }

  const std::string media_type =
      request.get_header("Content-Type").value_or("application/octet-stream");

  return UploadMetadata{content_length, std::move(upload_name), media_type};
}

// --- UploadServlet ---

UploadServlet::UploadServlet(MediaRepository& media_repo)
    : BaseUploadServlet(media_repo) {
  PATTERN = {pcp::http::CompiledRoutePattern("/_matrix/media/(r0|v3|v1)/upload$")};
}

pcp::http::ServletResult UploadServlet::on_POST(pcp::http::SynapseRequest& request) {
  const auto requester = authenticate(request);
  const auto user = pcp::types::UserID::from_string(requester.user_id);
  const auto meta = get_file_metadata(request, requester.user_id);

  std::string body_str(reinterpret_cast<const char*>(request.body.data()),
                       request.body.size());
  std::istringstream content_stream(body_str, std::ios::binary);

  std::string content_uri;
  try {
    content_uri = media_repo_->create_or_update_content(
        meta.media_type, meta.upload_name, content_stream, meta.content_length,
        user);
  } catch (const SpamMediaException&) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST, "Bad content");
  }

  rest_media_logger()->infof("Uploaded content with URI '%s'", content_uri.c_str());
  pcp::http::respond_with_json(
      request, pcp::api::HttpStatus::OK,
      pcp::Json{{"content_uri", content_uri}}, /*send_cors=*/true);
  return std::nullopt;
}

// --- AsyncUploadServlet ---

AsyncUploadServlet::AsyncUploadServlet(MediaRepository& media_repo)
    : BaseUploadServlet(media_repo) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      "/_matrix/media/v3/upload/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$")};
}

pcp::http::ServletResult AsyncUploadServlet::on_PUT(
    pcp::http::SynapseRequest& request) {
  const auto requester = authenticate(request);
  const auto user = pcp::types::UserID::from_string(requester.user_id);

  const std::string server_name = request.path_captures.count("server_name")
                                      ? request.path_captures.at("server_name")
                                      : "";
  const std::string media_id = request.path_captures.count("media_id")
                                   ? request.path_captures.at("media_id")
                                   : "";

  if (server_name != media_repo_->server_name()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::NOT_FOUND,
                                 "Non-local server name specified",
                                 pcp::api::Codes::NOT_FOUND);
  }

  pcp::storage::main::ScopedLock scoped_lock;
  if (auto lock_store = media_repo_->lock_store()) {
    auto lock = lock_store->try_acquire_lock(kUploadMediaLockName, media_id);
    if (!lock) {
      throw pcp::api::SynapseError(pcp::api::HttpStatus::CONFLICT,
                                   "Media ID cannot be overwritten",
                                   pcp::api::Codes::CANNOT_OVERWRITE_MEDIA);
    }
    scoped_lock = pcp::storage::main::ScopedLock(std::move(lock));
  }

  media_repo_->verify_can_upload(media_id, user);
  const auto meta = get_file_metadata(request, requester.user_id);

  std::string body_str(reinterpret_cast<const char*>(request.body.data()),
                       request.body.size());
  std::istringstream content_stream(body_str, std::ios::binary);

  try {
    (void)media_repo_->create_or_update_content(
        meta.media_type, meta.upload_name, content_stream, meta.content_length,
        user, media_id);
  } catch (const SpamMediaException&) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST, "Bad content");
  }

  rest_media_logger()->infof("Uploaded content for media ID '%s'", media_id.c_str());
  pcp::http::respond_with_json(request, pcp::api::HttpStatus::OK,
                               pcp::Json::object(), /*send_cors=*/true);
  return std::nullopt;
}

// --- CreateResource ---

CreateResource::CreateResource(MediaRepository& media_repo)
    : media_repo_(&media_repo),
      create_media_rate_limiter_(std::make_unique<pcp::api::Ratelimiter>(
          media_repo.ratelimit_store(),
          media_repo.clock(),
          media_repo.config().ratelimiting.rc_media_create)) {
  PATTERN = {pcp::http::CompiledRoutePattern("/_matrix/media/v1/create$")};
}

pcp::http::ServletResult CreateResource::on_POST(pcp::http::SynapseRequest& request) {
  const auto requester = require_authenticated_user(*media_repo_, request);
  const auto user = pcp::types::UserID::from_string(requester.user_id);

  const pcp::api::RatelimitRequester rl_req{
      requester.user_id,
      requester.effective_authenticated_entity(),
      requester.app_service_id,
  };
  create_media_rate_limiter_->ratelimit(rl_req);

  bool check_pending_limit = true;
  if (requester.app_service_id.has_value() &&
      media_repo_->ratelimit_store() != nullptr) {
    const auto as = media_repo_->ratelimit_store()->get_app_service_by_id(
        *requester.app_service_id);
    if (as.has_value() && !as->is_rate_limited()) {
      check_pending_limit = false;
    }
  }

  if (check_pending_limit) {
    const auto [reached_limit, first_expiration_ts] =
        media_repo_->reached_pending_media_limit(user);
    if (reached_limit) {
      throw pcp::api::LimitExceededError(
          "max_pending_media_uploads",
          pcp::api::HttpStatus::TOO_MANY_REQUESTS,
          first_expiration_ts - media_repo_->clock().time_msec());
    }
  }

  const auto [content_uri, unused_expires_at] = media_repo_->create_media_id(user);
  rest_media_logger()->infof(
      "Created Media URI '%s' that if unused will expire at %lld",
      content_uri.c_str(), static_cast<long long>(unused_expires_at));

  pcp::http::respond_with_json(
      request, pcp::api::HttpStatus::OK,
      pcp::Json{
          {"content_uri", content_uri},
          {"unused_expires_at", unused_expires_at},
      },
      /*send_cors=*/true);
  return std::nullopt;
}

// --- DownloadResource ---

DownloadResource::DownloadResource(MediaRepository& media_repo)
    : media_repo_(&media_repo) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      "/_matrix/media/(r0|v3|v1)/download/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)"
      "(/(?P<file_name>[^/]*))?$")};
}

pcp::http::ServletResult DownloadResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string server_name = request.path_captures.count("server_name")
                                      ? request.path_captures.at("server_name")
                                      : "";
  const std::string media_id = request.path_captures.count("media_id")
                                   ? request.path_captures.at("media_id")
                                   : "";
  std::optional<std::string> file_name;
  if (const auto it = request.path_captures.find("file_name");
      it != request.path_captures.end() && !it->second.empty()) {
    file_name = it->second;
  }

  (void)pcp::util::parse_and_validate_server_name(server_name);

  pcp::http::set_cors_headers(request);
  pcp::http::set_corp_headers(request);
  request.set_response_header(
      "Content-Security-Policy",
      "sandbox;"
      " default-src 'none';"
      " script-src 'none';"
      " plugin-types application/pdf;"
      " style-src 'unsafe-inline';"
      " media-src 'self';"
      " object-src 'self';");
  request.set_response_header("X-Content-Security-Policy", "sandbox;");
  request.set_response_header("Referrer-Policy", "no-referrer");

  std::int64_t max_timeout_ms =
      pcp::http::parse_integer_or(request, "timeout_ms", DEFAULT_MAX_TIMEOUT_MS);
  max_timeout_ms = std::min(max_timeout_ms, MAXIMUM_ALLOWED_MAX_TIMEOUT_MS);

  if (media_repo_->is_mine_server_name(server_name)) {
    media_repo_->get_local_media(request, media_id, file_name, max_timeout_ms,
                                 /*allow_authenticated=*/false);
  } else {
    const bool allow_remote =
        pcp::http::parse_boolean_or(request, "allow_remote", true);
    if (!allow_remote) {
      rest_media_logger()->infof(
          "Rejecting request for remote media %s/%s due to allow_remote",
          server_name.c_str(), media_id.c_str());
      respond_404(request);
      return std::nullopt;
    }

    const std::string ip_address = request.get_client_ip();
    media_repo_->get_remote_media(request, server_name, media_id, file_name,
                                  max_timeout_ms, ip_address,
                                  /*use_federation_endpoint=*/false,
                                  /*allow_authenticated=*/false);
  }
  return std::nullopt;
}

// --- ThumbnailResource ---

ThumbnailResource::ThumbnailResource(MediaRepository& media_repo)
    : media_repo_(&media_repo) {
  PATTERN = {pcp::http::CompiledRoutePattern(
      "/_matrix/media/(r0|v3|v1)/thumbnail/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$")};
}

pcp::http::ServletResult ThumbnailResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const std::string server_name = request.path_captures.count("server_name")
                                      ? request.path_captures.at("server_name")
                                      : "";
  const std::string media_id = request.path_captures.count("media_id")
                                   ? request.path_captures.at("media_id")
                                   : "";

  (void)pcp::util::parse_and_validate_server_name(server_name);

  pcp::http::set_cors_headers(request);
  pcp::http::set_corp_headers(request);

  const std::int64_t width = pcp::http::parse_integer_required(request, "width");
  const std::int64_t height = pcp::http::parse_integer_required(request, "height");
  const std::string method = pcp::http::parse_string_or(request, "method", "scale");
  const bool animated = pcp::http::parse_boolean_or(request, "animated", false);
  const std::string m_type =
      animated ? std::string(ANIMATED_THUMBNAIL_TYPE) : std::string("image/png");

  std::int64_t max_timeout_ms =
      pcp::http::parse_integer_or(request, "timeout_ms", DEFAULT_MAX_TIMEOUT_MS);
  max_timeout_ms = std::min(max_timeout_ms, MAXIMUM_ALLOWED_MAX_TIMEOUT_MS);

  media_repo_->get_thumbnail(request, server_name, media_id, width, height,
                             method, m_type, max_timeout_ms,
                             request.get_client_ip(),
                             /*use_federation=*/false,
                             /*allow_authenticated=*/false,
                             animated);
  return std::nullopt;
}

// --- PreviewUrlResource ---

PreviewUrlResource::PreviewUrlResource(MediaRepository& media_repo)
    : media_repo_(&media_repo) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("/_matrix/media/(r0|v3|v1)/preview_url$")};
}

pcp::http::ServletResult PreviewUrlResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester = require_authenticated_user(*media_repo_, request);
  auto* previewer = media_repo_->url_previewer();
  if (previewer == nullptr) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::FORBIDDEN,
                                 "URL Previews are disabled",
                                 pcp::api::Codes::FORBIDDEN);
  }
  const std::string url =
      pcp::http::parse_string_required(request, "url", std::nullopt, "utf-8");
  const std::int64_t ts =
      pcp::http::parse_integer_or(request, "ts", media_repo_->clock().time_msec());
  const auto user = pcp::types::UserID::from_string(requester.user_id);

  const std::string og_json = previewer->preview(url, user, ts);
  pcp::http::respond_with_json_bytes(request, pcp::api::HttpStatus::OK,
                                     og_json, /*send_cors=*/true);
  return std::nullopt;
}

// --- MediaConfigResource ---

MediaConfigResource::MediaConfigResource(MediaRepository& media_repo)
    : media_repo_(&media_repo),
      limits_dict_(pcp::Json{{"m.upload.size", media_repo.max_upload_size()}}) {
  PATTERN = {
      pcp::http::CompiledRoutePattern("/_matrix/media/(r0|v3|v1)/config$")};
}

pcp::http::ServletResult MediaConfigResource::on_GET(
    pcp::http::SynapseRequest& request) {
  const auto requester = require_authenticated_user(*media_repo_, request);
  const auto user_specific =
      media_repo_->module_callbacks()->get_media_config_for_user(
          requester.user_id);
  const pcp::Json& response =
      (user_specific.has_value() && !user_specific->empty()) ? *user_specific
                                                             : limits_dict_;
  pcp::http::respond_with_json(request, pcp::api::HttpStatus::OK, response,
                               /*send_cors=*/true);
  return std::nullopt;
}

// --- MediaRepositoryResource ---

MediaRepositoryResource::MediaRepositoryResource(MediaRepository& media_repo)
    : pcp::http::JsonResource(&media_repo.clock(),
                              &media_repo.config(),
                              /*canonical_json=*/false),
      media_repo_(&media_repo) {
  if (!media_repo.config().media.can_load_media_repo) {
    throw pcp::config::ConfigError("Synapse is not configured to use a media repo.");
  }
  register_servlets(*this, media_repo);
}

void MediaRepositoryResource::register_servlets(
    pcp::http::HttpServer& http_server, MediaRepository& media_repo) {
  std::make_shared<CreateResource>(media_repo)->register_servlet(http_server);
  std::make_shared<UploadServlet>(media_repo)->register_servlet(http_server);
  std::make_shared<AsyncUploadServlet>(media_repo)->register_servlet(http_server);
  std::make_shared<DownloadResource>(media_repo)->register_servlet(http_server);
  std::make_shared<ThumbnailResource>(media_repo)->register_servlet(http_server);
  std::make_shared<PreviewUrlResource>(media_repo)->register_servlet(http_server);
  std::make_shared<MediaConfigResource>(media_repo)->register_servlet(http_server);
}

}  // namespace pcp::media
