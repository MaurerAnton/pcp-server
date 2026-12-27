#include "pcp/util/stringutils.hpp"

#include <arpa/inet.h>
#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <charconv>
#include <limits>
#include <random>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace pcp::util {

namespace {

constexpr std::string_view kB64StdAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

constexpr std::string_view kB64UrlAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

constexpr std::array<std::int8_t, 256> make_b64_decode_table(bool urlsafe) noexcept {
  std::array<std::int8_t, 256> table{};
  for (auto& entry : table) {
    entry = -1;
  }
  for (int i = 0; i < 26; ++i) {
    table[static_cast<std::size_t>('A' + i)] = static_cast<std::int8_t>(i);
    table[static_cast<std::size_t>('a' + i)] = static_cast<std::int8_t>(26 + i);
  }
  for (int i = 0; i < 10; ++i) {
    table[static_cast<std::size_t>('0' + i)] = static_cast<std::int8_t>(52 + i);
  }
  if (urlsafe) {
    table[static_cast<std::size_t>('-')] = 62;
    table[static_cast<std::size_t>('_')] = 63;
  } else {
    table[static_cast<std::size_t>('+')] = 62;
    table[static_cast<std::size_t>('/')] = 63;
  }
  return table;
}

constexpr auto kB64StdDecodeTable = make_b64_decode_table(false);
constexpr auto kB64UrlDecodeTable = make_b64_decode_table(true);

// Вспомогательная функция генерации криптографически стойкой строки из заданного алфавита
// с использованием rejection sampling для полного исключения modulo bias.
std::string random_string_from_alphabet(std::size_t length, std::string_view alphabet) {
  if (length == 0) {
    return {};
  }
  const std::size_t alphabet_len = alphabet.size();
  // Наибольшее кратное alphabet_len, не превышающее 256.
  const std::size_t limit = (256u / alphabet_len) * alphabet_len;

  std::string result;
  result.reserve(length);
  std::array<std::uint8_t, 256> buf{};

  while (result.size() < length) {
    const std::size_t need = std::min(length - result.size(), buf.size());
    // Запрашиваем небольшой запас байтов для снижения числа вызовов RAND_bytes.
    const std::size_t chunk = std::min(buf.size(), std::max<std::size_t>(need + need / 4 + 8, 32));
    if (RAND_bytes(buf.data(), static_cast<int>(chunk)) != 1) {
      throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
    for (std::size_t i = 0; i < chunk && result.size() < length; ++i) {
      if (buf[i] < limit) {
        result.push_back(alphabet[buf[i] % alphabet_len]);
      }
    }
  }
  return result;
}

// Проверяет, соответствует ли строка доменному имени/IPv4 по VALID_HOST_REGEX:
// \A[0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*\Z
bool matches_valid_host_regex(std::string_view host) noexcept {
  if (host.empty()) {
    return false;
  }
  bool in_label = false;
  for (const char ch : host) {
    const bool is_label_char =
        (ch >= '0' && ch <= '9') ||
        (ch >= 'a' && ch <= 'z') ||
        (ch >= 'A' && ch <= 'Z') ||
        ch == '-';
    if (is_label_char) {
      in_label = true;
    } else if (ch == '.') {
      if (!in_label) {
        // Пустая метка (начало с '.' или двойная '..').
        return false;
      }
      in_label = false;
    } else {
      return false;
    }
  }
  // Запрещаем завершающую точку (пустую последнюю метку).
  return in_label;
}

// Экранирует литерал для регулярного выражения ECMAScript.
void append_regex_escaped(std::string_view literal, std::string& out) {
  for (const char ch : literal) {
    switch (ch) {
      case '^':
      case '$':
      case '\\':
      case '.':
      case '*':
      case '+':
      case '?':
      case '(':
      case ')':
      case '[':
      case ']':
      case '{':
      case '}':
      case '|':
        out.push_back('\\');
        out.push_back(ch);
        break;
      default:
        out.push_back(ch);
        break;
    }
  }
}

// Приводит ASCII-буквы к нижнему регистру.
std::string ascii_to_lower(std::string_view s) {
  std::string out(s);
  for (char& ch : out) {
    if (ch >= 'A' && ch <= 'Z') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
  }
  return out;
}

std::string b64encode_impl(
    const std::uint8_t* data, std::size_t len, std::string_view alphabet) {
  if (len == 0) {
    return {};
  }
  std::string out;
  out.reserve((len * 4 + 2) / 3);

  std::size_t i = 0;
  while (i + 3 <= len) {
    const std::uint32_t triple =
        (static_cast<std::uint32_t>(data[i]) << 16) |
        (static_cast<std::uint32_t>(data[i + 1]) << 8) |
        static_cast<std::uint32_t>(data[i + 2]);
    out.push_back(alphabet[(triple >> 18) & 0x3Fu]);
    out.push_back(alphabet[(triple >> 12) & 0x3Fu]);
    out.push_back(alphabet[(triple >> 6) & 0x3Fu]);
    out.push_back(alphabet[triple & 0x3Fu]);
    i += 3;
  }

  const std::size_t rem = len - i;
  if (rem == 1) {
    const std::uint32_t b0 = data[i];
    out.push_back(alphabet[(b0 >> 2) & 0x3Fu]);
    out.push_back(alphabet[(b0 & 0x03u) << 4]);
  } else if (rem == 2) {
    const std::uint32_t b0 = data[i];
    const std::uint32_t b1 = data[i + 1];
    out.push_back(alphabet[(b0 >> 2) & 0x3Fu]);
    out.push_back(alphabet[((b0 & 0x03u) << 4) | ((b1 >> 4) & 0x0Fu)]);
    out.push_back(alphabet[(b1 & 0x0Fu) << 2]);
  }

  return out;
}

std::vector<std::uint8_t> b64decode_impl(
    std::string_view encoded, const std::array<std::int8_t, 256>& table) {
  if (encoded.empty()) {
    return {};
  }

  // Допускаем корректное завершающее выравнивание '=' (только если длина кратна 4).
  std::size_t effective_len = encoded.size();
  if (encoded.back() == '=') {
    if (encoded.size() % 4 != 0) {
      throw std::invalid_argument("Invalid base64 padding length");
    }
    effective_len -= 1;
    if (effective_len > 0 && encoded[effective_len - 1] == '=') {
      effective_len -= 1;
    }
    // Более двух '=' подряд недопустимо.
    if (effective_len > 0 && encoded[effective_len - 1] == '=') {
      throw std::invalid_argument("Invalid base64 padding");
    }
  }

  const std::size_t rem = effective_len % 4;
  if (rem == 1) {
    throw std::invalid_argument("Invalid base64 length");
  }

  std::vector<std::uint8_t> out;
  out.reserve((effective_len / 4) * 3 + (rem > 0 ? rem - 1 : 0));

  std::size_t i = 0;
  while (i + 4 <= effective_len) {
    const std::int8_t v0 = table[static_cast<std::uint8_t>(encoded[i])];
    const std::int8_t v1 = table[static_cast<std::uint8_t>(encoded[i + 1])];
    const std::int8_t v2 = table[static_cast<std::uint8_t>(encoded[i + 2])];
    const std::int8_t v3 = table[static_cast<std::uint8_t>(encoded[i + 3])];
    if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0) {
      throw std::invalid_argument("Invalid base64 character");
    }
    const std::uint32_t triple =
        (static_cast<std::uint32_t>(v0) << 18) |
        (static_cast<std::uint32_t>(v1) << 12) |
        (static_cast<std::uint32_t>(v2) << 6) |
        static_cast<std::uint32_t>(v3);
    out.push_back(static_cast<std::uint8_t>((triple >> 16) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>((triple >> 8) & 0xFFu));
    out.push_back(static_cast<std::uint8_t>(triple & 0xFFu));
    i += 4;
  }

  if (rem == 2) {
    const std::int8_t v0 = table[static_cast<std::uint8_t>(encoded[i])];
    const std::int8_t v1 = table[static_cast<std::uint8_t>(encoded[i + 1])];
    if (v0 < 0 || v1 < 0) {
      throw std::invalid_argument("Invalid base64 character");
    }
    out.push_back(static_cast<std::uint8_t>(
        (static_cast<std::uint32_t>(v0) << 2) | (static_cast<std::uint32_t>(v1) >> 4)));
  } else if (rem == 3) {
    const std::int8_t v0 = table[static_cast<std::uint8_t>(encoded[i])];
    const std::int8_t v1 = table[static_cast<std::uint8_t>(encoded[i + 1])];
    const std::int8_t v2 = table[static_cast<std::uint8_t>(encoded[i + 2])];
    if (v0 < 0 || v1 < 0 || v2 < 0) {
      throw std::invalid_argument("Invalid base64 character");
    }
    out.push_back(static_cast<std::uint8_t>(
        (static_cast<std::uint32_t>(v0) << 2) | (static_cast<std::uint32_t>(v1) >> 4)));
    out.push_back(static_cast<std::uint8_t>(
        ((static_cast<std::uint32_t>(v1) & 0x0Fu) << 4) | (static_cast<std::uint32_t>(v2) >> 2)));
  }

  return out;
}

}  // namespace

std::vector<std::uint8_t> random_bytes(std::size_t length) {
  std::vector<std::uint8_t> result(length);
  std::size_t offset = 0;
  constexpr std::size_t kMaxChunk = static_cast<std::size_t>(std::numeric_limits<int>::max());
  while (offset < length) {
    const std::size_t chunk = std::min(length - offset, kMaxChunk);
    if (RAND_bytes(result.data() + offset, static_cast<int>(chunk)) != 1) {
      throw std::runtime_error("OpenSSL RAND_bytes failed");
    }
    offset += chunk;
  }
  return result;
}

std::string random_string(std::size_t length) {
  return random_string_from_alphabet(length, ASCII_LETTERS);
}

std::string random_string_with_symbols(std::size_t length) {
  return random_string_from_alphabet(length, STRING_WITH_SYMBOLS);
}

std::string random_string_insecure_fast(std::size_t length) {
  if (length == 0) {
    return {};
  }
  thread_local std::mt19937_64 rng([] {
    std::uint64_t seed = 0;
    if (RAND_bytes(reinterpret_cast<unsigned char*>(&seed), sizeof(seed)) != 1) {
      std::random_device rd;
      seed = (static_cast<std::uint64_t>(rd()) << 32) ^ static_cast<std::uint64_t>(rd());
    }
    return seed;
  }());

  std::uniform_int_distribution<std::size_t> dist(0, ASCII_LETTERS.size() - 1);
  std::string out;
  out.reserve(length);
  for (std::size_t i = 0; i < length; ++i) {
    out.push_back(ASCII_LETTERS[dist(rng)]);
  }
  return out;
}

bool is_ascii(std::string_view s) noexcept {
  for (const char ch : s) {
    if ((static_cast<std::uint8_t>(ch) & 0x80u) != 0) {
      return false;
    }
  }
  return true;
}

bool is_namedspaced_grammar(std::string_view s) noexcept {
  if (s.empty() || s.size() > 255) {
    return false;
  }
  if (s[0] < 'a' || s[0] > 'z') {
    return false;
  }
  for (std::size_t i = 1; i < s.size(); ++i) {
    const char ch = s[i];
    const bool valid =
        (ch >= 'a' && ch <= 'z') ||
        (ch >= '0' && ch <= '9') ||
        ch == '_' || ch == '.' || ch == '-';
    if (!valid) {
      return false;
    }
  }
  return true;
}

bool is_namespaced_grammar(std::string_view s) noexcept {
  return is_namedspaced_grammar(s);
}

bool is_valid_client_secret(std::string_view client_secret) noexcept {
  if (client_secret.empty() || client_secret.size() > 255) {
    return false;
  }
  for (const char ch : client_secret) {
    const bool valid =
        (ch >= '0' && ch <= '9') ||
        (ch >= 'a' && ch <= 'z') ||
        (ch >= 'A' && ch <= 'Z') ||
        ch == '.' || ch == '=' || ch == '_' || ch == '-';
    if (!valid) {
      return false;
    }
  }
  return true;
}

void assert_valid_client_secret(std::string_view client_secret) {
  if (!is_valid_client_secret(client_secret)) {
    throw std::invalid_argument("Invalid client_secret parameter");
  }
}

bool is_valid_ipv6(std::string_view address) noexcept {
  if (address.empty() || address.find('\0') != std::string_view::npos) {
    return false;
  }
  std::string nul_terminated(address);
  struct in6_addr parsed {};
  return inet_pton(AF_INET6, nul_terminated.c_str(), &parsed) == 1;
}

std::pair<std::string, std::optional<int>> parse_server_name(std::string_view server_name) {
  if (!server_name.empty() && server_name.back() == ']') {
    // Предполагаем IPv6-литерал без порта.
    return {std::string(server_name), std::nullopt};
  }

  const std::size_t colon = server_name.rfind(':');
  if (colon == std::string_view::npos) {
    return {std::string(server_name), std::nullopt};
  }

  const std::string_view host = server_name.substr(0, colon);
  const std::string_view port_str = server_name.substr(colon + 1);
  if (port_str.empty()) {
    throw std::invalid_argument("Invalid server name '" + std::string(server_name) + "'");
  }

  // Требуем строго десятичные ASCII-цифры для номера порта.
  for (const char ch : port_str) {
    if (ch < '0' || ch > '9') {
      throw std::invalid_argument("Invalid server name '" + std::string(server_name) + "'");
    }
  }

  int port = 0;
  const auto res = std::from_chars(port_str.data(), port_str.data() + port_str.size(), port);
  if (res.ec != std::errc{} || res.ptr != port_str.data() + port_str.size()) {
    throw std::invalid_argument("Invalid server name '" + std::string(server_name) + "'");
  }

  return {std::string(host), port};
}

std::pair<std::string, std::optional<int>> parse_and_validate_server_name(
    std::string_view server_name) {
  auto [host, port] = parse_server_name(server_name);

  if (port.has_value() && (*port < 1 || *port > 65535)) {
    throw std::invalid_argument(
        "Server name '" + std::string(server_name) + "' has an invalid port");
  }

  if (!host.empty() && host.front() == '[') {
    if (host.back() != ']') {
      throw std::invalid_argument(
          "Mismatched [...] in server name '" + std::string(server_name) + "'");
    }
    const std::string_view ipv6_address(host.data() + 1, host.size() - 2);
    if (ipv6_address.empty() || !is_valid_ipv6(ipv6_address)) {
      throw std::invalid_argument(
          "Server name '" + std::string(server_name) + "' is not a valid IPv6 address");
    }
  } else if (!matches_valid_host_regex(host)) {
    throw std::invalid_argument(
        "Server name '" + std::string(server_name) + "' has an invalid format");
  }

  return {std::move(host), port};
}

bool valid_id_server_location(std::string_view id_server) noexcept {
  const std::size_t slash = id_server.find('/');
  const std::string_view host =
      slash == std::string_view::npos ? id_server : id_server.substr(0, slash);

  try {
    (void)parse_and_validate_server_name(host);
  } catch (const std::exception&) {
    return false;
  }

  if (slash == std::string_view::npos) {
    return true;
  }

  const std::string_view path = id_server.substr(slash + 1);
  return path.find('#') == std::string_view::npos && path.find('?') == std::string_view::npos;
}

std::tuple<std::string, std::optional<int>, std::string> parse_and_validate_mxc_uri(
    std::string_view mxc) {
  constexpr std::string_view kPrefix = "mxc://";
  if (mxc.size() <= kPrefix.size() || mxc.substr(0, kPrefix.size()) != kPrefix) {
    throw std::invalid_argument(
        "mxc URI '" + std::string(mxc) + "' did not match expected format");
  }

  const std::string_view rest = mxc.substr(kPrefix.size());
  const std::size_t slash = rest.find('/');
  if (slash == std::string_view::npos || slash == 0 || slash + 1 >= rest.size()) {
    throw std::invalid_argument(
        "mxc URI '" + std::string(mxc) + "' did not match expected format");
  }

  const std::string_view server_name = rest.substr(0, slash);
  const std::string_view media_id = rest.substr(slash + 1);

  if (media_id.find('/') != std::string_view::npos ||
      media_id.find('#') != std::string_view::npos ||
      media_id.find('?') != std::string_view::npos) {
    throw std::invalid_argument(
        "mxc URI '" + std::string(mxc) + "' did not match expected format");
  }

  auto [host, port] = parse_and_validate_server_name(server_name);
  return {std::move(host), port, std::string(media_id)};
}

bool contains_invalid_mxid_characters(std::string_view localpart) noexcept {
  for (const char ch : localpart) {
    const bool allowed =
        (ch >= 'a' && ch <= 'z') ||
        (ch >= '0' && ch <= '9') ||
        ch == '_' || ch == '-' || ch == '.' || ch == '/' || ch == '=' || ch == '+';
    if (!allowed) {
      return true;
    }
  }
  return false;
}

bool valid_id_localpart(std::string_view localpart) noexcept {
  if (localpart.empty() || localpart.size() > 255) {
    return false;
  }
  return !contains_invalid_mxid_characters(localpart);
}

bool is_compliant_user_id_localpart(std::string_view localpart) noexcept {
  if (localpart.empty()) {
    return false;
  }
  for (const char ch : localpart) {
    const auto b = static_cast<std::uint8_t>(ch);
    if (b < 0x21u || b > 0x7Eu) {
      return false;
    }
  }
  return true;
}

bool valid_media_id(std::string_view media_id) noexcept {
  if (media_id.empty() || media_id.size() > 255) {
    return false;
  }
  if (media_id == "." || media_id == "..") {
    return false;
  }
  // Запрещаем последовательности ".." для защиты от выхода за пределы директории хранения медиа.
  if (media_id.find("..") != std::string_view::npos) {
    return false;
  }
  for (const char ch : media_id) {
    const bool valid =
        (ch >= 'a' && ch <= 'z') ||
        (ch >= 'A' && ch <= 'Z') ||
        (ch >= '0' && ch <= '9') ||
        ch == '_' || ch == '-' || ch == '.';
    if (!valid) {
      return false;
    }
  }
  return true;
}

std::string glob_to_regex_string(std::string_view glob, GlobMatchType match_type) {
  std::string joined;
  joined.reserve(glob.size() * 2);

  std::size_t i = 0;
  while (i < glob.size()) {
    // 1. Читаем серию обычных символов (не '*' и не '?').
    const std::size_t lit_start = i;
    while (i < glob.size() && glob[i] != '*' && glob[i] != '?') {
      ++i;
    }
    if (i > lit_start) {
      append_regex_escaped(glob.substr(lit_start, i - lit_start), joined);
    }

    // 2. Читаем серию подстановок ('*' и '?') и упрощаем её (например, "?*?*" -> ".{2,}").
    std::size_t question_marks = 0;
    bool has_star = false;
    while (i < glob.size() && (glob[i] == '*' || glob[i] == '?')) {
      if (glob[i] == '?') {
        ++question_marks;
      } else {
        has_star = true;
      }
      ++i;
    }
    if (has_star) {
      joined.append(".{");
      joined.append(std::to_string(question_marks));
      joined.append(",}");
    } else if (question_marks > 0) {
      joined.append(".{");
      joined.append(std::to_string(question_marks));
      joined.push_back('}');
    }
  }

  if (match_type == GlobMatchType::Whole) {
    return "^" + joined + "$";
  }
  // Для Word-режима (как в rust/src/push/utils.rs) учитываем начало/конец и не-словесные символы.
  return "(?:^|\\b|\\W)" + joined + "(?:\\b|\\W|$)";
}

std::regex glob_to_regex(
    std::string_view glob, GlobMatchType match_type, bool case_insensitive) {
  const std::string pattern = glob_to_regex_string(glob, match_type);
  std::regex::flag_type flags = std::regex::ECMAScript;
  if (case_insensitive) {
    flags |= std::regex::icase;
  }
  return std::regex(pattern, flags);
}

bool glob_match(
    std::string_view glob,
    std::string_view text,
    GlobMatchType match_type,
    bool case_insensitive) {
  GlobMatcher matcher(glob, match_type, case_insensitive);
  return matcher.is_match(text);
}

GlobMatcher::GlobMatcher(
    std::string_view glob, GlobMatchType match_type, bool case_insensitive)
    : case_insensitive_(case_insensitive) {
  const bool has_wildcards =
      glob.find('*') != std::string_view::npos || glob.find('?') != std::string_view::npos;
  if (has_wildcards) {
    mode_ = Mode::Regex;
    regex_ = glob_to_regex(glob, match_type, case_insensitive);
  } else if (match_type == GlobMatchType::Whole) {
    mode_ = Mode::LiteralWhole;
    literal_ = case_insensitive ? ascii_to_lower(glob) : std::string(glob);
  } else {
    mode_ = Mode::LiteralWord;
    literal_ = case_insensitive ? ascii_to_lower(glob) : std::string(glob);
    regex_ = glob_to_regex(glob, GlobMatchType::Word, case_insensitive);
  }
}

bool GlobMatcher::is_match(std::string_view haystack) const {
  if (mode_ == Mode::LiteralWhole) {
    if (case_insensitive_) {
      return ascii_to_lower(haystack) == literal_;
    }
    return haystack == literal_;
  }

  if (mode_ == Mode::LiteralWord) {
    const std::string normalized =
        case_insensitive_ ? ascii_to_lower(haystack) : std::string(haystack);
    if (normalized.find(literal_) == std::string::npos) {
      return false;
    }
    return std::regex_search(normalized, *regex_);
  }

  return std::regex_search(haystack.begin(), haystack.end(), *regex_);
}

std::string b64encode_unpadded(const std::uint8_t* data, std::size_t len) {
  return b64encode_impl(data, len, kB64StdAlphabet);
}

std::string b64encode_unpadded(const std::vector<std::uint8_t>& data) {
  return b64encode_impl(data.data(), data.size(), kB64StdAlphabet);
}

std::string b64encode_unpadded(std::string_view data) {
  return b64encode_impl(
      reinterpret_cast<const std::uint8_t*>(data.data()), data.size(), kB64StdAlphabet);
}

std::vector<std::uint8_t> b64decode_unpadded(std::string_view encoded) {
  return b64decode_impl(encoded, kB64StdDecodeTable);
}

std::string b64decode_unpadded_str(std::string_view encoded) {
  const auto bytes = b64decode_unpadded(encoded);
  return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

std::string b64encode_urlsafe_unpadded(const std::uint8_t* data, std::size_t len) {
  return b64encode_impl(data, len, kB64UrlAlphabet);
}

std::string b64encode_urlsafe_unpadded(const std::vector<std::uint8_t>& data) {
  return b64encode_impl(data.data(), data.size(), kB64UrlAlphabet);
}

std::string b64encode_urlsafe_unpadded(std::string_view data) {
  return b64encode_impl(
      reinterpret_cast<const std::uint8_t*>(data.data()), data.size(), kB64UrlAlphabet);
}

std::vector<std::uint8_t> b64decode_urlsafe_unpadded(std::string_view encoded) {
  return b64decode_impl(encoded, kB64UrlDecodeTable);
}

std::string b64decode_urlsafe_unpadded_str(std::string_view encoded) {
  const auto bytes = b64decode_urlsafe_unpadded(encoded);
  return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

bool strtobool(std::string_view val) {
  const std::string lower = ascii_to_lower(val);
  if (lower == "y" || lower == "yes" || lower == "t" ||
      lower == "true" || lower == "on" || lower == "1") {
    return true;
  }
  if (lower == "n" || lower == "no" || lower == "f" ||
      lower == "false" || lower == "off" || lower == "0") {
    return false;
  }
  throw std::invalid_argument("invalid truth value '" + std::string(val) + "'");
}

std::string base62_encode(std::uint64_t num, std::size_t minwidth) {
  std::string res;
  while (num > 0) {
    const std::uint64_t rem = num % 62;
    num /= 62;
    res.push_back(BASE62_ALPHABET[static_cast<std::size_t>(rem)]);
  }
  std::reverse(res.begin(), res.end());

  if (res.size() < minwidth) {
    res.insert(0, minwidth - res.size(), '0');
  }
  return res;
}

std::optional<std::string> non_null_str_or_none(const pcp::Json& val) {
  if (!val.is_string()) {
    return std::nullopt;
  }
  const auto& s = val.get_ref<const std::string&>();
  if (s.find('\0') != std::string::npos) {
    return std::nullopt;
  }
  return s;
}

std::optional<std::string> non_null_str_or_none(std::string_view val) {
  if (val.find('\0') != std::string_view::npos) {
    return std::nullopt;
  }
  return std::string(val);
}

}  // namespace pcp::util
