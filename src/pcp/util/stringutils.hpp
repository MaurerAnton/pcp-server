#pragma once

#include "pcp/pch.hpp"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <regex>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <tuple>
#include <type_traits>
#include <utility>
#include <vector>

namespace pcp::util {

// Наборы символов, соответствующие synapse/util/stringutils.py и synapse/types/__init__.py.
inline constexpr std::string_view ASCII_LETTERS =
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

inline constexpr std::string_view STRING_WITH_SYMBOLS =
    "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.,;:^&*-_+=#~@";

inline constexpr std::string_view BASE62_ALPHABET =
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

inline constexpr std::string_view MXID_LOCALPART_ALLOWED_CHARACTERS =
    "_-./=+abcdefghijklmnopqrstuvwxyz0123456789";

// Генерирует криптографически стойкие случайные байты с помощью OpenSSL RAND_bytes.
std::vector<std::uint8_t> random_bytes(std::size_t length);

// Генерирует криптографически стойкую случайную строку из букв [a-zA-Z] (без modulo bias).
std::string random_string(std::size_t length);

// Генерирует криптографически стойкую случайную строку из [a-zA-Z0-9.,;:^&*-_+=#~@].
std::string random_string_with_symbols(std::size_t length);

// Быстрая некриптографическая генерация случайной строки из [a-zA-Z].
std::string random_string_insecure_fast(std::size_t length);

// Проверяет, состоит ли строка исключительно из ASCII-байтов (0x00..0x7F).
bool is_ascii(std::string_view s) noexcept;

// Проверяет соответствие Matrix Common Namespaced Identifier Grammar: ^[a-z][a-z0-9_.-]{0,254}$.
bool is_namedspaced_grammar(std::string_view s) noexcept;
bool is_namespaced_grammar(std::string_view s) noexcept;

// Проверяет корректность параметра client_secret (1..255 символов из [0-9a-zA-Z.=_-]).
bool is_valid_client_secret(std::string_view client_secret) noexcept;

// Выбрасывает std::invalid_argument("Invalid client_secret parameter"), если client_secret некорректен.
void assert_valid_client_secret(std::string_view client_secret);

// Проверяет, является ли строка корректным текстовым представлением IPv6-адреса.
bool is_valid_ipv6(std::string_view address) noexcept;

// Разбирает имя сервера на пару (host, optional<port>) без полной проверки формата host.
// Выбрасывает std::invalid_argument при невозможности разобрать порт.
std::pair<std::string, std::optional<int>> parse_server_name(std::string_view server_name);

// Разбирает и валидирует имя Matrix-сервера (домен, IPv4 или IPv6-литерал в [...] + опциональный порт).
// Выбрасывает std::invalid_argument при некорректном имени сервера.
std::pair<std::string, std::optional<int>> parse_and_validate_server_name(
    std::string_view server_name);

// Проверяет корректность местоположения identity server (host[:port][/path] без '#' и '?').
bool valid_id_server_location(std::string_view id_server) noexcept;

// Разбирает и проверяет MXC URI формата "mxc://<server_name>/<media_id>".
// Возвращает кортеж (host, port, media_id); выбрасывает std::invalid_argument при ошибке.
std::tuple<std::string, std::optional<int>, std::string> parse_and_validate_mxc_uri(
    std::string_view mxc);

// Проверяет допустимость локальной части нового Matrix User ID (непустая, только [a-z0-9_.-/=+]).
bool valid_id_localpart(std::string_view localpart) noexcept;

// Проверяет, содержит ли localpart символы, недопустимые для современных Matrix User ID.
bool contains_invalid_mxid_characters(std::string_view localpart) noexcept;

// Проверяет, является ли localpart совместимым (непустой и все байты в диапазоне 0x21..0x7E).
bool is_compliant_user_id_localpart(std::string_view localpart) noexcept;

// Проверяет безопасность и корректность media_id (защита от path traversal и запрещённых символов).
bool valid_media_id(std::string_view media_id) noexcept;

// Режим сопоставления glob-шаблона (аналог GlobMatchType из rust/src/push/utils.rs).
enum class GlobMatchType {
  // Сопоставление со всей строкой целиком.
  Whole,
  // Сопоставление на границах слов.
  Word,
};

// Преобразует glob-шаблон (поддерживает '*' и '?') в строку регулярного выражения ECMAScript
// с упрощением последовательностей подстановок во избежание экспоненциального отката.
std::string glob_to_regex_string(
    std::string_view glob, GlobMatchType match_type = GlobMatchType::Whole);

// Компилирует glob-шаблон в std::regex (по умолчанию регистронезависимо, как в Synapse).
std::regex glob_to_regex(
    std::string_view glob,
    GlobMatchType match_type = GlobMatchType::Whole,
    bool case_insensitive = true);

// Проверяет, соответствует ли строка text заданному glob-шаблону.
bool glob_match(
    std::string_view glob,
    std::string_view text,
    GlobMatchType match_type = GlobMatchType::Whole,
    bool case_insensitive = true);

// Кэширующий сопоставитель glob-шаблонов (аналог Matcher из rust/src/push/utils.rs).
class GlobMatcher {
 public:
  GlobMatcher(
      std::string_view glob,
      GlobMatchType match_type = GlobMatchType::Whole,
      bool case_insensitive = true);

  bool is_match(std::string_view haystack) const;

 private:
  enum class Mode {
    Regex,
    LiteralWhole,
    LiteralWord,
  };

  Mode mode_ = Mode::Regex;
  bool case_insensitive_ = true;
  std::string literal_;
  std::optional<std::regex> regex_;
};

// Кодирует двоичные данные в стандартный Base64 без символов выравнивания '='.
std::string b64encode_unpadded(const std::uint8_t* data, std::size_t len);
std::string b64encode_unpadded(const std::vector<std::uint8_t>& data);
std::string b64encode_unpadded(std::string_view data);

// Декодирует стандартный Base64 (без '=' или с корректным завершающим '=').
// Выбрасывает std::invalid_argument при некорректной длине или символах.
std::vector<std::uint8_t> b64decode_unpadded(std::string_view encoded);
std::string b64decode_unpadded_str(std::string_view encoded);

// Кодирует двоичные данные в URL-safe Base64 ('-' и '_') без символов выравнивания '='.
std::string b64encode_urlsafe_unpadded(const std::uint8_t* data, std::size_t len);
std::string b64encode_urlsafe_unpadded(const std::vector<std::uint8_t>& data);
std::string b64encode_urlsafe_unpadded(std::string_view data);

// Декодирует URL-safe Base64 (без '=' или с корректным завершающим '=').
// Выбрасывает std::invalid_argument при некорректной длине или символах.
std::vector<std::uint8_t> b64decode_urlsafe_unpadded(std::string_view encoded);
std::string b64decode_urlsafe_unpadded_str(std::string_view encoded);

// Преобразует строковое представление булева значения ('y'/'yes'/'t'/'true'/'on'/'1' или
// 'n'/'no'/'f'/'false'/'off'/'0', без учёта регистра) в bool. Выбрасывает std::invalid_argument.
bool strtobool(std::string_view val);

// Кодирует беззнаковое целое число в Base62 с дополнением ведущими нулями до minwidth.
std::string base62_encode(std::uint64_t num, std::size_t minwidth = 1);

// Проверяет, что JSON-значение является строкой без нулевых байтов (U+0000).
std::optional<std::string> non_null_str_or_none(const pcp::Json& val);
std::optional<std::string> non_null_str_or_none(std::string_view val);
inline std::optional<std::string> non_null_str_or_none(const std::string& val) {
  return non_null_str_or_none(std::string_view(val));
}

namespace detail {

// Форматирует одиночный элемент для shortstr в стиле Python repr.
template <typename T>
void append_shortstr_item(std::ostringstream& oss, const T& item) {
  using Decayed = std::decay_t<T>;
  if constexpr (std::is_same_v<Decayed, std::string> ||
                std::is_same_v<Decayed, std::string_view> ||
                std::is_same_v<Decayed, const char*> ||
                std::is_same_v<Decayed, char*>) {
    oss << '\'' << item << '\'';
  } else if constexpr (std::is_same_v<Decayed, bool>) {
    oss << (item ? "True" : "False");
  } else {
    oss << item;
  }
}

}  // namespace detail

// Возвращает строковое представление коллекции с усечением до maxitems элементов и добавлением "...".
// Аналог synapse.util.stringutils.shortstr.
template <typename Range>
std::string shortstr(const Range& iterable, std::size_t maxitems = 5) {
  std::ostringstream oss;
  oss << '[';
  std::size_t count = 0;
  bool truncated = false;
  for (const auto& item : iterable) {
    if (count >= maxitems) {
      truncated = true;
      break;
    }
    if (count > 0) {
      oss << ", ";
    }
    detail::append_shortstr_item(oss, item);
    ++count;
  }
  if (truncated) {
    if (count > 0) {
      oss << ", ";
    }
    oss << "...";
  }
  oss << ']';
  return oss.str();
}

}  // namespace pcp::util
