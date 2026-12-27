#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <array>
#include <charconv>
#include <cmath>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::util {

namespace {

constexpr std::array<char, 16> kLowerHexDigits = {
    '0', '1', '2', '3', '4', '5', '6', '7',
    '8', '9', 'a', 'b', 'c', 'd', 'e', 'f',
};

// Декодирует следующую кодовую точку Unicode из корректной (или произвольной) UTF-8 строки.
// Предполагает, что pos < s.size(). При некорректном байте продвигается на 1 байт.
std::uint32_t next_utf8_codepoint(std::string_view s, std::size_t& pos) noexcept {
  const auto b0 = static_cast<std::uint8_t>(s[pos]);
  if (b0 < 0x80u) {
    pos += 1;
    return b0;
  }
  if ((b0 & 0xE0u) == 0xC0u && pos + 1 < s.size()) {
    const auto b1 = static_cast<std::uint8_t>(s[pos + 1]);
    pos += 2;
    return (static_cast<std::uint32_t>(b0 & 0x1Fu) << 6) |
           static_cast<std::uint32_t>(b1 & 0x3Fu);
  }
  if ((b0 & 0xF0u) == 0xE0u && pos + 2 < s.size()) {
    const auto b1 = static_cast<std::uint8_t>(s[pos + 1]);
    const auto b2 = static_cast<std::uint8_t>(s[pos + 2]);
    pos += 3;
    return (static_cast<std::uint32_t>(b0 & 0x0Fu) << 12) |
           (static_cast<std::uint32_t>(b1 & 0x3Fu) << 6) |
           static_cast<std::uint32_t>(b2 & 0x3Fu);
  }
  if ((b0 & 0xF8u) == 0xF0u && pos + 3 < s.size()) {
    const auto b1 = static_cast<std::uint8_t>(s[pos + 1]);
    const auto b2 = static_cast<std::uint8_t>(s[pos + 2]);
    const auto b3 = static_cast<std::uint8_t>(s[pos + 3]);
    pos += 4;
    return (static_cast<std::uint32_t>(b0 & 0x07u) << 18) |
           (static_cast<std::uint32_t>(b1 & 0x3Fu) << 12) |
           (static_cast<std::uint32_t>(b2 & 0x3Fu) << 6) |
           static_cast<std::uint32_t>(b3 & 0x3Fu);
  }
  pos += 1;
  return b0;
}

// Пошаговый генератор кодовых единиц UTF-16 из строки UTF-8.
struct Utf16Cursor {
  std::string_view text;
  std::size_t pos = 0;
  std::uint16_t pending_low = 0;
  bool has_pending = false;

  bool next(std::uint16_t& unit) noexcept {
    if (has_pending) {
      unit = pending_low;
      has_pending = false;
      return true;
    }
    if (pos >= text.size()) {
      return false;
    }
    const std::uint32_t cp = next_utf8_codepoint(text, pos);
    if (cp <= 0xFFFFu) {
      unit = static_cast<std::uint16_t>(cp);
    } else {
      const std::uint32_t adj = cp - 0x10000u;
      unit = static_cast<std::uint16_t>(0xD800u + (adj >> 10));
      pending_low = static_cast<std::uint16_t>(0xDC00u + (adj & 0x3FFu));
      has_pending = true;
    }
    return true;
  }
};

// Форматирует целое знаковое число без использования локали.
void append_int64(std::int64_t value, std::string& out) {
  std::array<char, 32> buf{};
  const auto res = std::to_chars(buf.data(), buf.data() + buf.size(), value);
  if (res.ec != std::errc{}) {
    throw CanonicalJsonError("Failed to format signed integer");
  }
  out.append(buf.data(), static_cast<std::size_t>(res.ptr - buf.data()));
}

// Форматирует беззнаковое целое число без использования локали.
void append_uint64(std::uint64_t value, std::string& out) {
  std::array<char, 32> buf{};
  const auto res = std::to_chars(buf.data(), buf.data() + buf.size(), value);
  if (res.ec != std::errc{}) {
    throw CanonicalJsonError("Failed to format unsigned integer");
  }
  out.append(buf.data(), static_cast<std::size_t>(res.ptr - buf.data()));
}

// Форматирует конечное число с плавающей точкой; NaN и Infinity всегда отклоняются.
void append_float(double value, std::string& out) {
  if (!std::isfinite(value)) {
    throw CanonicalJsonError("Invalid JSON value: non-finite float (NaN/Infinity)");
  }
  // Используем кратчайшее точное представление nlohmann::json (независимо от локали).
  out.append(pcp::Json(value).dump());
}

// Собирает указатели на пары (ключ, значение) объекта и сортирует их согласно опциям.
std::vector<std::pair<std::string_view, const pcp::Json*>> sorted_object_entries(
    const pcp::Json& obj, KeySortOrder sort_order) {
  std::vector<std::pair<std::string_view, const pcp::Json*>> entries;
  entries.reserve(obj.size());
  for (auto it = obj.begin(); it != obj.end(); ++it) {
    entries.emplace_back(it.key(), &it.value());
  }

  if (sort_order == KeySortOrder::Utf16CodeUnit) {
    std::sort(entries.begin(), entries.end(), [](const auto& lhs, const auto& rhs) {
      return compare_keys_utf16(lhs.first, rhs.first);
    });
  } else {
    // Явно сортируем по беззнаковым байтам UTF-8 (кодовым точкам Unicode).
    std::sort(entries.begin(), entries.end(), [](const auto& lhs, const auto& rhs) {
      return compare_keys_utf8(lhs.first, rhs.first);
    });
  }
  return entries;
}

// Рекурсивно сериализует значение в компактный Canonical JSON.
void encode_canonical_impl(
    const pcp::Json& value,
    const CanonicalizationOptions& options,
    std::string& out) {
  switch (value.type()) {
    case pcp::Json::value_t::null:
      out.append("null");
      return;

    case pcp::Json::value_t::boolean:
      out.append(value.get<bool>() ? "true" : "false");
      return;

    case pcp::Json::value_t::number_integer: {
      const auto v = value.get<std::int64_t>();
      if (options.enforce_int_range && !integer_in_canonical_range(v)) {
        throw CanonicalJsonError("JSON integer out of range");
      }
      append_int64(v, out);
      return;
    }

    case pcp::Json::value_t::number_unsigned: {
      const auto v = value.get<std::uint64_t>();
      if (options.enforce_int_range && !integer_in_canonical_range(v)) {
        throw CanonicalJsonError("JSON integer out of range");
      }
      append_uint64(v, out);
      return;
    }

    case pcp::Json::value_t::number_float: {
      const auto v = value.get<double>();
      if (!std::isfinite(v)) {
        throw CanonicalJsonError("Invalid JSON value: non-finite float (NaN/Infinity)");
      }
      if (!options.allow_floats) {
        throw CanonicalJsonError("Bad JSON value: non-integer numbers are not allowed");
      }
      append_float(v, out);
      return;
    }

    case pcp::Json::value_t::string: {
      const auto& s = value.get_ref<const std::string&>();
      escape_canonical_string(s, out);
      return;
    }

    case pcp::Json::value_t::array: {
      out.push_back('[');
      bool first = true;
      for (const auto& elem : value) {
        if (!first) {
          out.push_back(',');
        }
        first = false;
        encode_canonical_impl(elem, options, out);
      }
      out.push_back(']');
      return;
    }

    case pcp::Json::value_t::object: {
      out.push_back('{');
      const auto entries = sorted_object_entries(value, options.key_sort_order);
      bool first = true;
      for (const auto& [key, val_ptr] : entries) {
        if (!first) {
          out.push_back(',');
        }
        first = false;
        escape_canonical_string(key, out);
        out.push_back(':');
        encode_canonical_impl(*val_ptr, options, out);
      }
      out.push_back('}');
      return;
    }

    case pcp::Json::value_t::binary:
    case pcp::Json::value_t::discarded:
      throw CanonicalJsonError("Unknown or unsupported JSON value type");
  }
}

// Рекурсивно сериализует значение в форматированный JSON с отступами.
void encode_pretty_impl(
    const pcp::Json& value,
    const CanonicalizationOptions& options,
    int indent,
    int depth,
    std::string& out) {
  switch (value.type()) {
    case pcp::Json::value_t::null:
    case pcp::Json::value_t::boolean:
    case pcp::Json::value_t::number_integer:
    case pcp::Json::value_t::number_unsigned:
    case pcp::Json::value_t::number_float:
    case pcp::Json::value_t::string:
      encode_canonical_impl(value, options, out);
      return;

    case pcp::Json::value_t::array: {
      if (value.empty()) {
        out.append("[]");
        return;
      }
      out.append("[\n");
      const auto child_pad = static_cast<std::size_t>((depth + 1) * indent);
      const auto close_pad = static_cast<std::size_t>(depth * indent);
      bool first = true;
      for (const auto& elem : value) {
        if (!first) {
          out.append(",\n");
        }
        first = false;
        out.append(child_pad, ' ');
        encode_pretty_impl(elem, options, indent, depth + 1, out);
      }
      out.push_back('\n');
      out.append(close_pad, ' ');
      out.push_back(']');
      return;
    }

    case pcp::Json::value_t::object: {
      if (value.empty()) {
        out.append("{}");
        return;
      }
      out.append("{\n");
      const auto entries = sorted_object_entries(value, options.key_sort_order);
      const auto child_pad = static_cast<std::size_t>((depth + 1) * indent);
      const auto close_pad = static_cast<std::size_t>(depth * indent);
      bool first = true;
      for (const auto& [key, val_ptr] : entries) {
        if (!first) {
          out.append(",\n");
        }
        first = false;
        out.append(child_pad, ' ');
        escape_canonical_string(key, out);
        out.append(": ");
        encode_pretty_impl(*val_ptr, options, indent, depth + 1, out);
      }
      out.push_back('\n');
      out.append(close_pad, ' ');
      out.push_back('}');
      return;
    }

    case pcp::Json::value_t::binary:
    case pcp::Json::value_t::discarded:
      throw CanonicalJsonError("Unknown or unsupported JSON value type");
  }
}

// Рекурсивно проверяет, что в распарсенном JSON нет не-конечных float и битых строк UTF-8.
void validate_decoded_json(const pcp::Json& value) {
  switch (value.type()) {
    case pcp::Json::value_t::null:
    case pcp::Json::value_t::boolean:
    case pcp::Json::value_t::number_integer:
    case pcp::Json::value_t::number_unsigned:
      return;

    case pcp::Json::value_t::number_float:
      if (!std::isfinite(value.get<double>())) {
        throw CanonicalJsonError("Invalid JSON value: non-finite float");
      }
      return;

    case pcp::Json::value_t::string:
      if (!is_valid_utf8(value.get_ref<const std::string&>())) {
        throw CanonicalJsonError("Invalid UTF-8 in JSON string");
      }
      return;

    case pcp::Json::value_t::array:
      for (const auto& elem : value) {
        validate_decoded_json(elem);
      }
      return;

    case pcp::Json::value_t::object:
      for (auto it = value.begin(); it != value.end(); ++it) {
        if (!is_valid_utf8(it.key())) {
          throw CanonicalJsonError("Invalid UTF-8 in JSON object key");
        }
        validate_decoded_json(it.value());
      }
      return;

    case pcp::Json::value_t::binary:
    case pcp::Json::value_t::discarded:
      throw CanonicalJsonError("Unknown JSON value");
  }
}

}  // namespace

bool is_valid_utf8(std::string_view input) noexcept {
  const std::size_t n = input.size();
  std::size_t i = 0;

  while (i < n) {
    const auto b0 = static_cast<std::uint8_t>(input[i]);

    if (b0 <= 0x7Fu) {
      // Однобайтовый ASCII.
      i += 1;
    } else if (b0 >= 0xC2u && b0 <= 0xDFu) {
      // Двухбайтовая последовательность (U+0080..U+07FF).
      if (i + 1 >= n) {
        return false;
      }
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      if ((b1 & 0xC0u) != 0x80u) {
        return false;
      }
      i += 2;
    } else if (b0 == 0xE0u) {
      // Трёхбайтовая последовательность (U+0800..U+0FFF), защита от overlong.
      if (i + 2 >= n) {
        return false;
      }
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(input[i + 2]);
      if (b1 < 0xA0u || b1 > 0xBFu || (b2 & 0xC0u) != 0x80u) {
        return false;
      }
      i += 3;
    } else if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
      // Трёхбайтовая последовательность (U+1000..U+CFFF и U+E000..U+FFFF).
      if (i + 2 >= n) {
        return false;
      }
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(input[i + 2]);
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) {
        return false;
      }
      i += 3;
    } else if (b0 == 0xEDu) {
      // Трёхбайтовая последовательность (U+D000..U+D7FF), запрет суррогатов UTF-16.
      if (i + 2 >= n) {
        return false;
      }
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(input[i + 2]);
      if (b1 < 0x80u || b1 > 0x9Fu || (b2 & 0xC0u) != 0x80u) {
        return false;
      }
      i += 3;
    } else if (b0 == 0xF0u) {
      // Четырёхбайтовая последовательность (U+10000..U+3FFFF), защита от overlong.
      if (i + 3 >= n) {
        return false;
      }
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(input[i + 2]);
      const auto b3 = static_cast<std::uint8_t>(input[i + 3]);
      if (b1 < 0x90u || b1 > 0xBFu || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
        return false;
      }
      i += 4;
    } else if (b0 >= 0xF1u && b0 <= 0xF3u) {
      // Четырёхбайтовая последовательность (U+40000..U+FFFFF).
      if (i + 3 >= n) {
        return false;
      }
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(input[i + 2]);
      const auto b3 = static_cast<std::uint8_t>(input[i + 3]);
      if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
        return false;
      }
      i += 4;
    } else if (b0 == 0xF4u) {
      // Четырёхбайтовая последовательность (U+100000..U+10FFFF).
      if (i + 3 >= n) {
        return false;
      }
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(input[i + 2]);
      const auto b3 = static_cast<std::uint8_t>(input[i + 3]);
      if (b1 < 0x80u || b1 > 0x8Fu || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) {
        return false;
      }
      i += 4;
    } else {
      return false;
    }
  }

  return true;
}

bool compare_keys_utf8(std::string_view a, std::string_view b) noexcept {
  const std::size_t min_len = std::min(a.size(), b.size());
  if (min_len > 0) {
    const int cmp = std::memcmp(a.data(), b.data(), min_len);
    if (cmp != 0) {
      return cmp < 0;
    }
  }
  return a.size() < b.size();
}

bool compare_keys_utf16(std::string_view a, std::string_view b) noexcept {
  Utf16Cursor ca{a};
  Utf16Cursor cb{b};
  std::uint16_t ua = 0;
  std::uint16_t ub = 0;

  while (true) {
    const bool has_a = ca.next(ua);
    const bool has_b = cb.next(ub);
    if (!has_a || !has_b) {
      return !has_a && has_b;
    }
    if (ua != ub) {
      return ua < ub;
    }
  }
}

void escape_canonical_string(std::string_view input, std::string& out) {
  if (!is_valid_utf8(input)) {
    throw CanonicalJsonError("Invalid UTF-8 in JSON string");
  }

  out.push_back('"');
  for (const char ch : input) {
    const auto byte = static_cast<std::uint8_t>(ch);
    switch (byte) {
      case 0x08u:
        out.append("\\b");
        break;
      case 0x09u:
        out.append("\\t");
        break;
      case 0x0Au:
        out.append("\\n");
        break;
      case 0x0Cu:
        out.append("\\f");
        break;
      case 0x0Du:
        out.append("\\r");
        break;
      case 0x22u:
        out.append("\\\"");
        break;
      case 0x5Cu:
        out.append("\\\\");
        break;
      default:
        if (byte <= 0x1Fu) {
          // Управляющие символы U+0000..U+001F экранируются как \u00xx в нижнем регистре.
          out.append("\\u00");
          out.push_back(kLowerHexDigits[(byte >> 4) & 0x0Fu]);
          out.push_back(kLowerHexDigits[byte & 0x0Fu]);
        } else {
          // Символ '/' и все остальные допустимые символы UTF-8 пишутся без экранирования.
          out.push_back(ch);
        }
        break;
    }
  }
  out.push_back('"');
}

std::string encode_canonical_json(
    const pcp::Json& value, CanonicalizationOptions options) {
  std::string out;
  out.reserve(64);
  encode_canonical_impl(value, options, out);
  return out;
}

std::vector<std::uint8_t> encode_canonical_json_bytes(
    const pcp::Json& value, CanonicalizationOptions options) {
  const std::string encoded = encode_canonical_json(value, options);
  return std::vector<std::uint8_t>(encoded.begin(), encoded.end());
}

std::string to_string_canonical(
    const pcp::Json& value, CanonicalizationOptions options) {
  return encode_canonical_json(value, options);
}

std::vector<std::uint8_t> to_vec_canonical(
    const pcp::Json& value, CanonicalizationOptions options) {
  return encode_canonical_json_bytes(value, options);
}

std::string encode_pretty_printed_json(
    const pcp::Json& value, int indent, CanonicalizationOptions options) {
  const int safe_indent = indent < 0 ? 0 : indent;
  std::string out;
  out.reserve(128);
  encode_pretty_impl(value, options, safe_indent, 0, out);
  return out;
}

void validate_canonical_json(
    const pcp::Json& value, CanonicalizationOptions options) {
  switch (value.type()) {
    case pcp::Json::value_t::null:
    case pcp::Json::value_t::boolean:
      return;

    case pcp::Json::value_t::number_integer: {
      const auto v = value.get<std::int64_t>();
      if (options.enforce_int_range && !integer_in_canonical_range(v)) {
        throw CanonicalJsonError("JSON integer out of range");
      }
      return;
    }

    case pcp::Json::value_t::number_unsigned: {
      const auto v = value.get<std::uint64_t>();
      if (options.enforce_int_range && !integer_in_canonical_range(v)) {
        throw CanonicalJsonError("JSON integer out of range");
      }
      return;
    }

    case pcp::Json::value_t::number_float: {
      const auto v = value.get<double>();
      if (!std::isfinite(v)) {
        throw CanonicalJsonError("Bad JSON value: non-finite float");
      }
      if (!options.allow_floats) {
        throw CanonicalJsonError("Bad JSON value: float");
      }
      return;
    }

    case pcp::Json::value_t::string: {
      if (!is_valid_utf8(value.get_ref<const std::string&>())) {
        throw CanonicalJsonError("Invalid UTF-8 in JSON string");
      }
      return;
    }

    case pcp::Json::value_t::array: {
      for (const auto& elem : value) {
        validate_canonical_json(elem, options);
      }
      return;
    }

    case pcp::Json::value_t::object: {
      for (auto it = value.begin(); it != value.end(); ++it) {
        if (!is_valid_utf8(it.key())) {
          throw CanonicalJsonError("Invalid UTF-8 in JSON object key");
        }
        validate_canonical_json(it.value(), options);
      }
      return;
    }

    case pcp::Json::value_t::binary:
    case pcp::Json::value_t::discarded:
      throw CanonicalJsonError("Unknown JSON value");
  }
}

bool is_valid_canonical_json(
    const pcp::Json& value, CanonicalizationOptions options) noexcept {
  try {
    validate_canonical_json(value, options);
    return true;
  } catch (...) {
    return false;
  }
}

bool is_canonical_json_string(
    std::string_view raw_json, CanonicalizationOptions options) noexcept {
  try {
    if (!is_valid_utf8(raw_json)) {
      return false;
    }
    const pcp::Json parsed = decode_json(raw_json);
    const std::string canonical = encode_canonical_json(parsed, options);
    return canonical == raw_json;
  } catch (...) {
    return false;
  }
}

std::string encode_json(const pcp::Json& value) {
  return encode_canonical_json(value, CanonicalizationOptions::relaxed());
}

pcp::Json decode_json(std::string_view input) {
  try {
    pcp::Json parsed = pcp::Json::parse(input.begin(), input.end());
    validate_decoded_json(parsed);
    return parsed;
  } catch (const CanonicalJsonError&) {
    throw;
  } catch (const std::exception& ex) {
    throw CanonicalJsonError(std::string("Invalid JSON: ") + ex.what());
  }
}

}  // namespace pcp::util
