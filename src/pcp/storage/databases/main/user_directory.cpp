#include "pcp/storage/databases/main/user_directory.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <unordered_set>
#include <utility>

namespace pcp::storage::main {

namespace {

// ============================================================================
// Автономная обработка UTF-8, Unicode lower/NFKC и сегментация слов
// (без внешних зависимостей от libicu / Boost)
// ============================================================================

// Декодирует UTF-8 строку в последовательность кодовых точек Unicode.
std::vector<char32_t> decode_utf8(std::string_view input) {
  std::vector<char32_t> out;
  out.reserve(input.size());
  std::size_t i = 0;
  const std::size_t n = input.size();

  while (i < n) {
    const uint8_t b0 = static_cast<uint8_t>(input[i]);
    if (b0 < 0x80U) {
      out.push_back(static_cast<char32_t>(b0));
      ++i;
      continue;
    }

    if ((b0 & 0xE0U) == 0xC0U && i + 1 < n) {
      const uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
      if ((b1 & 0xC0U) == 0x80U) {
        const char32_t cp =
            (static_cast<char32_t>(b0 & 0x1FU) << 6U) |
            static_cast<char32_t>(b1 & 0x3FU);
        if (cp >= 0x80U) {
          out.push_back(cp);
          i += 2;
          continue;
        }
      }
    } else if ((b0 & 0xF0U) == 0xE0U && i + 2 < n) {
      const uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(input[i + 2]);
      if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U) {
        const char32_t cp =
            (static_cast<char32_t>(b0 & 0x0FU) << 12U) |
            (static_cast<char32_t>(b1 & 0x3FU) << 6U) |
            static_cast<char32_t>(b2 & 0x3FU);
        if (cp >= 0x800U && (cp < 0xD800U || cp > 0xDFFFU)) {
          out.push_back(cp);
          i += 3;
          continue;
        }
      }
    } else if ((b0 & 0xF8U) == 0xF0U && i + 3 < n) {
      const uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
      const uint8_t b2 = static_cast<uint8_t>(input[i + 2]);
      const uint8_t b3 = static_cast<uint8_t>(input[i + 3]);
      if ((b1 & 0xC0U) == 0x80U && (b2 & 0xC0U) == 0x80U &&
          (b3 & 0xC0U) == 0x80U) {
        const char32_t cp =
            (static_cast<char32_t>(b0 & 0x07U) << 18U) |
            (static_cast<char32_t>(b1 & 0x3FU) << 12U) |
            (static_cast<char32_t>(b2 & 0x3FU) << 6U) |
            static_cast<char32_t>(b3 & 0x3FU);
        if (cp >= 0x10000U && cp <= 0x10FFFFU) {
          out.push_back(cp);
          i += 4;
          continue;
        }
      }
    }

    // Некорректный байт UTF-8 заменяем на U+FFFD и продвигаемся на 1 байт.
    out.push_back(U'\uFFFD');
    ++i;
  }

  return out;
}

// Кодирует последовательность кодовых точек Unicode в UTF-8 строку.
std::string encode_utf8(const std::vector<char32_t>& cps) {
  std::string out;
  out.reserve(cps.size());
  for (const char32_t cp : cps) {
    if (cp < 0x80U) {
      out.push_back(static_cast<char>(cp));
    } else if (cp < 0x800U) {
      out.push_back(static_cast<char>(0xC0U | ((cp >> 6U) & 0x1FU)));
      out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp < 0x10000U) {
      out.push_back(static_cast<char>(0xE0U | ((cp >> 12U) & 0x0FU)));
      out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
      out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    } else if (cp <= 0x10FFFFU) {
      out.push_back(static_cast<char>(0xF0U | ((cp >> 18U) & 0x07U)));
      out.push_back(static_cast<char>(0x80U | ((cp >> 12U) & 0x3FU)));
      out.push_back(static_cast<char>(0x80U | ((cp >> 6U) & 0x3FU)));
      out.push_back(static_cast<char>(0x80U | (cp & 0x3FU)));
    }
  }
  return out;
}

// Приведение кодовой точки Unicode к нижнему регистру (ASCII, Latin, Greek, Cyrillic, Fullwidth).
char32_t unicode_to_lower(char32_t cp) noexcept {
  if (cp >= U'A' && cp <= U'Z') {
    return cp + 0x20U;
  }
  // Latin-1 Supplement (À-Ö, Ø-Þ).
  if ((cp >= 0x00C0U && cp <= 0x00D6U) || (cp >= 0x00D8U && cp <= 0x00DEU)) {
    return cp + 0x20U;
  }
  // Latin Extended-A.
  if (cp >= 0x0100U && cp <= 0x012EU && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  if (cp == 0x0130U) {
    return U'i';
  }
  if (cp >= 0x0132U && cp <= 0x0136U && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  if (cp >= 0x0139U && cp <= 0x0147U && (cp % 2U == 1U)) {
    return cp + 1U;
  }
  if (cp >= 0x014AU && cp <= 0x0176U && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  if (cp == 0x0178U) {
    return 0x00FFU;  // Ÿ -> ÿ
  }
  if (cp >= 0x0179U && cp <= 0x017DU && (cp % 2U == 1U)) {
    return cp + 1U;
  }
  // Latin Extended-B (включая Ǆ/ǅ -> ǆ, Ǉ/ǈ -> ǉ, Ǌ/ǋ -> ǌ).
  if (cp == 0x01C4U || cp == 0x01C5U) {
    return 0x01C6U;
  }
  if (cp == 0x01C7U || cp == 0x01C8U) {
    return 0x01C9U;
  }
  if (cp == 0x01CAU || cp == 0x01CBU) {
    return 0x01CCU;
  }
  if (cp >= 0x01CDU && cp <= 0x01DBU && (cp % 2U == 1U)) {
    return cp + 1U;
  }
  if (cp >= 0x01DEU && cp <= 0x01EEU && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  if (cp == 0x01F1U || cp == 0x01F2U) {
    return 0x01F3U;
  }
  if (cp == 0x01F4U) {
    return 0x01F5U;
  }
  if (cp >= 0x01F8U && cp <= 0x021EU && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  if (cp >= 0x0222U && cp <= 0x0232U && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  // Греческий алфавит.
  if (cp == 0x0386U) {
    return 0x03ACU;
  }
  if (cp >= 0x0388U && cp <= 0x038AU) {
    return cp + 0x25U;
  }
  if (cp == 0x038CU) {
    return 0x03CCU;
  }
  if (cp == 0x038EU || cp == 0x038FU) {
    return cp + 0x3FU;
  }
  if ((cp >= 0x0391U && cp <= 0x03A1U) || (cp >= 0x03A3U && cp <= 0x03ABU)) {
    return cp + 0x20U;
  }
  // Кириллица (Ё, Ѐ-Џ, А-Я, расширенная кириллица).
  if (cp >= 0x0400U && cp <= 0x040FU) {
    return cp + 0x50U;
  }
  if (cp >= 0x0410U && cp <= 0x042FU) {
    return cp + 0x20U;
  }
  if (cp >= 0x0460U && cp <= 0x0480U && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  if (cp >= 0x048AU && cp <= 0x04BEU && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  if (cp >= 0x04C1U && cp <= 0x04CDU && (cp % 2U == 1U)) {
    return cp + 1U;
  }
  if (cp >= 0x04D0U && cp <= 0x052EU && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  // Latin Extended Additional.
  if (cp >= 0x1E00U && cp <= 0x1E94U && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  if (cp >= 0x1EA0U && cp <= 0x1EFEU && (cp % 2U == 0U)) {
    return cp + 1U;
  }
  // Полноширинная латиница (Ａ-Ｚ -> ａ-ｚ).
  if (cp >= 0xFF21U && cp <= 0xFF3AU) {
    return cp + 0x20U;
  }
  return cp;
}

// Совместимое разложение кодовой точки (NFKC compatibility decomposition).
void nfkc_decompose_cp(char32_t cp, std::vector<char32_t>& out) {
  // Пробельные разделители Unicode -> обычный пробел.
  if (cp == 0x00A0U || (cp >= 0x2000U && cp <= 0x200AU) || cp == 0x202FU ||
      cp == 0x205FU || cp == 0x3000U) {
    out.push_back(U' ');
    return;
  }
  // Полноширинные символы ASCII (U+FF01..U+FF5E).
  if (cp >= 0xFF01U && cp <= 0xFF5EU) {
    out.push_back(unicode_to_lower(cp - 0xFEE0U));
    return;
  }
  // Надстрочные и подстрочные цифры (⁰-⁹, ₀-₉), обведённые цифры (⓪, ①-⑨).
  switch (cp) {
    case 0x00B2U:
      out.push_back(U'2');
      return;
    case 0x00B3U:
      out.push_back(U'3');
      return;
    case 0x00B9U:
      out.push_back(U'1');
      return;
    case 0x2070U:
      out.push_back(U'0');
      return;
    case 0x2071U:
      out.push_back(U'i');
      return;
    case 0x24EAU:
      out.push_back(U'0');
      return;
    // Диграфы и лигатуры (включая примеры из документации Synapse: ǆ -> dž).
    case 0x01C6U:
      out.push_back(U'd');
      out.push_back(0x017EU);  // ž
      return;
    case 0x01C9U:
      out.push_back(U'l');
      out.push_back(U'j');
      return;
    case 0x01CCU:
      out.push_back(U'n');
      out.push_back(U'j');
      return;
    case 0x01F3U:
      out.push_back(U'd');
      out.push_back(U'z');
      return;
    case 0x0133U:
      out.push_back(U'i');
      out.push_back(U'j');
      return;
    case 0xFB00U:
      out.push_back(U'f');
      out.push_back(U'f');
      return;
    case 0xFB01U:
      out.push_back(U'f');
      out.push_back(U'i');
      return;
    case 0xFB02U:
      out.push_back(U'f');
      out.push_back(U'l');
      return;
    case 0xFB03U:
      out.push_back(U'f');
      out.push_back(U'f');
      out.push_back(U'i');
      return;
    case 0xFB04U:
      out.push_back(U'f');
      out.push_back(U'f');
      out.push_back(U'l');
      return;
    default:
      break;
  }
  if (cp >= 0x2074U && cp <= 0x2079U) {
    out.push_back(U'4' + (cp - 0x2074U));
    return;
  }
  if (cp >= 0x2080U && cp <= 0x2089U) {
    out.push_back(U'0' + (cp - 0x2080U));
    return;
  }
  if (cp >= 0x2460U && cp <= 0x2468U) {
    out.push_back(U'1' + (cp - 0x2460U));
    return;
  }

  out.push_back(cp);
}

// Каноническая композиция пары (базовый символ + комбинирующий диакритический знак) для NFC/NFKC.
std::optional<char32_t> nfc_compose_pair(char32_t base, char32_t comb) noexcept {
  switch (comb) {
    case 0x0300U:  // COMBINING GRAVE ACCENT
      switch (base) {
        case U'a': return 0x00E0U;
        case U'e': return 0x00E8U;
        case U'i': return 0x00ECU;
        case U'o': return 0x00F2U;
        case U'u': return 0x00F9U;
        case 0x0435U: return 0x0450U;  // е + grave -> ѐ
        case 0x0438U: return 0x045DU;  // и + grave -> ѝ
        default: return std::nullopt;
      }
    case 0x0301U:  // COMBINING ACUTE ACCENT
      switch (base) {
        case U'a': return 0x00E1U;
        case U'e': return 0x00E9U;  // e + ´ -> é
        case U'i': return 0x00EDU;
        case U'o': return 0x00F3U;
        case U'u': return 0x00FAU;
        case U'y': return 0x00FDU;
        case U'c': return 0x0107U;
        case U'l': return 0x013AU;
        case U'n': return 0x0144U;
        case U'r': return 0x0155U;
        case U's': return 0x015BU;
        case U'z': return 0x017AU;
        case 0x03B1U: return 0x03ACU;
        case 0x03B5U: return 0x03ADU;
        case 0x03B7U: return 0x03AEU;
        case 0x03B9U: return 0x03AFU;
        case 0x03BFU: return 0x03CCU;
        case 0x03C5U: return 0x03CDU;
        case 0x03C9U: return 0x03CEU;
        case 0x0433U: return 0x0453U;
        case 0x043AU: return 0x045CU;
        default: return std::nullopt;
      }
    case 0x0302U:  // COMBINING CIRCUMFLEX ACCENT
      switch (base) {
        case U'a': return 0x00E2U;
        case U'e': return 0x00EAU;
        case U'i': return 0x00EEU;
        case U'o': return 0x00F4U;
        case U'u': return 0x00FBU;
        case U'c': return 0x0109U;
        case U'g': return 0x011DU;
        case U'h': return 0x0125U;
        case U'j': return 0x0135U;
        case U's': return 0x015DU;
        case U'w': return 0x0175U;
        case U'y': return 0x0177U;
        default: return std::nullopt;
      }
    case 0x0303U:  // COMBINING TILDE
      switch (base) {
        case U'a': return 0x00E3U;
        case U'n': return 0x00F1U;
        case U'o': return 0x00F5U;
        case U'i': return 0x0129U;
        case U'u': return 0x0169U;
        default: return std::nullopt;
      }
    case 0x0304U:  // COMBINING MACRON
      switch (base) {
        case U'a': return 0x0101U;
        case U'e': return 0x0113U;
        case U'i': return 0x012BU;
        case U'o': return 0x014DU;
        case U'u': return 0x016BU;
        default: return std::nullopt;
      }
    case 0x0306U:  // COMBINING BREVE
      switch (base) {
        case U'a': return 0x0103U;
        case U'e': return 0x0115U;
        case U'g': return 0x011FU;
        case U'i': return 0x012DU;
        case U'o': return 0x014FU;
        case U'u': return 0x016DU;
        case 0x0438U: return 0x0439U;  // и + breve -> й
        case 0x0443U: return 0x045EU;  // у + breve -> ў
        default: return std::nullopt;
      }
    case 0x0307U:  // COMBINING DOT ABOVE
      switch (base) {
        case U'c': return 0x010BU;
        case U'e': return 0x0117U;
        case U'g': return 0x0121U;
        case U'z': return 0x017CU;
        default: return std::nullopt;
      }
    case 0x0308U:  // COMBINING DIAERESIS
      switch (base) {
        case U'a': return 0x00E4U;
        case U'e': return 0x00EBU;
        case U'i': return 0x00EFU;
        case U'o': return 0x00F6U;
        case U'u': return 0x00FCU;
        case U'y': return 0x00FFU;
        case 0x03B9U: return 0x03CAU;
        case 0x03C5U: return 0x03CBU;
        case 0x0435U: return 0x0451U;  // е + diaeresis -> ё
        case 0x0456U: return 0x0457U;  // і + diaeresis -> ї
        default: return std::nullopt;
      }
    case 0x030AU:  // COMBINING RING ABOVE
      switch (base) {
        case U'a': return 0x00E5U;
        case U'u': return 0x016FU;
        default: return std::nullopt;
      }
    case 0x030BU:  // COMBINING DOUBLE ACUTE ACCENT
      switch (base) {
        case U'o': return 0x0151U;
        case U'u': return 0x0171U;
        default: return std::nullopt;
      }
    case 0x030CU:  // COMBINING CARON
      switch (base) {
        case U'c': return 0x010DU;
        case U'd': return 0x010FU;
        case U'e': return 0x011BU;
        case U'l': return 0x013EU;
        case U'n': return 0x0148U;
        case U'r': return 0x0159U;
        case U's': return 0x0161U;
        case U't': return 0x0165U;
        case U'z': return 0x017EU;
        default: return std::nullopt;
      }
    case 0x0327U:  // COMBINING CEDILLA
      switch (base) {
        case U'c': return 0x00E7U;
        case U'g': return 0x0123U;
        case U'k': return 0x0137U;
        case U'l': return 0x013CU;
        case U'n': return 0x0146U;
        case U'r': return 0x0157U;
        case U's': return 0x015FU;
        case U't': return 0x0163U;
        default: return std::nullopt;
      }
    case 0x0328U:  // COMBINING OGONEK
      switch (base) {
        case U'a': return 0x0105U;
        case U'e': return 0x0119U;
        case U'i': return 0x012FU;
        case U'u': return 0x0173U;
        default: return std::nullopt;
      }
    default:
      return std::nullopt;
  }
}

bool is_combining_mark(char32_t cp) noexcept {
  return (cp >= 0x0300U && cp <= 0x036FU) || (cp >= 0x1AB0U && cp <= 0x1AFFU) ||
         (cp >= 0x1DC0U && cp <= 0x1DFFU) || (cp >= 0x20D0U && cp <= 0x20FFU) ||
         (cp >= 0xFE20U && cp <= 0xFE2FU);
}

bool is_unicode_whitespace(char32_t cp) noexcept {
  return cp == U' ' || cp == U'\t' || cp == U'\n' || cp == U'\r' ||
         cp == U'\f' || cp == U'\v' || cp == 0x0085U || cp == 0x00A0U ||
         cp == 0x1680U || (cp >= 0x2000U && cp <= 0x200AU) || cp == 0x2028U ||
         cp == 0x2029U || cp == 0x202FU || cp == 0x205FU || cp == 0x3000U;
}

bool is_cjk_ideograph(char32_t cp) noexcept {
  return (cp >= 0x3400U && cp <= 0x4DBFU) || (cp >= 0x4E00U && cp <= 0x9FFFU) ||
         (cp >= 0xF900U && cp <= 0xFAFFU) || (cp >= 0x20000U && cp <= 0x2A6DFU);
}

// Проверяет, является ли кодовая точка буквой или цифрой Unicode (аналог \w без '_').
bool is_unicode_alnum(char32_t cp) noexcept {
  if ((cp >= U'a' && cp <= U'z') || (cp >= U'A' && cp <= U'Z') ||
      (cp >= U'0' && cp <= U'9')) {
    return true;
  }
  if (cp < 0x80U) {
    return false;
  }
  // Latin-1 letters (исключая × 0xD7 и ÷ 0xF7).
  if ((cp >= 0x00C0U && cp <= 0x00D6U) || (cp >= 0x00D8U && cp <= 0x00F6U) ||
      (cp >= 0x00F8U && cp <= 0x024FU)) {
    return true;
  }
  // Греческий, кириллица, армянский, иврит, арабский, сирийский, деванагари и др.
  if ((cp >= 0x0370U && cp <= 0x052FU) || (cp >= 0x0531U && cp <= 0x0587U) ||
      (cp >= 0x05D0U && cp <= 0x05EAU) || (cp >= 0x0620U && cp <= 0x06FFU) ||
      (cp >= 0x0900U && cp <= 0x137FU) || (cp >= 0x1E00U && cp <= 0x1FFFU)) {
    return true;
  }
  // Хирагана, катакана, хангыль, CJK.
  if ((cp >= 0x3040U && cp <= 0x309FU) || (cp >= 0x30A0U && cp <= 0x30FFU) ||
      (cp >= 0x3130U && cp <= 0x318FU) || (cp >= 0xAC00U && cp <= 0xD7AFU) ||
      is_cjk_ideograph(cp)) {
    return true;
  }
  return false;
}

// Аналог re.match(r"\w", s) в Python (Unicode буквы/цифры + '_').
bool starts_with_word_char(std::string_view s) {
  if (s.empty()) {
    return false;
  }
  const auto cps = decode_utf8(s);
  if (cps.empty()) {
    return false;
  }
  const char32_t first = cps[0];
  return first == U'_' || is_unicode_alnum(first);
}

std::string strip_unicode_whitespace(std::string_view s) {
  const auto cps = decode_utf8(s);
  std::size_t start = 0;
  std::size_t end = cps.size();
  while (start < end && is_unicode_whitespace(cps[start])) {
    ++start;
  }
  while (end > start && is_unicode_whitespace(cps[end - 1])) {
    --end;
  }
  if (start >= end) {
    return {};
  }
  return encode_utf8(std::vector<char32_t>(
      cps.begin() + static_cast<std::ptrdiff_t>(start),
      cps.begin() + static_cast<std::ptrdiff_t>(end)));
}

// Первичная сегментация UTF-8 строки на токены слов/пунктуации (аналог icu.parse_words).
// Знаки '-', '.', '_' выделяются отдельными токенами, чтобы логика объединения из
// _parse_words_with_icu точно сохраняла user-71, example.com, foo_bar и -71.
std::vector<std::string> segment_unicode_words(std::string_view text) {
  const auto cps = decode_utf8(text);
  std::vector<std::string> parts;
  std::size_t i = 0;
  const std::size_t n = cps.size();

  while (i < n) {
    const char32_t cp = cps[i];
    if (is_unicode_whitespace(cp)) {
      std::vector<char32_t> ws;
      while (i < n && is_unicode_whitespace(cps[i])) {
        ws.push_back(cps[i++]);
      }
      parts.push_back(encode_utf8(ws));
      continue;
    }

    if (is_cjk_ideograph(cp)) {
      parts.push_back(encode_utf8({cp}));
      ++i;
      continue;
    }

    if (is_unicode_alnum(cp)) {
      std::vector<char32_t> word;
      while (i < n && !is_cjk_ideograph(cps[i]) &&
             (is_unicode_alnum(cps[i]) || is_combining_mark(cps[i]))) {
        word.push_back(cps[i++]);
      }
      parts.push_back(encode_utf8(word));
      continue;
    }

    // Одиночный знак пунктуации или символ ('@', ':', '-', '.', '_', ...).
    parts.push_back(encode_utf8({cp}));
    ++i;
  }

  return parts;
}

// Заменяет все вхождения подстроки `from` на `to`.
std::string replace_all(std::string_view input,
                        std::string_view from,
                        std::string_view to) {
  if (from.empty()) {
    return std::string(input);
  }
  std::string out;
  out.reserve(input.size());
  std::size_t pos = 0;
  while (pos < input.size()) {
    const std::size_t found = input.find(from, pos);
    if (found == std::string_view::npos) {
      out.append(input.substr(pos));
      break;
    }
    out.append(input.substr(pos, found - pos));
    out.append(to);
    pos = found + from.size();
  }
  return out;
}

std::string to_lower_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const char ch : input) {
    out.push_back(static_cast<char>(
        std::tolower(static_cast<unsigned char>(ch))));
  }
  return out;
}

void save_bg_progress_txn(LoggingTransaction& txn,
                          const std::shared_ptr<BackgroundUpdater>& updates,
                          std::string_view update_name,
                          const pcp::Json& progress) {
  if (updates) {
    updates->background_update_progress_txn(txn, update_name, progress);
  } else {
    txn.execute(
        "UPDATE background_updates SET progress_json = ? WHERE update_name = ?",
        {SqlValue(pcp::util::encode_json(progress)),
         SqlValue(std::string(update_name))});
  }
}

void end_bg_update(DatabasePool& db_pool,
                   const std::shared_ptr<BackgroundUpdater>& updates,
                   std::string_view update_name) {
  if (updates) {
    updates->end_background_update(update_name);
  } else {
    (void)db_pool.simple_delete(
        "background_updates",
        SqlKeyValues{{"update_name", SqlValue(std::string(update_name))}},
        "end_background_update");
  }
}

}  // namespace

// ============================================================================
// Свободные функции нормализации и разбора поисковых запросов
// ============================================================================

std::string filter_text_for_index(std::string_view text) {
  // 1. Декодируем UTF-8, приводим к нижнему регистру и применяем NFKC-разложение.
  const auto raw_cps = decode_utf8(text);
  std::vector<char32_t> decomposed;
  decomposed.reserve(raw_cps.size());
  for (const char32_t cp : raw_cps) {
    nfkc_decompose_cp(unicode_to_lower(cp), decomposed);
  }

  // 2. Выполняем каноническую композицию (NFC) базовых символов с диакритикой.
  std::vector<char32_t> composed;
  composed.reserve(decomposed.size());
  for (const char32_t cp : decomposed) {
    if (!composed.empty() && is_combining_mark(cp)) {
      if (const auto merged = nfc_compose_pair(composed.back(), cp);
          merged.has_value()) {
        composed.back() = *merged;
        continue;
      }
    }
    composed.push_back(cp);
  }

  return encode_utf8(composed);
}

std::vector<std::string> parse_words_with_icu(std::string_view search_term) {
  // 1. Сегментируем строку и дополнительно разбиваем по '@' и ':', как в MXID.
  std::vector<std::string> results;
  for (const auto& part : segment_unicode_words(search_term)) {
    std::size_t start = 0;
    while (start <= part.size()) {
      const std::size_t sep = part.find_first_of("@:", start);
      const std::string_view piece =
          (sep == std::string_view::npos)
              ? std::string_view(part).substr(start)
              : std::string_view(part).substr(start, sep - start);
      results.push_back(strip_unicode_whitespace(piece));
      if (sep == std::string_view::npos) {
        break;
      }
      // Пропускаем повторяющиеся '@' и ':' (аналог re.split(r"[@:]+", part)).
      start = sep;
      while (start < part.size() && (part[start] == '@' || part[start] == ':')) {
        ++start;
      }
      if (start == part.size()) {
        results.emplace_back();
        break;
      }
    }
  }

  // 2. Склеиваем слова с внутренними '-', '.', '_' и отбрасываем лишнюю пунктуацию
  //    (точный перевод цикла из user_directory.py:1278-1330).
  std::vector<std::string> new_results;
  std::size_t i = 0;
  while (i < results.size()) {
    const std::string& curr = results[i];
    const std::string* prev = (i > 0) ? &results[i - 1] : nullptr;
    const std::string* next =
        (i + 1 < results.size()) ? &results[i + 1] : nullptr;
    ++i;

    if (curr.empty()) {
      continue;
    }

    if (curr == "-" || curr == "." || curr == "_") {
      std::string prefix;
      std::string suffix;

      if (next != nullptr && starts_with_word_char(*next)) {
        suffix = *next;
        ++i;  // Поглощаем следующий элемент в текущем объединении.
      } else {
        // Отбрасываем висячую пунктуацию на конце (например, "user-").
        continue;
      }

      if (prev != nullptr && !prev->empty() && starts_with_word_char(*prev) &&
          !new_results.empty()) {
        prefix = std::move(new_results.back());
        new_results.pop_back();
      }

      new_results.push_back(prefix + curr + suffix);
      continue;
    }

    if (!starts_with_word_char(curr)) {
      continue;
    }

    new_results.push_back(curr);
  }

  return new_results;
}

std::vector<std::string> parse_words(std::string_view search_term) {
  return parse_words_with_icu(search_term);
}

std::string parse_query_sqlite(std::string_view search_term) {
  const std::string filtered = filter_text_for_index(search_term);
  const auto words = parse_words(filtered);
  std::string out;
  for (std::size_t i = 0; i < words.size(); ++i) {
    if (i > 0) {
      out += " & ";
    }
    out += "(" + words[i] + "* OR " + words[i] + ")";
  }
  return out;
}

std::string parse_query_sqlite_fts5(std::string_view search_term) {
  const std::string filtered = filter_text_for_index(search_term);
  const auto words = parse_words(filtered);
  std::string out;
  for (std::size_t i = 0; i < words.size(); ++i) {
    if (i > 0) {
      out += " AND ";
    }
    const std::string escaped = replace_all(words[i], "\"", "\"\"");
    out += "(\"" + escaped + "\"* OR \"" + escaped + "\")";
  }
  return out;
}

PostgresSearchQueries parse_query_postgres(std::string_view search_term) {
  const std::string filtered = filter_text_for_index(search_term);
  const auto words = parse_words(filtered);

  std::vector<std::string> escaped_words;
  escaped_words.reserve(std::min<std::size_t>(words.size(), 10));
  for (std::size_t idx = 0; idx < words.size() && idx < 10; ++idx) {
    // Правила экранирования tsquery: удваиваем одинарные кавычки и обратные слэши.
    std::string quoted = replace_all(words[idx], "'", "''");
    quoted = replace_all(quoted, "\\", "\\\\");
    escaped_words.push_back("'" + quoted + "'");
  }

  PostgresSearchQueries queries;
  for (std::size_t i = 0; i < escaped_words.size(); ++i) {
    if (i > 0) {
      queries.full_query += " & ";
      queries.exact_query += " & ";
      queries.prefix_query += " & ";
    }
    queries.full_query += "(" + escaped_words[i] + ":* | " + escaped_words[i] + ")";
    queries.exact_query += escaped_words[i];
    queries.prefix_query += escaped_words[i] + ":*";
  }
  return queries;
}

// ============================================================================
// UserDirProfile и SearchResult
// ============================================================================

UserDirProfile UserDirProfile::make(
    std::string user_id_in,
    const std::optional<std::string>& display_name_in,
    const std::optional<std::string>& avatar_url_in) {
  return UserDirProfile{
      .user_id = std::move(user_id_in),
      .display_name = display_name_in.has_value()
                          ? pcp::util::non_null_str_or_none(*display_name_in)
                          : std::nullopt,
      .avatar_url = avatar_url_in.has_value()
                        ? pcp::util::non_null_str_or_none(*avatar_url_in)
                        : std::nullopt,
  };
}

UserDirProfile UserDirProfile::make_from_json(
    std::string user_id_in,
    const pcp::Json& display_name_json,
    const pcp::Json& avatar_url_json) {
  return UserDirProfile{
      .user_id = std::move(user_id_in),
      .display_name = pcp::util::non_null_str_or_none(display_name_json),
      .avatar_url = pcp::util::non_null_str_or_none(avatar_url_json),
  };
}

pcp::Json SearchResult::to_json() const {
  pcp::Json arr = pcp::Json::array();
  for (const auto& profile : results) {
    arr.push_back(profile.to_json());
  }
  return pcp::Json{
      {"limited", limited},
      {"results", std::move(arr)},
  };
}

// ============================================================================
// UserDirectoryBackgroundUpdateStore
// ============================================================================

UserDirectoryBackgroundUpdateStore::UserDirectoryBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    std::vector<config::ApplicationService> app_services)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      updates_(std::move(updates)),
      app_services_(std::move(app_services)) {
  if (app_services_.empty() &&
      !config.appservice.app_service_config_files.empty()) {
    try {
      app_services_ = config::load_appservices(
          server_name_, config.appservice.app_service_config_files);
    } catch (const std::exception& e) {
      pcp::logging::get_logger("synapse.storage.databases.main.user_directory")
          ->warningf("Failed to load appservice configs in UserDirectoryStore: %s",
                     e.what());
    }
  }

  if (updates_) {
    register_background_updates(*updates_);
  }
}

UserDirectoryBackgroundUpdateStore::UserDirectoryBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    std::vector<config::ApplicationService> app_services)
    : UserDirectoryBackgroundUpdateStore(std::move(database),
                                         nullptr,
                                         clock,
                                         config,
                                         std::move(updates),
                                         std::move(cache_invalidation_stream),
                                         std::move(app_services)) {}

void UserDirectoryBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updates) {
  updates.register_background_update_handler(
      "populate_user_directory_createtables",
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return this->populate_user_directory_createtables(progress, batch_size);
      });
  updates.register_background_update_handler(
      "populate_user_directory_process_rooms",
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return this->populate_user_directory_process_rooms(progress, batch_size);
      });
  updates.register_background_update_handler(
      "populate_user_directory_process_users",
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return this->populate_user_directory_process_users(progress, batch_size);
      });
  updates.register_background_update_handler(
      "populate_user_directory_cleanup",
      [this](const pcp::Json& progress, int64_t batch_size) -> int64_t {
        return this->populate_user_directory_cleanup(progress, batch_size);
      });
}

void UserDirectoryBackgroundUpdateStore::set_background_updater(
    std::shared_ptr<BackgroundUpdater> updates) {
  updates_ = std::move(updates);
  if (updates_) {
    register_background_updates(*updates_);
  }
}

void UserDirectoryBackgroundUpdateStore::set_app_services(
    std::vector<config::ApplicationService> app_services) {
  std::lock_guard<std::mutex> lock(app_services_mutex_);
  app_services_ = std::move(app_services);
}

bool UserDirectoryBackgroundUpdateStore::is_mine_id(
    std::string_view user_id) const noexcept {
  const std::size_t colon = user_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return user_id.substr(colon + 1) == server_name_;
}

int64_t
UserDirectoryBackgroundUpdateStore::get_max_stream_id_in_current_state_deltas() {
  return db_pool_->run_interaction(
      "get_max_stream_id_in_current_state_deltas",
      [](LoggingTransaction& txn) -> int64_t {
        txn.execute(
            "SELECT COALESCE(MAX(stream_id), 0) FROM current_state_delta_stream");
        const auto row = txn.fetchone();
        if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
          return sql_as_int((*row)[0]);
        }
        return 0;
      });
}

bool UserDirectoryBackgroundUpdateStore::is_host_joined(
    const std::string& room_id, const std::string& host) {
  return db_pool_->run_interaction(
      "is_host_joined",
      [&room_id, &host](LoggingTransaction& txn) -> bool {
        txn.execute(
            "SELECT state_key FROM current_state_events "
            "WHERE room_id = ? AND type = ? AND membership = ? "
            "AND state_key LIKE ?",
            {SqlValue(room_id),
             SqlValue(std::string(pcp::api::EventTypes::Member)),
             SqlValue(std::string(pcp::api::Membership::JOIN)),
             SqlValue("%:" + host)});

        for (const auto& row : txn.fetchall()) {
          if (row.empty()) {
            continue;
          }
          const std::string state_key = sql_as_str(row[0]);
          const std::size_t colon = state_key.find(':');
          if (colon != std::string::npos && state_key.substr(colon + 1) == host) {
            return true;
          }
        }
        return false;
      });
}

std::map<std::string, ProfileInfo>
UserDirectoryBackgroundUpdateStore::get_users_in_room_with_profiles(
    const std::string& room_id) {
  return db_pool_->run_interaction(
      "get_users_in_room_with_profiles",
      [&room_id](LoggingTransaction& txn) {
        txn.execute(
            "SELECT m.user_id, m.display_name, m.avatar_url "
            "FROM current_state_events AS c "
            "INNER JOIN room_memberships AS m ON c.event_id = m.event_id "
            "WHERE c.type = ? AND c.room_id = ? AND c.membership = ?",
            {SqlValue(std::string(pcp::api::EventTypes::Member)),
             SqlValue(room_id),
             SqlValue(std::string(pcp::api::Membership::JOIN))});

        std::map<std::string, ProfileInfo> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 3) {
            out.emplace(
                sql_as_str(row[0]),
                ProfileInfo{
                    .avatar_url = sql_as_opt_str(row[2]),
                    .display_name = sql_as_opt_str(row[1]),
                });
          }
        }
        return out;
      });
}

bool UserDirectoryBackgroundUpdateStore::is_app_service_user_excluded(
    const std::string& user_id) const {
  std::lock_guard<std::mutex> lock(app_services_mutex_);
  for (const auto& as : app_services_) {
    if (as.sender.to_string() == user_id || as.is_interested_in_user(user_id)) {
      return true;
    }
  }
  return false;
}

bool UserDirectoryBackgroundUpdateStore::is_support_user(
    const std::string& user_id) {
  const auto user_type = db_pool_->simple_select_one_onecol(
      "users",
      SqlKeyValues{{"name", SqlValue(user_id)}},
      "user_type",
      /*allow_none=*/true,
      "is_support_user");
  if (!user_type.has_value() || sql_is_null(*user_type)) {
    return false;
  }
  return sql_as_str(*user_type) == pcp::api::UserTypes::SUPPORT;
}

bool UserDirectoryBackgroundUpdateStore::get_user_deactivated_status(
    const std::string& user_id) {
  const auto deactivated = db_pool_->simple_select_one_onecol(
      "users",
      SqlKeyValues{{"name", SqlValue(user_id)}},
      "deactivated",
      /*allow_none=*/false,
      "get_user_deactivated_status");
  if (!deactivated.has_value() || sql_is_null(*deactivated)) {
    return false;
  }
  return sql_as_int(*deactivated) != 0;
}

pcp::types::StateMap<std::string>
UserDirectoryBackgroundUpdateStore::get_partial_filtered_current_state_ids(
    const std::string& room_id, const pcp::types::StateFilter& state_filter) {
  return db_pool_->run_interaction(
      "get_partial_filtered_current_state_ids",
      [&room_id, &state_filter](LoggingTransaction& txn) {
        auto [where_clause, where_args] = state_filter.make_sql_filter_clause();
        std::string sql =
            "SELECT type, state_key, event_id FROM current_state_events "
            "WHERE room_id = ?";
        SqlParams params;
        params.reserve(1 + where_args.size());
        params.emplace_back(room_id);
        if (!where_clause.empty()) {
          sql += " AND (" + where_clause + ")";
          for (const auto& arg : where_args) {
            params.emplace_back(arg);
          }
        }
        txn.execute(sql, params);

        pcp::types::StateMap<std::string> result;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 3) {
            result.emplace(
                pcp::types::StateKey{sql_as_str(row[0]), sql_as_str(row[1])},
                sql_as_str(row[2]));
          }
        }
        return result;
      });
}

std::optional<pcp::Json>
UserDirectoryBackgroundUpdateStore::get_event_content_for_user_dir(
    const std::string& event_id) {
  const auto raw_json = db_pool_->simple_select_one_onecol(
      "event_json",
      SqlKeyValues{{"event_id", SqlValue(event_id)}},
      "json",
      /*allow_none=*/true,
      "get_event_content_for_user_dir");
  if (!raw_json.has_value() || sql_is_null(*raw_json)) {
    return std::nullopt;
  }
  const pcp::Json parsed = db_to_json(*raw_json);
  if (!parsed.is_object()) {
    return std::nullopt;
  }
  const auto it = parsed.find("content");
  if (it == parsed.end() || !it->is_object()) {
    return pcp::Json::object();
  }
  return std::optional<pcp::Json>(*it);
}

int64_t UserDirectoryBackgroundUpdateStore::populate_user_directory_createtables(
    const pcp::Json& /*progress*/, int64_t /*batch_size*/) {
  const int64_t new_pos = get_max_stream_id_in_current_state_deltas();
  const std::string temp_prefix(USER_DIR_TEMP_TABLE);

  db_pool_->run_interaction(
      "populate_user_directory_temp_build",
      [&temp_prefix](LoggingTransaction& txn) {
        txn.execute(
            "CREATE TABLE IF NOT EXISTS " + temp_prefix +
            "_rooms AS "
            "SELECT room_id, count(*) AS events "
            "FROM current_state_events "
            "GROUP BY room_id");
        txn.execute("CREATE INDEX IF NOT EXISTS " + temp_prefix +
                    "_rooms_rm ON " + temp_prefix + "_rooms (room_id)");
        txn.execute("CREATE INDEX IF NOT EXISTS " + temp_prefix +
                    "_rooms_evs ON " + temp_prefix + "_rooms (events)");

        txn.execute("CREATE TABLE IF NOT EXISTS " + temp_prefix +
                    "_position (position BIGINT NOT NULL)");

        txn.execute("CREATE TABLE IF NOT EXISTS " + temp_prefix +
                    "_users AS SELECT name AS user_id FROM users");
        txn.execute("CREATE INDEX IF NOT EXISTS " + temp_prefix +
                    "_users_idx ON " + temp_prefix + "_users (user_id)");
      });

  db_pool_->simple_insert(
      temp_prefix + "_position",
      SqlKeyValues{{"position", SqlValue(new_pos)}},
      "populate_user_directory_createtables");

  end_bg_update(*db_pool_, updates_, "populate_user_directory_createtables");
  return 1;
}

int64_t UserDirectoryBackgroundUpdateStore::populate_user_directory_cleanup(
    const pcp::Json& /*progress*/, int64_t /*batch_size*/) {
  const std::string temp_prefix(USER_DIR_TEMP_TABLE);
  const auto pos_val = db_pool_->simple_select_one_onecol(
      temp_prefix + "_position",
      SqlKeyValues{},
      "position",
      /*allow_none=*/false,
      "populate_user_directory_cleanup");

  std::optional<int64_t> position;
  if (pos_val.has_value() && !sql_is_null(*pos_val)) {
    position = sql_as_int(*pos_val);
  }
  update_user_directory_stream_pos(position);

  db_pool_->run_interaction(
      "populate_user_directory_cleanup",
      [&temp_prefix](LoggingTransaction& txn) {
        txn.execute("DROP TABLE IF EXISTS " + temp_prefix + "_rooms");
        txn.execute("DROP TABLE IF EXISTS " + temp_prefix + "_users");
        txn.execute("DROP TABLE IF EXISTS " + temp_prefix + "_position");
      });

  end_bg_update(*db_pool_, updates_, "populate_user_directory_cleanup");
  return 1;
}

int64_t
UserDirectoryBackgroundUpdateStore::populate_user_directory_process_rooms(
    pcp::Json progress, int64_t batch_size) {
  if (!progress.is_object() || progress.empty()) {
    delete_all_from_user_dir();
    progress = pcp::Json::object();
  }

  const std::string rooms_table = std::string(USER_DIR_TEMP_TABLE) + "_rooms";

  auto rooms_to_work_on = db_pool_->run_interaction(
      "populate_user_directory_temp_read",
      [&rooms_table, &progress](
          LoggingTransaction& txn) -> std::vector<std::pair<std::string, int64_t>> {
        txn.execute("SELECT room_id, events FROM " + rooms_table +
                    " ORDER BY events DESC LIMIT 250");
        std::vector<std::pair<std::string, int64_t>> rooms;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 2) {
            rooms.emplace_back(sql_as_str(row[0]), sql_as_int(row[1]));
          }
        }
        if (rooms.empty()) {
          return {};
        }

        if (!progress.contains("remaining")) {
          txn.execute("SELECT COUNT(*) FROM " + rooms_table);
          const auto count_row = txn.fetchone();
          if (count_row.has_value() && !count_row->empty()) {
            progress["remaining"] = sql_as_int((*count_row)[0]);
          } else {
            progress["remaining"] = static_cast<int64_t>(rooms.size());
          }
        }
        return rooms;
      });

  if (rooms_to_work_on.empty()) {
    end_bg_update(*db_pool_, updates_, "populate_user_directory_process_rooms");
    return 1;
  }

  pcp::logging::get_logger("synapse.storage.databases.main.user_directory")
      ->debugf("Processing the next %zu rooms of %lld remaining",
               rooms_to_work_on.size(),
               static_cast<long long>(progress.value("remaining", int64_t{0})));

  int64_t processed_event_count = 0;

  for (const auto& [room_id, event_count] : rooms_to_work_on) {
    if (is_host_joined(room_id, server_name_)) {
      auto raw_users = get_users_in_room_with_profiles(room_id);
      std::map<std::string, ProfileInfo> users_with_profile;
      for (auto& [uid, prof] : raw_users) {
        if (!is_mine_id(uid) || should_include_local_user_in_dir(uid)) {
          users_with_profile.emplace(uid, std::move(prof));
        }
      }

      // Для удалённых пользователей обновляем профиль в user_directory;
      // локальные пользователи индексируются отдельно в populate_user_directory_process_users.
      for (const auto& [uid, prof] : users_with_profile) {
        if (is_mine_id(uid)) {
          continue;
        }
        update_profile_in_user_dir(uid, prof.display_name, prof.avatar_url);
      }

      const bool is_public = is_room_world_readable_or_publicly_joinable(room_id);
      if (is_public) {
        if (!users_with_profile.empty()) {
          std::vector<std::string> public_user_ids;
          public_user_ids.reserve(users_with_profile.size());
          for (const auto& [uid, _] : users_with_profile) {
            public_user_ids.push_back(uid);
          }
          add_users_in_public_rooms(room_id, public_user_ids);
        }
      } else {
        std::set<std::pair<std::string, std::string>> to_insert;
        for (const auto& [uid, _] : users_with_profile) {
          if (!is_mine_id(uid)) {
            continue;
          }
          for (const auto& [other_uid, __] : users_with_profile) {
            if (uid == other_uid) {
              continue;
            }
            to_insert.emplace(uid, other_uid);
            if (to_insert.size() >= SHARE_PRIVATE_WORKING_SET) {
              add_users_who_share_private_room(room_id, to_insert);
              to_insert.clear();
            }
          }
        }
        if (!to_insert.empty()) {
          add_users_who_share_private_room(room_id, to_insert);
          to_insert.clear();
        }
      }
    }

    db_pool_->simple_delete_one(
        rooms_table,
        SqlKeyValues{{"room_id", SqlValue(room_id)}},
        "populate_user_directory_process_rooms");

    progress["remaining"] = progress.value("remaining", int64_t{1}) - 1;
    db_pool_->run_interaction(
        "populate_user_directory", [this, &progress](LoggingTransaction& txn) {
          save_bg_progress_txn(
              txn, updates_, "populate_user_directory_process_rooms", progress);
        });

    processed_event_count += event_count;
    if (processed_event_count > batch_size) {
      break;
    }
  }

  db_pool_->run_interaction(
      "populate_user_directory", [this, &progress](LoggingTransaction& txn) {
        save_bg_progress_txn(
            txn, updates_, "populate_user_directory_process_rooms", progress);
      });

  return processed_event_count;
}

int64_t
UserDirectoryBackgroundUpdateStore::populate_user_directory_process_users(
    pcp::Json progress, int64_t batch_size) {
  if (!progress.is_object()) {
    progress = pcp::Json::object();
  }

  const std::string users_table = std::string(USER_DIR_TEMP_TABLE) + "_users";

  const std::optional<int64_t> processed_count = db_pool_->run_interaction(
      "populate_user_directory_temp",
      [this, &users_table, &progress, batch_size](
          LoggingTransaction& txn) -> std::optional<int64_t> {
        // ORDER BY в подзапросе заставляет PostgreSQL использовать индекс.
        txn.execute(
            "DELETE FROM " + users_table +
            " WHERE user_id IN ("
            "SELECT user_id FROM " +
            users_table +
            " ORDER BY user_id LIMIT ?) "
            "RETURNING user_id",
            {SqlValue(batch_size)});

        std::vector<std::string> users_to_work_on;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            users_to_work_on.push_back(sql_as_str(row[0]));
          }
        }
        if (users_to_work_on.empty()) {
          return std::nullopt;
        }

        if (!progress.contains("remaining")) {
          txn.execute("SELECT COUNT(*) FROM " + users_table);
          const auto count_row = txn.fetchone();
          if (count_row.has_value() && !count_row->empty()) {
            progress["remaining"] = sql_as_int((*count_row)[0]);
          } else {
            progress["remaining"] = int64_t{0};
          }
        }

        pcp::logging::get_logger("synapse.storage.databases.main.user_directory")
            ->debugf(
                "Processing the next %zu users of %lld remaining",
                users_to_work_on.size(),
                static_cast<long long>(progress.value("remaining", int64_t{0})));

        const auto users_to_insert =
            filter_local_users_for_dir_txn(txn, users_to_work_on);

        SqlParams insert_id_params;
        insert_id_params.reserve(users_to_insert.size());
        for (const auto& uid : users_to_insert) {
          insert_id_params.emplace_back(uid);
        }

        const auto profile_rows = txn.simple_select_many_txn(
            "profiles",
            "full_user_id",
            insert_id_params,
            SqlKeyValues{},
            {"full_user_id", "displayname", "avatar_url"});

        std::map<std::string, UserDirProfile> profiles;
        for (const auto& row : profile_rows) {
          if (row.size() >= 3) {
            const std::string uid = sql_as_str(row[0]);
            profiles.emplace(
                uid,
                UserDirProfile::make(
                    uid, sql_as_opt_str(row[1]), sql_as_opt_str(row[2])));
          }
        }

        std::vector<UserDirProfile> profiles_to_insert;
        profiles_to_insert.reserve(users_to_insert.size());
        for (const auto& uid : users_to_insert) {
          const auto it = profiles.find(uid);
          if (it != profiles.end()) {
            profiles_to_insert.push_back(it->second);
          } else {
            profiles_to_insert.push_back(UserDirProfile::make(uid));
          }
        }

        update_profiles_in_user_dir_txn(txn, profiles_to_insert);

        progress["remaining"] =
            progress.value("remaining", int64_t{0}) -
            static_cast<int64_t>(users_to_work_on.size());
        save_bg_progress_txn(
            txn, updates_, "populate_user_directory_process_users", progress);

        return static_cast<int64_t>(users_to_work_on.size());
      });

  if (!processed_count.has_value() || *processed_count == 0) {
    end_bg_update(*db_pool_, updates_, "populate_user_directory_process_users");
    return 1;
  }

  return *processed_count;
}

bool UserDirectoryBackgroundUpdateStore::should_include_local_user_in_dir(
    const std::string& user) {
  // Исключаем sender_localpart и пользователей пространств имён appservice.
  if (is_app_service_user_excluded(user)) {
    return false;
  }

  // Пользователи поддержки (support) предназначены для диагностики.
  if (is_support_user(user)) {
    return false;
  }

  // Деактивированные и отсутствующие пользователи не должны попадать в каталог.
  try {
    if (get_user_deactivated_status(user)) {
      return false;
    }
  } catch (const pcp::api::StoreError&) {
    return false;
  }

  return true;
}

std::vector<std::string>
UserDirectoryBackgroundUpdateStore::filter_local_users_for_dir_txn(
    LoggingTransaction& txn, const std::vector<std::string>& users) {
  SqlParams filtered_params;
  filtered_params.reserve(users.size());
  for (const auto& user : users) {
    if (!is_app_service_user_excluded(user)) {
      filtered_params.emplace_back(user);
    }
  }

  if (filtered_params.empty()) {
    return {};
  }

  const auto rows = txn.simple_select_many_txn(
      "users",
      "name",
      filtered_params,
      SqlKeyValues{{"deactivated", SqlValue(int64_t{0})}},
      {"name", "user_type"});

  std::vector<std::string> out;
  out.reserve(rows.size());
  for (const auto& row : rows) {
    if (row.size() >= 2) {
      const auto user_type = sql_as_opt_str(row[1]);
      if (!user_type.has_value() ||
          *user_type != pcp::api::UserTypes::SUPPORT) {
        out.push_back(sql_as_str(row[0]));
      }
    }
  }
  return out;
}

bool UserDirectoryBackgroundUpdateStore::
    is_room_world_readable_or_publicly_joinable(const std::string& room_id) {
  const auto filter = pcp::types::StateFilter::from_types({
      {std::string(pcp::api::EventTypes::JoinRules), std::string("")},
      {std::string(pcp::api::EventTypes::RoomHistoryVisibility), std::string("")},
  });

  const auto current_state_ids =
      get_partial_filtered_current_state_ids(room_id, filter);

  const pcp::types::StateKey join_rules_key{
      std::string(pcp::api::EventTypes::JoinRules), ""};
  if (const auto it = current_state_ids.find(join_rules_key);
      it != current_state_ids.end()) {
    if (const auto content = get_event_content_for_user_dir(it->second);
        content.has_value() && content->is_object()) {
      const auto jr = content->find("join_rule");
      if (jr != content->end() && jr->is_string() &&
          jr->get_ref<const std::string&>() == pcp::api::JoinRules::PUBLIC) {
        return true;
      }
    }
  }

  const pcp::types::StateKey hist_vis_key{
      std::string(pcp::api::EventTypes::RoomHistoryVisibility), ""};
  if (const auto it = current_state_ids.find(hist_vis_key);
      it != current_state_ids.end()) {
    if (const auto content = get_event_content_for_user_dir(it->second);
        content.has_value() && content->is_object()) {
      const auto hv = content->find("history_visibility");
      if (hv != content->end() && hv->is_string() &&
          hv->get_ref<const std::string&>() ==
              pcp::api::HistoryVisibility::WORLD_READABLE) {
        return true;
      }
    }
  }

  return false;
}

void UserDirectoryBackgroundUpdateStore::
    set_remote_user_profile_in_user_dir_stale(const std::string& user_id,
                                              int64_t next_try_at_ms,
                                              int64_t retry_counter) {
  if (is_mine_id(user_id)) {
    throw std::invalid_argument("Can't mark a local user as a stale remote user.");
  }

  const std::string remote_server = pcp::types::UserID::from_string(user_id).domain;

  (void)db_pool_->simple_upsert(
      "user_directory_stale_remote_users",
      SqlKeyValues{{"user_id", SqlValue(user_id)}},
      SqlKeyValues{
          {"next_try_at_ts", SqlValue(next_try_at_ms)},
          {"retry_counter", SqlValue(retry_counter)},
          {"user_server_name", SqlValue(remote_server)},
      },
      {},
      "",
      "set_remote_user_profile_in_user_dir_stale");
}

void UserDirectoryBackgroundUpdateStore::
    clear_remote_user_profile_in_user_dir_stale(const std::string& user_id) {
  (void)db_pool_->simple_delete(
      "user_directory_stale_remote_users",
      SqlKeyValues{{"user_id", SqlValue(user_id)}},
      "clear_remote_user_profile_in_user_dir_stale");
}

std::vector<std::string>
UserDirectoryBackgroundUpdateStore::get_remote_servers_with_profiles_to_refresh(
    int64_t now_ts, int64_t limit) {
  return db_pool_->run_interaction(
      "get_remote_servers_with_profiles_to_refresh",
      [now_ts, limit](LoggingTransaction& txn) {
        txn.execute(
            "SELECT user_server_name "
            "FROM user_directory_stale_remote_users "
            "WHERE next_try_at_ts < ? "
            "GROUP BY user_server_name "
            "ORDER BY MIN(next_try_at_ts), user_server_name "
            "LIMIT ?",
            {SqlValue(now_ts), SqlValue(limit)});

        std::vector<std::string> servers;
        for (const auto& row : txn.fetchall()) {
          if (!row.empty()) {
            servers.push_back(sql_as_str(row[0]));
          }
        }
        return servers;
      });
}

std::vector<RemoteUserToRefresh>
UserDirectoryBackgroundUpdateStore::get_remote_users_to_refresh_on_server(
    const std::string& server_name, int64_t now_ts, int64_t limit) {
  return db_pool_->run_interaction(
      "get_remote_users_to_refresh_on_server",
      [&server_name, now_ts, limit](LoggingTransaction& txn) {
        txn.execute(
            "SELECT user_id, retry_counter, next_try_at_ts "
            "FROM user_directory_stale_remote_users "
            "WHERE user_server_name = ? AND next_try_at_ts < ? "
            "ORDER BY next_try_at_ts "
            "LIMIT ?",
            {SqlValue(server_name), SqlValue(now_ts), SqlValue(limit)});

        std::vector<RemoteUserToRefresh> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 3) {
            out.push_back(RemoteUserToRefresh{
                .user_id = sql_as_str(row[0]),
                .retry_counter = sql_as_int(row[1]),
                .next_try_at_ts = sql_as_int(row[2]),
            });
          }
        }
        return out;
      });
}

void UserDirectoryBackgroundUpdateStore::update_profile_in_user_dir(
    const std::string& user_id,
    const std::optional<std::string>& display_name,
    const std::optional<std::string>& avatar_url) {
  std::vector<UserDirProfile> batch;
  batch.push_back(UserDirProfile::make(user_id, display_name, avatar_url));
  db_pool_->run_interaction(
      "update_profiles_in_user_dir",
      [this, &batch](LoggingTransaction& txn) {
        update_profiles_in_user_dir_txn(txn, batch);
      });
}

void UserDirectoryBackgroundUpdateStore::update_profiles_in_user_dir_txn(
    LoggingTransaction& txn, const std::vector<UserDirProfile>& profiles) {
  if (profiles.empty()) {
    return;
  }

  std::vector<SqlParams> key_values;
  std::vector<SqlParams> value_values;
  key_values.reserve(profiles.size());
  value_values.reserve(profiles.size());

  SqlParams remote_users;
  for (const auto& p : profiles) {
    key_values.push_back(SqlParams{SqlValue(p.user_id)});
    value_values.push_back(SqlParams{
        p.display_name.has_value() ? SqlValue(*p.display_name) : SqlValue(SQL_NULL),
        p.avatar_url.has_value() ? SqlValue(*p.avatar_url) : SqlValue(SQL_NULL),
    });
    if (!is_mine_id(p.user_id)) {
      remote_users.emplace_back(p.user_id);
    }
  }

  txn.simple_upsert_many_txn(
      "user_directory",
      {"user_id"},
      key_values,
      {"display_name", "avatar_url"},
      value_values);

  // Для удалённых пользователей сбрасываем отметку устаревшего профиля.
  if (!remote_users.empty()) {
    (void)txn.simple_delete_many_txn(
        "user_directory_stale_remote_users",
        "user_id",
        remote_users,
        SqlKeyValues{});
  }

  if (database_engine_->is_postgres()) {
    // Наивысший вес 'A' у localpart, затем 'B' у display_name, и 'D' у server_name.
    const std::string tmpl =
        "(?, "
        "setweight(to_tsvector('simple', ?), 'A') "
        "|| setweight(to_tsvector('simple', ?), 'D') "
        "|| setweight(to_tsvector('simple', COALESCE(?, '')), 'B'))";

    const std::string sql =
        "INSERT INTO user_directory_search(user_id, vector) "
        "VALUES ? ON CONFLICT (user_id) DO UPDATE SET vector = EXCLUDED.vector";

    std::vector<SqlParams> search_rows;
    search_rows.reserve(profiles.size());
    for (const auto& p : profiles) {
      SqlValue indexed_name = SQL_NULL;
      if (p.display_name.has_value() && !p.display_name->empty()) {
        indexed_name = SqlValue(filter_text_for_index(*p.display_name));
      }
      search_rows.push_back(SqlParams{
          SqlValue(p.user_id),
          SqlValue(pcp::types::get_localpart_from_id(p.user_id)),
          SqlValue(pcp::types::get_domain_from_id(p.user_id)),
          std::move(indexed_name),
      });
    }

    (void)txn.execute_values(sql, search_rows, tmpl, /*fetch=*/false);
  } else if (database_engine_->is_sqlite()) {
    std::vector<SqlParams> search_values;
    search_values.reserve(profiles.size());
    for (const auto& p : profiles) {
      if (p.display_name.has_value()) {
        const std::string index_display_name =
            filter_text_for_index(*p.display_name);
        search_values.push_back(
            SqlParams{SqlValue(p.user_id + " " + index_display_name)});
      } else {
        search_values.push_back(SqlParams{SqlValue(p.user_id)});
      }
    }

    txn.simple_upsert_many_txn(
        "user_directory_search",
        {"user_id"},
        key_values,
        {"value"},
        search_values);
  } else {
    throw std::runtime_error("Unrecognized database engine");
  }
}

void UserDirectoryBackgroundUpdateStore::add_users_who_share_private_room(
    const std::string& room_id,
    const std::vector<std::pair<std::string, std::string>>& user_id_tuples) {
  if (user_id_tuples.empty()) {
    return;
  }
  std::vector<SqlParams> key_values;
  key_values.reserve(user_id_tuples.size());
  for (const auto& [user_id, other_user_id] : user_id_tuples) {
    key_values.push_back(
        SqlParams{SqlValue(user_id), SqlValue(other_user_id), SqlValue(room_id)});
  }
  db_pool_->simple_upsert_many(
      "users_who_share_private_rooms",
      {"user_id", "other_user_id", "room_id"},
      key_values,
      {},
      {},
      "add_users_who_share_room");
}

void UserDirectoryBackgroundUpdateStore::add_users_who_share_private_room(
    const std::string& room_id,
    const std::set<std::pair<std::string, std::string>>& user_id_tuples) {
  add_users_who_share_private_room(
      room_id,
      std::vector<std::pair<std::string, std::string>>(
          user_id_tuples.begin(), user_id_tuples.end()));
}

void UserDirectoryBackgroundUpdateStore::add_users_in_public_rooms(
    const std::string& room_id, const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return;
  }
  std::vector<SqlParams> key_values;
  key_values.reserve(user_ids.size());
  for (const auto& user_id : user_ids) {
    key_values.push_back(SqlParams{SqlValue(user_id), SqlValue(room_id)});
  }
  db_pool_->simple_upsert_many(
      "users_in_public_rooms",
      {"user_id", "room_id"},
      key_values,
      {},
      {},
      "add_users_in_public_rooms");
}

void UserDirectoryBackgroundUpdateStore::add_users_in_public_rooms(
    const std::string& room_id, const std::set<std::string>& user_ids) {
  add_users_in_public_rooms(
      room_id, std::vector<std::string>(user_ids.begin(), user_ids.end()));
}

void UserDirectoryBackgroundUpdateStore::delete_all_from_user_dir() {
  db_pool_->run_interaction(
      "delete_all_from_user_dir", [this](LoggingTransaction& txn) {
        // SQLite не поддерживает TRUNCATE; на PostgreSQL TRUNCATE значительно быстрее.
        const std::string verb =
            database_engine_->is_sqlite() ? "DELETE FROM " : "TRUNCATE ";
        txn.execute(verb + "user_directory");
        txn.execute(verb + "user_directory_search");
        txn.execute(verb + "users_in_public_rooms");
        txn.execute(verb + "users_who_share_private_rooms");
      });
}

std::optional<std::pair<std::optional<std::string>, std::optional<std::string>>>
UserDirectoryBackgroundUpdateStore::get_user_in_directory(
    const std::string& user_id) {
  const auto row = db_pool_->simple_select_one(
      "user_directory",
      SqlKeyValues{{"user_id", SqlValue(user_id)}},
      {"display_name", "avatar_url"},
      /*allow_none=*/true,
      "get_user_in_directory");

  if (!row.has_value() || row->size() < 2) {
    return std::nullopt;
  }
  return std::make_pair(sql_as_opt_str((*row)[0]), sql_as_opt_str((*row)[1]));
}

void UserDirectoryBackgroundUpdateStore::update_user_directory_stream_pos(
    std::optional<int64_t> stream_id) {
  db_pool_->simple_update_one(
      "user_directory_stream_pos",
      SqlKeyValues{},
      SqlKeyValues{
          {"stream_id",
           stream_id.has_value() ? SqlValue(*stream_id) : SqlValue(SQL_NULL)},
      },
      "update_user_directory_stream_pos");
}

// ============================================================================
// UserDirectoryStore
// ============================================================================

UserDirectoryStore::UserDirectoryStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    std::vector<config::ApplicationService> app_services)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      UserDirectoryBackgroundUpdateStore(std::move(database),
                                         db_conn,
                                         clock,
                                         config,
                                         std::move(updates),
                                         std::move(cache_invalidation_stream),
                                         std::move(app_services)),
      prefer_local_users_in_search_(
          config.userdirectory.user_directory_search_prefer_local_users),
      search_all_users_(config.userdirectory.user_directory_search_all_users),
      exclude_remote_users_(
          config.userdirectory.user_directory_exclude_remote_users) {}

UserDirectoryStore::UserDirectoryStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<BackgroundUpdater> updates,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    std::vector<config::ApplicationService> app_services)
    : UserDirectoryStore(std::move(database),
                         nullptr,
                         clock,
                         config,
                         std::move(updates),
                         std::move(cache_invalidation_stream),
                         std::move(app_services)) {}

void UserDirectoryStore::remove_from_user_dir(const std::string& user_id) {
  db_pool_->run_interaction(
      "remove_from_user_dir", [&user_id](LoggingTransaction& txn) {
        (void)txn.simple_delete_txn(
            "user_directory", SqlKeyValues{{"user_id", SqlValue(user_id)}});
        (void)txn.simple_delete_txn(
            "user_directory_search", SqlKeyValues{{"user_id", SqlValue(user_id)}});
        (void)txn.simple_delete_txn(
            "users_in_public_rooms", SqlKeyValues{{"user_id", SqlValue(user_id)}});
        (void)txn.simple_delete_txn(
            "users_who_share_private_rooms",
            SqlKeyValues{{"user_id", SqlValue(user_id)}});
        (void)txn.simple_delete_txn(
            "users_who_share_private_rooms",
            SqlKeyValues{{"other_user_id", SqlValue(user_id)}});
      });
}

std::set<std::string> UserDirectoryStore::get_users_in_dir_due_to_room(
    const std::string& room_id) {
  const auto pub_vals = db_pool_->simple_select_onecol(
      "users_in_public_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "user_id",
      "get_users_in_dir_due_to_room");

  const auto priv_vals = db_pool_->simple_select_onecol(
      "users_who_share_private_rooms",
      SqlKeyValues{{"room_id", SqlValue(room_id)}},
      "other_user_id",
      "get_users_in_dir_due_to_room");

  std::set<std::string> user_ids;
  for (const auto& v : pub_vals) {
    user_ids.insert(sql_as_str(v));
  }
  for (const auto& v : priv_vals) {
    user_ids.insert(sql_as_str(v));
  }
  return user_ids;
}

void UserDirectoryStore::remove_user_who_share_room(const std::string& user_id,
                                                    const std::string& room_id) {
  db_pool_->run_interaction(
      "remove_user_who_share_room",
      [&user_id, &room_id](LoggingTransaction& txn) {
        (void)txn.simple_delete_txn(
            "users_who_share_private_rooms",
            SqlKeyValues{
                {"user_id", SqlValue(user_id)},
                {"room_id", SqlValue(room_id)},
            });
        (void)txn.simple_delete_txn(
            "users_who_share_private_rooms",
            SqlKeyValues{
                {"other_user_id", SqlValue(user_id)},
                {"room_id", SqlValue(room_id)},
            });
        (void)txn.simple_delete_txn(
            "users_in_public_rooms",
            SqlKeyValues{
                {"user_id", SqlValue(user_id)},
                {"room_id", SqlValue(room_id)},
            });
      });
}

std::vector<std::string> UserDirectoryStore::get_user_dir_rooms_user_is_in(
    const std::string& user_id) {
  const auto priv_rows = db_pool_->simple_select_onecol(
      "users_who_share_private_rooms",
      SqlKeyValues{{"user_id", SqlValue(user_id)}},
      "room_id",
      "get_rooms_user_is_in");

  const auto pub_rows = db_pool_->simple_select_onecol(
      "users_in_public_rooms",
      SqlKeyValues{{"user_id", SqlValue(user_id)}},
      "room_id",
      "get_rooms_user_is_in");

  std::set<std::string> rooms;
  for (const auto& v : pub_rows) {
    rooms.insert(sql_as_str(v));
  }
  for (const auto& v : priv_rows) {
    rooms.insert(sql_as_str(v));
  }
  return std::vector<std::string>(rooms.begin(), rooms.end());
}

std::optional<int64_t> UserDirectoryStore::get_user_directory_stream_pos() {
  const auto val = db_pool_->simple_select_one_onecol(
      "user_directory_stream_pos",
      SqlKeyValues{},
      "stream_id",
      /*allow_none=*/false,
      "get_user_directory_stream_pos");
  if (!val.has_value() || sql_is_null(*val)) {
    return std::nullopt;
  }
  return sql_as_int(*val);
}

bool UserDirectoryStore::is_sqlite_fts5_table() {
  {
    std::lock_guard<std::mutex> lock(fts_detect_mutex_);
    if (sqlite_is_fts5_.has_value()) {
      return *sqlite_is_fts5_;
    }
  }

  const bool detected_fts5 = db_pool_->run_interaction(
      "detect_user_directory_search_fts_version",
      [](LoggingTransaction& txn) -> bool {
        txn.execute(
            "SELECT sql FROM sqlite_master "
            "WHERE type = 'table' AND name = ?",
            {SqlValue(std::string("user_directory_search"))});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          return false;
        }
        const std::string ddl = to_lower_ascii(sql_as_str((*row)[0]));
        return ddl.find("using fts5") != std::string::npos;
      });

  std::lock_guard<std::mutex> lock(fts_detect_mutex_);
  sqlite_is_fts5_ = detected_fts5;
  return detected_fts5;
}

SearchResult UserDirectoryStore::search_user_dir(
    const std::string& user_id,
    const std::string& search_term,
    int64_t limit,
    bool show_locked_users) {
  if (limit <= 0) {
    return SearchResult{.limited = false, .results = {}};
  }

  std::string where_clause;
  if (search_all_users_) {
    where_clause = "d.user_id != ?";
  } else {
    where_clause =
        "("
        "EXISTS (SELECT 1 FROM users_in_public_rooms WHERE user_id = t.user_id) "
        "OR EXISTS ("
        "SELECT 1 FROM users_who_share_private_rooms "
        "WHERE user_id = ? AND other_user_id = t.user_id"
        ")"
        ")";
  }

  if (!show_locked_users) {
    where_clause += " AND (u.locked IS NULL OR u.locked = FALSE)";
  }

  // Таблица users содержит только локальных пользователей, поэтому INNER JOIN
  // исключает удалённых пользователей.
  const std::string join_type = exclude_remote_users_ ? "JOIN" : "LEFT JOIN";

  std::string sql;
  SqlParams args;

  if (database_engine_->is_postgres()) {
    const auto pg_queries = parse_query_postgres(search_term);
    if (pg_queries.full_query.empty()) {
      return SearchResult{.limited = false, .results = {}};
    }

    std::string order_case_statements;
    SqlParams ordering_args;
    if (prefer_local_users_in_search_) {
      order_case_statements =
          " * (CASE WHEN d.user_id LIKE ? THEN 2.0 ELSE 1.0 END)";
      ordering_args.emplace_back("%:" + server_name_);
    }

    sql =
        "WITH matching_users AS ("
        "SELECT user_id, vector FROM user_directory_search "
        "WHERE vector @@ to_tsquery('simple', ?) "
        "LIMIT 10000"
        ") "
        "SELECT d.user_id AS user_id, display_name, avatar_url "
        "FROM matching_users AS t "
        "INNER JOIN user_directory AS d USING (user_id) " +
        join_type +
        " users AS u ON t.user_id = u.name "
        "WHERE " +
        where_clause +
        " ORDER BY "
        "(CASE WHEN d.user_id IS NOT NULL THEN 4.0 ELSE 1.0 END) "
        "* (CASE WHEN display_name IS NOT NULL THEN 1.2 ELSE 1.0 END) "
        "* (CASE WHEN avatar_url IS NOT NULL THEN 1.2 ELSE 1.0 END) "
        "* ("
        "3 * ts_rank_cd('{0.1, 0.1, 0.9, 1.0}', vector, to_tsquery('simple', ?), 8) "
        "+ ts_rank_cd('{0.1, 0.1, 0.9, 1.0}', vector, to_tsquery('simple', ?), 8)"
        ")" +
        order_case_statements +
        " DESC, "
        "display_name IS NULL, "
        "avatar_url IS NULL "
        "LIMIT ?";

    args.reserve(5 + ordering_args.size());
    args.emplace_back(pg_queries.full_query);
    args.emplace_back(user_id);
    args.emplace_back(pg_queries.exact_query);
    args.emplace_back(pg_queries.prefix_query);
    args.insert(args.end(), ordering_args.begin(), ordering_args.end());
    args.emplace_back(limit + 1);
  } else if (database_engine_->is_sqlite()) {
    const bool use_fts5 = is_sqlite_fts5_table();
    const std::string search_query =
        use_fts5 ? parse_query_sqlite_fts5(search_term)
                 : parse_query_sqlite(search_term);
    if (search_query.empty()) {
      return SearchResult{.limited = false, .results = {}};
    }

    std::string order_statements;
    SqlParams ordering_args;
    if (prefer_local_users_in_search_) {
      order_statements = "d.user_id LIKE ? DESC, ";
      ordering_args.emplace_back("%:" + server_name_);
    }

    // Поддерживаем обе виртуальные таблицы SQLite: FTS5 (bm25) и FTS4 (rank(matchinfo)).
    const std::string rank_order =
        use_fts5 ? "bm25(user_directory_search) ASC, "
                 : "rank(matchinfo(user_directory_search)) DESC, ";

    sql =
        "SELECT d.user_id AS user_id, display_name, avatar_url "
        "FROM user_directory_search AS t "
        "INNER JOIN user_directory AS d USING (user_id) " +
        join_type +
        " users AS u ON t.user_id = u.name "
        "WHERE " +
        where_clause +
        " AND value MATCH ? "
        "ORDER BY " +
        rank_order + order_statements +
        "display_name IS NULL, "
        "avatar_url IS NULL "
        "LIMIT ?";

    args.reserve(3 + ordering_args.size());
    args.emplace_back(user_id);
    args.emplace_back(search_query);
    args.insert(args.end(), ordering_args.begin(), ordering_args.end());
    args.emplace_back(limit + 1);
  } else {
    throw std::runtime_error("Unrecognized database engine");
  }

  const auto rows = db_pool_->execute("search_user_dir", sql, args);
  const bool limited = static_cast<int64_t>(rows.size()) > limit;
  const std::size_t count =
      std::min<std::size_t>(rows.size(), static_cast<std::size_t>(limit));

  SearchResult out;
  out.limited = limited;
  out.results.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    if (rows[i].size() >= 3) {
      out.results.push_back(pcp::types::UserProfile{
          .user_id = sql_as_str(rows[i][0]),
          .display_name = sql_as_opt_str(rows[i][1]),
          .avatar_url = sql_as_opt_str(rows[i][2]),
      });
    }
  }
  return out;
}

// ============================================================================
// UserErasureWorkerStore и UserErasureStore
// ============================================================================

UserErasureWorkerStore::UserErasureWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      is_user_erased_cache_(
          pcp::util::caches::LruCacheOptions<std::string, bool>{
              .max_size = 10000,
              .clock = &clock,
              .server_name = server_name_,
              .cache_name = std::string("is_user_erased"),
          }) {
  register_erasure_caches();
}

UserErasureWorkerStore::UserErasureWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : UserErasureWorkerStore(std::move(database),
                             nullptr,
                             clock,
                             config,
                             std::move(cache_invalidation_stream)) {}

void UserErasureWorkerStore::register_erasure_caches() {
  register_cache(
      "is_user_erased",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  is_user_erased_cache_.invalidate(sql_as_str(key[0]));
                }
              },
          .invalidate_all = [this]() { is_user_erased_cache_.invalidate_all(); },
      });
}

bool UserErasureWorkerStore::is_user_erased(const std::string& user_id) {
  if (auto cached = is_user_erased_cache_.get(user_id); cached.has_value()) {
    return *cached;
  }

  const auto result = db_pool_->simple_select_onecol(
      "erased_users",
      SqlKeyValues{{"user_id", SqlValue(user_id)}},
      "1",
      "is_user_erased");

  const bool erased = !result.empty();
  is_user_erased_cache_.set(user_id, erased);
  return erased;
}

std::map<std::string, bool> UserErasureWorkerStore::are_users_erased(
    const std::vector<std::string>& user_ids) {
  std::map<std::string, bool> results;
  std::vector<std::string> missing;
  std::unordered_set<std::string> missing_seen;

  for (const auto& uid : user_ids) {
    if (results.contains(uid)) {
      continue;
    }
    if (auto cached = is_user_erased_cache_.get(uid); cached.has_value()) {
      results.emplace(uid, *cached);
    } else if (missing_seen.insert(uid).second) {
      missing.push_back(uid);
    }
  }

  if (!missing.empty()) {
    SqlParams params;
    params.reserve(missing.size());
    for (const auto& uid : missing) {
      params.emplace_back(uid);
    }

    const auto rows = db_pool_->simple_select_many_batch(
        "erased_users",
        "user_id",
        params,
        {"user_id"},
        SqlKeyValues{},
        "are_users_erased");

    std::unordered_set<std::string> erased_users;
    erased_users.reserve(rows.size());
    for (const auto& row : rows) {
      if (!row.empty()) {
        erased_users.insert(sql_as_str(row[0]));
      }
    }

    for (const auto& uid : missing) {
      const bool erased = erased_users.contains(uid);
      is_user_erased_cache_.set(uid, erased);
      results.emplace(uid, erased);
    }
  }

  return results;
}

std::map<std::string, bool> UserErasureWorkerStore::are_users_erased(
    const std::set<std::string>& user_ids) {
  return are_users_erased(
      std::vector<std::string>(user_ids.begin(), user_ids.end()));
}

void UserErasureWorkerStore::mark_user_erased(const std::string& user_id) {
  db_pool_->run_interaction(
      "mark_user_erased", [this, &user_id](LoggingTransaction& txn) {
        // Сначала проверяем, есть ли пользователь уже в таблице erased_users.
        txn.execute(
            "SELECT 1 FROM erased_users WHERE user_id = ?",
            {SqlValue(user_id)});
        if (txn.fetchone().has_value()) {
          return;
        }

        txn.execute(
            "INSERT INTO erased_users (user_id) VALUES (?)",
            {SqlValue(user_id)});

        invalidate_cache_and_stream_txn(
            txn, "is_user_erased", CacheKey{SqlValue(user_id)});
      });
}

void UserErasureWorkerStore::mark_user_not_erased(const std::string& user_id) {
  db_pool_->run_interaction(
      "mark_user_not_erased", [this, &user_id](LoggingTransaction& txn) {
        txn.execute(
            "SELECT 1 FROM erased_users WHERE user_id = ?",
            {SqlValue(user_id)});
        if (!txn.fetchone().has_value()) {
          return;
        }

        txn.simple_delete_one_txn(
            "erased_users", SqlKeyValues{{"user_id", SqlValue(user_id)}});

        invalidate_cache_and_stream_txn(
            txn, "is_user_erased", CacheKey{SqlValue(user_id)});
      });
}

void UserErasureWorkerStore::invalidate_cache_and_stream_txn(
    LoggingTransaction& txn, std::string cache_name, CacheKey keys) {
  txn.call_after([this, name = std::move(cache_name), key = std::move(keys)]() {
    attempt_to_invalidate_cache(name, key);
    stream_cache_invalidation(name, key);
  });
}

UserErasureStore::UserErasureStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, db_conn, clock, config, cache_invalidation_stream),
      UserErasureWorkerStore(std::move(database),
                             db_conn,
                             clock,
                             config,
                             std::move(cache_invalidation_stream)) {}

UserErasureStore::UserErasureStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : UserErasureStore(std::move(database),
                       nullptr,
                       clock,
                       config,
                       std::move(cache_invalidation_stream)) {}

}  // namespace pcp::storage::main
