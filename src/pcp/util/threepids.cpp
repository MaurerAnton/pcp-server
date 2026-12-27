#include "pcp/util/threepids.hpp"

#include <algorithm>
#include <array>
#include <cstdint>
#include <regex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::util {

namespace {

// Кодирует кодовую точку Unicode в UTF-8 и дописывает в out.
void append_utf8_codepoint(std::uint32_t cp, std::string& out) {
  if (cp <= 0x7Fu) {
    out.push_back(static_cast<char>(cp));
  } else if (cp <= 0x7FFu) {
    out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0xFFFFu) {
    out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  } else if (cp <= 0x10FFFFu) {
    out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
    out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
  }
}

// Декодирует одну кодовую точку UTF-8; при некорректной последовательности возвращает false
// и оставляет pos неизменным.
bool decode_utf8_codepoint(std::string_view s, std::size_t& pos, std::uint32_t& cp) noexcept {
  const auto b0 = static_cast<std::uint8_t>(s[pos]);
  if (b0 <= 0x7Fu) {
    cp = b0;
    pos += 1;
    return true;
  }
  if (b0 >= 0xC2u && b0 <= 0xDFu && pos + 1 < s.size()) {
    const auto b1 = static_cast<std::uint8_t>(s[pos + 1]);
    if ((b1 & 0xC0u) == 0x80u) {
      cp = (static_cast<std::uint32_t>(b0 & 0x1Fu) << 6) |
           static_cast<std::uint32_t>(b1 & 0x3Fu);
      pos += 2;
      return true;
    }
  } else if (b0 >= 0xE0u && b0 <= 0xEFu && pos + 2 < s.size()) {
    const auto b1 = static_cast<std::uint8_t>(s[pos + 1]);
    const auto b2 = static_cast<std::uint8_t>(s[pos + 2]);
    if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
      const std::uint32_t val =
          (static_cast<std::uint32_t>(b0 & 0x0Fu) << 12) |
          (static_cast<std::uint32_t>(b1 & 0x3Fu) << 6) |
          static_cast<std::uint32_t>(b2 & 0x3Fu);
      if (val >= 0x800u && !(val >= 0xD800u && val <= 0xDFFFu)) {
        cp = val;
        pos += 3;
        return true;
      }
    }
  } else if (b0 >= 0xF0u && b0 <= 0xF4u && pos + 3 < s.size()) {
    const auto b1 = static_cast<std::uint8_t>(s[pos + 1]);
    const auto b2 = static_cast<std::uint8_t>(s[pos + 2]);
    const auto b3 = static_cast<std::uint8_t>(s[pos + 3]);
    if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u && (b3 & 0xC0u) == 0x80u) {
      const std::uint32_t val =
          (static_cast<std::uint32_t>(b0 & 0x07u) << 18) |
          (static_cast<std::uint32_t>(b1 & 0x3Fu) << 12) |
          (static_cast<std::uint32_t>(b2 & 0x3Fu) << 6) |
          static_cast<std::uint32_t>(b3 & 0x3Fu);
      if (val >= 0x10000u && val <= 0x10FFFFu) {
        cp = val;
        pos += 4;
        return true;
      }
    }
  }
  return false;
}

// Простое односимвольное приведение кодовой точки Unicode к нижнему регистру.
std::uint32_t unicode_tolower_single(std::uint32_t cp) noexcept {
  // Базовая латиница (ASCII).
  if (cp >= 'A' && cp <= 'Z') {
    return cp + 0x20u;
  }
  // Latin-1 Supplement: À..Ö (0xC0..0xD6), Ø..Þ (0xD8..0xDE).
  if ((cp >= 0x00C0u && cp <= 0x00D6u) || (cp >= 0x00D8u && cp <= 0x00DEu)) {
    return cp + 0x20u;
  }
  // Latin Extended-A.
  if (cp >= 0x0100u && cp <= 0x012Eu && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  if (cp >= 0x0132u && cp <= 0x0136u && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  if (cp >= 0x0139u && cp <= 0x0147u && (cp & 1u) == 1u) {
    return cp + 1u;
  }
  if (cp >= 0x014Au && cp <= 0x0176u && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  if (cp == 0x0178u) {
    return 0x00FFu;  // Ÿ -> ÿ
  }
  if (cp >= 0x0179u && cp <= 0x017Du && (cp & 1u) == 1u) {
    return cp + 1u;
  }
  // Греческий алфавит.
  if (cp == 0x0386u) {
    return 0x03ACu;
  }
  if (cp >= 0x0388u && cp <= 0x038Au) {
    return cp + 0x25u;
  }
  if (cp == 0x038Cu) {
    return 0x03CCu;
  }
  if (cp >= 0x038Eu && cp <= 0x038Fu) {
    return cp + 0x3Fu;
  }
  if ((cp >= 0x0391u && cp <= 0x03A1u) || (cp >= 0x03A3u && cp <= 0x03ABu)) {
    return cp + 0x20u;
  }
  // Кириллица.
  if (cp >= 0x0400u && cp <= 0x040Fu) {
    return cp + 0x50u;
  }
  if (cp >= 0x0410u && cp <= 0x042Fu) {
    return cp + 0x20u;
  }
  if (cp >= 0x0460u && cp <= 0x0480u && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  if (cp >= 0x048Au && cp <= 0x04BEu && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  if (cp >= 0x04C1u && cp <= 0x04CDu && (cp & 1u) == 1u) {
    return cp + 1u;
  }
  if (cp >= 0x04D0u && cp <= 0x04FEu && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  // Армянский алфавит.
  if (cp >= 0x0531u && cp <= 0x0556u) {
    return cp + 0x30u;
  }
  // Latin Extended Additional.
  if (cp >= 0x1E00u && cp <= 0x1E94u && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  if (cp == 0x1E9Eu) {
    return 0x00DFu;  // ẞ -> ß
  }
  if (cp >= 0x1EA0u && cp <= 0x1EFEu && (cp & 1u) == 0u) {
    return cp + 1u;
  }
  // Полноширинная латиница.
  if (cp >= 0xFF21u && cp <= 0xFF3Au) {
    return cp + 0x20u;
  }
  return cp;
}

// Проверяет, является ли символ пробельным (ASCII + распространённые Unicode-пробелы).
bool is_ascii_space(char ch) noexcept {
  return ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f';
}

std::string_view trim_whitespace(std::string_view s) noexcept {
  while (!s.empty() && is_ascii_space(s.front())) {
    s.remove_prefix(1);
  }
  while (!s.empty() && is_ascii_space(s.back())) {
    s.remove_suffix(1);
  }
  return s;
}

// Запись таблицы телефонных кодов стран ITU-T E.164 для ISO-3166-1 alpha-2.
struct CountryDialInfo {
  const char* iso;            // Двухбуквенный код ISO-3166-1 alpha-2 (в верхнем регистре).
  const char* calling_code;   // Международный код страны без '+'.
  const char* trunk_prefix;   // Национальный префикс выхода (или "", если не удаляется).
  const char* idd_prefix;     // Префикс международного набора (по умолчанию "00").
  std::uint8_t min_national;  // Минимальная длина национальной части.
  std::uint8_t max_national;  // Максимальная длина национальной части.
};

// Полная таблица кодов ISO-3166-1 alpha-2 (отсортирована по полю iso для бинарного поиска).
constexpr auto kCountryDialTable = std::to_array<CountryDialInfo>({
    {"AC", "247", "", "00", 4, 6},
    {"AD", "376", "", "00", 6, 9},
    {"AE", "971", "0", "00", 8, 9},
    {"AF", "93", "0", "00", 9, 9},
    {"AG", "1", "1", "011", 10, 10},
    {"AI", "1", "1", "011", 10, 10},
    {"AL", "355", "0", "00", 8, 9},
    {"AM", "374", "0", "00", 8, 8},
    {"AO", "244", "", "00", 9, 9},
    {"AR", "54", "0", "00", 10, 11},
    {"AS", "1", "1", "011", 10, 10},
    {"AT", "43", "0", "00", 4, 13},
    {"AU", "61", "0", "0011", 5, 10},
    {"AW", "297", "", "00", 7, 7},
    {"AX", "358", "0", "00", 5, 12},
    {"AZ", "994", "0", "00", 9, 9},
    {"BA", "387", "0", "00", 8, 9},
    {"BB", "1", "1", "011", 10, 10},
    {"BD", "880", "0", "00", 6, 10},
    {"BE", "32", "0", "00", 8, 9},
    {"BF", "226", "", "00", 8, 8},
    {"BG", "359", "0", "00", 7, 9},
    {"BH", "973", "", "00", 8, 8},
    {"BI", "257", "", "00", 8, 8},
    {"BJ", "229", "", "00", 8, 10},
    {"BL", "590", "0", "00", 9, 9},
    {"BM", "1", "1", "011", 10, 10},
    {"BN", "673", "", "00", 7, 7},
    {"BO", "591", "0", "00", 8, 8},
    {"BQ", "599", "", "00", 7, 7},
    {"BR", "55", "0", "00", 10, 11},
    {"BS", "1", "1", "011", 10, 10},
    {"BT", "975", "", "00", 7, 8},
    {"BW", "267", "", "00", 7, 8},
    {"BY", "375", "8", "810", 9, 9},
    {"BZ", "501", "", "00", 7, 7},
    {"CA", "1", "1", "011", 10, 10},
    {"CC", "61", "0", "0011", 9, 9},
    {"CD", "243", "0", "00", 7, 9},
    {"CF", "236", "", "00", 8, 8},
    {"CG", "242", "", "00", 9, 9},
    {"CH", "41", "0", "00", 9, 9},
    {"CI", "225", "", "00", 10, 10},
    {"CK", "682", "", "00", 5, 5},
    {"CL", "56", "", "00", 8, 9},
    {"CM", "237", "", "00", 8, 9},
    {"CN", "86", "0", "00", 7, 11},
    {"CO", "57", "0", "00", 8, 10},
    {"CR", "506", "", "00", 8, 8},
    {"CU", "53", "0", "119", 6, 8},
    {"CV", "238", "", "0", 7, 7},
    {"CW", "599", "", "00", 7, 8},
    {"CX", "61", "0", "0011", 9, 9},
    {"CY", "357", "", "00", 8, 8},
    {"CZ", "420", "", "00", 9, 9},
    {"DE", "49", "0", "00", 4, 13},
    {"DJ", "253", "", "00", 8, 8},
    {"DK", "45", "", "00", 8, 8},
    {"DM", "1", "1", "011", 10, 10},
    {"DO", "1", "1", "011", 10, 10},
    {"DZ", "213", "0", "00", 8, 9},
    {"EC", "593", "0", "00", 8, 9},
    {"EE", "372", "", "00", 7, 10},
    {"EG", "20", "0", "00", 8, 10},
    {"EH", "212", "0", "00", 9, 9},
    {"ER", "291", "0", "00", 7, 7},
    {"ES", "34", "", "00", 9, 9},
    {"ET", "251", "0", "00", 9, 9},
    {"FI", "358", "0", "00", 5, 12},
    {"FJ", "679", "", "00", 7, 7},
    {"FK", "500", "", "00", 5, 5},
    {"FM", "691", "", "00", 7, 7},
    {"FO", "298", "", "00", 6, 6},
    {"FR", "33", "0", "00", 9, 9},
    {"GA", "241", "", "00", 7, 8},
    {"GB", "44", "0", "00", 7, 10},
    {"GD", "1", "1", "011", 10, 10},
    {"GE", "995", "0", "00", 9, 9},
    {"GF", "594", "0", "00", 9, 9},
    {"GG", "44", "0", "00", 10, 10},
    {"GH", "233", "0", "00", 9, 9},
    {"GI", "350", "", "00", 8, 8},
    {"GL", "299", "", "00", 6, 6},
    {"GM", "220", "", "00", 7, 7},
    {"GN", "224", "", "00", 8, 9},
    {"GP", "590", "0", "00", 9, 9},
    {"GQ", "240", "", "00", 9, 9},
    {"GR", "30", "", "00", 10, 10},
    {"GT", "502", "", "00", 8, 8},
    {"GU", "1", "1", "011", 10, 10},
    {"GW", "245", "", "00", 7, 9},
    {"GY", "592", "", "001", 7, 7},
    {"HK", "852", "", "001", 8, 9},
    {"HN", "504", "", "00", 8, 8},
    {"HR", "385", "0", "00", 8, 9},
    {"HT", "509", "", "00", 8, 8},
    {"HU", "36", "06", "00", 8, 9},
    {"ID", "62", "0", "001", 7, 12},
    {"IE", "353", "0", "00", 7, 10},
    {"IL", "972", "0", "00", 8, 9},
    {"IM", "44", "0", "00", 10, 10},
    {"IN", "91", "0", "00", 8, 10},
    {"IO", "246", "", "00", 7, 7},
    {"IQ", "964", "0", "00", 8, 10},
    {"IR", "98", "0", "00", 10, 10},
    {"IS", "354", "", "00", 7, 9},
    {"IT", "39", "", "00", 6, 11},
    {"JE", "44", "0", "00", 10, 10},
    {"JM", "1", "1", "011", 10, 10},
    {"JO", "962", "0", "00", 8, 9},
    {"JP", "81", "0", "010", 9, 10},
    {"KE", "254", "0", "000", 9, 9},
    {"KG", "996", "0", "00", 9, 9},
    {"KH", "855", "0", "001", 8, 9},
    {"KI", "686", "", "00", 5, 8},
    {"KM", "269", "", "00", 7, 7},
    {"KN", "1", "1", "011", 10, 10},
    {"KP", "850", "0", "00", 7, 10},
    {"KR", "82", "0", "001", 8, 11},
    {"KW", "965", "", "00", 8, 8},
    {"KY", "1", "1", "011", 10, 10},
    {"KZ", "7", "8", "810", 10, 10},
    {"LA", "856", "0", "00", 8, 10},
    {"LB", "961", "0", "00", 7, 8},
    {"LC", "1", "1", "011", 10, 10},
    {"LI", "423", "", "00", 7, 9},
    {"LK", "94", "0", "00", 9, 9},
    {"LR", "231", "0", "00", 7, 9},
    {"LS", "266", "", "00", 8, 8},
    {"LT", "370", "0", "00", 8, 8},
    {"LU", "352", "", "00", 4, 11},
    {"LV", "371", "", "00", 8, 8},
    {"LY", "218", "0", "00", 8, 9},
    {"MA", "212", "0", "00", 9, 9},
    {"MC", "377", "", "00", 8, 9},
    {"MD", "373", "0", "00", 8, 8},
    {"ME", "382", "0", "00", 8, 9},
    {"MF", "590", "0", "00", 9, 9},
    {"MG", "261", "0", "00", 9, 9},
    {"MH", "692", "1", "011", 7, 7},
    {"MK", "389", "0", "00", 8, 8},
    {"ML", "223", "", "00", 8, 8},
    {"MM", "95", "0", "00", 7, 10},
    {"MN", "976", "0", "001", 8, 8},
    {"MO", "853", "", "00", 8, 8},
    {"MP", "1", "1", "011", 10, 10},
    {"MQ", "596", "0", "00", 9, 9},
    {"MR", "222", "", "00", 8, 8},
    {"MS", "1", "1", "011", 10, 10},
    {"MT", "356", "", "00", 8, 8},
    {"MU", "230", "", "00", 7, 8},
    {"MV", "960", "", "00", 7, 7},
    {"MW", "265", "0", "00", 7, 9},
    {"MX", "52", "", "00", 10, 10},
    {"MY", "60", "0", "00", 8, 10},
    {"MZ", "258", "", "00", 8, 9},
    {"NA", "264", "0", "00", 8, 9},
    {"NC", "687", "", "00", 6, 6},
    {"NE", "227", "", "00", 8, 8},
    {"NF", "672", "", "00", 6, 6},
    {"NG", "234", "0", "009", 7, 10},
    {"NI", "505", "", "00", 8, 8},
    {"NL", "31", "0", "00", 9, 9},
    {"NO", "47", "", "00", 8, 8},
    {"NP", "977", "0", "00", 8, 10},
    {"NR", "674", "", "00", 7, 7},
    {"NU", "683", "", "00", 4, 7},
    {"NZ", "64", "0", "00", 8, 10},
    {"OM", "968", "", "00", 8, 8},
    {"PA", "507", "", "00", 7, 8},
    {"PE", "51", "0", "00", 8, 9},
    {"PF", "689", "", "00", 8, 8},
    {"PG", "675", "", "00", 7, 8},
    {"PH", "63", "0", "00", 8, 10},
    {"PK", "92", "0", "00", 9, 10},
    {"PL", "48", "", "00", 9, 9},
    {"PM", "508", "", "00", 6, 6},
    {"PR", "1", "1", "011", 10, 10},
    {"PS", "970", "0", "00", 8, 9},
    {"PT", "351", "", "00", 9, 9},
    {"PW", "680", "", "011", 7, 7},
    {"PY", "595", "0", "00", 8, 9},
    {"QA", "974", "", "00", 8, 8},
    {"RE", "262", "0", "00", 9, 9},
    {"RO", "40", "0", "00", 9, 9},
    {"RS", "381", "0", "00", 8, 10},
    {"RU", "7", "8", "810", 10, 10},
    {"RW", "250", "0", "00", 9, 9},
    {"SA", "966", "0", "00", 9, 9},
    {"SB", "677", "", "00", 5, 7},
    {"SC", "248", "", "010", 7, 7},
    {"SD", "249", "0", "00", 9, 9},
    {"SE", "46", "0", "00", 7, 10},
    {"SG", "65", "", "001", 8, 8},
    {"SH", "290", "", "00", 4, 5},
    {"SI", "386", "0", "00", 8, 8},
    {"SJ", "47", "", "00", 8, 8},
    {"SK", "421", "0", "00", 9, 9},
    {"SL", "232", "0", "00", 8, 8},
    {"SM", "378", "", "00", 6, 10},
    {"SN", "221", "", "00", 9, 9},
    {"SO", "252", "0", "00", 7, 9},
    {"SR", "597", "", "00", 6, 7},
    {"SS", "211", "0", "00", 9, 9},
    {"ST", "239", "", "00", 7, 7},
    {"SV", "503", "", "00", 8, 8},
    {"SX", "1", "1", "011", 10, 10},
    {"SY", "963", "0", "00", 8, 9},
    {"SZ", "268", "", "00", 8, 8},
    {"TA", "290", "", "00", 4, 5},
    {"TC", "1", "1", "011", 10, 10},
    {"TD", "235", "", "00", 8, 8},
    {"TG", "228", "", "00", 8, 8},
    {"TH", "66", "0", "001", 8, 9},
    {"TJ", "992", "", "810", 9, 9},
    {"TK", "690", "", "00", 4, 7},
    {"TL", "670", "", "00", 7, 8},
    {"TM", "993", "8", "810", 8, 8},
    {"TN", "216", "", "00", 8, 8},
    {"TO", "676", "", "00", 5, 7},
    {"TR", "90", "0", "00", 10, 10},
    {"TT", "1", "1", "011", 10, 10},
    {"TV", "688", "", "00", 5, 7},
    {"TW", "886", "0", "002", 8, 9},
    {"TZ", "255", "0", "000", 9, 9},
    {"UA", "380", "0", "00", 9, 9},
    {"UG", "256", "0", "000", 9, 9},
    {"US", "1", "1", "011", 10, 10},
    {"UY", "598", "0", "00", 8, 8},
    {"UZ", "998", "8", "810", 9, 9},
    {"VA", "39", "", "00", 6, 11},
    {"VC", "1", "1", "011", 10, 10},
    {"VE", "58", "0", "00", 10, 10},
    {"VG", "1", "1", "011", 10, 10},
    {"VI", "1", "1", "011", 10, 10},
    {"VN", "84", "0", "00", 9, 10},
    {"VU", "678", "", "00", 5, 7},
    {"WF", "681", "", "00", 6, 6},
    {"WS", "685", "", "0", 5, 7},
    {"XK", "383", "0", "00", 8, 9},
    {"YE", "967", "0", "00", 7, 9},
    {"YT", "262", "0", "00", 9, 9},
    {"ZA", "27", "0", "00", 9, 9},
    {"ZM", "260", "0", "00", 9, 9},
    {"ZW", "263", "0", "00", 7, 10},
});

const CountryDialInfo* lookup_country(std::string_view iso_raw) noexcept {
  if (iso_raw.size() != 2) {
    return nullptr;
  }
  char upper[3] = {iso_raw[0], iso_raw[1], '\0'};
  for (int i = 0; i < 2; ++i) {
    if (upper[i] >= 'a' && upper[i] <= 'z') {
      upper[i] = static_cast<char>(upper[i] - 'a' + 'A');
    }
    if (upper[i] < 'A' || upper[i] > 'Z') {
      return nullptr;
    }
  }
  const std::string_view key(upper, 2);
  const auto it = std::lower_bound(
      kCountryDialTable.begin(),
      kCountryDialTable.end(),
      key,
      [](const CountryDialInfo& entry, std::string_view target) {
        return std::string_view(entry.iso) < target;
      });
  if (it != kCountryDialTable.end() && std::string_view(it->iso) == key) {
    return &(*it);
  }
  return nullptr;
}

// Проверяет, начинается ли международный номер с действительного кода страны ITU-T E.164.
bool matches_known_calling_code(std::string_view digits) noexcept {
  for (const auto& entry : kCountryDialTable) {
    const std::string_view cc(entry.calling_code);
    if (digits.size() > cc.size() && digits.substr(0, cc.size()) == cc) {
      return true;
    }
  }
  return false;
}

}  // namespace

std::string unicode_lowercase_utf8(std::string_view input) {
  std::string out;
  out.reserve(input.size());

  std::size_t pos = 0;
  while (pos < input.size()) {
    std::uint32_t cp = 0;
    if (!decode_utf8_codepoint(input, pos, cp)) {
      out.push_back(input[pos++]);
      continue;
    }
    // Турецкая заглавная İ (U+0130) в Unicode lower() переходит в i + combining dot above.
    if (cp == 0x0130u) {
      out.push_back('i');
      append_utf8_codepoint(0x0307u, out);
      continue;
    }
    append_utf8_codepoint(unicode_tolower_single(cp), out);
  }
  return out;
}

std::string unicode_casefold_utf8(std::string_view input) {
  std::string out;
  out.reserve(input.size());

  std::size_t pos = 0;
  while (pos < input.size()) {
    std::uint32_t cp = 0;
    if (!decode_utf8_codepoint(input, pos, cp)) {
      out.push_back(input[pos++]);
      continue;
    }

    // Полные многосимвольные и специальные правила Unicode CaseFolding.
    switch (cp) {
      case 0x00B5u:  // µ (MICRO SIGN) -> μ (U+03BC)
        append_utf8_codepoint(0x03BCu, out);
        break;
      case 0x00DFu:  // ß -> ss
      case 0x1E9Eu:  // ẞ -> ss
        out.append("ss");
        break;
      case 0x0130u:  // İ -> i + U+0307
        out.push_back('i');
        append_utf8_codepoint(0x0307u, out);
        break;
      case 0x0149u:  // ŉ -> U+02BC + n
        append_utf8_codepoint(0x02BCu, out);
        out.push_back('n');
        break;
      case 0x017Fu:  // ſ (LONG S) -> s
        out.push_back('s');
        break;
      case 0x03C2u:  // ς (GREEK SMALL LETTER FINAL SIGMA) -> σ (U+03C3)
        append_utf8_codepoint(0x03C3u, out);
        break;
      case 0xFB00u:  // ﬀ -> ff
        out.append("ff");
        break;
      case 0xFB01u:  // ﬁ -> fi
        out.append("fi");
        break;
      case 0xFB02u:  // ﬂ -> fl
        out.append("fl");
        break;
      case 0xFB03u:  // ﬃ -> ffi
        out.append("ffi");
        break;
      case 0xFB04u:  // ﬄ -> ffl
        out.append("ffl");
        break;
      case 0xFB05u:  // ﬅ -> st
      case 0xFB06u:  // ﬆ -> st
        out.append("st");
        break;
      default:
        append_utf8_codepoint(unicode_tolower_single(cp), out);
        break;
    }
  }
  return out;
}

std::string canonicalise_email(std::string_view address) {
  const std::string_view trimmed = trim_whitespace(address);
  const std::size_t at_pos = trimmed.find('@');
  if (at_pos == std::string_view::npos) {
    throw std::invalid_argument("Unable to parse email address");
  }
  // Запрещаем более одного символа '@'.
  if (trimmed.find('@', at_pos + 1) != std::string_view::npos) {
    throw std::invalid_argument("Unable to parse email address");
  }

  const std::string_view local = trimmed.substr(0, at_pos);
  const std::string_view domain = trimmed.substr(at_pos + 1);
  return unicode_casefold_utf8(local) + "@" + unicode_lowercase_utf8(domain);
}

std::string validate_email(std::string_view address) {
  std::string canonical = canonicalise_email(address);

  // Минимальная длина email — 3 символа ("a@b"), максимальная — MAX_EMAIL_ADDRESS_LENGTH (500).
  if (canonical.size() < MIN_EMAIL_ADDRESS_LENGTH ||
      canonical.size() > MAX_EMAIL_ADDRESS_LENGTH) {
    throw std::invalid_argument("Unable to parse email address");
  }

  const std::size_t at_pos = canonical.find('@');
  if (at_pos == 0 || at_pos + 1 >= canonical.size()) {
    throw std::invalid_argument("Unable to parse email address");
  }

  return canonical;
}

std::string validate_canonical_email(std::string_view address) {
  return validate_email(address);
}

bool is_valid_email(std::string_view address) noexcept {
  try {
    (void)validate_email(address);
    return true;
  } catch (...) {
    return false;
  }
}

bool check_3pid_allowed_constraints(
    std::string_view medium,
    std::string_view address,
    const std::vector<AllowedLocal3PidConstraint>& allowed_local_3pids) {
  if (allowed_local_3pids.empty()) {
    return true;
  }

  for (const auto& constraint : allowed_local_3pids) {
    if (constraint.medium != medium) {
      continue;
    }
    // Python re.match сопоставляет с начала строки (match_continuous).
    const std::regex pattern(constraint.pattern, std::regex::ECMAScript);
    if (std::regex_search(
            address.begin(), address.end(), pattern, std::regex_constants::match_continuous)) {
      return true;
    }
  }
  return false;
}

std::optional<std::string> country_calling_code(std::string_view iso_country) noexcept {
  const CountryDialInfo* info = lookup_country(iso_country);
  if (info == nullptr) {
    return std::nullopt;
  }
  return std::string(info->calling_code);
}

std::string phone_number_to_msisdn(std::string_view country, std::string_view number) {
  std::string_view s = trim_whitespace(number);
  if (s.empty()) {
    throw std::invalid_argument("Unable to parse phone number");
  }

  bool is_international = false;
  if (s.front() == '+') {
    is_international = true;
    s.remove_prefix(1);
  } else if (s.size() >= 3 &&
             static_cast<std::uint8_t>(s[0]) == 0xEFu &&
             static_cast<std::uint8_t>(s[1]) == 0xBCu &&
             static_cast<std::uint8_t>(s[2]) == 0x8Bu) {
    // Полноширинный плюс '＋' (U+FF0B).
    is_international = true;
    s.remove_prefix(3);
  }

  // Извлекаем цифры, отбрасывая допустимые символы форматирования.
  std::string digits;
  digits.reserve(s.size());
  for (const char ch : s) {
    if (ch >= '0' && ch <= '9') {
      digits.push_back(ch);
    } else if (ch == ' ' || ch == '-' || ch == '.' || ch == '(' || ch == ')' ||
               ch == '/' || ch == '\t' || ch == '\r' || ch == '\n') {
      continue;
    } else {
      throw std::invalid_argument("Unable to parse phone number");
    }
  }

  if (digits.empty()) {
    throw std::invalid_argument("Unable to parse phone number");
  }

  const CountryDialInfo* info = lookup_country(country);

  // Обработка явного международного префикса (например "00", "011", "810").
  if (!is_international && info != nullptr) {
    const std::string_view idd(info->idd_prefix);
    if (!idd.empty() && digits.size() > idd.size() + 4 &&
        std::string_view(digits).substr(0, idd.size()) == idd) {
      const std::string_view candidate = std::string_view(digits).substr(idd.size());
      if (matches_known_calling_code(candidate)) {
        digits = std::string(candidate);
        is_international = true;
      }
    } else if (idd != "00" && digits.size() > 6 && digits[0] == '0' && digits[1] == '0') {
      const std::string_view candidate = std::string_view(digits).substr(2);
      if (matches_known_calling_code(candidate)) {
        digits = std::string(candidate);
        is_international = true;
      }
    }
  }

  std::string e164_digits;
  if (is_international) {
    if (digits.front() == '0' || !matches_known_calling_code(digits)) {
      throw std::invalid_argument("Unable to parse phone number");
    }
    e164_digits = std::move(digits);
  } else {
    if (info == nullptr) {
      throw std::invalid_argument("Unable to parse phone number");
    }

    std::string national = digits;
    const std::string_view cc(info->calling_code);
    const std::string_view trunk(info->trunk_prefix);

    // Если номер уже начинается с международного кода выбранной страны и имеет нужную длину,
    // снимаем код страны перед повторной сборкой (поведение libphonenumber).
    bool stripped_cc = false;
    if (national.size() >= cc.size() + info->min_national &&
        national.size() <= cc.size() + info->max_national &&
        std::string_view(national).substr(0, cc.size()) == cc) {
      national.erase(0, cc.size());
      stripped_cc = true;
    }

    // Удаляем национальный trunk-префикс (например '0' в GB/DE/FR, '8' в RU, '1' в US/CA).
    if (!stripped_cc && !trunk.empty() &&
        national.size() > trunk.size() &&
        std::string_view(national).substr(0, trunk.size()) == trunk) {
      // Для односимвольного префикса '1' (NANP) или '8' (RU/KZ) снимаем его только если длина
      // превышает стандартную длину национального номера.
      if (trunk == "0" || trunk == "06" ||
          national.size() >= static_cast<std::size_t>(info->min_national) + trunk.size()) {
        national.erase(0, trunk.size());
      }
    }

    if (national.empty() || national.size() < 2) {
      throw std::invalid_argument("Unable to parse phone number");
    }

    e164_digits.reserve(cc.size() + national.size());
    e164_digits.append(cc);
    e164_digits.append(national);
  }

  // Стандарт ITU-T E.164: максимум 15 цифр, минимум 4 цифры (код страны + абонентский номер).
  if (e164_digits.size() < 4 || e164_digits.size() > 15 || e164_digits.front() == '0') {
    throw std::invalid_argument("Unable to parse phone number");
  }

  return e164_digits;
}

}  // namespace pcp::util
