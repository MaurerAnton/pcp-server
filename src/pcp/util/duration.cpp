#include "pcp/util/duration.hpp"

#include <charconv>
#include <cmath>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>

namespace pcp::util {

namespace {

constexpr std::int64_t kUsPerMs = 1'000LL;
constexpr std::int64_t kUsPerSec = 1'000'000LL;
constexpr std::int64_t kUsPerMin = 60LL * kUsPerSec;
constexpr std::int64_t kUsPerHour = 60LL * kUsPerMin;
constexpr std::int64_t kUsPerDay = 24LL * kUsPerHour;
constexpr std::int64_t kUsPerWeek = 7LL * kUsPerDay;
constexpr std::int64_t kUsPerYear = 365LL * kUsPerDay;

constexpr std::int64_t kMsPerSec = 1'000LL;
constexpr std::int64_t kMsPerMin = 60LL * kMsPerSec;
constexpr std::int64_t kMsPerHour = 60LL * kMsPerMin;
constexpr std::int64_t kMsPerDay = 24LL * kMsPerHour;
constexpr std::int64_t kMsPerWeek = 7LL * kMsPerDay;
constexpr std::int64_t kMsPerYear = 365LL * kMsPerDay;

std::string_view trim_ascii(std::string_view s) noexcept {
  while (!s.empty() &&
         (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() &&
         (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

std::string ascii_lower(std::string_view s) {
  std::string out(s);
  for (char& ch : out) {
    if (ch >= 'A' && ch <= 'Z') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
  }
  return out;
}

// Безопасное преобразование long double (микросекунды) в int64_t с проверкой переполнения.
std::int64_t checked_double_to_i64(long double val) {
  if (!std::isfinite(val)) {
    throw std::overflow_error("Duration value is not finite");
  }
  constexpr long double kMinLimit = -9.0e18L;
  constexpr long double kMaxLimit = 9.0e18L;
  if (val < kMinLimit || val > kMaxLimit) {
    throw std::overflow_error("Duration value overflows int64_t microseconds");
  }
  return static_cast<std::int64_t>(std::llround(val));
}

std::int64_t checked_add_i64(std::int64_t a, std::int64_t b) {
  if ((b > 0 && a > std::numeric_limits<std::int64_t>::max() - b) ||
      (b < 0 && a < std::numeric_limits<std::int64_t>::min() - b)) {
    throw std::overflow_error("Duration addition overflow");
  }
  return a + b;
}

std::int64_t checked_sub_i64(std::int64_t a, std::int64_t b) {
  if ((b < 0 && a > std::numeric_limits<std::int64_t>::max() + b) ||
      (b > 0 && a < std::numeric_limits<std::int64_t>::min() + b)) {
    throw std::overflow_error("Duration subtraction overflow");
  }
  return a - b;
}

std::int64_t checked_mul_i64(std::int64_t a, std::int64_t b) {
  if (a == 0 || b == 0) {
    return 0;
  }
  constexpr std::int64_t kMax = std::numeric_limits<std::int64_t>::max();
  constexpr std::int64_t kMin = std::numeric_limits<std::int64_t>::min();
  if (a > 0) {
    if (b > 0) {
      if (a > kMax / b) {
        throw std::overflow_error("Duration multiplication overflow");
      }
    } else {
      if (b < kMin / a) {
        throw std::overflow_error("Duration multiplication overflow");
      }
    }
  } else {
    if (b > 0) {
      if (a < kMin / b) {
        throw std::overflow_error("Duration multiplication overflow");
      }
    } else {
      if (a < kMax / b) {
        throw std::overflow_error("Duration multiplication overflow");
      }
    }
  }
  return a * b;
}

// Целочисленное деление с округлением вниз (к -infinity), как в Python //.
std::int64_t floor_div_i64(std::int64_t a, std::int64_t b) {
  if (b == 0) {
    throw std::domain_error("Duration division by zero");
  }
  if (a == std::numeric_limits<std::int64_t>::min() && b == -1) {
    throw std::overflow_error("Duration floor division overflow");
  }
  std::int64_t q = a / b;
  const std::int64_t r = a % b;
  if (r != 0 && ((r < 0) != (b < 0))) {
    --q;
  }
  return q;
}

// Парсит неотрицательное десятичное число (целое или с '.' / ',' дробной частью) с позиции pos.
long double parse_unsigned_number(std::string_view s, std::size_t& pos, bool allow_comma) {
  const std::size_t start = pos;
  long double int_part = 0.0L;
  std::size_t int_digits = 0;

  while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
    int_part = int_part * 10.0L + static_cast<long double>(s[pos] - '0');
    ++pos;
    ++int_digits;
  }
  if (int_digits == 0) {
    throw std::invalid_argument("Expected digit in duration near '" + std::string(s.substr(start)) + "'");
  }

  long double frac_part = 0.0L;
  if (pos < s.size() && (s[pos] == '.' || (allow_comma && s[pos] == ','))) {
    ++pos;
    long double scale = 0.1L;
    std::size_t frac_digits = 0;
    while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
      frac_part += static_cast<long double>(s[pos] - '0') * scale;
      scale *= 0.1L;
      ++pos;
      ++frac_digits;
    }
    if (frac_digits == 0) {
      throw std::invalid_argument("Expected fractional digits in duration");
    }
  }

  return int_part + frac_part;
}

// Сопоставляет текстовый суффикс человекочитаемой единицы с числом микросекунд.
std::int64_t human_unit_to_us(std::string_view unit_raw) {
  // Проверяем UTF-8 суффиксы "µs" (U+00B5) и "μs" (U+03BC) до приведения к нижнему регистру.
  if (unit_raw == "\xC2\xB5s" || unit_raw == "\xC2\xB5S" ||
      unit_raw == "\xCE\xBCs" || unit_raw == "\xCE\xBCS") {
    return 1LL;
  }

  const std::string unit = ascii_lower(unit_raw);
  if (unit == "us" || unit == "usec" || unit == "usecs" ||
      unit == "microsecond" || unit == "microseconds") {
    return 1LL;
  }
  if (unit == "ms" || unit == "msec" || unit == "msecs" ||
      unit == "millisecond" || unit == "milliseconds") {
    return kUsPerMs;
  }
  if (unit == "s" || unit == "sec" || unit == "secs" ||
      unit == "second" || unit == "seconds") {
    return kUsPerSec;
  }
  if (unit == "m" || unit == "min" || unit == "mins" ||
      unit == "minute" || unit == "minutes") {
    return kUsPerMin;
  }
  if (unit == "h" || unit == "hr" || unit == "hrs" ||
      unit == "hour" || unit == "hours") {
    return kUsPerHour;
  }
  if (unit == "d" || unit == "day" || unit == "days") {
    return kUsPerDay;
  }
  if (unit == "w" || unit == "wk" || unit == "wks" ||
      unit == "week" || unit == "weeks") {
    return kUsPerWeek;
  }
  if (unit == "y" || unit == "yr" || unit == "yrs" ||
      unit == "year" || unit == "years") {
    return kUsPerYear;
  }

  throw std::invalid_argument("Unknown duration unit '" + std::string(unit_raw) + "'");
}

}  // namespace

Duration Duration::from_seconds_f(double s) {
  if (!std::isfinite(s)) {
    throw std::invalid_argument("Duration seconds must be finite");
  }
  const long double us = static_cast<long double>(s) * static_cast<long double>(kUsPerSec);
  return Duration::from_microseconds(checked_double_to_i64(us));
}

Duration Duration::from_components(const Components& c) {
  if (!std::isfinite(c.weeks) || !std::isfinite(c.days) || !std::isfinite(c.hours) ||
      !std::isfinite(c.minutes) || !std::isfinite(c.seconds) ||
      !std::isfinite(c.milliseconds) || !std::isfinite(c.microseconds)) {
    throw std::invalid_argument("Duration components must be finite");
  }

  const long double total_us =
      static_cast<long double>(c.weeks) * static_cast<long double>(kUsPerWeek) +
      static_cast<long double>(c.days) * static_cast<long double>(kUsPerDay) +
      static_cast<long double>(c.hours) * static_cast<long double>(kUsPerHour) +
      static_cast<long double>(c.minutes) * static_cast<long double>(kUsPerMin) +
      static_cast<long double>(c.seconds) * static_cast<long double>(kUsPerSec) +
      static_cast<long double>(c.milliseconds) * static_cast<long double>(kUsPerMs) +
      static_cast<long double>(c.microseconds);

  return Duration::from_microseconds(checked_double_to_i64(total_us));
}

Duration Duration::parse_iso8601(std::string_view input) {
  const std::string_view s = trim_ascii(input);
  if (s.empty()) {
    throw std::invalid_argument("Empty ISO 8601 duration string");
  }

  std::size_t pos = 0;
  bool negative = false;
  if (s[pos] == '-') {
    negative = true;
    ++pos;
  } else if (s[pos] == '+') {
    ++pos;
  }

  if (pos >= s.size() || (s[pos] != 'P' && s[pos] != 'p')) {
    throw std::invalid_argument("ISO 8601 duration must start with 'P': '" + std::string(input) + "'");
  }
  ++pos;

  if (pos >= s.size()) {
    throw std::invalid_argument("Incomplete ISO 8601 duration: '" + std::string(input) + "'");
  }

  bool in_time = false;
  bool has_any_component = false;
  bool has_time_component = false;
  int last_date_rank = 0;
  int last_time_rank = 0;
  long double total_us = 0.0L;

  while (pos < s.size()) {
    if (s[pos] == 'T' || s[pos] == 't') {
      if (in_time) {
        throw std::invalid_argument("Duplicate 'T' in ISO 8601 duration");
      }
      in_time = true;
      ++pos;
      if (pos >= s.size()) {
        throw std::invalid_argument("Trailing 'T' without time components in ISO 8601 duration");
      }
      continue;
    }

    const long double amount = parse_unsigned_number(s, pos, /*allow_comma=*/true);
    if (pos >= s.size()) {
      throw std::invalid_argument("Missing unit designator in ISO 8601 duration");
    }

    char designator = s[pos++];
    if (designator >= 'a' && designator <= 'z') {
      designator = static_cast<char>(designator - 'a' + 'A');
    }

    if (!in_time) {
      int rank = 0;
      long double unit_us = 0.0L;
      switch (designator) {
        case 'Y':
          rank = 1;
          unit_us = static_cast<long double>(kUsPerYear);
          break;
        case 'M':
          rank = 2;
          // Стандартное приближение 30 дней для календарного месяца ISO 8601.
          unit_us = 30.0L * static_cast<long double>(kUsPerDay);
          break;
        case 'W':
          rank = 3;
          unit_us = static_cast<long double>(kUsPerWeek);
          break;
        case 'D':
          rank = 4;
          unit_us = static_cast<long double>(kUsPerDay);
          break;
        default:
          throw std::invalid_argument(
              std::string("Invalid ISO 8601 date designator '") + designator + "'");
      }
      if (rank <= last_date_rank) {
        throw std::invalid_argument("Out-of-order or duplicate date component in ISO 8601 duration");
      }
      last_date_rank = rank;
      total_us += amount * unit_us;
      has_any_component = true;
    } else {
      int rank = 0;
      long double unit_us = 0.0L;
      switch (designator) {
        case 'H':
          rank = 1;
          unit_us = static_cast<long double>(kUsPerHour);
          break;
        case 'M':
          rank = 2;
          unit_us = static_cast<long double>(kUsPerMin);
          break;
        case 'S':
          rank = 3;
          unit_us = static_cast<long double>(kUsPerSec);
          break;
        default:
          throw std::invalid_argument(
              std::string("Invalid ISO 8601 time designator '") + designator + "'");
      }
      if (rank <= last_time_rank) {
        throw std::invalid_argument("Out-of-order or duplicate time component in ISO 8601 duration");
      }
      last_time_rank = rank;
      total_us += amount * unit_us;
      has_any_component = true;
      has_time_component = true;
    }
  }

  if (!has_any_component || (in_time && !has_time_component)) {
    throw std::invalid_argument("ISO 8601 duration contains no valid components");
  }

  if (negative) {
    total_us = -total_us;
  }
  return Duration::from_microseconds(checked_double_to_i64(total_us));
}

Duration Duration::parse_human(std::string_view input) {
  const std::string_view s = trim_ascii(input);
  if (s.empty()) {
    throw std::invalid_argument("Empty duration string");
  }

  std::size_t pos = 0;
  bool negative = false;
  if (s[pos] == '-') {
    negative = true;
    ++pos;
  } else if (s[pos] == '+') {
    ++pos;
  }

  if (pos >= s.size()) {
    throw std::invalid_argument("Invalid duration string: '" + std::string(input) + "'");
  }

  // Проверяем случай голого числа без суффикса: трактуется как миллисекунды (Synapse config).
  bool all_digits = true;
  for (std::size_t i = pos; i < s.size(); ++i) {
    if (s[i] < '0' || s[i] > '9') {
      all_digits = false;
      break;
    }
  }
  if (all_digits) {
    std::int64_t ms = 0;
    const auto res = std::from_chars(s.data() + pos, s.data() + s.size(), ms);
    if (res.ec != std::errc{} || res.ptr != s.data() + s.size()) {
      throw std::invalid_argument("Duration integer overflow: '" + std::string(input) + "'");
    }
    const std::int64_t signed_ms = negative ? -ms : ms;
    return Duration::from_microseconds(checked_mul_i64(signed_ms, kUsPerMs));
  }

  long double total_us = 0.0L;
  bool parsed_any = false;

  while (pos < s.size()) {
    while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t')) {
      ++pos;
    }
    if (pos >= s.size()) {
      break;
    }

    const long double amount = parse_unsigned_number(s, pos, /*allow_comma=*/false);

    while (pos < s.size() && (s[pos] == ' ' || s[pos] == '\t')) {
      ++pos;
    }

    const std::size_t unit_start = pos;
    while (pos < s.size() &&
           !(s[pos] >= '0' && s[pos] <= '9') &&
           s[pos] != ' ' && s[pos] != '\t' && s[pos] != '.' && s[pos] != '+' && s[pos] != '-') {
      ++pos;
    }
    if (pos == unit_start) {
      throw std::invalid_argument(
          "Missing unit suffix in compound duration: '" + std::string(input) + "'");
    }

    const std::string_view unit = s.substr(unit_start, pos - unit_start);
    const std::int64_t unit_us = human_unit_to_us(unit);
    total_us += amount * static_cast<long double>(unit_us);
    parsed_any = true;
  }

  if (!parsed_any) {
    throw std::invalid_argument("Invalid duration string: '" + std::string(input) + "'");
  }

  if (negative) {
    total_us = -total_us;
  }
  return Duration::from_microseconds(checked_double_to_i64(total_us));
}

Duration Duration::parse(std::string_view input) {
  const std::string_view s = trim_ascii(input);
  if (s.empty()) {
    throw std::invalid_argument("Empty duration string");
  }
  std::size_t check_pos = 0;
  if (s[0] == '+' || s[0] == '-') {
    check_pos = 1;
  }
  if (check_pos < s.size() && (s[check_pos] == 'P' || s[check_pos] == 'p')) {
    return parse_iso8601(s);
  }
  return parse_human(s);
}

std::string Duration::to_iso8601() const {
  const std::int64_t count = value_.count();
  if (count == 0) {
    return "PT0S";
  }

  const bool neg = count < 0;
  // Безопасное вычисление модуля без UB на INT64_MIN.
  std::uint64_t rem =
      neg ? (static_cast<std::uint64_t>(-(count + 1)) + 1ULL)
          : static_cast<std::uint64_t>(count);

  const std::uint64_t days = rem / static_cast<std::uint64_t>(kUsPerDay);
  rem %= static_cast<std::uint64_t>(kUsPerDay);

  const std::uint64_t hours = rem / static_cast<std::uint64_t>(kUsPerHour);
  rem %= static_cast<std::uint64_t>(kUsPerHour);

  const std::uint64_t minutes = rem / static_cast<std::uint64_t>(kUsPerMin);
  rem %= static_cast<std::uint64_t>(kUsPerMin);

  const std::uint64_t seconds = rem / static_cast<std::uint64_t>(kUsPerSec);
  const std::uint64_t micros = rem % static_cast<std::uint64_t>(kUsPerSec);

  std::string out;
  if (neg) {
    out.push_back('-');
  }
  out.push_back('P');
  if (days > 0) {
    out.append(std::to_string(days));
    out.push_back('D');
  }

  if (hours > 0 || minutes > 0 || seconds > 0 || micros > 0) {
    out.push_back('T');
    if (hours > 0) {
      out.append(std::to_string(hours));
      out.push_back('H');
    }
    if (minutes > 0) {
      out.append(std::to_string(minutes));
      out.push_back('M');
    }
    if (seconds > 0 || micros > 0) {
      out.append(std::to_string(seconds));
      if (micros > 0) {
        std::string frac = std::to_string(micros);
        if (frac.size() < 6) {
          frac.insert(0, 6 - frac.size(), '0');
        }
        while (!frac.empty() && frac.back() == '0') {
          frac.pop_back();
        }
        out.push_back('.');
        out.append(frac);
      }
      out.push_back('S');
    }
  }

  return out;
}

std::string Duration::to_human_string() const {
  const std::int64_t count = value_.count();
  if (count == 0) {
    return "0s";
  }

  const bool neg = count < 0;
  std::uint64_t rem =
      neg ? (static_cast<std::uint64_t>(-(count + 1)) + 1ULL)
          : static_cast<std::uint64_t>(count);

  const std::uint64_t weeks = rem / static_cast<std::uint64_t>(kUsPerWeek);
  rem %= static_cast<std::uint64_t>(kUsPerWeek);

  const std::uint64_t days = rem / static_cast<std::uint64_t>(kUsPerDay);
  rem %= static_cast<std::uint64_t>(kUsPerDay);

  const std::uint64_t hours = rem / static_cast<std::uint64_t>(kUsPerHour);
  rem %= static_cast<std::uint64_t>(kUsPerHour);

  const std::uint64_t minutes = rem / static_cast<std::uint64_t>(kUsPerMin);
  rem %= static_cast<std::uint64_t>(kUsPerMin);

  const std::uint64_t seconds = rem / static_cast<std::uint64_t>(kUsPerSec);
  rem %= static_cast<std::uint64_t>(kUsPerSec);

  const std::uint64_t millis = rem / static_cast<std::uint64_t>(kUsPerMs);
  const std::uint64_t micros = rem % static_cast<std::uint64_t>(kUsPerMs);

  std::string out;
  if (neg) {
    out.push_back('-');
  }
  if (weeks > 0) {
    out.append(std::to_string(weeks));
    out.push_back('w');
  }
  if (days > 0) {
    out.append(std::to_string(days));
    out.push_back('d');
  }
  if (hours > 0) {
    out.append(std::to_string(hours));
    out.push_back('h');
  }
  if (minutes > 0) {
    out.append(std::to_string(minutes));
    out.push_back('m');
  }
  if (seconds > 0) {
    out.append(std::to_string(seconds));
    out.push_back('s');
  }
  if (millis > 0) {
    out.append(std::to_string(millis));
    out.append("ms");
  }
  if (micros > 0) {
    out.append(std::to_string(micros));
    out.append("us");
  }
  return out;
}

Duration Duration::operator-() const {
  if (value_.count() == std::numeric_limits<std::int64_t>::min()) {
    throw std::overflow_error("Duration negation overflow");
  }
  return Duration::from_microseconds(-value_.count());
}

Duration Duration::operator+(const Duration& other) const {
  return Duration::from_microseconds(checked_add_i64(value_.count(), other.value_.count()));
}

Duration Duration::operator-(const Duration& other) const {
  return Duration::from_microseconds(checked_sub_i64(value_.count(), other.value_.count()));
}

Duration& Duration::operator+=(const Duration& other) {
  value_ = std::chrono::microseconds(checked_add_i64(value_.count(), other.value_.count()));
  return *this;
}

Duration& Duration::operator-=(const Duration& other) {
  value_ = std::chrono::microseconds(checked_sub_i64(value_.count(), other.value_.count()));
  return *this;
}

Duration Duration::operator*(std::int64_t scalar) const {
  return Duration::from_microseconds(checked_mul_i64(value_.count(), scalar));
}

Duration Duration::operator*(double scalar) const {
  if (!std::isfinite(scalar)) {
    throw std::domain_error("Duration scalar must be finite");
  }
  const long double prod =
      static_cast<long double>(value_.count()) * static_cast<long double>(scalar);
  return Duration::from_microseconds(checked_double_to_i64(prod));
}

Duration Duration::operator/(double scalar) const {
  if (!std::isfinite(scalar) || scalar == 0.0) {
    throw std::domain_error("Duration division by zero or non-finite scalar");
  }
  const long double quot =
      static_cast<long double>(value_.count()) / static_cast<long double>(scalar);
  return Duration::from_microseconds(checked_double_to_i64(quot));
}

double Duration::operator/(const Duration& other) const {
  if (other.value_.count() == 0) {
    throw std::domain_error("Duration division by zero");
  }
  return static_cast<double>(value_.count()) / static_cast<double>(other.value_.count());
}

Duration Duration::floor_div(std::int64_t scalar) const {
  return Duration::from_microseconds(floor_div_i64(value_.count(), scalar));
}

std::int64_t Duration::floor_div(const Duration& other) const {
  return floor_div_i64(value_.count(), other.value_.count());
}

Duration operator*(std::int64_t scalar, const Duration& d) {
  return d * scalar;
}

Duration operator*(double scalar, const Duration& d) {
  return d * scalar;
}

std::int64_t parse_duration_ms(std::string_view value) {
  const std::string_view s = trim_ascii(value);
  if (s.empty()) {
    throw std::invalid_argument("Empty duration value");
  }

  // Точный перевод synapse.config._base.Config.parse_duration:
  // суффиксы 's', 'm', 'h', 'd', 'w', 'y' или без суффикса (миллисекунды).
  const char suffix = s.back();
  std::int64_t multiplier = 1;
  std::string_view num_part = s;

  switch (suffix) {
    case 's':
      multiplier = kMsPerSec;
      num_part.remove_suffix(1);
      break;
    case 'm':
      multiplier = kMsPerMin;
      num_part.remove_suffix(1);
      break;
    case 'h':
      multiplier = kMsPerHour;
      num_part.remove_suffix(1);
      break;
    case 'd':
      multiplier = kMsPerDay;
      num_part.remove_suffix(1);
      break;
    case 'w':
      multiplier = kMsPerWeek;
      num_part.remove_suffix(1);
      break;
    case 'y':
      multiplier = kMsPerYear;
      num_part.remove_suffix(1);
      break;
    default:
      if (suffix >= '0' && suffix <= '9') {
        multiplier = 1;
      } else {
        // Если передана составная строка или ISO 8601 (например "500ms" или "PT5M"),
        // используем общий парсер Duration::parse.
        return Duration::parse(s).as_millis();
      }
      break;
  }

  if (num_part.empty()) {
    throw std::invalid_argument("Bad duration value: '" + std::string(value) + "'");
  }

  std::int64_t parsed = 0;
  const auto res = std::from_chars(num_part.data(), num_part.data() + num_part.size(), parsed);
  if (res.ec == std::errc{} && res.ptr == num_part.data() + num_part.size()) {
    return checked_mul_i64(parsed, multiplier);
  }

  // Fallback для дробных и составных строк вроде "1.5h" или "1h30m".
  return Duration::parse(s).as_millis();
}

}  // namespace pcp::util
