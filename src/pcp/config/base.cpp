#include "pcp/config/base.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"

#include <sys/stat.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <limits>
#include <regex>
#include <sstream>
#include <system_error>

namespace pcp::config {

namespace {

// Возвращает текстовое описание системного кода errno потокобезопасным способом.
std::string errno_message(int err_num) {
  return std::error_code(err_num, std::generic_category()).message();
}

// Удаляет пробельные ASCII-символы по краям строки.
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

// Проверяет, совпадает ли строка с YAML 1.1/1.2 литералом null (как в PyYAML safe_load).
bool is_yaml_null_literal(std::string_view s) noexcept {
  return s.empty() || s == "~" || s == "null" || s == "Null" || s == "NULL";
}

// Распознаёт YAML 1.1/1.2 булев литерал (как в PyYAML safe_load).
std::optional<bool> parse_yaml_bool_literal(std::string_view s) noexcept {
  if (s == "true" || s == "True" || s == "TRUE" ||
      s == "yes" || s == "Yes" || s == "YES" ||
      s == "on" || s == "On" || s == "ON") {
    return true;
  }
  if (s == "false" || s == "False" || s == "FALSE" ||
      s == "no" || s == "No" || s == "NO" ||
      s == "off" || s == "Off" || s == "OFF") {
    return false;
  }
  return std::nullopt;
}

// Строгий разбор знакового/беззнакового целого числа (десятичного, 0x-шестнадцатеричного или 0o-восьмеричного).
bool try_parse_yaml_int_literal(std::string_view s,
                                std::int64_t& signed_out,
                                std::uint64_t& unsigned_out,
                                bool& is_unsigned_only) noexcept {
  if (s.empty()) {
    return false;
  }
  is_unsigned_only = false;

  bool negative = false;
  std::size_t pos = 0;
  if (s[pos] == '-') {
    negative = true;
    ++pos;
  } else if (s[pos] == '+') {
    ++pos;
  }
  if (pos >= s.size()) {
    return false;
  }

  int base = 10;
  std::string_view digits = s.substr(pos);
  if (digits.size() > 2 && digits[0] == '0' && (digits[1] == 'x' || digits[1] == 'X')) {
    base = 16;
    digits.remove_prefix(2);
  } else if (digits.size() > 2 && digits[0] == '0' && (digits[1] == 'o' || digits[1] == 'O')) {
    base = 8;
    digits.remove_prefix(2);
  }
  if (digits.empty()) {
    return false;
  }

  if (negative) {
    if (base == 10) {
      std::int64_t val = 0;
      const auto res = std::from_chars(s.data(), s.data() + s.size(), val, 10);
      if (res.ec == std::errc{} && res.ptr == s.data() + s.size()) {
        signed_out = val;
        return true;
      }
      return false;
    }
    std::uint64_t mag = 0;
    const auto res = std::from_chars(digits.data(), digits.data() + digits.size(), mag, base);
    if (res.ec != std::errc{} || res.ptr != digits.data() + digits.size()) {
      return false;
    }
    constexpr std::uint64_t kMaxNegMag =
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) + 1ULL;
    if (mag > kMaxNegMag) {
      return false;
    }
    if (mag == kMaxNegMag) {
      signed_out = std::numeric_limits<std::int64_t>::min();
    } else {
      signed_out = -static_cast<std::int64_t>(mag);
    }
    return true;
  }

  std::uint64_t mag = 0;
  const auto res = std::from_chars(digits.data(), digits.data() + digits.size(), mag, base);
  if (res.ec != std::errc{} || res.ptr != digits.data() + digits.size()) {
    return false;
  }
  if (mag <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    signed_out = static_cast<std::int64_t>(mag);
    return true;
  }
  unsigned_out = mag;
  is_unsigned_only = true;
  return true;
}

// Строгий разбор числа с плавающей точкой (должно содержать '.' или 'e'/'E').
bool try_parse_yaml_float_literal(std::string_view s, double& out) noexcept {
  if (s.empty()) {
    return false;
  }
  if (s.find('.') == std::string_view::npos &&
      s.find('e') == std::string_view::npos &&
      s.find('E') == std::string_view::npos) {
    return false;
  }

  // Проверяем строгий синтаксис вещественного числа: [+-]?(\d+\.\d*|\.\d+|\d+)([eE][+-]?\d+)?
  std::size_t pos = 0;
  if (s[pos] == '+' || s[pos] == '-') {
    ++pos;
  }
  std::size_t int_digits = 0;
  while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
    ++pos;
    ++int_digits;
  }
  std::size_t frac_digits = 0;
  bool has_dot = false;
  if (pos < s.size() && s[pos] == '.') {
    has_dot = true;
    ++pos;
    while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
      ++pos;
      ++frac_digits;
    }
  }
  if (int_digits == 0 && frac_digits == 0) {
    return false;
  }
  bool has_exp = false;
  if (pos < s.size() && (s[pos] == 'e' || s[pos] == 'E')) {
    has_exp = true;
    ++pos;
    if (pos < s.size() && (s[pos] == '+' || s[pos] == '-')) {
      ++pos;
    }
    std::size_t exp_digits = 0;
    while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
      ++pos;
      ++exp_digits;
    }
    if (exp_digits == 0) {
      return false;
    }
  }
  if (pos != s.size() || (!has_dot && !has_exp)) {
    return false;
  }

  std::string buf(s);
  char* endptr = nullptr;
  errno = 0;
  const double val = std::strtod(buf.c_str(), &endptr);
  if (errno == ERANGE || endptr != buf.c_str() + buf.size() || !std::isfinite(val)) {
    return false;
  }
  out = val;
  return true;
}

// Проверяет, может ли строка быть неверно интерпретирована как не-строковый скаляр YAML.
bool looks_like_non_string_yaml_scalar(std::string_view s) noexcept {
  if (is_yaml_null_literal(s)) {
    return true;
  }
  if (parse_yaml_bool_literal(s).has_value()) {
    return true;
  }
  std::int64_t si = 0;
  std::uint64_t ui = 0;
  bool uonly = false;
  if (try_parse_yaml_int_literal(s, si, ui, uonly)) {
    return true;
  }
  double d = 0.0;
  if (try_parse_yaml_float_literal(s, d)) {
    return true;
  }
  if (s == ".inf" || s == "+.inf" || s == "-.inf" ||
      s == ".Inf" || s == "+.Inf" || s == "-.Inf" ||
      s == ".INF" || s == "+.INF" || s == "-.INF" ||
      s == ".nan" || s == ".NaN" || s == ".NAN") {
    return true;
  }
  return false;
}

// Безопасное умножение int64_t с контролем переполнения.
std::int64_t checked_mul_i64(std::int64_t a,
                             std::int64_t b,
                             std::string_view context_msg) {
  if (a == 0 || b == 0) {
    return 0;
  }
  constexpr std::int64_t kMax = std::numeric_limits<std::int64_t>::max();
  constexpr std::int64_t kMin = std::numeric_limits<std::int64_t>::min();
  bool overflow = false;
  if (a > 0) {
    overflow = (b > 0) ? (a > kMax / b) : (b < kMin / a);
  } else {
    overflow = (b > 0) ? (a < kMin / b) : (a < kMax / b);
  }
  if (overflow) {
    throw ConfigError(std::string(context_msg));
  }
  return a * b;
}

// Строго парсит целое десятичное число (с поддержкой ведущего '+' или '-').
std::optional<std::int64_t> parse_strict_i64(std::string_view s) noexcept {
  if (s.empty()) {
    return std::nullopt;
  }
  if (s.front() == '+') {
    s.remove_prefix(1);
    if (s.empty() || s.front() == '-' || s.front() == '+') {
      return std::nullopt;
    }
  }
  std::int64_t val = 0;
  const auto res = std::from_chars(s.data(), s.data() + s.size(), val, 10);
  if (res.ec != std::errc{} || res.ptr != s.data() + s.size()) {
    return std::nullopt;
  }
  return val;
}

// Формирует полное сообщение ConfigError (точное совпадение с format_config_error в _base.py).
std::string build_config_error_string(const std::string& msg,
                                      const std::vector<std::string>& path,
                                      const std::vector<std::string>& causes) {
  std::ostringstream oss;
  oss << "Error in configuration";
  if (!path.empty()) {
    oss << " at '";
    for (std::size_t i = 0; i < path.size(); ++i) {
      if (i > 0) {
        oss << '.';
      }
      oss << path[i];
    }
    oss << '\'';
  }
  oss << ":\n  " << msg;

  std::size_t indent = 1;
  for (const auto& cause : causes) {
    if (cause.empty()) {
      continue;
    }
    ++indent;
    oss << ":\n";
    for (std::size_t k = 0; k < indent; ++k) {
      oss << "  ";
    }
    oss << cause;
  }
  return oss.str();
}

// Подсчитывает число кодовых точек UTF-8 в строке (для minLength / maxLength JSON Schema).
std::size_t utf8_codepoint_length(std::string_view s) noexcept {
  std::size_t count = 0;
  for (const char ch : s) {
    const auto b = static_cast<std::uint8_t>(ch);
    if ((b & 0xC0U) != 0x80U) {
      ++count;
    }
  }
  return count;
}

// Сопоставляет значение JSON с именем типа JSON Schema.
bool matches_json_schema_type(const pcp::Json& value, std::string_view type_name) noexcept {
  if (type_name == "null") {
    return value.is_null();
  }
  if (type_name == "boolean") {
    return value.is_boolean();
  }
  if (type_name == "integer") {
    return value.is_number_integer() || value.is_number_unsigned();
  }
  if (type_name == "number") {
    return value.is_number();
  }
  if (type_name == "string") {
    return value.is_string();
  }
  if (type_name == "array") {
    return value.is_array();
  }
  if (type_name == "object") {
    return value.is_object();
  }
  return false;
}

// Рекурсивная валидация JSON Schema (Draft 4 / Draft 7 подмножество, используемое Synapse).
void validate_json_schema_recursive(const pcp::Json& schema,
                                    const pcp::Json& value,
                                    std::vector<std::string>& current_path) {
  if (schema.is_boolean()) {
    if (!schema.get<bool>()) {
      throw ConfigError("Value is disallowed by schema", current_path);
    }
    return;
  }

  if (!schema.is_object()) {
    throw ConfigError("Invalid JSON schema: expected object or boolean", current_path);
  }

  // 1. Проверка type.
  if (auto it = schema.find("type"); it != schema.end()) {
    if (it->is_string()) {
      const auto& expected = it->get_ref<const std::string&>();
      if (!matches_json_schema_type(value, expected)) {
        throw ConfigError(
            value.dump() + " is not of type '" + expected + "'",
            current_path);
      }
    } else if (it->is_array()) {
      bool matched = false;
      for (const auto& t : *it) {
        if (t.is_string() && matches_json_schema_type(value, t.get_ref<const std::string&>())) {
          matched = true;
          break;
        }
      }
      if (!matched) {
        throw ConfigError(
            value.dump() + " is not of type " + it->dump(),
            current_path);
      }
    }
  }

  // 2. Проверка enum.
  if (auto it = schema.find("enum"); it != schema.end() && it->is_array()) {
    bool found = false;
    for (const auto& candidate : *it) {
      if (candidate == value) {
        found = true;
        break;
      }
    }
    if (!found) {
      throw ConfigError(
          value.dump() + " is not one of " + it->dump(),
          current_path);
    }
  }

  // 3. Проверка const.
  if (auto it = schema.find("const"); it != schema.end()) {
    if (value != *it) {
      throw ConfigError(
          it->dump() + " was expected",
          current_path);
    }
  }

  // 4. Строковые ограничения.
  if (value.is_string()) {
    const auto& str = value.get_ref<const std::string&>();
    const std::size_t cp_len = utf8_codepoint_length(str);

    if (auto it = schema.find("minLength");
        it != schema.end() &&
        (it->is_number_unsigned() || (it->is_number_integer() && it->get<std::int64_t>() >= 0))) {
      const std::size_t min_len = it->get<std::size_t>();
      if (cp_len < min_len) {
        throw ConfigError(
            "'" + str + "' is too short (minimum length is " + std::to_string(min_len) + ")",
            current_path);
      }
    }
    if (auto it = schema.find("maxLength");
        it != schema.end() &&
        (it->is_number_unsigned() || (it->is_number_integer() && it->get<std::int64_t>() >= 0))) {
      const std::size_t max_len = it->get<std::size_t>();
      if (cp_len > max_len) {
        throw ConfigError(
            "'" + str + "' is too long (maximum length is " + std::to_string(max_len) + ")",
            current_path);
      }
    }
    if (auto it = schema.find("pattern"); it != schema.end() && it->is_string()) {
      const auto& pat = it->get_ref<const std::string&>();
      try {
        const std::regex re(pat, std::regex::ECMAScript);
        if (!std::regex_search(str, re)) {
          throw ConfigError(
              "'" + str + "' does not match '" + pat + "'",
              current_path);
        }
      } catch (const std::regex_error& e) {
        throw ConfigError("Invalid regex pattern '" + pat + "' in schema", current_path, e);
      }
    }
  }

  // 5. Числовые ограничения (поддерживает Draft 4 и Draft 7 exclusiveMinimum/Maximum).
  if (value.is_number()) {
    const double num = value.get<double>();

    if (auto it = schema.find("minimum"); it != schema.end() && it->is_number()) {
      const double min_v = it->get<double>();
      bool excl = false;
      if (auto ex = schema.find("exclusiveMinimum"); ex != schema.end() && ex->is_boolean()) {
        excl = ex->get<bool>();
      }
      if (excl ? !(num > min_v) : !(num >= min_v)) {
        throw ConfigError(
            value.dump() + (excl ? " is less than or equal to the minimum of " : " is less than the minimum of ") +
                it->dump(),
            current_path);
      }
    }
    if (auto it = schema.find("exclusiveMinimum"); it != schema.end() && it->is_number()) {
      const double min_v = it->get<double>();
      if (!(num > min_v)) {
        throw ConfigError(
            value.dump() + " is less than or equal to the minimum of " + it->dump(),
            current_path);
      }
    }
    if (auto it = schema.find("maximum"); it != schema.end() && it->is_number()) {
      const double max_v = it->get<double>();
      bool excl = false;
      if (auto ex = schema.find("exclusiveMaximum"); ex != schema.end() && ex->is_boolean()) {
        excl = ex->get<bool>();
      }
      if (excl ? !(num < max_v) : !(num <= max_v)) {
        throw ConfigError(
            value.dump() + (excl ? " is greater than or equal to the maximum of " : " is greater than the maximum of ") +
                it->dump(),
            current_path);
      }
    }
    if (auto it = schema.find("exclusiveMaximum"); it != schema.end() && it->is_number()) {
      const double max_v = it->get<double>();
      if (!(num < max_v)) {
        throw ConfigError(
            value.dump() + " is greater than or equal to the maximum of " + it->dump(),
            current_path);
      }
    }
    if (auto it = schema.find("multipleOf"); it != schema.end() && it->is_number()) {
      const double div = it->get<double>();
      if (div > 0.0) {
        const double rem = std::fabs(std::fmod(num, div));
        constexpr double kEps = 1e-9;
        if (rem > kEps && std::fabs(rem - div) > kEps) {
          throw ConfigError(
              value.dump() + " is not a multiple of " + it->dump(),
              current_path);
        }
      }
    }
  }

  // 6. Ограничения массивов.
  if (value.is_array()) {
    if (auto it = schema.find("minItems");
        it != schema.end() &&
        (it->is_number_unsigned() || (it->is_number_integer() && it->get<std::int64_t>() >= 0))) {
      const std::size_t min_items = it->get<std::size_t>();
      if (value.size() < min_items) {
        throw ConfigError(
            "Array is too short (minimum " + std::to_string(min_items) + " items)",
            current_path);
      }
    }
    if (auto it = schema.find("maxItems");
        it != schema.end() &&
        (it->is_number_unsigned() || (it->is_number_integer() && it->get<std::int64_t>() >= 0))) {
      const std::size_t max_items = it->get<std::size_t>();
      if (value.size() > max_items) {
        throw ConfigError(
            "Array is too long (maximum " + std::to_string(max_items) + " items)",
            current_path);
      }
    }
    if (auto it = schema.find("uniqueItems");
        it != schema.end() && it->is_boolean() && it->get<bool>()) {
      for (std::size_t i = 0; i < value.size(); ++i) {
        for (std::size_t j = i + 1; j < value.size(); ++j) {
          if (value[i] == value[j]) {
            throw ConfigError("Array has non-unique elements", current_path);
          }
        }
      }
    }
    if (auto it = schema.find("items"); it != schema.end()) {
      if (it->is_object() || it->is_boolean()) {
        for (std::size_t i = 0; i < value.size(); ++i) {
          current_path.push_back("<item " + std::to_string(i) + ">");
          validate_json_schema_recursive(*it, value[i], current_path);
          current_path.pop_back();
        }
      } else if (it->is_array()) {
        const std::size_t tuple_len = it->size();
        const std::size_t check_len = std::min(tuple_len, value.size());
        for (std::size_t i = 0; i < check_len; ++i) {
          current_path.push_back("<item " + std::to_string(i) + ">");
          validate_json_schema_recursive((*it)[i], value[i], current_path);
          current_path.pop_back();
        }
        if (value.size() > tuple_len) {
          if (auto add_it = schema.find("additionalItems"); add_it != schema.end()) {
            if (add_it->is_boolean() && !add_it->get<bool>()) {
              throw ConfigError(
                  "Additional items are not allowed beyond index " + std::to_string(tuple_len),
                  current_path);
            }
            if (add_it->is_object()) {
              for (std::size_t i = tuple_len; i < value.size(); ++i) {
                current_path.push_back("<item " + std::to_string(i) + ">");
                validate_json_schema_recursive(*add_it, value[i], current_path);
                current_path.pop_back();
              }
            }
          }
        }
      }
    }
  }

  // 7. Ограничения объектов.
  if (value.is_object()) {
    if (auto it = schema.find("minProperties");
        it != schema.end() &&
        (it->is_number_unsigned() || (it->is_number_integer() && it->get<std::int64_t>() >= 0))) {
      const std::size_t min_props = it->get<std::size_t>();
      if (value.size() < min_props) {
        throw ConfigError(
            "Object does not have enough properties (minimum " + std::to_string(min_props) + ")",
            current_path);
      }
    }
    if (auto it = schema.find("maxProperties");
        it != schema.end() &&
        (it->is_number_unsigned() || (it->is_number_integer() && it->get<std::int64_t>() >= 0))) {
      const std::size_t max_props = it->get<std::size_t>();
      if (value.size() > max_props) {
        throw ConfigError(
            "Object has too many properties (maximum " + std::to_string(max_props) + ")",
            current_path);
      }
    }
    if (auto it = schema.find("required"); it != schema.end() && it->is_array()) {
      for (const auto& req : *it) {
        if (req.is_string()) {
          const auto& key = req.get_ref<const std::string&>();
          if (!value.contains(key)) {
            throw ConfigError("'" + key + "' is a required property", current_path);
          }
        }
      }
    }
    if (auto it = schema.find("propertyNames"); it != schema.end()) {
      for (auto kv = value.begin(); kv != value.end(); ++kv) {
        const pcp::Json key_json(kv.key());
        validate_json_schema_recursive(*it, key_json, current_path);
      }
    }

    const auto props_it = schema.find("properties");
    const bool has_props = (props_it != schema.end() && props_it->is_object());
    const auto pat_props_it = schema.find("patternProperties");
    const bool has_pat_props = (pat_props_it != schema.end() && pat_props_it->is_object());
    const auto add_props_it = schema.find("additionalProperties");
    const bool has_add_props = (add_props_it != schema.end());

    for (auto kv = value.begin(); kv != value.end(); ++kv) {
      const std::string& key = kv.key();
      bool matched = false;

      if (has_props) {
        if (auto p = props_it->find(key); p != props_it->end()) {
          matched = true;
          current_path.push_back(key);
          validate_json_schema_recursive(*p, kv.value(), current_path);
          current_path.pop_back();
        }
      }

      if (has_pat_props) {
        for (auto pp = pat_props_it->begin(); pp != pat_props_it->end(); ++pp) {
          try {
            const std::regex re(pp.key(), std::regex::ECMAScript);
            if (std::regex_search(key, re)) {
              matched = true;
              current_path.push_back(key);
              validate_json_schema_recursive(pp.value(), kv.value(), current_path);
              current_path.pop_back();
            }
          } catch (const std::regex_error& e) {
            throw ConfigError(
                "Invalid patternProperties regex '" + pp.key() + "' in schema",
                current_path,
                e);
          }
        }
      }

      if (!matched && has_add_props) {
        if (add_props_it->is_boolean()) {
          if (!add_props_it->get<bool>()) {
            throw ConfigError(
                "Additional properties are not allowed ('" + key + "' was unexpected)",
                current_path);
          }
        } else if (add_props_it->is_object()) {
          current_path.push_back(key);
          validate_json_schema_recursive(*add_props_it, kv.value(), current_path);
          current_path.pop_back();
        }
      }
    }

    // Проверка dependencies / dependentRequired.
    for (const char* dep_kw : {"dependencies", "dependentRequired"}) {
      if (auto dep_it = schema.find(dep_kw); dep_it != schema.end() && dep_it->is_object()) {
        for (auto d = dep_it->begin(); d != dep_it->end(); ++d) {
          if (!value.contains(d.key())) {
            continue;
          }
          if (d.value().is_array()) {
            for (const auto& req : d.value()) {
              if (req.is_string() && !value.contains(req.get_ref<const std::string&>())) {
                throw ConfigError(
                    "'" + req.get_ref<const std::string&>() +
                        "' is a dependency of '" + d.key() + "'",
                    current_path);
              }
            }
          } else if (d.value().is_object() || d.value().is_boolean()) {
            validate_json_schema_recursive(d.value(), value, current_path);
          }
        }
      }
    }
  }

  // 8. Комбинаторы allOf, anyOf, oneOf, not, if/then/else.
  if (auto it = schema.find("allOf"); it != schema.end() && it->is_array()) {
    for (const auto& subschema : *it) {
      validate_json_schema_recursive(subschema, value, current_path);
    }
  }

  if (auto it = schema.find("anyOf"); it != schema.end() && it->is_array()) {
    bool matched = false;
    std::string last_err;
    for (const auto& subschema : *it) {
      auto branch_path = current_path;
      try {
        validate_json_schema_recursive(subschema, value, branch_path);
        matched = true;
        break;
      } catch (const ConfigError& e) {
        last_err = e.msg;
      }
    }
    if (!matched) {
      throw ConfigError(
          value.dump() + " is not valid under any of the given schemas" +
              (last_err.empty() ? "" : (" (" + last_err + ")")),
          current_path);
    }
  }

  if (auto it = schema.find("oneOf"); it != schema.end() && it->is_array()) {
    std::size_t match_count = 0;
    std::string last_err;
    for (const auto& subschema : *it) {
      auto branch_path = current_path;
      try {
        validate_json_schema_recursive(subschema, value, branch_path);
        ++match_count;
      } catch (const ConfigError& e) {
        last_err = e.msg;
      }
    }
    if (match_count == 0) {
      throw ConfigError(
          value.dump() + " is not valid under any of the given schemas" +
              (last_err.empty() ? "" : (" (" + last_err + ")")),
          current_path);
    }
    if (match_count > 1) {
      throw ConfigError(
          value.dump() + " is valid under more than one of the given schemas",
          current_path);
    }
  }

  if (auto it = schema.find("not"); it != schema.end()) {
    bool matched = false;
    auto branch_path = current_path;
    try {
      validate_json_schema_recursive(*it, value, branch_path);
      matched = true;
    } catch (const ConfigError&) {
      matched = false;
    }
    if (matched) {
      throw ConfigError(
          value.dump() + " is not allowed by 'not' schema",
          current_path);
    }
  }

  if (auto if_it = schema.find("if"); if_it != schema.end()) {
    bool cond_ok = false;
    auto branch_path = current_path;
    try {
      validate_json_schema_recursive(*if_it, value, branch_path);
      cond_ok = true;
    } catch (const ConfigError&) {
      cond_ok = false;
    }
    if (cond_ok) {
      if (auto then_it = schema.find("then"); then_it != schema.end()) {
        validate_json_schema_recursive(*then_it, value, current_path);
      }
    } else {
      if (auto else_it = schema.find("else"); else_it != schema.end()) {
        validate_json_schema_recursive(*else_it, value, current_path);
      }
    }
  }
}

// Рекурсивная запись YAML::Node в YAML::Emitter с явным квотированием тегированных строк.
void emit_yaml_node(YAML::Emitter& out, const YAML::Node& node) {
  if (!node.IsDefined() || node.IsNull()) {
    out << YAML::Null;
    return;
  }
  if (node.IsScalar()) {
    const std::string& scalar = node.Scalar();
    if (node.Tag() == "!" || node.Tag() == "tag:yaml.org,2002:str") {
      if (scalar.empty() || looks_like_non_string_yaml_scalar(scalar)) {
        out << YAML::DoubleQuoted << scalar;
      } else {
        out << scalar;
      }
    } else {
      out << scalar;
    }
    return;
  }
  if (node.IsSequence()) {
    out << YAML::BeginSeq;
    for (const auto& item : node) {
      emit_yaml_node(out, item);
    }
    out << YAML::EndSeq;
    return;
  }
  if (node.IsMap()) {
    out << YAML::BeginMap;
    for (const auto& kv : node) {
      out << YAML::Key;
      emit_yaml_node(out, kv.first);
      out << YAML::Value;
      emit_yaml_node(out, kv.second);
    }
    out << YAML::EndMap;
    return;
  }
  out << YAML::Null;
}

// Добавляет один IP/CIDR и (для IPv4) три его IPv6-представления в IpSet.
void add_ip_or_cidr_to_set(IpSet& result,
                           std::string_view raw_ip,
                           const std::vector<std::string>& config_path) {
  auto parsed = IpNetwork::parse(raw_ip);
  if (!parsed.has_value()) {
    throw ConfigError(
        "Invalid IP range provided: " + std::string(raw_ip) + ".",
        config_path);
  }
  const IpNetwork& net = *parsed;
  result.add(net);

  // Для каждой IPv4-сети добавляем IPv4-compatible, IPv4-mapped и 6to4 IPv6-сети.
  if (net.version() == IpVersion::V4) {
    result.add(ipv4_to_ipv6_compatible(net));
    result.add(ipv4_to_ipv6_mapped(net));
    result.add(ipv4_to_6to4(net));
  }
}

// Построение пути конфигурации с добавлением ключа.
std::vector<std::string> append_path(const std::vector<std::string>& base,
                                     std::string_view key) {
  std::vector<std::string> out = base;
  out.emplace_back(key);
  return out;
}

// Возвращает каталог встроенных шаблонов по умолчанию.
std::string resolve_default_template_dir() {
  if (const char* env_dir = std::getenv("PCP_TEMPLATE_DIR");
      env_dir != nullptr && env_dir[0] != '\0') {
    return std::string(env_dir);
  }
#ifdef PCP_TEMPLATE_DIR
  return std::string(PCP_TEMPLATE_DIR);
#else
  return "res/templates";
#endif
}

}  // namespace

// ============================================================================
// RoomCreationPreset (rust/src/config/types.rs)
// ============================================================================

std::string_view to_string(RoomCreationPreset preset) noexcept {
  switch (preset) {
    case RoomCreationPreset::PrivateChat:
      return "private_chat";
    case RoomCreationPreset::PublicChat:
      return "public_chat";
    case RoomCreationPreset::TrustedPrivateChat:
      return "trusted_private_chat";
  }
  return "private_chat";
}

std::optional<RoomCreationPreset> try_parse_room_creation_preset(
    std::string_view s) noexcept {
  if (s == "private_chat") {
    return RoomCreationPreset::PrivateChat;
  }
  if (s == "public_chat") {
    return RoomCreationPreset::PublicChat;
  }
  if (s == "trusted_private_chat") {
    return RoomCreationPreset::TrustedPrivateChat;
  }
  return std::nullopt;
}

RoomCreationPreset room_creation_preset_from_string(std::string_view s) {
  auto parsed = try_parse_room_creation_preset(s);
  if (!parsed.has_value()) {
    throw ConfigError(
        "Unknown variant '" + std::string(s) +
        "' does not translate to `RoomCreationPreset`.");
  }
  return *parsed;
}

void to_json(pcp::Json& j, RoomCreationPreset preset) {
  j = std::string(to_string(preset));
}

void from_json(const pcp::Json& j, RoomCreationPreset& preset) {
  if (!j.is_string()) {
    throw ConfigError("RoomCreationPreset must be a string");
  }
  preset = room_creation_preset_from_string(j.get_ref<const std::string&>());
}

// ============================================================================
// ConfigError и форматирование ошибок (synapse/config/_base.py, _util.py)
// ============================================================================

ConfigError::ConfigError(std::string msg_in,
                         std::vector<std::string> path_in,
                         std::vector<std::string> causes_in,
                         int /*tag*/)
    : std::runtime_error(build_config_error_string(msg_in, path_in, causes_in)),
      msg(std::move(msg_in)),
      path(std::move(path_in)),
      causes(std::move(causes_in)) {}

ConfigError::ConfigError(std::string msg_in, std::vector<std::string> path_in)
    : ConfigError(std::move(msg_in), std::move(path_in), std::vector<std::string>{}, 0) {}

ConfigError::ConfigError(std::string msg_in,
                         std::vector<std::string> path_in,
                         std::string cause_in)
    : ConfigError(
          std::move(msg_in),
          std::move(path_in),
          cause_in.empty() ? std::vector<std::string>{}
                           : std::vector<std::string>{std::move(cause_in)},
          0) {}

ConfigError::ConfigError(std::string msg_in,
                         std::vector<std::string> path_in,
                         const ConfigError& cause)
    : ConfigError(
          std::move(msg_in),
          std::move(path_in),
          [&cause]() {
            std::vector<std::string> chain;
            chain.reserve(1 + cause.causes.size());
            chain.push_back(cause.msg);
            chain.insert(chain.end(), cause.causes.begin(), cause.causes.end());
            return chain;
          }(),
          0) {}

ConfigError::ConfigError(std::string msg_in,
                         std::vector<std::string> path_in,
                         const std::exception& cause)
    : ConfigError(
          std::move(msg_in),
          std::move(path_in),
          std::vector<std::string>{cause.what()},
          0) {}

ConfigError::ConfigError(const pcp::util::ConfigError& util_err)
    : ConfigError(
          util_err.msg(),
          util_err.path(),
          util_err.cause_message().empty()
              ? std::vector<std::string>{}
              : std::vector<std::string>{util_err.cause_message()},
          0) {}

ConfigError ConfigError::with_causes(std::string msg_in,
                                     std::vector<std::string> path_in,
                                     std::vector<std::string> causes_in) {
  return ConfigError(std::move(msg_in), std::move(path_in), std::move(causes_in), 0);
}

std::string ConfigError::format() const {
  return format_config_error(*this);
}

std::vector<std::string> format_config_error_parts(const ConfigError& e) {
  std::vector<std::string> parts;
  parts.emplace_back("Error in configuration");

  if (!e.path.empty()) {
    std::string joined = " at '";
    for (std::size_t i = 0; i < e.path.size(); ++i) {
      if (i > 0) {
        joined.push_back('.');
      }
      joined.append(e.path[i]);
    }
    joined.push_back('\'');
    parts.push_back(std::move(joined));
  }

  parts.push_back(":\n  " + e.msg);

  std::size_t indent = 1;
  for (const auto& cause : e.causes) {
    if (cause.empty()) {
      continue;
    }
    ++indent;
    std::string fragment = ":\n";
    fragment.append(indent * 2, ' ');
    fragment.append(cause);
    parts.push_back(std::move(fragment));
  }

  return parts;
}

std::string format_config_error(const ConfigError& e) {
  std::string out;
  for (const auto& part : format_config_error_parts(e)) {
    out.append(part);
  }
  return out;
}

ConfigError wrap_config_error(std::string msg,
                              const std::vector<std::string>& prefix,
                              const ConfigError& cause) {
  std::vector<std::string> full_path = prefix;
  full_path.insert(full_path.end(), cause.path.begin(), cause.path.end());
  return ConfigError(std::move(msg), std::move(full_path), cause);
}

ConfigError json_error_to_config_error(
    std::string_view message,
    const std::vector<SchemaPathElement>& absolute_path,
    const std::vector<std::string>& config_path) {
  std::vector<std::string> full_path = config_path;
  full_path.reserve(full_path.size() + absolute_path.size());
  for (const auto& elem : absolute_path) {
    if (std::holds_alternative<std::int64_t>(elem)) {
      full_path.push_back("<item " + std::to_string(std::get<std::int64_t>(elem)) + ">");
    } else {
      full_path.push_back(std::get<std::string>(elem));
    }
  }
  return ConfigError(std::string(message), std::move(full_path));
}

// ============================================================================
// Хелперы YAML <-> JSON и валидация JSON Schema
// ============================================================================

pcp::Json yaml_to_json(const YAML::Node& node) {
  if (!node.IsDefined() || node.IsNull()) {
    return nullptr;
  }

  if (node.IsSequence()) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& item : node) {
      arr.push_back(yaml_to_json(item));
    }
    return arr;
  }

  if (node.IsMap()) {
    pcp::Json obj = pcp::Json::object();
    for (const auto& kv : node) {
      std::string key;
      if (kv.first.IsScalar()) {
        key = kv.first.Scalar();
      } else {
        key = yaml_to_json(kv.first).dump();
      }
      obj[std::move(key)] = yaml_to_json(kv.second);
    }
    return obj;
  }

  if (node.IsScalar()) {
    const std::string& scalar = node.Scalar();
    const std::string& tag = node.Tag();

    // Явно закавыченный или строковый скаляр всегда остаётся строкой.
    if (tag == "!" || tag == "tag:yaml.org,2002:str") {
      return pcp::Json(scalar);
    }
    if (tag == "tag:yaml.org,2002:null") {
      return nullptr;
    }
    if (tag == "tag:yaml.org,2002:bool") {
      if (auto b = parse_yaml_bool_literal(scalar); b.has_value()) {
        return pcp::Json(*b);
      }
      return pcp::Json(scalar);
    }
    if (tag == "tag:yaml.org,2002:int") {
      std::int64_t si = 0;
      std::uint64_t ui = 0;
      bool uonly = false;
      if (try_parse_yaml_int_literal(scalar, si, ui, uonly)) {
        return uonly ? pcp::Json(ui) : pcp::Json(si);
      }
      return pcp::Json(scalar);
    }
    if (tag == "tag:yaml.org,2002:float") {
      double d = 0.0;
      if (try_parse_yaml_float_literal(scalar, d)) {
        return pcp::Json(d);
      }
      return pcp::Json(scalar);
    }

    // Неявный разбор скаляров без тега (совместим с PyYAML yaml.safe_load).
    if (is_yaml_null_literal(scalar)) {
      return nullptr;
    }
    if (auto b = parse_yaml_bool_literal(scalar); b.has_value()) {
      return pcp::Json(*b);
    }
    std::int64_t si = 0;
    std::uint64_t ui = 0;
    bool uonly = false;
    if (try_parse_yaml_int_literal(scalar, si, ui, uonly)) {
      return uonly ? pcp::Json(ui) : pcp::Json(si);
    }
    double d = 0.0;
    if (try_parse_yaml_float_literal(scalar, d)) {
      return pcp::Json(d);
    }
    return pcp::Json(scalar);
  }

  return nullptr;
}

YAML::Node json_to_yaml(const pcp::Json& value) {
  if (value.is_null()) {
    return YAML::Node(YAML::NodeType::Null);
  }
  if (value.is_boolean()) {
    return YAML::Node(value.get<bool>());
  }
  if (value.is_number_integer()) {
    return YAML::Node(value.get<std::int64_t>());
  }
  if (value.is_number_unsigned()) {
    return YAML::Node(value.get<std::uint64_t>());
  }
  if (value.is_number_float()) {
    return YAML::Node(value.get<double>());
  }
  if (value.is_string()) {
    const auto& s = value.get_ref<const std::string&>();
    YAML::Node node(s);
    if (looks_like_non_string_yaml_scalar(s)) {
      node.SetTag("!");
    }
    return node;
  }
  if (value.is_array()) {
    YAML::Node seq(YAML::NodeType::Sequence);
    for (const auto& item : value) {
      seq.push_back(json_to_yaml(item));
    }
    return seq;
  }
  if (value.is_object()) {
    YAML::Node map(YAML::NodeType::Map);
    for (auto it = value.begin(); it != value.end(); ++it) {
      map[it.key()] = json_to_yaml(it.value());
    }
    return map;
  }
  return YAML::Node(YAML::NodeType::Null);
}

YAML::Node read_yaml_file(const std::string& file_path) {
  struct stat st {};
  if (::stat(file_path.c_str(), &st) != 0) {
    const int err = errno;
    throw ConfigError(
        "Error accessing file '" + file_path + "': " + errno_message(err));
  }
  try {
    YAML::Node root = YAML::LoadFile(file_path);
    if (!root.IsDefined()) {
      return YAML::Node(YAML::NodeType::Null);
    }
    return root;
  } catch (const YAML::Exception& e) {
    throw ConfigError(
        "Error parsing YAML file '" + file_path + "'",
        {},
        e);
  } catch (const std::exception& e) {
    throw ConfigError(
        "Error reading YAML file '" + file_path + "'",
        {},
        e);
  }
}

YAML::Node parse_yaml_string(std::string_view content, std::string_view source_name) {
  try {
    YAML::Node root = YAML::Load(std::string(content));
    if (!root.IsDefined()) {
      return YAML::Node(YAML::NodeType::Null);
    }
    return root;
  } catch (const YAML::Exception& e) {
    throw ConfigError(
        "Error parsing YAML from '" + std::string(source_name) + "'",
        {},
        e);
  }
}

void validate_config_schema(const pcp::Json& json_schema,
                            const pcp::Json& config,
                            const std::vector<std::string>& config_path) {
  std::vector<std::string> path = config_path;
  validate_json_schema_recursive(json_schema, config, path);
}

void validate_config_schema(const pcp::Json& json_schema,
                            const YAML::Node& config,
                            const std::vector<std::string>& config_path) {
  validate_config_schema(json_schema, yaml_to_json(config), config_path);
}

// ============================================================================
// Хелперы строгого разбора YAML-узлов
// ============================================================================

bool yaml_has_key(const YAML::Node& map_node, std::string_view key) {
  if (!map_node.IsDefined() || !map_node.IsMap()) {
    return false;
  }
  const YAML::Node val = map_node[std::string(key)];
  return val.IsDefined();
}

bool yaml_is_null(const YAML::Node& node) {
  if (!node.IsDefined() || node.IsNull()) {
    return true;
  }
  if (node.IsScalar()) {
    const std::string& tag = node.Tag();
    if (tag == "!" || tag == "tag:yaml.org,2002:str") {
      return false;
    }
    if (tag == "tag:yaml.org,2002:null") {
      return true;
    }
    return is_yaml_null_literal(node.Scalar());
  }
  return false;
}

bool yaml_is_bool(const YAML::Node& node) {
  if (!node.IsDefined() || !node.IsScalar()) {
    return false;
  }
  const std::string& tag = node.Tag();
  if (tag == "!" || tag == "tag:yaml.org,2002:str") {
    return false;
  }
  return parse_yaml_bool_literal(node.Scalar()).has_value();
}

bool yaml_is_int(const YAML::Node& node) {
  if (!node.IsDefined() || !node.IsScalar()) {
    return false;
  }
  const std::string& tag = node.Tag();
  if (tag == "!" || tag == "tag:yaml.org,2002:str") {
    return false;
  }
  std::int64_t si = 0;
  std::uint64_t ui = 0;
  bool uonly = false;
  return try_parse_yaml_int_literal(node.Scalar(), si, ui, uonly);
}

bool yaml_is_float(const YAML::Node& node) {
  if (!node.IsDefined() || !node.IsScalar()) {
    return false;
  }
  const std::string& tag = node.Tag();
  if (tag == "!" || tag == "tag:yaml.org,2002:str") {
    return false;
  }
  double d = 0.0;
  return try_parse_yaml_float_literal(node.Scalar(), d);
}

bool yaml_is_string(const YAML::Node& node) {
  if (!node.IsDefined() || !node.IsScalar()) {
    return false;
  }
  const std::string& tag = node.Tag();
  if (tag == "!" || tag == "tag:yaml.org,2002:str") {
    return true;
  }
  return !yaml_is_null(node) && !yaml_is_bool(node) && !yaml_is_int(node) && !yaml_is_float(node);
}

std::string yaml_get_string(const YAML::Node& map_node,
                            std::string_view key,
                            std::string_view default_val,
                            const std::vector<std::string>& config_path) {
  auto opt = yaml_get_optional_string(map_node, key, config_path);
  if (!opt.has_value()) {
    return std::string(default_val);
  }
  return *opt;
}

std::optional<std::string> yaml_get_optional_string(
    const YAML::Node& map_node,
    std::string_view key,
    const std::vector<std::string>& config_path) {
  if (!yaml_has_key(map_node, key)) {
    return std::nullopt;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (yaml_is_null(val)) {
    return std::nullopt;
  }
  if (!val.IsScalar() || yaml_is_bool(val)) {
    throw ConfigError(
        "Config option '" + std::string(key) + "' must be a string",
        append_path(config_path, key));
  }
  return val.Scalar();
}

bool yaml_get_bool(const YAML::Node& map_node,
                   std::string_view key,
                   bool default_val,
                   const std::vector<std::string>& config_path) {
  if (!yaml_has_key(map_node, key)) {
    return default_val;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (yaml_is_null(val)) {
    return default_val;
  }
  if (val.IsScalar()) {
    const std::string& tag = val.Tag();
    if (tag != "!" && tag != "tag:yaml.org,2002:str") {
      if (auto b = parse_yaml_bool_literal(val.Scalar()); b.has_value()) {
        return *b;
      }
    }
  }
  throw ConfigError(
      "Config option '" + std::string(key) + "' must be a boolean",
      append_path(config_path, key));
}

std::int64_t yaml_get_int(const YAML::Node& map_node,
                          std::string_view key,
                          std::int64_t default_val,
                          const std::vector<std::string>& config_path) {
  auto opt = yaml_get_optional_int(map_node, key, config_path);
  return opt.value_or(default_val);
}

std::optional<std::int64_t> yaml_get_optional_int(
    const YAML::Node& map_node,
    std::string_view key,
    const std::vector<std::string>& config_path) {
  if (!yaml_has_key(map_node, key)) {
    return std::nullopt;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (yaml_is_null(val)) {
    return std::nullopt;
  }
  if (val.IsScalar() && val.Tag() != "!" && val.Tag() != "tag:yaml.org,2002:str") {
    std::int64_t si = 0;
    std::uint64_t ui = 0;
    bool uonly = false;
    if (try_parse_yaml_int_literal(val.Scalar(), si, ui, uonly) && !uonly) {
      return si;
    }
  }
  throw ConfigError(
      "Config option '" + std::string(key) + "' must be an integer",
      append_path(config_path, key));
}

double yaml_get_double(const YAML::Node& map_node,
                       std::string_view key,
                       double default_val,
                       const std::vector<std::string>& config_path) {
  if (!yaml_has_key(map_node, key)) {
    return default_val;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (yaml_is_null(val)) {
    return default_val;
  }
  if (val.IsScalar() && val.Tag() != "!" && val.Tag() != "tag:yaml.org,2002:str") {
    std::int64_t si = 0;
    std::uint64_t ui = 0;
    bool uonly = false;
    if (try_parse_yaml_int_literal(val.Scalar(), si, ui, uonly)) {
      return uonly ? static_cast<double>(ui) : static_cast<double>(si);
    }
    double d = 0.0;
    if (try_parse_yaml_float_literal(val.Scalar(), d)) {
      return d;
    }
  }
  throw ConfigError(
      "Config option '" + std::string(key) + "' must be a number",
      append_path(config_path, key));
}

std::vector<std::string> yaml_get_string_list(
    const YAML::Node& map_node,
    std::string_view key,
    const std::vector<std::string>& default_val,
    const std::vector<std::string>& config_path) {
  if (!yaml_has_key(map_node, key)) {
    return default_val;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (yaml_is_null(val)) {
    return default_val;
  }
  const auto full_path = append_path(config_path, key);
  if (!val.IsSequence()) {
    throw ConfigError(
        "Config option '" + std::string(key) + "' must be a list of strings",
        full_path);
  }
  std::vector<std::string> out;
  out.reserve(val.size());
  std::size_t idx = 0;
  for (const auto& elem : val) {
    if (!elem.IsScalar() || yaml_is_null(elem) || yaml_is_bool(elem)) {
      auto item_path = full_path;
      item_path.push_back("<item " + std::to_string(idx) + ">");
      throw ConfigError("Expected a string list item", item_path);
    }
    out.push_back(elem.Scalar());
    ++idx;
  }
  return out;
}

std::int64_t yaml_get_duration(const YAML::Node& map_node,
                               std::string_view key,
                               std::int64_t default_ms,
                               const std::vector<std::string>& config_path) {
  if (!yaml_has_key(map_node, key)) {
    return default_ms;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (yaml_is_null(val)) {
    return default_ms;
  }
  try {
    return parse_duration(val);
  } catch (const ConfigError& e) {
    throw ConfigError(e.msg, append_path(config_path, key));
  }
}

std::int64_t yaml_get_size(const YAML::Node& map_node,
                           std::string_view key,
                           std::int64_t default_bytes,
                           const std::vector<std::string>& config_path) {
  if (!yaml_has_key(map_node, key)) {
    return default_bytes;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (yaml_is_null(val)) {
    return default_bytes;
  }
  try {
    return parse_size(val);
  } catch (const ConfigError& e) {
    throw ConfigError(e.msg, append_path(config_path, key));
  }
}

// ============================================================================
// Парсинг длительностей и размеров (synapse/config/_base.py, _util.py)
// ============================================================================

std::int64_t parse_duration(std::int64_t value) {
  return value;
}

std::int64_t parse_duration(std::string_view value) {
  const std::string_view s = trim_ascii(value);
  if (s.empty()) {
    throw ConfigError("Bad duration value '' (expected int or string duration)");
  }

  constexpr std::int64_t kSecond = 1000LL;
  constexpr std::int64_t kMinute = 60LL * kSecond;
  constexpr std::int64_t kHour = 60LL * kMinute;
  constexpr std::int64_t kDay = 24LL * kHour;
  constexpr std::int64_t kWeek = 7LL * kDay;
  constexpr std::int64_t kYear = 365LL * kDay;

  std::int64_t multiplier = 1;
  std::string_view num_part = s;

  if (s.size() >= 2 && s.substr(s.size() - 2) == "ms") {
    multiplier = 1;
    num_part = s.substr(0, s.size() - 2);
  } else {
    const char suffix = s.back();
    switch (suffix) {
      case 's':
        multiplier = kSecond;
        num_part.remove_suffix(1);
        break;
      case 'm':
        multiplier = kMinute;
        num_part.remove_suffix(1);
        break;
      case 'h':
        multiplier = kHour;
        num_part.remove_suffix(1);
        break;
      case 'd':
        multiplier = kDay;
        num_part.remove_suffix(1);
        break;
      case 'w':
        multiplier = kWeek;
        num_part.remove_suffix(1);
        break;
      case 'y':
        multiplier = kYear;
        num_part.remove_suffix(1);
        break;
      default:
        if (suffix >= '0' && suffix <= '9') {
          // Без суффикса трактуется как миллисекунды (как в Config.parse_duration).
          multiplier = 1;
        } else {
          throw ConfigError(
              "Bad duration suffix " + std::string(value) +
              " (expected no suffix or one of these suffixes: ms, s, m, h, d, w, y)");
        }
        break;
    }
  }

  auto parsed = parse_strict_i64(num_part);
  if (!parsed.has_value()) {
    throw ConfigError("Bad duration value '" + std::string(value) + "'");
  }

  return checked_mul_i64(
      *parsed,
      multiplier,
      "Duration value overflows int64_t: '" + std::string(value) + "'");
}

std::int64_t parse_duration(const YAML::Node& value) {
  if (!value.IsDefined() || value.IsNull() || !value.IsScalar() || yaml_is_null(value)) {
    throw ConfigError("Bad duration type (expected int or string duration)");
  }
  if (yaml_is_bool(value)) {
    throw ConfigError(
        "Bad duration type '" + value.Scalar() + "' (expected int or string duration)");
  }
  return parse_duration(std::string_view(value.Scalar()));
}

std::int64_t parse_duration_json(const pcp::Json& value) {
  if (value.is_boolean()) {
    throw ConfigError("Bad duration type (expected int or string duration)");
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>();
  }
  if (value.is_number_unsigned()) {
    const auto u = value.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      throw ConfigError("Duration value overflows int64_t");
    }
    return static_cast<std::int64_t>(u);
  }
  if (value.is_string()) {
    return parse_duration(std::string_view(value.get_ref<const std::string&>()));
  }
  throw ConfigError("Bad duration type " + value.dump() + " (expected int or string duration)");
}

std::int64_t parse_size(std::int64_t value) {
  return value;
}

std::int64_t parse_size(std::string_view value) {
  const std::string_view s = trim_ascii(value);
  if (s.empty()) {
    throw ConfigError("Bad byte size ''");
  }

  constexpr std::int64_t kKiB = 1024LL;
  constexpr std::int64_t kMiB = 1024LL * kKiB;
  constexpr std::int64_t kGiB = 1024LL * kMiB;
  constexpr std::int64_t kTiB = 1024LL * kGiB;
  constexpr std::int64_t kPiB = 1024LL * kTiB;

  std::int64_t multiplier = 1;
  std::string_view num_part = s;

  // Поддерживаем стандартные суффиксы Synapse (K, M, G, T, P) и расширенные (B, KiB..PiB, KB..PB).
  auto strip_suffix = [&](std::string_view suffix, std::int64_t mult) -> bool {
    if (s.size() > suffix.size() &&
        s.substr(s.size() - suffix.size()) == suffix) {
      num_part = s.substr(0, s.size() - suffix.size());
      multiplier = mult;
      return true;
    }
    return false;
  };

  if (strip_suffix("KiB", kKiB) || strip_suffix("MiB", kMiB) ||
      strip_suffix("GiB", kGiB) || strip_suffix("TiB", kTiB) ||
      strip_suffix("PiB", kPiB) || strip_suffix("KB", kKiB) ||
      strip_suffix("MB", kMiB) || strip_suffix("GB", kGiB) ||
      strip_suffix("TB", kTiB) || strip_suffix("PB", kPiB)) {
    // Суффикс распознан.
  } else {
    const char suffix = s.back();
    switch (suffix) {
      case 'K':
      case 'k':
        multiplier = kKiB;
        num_part.remove_suffix(1);
        break;
      case 'M':
      case 'm':
        multiplier = kMiB;
        num_part.remove_suffix(1);
        break;
      case 'G':
      case 'g':
        multiplier = kGiB;
        num_part.remove_suffix(1);
        break;
      case 'T':
      case 't':
        multiplier = kTiB;
        num_part.remove_suffix(1);
        break;
      case 'P':
      case 'p':
        multiplier = kPiB;
        num_part.remove_suffix(1);
        break;
      case 'B':
      case 'b':
        multiplier = 1;
        num_part.remove_suffix(1);
        break;
      default:
        // Без суффикса — чистое количество байтов.
        break;
    }
  }

  auto parsed = parse_strict_i64(num_part);
  if (!parsed.has_value()) {
    throw ConfigError("Bad byte size '" + std::string(value) + "'");
  }

  return checked_mul_i64(
      *parsed,
      multiplier,
      "Byte size overflows int64_t: '" + std::string(value) + "'");
}

std::int64_t parse_size(const YAML::Node& value) {
  if (!value.IsDefined() || value.IsNull() || !value.IsScalar() || yaml_is_null(value)) {
    throw ConfigError("Bad byte size (expected int or string)");
  }
  if (yaml_is_bool(value)) {
    throw ConfigError("Bad byte size '" + value.Scalar() + "'");
  }
  return parse_size(std::string_view(value.Scalar()));
}

std::int64_t parse_size_json(const pcp::Json& value) {
  if (value.is_boolean()) {
    throw ConfigError("Bad byte size (expected int or string)");
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>();
  }
  if (value.is_number_unsigned()) {
    const auto u = value.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      throw ConfigError("Byte size overflows int64_t");
    }
    return static_cast<std::int64_t>(u);
  }
  if (value.is_string()) {
    return parse_size(std::string_view(value.get_ref<const std::string&>()));
  }
  throw ConfigError("Bad byte size " + value.dump());
}

ConfigByteSize ConfigByteSize::parse(const YAML::Node& value,
                                     const std::vector<std::string>& config_path) {
  try {
    const std::int64_t sz = parse_size(value);
    if (sz < 0) {
      throw ConfigError("Byte size must be >= 0", config_path);
    }
    return ConfigByteSize{sz};
  } catch (const ConfigError& e) {
    if (e.path.empty() && !config_path.empty()) {
      throw ConfigError(e.msg, config_path);
    }
    throw;
  }
}

ConfigByteSize ConfigByteSize::parse(std::string_view value,
                                     const std::vector<std::string>& config_path) {
  try {
    const std::int64_t sz = parse_size(value);
    if (sz < 0) {
      throw ConfigError("Byte size must be >= 0", config_path);
    }
    return ConfigByteSize{sz};
  } catch (const ConfigError& e) {
    if (e.path.empty() && !config_path.empty()) {
      throw ConfigError(e.msg, config_path);
    }
    throw;
  }
}

ConfigByteSize ConfigByteSize::parse(std::int64_t value,
                                     const std::vector<std::string>& config_path) {
  if (value < 0) {
    throw ConfigError("Byte size must be >= 0", config_path);
  }
  return ConfigByteSize{value};
}

ConfigByteSize ConfigByteSize::parse_json(const pcp::Json& value,
                                          const std::vector<std::string>& config_path) {
  try {
    const std::int64_t sz = parse_size_json(value);
    if (sz < 0) {
      throw ConfigError("Byte size must be >= 0", config_path);
    }
    return ConfigByteSize{sz};
  } catch (const ConfigError& e) {
    if (e.path.empty() && !config_path.empty()) {
      throw ConfigError(e.msg, config_path);
    }
    throw;
  }
}

// ============================================================================
// Работа с файлами, каталогами, форматированием и наборами IP/CIDR
// ============================================================================

bool path_exists(const std::string& file_path) {
  struct stat st {};
  if (::stat(file_path.c_str(), &st) == 0) {
    return true;
  }
  const int err = errno;
  if (err != ENOENT) {
    throw std::system_error(err, std::generic_category(), file_path);
  }
  return false;
}

std::string abspath(const std::string& file_path) {
  if (file_path.empty()) {
    return file_path;
  }
  std::filesystem::path p = std::filesystem::absolute(std::filesystem::path(file_path));
  p = p.lexically_normal();
  std::string out = p.string();
  // Как os.path.abspath в Python: убираем завершающий '/', кроме корня "/".
  while (out.size() > 1 && out.back() == '/') {
    out.pop_back();
  }
  return out;
}

std::string check_filepath(const std::optional<std::string>& file_path,
                           const std::string& config_name) {
  if (!file_path.has_value() || file_path->empty()) {
    throw ConfigError("Missing config for " + config_name + ".");
  }
  struct stat st {};
  if (::stat(file_path->c_str(), &st) != 0) {
    const int err = errno;
    throw ConfigError(
        "Error accessing file '" + *file_path + "' (config for " + config_name + "): " +
        errno_message(err));
  }
  return abspath(*file_path);
}

std::string ensure_directory(const std::string& dir_path) {
  const std::string abs_path = abspath(dir_path);
  if (abs_path.empty()) {
    throw ConfigError("Directory path must not be empty");
  }
  std::error_code ec;
  std::filesystem::create_directories(abs_path, ec);
  std::error_code is_dir_ec;
  if (!std::filesystem::is_directory(abs_path, is_dir_ec)) {
    if (ec) {
      throw ConfigError(
          "Error creating directory '" + abs_path + "': " + ec.message());
    }
    throw ConfigError(abs_path + " is not a directory");
  }
  return abs_path;
}

std::string read_file(const std::string& file_path,
                      const std::vector<std::string>& config_path) {
  struct stat st {};
  if (::stat(file_path.c_str(), &st) != 0) {
    const int err = errno;
    throw ConfigError(
        "Error accessing file '" + file_path + "'",
        config_path,
        errno_message(err));
  }
  std::ifstream ifs(file_path, std::ios::in | std::ios::binary);
  if (!ifs.is_open()) {
    const int err = errno;
    throw ConfigError(
        "Error accessing file '" + file_path + "'",
        config_path,
        err != 0 ? errno_message(err) : std::string("failed to open file"));
  }
  std::ostringstream oss;
  oss << ifs.rdbuf();
  if (ifs.bad()) {
    throw ConfigError(
        "Error accessing file '" + file_path + "'",
        config_path,
        std::string("I/O error while reading file"));
  }
  return oss.str();
}

std::string read_file(const YAML::Node& file_path_node,
                      const std::vector<std::string>& config_path) {
  if (!file_path_node.IsDefined() || !file_path_node.IsScalar() ||
      yaml_is_null(file_path_node) || yaml_is_bool(file_path_node)) {
    const std::string repr =
        file_path_node.IsDefined() ? yaml_to_json(file_path_node).dump() : "null";
    throw ConfigError(repr + " is not a string", config_path);
  }
  return read_file(file_path_node.Scalar(), config_path);
}

std::string dedent_text(std::string_view text) {
  if (text.empty()) {
    return {};
  }

  std::vector<std::string_view> lines;
  std::size_t start = 0;
  while (start <= text.size()) {
    const std::size_t nl = text.find('\n', start);
    if (nl == std::string_view::npos) {
      lines.push_back(text.substr(start));
      break;
    }
    lines.push_back(text.substr(start, nl - start));
    start = nl + 1;
  }

  // Находим общий ведущий отступ среди всех непустых (не полностью пробельных) строк.
  std::optional<std::string_view> margin;
  for (const auto line : lines) {
    std::size_t indent_len = 0;
    while (indent_len < line.size() && (line[indent_len] == ' ' || line[indent_len] == '\t')) {
      ++indent_len;
    }
    if (indent_len == line.size()) {
      // Строка состоит только из пробелов — не влияет на общий отступ.
      continue;
    }
    const std::string_view leading = line.substr(0, indent_len);
    if (!margin.has_value()) {
      margin = leading;
    } else {
      std::size_t common = 0;
      const std::size_t limit = std::min(margin->size(), leading.size());
      while (common < limit && (*margin)[common] == leading[common]) {
        ++common;
      }
      margin = margin->substr(0, common);
    }
  }

  const std::size_t strip_len = margin.has_value() ? margin->size() : 0;
  std::string out;
  out.reserve(text.size());
  for (std::size_t i = 0; i < lines.size(); ++i) {
    if (i > 0) {
      out.push_back('\n');
    }
    const std::string_view line = lines[i];
    std::size_t non_ws = 0;
    while (non_ws < line.size() && (line[non_ws] == ' ' || line[non_ws] == '\t')) {
      ++non_ws;
    }
    if (non_ws == line.size()) {
      // Пробельные строки очищаются до пустых (как в Python textwrap.dedent).
      continue;
    }
    out.append(line.substr(strip_len));
  }
  return out;
}

std::string collapse_blank_lines(std::string_view text) {
  std::string out;
  out.reserve(text.size());
  bool prev_newline = false;
  for (const char ch : text) {
    if (ch == '\n') {
      if (!prev_newline) {
        out.push_back('\n');
        prev_newline = true;
      }
    } else {
      out.push_back(ch);
      prev_newline = false;
    }
  }
  return out;
}

std::string format_config(const YAML::Node& config) {
  YAML::Emitter out;
  out.SetIndent(2);
  emit_yaml_node(out, config);
  if (!out.good()) {
    throw ConfigError("Failed to format YAML config: " + out.GetLastError());
  }
  return std::string(out.c_str());
}

std::string format_config_json(const pcp::Json& config) {
  return format_config(json_to_yaml(config));
}

std::string format_config_text(std::string_view raw_text) {
  return collapse_blank_lines(dedent_text(raw_text));
}

std::vector<std::string> find_config_files(const std::vector<std::string>& search_paths) {
  auto log = pcp::logging::get_logger("pcp.config._base");
  std::vector<std::string> config_files;

  for (const auto& config_path : search_paths) {
    std::error_code ec;
    if (std::filesystem::is_directory(config_path, ec) && !ec) {
      // Каталоги разворачиваются во все обычные файлы *.yaml в отсортированном порядке.
      std::vector<std::string> files;
      for (const auto& entry : std::filesystem::directory_iterator(config_path, ec)) {
        if (ec) {
          throw ConfigError(
              "Error listing config directory '" + config_path + "': " + ec.message());
        }
        const std::string entry_path = entry.path().string();
        std::error_code file_ec;
        if (!std::filesystem::is_regular_file(entry.path(), file_ec) || file_ec) {
          log->warning("Found subdirectory in config directory: '" + entry_path + "'. IGNORING.");
          continue;
        }
        const std::string filename = entry.path().filename().string();
        if (!filename.ends_with(".yaml")) {
          log->warning(
              "Found file in config directory that does not end in '.yaml': '" +
              entry_path + "'. IGNORING.");
          continue;
        }
        files.push_back(entry_path);
      }
      if (ec) {
        throw ConfigError(
            "Error listing config directory '" + config_path + "': " + ec.message());
      }
      std::sort(files.begin(), files.end());
      config_files.insert(
          config_files.end(),
          std::make_move_iterator(files.begin()),
          std::make_move_iterator(files.end()));
    } else {
      config_files.push_back(config_path);
    }
  }

  return config_files;
}

YAML::Node load_config_files(const std::vector<std::string>& config_files,
                             bool require_mandatory_keys) {
  auto log = pcp::logging::get_logger("pcp.config._base");
  YAML::Node specified_config(YAML::NodeType::Map);

  for (const auto& config_file : config_files) {
    const YAML::Node yaml_config = read_yaml_file(config_file);
    if (!yaml_config.IsMap()) {
      log->warning(
          "File '" + config_file +
          "' is empty or doesn't parse into a key-value map. IGNORING.");
      continue;
    }

    // Поверхностное объединение верхнеуровневых ключей (как dict.update в Python).
    for (const auto& kv : yaml_config) {
      if (!kv.first.IsScalar()) {
        throw ConfigError(
            "Top-level keys in config file '" + config_file + "' must be strings");
      }
      specified_config[kv.first.Scalar()] = YAML::Clone(kv.second);
    }
  }

  if (require_mandatory_keys) {
    if (!yaml_has_key(specified_config, "server_name")) {
      throw ConfigError(std::string(MISSING_SERVER_NAME));
    }
    if (!yaml_has_key(specified_config, "report_stats")) {
      throw ConfigError(
          std::string(MISSING_REPORT_STATS_CONFIG_INSTRUCTIONS) + "\n" +
          std::string(MISSING_REPORT_STATS_SPIEL));
    }
  }

  return specified_config;
}

pcp::Json load_config_files_json(const std::vector<std::string>& config_files,
                                 bool require_mandatory_keys) {
  return yaml_to_json(load_config_files(config_files, require_mandatory_keys));
}

IpNetwork ipv4_to_6to4(const IpNetwork& network) {
  if (network.version() != IpVersion::V4) {
    throw ConfigError("ipv4_to_6to4 expects an IPv4 network");
  }
  const auto& v4 = network.network_address().raw_bytes();
  std::array<std::uint8_t, 16> v6{};
  // RFC 3056: первые 16 бит = 0x2002, следующие 32 бита = IPv4-адрес сети, префикс = 16 + P.
  v6[0] = 0x20U;
  v6[1] = 0x02U;
  v6[2] = v4[0];
  v6[3] = v4[1];
  v6[4] = v4[2];
  v6[5] = v4[3];
  return IpNetwork(
      IpAddress::from_ipv6_bytes(v6),
      static_cast<std::uint8_t>(16U + network.prefix_length()));
}

IpNetwork ipv4_to_ipv6_compatible(const IpNetwork& network) {
  if (network.version() != IpVersion::V4) {
    throw ConfigError("ipv4_to_ipv6_compatible expects an IPv4 network");
  }
  const auto& v4 = network.network_address().raw_bytes();
  std::array<std::uint8_t, 16> v6{};
  // RFC 4291 §2.5.5.1: ::a.b.c.d / (96 + P).
  v6[12] = v4[0];
  v6[13] = v4[1];
  v6[14] = v4[2];
  v6[15] = v4[3];
  return IpNetwork(
      IpAddress::from_ipv6_bytes(v6),
      static_cast<std::uint8_t>(96U + network.prefix_length()));
}

IpNetwork ipv4_to_ipv6_mapped(const IpNetwork& network) {
  if (network.version() != IpVersion::V4) {
    throw ConfigError("ipv4_to_ipv6_mapped expects an IPv4 network");
  }
  const auto& v4 = network.network_address().raw_bytes();
  std::array<std::uint8_t, 16> v6{};
  // RFC 4291 §2.5.5.2: ::ffff:a.b.c.d / (96 + P).
  v6[10] = 0xFFU;
  v6[11] = 0xFFU;
  v6[12] = v4[0];
  v6[13] = v4[1];
  v6[14] = v4[2];
  v6[15] = v4[3];
  return IpNetwork(
      IpAddress::from_ipv6_bytes(v6),
      static_cast<std::uint8_t>(96U + network.prefix_length()));
}

IpSet parse_and_validate_ip_set(const std::vector<std::string>& ip_addresses,
                                const std::vector<std::string>& extra_addresses,
                                const std::vector<std::string>& config_path) {
  IpSet result;
  for (const auto& ip : ip_addresses) {
    add_ip_or_cidr_to_set(result, ip, config_path);
  }
  for (const auto& ip : extra_addresses) {
    add_ip_or_cidr_to_set(result, ip, config_path);
  }
  return result;
}

IpSet parse_and_validate_ip_set(std::span<const std::string_view> ip_addresses,
                                const std::vector<std::string>& extra_addresses,
                                const std::vector<std::string>& config_path) {
  IpSet result;
  for (const auto ip : ip_addresses) {
    add_ip_or_cidr_to_set(result, ip, config_path);
  }
  for (const auto& ip : extra_addresses) {
    add_ip_or_cidr_to_set(result, ip, config_path);
  }
  return result;
}

IpSet parse_and_validate_ip_set(const YAML::Node& ip_addresses_node,
                                const std::vector<std::string>& extra_addresses,
                                const std::vector<std::string>& config_path) {
  IpSet result;
  if (ip_addresses_node.IsDefined() && !yaml_is_null(ip_addresses_node)) {
    if (ip_addresses_node.IsSequence()) {
      for (const auto& elem : ip_addresses_node) {
        if (!elem.IsScalar() || yaml_is_null(elem) || yaml_is_bool(elem)) {
          throw ConfigError(
              "Invalid IP range provided: expected a string CIDR or IP address.",
              config_path);
        }
        add_ip_or_cidr_to_set(result, elem.Scalar(), config_path);
      }
    } else if (ip_addresses_node.IsMap() && ip_addresses_node.size() == 0) {
      // Пустой словарь {} трактуется как пустой набор (совместимо с test_server.py).
    } else {
      throw ConfigError(
          "IP range list must be a sequence of IP addresses or CIDR ranges.",
          config_path);
    }
  }
  for (const auto& ip : extra_addresses) {
    add_ip_or_cidr_to_set(result, ip, config_path);
  }
  return result;
}

IpSet parse_and_validate_ip_set_json(const pcp::Json& ip_addresses_json,
                                     const std::vector<std::string>& extra_addresses,
                                     const std::vector<std::string>& config_path) {
  IpSet result;
  if (!ip_addresses_json.is_null()) {
    if (ip_addresses_json.is_array()) {
      for (const auto& elem : ip_addresses_json) {
        if (!elem.is_string()) {
          throw ConfigError(
              "Invalid IP range provided: expected a string CIDR or IP address.",
              config_path);
        }
        add_ip_or_cidr_to_set(result, elem.get_ref<const std::string&>(), config_path);
      }
    } else if (ip_addresses_json.is_object() && ip_addresses_json.empty()) {
      // Пустой объект {} трактуется как пустой набор (совместимо с test_server.py).
    } else {
      throw ConfigError(
          "IP range list must be a sequence of IP addresses or CIDR ranges.",
          config_path);
    }
  }
  for (const auto& ip : extra_addresses) {
    add_ip_or_cidr_to_set(result, ip, config_path);
  }
  return result;
}

// ============================================================================
// LoadedTemplate
// ============================================================================

std::string LoadedTemplate::render(const pcp::Json& context) const {
  if (!renderer) {
    throw ConfigError("Template '" + name + "' has no associated renderer");
  }
  return renderer->render_string(source, context, name);
}

// ============================================================================
// ShardedWorkerHandlingConfig и RoutableShardedWorkerHandlingConfig
// ============================================================================

bool ShardedWorkerHandlingConfig::should_handle(std::string_view instance_name,
                                                std::string_view key) const {
  if (instances.empty()) {
    return false;
  }
  return get_instance_internal(key) == instance_name;
}

const std::string& ShardedWorkerHandlingConfig::get_instance_internal(
    std::string_view key) const {
  if (instances.empty()) {
    throw std::runtime_error("Unknown worker");
  }
  if (instances.size() == 1) {
    return instances[0];
  }

  // Точный аналог Python:
  // dest_hash = sha256(key.encode("utf8")).digest()
  // dest_int = int.from_bytes(dest_hash, byteorder="little")
  // remainder = dest_int % len(self.instances)
  const auto dest_hash = pcp::util::sha256_bytes(key);
  const std::uint64_t mod = static_cast<std::uint64_t>(instances.size());
  std::uint64_t remainder = 0;

  for (int byte_idx = static_cast<int>(dest_hash.size()) - 1; byte_idx >= 0; --byte_idx) {
    const std::uint8_t byte = dest_hash[static_cast<std::size_t>(byte_idx)];
    for (int bit = 7; bit >= 0; --bit) {
      const std::uint64_t bit_val = (byte >> bit) & 1U;
      if (remainder >= mod - remainder) {
        remainder = remainder - (mod - remainder);
      } else {
        remainder = remainder + remainder;
      }
      if (bit_val != 0) {
        ++remainder;
        if (remainder == mod) {
          remainder = 0;
        }
      }
    }
  }

  return instances[static_cast<std::size_t>(remainder)];
}

RoutableShardedWorkerHandlingConfig::RoutableShardedWorkerHandlingConfig(
    std::vector<std::string> instances_in)
    : ShardedWorkerHandlingConfig(std::move(instances_in)) {
  if (instances.empty()) {
    throw ConfigError("Got empty list of instances for shard config");
  }
}

const std::string& RoutableShardedWorkerHandlingConfig::get_instance(
    std::string_view key) const {
  return get_instance_internal(key);
}

// ============================================================================
// ConfigCliArgs
// ============================================================================

ConfigCliArgs ConfigCliArgs::parse(const std::vector<std::string>& argv_options,
                                   bool allow_generate_options) {
  ConfigCliArgs args;
  bool generate_mode_set = false;

  auto set_generate_mode = [&](ConfigGenerateMode mode, std::string_view flag) {
    if (!allow_generate_options) {
      throw ConfigError("Unrecognized argument: " + std::string(flag));
    }
    if (generate_mode_set) {
      throw ConfigError(
          "Arguments --generate-config, --generate-missing-configs/--generate-keys, "
          "and --generate-missing-and-run are mutually exclusive");
    }
    args.generate_mode = mode;
    generate_mode_set = true;
  };

  auto require_value = [&](std::size_t& idx, std::string_view flag) -> std::string {
    if (idx + 1 >= argv_options.size()) {
      throw ConfigError("Argument " + std::string(flag) + " requires a value");
    }
    return argv_options[++idx];
  };

  for (std::size_t i = 0; i < argv_options.size(); ++i) {
    const std::string& tok = argv_options[i];
    std::string_view key = tok;
    std::optional<std::string> inline_val;

    if (tok.starts_with("--")) {
      if (const std::size_t eq = tok.find('='); eq != std::string::npos) {
        key = std::string_view(tok).substr(0, eq);
        inline_val = tok.substr(eq + 1);
      }
    }

    auto take_val = [&]() -> std::string {
      if (inline_val.has_value()) {
        return *inline_val;
      }
      return require_value(i, key);
    };

    if (key == "-c" || key == "--config-path") {
      args.config_paths.push_back(take_val());
    } else if (key == "--keys-directory" || key == "--config-directory") {
      if (key == "--config-directory" && !allow_generate_options) {
        throw ConfigError("Unrecognized argument: --config-directory");
      }
      args.config_directory = take_val();
    } else if (key == "--data-directory") {
      if (!allow_generate_options) {
        throw ConfigError("Unrecognized argument: --data-directory");
      }
      args.data_directory = take_val();
    } else if (key == "--no-secrets-in-config") {
      args.allow_secrets_in_config = false;
    } else if (key == "--generate-config") {
      set_generate_mode(ConfigGenerateMode::GENERATE_EVERYTHING_AND_EXIT, key);
    } else if (key == "--generate-missing-configs" || key == "--generate-keys") {
      set_generate_mode(ConfigGenerateMode::GENERATE_MISSING_AND_EXIT, key);
    } else if (key == "--generate-missing-and-run") {
      set_generate_mode(ConfigGenerateMode::GENERATE_MISSING_AND_RUN, key);
    } else if (key == "-H" || key == "--server-name") {
      if (!allow_generate_options) {
        throw ConfigError("Unrecognized argument: " + std::string(key));
      }
      args.server_name = take_val();
    } else if (key == "--report-stats") {
      if (!allow_generate_options) {
        throw ConfigError("Unrecognized argument: --report-stats");
      }
      const std::string val = take_val();
      if (val == "yes") {
        args.report_stats = true;
      } else if (val == "no") {
        args.report_stats = false;
      } else {
        throw ConfigError(
            "Invalid value '" + val + "' for --report-stats (choose from 'yes', 'no')");
      }
    } else if (key == "--open-private-ports") {
      if (!allow_generate_options) {
        throw ConfigError("Unrecognized argument: --open-private-ports");
      }
      args.open_private_ports = true;
    } else if (key == "--enable-metrics") {
      if (!allow_generate_options) {
        throw ConfigError("Unrecognized argument: --enable-metrics");
      }
      args.enable_metrics = true;
    } else if (tok.starts_with("--")) {
      // Сохраняем секционные флаги (--enable-registration, --daemonize, --database-path=...)
      // для обработки в Config::read_arguments.
      const std::string flag_name(key);
      if (inline_val.has_value()) {
        args.extra_args[flag_name] = *inline_val;
      } else if (i + 1 < argv_options.size() && !argv_options[i + 1].starts_with("-")) {
        args.extra_args[flag_name] = argv_options[++i];
      } else {
        args.extra_flags.insert(flag_name);
      }
    } else if (tok.starts_with("-") && tok.size() > 1) {
      args.extra_flags.insert(tok);
    }
  }

  return args;
}

// ============================================================================
// Config (synapse/config/_base.py)
// ============================================================================

Config::Config(RootConfig* root_config)
    : default_template_dir(resolve_default_template_dir()),
      root_(root_config) {}

std::string Config::generate_config_section(const std::string& /*data_dir_path*/,
                                            const std::string& /*server_name*/) const {
  return {};
}

std::string Config::generate_config_section_with_options(
    const GenerateConfigOptions& opts) const {
  return generate_config_section(opts.data_dir_path, opts.server_name);
}

void Config::generate_files(const YAML::Node& /*config*/,
                            const std::string& /*config_dir_path*/) {}

void Config::read_arguments(const ConfigCliArgs& /*args*/) {}

void Config::validate_section() const {}

void Config::reset() {}

std::int64_t Config::parse_size(const YAML::Node& value) {
  return pcp::config::parse_size(value);
}

std::int64_t Config::parse_size(std::string_view value) {
  return pcp::config::parse_size(value);
}

std::int64_t Config::parse_size(std::int64_t value) {
  return pcp::config::parse_size(value);
}

std::int64_t Config::parse_duration(const YAML::Node& value) {
  return pcp::config::parse_duration(value);
}

std::int64_t Config::parse_duration(std::string_view value) {
  return pcp::config::parse_duration(value);
}

std::int64_t Config::parse_duration(std::int64_t value) {
  return pcp::config::parse_duration(value);
}

std::string Config::abspath(const std::string& file_path) {
  return pcp::config::abspath(file_path);
}

bool Config::path_exists(const std::string& file_path) {
  return pcp::config::path_exists(file_path);
}

std::string Config::check_file(const std::optional<std::string>& file_path,
                               const std::string& config_name) {
  return pcp::config::check_filepath(file_path, config_name);
}

std::string Config::check_filepath(const std::optional<std::string>& file_path,
                                   const std::string& config_name) {
  return pcp::config::check_filepath(file_path, config_name);
}

std::string Config::ensure_directory(const std::string& dir_path) {
  return pcp::config::ensure_directory(dir_path);
}

std::string Config::read_file(const std::string& file_path,
                              const std::vector<std::string>& config_path) {
  return pcp::config::read_file(file_path, config_path);
}

std::string Config::read_file(const YAML::Node& file_path_node,
                              const std::vector<std::string>& config_path) {
  return pcp::config::read_file(file_path_node, config_path);
}

LoadedTemplate Config::read_template(const std::string& filename) const {
  return read_templates({filename}, std::nullopt).front();
}

std::vector<LoadedTemplate> Config::read_templates(
    const std::vector<std::string>& filenames,
    const std::optional<std::vector<std::string>>& custom_template_directories) const {
  std::vector<std::string> search_directories;

  if (custom_template_directories.has_value()) {
    for (const auto& custom_dir : *custom_template_directories) {
      if (!path_exists(custom_dir)) {
        throw ConfigError(
            "Configured template directory does not exist: " + custom_dir);
      }
      search_directories.push_back(custom_dir);
    }
  }
  search_directories.push_back(default_template_dir);

  pcp::util::TemplateConfig tpl_config;
  if (root_ != nullptr) {
    tpl_config.server_name = root_->server_name;
    tpl_config.public_baseurl = root_->public_baseurl;
  }

  auto renderer = std::make_shared<pcp::util::TemplateRenderer>(
      pcp::util::TemplateRenderer::build_env(search_directories, tpl_config));

  std::vector<LoadedTemplate> templates;
  templates.reserve(filenames.size());
  for (const auto& filename : filenames) {
    try {
      std::string source = renderer->load_template_source(filename);
      templates.push_back(LoadedTemplate{
          filename,
          std::move(source),
          renderer,
      });
    } catch (const pcp::util::TemplateError& e) {
      throw ConfigError("Unable to load template '" + filename + "'", {}, e);
    }
  }
  return templates;
}

// ============================================================================
// RootConfig (synapse/config/_base.py)
// ============================================================================

RootConfig::RootConfig(const std::vector<std::string>& config_files_in) {
  config_files.reserve(config_files_in.size());
  for (const auto& path : config_files_in) {
    config_files.push_back(abspath(path));
  }
}

void RootConfig::register_section(Config* section_config) {
  if (section_config == nullptr) {
    throw std::invalid_argument("Cannot register null Config section");
  }
  const std::string name(section_config->section());
  if (name.empty()) {
    throw std::invalid_argument("Config section requires a non-empty section name");
  }
  section_config->set_root(this);
  if (auto it = sections_by_name_.find(name); it != sections_by_name_.end()) {
    // Обновляем существующую запись с сохранением исходного порядка.
    for (Config*& ptr : section_order_) {
      if (ptr == it->second) {
        ptr = section_config;
        break;
      }
    }
    it->second = section_config;
    return;
  }
  section_order_.push_back(section_config);
  sections_by_name_.emplace(name, section_config);
}

void RootConfig::register_owned_section(std::shared_ptr<Config> section_config) {
  if (!section_config) {
    throw std::invalid_argument("Cannot register null owned Config section");
  }
  const std::string name(section_config->section());
  register_section(section_config.get());
  owned_sections_[name] = std::move(section_config);
}

void RootConfig::register_section_factory(std::string section_name,
                                          SectionFactory factory) {
  if (section_name.empty()) {
    throw std::invalid_argument("Section factory requires a non-empty section name");
  }
  section_factories_[std::move(section_name)] = std::move(factory);
}

Config* RootConfig::get_section(std::string_view section_name) const noexcept {
  const auto it = sections_by_name_.find(section_name);
  if (it == sections_by_name_.end()) {
    return nullptr;
  }
  return it->second;
}

bool RootConfig::has_section(std::string_view section_name) const noexcept {
  return sections_by_name_.contains(section_name);
}

std::string RootConfig::generate_config(const GenerateConfigOptions& opts) const {
  std::optional<int> bind_port;
  try {
    auto [host, parsed_port] = pcp::util::parse_and_validate_server_name(opts.server_name);
    (void)host;
    bind_port = parsed_port;
  } catch (const std::exception& e) {
    throw ConfigError(
        "Invalid server_name '" + opts.server_name + "'",
        {"server_name"},
        e);
  }

  int unsecure_port = 8008;
  if (bind_port.has_value()) {
    unsecure_port = *bind_port - 400;
  }

  GenerateConfigOptions effective = opts;
  if (!effective.listeners.has_value()) {
    std::vector<pcp::Json> default_listeners;
    default_listeners.push_back(pcp::Json{
        {"port", unsecure_port},
        {"tls", false},
        {"type", "http"},
        {"x_forwarded", true},
        {"resources",
         pcp::Json::array({pcp::Json{
             {"names", pcp::Json::array({"client", "federation"})},
             {"compress", false},
         }})},
    });
    if (effective.enable_metrics) {
      default_listeners.push_back(pcp::Json{
          {"port", 19090},
          {"tls", false},
          {"type", "metrics"},
      });
    }
    effective.listeners = std::move(default_listeners);
  }

  std::string conf(CONFIG_FILE_HEADER);
  bool first_section = true;
  for (const Config* section : section_order_) {
    const std::string raw_section =
        dedent_text(section->generate_config_section_with_options(effective));
    if (!first_section) {
      conf.push_back('\n');
    }
    conf.append(raw_section);
    first_section = false;
  }

  return collapse_blank_lines(conf);
}

std::string RootConfig::generate_config(
    const std::string& config_dir_path_in,
    const std::string& data_dir_path_in,
    const std::string& server_name_in,
    bool generate_secrets,
    std::optional<bool> report_stats_in,
    bool open_private_ports,
    bool enable_metrics,
    std::optional<std::vector<pcp::Json>> listeners,
    std::optional<std::string> tls_certificate_path,
    std::optional<std::string> tls_private_key_path) const {
  GenerateConfigOptions opts;
  opts.config_dir_path = config_dir_path_in;
  opts.data_dir_path = data_dir_path_in;
  opts.server_name = server_name_in;
  opts.generate_secrets = generate_secrets;
  opts.report_stats = report_stats_in;
  opts.open_private_ports = open_private_ports;
  opts.enable_metrics = enable_metrics;
  opts.listeners = std::move(listeners);
  opts.tls_certificate_path = std::move(tls_certificate_path);
  opts.tls_private_key_path = std::move(tls_private_key_path);
  return generate_config(opts);
}

void RootConfig::parse_config_dict(const YAML::Node& config_dict,
                                   const std::string& config_dir_path_in,
                                   const std::string& data_dir_path_in,
                                   bool allow_secrets_in_config_in) {
  if (!config_dict.IsDefined() || !config_dict.IsMap()) {
    throw ConfigError("Configuration root must be a YAML mapping");
  }

  config_dir_path = abspath(config_dir_path_in);
  data_dir_path = abspath(data_dir_path_in);
  allow_secrets_in_config = allow_secrets_in_config_in;
  raw_config.reset(YAML::Clone(config_dict));

  if (yaml_has_key(config_dict, "server_name")) {
    server_name = yaml_get_string(config_dict, "server_name", "");
  }
  if (yaml_has_key(config_dict, "report_stats")) {
    report_stats = yaml_get_bool(config_dict, "report_stats", false);
  }
  if (yaml_has_key(config_dict, "public_baseurl")) {
    public_baseurl = yaml_get_optional_string(config_dict, "public_baseurl");
  }
  if (yaml_has_key(config_dict, "worker_app")) {
    worker_app = yaml_get_string(config_dict, "worker_app", "");
  }
  if (yaml_has_key(config_dict, "worker_name")) {
    worker_name = yaml_get_string(config_dict, "worker_name", "");
  }

  for (Config* section : section_order_) {
    section->read_config(config_dict, config_dir_path);
  }
}

void RootConfig::generate_missing_files(const YAML::Node& config_dict,
                                        const std::string& config_dir_path_in) {
  for (Config* section : section_order_) {
    section->generate_files(config_dict, config_dir_path_in);
  }
}

std::shared_ptr<Config> RootConfig::reload_config_section(
    const std::string& section_name) {
  auto it = sections_by_name_.find(section_name);
  if (it == sections_by_name_.end() || it->second == nullptr) {
    throw std::invalid_argument("Unknown config section '" + section_name + "'");
  }

  auto log = pcp::logging::get_logger("pcp.config._base");
  log->info("Reloading config section '" + section_name + "'");

  const YAML::Node new_config_data = load_config_files(config_files);

  if (auto factory_it = section_factories_.find(section_name);
      factory_it != section_factories_.end()) {
    std::shared_ptr<Config> new_config = factory_it->second(this);
    if (!new_config) {
      throw ConfigError("Section factory returned null for '" + section_name + "'");
    }
    new_config->read_config(new_config_data, config_dir_path);

    std::shared_ptr<Config> previous_config;
    if (auto owned_it = owned_sections_.find(section_name);
        owned_it != owned_sections_.end()) {
      previous_config = owned_it->second;
    }

    register_owned_section(std::move(new_config));

    if (previous_config) {
      previous_config->set_root(nullptr);
    }
    return previous_config;
  }

  // Перезагрузка не-владеемой секции на месте.
  Config* existing = it->second;
  existing->reset();
  existing->read_config(new_config_data, config_dir_path);
  return nullptr;
}

void RootConfig::validate_config() const {
  for (const Config* section : section_order_) {
    section->validate_section();
  }
}

void RootConfig::load_from_files(
    const std::vector<std::string>& search_paths,
    const std::optional<std::string>& config_directory,
    const std::optional<std::string>& data_directory,
    bool allow_secrets_in_config_in) {
  const auto found = find_config_files(search_paths);
  if (found.empty()) {
    throw ConfigError("Must supply a config file.");
  }

  config_files.clear();
  config_files.reserve(found.size());
  for (const auto& path : found) {
    config_files.push_back(abspath(path));
  }

  std::string cfg_dir;
  if (config_directory.has_value() && !config_directory->empty()) {
    cfg_dir = *config_directory;
  } else {
    cfg_dir = std::filesystem::path(config_files.back()).parent_path().string();
    if (cfg_dir.empty()) {
      cfg_dir = ".";
    }
  }
  cfg_dir = abspath(cfg_dir);

  std::string dat_dir =
      (data_directory.has_value() && !data_directory->empty())
          ? abspath(*data_directory)
          : std::filesystem::current_path().string();

  const YAML::Node config_dict = load_config_files(config_files);
  parse_config_dict(config_dict, cfg_dir, dat_dir, allow_secrets_in_config_in);
  validate_config();
}

void RootConfig::load_config_from_argv(const std::vector<std::string>& argv_options) {
  const ConfigCliArgs args = ConfigCliArgs::parse(argv_options, /*allow_generate_options=*/false);
  const auto found = find_config_files(args.config_paths);
  if (found.empty()) {
    throw ConfigError("Must supply a config file.");
  }

  config_files.clear();
  config_files.reserve(found.size());
  for (const auto& path : found) {
    config_files.push_back(abspath(path));
  }

  std::string cfg_dir =
      (args.config_directory.has_value() && !args.config_directory->empty())
          ? *args.config_directory
          : std::filesystem::path(config_files.back()).parent_path().string();
  if (cfg_dir.empty()) {
    cfg_dir = ".";
  }
  cfg_dir = abspath(cfg_dir);
  const std::string dat_dir = std::filesystem::current_path().string();

  const YAML::Node config_dict = load_config_files(config_files);
  parse_config_dict(config_dict, cfg_dir, dat_dir, args.allow_secrets_in_config);

  for (Config* section : section_order_) {
    section->read_arguments(args);
  }

  validate_config();
}

bool RootConfig::load_or_generate_from_argv(const std::vector<std::string>& argv_options) {
  const ConfigCliArgs args = ConfigCliArgs::parse(argv_options, /*allow_generate_options=*/true);
  const auto found = find_config_files(args.config_paths);
  if (found.empty()) {
    throw ConfigError(
        "Must supply a config file.\nA config file can be automatically"
        " generated using \"--generate-config -H SERVER_NAME"
        " -c CONFIG-FILE\"");
  }

  config_files.clear();
  config_files.reserve(found.size());
  for (const auto& path : found) {
    config_files.push_back(abspath(path));
  }

  std::string cfg_dir =
      (args.config_directory.has_value() && !args.config_directory->empty())
          ? *args.config_directory
          : std::filesystem::path(config_files.back()).parent_path().string();
  if (cfg_dir.empty()) {
    cfg_dir = ".";
  }
  cfg_dir = abspath(cfg_dir);
  std::string dat_dir = std::filesystem::current_path().string();

  if (args.generate_mode == ConfigGenerateMode::GENERATE_EVERYTHING_AND_EXIT) {
    if (!args.report_stats.has_value()) {
      throw ConfigError(
          "Please specify either --report-stats=yes or --report-stats=no\n\n" +
          std::string(MISSING_REPORT_STATS_SPIEL));
    }
    if (config_files.size() != 1) {
      throw ConfigError(
          "Expected exactly one config file path when using --generate-config");
    }

    const std::string& config_path = config_files.front();
    if (!path_exists(config_path)) {
      if (args.data_directory.has_value() && !args.data_directory->empty()) {
        dat_dir = abspath(*args.data_directory);
      }

      if (!args.server_name.has_value() || args.server_name->empty()) {
        throw ConfigError(
            "Must specify a server_name to a generate config for. Pass -H server.name.");
      }

      const std::string config_str = generate_config(
          cfg_dir,
          dat_dir,
          *args.server_name,
          /*generate_secrets=*/true,
          *args.report_stats,
          args.open_private_ports,
          args.enable_metrics);

      (void)ensure_directory(cfg_dir);
      {
        std::ofstream ofs(config_path, std::ios::out | std::ios::binary | std::ios::trunc);
        if (!ofs.is_open()) {
          throw ConfigError("Unable to write generated config file '" + config_path + "'");
        }
        ofs << config_str << "\n\n# vim:ft=yaml";
        if (!ofs.good()) {
          throw ConfigError("I/O error writing generated config file '" + config_path + "'");
        }
      }

      const YAML::Node generated_dict = parse_yaml_string(config_str, config_path);
      generate_missing_files(generated_dict, cfg_dir);
      return false;
    }
  }

  const YAML::Node config_dict = load_config_files(config_files);
  generate_missing_files(config_dict, cfg_dir);

  if (args.generate_mode == ConfigGenerateMode::GENERATE_EVERYTHING_AND_EXIT ||
      args.generate_mode == ConfigGenerateMode::GENERATE_MISSING_AND_EXIT) {
    return false;
  }

  // Полная загрузка конфигурации для запуска сервера.
  parse_config_dict(config_dict, cfg_dir, dat_dir, args.allow_secrets_in_config);
  for (Config* section : section_order_) {
    section->read_arguments(args);
  }
  validate_config();
  return true;
}

}  // namespace pcp::config
