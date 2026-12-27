#pragma once

#include "pcp/pch.hpp"

#include <cstdint>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace pcp::util {

// Минимальное целое число, допустимое в Matrix Canonical JSON (-2^53 + 1).
inline constexpr std::int64_t MIN_VALID_INTEGER = -(1LL << 53) + 1;

// Максимальное целое число, допустимое в Matrix Canonical JSON (2^53 - 1).
inline constexpr std::int64_t MAX_VALID_INTEGER = (1LL << 53) - 1;

// Псевдонимы констант, соответствующие именам в Synapse.
inline constexpr std::int64_t CANONICALJSON_MIN_INT = MIN_VALID_INTEGER;
inline constexpr std::int64_t CANONICALJSON_MAX_INT = MAX_VALID_INTEGER;

// Исключение, выбрасываемое при нарушении правил Canonical JSON или разбора JSON.
class CanonicalJsonError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Порядок сортировки ключей объектов JSON.
enum class KeySortOrder {
  // Лексикографический порядок по кодовым точкам Unicode (идентичен порядку байтов UTF-8,
  // стандарт Matrix Canonical JSON и Rust BTreeMap<String>).
  Utf8CodePoint,
  // Порядок кодовых единиц UTF-16 (совместимость с RFC 8785 / JS).
  Utf16CodeUnit,
};

// Настройки строгости канонизации JSON (аналог CanonicalizationOptions из rust/src/canonical_json.rs).
struct CanonicalizationOptions {
  // Строго проверять диапазон целых чисел [-2^53 + 1, 2^53 - 1].
  // При значении false допускаются целые числа за пределами диапазона (для версий комнат <= v5).
  bool enforce_int_range = true;

  // Допускать конечные числа с плавающей точкой (NaN и Infinity запрещены всегда).
  // В строгом режиме (strict) числа с плавающей точкой запрещены полностью.
  bool allow_floats = false;

  // Порядок сортировки ключей JSON-объектов.
  KeySortOrder key_sort_order = KeySortOrder::Utf8CodePoint;

  // Создаёт строгие настройки канонизации (по умолчанию для Matrix Canonical JSON).
  static constexpr CanonicalizationOptions strict() noexcept {
    return CanonicalizationOptions{true, false, KeySortOrder::Utf8CodePoint};
  }

  // Создаёт ослабленные настройки для обратной совместимости со старыми версиями комнат.
  static constexpr CanonicalizationOptions relaxed() noexcept {
    return CanonicalizationOptions{false, true, KeySortOrder::Utf8CodePoint};
  }
};

// Проверяет, является ли строка корректной последовательностью байтов UTF-8 (RFC 3629).
bool is_valid_utf8(std::string_view input) noexcept;

// Сравнивает ключи в лексикографическом порядке кодовых точек Unicode (беззнаковые байты UTF-8).
bool compare_keys_utf8(std::string_view a, std::string_view b) noexcept;

// Сравнивает ключи в порядке кодовых единиц UTF-16 (RFC 8785).
bool compare_keys_utf16(std::string_view a, std::string_view b) noexcept;

// Проверяет, попадает ли знаковое целое в допустимый диапазон Canonical JSON.
constexpr bool integer_in_canonical_range(std::int64_t value) noexcept {
  return value >= MIN_VALID_INTEGER && value <= MAX_VALID_INTEGER;
}

// Проверяет, попадает ли беззнаковое целое в допустимый диапазон Canonical JSON.
constexpr bool integer_in_canonical_range(std::uint64_t value) noexcept {
  return value <= static_cast<std::uint64_t>(MAX_VALID_INTEGER);
}

// Экранирует строку согласно правилам Matrix Canonical JSON и дописывает её (в кавычках) в out.
// Выбрасывает CanonicalJsonError при некорректной последовательности UTF-8.
void escape_canonical_string(std::string_view input, std::string& out);

// Кодирует JSON-значение в строку Matrix Canonical JSON.
std::string encode_canonical_json(
    const pcp::Json& value,
    CanonicalizationOptions options = CanonicalizationOptions::strict());

// Кодирует JSON-значение в вектор байтов UTF-8 Matrix Canonical JSON.
std::vector<std::uint8_t> encode_canonical_json_bytes(
    const pcp::Json& value,
    CanonicalizationOptions options = CanonicalizationOptions::strict());

// Псевдонимы, соответствующие rust/src/canonical_json.rs.
std::string to_string_canonical(
    const pcp::Json& value,
    CanonicalizationOptions options = CanonicalizationOptions::strict());

std::vector<std::uint8_t> to_vec_canonical(
    const pcp::Json& value,
    CanonicalizationOptions options = CanonicalizationOptions::strict());

// Кодирует JSON-значение в форматированный (pretty-printed) JSON с отсортированными ключами
// и неэкранированным корректным UTF-8.
std::string encode_pretty_printed_json(
    const pcp::Json& value,
    int indent = 4,
    CanonicalizationOptions options = CanonicalizationOptions::relaxed());

// Проверяет, удовлетворяет ли JSON-значение требованиям Matrix Canonical JSON.
// Выбрасывает CanonicalJsonError при обнаружении нарушений.
void validate_canonical_json(
    const pcp::Json& value,
    CanonicalizationOptions options = CanonicalizationOptions::strict());

// Невыбрасывающая проверка соответствия JSON-значения правилам Canonical JSON.
bool is_valid_canonical_json(
    const pcp::Json& value,
    CanonicalizationOptions options = CanonicalizationOptions::strict()) noexcept;

// Проверяет, является ли сырая JSON-строка уже закодированной в точном виде Canonical JSON.
bool is_canonical_json_string(
    std::string_view raw_json,
    CanonicalizationOptions options = CanonicalizationOptions::strict()) noexcept;

// Компактный JSON-кодировщик (аналог synapse.util.json.json_encoder):
// без лишних пробелов ("," и ":"), запрещает NaN/Infinity/-Infinity.
std::string encode_json(const pcp::Json& value);

// Строгий JSON-декодер (аналог synapse.util.json.json_decoder):
// отклоняет нестандартные константы NaN, Infinity, -Infinity и некорректный синтаксис.
pcp::Json decode_json(std::string_view input);

// Обёртка, различающая отсутствующее поле и присутствующее значение (включая null).
// Перевод AllowMissing<T> из rust/src/json.rs.
// Для различения «отсутствует / null / значение» используется AllowMissing<std::optional<U>>.
template <typename T>
class AllowMissing {
 public:
  // По умолчанию значение отсутствует (Absent).
  constexpr AllowMissing() noexcept = default;

  // Создаёт отсутствующее значение.
  static constexpr AllowMissing absent() noexcept { return AllowMissing{}; }

  // Создаёт присутствующее значение.
  static AllowMissing some(T value) { return AllowMissing(std::move(value)); }

  // Возвращает true, если поле присутствует (даже если внутреннее значение равно nullopt).
  constexpr bool is_some() const noexcept { return value_.has_value(); }

  // Возвращает true, если поле отсутствует.
  constexpr bool is_absent() const noexcept { return !value_.has_value(); }

  // Возвращает указатель на внутреннее значение или nullptr, если поле отсутствует.
  const T* as_ref_opt() const noexcept {
    return value_.has_value() ? &(*value_) : nullptr;
  }

  T* as_ref_opt() noexcept {
    return value_.has_value() ? &(*value_) : nullptr;
  }

  // Возвращает ссылку на внутреннее значение; выбрасывает CanonicalJsonError при отсутствии.
  const T& value() const {
    if (!value_.has_value()) {
      throw CanonicalJsonError("AllowMissing value is absent");
    }
    return *value_;
  }

  T& value() {
    if (!value_.has_value()) {
      throw CanonicalJsonError("AllowMissing value is absent");
    }
    return *value_;
  }

  bool operator==(const AllowMissing& other) const = default;

 private:
  explicit AllowMissing(T value) : value_(std::move(value)) {}

  std::optional<T> value_{std::nullopt};
};

namespace detail {

template <typename T>
struct IsStdOptional : std::false_type {};

template <typename U>
struct IsStdOptional<std::optional<U>> : std::true_type {};

template <typename T>
inline constexpr bool is_std_optional_v = IsStdOptional<std::remove_cvref_t<T>>::value;

}  // namespace detail

// Извлекает поле key из JSON-объекта в AllowMissing<T>.
// Если ключ отсутствует, возвращает AllowMissing<T>::absent().
// Если T — это std::optional<U> и значение равно null, возвращает AllowMissing::some(std::nullopt).
template <typename T>
AllowMissing<T> allow_missing_from_json_field(const pcp::Json& obj, std::string_view key) {
  if (!obj.is_object()) {
    throw CanonicalJsonError("Expected JSON object when deserializing AllowMissing field");
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end()) {
    return AllowMissing<T>::absent();
  }
  if constexpr (detail::is_std_optional_v<T>) {
    if (it->is_null()) {
      return AllowMissing<T>::some(std::nullopt);
    }
    using Inner = typename T::value_type;
    return AllowMissing<T>::some(it->get<Inner>());
  } else {
    if (it->is_null()) {
      throw CanonicalJsonError("Unexpected null for non-optional AllowMissing field");
    }
    return AllowMissing<T>::some(it->get<T>());
  }
}

// Сериализует AllowMissing<T> напрямую в pcp::Json.
// Выбрасывает CanonicalJsonError при попытке сериализовать Absent (аналог rust/src/json.rs).
template <typename T>
pcp::Json allow_missing_to_json(const AllowMissing<T>& val) {
  if (val.is_absent()) {
    throw CanonicalJsonError("cannot serialize AllowMissing::Absent");
  }
  if constexpr (detail::is_std_optional_v<T>) {
    const auto& opt = val.value();
    if (!opt.has_value()) {
      return nullptr;
    }
    return pcp::Json(*opt);
  } else {
    return pcp::Json(val.value());
  }
}

// Записывает поле key в JSON-объект только если значение присутствует (skip_serializing_if is_absent).
template <typename T>
void allow_missing_to_json_field(
    pcp::Json& obj, std::string_view key, const AllowMissing<T>& val) {
  if (val.is_absent()) {
    return;
  }
  obj[std::string(key)] = allow_missing_to_json(val);
}

}  // namespace pcp::util
