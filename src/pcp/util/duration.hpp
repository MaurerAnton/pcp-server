#pragma once

#include "pcp/pch.hpp"

#include <chrono>
#include <compare>
#include <cstdint>
#include <string>
#include <string_view>

namespace pcp::util {

// Класс длительности с микросекундной точностью (перевод synapse/util/duration.py,
// rust/src/duration.rs и парсинга длительностей из synapse/config/_base.py).
class Duration {
 public:
  // Именованные компоненты длительности (аналог keyword-only аргументов Python Duration).
  struct Components {
    double weeks = 0.0;
    double days = 0.0;
    double hours = 0.0;
    double minutes = 0.0;
    double seconds = 0.0;
    double milliseconds = 0.0;
    double microseconds = 0.0;
  };

  constexpr Duration() noexcept = default;
  explicit constexpr Duration(std::chrono::microseconds us) noexcept : value_(us) {}
  explicit constexpr Duration(std::chrono::milliseconds ms) noexcept
      : value_(std::chrono::duration_cast<std::chrono::microseconds>(ms)) {}
  explicit constexpr Duration(std::chrono::seconds s) noexcept
      : value_(std::chrono::duration_cast<std::chrono::microseconds>(s)) {}
  explicit constexpr Duration(std::chrono::minutes m) noexcept
      : value_(std::chrono::duration_cast<std::chrono::microseconds>(m)) {}
  explicit constexpr Duration(std::chrono::hours h) noexcept
      : value_(std::chrono::duration_cast<std::chrono::microseconds>(h)) {}

  // Фабричные методы с явными единицами измерения.
  static constexpr Duration zero() noexcept { return Duration{}; }

  static constexpr Duration from_microseconds(std::int64_t us) noexcept {
    return Duration(std::chrono::microseconds(us));
  }

  static constexpr Duration from_milliseconds(std::int64_t ms) noexcept {
    return Duration(std::chrono::milliseconds(ms));
  }

  static constexpr Duration from_seconds(std::int64_t s) noexcept {
    return Duration(std::chrono::seconds(s));
  }

  static Duration from_seconds_f(double s);

  static constexpr Duration from_minutes(std::int64_t m) noexcept {
    return Duration(std::chrono::minutes(m));
  }

  static constexpr Duration from_hours(std::int64_t h) noexcept {
    return Duration(std::chrono::hours(h));
  }

  static constexpr Duration from_days(std::int64_t d) noexcept {
    return Duration(std::chrono::hours(d * 24));
  }

  static constexpr Duration from_weeks(std::int64_t w) noexcept {
    return Duration(std::chrono::hours(w * 24 * 7));
  }

  // Создаёт Duration из произвольной комбинации именованных компонентов.
  static Duration from_components(const Components& components);

  // Парсит длительность в формате ISO 8601 (например, "PT2H30M", "P1DT12H", "PT0.5S", "-PT5M").
  static Duration parse_iso8601(std::string_view input);

  // Парсит длительность в человекочитаемом формате Synapse (например, "5000", "500ms",
  // "1h30m", "7d", "2w", "1y", "1d 2h 3m 4s", "-5m"). Число без суффикса трактуется как мс.
  static Duration parse_human(std::string_view input);

  // Автоматически распознаёт и парсит ISO 8601 или человекочитаемый формат.
  static Duration parse(std::string_view input);

  // Возвращает длительность в микросекундах.
  constexpr std::int64_t as_micros() const noexcept { return value_.count(); }

  // Возвращает длительность в целых миллисекундах (усечение к нулю, как int(self / 1ms)).
  constexpr std::int64_t as_millis() const noexcept { return value_.count() / 1000; }

  // Возвращает длительность в секундах с плавающей точкой (аналог total_seconds()).
  constexpr double as_secs() const noexcept {
    return static_cast<double>(value_.count()) / 1'000'000.0;
  }

  // Возвращает целую часть длительности в секундах.
  constexpr std::int64_t as_secs_int() const noexcept { return value_.count() / 1'000'000; }

  constexpr std::chrono::microseconds to_chrono() const noexcept { return value_; }

  constexpr std::chrono::milliseconds to_chrono_ms() const noexcept {
    return std::chrono::milliseconds(as_millis());
  }

  constexpr bool is_zero() const noexcept { return value_.count() == 0; }
  constexpr bool is_negative() const noexcept { return value_.count() < 0; }

  // Форматирует длительность в строку ISO 8601 (например, "PT0S", "P1DT2H30M", "PT1.5S").
  std::string to_iso8601() const;

  // Форматирует длительность в компактную человекочитаемую строку (например, "1d2h30m", "500ms").
  std::string to_human_string() const;

  // Арифметические операции (перевод перегрузок synapse/util/duration.py).
  constexpr Duration operator+() const noexcept { return *this; }
  Duration operator-() const;

  Duration operator+(const Duration& other) const;
  Duration operator-(const Duration& other) const;
  Duration& operator+=(const Duration& other);
  Duration& operator-=(const Duration& other);

  Duration operator*(std::int64_t scalar) const;
  Duration operator*(double scalar) const;
  Duration operator/(double scalar) const;

  // Отношение двух длительностей (аналог Python __truediv__ для timedelta).
  double operator/(const Duration& other) const;

  // Деление с округлением вниз к -infinity (аналог Python __floordiv__).
  Duration floor_div(std::int64_t scalar) const;
  std::int64_t floor_div(const Duration& other) const;

  constexpr bool operator==(const Duration& other) const noexcept = default;
  constexpr std::strong_ordering operator<=>(const Duration& other) const noexcept {
    return value_.count() <=> other.value_.count();
  }

 private:
  std::chrono::microseconds value_{0};
};

// Коммутативное умножение скаляра на длительность.
Duration operator*(std::int64_t scalar, const Duration& d);
Duration operator*(double scalar, const Duration& d);

// Псевдоним для кода, переводимого из rust/src/duration.rs.
using SynapseDuration = Duration;

// Парсит строковую или целочисленную длительность конфигурации Synapse в миллисекунды
// (перевод synapse.config._base.Config.parse_duration).
std::int64_t parse_duration_ms(std::string_view value);
constexpr std::int64_t parse_duration_ms(std::int64_t ms) noexcept { return ms; }

}  // namespace pcp::util
