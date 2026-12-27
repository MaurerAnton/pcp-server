#pragma once

#include "pcp/pch.hpp"

#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::util {

// Максимальная длина email-адреса в Synapse (synapse/util/threepids.py).
inline constexpr std::size_t MAX_EMAIL_ADDRESS_LENGTH = 500;

// Минимальная длина email-адреса ("a@b").
inline constexpr std::size_t MIN_EMAIL_ADDRESS_LENGTH = 3;

// Ограничение конфигурации allowed_local_3pids (medium + regex pattern).
struct AllowedLocal3PidConstraint {
  std::string medium;
  std::string pattern;
};

// Приводит UTF-8 строку к нижнему регистру Unicode (для доменной части email).
std::string unicode_lowercase_utf8(std::string_view input);

// Выполняет полное Unicode casefolding для UTF-8 строки (например, "Strauß" -> "strauss").
std::string unicode_casefold_utf8(std::string_view input);

// Канонизирует email-адрес согласно MSC2265:
// обрезает пробелы, выполняет casefold локальной части и lower доменной части.
// Выбрасывает std::invalid_argument("Unable to parse email address") при неверном формате.
std::string canonicalise_email(std::string_view address);

// Проверяет корректность email-адреса и возвращает его каноническую форму.
// Выбрасывает std::invalid_argument("Unable to parse email address") при ошибке.
std::string validate_email(std::string_view address);

// Псевдоним для проверки и канонизации email-адреса.
std::string validate_canonical_email(std::string_view address);

// Невыбрасывающая проверка валидности email-адреса.
bool is_valid_email(std::string_view address) noexcept;

// Проверяет, разрешён ли 3PID заданным списком ограничений allowed_local_3pids.
// Если список ограничений пуст, возвращает true (поведение synapse/util/threepids.py).
bool check_3pid_allowed_constraints(
    std::string_view medium,
    std::string_view address,
    const std::vector<AllowedLocal3PidConstraint>& allowed_local_3pids);

// Возвращает телефонный код страны ITU-T E.164 по двухбуквенному коду ISO-3166-1 alpha-2.
std::optional<std::string> country_calling_code(std::string_view iso_country) noexcept;

// Преобразует ISO-3166-1 alpha-2 код страны и телефонный номер в канонический MSISDN
// (формат E.164 без ведущего '+', например ("GB", "7470674927") -> "447470674927").
// Перевод synapse/util/msisdn.py.
// Выбрасывает std::invalid_argument("Unable to parse phone number") при невозможности разбора.
std::string phone_number_to_msisdn(std::string_view country, std::string_view number);

}  // namespace pcp::util
