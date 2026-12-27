#pragma once

// Вычисление bcrypt-хеша пароля для Synapse
// (перевод synapse/_scripts/hash_password.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <iostream>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

namespace pcp::scripts {

struct HashPasswordArgs {
  std::optional<std::string> password = std::nullopt;
  std::string config_file;
};

[[nodiscard]] HashPasswordArgs parse_hash_password_args(
    const std::vector<std::string>& argv_options);

// Вычисляет bcrypt-хеш с учётом NFKC-нормализации, pepper и усечения до 72 байт
// (перевод основной логики hash_password.py).
[[nodiscard]] std::string compute_password_hash(
    std::string_view password,
    std::string_view pepper,
    int bcrypt_rounds,
    std::ostream& out = std::cout);

[[nodiscard]] int hash_password_main(
    const std::vector<std::string>& argv_options,
    std::istream& in = std::cin,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

[[nodiscard]] int hash_password_main(
    int argc, char* const* argv,
    std::istream& in = std::cin,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
