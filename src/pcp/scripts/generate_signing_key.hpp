#pragma once

// Генерация нового ключа подписи Ed25519 для Synapse
// (перевод synapse/_scripts/generate_signing_key.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <iostream>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

namespace pcp::scripts {

struct GenerateSigningKeyArgs {
  std::string output_file = "-";
};

[[nodiscard]] GenerateSigningKeyArgs parse_generate_signing_key_args(
    const std::vector<std::string>& argv_options);

// Генерирует ключ с указанным version и возвращает строку файла ключей
// ("ed25519 <version> <seed_b64>\n").
[[nodiscard]] std::string generate_signing_key_line(
    const std::string& version = "");

[[nodiscard]] int generate_signing_key_main(
    const std::vector<std::string>& argv_options,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

[[nodiscard]] int generate_signing_key_main(
    int argc, char* const* argv,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
