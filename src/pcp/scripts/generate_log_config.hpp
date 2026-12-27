#pragma once

// Генерация конфигурации логирования по умолчанию
// (перевод synapse/_scripts/generate_log_config.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <iostream>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

namespace pcp::scripts {

struct GenerateLogConfigArgs {
  std::optional<std::string> output_file = std::nullopt;
  std::string log_file = "/var/log/matrix-synapse/homeserver.log";
};

[[nodiscard]] GenerateLogConfigArgs parse_generate_log_config_args(
    const std::vector<std::string>& argv_options);

[[nodiscard]] int generate_log_config_main(
    const std::vector<std::string>& argv_options,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

[[nodiscard]] int generate_log_config_main(
    int argc, char* const* argv,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
