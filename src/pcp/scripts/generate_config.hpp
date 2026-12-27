#pragma once

// Генерация конфигурации домашнего сервера Matrix Synapse
// (перевод synapse/_scripts/generate_config.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <iostream>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

namespace pcp::scripts {

struct GenerateConfigArgs {
  std::string config_dir = "CONFDIR";
  std::string data_dir = "DATADIR";
  std::string server_name = "SERVERNAME";
  std::optional<bool> report_stats = std::nullopt;
  bool generate_secrets = false;
  std::optional<std::string> output_file = std::nullopt;
  std::optional<std::string> header_file = std::nullopt;
};

// Разбирает аргументы командной строки generate_config.
[[nodiscard]] GenerateConfigArgs parse_generate_config_args(
    const std::vector<std::string>& argv_options);

// Точка входа скрипта. Возвращает код выхода процесса.
[[nodiscard]] int generate_config_main(
    const std::vector<std::string>& argv_options,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

[[nodiscard]] int generate_config_main(
    int argc, char* const* argv,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
