#include "pcp/scripts/generate_config.hpp"

#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"

#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace pcp::scripts {

namespace {

std::string require_value(const std::vector<std::string>& args,
                          std::size_t& i,
                          const std::string& flag) {
  if (i + 1 >= args.size()) {
    throw std::invalid_argument(flag + " expects a value");
  }
  return args[++i];
}

}  // namespace

GenerateConfigArgs parse_generate_config_args(
    const std::vector<std::string>& argv_options) {
  GenerateConfigArgs args;
  for (std::size_t i = 0; i < argv_options.size(); ++i) {
    const std::string& opt = argv_options[i];
    if (opt == "--config-dir") {
      args.config_dir = require_value(argv_options, i, opt);
    } else if (opt.rfind("--config-dir=", 0) == 0) {
      args.config_dir = opt.substr(13);
    } else if (opt == "--data-dir") {
      args.data_dir = require_value(argv_options, i, opt);
    } else if (opt.rfind("--data-dir=", 0) == 0) {
      args.data_dir = opt.substr(11);
    } else if (opt == "--server-name") {
      args.server_name = require_value(argv_options, i, opt);
    } else if (opt.rfind("--server-name=", 0) == 0) {
      args.server_name = opt.substr(14);
    } else if (opt == "--report-stats") {
      const std::string val = require_value(argv_options, i, opt);
      if (val == "yes") {
        args.report_stats = true;
      } else if (val == "no") {
        args.report_stats = false;
      } else {
        throw std::invalid_argument(
            "argument --report-stats: invalid choice: '" + val +
            "' (choose from 'yes', 'no')");
      }
    } else if (opt.rfind("--report-stats=", 0) == 0) {
      const std::string val = opt.substr(15);
      if (val == "yes") {
        args.report_stats = true;
      } else if (val == "no") {
        args.report_stats = false;
      } else {
        throw std::invalid_argument(
            "argument --report-stats: invalid choice: '" + val +
            "' (choose from 'yes', 'no')");
      }
    } else if (opt == "--generate-secrets") {
      args.generate_secrets = true;
    } else if (opt == "-o" || opt == "--output-file") {
      args.output_file = require_value(argv_options, i, opt);
    } else if (opt.rfind("--output-file=", 0) == 0) {
      args.output_file = opt.substr(14);
    } else if (opt == "--header-file") {
      args.header_file = require_value(argv_options, i, opt);
    } else if (opt.rfind("--header-file=", 0) == 0) {
      args.header_file = opt.substr(14);
    } else if (opt == "-h" || opt == "--help") {
      throw std::invalid_argument("help requested");
    } else {
      throw std::invalid_argument("unrecognized arguments: " + opt);
    }
  }
  return args;
}

int generate_config_main(const std::vector<std::string>& argv_options,
                         std::ostream& out,
                         std::ostream& err) {
  GenerateConfigArgs args;
  try {
    args = parse_generate_config_args(argv_options);
  } catch (const std::exception& e) {
    err << "usage: generate_config [-h] [--config-dir CONFIG_DIR] "
           "[--data-dir DATA_DIR] [--server-name SERVER_NAME]\n"
           "                       [--report-stats {yes,no}] "
           "[--generate-secrets]\n"
           "                       [-o OUTPUT_FILE] [--header-file HEADER_FILE]\n"
        << "generate_config: error: " << e.what() << "\n";
    return 2;
  }

  std::string conf;
  try {
    pcp::config::HomeServerConfig config;
    conf = config.generate_config(
        args.config_dir,
        args.data_dir,
        args.server_name,
        args.generate_secrets,
        args.report_stats);
  } catch (const std::exception& e) {
    err << "Error generating config: " << e.what() << "\n";
    return 1;
  }

  std::ostringstream combined;
  if (args.header_file.has_value()) {
    std::ifstream header_in(*args.header_file, std::ios::binary);
    if (!header_in.is_open()) {
      err << "can't open '" << *args.header_file
          << "': [Errno 2] No such file or directory\n";
      return 2;
    }
    combined << header_in.rdbuf();
  }
  combined << conf;

  if (args.output_file.has_value()) {
    std::ofstream file_out(*args.output_file,
                           std::ios::binary | std::ios::trunc);
    if (!file_out.is_open()) {
      err << "can't open '" << *args.output_file << "' for writing\n";
      return 2;
    }
    file_out << combined.str();
    file_out.flush();
  } else {
    out << combined.str();
  }
  return 0;
}

int generate_config_main(int argc, char* const* argv,
                         std::ostream& out,
                         std::ostream& err) {
  std::vector<std::string> options;
  for (int i = 1; i < argc; ++i) {
    options.emplace_back(argv[i]);
  }
  return generate_config_main(options, out, err);
}

}  // namespace pcp::scripts
