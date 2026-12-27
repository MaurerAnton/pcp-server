#include "pcp/scripts/generate_log_config.hpp"

#include "pcp/config/ops_observability.hpp"

#include <fstream>
#include <iostream>
#include <stdexcept>

namespace pcp::scripts {

GenerateLogConfigArgs parse_generate_log_config_args(
    const std::vector<std::string>& argv_options) {
  GenerateLogConfigArgs args;
  for (std::size_t i = 0; i < argv_options.size(); ++i) {
    const std::string& opt = argv_options[i];
    if (opt == "-o" || opt == "--output-file") {
      if (i + 1 >= argv_options.size()) {
        throw std::invalid_argument(opt + " expects a value");
      }
      args.output_file = argv_options[++i];
    } else if (opt.rfind("--output-file=", 0) == 0) {
      args.output_file = opt.substr(14);
    } else if (opt == "-f" || opt == "--log-file") {
      if (i + 1 >= argv_options.size()) {
        throw std::invalid_argument(opt + " expects a value");
      }
      args.log_file = argv_options[++i];
    } else if (opt.rfind("--log-file=", 0) == 0) {
      args.log_file = opt.substr(11);
    } else {
      throw std::invalid_argument("unrecognized arguments: " + opt);
    }
  }
  return args;
}

int generate_log_config_main(const std::vector<std::string>& argv_options,
                             std::ostream& out,
                             std::ostream& err) {
  GenerateLogConfigArgs args;
  try {
    args = parse_generate_log_config_args(argv_options);
  } catch (const std::exception& e) {
    err << "usage: generate_log_config [-h] [-o OUTPUT_FILE] [-f LOG_FILE]\n"
        << "generate_log_config: error: " << e.what() << "\n";
    return 2;
  }

  const std::string content =
      pcp::config::render_default_log_config(args.log_file);
  if (args.output_file.has_value()) {
    std::ofstream file_out(*args.output_file,
                           std::ios::binary | std::ios::trunc);
    if (!file_out.is_open()) {
      err << "can't open '" << *args.output_file << "' for writing\n";
      return 2;
    }
    file_out << content;
    file_out.flush();
  } else {
    out << content;
    out.flush();
  }
  return 0;
}

int generate_log_config_main(int argc, char* const* argv,
                             std::ostream& out,
                             std::ostream& err) {
  std::vector<std::string> options;
  for (int i = 1; i < argc; ++i) {
    options.emplace_back(argv[i]);
  }
  return generate_log_config_main(options, out, err);
}

}  // namespace pcp::scripts
