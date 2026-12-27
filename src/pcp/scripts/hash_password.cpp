#include "pcp/scripts/hash_password.hpp"

#include "pcp/config/base.hpp"
#include "pcp/handlers/auth.hpp"

#include <yaml-cpp/yaml.h>

#include <iostream>
#include <sstream>
#include <stdexcept>

namespace pcp::scripts {

HashPasswordArgs parse_hash_password_args(
    const std::vector<std::string>& argv_options) {
  HashPasswordArgs args;
  for (std::size_t i = 0; i < argv_options.size(); ++i) {
    const std::string& opt = argv_options[i];
    if (opt == "-p" || opt == "--password") {
      if (i + 1 >= argv_options.size()) {
        throw std::invalid_argument(opt + " expects a value");
      }
      args.password = argv_options[++i];
    } else if (opt.rfind("--password=", 0) == 0) {
      args.password = opt.substr(11);
    } else if (opt == "-c" || opt == "--config") {
      if (i + 1 >= argv_options.size()) {
        throw std::invalid_argument(opt + " expects a value");
      }
      args.config_file = argv_options[++i];
    } else if (opt.rfind("--config=", 0) == 0) {
      args.config_file = opt.substr(9);
    } else {
      throw std::invalid_argument("unrecognized arguments: " + opt);
    }
  }
  if (args.config_file.empty()) {
    throw std::invalid_argument(
        "the following arguments are required: -c/--config");
  }
  return args;
}

std::string compute_password_hash(std::string_view password,
                                  std::string_view pepper,
                                  int bcrypt_rounds,
                                  std::ostream& out) {
  const std::string pw = pcp::handlers::normalize_password_nfkc(password);
  std::string bytes_to_hash = pw;
  bytes_to_hash.append(pepper.data(), pepper.size());

  if (bytes_to_hash.size() > 72) {
    // bcrypt смотрит только на первые 72 байта.
    out << "Password + pepper is too long (" << bytes_to_hash.size()
        << " bytes); truncating to 72 bytes for bcrypt. This is expected "
           "behaviour and will not affect a user's ability to log in. 72 bytes "
           "is sufficient entropy for a password.\n";
    bytes_to_hash.resize(72);
  }

  // Хешируем уже объединённые (и усечённые) байты с пустым pepper, чтобы
  // усечение применялось к паре password+pepper ровно как в upstream.
  return pcp::handlers::hash_password_bcrypt(bytes_to_hash, "", bcrypt_rounds);
}

int hash_password_main(const std::vector<std::string>& argv_options,
                       std::istream& in,
                       std::ostream& out,
                       std::ostream& err) {
  HashPasswordArgs args;
  try {
    args = parse_hash_password_args(argv_options);
  } catch (const std::exception& e) {
    err << "usage: hash_password [-h] [-p PASSWORD] -c CONFIG\n"
        << "hash_password: error: " << e.what() << "\n";
    return 2;
  }

  int bcrypt_rounds = 12;
  std::string password_pepper;

  try {
    const YAML::Node config = pcp::config::read_yaml_file(args.config_file);
    if (config.IsMap()) {
      const YAML::Node rounds_node = config["bcrypt_rounds"];
      if (rounds_node.IsDefined() && !rounds_node.IsNull()) {
        if (rounds_node.IsScalar()) {
          bcrypt_rounds = rounds_node.as<int>();
        } else {
          err << "Error: bcrypt_rounds is not an integer\n";
          return 1;
        }
      }
      const YAML::Node password_config = config["password_config"];
      if (password_config.IsDefined() && password_config.IsMap()) {
        const YAML::Node pepper_node = password_config["pepper"];
        if (pepper_node.IsDefined() && !pepper_node.IsNull() &&
            pepper_node.IsScalar()) {
          password_pepper = pepper_node.as<std::string>();
        }
      }
    }
  } catch (const std::exception& e) {
    err << "Error reading config file " << args.config_file << ": " << e.what()
        << "\n";
    return 1;
  }

  std::string password;
  if (args.password.has_value() && !args.password->empty()) {
    password = *args.password;
  } else if (!::isatty(STDIN_FILENO)) {
    std::string line;
    if (std::getline(in, line)) {
      while (!line.empty() &&
             (line.back() == '\r' || line.back() == '\n')) {
        line.pop_back();
      }
      password = line;
    }
  } else {
    err << "Interactive password prompting is not available; pass -p/--password\n";
    return 1;
  }

  try {
    const std::string hashed = compute_password_hash(
        password, password_pepper, bcrypt_rounds, out);
    out << hashed << "\n";
  } catch (const std::exception& e) {
    err << "Error hashing password: " << e.what() << "\n";
    return 1;
  }
  return 0;
}

int hash_password_main(int argc, char* const* argv,
                       std::istream& in,
                       std::ostream& out,
                       std::ostream& err) {
  std::vector<std::string> options;
  for (int i = 1; i < argc; ++i) {
    options.emplace_back(argv[i]);
  }
  return hash_password_main(options, in, out, err);
}

}  // namespace pcp::scripts
