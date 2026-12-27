#include "pcp/scripts/generate_signing_key.hpp"

#include "pcp/crypto/event_signing.hpp"
#include "pcp/util/stringutils.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>

namespace pcp::scripts {

GenerateSigningKeyArgs parse_generate_signing_key_args(
    const std::vector<std::string>& argv_options) {
  GenerateSigningKeyArgs args;
  for (std::size_t i = 0; i < argv_options.size(); ++i) {
    const std::string& opt = argv_options[i];
    if (opt == "-o" || opt == "--output_file") {
      if (i + 1 >= argv_options.size()) {
        throw std::invalid_argument(opt + " expects a value");
      }
      args.output_file = argv_options[++i];
    } else if (opt.rfind("--output_file=", 0) == 0) {
      args.output_file = opt.substr(14);
    } else {
      throw std::invalid_argument("unrecognized arguments: " + opt);
    }
  }
  return args;
}

std::string generate_signing_key_line(const std::string& version) {
  const std::string key_id =
      version.empty() ? ("a_" + pcp::util::random_string(4)) : version;
  const auto key = pcp::crypto::SigningKey::generate(key_id);
  return key.to_synapse_key_file_line() + "\n";
}

int generate_signing_key_main(const std::vector<std::string>& argv_options,
                              std::ostream& out,
                              std::ostream& err) {
  GenerateSigningKeyArgs args;
  try {
    args = parse_generate_signing_key_args(argv_options);
  } catch (const std::exception& e) {
    err << "usage: generate_signing_key [-h] [-o OUTPUT_FILE]\n"
        << "generate_signing_key: error: " << e.what() << "\n";
    return 2;
  }

  std::string line;
  try {
    line = generate_signing_key_line();
  } catch (const std::exception& e) {
    err << "Error generating signing key: " << e.what() << "\n";
    return 1;
  }

  if (args.output_file == "-") {
    out << line;
    out.flush();
    return 0;
  }

  // Открываем с правами 0640 (как os.open(p, f, mode=0o640) в upstream).
  const int fd = ::open(args.output_file.c_str(),
                        O_WRONLY | O_CREAT | O_TRUNC, 0640);
  if (fd < 0) {
    err << "Error writing signing key to " << args.output_file << ": "
        << std::strerror(errno) << "\n";
    return 1;
  }
  const ssize_t written = ::write(fd, line.data(), line.size());
  const int saved_errno = errno;
  ::close(fd);
  if (written < 0 || static_cast<std::size_t>(written) != line.size()) {
    err << "Error writing signing key to " << args.output_file << ": "
        << std::strerror(saved_errno) << "\n";
    return 1;
  }
  return 0;
}

int generate_signing_key_main(int argc, char* const* argv,
                              std::ostream& out,
                              std::ostream& err) {
  std::vector<std::string> options;
  for (int i = 1; i < argc; ++i) {
    options.emplace_back(argv[i]);
  }
  return generate_signing_key_main(options, out, err);
}

}  // namespace pcp::scripts
