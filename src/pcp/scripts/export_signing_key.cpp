#include "pcp/scripts/export_signing_key.hpp"

#include "pcp/crypto/event_signing.hpp"

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <stdexcept>

namespace pcp::scripts {

void format_plain(const pcp::crypto::VerifyKey& public_key,
                  std::ostream& out) {
  out << public_key.alg() << ":" << public_key.version << " "
      << pcp::crypto::encode_verify_key_base64(public_key) << "\n";
}

void format_for_config(const pcp::crypto::VerifyKey& public_key,
                       std::int64_t expiry_ts,
                       std::ostream& out) {
  out << "  \"" << public_key.alg() << ":" << public_key.version
      << "\": { key: \""
      << pcp::crypto::encode_verify_key_base64(public_key)
      << "\", expired_ts: " << expiry_ts << " }\n";
}

ExportSigningKeyArgs parse_export_signing_key_args(
    const std::vector<std::string>& argv_options,
    std::int64_t default_expiry_ts) {
  ExportSigningKeyArgs args;
  args.expiry_ts = default_expiry_ts;
  bool expiry_set = false;

  for (std::size_t i = 0; i < argv_options.size(); ++i) {
    const std::string& opt = argv_options[i];
    if (opt == "-x") {
      args.for_config = true;
    } else if (opt == "--expiry-ts") {
      if (i + 1 >= argv_options.size()) {
        throw std::invalid_argument("--expiry-ts expects a value");
      }
      const std::string& val = argv_options[++i];
      try {
        std::size_t pos = 0;
        args.expiry_ts = std::stoll(val, &pos, 10);
        if (pos != val.size()) {
          throw std::invalid_argument("bad expiry");
        }
      } catch (const std::exception&) {
        throw std::invalid_argument("invalid int value: '" + val + "'");
      }
      expiry_set = true;
    } else if (opt.rfind("--expiry-ts=", 0) == 0) {
      const std::string val = opt.substr(std::string("--expiry-ts=").size());
      try {
        std::size_t pos = 0;
        args.expiry_ts = std::stoll(val, &pos, 10);
        if (pos != val.size()) {
          throw std::invalid_argument("bad expiry");
        }
      } catch (const std::exception&) {
        throw std::invalid_argument("invalid int value: '" + val + "'");
      }
      expiry_set = true;
    } else if (!opt.empty() && opt[0] == '-' && opt != "-") {
      throw std::invalid_argument("unrecognized arguments: " + opt);
    } else {
      args.key_files.push_back(opt);
    }
  }
  (void)expiry_set;
  if (args.key_files.empty()) {
    throw std::invalid_argument("the following arguments are required: key_file");
  }
  return args;
}

int export_signing_key_main(const std::vector<std::string>& argv_options,
                            std::ostream& out,
                            std::ostream& err) {
  const std::int64_t now_ms = static_cast<std::int64_t>(
      std::chrono::duration_cast<std::chrono::milliseconds>(
          std::chrono::system_clock::now().time_since_epoch())
          .count());
  const std::int64_t default_expiry_ts = now_ms + 6LL * 3600000LL;

  ExportSigningKeyArgs args;
  try {
    args = parse_export_signing_key_args(argv_options, default_expiry_ts);
  } catch (const std::exception& e) {
    err << "usage: export_signing_key [-h] [-x] [--expiry-ts EXPIRY_TS] "
           "key_file [key_file ...]\n"
        << "export_signing_key: error: " << e.what() << "\n";
    return 2;
  }

  for (const auto& file_path : args.key_files) {
    std::vector<pcp::crypto::SigningKey> keys;
    try {
      keys = pcp::crypto::SigningKey::from_synapse_key_file(file_path);
    } catch (const std::exception& e) {
      err << "Error reading key from file " << file_path << ": "
          << "exception " << e.what() << "\n";
      return 1;
    }
    for (const auto& key : keys) {
      const auto verify_key = key.verify_key();
      if (args.for_config) {
        format_for_config(verify_key, args.expiry_ts, out);
      } else {
        format_plain(verify_key, out);
      }
    }
  }
  return 0;
}

int export_signing_key_main(int argc, char* const* argv,
                            std::ostream& out,
                            std::ostream& err) {
  std::vector<std::string> options;
  for (int i = 1; i < argc; ++i) {
    options.emplace_back(argv[i]);
  }
  return export_signing_key_main(options, out, err);
}

}  // namespace pcp::scripts
