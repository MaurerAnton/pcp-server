#include "pcp/scripts/register_new_matrix_user.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/http/client.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/hash.hpp"

#include <yaml-cpp/yaml.h>

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>

namespace pcp::scripts {

std::string compute_registration_mac(
    const std::string& nonce,
    const std::string& user,
    const std::string& password,
    const std::string& shared_secret,
    bool admin,
    const std::optional<std::string>& user_type) {
  std::string msg;
  msg.reserve(nonce.size() + user.size() + password.size() + 32);
  msg += nonce;
  msg.push_back('\0');
  msg += user;
  msg.push_back('\0');
  msg += password;
  msg.push_back('\0');
  msg += admin ? "admin" : "notadmin";
  if (user_type.has_value() && !user_type->empty()) {
    msg.push_back('\0');
    msg += *user_type;
  }
  return pcp::util::hmac_sha1_hex(shared_secret, msg);
}

void request_registration(
    const std::string& user,
    const std::string& password,
    const std::string& server_location,
    const std::string& shared_secret,
    bool admin,
    const std::optional<std::string>& user_type,
    const PrintFn& print_fn,
    const ExitFn& exit_fn,
    bool exists_ok,
    const RegistrationHttpClient& http_client) {
  const auto do_print = [&](const std::string& s) {
    if (print_fn) {
      print_fn(s);
    } else {
      std::cout << s << "\n";
    }
  };
  const auto do_exit = [&](int code) {
    if (exit_fn) {
      exit_fn(code);
    } else {
      std::exit(code);
    }
  };

  // Убираем завершающие '/' из server_location.
  std::string base = server_location;
  while (!base.empty() && base.back() == '/') {
    base.pop_back();
  }
  const std::string url = base + "/_synapse/admin/v1/register";

  // Получаем nonce.
  pcp::Json r = http_client.get_json(url);

  if (!r.contains("nonce") || !r.at("nonce").is_string()) {
    do_print("ERROR! Received 200 OK");
    return do_exit(1);
  }
  const std::string nonce = r.at("nonce").get<std::string>();

  const std::string hex_mac =
      compute_registration_mac(nonce, user, password, shared_secret, admin,
                               user_type);

  pcp::Json data = {
      {"nonce", nonce},
      {"username", user},
      {"password", password},
      {"mac", hex_mac},
      {"admin", admin},
      {"user_type", user_type.has_value() ? pcp::Json(*user_type)
                                          : pcp::Json(nullptr)},
  };

  do_print("Sending registration request...");
  pcp::Json response;
  bool failed = false;
  try {
    response = http_client.post_json(url, data);
  } catch (const pcp::api::HttpResponseException& e) {
    failed = true;
    response = pcp::Json::object();
    try {
      response = pcp::Json::parse(e.response);
    } catch (...) {
    }
    if (exists_ok && response.is_object() && response.contains("errcode") &&
        response.at("errcode").is_string() &&
        response.at("errcode").get<std::string>() == "M_USER_IN_USE") {
      do_print("User already exists. Skipping.");
      return;
    }
    do_print("ERROR! Received " + std::to_string(e.code) + " " + e.msg);
    if (e.code >= 400 && e.code < 500 && response.is_object() &&
        response.contains("error") && response.at("error").is_string()) {
      do_print(response.at("error").get<std::string>());
    }
    return do_exit(1);
  }

  if (failed) {
    return do_exit(1);
  }
  do_print("Success!");
}

void request_registration(
    const std::string& user,
    const std::string& password,
    const std::string& server_location,
    const std::string& shared_secret,
    bool admin,
    const std::optional<std::string>& user_type,
    const PrintFn& print_fn,
    const ExitFn& exit_fn,
    bool exists_ok) {
  // Создаём минимальную конфигурацию и SimpleHttpClient.
  pcp::config::HomeServerConfig config;
  pcp::util::SystemClock clock("localhost", /*start_immediately=*/false);
  auto client = std::make_shared<pcp::http::SimpleHttpClient>(
      config, clock, /*ip_allowlist=*/std::nullopt,
      /*ip_blocklist=*/std::nullopt, /*use_proxy=*/false,
      /*tls_factory=*/nullptr, /*follow_redirects=*/true);

  RegistrationHttpClient http_client;
  http_client.get_json = [client](const std::string& url) -> pcp::Json {
    return client->get_json(url);
  };
  http_client.post_json = [client](const std::string& url,
                                   const pcp::Json& body) -> pcp::Json {
    return client->post_json(url, body);
  };

  request_registration(user, password, server_location, shared_secret, admin,
                       user_type, print_fn, exit_fn, exists_ok, http_client);
}

pcp::Json read_config_files_shallow(
    const std::vector<std::string>& config_files,
    std::ostream& err) {
  pcp::Json specified = pcp::Json::object();
  for (const auto& config_file : config_files) {
    YAML::Node yaml_config;
    try {
      yaml_config = pcp::config::read_yaml_file(config_file);
    } catch (const std::exception& e) {
      err << "Error reading config file " << config_file << ": " << e.what()
          << "\n";
      continue;
    }
    if (!yaml_config.IsDefined() || yaml_config.IsNull() ||
        !yaml_config.IsMap()) {
      err << "File '" << config_file
          << "' is empty or doesn't parse into a key-value map. IGNORING.\n";
      continue;
    }
    const pcp::Json j = pcp::config::yaml_to_json(yaml_config);
    if (j.is_object()) {
      for (const auto& [key, value] : j.items()) {
        specified[key] = value;
      }
    }
  }
  return specified;
}

std::string read_file_or_exit(const std::string& file_path,
                              const std::string& config_path,
                              std::ostream& err) {
  std::ifstream in(file_path);
  if (!in.is_open()) {
    err << "Error accessing file " << file_path << ": [Errno 2] No such file "
        << "or directory\n";
    std::exit(1);
  }
  std::ostringstream oss;
  oss << in.rdbuf();
  (void)config_path;
  return oss.str();
}

std::optional<std::string> find_client_listener(const pcp::Json& config) {
  if (!config.is_object() || !config.contains("listeners") ||
      !config.at("listeners").is_array()) {
    return std::nullopt;
  }
  for (const auto& listener : config.at("listeners")) {
    if (!listener.is_object()) {
      continue;
    }
    if (listener.value("type", "") != "http") {
      continue;
    }
    if (listener.value("tls", false)) {
      continue;
    }
    bool has_client = false;
    if (listener.contains("resources") && listener.at("resources").is_array()) {
      for (const auto& resource : listener.at("resources")) {
        if (!resource.is_object() || !resource.contains("names") ||
            !resource.at("names").is_array()) {
          continue;
        }
        for (const auto& name : resource.at("names")) {
          if (name.is_string() && name.get<std::string>() == "client") {
            has_client = true;
            break;
          }
        }
        if (has_client) {
          break;
        }
      }
    }
    if (!has_client) {
      continue;
    }
    if (!listener.contains("port")) {
      continue;
    }
    return "http://localhost:" + std::to_string(listener.at("port").get<int>());
  }
  return std::nullopt;
}

RegisterNewUserArgs parse_register_new_user_args(
    const std::vector<std::string>& argv_options) {
  RegisterNewUserArgs args;
  for (std::size_t i = 0; i < argv_options.size(); ++i) {
    const std::string& opt = argv_options[i];
    auto need_val = [&](const std::string& flag) -> std::string {
      if (i + 1 >= argv_options.size()) {
        throw std::invalid_argument(flag + " expects a value");
      }
      return argv_options[++i];
    };
    if (opt == "-u" || opt == "--user") {
      args.user = need_val(opt);
    } else if (opt.rfind("--user=", 0) == 0) {
      args.user = opt.substr(7);
    } else if (opt == "--exists-ok") {
      args.exists_ok = true;
    } else if (opt == "-p" || opt == "--password") {
      if (args.password_file.has_value()) {
        throw std::invalid_argument(
            "argument --password: not allowed with argument --password-file");
      }
      args.password = need_val(opt);
    } else if (opt.rfind("--password=", 0) == 0) {
      if (args.password_file.has_value()) {
        throw std::invalid_argument(
            "argument --password: not allowed with argument --password-file");
      }
      args.password = opt.substr(11);
    } else if (opt == "--password-file") {
      if (args.password.has_value()) {
        throw std::invalid_argument(
            "argument --password-file: not allowed with argument --password");
      }
      args.password_file = need_val(opt);
    } else if (opt.rfind("--password-file=", 0) == 0) {
      if (args.password.has_value()) {
        throw std::invalid_argument(
            "argument --password-file: not allowed with argument --password");
      }
      args.password_file = opt.substr(16);
    } else if (opt == "-t" || opt == "--user_type") {
      args.user_type = need_val(opt);
    } else if (opt.rfind("--user_type=", 0) == 0) {
      args.user_type = opt.substr(12);
    } else if (opt == "-a" || opt == "--admin") {
      if (args.admin.has_value() && !*args.admin) {
        throw std::invalid_argument(
            "argument -a/--admin: not allowed with argument --no-admin");
      }
      args.admin = true;
    } else if (opt == "--no-admin") {
      if (args.admin.has_value() && *args.admin) {
        throw std::invalid_argument(
            "argument --no-admin: not allowed with argument -a/--admin");
      }
      args.admin = false;
    } else if (opt == "-c" || opt == "--config") {
      if (args.shared_secret.has_value()) {
        throw std::invalid_argument(
            "argument -c/--config: not allowed with argument -k/--shared-secret");
      }
      args.config_files.push_back(need_val(opt));
    } else if (opt.rfind("--config=", 0) == 0) {
      if (args.shared_secret.has_value()) {
        throw std::invalid_argument(
            "argument -c/--config: not allowed with argument -k/--shared-secret");
      }
      args.config_files.push_back(opt.substr(9));
    } else if (opt == "-k" || opt == "--shared-secret") {
      if (!args.config_files.empty()) {
        throw std::invalid_argument(
            "argument -k/--shared-secret: not allowed with argument -c/--config");
      }
      args.shared_secret = need_val(opt);
    } else if (opt.rfind("--shared-secret=", 0) == 0) {
      if (!args.config_files.empty()) {
        throw std::invalid_argument(
            "argument -k/--shared-secret: not allowed with argument -c/--config");
      }
      args.shared_secret = opt.substr(16);
    } else if (!opt.empty() && opt[0] == '-' && opt != "-") {
      throw std::invalid_argument("unrecognized arguments: " + opt);
    } else if (!args.server_url.has_value()) {
      args.server_url = opt;
    } else {
      throw std::invalid_argument("unrecognized arguments: " + opt);
    }
  }
  if (args.config_files.empty() && !args.shared_secret.has_value()) {
    throw std::invalid_argument(
        "one of the arguments -c/--config -k/--shared-secret is required");
  }
  return args;
}

int register_new_matrix_user_main(
    const std::vector<std::string>& argv_options,
    std::ostream& out,
    std::ostream& err) {
  auto print_out = [&out](const std::string& s) { out << s << "\n"; };
  auto bail = [&err](const std::string& msg) -> int {
    err << msg << "\n";
    return 1;
  };

  RegisterNewUserArgs args;
  try {
    args = parse_register_new_user_args(argv_options);
  } catch (const std::exception& e) {
    err << "usage: register_new_matrix_user [-h] [-u USER] [--exists-ok]\n"
           "                               [-p PASSWORD | --password-file "
           "PASSWORD_FILE]\n"
           "                               [-t USER_TYPE] [-a | --no-admin]\n"
           "                               (-c CONFIG | -k SHARED_SECRET)\n"
           "                               [server_url]\n"
        << "register_new_matrix_user: error: " << e.what() << "\n";
    return 2;
  }

  pcp::Json config = pcp::Json::object();
  const bool has_config = !args.config_files.empty();
  if (has_config) {
    config = read_config_files_shallow(args.config_files, err);
  }

  std::string secret;
  if (args.shared_secret.has_value() && !args.shared_secret->empty()) {
    secret = *args.shared_secret;
  } else {
    if (!has_config) {
      return bail(std::string(NO_SHARED_SECRET_OPTS_ERROR));
    }
    const pcp::Json secret_val =
        config.contains("registration_shared_secret")
            ? config.at("registration_shared_secret")
            : pcp::Json(nullptr);
    if (!secret_val.is_null() && !secret_val.is_string()) {
      return bail("registration_shared_secret is not a string.");
    }
    const pcp::Json secret_file_val =
        config.contains("registration_shared_secret_path")
            ? config.at("registration_shared_secret_path")
            : pcp::Json(nullptr);
    if (!secret_file_val.is_null() && !secret_file_val.is_string()) {
      return bail("registration_shared_secret_path is not a string.");
    }

    const bool has_secret = secret_val.is_string() &&
                            !secret_val.get<std::string>().empty();
    const bool has_secret_file = secret_file_val.is_string() &&
                                 !secret_file_val.get<std::string>().empty();

    if (!has_secret && !has_secret_file) {
      return bail(std::string(NO_SHARED_SECRET_OPTS_ERROR));
    }
    if (has_secret && has_secret_file) {
      return bail(std::string(CONFLICTING_SHARED_SECRET_OPTS_ERROR));
    }
    if (!has_secret && has_secret_file) {
      secret = read_file_or_exit(secret_file_val.get<std::string>(),
                                 "registration_shared_secret_path", err);
      // strip()
      while (!secret.empty() &&
             std::isspace(static_cast<unsigned char>(secret.front()))) {
        secret.erase(secret.begin());
      }
      while (!secret.empty() &&
             std::isspace(static_cast<unsigned char>(secret.back()))) {
        secret.pop_back();
      }
      if (secret.empty()) {
        return bail(std::string(EMPTY_SHARED_SECRET_PATH_OPTS_ERROR));
      }
    }
  }

  std::string password;
  if (args.password_file.has_value()) {
    password = read_file_or_exit(*args.password_file, "password-file", err);
    while (!password.empty() &&
           std::isspace(static_cast<unsigned char>(password.front()))) {
      password.erase(password.begin());
    }
    while (!password.empty() &&
           std::isspace(static_cast<unsigned char>(password.back()))) {
      password.pop_back();
    }
  } else if (args.password.has_value()) {
    password = *args.password;
  }

  std::string server_url;
  if (args.server_url.has_value() && !args.server_url->empty()) {
    server_url = *args.server_url;
  } else if (has_config) {
    const auto found = find_client_listener(config);
    if (found.has_value()) {
      server_url = *found;
    } else {
      server_url = std::string(DEFAULT_SERVER_URL);
      err << "Unable to find a suitable HTTP listener in the configuration "
             "file. Trying "
          << server_url << " as a last resort.\n";
    }
  } else {
    server_url = std::string(DEFAULT_SERVER_URL);
    err << "No server url or configuration file given. Defaulting to "
        << server_url << ".\n";
  }

  // Интерактивный ввод, если параметры не заданы.
  std::string user = args.user.value_or("");
  if (user.empty()) {
    const char* env_user = std::getenv("USER");
    const std::string default_user =
        (env_user != nullptr && *env_user != '\0') ? env_user : "";
    if (!default_user.empty()) {
      out << "New user localpart [" << default_user << "]: ";
    } else {
      out << "New user localpart: ";
    }
    out.flush();
    std::string line;
    if (!std::getline(std::cin, line)) {
      line.clear();
    }
    user = line.empty() ? default_user : line;
  }
  if (user.empty()) {
    print_out("Invalid user name");
    return 1;
  }

  if (password.empty()) {
    print_out("Password cannot be blank.");
    return 1;
  }

  bool admin = args.admin.value_or(false);

  std::vector<std::string> captured_exit;
  int exit_code = 0;
  bool exit_called = false;
  request_registration(
      user, password, server_url, secret, admin, args.user_type, print_out,
      [&exit_code, &exit_called](int code) {
        exit_code = code;
        exit_called = true;
      },
      args.exists_ok);
  if (exit_called) {
    return exit_code;
  }
  return 0;
}

int register_new_matrix_user_main(int argc, char* const* argv,
                                  std::ostream& out,
                                  std::ostream& err) {
  std::vector<std::string> options;
  for (int i = 1; i < argc; ++i) {
    options.emplace_back(argv[i]);
  }
  return register_new_matrix_user_main(options, out, err);
}

}  // namespace pcp::scripts
