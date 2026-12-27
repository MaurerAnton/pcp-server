#include "pcp/config/ops_observability.hpp"

#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/version.hpp"

#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <atomic>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <limits>
#include <mutex>

namespace pcp::config {

namespace {

// Извлекает текстовое описание последней ошибки из очереди ошибок OpenSSL.
std::string get_openssl_error_string() {
  const unsigned long err_code = ERR_get_error();
  if (err_code == 0UL) {
    return "OpenSSL error";
  }
  char buf[256];
  ERR_error_string_n(err_code, buf, sizeof(buf));
  ERR_clear_error();
  return std::string(buf);
}

// Проверяет, истинно ли значение YAML-узла в стиле Python bool(val).
bool yaml_is_truthy(const YAML::Node& node) {
  if (!node.IsDefined() || yaml_is_null(node)) {
    return false;
  }
  if (yaml_is_bool(node)) {
    return yaml_to_json(node).get<bool>();
  }
  if (yaml_is_int(node)) {
    const pcp::Json j = yaml_to_json(node);
    if (j.is_number_integer()) {
      return j.get<std::int64_t>() != 0;
    }
    if (j.is_number_unsigned()) {
      return j.get<std::uint64_t>() != 0;
    }
  }
  if (yaml_is_float(node)) {
    return yaml_to_json(node).get<double>() != 0.0;
  }
  if (node.IsScalar()) {
    return !node.Scalar().empty();
  }
  if (node.IsSequence() || node.IsMap()) {
    return node.size() > 0;
  }
  return false;
}

// Строгий разбор int в диапазоне 32-битного int (отклоняет bool/float/string).
std::optional<int> try_parse_strict_int(const YAML::Node& node) {
  if (!yaml_is_int(node)) {
    return std::nullopt;
  }
  const pcp::Json j = yaml_to_json(node);
  if (j.is_number_integer()) {
    const auto v = j.get<std::int64_t>();
    if (v >= std::numeric_limits<int>::min() && v <= std::numeric_limits<int>::max()) {
      return static_cast<int>(v);
    }
  } else if (j.is_number_unsigned()) {
    const auto v = j.get<std::uint64_t>();
    if (v <= static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
      return static_cast<int>(v);
    }
  }
  return std::nullopt;
}

// Проверяет наличие хотя бы одного TLS-слушателя в сырой YAML-конфигурации
// (зеркалит логику ServerConfig.has_tls_listener() без зависимости от server.hpp).
bool detect_has_tls_listener(const YAML::Node& config) {
  if (!config.IsDefined() || !config.IsMap()) {
    return false;
  }
  const bool no_tls = yaml_has_key(config, "no_tls") && yaml_is_truthy(config["no_tls"]);
  if (no_tls) {
    return false;
  }
  if (yaml_has_key(config, "bind_port") && yaml_is_truthy(config["bind_port"])) {
    return true;
  }
  if (yaml_has_key(config, "listeners")) {
    const YAML::Node listeners = config["listeners"];
    if (listeners.IsSequence()) {
      for (const auto& item : listeners) {
        if (!item.IsMap()) {
          continue;
        }
        // UNIX-сокет слушатели не поддерживают TLS.
        if (yaml_has_key(item, "path") && yaml_is_truthy(item["path"])) {
          continue;
        }
        if (yaml_has_key(item, "tls") && yaml_is_truthy(item["tls"])) {
          return true;
        }
      }
    }
  }
  return false;
}

// Разбирает один X.509 сертификат из PEM-строки через OpenSSL.
TlsCertificate parse_single_pem_certificate(const std::string& pem_content,
                                            const std::string& error_prefix) {
  if (pem_content.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    throw ConfigError(error_prefix + ": PEM content exceeds maximum BIO size");
  }
  ERR_clear_error();
  BIO* bio = BIO_new_mem_buf(pem_content.data(), static_cast<int>(pem_content.size()));
  if (bio == nullptr) {
    throw ConfigError(error_prefix + ": " + get_openssl_error_string());
  }
  std::unique_ptr<BIO, decltype(&BIO_free)> bio_guard(bio, &BIO_free);

  X509* raw_cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
  if (raw_cert == nullptr) {
    throw ConfigError(error_prefix + ": " + get_openssl_error_string());
  }

  return TlsCertificate{
      .pem = pem_content,
      .x509 = std::shared_ptr<::x509_st>(raw_cert, &X509_free),
  };
}

// Разбирает один или несколько CA-сертификатов X.509 из PEM-файла.
std::vector<TlsCertificate> parse_pem_ca_certificates(
    const std::string& pem_content, const std::string& ca_file) {
  if (!pcp::util::is_ascii(pem_content)) {
    throw ConfigError(
        "Error parsing custom CA certificate file " + ca_file +
        ": non-ASCII content in PEM file");
  }
  if (pem_content.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    throw ConfigError(
        "Error parsing custom CA certificate file " + ca_file +
        ": PEM content exceeds maximum BIO size");
  }

  ERR_clear_error();
  BIO* bio = BIO_new_mem_buf(pem_content.data(), static_cast<int>(pem_content.size()));
  if (bio == nullptr) {
    throw ConfigError(
        "Error parsing custom CA certificate file " + ca_file + ": " +
        get_openssl_error_string());
  }
  std::unique_ptr<BIO, decltype(&BIO_free)> bio_guard(bio, &BIO_free);

  std::vector<TlsCertificate> certs;
  while (true) {
    X509* raw_cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    if (raw_cert == nullptr) {
      const unsigned long err = ERR_peek_last_error();
      if (!certs.empty() && ERR_GET_LIB(err) == ERR_LIB_PEM &&
          ERR_GET_REASON(err) == PEM_R_NO_START_LINE) {
        ERR_clear_error();
        break;
      }
      throw ConfigError(
          "Error parsing custom CA certificate file " + ca_file + ": " +
          get_openssl_error_string());
    }
    certs.push_back(TlsCertificate{
        .pem = pem_content,
        .x509 = std::shared_ptr<::x509_st>(raw_cert, &X509_free),
    });
  }

  if (certs.empty()) {
    throw ConfigError(
        "Error parsing custom CA certificate file " + ca_file +
        ": no PEM certificates found");
  }
  return certs;
}

// Разбирает закрытый ключ PEM через OpenSSL EVP.
TlsPrivateKey parse_pem_private_key(const std::string& pem_content,
                                    const std::string& error_prefix) {
  if (pem_content.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    throw ConfigError(error_prefix + ": PEM content exceeds maximum BIO size");
  }
  ERR_clear_error();
  BIO* bio = BIO_new_mem_buf(pem_content.data(), static_cast<int>(pem_content.size()));
  if (bio == nullptr) {
    throw ConfigError(error_prefix + ": " + get_openssl_error_string());
  }
  std::unique_ptr<BIO, decltype(&BIO_free)> bio_guard(bio, &BIO_free);

  EVP_PKEY* raw_key = PEM_read_bio_PrivateKey(bio, nullptr, nullptr, nullptr);
  if (raw_key == nullptr) {
    throw ConfigError(error_prefix + ": " + get_openssl_error_string());
  }

  return TlsPrivateKey{
      .pem = pem_content,
      .pkey = std::shared_ptr<::evp_pkey_st>(raw_key, &EVP_PKEY_free),
  };
}

std::mutex g_logging_setup_mutex;
std::atomic<bool> g_already_performed_one_time_logging_setup{false};

}  // namespace

// ============================================================================
// Часть 1: TlsConfig (synapse/config/tls.py)
// ============================================================================

TlsConfig::TlsConfig(RootConfig* root_config) : Config(root_config) {}

void TlsConfig::reset() {
  tls_certificate_file = std::nullopt;
  tls_private_key_file = std::nullopt;
  federation_verify_certificates = true;
  federation_client_minimum_tls_version = "1";
  federation_certificate_verification_whitelist_patterns.clear();
  federation_certificate_verification_whitelist.clear();
  federation_ca_trust_root = std::nullopt;
  use_insecure_ssl_client_just_for_testing_do_not_use = false;
  tls_certificate = std::nullopt;
  tls_private_key = std::nullopt;
  has_tls_listener_override = std::nullopt;
  tls13_supported_override = std::nullopt;
}

bool TlsConfig::supports_tls_1_3() const noexcept {
  if (tls13_supported_override.has_value()) {
    return *tls13_supported_override;
  }
#ifdef SSL_OP_NO_TLSv1_3
  return true;
#else
  return false;
#endif
}

void TlsConfig::read_config(const YAML::Node& config,
                            const std::string& config_dir_path) {
  const bool has_tls = has_tls_listener_override.has_value()
                           ? *has_tls_listener_override
                           : detect_has_tls_listener(config);
  read_config(config, config_dir_path, has_tls);
}

void TlsConfig::read_config(const YAML::Node& config,
                            const std::string& /*config_dir_path*/,
                            bool has_tls_listener) {
  auto logger = pcp::logging::get_logger("synapse.config.tls");

  const auto raw_cert_path = yaml_get_optional_string(config, "tls_certificate_path");
  tls_certificate_file =
      raw_cert_path.has_value()
          ? std::optional<std::string>(abspath(*raw_cert_path))
          : std::nullopt;

  const auto raw_key_path = yaml_get_optional_string(config, "tls_private_key_path");
  tls_private_key_file =
      raw_key_path.has_value()
          ? std::optional<std::string>(abspath(*raw_key_path))
          : std::nullopt;

  if (has_tls_listener) {
    if (!tls_certificate_file.has_value() || tls_certificate_file->empty()) {
      throw ConfigError(
          "tls_certificate_path must be specified if TLS-enabled listeners are "
          "configured.");
    }
    if (!tls_private_key_file.has_value() || tls_private_key_file->empty()) {
      throw ConfigError(
          "tls_private_key_path must be specified if TLS-enabled listeners are "
          "configured.");
    }
  }

  // Проверка сертификатов исходящей федерации (по умолчанию true).
  federation_verify_certificates =
      yaml_get_bool(config, "federation_verify_certificates", true);

  // Минимальная версия TLS для исходящей федерации (по умолчанию "1").
  if (yaml_has_key(config, "federation_client_minimum_tls_version")) {
    const YAML::Node ver_node = config["federation_client_minimum_tls_version"];
    if (yaml_is_null(ver_node) || !ver_node.IsScalar() || yaml_is_bool(ver_node)) {
      throw ConfigError(
          "federation_client_minimum_tls_version must be one of: 1, 1.1, 1.2, 1.3");
    }
    federation_client_minimum_tls_version = ver_node.Scalar();
  } else {
    federation_client_minimum_tls_version = "1";
  }

  if (federation_client_minimum_tls_version != "1" &&
      federation_client_minimum_tls_version != "1.1" &&
      federation_client_minimum_tls_version != "1.2" &&
      federation_client_minimum_tls_version != "1.3") {
    throw ConfigError(
        "federation_client_minimum_tls_version must be one of: 1, 1.1, 1.2, 1.3");
  }

  if (federation_client_minimum_tls_version == "1.3" && !supports_tls_1_3()) {
    throw ConfigError(
        "federation_client_minimum_tls_version cannot be 1.3, "
        "your OpenSSL does not support it");
  }

  // Белый список доменов без проверки сертификатов (поддерживает glob '*').
  federation_certificate_verification_whitelist_patterns.clear();
  federation_certificate_verification_whitelist.clear();

  const std::vector<std::string> fed_whitelist_entries = yaml_get_string_list(
      config, "federation_certificate_verification_whitelist", {});

  for (const auto& entry : fed_whitelist_entries) {
    if (!pcp::util::is_ascii(entry)) {
      throw ConfigError(
          "IDNA domain names are not allowed in the "
          "federation_certificate_verification_whitelist: " +
          entry);
    }
    federation_certificate_verification_whitelist_patterns.push_back(entry);
    federation_certificate_verification_whitelist.push_back(
        pcp::util::glob_to_regex(entry));
  }

  // Пользовательский список CA-сертификатов для проверки сертификатов федерации.
  federation_ca_trust_root = std::nullopt;
  if (yaml_has_key(config, "federation_custom_ca_list")) {
    const YAML::Node ca_list_node = config["federation_custom_ca_list"];
    if (!yaml_is_null(ca_list_node)) {
      if (!ca_list_node.IsSequence()) {
        throw ConfigError(
            "federation_custom_ca_list must be a list of file paths",
            {"federation_custom_ca_list"});
      }
      if (ca_list_node.size() == 0) {
        throw ConfigError(
            "federation_custom_ca_list specified without any certificate files");
      }

      X509_STORE* raw_store = X509_STORE_new();
      if (raw_store == nullptr) {
        throw ConfigError(
            "Failed to allocate OpenSSL X509_STORE: " + get_openssl_error_string());
      }
      CustomCaTrustRoot trust_root;
      trust_root.store =
          std::shared_ptr<::x509_store_st>(raw_store, &X509_STORE_free);

      for (const auto& ca_node : ca_list_node) {
        if (!ca_node.IsScalar() || yaml_is_null(ca_node) || yaml_is_bool(ca_node)) {
          throw ConfigError(
              "federation_custom_ca_list entries must be file path strings",
              {"federation_custom_ca_list"});
        }
        const std::string ca_file = ca_node.Scalar();
        logger->debug("Reading custom CA certificate file: " + ca_file);
        const std::string content =
            read_file(ca_file, std::string_view("federation_custom_ca_list"));

        auto parsed_certs = parse_pem_ca_certificates(content, ca_file);
        for (auto& cert : parsed_certs) {
          if (X509_STORE_add_cert(trust_root.store.get(), cert.x509.get()) != 1) {
            const unsigned long err = ERR_peek_last_error();
            if (ERR_GET_LIB(err) == ERR_LIB_X509 &&
                ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
              ERR_clear_error();
            } else {
              throw ConfigError(
                  "Error parsing custom CA certificate file " + ca_file + ": " +
                  get_openssl_error_string());
            }
          }
          trust_root.certificates.push_back(std::move(cert));
        }
      }

      federation_ca_trust_root = std::move(trust_root);
    }
  }

  // Тестовая опция для отключения проверки SSL у не-федерационных клиентов.
  use_insecure_ssl_client_just_for_testing_do_not_use = yaml_get_bool(
      config, "use_insecure_ssl_client_just_for_testing_do_not_use", false);

  tls_certificate = std::nullopt;
  tls_private_key = std::nullopt;
}

void TlsConfig::read_certificate_from_disk() {
  tls_private_key = read_tls_private_key();
  tls_certificate = read_tls_certificate();
}

TlsCertificate TlsConfig::read_tls_certificate() const {
  auto logger = pcp::logging::get_logger("synapse.config.tls");
  if (!tls_certificate_file.has_value() || tls_certificate_file->empty()) {
    throw ConfigError("Missing config for tls_certificate_path.");
  }
  logger->info("Loading TLS certificate from " + *tls_certificate_file);
  const std::string cert_pem =
      read_file(*tls_certificate_file, std::string_view("tls_certificate_path"));
  return parse_single_pem_certificate(
      cert_pem, "Error parsing TLS certificate file '" + *tls_certificate_file + "'");
}

TlsPrivateKey TlsConfig::read_tls_private_key() const {
  auto logger = pcp::logging::get_logger("synapse.config.tls");
  if (!tls_private_key_file.has_value() || tls_private_key_file->empty()) {
    throw ConfigError("Missing config for tls_private_key_path.");
  }
  logger->info("Loading TLS key from " + *tls_private_key_file);
  const std::string key_pem =
      read_file(*tls_private_key_file, std::string_view("tls_private_key_path"));
  return parse_pem_private_key(
      key_pem, "Error parsing TLS private key file '" + *tls_private_key_file + "'");
}

std::string TlsConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return generate_tls_config_section(std::nullopt, std::nullopt);
}

std::string TlsConfig::generate_config_section_with_options(
    const GenerateConfigOptions& opts) const {
  return generate_tls_config_section(
      opts.tls_certificate_path, opts.tls_private_key_path);
}

std::string TlsConfig::generate_tls_config_section(
    const std::optional<std::string>& tls_certificate_path,
    const std::optional<std::string>& tls_private_key_path) const {
  const bool has_cert =
      tls_certificate_path.has_value() && !tls_certificate_path->empty();
  const bool has_key =
      tls_private_key_path.has_value() && !tls_private_key_path->empty();

  if (has_cert != has_key) {
    throw ConfigError(
        "Please specify both a cert path and a key path or neither.");
  }

  if (has_cert && has_key) {
    return "tls_certificate_path: " + *tls_certificate_path + "\n"
           "tls_private_key_path: " + *tls_private_key_path + "\n";
  }
  return "";
}

bool TlsConfig::is_domain_whitelisted_for_cert_verification(
    std::string_view domain) const {
  const std::string domain_str(domain);
  for (const auto& re : federation_certificate_verification_whitelist) {
    if (std::regex_match(domain_str, re)) {
      return true;
    }
  }
  return false;
}

// ============================================================================
// Часть 2: LoggingConfig и функции инициализации логирования (logger.py)
// ============================================================================

std::string render_default_log_config(std::string_view log_file) {
  std::string result(DEFAULT_LOG_CONFIG_TEMPLATE);
  constexpr std::string_view kPlaceholder = "${log_file}";
  std::size_t pos = 0;
  while ((pos = result.find(kPlaceholder, pos)) != std::string::npos) {
    result.replace(pos, kPlaceholder.size(), log_file);
    pos += log_file.size();
  }
  return result;
}

LoggingConfig::LoggingConfig(RootConfig* root_config) : Config(root_config) {}

void LoggingConfig::reset() {
  log_config = std::nullopt;
  no_redirect_stdio = false;
}

void LoggingConfig::read_config(const YAML::Node& config,
                                const std::string& /*config_dir_path*/) {
  if (yaml_has_key(config, "log_file") && yaml_is_truthy(config["log_file"])) {
    throw ConfigError(std::string(LOG_FILE_ERROR));
  }

  const auto raw_log_config = yaml_get_optional_string(config, "log_config");
  log_config = raw_log_config.has_value()
                   ? std::optional<std::string>(abspath(*raw_log_config))
                   : std::nullopt;

  no_redirect_stdio = yaml_get_bool(config, "no_redirect_stdio", false);
}

std::string LoggingConfig::generate_config_section(
    const std::string& data_dir_path, const std::string& server_name) const {
  const std::filesystem::path log_path =
      std::filesystem::path(data_dir_path) / (server_name + ".log.config");
  return "log_config: \"" + log_path.string() + "\"\n";
}

std::string LoggingConfig::generate_config_section_with_options(
    const GenerateConfigOptions& opts) const {
  const std::filesystem::path log_path =
      std::filesystem::path(opts.config_dir_path) /
      (opts.server_name + ".log.config");
  return "log_config: \"" + log_path.string() + "\"\n";
}

void LoggingConfig::read_arguments(const ConfigCliArgs& args) {
  if (args.extra_flags.contains("-n") ||
      args.extra_flags.contains("--no-redirect-stdio")) {
    no_redirect_stdio = true;
  } else if (const auto it = args.extra_args.find("--no-redirect-stdio");
             it != args.extra_args.end()) {
    no_redirect_stdio =
        (it->second == "true" || it->second == "1" || it->second == "yes");
  }

  if (args.extra_flags.contains("-f") ||
      args.extra_flags.contains("--log-file") ||
      args.extra_args.contains("-f") ||
      args.extra_args.contains("--log-file")) {
    throw ConfigError(std::string(LOG_FILE_ERROR));
  }
}

void LoggingConfig::generate_files(const YAML::Node& config,
                                   const std::string& /*config_dir_path*/) {
  const auto log_cfg = yaml_get_optional_string(config, "log_config");
  if (!log_cfg.has_value() || log_cfg->empty()) {
    return;
  }
  if (!path_exists(*log_cfg)) {
    const std::string log_file = abspath("homeserver.log");
    std::cout << "Generating log config file " << *log_cfg
              << " which will log to " << log_file << '\n';

    const std::filesystem::path parent = std::filesystem::path(*log_cfg).parent_path();
    if (!parent.empty()) {
      std::error_code ec;
      std::filesystem::create_directories(parent, ec);
    }

    std::ofstream ofs(*log_cfg, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
      throw ConfigError("Unable to write log config file '" + *log_cfg + "'");
    }
    ofs << render_default_log_config(log_file);
    if (!ofs.good()) {
      throw ConfigError("I/O error writing log config file '" + *log_cfg + "'");
    }
  }
}

void one_time_logging_setup() {
  if (g_already_performed_one_time_logging_setup.load(std::memory_order_acquire)) {
    return;
  }
  std::lock_guard<std::mutex> lock(g_logging_setup_mutex);
  if (g_already_performed_one_time_logging_setup.load(std::memory_order_relaxed)) {
    return;
  }

  pcp::logging::install_logging_context_filter();
  g_already_performed_one_time_logging_setup.store(true, std::memory_order_release);
}

void reset_one_time_logging_setup_for_testing() noexcept {
  std::lock_guard<std::mutex> lock(g_logging_setup_mutex);
  g_already_performed_one_time_logging_setup.store(false, std::memory_order_release);
}

void load_logging_config(const std::string& log_config_path) {
  auto logger = pcp::logging::get_logger("synapse.config.logger");
  const YAML::Node log_config = read_yaml_file(log_config_path);

  if (!log_config.IsDefined() || yaml_is_null(log_config) ||
      (log_config.IsMap() && log_config.size() == 0)) {
    logger->warning("Loaded a blank logging config?");
    if (!log_config.IsMap()) {
      return;
    }
  }

  if (!log_config.IsMap()) {
    throw ConfigError("Logging configuration file must contain a YAML mapping");
  }

  // Устаревший ключ structured удалён в Synapse 1.54.0.
  if (yaml_has_key(log_config, "structured") &&
      yaml_is_truthy(log_config["structured"])) {
    throw ConfigError(std::string(STRUCTURED_ERROR));
  }

  const pcp::Json cfg_json = yaml_to_json(log_config);
  pcp::logging::LogManager::instance().configure_from_json(cfg_json);
}

void reload_logging_config(const std::optional<std::string>& log_config_path) {
  if (!log_config_path.has_value() || log_config_path->empty()) {
    return;
  }
  load_logging_config(*log_config_path);
  pcp::logging::get_logger("synapse.config.logger")
      ->info("Reloaded log config from " + *log_config_path + " due to SIGHUP");
}

void setup_logging(const LoggingSetupParams& params) {
  const std::optional<std::string>& log_config_path =
      params.use_worker_options ? params.worker_log_config_path
                                : params.log_config_path;

  one_time_logging_setup();

  if (!log_config_path.has_value() || log_config_path->empty()) {
    auto root = pcp::logging::root_logger();
    root->set_level(pcp::logging::LogLevel::INFO);
    pcp::logging::get_logger("synapse.storage.SQL")
        ->set_level(pcp::logging::LogLevel::INFO);

    auto formatter = std::make_shared<pcp::logging::LogFormatter>(
        std::string(pcp::logging::LogFormatter::DEFAULT_FORMAT));
    auto handler = std::make_shared<pcp::logging::StreamHandler>(&std::cerr);
    handler->set_formatter(std::move(formatter));
    root->add_handler(std::move(handler));
  } else {
    load_logging_config(*log_config_path);
  }

  auto logger = pcp::logging::get_logger("synapse.config.logger");
  logger->warning("***** STARTING SERVER *****");
  logger->warning(
      "Server " + params.argv0 + " version " + std::string(pcp::SYNAPSE_VERSION));
  logger->warning("Copyright (c) 2023 New Vector, Inc");
  logger->warning(
      "Licensed under the AGPL 3.0 license. Website: "
      "https://github.com/element-hq/synapse");
  logger->info("Server hostname: " + params.server_name);
  logger->info(
      "Public Base URL: " + params.public_baseurl.value_or("None"));
  logger->info("Instance name: " + params.instance_name);
  logger->info("Twisted reactor: " + params.reactor_name);
}

// ============================================================================
// Часть 3: MetricsFlags и MetricsConfig (synapse/config/metrics.py)
// ============================================================================

MetricsFlags MetricsFlags::parse(const YAML::Node& node,
                                 const std::vector<std::string>& config_path) {
  MetricsFlags flags;
  if (!node.IsDefined() || yaml_is_null(node)) {
    return flags;
  }
  if (!node.IsMap()) {
    throw ConfigError("Expected a mapping", config_path);
  }
  for (const auto& kv : node) {
    if (!kv.first.IsScalar()) {
      throw ConfigError("Mapping keys must be strings", config_path);
    }
    const std::string key = kv.first.Scalar();
    std::vector<std::string> item_path = config_path;
    item_path.push_back(key);
    if (key == "known_servers") {
      if (!yaml_is_bool(kv.second)) {
        throw ConfigError(
            "'known_servers' must be a boolean", std::move(item_path));
      }
      flags.known_servers = yaml_to_json(kv.second).get<bool>();
    } else {
      throw ConfigError("Unknown metrics flag '" + key + "'", std::move(item_path));
    }
  }
  return flags;
}

MetricsConfig::MetricsConfig(RootConfig* root_config) : Config(root_config) {}

void MetricsConfig::reset() {
  enable_metrics = false;
  report_stats = std::nullopt;
  report_stats_endpoint = "https://matrix.org/report-usage-stats/push";
  metrics_port = std::nullopt;
  metrics_bind_host = "127.0.0.1";
  metrics_flags = MetricsFlags::all_off();
  sentry_enabled = false;
  sentry_dsn = std::nullopt;
  sentry_environment = std::nullopt;
}

void MetricsConfig::read_config(const YAML::Node& config,
                                const std::string& /*config_dir_path*/) {
  enable_metrics = yaml_get_bool(config, "enable_metrics", false);

  if (yaml_has_key(config, "report_stats") && !yaml_is_null(config["report_stats"])) {
    report_stats = yaml_get_bool(config, "report_stats", false);
  } else {
    report_stats = std::nullopt;
  }

  report_stats_endpoint = yaml_get_string(
      config, "report_stats_endpoint", "https://matrix.org/report-usage-stats/push");

  if (yaml_has_key(config, "metrics_port") && !yaml_is_null(config["metrics_port"])) {
    const auto parsed = try_parse_strict_int(config["metrics_port"]);
    if (!parsed.has_value()) {
      throw ConfigError(
          "Config option 'metrics_port' must be an integer", {"metrics_port"});
    }
    metrics_port = *parsed;
  } else {
    metrics_port = std::nullopt;
  }

  metrics_bind_host = yaml_get_string(config, "metrics_bind_host", "127.0.0.1");

  if (enable_metrics) {
    metrics_flags = yaml_has_key(config, "metrics_flags")
                        ? MetricsFlags::parse(config["metrics_flags"], {"metrics_flags"})
                        : MetricsFlags{};
  } else {
    metrics_flags = MetricsFlags::all_off();
  }

  sentry_enabled = yaml_has_key(config, "sentry");
  sentry_dsn = std::nullopt;
  sentry_environment = std::nullopt;
  if (sentry_enabled) {
    const YAML::Node sentry_node = config["sentry"];
    if (!sentry_node.IsMap()) {
      throw ConfigError("'sentry' must be a mapping", {"sentry"});
    }
    sentry_dsn = yaml_get_optional_string(sentry_node, "dsn", {"sentry"});
    sentry_environment =
        yaml_get_optional_string(sentry_node, "environment", {"sentry"});
    if (!sentry_dsn.has_value() || sentry_dsn->empty()) {
      throw ConfigError(
          "sentry.dsn field is required when sentry integration is enabled");
    }
  }
}

std::string MetricsConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return generate_metrics_config_section(std::nullopt, false);
}

std::string MetricsConfig::generate_config_section_with_options(
    const GenerateConfigOptions& opts) const {
  return generate_metrics_config_section(opts.report_stats, opts.enable_metrics);
}

std::string MetricsConfig::generate_metrics_config_section(
    std::optional<bool> report_stats_opt, bool enable_metrics_opt) const {
  std::string res;
  if (report_stats_opt.has_value()) {
    res = std::string("report_stats: ") + (*report_stats_opt ? "true" : "false") +
          "\n";
  } else {
    res = "\n";
  }

  if (enable_metrics_opt) {
    res += "enable_metrics: true\n";
  }

  return res;
}

// ============================================================================
// Часть 4: TracerConfig (synapse/config/tracer.py)
// ============================================================================

TracerConfig::TracerConfig(RootConfig* root_config) : Config(root_config) {}

void TracerConfig::reset() {
  opentracer_enabled = false;
  jaeger_config = pcp::Json{
      {"sampler", {{"type", "const"}, {"param", 1}}},
      {"logging", false},
  };
  force_tracing_for_users.clear();
  opentracer_whitelist.clear();
}

void TracerConfig::read_config(const YAML::Node& config,
                               const std::string& /*config_dir_path*/) {
  YAML::Node opentracing_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "opentracing")) {
    const YAML::Node node = config["opentracing"];
    if (!yaml_is_null(node)) {
      if (!node.IsMap()) {
        throw ConfigError("'opentracing' must be a mapping", {"opentracing"});
      }
      opentracing_config = node;
    }
  }

  opentracer_enabled =
      yaml_get_bool(opentracing_config, "enabled", false, {"opentracing"});

  if (yaml_has_key(opentracing_config, "jaeger_config")) {
    jaeger_config = yaml_to_json(opentracing_config["jaeger_config"]);
  } else {
    jaeger_config = pcp::Json{
        {"sampler", {{"type", "const"}, {"param", 1}}},
        {"logging", false},
    };
  }

  force_tracing_for_users.clear();
  opentracer_whitelist.clear();

  if (!opentracer_enabled) {
    return;
  }

  if (yaml_has_key(opentracing_config, "homeserver_whitelist")) {
    const YAML::Node wl_node = opentracing_config["homeserver_whitelist"];
    if (!wl_node.IsSequence()) {
      throw ConfigError("Tracer homeserver_whitelist config is malformed");
    }
    opentracer_whitelist.reserve(wl_node.size());
    for (const auto& elem : wl_node) {
      if (!yaml_is_string(elem)) {
        throw ConfigError("Tracer homeserver_whitelist config is malformed");
      }
      opentracer_whitelist.push_back(elem.Scalar());
    }
  }

  if (yaml_has_key(opentracing_config, "force_tracing_for_users")) {
    const YAML::Node users_node = opentracing_config["force_tracing_for_users"];
    if (!users_node.IsSequence()) {
      throw ConfigError(
          "Expected a list", {"opentracing", "force_tracing_for_users"});
    }
    std::size_t idx = 0;
    for (const auto& elem : users_node) {
      if (!yaml_is_string(elem)) {
        throw ConfigError(
            "Expected a string",
            {"opentracing", "force_tracing_for_users",
             "index " + std::to_string(idx)});
      }
      force_tracing_for_users.insert(elem.Scalar());
      ++idx;
    }
  }
}

pcp::logging::TracerConfig TracerConfig::to_logging_tracer_config(
    std::string server_name, std::string instance_name) const {
  pcp::logging::TracerConfig out;
  out.enabled = opentracer_enabled;
  out.server_name = std::move(server_name);
  out.instance_name = std::move(instance_name);
  out.homeserver_whitelist = opentracer_whitelist;
  out.force_tracing_for_users.insert(
      force_tracing_for_users.begin(), force_tracing_for_users.end());
  out.jaeger_config = jaeger_config;
  return out;
}

// ============================================================================
// Часть 5: StatsConfig (synapse/config/stats.py)
// ============================================================================

StatsConfig::StatsConfig(RootConfig* root_config) : Config(root_config) {}

void StatsConfig::reset() {
  stats_enabled = true;
}

void StatsConfig::read_config(const YAML::Node& config,
                              const std::string& /*config_dir_path*/) {
  stats_enabled = true;
  if (yaml_has_key(config, "stats")) {
    const YAML::Node stats_node = config["stats"];
    if (!yaml_is_null(stats_node)) {
      if (!stats_node.IsMap()) {
        throw ConfigError("'stats' must be a mapping", {"stats"});
      }
      if (stats_node.size() > 0 && yaml_has_key(stats_node, "enabled") &&
          !yaml_is_null(stats_node["enabled"])) {
        stats_enabled = yaml_get_bool(stats_node, "enabled", stats_enabled, {"stats"});
      }
    }
  }

  if (!stats_enabled) {
    pcp::logging::get_logger("synapse.config.stats")
        ->warning(std::string(ROOM_STATS_DISABLED_WARN));
  }
}

// ============================================================================
// Часть 6: BackgroundUpdateConfig (synapse/config/background_updates.py)
// ============================================================================

BackgroundUpdateConfig::BackgroundUpdateConfig(RootConfig* root_config)
    : Config(root_config) {}

void BackgroundUpdateConfig::reset() {
  update_duration_ms = 100;
  sleep_enabled = true;
  sleep_duration_ms = 1000;
  min_batch_size = 1;
  default_batch_size = 100;
}

void BackgroundUpdateConfig::read_config(const YAML::Node& config,
                                         const std::string& /*config_dir_path*/) {
  YAML::Node bg_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "background_updates")) {
    const YAML::Node node = config["background_updates"];
    if (!yaml_is_null(node)) {
      if (!node.IsMap()) {
        throw ConfigError(
            "'background_updates' must be a mapping", {"background_updates"});
      }
      bg_config = node;
    }
  }

  update_duration_ms = yaml_get_int(
      bg_config, "background_update_duration_ms", 100, {"background_updates"});
  sleep_enabled =
      yaml_get_bool(bg_config, "sleep_enabled", true, {"background_updates"});
  sleep_duration_ms = yaml_get_int(
      bg_config, "sleep_duration_ms", 1000, {"background_updates"});
  min_batch_size =
      yaml_get_int(bg_config, "min_batch_size", 1, {"background_updates"});
  default_batch_size =
      yaml_get_int(bg_config, "default_batch_size", 100, {"background_updates"});
}

// ============================================================================
// Часть 7: TaskSchedulerConfig (synapse/config/task_scheduler.py)
// ============================================================================

TaskSchedulerConfig::TaskSchedulerConfig(RootConfig* root_config)
    : Config(root_config) {}

void TaskSchedulerConfig::reset() {
  max_concurrent_tasks = DEFAULT_MAX_CONCURRENT_TASKS;
}

void TaskSchedulerConfig::read_config(const YAML::Node& config,
                                      const std::string& /*config_dir_path*/) {
  YAML::Node ts_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "task_scheduler")) {
    const YAML::Node node = config["task_scheduler"];
    if (!yaml_is_null(node)) {
      if (!node.IsMap()) {
        throw ConfigError("'task_scheduler' must be a mapping", {"task_scheduler"});
      }
      ts_config = node;
    }
  }

  if (yaml_has_key(ts_config, "max_concurrent_tasks")) {
    const YAML::Node val = ts_config["max_concurrent_tasks"];
    // Строго отклоняем bool, null, строки, float и значения <= 0.
    if (!yaml_is_int(val)) {
      throw ConfigError(
          "'max_concurrent_tasks' must be a positive integer",
          {"task_scheduler", "max_concurrent_tasks"});
    }
    const pcp::Json j = yaml_to_json(val);
    if (!j.is_number_integer()) {
      throw ConfigError(
          "'max_concurrent_tasks' must be a positive integer",
          {"task_scheduler", "max_concurrent_tasks"});
    }
    const auto parsed = j.get<std::int64_t>();
    if (parsed <= 0) {
      throw ConfigError(
          "'max_concurrent_tasks' must be a positive integer",
          {"task_scheduler", "max_concurrent_tasks"});
    }
    max_concurrent_tasks = parsed;
  } else {
    max_concurrent_tasks = DEFAULT_MAX_CONCURRENT_TASKS;
  }
}

pcp::util::TaskSchedulerConfig TaskSchedulerConfig::to_util_config(
    std::string server_name,
    std::string instance_id,
    bool run_background_tasks,
    bool auto_start_loops) const {
  pcp::util::TaskSchedulerConfig out;
  out.server_name = std::move(server_name);
  out.instance_id = std::move(instance_id);
  out.max_concurrent_tasks =
      max_concurrent_tasks > 0
          ? static_cast<std::size_t>(max_concurrent_tasks)
          : static_cast<std::size_t>(DEFAULT_MAX_CONCURRENT_TASKS);
  out.run_background_tasks = run_background_tasks;
  out.auto_start_loops = auto_start_loops;
  return out;
}

}  // namespace pcp::config
