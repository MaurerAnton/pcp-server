#include "pcp/config/key.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"

#include <fcntl.h>
#include <openssl/evp.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace pcp::config {

namespace {

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};

struct EvpPkeyCtxDeleter {
  void operator()(EVP_PKEY_CTX* p) const noexcept { EVP_PKEY_CTX_free(p); }
};

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};

constexpr std::uint8_t kEmptySentinel = 0;

std::string trim_whitespace(std::string_view s) {
  while (!s.empty() &&
         (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' ||
          s.front() == '\n' || s.front() == '\f' || s.front() == '\v')) {
    s.remove_prefix(1);
  }
  while (!s.empty() &&
         (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' ||
          s.back() == '\n' || s.back() == '\f' || s.back() == '\v')) {
    s.remove_suffix(1);
  }
  return std::string(s);
}

std::vector<std::string> split_whitespace(std::string_view line) {
  std::vector<std::string> tokens;
  std::istringstream iss{std::string(line)};
  std::string tok;
  while (iss >> tok) {
    tokens.push_back(std::move(tok));
  }
  return tokens;
}

std::vector<std::string> split_lines_non_empty(std::string_view text) {
  std::vector<std::string> lines;
  std::size_t pos = 0;
  while (pos < text.size()) {
    const std::size_t nl = text.find('\n', pos);
    std::string_view line =
        (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    if (!trim_whitespace(line).empty()) {
      lines.emplace_back(line);
    }
    if (nl == std::string_view::npos) {
      break;
    }
    pos = nl + 1;
  }
  return lines;
}

// Возвращает имя Python-типа JSON-значения для точных сообщений об ошибках Synapse.
std::string python_type_name(const YAML::Node& node) {
  if (!node.IsDefined() || yaml_is_null(node)) {
    return "NoneType";
  }
  if (node.IsMap()) {
    return "dict";
  }
  if (node.IsSequence()) {
    return "list";
  }
  if (yaml_is_bool(node)) {
    return "bool";
  }
  if (yaml_is_int(node)) {
    return "int";
  }
  if (yaml_is_float(node)) {
    return "float";
  }
  return "str";
}

// Вычисляет 32-байтный публичный ключ Ed25519 из 32-байтного seed через OpenSSL 3 EVP.
std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> derive_ed25519_public_key(
    const std::array<std::uint8_t, ED25519_SEED_LEN>& seed) {
  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
      EVP_PKEY_new_raw_private_key(
          EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
  if (!pkey) {
    throw std::runtime_error("OpenSSL EVP_PKEY_new_raw_private_key(ED25519) failed");
  }
  std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> pub{};
  std::size_t pub_len = pub.size();
  if (EVP_PKEY_get_raw_public_key(pkey.get(), pub.data(), &pub_len) != 1 ||
      pub_len != ED25519_PUBLIC_KEY_LEN) {
    throw std::runtime_error("OpenSSL EVP_PKEY_get_raw_public_key(ED25519) failed");
  }
  return pub;
}

// Разбирает ключ конфигурации server_name (с откатом на RootConfig::server_name).
std::string resolve_server_name_for_key(const YAML::Node& config, const RootConfig* root) {
  if (yaml_has_key(config, "server_name") && !yaml_is_null(config["server_name"])) {
    const YAML::Node sn = config["server_name"];
    if (!yaml_is_string(sn)) {
      throw ConfigError("server_name must be a string", {"server_name"});
    }
    return sn.Scalar();
  }
  if (root != nullptr && !root->server_name.empty()) {
    return root->server_name;
  }
  throw ConfigError(std::string(MISSING_SERVER_NAME), {"server_name"});
}

// Разрешает путь к файлу ключа подписи из signing_key_path или <config_dir_path>/<server_name>.signing.key.
std::string resolve_signing_key_path(const YAML::Node& config,
                                     const std::string& config_dir_path,
                                     const RootConfig* root) {
  if (yaml_has_key(config, "signing_key_path") &&
      !yaml_is_null(config["signing_key_path"])) {
    const YAML::Node path_node = config["signing_key_path"];
    if (!yaml_is_string(path_node)) {
      throw ConfigError("'signing_key_path' must be a string", {"signing_key_path"});
    }
    return path_node.Scalar();
  }
  const std::string srv_name = resolve_server_name_for_key(config, root);
  if (config_dir_path.empty()) {
    return srv_name + ".signing.key";
  }
  return (std::filesystem::path(config_dir_path) / (srv_name + ".signing.key")).string();
}

}  // namespace

// ============================================================================
// VerifyKey, SigningKey и операции Ed25519 (OpenSSL 3 EVP)
// ============================================================================

std::string VerifyKey::encode_base64() const {
  return pcp::util::b64encode_unpadded(key_bytes.data(), key_bytes.size());
}

bool VerifyKey::verify(const std::uint8_t* message,
                       std::size_t message_len,
                       const std::uint8_t* signature,
                       std::size_t signature_len) const {
  if (alg != NACL_ED25519 || signature == nullptr ||
      signature_len != ED25519_SIGNATURE_LEN) {
    return false;
  }

  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
      EVP_PKEY_new_raw_public_key(
          EVP_PKEY_ED25519, nullptr, key_bytes.data(), key_bytes.size()));
  if (!pkey) {
    return false;
  }

  std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> md_ctx(EVP_MD_CTX_new());
  if (!md_ctx) {
    return false;
  }

  if (EVP_DigestVerifyInit(md_ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
    return false;
  }

  const std::uint8_t* safe_msg =
      (message == nullptr || message_len == 0) ? &kEmptySentinel : message;
  return EVP_DigestVerify(md_ctx.get(), signature, signature_len, safe_msg, message_len) == 1;
}

bool VerifyKey::verify(std::string_view message,
                       std::span<const std::uint8_t> signature) const {
  return verify(
      reinterpret_cast<const std::uint8_t*>(message.data()),
      message.size(),
      signature.data(),
      signature.size());
}

VerifyKey SigningKey::verify_key() const {
  return VerifyKey{alg, version, verify_key_bytes};
}

std::string SigningKey::encode_base64() const {
  return pcp::util::b64encode_unpadded(seed.data(), seed.size());
}

std::string SigningKey::format_line() const {
  return alg + " " + version + " " + encode_base64();
}

std::array<std::uint8_t, ED25519_SIGNATURE_LEN> SigningKey::sign(
    const std::uint8_t* message,
    std::size_t message_len) const {
  if (alg != NACL_ED25519) {
    throw std::invalid_argument("Unsupported signing algorithm: " + alg);
  }

  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
      EVP_PKEY_new_raw_private_key(
          EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
  if (!pkey) {
    throw std::runtime_error("OpenSSL EVP_PKEY_new_raw_private_key(ED25519) failed");
  }

  std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> md_ctx(EVP_MD_CTX_new());
  if (!md_ctx) {
    throw std::runtime_error("OpenSSL EVP_MD_CTX_new failed");
  }

  if (EVP_DigestSignInit(md_ctx.get(), nullptr, nullptr, nullptr, pkey.get()) != 1) {
    throw std::runtime_error("OpenSSL EVP_DigestSignInit(ED25519) failed");
  }

  std::array<std::uint8_t, ED25519_SIGNATURE_LEN> sig{};
  std::size_t sig_len = sig.size();
  const std::uint8_t* safe_msg =
      (message == nullptr || message_len == 0) ? &kEmptySentinel : message;
  if (EVP_DigestSign(md_ctx.get(), sig.data(), &sig_len, safe_msg, message_len) != 1 ||
      sig_len != ED25519_SIGNATURE_LEN) {
    throw std::runtime_error("OpenSSL EVP_DigestSign(ED25519) failed");
  }

  return sig;
}

std::array<std::uint8_t, ED25519_SIGNATURE_LEN> SigningKey::sign(
    std::string_view message) const {
  return sign(reinterpret_cast<const std::uint8_t*>(message.data()), message.size());
}

bool is_signing_algorithm_supported(std::string_view key_id) noexcept {
  return key_id.starts_with("ed25519:");
}

SigningKey generate_signing_key(std::string version) {
  std::unique_ptr<EVP_PKEY_CTX, EvpPkeyCtxDeleter> ctx(
      EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr));
  if (!ctx) {
    throw std::runtime_error("OpenSSL EVP_PKEY_CTX_new_id(ED25519) failed");
  }
  if (EVP_PKEY_keygen_init(ctx.get()) != 1) {
    throw std::runtime_error("OpenSSL EVP_PKEY_keygen_init(ED25519) failed");
  }

  EVP_PKEY* raw_pkey = nullptr;
  if (EVP_PKEY_keygen(ctx.get(), &raw_pkey) != 1 || raw_pkey == nullptr) {
    throw std::runtime_error("OpenSSL EVP_PKEY_keygen(ED25519) failed");
  }
  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(raw_pkey);

  SigningKey out;
  out.alg = std::string(NACL_ED25519);
  out.version = std::move(version);

  std::size_t seed_len = out.seed.size();
  if (EVP_PKEY_get_raw_private_key(pkey.get(), out.seed.data(), &seed_len) != 1 ||
      seed_len != ED25519_SEED_LEN) {
    throw std::runtime_error("OpenSSL EVP_PKEY_get_raw_private_key(ED25519) failed");
  }

  std::size_t pub_len = out.verify_key_bytes.size();
  if (EVP_PKEY_get_raw_public_key(pkey.get(), out.verify_key_bytes.data(), &pub_len) != 1 ||
      pub_len != ED25519_PUBLIC_KEY_LEN) {
    throw std::runtime_error("OpenSSL EVP_PKEY_get_raw_public_key(ED25519) failed");
  }

  return out;
}

SigningKey decode_signing_key_base64(std::string_view algorithm,
                                     std::string_view version,
                                     std::string_view key_base64) {
  if (algorithm != NACL_ED25519) {
    throw std::invalid_argument(
        "Unsupported algorithm '" + std::string(algorithm) + "'");
  }
  if (version.empty()) {
    throw std::invalid_argument("Signing key version must not be empty");
  }

  const std::vector<std::uint8_t> decoded = pcp::util::b64decode_unpadded(key_base64);
  if (decoded.size() != ED25519_SEED_LEN) {
    throw std::invalid_argument(
        "Invalid Ed25519 signing key length: expected 32 bytes, got " +
        std::to_string(decoded.size()));
  }

  SigningKey out;
  out.alg = std::string(algorithm);
  out.version = std::string(version);
  std::memcpy(out.seed.data(), decoded.data(), ED25519_SEED_LEN);
  out.verify_key_bytes = derive_ed25519_public_key(out.seed);
  return out;
}

VerifyKey decode_verify_key_bytes(std::string_view key_id,
                                  std::span<const std::uint8_t> key_bytes) {
  const std::size_t colon = key_id.find(':');
  if (colon == std::string_view::npos) {
    throw std::invalid_argument("Invalid key_id '" + std::string(key_id) + "'");
  }
  const std::string_view alg = key_id.substr(0, colon);
  const std::string_view version = key_id.substr(colon + 1);
  if (alg != NACL_ED25519) {
    throw std::invalid_argument(
        "Unsupported algorithm '" + std::string(alg) + "'");
  }
  if (version.empty()) {
    throw std::invalid_argument("Verify key version must not be empty");
  }
  if (key_bytes.size() != ED25519_PUBLIC_KEY_LEN) {
    throw std::invalid_argument(
        "Invalid Ed25519 verify key length: expected 32 bytes, got " +
        std::to_string(key_bytes.size()));
  }

  // Валидируем сырой публичный ключ через OpenSSL 3 EVP.
  std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
      EVP_PKEY_new_raw_public_key(
          EVP_PKEY_ED25519, nullptr, key_bytes.data(), key_bytes.size()));
  if (!pkey) {
    throw std::invalid_argument("Invalid Ed25519 public key bytes");
  }

  VerifyKey out;
  out.alg = std::string(alg);
  out.version = std::string(version);
  std::memcpy(out.key_bytes.data(), key_bytes.data(), ED25519_PUBLIC_KEY_LEN);
  return out;
}

VerifyKey decode_verify_key_base64(std::string_view algorithm,
                                   std::string_view version,
                                   std::string_view key_base64) {
  const std::vector<std::uint8_t> decoded = pcp::util::b64decode_unpadded(key_base64);
  return decode_verify_key_bytes(
      std::string(algorithm) + ":" + std::string(version),
      std::span<const std::uint8_t>(decoded.data(), decoded.size()));
}

std::vector<SigningKey> parse_signing_keys(const std::vector<std::string>& lines) {
  std::vector<SigningKey> keys;
  keys.reserve(lines.size());

  for (const auto& raw_line : lines) {
    const std::string trimmed = trim_whitespace(raw_line);
    if (trimmed.empty()) {
      continue;
    }
    const auto tokens = split_whitespace(trimmed);
    if (tokens.size() != 3) {
      throw std::invalid_argument(
          "Invalid signing key line: expected 'ed25519 <version> <base64>'");
    }
    keys.push_back(decode_signing_key_base64(tokens[0], tokens[1], tokens[2]));
  }

  return keys;
}

std::string format_signing_keys(const std::vector<SigningKey>& keys) {
  std::ostringstream oss;
  write_signing_keys(oss, keys);
  return oss.str();
}

void write_signing_keys(std::ostream& out, const std::vector<SigningKey>& keys) {
  for (const auto& key : keys) {
    out << key.format_line() << '\n';
  }
}

void write_signing_keys_file(const std::string& file_path,
                             const std::vector<SigningKey>& keys,
                             int mode) {
  const std::string payload = format_signing_keys(keys);
  const int fd = ::open(
      file_path.c_str(),
      O_WRONLY | O_CREAT | O_TRUNC,
      static_cast<mode_t>(mode));
  if (fd < 0) {
    const int err = errno;
    throw ConfigError(
        "Unable to open signing key file '" + file_path + "' for writing: " +
        std::error_code(err, std::generic_category()).message());
  }

  const char* ptr = payload.data();
  std::size_t remaining = payload.size();
  while (remaining > 0) {
    const ssize_t written = ::write(fd, ptr, remaining);
    if (written < 0) {
      if (errno == EINTR) {
        continue;
      }
      const int err = errno;
      ::close(fd);
      throw ConfigError(
          "Error writing signing key file '" + file_path + "': " +
          std::error_code(err, std::generic_category()).message());
    }
    ptr += written;
    remaining -= static_cast<std::size_t>(written);
  }

  if (::close(fd) != 0) {
    const int err = errno;
    throw ConfigError(
        "Error closing signing key file '" + file_path + "': " +
        std::error_code(err, std::generic_category()).message());
  }
}

// ============================================================================
// Схема и разбор trusted_key_servers / perspectives
// ============================================================================

const pcp::Json& trusted_key_servers_schema() {
  static const pcp::Json kSchema = pcp::Json{
      {"$schema", "http://json-schema.org/draft-04/schema#"},
      {"description", "schema for the trusted_key_servers setting"},
      {"type", "array"},
      {"items",
       {
           {"type", "object"},
           {"properties",
            {
                {"server_name", {{"type", "string"}}},
                {"verify_keys",
                 {
                     {"type", "object"},
                     {"additionalProperties", {{"type", "string"}}},
                 }},
            }},
           {"required", pcp::Json::array({"server_name"})},
       }},
  };
  return kSchema;
}

std::vector<pcp::Json> perspectives_to_key_servers(const YAML::Node& config) {
  std::vector<pcp::Json> entries;
  if (!yaml_has_key(config, "perspectives") || yaml_is_null(config["perspectives"])) {
    return entries;
  }
  const YAML::Node perspectives = config["perspectives"];
  if (!perspectives.IsMap()) {
    throw ConfigError("'perspectives' must be a mapping", {"perspectives"});
  }
  if (!yaml_has_key(perspectives, "servers") || yaml_is_null(perspectives["servers"])) {
    return entries;
  }
  const YAML::Node servers = perspectives["servers"];
  if (!servers.IsMap()) {
    throw ConfigError("'perspectives.servers' must be a mapping", {"perspectives", "servers"});
  }

  for (const auto& kv : servers) {
    if (!kv.first.IsScalar()) {
      throw ConfigError(
          "Server names in 'perspectives.servers' must be strings",
          {"perspectives", "servers"});
    }
    const std::string srv_name = kv.first.Scalar();
    const YAML::Node& srv_opts = kv.second;
    pcp::Json entry{{"server_name", srv_name}};

    if (srv_opts.IsMap() && yaml_has_key(srv_opts, "verify_keys") &&
        !yaml_is_null(srv_opts["verify_keys"])) {
      const YAML::Node vk_node = srv_opts["verify_keys"];
      if (!vk_node.IsMap()) {
        throw ConfigError(
            "'verify_keys' must be a mapping",
            {"perspectives", "servers", srv_name, "verify_keys"});
      }
      pcp::Json vk_map = pcp::Json::object();
      for (const auto& vk_kv : vk_node) {
        if (!vk_kv.first.IsScalar()) {
          throw ConfigError(
              "Key IDs in 'verify_keys' must be strings",
              {"perspectives", "servers", srv_name, "verify_keys"});
        }
        const std::string key_id = vk_kv.first.Scalar();
        const YAML::Node& key_data = vk_kv.second;
        if (!key_data.IsMap() || !yaml_has_key(key_data, "key")) {
          throw ConfigError(
              "Missing 'key' for " + key_id,
              {"perspectives", "servers", srv_name, "verify_keys", key_id});
        }
        vk_map[key_id] = yaml_to_json(key_data["key"]);
      }
      entry["verify_keys"] = std::move(vk_map);
    }

    entries.push_back(std::move(entry));
  }

  return entries;
}

void assert_keyserver_has_verify_keys(const TrustedKeyServer& trusted_key_server) {
  if (!trusted_key_server.verify_keys.has_value() ||
      trusted_key_server.verify_keys->empty()) {
    throw ConfigError(std::string(INSECURE_NOTARY_ERROR));
  }

  // Запрещаем слепое доверие старому ключу matrix.org 'ed25519:auto' без проверки TLS.
  if (trusted_key_server.server_name == "matrix.org" &&
      trusted_key_server.verify_keys->contains("ed25519:auto")) {
    throw ConfigError(std::string(RELYING_ON_MATRIX_KEY_ERROR));
  }
}

std::vector<TrustedKeyServer> parse_key_servers(
    const pcp::Json& key_servers,
    bool federation_verify_certificates) {
  try {
    validate_config_schema(trusted_key_servers_schema(), key_servers);
  } catch (const ConfigError& e) {
    throw ConfigError("Unable to parse 'trusted_key_servers': " + e.msg);
  }

  std::vector<TrustedKeyServer> parsed;
  parsed.reserve(key_servers.size());

  for (const auto& server : key_servers) {
    const std::string srv_name = server["server_name"].get<std::string>();
    TrustedKeyServer result;
    result.server_name = srv_name;

    if (server.contains("verify_keys") && !server["verify_keys"].is_null()) {
      std::map<std::string, VerifyKey> verify_map;
      const auto& vks = server["verify_keys"];
      for (auto it = vks.begin(); it != vks.end(); ++it) {
        const std::string& key_id = it.key();
        const std::string& key_base64 = it.value().get_ref<const std::string&>();
        if (!is_signing_algorithm_supported(key_id)) {
          throw ConfigError(
              "Unsupported signing algorithm on key " + key_id + " for server " +
              srv_name + " in trusted_key_servers");
        }
        try {
          const std::vector<std::uint8_t> key_bytes =
              pcp::util::b64decode_unpadded(key_base64);
          VerifyKey vk = decode_verify_key_bytes(
              key_id,
              std::span<const std::uint8_t>(key_bytes.data(), key_bytes.size()));
          verify_map.emplace(key_id, std::move(vk));
        } catch (const std::exception& e) {
          throw ConfigError(
              "Unable to parse key " + key_id + " for server " + srv_name +
              " in trusted_key_servers: " + e.what());
        }
      }
      result.verify_keys = std::move(verify_map);
    }

    const bool accept_keys_insecurely =
        server.contains("accept_keys_insecurely") &&
        server["accept_keys_insecurely"].is_boolean() &&
        server["accept_keys_insecurely"].get<bool>();

    if (!federation_verify_certificates && !accept_keys_insecurely) {
      assert_keyserver_has_verify_keys(result);
    }

    parsed.push_back(std::move(result));
  }

  return parsed;
}

// ============================================================================
// KeyConfig
// ============================================================================

KeyConfig::KeyConfig(RootConfig* root_config)
    : Config(root_config) {}

void KeyConfig::reset() {
  signing_key.clear();
  key_server_signing_keys.clear();
  old_signing_keys.clear();
  key_refresh_interval = DEFAULT_KEY_REFRESH_INTERVAL_MS;
  suppress_key_server_warning = false;
  key_servers.clear();
  trusted_key_servers.clear();
  macaroon_secret_key.clear();
  form_secret.reset();
  registration_shared_secret.reset();
  signing_key_path.reset();
}

void KeyConfig::read_config(const YAML::Node& config,
                            const std::string& config_dir_path) {
  const bool allow_secrets =
      (root_ != nullptr) ? root_->allow_secrets_in_config : true;
  read_config_with_options(
      config, config_dir_path, allow_secrets, std::nullopt, std::nullopt);
}

void KeyConfig::read_config_with_options(
    const YAML::Node& config,
    const std::string& config_dir_path,
    bool allow_secrets_in_config,
    std::optional<bool> federation_verify_certificates_override,
    std::optional<std::string> registration_shared_secret_override) {
  auto log = pcp::logging::get_logger("pcp.config.key");

  if (!config.IsDefined() || !config.IsMap()) {
    throw ConfigError("Configuration must be a YAML mapping");
  }

  // 1. Ключ подписи: встроенный (signing_key) или из файла (signing_key_path / по умолчанию).
  signing_key.clear();
  signing_key_path.reset();
  if (yaml_has_key(config, "signing_key")) {
    const YAML::Node sk_node = config["signing_key"];
    if (!yaml_is_string(sk_node)) {
      throw ConfigError("'signing_key' must be a string", {"signing_key"});
    }
    try {
      signing_key = parse_signing_keys(split_lines_non_empty(sk_node.Scalar()));
      if (signing_key.empty()) {
        throw ConfigError("Empty signing_key value", {"signing_key"});
      }
    } catch (const ConfigError&) {
      throw;
    } catch (const std::exception& e) {
      throw ConfigError(
          std::string("Error reading signing_key: ") + e.what(),
          {"signing_key"});
    }
  } else {
    const std::string resolved_path =
        resolve_signing_key_path(config, config_dir_path, root_);
    signing_key_path = resolved_path;
    signing_key = read_signing_keys(resolved_path, "signing_key");
  }

  // 2. Устаревшие ключи подписи (old_signing_keys).
  if (yaml_has_key(config, "old_signing_keys")) {
    old_signing_keys = read_old_signing_keys(config["old_signing_keys"]);
  } else {
    old_signing_keys.clear();
  }

  // 3. Интервал обновления ключей федерации (по умолчанию "1d").
  key_refresh_interval = yaml_get_duration(
      config, "key_refresh_interval", DEFAULT_KEY_REFRESH_INTERVAL_MS);

  // 4. Предупреждения key server и отдельные ключи для key server.
  suppress_key_server_warning =
      yaml_get_bool(config, "suppress_key_server_warning", false);

  if (const auto ks_path = yaml_get_optional_string(config, "key_server_signing_keys_path");
      ks_path.has_value() && !ks_path->empty()) {
    key_server_signing_keys =
        read_signing_keys(*ks_path, "key_server_signing_keys_path");
  } else {
    key_server_signing_keys = signing_key;
  }

  // 5. Доверенные серверы ключей (trusted_key_servers + устаревший perspectives).
  pcp::Json raw_key_servers = pcp::Json::array();
  const bool has_perspectives = yaml_has_key(config, "perspectives");
  const bool has_trusted = yaml_has_key(config, "trusted_key_servers");

  if (!has_perspectives && !has_trusted) {
    log->warning(std::string(TRUSTED_KEY_SERVER_NOT_CONFIGURED_WARN));
    raw_key_servers.push_back(pcp::Json{{"server_name", "matrix.org"}});
  } else {
    if (has_trusted) {
      const YAML::Node tks_node = config["trusted_key_servers"];
      if (!tks_node.IsSequence()) {
        throw ConfigError(
            "trusted_key_servers, if given, must be a list, not a " +
            python_type_name(tks_node));
      }
      raw_key_servers = yaml_to_json(tks_node);
    }

    for (auto& entry : perspectives_to_key_servers(config)) {
      raw_key_servers.push_back(std::move(entry));
    }

    if (!suppress_key_server_warning) {
      bool uses_matrix_org = false;
      for (const auto& s : raw_key_servers) {
        if (s.is_object() && s.contains("server_name") &&
            s["server_name"].is_string() &&
            s["server_name"].get_ref<const std::string&>() == "matrix.org") {
          uses_matrix_org = true;
          break;
        }
      }
      if (uses_matrix_org) {
        log->warning(std::string(TRUSTED_KEY_SERVER_CONFIGURED_AS_M_ORG_WARN));
      }
    }
  }

  const bool federation_verify_certificates =
      federation_verify_certificates_override.has_value()
          ? *federation_verify_certificates_override
          : yaml_get_bool(config, "federation_verify_certificates", true);

  key_servers = parse_key_servers(raw_key_servers, federation_verify_certificates);
  trusted_key_servers = key_servers;

  // 6. Читаем registration_shared_secret (для поля и fallback macaroon_secret_key).
  registration_shared_secret.reset();
  std::optional<std::string> reg_secret;
  if (yaml_has_key(config, "registration_shared_secret") &&
      !yaml_is_null(config["registration_shared_secret"])) {
    const YAML::Node rs_node = config["registration_shared_secret"];
    if (!yaml_is_string(rs_node)) {
      throw ConfigError(
          "Config option must be a string",
          {"registration_shared_secret"});
    }
    const std::string val = rs_node.Scalar();
    if (!val.empty() && !allow_secrets_in_config) {
      throw ConfigError(
          "Config options that expect an in-line secret as value are disabled",
          {"registration_shared_secret"});
    }
    reg_secret = val;
  }
  if (yaml_has_key(config, "registration_shared_secret_path") &&
      !yaml_is_null(config["registration_shared_secret_path"])) {
    const YAML::Node rsp_node = config["registration_shared_secret_path"];
    if (!rsp_node.IsScalar() || !rsp_node.Scalar().empty()) {
      if (reg_secret.has_value() && !reg_secret->empty()) {
        throw ConfigError(
            std::string(CONFLICTING_REGISTRATION_SHARED_SECRET_OPTS_ERROR));
      }
      reg_secret = trim_whitespace(
          read_file(rsp_node, {"registration_shared_secret_path"}));
    }
  }
  if ((!reg_secret.has_value() || reg_secret->empty()) &&
      registration_shared_secret_override.has_value() &&
      !registration_shared_secret_override->empty()) {
    reg_secret = *registration_shared_secret_override;
  }
  registration_shared_secret = reg_secret;

  // 7. Секретный ключ макарунов (macaroon_secret_key / macaroon_secret_key_path).
  std::optional<std::string> raw_macaroon_secret;
  if (yaml_has_key(config, "macaroon_secret_key") &&
      !yaml_is_null(config["macaroon_secret_key"])) {
    const YAML::Node msk_node = config["macaroon_secret_key"];
    if (!yaml_is_string(msk_node)) {
      throw ConfigError(
          "Config option must be a string",
          {"macaroon_secret_key"});
    }
    const std::string val = msk_node.Scalar();
    if (!val.empty() && !allow_secrets_in_config) {
      throw ConfigError(
          "Config options that expect an in-line secret as value are disabled",
          {"macaroon_secret_key"});
    }
    raw_macaroon_secret = val;
  }

  if (yaml_has_key(config, "macaroon_secret_key_path") &&
      !yaml_is_null(config["macaroon_secret_key_path"])) {
    const YAML::Node mskp_node = config["macaroon_secret_key_path"];
    if (!mskp_node.IsScalar() || !mskp_node.Scalar().empty()) {
      if (raw_macaroon_secret.has_value() && !raw_macaroon_secret->empty()) {
        throw ConfigError(std::string(CONFLICTING_MACAROON_SECRET_KEY_OPTS_ERROR));
      }
      raw_macaroon_secret = trim_whitespace(
          read_file(mskp_node, {"macaroon_secret_key_path"}));
    }
  }

  if (!raw_macaroon_secret.has_value() || raw_macaroon_secret->empty()) {
    raw_macaroon_secret = registration_shared_secret;
  }

  macaroon_secret_key.clear();
  if (!raw_macaroon_secret.has_value() || raw_macaroon_secret->empty()) {
    // Производим ключ детерминированно из SHA-256 32-байтного seed ключа подписи.
    log->warning("Config is missing macaroon_secret_key");
    if (signing_key.empty()) {
      throw ConfigError("Cannot derive macaroon_secret_key without a signing key");
    }
    const auto digest = pcp::util::sha256_bytes(
        signing_key[0].seed.data(), signing_key[0].seed.size());
    macaroon_secret_key.assign(digest.begin(), digest.end());
  } else {
    macaroon_secret_key.assign(
        raw_macaroon_secret->begin(), raw_macaroon_secret->end());
  }

  // 8. Секрет HMAC для форм (form_secret / form_secret_path).
  std::optional<std::string> raw_form_secret;
  if (yaml_has_key(config, "form_secret") && !yaml_is_null(config["form_secret"])) {
    const YAML::Node fs_node = config["form_secret"];
    if (!yaml_is_string(fs_node)) {
      throw ConfigError("Config option must be a string", {"form_secret"});
    }
    const std::string val = fs_node.Scalar();
    if (!val.empty() && !allow_secrets_in_config) {
      throw ConfigError(
          "Config options that expect an in-line secret as value are disabled",
          {"form_secret"});
    }
    raw_form_secret = val;
  }

  if (yaml_has_key(config, "form_secret_path") &&
      !yaml_is_null(config["form_secret_path"])) {
    const YAML::Node fsp_node = config["form_secret_path"];
    if (!fsp_node.IsScalar() || !fsp_node.Scalar().empty()) {
      if (raw_form_secret.has_value() && !raw_form_secret->empty()) {
        throw ConfigError(std::string(CONFLICTING_FORM_SECRET_OPTS_ERROR));
      }
      form_secret = trim_whitespace(read_file(fsp_node, {"form_secret_path"}));
    } else {
      form_secret = raw_form_secret;
    }
  } else {
    form_secret = raw_form_secret;
  }
}

std::string KeyConfig::generate_config_section(
    const std::string& data_dir_path,
    const std::string& server_name) const {
  GenerateConfigOptions opts;
  opts.config_dir_path = data_dir_path;
  opts.data_dir_path = data_dir_path;
  opts.server_name = server_name;
  opts.generate_secrets = false;
  return generate_config_section_with_options(opts);
}

std::string KeyConfig::generate_config_section_with_options(
    const GenerateConfigOptions& opts) const {
  const std::string base_key_name =
      opts.config_dir_path.empty()
          ? opts.server_name
          : (std::filesystem::path(opts.config_dir_path) / opts.server_name).string();

  std::ostringstream oss;
  if (opts.generate_secrets) {
    oss << "macaroon_secret_key: \""
        << pcp::util::random_string_with_symbols(50) << "\"\n";
    oss << "form_secret: \""
        << pcp::util::random_string_with_symbols(50) << "\"\n";
  }
  oss << "signing_key_path: \"" << base_key_name << ".signing.key\"\n"
      << "trusted_key_servers:\n"
      << "  - server_name: \"matrix.org\"\n";
  return oss.str();
}

std::vector<SigningKey> KeyConfig::read_signing_keys(
    const std::string& signing_key_path_in,
    const std::string& name) const {
  const std::string content = read_file(signing_key_path_in, name);
  try {
    const auto lines = split_lines_non_empty(content);
    auto loaded = parse_signing_keys(lines);
    if (loaded.empty()) {
      throw ConfigError("No signing keys in file " + signing_key_path_in);
    }
    return loaded;
  } catch (const ConfigError& e) {
    throw ConfigError("Error reading " + name + ": " + e.msg);
  } catch (const std::exception& e) {
    throw ConfigError("Error reading " + name + ": " + e.what());
  }
}

std::map<std::string, VerifyKeyWithExpiry> KeyConfig::read_old_signing_keys(
    const YAML::Node& old_signing_keys_node) const {
  std::map<std::string, VerifyKeyWithExpiry> keys;
  if (!old_signing_keys_node.IsDefined() || yaml_is_null(old_signing_keys_node)) {
    return keys;
  }
  if (!old_signing_keys_node.IsMap()) {
    throw ConfigError("'old_signing_keys' must be a mapping", {"old_signing_keys"});
  }

  for (const auto& kv : old_signing_keys_node) {
    if (!kv.first.IsScalar()) {
      throw ConfigError(
          "Key IDs in 'old_signing_keys' must be strings",
          {"old_signing_keys"});
    }
    const std::string key_id = kv.first.Scalar();
    if (!is_signing_algorithm_supported(key_id)) {
      throw ConfigError(
          "Unsupported signing algorithm for old key: '" + key_id + "'");
    }

    const YAML::Node& key_data = kv.second;
    if (!key_data.IsMap()) {
      throw ConfigError(
          "Old signing key entry must be a mapping",
          {"old_signing_keys", key_id});
    }
    if (!yaml_has_key(key_data, "key") || !yaml_is_string(key_data["key"])) {
      throw ConfigError(
          "Missing or invalid 'key' in old_signing_keys",
          {"old_signing_keys", key_id, "key"});
    }
    if (!yaml_has_key(key_data, "expired_ts") || !yaml_is_int(key_data["expired_ts"])) {
      throw ConfigError(
          "Missing or invalid 'expired_ts' in old_signing_keys",
          {"old_signing_keys", key_id, "expired_ts"});
    }

    const std::string key_base64 = key_data["key"].Scalar();
    const std::int64_t expired_ts = yaml_get_int(
        key_data, "expired_ts", 0, {"old_signing_keys", key_id});

    try {
      const std::vector<std::uint8_t> key_bytes =
          pcp::util::b64decode_unpadded(key_base64);
      const VerifyKey vk = decode_verify_key_bytes(
          key_id,
          std::span<const std::uint8_t>(key_bytes.data(), key_bytes.size()));

      VerifyKeyWithExpiry vk_exp;
      vk_exp.alg = vk.alg;
      vk_exp.version = vk.version;
      vk_exp.key_bytes = vk.key_bytes;
      vk_exp.expired = expired_ts;
      keys.emplace(key_id, std::move(vk_exp));
    } catch (const std::exception& e) {
      throw ConfigError(
          "Error reading old_signing_keys entry '" + key_id + "': " + e.what(),
          {"old_signing_keys", key_id});
    }
  }

  return keys;
}

void KeyConfig::generate_files(const YAML::Node& config,
                               const std::string& config_dir_path) {
  if (yaml_has_key(config, "signing_key") && !yaml_is_null(config["signing_key"])) {
    return;
  }

  const std::string target_path =
      resolve_signing_key_path(config, config_dir_path, root_);

  if (!path_exists(target_path)) {
    std::cout << "Generating signing key file " << target_path << '\n';
    const std::string key_id = "a_" + pcp::util::random_string(4);
    const SigningKey key = generate_signing_key(key_id);
    write_signing_keys_file(target_path, {key}, 0640);
  } else {
    const std::string content = read_file(target_path, "signing_key");
    const std::size_t nl = content.find('\n');
    std::string_view first_line =
        (nl == std::string::npos) ? std::string_view(content)
                                  : std::string_view(content).substr(0, nl);
    if (!first_line.empty() && first_line.back() == '\r') {
      first_line.remove_suffix(1);
    }
    const auto tokens = split_whitespace(first_line);
    if (tokens.size() == 1) {
      // Миграция ключей старого формата (один сырой Base64 seed на первой строке).
      const std::string key_id = "a_" + pcp::util::random_string(4);
      const SigningKey key =
          decode_signing_key_base64(NACL_ED25519, key_id, tokens[0]);
      write_signing_keys_file(target_path, {key}, 0640);
    }
  }
}

std::string KeyConfig::macaroon_secret_key_string() const {
  return std::string(
      reinterpret_cast<const char*>(macaroon_secret_key.data()),
      macaroon_secret_key.size());
}

}  // namespace pcp::config
