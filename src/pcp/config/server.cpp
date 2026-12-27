#include "pcp/config/server.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/stringutils.hpp"

#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include <algorithm>
#include <charconv>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::config {

namespace {

struct BioDeleter {
  void operator()(BIO* b) const noexcept { BIO_free(b); }
};

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* p) const noexcept { EVP_PKEY_free(p); }
};

std::string ascii_lower(std::string_view input) {
  std::string out(input);
  for (char& ch : out) {
    if (ch >= 'A' && ch <= 'Z') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
  }
  return out;
}

std::string_view trim_ws(std::string_view s) noexcept {
  while (!s.empty() &&
         (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() &&
         (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

// Проверяет корректность имени схемы URL согласно RFC 3986: ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ).
bool is_valid_url_scheme_chars(std::string_view s) noexcept {
  if (s.empty()) {
    return false;
  }
  const auto is_alpha = [](char c) noexcept {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
  };
  if (!is_alpha(s.front())) {
    return false;
  }
  for (std::size_t i = 1; i < s.size(); ++i) {
    const char c = s[i];
    if (!is_alpha(c) && !(c >= '0' && c <= '9') && c != '+' && c != '-' && c != '.') {
      return false;
    }
  }
  return true;
}

struct ParsedUrlSplit {
  std::string scheme;
  std::string netloc;
  std::string path;
  std::string query;
  std::string fragment;
};

// Разбирает URL аналогично urllib.parse.urlsplit и проверяет валидность IPv6-скобок и порта.
ParsedUrlSplit parse_urlsplit(std::string_view url) {
  ParsedUrlSplit res;
  std::string_view rest = url;

  if (const std::size_t colon = rest.find(':'); colon != std::string_view::npos) {
    const std::string_view maybe_scheme = rest.substr(0, colon);
    if (is_valid_url_scheme_chars(maybe_scheme)) {
      res.scheme = ascii_lower(maybe_scheme);
      rest.remove_prefix(colon + 1);
    }
  }

  if (const std::size_t hash = rest.find('#'); hash != std::string_view::npos) {
    res.fragment = std::string(rest.substr(hash + 1));
    rest = rest.substr(0, hash);
  }

  if (const std::size_t qmark = rest.find('?'); qmark != std::string_view::npos) {
    res.query = std::string(rest.substr(qmark + 1));
    rest = rest.substr(0, qmark);
  }

  if (rest.starts_with("//")) {
    rest.remove_prefix(2);
    const std::size_t slash = rest.find('/');
    const std::string_view authority =
        (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    res.netloc = std::string(authority);
    res.path = (slash == std::string_view::npos) ? std::string{} : std::string(rest.substr(slash));

    // Проверяем корректность IPv6-скобок и порта в netloc (как в urllib.parse.urlsplit).
    std::string_view hostport = authority;
    if (const std::size_t at = hostport.rfind('@'); at != std::string_view::npos) {
      hostport.remove_prefix(at + 1);
    }
    const bool has_open = hostport.find('[') != std::string_view::npos;
    const bool has_close = hostport.find(']') != std::string_view::npos;
    if (has_open || has_close) {
      if (!hostport.starts_with('[') || !has_close) {
        throw std::invalid_argument("Invalid IPv6 URL");
      }
      const std::size_t close_pos = hostport.find(']');
      if (hostport.find('[', 1) != std::string_view::npos ||
          hostport.find(']', close_pos + 1) != std::string_view::npos) {
        throw std::invalid_argument("Invalid IPv6 URL");
      }
      const std::string_view after = hostport.substr(close_pos + 1);
      if (!after.empty()) {
        if (!after.starts_with(':')) {
          throw std::invalid_argument("Invalid IPv6 URL");
        }
        const std::string_view port_str = after.substr(1);
        if (!port_str.empty()) {
          int port_val = 0;
          const auto parsed =
              std::from_chars(port_str.data(), port_str.data() + port_str.size(), port_val);
          if (parsed.ec != std::errc{} ||
              parsed.ptr != port_str.data() + port_str.size() ||
              port_val < 0 || port_val > 65535) {
            throw std::invalid_argument("Port out of range 0-65535");
          }
        }
      }
    } else if (const std::size_t port_colon = hostport.rfind(':');
               port_colon != std::string_view::npos) {
      const std::string_view port_str = hostport.substr(port_colon + 1);
      if (!port_str.empty()) {
        int port_val = 0;
        const auto parsed =
            std::from_chars(port_str.data(), port_str.data() + port_str.size(), port_val);
        if (parsed.ec != std::errc{} ||
            parsed.ptr != port_str.data() + port_str.size() ||
            port_val < 0 || port_val > 65535) {
          throw std::invalid_argument("Port out of range 0-65535");
        }
      }
    }
  } else {
    res.path = std::string(rest);
  }

  return res;
}

// Добавляет отступ в начало каждой непустой строки текста (аналог textwrap.indent).
std::string indent_lines(std::string_view text, std::string_view prefix) {
  std::string out;
  out.reserve(text.size() + prefix.size() * 8);
  std::size_t pos = 0;
  while (pos < text.size()) {
    const std::size_t nl = text.find('\n', pos);
    const std::string_view line =
        (nl == std::string_view::npos) ? text.substr(pos) : text.substr(pos, nl - pos);
    if (!line.empty()) {
      out.append(prefix);
      out.append(line);
    }
    if (nl == std::string_view::npos) {
      break;
    }
    out.push_back('\n');
    pos = nl + 1;
  }
  return out;
}

// Строго извлекает целое число из YAML-узла (поддерживая восьмеричные литералы прав доступа).
std::optional<std::int64_t> parse_socket_mode_node(const YAML::Node& node) noexcept {
  if (!node.IsDefined() || !node.IsScalar() || yaml_is_null(node) || yaml_is_bool(node)) {
    return std::nullopt;
  }
  const std::string& tag = node.Tag();
  if (tag == "!" || tag == "tag:yaml.org,2002:str") {
    return std::nullopt;
  }
  const std::string& raw = node.Scalar();
  if (raw.empty()) {
    return std::nullopt;
  }
  std::string_view sv(raw);
  int base = 10;
  if (sv.size() > 2 && sv[0] == '0' && (sv[1] == 'o' || sv[1] == 'O')) {
    base = 8;
    sv.remove_prefix(2);
  } else if (sv.size() > 2 && sv[0] == '0' && (sv[1] == 'x' || sv[1] == 'X')) {
    base = 16;
    sv.remove_prefix(2);
  } else if (sv.size() > 1 && sv[0] == '0') {
    // Поддержка YAML 1.1 восьмеричных прав доступа вида 0666 / 0660.
    bool all_octal = true;
    for (const char ch : sv) {
      if (ch < '0' || ch > '7') {
        all_octal = false;
        break;
      }
    }
    if (all_octal) {
      base = 8;
    }
  }
  std::int64_t val = 0;
  const auto res = std::from_chars(sv.data(), sv.data() + sv.size(), val, base);
  if (res.ec != std::errc{} || res.ptr != sv.data() + sv.size()) {
    return std::nullopt;
  }
  return val;
}

// Строго разбирает знаковое целое из YAML-узла (без неявного преобразования bool/string/float).
std::optional<std::int64_t> try_get_strict_int(const YAML::Node& node) noexcept {
  if (!yaml_is_int(node)) {
    return std::nullopt;
  }
  const pcp::Json j = yaml_to_json(node);
  if (j.is_number_integer()) {
    return j.get<std::int64_t>();
  }
  if (j.is_number_unsigned()) {
    const auto u = j.get<std::uint64_t>();
    if (u <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return static_cast<std::int64_t>(u);
    }
  }
  return std::nullopt;
}

// Читает и проверяет закрытый SSH-ключ для manhole (PEM через OpenSSL или OpenSSH-ключ).
std::string load_manhole_private_key(const std::string& key_path) {
  std::string content;
  try {
    content = read_file(key_path, {"manhole_settings", "ssh_priv_key_path"});
  } catch (const std::exception& e) {
    throw ConfigError(
        "Failed to read manhole private key file " + key_path,
        {},
        e);
  }

  const std::string_view trimmed = trim_ws(content);
  if (trimmed.empty()) {
    throw ConfigError("Failed to read manhole private key file " + key_path);
  }

  // Пытаемся разобрать PEM-ключ через OpenSSL EVP.
  if (content.size() <= static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    std::unique_ptr<BIO, BioDeleter> bio(
        BIO_new_mem_buf(content.data(), static_cast<int>(content.size())));
    if (bio) {
      std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
          PEM_read_bio_PrivateKey(bio.get(), nullptr, nullptr, nullptr));
      if (pkey) {
        return content;
      }
    }
  }

  // Допускаем формат OpenSSH Private Key (RFC / openssh-key-v1).
  if (trimmed.find("-----BEGIN OPENSSH PRIVATE KEY-----") != std::string_view::npos &&
      trimmed.find("-----END OPENSSH PRIVATE KEY-----") != std::string_view::npos) {
    return content;
  }

  throw ConfigError("Failed to read manhole private key file " + key_path);
}

// Читает и проверяет открытый SSH-ключ для manhole (OpenSSH-строка или PEM PUBKEY).
std::string load_manhole_public_key(const std::string& key_path) {
  std::string content;
  try {
    content = read_file(key_path, {"manhole_settings", "ssh_pub_key_path"});
  } catch (const std::exception& e) {
    throw ConfigError(
        "Failed to read manhole public key file " + key_path,
        {},
        e);
  }

  const std::string_view trimmed = trim_ws(content);
  if (trimmed.empty()) {
    throw ConfigError("Failed to read manhole public key file " + key_path);
  }

  // Пытаемся разобрать PEM-публичный ключ через OpenSSL.
  if (content.size() <= static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    std::unique_ptr<BIO, BioDeleter> bio(
        BIO_new_mem_buf(content.data(), static_cast<int>(content.size())));
    if (bio) {
      std::unique_ptr<EVP_PKEY, EvpPkeyDeleter> pkey(
          PEM_read_bio_PUBKEY(bio.get(), nullptr, nullptr, nullptr));
      if (pkey) {
        return content;
      }
    }
  }

  // Допускаем строку формата OpenSSH authorized_keys: "<key_type> <base64> [comment]".
  std::istringstream iss{std::string(trimmed)};
  std::string key_type;
  std::string key_b64;
  if (iss >> key_type >> key_b64) {
    const bool known_prefix =
        key_type.starts_with("ssh-") ||
        key_type.starts_with("ecdsa-") ||
        key_type.starts_with("sk-");
    if (known_prefix) {
      try {
        const auto decoded = pcp::util::b64decode_unpadded(key_b64);
        if (!decoded.empty()) {
          return content;
        }
      } catch (const std::exception&) {
        // Ошибка декодирования обработается ниже как ConfigError.
      }
    }
  }

  throw ConfigError("Failed to read manhole public key file " + key_path);
}

// Извлекает прокси из переменных окружения по правилам urllib.request.getproxies_environment().
std::map<std::string, std::string> read_proxies_from_process_env() {
  std::map<std::string, std::string> proxies;
  const bool in_cgi = (std::getenv("REQUEST_METHOD") != nullptr);

  auto apply_env = [&](const char* lower_name,
                       const char* upper_name,
                       const std::string& key,
                       bool skip_upper_in_cgi) {
    if (const char* v = std::getenv(lower_name); v != nullptr && v[0] != '\0') {
      proxies[key] = v;
      return;
    }
    if (skip_upper_in_cgi && in_cgi) {
      return;
    }
    if (const char* v = std::getenv(upper_name); v != nullptr && v[0] != '\0') {
      proxies[key] = v;
    }
  };

  apply_env("http_proxy", "HTTP_PROXY", "http", true);
  apply_env("https_proxy", "HTTPS_PROXY", "https", false);
  apply_env("no_proxy", "NO_PROXY", "no", false);
  return proxies;
}

std::vector<std::string> split_comma_list(std::string_view input) {
  std::vector<std::string> out;
  std::size_t start = 0;
  while (true) {
    const std::size_t comma = input.find(',', start);
    if (comma == std::string_view::npos) {
      out.emplace_back(input.substr(start));
      break;
    }
    out.emplace_back(input.substr(start, comma - start));
    start = comma + 1;
  }
  return out;
}

ProxyConfig parse_proxy_config_with_proxies(
    const YAML::Node& config,
    const std::map<std::string, std::string>& proxies_from_env) {
  ProxyConfig result;

  if (yaml_has_key(config, "http_proxy")) {
    const YAML::Node node = config["http_proxy"];
    if (!yaml_is_null(node)) {
      if (!yaml_is_string(node)) {
        throw ConfigError("'http_proxy' must be a string", {"http_proxy"});
      }
      result.http_proxy = node.Scalar();
    }
  } else if (auto it = proxies_from_env.find("http"); it != proxies_from_env.end()) {
    result.http_proxy = it->second;
  }

  if (yaml_has_key(config, "https_proxy")) {
    const YAML::Node node = config["https_proxy"];
    if (!yaml_is_null(node)) {
      if (!yaml_is_string(node)) {
        throw ConfigError("'https_proxy' must be a string", {"https_proxy"});
      }
      result.https_proxy = node.Scalar();
    }
  } else if (auto it = proxies_from_env.find("https"); it != proxies_from_env.end()) {
    result.https_proxy = it->second;
  }

  bool has_config_no_proxy = false;
  if (yaml_has_key(config, "no_proxy_hosts")) {
    const YAML::Node node = config["no_proxy_hosts"];
    if (!yaml_is_null(node)) {
      has_config_no_proxy = true;
      if (!is_str_list(node, /*allow_empty=*/true)) {
        throw ConfigError(
            "'no_proxy_hosts' must be a list of strings",
            {"no_proxy_hosts"});
      }
      std::vector<std::string> hosts;
      hosts.reserve(node.size());
      for (const auto& elem : node) {
        hosts.push_back(elem.Scalar());
      }
      result.no_proxy_hosts = std::move(hosts);
    }
  }

  if (!has_config_no_proxy) {
    if (auto it = proxies_from_env.find("no"); it != proxies_from_env.end()) {
      result.no_proxy_hosts = split_comma_list(it->second);
    }
  }

  return result;
}

}  // namespace

// ============================================================================
// Хелперы валидации и разбора
// ============================================================================

bool is_known_listener_type(std::string_view listener_type) noexcept {
  return std::find(KNOWN_LISTENER_TYPES.begin(), KNOWN_LISTENER_TYPES.end(), listener_type) !=
         KNOWN_LISTENER_TYPES.end();
}

bool is_known_resource(std::string_view resource_name) noexcept {
  return std::find(KNOWN_RESOURCES.begin(), KNOWN_RESOURCES.end(), resource_name) !=
         KNOWN_RESOURCES.end();
}

bool is_str_list(const YAML::Node& val, bool allow_empty) {
  if (!val.IsDefined() || !val.IsSequence()) {
    return false;
  }
  if (val.size() == 0) {
    return allow_empty;
  }
  for (const auto& elem : val) {
    if (!yaml_is_string(elem)) {
      return false;
    }
  }
  return true;
}

bool is_str_list(const pcp::Json& val, bool allow_empty) noexcept {
  if (!val.is_array()) {
    return false;
  }
  if (val.empty()) {
    return allow_empty;
  }
  for (const auto& elem : val) {
    if (!elem.is_string()) {
      return false;
    }
  }
  return true;
}

// ============================================================================
// HttpResourceConfig, TCPListenerConfig, ListenerConfig, LimitRemoteRoomsConfig, ProxyConfig
// ============================================================================

void HttpResourceConfig::validate() const {
  for (const auto& name : names) {
    if (!is_known_resource(name)) {
      throw std::invalid_argument("Unknown listener resource: " + name);
    }
  }
}

HttpResourceConfig HttpResourceConfig::from_yaml(const YAML::Node& node) {
  if (!node.IsDefined() || !node.IsMap()) {
    throw ConfigError("Listener resource entry must be a dictionary");
  }

  for (const auto& kv : node) {
    if (!kv.first.IsScalar()) {
      throw ConfigError("Listener resource keys must be strings");
    }
    const std::string& key = kv.first.Scalar();
    if (key != "names" && key != "compress") {
      throw ConfigError("Unknown listener resource option: '" + key + "'");
    }
  }

  HttpResourceConfig cfg;
  if (yaml_has_key(node, "names")) {
    const YAML::Node names_node = node["names"];
    if (!yaml_is_null(names_node)) {
      if (!names_node.IsSequence()) {
        throw ConfigError("Listener resource 'names' must be a list");
      }
      cfg.names.reserve(names_node.size());
      for (const auto& elem : names_node) {
        if (!yaml_is_string(elem)) {
          throw ConfigError("Unknown listener resource");
        }
        const std::string& res_name = elem.Scalar();
        if (!is_known_resource(res_name)) {
          throw ConfigError("Unknown listener resource");
        }
        cfg.names.push_back(res_name);
      }
    }
  }

  if (yaml_has_key(node, "compress")) {
    const YAML::Node compress_node = node["compress"];
    if (!yaml_is_null(compress_node)) {
      cfg.compress = yaml_get_bool(node, "compress", false);
    }
  }

  return cfg;
}

std::string TCPListenerConfig::get_site_tag() const {
  if (http_options.has_value() && http_options->tag.has_value()) {
    return *http_options->tag;
  }
  return std::to_string(port);
}

bool listener_is_tls(const ListenerConfig& listener) noexcept {
  return std::visit([](const auto& l) noexcept { return l.is_tls(); }, listener);
}

std::string listener_get_site_tag(const ListenerConfig& listener) {
  return std::visit([](const auto& l) { return l.get_site_tag(); }, listener);
}

const std::string& listener_type(const ListenerConfig& listener) noexcept {
  return std::visit(
      [](const auto& l) noexcept -> const std::string& { return l.type; },
      listener);
}

const std::optional<HttpListenerConfig>& listener_http_options(
    const ListenerConfig& listener) noexcept {
  return std::visit(
      [](const auto& l) noexcept -> const std::optional<HttpListenerConfig>& {
        return l.http_options;
      },
      listener);
}

LimitRemoteRoomsConfig LimitRemoteRoomsConfig::from_yaml(
    const YAML::Node& node,
    const std::vector<std::string>& config_path) {
  LimitRemoteRoomsConfig cfg;
  if (!node.IsDefined() || yaml_is_null(node)) {
    return cfg;
  }
  if (!node.IsMap()) {
    throw ConfigError("Expected a dictionary", config_path);
  }

  for (const auto& kv : node) {
    if (!kv.first.IsScalar()) {
      throw ConfigError("Mapping keys must be strings", config_path);
    }
    const std::string& key = kv.first.Scalar();
    if (key != "enabled" && key != "complexity" &&
        key != "complexity_error" && key != "admins_can_join") {
      throw ConfigError("Unknown option '" + key + "' in limit_remote_rooms", config_path);
    }
  }

  if (yaml_has_key(node, "enabled")) {
    cfg.enabled = yaml_get_bool(node, "enabled", false, config_path);
  }
  if (yaml_has_key(node, "complexity")) {
    const YAML::Node comp_node = node["complexity"];
    if (!yaml_is_null(comp_node)) {
      if (!yaml_is_int(comp_node) && !yaml_is_float(comp_node)) {
        auto err_path = config_path;
        err_path.emplace_back("complexity");
        throw ConfigError("'complexity' must be a number", err_path);
      }
      cfg.complexity = yaml_get_double(node, "complexity", 1.0, config_path);
    }
  }
  if (yaml_has_key(node, "complexity_error")) {
    const YAML::Node err_node = node["complexity_error"];
    if (!yaml_is_null(err_node)) {
      if (!yaml_is_string(err_node)) {
        auto err_path = config_path;
        err_path.emplace_back("complexity_error");
        throw ConfigError("'complexity_error' must be a string", err_path);
      }
      cfg.complexity_error = err_node.Scalar();
    }
  }
  if (yaml_has_key(node, "admins_can_join")) {
    cfg.admins_can_join = yaml_get_bool(node, "admins_can_join", false, config_path);
  }

  return cfg;
}

pcp::Json ProxyConfigDictionary::to_json() const {
  return pcp::Json{
      {"http", http.has_value() ? pcp::Json(*http) : pcp::Json(nullptr)},
      {"https", https.has_value() ? pcp::Json(*https) : pcp::Json(nullptr)},
      {"no", no},
  };
}

ProxyConfigDictionary ProxyConfig::get_proxies_dictionary() const {
  ProxyConfigDictionary dict;
  dict.http = http_proxy;
  dict.https = https_proxy;
  if (no_proxy_hosts.has_value() && !no_proxy_hosts->empty()) {
    std::string joined;
    for (std::size_t i = 0; i < no_proxy_hosts->size(); ++i) {
      if (i > 0) {
        joined.push_back(',');
      }
      joined.append((*no_proxy_hosts)[i]);
    }
    dict.no = std::move(joined);
  }
  return dict;
}

ProxyConfig parse_proxy_config(const YAML::Node& config) {
  return parse_proxy_config_with_proxies(config, read_proxies_from_process_env());
}

ProxyConfig parse_proxy_config(
    const YAML::Node& config,
    const std::map<std::string, std::string>& env_override) {
  std::map<std::string, std::string> proxies;
  const bool in_cgi = env_override.contains("REQUEST_METHOD");

  auto apply_map = [&](std::string_view lower_name,
                       std::string_view upper_name,
                       const std::string& key,
                       bool skip_upper_in_cgi) {
    if (auto it = env_override.find(std::string(lower_name));
        it != env_override.end() && !it->second.empty()) {
      proxies[key] = it->second;
      return;
    }
    if (skip_upper_in_cgi && in_cgi) {
      return;
    }
    if (auto it = env_override.find(std::string(upper_name));
        it != env_override.end() && !it->second.empty()) {
      proxies[key] = it->second;
    }
  };

  apply_map("http_proxy", "HTTP_PROXY", "http", true);
  apply_map("https_proxy", "HTTPS_PROXY", "https", false);
  apply_map("no_proxy", "NO_PROXY", "no", false);

  return parse_proxy_config_with_proxies(config, proxies);
}

// ============================================================================
// is_threepid_reserved, read_gc_thresholds, parse_listener_def, схема manhole
// ============================================================================

bool is_threepid_reserved(
    const std::vector<pcp::Json>& reserved_threepids,
    const pcp::Json& threepid) {
  if (!threepid.is_object() ||
      !threepid.contains("medium") || !threepid.contains("address")) {
    return false;
  }
  const auto& target_medium = threepid["medium"];
  const auto& target_address = threepid["address"];
  for (const auto& tp : reserved_threepids) {
    if (tp.is_object() &&
        tp.contains("medium") && tp.contains("address") &&
        target_medium == tp["medium"] &&
        target_address == tp["address"]) {
      return true;
    }
  }
  return false;
}

bool is_threepid_reserved(
    const std::vector<ReservedThreepid>& reserved_threepids,
    std::string_view medium,
    std::string_view address) noexcept {
  for (const auto& tp : reserved_threepids) {
    if (tp.medium == medium && tp.address == address) {
      return true;
    }
  }
  return false;
}

bool is_threepid_reserved(
    const std::vector<ReservedThreepid>& reserved_threepids,
    const ReservedThreepid& threepid) noexcept {
  return is_threepid_reserved(reserved_threepids, threepid.medium, threepid.address);
}

std::optional<std::tuple<int, int, int>> read_gc_thresholds(
    const YAML::Node& thresholds) {
  if (!thresholds.IsDefined() || yaml_is_null(thresholds)) {
    return std::nullopt;
  }
  if (!thresholds.IsSequence() || thresholds.size() != 3) {
    throw ConfigError(
        "Value of `gc_threshold` must be a list of three integers if set");
  }
  std::array<int, 3> parsed{};
  for (std::size_t i = 0; i < 3; ++i) {
    const auto val = try_get_strict_int(thresholds[i]);
    if (!val.has_value() ||
        *val < std::numeric_limits<int>::min() ||
        *val > std::numeric_limits<int>::max()) {
      throw ConfigError(
          "Value of `gc_threshold` must be a list of three integers if set");
    }
    parsed[i] = static_cast<int>(*val);
  }
  return std::make_tuple(parsed[0], parsed[1], parsed[2]);
}

ListenerConfig parse_listener_def(std::size_t num, const YAML::Node& listener) {
  const std::vector<std::string> listener_path = {"listeners", std::to_string(num)};
  if (!listener.IsDefined() || !listener.IsMap()) {
    throw ConfigError("Expected a dictionary", listener_path);
  }

  if (!yaml_has_key(listener, "type")) {
    throw ConfigError(
        "Missing required 'type' option",
        {"listeners", std::to_string(num), "type"});
  }
  const YAML::Node type_node = listener["type"];
  if (!yaml_is_string(type_node)) {
    throw ConfigError(
        "'type' must be a string",
        {"listeners", std::to_string(num), "type"});
  }
  const std::string listener_type_str = type_node.Scalar();

  // Сообщаем понятную ошибку, если настроена удалённая прямая TCP-репликация.
  if (listener_type_str == "replication") {
    throw ConfigError(
        std::string(DIRECT_TCP_ERROR),
        {"listeners", std::to_string(num), "type"});
  }

  if (!is_known_listener_type(listener_type_str)) {
    throw ConfigError(
        "Unknown listener type '" + listener_type_str + "'",
        {"listeners", std::to_string(num), "type"});
  }

  std::optional<int> port;
  if (yaml_has_key(listener, "port")) {
    const YAML::Node port_node = listener["port"];
    if (!yaml_is_null(port_node)) {
      const auto p = try_get_strict_int(port_node);
      if (!p.has_value() ||
          *p < std::numeric_limits<int>::min() ||
          *p > std::numeric_limits<int>::max()) {
        throw ConfigError("Listener configuration is lacking a valid 'port' option");
      }
      port = static_cast<int>(*p);
    }
  }

  std::optional<std::string> socket_path;
  if (yaml_has_key(listener, "path")) {
    const YAML::Node path_node = listener["path"];
    if (!yaml_is_null(path_node)) {
      if (!yaml_is_string(path_node)) {
        throw ConfigError("Listener configuration is lacking a valid 'path' option");
      }
      socket_path = path_node.Scalar();
    }
  }

  const bool has_truthy_port = port.has_value() && *port != 0;
  const bool has_truthy_path = socket_path.has_value() && !socket_path->empty();

  if (has_truthy_port && has_truthy_path) {
    throw ConfigError(
        "Can not have both a UNIX socket and an IP/port declared for the same "
        "resource!");
  }
  if (!port.has_value() && !socket_path.has_value()) {
    throw ConfigError(
        "Must have either a UNIX socket or an IP/port declared for a given "
        "resource!");
  }

  const bool tls = yaml_get_bool(listener, "tls", false, listener_path);

  std::optional<HttpListenerConfig> http_config;
  if (listener_type_str == "http") {
    HttpListenerConfig hc;
    if (yaml_has_key(listener, "resources")) {
      const YAML::Node res_node = listener["resources"];
      if (!yaml_is_null(res_node)) {
        if (!res_node.IsSequence()) {
          throw ConfigError(
              "Expected a list",
              {"listeners", std::to_string(num), "resources"});
        }
        hc.resources.reserve(res_node.size());
        for (const auto& item : res_node) {
          hc.resources.push_back(HttpResourceConfig::from_yaml(item));
        }
      }
    }

    // Для UNIX-сокета x_forwarded по умолчанию true (клиентский IP приходит только через прокси).
    hc.x_forwarded = yaml_get_bool(
        listener,
        "x_forwarded",
        has_truthy_path,
        listener_path);

    if (yaml_has_key(listener, "additional_resources")) {
      const YAML::Node add_node = listener["additional_resources"];
      if (!yaml_is_null(add_node)) {
        if (!add_node.IsMap()) {
          throw ConfigError(
              "Expected a mapping",
              {"listeners", std::to_string(num), "additional_resources"});
        }
        for (const auto& kv : add_node) {
          if (!kv.first.IsScalar()) {
            throw ConfigError(
                "Mapping keys must be strings",
                {"listeners", std::to_string(num), "additional_resources"});
          }
          hc.additional_resources.emplace(kv.first.Scalar(), yaml_to_json(kv.second));
        }
      }
    }

    if (yaml_has_key(listener, "tag")) {
      const YAML::Node tag_node = listener["tag"];
      if (!yaml_is_null(tag_node)) {
        if (!yaml_is_string(tag_node)) {
          throw ConfigError("'tag' must be a string", {"listeners", std::to_string(num), "tag"});
        }
        hc.tag = tag_node.Scalar();
      }
    }

    if (yaml_has_key(listener, "request_id_header")) {
      const YAML::Node hdr_node = listener["request_id_header"];
      if (!yaml_is_null(hdr_node)) {
        if (!yaml_is_string(hdr_node)) {
          throw ConfigError(
              "'request_id_header' must be a string",
              {"listeners", std::to_string(num), "request_id_header"});
        }
        hc.request_id_header = hdr_node.Scalar();
      }
    }

    http_config = std::move(hc);
  }

  if (has_truthy_path) {
    int socket_mode = 0666;
    if (yaml_has_key(listener, "mode")) {
      const YAML::Node mode_node = listener["mode"];
      if (!yaml_is_null(mode_node)) {
        const auto parsed_mode = parse_socket_mode_node(mode_node);
        if (!parsed_mode.has_value() ||
            *parsed_mode < 0 ||
            *parsed_mode > std::numeric_limits<int>::max()) {
          throw ConfigError(
              "Invalid socket 'mode'",
              {"listeners", std::to_string(num), "mode"});
        }
        socket_mode = static_cast<int>(*parsed_mode);
      }
    }

    return UnixListenerConfig{
        *socket_path,
        socket_mode,
        listener_type_str,
        std::move(http_config),
    };
  }

  if (!port.has_value()) {
    throw ConfigError(
        "Must have either a UNIX socket or an IP/port declared for a given "
        "resource!");
  }

  std::vector<std::string> bind_addresses;
  if (yaml_has_key(listener, "bind_addresses")) {
    const YAML::Node addrs_node = listener["bind_addresses"];
    if (!yaml_is_null(addrs_node)) {
      bind_addresses = yaml_get_string_list(listener, "bind_addresses", {}, listener_path);
    }
  }

  if (yaml_has_key(listener, "bind_address")) {
    const auto bind_address = yaml_get_optional_string(listener, "bind_address", listener_path);
    if (bind_address.has_value() && !bind_address->empty()) {
      bind_addresses.push_back(*bind_address);
    }
  }

  if (bind_addresses.empty()) {
    if (listener_type_str == "metrics") {
      // Слушатель метрик не поддерживает IPv6 по умолчанию.
      bind_addresses.emplace_back("0.0.0.0");
    } else {
      for (const auto addr : DEFAULT_BIND_ADDRESSES) {
        bind_addresses.emplace_back(addr);
      }
    }
  }

  return TCPListenerConfig{
      *port,
      std::move(bind_addresses),
      listener_type_str,
      tls,
      std::move(http_config),
  };
}

const pcp::Json& manhole_settings_schema() {
  static const pcp::Json kSchema = pcp::Json{
      {"type", "object"},
      {"properties",
       {
           {"username", {{"type", "string"}}},
           {"password", {{"type", "string"}}},
           {"ssh_priv_key_path", {{"type", "string"}}},
           {"ssh_pub_key_path", {{"type", "string"}}},
       }},
  };
  return kSchema;
}

// ============================================================================
// ServerConfig
// ============================================================================

ServerConfig::ServerConfig(RootConfig* root_config)
    : Config(root_config),
      redaction_retention_period(parse_duration("7d")),
      user_ips_max_age(parse_duration("28d")) {}

void ServerConfig::reset() {
  server_name.clear();
  server_context.reset();
  pid_file.reset();
  soft_file_limit = 0;
  daemonize = false;
  print_pidfile = false;
  user_agent_suffix.reset();
  use_frozen_dicts = false;
  serve_server_wellknown = false;
  serve_client_wellknown = false;
  public_baseurl.clear();
  extra_well_known_client_content = pcp::Json::object();

  presence_enabled = true;
  track_presence = true;
  presence_include_offline_users_on_sync = false;
  presence_last_active_granularity = DEFAULT_LAST_ACTIVE_GRANULARITY;
  presence_sync_online_timeout = DEFAULT_SYNC_ONLINE_TIMEOUT;
  presence_idle_timeout = DEFAULT_IDLE_TIMER;
  presence_router_module.reset();
  presence_router_module_class.reset();
  presence_router_config = nullptr;

  require_auth_for_profile_requests = false;
  limit_profile_requests_to_users_who_share_rooms = false;
  include_profile_data_on_invite = true;
  include_profile_updates_in_sync = false;
  allow_public_rooms_without_auth = false;
  allow_public_rooms_over_federation = false;

  default_room_version = pcp::api::RoomVersions::V12;
  enable_search = true;
  filter_timeline_limit = 100;
  block_non_admin_invites = false;

  limit_usage_by_mau = false;
  max_mau_value = 0;
  mau_stats_only = false;
  mau_limits_reserved_threepids.clear();
  mau_trial_days = 0;
  mau_appservice_trial_days.clear();
  mau_limit_alerting = true;

  redaction_retention_period = parse_duration("7d");
  redaction_allowed_period.reset();
  forgotten_room_retention_period.reset();
  user_ips_max_age = parse_duration("28d");

  hs_disabled = false;
  hs_disabled_message.clear();
  admin_contact.reset();

  ip_range_blocklist.clear();
  ip_range_allowlist.clear();
  federation_ip_range_blocklist.clear();
  federation_ip_range_allowlist.reset();

  replication_torture_level.reset();
  require_membership_for_aliases = true;
  allow_per_room_profiles = true;
  max_avatar_size.reset();
  allowed_avatar_mimetypes.reset();

  listeners.clear();
  web_client_location.reset();
  gc_thresholds.reset();
  gc_seconds.reset();
  gc_min_interval.reset();
  limit_remote_rooms = LimitRemoteRoomsConfig{};
  manhole.reset();
  manhole_settings = ManholeConfig{};
  proxy_config = ProxyConfig{};

  cleanup_extremities_with_dummy_events = true;
  dummy_events_threshold = 10;
  enable_ephemeral_messages = false;
  request_token_inhibit_3pid_errors = true;
  next_link_domain_whitelist.reset();
  custom_template_directory.reset();
  use_account_validity_in_account_status = false;
  rooms_to_exclude_from_sync.clear();
  rooms_to_exclude_from_presence.clear();
  delete_stale_devices_after.reset();

  max_event_delay_duration = pcp::util::Duration::zero();
  max_delayed_events_per_user = 100;
  msc4140_enabled = false;

  max_upload_size = DEFAULT_MAX_UPLOAD_SIZE;
  forget_rooms_on_leave = false;
  enable_authenticated_media = true;
}

void ServerConfig::read_config(const YAML::Node& config,
                               const std::string& /*config_dir_path*/) {
  auto log = pcp::logging::get_logger("pcp.config.server");

  if (!config.IsDefined() || !config.IsMap()) {
    throw ConfigError("Configuration must be a YAML mapping");
  }

  // Обязательный параметр server_name.
  if (!yaml_has_key(config, "server_name")) {
    throw ConfigError(std::string(MISSING_SERVER_NAME), {"server_name"});
  }
  const YAML::Node server_name_node = config["server_name"];
  if (!yaml_is_string(server_name_node)) {
    throw ConfigError("server_name must be a string", {"server_name"});
  }
  server_name = server_name_node.Scalar();

  server_context = yaml_get_optional_string(config, "server_context");

  try {
    (void)pcp::util::parse_and_validate_server_name(server_name);
  } catch (const std::exception& e) {
    throw ConfigError(e.what());
  }

  if (const auto raw_pid = yaml_get_optional_string(config, "pid_file");
      raw_pid.has_value() && !raw_pid->empty()) {
    pid_file = abspath(*raw_pid);
  } else {
    pid_file.reset();
  }

  soft_file_limit = yaml_get_int(config, "soft_file_limit", 0);
  daemonize = yaml_get_bool(config, "daemonize", false);
  print_pidfile = yaml_get_bool(config, "print_pidfile", false);
  user_agent_suffix = yaml_get_optional_string(config, "user_agent_suffix");
  use_frozen_dicts = yaml_get_bool(config, "use_frozen_dicts", false);
  serve_server_wellknown = yaml_get_bool(config, "serve_server_wellknown", false);

  // Определяем public_baseurl и флаг выдачи client well-known.
  serve_client_wellknown = false;
  if (!yaml_has_key(config, "public_baseurl") || yaml_is_null(config["public_baseurl"])) {
    public_baseurl = "https://" + server_name + "/";
    log->info("Using default public_baseurl " + public_baseurl);
  } else {
    const YAML::Node pbu_node = config["public_baseurl"];
    if (!yaml_is_string(pbu_node)) {
      throw ConfigError("Must be a string", {"public_baseurl"});
    }
    serve_client_wellknown = true;
    public_baseurl = pbu_node.Scalar();
    if (!public_baseurl.empty() && public_baseurl.back() != '/') {
      public_baseurl.push_back('/');
    }
  }

  // Валидируем URL public_baseurl.
  ParsedUrlSplit splits;
  try {
    splits = parse_urlsplit(public_baseurl);
  } catch (const std::exception& e) {
    throw ConfigError(
        std::string("Unable to parse URL: ") + e.what(),
        {"public_baseurl"});
  }
  if (splits.scheme != "https" && splits.scheme != "http") {
    throw ConfigError(
        "Invalid scheme '" + splits.scheme + "': only https and http are supported");
  }
  if (!splits.query.empty() || !splits.fragment.empty()) {
    throw ConfigError(
        "public_baseurl cannot contain query parameters or a #-fragment");
  }

  if (root_ != nullptr) {
    root_->server_name = server_name;
    root_->public_baseurl = public_baseurl;
  }

  // Дополнительные поля для /.well-known/matrix/client.
  extra_well_known_client_content = pcp::Json::object();
  if (yaml_has_key(config, "extra_well_known_client_content") &&
      !yaml_is_null(config["extra_well_known_client_content"])) {
    const YAML::Node ewk_node = config["extra_well_known_client_content"];
    if (!ewk_node.IsMap()) {
      throw ConfigError(
          "extra_well_known_content must be a dictionary of key-value pairs");
    }
    extra_well_known_client_content = yaml_to_json(ewk_node);
  }
  if (extra_well_known_client_content.contains("m.homeserver")) {
    throw ConfigError(
        "m.homeserver is not supported in extra_well_known_content, "
        "use public_baseurl in base config instead.");
  }
  if (extra_well_known_client_content.contains("m.identity_server")) {
    throw ConfigError(
        "m.identity_server is not supported in extra_well_known_content, "
        "use default_identity_server in base config instead.");
  }

  // Настройки presence.
  YAML::Node presence_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "presence") && !yaml_is_null(config["presence"])) {
    const YAML::Node p_node = config["presence"];
    if (!p_node.IsMap()) {
      throw ConfigError("Expected a mapping", {"presence"});
    }
    presence_config = p_node;
  }

  auto eval_presence_enabled = [&](const YAML::Node& node) {
    if (yaml_is_bool(node)) {
      const bool b = yaml_to_json(node).get<bool>();
      presence_enabled = b;
      track_presence = b;
    } else if (yaml_is_string(node)) {
      const std::string& s = node.Scalar();
      presence_enabled = !s.empty();
      track_presence = presence_enabled && (s != "untracked");
    } else if (yaml_is_int(node)) {
      const auto n = try_get_strict_int(node).value_or(0);
      presence_enabled = (n != 0);
      track_presence = presence_enabled;
    } else {
      presence_enabled = !yaml_is_null(node);
      track_presence = presence_enabled;
    }
  };

  if (yaml_has_key(presence_config, "enabled") &&
      !yaml_is_null(presence_config["enabled"])) {
    eval_presence_enabled(presence_config["enabled"]);
  } else if (yaml_has_key(config, "use_presence") &&
             !yaml_is_null(config["use_presence"])) {
    eval_presence_enabled(config["use_presence"]);
  } else {
    presence_enabled = true;
    track_presence = true;
  }

  presence_include_offline_users_on_sync = yaml_get_bool(
      presence_config, "include_offline_users_on_sync", false, {"presence"});

  presence_last_active_granularity = yaml_get_duration(
      presence_config,
      "last_active_granularity",
      DEFAULT_LAST_ACTIVE_GRANULARITY,
      {"presence"});
  presence_sync_online_timeout = yaml_get_duration(
      presence_config,
      "sync_online_timeout",
      DEFAULT_SYNC_ONLINE_TIMEOUT,
      {"presence"});
  presence_idle_timeout = yaml_get_duration(
      presence_config,
      "idle_timeout",
      DEFAULT_IDLE_TIMER,
      {"presence"});

  if (presence_last_active_granularity <= 0) {
    throw ConfigError(
        "'presence.last_active_granularity' must be a positive duration");
  }
  if (presence_sync_online_timeout <= 0) {
    throw ConfigError(
        "'presence.sync_online_timeout' must be a positive duration");
  }
  if (presence_idle_timeout <= presence_last_active_granularity) {
    throw ConfigError(
        "'presence.idle_timeout' must be greater than "
        "'presence.last_active_granularity'");
  }

  // Устаревший способ настройки модуля presence_router.
  presence_router_module.reset();
  presence_router_module_class.reset();
  presence_router_config = nullptr;
  if (yaml_has_key(presence_config, "presence_router") &&
      !yaml_is_null(presence_config["presence_router"])) {
    try {
      auto loaded = pcp::util::load_module(
          yaml_to_json(presence_config["presence_router"]),
          {"presence", "presence_router"});
      presence_router_module_class = loaded.provider.name;
      presence_router_config = loaded.parsed_config;
      presence_router_module = std::move(loaded);
    } catch (const pcp::util::ConfigError& e) {
      throw ConfigError(e);
    }
  }

  // Настройки запросов профилей.
  require_auth_for_profile_requests =
      yaml_get_bool(config, "require_auth_for_profile_requests", false);
  limit_profile_requests_to_users_who_share_rooms =
      yaml_get_bool(config, "limit_profile_requests_to_users_who_share_rooms", false);

  if (limit_profile_requests_to_users_who_share_rooms &&
      !require_auth_for_profile_requests) {
    throw ConfigError(
        "'limit_profile_requests_to_users_who_share_rooms' can only be"
        " enforced on authenticated requests, so"
        " 'require_auth_for_profile_requests' must also be enabled.",
        {"limit_profile_requests_to_users_who_share_rooms"});
  }

  include_profile_data_on_invite =
      yaml_get_bool(config, "include_profile_data_on_invite", true);

  if (yaml_has_key(config, "restrict_public_rooms_to_local_users") &&
      (yaml_has_key(config, "allow_public_rooms_without_auth") ||
       yaml_has_key(config, "allow_public_rooms_over_federation"))) {
    throw ConfigError(
        "Can't use 'restrict_public_rooms_to_local_users' if"
        " 'allow_public_rooms_without_auth' and/or"
        " 'allow_public_rooms_over_federation' is set.");
  }

  include_profile_updates_in_sync =
      yaml_get_bool(config, "include_profile_updates_in_sync", false);

  if (yaml_get_bool(config, "restrict_public_rooms_to_local_users", false)) {
    allow_public_rooms_without_auth = false;
    allow_public_rooms_over_federation = false;
  } else {
    allow_public_rooms_without_auth =
        yaml_get_bool(config, "allow_public_rooms_without_auth", false);
    allow_public_rooms_over_federation =
        yaml_get_bool(config, "allow_public_rooms_over_federation", false);
  }

  // Версия комнаты по умолчанию.
  std::string default_room_version_str(DEFAULT_ROOM_VERSION);
  if (yaml_has_key(config, "default_room_version")) {
    const YAML::Node rv_node = config["default_room_version"];
    if (!rv_node.IsScalar() || yaml_is_null(rv_node)) {
      default_room_version_str = yaml_to_json(rv_node).dump();
    } else {
      default_room_version_str = rv_node.Scalar();
    }
  }

  const auto& known_rvs = pcp::api::known_room_versions();
  const auto resolved_rv = known_rvs.get(default_room_version_str);
  if (!resolved_rv.has_value()) {
    std::ostringstream known_list;
    known_list << '[';
    const auto keys = known_rvs.keys();
    for (std::size_t i = 0; i < keys.size(); ++i) {
      if (i > 0) {
        known_list << ", ";
      }
      known_list << '\'' << keys[i] << '\'';
    }
    known_list << ']';
    throw ConfigError(
        "Unknown default_room_version: " + default_room_version_str +
        ", known room versions: " + known_list.str());
  }
  default_room_version = *resolved_rv;

  enable_search = yaml_get_bool(config, "enable_search", true);
  filter_timeline_limit = yaml_get_int(config, "filter_timeline_limit", 100);
  block_non_admin_invites = yaml_get_bool(config, "block_non_admin_invites", false);

  // Параметры MAU.
  limit_usage_by_mau = yaml_get_bool(config, "limit_usage_by_mau", false);
  max_mau_value = 0;
  if (limit_usage_by_mau) {
    max_mau_value = yaml_get_int(config, "max_mau_value", 0);
  }
  mau_stats_only = yaml_get_bool(config, "mau_stats_only", false);

  mau_limits_reserved_threepids.clear();
  if (yaml_has_key(config, "mau_limit_reserved_threepids") &&
      !yaml_is_null(config["mau_limit_reserved_threepids"])) {
    const YAML::Node tp_node = config["mau_limit_reserved_threepids"];
    if (!tp_node.IsSequence()) {
      throw ConfigError(
          "'mau_limit_reserved_threepids' must be a list",
          {"mau_limit_reserved_threepids"});
    }
    for (const auto& elem : tp_node) {
      mau_limits_reserved_threepids.push_back(yaml_to_json(elem));
    }
  }

  mau_trial_days = yaml_get_int(config, "mau_trial_days", 0);

  mau_appservice_trial_days.clear();
  if (yaml_has_key(config, "mau_appservice_trial_days") &&
      !yaml_is_null(config["mau_appservice_trial_days"])) {
    const YAML::Node as_node = config["mau_appservice_trial_days"];
    if (!as_node.IsMap()) {
      throw ConfigError(
          "'mau_appservice_trial_days' must be a mapping",
          {"mau_appservice_trial_days"});
    }
    for (const auto& kv : as_node) {
      if (!kv.first.IsScalar()) {
        throw ConfigError(
            "Mapping keys must be strings",
            {"mau_appservice_trial_days"});
      }
      const auto days = try_get_strict_int(kv.second);
      if (!days.has_value()) {
        throw ConfigError(
            "Trial days must be an integer",
            {"mau_appservice_trial_days", kv.first.Scalar()});
      }
      mau_appservice_trial_days.emplace(kv.first.Scalar(), *days);
    }
  }
  mau_limit_alerting = yaml_get_bool(config, "mau_limit_alerting", true);

  // Срок хранения исходного содержимого отредактированных событий (по умолчанию "7d"; null отключает).
  if (!yaml_has_key(config, "redaction_retention_period")) {
    redaction_retention_period = parse_duration("7d");
  } else if (yaml_is_null(config["redaction_retention_period"])) {
    redaction_retention_period.reset();
  } else {
    redaction_retention_period = parse_duration(config["redaction_retention_period"]);
  }

  // Окно разрешённой редакции m.room.message.
  if (yaml_has_key(config, "redaction_allowed_period") &&
      !yaml_is_null(config["redaction_allowed_period"])) {
    redaction_allowed_period = parse_duration(config["redaction_allowed_period"]);
  } else {
    redaction_allowed_period.reset();
  }

  // Срок хранения забытых комнат до очистки из БД.
  if (yaml_has_key(config, "forgotten_room_retention_period") &&
      !yaml_is_null(config["forgotten_room_retention_period"])) {
    forgotten_room_retention_period =
        parse_duration(config["forgotten_room_retention_period"]);
  } else {
    forgotten_room_retention_period.reset();
  }

  // Срок хранения записей в таблице user_ips (по умолчанию "28d"; null отключает).
  if (!yaml_has_key(config, "user_ips_max_age")) {
    user_ips_max_age = parse_duration("28d");
  } else if (yaml_is_null(config["user_ips_max_age"])) {
    user_ips_max_age.reset();
  } else {
    user_ips_max_age = parse_duration(config["user_ips_max_age"]);
  }

  // Отключение домашнего сервера и контакт администратора.
  hs_disabled = yaml_get_bool(config, "hs_disabled", false);
  hs_disabled_message = yaml_get_string(config, "hs_disabled_message", "");
  admin_contact = yaml_get_optional_string(config, "admin_contact");

  // Чёрные и белые списки IP-диапазонов (всегда блокируем 0.0.0.0 и ::).
  const std::vector<std::string> always_blocked = {"0.0.0.0", "::"};
  if (yaml_has_key(config, "ip_range_blacklist")) {
    ip_range_blocklist = parse_and_validate_ip_set(
        config["ip_range_blacklist"],
        always_blocked,
        {"ip_range_blacklist"});
  } else {
    ip_range_blocklist = parse_and_validate_ip_set(
        std::span<const std::string_view>(DEFAULT_IP_RANGE_BLOCKLIST),
        always_blocked,
        {"ip_range_blacklist"});
  }

  if (yaml_has_key(config, "ip_range_whitelist")) {
    ip_range_allowlist = parse_and_validate_ip_set(
        config["ip_range_whitelist"],
        {},
        {"ip_range_whitelist"});
  } else {
    ip_range_allowlist.clear();
  }

  if (yaml_has_key(config, "federation_ip_range_blacklist")) {
    federation_ip_range_blocklist = parse_and_validate_ip_set(
        config["federation_ip_range_blacklist"],
        always_blocked,
        {"federation_ip_range_blacklist"});
    federation_ip_range_allowlist.reset();
  } else {
    federation_ip_range_blocklist = ip_range_blocklist;
    federation_ip_range_allowlist = ip_range_allowlist;
  }

  replication_torture_level = yaml_get_optional_int(config, "replication_torture_level");
  require_membership_for_aliases =
      yaml_get_bool(config, "require_membership_for_aliases", true);
  allow_per_room_profiles = yaml_get_bool(config, "allow_per_room_profiles", true);

  if (yaml_has_key(config, "max_avatar_size") &&
      !yaml_is_null(config["max_avatar_size"])) {
    max_avatar_size = parse_size(config["max_avatar_size"]);
  } else {
    max_avatar_size.reset();
  }

  allowed_avatar_mimetypes.reset();
  if (yaml_has_key(config, "allowed_avatar_mimetypes") &&
      !yaml_is_null(config["allowed_avatar_mimetypes"])) {
    const YAML::Node mime_node = config["allowed_avatar_mimetypes"];
    if (!mime_node.IsSequence()) {
      throw ConfigError("allowed_avatar_mimetypes must be a list");
    }
    std::vector<std::string> mimes;
    mimes.reserve(mime_node.size());
    for (const auto& elem : mime_node) {
      if (!elem.IsScalar() || yaml_is_null(elem) || yaml_is_bool(elem)) {
        throw ConfigError("allowed_avatar_mimetypes items must be strings");
      }
      mimes.push_back(elem.Scalar());
    }
    allowed_avatar_mimetypes = std::move(mimes);
  }

  // Разбор слушателей.
  listeners.clear();
  if (yaml_has_key(config, "listeners") && !yaml_is_null(config["listeners"])) {
    const YAML::Node listeners_node = config["listeners"];
    if (!listeners_node.IsSequence()) {
      throw ConfigError("Expected a list", {"listeners"});
    }
    listeners.reserve(listeners_node.size());
    for (std::size_t i = 0; i < listeners_node.size(); ++i) {
      listeners.push_back(parse_listener_def(i, listeners_node[i]));
    }
  }

  // Устаревшая опция no_tls фильтрует TLS TCP-слушатели.
  const bool no_tls = yaml_get_bool(config, "no_tls", false);
  if (no_tls) {
    std::vector<ListenerConfig> filtered;
    filtered.reserve(listeners.size());
    for (auto& listener : listeners) {
      if (const auto* tcp = std::get_if<TCPListenerConfig>(&listener);
          tcp != nullptr && tcp->tls) {
        log->info(
            "Ignoring TLS-enabled listener on port " + std::to_string(tcp->port) +
            " due to no_tls");
      } else {
        filtered.push_back(std::move(listener));
      }
    }
    listeners = std::move(filtered);
  }

  // Расположение веб-клиента (допускаются только HTTP/HTTPS URL).
  web_client_location = yaml_get_optional_string(config, "web_client_location");
  if (web_client_location.has_value() && !web_client_location->empty() &&
      !web_client_location->starts_with("http://") &&
      !web_client_location->starts_with("https://")) {
    throw ConfigError("web_client_location must point to a HTTP(S) URL.");
  }

  // Пороги и минимальные интервалы GC.
  if (yaml_has_key(config, "gc_thresholds")) {
    gc_thresholds = read_gc_thresholds(config["gc_thresholds"]);
  } else {
    gc_thresholds.reset();
  }
  if (yaml_has_key(config, "gc_min_interval")) {
    gc_seconds = read_gc_intervals(config["gc_min_interval"]);
  } else {
    gc_seconds.reset();
  }
  gc_min_interval = gc_seconds;

  // Ограничение сложности удалённых комнат.
  if (yaml_has_key(config, "limit_remote_rooms")) {
    limit_remote_rooms = LimitRemoteRoomsConfig::from_yaml(config["limit_remote_rooms"]);
  } else {
    limit_remote_rooms = LimitRemoteRoomsConfig{};
  }

  // Устаревшие параметры bind_port / bind_host / unsecure_port / gzip_responses.
  if (const auto bind_port = yaml_get_optional_int(config, "bind_port");
      bind_port.has_value() && *bind_port != 0) {
    if (no_tls) {
      throw ConfigError("no_tls is incompatible with bind_port");
    }

    listeners.clear();
    const std::string bind_host = yaml_get_string(config, "bind_host", "");
    const bool gzip_responses = yaml_get_bool(config, "gzip_responses", true);

    HttpListenerConfig http_options;
    http_options.resources.push_back(HttpResourceConfig{{"client"}, gzip_responses});
    http_options.resources.push_back(HttpResourceConfig{{"federation"}, false});

    listeners.push_back(TCPListenerConfig{
        static_cast<int>(*bind_port),
        {bind_host},
        "http",
        true,
        http_options,
    });

    const std::int64_t unsecure_port =
        yaml_get_int(config, "unsecure_port", *bind_port - 400);
    if (unsecure_port != 0) {
      listeners.push_back(TCPListenerConfig{
          static_cast<int>(unsecure_port),
          {bind_host},
          "http",
          false,
          http_options,
      });
    }
  }

  // Конфигурация manhole и manhole_settings.
  manhole.reset();
  if (const auto mh_port = yaml_get_optional_int(config, "manhole");
      mh_port.has_value() && *mh_port != 0) {
    manhole = static_cast<int>(*mh_port);
    listeners.push_back(TCPListenerConfig{
        static_cast<int>(*mh_port),
        {"127.0.0.1"},
        "manhole",
        false,
        std::nullopt,
    });
  }

  YAML::Node manhole_settings_node(YAML::NodeType::Map);
  if (yaml_has_key(config, "manhole_settings") &&
      !yaml_is_null(config["manhole_settings"])) {
    manhole_settings_node = config["manhole_settings"];
  }
  validate_config_schema(
      manhole_settings_schema(),
      manhole_settings_node,
      {"manhole_settings"});

  ManholeConfig mh_cfg;
  mh_cfg.username = yaml_get_string(
      manhole_settings_node, "username", "matrix", {"manhole_settings"});
  mh_cfg.password = yaml_get_string(
      manhole_settings_node, "password", "rabbithole", {"manhole_settings"});
  mh_cfg.ssh_priv_key_path = yaml_get_optional_string(
      manhole_settings_node, "ssh_priv_key_path", {"manhole_settings"});
  mh_cfg.ssh_pub_key_path = yaml_get_optional_string(
      manhole_settings_node, "ssh_pub_key_path", {"manhole_settings"});

  if (mh_cfg.ssh_priv_key_path.has_value()) {
    mh_cfg.priv_key = load_manhole_private_key(*mh_cfg.ssh_priv_key_path);
  }
  if (mh_cfg.ssh_pub_key_path.has_value()) {
    mh_cfg.pub_key = load_manhole_public_key(*mh_cfg.ssh_pub_key_path);
  }
  manhole_settings = std::move(mh_cfg);

  // Устаревший metrics_port.
  if (const auto metrics_port = yaml_get_optional_int(config, "metrics_port");
      metrics_port.has_value() && *metrics_port != 0) {
    log->warning(std::string(METRICS_PORT_WARNING));
    HttpListenerConfig metrics_http;
    metrics_http.resources.push_back(HttpResourceConfig{{"metrics"}, false});
    listeners.push_back(TCPListenerConfig{
        static_cast<int>(*metrics_port),
        {yaml_get_string(config, "metrics_bind_host", "127.0.0.1")},
        "http",
        false,
        std::move(metrics_http),
    });
  }

  // Настройки исходящего HTTP/HTTPS прокси.
  proxy_config = parse_proxy_config(config);
  {
    std::ostringstream oss;
    oss << "Using proxy settings: http_proxy="
        << (proxy_config.http_proxy.has_value() ? *proxy_config.http_proxy : "None")
        << ", https_proxy="
        << (proxy_config.https_proxy.has_value() ? *proxy_config.https_proxy : "None")
        << ", no_proxy=";
    if (proxy_config.no_proxy_hosts.has_value()) {
      oss << pcp::util::shortstr(*proxy_config.no_proxy_hosts);
    } else {
      oss << "None";
    }
    log->debug(oss.str());
  }

  cleanup_extremities_with_dummy_events =
      yaml_get_bool(config, "cleanup_extremities_with_dummy_events", true);
  dummy_events_threshold = yaml_get_int(config, "dummy_events_threshold", 10);
  enable_ephemeral_messages =
      yaml_get_bool(config, "enable_ephemeral_messages", false);
  request_token_inhibit_3pid_errors =
      yaml_get_bool(config, "request_token_inhibit_3pid_errors", true);

  // Белый список доменов для next_link.
  next_link_domain_whitelist.reset();
  if (yaml_has_key(config, "next_link_domain_whitelist") &&
      !yaml_is_null(config["next_link_domain_whitelist"])) {
    const YAML::Node nldw = config["next_link_domain_whitelist"];
    if (!nldw.IsSequence()) {
      throw ConfigError("'next_link_domain_whitelist' must be a list");
    }
    std::set<std::string> domains;
    for (const auto& elem : nldw) {
      if (!elem.IsScalar() || yaml_is_null(elem) || yaml_is_bool(elem)) {
        throw ConfigError("'next_link_domain_whitelist' elements must be strings");
      }
      domains.insert(elem.Scalar());
    }
    next_link_domain_whitelist = std::move(domains);
  }

  // Каталог пользовательских шаблонов.
  YAML::Node templates_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "templates") && !yaml_is_null(config["templates"])) {
    const YAML::Node tpl_node = config["templates"];
    if (!tpl_node.IsMap()) {
      throw ConfigError("The 'templates' section must be a dictionary");
    }
    templates_config = tpl_node;
  }
  custom_template_directory.reset();
  if (yaml_has_key(templates_config, "custom_template_directory") &&
      !yaml_is_null(templates_config["custom_template_directory"])) {
    const YAML::Node dir_node = templates_config["custom_template_directory"];
    if (!yaml_is_string(dir_node)) {
      throw ConfigError("'custom_template_directory' must be a string");
    }
    custom_template_directory = dir_node.Scalar();
  }

  use_account_validity_in_account_status =
      yaml_get_bool(config, "use_account_validity_in_account_status", false);
  rooms_to_exclude_from_sync =
      yaml_get_string_list(config, "exclude_rooms_from_sync", {});
  rooms_to_exclude_from_presence =
      yaml_get_string_list(config, "exclude_rooms_from_presence", {});

  delete_stale_devices_after.reset();
  if (yaml_has_key(config, "delete_stale_devices_after") &&
      !yaml_is_null(config["delete_stale_devices_after"])) {
    const YAML::Node dsd_node = config["delete_stale_devices_after"];
    if (!dsd_node.IsScalar() || !dsd_node.Scalar().empty()) {
      delete_stale_devices_after = parse_duration(dsd_node);
    }
  }

  // Отложенные события (MSC4140).
  if (yaml_has_key(config, "max_event_delay_duration") &&
      !yaml_is_null(config["max_event_delay_duration"])) {
    const std::int64_t max_event_delay_ms =
        parse_duration(config["max_event_delay_duration"]);
    if (max_event_delay_ms <= 0) {
      throw ConfigError(
          "'max_event_delay_duration' must be a positive value if set",
          {"max_event_delay_duration"});
    }
    max_event_delay_duration =
        pcp::util::Duration::from_milliseconds(max_event_delay_ms);
  } else {
    max_event_delay_duration = pcp::util::Duration::zero();
  }

  YAML::Node experimental(YAML::NodeType::Map);
  if (yaml_has_key(config, "experimental_features") &&
      !yaml_is_null(config["experimental_features"])) {
    const YAML::Node exp_node = config["experimental_features"];
    if (!exp_node.IsMap()) {
      throw ConfigError("Expected a mapping", {"experimental_features"});
    }
    experimental = exp_node;
  }

  if (yaml_has_key(experimental, "msc4140_max_delayed_events_per_user")) {
    const YAML::Node mde_node = experimental["msc4140_max_delayed_events_per_user"];
    const auto parsed = try_get_strict_int(mde_node);
    if (!parsed.has_value() || *parsed < 0) {
      throw ConfigError(
          "'msc4140_max_delayed_events_per_user' must be a non-negative integer",
          {"experimental", "msc4140_max_delayed_events_per_user"});
    }
    max_delayed_events_per_user = *parsed;
  } else {
    max_delayed_events_per_user = 100;
  }

  msc4140_enabled =
      (max_delayed_events_per_user != 0) && (!max_event_delay_duration.is_zero());

  // Сопутствующие поля верхнего уровня (repository / room).
  max_upload_size = yaml_get_size(config, "max_upload_size", DEFAULT_MAX_UPLOAD_SIZE);
  forget_rooms_on_leave = yaml_get_bool(config, "forget_rooms_on_leave", false);
  enable_authenticated_media = yaml_get_bool(config, "enable_authenticated_media", true);
}

bool ServerConfig::has_tls_listener() const noexcept {
  for (const auto& listener : listeners) {
    if (listener_is_tls(listener)) {
      return true;
    }
  }
  return false;
}

SynapseHomeServerConfig::ServerConfig ServerConfig::to_rust_config() const {
  return SynapseHomeServerConfig::ServerConfig{
      .msc4140_enabled = msc4140_enabled,
      .public_baseurl = public_baseurl,
      .include_profile_updates_in_sync = include_profile_updates_in_sync,
  };
}

std::string ServerConfig::generate_config_section(
    const std::string& data_dir_path,
    const std::string& srv_name) const {
  GenerateConfigOptions opts;
  opts.data_dir_path = data_dir_path;
  opts.server_name = srv_name;
  return generate_config_section_with_options(opts);
}

std::string ServerConfig::generate_config_section_with_options(
    const GenerateConfigOptions& opts) const {
  const std::string resolved_pid_file =
      opts.data_dir_path.empty()
          ? "homeserver.pid"
          : (std::filesystem::path(opts.data_dir_path) / "homeserver.pid").string();

  std::string http_bindings = "[]";
  if (opts.listeners.has_value() && !opts.listeners->empty()) {
    const pcp::Json private_addresses = pcp::Json::array({"::1", "127.0.0.1"});
    pcp::Json secure_listeners = pcp::Json::array();
    pcp::Json unsecure_listeners = pcp::Json::array();

    for (const auto& raw_listener : *opts.listeners) {
      pcp::Json listener = raw_listener;
      const bool is_tls_listener =
          listener.is_object() &&
          listener.contains("tls") &&
          listener["tls"].is_boolean() &&
          listener["tls"].get<bool>();
      if (is_tls_listener) {
        secure_listeners.push_back(std::move(listener));
      } else {
        if (!opts.open_private_ports && listener.is_object() &&
            !listener.contains("bind_addresses")) {
          listener["bind_addresses"] = private_addresses;
        }
        unsecure_listeners.push_back(std::move(listener));
      }
    }

    pcp::Json combined = pcp::Json::array();
    for (auto& item : secure_listeners) {
      combined.push_back(std::move(item));
    }
    for (auto& item : unsecure_listeners) {
      combined.push_back(std::move(item));
    }

    const std::string dumped = format_config_json(combined);
    std::string indented = indent_lines(dumped, "  ");
    while (!indented.empty() && indented.back() == '\n') {
      indented.pop_back();
    }
    // Убираем два ведущих пробела первой строки, так как шаблон уже ставит их перед полем.
    if (indented.starts_with("  ")) {
      http_bindings = indented.substr(2);
    } else {
      http_bindings = std::move(indented);
    }
  }

  std::ostringstream oss;
  oss << "server_name: \"" << opts.server_name << "\"\n"
      << "pid_file: " << resolved_pid_file << "\n"
      << "listeners:\n"
      << "  " << http_bindings << "\n";
  return oss.str();
}

void ServerConfig::read_arguments(const ConfigCliArgs& args) {
  if (auto it = args.extra_args.find("--manhole"); it != args.extra_args.end()) {
    int port_val = 0;
    const std::string& raw = it->second;
    const auto parsed = std::from_chars(raw.data(), raw.data() + raw.size(), port_val);
    if (parsed.ec != std::errc{} || parsed.ptr != raw.data() + raw.size()) {
      throw ConfigError("Invalid integer value for --manhole: '" + raw + "'");
    }
    manhole = port_val;
  }
  if (args.extra_flags.contains("-D") || args.extra_flags.contains("--daemonize")) {
    daemonize = true;
  }
  if (args.extra_flags.contains("--print-pidfile")) {
    print_pidfile = true;
  }
}

std::optional<std::tuple<double, double, double>> ServerConfig::read_gc_intervals(
    const YAML::Node& durations) {
  if (!durations.IsDefined() || yaml_is_null(durations)) {
    return std::nullopt;
  }
  if (!durations.IsSequence() || durations.size() != 3) {
    throw ConfigError(
        "Value of `gc_min_interval` must be a list of three durations if set");
  }
  try {
    return std::make_tuple(
        static_cast<double>(parse_duration(durations[0])) / 1000.0,
        static_cast<double>(parse_duration(durations[1])) / 1000.0,
        static_cast<double>(parse_duration(durations[2])) / 1000.0);
  } catch (const std::exception&) {
    throw ConfigError(
        "Value of `gc_min_interval` must be a list of three durations if set");
  }
}

}  // namespace pcp::config
