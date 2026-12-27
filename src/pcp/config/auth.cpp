#include "pcp/config/auth.hpp"

#include "pcp/config/registration.hpp"
#include "pcp/config/sso_oidc_saml.hpp"

#include <array>
#include <cctype>
#include <charconv>
#include <cstddef>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <unordered_map>
#include <utility>

namespace pcp::config {

namespace {

// Удаляет пробельные ASCII-символы по краям строки (аналог str.strip() для секретов).
std::string trim_whitespace(std::string_view text) {
  while (!text.empty() &&
         std::isspace(static_cast<unsigned char>(text.front())) != 0) {
    text.remove_prefix(1);
  }
  while (!text.empty() &&
         std::isspace(static_cast<unsigned char>(text.back())) != 0) {
    text.remove_suffix(1);
  }
  return std::string(text);
}

// Возвращает потокобезопасное хранилище кеша секретов read_secret_from_file_once.
struct SecretFileCache {
  std::mutex mutex;
  std::unordered_map<std::string, std::string> entries;
};

SecretFileCache& secret_file_cache() {
  static SecretFileCache cache;
  return cache;
}

// Строго проверяет HTTP/HTTPS URL (аналог pydantic.AnyHttpUrl в synapse/config/mas.py).
bool is_valid_http_url(std::string_view url) {
  if (url.empty()) {
    return false;
  }
  for (const char ch : url) {
    const auto u = static_cast<unsigned char>(ch);
    if (u <= 0x20U || u == 0x7FU) {
      return false;
    }
  }

  const std::size_t scheme_pos = url.find("://");
  if (scheme_pos == std::string_view::npos || scheme_pos == 0) {
    return false;
  }

  std::string scheme;
  scheme.reserve(scheme_pos);
  for (std::size_t i = 0; i < scheme_pos; ++i) {
    scheme.push_back(
        static_cast<char>(std::tolower(static_cast<unsigned char>(url[i]))));
  }
  if (scheme != "http" && scheme != "https") {
    return false;
  }

  std::string_view rest = url.substr(scheme_pos + 3);
  if (rest.empty()) {
    return false;
  }

  const std::size_t authority_end = rest.find_first_of("/?#");
  std::string_view authority =
      (authority_end == std::string_view::npos) ? rest : rest.substr(0, authority_end);
  if (authority.empty()) {
    return false;
  }

  // Пропускаем необязательную часть userinfo@.
  if (const std::size_t at = authority.rfind('@'); at != std::string_view::npos) {
    authority.remove_prefix(at + 1);
  }
  if (authority.empty()) {
    return false;
  }

  std::string_view host;
  std::string_view port_str;
  if (authority.front() == '[') {
    const std::size_t close_bracket = authority.find(']');
    if (close_bracket == std::string_view::npos || close_bracket <= 1) {
      return false;
    }
    host = authority.substr(1, close_bracket - 1);
    const std::string_view after = authority.substr(close_bracket + 1);
    if (!after.empty()) {
      if (after.front() != ':' || after.size() == 1) {
        return false;
      }
      port_str = after.substr(1);
    }
  } else {
    const std::size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      host = authority.substr(0, colon);
      port_str = authority.substr(colon + 1);
      if (port_str.empty()) {
        return false;
      }
    } else {
      host = authority;
    }
    if (host.find(':') != std::string_view::npos) {
      return false;
    }
  }

  if (host.empty()) {
    return false;
  }

  if (!port_str.empty()) {
    int port = 0;
    const auto res =
        std::from_chars(port_str.data(), port_str.data() + port_str.size(), port, 10);
    if (res.ec != std::errc{} || res.ptr != port_str.data() + port_str.size() ||
        port < 1 || port > 65535) {
      return false;
    }
  }

  return true;
}

// Проверяет, включён ли matrix_authentication_service в исходном YAML-словаре.
bool is_mas_delegated_in_config(const YAML::Node& config) {
  if (!yaml_has_key(config, "matrix_authentication_service")) {
    return false;
  }
  const YAML::Node mas = config["matrix_authentication_service"];
  if (!mas.IsDefined() || yaml_is_null(mas) || !mas.IsMap()) {
    return false;
  }
  if (!yaml_has_key(mas, "enabled")) {
    return false;
  }
  const YAML::Node en = mas["enabled"];
  if (!yaml_is_bool(en)) {
    return false;
  }
  return yaml_get_bool(mas, "enabled", false, {"matrix_authentication_service"});
}

}  // namespace

// ============================================================================
// PasswordConfig и AuthConfig (synapse/config/auth.py)
// ============================================================================

std::string_view to_string(PasswordEnabledMode mode) noexcept {
  switch (mode) {
    case PasswordEnabledMode::Disabled:
      return "false";
    case PasswordEnabledMode::Enabled:
      return "true";
    case PasswordEnabledMode::OnlyForReauth:
      return "only_for_reauth";
  }
  return "false";
}

PasswordConfig PasswordConfig::parse(const YAML::Node& password_node,
                                     bool auth_delegated) {
  PasswordConfig out;

  // Значение password_config.enabled по умолчанию — true, если аутентификация не делегирована.
  const bool default_enabled = !auth_delegated;
  out.enabled_mode =
      default_enabled ? PasswordEnabledMode::Enabled : PasswordEnabledMode::Disabled;
  out.enabled_for_login = default_enabled;
  out.enabled_for_reauth = default_enabled;

  if (!password_node.IsDefined() || yaml_is_null(password_node)) {
    return out;
  }
  if (!password_node.IsMap()) {
    throw ConfigError("Expected a mapping", {"password_config"});
  }

  if (yaml_has_key(password_node, "enabled")) {
    const YAML::Node en = password_node["enabled"];
    if (yaml_is_null(en)) {
      out.enabled_mode = PasswordEnabledMode::Disabled;
      out.enabled_for_login = false;
      out.enabled_for_reauth = false;
    } else if (yaml_is_bool(en)) {
      const bool enabled_val =
          yaml_get_bool(password_node, "enabled", false, {"password_config"});
      out.enabled_mode =
          enabled_val ? PasswordEnabledMode::Enabled : PasswordEnabledMode::Disabled;
      out.enabled_for_login = enabled_val;
      out.enabled_for_reauth = enabled_val;
    } else if (yaml_is_string(en) && en.Scalar() == "only_for_reauth") {
      // 'only_for_reauth' позволяет пользователям с уже заданным паролем проходить
      // повторную аутентификацию, даже если вход по паролю отключён.
      out.enabled_mode = PasswordEnabledMode::OnlyForReauth;
      out.enabled_for_login = false;
      out.enabled_for_reauth = true;
    } else {
      throw ConfigError(
          "Config option 'enabled' must be a boolean or 'only_for_reauth'",
          {"password_config", "enabled"});
    }
  }

  out.localdb_enabled =
      yaml_get_bool(password_node, "localdb_enabled", true, {"password_config"});
  out.pepper = yaml_get_string(password_node, "pepper", "", {"password_config"});

  if (yaml_has_key(password_node, "policy") &&
      !yaml_is_null(password_node["policy"])) {
    const YAML::Node policy_node = password_node["policy"];
    if (!policy_node.IsMap()) {
      throw ConfigError("Expected a mapping", {"password_config", "policy"});
    }
    out.policy = yaml_to_json(policy_node);
    if (out.policy.contains("enabled") && !out.policy["enabled"].is_null()) {
      if (!out.policy["enabled"].is_boolean()) {
        throw ConfigError(
            "Config option 'enabled' must be a boolean",
            {"password_config", "policy", "enabled"});
      }
      out.policy_enabled = out.policy["enabled"].get<bool>();
    }
    if (out.policy.contains("minimum_length") &&
        !out.policy["minimum_length"].is_null()) {
      if (!out.policy["minimum_length"].is_number_integer()) {
        throw ConfigError(
            "Config option 'minimum_length' must be an integer",
            {"password_config", "policy", "minimum_length"});
      }
      out.policy_minimum_length = out.policy["minimum_length"].get<std::int64_t>();
    }
    if (out.policy.contains("require_digit") && out.policy["require_digit"].is_boolean()) {
      out.policy_require_digit = out.policy["require_digit"].get<bool>();
    }
    if (out.policy.contains("require_symbol") &&
        out.policy["require_symbol"].is_boolean()) {
      out.policy_require_symbol = out.policy["require_symbol"].get<bool>();
    }
    if (out.policy.contains("require_lowercase") &&
        out.policy["require_lowercase"].is_boolean()) {
      out.policy_require_lowercase = out.policy["require_lowercase"].get<bool>();
    }
    if (out.policy.contains("require_uppercase") &&
        out.policy["require_uppercase"].is_boolean()) {
      out.policy_require_uppercase = out.policy["require_uppercase"].get<bool>();
    }
  }

  return out;
}

pcp::Json PasswordConfig::to_client_policy_json() const {
  if (!policy_enabled || !policy.is_object() || policy.empty()) {
    return pcp::Json::object();
  }
  pcp::Json result = pcp::Json::object();
  static constexpr std::array<std::string_view, 5> kParams = {
      "minimum_length",
      "require_digit",
      "require_symbol",
      "require_lowercase",
      "require_uppercase",
  };
  for (const std::string_view param : kParams) {
    const std::string key(param);
    if (policy.contains(key)) {
      result["m." + key] = policy.at(key);
    }
  }
  return result;
}

pcp::Json PasswordConfig::to_json() const {
  pcp::Json enabled_json;
  switch (enabled_mode) {
    case PasswordEnabledMode::Disabled:
      enabled_json = false;
      break;
    case PasswordEnabledMode::Enabled:
      enabled_json = true;
      break;
    case PasswordEnabledMode::OnlyForReauth:
      enabled_json = "only_for_reauth";
      break;
  }
  return pcp::Json{
      {"enabled", std::move(enabled_json)},
      {"enabled_for_login", enabled_for_login},
      {"enabled_for_reauth", enabled_for_reauth},
      {"localdb_enabled", localdb_enabled},
      {"pepper", pepper},
      {"policy", policy},
      {"policy_enabled", policy_enabled},
  };
}

AuthConfig::AuthConfig(RootConfig* root_config) : Config(root_config) {}

void AuthConfig::reset() {
  password_config = PasswordConfig{};
  password_enabled_for_login = true;
  password_enabled_for_reauth = true;
  password_localdb_enabled = true;
  password_pepper.clear();
  password_policy = pcp::Json::object();
  password_policy_enabled = false;
  ui_auth_session_timeout = 0;
  login_via_existing_enabled = false;
  login_via_existing_require_ui_auth = true;
  login_via_existing_token_timeout = 5LL * 60LL * 1000LL;
}

void AuthConfig::read_config(const YAML::Node& config,
                             const std::string& /*config_dir_path*/) {
  reset();

  const bool auth_delegated = is_mas_delegated_in_config(config);
  const YAML::Node password_node = yaml_has_key(config, "password_config")
                                       ? config["password_config"]
                                       : YAML::Node();

  password_config = PasswordConfig::parse(password_node, auth_delegated);
  password_enabled_for_login = password_config.enabled_for_login;
  password_enabled_for_reauth = password_config.enabled_for_reauth;
  password_localdb_enabled = password_config.localdb_enabled;
  password_pepper = password_config.pepper;
  password_policy = password_config.policy;
  password_policy_enabled = password_config.policy_enabled;

  // Настройки User-Interactive Authentication (ui_auth).
  if (yaml_has_key(config, "ui_auth") && !yaml_is_null(config["ui_auth"])) {
    const YAML::Node ui_auth = config["ui_auth"];
    if (!ui_auth.IsMap()) {
      throw ConfigError("Expected a mapping", {"ui_auth"});
    }
    ui_auth_session_timeout =
        yaml_get_duration(ui_auth, "session_timeout", 0, {"ui_auth"});
  } else {
    ui_auth_session_timeout = 0;
  }

  // Настройки входа через существующую сессию (login_via_existing_session).
  if (yaml_has_key(config, "login_via_existing_session") &&
      !yaml_is_null(config["login_via_existing_session"])) {
    const YAML::Node login_via_existing = config["login_via_existing_session"];
    if (!login_via_existing.IsMap()) {
      throw ConfigError("Expected a mapping", {"login_via_existing_session"});
    }
    login_via_existing_enabled = yaml_get_bool(
        login_via_existing, "enabled", false, {"login_via_existing_session"});
    login_via_existing_require_ui_auth = yaml_get_bool(
        login_via_existing, "require_ui_auth", true, {"login_via_existing_session"});
    login_via_existing_token_timeout = yaml_get_duration(
        login_via_existing,
        "token_timeout",
        5LL * 60LL * 1000LL,
        {"login_via_existing_session"});
  } else {
    login_via_existing_enabled = false;
    login_via_existing_require_ui_auth = true;
    login_via_existing_token_timeout = 5LL * 60LL * 1000LL;
  }
}

std::string AuthConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

// ============================================================================
// PasswordAuthProviderConfig (synapse/config/password_auth_providers.py)
// ============================================================================

PasswordAuthProviderConfig::PasswordAuthProviderConfig(RootConfig* root_config)
    : Config(root_config) {}

void PasswordAuthProviderConfig::reset() {
  password_providers.clear();
}

void PasswordAuthProviderConfig::read_config(const YAML::Node& config,
                                             const std::string& /*config_dir_path*/) {
  reset();

  std::vector<pcp::Json> raw_providers;

  // Обратная совместимость с устаревшей опцией ldap_config.
  if (yaml_has_key(config, "ldap_config") && !yaml_is_null(config["ldap_config"])) {
    const YAML::Node ldap_config = config["ldap_config"];
    if (!ldap_config.IsMap()) {
      throw ConfigError("Expected a mapping", {"ldap_config"});
    }
    if (yaml_get_bool(ldap_config, "enabled", false, {"ldap_config"})) {
      raw_providers.push_back(pcp::Json{
          {"module", std::string(LDAP_PROVIDER)},
          {"config", yaml_to_json(ldap_config)},
      });
    }
  }

  if (yaml_has_key(config, "password_providers") &&
      !yaml_is_null(config["password_providers"])) {
    const YAML::Node providers_node = config["password_providers"];
    if (!providers_node.IsSequence()) {
      throw ConfigError("Expected a list", {"password_providers"});
    }
    std::size_t idx = 0;
    for (const auto& item : providers_node) {
      if (!item.IsMap()) {
        throw ConfigError(
            "Expected a mapping",
            {"password_providers", "<item " + std::to_string(idx) + ">"});
      }
      raw_providers.push_back(yaml_to_json(item));
      ++idx;
    }
  }

  for (std::size_t i = 0; i < raw_providers.size(); ++i) {
    const std::vector<std::string> item_path = {
        "password_providers", "<item " + std::to_string(i) + ">"};
    const pcp::Json& provider = raw_providers[i];

    if (!provider.is_object() || !provider.contains("module") ||
        !provider.at("module").is_string()) {
      auto mod_path = item_path;
      mod_path.emplace_back("module");
      throw ConfigError("expected a string", std::move(mod_path));
    }

    std::string mod_name = provider.at("module").get<std::string>();
    // Обратная совместимость со старым именем модуля LDAP в пакете synapse.util.
    if (mod_name == LEGACY_LDAP_PROVIDER) {
      mod_name = std::string(LDAP_PROVIDER);
    }

    if (!provider.contains("config")) {
      throw ConfigError("'config' is a required property", item_path);
    }

    const pcp::Json module_spec = {
        {"module", mod_name},
        {"config", provider.at("config")},
    };

    try {
      pcp::util::LoadedModule loaded = pcp::util::load_module(module_spec, item_path);
      password_providers.push_back(PasswordAuthProviderEntry{
          std::move(mod_name),
          std::move(loaded.provider),
          std::move(loaded.parsed_config),
      });
    } catch (const pcp::util::ConfigError& e) {
      throw ConfigError(e);
    }
  }
}

std::string PasswordAuthProviderConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

// ============================================================================
// JwtConfig (synapse/config/jwt.py)
// ============================================================================

JwtConfig::JwtConfig(RootConfig* root_config) : Config(root_config) {}

void JwtConfig::reset() {
  jwt_enabled = false;
  jwt_secret = std::nullopt;
  jwt_algorithm = std::nullopt;
  jwt_subject_claim = std::nullopt;
  jwt_display_name_claim = std::nullopt;
  jwt_issuer = std::nullopt;
  jwt_audiences = std::nullopt;
}

void JwtConfig::read_config(const YAML::Node& config,
                            const std::string& /*config_dir_path*/) {
  reset();

  if (!yaml_has_key(config, "jwt_config") || yaml_is_null(config["jwt_config"])) {
    return;
  }

  const YAML::Node jwt_node = config["jwt_config"];
  if (!jwt_node.IsMap()) {
    throw ConfigError("Expected a mapping", {"jwt_config"});
  }
  if (jwt_node.size() == 0) {
    return;
  }

  jwt_enabled = yaml_get_bool(jwt_node, "enabled", false, {"jwt_config"});

  if (!yaml_has_key(jwt_node, "secret") || yaml_is_null(jwt_node["secret"])) {
    throw ConfigError("'secret' is a required property", {"jwt_config", "secret"});
  }
  jwt_secret = yaml_get_optional_string(jwt_node, "secret", {"jwt_config"});

  if (!yaml_has_key(jwt_node, "algorithm") || yaml_is_null(jwt_node["algorithm"])) {
    throw ConfigError(
        "'algorithm' is a required property", {"jwt_config", "algorithm"});
  }
  jwt_algorithm = yaml_get_optional_string(jwt_node, "algorithm", {"jwt_config"});

  if (!yaml_has_key(jwt_node, "subject_claim")) {
    jwt_subject_claim = "sub";
  } else {
    jwt_subject_claim =
        yaml_get_optional_string(jwt_node, "subject_claim", {"jwt_config"});
  }

  jwt_display_name_claim =
      yaml_get_optional_string(jwt_node, "display_name_claim", {"jwt_config"});

  // Поля issuer и audiences опциональны; если заданы, их наличие проверяется в JWT.
  jwt_issuer = yaml_get_optional_string(jwt_node, "issuer", {"jwt_config"});

  if (yaml_has_key(jwt_node, "audiences") && !yaml_is_null(jwt_node["audiences"])) {
    const YAML::Node aud_node = jwt_node["audiences"];
    if (aud_node.IsSequence()) {
      jwt_audiences = yaml_get_string_list(jwt_node, "audiences", {}, {"jwt_config"});
    } else if (yaml_is_string(aud_node)) {
      jwt_audiences = std::vector<std::string>{aud_node.Scalar()};
    } else {
      throw ConfigError(
          "Config option 'audiences' must be a list of strings",
          {"jwt_config", "audiences"});
    }
  }
}

std::string JwtConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

// ============================================================================
// read_secret_from_file_once, MasConfigModel и MasConfig (synapse/config/mas.py)
// ============================================================================

std::string read_secret_from_file_once(const std::string& file_path,
                                       const std::vector<std::string>& config_path) {
  auto& cache = secret_file_cache();
  {
    std::lock_guard<std::mutex> lock(cache.mutex);
    if (auto it = cache.entries.find(file_path); it != cache.entries.end()) {
      return it->second;
    }
  }

  std::string secret = trim_whitespace(read_file(file_path, config_path));
  {
    std::lock_guard<std::mutex> lock(cache.mutex);
    cache.entries[file_path] = secret;
  }
  return secret;
}

void clear_secret_file_cache() {
  auto& cache = secret_file_cache();
  std::lock_guard<std::mutex> lock(cache.mutex);
  cache.entries.clear();
}

void MasConfigModel::verify_secret() const {
  if (!enabled) {
    return;
  }
  const bool has_inline = secret.has_value() && !secret->empty();
  const bool has_file = secret_path.has_value() && !secret_path->empty();
  if (!has_inline && !has_file) {
    throw std::invalid_argument(
        "You must set a `secret` or `secret_path` when enabling the Matrix "
        "Authentication Service integration.");
  }
  if (has_inline && has_file) {
    throw std::invalid_argument(
        "`secret` and `secret_path` cannot be set at the same time.");
  }
}

MasConfigModel MasConfigModel::parse(const YAML::Node& mas_node) {
  MasConfigModel model;
  if (!mas_node.IsDefined() || yaml_is_null(mas_node)) {
    return model;
  }
  if (!mas_node.IsMap()) {
    throw std::invalid_argument("Input should be a valid dictionary");
  }

  if (yaml_has_key(mas_node, "enabled")) {
    const YAML::Node en = mas_node["enabled"];
    if (!yaml_is_bool(en)) {
      throw std::invalid_argument("enabled: Input should be a valid boolean");
    }
    model.enabled = yaml_get_bool(mas_node, "enabled", false);
  }

  if (yaml_has_key(mas_node, "endpoint")) {
    const YAML::Node ep = mas_node["endpoint"];
    if (!yaml_is_string(ep)) {
      throw std::invalid_argument("endpoint: Input should be a valid URL string");
    }
    const std::string ep_str = ep.Scalar();
    if (!is_valid_http_url(ep_str)) {
      throw std::invalid_argument(
          "endpoint: Input should be a valid HTTP or HTTPS URL: '" + ep_str + "'");
    }
    model.endpoint = ep_str;
  }

  if (yaml_has_key(mas_node, "force_http2")) {
    const YAML::Node fh2 = mas_node["force_http2"];
    if (!yaml_is_bool(fh2)) {
      throw std::invalid_argument("force_http2: Input should be a valid boolean");
    }
    model.force_http2 = yaml_get_bool(mas_node, "force_http2", false);
  }

  if (yaml_has_key(mas_node, "secret")) {
    const YAML::Node sec = mas_node["secret"];
    if (!yaml_is_null(sec)) {
      if (!yaml_is_string(sec)) {
        throw std::invalid_argument("secret: Input should be a valid string");
      }
      model.secret = sec.Scalar();
    }
  }

  if (yaml_has_key(mas_node, "secret_path")) {
    const YAML::Node sp = mas_node["secret_path"];
    if (!yaml_is_null(sp)) {
      if (!sp.IsScalar() || yaml_is_bool(sp)) {
        throw std::invalid_argument("secret_path: Input should be a valid file path");
      }
      const std::string path_str = sp.Scalar();
      std::error_code ec;
      if (path_str.empty() || !std::filesystem::is_regular_file(path_str, ec) || ec) {
        throw std::invalid_argument(
            "secret_path: Path does not point to a file: '" + path_str + "'");
      }
      model.secret_path = path_str;
    }
  }

  model.verify_secret();
  return model;
}

MasConfig::MasConfig(RootConfig* root_config) : Config(root_config) {}

void MasConfig::reset() {
  enabled = false;
  endpoint = "http://localhost:8080";
  force_http2 = false;
  secret_ = std::nullopt;
  secret_path_ = std::nullopt;
}

void MasConfig::read_config(const YAML::Node& config,
                            const std::string& config_dir_path) {
  const bool allow_secrets = (root_ != nullptr) ? root_->allow_secrets_in_config : true;
  read_config(config, config_dir_path, allow_secrets);
}

void MasConfig::read_config(const YAML::Node& config,
                            const std::string& /*config_dir_path*/,
                            bool allow_secrets_in_config) {
  reset();

  const YAML::Node mas_node = yaml_has_key(config, "matrix_authentication_service")
                                  ? config["matrix_authentication_service"]
                                  : YAML::Node();

  MasConfigModel parsed;
  try {
    parsed = MasConfigModel::parse(mas_node);
  } catch (const ConfigError& e) {
    throw ConfigError(
        "Could not validate Matrix Authentication Service configuration",
        {"matrix_authentication_service"},
        e);
  } catch (const std::exception& e) {
    throw ConfigError(
        "Could not validate Matrix Authentication Service configuration",
        {"matrix_authentication_service"},
        e);
  }

  if (parsed.secret.has_value() && !parsed.secret->empty() &&
      !allow_secrets_in_config) {
    throw ConfigError(
        "Config options that expect an in-line secret as value are disabled",
        {"matrix_authentication_service", "secret"});
  }

  enabled = parsed.enabled;
  endpoint = std::move(parsed.endpoint);
  force_http2 = parsed.force_http2;
  secret_ = std::move(parsed.secret);
  secret_path_ = std::move(parsed.secret_path);

  if (root_ != nullptr) {
    check_config_conflicts(*root_);
  }
}

void MasConfig::validate_section() const {
  if (root_ != nullptr) {
    check_config_conflicts(*root_);
  }
}

void MasConfig::check_config_conflicts(const RootConfig& root) const {
  if (!enabled) {
    return;
  }

  const auto* auth = dynamic_cast<const AuthConfig*>(root.get_section("auth"));
  const auto* registration =
      dynamic_cast<const RegistrationConfig*>(root.get_section("registration"));
  const auto* consent = dynamic_cast<const ConsentConfig*>(root.get_section("consent"));
  const auto* oidc = dynamic_cast<const OidcConfig*>(root.get_section("oidc"));
  const auto* saml2 = dynamic_cast<const SAML2Config*>(root.get_section("saml2"));
  const auto* cas = dynamic_cast<const CasConfig*>(root.get_section("cas"));
  const auto* jwt = dynamic_cast<const JwtConfig*>(root.get_section("jwt"));
  const auto* authproviders = dynamic_cast<const PasswordAuthProviderConfig*>(
      root.get_section("authproviders"));
  const auto* captcha = dynamic_cast<const CaptchaConfig*>(root.get_section("captcha"));

  if (auth != nullptr &&
      (auth->password_enabled_for_reauth || auth->password_enabled_for_login)) {
    throw ConfigError(
        "Password auth cannot be enabled when OAuth delegation is enabled",
        {"password_config", "enabled"});
  }

  if (registration != nullptr && registration->enable_registration) {
    throw ConfigError(
        "Registration cannot be enabled when OAuth delegation is enabled",
        {"enable_registration"});
  }

  // Достаточно проверить user_consent_version, так как это поле обязательно при наличии user_consent.
  if (consent != nullptr && consent->user_consent_version.has_value()) {
    throw ConfigError(
        "User consent cannot be enabled when OAuth delegation is enabled",
        {"user_consent"});
  }

  const bool sso_or_jwt_enabled =
      (oidc != nullptr && oidc->oidc_enabled()) ||
      (saml2 != nullptr && saml2->saml2_enabled) ||
      (cas != nullptr && cas->cas_enabled) ||
      (jwt != nullptr && jwt->jwt_enabled);
  if (sso_or_jwt_enabled) {
    throw ConfigError("SSO cannot be enabled when OAuth delegation is enabled");
  }

  if (authproviders != nullptr && !authproviders->password_providers.empty()) {
    throw ConfigError(
        "Password auth providers cannot be enabled when OAuth delegation is enabled");
  }

  if (captcha != nullptr && captcha->enable_registration_captcha) {
    throw ConfigError(
        "CAPTCHA cannot be enabled when OAuth delegation is enabled",
        {"captcha", "enable_registration_captcha"});
  }

  if (auth != nullptr && auth->login_via_existing_enabled) {
    throw ConfigError(
        "Login via existing session cannot be enabled when OAuth delegation is enabled",
        {"login_via_existing_session", "enabled"});
  }

  if (registration != nullptr && registration->refresh_token_lifetime.has_value() &&
      *registration->refresh_token_lifetime != 0) {
    throw ConfigError(
        "refresh_token_lifetime cannot be set when OAuth delegation is enabled",
        {"refresh_token_lifetime"});
  }

  if (registration != nullptr &&
      registration->nonrefreshable_access_token_lifetime.has_value() &&
      *registration->nonrefreshable_access_token_lifetime != 0) {
    throw ConfigError(
        "nonrefreshable_access_token_lifetime cannot be set when OAuth delegation is enabled",
        {"nonrefreshable_access_token_lifetime"});
  }

  if (registration != nullptr && registration->session_lifetime.has_value() &&
      *registration->session_lifetime != 0) {
    throw ConfigError(
        "session_lifetime cannot be set when OAuth delegation is enabled",
        {"session_lifetime"});
  }

  if (registration != nullptr && registration->enable_3pid_changes) {
    throw ConfigError(
        "enable_3pid_changes cannot be enabled when OAuth delegation is enabled",
        {"enable_3pid_changes"});
  }
}

std::string MasConfig::secret() const {
  if (secret_.has_value()) {
    return *secret_;
  }
  if (secret_path_.has_value()) {
    return read_secret_from_file_once(
        *secret_path_, {"matrix_authentication_service", "secret_path"});
  }
  throw std::runtime_error(
      "Neither `secret` nor `secret_path` are set, this is a bug.");
}

std::string MasConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

}  // namespace pcp::config
