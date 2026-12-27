#include "pcp/config/sso_oidc_saml.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cctype>
#include <cstddef>
#include <map>
#include <memory>
#include <set>
#include <stdexcept>
#include <utility>

namespace pcp::config {

namespace {

// Вычисляет нормализованный public_baseurl с завершающим '/'.
std::string resolve_public_baseurl(const RootConfig* root, const YAML::Node& config) {
  std::string base;
  if (root != nullptr && root->public_baseurl.has_value() &&
      !root->public_baseurl->empty()) {
    base = *root->public_baseurl;
  } else if (auto cfg_base = yaml_get_optional_string(config, "public_baseurl");
             cfg_base.has_value() && !cfg_base->empty()) {
    base = std::move(*cfg_base);
  } else {
    std::string server_name;
    if (root != nullptr && !root->server_name.empty()) {
      server_name = root->server_name;
    } else {
      server_name = yaml_get_string(config, "server_name", "");
    }
    if (!server_name.empty()) {
      base = "https://" + server_name + "/";
    }
  }
  if (!base.empty() && base.back() != '/') {
    base.push_back('/');
  }
  return base;
}

// Удаляет только завершающие символы перевода строки '\n' (аналог str.rstrip("\n")).
std::string rstrip_newlines(std::string value) {
  while (!value.empty() && value.back() == '\n') {
    value.pop_back();
  }
  return value;
}

// Возвращает встроенный резервный HTML-шаблон SSO, если каталог res/templates отсутствует на диске.
std::optional<std::string> builtin_sso_template_source(std::string_view filename) {
  if (filename == "sso_login_idp_picker.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Choose an identity provider</title></head><body>"
        "<h1>Continue with</h1>"
        "{% for provider in providers %}<a href=\"{{ provider.url }}\">{{ provider.name }}</a>{% endfor %}"
        "</body></html>");
  }
  if (filename == "sso_redirect_confirm.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Confirm redirect</title></head><body>"
        "<p>Continue to <a href=\"{{ redirect_url }}\">{{ display_url }}</a></p>"
        "</body></html>");
  }
  if (filename == "sso_auth_confirm.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Confirm authentication</title></head><body>"
        "<p>Continue to authenticate your account {{ user_id }}.</p>"
        "<a href=\"{{ redirect_url }}\">Continue</a>"
        "</body></html>");
  }
  if (filename == "sso_error.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>SSO Error</title></head><body>"
        "<h1>{{ error }}</h1><p>{{ error_description }}</p>"
        "</body></html>");
  }
  if (filename == "sso_account_deactivated.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>SSO account deactivated</title></head><body>"
        "<div class=\"error_page\"><header>"
        "<h1>Your account has been deactivated</h1>"
        "<p><strong>No account found</strong></p>"
        "<p>Your account might have been deactivated by the server administrator. "
        "You can either try to create a new account or contact the server's administrator.</p>"
        "</header></div></body></html>");
  }
  if (filename == "sso_auth_success.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Authentication successful</title></head><body>"
        "<header><h1>Thank you</h1>"
        "<p>Now we know it's you, you can close this window and return to the application.</p>"
        "</header></body></html>");
  }
  if (filename == "sso_auth_bad_user.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Authentication failed</title></head><body>"
        "<h1>Authentication failed</h1>"
        "<p>The authenticated account does not match the expected user.</p>"
        "</body></html>");
  }
  return std::nullopt;
}

// Загружает SSO-шаблоны с диска (проверяя существование пользовательских каталогов)
// и при отсутствии res/templates на диске подставляет встроенные шаблоны.
std::vector<LoadedTemplate> load_sso_templates_with_fallback(
    const Config& cfg,
    const std::vector<std::string>& filenames,
    const std::optional<std::vector<std::string>>& custom_dirs) {
  std::vector<std::string> search_dirs;
  if (custom_dirs.has_value()) {
    for (const auto& dir : *custom_dirs) {
      if (!Config::path_exists(dir)) {
        throw ConfigError("Configured template directory does not exist: " + dir);
      }
      search_dirs.push_back(dir);
    }
  }

  try {
    return cfg.read_templates(filenames, custom_dirs);
  } catch (const ConfigError&) {
    search_dirs.push_back(cfg.default_template_dir);

    pcp::util::TemplateConfig tpl_config;
    if (cfg.root() != nullptr) {
      tpl_config.server_name = cfg.root()->server_name;
      tpl_config.public_baseurl = cfg.root()->public_baseurl;
    }

    auto renderer = std::make_shared<pcp::util::TemplateRenderer>(
        pcp::util::TemplateRenderer::build_env(search_dirs, tpl_config));

    std::vector<LoadedTemplate> loaded;
    loaded.reserve(filenames.size());
    for (const auto& filename : filenames) {
      try {
        std::string source = renderer->load_template_source(filename);
        loaded.push_back(LoadedTemplate{filename, std::move(source), renderer});
      } catch (const pcp::util::TemplateError& e) {
        auto fallback = builtin_sso_template_source(filename);
        if (!fallback.has_value()) {
          throw ConfigError("Unable to load template '" + filename + "'", {}, e);
        }
        renderer->add_template(filename, *fallback);
        loaded.push_back(LoadedTemplate{filename, std::move(*fallback), renderer});
      }
    }
    return loaded;
  }
}

// Проверяет синтаксис Jinja2-шаблона с помощью TemplateRenderer.
void validate_jinja_template_syntax(std::string_view template_source,
                                    const std::vector<std::string>& error_path) {
  try {
    pcp::util::TemplateRenderer renderer;
    // Пробный рендеринг с пустым user-объектом проверяет лексическую и синтаксическую корректность.
    (void)renderer.render_string(
        template_source, pcp::Json{{"user", pcp::Json::object()}});
  } catch (const pcp::util::TemplateError& e) {
    throw ConfigError("invalid jinja template", error_path, e);
  } catch (const std::exception& e) {
    throw ConfigError("invalid jinja template", error_path, e);
  }
}

// Отображение dotreplace для DefaultSamlMappingProvider (synapse/handlers/saml.py).
std::string dot_replace_for_mxid(std::string_view username) {
  std::string out;
  out.reserve(username.size());
  for (const char ch : username) {
    const char lower =
        static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
    if (pcp::types::MXID_LOCALPART_ALLOWED_CHARACTERS.find(lower) !=
        std::string_view::npos) {
      out.push_back(lower);
    } else {
      out.push_back('.');
    }
  }
  // Обычные MXID не могут начинаться с подчёркивания (re.sub("^_", "", username)).
  if (!out.empty() && out.front() == '_') {
    out.erase(out.begin());
  }
  return out;
}

// Извлекает std::map<std::string, std::string> из JSON-объекта.
std::map<std::string, std::string> json_object_to_string_map(
    const pcp::Json& obj,
    const std::vector<std::string>& config_path) {
  if (!obj.is_object()) {
    throw ConfigError("Expected a mapping", config_path);
  }
  std::map<std::string, std::string> out;
  for (auto it = obj.begin(); it != obj.end(); ++it) {
    if (!it.value().is_string()) {
      auto item_path = config_path;
      item_path.push_back(it.key());
      throw ConfigError("Expected a string value", std::move(item_path));
    }
    out.emplace(it.key(), it.value().get<std::string>());
  }
  return out;
}

// Извлекает std::vector<std::string> из JSON-массива.
std::vector<std::string> json_array_to_string_list(
    const pcp::Json& arr,
    const std::vector<std::string>& config_path) {
  if (!arr.is_array()) {
    throw ConfigError("Expected a list of strings", config_path);
  }
  std::vector<std::string> out;
  out.reserve(arr.size());
  for (std::size_t i = 0; i < arr.size(); ++i) {
    if (!arr[i].is_string()) {
      auto item_path = config_path;
      item_path.push_back("<item " + std::to_string(i) + ">");
      throw ConfigError("Expected a string", std::move(item_path));
    }
    out.push_back(arr[i].get<std::string>());
  }
  return out;
}

}  // namespace

// ============================================================================
// SsoAttributeRequirement и SSOConfig (synapse/config/sso.py)
// ============================================================================

const pcp::Json& SsoAttributeRequirement::json_schema() {
  static const pcp::Json schema = {
      {"type", "object"},
      {"properties",
       {
           {"attribute", {{"type", "string"}}},
           {"value", {{"type", "string"}}},
           {"one_of", {{"type", "array"}, {"items", {{"type", "string"}}}}},
       }},
      {"required", pcp::Json::array({"attribute"})},
  };
  return schema;
}

SsoAttributeRequirement SsoAttributeRequirement::from_json(const pcp::Json& j) {
  SsoAttributeRequirement req;
  req.attribute = j.at("attribute").get<std::string>();
  if (j.contains("value") && !j.at("value").is_null()) {
    req.value = j.at("value").get<std::string>();
  }
  if (j.contains("one_of") && !j.at("one_of").is_null()) {
    req.one_of = j.at("one_of").get<std::vector<std::string>>();
  }
  return req;
}

pcp::Json SsoAttributeRequirement::to_json() const {
  pcp::Json obj = {{"attribute", attribute}};
  if (value.has_value()) {
    obj["value"] = *value;
  }
  if (one_of.has_value()) {
    obj["one_of"] = *one_of;
  }
  return obj;
}

bool SsoAttributeRequirement::matches(const std::vector<std::string>& values) const {
  if (values.empty()) {
    return false;
  }
  if (value.has_value()) {
    return std::find(values.begin(), values.end(), *value) != values.end();
  }
  if (one_of.has_value()) {
    for (const auto& candidate : values) {
      if (std::find(one_of->begin(), one_of->end(), candidate) != one_of->end()) {
        return true;
      }
    }
    return false;
  }
  return true;
}

SSOConfig::SSOConfig(RootConfig* root_config) : Config(root_config) {}

void SSOConfig::reset() {
  sso_template_dir = std::nullopt;
  sso_login_idp_picker_template = LoadedTemplate{};
  sso_redirect_confirm_template = LoadedTemplate{};
  sso_auth_confirm_template = LoadedTemplate{};
  sso_error_template = LoadedTemplate{};
  sso_account_deactivated_template.clear();
  sso_auth_success_template.clear();
  sso_auth_bad_user_template = LoadedTemplate{};
  sso_client_whitelist.clear();
  sso_update_profile_information = false;
}

void SSOConfig::read_config(const YAML::Node& config,
                            const std::string& /*config_dir_path*/) {
  reset();

  YAML::Node sso_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "sso") && !yaml_is_null(config["sso"])) {
    if (!config["sso"].IsMap()) {
      throw ConfigError("Expected a mapping", {"sso"});
    }
    sso_config = config["sso"];
  }

  // Устаревшая секционная настройка sso.template_dir.
  sso_template_dir = yaml_get_optional_string(sso_config, "template_dir", {"sso"});
  if (sso_template_dir.has_value()) {
    pcp::logging::get_logger("pcp.config.sso")
        ->warning(std::string(SSO_LEGACY_TEMPLATE_DIR_WARNING));
  }

  std::vector<std::string> custom_dirs;
  if (auto global_tpl_dir =
          yaml_get_optional_string(config, "custom_template_directory");
      global_tpl_dir.has_value() && !global_tpl_dir->empty()) {
    custom_dirs.push_back(abspath(*global_tpl_dir));
  }
  if (sso_template_dir.has_value() && !sso_template_dir->empty()) {
    custom_dirs.push_back(*sso_template_dir);
  }

  auto templates = load_sso_templates_with_fallback(
      *this,
      {
          "sso_login_idp_picker.html",
          "sso_redirect_confirm.html",
          "sso_auth_confirm.html",
          "sso_error.html",
          "sso_account_deactivated.html",
          "sso_auth_success.html",
          "sso_auth_bad_user.html",
      },
      custom_dirs.empty()
          ? std::nullopt
          : std::optional<std::vector<std::string>>(std::move(custom_dirs)));

  sso_login_idp_picker_template = std::move(templates[0]);
  sso_redirect_confirm_template = std::move(templates[1]);
  sso_auth_confirm_template = std::move(templates[2]);
  sso_error_template = std::move(templates[3]);
  // Эти два шаблона не имеют плейсхолдеров и рендерятся сразу при чтении конфигурации.
  sso_account_deactivated_template = templates[4].render();
  sso_auth_success_template = templates[5].render();
  sso_auth_bad_user_template = std::move(templates[6]);

  sso_client_whitelist = yaml_get_string_list(sso_config, "client_whitelist", {}, {"sso"});
  sso_update_profile_information =
      yaml_get_bool(sso_config, "update_profile_information", false, {"sso"});

  // Автоматически добавляем URL fallback-логина сервера в белый список перенаправлений.
  const std::string login_fallback_url =
      resolve_public_baseurl(root_, config) + "_matrix/static/client/login";
  sso_client_whitelist.push_back(login_fallback_url);
}

std::string SSOConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

// ============================================================================
// Схемы и классы OIDC (synapse/config/oidc.py)
// ============================================================================

const pcp::Json& oidc_provider_config_schema() {
  static const pcp::Json schema = {
      {"type", "object"},
      {"required", pcp::Json::array({"issuer", "client_id"})},
      {"properties",
       {
           {"idp_id",
            {
                {"type", "string"},
                {"minLength", 1},
                // MSC2858 допускает до 255 символов, но Synapse добавляет префикс "oidc-".
                {"maxLength", 250},
                {"pattern", "^[A-Za-z0-9._~-]+$"},
            }},
           {"idp_name", {{"type", "string"}}},
           {"idp_icon", {{"type", "string"}}},
           {"idp_brand",
            {
                {"type", "string"},
                {"minLength", 1},
                {"maxLength", 255},
                {"pattern", "^[a-z][a-z0-9_.-]*$"},
            }},
           {"discover", {{"type", "boolean"}}},
           {"issuer", {{"type", "string"}}},
           {"client_id", {{"type", "string"}}},
           {"client_secret", {{"type", "string"}}},
           {"client_secret_jwt_key",
            {
                {"type", "object"},
                {"required", pcp::Json::array({"jwt_header"})},
                {"oneOf",
                 pcp::Json::array({
                     pcp::Json{{"required", pcp::Json::array({"key"})}},
                     pcp::Json{{"required", pcp::Json::array({"key_file"})}},
                 })},
                {"properties",
                 {
                     {"key", {{"type", "string"}}},
                     {"key_file", {{"type", "string"}}},
                     {"jwt_header",
                      {
                          {"type", "object"},
                          {"required", pcp::Json::array({"alg"})},
                          {"properties", {{"alg", {{"type", "string"}}}}},
                          {"additionalProperties", {{"type", "string"}}},
                      }},
                     {"jwt_payload",
                      {
                          {"type", "object"},
                          {"additionalProperties", {{"type", "string"}}},
                      }},
                 }},
            }},
           {"client_auth_method",
            {
                {"type", "string"},
                {"enum",
                 pcp::Json::array(
                     {"client_secret_basic", "client_secret_post", "none"})},
            }},
           {"pkce_method",
            {
                {"type", "string"},
                {"enum", pcp::Json::array({"auto", "always", "never"})},
            }},
           {"id_token_signing_alg_values_supported",
            {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"scopes", {{"type", "array"}, {"items", {{"type", "string"}}}}},
           {"authorization_endpoint", {{"type", "string"}}},
           {"token_endpoint", {{"type", "string"}}},
           {"userinfo_endpoint", {{"type", "string"}}},
           {"jwks_uri", {{"type", "string"}}},
           {"skip_verification", {{"type", "boolean"}}},
           {"backchannel_logout_enabled", {{"type", "boolean"}}},
           {"backchannel_logout_ignore_sub", {{"type", "boolean"}}},
           {"user_profile_method",
            {
                {"type", "string"},
                {"enum", pcp::Json::array({"auto", "userinfo_endpoint"})},
            }},
           {"redirect_uri", {{"type", pcp::Json::array({"string", "null"})}}},
           {"allow_existing_users", {{"type", "boolean"}}},
           {"user_mapping_provider", {{"type", pcp::Json::array({"object", "null"})}}},
           {"attribute_requirements",
            {{"type", "array"}, {"items", SsoAttributeRequirement::json_schema()}}},
           {"enable_registration", {{"type", "boolean"}}},
       }},
  };
  return schema;
}

const pcp::Json& oidc_provider_config_with_id_schema() {
  static const pcp::Json schema = {
      {"allOf",
       pcp::Json::array({
           oidc_provider_config_schema(),
           pcp::Json{{"required", pcp::Json::array({"idp_id", "idp_name"})}},
       })},
  };
  return schema;
}

const pcp::Json& oidc_provider_list_schema() {
  static const pcp::Json schema = {
      {"oneOf",
       pcp::Json::array({
           pcp::Json{{"type", "null"}},
           pcp::Json{
               {"type", "array"}, {"items", oidc_provider_config_with_id_schema()}},
       })},
  };
  return schema;
}

const pcp::Json& oidc_config_schema() {
  static const pcp::Json schema = {
      {"oneOf",
       pcp::Json::array({
           pcp::Json{{"type", "null"}},
           pcp::Json{{"type", "object"}},
       })},
  };
  return schema;
}

const pcp::Json& oidc_main_config_schema() {
  static const pcp::Json schema = {
      {"type", "object"},
      {"properties",
       {
           {"oidc_config", oidc_config_schema()},
           {"oidc_providers", oidc_provider_list_schema()},
       }},
  };
  return schema;
}

JinjaOidcMappingConfig JinjaOidcMappingConfig::parse_config(const pcp::Json& config) {
  if (!config.is_object()) {
    throw ConfigError("must be a dict");
  }

  auto parse_template_with_claim =
      [&](const std::string& option_name, const std::string& default_claim) -> std::string {
    const std::string template_name = option_name + "_template";
    std::string tpl;
    if (config.contains(template_name) && !config.at(template_name).is_null()) {
      if (!config.at(template_name).is_string()) {
        throw ConfigError("invalid jinja template", {template_name});
      }
      tpl = config.at(template_name).get<std::string>();
    }
    if (tpl.empty()) {
      // Преобразование устаревшей опции *_claim в шаблон Jinja2.
      const std::string claim_key = option_name + "_claim";
      std::string claim = default_claim;
      if (config.contains(claim_key) && !config.at(claim_key).is_null()) {
        if (!config.at(claim_key).is_string()) {
          throw ConfigError("invalid jinja template", {template_name});
        }
        claim = config.at(claim_key).get<std::string>();
      }
      tpl = "{{ user." + claim + " }}";
    }
    validate_jinja_template_syntax(tpl, {template_name});
    return tpl;
  };

  auto parse_optional_template =
      [&](const std::string& option_name) -> std::optional<std::string> {
    if (!config.contains(option_name)) {
      return std::nullopt;
    }
    if (!config.at(option_name).is_string()) {
      throw ConfigError("invalid jinja template", {option_name});
    }
    const std::string tpl = config.at(option_name).get<std::string>();
    validate_jinja_template_syntax(tpl, {option_name});
    return tpl;
  };

  JinjaOidcMappingConfig out;
  out.subject_template = parse_template_with_claim("subject", "sub");
  out.picture_template = parse_template_with_claim("picture", "picture");
  out.localpart_template = parse_optional_template("localpart_template");
  out.display_name_template = parse_optional_template("display_name_template");
  out.email_template = parse_optional_template("email_template");

  if (config.contains("extra_attributes")) {
    const pcp::Json& extra_raw = config.at("extra_attributes");
    if (!extra_raw.is_null()) {
      if (!extra_raw.is_object()) {
        throw ConfigError("must be a dict", {"extra_attributes"});
      }
      for (auto it = extra_raw.begin(); it != extra_raw.end(); ++it) {
        if (!it.value().is_string()) {
          throw ConfigError("invalid jinja template", {"extra_attributes", it.key()});
        }
        const std::string tpl = it.value().get<std::string>();
        validate_jinja_template_syntax(tpl, {"extra_attributes", it.key()});
        out.extra_attributes.emplace(it.key(), tpl);
      }
    }
  }

  if (config.contains("confirm_localpart") && !config.at("confirm_localpart").is_null()) {
    if (!config.at("confirm_localpart").is_boolean()) {
      throw ConfigError("must be a bool", {"confirm_localpart"});
    }
    out.confirm_localpart = config.at("confirm_localpart").get<bool>();
  } else {
    out.confirm_localpart = false;
  }

  return out;
}

pcp::Json JinjaOidcMappingConfig::to_json() const {
  pcp::Json obj = {
      {"subject_template", subject_template},
      {"picture_template", picture_template},
      {"confirm_localpart", confirm_localpart},
      {"extra_attributes", extra_attributes},
  };
  if (localpart_template.has_value()) {
    obj["localpart_template"] = *localpart_template;
  }
  if (display_name_template.has_value()) {
    obj["display_name_template"] = *display_name_template;
  }
  if (email_template.has_value()) {
    obj["email_template"] = *email_template;
  }
  return obj;
}

OidcProviderConfig OidcProviderConfig::parse_dict(
    const pcp::Json& oidc_config,
    const std::vector<std::string>& config_path) {
  auto child_path = [&](std::string_view key) {
    std::vector<std::string> p = config_path;
    p.emplace_back(key);
    return p;
  };

  // Разбор и валидация user_mapping_provider.
  pcp::Json ump_config = pcp::Json::object();
  if (oidc_config.contains("user_mapping_provider") &&
      !oidc_config.at("user_mapping_provider").is_null()) {
    ump_config = oidc_config.at("user_mapping_provider");
  }
  if (!ump_config.contains("module") || ump_config.at("module").is_null()) {
    ump_config["module"] = std::string(DEFAULT_OIDC_USER_MAPPING_PROVIDER);
  }
  if (ump_config.at("module").is_string() &&
      ump_config.at("module").get<std::string>() == LEGACY_OIDC_USER_MAPPING_PROVIDER) {
    ump_config["module"] = std::string(DEFAULT_OIDC_USER_MAPPING_PROVIDER);
  }
  if (!ump_config.contains("config") || ump_config.at("config").is_null()) {
    ump_config["config"] = pcp::Json::object();
  }

  const auto ump_path = child_path("user_mapping_provider");
  if (!ump_config.at("module").is_string()) {
    auto mod_path = ump_path;
    mod_path.emplace_back("module");
    throw ConfigError("expected a string", std::move(mod_path));
  }

  const std::string ump_module_name = ump_config.at("module").get<std::string>();
  pcp::Json ump_parsed_config = pcp::Json::object();
  std::optional<JinjaOidcMappingConfig> parsed_jinja;

  if (pcp::util::ModuleRegistry::instance().has_module(ump_module_name)) {
    try {
      auto loaded = pcp::util::load_module(ump_config, ump_path);
      ump_parsed_config = std::move(loaded.parsed_config);
    } catch (const pcp::util::ConfigError& e) {
      throw ConfigError(e);
    }
  } else if (ump_module_name == DEFAULT_OIDC_USER_MAPPING_PROVIDER) {
    auto cfg_prefix = ump_path;
    cfg_prefix.emplace_back("config");
    try {
      parsed_jinja = JinjaOidcMappingConfig::parse_config(ump_config.at("config"));
      ump_parsed_config = parsed_jinja->to_json();
    } catch (const ConfigError& e) {
      throw wrap_config_error(
          "Failed to parse config for module '" + ump_module_name + "'",
          cfg_prefix,
          e);
    } catch (const std::exception& e) {
      throw ConfigError(
          "Failed to parse config for module '" + ump_module_name + "'",
          cfg_prefix,
          e);
    }
  } else {
    try {
      auto loaded = pcp::util::load_module(ump_config, ump_path);
      ump_parsed_config = std::move(loaded.parsed_config);
    } catch (const pcp::util::ConfigError& e) {
      throw ConfigError(e);
    }
  }

  // Префиксирование idp_id ("oidc" сохраняется без префикса для обратной совместимости).
  std::string idp_id = "oidc";
  if (oidc_config.contains("idp_id") && !oidc_config.at("idp_id").is_null()) {
    idp_id = oidc_config.at("idp_id").get<std::string>();
  }
  if (idp_id != "oidc") {
    idp_id = "oidc-" + idp_id;
  }

  // По MSC2858 поле idp_icon должно быть корректным MXC URI.
  std::optional<std::string> idp_icon;
  if (oidc_config.contains("idp_icon") && !oidc_config.at("idp_icon").is_null()) {
    idp_icon = oidc_config.at("idp_icon").get<std::string>();
    try {
      (void)pcp::util::parse_and_validate_mxc_uri(*idp_icon);
    } catch (const std::exception& e) {
      throw ConfigError("idp_icon must be a valid MXC URI", child_path("idp_icon"), e);
    }
  }

  // Ключ подписи JWT для client_secret_jwt_key.
  std::optional<OidcProviderClientSecretJwtKey> client_secret_jwt_key;
  if (oidc_config.contains("client_secret_jwt_key") &&
      !oidc_config.at("client_secret_jwt_key").is_null()) {
    const pcp::Json& jwt_key_cfg = oidc_config.at("client_secret_jwt_key");
    const auto jwt_key_path = child_path("client_secret_jwt_key");
    if (!jwt_key_cfg.is_object()) {
      throw ConfigError("Expected a mapping", jwt_key_path);
    }
    const bool has_key_file =
        jwt_key_cfg.contains("key_file") && jwt_key_cfg.at("key_file").is_string() &&
        !jwt_key_cfg.at("key_file").get_ref<const std::string&>().empty();
    const bool has_key =
        jwt_key_cfg.contains("key") && jwt_key_cfg.at("key").is_string();
    if (has_key == has_key_file) {
      throw ConfigError(
          "client_secret_jwt_key must specify exactly one of 'key' or 'key_file'",
          jwt_key_path);
    }
    std::string key;
    if (has_key_file) {
      key = read_file(jwt_key_cfg.at("key_file").get<std::string>(), jwt_key_path);
    } else {
      key = jwt_key_cfg.at("key").get<std::string>();
    }
    auto jwt_header_path = jwt_key_path;
    jwt_header_path.emplace_back("jwt_header");
    if (!jwt_key_cfg.contains("jwt_header") || !jwt_key_cfg.at("jwt_header").is_object()) {
      throw ConfigError("'jwt_header' is a required property", jwt_key_path);
    }
    auto jwt_payload_path = jwt_key_path;
    jwt_payload_path.emplace_back("jwt_payload");

    std::map<std::string, std::string> payload;
    if (jwt_key_cfg.contains("jwt_payload") && !jwt_key_cfg.at("jwt_payload").is_null()) {
      payload = json_object_to_string_map(jwt_key_cfg.at("jwt_payload"), jwt_payload_path);
    }

    client_secret_jwt_key = OidcProviderClientSecretJwtKey{
        std::move(key),
        json_object_to_string_map(jwt_key_cfg.at("jwt_header"), jwt_header_path),
        std::move(payload),
    };
  }

  // Требования к атрибутам userinfo.
  std::vector<SsoAttributeRequirement> attribute_requirements;
  if (oidc_config.contains("attribute_requirements") &&
      oidc_config.at("attribute_requirements").is_array()) {
    for (const auto& req_json : oidc_config.at("attribute_requirements")) {
      attribute_requirements.push_back(SsoAttributeRequirement::from_json(req_json));
    }
  }

  // Взаимоисключающее чтение client_secret или client_secret_path.
  std::optional<std::string> client_secret;
  if (oidc_config.contains("client_secret") &&
      !oidc_config.at("client_secret").is_null()) {
    client_secret = oidc_config.at("client_secret").get<std::string>();
  }
  if (oidc_config.contains("client_secret_path") &&
      !oidc_config.at("client_secret_path").is_null()) {
    if (!oidc_config.at("client_secret_path").is_string()) {
      throw ConfigError(
          "client_secret_path must be a string", child_path("client_secret_path"));
    }
    if (!client_secret.has_value()) {
      client_secret = rstrip_newlines(read_file(
          oidc_config.at("client_secret_path").get<std::string>(),
          child_path("client_secret_path")));
    } else {
      throw ConfigError(
          "Cannot specify both client_secret and client_secret_path",
          child_path("client_secret"));
    }
  }

  // Если ни client_secret, ни client_secret_jwt_key не заданы, auth method обязан быть "none".
  std::optional<std::string> client_auth_method;
  if (oidc_config.contains("client_auth_method") &&
      !oidc_config.at("client_auth_method").is_null()) {
    client_auth_method = oidc_config.at("client_auth_method").get<std::string>();
  }
  if (!client_secret.has_value() && !client_secret_jwt_key.has_value()) {
    if (!client_auth_method.has_value()) {
      client_auth_method = "none";
    } else if (*client_auth_method != "none") {
      throw ConfigError(
          "No 'client_secret' is set in OIDC config, and 'client_auth_method' is not "
          "set to 'none'");
    }
  }
  if (!client_auth_method.has_value()) {
    client_auth_method = "client_secret_basic";
  }

  auto opt_str = [&](const char* key) -> std::optional<std::string> {
    if (oidc_config.contains(key) && !oidc_config.at(key).is_null()) {
      return oidc_config.at(key).get<std::string>();
    }
    return std::nullopt;
  };
  auto get_str = [&](const char* key, std::string def) -> std::string {
    if (oidc_config.contains(key) && !oidc_config.at(key).is_null()) {
      return oidc_config.at(key).get<std::string>();
    }
    return def;
  };
  auto get_bool = [&](const char* key, bool def) -> bool {
    if (oidc_config.contains(key) && !oidc_config.at(key).is_null()) {
      return oidc_config.at(key).get<bool>();
    }
    return def;
  };

  if (!oidc_config.contains("issuer") || !oidc_config.at("issuer").is_string()) {
    throw ConfigError("'issuer' is a required property", config_path);
  }
  if (!oidc_config.contains("client_id") || !oidc_config.at("client_id").is_string()) {
    throw ConfigError("'client_id' is a required property", config_path);
  }

  OidcProviderConfig provider;
  provider.idp_id = std::move(idp_id);
  provider.idp_name = get_str("idp_name", "OIDC");
  provider.idp_icon = std::move(idp_icon);
  provider.idp_brand = opt_str("idp_brand");
  provider.discover = get_bool("discover", true);
  provider.issuer = oidc_config.at("issuer").get<std::string>();
  provider.client_id = oidc_config.at("client_id").get<std::string>();
  provider.client_secret = std::move(client_secret);
  provider.client_secret_jwt_key = std::move(client_secret_jwt_key);
  provider.client_auth_method = std::move(*client_auth_method);
  provider.pkce_method = get_str("pkce_method", "auto");

  if (oidc_config.contains("id_token_signing_alg_values_supported") &&
      !oidc_config.at("id_token_signing_alg_values_supported").is_null()) {
    provider.id_token_signing_alg_values_supported = json_array_to_string_list(
        oidc_config.at("id_token_signing_alg_values_supported"),
        child_path("id_token_signing_alg_values_supported"));
  }

  if (oidc_config.contains("scopes") && !oidc_config.at("scopes").is_null()) {
    provider.scopes =
        json_array_to_string_list(oidc_config.at("scopes"), child_path("scopes"));
  } else {
    provider.scopes = {"openid"};
  }

  provider.authorization_endpoint = opt_str("authorization_endpoint");
  provider.token_endpoint = opt_str("token_endpoint");
  provider.userinfo_endpoint = opt_str("userinfo_endpoint");
  provider.jwks_uri = opt_str("jwks_uri");
  provider.backchannel_logout_enabled = get_bool("backchannel_logout_enabled", false);
  provider.backchannel_logout_ignore_sub =
      get_bool("backchannel_logout_ignore_sub", false);
  provider.skip_verification = get_bool("skip_verification", false);
  provider.user_profile_method = get_str("user_profile_method", "auto");
  provider.redirect_uri = opt_str("redirect_uri");
  provider.allow_existing_users = get_bool("allow_existing_users", false);
  provider.user_mapping_provider_class = ump_module_name;
  provider.user_mapping_provider_config = std::move(ump_parsed_config);
  provider.parsed_jinja_mapping_config = std::move(parsed_jinja);
  provider.attribute_requirements = std::move(attribute_requirements);
  provider.enable_registration = get_bool("enable_registration", true);

  if (oidc_config.contains("additional_authorization_parameters") &&
      !oidc_config.at("additional_authorization_parameters").is_null()) {
    provider.additional_authorization_parameters = json_object_to_string_map(
        oidc_config.at("additional_authorization_parameters"),
        child_path("additional_authorization_parameters"));
  }
  if (oidc_config.contains("passthrough_authorization_parameters") &&
      !oidc_config.at("passthrough_authorization_parameters").is_null()) {
    provider.passthrough_authorization_parameters = json_array_to_string_list(
        oidc_config.at("passthrough_authorization_parameters"),
        child_path("passthrough_authorization_parameters"));
  }

  return provider;
}

OidcConfig::OidcConfig(RootConfig* root_config) : Config(root_config) {}

void OidcConfig::reset() {
  oidc_providers.clear();
  oidc_callback_url.clear();
}

void OidcConfig::read_config(const YAML::Node& config,
                             const std::string& /*config_dir_path*/) {
  reset();

  // Валидируем только относящиеся к OIDC верхнеуровневые ключи по MAIN_CONFIG_SCHEMA.
  pcp::Json oidc_root = pcp::Json::object();
  if (yaml_has_key(config, "oidc_config")) {
    oidc_root["oidc_config"] = yaml_to_json(config["oidc_config"]);
  }
  if (yaml_has_key(config, "oidc_providers")) {
    oidc_root["oidc_providers"] = yaml_to_json(config["oidc_providers"]);
  }
  validate_config(oidc_main_config_schema(), oidc_root, {});

  if (oidc_root.contains("oidc_providers") && oidc_root.at("oidc_providers").is_array()) {
    const auto& providers = oidc_root.at("oidc_providers");
    for (std::size_t i = 0; i < providers.size(); ++i) {
      oidc_providers.push_back(OidcProviderConfig::parse_dict(
          providers[i], {"oidc_providers", "<item " + std::to_string(i) + ">"}));
    }
  }

  // Обратная совместимость с одиночным словарём `oidc_config` при `enabled: true`.
  if (oidc_root.contains("oidc_config") && oidc_root.at("oidc_config").is_object()) {
    const auto& single_cfg = oidc_root.at("oidc_config");
    const bool single_enabled = single_cfg.contains("enabled") &&
                                single_cfg.at("enabled").is_boolean() &&
                                single_cfg.at("enabled").get<bool>();
    if (single_enabled) {
      validate_config(oidc_provider_config_schema(), single_cfg, {"oidc_config"});
      oidc_providers.push_back(
          OidcProviderConfig::parse_dict(single_cfg, {"oidc_config"}));
    }
  }

  if (oidc_providers.empty()) {
    return;
  }

  // Проверка отсутствия дублирующихся idp_id среди всех OIDC-провайдеров.
  std::map<std::string, std::size_t> counts;
  for (const auto& p : oidc_providers) {
    ++counts[p.idp_id];
  }
  for (const auto& [idp_id, count] : counts) {
    if (count > 1) {
      throw ConfigError("Multiple OIDC providers have the idp_id '" + idp_id + "'.");
    }
  }

  oidc_callback_url =
      resolve_public_baseurl(root_, config) + "_synapse/client/oidc/callback";
}

std::string OidcConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

// ============================================================================
// SAML2Config (synapse/config/saml2.py)
// ============================================================================

const pcp::Json& saml2_attribute_requirements_schema() {
  static const pcp::Json schema = {
      {"type", "array"},
      {"items", SsoAttributeRequirement::json_schema()},
  };
  return schema;
}

void saml2_dict_merge(const pcp::Json& merge_dict, pcp::Json& into_dict) {
  if (!merge_dict.is_object() || !into_dict.is_object()) {
    return;
  }
  for (auto it = merge_dict.begin(); it != merge_dict.end(); ++it) {
    const std::string& k = it.key();
    const pcp::Json& v = it.value();
    auto existing = into_dict.find(k);
    if (existing == into_dict.end()) {
      into_dict[k] = v;
      continue;
    }
    if (v.is_object() && existing->is_object()) {
      saml2_dict_merge(v, *existing);
      continue;
    }
    *existing = v;
  }
}

SamlMappingConfig SamlMappingConfig::parse_config(const pcp::Json& config) {
  if (!config.is_object()) {
    throw ConfigError("saml2_config.user_mapping_provider.config must be a mapping");
  }

  SamlMappingConfig out;
  if (config.contains("mxid_source_attribute") &&
      !config.at("mxid_source_attribute").is_null()) {
    if (!config.at("mxid_source_attribute").is_string()) {
      throw ConfigError(
          "saml2_config.user_mapping_provider.config.mxid_source_attribute must be a "
          "string");
    }
    out.mxid_source_attribute = config.at("mxid_source_attribute").get<std::string>();
  }

  if (config.contains("mxid_mapping") && !config.at("mxid_mapping").is_null()) {
    if (!config.at("mxid_mapping").is_string()) {
      throw ConfigError(
          "saml2_config.user_mapping_provider.config: invalid mxid_mapping value");
    }
    out.mxid_mapping = config.at("mxid_mapping").get<std::string>();
  }

  if (out.mxid_mapping != "hexencode" && out.mxid_mapping != "dotreplace") {
    throw ConfigError(
        "saml2_config.user_mapping_provider.config: '" + out.mxid_mapping +
        "' is not a valid mxid_mapping value");
  }

  return out;
}

std::pair<std::set<std::string>, std::set<std::string>>
SamlMappingConfig::get_saml_attributes(const SamlMappingConfig& config) {
  return {
      {"uid", config.mxid_source_attribute},
      {"displayName", "email"},
  };
}

std::string SamlMappingConfig::map_mxid(std::string_view source) const {
  if (mxid_mapping == "dotreplace") {
    return dot_replace_for_mxid(source);
  }
  return pcp::types::map_username_to_mxid_localpart(source);
}

pcp::Json SamlMappingConfig::to_json() const {
  return pcp::Json{
      {"mxid_source_attribute", mxid_source_attribute},
      {"mxid_mapping", mxid_mapping},
  };
}

SAML2Config::SAML2Config(RootConfig* root_config) : Config(root_config) {}

void SAML2Config::reset() {
  saml2_enabled = false;
  attribute_requirements.clear();
  saml2_grandfathered_mxid_source_attribute = "uid";
  saml2_idp_entityid = std::nullopt;
  idp_name = "SAML";
  idp_icon = std::nullopt;
  idp_brand = std::nullopt;
  saml2_user_mapping_provider_class = std::string(DEFAULT_SAML_USER_MAPPING_PROVIDER);
  saml2_user_mapping_provider_config = pcp::Json::object();
  parsed_default_mapping_config = std::nullopt;
  saml2_sp_config = pcp::Json::object();
  saml2_config_path = std::nullopt;
  saml2_session_lifetime = DEFAULT_SAML_SESSION_LIFETIME_MS;
}

pcp::Json SAML2Config::default_saml_config_dict(
    const std::set<std::string>& required_attributes,
    std::set<std::string> optional_attributes,
    std::string_view public_baseurl) const {
  if (!saml2_grandfathered_mxid_source_attribute.empty()) {
    optional_attributes.insert(saml2_grandfathered_mxid_source_attribute);
  }
  for (const auto& req : required_attributes) {
    optional_attributes.erase(req);
  }

  std::string base(public_baseurl);
  if (!base.empty() && base.back() != '/') {
    base.push_back('/');
  }
  const std::string metadata_url = base + "_synapse/client/saml2/metadata.xml";
  const std::string response_url = base + "_synapse/client/saml2/authn_response";

  pcp::Json req_arr = pcp::Json::array();
  for (const auto& attr : required_attributes) {
    req_arr.push_back(attr);
  }
  pcp::Json opt_arr = pcp::Json::array();
  for (const auto& attr : optional_attributes) {
    opt_arr.push_back(attr);
  }

  return pcp::Json{
      {"entityid", metadata_url},
      {"service",
       {
           {"sp",
            {
                {"endpoints",
                 {
                     {"assertion_consumer_service",
                      pcp::Json::array({pcp::Json::array(
                          {response_url, std::string(SAML2_BINDING_HTTP_POST)})})},
                 }},
                {"required_attributes", std::move(req_arr)},
                {"optional_attributes", std::move(opt_arr)},
            }},
       }},
  };
}

void SAML2Config::read_config(const YAML::Node& config,
                              const std::string& /*config_dir_path*/) {
  reset();

  if (!yaml_has_key(config, "saml2_config") || yaml_is_null(config["saml2_config"])) {
    return;
  }

  const YAML::Node saml2_node = config["saml2_config"];
  if (!saml2_node.IsMap()) {
    throw ConfigError("Expected a mapping", {"saml2_config"});
  }
  if (saml2_node.size() == 0) {
    return;
  }

  if (!yaml_get_bool(saml2_node, "enabled", true, {"saml2_config"})) {
    return;
  }

  const bool has_sp_config =
      yaml_has_key(saml2_node, "sp_config") && !yaml_is_null(saml2_node["sp_config"]) &&
      (!saml2_node["sp_config"].IsMap() || saml2_node["sp_config"].size() > 0);
  const auto config_path_opt =
      yaml_get_optional_string(saml2_node, "config_path", {"saml2_config"});
  const bool has_config_path = config_path_opt.has_value() && !config_path_opt->empty();

  if (!has_sp_config && !has_config_path) {
    return;
  }

  saml2_enabled = true;

  // Валидация attribute_requirements по схеме SAML2.
  pcp::Json attr_reqs_json = pcp::Json::array();
  if (yaml_has_key(saml2_node, "attribute_requirements") &&
      !yaml_is_null(saml2_node["attribute_requirements"])) {
    attr_reqs_json = yaml_to_json(saml2_node["attribute_requirements"]);
  }
  validate_config(
      saml2_attribute_requirements_schema(),
      attr_reqs_json,
      {"saml2_config", "attribute_requirements"});
  for (const auto& item : attr_reqs_json) {
    attribute_requirements.push_back(SsoAttributeRequirement::from_json(item));
  }

  if (yaml_has_key(saml2_node, "grandfathered_mxid_source_attribute")) {
    auto gf = yaml_get_optional_string(
        saml2_node, "grandfathered_mxid_source_attribute", {"saml2_config"});
    saml2_grandfathered_mxid_source_attribute = gf.value_or("");
  } else {
    saml2_grandfathered_mxid_source_attribute = "uid";
  }

  saml2_idp_entityid =
      yaml_get_optional_string(saml2_node, "idp_entityid", {"saml2_config"});
  idp_name = yaml_get_string(saml2_node, "idp_name", "SAML", {"saml2_config"});
  idp_icon = yaml_get_optional_string(saml2_node, "idp_icon", {"saml2_config"});
  idp_brand = yaml_get_optional_string(saml2_node, "idp_brand", {"saml2_config"});

  // Настройка user_mapping_provider (поддержка устаревших опций верхнего уровня).
  pcp::Json ump_dict = pcp::Json::object();
  if (yaml_has_key(saml2_node, "user_mapping_provider") &&
      !yaml_is_null(saml2_node["user_mapping_provider"])) {
    if (!saml2_node["user_mapping_provider"].IsMap()) {
      throw ConfigError("Expected a mapping", {"saml2_config", "user_mapping_provider"});
    }
    ump_dict = yaml_to_json(saml2_node["user_mapping_provider"]);
  }

  if (!ump_dict.contains("module") || ump_dict.at("module").is_null()) {
    ump_dict["module"] = std::string(DEFAULT_SAML_USER_MAPPING_PROVIDER);
  }
  if (ump_dict.at("module").is_string() &&
      ump_dict.at("module").get<std::string>() == LEGACY_SAML_USER_MAPPING_PROVIDER) {
    ump_dict["module"] = std::string(DEFAULT_SAML_USER_MAPPING_PROVIDER);
  }
  if (!ump_dict.contains("config") || ump_dict.at("config").is_null()) {
    ump_dict["config"] = pcp::Json::object();
  }

  auto log = pcp::logging::get_logger("pcp.config.saml2");

  if (ump_dict.at("module").is_string() &&
      ump_dict.at("module").get<std::string>() == DEFAULT_SAML_USER_MAPPING_PROVIDER) {
    if (auto old_src = yaml_get_optional_string(
            saml2_node, "mxid_source_attribute", {"saml2_config"});
        old_src.has_value() && !old_src->empty()) {
      log->warning(
          "The config option saml2_config.mxid_source_attribute is deprecated. "
          "Please use saml2_config.user_mapping_provider.config"
          ".mxid_source_attribute instead.");
      ump_dict["config"]["mxid_source_attribute"] = *old_src;
    }
    if (auto old_map =
            yaml_get_optional_string(saml2_node, "mxid_mapping", {"saml2_config"});
        old_map.has_value() && !old_map->empty()) {
      log->warning(
          "The config option saml2_config.mxid_mapping is deprecated. Please "
          "use saml2_config.user_mapping_provider.config.mxid_mapping instead.");
      ump_dict["config"]["mxid_mapping"] = *old_map;
    }
  }

  const std::vector<std::string> ump_path = {"saml2_config", "user_mapping_provider"};
  if (!ump_dict.at("module").is_string()) {
    throw ConfigError(
        "expected a string", {"saml2_config", "user_mapping_provider", "module"});
  }
  const std::string ump_module_name = ump_dict.at("module").get<std::string>();
  saml2_user_mapping_provider_class = ump_module_name;

  std::set<std::string> required_attrs;
  std::set<std::string> optional_attrs;

  if (pcp::util::ModuleRegistry::instance().has_module(ump_module_name)) {
    try {
      auto loaded = pcp::util::load_module(ump_dict, ump_path);
      saml2_user_mapping_provider_config = std::move(loaded.parsed_config);
    } catch (const pcp::util::ConfigError& e) {
      throw ConfigError(e);
    }
    if (saml2_user_mapping_provider_config.is_object()) {
      if (saml2_user_mapping_provider_config.contains("required_attributes") &&
          saml2_user_mapping_provider_config.at("required_attributes").is_array()) {
        for (const auto& a :
             saml2_user_mapping_provider_config.at("required_attributes")) {
          if (a.is_string()) {
            required_attrs.insert(a.get<std::string>());
          }
        }
      }
      if (saml2_user_mapping_provider_config.contains("optional_attributes") &&
          saml2_user_mapping_provider_config.at("optional_attributes").is_array()) {
        for (const auto& a :
             saml2_user_mapping_provider_config.at("optional_attributes")) {
          if (a.is_string()) {
            optional_attrs.insert(a.get<std::string>());
          }
        }
      }
    }
  } else if (ump_module_name == DEFAULT_SAML_USER_MAPPING_PROVIDER) {
    const std::vector<std::string> cfg_prefix = {
        "saml2_config", "user_mapping_provider", "config"};
    try {
      parsed_default_mapping_config =
          SamlMappingConfig::parse_config(ump_dict.at("config"));
      saml2_user_mapping_provider_config = parsed_default_mapping_config->to_json();
      auto [req, opt] =
          SamlMappingConfig::get_saml_attributes(*parsed_default_mapping_config);
      required_attrs = std::move(req);
      optional_attrs = std::move(opt);
    } catch (const ConfigError& e) {
      throw wrap_config_error(
          "Failed to parse config for module '" + ump_module_name + "'",
          cfg_prefix,
          e);
    } catch (const std::exception& e) {
      throw ConfigError(
          "Failed to parse config for module '" + ump_module_name + "'",
          cfg_prefix,
          e);
    }
  } else {
    try {
      auto loaded = pcp::util::load_module(ump_dict, ump_path);
      saml2_user_mapping_provider_config = std::move(loaded.parsed_config);
    } catch (const pcp::util::ConfigError& e) {
      throw ConfigError(e);
    }
  }

  // Построение и глубокое слияние конфигурации SAML2 Service Provider.
  const std::string public_baseurl = resolve_public_baseurl(root_, config);
  pcp::Json sp_dict =
      default_saml_config_dict(required_attrs, optional_attrs, public_baseurl);

  if (yaml_has_key(saml2_node, "sp_config") && !yaml_is_null(saml2_node["sp_config"])) {
    if (!saml2_node["sp_config"].IsMap()) {
      throw ConfigError("Expected a mapping", {"saml2_config", "sp_config"});
    }
    saml2_dict_merge(yaml_to_json(saml2_node["sp_config"]), sp_dict);
  }

  if (has_config_path) {
    saml2_config_path = *config_path_opt;
    const std::string file_content =
        read_file(*config_path_opt, {"saml2_config", "config_path"});
    YAML::Node external_node;
    try {
      external_node = parse_yaml_string(file_content, *config_path_opt);
    } catch (const ConfigError&) {
      throw ConfigError(
          "Config path specified by saml2_config.config_path does not "
          "have a CONFIG property.");
    }
    const pcp::Json external_json = yaml_to_json(external_node);
    if (external_json.is_object() && external_json.contains("CONFIG") &&
        external_json.at("CONFIG").is_object()) {
      saml2_dict_merge(external_json.at("CONFIG"), sp_dict);
    } else if (external_json.is_object() &&
               (external_json.contains("entityid") ||
                external_json.contains("service") ||
                external_json.contains("metadata") ||
                external_json.contains("xmlsec_binary") ||
                external_json.contains("key_file"))) {
      saml2_dict_merge(external_json, sp_dict);
    } else {
      throw ConfigError(
          "Config path specified by saml2_config.config_path does not "
          "have a CONFIG property.");
    }
  }

  saml2_sp_config = std::move(sp_dict);

  // Время жизни SAML2-сессии в миллисекундах (по умолчанию "15m").
  saml2_session_lifetime = yaml_get_duration(
      saml2_node,
      "saml_session_lifetime",
      DEFAULT_SAML_SESSION_LIFETIME_MS,
      {"saml2_config"});
}

std::string SAML2Config::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

// ============================================================================
// CasConfig (synapse/config/cas.py)
// ============================================================================

const pcp::Json& cas_required_attributes_schema() {
  static const pcp::Json schema = {
      {"type", "object"},
      {"additionalProperties",
       {{"anyOf",
         pcp::Json::array({
             pcp::Json{{"type", "string"}},
             pcp::Json{{"type", "null"}},
         })}}},
  };
  return schema;
}

CasConfig::CasConfig(RootConfig* root_config) : Config(root_config) {}

void CasConfig::reset() {
  cas_enabled = false;
  cas_server_url = std::nullopt;
  cas_service_url = std::nullopt;
  cas_protocol_version = std::nullopt;
  cas_displayname_attribute = std::nullopt;
  cas_required_attributes.clear();
  cas_enable_registration = false;
  cas_allow_numeric_ids = false;
  cas_numeric_ids_prefix = std::string("u");
  idp_name = "CAS";
  idp_icon = std::nullopt;
  idp_brand = std::nullopt;
}

void CasConfig::read_config(const YAML::Node& config,
                            const std::string& /*config_dir_path*/) {
  reset();

  if (!yaml_has_key(config, "cas_config") || yaml_is_null(config["cas_config"])) {
    return;
  }

  const YAML::Node cas_node = config["cas_config"];
  if (!cas_node.IsMap()) {
    throw ConfigError("Must be a dictionary", {"cas_config"});
  }
  if (cas_node.size() == 0) {
    return;
  }

  cas_enabled = yaml_get_bool(cas_node, "enabled", true, {"cas_config"});
  if (!cas_enabled) {
    // Явно восстанавливаем значения отключённого состояния (cas.py строки 89-97).
    reset();
    return;
  }

  if (!yaml_has_key(cas_node, "server_url") || yaml_is_null(cas_node["server_url"])) {
    throw ConfigError("'server_url' is a required property", {"cas_config", "server_url"});
  }
  cas_server_url = yaml_get_optional_string(cas_node, "server_url", {"cas_config"});

  const std::string public_baseurl = resolve_public_baseurl(root_, config);
  cas_service_url = public_baseurl + "_matrix/client/r0/login/cas/ticket";

  cas_protocol_version =
      yaml_get_optional_int(cas_node, "protocol_version", {"cas_config"});
  if (cas_protocol_version.has_value() && *cas_protocol_version != 1 &&
      *cas_protocol_version != 2 && *cas_protocol_version != 3) {
    throw ConfigError(
        "Unsupported CAS protocol version " + std::to_string(*cas_protocol_version) +
            " (only versions 1, 2, 3 are supported)",
        {"cas_config", "protocol_version"});
  }

  cas_displayname_attribute =
      yaml_get_optional_string(cas_node, "displayname_attribute", {"cas_config"});

  // Валидация required_attributes (словарь attribute -> string | null).
  pcp::Json req_attrs_json = pcp::Json::object();
  if (yaml_has_key(cas_node, "required_attributes") &&
      !yaml_is_null(cas_node["required_attributes"])) {
    req_attrs_json = yaml_to_json(cas_node["required_attributes"]);
  }
  validate_config(
      cas_required_attributes_schema(),
      req_attrs_json,
      {"cas_config", "required_attributes"});

  cas_required_attributes.clear();
  for (auto it = req_attrs_json.begin(); it != req_attrs_json.end(); ++it) {
    std::optional<std::string> expected_val;
    if (it.value().is_string()) {
      expected_val = it.value().get<std::string>();
    }
    cas_required_attributes.push_back(
        SsoAttributeRequirement{it.key(), std::move(expected_val), std::nullopt});
  }

  cas_enable_registration =
      yaml_get_bool(cas_node, "enable_registration", true, {"cas_config"});

  if (yaml_has_key(cas_node, "allow_numeric_ids") &&
      !yaml_is_null(cas_node["allow_numeric_ids"])) {
    cas_allow_numeric_ids =
        yaml_get_bool(cas_node, "allow_numeric_ids", false, {"cas_config"});
  } else {
    cas_allow_numeric_ids = std::nullopt;
  }

  cas_numeric_ids_prefix =
      yaml_get_optional_string(cas_node, "numeric_ids_prefix", {"cas_config"});
  if (cas_numeric_ids_prefix.has_value()) {
    const std::string& prefix = *cas_numeric_ids_prefix;
    const bool is_alnum =
        !prefix.empty() &&
        std::all_of(prefix.begin(), prefix.end(), [](unsigned char ch) {
          return std::isalnum(ch) != 0;
        });
    if (!is_alnum) {
      throw ConfigError(
          "Only alphanumeric characters are allowed for numeric IDs prefix",
          {"cas_config", "numeric_ids_prefix"});
    }
  }

  idp_name = yaml_get_string(cas_node, "idp_name", "CAS", {"cas_config"});
  idp_icon = yaml_get_optional_string(cas_node, "idp_icon", {"cas_config"});
  idp_brand = yaml_get_optional_string(cas_node, "idp_brand", {"cas_config"});
}

std::string CasConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

}  // namespace pcp::config
