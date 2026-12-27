#include "pcp/config/repository.hpp"

#include "pcp/logging/logger.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <sstream>
#include <stdexcept>

namespace pcp::config {

namespace {

// Встроенные шаблоны fallback-страницы превышения лимита загрузок медиа
// (synapse/res/templates/{media_upload_limit_exceeded.html,_base.html,style.css}).
constexpr std::string_view kBuiltinStyleCss = R"CSS(html {
    height: 100%;
}

body {
    background: #f9fafb;
    max-width: 680px;
    margin: auto;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif, "Apple Color Emoji", "Segoe UI Emoji", "Segoe UI Symbol";
}

.mx_Header {
    border-bottom: 3px solid #ddd;
    margin-bottom: 1rem;
    padding-top: 1rem;
    padding-bottom: 1rem;
    text-align: center;
}

@media screen and (max-width: 1120px) {
    body {
        font-size: 20px;
    }

    h1 { font-size: 1rem; }
    h2 { font-size: .9rem; }
    h3 { font-size: .85rem; }
    h4 { font-size: .8rem; }
}

.error {
    color: red;
}
)CSS";

constexpr std::string_view kBuiltinBaseHtml = R"HTML(<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{% block title %}{% endblock %}</title>
    <style type="text/css">
      {% include 'style.css' %}
    </style>
    {% block header %}{% endblock %}
</head>
<body>
<header class="mx_Header">
    {% if app_name == "Riot" %}
        <img src="https://riot.im/img/external/riot-logo-email.png" width="83" height="83" alt="[Riot]"/>
    {% elif app_name == "Vector" %}
        <img src="https://matrix.org/img/vector-logo-email.png" width="64" height="83" alt="[Vector]"/>
    {% elif app_name == "Element" %}
        <img src="https://static.element.io/images/email-logo.png" width="83" height="83" alt="[Element]"/>
    {% else %}
        <img src="https://matrix.org/img/matrix-120x51.png" width="120" height="51" alt="[matrix]"/>
    {% endif %}
</header>

{% block body %}{% endblock %}

</body>
</html>
)HTML";

constexpr std::string_view kBuiltinMediaUploadLimitExceededHtml =
    R"HTML({% extends "_base.html" %}
{% block title %}Media upload limit exceeded{% endblock %}

{% block body %}
<p>You have exceeded a media upload limit. Ask your server administrator for more information.</p>
{% endblock %}
)HTML";

// Встроенный список провайдеров oEmbed по умолчанию (synapse/res/providers.json).
constexpr std::string_view kDefaultOembedProvidersJson = R"JSON([
    {
        "provider_name": "X",
        "provider_url": "https://x.com/",
        "endpoints": [
            {
                "schemes": [
                    "https://x.com/*",
                    "https://x.com/*/status/*",
                    "https://*.x.com/*/status/*"
                ],
                "url": "https://publish.x.com/oembed"
            }
        ]
    },
    {
        "provider_name": "YouTube Shorts",
        "provider_url": "http://www.youtube.com/",
        "endpoints": [
            {
                "schemes": [
                    "https://youtube.com/shorts/*",
                    "https://*.youtube.com/shorts/*"
                ],
                "url": "https://www.youtube.com/oembed"
            }
        ]
    }
])JSON";

constexpr std::string_view kFileStorageProviderModuleName =
    "synapse.media.storage_provider.FileStorageProviderBackend";

// Внутренний разбор настроек HTTP(S)-прокси (эквивалент parse_proxy_config из server.py)
// без экспорта символов, чтобы исключить ODR-конфликты с секцией server.
struct RepositoryProxyConfig {
  std::optional<std::string> http_proxy;
  std::optional<std::string> https_proxy;
  std::optional<std::vector<std::string>> no_proxy_hosts;
};

std::optional<std::string> get_proxy_env_var(const char* lower_name,
                                             const char* upper_name) {
  if (const char* v = std::getenv(lower_name); v != nullptr && v[0] != '\0') {
    return std::string(v);
  }
  if (const char* v = std::getenv(upper_name); v != nullptr && v[0] != '\0') {
    return std::string(v);
  }
  return std::nullopt;
}

RepositoryProxyConfig parse_repository_proxy_config(const YAML::Node& config) {
  RepositoryProxyConfig result;

  if (yaml_has_key(config, "http_proxy")) {
    const YAML::Node node = config["http_proxy"];
    if (!yaml_is_null(node)) {
      if (!yaml_is_string(node)) {
        throw ConfigError("'http_proxy' must be a string", {"http_proxy"});
      }
      result.http_proxy = node.Scalar();
    }
  } else {
    result.http_proxy = get_proxy_env_var("http_proxy", "HTTP_PROXY");
  }

  if (yaml_has_key(config, "https_proxy")) {
    const YAML::Node node = config["https_proxy"];
    if (!yaml_is_null(node)) {
      if (!yaml_is_string(node)) {
        throw ConfigError("'https_proxy' must be a string", {"https_proxy"});
      }
      result.https_proxy = node.Scalar();
    }
  } else {
    result.https_proxy = get_proxy_env_var("https_proxy", "HTTPS_PROXY");
  }

  if (yaml_has_key(config, "no_proxy_hosts")) {
    const YAML::Node node = config["no_proxy_hosts"];
    if (!yaml_is_null(node)) {
      if (!node.IsSequence()) {
        throw ConfigError("'no_proxy_hosts' must be a list of strings",
                          {"no_proxy_hosts"});
      }
      std::vector<std::string> hosts;
      hosts.reserve(node.size());
      for (const auto& elem : node) {
        if (!yaml_is_string(elem)) {
          throw ConfigError("'no_proxy_hosts' must be a list of strings",
                            {"no_proxy_hosts"});
        }
        hosts.push_back(elem.Scalar());
      }
      result.no_proxy_hosts = std::move(hosts);
    }
  } else if (auto env_no = get_proxy_env_var("no_proxy", "NO_PROXY");
             env_no.has_value()) {
    std::vector<std::string> hosts;
    std::size_t start = 0;
    while (start <= env_no->size()) {
      const std::size_t comma = env_no->find(',', start);
      if (comma == std::string::npos) {
        hosts.push_back(env_no->substr(start));
        break;
      }
      hosts.push_back(env_no->substr(start, comma - start));
      start = comma + 1;
    }
    result.no_proxy_hosts = std::move(hosts);
  }

  return result;
}

// Разбор URL в стиле Python urllib.parse.urlparse.
struct ParsedUrl {
  std::string scheme;
  std::string netloc;
  std::string path;
  std::string params;
  std::string query;
  std::string fragment;
};

bool is_scheme_char(char c) noexcept {
  const auto uc = static_cast<unsigned char>(c);
  return std::isalnum(uc) != 0 || c == '+' || c == '-' || c == '.';
}

bool scheme_uses_params(std::string_view scheme) noexcept {
  return scheme.empty() || scheme == "http" || scheme == "https" ||
         scheme == "ftp" || scheme == "hdl" || scheme == "prospero" ||
         scheme == "rtsp" || scheme == "rtspu" || scheme == "sftp" ||
         scheme == "sip" || scheme == "sips" || scheme == "snews" ||
         scheme == "svn" || scheme == "svn+ssh" || scheme == "telnet" ||
         scheme == "wais" || scheme == "ws" || scheme == "wss";
}

ParsedUrl urlparse_python(std::string_view url) {
  ParsedUrl res;
  std::string_view rest = url;

  // 1. Извлечение схемы RFC 3986 (начинается с ASCII-буквы, далее [A-Za-z0-9+.-]* перед ':').
  if (const std::size_t colon = rest.find(':');
      colon != std::string_view::npos && colon > 0) {
    const auto first = static_cast<unsigned char>(rest[0]);
    if (std::isalpha(first) != 0) {
      bool valid_scheme = true;
      for (std::size_t i = 1; i < colon; ++i) {
        if (!is_scheme_char(rest[i])) {
          valid_scheme = false;
          break;
        }
      }
      if (valid_scheme) {
        res.scheme.reserve(colon);
        for (std::size_t i = 0; i < colon; ++i) {
          res.scheme.push_back(
              static_cast<char>(std::tolower(static_cast<unsigned char>(rest[i]))));
        }
        rest.remove_prefix(colon + 1);
      }
    }
  }

  // 2. Извлечение netloc (если остаток начинается с "//").
  if (rest.starts_with("//")) {
    rest.remove_prefix(2);
    const std::size_t delim = rest.find_first_of("/?#");
    if (delim == std::string_view::npos) {
      res.netloc = std::string(rest);
      rest = {};
    } else {
      res.netloc = std::string(rest.substr(0, delim));
      rest.remove_prefix(delim);
    }
  }

  // 3. Извлечение fragment ('#').
  if (const std::size_t hash = rest.find('#'); hash != std::string_view::npos) {
    res.fragment = std::string(rest.substr(hash + 1));
    rest = rest.substr(0, hash);
  }

  // 4. Извлечение query ('?').
  if (const std::size_t qmark = rest.find('?'); qmark != std::string_view::npos) {
    res.query = std::string(rest.substr(qmark + 1));
    rest = rest.substr(0, qmark);
  }

  // 5. Извлечение params (';' после последнего '/' для схем из uses_params).
  if (scheme_uses_params(res.scheme)) {
    const std::size_t last_slash = rest.rfind('/');
    const std::size_t search_from =
        (last_slash == std::string_view::npos) ? 0 : (last_slash + 1);
    if (const std::size_t semi = rest.find(';', search_from);
        semi != std::string_view::npos) {
      res.params = std::string(rest.substr(semi + 1));
      res.path = std::string(rest.substr(0, semi));
      return res;
    }
  }

  res.path = std::string(rest);
  return res;
}

std::string urlunparse_python(const ParsedUrl& u) {
  std::string url = u.path;
  const bool uses_netloc =
      u.scheme == "http" || u.scheme == "https" || u.scheme == "ws" ||
      u.scheme == "wss" || u.scheme == "ftp";
  if (!u.netloc.empty() ||
      (!u.scheme.empty() && uses_netloc && !url.starts_with("//"))) {
    if (!url.empty() && url.front() != '/') {
      url.insert(url.begin(), '/');
    }
    url = "//" + u.netloc + url;
  }
  if (!u.scheme.empty()) {
    url = u.scheme + ":" + url;
  }
  if (!u.params.empty()) {
    url.push_back(';');
    url.append(u.params);
  }
  if (!u.query.empty()) {
    url.push_back('?');
    url.append(u.query);
  }
  if (!u.fragment.empty()) {
    url.push_back('#');
    url.append(u.fragment);
  }
  return url;
}

// Экранирует метасимволы ECMAScript regex, заменяя '*' на указанную подстановку.
std::string escape_regex_with_wildcard(std::string_view input,
                                       std::string_view wildcard_replacement) {
  std::string out;
  out.reserve(input.size() * 2);
  for (const char ch : input) {
    if (ch == '*') {
      out.append(wildcard_replacement);
    } else if (ch == '\\' || ch == '^' || ch == '$' || ch == '.' ||
               ch == '|' || ch == '?' || ch == '+' || ch == '(' ||
               ch == ')' || ch == '[' || ch == ']' || ch == '{' ||
               ch == '}') {
      out.push_back('\\');
      out.push_back(ch);
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

// Строгая проверка URL (эквивалент pydantic.AnyUrl для media_upload_limits[].info_uri).
void validate_any_url(std::string_view raw_url) {
  if (raw_url.empty()) {
    throw std::invalid_argument("Input should be a valid URL, input is empty");
  }
  for (const char ch : raw_url) {
    const auto uc = static_cast<unsigned char>(ch);
    if (uc <= 0x20U || uc == 0x7FU) {
      throw std::invalid_argument(
          "Input should be a valid URL, contains whitespace or control characters");
    }
  }

  const std::size_t scheme_end = raw_url.find("://");
  if (scheme_end == std::string_view::npos || scheme_end == 0) {
    throw std::invalid_argument(
        "Input should be a valid URL, relative URL without a base");
  }
  const std::string_view scheme = raw_url.substr(0, scheme_end);
  if (std::isalpha(static_cast<unsigned char>(scheme[0])) == 0) {
    throw std::invalid_argument("Input should be a valid URL, invalid scheme");
  }
  for (std::size_t i = 1; i < scheme.size(); ++i) {
    if (!is_scheme_char(scheme[i])) {
      throw std::invalid_argument("Input should be a valid URL, invalid scheme");
    }
  }

  const std::string_view after_scheme = raw_url.substr(scheme_end + 3);
  const std::size_t authority_end = after_scheme.find_first_of("/?#");
  const std::string_view authority =
      (authority_end == std::string_view::npos)
          ? after_scheme
          : after_scheme.substr(0, authority_end);
  if (authority.empty()) {
    throw std::invalid_argument("Input should be a valid URL, empty host");
  }

  // Отделяем userinfo (user:pass@host) при наличии.
  std::string_view hostport = authority;
  if (const std::size_t at_pos = hostport.rfind('@');
      at_pos != std::string_view::npos) {
    hostport.remove_prefix(at_pos + 1);
  }
  if (hostport.empty()) {
    throw std::invalid_argument("Input should be a valid URL, empty host");
  }

  std::string_view host = hostport;
  std::string_view port_str;
  if (hostport.front() == '[') {
    const std::size_t close_bracket = hostport.find(']');
    if (close_bracket == std::string_view::npos || close_bracket == 1) {
      throw std::invalid_argument(
          "Input should be a valid URL, invalid IPv6 host");
    }
    host = hostport.substr(1, close_bracket - 1);
    const std::string_view tail = hostport.substr(close_bracket + 1);
    if (!tail.empty()) {
      if (tail.front() != ':') {
        throw std::invalid_argument(
            "Input should be a valid URL, invalid host suffix");
      }
      port_str = tail.substr(1);
    }
  } else if (const std::size_t colon = hostport.rfind(':');
             colon != std::string_view::npos) {
    host = hostport.substr(0, colon);
    port_str = hostport.substr(colon + 1);
  }

  if (host.empty()) {
    throw std::invalid_argument("Input should be a valid URL, empty host");
  }
  if (!port_str.empty()) {
    std::int64_t port = 0;
    for (const char ch : port_str) {
      if (ch < '0' || ch > '9') {
        throw std::invalid_argument(
            "Input should be a valid URL, invalid port");
      }
      port = port * 10 + (ch - '0');
      if (port > 65535) {
        throw std::invalid_argument(
            "Input should be a valid URL, port out of range");
      }
    }
  }
}

// Загружает модуль хранения медиафайлов с встроенной поддержкой FileStorageProviderBackend.
pcp::util::LoadedModule load_storage_provider_module(
    const pcp::Json& provider_json,
    const std::vector<std::string>& config_path) {
  const auto& registry = pcp::util::ModuleRegistry::instance();
  const std::string module_name =
      (provider_json.is_object() && provider_json.contains("module") &&
       provider_json.at("module").is_string())
          ? provider_json.at("module").get<std::string>()
          : std::string{};

  if (module_name == kFileStorageProviderModuleName &&
      !registry.has_module(module_name)) {
    // Встроенный парсер FileStorageProviderBackend.parse_config из synapse/media/storage_provider.py.
    pcp::Json module_cfg = pcp::Json::object();
    if (provider_json.contains("config") && !provider_json.at("config").is_null()) {
      module_cfg = provider_json.at("config");
    }
    std::vector<std::string> cfg_path = config_path;
    cfg_path.push_back("config");

    if (!module_cfg.is_object() || !module_cfg.contains("directory") ||
        !module_cfg.at("directory").is_string()) {
      throw ConfigError(
          "Failed to parse config for module '" + module_name + "'",
          cfg_path,
          std::string("Missing or invalid 'directory' option"));
    }

    std::string ensured_dir;
    try {
      ensured_dir = Config::ensure_directory(
          module_cfg.at("directory").get<std::string>());
    } catch (const ConfigError& e) {
      throw wrap_config_error(
          "Failed to parse config for module '" + module_name + "'",
          cfg_path,
          e);
    }

    pcp::util::ModuleProvider builtin_provider;
    builtin_provider.name = module_name;
    builtin_provider.parse_config = [](const pcp::Json& cfg) -> pcp::Json {
      if (!cfg.is_object() || !cfg.contains("directory") ||
          !cfg.at("directory").is_string()) {
        throw pcp::util::ConfigError("Missing or invalid 'directory' option",
                                     {"directory"});
      }
      return pcp::Json(
          Config::ensure_directory(cfg.at("directory").get<std::string>()));
    };
    return pcp::util::LoadedModule{
        std::move(builtin_provider),
        pcp::Json(std::move(ensured_dir)),
    };
  }

  try {
    return pcp::util::load_module(provider_json, config_path, registry);
  } catch (const pcp::util::ConfigError& e) {
    throw ConfigError(e);
  }
}

// Загружает шаблон media_upload_limit_exceeded.html с проверкой custom_template_directory
// и встроенным fallback, если каталог res/templates отсутствует на диске.
LoadedTemplate load_media_upload_limit_exceeded_template(
    const ContentRepositoryConfig& cfg,
    const YAML::Node& config) {
  std::optional<std::vector<std::string>> custom_dirs;
  if (yaml_has_key(config, "templates")) {
    const YAML::Node templates_node = config["templates"];
    if (!yaml_is_null(templates_node)) {
      if (!templates_node.IsMap()) {
        throw ConfigError("The 'templates' section must be a dictionary");
      }
      if (yaml_has_key(templates_node, "custom_template_directory")) {
        const YAML::Node custom_dir_node =
            templates_node["custom_template_directory"];
        if (!yaml_is_null(custom_dir_node)) {
          if (!yaml_is_string(custom_dir_node)) {
            throw ConfigError("'custom_template_directory' must be a string");
          }
          custom_dirs = std::vector<std::string>{custom_dir_node.Scalar()};
        }
      }
    }
  }

  // Проверяем существование пользовательского каталога шаблонов так же строго, как Config::read_templates.
  if (custom_dirs.has_value()) {
    for (const auto& dir : *custom_dirs) {
      if (!Config::path_exists(dir)) {
        throw ConfigError("Configured template directory does not exist: " + dir);
      }
    }
  }

  try {
    auto templates =
        cfg.read_templates({"media_upload_limit_exceeded.html"}, custom_dirs);
    if (!templates.empty()) {
      return std::move(templates.front());
    }
  } catch (const ConfigError&) {
    // Файл шаблона не найден на диске — используем встроенный шаблон Synapse.
  }

  pcp::util::TemplateConfig tpl_config;
  if (cfg.root() != nullptr) {
    tpl_config.server_name = cfg.root()->server_name;
    tpl_config.public_baseurl = cfg.root()->public_baseurl;
  }
  std::vector<std::string> search_dirs;
  if (custom_dirs.has_value()) {
    search_dirs.insert(search_dirs.end(), custom_dirs->begin(), custom_dirs->end());
  }
  search_dirs.push_back(cfg.default_template_dir);

  auto renderer = std::make_shared<pcp::util::TemplateRenderer>(
      pcp::util::TemplateRenderer::build_env(search_dirs, tpl_config));
  renderer->add_template("style.css", std::string(kBuiltinStyleCss));
  renderer->add_template("_base.html", std::string(kBuiltinBaseHtml));
  renderer->add_template(
      "media_upload_limit_exceeded.html",
      std::string(kBuiltinMediaUploadLimitExceededHtml));

  return LoadedTemplate{
      "media_upload_limit_exceeded.html",
      std::string(kBuiltinMediaUploadLimitExceededHtml),
      std::move(renderer),
  };
}

// Вычисляет эффективный public_baseurl с завершающим '/'.
std::string resolve_public_baseurl(const RootConfig* root,
                                   const YAML::Node& config) {
  std::string base;
  if (root != nullptr && root->public_baseurl.has_value() &&
      !root->public_baseurl->empty()) {
    base = *root->public_baseurl;
  } else if (yaml_has_key(config, "public_baseurl") &&
             !yaml_is_null(config["public_baseurl"])) {
    const YAML::Node node = config["public_baseurl"];
    if (!yaml_is_string(node)) {
      throw ConfigError("Must be a string", {"public_baseurl"});
    }
    base = node.Scalar();
  } else if (root != nullptr && !root->server_name.empty()) {
    base = "https://" + root->server_name + "/";
  } else if (yaml_has_key(config, "server_name") &&
             !yaml_is_null(config["server_name"]) &&
             yaml_is_string(config["server_name"])) {
    base = "https://" + config["server_name"].Scalar() + "/";
  } else {
    base = "/";
  }

  if (!base.empty() && base.back() != '/') {
    base.push_back('/');
  }
  return base;
}

}  // namespace

// ============================================================================
// ThumbnailRequirement, MediaStorageProviderConfig, MediaUploadLimit
// ============================================================================

pcp::Json ThumbnailRequirement::to_json() const {
  return pcp::Json{
      {"width", width},
      {"height", height},
      {"method", method},
      {"media_type", media_type},
  };
}

pcp::Json MediaStorageProviderConfig::to_json() const {
  return pcp::Json{
      {"store_local", store_local},
      {"store_remote", store_remote},
      {"store_synchronous", store_synchronous},
  };
}

pcp::Json MediaUploadLimit::to_json() const {
  pcp::Json obj = {
      {"max_bytes", max_bytes},
      {"time_period_ms", time_period_ms},
      {"can_upgrade", can_upgrade},
  };
  if (info_uri.has_value()) {
    obj["info_uri"] = *info_uri;
  } else {
    obj["info_uri"] = nullptr;
  }
  return obj;
}

// ============================================================================
// parse_thumbnail_requirements
// ============================================================================

std::map<std::string, std::vector<ThumbnailRequirement>>
parse_thumbnail_requirements(const pcp::Json& thumbnail_sizes) {
  if (!thumbnail_sizes.is_array()) {
    throw ConfigError("thumbnail_sizes must be a list", {"thumbnail_sizes"});
  }

  std::map<std::string, std::vector<ThumbnailRequirement>> requirements;
  for (std::size_t i = 0; i < thumbnail_sizes.size(); ++i) {
    const auto& size = thumbnail_sizes[i];
    const std::vector<std::string> item_path = {
        "thumbnail_sizes", "<item " + std::to_string(i) + ">"};
    if (!size.is_object()) {
      throw ConfigError("Expected a mapping for thumbnail size", item_path);
    }
    if (!size.contains("width") ||
        !(size.at("width").is_number_integer() ||
          size.at("width").is_number_unsigned())) {
      auto p = item_path;
      p.push_back("width");
      throw ConfigError("Thumbnail size 'width' must be an integer", p);
    }
    if (!size.contains("height") ||
        !(size.at("height").is_number_integer() ||
          size.at("height").is_number_unsigned())) {
      auto p = item_path;
      p.push_back("height");
      throw ConfigError("Thumbnail size 'height' must be an integer", p);
    }
    if (!size.contains("method") || !size.at("method").is_string()) {
      auto p = item_path;
      p.push_back("method");
      throw ConfigError("Thumbnail size 'method' must be a string", p);
    }

    const std::int64_t width = size.at("width").get<std::int64_t>();
    const std::int64_t height = size.at("height").get<std::int64_t>();
    const std::string method = size.at("method").get<std::string>();

    for (const auto& [format, thumbnail_format] :
         THUMBNAIL_SUPPORTED_MEDIA_FORMAT_MAP) {
      auto& list = requirements[std::string(format)];
      if (thumbnail_format == "jpeg") {
        list.push_back(ThumbnailRequirement{width, height, method, "image/jpeg"});
      } else if (thumbnail_format == "png") {
        list.push_back(ThumbnailRequirement{width, height, method, "image/png"});
      } else {
        throw std::runtime_error(
            "Unknown thumbnail mapping from " + std::string(format) + " to " +
            std::string(thumbnail_format) +
            ". This is a Synapse problem, please report!");
      }
    }
  }

  return requirements;
}

std::map<std::string, std::vector<ThumbnailRequirement>>
parse_thumbnail_requirements(const YAML::Node& thumbnail_sizes) {
  return parse_thumbnail_requirements(yaml_to_json(thumbnail_sizes));
}

std::map<std::string, std::vector<ThumbnailRequirement>>
default_thumbnail_requirements() {
  pcp::Json arr = pcp::Json::array();
  for (const auto& spec : DEFAULT_THUMBNAIL_SIZES) {
    arr.push_back(pcp::Json{
        {"width", spec.width},
        {"height", spec.height},
        {"method", std::string(spec.method)},
    });
  }
  return parse_thumbnail_requirements(arr);
}

// ============================================================================
// ContentRepositoryConfig (synapse/config/repository.py)
// ============================================================================

ContentRepositoryConfig::ContentRepositoryConfig(RootConfig* root_config)
    : Config(root_config),
      thumbnail_requirements(default_thumbnail_requirements()) {}

void ContentRepositoryConfig::reset() {
  url_preview_enabled = false;
  media_upload_limit_exceeded_template = LoadedTemplate{};
  can_load_media_repo = true;
  media_instance_running_background_jobs = std::nullopt;
  max_upload_size = 50LL * 1024 * 1024;
  max_image_pixels = 32LL * 1024 * 1024;
  max_spider_size = 10LL * 1024 * 1024;
  prevent_media_downloads_from.clear();
  unused_expiration_time = 24LL * 60 * 60 * 1000;
  max_pending_media_uploads = 5;
  media_store_path.clear();
  enable_local_media_storage = true;
  media_storage_providers.clear();
  dynamic_thumbnails = false;
  thumbnail_requirements = default_thumbnail_requirements();
  url_preview_ip_range_blocklist.clear();
  url_preview_ip_range_allowlist.clear();
  url_preview_url_blocklist.clear();
  url_preview_accept_language.clear();
  media_retention_local_media_lifetime_ms = std::nullopt;
  media_retention_remote_media_lifetime_ms = std::nullopt;
  enable_authenticated_media = true;
  media_upload_limits.clear();
  media_upload_limit_fallback_info_uri.clear();
}

void ContentRepositoryConfig::read_config(const YAML::Node& config,
                                          const std::string& /*config_dir_path*/) {
  reset();

  auto log = pcp::logging::get_logger("pcp.config.repository");

  // Флаг url_preview_enabled нужен на всех воркерах, т.к. экспонируется в /capabilities.
  url_preview_enabled = yaml_get_bool(config, "url_preview_enabled", false);

  // Шаблон fallback-страницы загружается на всех воркерах до раннего выхода.
  media_upload_limit_exceeded_template =
      load_media_upload_limit_exceeded_template(*this, config);

  // Включаем медиа-репозиторий только если enable_media_repo != false
  // или текущий воркер — synapse.app.media_repository.
  const bool enable_media_repo = yaml_get_bool(config, "enable_media_repo", true);
  std::string worker_app;
  if (yaml_has_key(config, "worker_app") && !yaml_is_null(config["worker_app"])) {
    worker_app = yaml_get_string(config, "worker_app", "");
  } else if (root() != nullptr) {
    worker_app = root()->worker_app;
  }

  if (!enable_media_repo && worker_app != "synapse.app.media_repository") {
    can_load_media_repo = false;
    return;
  }
  can_load_media_repo = true;

  media_instance_running_background_jobs =
      yaml_get_optional_string(config, "media_instance_running_background_jobs");

  max_upload_size = yaml_get_size(config, "max_upload_size", 50LL * 1024 * 1024);
  max_image_pixels = yaml_get_size(config, "max_image_pixels", 32LL * 1024 * 1024);
  max_spider_size = yaml_get_size(config, "max_spider_size", 10LL * 1024 * 1024);

  prevent_media_downloads_from =
      yaml_get_string_list(config, "prevent_media_downloads_from", {});

  unused_expiration_time =
      yaml_get_duration(config, "unused_expiration_time", 24LL * 60 * 60 * 1000);

  max_pending_media_uploads =
      yaml_get_int(config, "max_pending_media_uploads", 5);

  const std::string raw_media_store_path =
      yaml_get_string(config, "media_store_path", "media_store");
  media_store_path = ensure_directory(raw_media_store_path);

  enable_local_media_storage =
      yaml_get_bool(config, "enable_local_media_storage", true);

  const std::optional<std::string> backup_media_store_path =
      yaml_get_optional_string(config, "backup_media_store_path");
  const bool synchronous_backup_media_store =
      yaml_get_bool(config, "synchronous_backup_media_store", false);

  pcp::Json storage_providers = pcp::Json::array();
  if (yaml_has_key(config, "media_storage_providers") &&
      !yaml_is_null(config["media_storage_providers"])) {
    const YAML::Node providers_node = config["media_storage_providers"];
    if (!providers_node.IsSequence()) {
      throw ConfigError("'media_storage_providers' must be a list",
                        {"media_storage_providers"});
    }
    storage_providers = yaml_to_json(providers_node);
  }

  if (backup_media_store_path.has_value() && !backup_media_store_path->empty()) {
    if (!storage_providers.empty()) {
      throw ConfigError(
          "Cannot use both 'backup_media_store_path' and 'storage_providers'");
    }
    storage_providers = pcp::Json::array({pcp::Json{
        {"module", "file_system"},
        {"store_local", true},
        {"store_synchronous", synchronous_backup_media_store},
        {"store_remote", true},
        {"config", pcp::Json{{"directory", *backup_media_store_path}}},
    }});
  }

  media_storage_providers.clear();
  media_storage_providers.reserve(storage_providers.size());
  for (std::size_t i = 0; i < storage_providers.size(); ++i) {
    const std::vector<std::string> item_path = {
        "media_storage_providers", "<item " + std::to_string(i) + ">"};
    pcp::Json provider_cfg = storage_providers[i];
    if (!provider_cfg.is_object()) {
      throw ConfigError("expected a mapping", item_path);
    }
    if (!provider_cfg.contains("module") || !provider_cfg.at("module").is_string()) {
      auto mod_path = item_path;
      mod_path.push_back("module");
      throw ConfigError("expected a string", mod_path);
    }

    std::string module_name = provider_cfg.at("module").get<std::string>();
    if (module_name == "file_system" ||
        module_name == "synapse.rest.media.v1.storage_provider") {
      module_name = std::string(kFileStorageProviderModuleName);
      provider_cfg["module"] = module_name;
    }

    pcp::util::LoadedModule loaded =
        load_storage_provider_module(provider_cfg, item_path);

    auto read_provider_flag = [&](const char* flag_name) -> bool {
      if (!provider_cfg.contains(flag_name) ||
          provider_cfg.at(flag_name).is_null()) {
        return false;
      }
      if (!provider_cfg.at(flag_name).is_boolean()) {
        auto fp = item_path;
        fp.emplace_back(flag_name);
        throw ConfigError(
            std::string("Config option '") + flag_name + "' must be a boolean",
            fp);
      }
      return provider_cfg.at(flag_name).get<bool>();
    };

    MediaStorageProviderConfig wrapper_cfg;
    wrapper_cfg.store_local = read_provider_flag("store_local");
    wrapper_cfg.store_remote = read_provider_flag("store_remote");
    wrapper_cfg.store_synchronous = read_provider_flag("store_synchronous");

    media_storage_providers.push_back(ConfiguredMediaStorageProvider{
        std::move(module_name),
        std::move(loaded),
        wrapper_cfg,
    });
  }

  dynamic_thumbnails = yaml_get_bool(config, "dynamic_thumbnails", false);
  if (yaml_has_key(config, "thumbnail_sizes") &&
      !yaml_is_null(config["thumbnail_sizes"])) {
    thumbnail_requirements =
        parse_thumbnail_requirements(config["thumbnail_sizes"]);
  } else {
    thumbnail_requirements = default_thumbnail_requirements();
  }

  if (url_preview_enabled) {
    const RepositoryProxyConfig proxy_config =
        parse_repository_proxy_config(config);
    const bool is_proxy_configured =
        proxy_config.http_proxy.has_value() ||
        proxy_config.https_proxy.has_value();

    const bool has_blacklist =
        yaml_has_key(config, "url_preview_ip_range_blacklist");
    if (has_blacklist) {
      if (is_proxy_configured) {
        log->warning(std::string(
            URL_PREVIEW_BLACKLIST_IGNORED_BECAUSE_HTTP_PROXY_SET_WARNING));
      }
      // Всегда блокируем немаршрутизируемые адреса 0.0.0.0 и ::.
      url_preview_ip_range_blocklist = parse_and_validate_ip_set(
          config["url_preview_ip_range_blacklist"],
          {"0.0.0.0", "::"},
          {"url_preview_ip_range_blacklist"});
    } else {
      if (!is_proxy_configured) {
        throw ConfigError(
            "For security, you must specify an explicit target IP address "
            "blacklist in url_preview_ip_range_blacklist for url previewing "
            "to work");
      }
      url_preview_ip_range_blocklist = parse_and_validate_ip_set(
          std::vector<std::string>{},
          {"0.0.0.0", "::"},
          {"url_preview_ip_range_blacklist"});
    }

    if (yaml_has_key(config, "url_preview_ip_range_whitelist")) {
      url_preview_ip_range_allowlist = parse_and_validate_ip_set(
          config["url_preview_ip_range_whitelist"],
          {},
          {"url_preview_ip_range_whitelist"});
    } else {
      url_preview_ip_range_allowlist = IpSet{};
    }

    url_preview_url_blocklist.clear();
    if (yaml_has_key(config, "url_preview_url_blacklist") &&
        !yaml_is_null(config["url_preview_url_blacklist"])) {
      const YAML::Node url_bl = config["url_preview_url_blacklist"];
      if (!url_bl.IsSequence()) {
        throw ConfigError("'url_preview_url_blacklist' must be a list",
                          {"url_preview_url_blacklist"});
      }
      for (const auto& entry : url_bl) {
        url_preview_url_blocklist.push_back(yaml_to_json(entry));
      }
    }

    url_preview_accept_language =
        yaml_get_string_list(config, "url_preview_accept_language", {});
    if (url_preview_accept_language.empty()) {
      url_preview_accept_language = {"en"};
    }
  }

  // Политика хранения медиа (media_retention).
  media_retention_local_media_lifetime_ms = std::nullopt;
  media_retention_remote_media_lifetime_ms = std::nullopt;
  if (yaml_has_key(config, "media_retention") &&
      !yaml_is_null(config["media_retention"])) {
    const YAML::Node retention_node = config["media_retention"];
    if (!retention_node.IsMap()) {
      throw ConfigError("'media_retention' must be a mapping",
                        {"media_retention"});
    }
    if (yaml_has_key(retention_node, "local_media_lifetime") &&
        !yaml_is_null(retention_node["local_media_lifetime"])) {
      try {
        media_retention_local_media_lifetime_ms =
            parse_duration(retention_node["local_media_lifetime"]);
      } catch (const ConfigError& e) {
        throw ConfigError(e.msg, {"media_retention", "local_media_lifetime"});
      }
    }
    if (yaml_has_key(retention_node, "remote_media_lifetime") &&
        !yaml_is_null(retention_node["remote_media_lifetime"])) {
      try {
        media_retention_remote_media_lifetime_ms =
            parse_duration(retention_node["remote_media_lifetime"]);
      } catch (const ConfigError& e) {
        throw ConfigError(e.msg, {"media_retention", "remote_media_lifetime"});
      }
    }
  }

  enable_authenticated_media =
      yaml_get_bool(config, "enable_authenticated_media", true);

  // Лимиты объёма загружаемых медиафайлов (media_upload_limits, строгая валидация ParseModel).
  media_upload_limits.clear();
  if (yaml_has_key(config, "media_upload_limits") &&
      !yaml_is_null(config["media_upload_limits"])) {
    const YAML::Node limits_node = config["media_upload_limits"];
    if (!limits_node.IsSequence()) {
      throw ConfigError("Could not validate media_upload_limits entry",
                        {"media_upload_limits"},
                        std::string("Expected a list"));
    }

    for (const auto& raw_entry_node : limits_node) {
      try {
        const pcp::Json raw_entry = yaml_to_json(raw_entry_node);
        if (!raw_entry.is_object()) {
          throw std::invalid_argument("Input should be a valid dictionary");
        }
        if (!raw_entry.contains("max_size")) {
          throw std::invalid_argument("Field 'max_size' is required");
        }
        const std::int64_t max_bytes =
            parse_size_json(raw_entry.at("max_size"));

        if (!raw_entry.contains("time_period")) {
          throw std::invalid_argument("Field 'time_period' is required");
        }
        const std::int64_t time_period_ms =
            parse_duration_json(raw_entry.at("time_period"));

        std::optional<std::string> info_uri;
        if (raw_entry.contains("info_uri") &&
            !raw_entry.at("info_uri").is_null()) {
          if (!raw_entry.at("info_uri").is_string()) {
            throw std::invalid_argument(
                "Field 'info_uri' must be a URL string");
          }
          const auto& uri_str =
              raw_entry.at("info_uri").get_ref<const std::string&>();
          validate_any_url(uri_str);
          info_uri = uri_str;
        }

        bool can_upgrade = false;
        if (raw_entry.contains("can_upgrade")) {
          if (!raw_entry.at("can_upgrade").is_boolean()) {
            throw std::invalid_argument(
                "Field 'can_upgrade' must be a boolean");
          }
          can_upgrade = raw_entry.at("can_upgrade").get<bool>();
        }

        media_upload_limits.push_back(MediaUploadLimit{
            max_bytes,
            time_period_ms,
            std::move(info_uri),
            can_upgrade,
        });
      } catch (const ConfigError& e) {
        throw ConfigError("Could not validate media_upload_limits entry",
                          {"media_upload_limits"},
                          e);
      } catch (const std::exception& e) {
        throw ConfigError("Could not validate media_upload_limits entry",
                          {"media_upload_limits"},
                          e);
      }
    }
  }

  // Строим абсолютный fallback URI из public_baseurl + MEDIA_UPLOAD_LIMIT_EXCEEDED_PATH (без ведущего '/').
  const std::string public_baseurl = resolve_public_baseurl(root(), config);
  std::string_view suffix = MEDIA_UPLOAD_LIMIT_EXCEEDED_PATH;
  while (!suffix.empty() && suffix.front() == '/') {
    suffix.remove_prefix(1);
  }
  media_upload_limit_fallback_info_uri = public_baseurl + std::string(suffix);
}

std::string ContentRepositoryConfig::generate_config_section(
    const std::string& data_dir_path,
    const std::string& /*server_name*/) const {
  if (data_dir_path.empty()) {
    throw ConfigError("data_dir_path must not be empty");
  }
  const std::string media_store =
      (std::filesystem::path(data_dir_path) / "media_store").string();
  return "media_store_path: " + media_store;
}

// ============================================================================
// OembedEndpointConfig и OembedConfig (synapse/config/oembed.py)
// ============================================================================

bool OembedEndpointConfig::matches_url(std::string_view url) const {
  const std::string url_str(url);
  for (const auto& pattern : url_patterns) {
    if (std::regex_search(url_str, pattern, std::regex_constants::match_continuous)) {
      return true;
    }
  }
  return false;
}

const pcp::Json& oembed_provider_schema() {
  static const pcp::Json kSchema = pcp::Json{
      {"type", "array"},
      {"items",
       pcp::Json{
           {"type", "object"},
           {"properties",
            pcp::Json{
                {"provider_name", pcp::Json{{"type", "string"}}},
                {"provider_url", pcp::Json{{"type", "string"}}},
                {"endpoints",
                 pcp::Json{
                     {"type", "array"},
                     {"items",
                      pcp::Json{
                          {"type", "object"},
                          {"properties",
                           pcp::Json{
                               {"schemes",
                                pcp::Json{
                                    {"type", "array"},
                                    {"items", pcp::Json{{"type", "string"}}},
                                }},
                               {"url", pcp::Json{{"type", "string"}}},
                               {"formats",
                                pcp::Json{
                                    {"type", "array"},
                                    {"items", pcp::Json{{"type", "string"}}},
                                }},
                               {"discovery", pcp::Json{{"type", "boolean"}}},
                           }},
                          {"required", pcp::Json::array({"schemes", "url"})},
                      }},
                 }},
            }},
           {"required",
            pcp::Json::array({"provider_name", "provider_url", "endpoints"})},
       }},
  };
  return kSchema;
}

OembedConfig::OembedConfig(RootConfig* root_config) : Config(root_config) {}

void OembedConfig::reset() {
  oembed_patterns.clear();
}

std::pair<std::string, std::regex> OembedConfig::glob_to_pattern(
    std::string_view glob,
    const std::vector<std::string>& config_path) {
  const ParsedUrl results = urlparse_python(glob);

  // Схема обязана быть http или https (без подстановочных символов).
  if (results.scheme != "http" && results.scheme != "https") {
    throw ConfigError(
        "Unsupported oEmbed scheme (" + results.scheme + ") for pattern: " +
            std::string(glob),
        config_path);
  }

  ParsedUrl escaped;
  escaped.scheme = results.scheme;
  escaped.netloc =
      escape_regex_with_wildcard(results.netloc, "[a-zA-Z0-9_-]+");
  escaped.path = escape_regex_with_wildcard(results.path, ".+");
  escaped.params = escape_regex_with_wildcard(results.params, ".+");
  escaped.query = escape_regex_with_wildcard(results.query, ".+");
  escaped.fragment = escape_regex_with_wildcard(results.fragment, ".+");

  const std::string pattern_str = urlunparse_python(escaped);
  try {
    std::regex compiled(pattern_str, std::regex::ECMAScript);
    return {pattern_str, std::move(compiled)};
  } catch (const std::regex_error& e) {
    throw ConfigError(
        "Failed to compile oEmbed regex pattern '" + pattern_str + "'",
        config_path,
        e);
  }
}

std::vector<OembedEndpointConfig> OembedConfig::parse_and_validate_provider(
    const pcp::Json& providers,
    const std::vector<std::string>& config_path) {
  // Проверяем структуру списка провайдеров по JSON Schema.
  validate_config(oembed_provider_schema(), providers, config_path);

  std::vector<OembedEndpointConfig> out;
  for (const auto& provider : providers) {
    for (const auto& endpoint : provider.at("endpoints")) {
      const std::string api_endpoint = endpoint.at("url").get<std::string>();

      // API-эндпоинт обязан быть HTTP(S) URL.
      const ParsedUrl parsed_ep = urlparse_python(api_endpoint);
      if (parsed_ep.scheme != "http" && parsed_ep.scheme != "https") {
        throw ConfigError(
            "Unsupported oEmbed scheme (" + parsed_ep.scheme +
                ") for endpoint " + api_endpoint,
            config_path);
      }

      std::vector<std::regex> patterns;
      std::vector<std::string> pattern_strings;
      const auto& schemes = endpoint.at("schemes");
      patterns.reserve(schemes.size());
      pattern_strings.reserve(schemes.size());
      for (const auto& glob_val : schemes) {
        auto [pat_str, pat_re] = glob_to_pattern(
            glob_val.get_ref<const std::string&>(), config_path);
        pattern_strings.push_back(std::move(pat_str));
        patterns.push_back(std::move(pat_re));
      }

      std::optional<std::vector<std::string>> formats;
      if (endpoint.contains("formats") && !endpoint.at("formats").is_null()) {
        std::vector<std::string> fmts;
        for (const auto& f : endpoint.at("formats")) {
          fmts.push_back(f.get<std::string>());
        }
        formats = std::move(fmts);
      }

      out.push_back(OembedEndpointConfig{
          api_endpoint,
          std::move(patterns),
          std::move(pattern_strings),
          std::move(formats),
      });
    }
  }
  return out;
}

void OembedConfig::read_config(const YAML::Node& config,
                               const std::string& /*config_dir_path*/) {
  reset();

  YAML::Node oembed_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "oembed") && !yaml_is_null(config["oembed"])) {
    if (!config["oembed"].IsMap()) {
      throw ConfigError("Expected a mapping", {"oembed"});
    }
    oembed_config.reset(config["oembed"]);
  }

  // Загружаем встроенный providers.json, если disable_default_providers не включён.
  const bool disable_defaults =
      yaml_get_bool(oembed_config, "disable_default_providers", false, {"oembed"});
  if (!disable_defaults) {
    pcp::Json providers;
    std::optional<std::string> disk_path = default_providers_path;
    if (!disk_path.has_value()) {
      if (const char* env_path = std::getenv("PCP_OEMBED_PROVIDERS_PATH");
          env_path != nullptr && env_path[0] != '\0') {
        disk_path = std::string(env_path);
      }
    }

    if (disk_path.has_value()) {
      const std::string raw = Config::read_file(*disk_path, {"oembed"});
      try {
        providers = pcp::Json::parse(raw);
      } catch (const std::exception& e) {
        throw ConfigError(
            "Failed to parse oEmbed providers JSON from '" + *disk_path + "'",
            {"oembed"},
            e);
      }
    } else {
      providers = pcp::Json::parse(kDefaultOembedProvidersJson);
    }

    auto parsed = parse_and_validate_provider(providers, {"oembed"});
    oembed_patterns.insert(oembed_patterns.end(),
                           std::make_move_iterator(parsed.begin()),
                           std::make_move_iterator(parsed.end()));
  }

  // Загружаем дополнительные JSON-файлы провайдеров.
  if (yaml_has_key(oembed_config, "additional_providers") &&
      !yaml_is_null(oembed_config["additional_providers"])) {
    const std::vector<std::string> additional = yaml_get_string_list(
        oembed_config, "additional_providers", {}, {"oembed"});
    for (std::size_t i = 0; i < additional.size(); ++i) {
      const std::vector<std::string> item_path = {
          "oembed", "additional_providers", "<item " + std::to_string(i) + ">"};
      const std::string raw = Config::read_file(additional[i], item_path);
      pcp::Json providers;
      try {
        providers = pcp::Json::parse(raw);
      } catch (const std::exception& e) {
        throw ConfigError(
            "Failed to parse oEmbed providers JSON from '" + additional[i] + "'",
            item_path,
            e);
      }
      auto parsed = parse_and_validate_provider(providers, item_path);
      oembed_patterns.insert(oembed_patterns.end(),
                             std::make_move_iterator(parsed.begin()),
                             std::make_move_iterator(parsed.end()));
    }
  }
}

}  // namespace pcp::config
