#include "pcp/config/registration.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/stringutils.hpp"

#include <cctype>
#include <cstddef>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <utility>

namespace pcp::config {

namespace {

// Удаляет пробельные ASCII-символы по краям строки (аналог str.strip()).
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

// Разбирает булеву опцию через strtobool (как в registration.py для enable_registration).
bool yaml_get_strtobool(const YAML::Node& map_node,
                        std::string_view key,
                        bool default_val,
                        const std::vector<std::string>& config_path = {}) {
  if (!yaml_has_key(map_node, key)) {
    return default_val;
  }
  const YAML::Node val = map_node[std::string(key)];
  if (yaml_is_null(val)) {
    return default_val;
  }
  if (yaml_is_bool(val)) {
    return yaml_get_bool(map_node, key, default_val, config_path);
  }
  if (val.IsScalar()) {
    try {
      return pcp::util::strtobool(val.Scalar());
    } catch (const std::invalid_argument& e) {
      std::vector<std::string> path = config_path;
      path.emplace_back(key);
      throw ConfigError(e.what(), std::move(path));
    }
  }
  std::vector<std::string> path = config_path;
  path.emplace_back(key);
  throw ConfigError(
      "Config option '" + std::string(key) + "' must be a boolean",
      std::move(path));
}

// Проверяет, включено ли делегирование аутентификации в MAS.
bool is_mas_delegated_in_config(const YAML::Node& config) {
  if (!yaml_has_key(config, "matrix_authentication_service")) {
    return false;
  }
  const YAML::Node mas = config["matrix_authentication_service"];
  if (!mas.IsDefined() || yaml_is_null(mas) || !mas.IsMap()) {
    return false;
  }
  if (!yaml_has_key(mas, "enabled") || !yaml_is_bool(mas["enabled"])) {
    return false;
  }
  return yaml_get_bool(mas, "enabled", false, {"matrix_authentication_service"});
}

// Возвращает встроенный резервный HTML-шаблон, если каталог res/templates не развёрнут на диске.
std::optional<std::string> builtin_registration_template_source(
    std::string_view filename) {
  if (filename == "registration_token.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Authentication</title></head><body>"
        "<form method=\"post\" action=\"{{ myurl }}\"><div>"
        "{% if error is defined %}<p class=\"error\"><strong>Error: {{ error }}</strong></p>{% endif %}"
        "<p>Please enter a registration token.</p>"
        "<input type=\"hidden\" name=\"session\" value=\"{{ session }}\" />"
        "<input type=\"text\" name=\"token\" />"
        "<input type=\"submit\" value=\"Authenticate\" />"
        "</div></form></body></html>");
  }
  if (filename == "auth_success.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Success!</title></head><body>"
        "<div><p>Thank you</p>"
        "<p>You may now close this window and return to the application</p>"
        "</div></body></html>");
  }
  if (filename == "recaptcha.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Authentication</title></head><body>"
        "<form method=\"post\" action=\"{{ myurl }}\">"
        "<input type=\"hidden\" name=\"session\" value=\"{{ session }}\" />"
        "<div class=\"g-recaptcha\" data-sitekey=\"{{ sitekey }}\"></div>"
        "<input type=\"submit\" value=\"Submit\" />"
        "</form></body></html>");
  }
  if (filename == "terms.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>{{ terms_name }}</title></head><body>"
        "{{ terms_content | safe }}"
        "</body></html>");
  }
  if (filename == "account_renewed.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Account renewed</title></head><body>"
        "<p>Your account has been successfully renewed until {{ expiration_ts }}.</p>"
        "</body></html>");
  }
  if (filename == "account_previously_renewed.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Account already renewed</title></head><body>"
        "<p>Your account was already renewed.</p>"
        "</body></html>");
  }
  if (filename == "invalid_token.html") {
    return std::string(
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\">"
        "<title>Invalid token</title></head><body>"
        "<p>Invalid renewal token.</p>"
        "</body></html>");
  }
  return std::nullopt;
}

// Загружает шаблоны с диска (с обязательной проверкой существования пользовательских каталогов)
// и при отсутствии встроенных файлов в default_template_dir использует встроенные шаблоны.
std::vector<LoadedTemplate> load_templates_with_builtin_fallback(
    const Config& cfg,
    const std::vector<std::string>& filenames,
    const std::optional<std::vector<std::string>>& custom_dirs = std::nullopt) {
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
    // Пробуем загрузить каждый шаблон индивидуально; встроенный fallback разрешён
    // только для стандартных шаблонов Synapse, если default_template_dir отсутствует на диске.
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
        auto fallback = builtin_registration_template_source(filename);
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

}  // namespace

// ============================================================================
// SessionConfig (время жизни сессий и токенов доступа из registration.py)
// ============================================================================

SessionConfig SessionConfig::parse(const YAML::Node& config) {
  SessionConfig out;

  if (yaml_has_key(config, "session_lifetime") &&
      !yaml_is_null(config["session_lifetime"])) {
    out.session_lifetime = Config::parse_duration(config["session_lifetime"]);
  } else {
    out.session_lifetime = std::nullopt;
  }

  // `refreshable_access_token_lifetime` по умолчанию "5m"; явный null отключает механизм.
  const bool refreshable_explicit =
      yaml_has_key(config, "refreshable_access_token_lifetime");
  if (!refreshable_explicit) {
    out.refreshable_access_token_lifetime = DEFAULT_REFRESHABLE_ACCESS_TOKEN_LIFETIME_MS;
  } else if (yaml_is_null(config["refreshable_access_token_lifetime"])) {
    out.refreshable_access_token_lifetime = std::nullopt;
  } else {
    out.refreshable_access_token_lifetime =
        Config::parse_duration(config["refreshable_access_token_lifetime"]);
  }

  if (yaml_has_key(config, "nonrefreshable_access_token_lifetime") &&
      !yaml_is_null(config["nonrefreshable_access_token_lifetime"])) {
    out.nonrefreshable_access_token_lifetime =
        Config::parse_duration(config["nonrefreshable_access_token_lifetime"]);
  } else {
    out.nonrefreshable_access_token_lifetime = std::nullopt;
  }

  if (yaml_has_key(config, "refresh_token_lifetime") &&
      !yaml_is_null(config["refresh_token_lifetime"])) {
    out.refresh_token_lifetime = Config::parse_duration(config["refresh_token_lifetime"]);
  } else {
    out.refresh_token_lifetime = std::nullopt;
  }

  out.validate(refreshable_explicit);
  return out;
}

void SessionConfig::validate(bool refreshable_explicitly_configured) const {
  if (session_lifetime.has_value() && refreshable_explicitly_configured &&
      refreshable_access_token_lifetime.has_value()) {
    if (*session_lifetime < *refreshable_access_token_lifetime) {
      throw ConfigError(
          "Both `session_lifetime` and `refreshable_access_token_lifetime` "
          "configuration options have been set, but `refreshable_access_token_lifetime` "
          " exceeds `session_lifetime`!");
    }
  }

  if (session_lifetime.has_value() && nonrefreshable_access_token_lifetime.has_value()) {
    if (*session_lifetime < *nonrefreshable_access_token_lifetime) {
      throw ConfigError(
          "Both `session_lifetime` and `nonrefreshable_access_token_lifetime` "
          "configuration options have been set, but `nonrefreshable_access_token_lifetime` "
          " exceeds `session_lifetime`!");
    }
  }

  if (session_lifetime.has_value() && refresh_token_lifetime.has_value()) {
    if (*session_lifetime < *refresh_token_lifetime) {
      throw ConfigError(
          "Both `session_lifetime` and `refresh_token_lifetime` "
          "configuration options have been set, but `refresh_token_lifetime` "
          " exceeds `session_lifetime`!");
    }
  }
}

pcp::Json SessionConfig::to_json() const {
  pcp::Json obj = pcp::Json::object();
  obj["session_lifetime"] =
      session_lifetime.has_value() ? pcp::Json(*session_lifetime) : pcp::Json(nullptr);
  obj["refreshable_access_token_lifetime"] =
      refreshable_access_token_lifetime.has_value()
          ? pcp::Json(*refreshable_access_token_lifetime)
          : pcp::Json(nullptr);
  obj["nonrefreshable_access_token_lifetime"] =
      nonrefreshable_access_token_lifetime.has_value()
          ? pcp::Json(*nonrefreshable_access_token_lifetime)
          : pcp::Json(nullptr);
  obj["refresh_token_lifetime"] =
      refresh_token_lifetime.has_value() ? pcp::Json(*refresh_token_lifetime)
                                         : pcp::Json(nullptr);
  return obj;
}

// ============================================================================
// RegistrationConfig (synapse/config/registration.py)
// ============================================================================

RegistrationConfig::RegistrationConfig(RootConfig* root_config)
    : Config(root_config) {}

void RegistrationConfig::reset() {
  enable_registration = false;
  enable_registration_without_verification = false;
  registrations_require_3pid.clear();
  allowed_local_3pids.clear();
  enable_3pid_lookup = true;
  registration_requires_token = false;
  enable_registration_token_3pid_bypass = false;
  registration_shared_secret = std::nullopt;
  bcrypt_rounds = 12;
  account_threepid_delegate_msisdn = std::nullopt;
  default_identity_server = std::nullopt;
  allow_guest_access = false;
  auto_join_rooms.clear();
  autocreate_auto_join_rooms = true;
  autocreate_auto_join_rooms_federated = true;
  autocreate_auto_join_room_preset =
      std::string(pcp::api::RoomCreationPreset::PUBLIC_CHAT);
  auto_join_room_requires_invite = false;
  auto_join_user_id = std::nullopt;
  auto_join_rooms_for_guests = true;
  enable_set_displayname = true;
  enable_set_avatar_url = true;
  enable_3pid_changes = true;
  disable_msisdn_registration = false;
  allow_underscore_prefixed_localpart = false;
  session_lifetime = std::nullopt;
  refreshable_access_token_lifetime =
      SessionConfig::DEFAULT_REFRESHABLE_ACCESS_TOKEN_LIFETIME_MS;
  nonrefreshable_access_token_lifetime = std::nullopt;
  refresh_token_lifetime = std::nullopt;
  session_config = SessionConfig{};
  registration_token_template = LoadedTemplate{};
  fallback_success_template = LoadedTemplate{};
  inhibit_user_in_use_error = false;
  dont_notify_new_devices_for.clear();
}

void RegistrationConfig::read_config(const YAML::Node& config,
                                     const std::string& config_dir_path) {
  const bool allow_secrets = (root_ != nullptr) ? root_->allow_secrets_in_config : true;
  read_config(config, config_dir_path, allow_secrets);
}

void RegistrationConfig::read_config(const YAML::Node& config,
                                     const std::string& /*config_dir_path*/,
                                     bool allow_secrets_in_config) {
  reset();

  enable_registration = yaml_get_strtobool(config, "enable_registration", false);
  if (yaml_has_key(config, "disable_registration")) {
    enable_registration = !yaml_get_strtobool(config, "disable_registration", false);
  }

  enable_registration_without_verification =
      yaml_get_strtobool(config, "enable_registration_without_verification", false);

  registrations_require_3pid =
      yaml_get_string_list(config, "registrations_require_3pid", {});

  if (yaml_has_key(config, "allowed_local_3pids") &&
      !yaml_is_null(config["allowed_local_3pids"])) {
    const YAML::Node node = config["allowed_local_3pids"];
    if (!node.IsSequence()) {
      throw ConfigError(
          "Config option 'allowed_local_3pids' must be a list",
          {"allowed_local_3pids"});
    }
    std::size_t idx = 0;
    for (const auto& item : node) {
      const std::vector<std::string> item_path = {
          "allowed_local_3pids", "<item " + std::to_string(idx) + ">"};
      if (!item.IsMap()) {
        throw ConfigError("Expected a mapping", item_path);
      }
      auto medium = yaml_get_optional_string(item, "medium", item_path);
      auto pattern = yaml_get_optional_string(item, "pattern", item_path);
      if (!medium.has_value()) {
        throw ConfigError("'medium' is a required property", item_path);
      }
      if (!pattern.has_value()) {
        throw ConfigError("'pattern' is a required property", item_path);
      }
      allowed_local_3pids.push_back(
          AllowedLocal3PidConstraint{std::move(*medium), std::move(*pattern)});
      ++idx;
    }
  }

  enable_3pid_lookup = yaml_get_bool(config, "enable_3pid_lookup", true);
  registration_requires_token =
      yaml_get_bool(config, "registration_requires_token", false);
  enable_registration_token_3pid_bypass =
      yaml_get_bool(config, "enable_registration_token_3pid_bypass", false);

  // Чтение registration_shared_secret из конфига либо из внешнего файла.
  registration_shared_secret =
      yaml_get_optional_string(config, "registration_shared_secret");
  if (registration_shared_secret.has_value() && !registration_shared_secret->empty() &&
      !allow_secrets_in_config) {
    throw ConfigError(
        "Config options that expect an in-line secret as value are disabled",
        {"registration_shared_secret"});
  }

  if (yaml_has_key(config, "registration_shared_secret_path") &&
      !yaml_is_null(config["registration_shared_secret_path"])) {
    const YAML::Node path_node = config["registration_shared_secret_path"];
    if (!path_node.IsScalar() || !path_node.Scalar().empty()) {
      if (registration_shared_secret.has_value() && !registration_shared_secret->empty()) {
        throw ConfigError(std::string(CONFLICTING_SHARED_SECRET_OPTS_ERROR));
      }
      registration_shared_secret = trim_whitespace(
          read_file(path_node, {"registration_shared_secret_path"}));
    }
  }

  bcrypt_rounds = yaml_get_int(config, "bcrypt_rounds", 12);

  if (yaml_has_key(config, "account_threepid_delegates") &&
      !yaml_is_null(config["account_threepid_delegates"])) {
    const YAML::Node delegates = config["account_threepid_delegates"];
    if (!delegates.IsMap()) {
      throw ConfigError("Expected a mapping", {"account_threepid_delegates"});
    }
    if (yaml_has_key(delegates, "email")) {
      throw ConfigError(std::string(NO_EMAIL_DELEGATE_ERROR));
    }
    account_threepid_delegate_msisdn =
        yaml_get_optional_string(delegates, "msisdn", {"account_threepid_delegates"});
  }

  default_identity_server = yaml_get_optional_string(config, "default_identity_server");
  allow_guest_access = yaml_get_bool(config, "allow_guest_access", false);

  if (yaml_get_bool(config, "invite_3pid_guest", false)) {
    throw ConfigError("invite_3pid_guest is no longer supported");
  }

  auto_join_rooms = yaml_get_string_list(config, "auto_join_rooms", {});
  for (const auto& room_alias : auto_join_rooms) {
    if (!pcp::types::RoomAlias::is_valid(room_alias)) {
      throw ConfigError("Invalid auto_join_rooms entry " + room_alias);
    }
  }

  // Настройки автоматического создания комнат из auto_join_rooms.
  autocreate_auto_join_rooms =
      yaml_get_bool(config, "autocreate_auto_join_rooms", true);
  autocreate_auto_join_rooms_federated =
      yaml_get_bool(config, "autocreate_auto_join_rooms_federated", true);

  auto preset_opt = yaml_get_optional_string(config, "autocreate_auto_join_room_preset");
  if (preset_opt.has_value() && !preset_opt->empty()) {
    autocreate_auto_join_room_preset = std::move(*preset_opt);
  } else {
    autocreate_auto_join_room_preset =
        std::string(pcp::api::RoomCreationPreset::PUBLIC_CHAT);
  }

  auto_join_room_requires_invite =
      (autocreate_auto_join_room_preset == pcp::api::RoomCreationPreset::PRIVATE_CHAT ||
       autocreate_auto_join_room_preset ==
           pcp::api::RoomCreationPreset::TRUSTED_PRIVATE_CHAT);

  // Преобразование auto_join_mxid_localpart в полный MXID (@localpart:server_name).
  const auto mxid_localpart = yaml_get_optional_string(config, "auto_join_mxid_localpart");
  auto_join_user_id = std::nullopt;
  if (mxid_localpart.has_value() && !mxid_localpart->empty()) {
    std::string server_name;
    if (root_ != nullptr && !root_->server_name.empty()) {
      server_name = root_->server_name;
    } else {
      server_name = yaml_get_string(config, "server_name", "");
    }
    auto_join_user_id = pcp::types::UserID(*mxid_localpart, server_name).to_string();
  }

  if (autocreate_auto_join_rooms) {
    if (!pcp::api::RoomCreationPreset::is_valid(autocreate_auto_join_room_preset)) {
      throw ConfigError("Invalid value for autocreate_auto_join_room_preset");
    }
    if (auto_join_room_requires_invite &&
        (!mxid_localpart.has_value() || mxid_localpart->empty())) {
      throw ConfigError(
          "The configuration option `auto_join_mxid_localpart` is required if "
          "`autocreate_auto_join_room_preset` is set to private_chat or "
          "trusted_private_chat, such that Synapse knows who to send invitations "
          "from. Please configure `auto_join_mxid_localpart`.");
    }
  }

  auto_join_rooms_for_guests =
      yaml_get_bool(config, "auto_join_rooms_for_guests", true);
  enable_set_displayname = yaml_get_bool(config, "enable_set_displayname", true);
  enable_set_avatar_url = yaml_get_bool(config, "enable_set_avatar_url", true);

  const bool auth_delegated = is_mas_delegated_in_config(config);
  // Значение enable_3pid_changes по умолчанию — true, если аутентификация не делегирована.
  enable_3pid_changes = yaml_get_bool(config, "enable_3pid_changes", !auth_delegated);

  disable_msisdn_registration =
      yaml_get_bool(config, "disable_msisdn_registration", false);
  allow_underscore_prefixed_localpart =
      yaml_get_bool(config, "allow_underscore_prefixed_localpart", false);

  // Времена жизни сессий и токенов доступа.
  session_config = SessionConfig::parse(config);
  session_lifetime = session_config.session_lifetime;
  refreshable_access_token_lifetime = session_config.refreshable_access_token_lifetime;
  nonrefreshable_access_token_lifetime =
      session_config.nonrefreshable_access_token_lifetime;
  refresh_token_lifetime = session_config.refresh_token_lifetime;

  // Шаблоны fallback-аутентификации при регистрации.
  auto templates = load_templates_with_builtin_fallback(
      *this, {"registration_token.html", "auth_success.html"});
  registration_token_template = std::move(templates[0]);
  fallback_success_template = std::move(templates[1]);

  inhibit_user_in_use_error = yaml_get_bool(config, "inhibit_user_in_use_error", false);

  const auto dont_notify_list =
      yaml_get_string_list(config, "dont_notify_new_devices_for", {});
  dont_notify_new_devices_for.insert(dont_notify_list.begin(), dont_notify_list.end());
}

std::string RegistrationConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

std::string RegistrationConfig::generate_config_section_with_options(
    const GenerateConfigOptions& opts) const {
  return generate_config_section(opts.generate_secrets);
}

std::string RegistrationConfig::generate_config_section(bool generate_secrets) const {
  if (generate_secrets) {
    return "registration_shared_secret: \"" +
           pcp::util::random_string_with_symbols(50) + "\"";
  }
  return {};
}

void RegistrationConfig::generate_files(const YAML::Node& config,
                                        const std::string& /*config_dir_path*/) {
  const auto secret_path =
      yaml_get_optional_string(config, "registration_shared_secret_path");
  if (!secret_path.has_value() || secret_path->empty()) {
    return;
  }
  if (!path_exists(*secret_path)) {
    std::cout << "Generating registration shared secret file " << *secret_path << '\n';
    const std::string secret = pcp::util::random_string_with_symbols(50);
    std::ofstream ofs(*secret_path, std::ios::out | std::ios::binary | std::ios::trunc);
    if (!ofs.is_open()) {
      throw ConfigError(
          "Unable to write registration shared secret file '" + *secret_path + "'",
          {"registration_shared_secret_path"});
    }
    ofs << secret << '\n';
    if (!ofs.good()) {
      throw ConfigError(
          "I/O error writing registration shared secret file '" + *secret_path + "'",
          {"registration_shared_secret_path"});
    }
  }
}

void RegistrationConfig::read_arguments(const ConfigCliArgs& args) {
  if (args.extra_flags.contains("--enable-registration")) {
    enable_registration = true;
    return;
  }
  if (auto it = args.extra_args.find("--enable-registration");
      it != args.extra_args.end()) {
    try {
      enable_registration = pcp::util::strtobool(it->second);
    } catch (const std::invalid_argument& e) {
      throw ConfigError(e.what(), {"--enable-registration"});
    }
  }
}

void RegistrationConfig::validate_section() const {
  if (!enable_registration || enable_registration_without_verification) {
    return;
  }

  bool captcha_enabled = false;
  if (root_ != nullptr) {
    if (const auto* captcha =
            dynamic_cast<const CaptchaConfig*>(root_->get_section("captcha"));
        captcha != nullptr) {
      captcha_enabled = captcha->enable_registration_captcha;
    } else if (root_->raw_config.IsDefined() && root_->raw_config.IsMap()) {
      captcha_enabled =
          yaml_get_bool(root_->raw_config, "enable_registration_captcha", false);
    }
  }

  if (!captcha_enabled && registrations_require_3pid.empty() &&
      !registration_requires_token) {
    throw ConfigError(
        "You have enabled open registration without any verification. This is a known "
        "vector for spam and abuse. If you would like to allow public registration, "
        "please consider adding email, captcha, or token-based verification. Otherwise "
        "this check can be removed by setting the "
        "`enable_registration_without_verification` config option to `true`.");
  }
}

// ============================================================================
// CaptchaConfig (synapse/config/captcha.py)
// ============================================================================

CaptchaConfig::CaptchaConfig(RootConfig* root_config) : Config(root_config) {}

void CaptchaConfig::reset() {
  recaptcha_private_key = std::nullopt;
  recaptcha_public_key = std::nullopt;
  enable_registration_captcha = false;
  recaptcha_siteverify_api = std::string(DEFAULT_RECAPTCHA_SITEVERIFY_API);
  recaptcha_template = LoadedTemplate{};
}

void CaptchaConfig::read_config(const YAML::Node& config,
                                const std::string& config_dir_path) {
  const bool allow_secrets = (root_ != nullptr) ? root_->allow_secrets_in_config : true;
  read_config(config, config_dir_path, allow_secrets);
}

void CaptchaConfig::read_config(const YAML::Node& config,
                                const std::string& /*config_dir_path*/,
                                bool allow_secrets_in_config) {
  reset();

  // Чтение и валидация recaptcha_private_key / recaptcha_private_key_path.
  std::optional<std::string> priv_key;
  if (yaml_has_key(config, "recaptcha_private_key") &&
      !yaml_is_null(config["recaptcha_private_key"])) {
    const YAML::Node node = config["recaptcha_private_key"];
    if (!yaml_is_string(node)) {
      throw ConfigError("recaptcha_private_key must be a string.");
    }
    priv_key = node.Scalar();
  }
  if (priv_key.has_value() && !priv_key->empty() && !allow_secrets_in_config) {
    throw ConfigError(
        "Config options that expect an in-line secret as value are disabled",
        {"recaptcha_private_key"});
  }
  if (yaml_has_key(config, "recaptcha_private_key_path") &&
      !yaml_is_null(config["recaptcha_private_key_path"])) {
    const YAML::Node path_node = config["recaptcha_private_key_path"];
    if (!path_node.IsScalar() || !path_node.Scalar().empty()) {
      if (priv_key.has_value() && !priv_key->empty()) {
        throw ConfigError(std::string(CONFLICTING_RECAPTCHA_PRIVATE_KEY_OPTS_ERROR));
      }
      priv_key =
          trim_whitespace(read_file(path_node, {"recaptcha_private_key_path"}));
    }
  }
  recaptcha_private_key = std::move(priv_key);

  // Чтение и валидация recaptcha_public_key / recaptcha_public_key_path.
  std::optional<std::string> pub_key;
  if (yaml_has_key(config, "recaptcha_public_key") &&
      !yaml_is_null(config["recaptcha_public_key"])) {
    const YAML::Node node = config["recaptcha_public_key"];
    if (!yaml_is_string(node)) {
      throw ConfigError("recaptcha_public_key must be a string.");
    }
    pub_key = node.Scalar();
  }
  if (pub_key.has_value() && !pub_key->empty() && !allow_secrets_in_config) {
    throw ConfigError(
        "Config options that expect an in-line secret as value are disabled",
        {"recaptcha_public_key"});
  }
  if (yaml_has_key(config, "recaptcha_public_key_path") &&
      !yaml_is_null(config["recaptcha_public_key_path"])) {
    const YAML::Node path_node = config["recaptcha_public_key_path"];
    if (!path_node.IsScalar() || !path_node.Scalar().empty()) {
      if (pub_key.has_value() && !pub_key->empty()) {
        throw ConfigError(std::string(CONFLICTING_RECAPTCHA_PUBLIC_KEY_OPTS_ERROR));
      }
      pub_key = trim_whitespace(read_file(path_node, {"recaptcha_public_key_path"}));
    }
  }
  recaptcha_public_key = std::move(pub_key);

  enable_registration_captcha =
      yaml_get_bool(config, "enable_registration_captcha", false);
  recaptcha_siteverify_api = yaml_get_string(
      config, "recaptcha_siteverify_api", DEFAULT_RECAPTCHA_SITEVERIFY_API);

  auto templates = load_templates_with_builtin_fallback(*this, {"recaptcha.html"});
  recaptcha_template = std::move(templates[0]);
}

std::string CaptchaConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

// ============================================================================
// ConsentConfig (synapse/config/consent.py)
// ============================================================================

ConsentConfig::ConsentConfig(RootConfig* root_config) : Config(root_config) {}

void ConsentConfig::reset() {
  user_consent_version = std::nullopt;
  user_consent_template_dir = std::nullopt;
  user_consent_server_notice_content = std::nullopt;
  user_consent_server_notice_to_guests = false;
  block_events_without_consent_error = std::nullopt;
  user_consent_at_registration = false;
  user_consent_policy_name = "Privacy Policy";
  terms_template = LoadedTemplate{};
}

void ConsentConfig::read_config(const YAML::Node& config,
                                const std::string& /*config_dir_path*/) {
  reset();

  auto templates = load_templates_with_builtin_fallback(*this, {"terms.html"});
  terms_template = std::move(templates[0]);

  if (!yaml_has_key(config, "user_consent") || yaml_is_null(config["user_consent"])) {
    return;
  }

  const YAML::Node consent_config = config["user_consent"];
  if (!consent_config.IsMap()) {
    throw ConfigError("Expected a mapping", {"user_consent"});
  }

  if (!yaml_has_key(consent_config, "version") ||
      yaml_is_null(consent_config["version"])) {
    throw ConfigError(
        "'version' is a required property", {"user_consent", "version"});
  }
  const YAML::Node version_node = consent_config["version"];
  if (!version_node.IsScalar()) {
    throw ConfigError(
        "Config option 'version' must be a scalar", {"user_consent", "version"});
  }
  user_consent_version = version_node.Scalar();

  if (!yaml_has_key(consent_config, "template_dir") ||
      yaml_is_null(consent_config["template_dir"])) {
    throw ConfigError(
        "'template_dir' is a required property", {"user_consent", "template_dir"});
  }
  const YAML::Node tpl_dir_node = consent_config["template_dir"];
  if (!tpl_dir_node.IsScalar() || yaml_is_bool(tpl_dir_node)) {
    throw ConfigError(
        "Could not find template directory '" + yaml_to_json(tpl_dir_node).dump() + "'");
  }
  const std::string resolved_dir = abspath(tpl_dir_node.Scalar());
  std::error_code ec;
  if (resolved_dir.empty() || !std::filesystem::is_directory(resolved_dir, ec) || ec) {
    throw ConfigError("Could not find template directory '" + resolved_dir + "'");
  }
  user_consent_template_dir = resolved_dir;

  if (yaml_has_key(consent_config, "server_notice_content") &&
      !yaml_is_null(consent_config["server_notice_content"])) {
    const YAML::Node notice = consent_config["server_notice_content"];
    if (!notice.IsMap()) {
      throw ConfigError("Expected a mapping", {"user_consent", "server_notice_content"});
    }
    user_consent_server_notice_content = yaml_to_json(notice);
  }

  block_events_without_consent_error =
      yaml_get_optional_string(consent_config, "block_events_error", {"user_consent"});
  user_consent_server_notice_to_guests = yaml_get_bool(
      consent_config, "send_server_notice_to_guests", false, {"user_consent"});
  user_consent_at_registration =
      yaml_get_bool(consent_config, "require_at_registration", false, {"user_consent"});
  user_consent_policy_name = yaml_get_string(
      consent_config, "policy_name", "Privacy Policy", {"user_consent"});
}

std::string ConsentConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

// ============================================================================
// AccountValidityConfig (synapse/config/account_validity.py)
// ============================================================================

AccountValidityConfig::AccountValidityConfig(RootConfig* root_config)
    : Config(root_config) {}

void AccountValidityConfig::reset() {
  account_validity_enabled = false;
  account_validity_renew_by_email_enabled = false;
  account_validity_period = 0;
  account_validity_renew_at = std::nullopt;
  account_validity_renew_email_subject = std::string(DEFAULT_RENEW_EMAIL_SUBJECT);
  account_validity_startup_job_max_delta = 0.0;
  account_validity_account_renewed_template = LoadedTemplate{};
  account_validity_account_previously_renewed_template = LoadedTemplate{};
  account_validity_invalid_token_template = LoadedTemplate{};
}

void AccountValidityConfig::read_config(const YAML::Node& config,
                                        const std::string& /*config_dir_path*/) {
  reset();

  YAML::Node av_config(YAML::NodeType::Map);
  if (yaml_has_key(config, "account_validity") &&
      !yaml_is_null(config["account_validity"])) {
    if (!config["account_validity"].IsMap()) {
      throw ConfigError("Expected a mapping", {"account_validity"});
    }
    av_config = config["account_validity"];
  }

  account_validity_enabled =
      yaml_get_bool(av_config, "enabled", false, {"account_validity"});
  account_validity_renew_by_email_enabled = yaml_has_key(av_config, "renew_at");

  if (account_validity_enabled) {
    if (yaml_has_key(av_config, "period") && !yaml_is_null(av_config["period"])) {
      account_validity_period = parse_duration(av_config["period"]);
    } else {
      throw ConfigError("'period' is required when using account validity");
    }

    if (yaml_has_key(av_config, "renew_at") && !yaml_is_null(av_config["renew_at"])) {
      account_validity_renew_at = parse_duration(av_config["renew_at"]);
    }

    if (yaml_has_key(av_config, "renew_email_subject") &&
        !yaml_is_null(av_config["renew_email_subject"])) {
      account_validity_renew_email_subject = yaml_get_string(
          av_config,
          "renew_email_subject",
          DEFAULT_RENEW_EMAIL_SUBJECT,
          {"account_validity"});
    } else {
      account_validity_renew_email_subject = std::string(DEFAULT_RENEW_EMAIL_SUBJECT);
    }

    account_validity_startup_job_max_delta =
        static_cast<double>(account_validity_period) * 10.0 / 100.0;
  }

  // Загрузка шаблонов account_validity с предупреждением об устаревшем template_dir.
  const auto av_template_dir =
      yaml_get_optional_string(av_config, "template_dir", {"account_validity"});
  if (av_template_dir.has_value()) {
    pcp::logging::get_logger("pcp.config.account_validity")
        ->warning(std::string(ACCOUNT_VALIDITY_LEGACY_TEMPLATE_DIR_WARNING));
  }

  const std::string account_renewed_filename = yaml_get_string(
      av_config,
      "account_renewed_html_path",
      "account_renewed.html",
      {"account_validity"});
  const std::string invalid_token_filename = yaml_get_string(
      av_config,
      "invalid_token_html_path",
      "invalid_token.html",
      {"account_validity"});

  std::vector<std::string> custom_dirs;
  if (auto global_tpl_dir =
          yaml_get_optional_string(config, "custom_template_directory");
      global_tpl_dir.has_value() && !global_tpl_dir->empty()) {
    custom_dirs.push_back(abspath(*global_tpl_dir));
  }
  if (av_template_dir.has_value() && !av_template_dir->empty()) {
    custom_dirs.push_back(*av_template_dir);
  }

  auto templates = load_templates_with_builtin_fallback(
      *this,
      {
          account_renewed_filename,
          "account_previously_renewed.html",
          invalid_token_filename,
      },
      custom_dirs.empty()
          ? std::nullopt
          : std::optional<std::vector<std::string>>(std::move(custom_dirs)));

  account_validity_account_renewed_template = std::move(templates[0]);
  account_validity_account_previously_renewed_template = std::move(templates[1]);
  account_validity_invalid_token_template = std::move(templates[2]);
}

std::string AccountValidityConfig::generate_config_section(
    const std::string& /*data_dir_path*/,
    const std::string& /*server_name*/) const {
  return {};
}

}  // namespace pcp::config
