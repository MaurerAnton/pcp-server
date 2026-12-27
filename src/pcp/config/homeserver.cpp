#include "pcp/config/homeserver.hpp"

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <tuple>
#include <utility>

namespace pcp::config {

namespace {

// Проверяет корректность последовательности UTF-8 (для безопасной сериализации в nlohmann::json).
bool is_valid_utf8(std::string_view s) noexcept {
  std::size_t i = 0;
  while (i < s.size()) {
    const auto c = static_cast<unsigned char>(s[i]);
    if (c <= 0x7FU) {
      ++i;
      continue;
    }
    std::size_t extra = 0;
    std::uint32_t cp = 0;
    if ((c & 0xE0U) == 0xC0U) {
      extra = 1;
      cp = c & 0x1FU;
      if (cp < 2U) {
        return false;
      }
    } else if ((c & 0xF0U) == 0xE0U) {
      extra = 2;
      cp = c & 0x0FU;
    } else if ((c & 0xF8U) == 0xF0U) {
      extra = 3;
      cp = c & 0x07U;
    } else {
      return false;
    }
    if (i + extra >= s.size()) {
      return false;
    }
    for (std::size_t j = 1; j <= extra; ++j) {
      const auto cc = static_cast<unsigned char>(s[i + j]);
      if ((cc & 0xC0U) != 0x80U) {
        return false;
      }
      cp = (cp << 6U) | (cc & 0x3FU);
    }
    if ((extra == 2 && cp < 0x800U) || (extra == 3 && (cp < 0x10000U || cp > 0x10FFFFU)) ||
        (cp >= 0xD800U && cp <= 0xDFFFU)) {
      return false;
    }
    i += extra + 1;
  }
  return true;
}

// Кодирует произвольный массив байтов в шестнадцатеричную строку нижнего регистра.
std::string bytes_to_hex(const std::vector<std::uint8_t>& bytes) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(bytes.size() * 2);
  for (const std::uint8_t b : bytes) {
    out.push_back(kHex[(b >> 4U) & 0x0FU]);
    out.push_back(kHex[b & 0x0FU]);
  }
  return out;
}

// Нормализует возможные псевдонимы имён секций к каноническому значению section().
std::string canonicalize_section_name(std::string_view name) {
  if (name == "matrixrtc") {
    return "matrix_rtc";
  }
  if (name == "server_announcements") {
    return "serverannouncements";
  }
  return std::string(name);
}

// Преобразует std::optional<T> в JSON (значение либо null).
template <typename T>
pcp::Json optional_to_json(const std::optional<T>& opt) {
  if (!opt.has_value()) {
    return nullptr;
  }
  return pcp::Json(*opt);
}

// Преобразует std::tuple<T, T, T> в JSON-массив из трёх элементов.
template <typename T>
pcp::Json optional_triple_to_json(const std::optional<std::tuple<T, T, T>>& opt) {
  if (!opt.has_value()) {
    return nullptr;
  }
  return pcp::Json::array({
      std::get<0>(*opt),
      std::get<1>(*opt),
      std::get<2>(*opt),
  });
}

// Сериализует LoadedModule в JSON.
pcp::Json loaded_module_to_json(const pcp::util::LoadedModule& mod) {
  return pcp::Json{
      {"module", mod.provider.name},
      {"config", mod.parsed_config},
  };
}

// Сериализует ListenerConfig (TCP или UNIX-сокет) в JSON.
pcp::Json listener_to_json(const ListenerConfig& listener) {
  auto http_opts_to_json = [](const std::optional<HttpListenerConfig>& opts) -> pcp::Json {
    if (!opts.has_value()) {
      return nullptr;
    }
    pcp::Json resources = pcp::Json::array();
    for (const auto& res : opts->resources) {
      resources.push_back(pcp::Json{
          {"names", res.names},
          {"compress", res.compress},
      });
    }
    pcp::Json additional = pcp::Json::object();
    for (const auto& [k, v] : opts->additional_resources) {
      additional[k] = v;
    }
    return pcp::Json{
        {"x_forwarded", opts->x_forwarded},
        {"resources", std::move(resources)},
        {"additional_resources", std::move(additional)},
        {"tag", optional_to_json(opts->tag)},
        {"request_id_header", optional_to_json(opts->request_id_header)},
    };
  };

  if (const auto* tcp = std::get_if<TCPListenerConfig>(&listener)) {
    return pcp::Json{
        {"port", tcp->port},
        {"bind_addresses", tcp->bind_addresses},
        {"type", tcp->type},
        {"tls", tcp->tls},
        {"http_options", http_opts_to_json(tcp->http_options)},
    };
  }
  const auto& unix_sock = std::get<UnixListenerConfig>(listener);
  return pcp::Json{
      {"path", unix_sock.path},
      {"mode", unix_sock.mode},
      {"type", unix_sock.type},
      {"http_options", http_opts_to_json(unix_sock.http_options)},
  };
}

// Сериализует OidcProviderConfig в JSON.
pcp::Json oidc_provider_to_json(const OidcProviderConfig& prov) {
  pcp::Json attr_reqs = pcp::Json::array();
  for (const auto& req : prov.attribute_requirements) {
    attr_reqs.push_back(req.to_json());
  }
  return pcp::Json{
      {"idp_id", prov.idp_id},
      {"idp_name", prov.idp_name},
      {"idp_icon", optional_to_json(prov.idp_icon)},
      {"idp_brand", optional_to_json(prov.idp_brand)},
      {"discover", prov.discover},
      {"issuer", prov.issuer},
      {"client_id", prov.client_id},
      {"client_auth_method", prov.client_auth_method},
      {"pkce_method", prov.pkce_method},
      {"id_token_signing_alg_values_supported",
       optional_to_json(prov.id_token_signing_alg_values_supported)},
      {"scopes", prov.scopes},
      {"authorization_endpoint", optional_to_json(prov.authorization_endpoint)},
      {"token_endpoint", optional_to_json(prov.token_endpoint)},
      {"userinfo_endpoint", optional_to_json(prov.userinfo_endpoint)},
      {"jwks_uri", optional_to_json(prov.jwks_uri)},
      {"backchannel_logout_enabled", prov.backchannel_logout_enabled},
      {"backchannel_logout_ignore_sub", prov.backchannel_logout_ignore_sub},
      {"skip_verification", prov.skip_verification},
      {"user_profile_method", prov.user_profile_method},
      {"redirect_uri", optional_to_json(prov.redirect_uri)},
      {"allow_existing_users", prov.allow_existing_users},
      {"user_mapping_provider_class", prov.user_mapping_provider_class},
      {"user_mapping_provider_config", prov.user_mapping_provider_config},
      {"attribute_requirements", std::move(attr_reqs)},
      {"enable_registration", prov.enable_registration},
      {"additional_authorization_parameters", prov.additional_authorization_parameters},
      {"passthrough_authorization_parameters", prov.passthrough_authorization_parameters},
  };
}

// Сериализует DatabaseConnectionConfig в JSON.
pcp::Json database_connection_to_json(const DatabaseConnectionConfig& conn) {
  return pcp::Json{
      {"name", conn.name},
      {"engine", conn.engine},
      {"config", conn.config},
      {"databases", conn.databases},
      {"data_stores", conn.data_stores},
      {"cp_min", conn.cp_min},
      {"cp_max", conn.cp_max},
      {"check_same_thread", conn.check_same_thread},
      {"allow_unsafe_locale", conn.allow_unsafe_locale},
      {"idle_in_transaction_session_timeout",
       optional_to_json(conn.idle_in_transaction_session_timeout)},
      {"database", optional_to_json(conn.database)},
      {"user", optional_to_json(conn.user)},
      {"host", optional_to_json(conn.host)},
      {"port", optional_to_json(conn.port)},
      {"sslmode", optional_to_json(conn.sslmode)},
  };
}

// Разбивает точечный путь вида "server.server_name" на сегменты.
// Возвращает false при пустой строке или пустом сегменте.
bool split_dotted_key(std::string_view key, std::vector<std::string>& out_parts) {
  out_parts.clear();
  if (key.empty()) {
    return false;
  }

  std::size_t start = 0;
  while (start <= key.size()) {
    const std::size_t dot = key.find('.', start);
    const std::string_view part =
        (dot == std::string_view::npos) ? key.substr(start) : key.substr(start, dot - start);
    if (part.empty()) {
      out_parts.clear();
      return false;
    }
    out_parts.emplace_back(part);
    if (dot == std::string_view::npos) {
      break;
    }
    start = dot + 1;
  }
  return !out_parts.empty();
}

// Форматирует JSON-значение для вывода утилиты `synapse.config read`.
std::string format_json_value_for_cli(const pcp::Json& value) {
  if (value.is_string()) {
    return value.get_ref<const std::string&>();
  }
  return value.dump();
}

// Проверяет наличие обязательных ключей server_name и report_stats в YAML-документе.
void ensure_mandatory_root_keys(const YAML::Node& config_node) {
  if (!yaml_has_key(config_node, "server_name")) {
    throw ConfigError(std::string(MISSING_SERVER_NAME));
  }
  if (!yaml_has_key(config_node, "report_stats")) {
    throw ConfigError(
        std::string(MISSING_REPORT_STATS_CONFIG_INSTRUCTIONS) + "\n" +
        std::string(MISSING_REPORT_STATS_SPIEL));
  }
}

}  // namespace

// ============================================================================
// HomeServerConfig — конструирование и регистрация 48 секций
// ============================================================================

HomeServerConfig::HomeServerConfig(const std::vector<std::string>& config_files_in)
    : RootConfig(config_files_in),
      modules(this),
      server(this),
      retention(this),
      tls(this),
      federation(this),
      caches(this),
      database(this),
      logging(this),
      ratelimiting(this),
      media(this),
      oembed(this),
      captcha(this),
      voip(this),
      matrix_rtc(this),
      registration(this),
      account_validity(this),
      metrics(this),
      api(this),
      appservice(this),
      key(this),
      saml2(this),
      oidc(this),
      cas(this),
      sso(this),
      jwt(this),
      auth(this),
      email(this),
      authproviders(this),
      push(this),
      push_rules(this),
      spamchecker(this),
      room(this),
      userdirectory(this),
      consent(this),
      stats(this),
      serverannouncements(this),
      servernotices(this),
      roomdirectory(this),
      thirdpartyrules(this),
      tracing(this),
      worker(this),
      redis(this),
      experimental(this),
      background_updates(this),
      auto_accept_invites(this),
      user_types(this),
      task_scheduler(this),
      mas(this),
      matrixrtc(matrix_rtc),
      server_announcements(serverannouncements) {
  register_all_sections();
}

void HomeServerConfig::register_all_sections() {
  // Порядок строго соответствует HomeServerConfig.config_classes в synapse/config/homeserver.py.
  register_section(&modules);
  register_section(&server);
  register_section(&retention);
  register_section(&tls);
  register_section(&federation);
  register_section(&caches);
  register_section(&database);
  register_section(&logging);
  register_section(&ratelimiting);
  register_section(&media);
  register_section(&oembed);
  register_section(&captcha);
  register_section(&voip);
  register_section(&matrix_rtc);
  register_section(&registration);
  register_section(&account_validity);
  register_section(&metrics);
  register_section(&api);
  register_section(&appservice);
  register_section(&key);
  register_section(&saml2);
  register_section(&oidc);
  register_section(&cas);
  register_section(&sso);
  register_section(&jwt);
  register_section(&auth);
  register_section(&email);
  register_section(&authproviders);
  register_section(&push);
  register_section(&push_rules);
  register_section(&spamchecker);
  register_section(&room);
  register_section(&userdirectory);
  register_section(&consent);
  register_section(&stats);
  register_section(&serverannouncements);
  register_section(&servernotices);
  register_section(&roomdirectory);
  register_section(&thirdpartyrules);
  register_section(&tracing);
  register_section(&worker);
  register_section(&redis);
  register_section(&experimental);
  register_section(&background_updates);
  register_section(&auto_accept_invites);
  register_section(&user_types);
  register_section(&task_scheduler);
  // MasConfig регистрируется последним для проверки конфликтов с остальными секциями.
  register_section(&mas);
}

void HomeServerConfig::sync_root_metadata() {
  if (!server.server_name.empty()) {
    server_name = server.server_name;
  }
  if (!server.public_baseurl.empty()) {
    public_baseurl = server.public_baseurl;
  }
  if (metrics.report_stats.has_value()) {
    report_stats = *metrics.report_stats;
  }
  worker_app = worker.worker_app.value_or("");
  worker_name = worker.worker_name.value_or("");
  matrix_rtc.invalidate_cache();
}

// ============================================================================
// Статические фабрики загрузки конфигурации
// ============================================================================

std::unique_ptr<HomeServerConfig> HomeServerConfig::load_config(
    const std::string& /*description*/,
    const std::vector<std::string>& argv_options) {
  auto cfg = std::make_unique<HomeServerConfig>();
  cfg->load_config_from_argv(argv_options);
  cfg->sync_root_metadata();
  return cfg;
}

std::unique_ptr<HomeServerConfig> HomeServerConfig::load_or_generate_config(
    const std::string& /*description*/,
    const std::vector<std::string>& argv_options) {
  auto cfg = std::make_unique<HomeServerConfig>();
  const bool should_run = cfg->load_or_generate_from_argv(argv_options);
  if (!should_run) {
    return nullptr;
  }
  cfg->sync_root_metadata();
  return cfg;
}

std::unique_ptr<HomeServerConfig> HomeServerConfig::from_file(
    const std::string& file_path,
    const std::optional<std::string>& config_directory,
    const std::optional<std::string>& data_directory,
    bool allow_secrets_in_config_in,
    bool require_mandatory_keys) {
  auto cfg = std::make_unique<HomeServerConfig>();
  cfg->load_from_file(
      file_path,
      config_directory,
      data_directory,
      allow_secrets_in_config_in,
      require_mandatory_keys);
  return cfg;
}

std::unique_ptr<HomeServerConfig> HomeServerConfig::from_yaml(
    std::string_view yaml_content,
    const std::string& config_dir_path_in,
    const std::string& data_dir_path_in,
    bool allow_secrets_in_config_in,
    bool require_mandatory_keys,
    bool validate,
    std::string_view source_name) {
  auto cfg = std::make_unique<HomeServerConfig>();
  cfg->load_from_yaml(
      yaml_content,
      config_dir_path_in,
      data_dir_path_in,
      allow_secrets_in_config_in,
      require_mandatory_keys,
      validate,
      source_name);
  return cfg;
}

// ============================================================================
// Экземплярные методы загрузки, разбора, перезагрузки и сброса
// ============================================================================

void HomeServerConfig::load_from_file(
    const std::string& file_path,
    const std::optional<std::string>& config_directory,
    const std::optional<std::string>& data_directory,
    bool allow_secrets_in_config_in,
    bool require_mandatory_keys) {
  if (file_path.empty()) {
    throw ConfigError("Must supply a config file.");
  }
  load_from_files(
      {file_path},
      config_directory,
      data_directory,
      allow_secrets_in_config_in,
      require_mandatory_keys);
}

void HomeServerConfig::load_from_files(
    const std::vector<std::string>& search_paths,
    const std::optional<std::string>& config_directory,
    const std::optional<std::string>& data_directory,
    bool allow_secrets_in_config_in,
    bool require_mandatory_keys) {
  const auto found = find_config_files(search_paths);
  if (found.empty()) {
    throw ConfigError("Must supply a config file.");
  }

  config_files.clear();
  config_files.reserve(found.size());
  for (const auto& path : found) {
    config_files.push_back(abspath(path));
  }

  std::string cfg_dir;
  if (config_directory.has_value() && !config_directory->empty()) {
    cfg_dir = *config_directory;
  } else {
    cfg_dir = std::filesystem::path(config_files.back()).parent_path().string();
    if (cfg_dir.empty()) {
      cfg_dir = ".";
    }
  }
  cfg_dir = abspath(cfg_dir);

  const std::string dat_dir =
      (data_directory.has_value() && !data_directory->empty())
          ? abspath(*data_directory)
          : std::filesystem::current_path().string();

  const YAML::Node config_dict =
      load_config_files(config_files, require_mandatory_keys);
  parse_config_dict(config_dict, cfg_dir, dat_dir, allow_secrets_in_config_in);
  validate_config();
}

void HomeServerConfig::load_from_yaml(
    std::string_view yaml_content,
    const std::string& config_dir_path_in,
    const std::string& data_dir_path_in,
    bool allow_secrets_in_config_in,
    bool require_mandatory_keys,
    bool validate,
    std::string_view source_name) {
  const YAML::Node config_node = parse_yaml_string(yaml_content, source_name);
  load_from_yaml(
      config_node,
      config_dir_path_in,
      data_dir_path_in,
      allow_secrets_in_config_in,
      require_mandatory_keys,
      validate);
}

void HomeServerConfig::load_from_yaml(
    const YAML::Node& config_node,
    const std::string& config_dir_path_in,
    const std::string& data_dir_path_in,
    bool allow_secrets_in_config_in,
    bool require_mandatory_keys,
    bool validate) {
  if (!config_node.IsDefined() || !config_node.IsMap()) {
    throw ConfigError("Configuration root must be a YAML mapping");
  }
  if (require_mandatory_keys) {
    ensure_mandatory_root_keys(config_node);
  }
  parse_config_dict(
      config_node, config_dir_path_in, data_dir_path_in, allow_secrets_in_config_in);
  if (validate) {
    validate_config();
  }
}

void HomeServerConfig::parse_config_dict(
    const YAML::Node& config_dict,
    const std::string& config_dir_path_in,
    const std::string& data_dir_path_in,
    bool allow_secrets_in_config_in) {
  RootConfig::parse_config_dict(
      config_dict, config_dir_path_in, data_dir_path_in, allow_secrets_in_config_in);
  sync_root_metadata();
}

std::shared_ptr<Config> HomeServerConfig::reload_config_section(
    const std::string& section_name) {
  auto previous =
      RootConfig::reload_config_section(canonicalize_section_name(section_name));
  sync_root_metadata();
  return previous;
}

void HomeServerConfig::reset_all() {
  for (Config* section : section_order_) {
    section->reset();
  }
  config_dir_path.clear();
  data_dir_path.clear();
  server_name.clear();
  report_stats = false;
  allow_secrets_in_config = true;
  public_baseurl.reset();
  worker_app.clear();
  worker_name.clear();
  raw_config.reset();
  matrix_rtc.invalidate_cache();
}

// ============================================================================
// Кросс-секционная валидация (перевод HomeServerConfig.validate_config)
// ============================================================================

void HomeServerConfig::validate_config() const {
  // 1. Валидация на уровне каждой зарегистрированной секции (включая MAS и RegistrationConfig).
  RootConfig::validate_config();

  // 2. Явная проверка открытой регистрации без верификации (synapse/config/homeserver.py).
  if (registration.enable_registration &&
      !registration.enable_registration_without_verification) {
    if (!captcha.enable_registration_captcha &&
        registration.registrations_require_3pid.empty() &&
        !registration.registration_requires_token) {
      throw ConfigError(std::string(OPEN_REGISTRATION_WITHOUT_VERIFICATION_ERROR));
    }
  }

  // 3. Кросс-секционная проверка наличия TLS-сертификата и ключа при наличии TLS-слушателей.
  if (server.has_tls_listener()) {
    if (!tls.tls_certificate_file.has_value() || tls.tls_certificate_file->empty()) {
      throw ConfigError(
          "tls_certificate_path must be specified if TLS-enabled listeners are "
          "configured.");
    }
    if (!tls.tls_private_key_file.has_value() || tls.tls_private_key_file->empty()) {
      throw ConfigError(
          "tls_private_key_path must be specified if TLS-enabled listeners are "
          "configured.");
    }
  }

  // 4. Кросс-секционная проверка конфликтов делегации аутентификации (MAS).
  mas.check_config_conflicts(*this);
}

// ============================================================================
// Проекция для Rust-подсистем (SynapseHomeServerConfig)
// ============================================================================

SynapseHomeServerConfig HomeServerConfig::to_rust_config() const {
  SynapseHomeServerConfig out;
  out.room.encryption_enabled_by_default_for_room_presets =
      room.encryption_enabled_presets_enum();
  out.auth.login_via_existing_enabled = auth.login_via_existing_enabled;
  out.server = server.to_rust_config();
  out.matrix_rtc = matrix_rtc.to_rust_config();
  out.experimental = experimental.to_rust_config();
  return out;
}

// ============================================================================
// Интроспекция конфигурации в JSON и чтение ключей по точечному пути
// ============================================================================

pcp::Json HomeServerConfig::to_json() const {
  // modules
  pcp::Json modules_list = pcp::Json::array();
  for (const auto& m : modules.loaded_modules) {
    modules_list.push_back(loaded_module_to_json(m));
  }

  // server
  pcp::Json listeners_json = pcp::Json::array();
  for (const auto& listener : server.listeners) {
    listeners_json.push_back(listener_to_json(listener));
  }
  pcp::Json server_json = {
      {"server_name", server.server_name},
      {"server_context", optional_to_json(server.server_context)},
      {"pid_file", optional_to_json(server.pid_file)},
      {"soft_file_limit", server.soft_file_limit},
      {"daemonize", server.daemonize},
      {"print_pidfile", server.print_pidfile},
      {"user_agent_suffix", optional_to_json(server.user_agent_suffix)},
      {"use_frozen_dicts", server.use_frozen_dicts},
      {"serve_server_wellknown", server.serve_server_wellknown},
      {"serve_client_wellknown", server.serve_client_wellknown},
      {"public_baseurl", server.public_baseurl},
      {"extra_well_known_client_content", server.extra_well_known_client_content},
      {"presence_enabled", server.presence_enabled},
      {"track_presence", server.track_presence},
      {"presence_include_offline_users_on_sync",
       server.presence_include_offline_users_on_sync},
      {"presence_last_active_granularity", server.presence_last_active_granularity},
      {"presence_sync_online_timeout", server.presence_sync_online_timeout},
      {"presence_idle_timeout", server.presence_idle_timeout},
      {"presence_router_module_class", optional_to_json(server.presence_router_module_class)},
      {"presence_router_config", server.presence_router_config},
      {"require_auth_for_profile_requests", server.require_auth_for_profile_requests},
      {"limit_profile_requests_to_users_who_share_rooms",
       server.limit_profile_requests_to_users_who_share_rooms},
      {"include_profile_data_on_invite", server.include_profile_data_on_invite},
      {"include_profile_updates_in_sync", server.include_profile_updates_in_sync},
      {"allow_public_rooms_without_auth", server.allow_public_rooms_without_auth},
      {"allow_public_rooms_over_federation", server.allow_public_rooms_over_federation},
      {"default_room_version", std::string(server.default_room_version.identifier)},
      {"enable_search", server.enable_search},
      {"filter_timeline_limit", server.filter_timeline_limit},
      {"block_non_admin_invites", server.block_non_admin_invites},
      {"limit_usage_by_mau", server.limit_usage_by_mau},
      {"max_mau_value", server.max_mau_value},
      {"mau_stats_only", server.mau_stats_only},
      {"mau_limits_reserved_threepids", server.mau_limits_reserved_threepids},
      {"mau_trial_days", server.mau_trial_days},
      {"mau_appservice_trial_days", server.mau_appservice_trial_days},
      {"mau_limit_alerting", server.mau_limit_alerting},
      {"redaction_retention_period", optional_to_json(server.redaction_retention_period)},
      {"redaction_allowed_period", optional_to_json(server.redaction_allowed_period)},
      {"forgotten_room_retention_period",
       optional_to_json(server.forgotten_room_retention_period)},
      {"user_ips_max_age", optional_to_json(server.user_ips_max_age)},
      {"hs_disabled", server.hs_disabled},
      {"hs_disabled_message", server.hs_disabled_message},
      {"admin_contact", optional_to_json(server.admin_contact)},
      {"replication_torture_level", optional_to_json(server.replication_torture_level)},
      {"require_membership_for_aliases", server.require_membership_for_aliases},
      {"allow_per_room_profiles", server.allow_per_room_profiles},
      {"max_avatar_size", optional_to_json(server.max_avatar_size)},
      {"allowed_avatar_mimetypes", optional_to_json(server.allowed_avatar_mimetypes)},
      {"listeners", std::move(listeners_json)},
      {"web_client_location", optional_to_json(server.web_client_location)},
      {"gc_thresholds", optional_triple_to_json(server.gc_thresholds)},
      {"gc_seconds", optional_triple_to_json(server.gc_seconds)},
      {"gc_min_interval", optional_triple_to_json(server.gc_min_interval)},
      {"limit_remote_rooms",
       pcp::Json{
           {"enabled", server.limit_remote_rooms.enabled},
           {"complexity", server.limit_remote_rooms.complexity},
           {"complexity_error", server.limit_remote_rooms.complexity_error},
           {"admins_can_join", server.limit_remote_rooms.admins_can_join},
       }},
      {"manhole", optional_to_json(server.manhole)},
      {"manhole_settings",
       pcp::Json{
           {"username", server.manhole_settings.username},
           {"ssh_priv_key_path", optional_to_json(server.manhole_settings.ssh_priv_key_path)},
           {"ssh_pub_key_path", optional_to_json(server.manhole_settings.ssh_pub_key_path)},
       }},
      {"proxy_config", server.proxy_config.get_proxies_dictionary().to_json()},
      {"cleanup_extremities_with_dummy_events",
       server.cleanup_extremities_with_dummy_events},
      {"dummy_events_threshold", server.dummy_events_threshold},
      {"enable_ephemeral_messages", server.enable_ephemeral_messages},
      {"request_token_inhibit_3pid_errors", server.request_token_inhibit_3pid_errors},
      {"next_link_domain_whitelist", optional_to_json(server.next_link_domain_whitelist)},
      {"custom_template_directory", optional_to_json(server.custom_template_directory)},
      {"use_account_validity_in_account_status",
       server.use_account_validity_in_account_status},
      {"rooms_to_exclude_from_sync", server.rooms_to_exclude_from_sync},
      {"rooms_to_exclude_from_presence", server.rooms_to_exclude_from_presence},
      {"delete_stale_devices_after", optional_to_json(server.delete_stale_devices_after)},
      {"max_event_delay_duration", server.max_event_delay_duration.as_millis()},
      {"max_delayed_events_per_user", server.max_delayed_events_per_user},
      {"msc4140_enabled", server.msc4140_enabled},
      {"max_upload_size", server.max_upload_size},
      {"forget_rooms_on_leave", server.forget_rooms_on_leave},
      {"enable_authenticated_media", server.enable_authenticated_media},
  };

  // retention
  pcp::Json purge_jobs = pcp::Json::array();
  for (const auto& job : retention.retention_purge_jobs) {
    purge_jobs.push_back(pcp::Json{
        {"interval", job.interval},
        {"shortest_max_lifetime", optional_to_json(job.shortest_max_lifetime)},
        {"longest_max_lifetime", optional_to_json(job.longest_max_lifetime)},
    });
  }
  pcp::Json retention_json = {
      {"retention_enabled", retention.retention_enabled},
      {"retention_default_min_lifetime",
       optional_to_json(retention.retention_default_min_lifetime)},
      {"retention_default_max_lifetime",
       optional_to_json(retention.retention_default_max_lifetime)},
      {"retention_allowed_lifetime_min",
       optional_to_json(retention.retention_allowed_lifetime_min)},
      {"retention_allowed_lifetime_max",
       optional_to_json(retention.retention_allowed_lifetime_max)},
      {"retention_purge_jobs", std::move(purge_jobs)},
  };

  // tls
  pcp::Json tls_json = {
      {"tls_certificate_file", optional_to_json(tls.tls_certificate_file)},
      {"tls_private_key_file", optional_to_json(tls.tls_private_key_file)},
      {"federation_verify_certificates", tls.federation_verify_certificates},
      {"federation_client_minimum_tls_version", tls.federation_client_minimum_tls_version},
      {"federation_certificate_verification_whitelist_patterns",
       tls.federation_certificate_verification_whitelist_patterns},
      {"use_insecure_ssl_client_just_for_testing_do_not_use",
       tls.use_insecure_ssl_client_just_for_testing_do_not_use},
  };

  // federation
  pcp::Json federation_json = {
      {"federation_domain_whitelist",
       optional_to_json(federation.federation_domain_whitelist)},
      {"federation_whitelist_endpoint_enabled",
       federation.federation_whitelist_endpoint_enabled},
      {"federation_metrics_domains", federation.federation_metrics_domains},
      {"allow_profile_lookup_over_federation",
       federation.allow_profile_lookup_over_federation},
      {"allow_device_name_lookup_over_federation",
       federation.allow_device_name_lookup_over_federation},
      {"client_timeout_ms", federation.client_timeout_ms},
      {"max_long_retry_delay_ms", federation.max_long_retry_delay_ms},
      {"max_short_retry_delay_ms", federation.max_short_retry_delay_ms},
      {"max_long_retries", federation.max_long_retries},
      {"max_short_retries", federation.max_short_retries},
      {"destination_min_retry_interval_ms", federation.destination_min_retry_interval_ms},
      {"destination_retry_multiplier", federation.destination_retry_multiplier},
      {"destination_max_retry_interval_ms", federation.destination_max_retry_interval_ms},
  };

  // caches
  pcp::Json caches_json = {
      {"event_cache_size", caches.event_cache_size},
      {"cache_factors", caches.cache_factors},
      {"global_factor", caches.global_factor},
      {"track_memory_usage", caches.track_memory_usage},
      {"expiry_time_msec", optional_to_json(caches.expiry_time_msec)},
      {"cache_autotuning",
       caches.cache_autotuning.has_value() ? caches.cache_autotuning->to_json()
                                           : pcp::Json(nullptr)},
      {"sync_response_cache_duration", caches.sync_response_cache_duration.as_millis()},
  };

  // database
  pcp::Json dbs_json = pcp::Json::array();
  for (const auto& db : database.databases) {
    dbs_json.push_back(database_connection_to_json(db));
  }
  pcp::Json database_json = {
      {"databases", std::move(dbs_json)},
  };

  // logging
  pcp::Json logging_json = {
      {"log_config", optional_to_json(logging.log_config)},
      {"no_redirect_stdio", logging.no_redirect_stdio},
  };

  // ratelimiting
  pcp::Json ratelimiting_json = {
      {"rc_message", ratelimiting.rc_message.to_json()},
      {"rc_federation", ratelimiting.rc_federation.to_json()},
      {"rc_registration", ratelimiting.rc_registration.to_json()},
      {"rc_registration_token_validity",
       ratelimiting.rc_registration_token_validity.to_json()},
      {"rc_login_address", ratelimiting.rc_login_address.to_json()},
      {"rc_login_account", ratelimiting.rc_login_account.to_json()},
      {"rc_login_failed_attempts", ratelimiting.rc_login_failed_attempts.to_json()},
      {"federation_rr_transactions_per_room_per_second",
       ratelimiting.federation_rr_transactions_per_room_per_second},
      {"rc_admin_redaction",
       ratelimiting.rc_admin_redaction.has_value()
           ? ratelimiting.rc_admin_redaction->to_json()
           : pcp::Json(nullptr)},
      {"rc_joins_local", ratelimiting.rc_joins_local.to_json()},
      {"rc_joins_remote", ratelimiting.rc_joins_remote.to_json()},
      {"rc_joins_per_room", ratelimiting.rc_joins_per_room.to_json()},
      {"rc_key_requests", ratelimiting.rc_key_requests.to_json()},
      {"rc_3pid_validation", ratelimiting.rc_3pid_validation.to_json()},
      {"rc_invites_per_room", ratelimiting.rc_invites_per_room.to_json()},
      {"rc_invites_per_user", ratelimiting.rc_invites_per_user.to_json()},
      {"rc_invites_per_issuer", ratelimiting.rc_invites_per_issuer.to_json()},
      {"rc_third_party_invite", ratelimiting.rc_third_party_invite.to_json()},
      {"rc_media_create", ratelimiting.rc_media_create.to_json()},
      {"remote_media_downloads", ratelimiting.remote_media_downloads.to_json()},
      {"rc_presence_per_user", ratelimiting.rc_presence_per_user.to_json()},
      {"rc_delayed_event_mgmt", ratelimiting.rc_delayed_event_mgmt.to_json()},
      {"rc_room_creation", ratelimiting.rc_room_creation.to_json()},
      {"rc_reports", ratelimiting.rc_reports.to_json()},
      {"rc_user_directory", ratelimiting.rc_user_directory.to_json()},
      {"rc_profile", ratelimiting.rc_profile.to_json()},
  };

  // media
  pcp::Json media_limits = pcp::Json::array();
  for (const auto& lim : media.media_upload_limits) {
    media_limits.push_back(lim.to_json());
  }
  pcp::Json thumb_reqs = pcp::Json::object();
  for (const auto& [mime, reqs] : media.thumbnail_requirements) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& req : reqs) {
      arr.push_back(req.to_json());
    }
    thumb_reqs[mime] = std::move(arr);
  }
  pcp::Json storage_provs = pcp::Json::array();
  for (const auto& sp : media.media_storage_providers) {
    storage_provs.push_back(pcp::Json{
        {"module", sp.module_name},
        {"config", sp.module.parsed_config},
        {"wrapper_config", sp.wrapper_config.to_json()},
    });
  }
  pcp::Json media_json = {
      {"url_preview_enabled", media.url_preview_enabled},
      {"can_load_media_repo", media.can_load_media_repo},
      {"media_instance_running_background_jobs",
       optional_to_json(media.media_instance_running_background_jobs)},
      {"max_upload_size", media.max_upload_size},
      {"max_image_pixels", media.max_image_pixels},
      {"max_spider_size", media.max_spider_size},
      {"prevent_media_downloads_from", media.prevent_media_downloads_from},
      {"unused_expiration_time", media.unused_expiration_time},
      {"max_pending_media_uploads", media.max_pending_media_uploads},
      {"media_store_path", media.media_store_path},
      {"enable_local_media_storage", media.enable_local_media_storage},
      {"media_storage_providers", std::move(storage_provs)},
      {"dynamic_thumbnails", media.dynamic_thumbnails},
      {"thumbnail_requirements", std::move(thumb_reqs)},
      {"url_preview_url_blocklist", media.url_preview_url_blocklist},
      {"url_preview_accept_language", media.url_preview_accept_language},
      {"media_retention_local_media_lifetime_ms",
       optional_to_json(media.media_retention_local_media_lifetime_ms)},
      {"media_retention_remote_media_lifetime_ms",
       optional_to_json(media.media_retention_remote_media_lifetime_ms)},
      {"enable_authenticated_media", media.enable_authenticated_media},
      {"media_upload_limits", std::move(media_limits)},
      {"media_upload_limit_fallback_info_uri", media.media_upload_limit_fallback_info_uri},
  };

  // oembed
  pcp::Json oembed_patterns_json = pcp::Json::array();
  for (const auto& ep : oembed.oembed_patterns) {
    oembed_patterns_json.push_back(pcp::Json{
        {"api_endpoint", ep.api_endpoint},
        {"url_patterns", ep.url_pattern_strings},
        {"formats", optional_to_json(ep.formats)},
    });
  }
  pcp::Json oembed_json = {
      {"oembed_patterns", std::move(oembed_patterns_json)},
      {"default_providers_path", optional_to_json(oembed.default_providers_path)},
  };

  // captcha
  pcp::Json captcha_json = {
      {"recaptcha_private_key", optional_to_json(captcha.recaptcha_private_key)},
      {"recaptcha_public_key", optional_to_json(captcha.recaptcha_public_key)},
      {"enable_registration_captcha", captcha.enable_registration_captcha},
      {"recaptcha_siteverify_api", captcha.recaptcha_siteverify_api},
  };

  // voip
  pcp::Json voip_json = {
      {"turn_uris", voip.turn_uris},
      {"turn_shared_secret", optional_to_json(voip.turn_shared_secret)},
      {"turn_username", optional_to_json(voip.turn_username)},
      {"turn_password", optional_to_json(voip.turn_password)},
      {"turn_user_lifetime", voip.turn_user_lifetime},
      {"turn_allow_guests", voip.turn_allow_guests},
  };

  // matrix_rtc
  bool advertise_msc4195 = matrix_rtc.raw_advertise_msc4195_stable();
  try {
    advertise_msc4195 = matrix_rtc.advertise_msc4195_stable();
  } catch (const std::exception&) {
    advertise_msc4195 = matrix_rtc.raw_advertise_msc4195_stable();
  }
  pcp::Json matrix_rtc_json = {
      {"transports", matrix_rtc.transports},
      {"advertise_msc4195_stable", advertise_msc4195},
      {"raw_advertise_msc4195_stable", matrix_rtc.raw_advertise_msc4195_stable()},
  };

  // registration
  pcp::Json allowed_3pids = pcp::Json::array();
  for (const auto& c : registration.allowed_local_3pids) {
    allowed_3pids.push_back(pcp::Json{
        {"medium", c.medium},
        {"pattern", c.pattern},
    });
  }
  pcp::Json registration_json = {
      {"enable_registration", registration.enable_registration},
      {"enable_registration_without_verification",
       registration.enable_registration_without_verification},
      {"registrations_require_3pid", registration.registrations_require_3pid},
      {"allowed_local_3pids", std::move(allowed_3pids)},
      {"enable_3pid_lookup", registration.enable_3pid_lookup},
      {"registration_requires_token", registration.registration_requires_token},
      {"enable_registration_token_3pid_bypass",
       registration.enable_registration_token_3pid_bypass},
      {"registration_shared_secret",
       optional_to_json(registration.registration_shared_secret)},
      {"bcrypt_rounds", registration.bcrypt_rounds},
      {"account_threepid_delegate_msisdn",
       optional_to_json(registration.account_threepid_delegate_msisdn)},
      {"default_identity_server", optional_to_json(registration.default_identity_server)},
      {"allow_guest_access", registration.allow_guest_access},
      {"auto_join_rooms", registration.auto_join_rooms},
      {"autocreate_auto_join_rooms", registration.autocreate_auto_join_rooms},
      {"autocreate_auto_join_rooms_federated",
       registration.autocreate_auto_join_rooms_federated},
      {"autocreate_auto_join_room_preset", registration.autocreate_auto_join_room_preset},
      {"auto_join_room_requires_invite", registration.auto_join_room_requires_invite},
      {"auto_join_user_id", optional_to_json(registration.auto_join_user_id)},
      {"auto_join_rooms_for_guests", registration.auto_join_rooms_for_guests},
      {"enable_set_displayname", registration.enable_set_displayname},
      {"enable_set_avatar_url", registration.enable_set_avatar_url},
      {"enable_3pid_changes", registration.enable_3pid_changes},
      {"disable_msisdn_registration", registration.disable_msisdn_registration},
      {"allow_underscore_prefixed_localpart",
       registration.allow_underscore_prefixed_localpart},
      {"session_lifetime", optional_to_json(registration.session_lifetime)},
      {"refreshable_access_token_lifetime",
       optional_to_json(registration.refreshable_access_token_lifetime)},
      {"nonrefreshable_access_token_lifetime",
       optional_to_json(registration.nonrefreshable_access_token_lifetime)},
      {"refresh_token_lifetime", optional_to_json(registration.refresh_token_lifetime)},
      {"session_config", registration.session_config.to_json()},
      {"inhibit_user_in_use_error", registration.inhibit_user_in_use_error},
      {"dont_notify_new_devices_for", registration.dont_notify_new_devices_for},
  };

  // account_validity
  pcp::Json account_validity_json = {
      {"account_validity_enabled", account_validity.account_validity_enabled},
      {"account_validity_renew_by_email_enabled",
       account_validity.account_validity_renew_by_email_enabled},
      {"account_validity_period", account_validity.account_validity_period},
      {"account_validity_renew_at", optional_to_json(account_validity.account_validity_renew_at)},
      {"account_validity_renew_email_subject",
       account_validity.account_validity_renew_email_subject},
      {"account_validity_startup_job_max_delta",
       account_validity.account_validity_startup_job_max_delta},
  };

  // metrics
  pcp::Json metrics_json = {
      {"enable_metrics", metrics.enable_metrics},
      {"report_stats", optional_to_json(metrics.report_stats)},
      {"report_stats_endpoint", metrics.report_stats_endpoint},
      {"metrics_port", optional_to_json(metrics.metrics_port)},
      {"metrics_bind_host", metrics.metrics_bind_host},
      {"metrics_flags", pcp::Json{{"known_servers", metrics.metrics_flags.known_servers}}},
      {"sentry_enabled", metrics.sentry_enabled},
      {"sentry_dsn", optional_to_json(metrics.sentry_dsn)},
      {"sentry_environment", optional_to_json(metrics.sentry_environment)},
  };

  // api
  pcp::Json api_json = {
      {"track_puppeted_user_ips", api.track_puppeted_user_ips},
  };

  // appservice
  pcp::Json appservice_json = {
      {"app_service_config_files", appservice.app_service_config_files},
      {"track_appservice_user_ips", appservice.track_appservice_user_ips},
      {"use_appservice_legacy_authorization",
       appservice.use_appservice_legacy_authorization},
  };

  // key
  pcp::Json signing_key_ids = pcp::Json::array();
  for (const auto& sk : key.signing_key) {
    signing_key_ids.push_back(sk.key_id());
  }
  pcp::Json ks_key_ids = pcp::Json::array();
  for (const auto& sk : key.key_server_signing_keys) {
    ks_key_ids.push_back(sk.key_id());
  }
  pcp::Json trusted_servers_json = pcp::Json::array();
  for (const auto& tks : key.key_servers) {
    pcp::Json entry = {{"server_name", tks.server_name}};
    if (tks.verify_keys.has_value()) {
      pcp::Json vks = pcp::Json::object();
      for (const auto& [kid, vk] : *tks.verify_keys) {
        vks[kid] = vk.encode_base64();
      }
      entry["verify_keys"] = std::move(vks);
    } else {
      entry["verify_keys"] = nullptr;
    }
    trusted_servers_json.push_back(std::move(entry));
  }
  pcp::Json old_keys_json = pcp::Json::object();
  for (const auto& [kid, vk] : key.old_signing_keys) {
    old_keys_json[kid] = pcp::Json{
        {"key", vk.encode_base64()},
        {"expired", vk.expired},
    };
  }
  const std::string macaroon_str = key.macaroon_secret_key_string();
  const pcp::Json macaroon_json =
      is_valid_utf8(macaroon_str) ? pcp::Json(macaroon_str)
                                  : pcp::Json(bytes_to_hex(key.macaroon_secret_key));
  pcp::Json key_json = {
      {"signing_key", std::move(signing_key_ids)},
      {"key_server_signing_keys", std::move(ks_key_ids)},
      {"old_signing_keys", std::move(old_keys_json)},
      {"key_refresh_interval", key.key_refresh_interval},
      {"suppress_key_server_warning", key.suppress_key_server_warning},
      {"key_servers", trusted_servers_json},
      {"trusted_key_servers", std::move(trusted_servers_json)},
      {"macaroon_secret_key", macaroon_json},
      {"form_secret", optional_to_json(key.form_secret)},
      {"registration_shared_secret", optional_to_json(key.registration_shared_secret)},
      {"signing_key_path", optional_to_json(key.signing_key_path)},
  };

  // saml2
  pcp::Json saml_attrs = pcp::Json::array();
  for (const auto& req : saml2.attribute_requirements) {
    saml_attrs.push_back(req.to_json());
  }
  pcp::Json saml2_json = {
      {"saml2_enabled", saml2.saml2_enabled},
      {"attribute_requirements", std::move(saml_attrs)},
      {"saml2_grandfathered_mxid_source_attribute",
       saml2.saml2_grandfathered_mxid_source_attribute},
      {"saml2_idp_entityid", optional_to_json(saml2.saml2_idp_entityid)},
      {"idp_name", saml2.idp_name},
      {"idp_icon", optional_to_json(saml2.idp_icon)},
      {"idp_brand", optional_to_json(saml2.idp_brand)},
      {"saml2_user_mapping_provider_class", saml2.saml2_user_mapping_provider_class},
      {"saml2_user_mapping_provider_config", saml2.saml2_user_mapping_provider_config},
      {"saml2_sp_config", saml2.saml2_sp_config},
      {"saml2_config_path", optional_to_json(saml2.saml2_config_path)},
      {"saml2_session_lifetime", saml2.saml2_session_lifetime},
  };

  // oidc
  pcp::Json oidc_provs = pcp::Json::array();
  for (const auto& prov : oidc.oidc_providers) {
    oidc_provs.push_back(oidc_provider_to_json(prov));
  }
  pcp::Json oidc_json = {
      {"oidc_enabled", oidc.oidc_enabled()},
      {"oidc_providers", std::move(oidc_provs)},
      {"oidc_callback_url", oidc.oidc_callback_url},
  };

  // cas
  pcp::Json cas_attrs = pcp::Json::array();
  for (const auto& req : cas.cas_required_attributes) {
    cas_attrs.push_back(req.to_json());
  }
  pcp::Json cas_json = {
      {"cas_enabled", cas.cas_enabled},
      {"cas_server_url", optional_to_json(cas.cas_server_url)},
      {"cas_service_url", optional_to_json(cas.cas_service_url)},
      {"cas_protocol_version", optional_to_json(cas.cas_protocol_version)},
      {"cas_displayname_attribute", optional_to_json(cas.cas_displayname_attribute)},
      {"cas_required_attributes", std::move(cas_attrs)},
      {"cas_enable_registration", cas.cas_enable_registration},
      {"cas_allow_numeric_ids", optional_to_json(cas.cas_allow_numeric_ids)},
      {"cas_numeric_ids_prefix", optional_to_json(cas.cas_numeric_ids_prefix)},
      {"idp_name", cas.idp_name},
      {"idp_icon", optional_to_json(cas.idp_icon)},
      {"idp_brand", optional_to_json(cas.idp_brand)},
  };

  // sso
  pcp::Json sso_json = {
      {"sso_template_dir", optional_to_json(sso.sso_template_dir)},
      {"sso_client_whitelist", sso.sso_client_whitelist},
      {"sso_update_profile_information", sso.sso_update_profile_information},
  };

  // jwt
  pcp::Json jwt_json = {
      {"jwt_enabled", jwt.jwt_enabled},
      {"jwt_secret", optional_to_json(jwt.jwt_secret)},
      {"jwt_algorithm", optional_to_json(jwt.jwt_algorithm)},
      {"jwt_subject_claim", optional_to_json(jwt.jwt_subject_claim)},
      {"jwt_display_name_claim", optional_to_json(jwt.jwt_display_name_claim)},
      {"jwt_issuer", optional_to_json(jwt.jwt_issuer)},
      {"jwt_audiences", optional_to_json(jwt.jwt_audiences)},
  };

  // auth
  pcp::Json auth_json = {
      {"password_config", auth.password_config.to_json()},
      {"password_enabled_for_login", auth.password_enabled_for_login},
      {"password_enabled_for_reauth", auth.password_enabled_for_reauth},
      {"password_localdb_enabled", auth.password_localdb_enabled},
      {"password_pepper", auth.password_pepper},
      {"password_policy", auth.password_policy},
      {"password_policy_enabled", auth.password_policy_enabled},
      {"ui_auth_session_timeout", auth.ui_auth_session_timeout},
      {"login_via_existing_enabled", auth.login_via_existing_enabled},
      {"login_via_existing_require_ui_auth", auth.login_via_existing_require_ui_auth},
      {"login_via_existing_token_timeout", auth.login_via_existing_token_timeout},
  };

  // email
  pcp::Json email_json = {
      {"email_enable_notifs", email.email_enable_notifs},
      {"force_tls", email.force_tls},
      {"email_smtp_host", email.email_smtp_host},
      {"email_smtp_port", email.email_smtp_port},
      {"email_smtp_user", optional_to_json(email.email_smtp_user)},
      {"require_transport_security", email.require_transport_security},
      {"enable_smtp_tls", email.enable_smtp_tls},
      {"email_tlsname", optional_to_json(email.email_tlsname)},
      {"email_app_name", email.email_app_name},
      {"email_notif_from", optional_to_json(email.email_notif_from)},
      {"email_template_dir", optional_to_json(email.email_template_dir)},
      {"can_verify_email", email.can_verify_email},
      {"email_validation_token_lifetime", email.email_validation_token_lifetime},
      {"email_notif_for_new_users", email.email_notif_for_new_users},
      {"email_riot_base_url", optional_to_json(email.email_riot_base_url)},
      {"notif_delay_before_mail_ms", email.notif_delay_before_mail_ms},
      {"email_subjects",
       pcp::Json{
           {"message_from_person_in_room", email.email_subjects.message_from_person_in_room},
           {"message_from_person", email.email_subjects.message_from_person},
           {"messages_from_person", email.email_subjects.messages_from_person},
           {"messages_in_room", email.email_subjects.messages_in_room},
           {"messages_in_room_and_others", email.email_subjects.messages_in_room_and_others},
           {"messages_from_person_and_others",
            email.email_subjects.messages_from_person_and_others},
           {"invite_from_person", email.email_subjects.invite_from_person},
           {"invite_from_person_to_room", email.email_subjects.invite_from_person_to_room},
           {"invite_from_person_to_space", email.email_subjects.invite_from_person_to_space},
           {"password_reset", email.email_subjects.password_reset},
           {"email_validation", email.email_subjects.email_validation},
           {"email_already_in_use", email.email_subjects.email_already_in_use},
       }},
      {"invite_client_location", optional_to_json(email.invite_client_location)},
  };

  // authproviders
  pcp::Json providers_json = pcp::Json::array();
  for (const auto& entry : authproviders.password_providers) {
    providers_json.push_back(pcp::Json{
        {"module", entry.module_name},
        {"config", entry.config},
    });
  }
  pcp::Json authproviders_json = {
      {"password_providers", std::move(providers_json)},
  };

  // push
  pcp::Json push_json = {
      {"push_include_content", push.push_include_content},
      {"enable_push", push.enable_push},
      {"push_group_unread_count_by_room", push.push_group_unread_count_by_room},
      {"push_jitter_delay_ms", optional_to_json(push.push_jitter_delay_ms)},
  };

  // push_rules
  pcp::Json push_rules_json = {
      {"limits",
       pcp::Json{
           {"rule_count", push_rules.limits.rule_count},
           {"rule_id_length", push_rules.limits.rule_id_length},
           {"rule_size", push_rules.limits.rule_size},
       }},
  };

  // spamchecker
  pcp::Json spam_list = pcp::Json::array();
  for (const auto& sc : spamchecker.spam_checkers) {
    spam_list.push_back(loaded_module_to_json(sc));
  }
  pcp::Json spamchecker_json = {
      {"spam_checkers", std::move(spam_list)},
  };

  // room
  pcp::Json room_json = {
      {"encryption_enabled_by_default_for_room_presets",
       room.encryption_enabled_by_default_for_room_presets},
      {"default_power_level_content_override",
       optional_to_json(room.default_power_level_content_override)},
      {"forget_on_leave", room.forget_on_leave},
      {"prevent_room_encryption_setup", room.prevent_room_encryption_setup},
  };

  // userdirectory
  pcp::Json userdirectory_json = {
      {"user_directory_search_enabled", userdirectory.user_directory_search_enabled},
      {"user_directory_search_all_users", userdirectory.user_directory_search_all_users},
      {"user_directory_exclude_remote_users",
       userdirectory.user_directory_exclude_remote_users},
      {"user_directory_search_prefer_local_users",
       userdirectory.user_directory_search_prefer_local_users},
      {"show_locked_users", userdirectory.show_locked_users},
  };

  // consent
  pcp::Json consent_json = {
      {"user_consent_version", optional_to_json(consent.user_consent_version)},
      {"user_consent_template_dir", optional_to_json(consent.user_consent_template_dir)},
      {"user_consent_server_notice_content",
       optional_to_json(consent.user_consent_server_notice_content)},
      {"user_consent_server_notice_to_guests",
       consent.user_consent_server_notice_to_guests},
      {"block_events_without_consent_error",
       optional_to_json(consent.block_events_without_consent_error)},
      {"user_consent_at_registration", consent.user_consent_at_registration},
      {"user_consent_policy_name", consent.user_consent_policy_name},
  };

  // stats
  pcp::Json stats_json = {
      {"stats_enabled", stats.stats_enabled},
  };

  // serverannouncements
  pcp::Json ann_rooms = pcp::Json::array();
  for (const auto& r : serverannouncements.rooms) {
    ann_rooms.push_back(pcp::Json{
        {"config_id", r.config_id},
        {"room_name", r.room_name},
        {"room_topic", optional_to_json(r.room_topic)},
        {"room_avatar_url", optional_to_json(r.room_avatar_url)},
        {"room_avatar_path", optional_to_json(r.room_avatar_path)},
        {"allowed_user_ids", r.allowed_user_ids},
        {"excluded_user_ids", r.excluded_user_ids},
    });
  }
  pcp::Json serverannouncements_json = {
      {"rooms", std::move(ann_rooms)},
      {"room_management_mxid", serverannouncements.room_management_mxid},
      {"media_instance_name", serverannouncements.media_instance_name},
  };

  // servernotices
  pcp::Json servernotices_json = {
      {"server_notices_mxid", optional_to_json(servernotices.server_notices_mxid)},
      {"server_notices_mxid_display_name",
       optional_to_json(servernotices.server_notices_mxid_display_name)},
      {"server_notices_mxid_avatar_url",
       optional_to_json(servernotices.server_notices_mxid_avatar_url)},
      {"server_notices_room_name",
       optional_to_json(servernotices.server_notices_room_name)},
      {"server_notices_room_avatar_url",
       optional_to_json(servernotices.server_notices_room_avatar_url)},
      {"server_notices_room_topic",
       optional_to_json(servernotices.server_notices_room_topic)},
      {"server_notices_auto_join", servernotices.server_notices_auto_join},
  };

  // roomdirectory
  pcp::Json roomdirectory_json = {
      {"enable_room_list_search", roomdirectory.enable_room_list_search},
  };

  // thirdpartyrules
  pcp::Json thirdpartyrules_json = {
      {"third_party_event_rules",
       thirdpartyrules.third_party_event_rules.has_value()
           ? loaded_module_to_json(*thirdpartyrules.third_party_event_rules)
           : pcp::Json(nullptr)},
  };

  // tracing
  pcp::Json tracing_json = {
      {"opentracer_enabled", tracing.opentracer_enabled},
      {"jaeger_config", tracing.jaeger_config},
      {"force_tracing_for_users", tracing.force_tracing_for_users},
      {"opentracer_whitelist", tracing.opentracer_whitelist},
  };

  // worker
  pcp::Json worker_listeners_json = pcp::Json::array();
  for (const auto& wl : worker.worker_listeners) {
    worker_listeners_json.push_back(wl.to_json());
  }
  pcp::Json instance_map_json = pcp::Json::object();
  for (const auto& [inst_name, loc] : worker.instance_map) {
    instance_map_json[inst_name] = loc.to_json();
  }
  pcp::Json worker_json = {
      {"worker_app", optional_to_json(worker.worker_app)},
      {"worker_listeners", std::move(worker_listeners_json)},
      {"worker_daemonize", worker.worker_daemonize},
      {"worker_pid_file", optional_to_json(worker.worker_pid_file)},
      {"worker_log_config", optional_to_json(worker.worker_log_config)},
      {"worker_name", optional_to_json(worker.worker_name)},
      {"instance_name", worker.instance_name},
      {"worker_main_http_uri", optional_to_json(worker.worker_main_http_uri)},
      {"worker_manhole", optional_to_json(worker.worker_manhole)},
      {"send_federation", worker.send_federation},
      {"federation_shard_config",
       pcp::Json{{"instances", worker.federation_shard_config.instances}}},
      {"instance_map", std::move(instance_map_json)},
      {"writers", worker.writers.to_json()},
      {"events_shard_config",
       pcp::Json{{"instances", worker.events_shard_config.instances}}},
      {"start_pushers", worker.start_pushers},
      {"pusher_shard_config",
       pcp::Json{{"instances", worker.pusher_shard_config.instances}}},
      {"run_background_tasks", worker.run_background_tasks},
      {"should_notify_appservices", worker.should_notify_appservices},
      {"should_update_user_directory", worker.should_update_user_directory},
      {"outbound_federation_restricted_to",
       optional_to_json(worker.outbound_federation_restricted_to.instances)},
  };

  // redis
  pcp::Json redis_json = {
      {"redis_enabled", redis.redis_enabled},
      {"redis_host", redis.redis_host},
      {"redis_port", redis.redis_port},
      {"redis_path", optional_to_json(redis.redis_path)},
      {"redis_dbid", optional_to_json(redis.redis_dbid)},
      {"redis_username", optional_to_json(redis.redis_username)},
      {"redis_use_tls", redis.redis_use_tls},
      {"redis_certificate", optional_to_json(redis.redis_certificate)},
      {"redis_private_key", optional_to_json(redis.redis_private_key)},
      {"redis_ca_file", optional_to_json(redis.redis_ca_file)},
      {"redis_ca_path", optional_to_json(redis.redis_ca_path)},
  };

  // experimental
  pcp::Json experimental_json = {
      {"msc1763_enabled", experimental.msc1763_enabled},
      {"msc3026_enabled", experimental.msc3026_enabled},
      {"msc3814_enabled", experimental.msc3814_enabled},
      {"msc2409_to_device_messages_enabled",
       experimental.msc2409_to_device_messages_enabled},
      {"msc3202_transaction_extensions", experimental.msc3202_transaction_extensions},
      {"msc3983_appservice_otk_claims", experimental.msc3983_appservice_otk_claims},
      {"msc3984_appservice_key_query", experimental.msc3984_appservice_key_query},
      {"msc3720_enabled", experimental.msc3720_enabled},
      {"msc2654_enabled", experimental.msc2654_enabled},
      {"msc2815_enabled", experimental.msc2815_enabled},
      {"msc3391_enabled", experimental.msc3391_enabled},
      {"msc3575_enabled", experimental.msc3575_enabled},
      {"msc3773_enabled", experimental.msc3773_enabled},
      {"msc3664_enabled", experimental.msc3664_enabled},
      {"msc3848_enabled", experimental.msc3848_enabled},
      {"msc3866",
       pcp::Json{
           {"enabled", experimental.msc3866.enabled},
           {"require_approval_for_new_accounts",
            experimental.msc3866.require_approval_for_new_accounts},
       }},
      {"msc3881_enabled", experimental.msc3881_enabled},
      {"msc3874_enabled", experimental.msc3874_enabled},
      {"msc3890_enabled", experimental.msc3890_enabled},
      {"msc3381_polls_enabled", experimental.msc3381_polls_enabled},
      {"msc3912_enabled", experimental.msc3912_enabled},
      {"msc1767_enabled", experimental.msc1767_enabled},
      {"msc4242_enabled", experimental.msc4242_enabled},
      {"msc4028_push_encrypted_events", experimental.msc4028_push_encrypted_events},
      {"msc4069_profile_inhibit_propagation",
       experimental.msc4069_profile_inhibit_propagation},
      {"msc4075_enabled", experimental.msc4075_enabled},
      {"msc4108_enabled", experimental.msc4108_enabled},
      {"msc4108_delegation_endpoint",
       optional_to_json(experimental.msc4108_delegation_endpoint)},
      {"msc4108_session_ttl_ms", experimental.msc4108_session_ttl_ms},
      {"msc4108_session_capacity", experimental.msc4108_session_capacity},
      {"msc4108_rc_create", experimental.msc4108_rc_create.to_json()},
      {"msc4108_rc_requests", experimental.msc4108_rc_requests.to_json()},
      {"msc4370_enabled", experimental.msc4370_enabled},
      {"msc4502_enabled", experimental.msc4502_enabled},
      {"msc4388_enabled", experimental.msc4388_enabled},
      {"msc4388_requires_authentication", experimental.msc4388_requires_authentication},
      {"msc4388_session_ttl_ms", experimental.msc4388_session_ttl_ms},
      {"msc4388_max_unauthenticated_sessions",
       experimental.msc4388_max_unauthenticated_sessions},
      {"msc4388_rc_create", experimental.msc4388_rc_create.to_json()},
      {"msc4388_rc_requests", experimental.msc4388_rc_requests.to_json()},
      {"msc4133_enabled", experimental.msc4133_enabled},
      {"msc4143_enabled", experimental.msc4143_enabled},
      {"msc4169_enabled", experimental.msc4169_enabled},
      {"msc4210_enabled", experimental.msc4210_enabled},
      {"msc4076_enabled", experimental.msc4076_enabled},
      {"msc4277_enabled", experimental.msc4277_enabled},
      {"msc4235_enabled", experimental.msc4235_enabled},
      {"msc4263_limit_key_queries_to_users_who_share_rooms",
       experimental.msc4263_limit_key_queries_to_users_who_share_rooms},
      {"msc4267_enabled", experimental.msc4267_enabled},
      {"msc4155_enabled", experimental.msc4155_enabled},
      {"msc4293_enabled", experimental.msc4293_enabled},
      {"msc4306_enabled", experimental.msc4306_enabled},
      {"msc4446_enabled", experimental.msc4446_enabled},
      {"msc4354_enabled", experimental.msc4354_enabled},
      {"msc4450_enabled", experimental.msc4450_enabled},
      {"msc4452_enabled", experimental.msc4452_enabled},
      {"msc4491_enabled", experimental.msc4491_enabled},
      {"msc4512_enabled", experimental.msc4512_enabled},
      {"msc4536_enabled", experimental.msc4536_enabled},
  };

  // background_updates
  pcp::Json background_updates_json = {
      {"update_duration_ms", background_updates.update_duration_ms},
      {"sleep_enabled", background_updates.sleep_enabled},
      {"sleep_duration_ms", background_updates.sleep_duration_ms},
      {"min_batch_size", background_updates.min_batch_size},
      {"default_batch_size", background_updates.default_batch_size},
  };

  // auto_accept_invites
  pcp::Json auto_accept_invites_json = {
      {"enabled", auto_accept_invites.enabled},
      {"accept_invites_only_for_direct_messages",
       auto_accept_invites.accept_invites_only_for_direct_messages},
      {"accept_invites_only_from_local_users",
       auto_accept_invites.accept_invites_only_from_local_users},
      {"worker_to_run_on", optional_to_json(auto_accept_invites.worker_to_run_on)},
  };

  // user_types
  pcp::Json user_types_json = {
      {"default_user_type", optional_to_json(user_types.default_user_type)},
      {"extra_user_types", user_types.extra_user_types},
      {"all_user_types", user_types.all_user_types},
  };

  // task_scheduler
  pcp::Json task_scheduler_json = {
      {"max_concurrent_tasks", task_scheduler.max_concurrent_tasks},
  };

  // mas
  pcp::Json mas_json = {
      {"enabled", mas.enabled},
      {"endpoint", mas.endpoint},
      {"force_http2", mas.force_http2},
      {"has_secret", mas.has_secret()},
      {"secret_path", optional_to_json(mas.secret_path())},
  };

  return pcp::Json{
      {"config_files", config_files},
      {"config_dir_path", config_dir_path},
      {"data_dir_path", data_dir_path},
      {"server_name", server_name},
      {"report_stats", report_stats},
      {"allow_secrets_in_config", allow_secrets_in_config},
      {"public_baseurl", optional_to_json(public_baseurl)},
      {"modules", pcp::Json{{"loaded_modules", std::move(modules_list)}}},
      {"server", std::move(server_json)},
      {"retention", std::move(retention_json)},
      {"tls", std::move(tls_json)},
      {"federation", std::move(federation_json)},
      {"caches", std::move(caches_json)},
      {"database", std::move(database_json)},
      {"logging", std::move(logging_json)},
      {"ratelimiting", std::move(ratelimiting_json)},
      {"media", std::move(media_json)},
      {"oembed", std::move(oembed_json)},
      {"captcha", std::move(captcha_json)},
      {"voip", std::move(voip_json)},
      {"matrix_rtc", std::move(matrix_rtc_json)},
      {"registration", std::move(registration_json)},
      {"account_validity", std::move(account_validity_json)},
      {"metrics", std::move(metrics_json)},
      {"api", std::move(api_json)},
      {"appservice", std::move(appservice_json)},
      {"key", std::move(key_json)},
      {"saml2", std::move(saml2_json)},
      {"oidc", std::move(oidc_json)},
      {"cas", std::move(cas_json)},
      {"sso", std::move(sso_json)},
      {"jwt", std::move(jwt_json)},
      {"auth", std::move(auth_json)},
      {"email", std::move(email_json)},
      {"authproviders", std::move(authproviders_json)},
      {"push", std::move(push_json)},
      {"push_rules", std::move(push_rules_json)},
      {"spamchecker", std::move(spamchecker_json)},
      {"room", std::move(room_json)},
      {"userdirectory", std::move(userdirectory_json)},
      {"consent", std::move(consent_json)},
      {"stats", std::move(stats_json)},
      {"serverannouncements", std::move(serverannouncements_json)},
      {"servernotices", std::move(servernotices_json)},
      {"roomdirectory", std::move(roomdirectory_json)},
      {"thirdpartyrules", std::move(thirdpartyrules_json)},
      {"tracing", std::move(tracing_json)},
      {"worker", std::move(worker_json)},
      {"redis", std::move(redis_json)},
      {"experimental", std::move(experimental_json)},
      {"background_updates", std::move(background_updates_json)},
      {"auto_accept_invites", std::move(auto_accept_invites_json)},
      {"user_types", std::move(user_types_json)},
      {"task_scheduler", std::move(task_scheduler_json)},
      {"mas", std::move(mas_json)},
  };
}

std::optional<pcp::Json> HomeServerConfig::read_config_key(
    std::string_view dotted_key) const {
  std::vector<std::string> key_parts;
  if (!split_dotted_key(dotted_key, key_parts)) {
    return std::nullopt;
  }

  // Нормализуем псевдонимы первого сегмента ("matrixrtc" -> "matrix_rtc",
  // "server_announcements" -> "serverannouncements").
  key_parts[0] = canonicalize_section_name(key_parts[0]);

  const pcp::Json root_json = to_json();
  const pcp::Json* current = &root_json;
  for (const auto& part : key_parts) {
    if (!current->is_object()) {
      return std::nullopt;
    }
    const auto it = current->find(part);
    if (it == current->end()) {
      return std::nullopt;
    }
    current = &(*it);
  }
  return std::optional<pcp::Json>(*current);
}

std::optional<std::string> HomeServerConfig::read_config_key_string(
    std::string_view dotted_key) const {
  const auto val = read_config_key(dotted_key);
  if (!val.has_value()) {
    return std::nullopt;
  }
  return format_json_value_for_cli(*val);
}

// ============================================================================
// CLI-утилита проверки и чтения ключей (перевод synapse/config/__main__.py)
// ============================================================================

int config_cli_main(const std::vector<std::string>& args,
                    std::ostream& out,
                    std::ostream& err) {
  const bool is_read_action = (args.size() > 1 && args[1] == "read");

  if (is_read_action && args.size() < 3) {
    err << "\nMissing key argument for 'read' action.\n";
    return 1;
  }

  // Если действие — "read", args[2] содержит ключ, а флаги загрузки начинаются с args[3].
  std::vector<std::string> load_config_args;
  const std::size_t args_offset = is_read_action ? 3U : 1U;
  if (args.size() > args_offset) {
    load_config_args.assign(
        args.begin() + static_cast<std::ptrdiff_t>(args_offset), args.end());
  }

  std::unique_ptr<HomeServerConfig> config;
  try {
    config = HomeServerConfig::load_config("", load_config_args);
  } catch (const ConfigError& e) {
    err << "\n" << e.format() << "\n";
    return 1;
  }

  out << "Config parses OK!\n";

  if (is_read_action) {
    const std::string& key = args[2];
    const auto value = config->read_config_key_string(key);
    if (value.has_value()) {
      out << "\n" << key << ": " << *value << "\n";
    } else {
      out << "\nNo '" << key
          << "' key could be found in the provided configuration file.\n";
      return 1;
    }
  }

  return 0;
}

int config_cli_main(int argc,
                    char* const* argv,
                    std::ostream& out,
                    std::ostream& err) {
  std::vector<std::string> args;
  if (argc > 0 && argv != nullptr) {
    args.reserve(static_cast<std::size_t>(argc));
    for (int i = 0; i < argc; ++i) {
      args.emplace_back(argv[i] != nullptr ? argv[i] : "");
    }
  }
  return config_cli_main(args, out, err);
}

}  // namespace pcp::config
