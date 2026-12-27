#include "pcp/config/api_ratelimit.hpp"

#include "pcp/config/experimental_modules.hpp"
#include "pcp/logging/logger.hpp"

#include <cctype>
#include <stdexcept>

namespace pcp::config {

namespace {

// Удаляет ведущие и замыкающие пробельные ASCII-символы (аналог str.strip() в Python).
std::string strip_whitespace(std::string_view s) {
  std::size_t start = 0;
  while (start < s.size() &&
         std::isspace(static_cast<unsigned char>(s[start])) != 0) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(s[end - 1])) != 0) {
    --end;
  }
  return std::string(s.substr(start, end - start));
}

// Разбивает точечный путь "a.b.c" на вектор сегментов.
std::vector<std::string> split_dot_path(std::string_view key) {
  std::vector<std::string> parts;
  std::size_t start = 0;
  while (start <= key.size()) {
    const std::size_t dot = key.find('.', start);
    if (dot == std::string_view::npos) {
      parts.emplace_back(key.substr(start));
      break;
    }
    parts.emplace_back(key.substr(start, dot - start));
    start = dot + 1;
  }
  return parts;
}

}  // namespace

// ============================================================================
// ApiConfig (synapse/config/api.py)
// ============================================================================

const pcp::Json& api_config_schema() {
  static const pcp::Json kSchema = pcp::Json{
      {"type", "object"},
      {"properties",
       pcp::Json{
           {"room_prejoin_state",
            pcp::Json{
                {"oneOf",
                 pcp::Json::array({
                     pcp::Json{
                         {"type", "object"},
                         {"properties",
                          pcp::Json{
                              {"disable_default_event_types",
                               pcp::Json{{"type", "boolean"}}},
                              {"additional_event_types",
                               pcp::Json{
                                   {"type", "array"},
                                   {"items",
                                    pcp::Json{
                                        {"oneOf",
                                         pcp::Json::array({
                                             pcp::Json{{"type", "string"}},
                                             pcp::Json{
                                                 {"type", "array"},
                                                 {"items",
                                                  pcp::Json{{"type", "string"}}},
                                                 {"minItems", 2},
                                                 {"maxItems", 2},
                                             },
                                         })},
                                    }},
                               }},
                          }},
                     },
                     pcp::Json{{"type", "null"}},
                 })},
            }},
           {"room_invite_state_types",
            pcp::Json{
                {"type", "array"},
                {"items", pcp::Json{{"type", "string"}}},
            }},
           {"track_puppeted_user_ips", pcp::Json{{"type", "boolean"}}},
       }},
  };
  return kSchema;
}

ApiConfig::ApiConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void ApiConfig::reset() {
  std::vector<pcp::types::StateFilter::TypeStateKeyPair> defaults;
  defaults.reserve(DEFAULT_PREJOIN_STATE_TYPES_AND_STATE_KEYS.size() + 1);
  defaults.emplace_back(std::string(pcp::api::EventTypes::Create), std::string(""));
  for (const auto& [event_type, state_key] :
       DEFAULT_PREJOIN_STATE_TYPES_AND_STATE_KEYS) {
    defaults.emplace_back(std::string(event_type), std::string(state_key));
  }
  room_prejoin_state = pcp::types::StateFilter::from_types(defaults);
  track_puppeted_user_ips = false;
}

std::vector<pcp::types::StateFilter::TypeStateKeyPair>
ApiConfig::get_prejoin_state_entries(const YAML::Node& config) {
  auto log = pcp::logging::get_logger("pcp.config.api");

  std::vector<pcp::types::StateFilter::TypeStateKeyPair> entries;
  // MSC4311: событие m.room.create всегда включается в prejoin-состояние invite/knock.
  entries.emplace_back(std::string(pcp::api::EventTypes::Create), std::string(""));

  const pcp::Json cfg_json = yaml_to_json(config);
  pcp::Json prejoin_cfg = pcp::Json::object();
  if (cfg_json.is_object() && cfg_json.contains("room_prejoin_state") &&
      !cfg_json.at("room_prejoin_state").is_null()) {
    prejoin_cfg = cfg_json.at("room_prejoin_state");
  }

  // Поддержка обратной совместимости с устаревшим room_invite_state_types.
  if (cfg_json.is_object() && cfg_json.contains("room_invite_state_types")) {
    if (prejoin_cfg.is_object() && !prejoin_cfg.empty()) {
      throw ConfigError(
          "Can't specify both 'room_invite_state_types' and 'room_prejoin_state' "
          "in config");
    }

    log->warning(std::string(ROOM_INVITE_STATE_TYPES_WARNING));

    for (const auto& event_type : cfg_json.at("room_invite_state_types")) {
      entries.emplace_back(event_type.get<std::string>(), std::nullopt);
    }
    return entries;
  }

  const bool disable_defaults =
      prejoin_cfg.is_object() &&
      prejoin_cfg.contains("disable_default_event_types") &&
      prejoin_cfg.at("disable_default_event_types").is_boolean() &&
      prejoin_cfg.at("disable_default_event_types").get<bool>();

  if (!disable_defaults) {
    for (const auto& [event_type, state_key] :
         DEFAULT_PREJOIN_STATE_TYPES_AND_STATE_KEYS) {
      entries.emplace_back(std::string(event_type), std::string(state_key));
    }
  }

  if (prejoin_cfg.is_object() &&
      prejoin_cfg.contains("additional_event_types") &&
      prejoin_cfg.at("additional_event_types").is_array()) {
    for (const auto& entry : prejoin_cfg.at("additional_event_types")) {
      if (entry.is_string()) {
        entries.emplace_back(entry.get<std::string>(), std::nullopt);
      } else if (entry.is_array() && entry.size() == 2) {
        entries.emplace_back(entry[0].get<std::string>(),
                             entry[1].get<std::string>());
      }
    }
  }

  return entries;
}

void ApiConfig::read_config(const YAML::Node& config,
                            const std::string& /*config_dir_path*/) {
  validate_config(api_config_schema(), config, {});
  room_prejoin_state =
      pcp::types::StateFilter::from_types(get_prejoin_state_entries(config));
  track_puppeted_user_ips =
      yaml_get_bool(config, "track_puppeted_user_ips", false);
}

// ============================================================================
// RatelimitSettings / FederationRatelimitConfig / RatelimitConfig
// ============================================================================

RatelimitSettings parse_ratelimit_settings(const pcp::Json& config,
                                           std::string_view key,
                                           double default_per_second,
                                           std::int64_t default_burst_count) {
  const std::vector<std::string> parts = split_dot_path(key);
  const pcp::Json* current = &config;

  for (const auto& part : parts) {
    if (current != nullptr && current->is_object()) {
      auto it = current->find(part);
      if (it != current->end() && !it->is_null()) {
        current = &(*it);
      } else {
        current = nullptr;
      }
    } else {
      current = nullptr;
    }
  }

  double per_second = default_per_second;
  std::int64_t burst_count = default_burst_count;

  if (current != nullptr && !current->is_null()) {
    if (!current->is_object()) {
      throw ConfigError("Expected a mapping for ratelimit configuration", parts);
    }
    if (auto it = current->find("per_second");
        it != current->end() && !it->is_null()) {
      if (!it->is_number() || it->is_boolean()) {
        auto p = parts;
        p.emplace_back("per_second");
        throw ConfigError("Config option 'per_second' must be a number", p);
      }
      per_second = it->get<double>();
    }
    if (auto it = current->find("burst_count");
        it != current->end() && !it->is_null()) {
      if (!it->is_number() || it->is_boolean()) {
        auto p = parts;
        p.emplace_back("burst_count");
        throw ConfigError("Config option 'burst_count' must be a number", p);
      }
      burst_count = static_cast<std::int64_t>(it->get<double>());
    }
  }

  return RatelimitSettings{std::string(key), per_second, burst_count};
}

RatelimitSettings parse_ratelimit_settings(const YAML::Node& config,
                                           std::string_view key,
                                           double default_per_second,
                                           std::int64_t default_burst_count) {
  return parse_ratelimit_settings(
      yaml_to_json(config), key, default_per_second, default_burst_count);
}

FederationRatelimitConfig FederationRatelimitConfig::parse(
    const YAML::Node& node,
    const std::vector<std::string>& config_path) {
  FederationRatelimitConfig out;
  if (!node.IsDefined() || yaml_is_null(node)) {
    return out;
  }
  if (!node.IsMap()) {
    throw ConfigError("Expected a mapping for rc_federation", config_path);
  }

  for (const auto& kv : node) {
    if (!kv.first.IsScalar()) {
      throw ConfigError("Mapping keys must be strings", config_path);
    }
    const std::string key = kv.first.Scalar();
    auto field_path = config_path;
    field_path.push_back(key);

    if (key == "window_size") {
      out.window_size =
          yaml_get_int(node, "window_size", out.window_size, config_path);
    } else if (key == "sleep_limit") {
      out.sleep_limit =
          yaml_get_int(node, "sleep_limit", out.sleep_limit, config_path);
    } else if (key == "sleep_delay") {
      out.sleep_delay =
          yaml_get_int(node, "sleep_delay", out.sleep_delay, config_path);
    } else if (key == "reject_limit") {
      out.reject_limit =
          yaml_get_int(node, "reject_limit", out.reject_limit, config_path);
    } else if (key == "concurrent") {
      out.concurrent =
          yaml_get_int(node, "concurrent", out.concurrent, config_path);
    } else {
      throw ConfigError("Unknown rc_federation option '" + key + "'",
                        field_path);
    }
  }
  return out;
}

pcp::Json FederationRatelimitConfig::to_json() const {
  return pcp::Json{
      {"window_size", window_size},
      {"sleep_limit", sleep_limit},
      {"sleep_delay", sleep_delay},
      {"reject_limit", reject_limit},
      {"concurrent", concurrent},
  };
}

RatelimitConfig::RatelimitConfig(RootConfig* root_config)
    : Config(root_config) {}

void RatelimitConfig::reset() {
  rc_message = RatelimitSettings{"rc_message", 0.2, 10};
  rc_federation = FederationRatelimitConfig{};
  rc_registration = RatelimitSettings{"rc_registration", 0.17, 3};
  rc_registration_token_validity =
      RatelimitSettings{"rc_registration_token_validity", 0.1, 5};
  rc_login_address = RatelimitSettings{"rc_login.address", 0.003, 5};
  rc_login_account = RatelimitSettings{"rc_login.account", 0.003, 5};
  rc_login_failed_attempts =
      RatelimitSettings{"rc_login.failed_attempts", 0.17, 3};
  federation_rr_transactions_per_room_per_second = 50;
  rc_admin_redaction = std::nullopt;
  rc_joins_local = RatelimitSettings{"rc_joins.local", 0.1, 10};
  rc_joins_remote = RatelimitSettings{"rc_joins.remote", 0.01, 10};
  rc_joins_per_room = RatelimitSettings{"rc_joins_per_room", 1.0, 10};
  rc_key_requests = RatelimitSettings{"rc_key_requests", 20.0, 100};
  rc_3pid_validation = RatelimitSettings{"rc_3pid_validation", 0.003, 5};
  rc_invites_per_room = RatelimitSettings{"rc_invites.per_room", 0.3, 10};
  rc_invites_per_user = RatelimitSettings{"rc_invites.per_user", 0.003, 5};
  rc_invites_per_issuer = RatelimitSettings{"rc_invites.per_issuer", 0.3, 10};
  rc_third_party_invite = RatelimitSettings{"rc_third_party_invite", 0.0025, 5};
  rc_media_create = RatelimitSettings{"rc_media_create", 10.0, 50};
  remote_media_downloads = RatelimitSettings{
      "rc_remote_media_downloads",
      static_cast<double>(87LL * 1024),
      500LL * 1024 * 1024};
  rc_presence_per_user = RatelimitSettings{"rc_presence.per_user", 0.1, 1};
  rc_delayed_event_mgmt = RatelimitSettings{"rc_delayed_event_mgmt", 1.0, 5};
  rc_room_creation = RatelimitSettings{"rc_room_creation", 0.016, 10};
  rc_reports = RatelimitSettings{"rc_reports", 1.0, 5};
  rc_user_directory = RatelimitSettings{"rc_user_directory", 0.016, 200};
  rc_profile = RatelimitSettings{"rc_profile", 1.0, 500};
}

void RatelimitConfig::read_config(const YAML::Node& config,
                                  const std::string& /*config_dir_path*/) {
  reset();

  const pcp::Json cfg_json = yaml_to_json(config);

  // Новый формат rc_message, либо обратная совместимость с rc_messages_per_second / rc_message_burst_count.
  if (yaml_has_key(config, "rc_message")) {
    rc_message = parse_ratelimit_settings(cfg_json, "rc_message", 0.2, 10);
  } else {
    rc_message = RatelimitSettings{
        "rc_messages",
        yaml_get_double(config, "rc_messages_per_second", 0.2),
        static_cast<std::int64_t>(
            yaml_get_double(config, "rc_message_burst_count", 10.0)),
    };
  }

  // Новый формат rc_federation, либо устаревшие плоские ключи federation_rc_*.
  if (yaml_has_key(config, "rc_federation")) {
    rc_federation =
        FederationRatelimitConfig::parse(config["rc_federation"], {"rc_federation"});
  } else {
    FederationRatelimitConfig fed;
    if (auto v = yaml_get_optional_int(config, "federation_rc_window_size");
        v.has_value()) {
      fed.window_size = *v;
    }
    if (auto v = yaml_get_optional_int(config, "federation_rc_sleep_limit");
        v.has_value()) {
      fed.sleep_limit = *v;
    }
    if (auto v = yaml_get_optional_int(config, "federation_rc_sleep_delay");
        v.has_value()) {
      fed.sleep_delay = *v;
    }
    if (auto v = yaml_get_optional_int(config, "federation_rc_reject_limit");
        v.has_value()) {
      fed.reject_limit = *v;
    }
    if (auto v = yaml_get_optional_int(config, "federation_rc_concurrent");
        v.has_value()) {
      fed.concurrent = *v;
    }
    rc_federation = fed;
  }

  rc_registration = parse_ratelimit_settings(cfg_json, "rc_registration");

  rc_registration_token_validity = parse_ratelimit_settings(
      cfg_json, "rc_registration_token_validity", 0.1, 5);

  rc_login_address =
      parse_ratelimit_settings(cfg_json, "rc_login.address", 0.003, 5);
  rc_login_account =
      parse_ratelimit_settings(cfg_json, "rc_login.account", 0.003, 5);
  rc_login_failed_attempts =
      parse_ratelimit_settings(cfg_json, "rc_login.failed_attempts");

  federation_rr_transactions_per_room_per_second =
      yaml_get_int(config, "federation_rr_transactions_per_room_per_second", 50);

  rc_admin_redaction = std::nullopt;
  if (yaml_has_key(config, "rc_admin_redaction")) {
    rc_admin_redaction =
        parse_ratelimit_settings(cfg_json, "rc_admin_redaction");
  }

  rc_joins_local =
      parse_ratelimit_settings(cfg_json, "rc_joins.local", 0.1, 10);
  rc_joins_remote =
      parse_ratelimit_settings(cfg_json, "rc_joins.remote", 0.01, 10);

  rc_joins_per_room =
      parse_ratelimit_settings(cfg_json, "rc_joins_per_room", 1.0, 10);

  rc_key_requests =
      parse_ratelimit_settings(cfg_json, "rc_key_requests", 20.0, 100);

  rc_3pid_validation =
      parse_ratelimit_settings(cfg_json, "rc_3pid_validation", 0.003, 5);

  rc_invites_per_room =
      parse_ratelimit_settings(cfg_json, "rc_invites.per_room", 0.3, 10);
  rc_invites_per_user =
      parse_ratelimit_settings(cfg_json, "rc_invites.per_user", 0.003, 5);
  rc_invites_per_issuer =
      parse_ratelimit_settings(cfg_json, "rc_invites.per_issuer", 0.3, 10);

  rc_third_party_invite =
      parse_ratelimit_settings(cfg_json, "rc_third_party_invite", 0.0025, 5);

  rc_media_create =
      parse_ratelimit_settings(cfg_json, "rc_media_create", 10.0, 50);

  remote_media_downloads = RatelimitSettings{
      "rc_remote_media_downloads",
      static_cast<double>(
          yaml_get_size(config, "remote_media_download_per_second", 87LL * 1024)),
      yaml_get_size(
          config, "remote_media_download_burst_count", 500LL * 1024 * 1024),
  };

  rc_presence_per_user =
      parse_ratelimit_settings(cfg_json, "rc_presence.per_user", 0.1, 1);

  rc_delayed_event_mgmt =
      parse_ratelimit_settings(cfg_json, "rc_delayed_event_mgmt", 1.0, 5);

  rc_room_creation =
      parse_ratelimit_settings(cfg_json, "rc_room_creation", 0.016, 10);

  rc_reports = parse_ratelimit_settings(cfg_json, "rc_reports", 1.0, 5);

  rc_user_directory =
      parse_ratelimit_settings(cfg_json, "rc_user_directory", 0.016, 200);

  rc_profile = parse_ratelimit_settings(cfg_json, "rc_profile", 1.0, 500);
}

// ============================================================================
// VoipConfig (synapse/config/voip.py)
// ============================================================================

VoipConfig::VoipConfig(RootConfig* root_config) : Config(root_config) {}

void VoipConfig::reset() {
  turn_uris.clear();
  turn_shared_secret = std::nullopt;
  turn_username = std::nullopt;
  turn_password = std::nullopt;
  turn_user_lifetime = 60LL * 60 * 1000;
  turn_allow_guests = true;
}

void VoipConfig::read_config(const YAML::Node& config,
                             const std::string& config_dir_path) {
  const bool allow_secrets =
      (root() != nullptr) ? root()->allow_secrets_in_config : true;
  read_config(config, config_dir_path, allow_secrets);
}

void VoipConfig::read_config(const YAML::Node& config,
                             const std::string& /*config_dir_path*/,
                             bool allow_secrets_in_config) {
  reset();

  turn_uris = yaml_get_string_list(config, "turn_uris", {});
  turn_shared_secret = yaml_get_optional_string(config, "turn_shared_secret");
  if (turn_shared_secret.has_value() && !turn_shared_secret->empty() &&
      !allow_secrets_in_config) {
    throw ConfigError(
        "Config options that expect an in-line secret as value are disabled",
        {"turn_shared_secret"});
  }

  if (yaml_has_key(config, "turn_shared_secret_path") &&
      !yaml_is_null(config["turn_shared_secret_path"])) {
    const YAML::Node path_node = config["turn_shared_secret_path"];
    const bool is_non_empty =
        !path_node.IsScalar() || !path_node.Scalar().empty();
    if (is_non_empty) {
      if (turn_shared_secret.has_value() && !turn_shared_secret->empty()) {
        throw ConfigError(std::string(CONFLICTING_TURN_SHARED_SECRET_OPTS_ERROR));
      }
      turn_shared_secret = strip_whitespace(
          Config::read_file(path_node, {"turn_shared_secret_path"}));
    }
  }

  turn_username = yaml_get_optional_string(config, "turn_username");
  turn_password = yaml_get_optional_string(config, "turn_password");
  turn_user_lifetime =
      yaml_get_duration(config, "turn_user_lifetime", 60LL * 60 * 1000);
  turn_allow_guests = yaml_get_bool(config, "turn_allow_guests", true);
}

// ============================================================================
// MatrixRtcTransportConfig и MatrixRtcConfig (synapse/config/matrixrtc.py)
// ============================================================================

MatrixRtcTransportConfig MatrixRtcTransportConfig::validate(
    const pcp::Json& transport) {
  if (!transport.is_object()) {
    throw std::invalid_argument("Input should be a valid dictionary");
  }

  MatrixRtcTransportConfig out;
  if (!transport.contains("type") || !transport.at("type").is_string()) {
    throw std::invalid_argument("Field 'type' must be a string");
  }
  out.type = transport.at("type").get<std::string>();

  if (transport.contains("url") && !transport.at("url").is_null()) {
    if (!transport.at("url").is_string()) {
      throw std::invalid_argument("Field 'url' must be a string");
    }
    out.url = transport.at("url").get<std::string>();
  }

  if (transport.contains("livekit_service_url") &&
      !transport.at("livekit_service_url").is_null()) {
    if (!transport.at("livekit_service_url").is_string()) {
      throw std::invalid_argument("Field 'livekit_service_url' must be a string");
    }
    out.livekit_service_url =
        transport.at("livekit_service_url").get<std::string>();
  }

  const bool has_url = out.url.has_value() && !out.url->empty();
  const bool has_service_url =
      out.livekit_service_url.has_value() && !out.livekit_service_url->empty();

  if (out.type == "livekit" && !has_url && !has_service_url) {
    throw std::invalid_argument(
        "You must set either `url` or `livekit_service_url` when using the "
        "'livekit' transport.");
  }
  if (out.type == "m.livekit" && !has_url) {
    throw std::invalid_argument(
        "You must set `url` when using the 'm.livekit' transport.");
  }

  return out;
}

MatrixRtcConfig::MatrixRtcConfig(RootConfig* root_config)
    : Config(root_config) {}

void MatrixRtcConfig::reset() {
  transports.clear();
  advertise_msc4195_stable_config_ = false;
  invalidate_cache();
}

void MatrixRtcConfig::invalidate_cache() const noexcept {
  cached_livekit_proxied_to_appservice_ = std::nullopt;
  cached_advertise_msc4195_stable_ = std::nullopt;
}

void MatrixRtcConfig::read_config(const YAML::Node& config,
                                  const std::string& /*config_dir_path*/) {
  reset();

  pcp::Json matrix_rtc = pcp::Json::object();
  if (yaml_has_key(config, "matrix_rtc") && !yaml_is_null(config["matrix_rtc"])) {
    matrix_rtc = yaml_to_json(config["matrix_rtc"]);
  }

  try {
    if (!matrix_rtc.is_object()) {
      throw std::invalid_argument("matrix_rtc must be a mapping");
    }

    std::vector<pcp::Json> parsed_transports;
    if (matrix_rtc.contains("transports")) {
      const auto& raw_transports = matrix_rtc.at("transports");
      if (!raw_transports.is_array()) {
        throw std::invalid_argument("Field 'transports' must be a list");
      }
      parsed_transports.reserve(raw_transports.size());
      for (const auto& t : raw_transports) {
        (void)MatrixRtcTransportConfig::validate(t);
        parsed_transports.push_back(t);
      }
    }

    bool advertise = false;
    if (matrix_rtc.contains("advertise_msc4195_stable")) {
      const auto& adv = matrix_rtc.at("advertise_msc4195_stable");
      if (!adv.is_boolean()) {
        throw std::invalid_argument(
            "Field 'advertise_msc4195_stable' must be a strict boolean");
      }
      advertise = adv.get<bool>();
    }

    transports = std::move(parsed_transports);
    advertise_msc4195_stable_config_ = advertise;
  } catch (const std::exception& e) {
    throw ConfigError("Could not validate matrix_rtc config", {"matrix_rtc"}, e);
  }
}

bool MatrixRtcConfig::livekit_proxied_to_appservice() const {
  if (cached_livekit_proxied_to_appservice_.has_value()) {
    return *cached_livekit_proxied_to_appservice_;
  }

  bool result = false;
  if (root() != nullptr) {
    const auto* experimental =
        dynamic_cast<const ExperimentalConfig*>(root()->get_section("experimental"));
    const auto* appservice_cfg =
        dynamic_cast<const AppServiceConfig*>(root()->get_section("appservice"));
    if (experimental != nullptr && experimental->msc4512_enabled &&
        appservice_cfg != nullptr &&
        !appservice_cfg->app_service_config_files.empty()) {
      const auto appservices = load_appservices(
          root()->server_name, appservice_cfg->app_service_config_files);
      for (const auto& as : appservices) {
        if (as.proxy_prefix.has_value() &&
            as.proxy_prefix->path_prefix ==
                ApplicationService::LIVEKIT_PROXY_PREFIX) {
          result = true;
          break;
        }
      }
    }
  }

  cached_livekit_proxied_to_appservice_ = result;
  return result;
}

bool MatrixRtcConfig::advertise_msc4195_stable() const {
  if (cached_advertise_msc4195_stable_.has_value()) {
    return *cached_advertise_msc4195_stable_;
  }

  const bool result =
      livekit_proxied_to_appservice() ? advertise_msc4195_stable_config_ : true;
  cached_advertise_msc4195_stable_ = result;
  return result;
}

SynapseHomeServerConfig::MatrixRtcConfig MatrixRtcConfig::to_rust_config() const {
  return SynapseHomeServerConfig::MatrixRtcConfig{advertise_msc4195_stable()};
}

}  // namespace pcp::config
