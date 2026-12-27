#include "pcp/config/experimental_modules.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/logging/logger.hpp"

#include <cctype>
#include <mutex>
#include <sstream>
#include <stdexcept>

namespace pcp::config {

namespace {

// Потокобезопасный кэш для read_secret_from_file_once.
struct SecretFileCache {
  std::mutex mutex;
  std::map<std::pair<std::string, std::vector<std::string>>, std::string> entries;
};

SecretFileCache& secret_file_cache() {
  static SecretFileCache cache;
  return cache;
}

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

// Обрезает все завершающие символы '/' (аналог str.rstrip("/") в Python).
std::string rstrip_slashes(std::string s) {
  while (!s.empty() && s.back() == '/') {
    s.pop_back();
  }
  return s;
}

// Проверяет, включена ли делегация аутентификации (matrix_authentication_service.enabled).
bool is_mas_auth_delegated(const YAML::Node& config) {
  if (!yaml_has_key(config, "matrix_authentication_service") ||
      yaml_is_null(config["matrix_authentication_service"])) {
    return false;
  }
  const YAML::Node mas = config["matrix_authentication_service"];
  if (!mas.IsMap()) {
    return false;
  }
  return yaml_get_bool(mas, "enabled", false, {"matrix_authentication_service"});
}

// Обёртка над pcp::util::load_module с преобразованием util::ConfigError -> config::ConfigError.
pcp::util::LoadedModule load_config_module(
    const YAML::Node& provider_node,
    const std::vector<std::string>& config_path) {
  try {
    return pcp::util::load_module(yaml_to_json(provider_node), config_path);
  } catch (const pcp::util::ConfigError& e) {
    throw ConfigError(e);
  }
}

// Строгое чтение булева флага из секции experimental_features.
bool exp_get_bool(const YAML::Node& experimental,
                  std::string_view key,
                  bool default_val = false) {
  return yaml_get_bool(
      experimental, key, default_val, {"experimental_features"});
}

// Извлекает булево значение из проверенного bool-узла YAML (включая YAML 1.1 yes/no/on/off).
bool yaml_bool_value(const YAML::Node& node) {
  return yaml_to_json(node).get<bool>();
}

// Извлекает строгое целое число (не bool, не float, не строку); возвращает nullopt при несоответствии.
std::optional<std::int64_t> try_get_strict_int(const YAML::Node& node) {
  if (!node.IsDefined() || !node.IsScalar() || yaml_is_null(node) ||
      yaml_is_bool(node) || !yaml_is_int(node)) {
    return std::nullopt;
  }
  const pcp::Json j = yaml_to_json(node);
  if (j.is_number_integer()) {
    return j.get<std::int64_t>();
  }
  return std::nullopt;
}

}  // namespace

// ============================================================================
// read_secret_from_file_once и ExperimentalConfig (synapse/config/experimental.py)
// ============================================================================

std::string read_secret_from_file_once(
    const std::string& file_path,
    const std::vector<std::string>& config_path) {
  auto& cache = secret_file_cache();
  const auto key = std::make_pair(file_path, config_path);
  {
    std::lock_guard<std::mutex> lock(cache.mutex);
    if (auto it = cache.entries.find(key); it != cache.entries.end()) {
      return it->second;
    }
  }

  std::string secret = strip_whitespace(Config::read_file(file_path, config_path));
  {
    std::lock_guard<std::mutex> lock(cache.mutex);
    return cache.entries.emplace(key, std::move(secret)).first->second;
  }
}

void clear_secret_file_cache() {
  auto& cache = secret_file_cache();
  std::lock_guard<std::mutex> lock(cache.mutex);
  cache.entries.clear();
}

ExperimentalConfig::ExperimentalConfig(RootConfig* root_config)
    : Config(root_config) {}

void ExperimentalConfig::reset() {
  msc1763_enabled = false;
  msc3026_enabled = false;
  msc3814_enabled = false;
  msc2409_to_device_messages_enabled = false;
  msc3202_transaction_extensions = false;
  msc3983_appservice_otk_claims = false;
  msc3984_appservice_key_query = false;
  msc3720_enabled = false;
  msc2654_enabled = false;
  msc2815_enabled = false;
  msc3391_enabled = false;
  msc3575_enabled = true;
  msc3773_enabled = false;
  msc3664_enabled = false;
  msc3848_enabled = false;
  msc3866 = MSC3866Config{};
  msc3881_enabled = false;
  msc3874_enabled = false;
  msc3890_enabled = false;
  msc3381_polls_enabled = false;
  msc3912_enabled = false;
  msc1767_enabled = false;
  msc4242_enabled = false;
  msc4028_push_encrypted_events = false;
  msc4069_profile_inhibit_propagation = false;
  msc4075_enabled = false;
  msc4108_enabled = false;
  msc4108_delegation_endpoint = std::nullopt;
  msc4108_session_ttl_ms = 60LL * 1000;
  msc4108_session_capacity = 100;
  msc4108_rc_create = RatelimitSettings{"msc4108_rc_create", 0.1, 10};
  msc4108_rc_requests = RatelimitSettings{"msc4108_rc_requests", 5.0, 20};
  msc4370_enabled = false;
  msc4502_enabled = false;
  msc4388_enabled = false;
  msc4388_requires_authentication = false;
  msc4388_session_ttl_ms = 2LL * 60 * 1000;
  msc4388_max_unauthenticated_sessions = 1000;
  msc4388_rc_create = RatelimitSettings{"msc4388_rc_create", 0.1, 10};
  msc4388_rc_requests = RatelimitSettings{"msc4388_rc_requests", 5.0, 20};
  msc4133_enabled = false;
  msc4143_enabled = false;
  msc4169_enabled = false;
  msc4210_enabled = true;
  msc4076_enabled = false;
  msc4277_enabled = false;
  msc4235_enabled = false;
  msc4263_limit_key_queries_to_users_who_share_rooms = false;
  msc4267_enabled = false;
  msc4155_enabled = false;
  msc4293_enabled = false;
  msc4306_enabled = false;
  msc4446_enabled = false;
  msc4354_enabled = false;
  msc4450_enabled = false;
  msc4452_enabled = false;
  msc4491_enabled = false;
  msc4512_enabled = false;
  msc4536_enabled = false;
}

void ExperimentalConfig::read_config(const YAML::Node& config,
                                     const std::string& config_dir_path) {
  const bool allow_secrets =
      (root() != nullptr) ? root()->allow_secrets_in_config : true;
  read_config(config, config_dir_path, allow_secrets);
}

void ExperimentalConfig::read_config(const YAML::Node& config,
                                     const std::string& /*config_dir_path*/,
                                     bool /*allow_secrets_in_config*/) {
  reset();

  YAML::Node experimental(YAML::NodeType::Map);
  if (yaml_has_key(config, "experimental_features") &&
      !yaml_is_null(config["experimental_features"])) {
    if (!config["experimental_features"].IsMap()) {
      throw ConfigError("Expected a mapping", {"experimental_features"});
    }
    experimental.reset(config["experimental_features"]);
  }
  const pcp::Json experimental_json = yaml_to_json(experimental);

  // MSC1763 (эндпоинт политики хранения).
  msc1763_enabled = exp_get_bool(experimental, "msc1763_enabled", false);

  // MSC3026 (статус присутствия busy).
  msc3026_enabled = exp_get_bool(experimental, "msc3026_enabled", false);

  // MSC3814 (dehydrated devices с SSSS).
  msc3814_enabled = exp_get_bool(experimental, "msc3814_enabled", false);

  // MSC2409 / MSC4203 (to-device сообщения для appservices).
  msc2409_to_device_messages_enabled =
      exp_get_bool(experimental, "msc2409_to_device_messages_enabled", false);

  // MSC3202 (расширения транзакций appservices).
  msc3202_transaction_extensions =
      exp_get_bool(experimental, "msc3202_transaction_extensions", false);

  // MSC3983 (проксирование OTK claim).
  msc3983_appservice_otk_claims =
      exp_get_bool(experimental, "msc3983_appservice_otk_claims", false);

  // MSC3984 (проксирование key query).
  msc3984_appservice_key_query =
      exp_get_bool(experimental, "msc3984_appservice_key_query", false);

  // MSC3720 (эндпоинт статуса аккаунта).
  msc3720_enabled = exp_get_bool(experimental, "msc3720_enabled", false);

  // MSC2654 (счётчики непрочитанных сообщений).
  msc2654_enabled = exp_get_bool(experimental, "msc2654_enabled", false);

  // MSC2815 (просмотр отредактированного содержимого модераторами).
  msc2815_enabled = exp_get_bool(experimental, "msc2815_enabled", false);

  // MSC3391 (удаление account data).
  msc3391_enabled = exp_get_bool(experimental, "msc3391_enabled", false);

  // MSC3575 / MSC4186 (Sliding Sync; включено по умолчанию).
  msc3575_enabled = exp_get_bool(experimental, "msc3575_enabled", true);

  // MSC3773 (уведомления для веток).
  msc3773_enabled = exp_get_bool(experimental, "msc3773_enabled", false);

  // MSC3664 (push-правила для связанных событий).
  msc3664_enabled = exp_get_bool(experimental, "msc3664_enabled", false);

  // MSC3848 (коды ошибок при отправке событий).
  msc3848_enabled = exp_get_bool(experimental, "msc3848_enabled", false);

  // MSC3866 (одобрение новых учётных записей).
  msc3866 = MSC3866Config{};
  if (yaml_has_key(experimental, "msc3866") &&
      !yaml_is_null(experimental["msc3866"])) {
    const YAML::Node raw_msc3866 = experimental["msc3866"];
    if (!raw_msc3866.IsMap()) {
      throw ConfigError("Expected a mapping", {"experimental_features", "msc3866"});
    }
    for (const auto& kv : raw_msc3866) {
      if (!kv.first.IsScalar()) {
        throw ConfigError("Mapping keys must be strings",
                          {"experimental_features", "msc3866"});
      }
      const std::string k = kv.first.Scalar();
      if (k == "enabled") {
        msc3866.enabled = yaml_get_bool(
            raw_msc3866, "enabled", false, {"experimental_features", "msc3866"});
      } else if (k == "require_approval_for_new_accounts") {
        msc3866.require_approval_for_new_accounts = yaml_get_bool(
            raw_msc3866,
            "require_approval_for_new_accounts",
            false,
            {"experimental_features", "msc3866"});
      } else {
        throw ConfigError("Unknown MSC3866 config option '" + k + "'",
                          {"experimental_features", "msc3866", k});
      }
    }
  }

  // MSC3881 (удалённое переключение push-уведомлений).
  msc3881_enabled = exp_get_bool(experimental, "msc3881_enabled", false);

  // MSC3874 (фильтрация /messages по rel_types / not_rel_types).
  msc3874_enabled = exp_get_bool(experimental, "msc3874_enabled", false);

  // MSC3890 (удалённое отключение локальных уведомлений; требует MSC3391).
  msc3890_enabled = exp_get_bool(experimental, "msc3890_enabled", false);
  if (msc3890_enabled && !msc3391_enabled) {
    throw ConfigError(
        "Option 'experimental_features.msc3391' must be set to 'true' to "
        "enable 'experimental_features.msc3890'. MSC3391 functionality is "
        "required to communicate account data deletions to clients.");
  }

  // MSC3381 / MSC3930 (опросы).
  msc3381_polls_enabled =
      exp_get_bool(experimental, "msc3381_polls_enabled", false);

  // MSC3912 (relation-based redactions).
  msc3912_enabled = exp_get_bool(experimental, "msc3912_enabled", false);

  // MSC1767 (расширяемые события) — регистрирует версию комнаты org.matrix.msc1767.10.
  msc1767_enabled = exp_get_bool(experimental, "msc1767_enabled", false);
  if (msc1767_enabled) {
    pcp::api::KNOWN_ROOM_VERSIONS.add_room_version(
        pcp::api::RoomVersions::MSC1767v10);
  }

  // MSC4242 (State DAGs) — регистрирует версию комнаты org.matrix.msc4242.12.
  msc4242_enabled = exp_get_bool(experimental, "msc4242_enabled", false);
  if (msc4242_enabled) {
    pcp::api::KNOWN_ROOM_VERSIONS.add_room_version(
        pcp::api::RoomVersions::MSC4242v12);
  }

  // Проверка удалённой опции experimental_features.msc3861 (заменена на matrix_authentication_service).
  if (yaml_has_key(experimental, "msc3861") &&
      !yaml_is_null(experimental["msc3861"])) {
    const YAML::Node msc3861_node = experimental["msc3861"];
    const bool non_empty =
        (msc3861_node.IsMap() && msc3861_node.size() > 0) ||
        (msc3861_node.IsSequence() && msc3861_node.size() > 0) ||
        (msc3861_node.IsScalar() && !msc3861_node.Scalar().empty() &&
         !(yaml_is_bool(msc3861_node) && !yaml_bool_value(msc3861_node)));
    if (non_empty) {
      throw ConfigError(
          "experimental_features.msc3861 was removed. "
          "Use the matrix_authentication_service configuration instead.",
          {"experimental", "msc3861"});
    }
  }

  msc4028_push_encrypted_events =
      exp_get_bool(experimental, "msc4028_push_encrypted_events", false);

  msc4069_profile_inhibit_propagation =
      exp_get_bool(experimental, "msc4069_profile_inhibit_propagation", false);

  // MSC4075 (приглашения и уведомления MatrixRTC).
  msc4075_enabled = exp_get_bool(experimental, "msc4075_enabled", false);

  // MSC4108 (QR sign-in / rendezvous 2024).
  msc4108_enabled = exp_get_bool(experimental, "msc4108_enabled", false);
  if (yaml_has_key(experimental, "msc4108_delegation_endpoint") &&
      !yaml_is_null(experimental["msc4108_delegation_endpoint"])) {
    const YAML::Node ep = experimental["msc4108_delegation_endpoint"];
    if (!yaml_is_string(ep)) {
      throw ConfigError("msc4108_delegation_endpoint must be a string",
                        {"experimental", "msc4108_delegation_endpoint"});
    }
    msc4108_delegation_endpoint = ep.Scalar();
  } else {
    msc4108_delegation_endpoint = std::nullopt;
  }

  // Время жизни сессии MSC4108 (по умолчанию 1m, допустимо 1..5 минут).
  if (yaml_has_key(experimental, "msc4108_session_ttl")) {
    try {
      msc4108_session_ttl_ms =
          parse_duration(experimental["msc4108_session_ttl"]);
    } catch (const ConfigError& e) {
      throw ConfigError(
          "msc4108_session_ttl must be a duration: " + e.msg,
          {"experimental", "msc4108_session_ttl"});
    } catch (const std::exception& e) {
      throw ConfigError(
          std::string("msc4108_session_ttl must be a duration: ") + e.what(),
          {"experimental", "msc4108_session_ttl"});
    }
  } else {
    msc4108_session_ttl_ms = 60LL * 1000;
  }
  if (msc4108_session_ttl_ms < 60LL * 1000 ||
      msc4108_session_ttl_ms > 5LL * 60 * 1000) {
    throw ConfigError("msc4108_session_ttl must be between 1 and 5 minutes",
                      {"experimental", "msc4108_session_ttl"});
  }

  // Максимальное число сессий MSC4108 (строгое целое в [1, 10000]).
  if (yaml_has_key(experimental, "msc4108_session_capacity")) {
    const auto cap = try_get_strict_int(experimental["msc4108_session_capacity"]);
    if (!cap.has_value() || *cap < 1 || *cap > 10000) {
      throw ConfigError(
          "msc4108_session_capacity must be an integer between 1 and 10000",
          {"experimental", "msc4108_session_capacity"});
    }
    msc4108_session_capacity = *cap;
  } else {
    msc4108_session_capacity = 100;
  }

  msc4108_rc_create =
      parse_ratelimit_settings(experimental_json, "msc4108_rc_create", 0.1, 10);
  msc4108_rc_requests =
      parse_ratelimit_settings(experimental_json, "msc4108_rc_requests", 5.0, 20);

  // MSC4370 (федеративный эндпоинт extremities).
  msc4370_enabled = exp_get_bool(experimental, "msc4370_enabled", false);

  // MSC4502 (целевые и неограниченные запросы участников комнаты).
  msc4502_enabled = exp_get_bool(experimental, "msc4502_enabled", false);

  const bool auth_delegated = is_mas_auth_delegated(config);
  if ((msc4108_enabled || msc4108_delegation_endpoint.has_value()) &&
      !auth_delegated) {
    throw ConfigError(
        "MSC4108 requires matrix_authentication_service to be enabled",
        {"experimental", "msc4108_delegation_endpoint"});
  }
  if (msc4108_delegation_endpoint.has_value() && msc4108_enabled) {
    throw ConfigError(
        "You cannot have MSC4108 both enabled and delegated at the same time",
        {"experimental", "msc4108_delegation_endpoint"});
  }

  // MSC4388 (защищённый out-of-band канал для входа по QR-коду).
  std::string msc4388_mode = "off";
  if (yaml_has_key(experimental, "msc4388_mode")) {
    const YAML::Node mode_node = experimental["msc4388_mode"];
    // Примечание: в YAML 1.1 некавыченное слово `off` разбирается как boolean false;
    // поэтому проверяем строгий строковый режим, но для безопасности отклоняем невалидные типы.
    if (yaml_is_string(mode_node)) {
      msc4388_mode = mode_node.Scalar();
    } else if (mode_node.IsScalar() && mode_node.Scalar() == "off") {
      msc4388_mode = "off";
    } else {
      throw ConfigError(
          "msc4388_mode must be one of 'off', 'open' or 'authenticated'",
          {"experimental", "msc4388_mode"});
    }
  }

  if (msc4388_mode != "off" && msc4388_mode != "open" &&
      msc4388_mode != "authenticated") {
    throw ConfigError(
        "msc4388_mode must be one of 'off', 'open' or 'authenticated'",
        {"experimental", "msc4388_mode"});
  }
  msc4388_enabled = (msc4388_mode != "off");
  msc4388_requires_authentication = (msc4388_mode == "authenticated");

  if (msc4388_enabled && !auth_delegated) {
    throw ConfigError(
        "MSC4388 requires matrix_authentication_service to be enabled",
        {"experimental", "msc4388_mode"});
  }

  // Время жизни сессии MSC4388 (по умолчанию 2m, допустимо 2..5 минут).
  if (yaml_has_key(experimental, "msc4388_session_ttl")) {
    try {
      msc4388_session_ttl_ms =
          parse_duration(experimental["msc4388_session_ttl"]);
    } catch (const ConfigError& e) {
      throw ConfigError(e.msg, {"experimental", "msc4388_session_ttl"});
    }
  } else {
    msc4388_session_ttl_ms = 2LL * 60 * 1000;
  }
  if (msc4388_session_ttl_ms < 2LL * 60 * 1000 ||
      msc4388_session_ttl_ms > 5LL * 60 * 1000) {
    throw ConfigError("msc4388_session_ttl must be between 2 and 5 minutes",
                      {"experimental", "msc4388_session_ttl"});
  }

  // Максимальное число неаутентифицированных сессий MSC4388 (строгое целое >= 1).
  if (yaml_has_key(experimental, "msc4388_max_unauthenticated_sessions")) {
    const auto max_sess =
        try_get_strict_int(experimental["msc4388_max_unauthenticated_sessions"]);
    if (!max_sess.has_value() || *max_sess < 1) {
      throw ConfigError(
          "msc4388_max_unauthenticated_sessions must be a positive integer",
          {"experimental", "msc4388_max_unauthenticated_sessions"});
    }
    msc4388_max_unauthenticated_sessions = *max_sess;
  } else {
    msc4388_max_unauthenticated_sessions = 1000;
  }

  msc4388_rc_create =
      parse_ratelimit_settings(experimental_json, "msc4388_rc_create", 0.1, 10);
  msc4388_rc_requests =
      parse_ratelimit_settings(experimental_json, "msc4388_rc_requests", 5.0, 20);

  // MSC4133 (пользовательские поля профиля).
  msc4133_enabled = exp_get_bool(experimental, "msc4133_enabled", false);

  // MSC4143 (ядро MatrixRTC).
  msc4143_enabled = exp_get_bool(experimental, "msc4143_enabled", false);

  // MSC4169 (обратно совместимая отправка редакций через /send).
  msc4169_enabled = exp_get_bool(experimental, "msc4169_enabled", false);

  // MSC4210 (удаление устаревших упоминаний; включено по умолчанию).
  msc4210_enabled = exp_get_bool(experimental, "msc4210_enabled", true);

  // MSC4076 (disable_badge_count в конфигурации pusher).
  msc4076_enabled = exp_get_bool(experimental, "msc4076_enabled", false);

  // MSC4277 (унификация эндпоинтов жалоб).
  msc4277_enabled = exp_get_bool(experimental, "msc4277_enabled", false);

  // MSC4235 (параметр via в hierarchy).
  msc4235_enabled = exp_get_bool(experimental, "msc4235_enabled", false);

  // MSC4263 (защита от перечисления MXID через key queries).
  msc4263_limit_key_queries_to_users_who_share_rooms = exp_get_bool(
      experimental, "msc4263_limit_key_queries_to_users_who_share_rooms", false);

  // MSC4267 (автоматическое забывание комнат при выходе).
  msc4267_enabled = exp_get_bool(experimental, "msc4267_enabled", false);

  // MSC4155 (фильтрация приглашений).
  msc4155_enabled = exp_get_bool(experimental, "msc4155_enabled", false);

  // MSC4293 (редакция при kick/ban).
  msc4293_enabled = exp_get_bool(experimental, "msc4293_enabled", false);

  // MSC4306 / MSC4308 (подписки на ветки).
  msc4306_enabled = exp_get_bool(experimental, "msc4306_enabled", false);

  // MSC4446 (сдвиг fully read назад).
  msc4446_enabled = exp_get_bool(experimental, "msc4446_enabled", false);

  // MSC4354 (Sticky Events).
  msc4354_enabled = exp_get_bool(experimental, "msc4354_enabled", false);

  // MSC4450 (выбор IdP в UIA для legacy SSO).
  msc4450_enabled = exp_get_bool(experimental, "msc4450_enabled", false);

  // MSC4452 / MSC4455 (capability предпросмотра URL).
  msc4452_enabled = exp_get_bool(experimental, "msc4452_enabled", false);

  // MSC4491 (причины приглашения при создании комнаты).
  msc4491_enabled = exp_get_bool(experimental, "msc4491_enabled", false);

  // MSC4512 (делегирование API сервисам приложений).
  msc4512_enabled = exp_get_bool(experimental, "msc4512_enabled", false);

  // MSC4536 (дополнительные эндпоинты профилей пользователей).
  msc4536_enabled = exp_get_bool(experimental, "msc4536_enabled", false);
}

SynapseHomeServerConfig::ExperimentalConfig ExperimentalConfig::to_rust_config()
    const {
  SynapseHomeServerConfig::ExperimentalConfig out;
  out.msc3026_enabled = msc3026_enabled;
  out.msc3773_enabled = msc3773_enabled;
  out.msc2815_enabled = msc2815_enabled;
  out.msc3881_enabled = msc3881_enabled;
  out.msc3874_enabled = msc3874_enabled;
  out.msc3912_enabled = msc3912_enabled;
  out.msc3391_enabled = msc3391_enabled;
  out.msc4069_profile_inhibit_propagation = msc4069_profile_inhibit_propagation;
  out.msc4028_push_encrypted_events = msc4028_push_encrypted_events;
  out.msc4108_enabled = msc4108_enabled;
  out.msc4108_delegation_endpoint = msc4108_delegation_endpoint;
  out.msc3575_enabled = msc3575_enabled;
  out.msc4133_enabled = msc4133_enabled;
  out.msc4155_enabled = msc4155_enabled;
  out.msc4306_enabled = msc4306_enabled;
  out.msc4169_enabled = msc4169_enabled;
  out.msc4354_enabled = msc4354_enabled;
  out.msc4491_enabled = msc4491_enabled;
  out.msc4143_enabled = msc4143_enabled;
  out.msc4446_enabled = msc4446_enabled;
  out.msc4502_enabled = msc4502_enabled;
  out.msc4536_enabled = msc4536_enabled;
  return out;
}

// ============================================================================
// ModulesConfig (synapse/config/modules.py)
// ============================================================================

ModulesConfig::ModulesConfig(RootConfig* root_config) : Config(root_config) {}

void ModulesConfig::reset() {
  loaded_modules.clear();
}

void ModulesConfig::read_config(const YAML::Node& config,
                                const std::string& /*config_dir_path*/) {
  reset();

  if (!yaml_has_key(config, "modules") || yaml_is_null(config["modules"])) {
    return;
  }

  const YAML::Node configured_modules = config["modules"];
  if (!configured_modules.IsSequence()) {
    throw ConfigError("expected a list", {"modules"});
  }

  loaded_modules.reserve(configured_modules.size());
  for (std::size_t i = 0; i < configured_modules.size(); ++i) {
    const std::vector<std::string> config_path = {
        "modules", "<item " + std::to_string(i) + ">"};
    const YAML::Node module = configured_modules[i];
    if (!module.IsMap()) {
      throw ConfigError("expected a mapping", config_path);
    }
    loaded_modules.push_back(load_config_module(module, config_path));
  }
}

// ============================================================================
// SpamCheckerConfig (synapse/config/spam_checker.py)
// ============================================================================

SpamCheckerConfig::SpamCheckerConfig(RootConfig* root_config)
    : Config(root_config) {}

void SpamCheckerConfig::reset() {
  spam_checkers.clear();
}

void SpamCheckerConfig::read_config(const YAML::Node& config,
                                    const std::string& /*config_dir_path*/) {
  reset();

  auto log = pcp::logging::get_logger("pcp.config.spam_checker");

  if (yaml_has_key(config, "spam_checker") &&
      !yaml_is_null(config["spam_checker"])) {
    const YAML::Node node = config["spam_checker"];
    if (node.IsMap()) {
      // Старый синтаксис: один словарь с ключами module и config.
      if (node.size() > 0) {
        spam_checkers.push_back(load_config_module(node, {"spam_checker"}));
      }
    } else if (node.IsSequence()) {
      spam_checkers.reserve(node.size());
      for (std::size_t i = 0; i < node.size(); ++i) {
        const std::vector<std::string> config_path = {
            "spam_checker", "<item " + std::to_string(i) + ">"};
        const YAML::Node item = node[i];
        if (!item.IsMap()) {
          throw ConfigError("expected a mapping", config_path);
        }
        spam_checkers.push_back(load_config_module(item, config_path));
      }
    } else {
      throw ConfigError("spam_checker syntax is incorrect");
    }
  }

  if (!spam_checkers.empty()) {
    log->warning(std::string(LEGACY_SPAM_CHECKER_WARNING));
  }
}

// ============================================================================
// ThirdPartyRulesConfig (synapse/config/third_party_event_rules.py)
// ============================================================================

ThirdPartyRulesConfig::ThirdPartyRulesConfig(RootConfig* root_config)
    : Config(root_config) {}

void ThirdPartyRulesConfig::reset() {
  third_party_event_rules = std::nullopt;
}

void ThirdPartyRulesConfig::read_config(const YAML::Node& config,
                                        const std::string& /*config_dir_path*/) {
  reset();

  if (!yaml_has_key(config, "third_party_event_rules") ||
      yaml_is_null(config["third_party_event_rules"])) {
    return;
  }

  third_party_event_rules = load_config_module(
      config["third_party_event_rules"], {"third_party_event_rules"});
}

// ============================================================================
// AppServiceScopes, ApplicationService, AppServiceConfig (appservice.py)
// ============================================================================

bool AppServiceScopes::is_known(std::string_view scope) noexcept {
  for (const auto known : ALL) {
    if (known == scope) {
      return true;
    }
  }
  return false;
}

const std::vector<ProxyPrefix>& ApplicationService::allowed_proxy_prefixes() {
  static const std::vector<ProxyPrefix> kAllowed = {
      ProxyPrefix{std::string(LIVEKIT_PROXY_PREFIX), true},
  };
  return kAllowed;
}

std::pair<std::optional<ProxyPrefix>, std::optional<std::string>>
ApplicationService::parse_proxy_config(
    const std::optional<std::string>& raw_proxy_prefix,
    const std::optional<std::string>& raw_proxy_url) {
  if (raw_proxy_prefix.has_value() != raw_proxy_url.has_value()) {
    throw ConfigError("proxy_url and proxy_prefix must always be set together");
  }
  if (!raw_proxy_prefix.has_value() || !raw_proxy_url.has_value()) {
    return {std::nullopt, std::nullopt};
  }
  if (raw_proxy_prefix->empty() || raw_proxy_url->empty()) {
    throw ConfigError("proxy_prefix and proxy_url must be non-empty strings");
  }

  const std::string path = rstrip_slashes(*raw_proxy_prefix);
  const std::string normalized_url = rstrip_slashes(*raw_proxy_url);

  for (const auto& allowed : allowed_proxy_prefixes()) {
    if (allowed.path_prefix == path) {
      return {allowed, normalized_url};
    }
  }

  throw ConfigError(
      "cannot claim reserved proxy prefix '" + *raw_proxy_prefix + "'");
}

const AppServiceNamespace* ApplicationService::match_namespace(
    std::string_view namespace_key, std::string_view test_string) const {
  const auto it = namespaces.find(std::string(namespace_key));
  if (it == namespaces.end()) {
    return nullptr;
  }
  const std::string candidate(test_string);
  for (const auto& ns : it->second) {
    // match_continuous соответствует Python re.Pattern.match (сопоставление от начала строки).
    if (std::regex_search(
            candidate, ns.regex, std::regex_constants::match_continuous)) {
      return &ns;
    }
  }
  return nullptr;
}

bool ApplicationService::is_exclusive(std::string_view namespace_key,
                                      std::string_view test_string) const {
  const AppServiceNamespace* ns = match_namespace(namespace_key, test_string);
  return ns != nullptr && ns->exclusive;
}

bool ApplicationService::is_interested_in_user(std::string_view user_id) const {
  return user_id == sender.to_string() || is_user_in_namespace(user_id);
}

bool ApplicationService::is_user_in_namespace(std::string_view user_id) const {
  return match_namespace(NS_USERS, user_id) != nullptr;
}

bool ApplicationService::is_room_alias_in_namespace(
    std::string_view alias) const {
  return match_namespace(NS_ALIASES, alias) != nullptr;
}

bool ApplicationService::is_room_id_in_namespace(
    std::string_view room_id) const {
  return match_namespace(NS_ROOMS, room_id) != nullptr;
}

bool ApplicationService::is_exclusive_user(std::string_view user_id) const {
  return is_exclusive(NS_USERS, user_id) || user_id == sender.to_string();
}

bool ApplicationService::is_exclusive_alias(std::string_view alias) const {
  return is_exclusive(NS_ALIASES, alias);
}

bool ApplicationService::is_exclusive_room(std::string_view room_id) const {
  return is_exclusive(NS_ROOMS, room_id);
}

bool ApplicationService::is_interested_in_protocol(
    std::string_view protocol) const {
  return protocols.contains(std::string(protocol));
}

bool ApplicationService::has_scope(std::string_view scope) const {
  return scopes.contains(std::string(scope));
}

std::vector<std::string>
ApplicationService::get_exclusive_user_regex_strings() const {
  std::vector<std::string> out;
  const auto it = namespaces.find(std::string(NS_USERS));
  if (it == namespaces.end()) {
    return out;
  }
  for (const auto& ns : it->second) {
    if (ns.exclusive) {
      out.push_back(ns.regex_str);
    }
  }
  return out;
}

std::string ApplicationService::to_string() const {
  std::ostringstream oss;
  oss << "ApplicationService: {'id': '" << id << "', 'token': '<redacted>', "
      << "'hs_token': '<redacted>', 'sender': '" << sender.to_string()
      << "', 'url': ";
  if (url.has_value()) {
    oss << "'" << *url << "'";
  } else {
    oss << "None";
  }
  oss << ", 'rate_limited': " << (rate_limited ? "True" : "False") << "}";
  return oss.str();
}

ApplicationService parse_appservice_config(
    std::string_view hostname,
    const YAML::Node& as_info,
    const std::string& config_filename) {
  auto log = pcp::logging::get_logger("pcp.config.appservice");

  if (!as_info.IsDefined() || !as_info.IsMap()) {
    throw ConfigError(
        "Appservice config must be a mapping (" + config_filename + ")");
  }

  // Обязательные строковые поля.
  static constexpr std::array<std::string_view, 4> kRequiredStringFields = {
      "id", "as_token", "hs_token", "sender_localpart"};
  for (const auto field : kRequiredStringFields) {
    const std::string field_str(field);
    if (!yaml_has_key(as_info, field) || !yaml_is_string(as_info[field_str])) {
      throw ConfigError(
          "Required string field: '" + field_str + "' (" + config_filename + ")");
    }
  }

  // Поле url обязано присутствовать и быть строкой либо явным null.
  if (!yaml_has_key(as_info, "url")) {
    throw ConfigError(
        "Required string field or explicit null: 'url' (" + config_filename + ")");
  }
  const YAML::Node url_node = as_info["url"];
  std::optional<std::string> url;
  if (yaml_is_null(url_node)) {
    url = std::nullopt;
  } else if (yaml_is_string(url_node)) {
    url = rstrip_slashes(url_node.Scalar());
  } else {
    throw ConfigError(
        "Required string field or explicit null: 'url' (" + config_filename + ")");
  }

  const std::string localpart = as_info["sender_localpart"].Scalar();
  if (pcp::api::url_quote(localpart, "/") != localpart) {
    throw ConfigError(
        "sender_localpart needs characters which are not URL encoded.");
  }
  pcp::types::UserID user_id(localpart, std::string(hostname));

  // По умолчанию rate_limited включён (true), если не указан явный bool.
  bool rate_limited = true;
  if (yaml_has_key(as_info, "rate_limited") &&
      yaml_is_bool(as_info["rate_limited"])) {
    rate_limited = yaml_bool_value(as_info["rate_limited"]);
  }

  // Проверка и компиляция namespaces.
  if (!yaml_has_key(as_info, "namespaces") || !as_info["namespaces"].IsMap()) {
    throw ConfigError("Requires 'namespaces' object.");
  }
  const YAML::Node ns_map = as_info["namespaces"];
  std::map<std::string, std::vector<AppServiceNamespace>> compiled_namespaces;
  for (const auto ns_view : ApplicationService::NS_LIST) {
    const std::string ns(ns_view);
    auto& ns_vec = compiled_namespaces[ns];
    if (!yaml_has_key(ns_map, ns)) {
      continue;
    }
    const YAML::Node ns_list = ns_map[ns];
    if (!ns_list.IsSequence()) {
      throw ConfigError("Bad namespace value for '" + ns + "'");
    }
    ns_vec.reserve(ns_list.size());
    for (const auto& regex_obj : ns_list) {
      if (!regex_obj.IsMap()) {
        throw ConfigError(
            "Expected namespace entry in " + ns + " to be an object, but got " +
            yaml_to_json(regex_obj).dump());
      }
      if (!yaml_has_key(regex_obj, "regex") ||
          !yaml_is_string(regex_obj["regex"])) {
        throw ConfigError(
            "Missing/bad type 'regex' key in " + yaml_to_json(regex_obj).dump());
      }
      if (!yaml_has_key(regex_obj, "exclusive") ||
          !yaml_is_bool(regex_obj["exclusive"])) {
        throw ConfigError(
            "Missing/bad type 'exclusive' key in " +
            yaml_to_json(regex_obj).dump());
      }
      const std::string pattern_str = regex_obj["regex"].Scalar();
      const bool exclusive = yaml_bool_value(regex_obj["exclusive"]);
      try {
        ns_vec.push_back(AppServiceNamespace{
            exclusive,
            pattern_str,
            std::regex(pattern_str, std::regex::ECMAScript),
        });
      } catch (const std::regex_error& e) {
        throw ConfigError(
            "Invalid regex '" + pattern_str + "' in namespace '" + ns + "'",
            {},
            e);
      }
    }
  }

  // Проверка protocols.
  std::set<std::string> protocols;
  if (yaml_has_key(as_info, "protocols") && !yaml_is_null(as_info["protocols"])) {
    const YAML::Node proto_node = as_info["protocols"];
    if (!proto_node.IsSequence()) {
      throw ConfigError("Optional 'protocols' must be a list if present.");
    }
    for (const auto& item : proto_node) {
      if (!yaml_is_string(item)) {
        throw ConfigError("Bad value for 'protocols' item");
      }
      protocols.insert(item.Scalar());
    }
  }

  if (!url.has_value()) {
    log->info(
        "(" + config_filename +
        ") Explicitly empty 'url' provided. This application service will not "
        "receive events or queries.");
  }

  // Проверка ip_range_whitelist.
  std::optional<IpSet> ip_range_whitelist;
  if (yaml_has_key(as_info, "ip_range_whitelist") &&
      !yaml_is_null(as_info["ip_range_whitelist"])) {
    const YAML::Node wl_node = as_info["ip_range_whitelist"];
    if (!wl_node.IsSequence()) {
      throw ConfigError(
          "'ip_range_whitelist' must be a list of IP addresses or CIDR ranges");
    }
    if (wl_node.size() > 0) {
      IpSet wl;
      for (const auto& elem : wl_node) {
        if (!yaml_is_string(elem)) {
          throw ConfigError(
              "Invalid IP range in 'ip_range_whitelist': expected string");
        }
        auto parsed_net = IpNetwork::parse(elem.Scalar());
        if (!parsed_net.has_value()) {
          throw ConfigError(
              "Invalid IP range provided: " + elem.Scalar() + ".");
        }
        wl.add(*parsed_net);
      }
      ip_range_whitelist = std::move(wl);
    }
  }

  // Флаги эфемерных событий (MSC2409 / receive_ephemeral).
  const bool supports_unstable_ephemeral = yaml_get_bool(
      as_info, "de.sorunome.msc2409.push_ephemeral", false);
  const bool supports_ephemeral =
      yaml_get_bool(as_info, "receive_ephemeral", false);

  // Флаг MSC3202 (строгий bool при указании).
  bool msc3202_transaction_extensions = false;
  if (yaml_has_key(as_info, "org.matrix.msc3202")) {
    const YAML::Node node = as_info["org.matrix.msc3202"];
    if (!yaml_is_bool(node)) {
      throw ConfigError(
          "The `org.matrix.msc3202` option should be true or false if specified.");
    }
    msc3202_transaction_extensions = yaml_bool_value(node);
  }

  // Флаг MSC4190 (строгий bool при указании).
  bool msc4190_enabled = false;
  if (yaml_has_key(as_info, "io.element.msc4190")) {
    const YAML::Node node = as_info["io.element.msc4190"];
    if (!yaml_is_bool(node)) {
      throw ConfigError(
          "The `io.element.msc4190` option should be true or false if specified.");
    }
    msc4190_enabled = yaml_bool_value(node);
  }

  // Список привилегий io.element.msc4502.scopes.
  std::set<std::string> scopes;
  if (yaml_has_key(as_info, "io.element.msc4502.scopes")) {
    const YAML::Node scopes_node = as_info["io.element.msc4502.scopes"];
    if (!scopes_node.IsSequence()) {
      throw ConfigError(
          "The `io.element.msc4502.scopes` option should be a list of strings "
          "if specified.");
    }
    for (const auto& s : scopes_node) {
      if (!yaml_is_string(s)) {
        throw ConfigError(
            "The `io.element.msc4502.scopes` option should be a list of strings "
            "if specified.");
      }
      const std::string scope_str = s.Scalar();
      if (!AppServiceScopes::is_known(scope_str)) {
        throw ConfigError(
            "Unknown application service scope(s): {'" + scope_str + "'}");
      }
      scopes.insert(scope_str);
    }
  }

  // Опции проксирования MSC4512 (proxy_prefix и proxy_url).
  std::optional<std::string> raw_proxy_prefix;
  if (yaml_has_key(as_info, "io.element.msc4512.proxy_prefix") &&
      !yaml_is_null(as_info["io.element.msc4512.proxy_prefix"])) {
    const YAML::Node node = as_info["io.element.msc4512.proxy_prefix"];
    if (!yaml_is_string(node) || node.Scalar().empty()) {
      throw ConfigError(
          "The `io.element.msc4512.proxy_prefix` option should be a non-empty "
          "string.");
    }
    raw_proxy_prefix = node.Scalar();
  }

  std::optional<std::string> raw_proxy_url;
  if (yaml_has_key(as_info, "io.element.msc4512.proxy_url") &&
      !yaml_is_null(as_info["io.element.msc4512.proxy_url"])) {
    const YAML::Node node = as_info["io.element.msc4512.proxy_url"];
    if (!yaml_is_string(node) || node.Scalar().empty()) {
      throw ConfigError(
          "The `io.element.msc4512.proxy_url` option should be a non-empty "
          "string.");
    }
    raw_proxy_url = node.Scalar();
  }

  auto [parsed_proxy_prefix, parsed_proxy_url] =
      ApplicationService::parse_proxy_config(raw_proxy_prefix, raw_proxy_url);

  const std::string as_id = as_info["id"].Scalar();
  if (as_id.find('|') != std::string::npos) {
    throw ConfigError("application service ID cannot contain '|' character");
  }

  ApplicationService service;
  service.token = as_info["as_token"].Scalar();
  service.url = std::move(url);
  service.proxy_prefix = std::move(parsed_proxy_prefix);
  service.proxy_url = std::move(parsed_proxy_url);
  service.hs_token = as_info["hs_token"].Scalar();
  service.server_name = user_id.domain;
  service.sender = std::move(user_id);
  service.namespaces = std::move(compiled_namespaces);
  service.id = as_id;
  service.ip_range_whitelist = std::move(ip_range_whitelist);
  service.supports_unstable_ephemeral = supports_unstable_ephemeral;
  service.supports_ephemeral = supports_ephemeral;
  service.msc3202_transaction_extensions = msc3202_transaction_extensions;
  service.msc4190_device_management = msc4190_enabled;
  service.protocols = std::move(protocols);
  service.scopes = std::move(scopes);
  service.rate_limited = rate_limited;
  return service;
}

std::vector<ApplicationService> load_appservices(
    std::string_view hostname,
    const std::vector<std::string>& config_files) {
  auto log = pcp::logging::get_logger("pcp.config.appservice");

  // Словари значение -> путь к файлу для проверки уникальности.
  std::map<std::string, std::string> seen_as_tokens;
  std::map<std::string, std::string> seen_ids;
  std::map<std::string, std::string> seen_proxy_prefixes;

  std::vector<ApplicationService> appservices;
  appservices.reserve(config_files.size());

  for (const auto& config_file : config_files) {
    try {
      const YAML::Node raw = read_yaml_file(config_file);
      ApplicationService appservice =
          parse_appservice_config(hostname, raw, config_file);

      if (auto it = seen_ids.find(appservice.id); it != seen_ids.end()) {
        throw ConfigError(
            "Cannot reuse ID across application services: " + appservice.id +
            " (files: " + config_file + ", " + it->second + ")");
      }
      seen_ids.emplace(appservice.id, config_file);

      if (auto it = seen_as_tokens.find(appservice.token);
          it != seen_as_tokens.end()) {
        throw ConfigError(
            "Cannot reuse as_token across application services: " +
            appservice.token + " (files: " + config_file + ", " + it->second +
            ")");
      }
      seen_as_tokens.emplace(appservice.token, config_file);

      if (appservice.proxy_prefix.has_value()) {
        const std::string& proxy_prefix_path =
            appservice.proxy_prefix->path_prefix;
        if (auto it = seen_proxy_prefixes.find(proxy_prefix_path);
            it != seen_proxy_prefixes.end()) {
          throw ConfigError(
              "io.element.msc4512.proxy_prefix values must be unique across "
              "application services: " +
              proxy_prefix_path + " (files: " + config_file + ", " +
              it->second + ")");
        }
        seen_proxy_prefixes.emplace(proxy_prefix_path, config_file);
      }

      log->info("Loaded application service: " + appservice.to_string());
      appservices.push_back(std::move(appservice));
    } catch (const std::exception& e) {
      log->error("Failed to load appservice from '" + config_file + "': " +
                 e.what());
      throw;
    }
  }

  return appservices;
}

AppServiceConfig::AppServiceConfig(RootConfig* root_config)
    : Config(root_config) {}

void AppServiceConfig::reset() {
  app_service_config_files.clear();
  track_appservice_user_ips = false;
  use_appservice_legacy_authorization = false;
}

void AppServiceConfig::read_config(const YAML::Node& config,
                                   const std::string& /*config_dir_path*/) {
  reset();

  auto log = pcp::logging::get_logger("pcp.config.appservice");

  if (yaml_has_key(config, "app_service_config_files")) {
    const YAML::Node files_node = config["app_service_config_files"];
    if (!files_node.IsSequence()) {
      throw ConfigError(
          "Expected '" + yaml_to_json(files_node).dump() +
              "' to be a list of AS config files:",
          {"app_service_config_files"});
    }
    app_service_config_files.reserve(files_node.size());
    for (const auto& elem : files_node) {
      if (!yaml_is_string(elem)) {
        throw ConfigError(
            "Expected '" + yaml_to_json(files_node).dump() +
                "' to be a list of AS config files:",
            {"app_service_config_files"});
      }
      app_service_config_files.push_back(elem.Scalar());
    }
  }

  track_appservice_user_ips =
      yaml_get_bool(config, "track_appservice_user_ips", false);
  use_appservice_legacy_authorization =
      yaml_get_bool(config, "use_appservice_legacy_authorization", false);

  if (use_appservice_legacy_authorization) {
    log->warning(
        "The use of appservice legacy authorization via query params is "
        "deprecated and should be considered insecure.");
  }
}

}  // namespace pcp::config
