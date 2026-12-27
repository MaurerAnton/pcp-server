#pragma once

// Конфигурация экспериментальных флагов (MSC), подключаемых модулей, спам-чекеров,
// правил сторонних событий и сервисов приложений (AppServices) PCP Server
// (перевод synapse/config/experimental.py, synapse/config/modules.py,
// synapse/config/spam_checker.py, synapse/config/third_party_event_rules.py и
// synapse/config/appservice.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/config/api_ratelimit.hpp"
#include "pcp/config/base.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <yaml-cpp/yaml.h>

#include <array>
#include <cstdint>
#include <map>
#include <optional>
#include <regex>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::config {

// ============================================================================
// Конфигурация экспериментальных функций (synapse/config/experimental.py)
// ============================================================================

// Потокобезопасное мемоизированное чтение секрета из файла (аналог @cache
// read_secret_from_file_once из synapse/config/experimental.py).
[[nodiscard]] std::string read_secret_from_file_once(
    const std::string& file_path,
    const std::vector<std::string>& config_path = {});

// Очищает кэш read_secret_from_file_once (для модульных тестов и перезагрузки).
void clear_secret_file_cache();

// Конфигурация MSC3866 (обязательное одобрение новых учётных записей администратором).
struct MSC3866Config {
  // Включена ли базовая поддержка механизма одобрения пользователей.
  bool enabled = false;
  // Требовать ли одобрения администратора для новых аккаунтов (игнорируется при !enabled).
  bool require_approval_for_new_accounts = false;

  [[nodiscard]] bool operator==(const MSC3866Config&) const = default;
};

// Секция конфигурации экспериментальных функций (перевод ExperimentalConfig
// со всеми MSC-флагами Matrix Synapse v1.167.1).
class ExperimentalConfig final : public Config {
 public:
  explicit ExperimentalConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "experimental";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  // Перегрузка с явным параметром allow_secrets_in_config (зеркалит upstream).
  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path,
                   bool allow_secrets_in_config);

  void reset() override;

  // Формирует проекцию для подсистем, переведённых из Rust (SynapseHomeServerConfig).
  [[nodiscard]] SynapseHomeServerConfig::ExperimentalConfig to_rust_config() const;

  // MSC1763: эндпоинт конфигурации политики хранения (retention).
  bool msc1763_enabled = false;

  // MSC3026: состояние присутствия busy.
  bool msc3026_enabled = false;

  // MSC3814: dehydrated devices с SSSS.
  bool msc3814_enabled = false;

  // MSC2409 / MSC4203: отправка to-device сообщений сервисам приложений.
  bool msc2409_to_device_messages_enabled = false;

  // MSC3202: расширения транзакций сервисов приложений (device lists, OTK, fallback keys).
  bool msc3202_transaction_extensions = false;

  // MSC3983: проксирование запросов OTK claim на эксклюзивные сервисы приложений.
  bool msc3983_appservice_otk_claims = false;

  // MSC3984: проксирование key queries на эксклюзивные сервисы приложений.
  bool msc3984_appservice_key_query = false;

  // MSC3720: эндпоинт статуса аккаунта.
  bool msc3720_enabled = false;

  // MSC2654: счётчики непрочитанных сообщений.
  bool msc2654_enabled = false;

  // MSC2815: разрешение модераторам комнаты просматривать содержимое отредактированных событий.
  bool msc2815_enabled = false;

  // MSC3391: удаление account data.
  bool msc3391_enabled = false;

  // MSC3575 / MSC4186: Sliding Sync (включено по умолчанию в Synapse v1.167.1).
  bool msc3575_enabled = true;

  // MSC3773: уведомления для веток (threads).
  bool msc3773_enabled = false;

  // MSC3664: правила push для связанных событий.
  bool msc3664_enabled = false;

  // MSC3848: специфичные коды ошибок при сбоях отправки событий.
  bool msc3848_enabled = false;

  // MSC3866: код ошибки M_USER_AWAITING_APPROVAL и одобрение аккаунтов.
  MSC3866Config msc3866;

  // MSC3881: удалённое переключение push-уведомлений для другого клиента.
  bool msc3881_enabled = false;

  // MSC3874: фильтрация /messages по rel_types / not_rel_types.
  bool msc3874_enabled = false;

  // MSC3890: удалённое отключение локальных уведомлений (требует msc3391_enabled == true).
  bool msc3890_enabled = false;

  // MSC3381 / MSC3930: опросы (polls) и соответствующие push-правила.
  bool msc3381_polls_enabled = false;

  // MSC3912: редакция событий по связям (relation-based redactions).
  bool msc3912_enabled = false;

  // MSC1767: расширяемые события (при включении регистрирует RoomVersions::MSC1767v10).
  bool msc1767_enabled = false;

  // MSC4242: State DAGs (при включении регистрирует RoomVersions::MSC4242v12).
  bool msc4242_enabled = false;

  // MSC4028: отправка зашифрованных событий в push-уведомлениях.
  bool msc4028_push_encrypted_events = false;

  // MSC4069: запрет распространения обновлений профиля в комнаты.
  bool msc4069_profile_inhibit_propagation = false;

  // MSC4075: приглашения и уведомления MatrixRTC.
  bool msc4075_enabled = false;

  // MSC4108 (версия 2024): OIDC-вход и настройка E2EE по QR-коду.
  bool msc4108_enabled = false;
  std::optional<std::string> msc4108_delegation_endpoint;
  std::int64_t msc4108_session_ttl_ms = 60LL * 1000;  // "1m", допустимо [1m, 5m].
  std::int64_t msc4108_session_capacity = 100;        // допустимо [1, 10000].
  RatelimitSettings msc4108_rc_create{"msc4108_rc_create", 0.1, 10};
  RatelimitSettings msc4108_rc_requests{"msc4108_rc_requests", 5.0, 20};

  // MSC4370: федеративный эндпоинт получения экстремумов (extremities).
  bool msc4370_enabled = false;

  // MSC4502: целевые и неограниченные запросы участников комнаты.
  bool msc4502_enabled = false;

  // MSC4388: защищённый out-of-band канал для входа по QR-коду ("off" | "open" | "authenticated").
  bool msc4388_enabled = false;
  bool msc4388_requires_authentication = false;
  std::int64_t msc4388_session_ttl_ms = 2LL * 60 * 1000;  // "2m", допустимо [2m, 5m].
  std::int64_t msc4388_max_unauthenticated_sessions = 1000;
  RatelimitSettings msc4388_rc_create{"msc4388_rc_create", 0.1, 10};
  RatelimitSettings msc4388_rc_requests{"msc4388_rc_requests", 5.0, 20};

  // MSC4133: пользовательские поля профиля.
  bool msc4133_enabled = false;

  // MSC4143: ядро MatrixRTC (/rtc/transports и сохранение m.rtc.slot при апгрейде комнаты).
  bool msc4143_enabled = false;

  // MSC4169: обратно совместимая отправка редакций через /send.
  bool msc4169_enabled = false;

  // MSC4210: удаление устаревших упоминаний (включено по умолчанию в Synapse v1.167.1).
  bool msc4210_enabled = true;

  // MSC4076: поле disable_badge_count в конфигурации pusher.
  bool msc4076_enabled = false;

  // MSC4277: унификация эндпоинтов жалоб (reporting).
  bool msc4277_enabled = false;

  // MSC4235: параметр via в эндпоинте иерархии пространств (hierarchy).
  bool msc4235_enabled = false;

  // MSC4263: защита от перечисления MXID через key queries.
  bool msc4263_limit_key_queries_to_users_who_share_rooms = false;

  // MSC4267: автоматическое забывание комнат при выходе.
  bool msc4267_enabled = false;

  // MSC4155: фильтрация приглашений (invite filtering).
  bool msc4155_enabled = false;

  // MSC4293: редакция сообщений при kick/ban.
  bool msc4293_enabled = false;

  // MSC4306 / MSC4308: подписки на ветки (Thread Subscriptions).
  bool msc4306_enabled = false;

  // MSC4446: разрешение сдвигать маркер fully read назад.
  bool msc4446_enabled = false;

  // MSC4354: закреплённые/липкие события (Sticky Events).
  bool msc4354_enabled = false;

  // MSC4450: выбор IdP в UIA для устаревшего SSO (m.login.sso).
  bool msc4450_enabled = false;

  // MSC4452 / MSC4455: capability предпросмотра URL.
  bool msc4452_enabled = false;

  // MSC4491: причины приглашения при создании комнаты.
  bool msc4491_enabled = false;

  // MSC4512: делегирование частей C-S и S-S API сервисам приложений.
  bool msc4512_enabled = false;

  // MSC4536: дополнительные эндпоинты получения профилей пользователей.
  bool msc4536_enabled = false;
};

// ============================================================================
// Конфигурация подключаемых модулей (synapse/config/modules.py)
// ============================================================================

class ModulesConfig final : public Config {
 public:
  explicit ModulesConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "modules";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Загруженные универсальные модули Synapse (провайдер + разобранная конфигурация).
  std::vector<pcp::util::LoadedModule> loaded_modules;
};

// ============================================================================
// Конфигурация устаревших модулей spam_checker (synapse/config/spam_checker.py)
// ============================================================================

inline constexpr std::string_view LEGACY_SPAM_CHECKER_WARNING =
    "\n"
    "This server is using a spam checker module that is implementing the deprecated spam\n"
    "checker interface. Please check with the module's maintainer to see if a new version\n"
    "supporting Synapse's generic modules system is available. For more information, please\n"
    "see https://element-hq.github.io/synapse/latest/modules/index.html\n"
    "---------------------------------------------------------------------------------------";

class SpamCheckerConfig final : public Config {
 public:
  explicit SpamCheckerConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "spamchecker";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Список загруженных спам-чекеров (поддерживает старый формат одного словаря и список).
  std::vector<pcp::util::LoadedModule> spam_checkers;
};

// ============================================================================
// Конфигурация сторонних правил событий (synapse/config/third_party_event_rules.py)
// ============================================================================

class ThirdPartyRulesConfig final : public Config {
 public:
  explicit ThirdPartyRulesConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "thirdpartyrules";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Загруженный модуль third_party_event_rules (если задан в конфигурации).
  std::optional<pcp::util::LoadedModule> third_party_event_rules;
};

// ============================================================================
// Конфигурация и загрузчик сервисов приложений (synapse/config/appservice.py)
// ============================================================================

// Известные scope-привилегии, назначаемые сервисам приложений (Scopes из appservice/__init__.py).
struct AppServiceScopes {
  static constexpr std::string_view QUERY_ROOM_MEMBERSHIP =
      "urn:matrix:client:io.element.msc4502:rooms:is_joined";

  static constexpr std::array<std::string_view, 1> ALL = {
      QUERY_ROOM_MEMBERSHIP,
  };

  [[nodiscard]] static bool is_known(std::string_view scope) noexcept;
};

// Один элемент пространства имён сервиса приложений (exclusive + regex).
struct AppServiceNamespace {
  bool exclusive = false;
  std::string regex_str;
  std::regex regex;
};

// Префикс API-путей, проксируемых на сервис приложений по MSC4512 (ProxyPrefix).
struct ProxyPrefix {
  std::string path_prefix;
  bool allow_guests = false;

  [[nodiscard]] bool operator==(const ProxyPrefix&) const = default;
};

// Разобранное описание сервиса приложений из YAML-файла регистрации
// (перевод конфигурационной модели ApplicationService из appservice.py и appservice/__init__.py).
class ApplicationService {
 public:
  static constexpr std::string_view NS_USERS = "users";
  static constexpr std::string_view NS_ALIASES = "aliases";
  static constexpr std::string_view NS_ROOMS = "rooms";
  // Порядок элементов важен: он используется для отображения в числовые индексы БД.
  static constexpr std::array<std::string_view, 3> NS_LIST = {
      NS_USERS, NS_ALIASES, NS_ROOMS};

  // Разрешённый префикс проксирования LiveKit-эндпоинтов (MSC4512 / MSC4195).
  static constexpr std::string_view LIVEKIT_PROXY_PREFIX = "rtc/livekit";

  // Список разрешённых для делегирования префиксов API.
  [[nodiscard]] static const std::vector<ProxyPrefix>& allowed_proxy_prefixes();

  // Валидирует пару (proxy_prefix, proxy_url), обрезая завершающий '/'.
  [[nodiscard]] static std::pair<std::optional<ProxyPrefix>,
                                 std::optional<std::string>>
  parse_proxy_config(const std::optional<std::string>& raw_proxy_prefix,
                     const std::optional<std::string>& raw_proxy_url);

  // Методы сопоставления пространств имён, протоколов и привилегий.
  [[nodiscard]] bool is_interested_in_user(std::string_view user_id) const;
  [[nodiscard]] bool is_user_in_namespace(std::string_view user_id) const;
  [[nodiscard]] bool is_room_alias_in_namespace(std::string_view alias) const;
  [[nodiscard]] bool is_room_id_in_namespace(std::string_view room_id) const;
  [[nodiscard]] bool is_exclusive_user(std::string_view user_id) const;
  [[nodiscard]] bool is_exclusive_alias(std::string_view alias) const;
  [[nodiscard]] bool is_exclusive_room(std::string_view room_id) const;
  [[nodiscard]] bool is_interested_in_protocol(std::string_view protocol) const;
  [[nodiscard]] bool has_scope(std::string_view scope) const;
  [[nodiscard]] bool is_rate_limited() const noexcept { return rate_limited; }
  [[nodiscard]] std::vector<std::string> get_exclusive_user_regex_strings() const;

  // Строковое представление с маскированием секретов token и hs_token ("<redacted>").
  [[nodiscard]] std::string to_string() const;

  std::string token;
  std::optional<std::string> url;
  std::optional<ProxyPrefix> proxy_prefix;
  std::optional<std::string> proxy_url;
  std::optional<std::string> hs_token;
  pcp::types::UserID sender;
  std::string server_name;
  std::map<std::string, std::vector<AppServiceNamespace>> namespaces;
  std::string id;
  std::optional<IpSet> ip_range_whitelist;
  bool supports_unstable_ephemeral = false;
  bool supports_ephemeral = false;
  bool msc3202_transaction_extensions = false;
  bool msc4190_device_management = false;
  std::set<std::string> protocols;
  std::set<std::string> scopes;
  bool rate_limited = true;

 private:
  [[nodiscard]] const AppServiceNamespace* match_namespace(
      std::string_view namespace_key, std::string_view test_string) const;
  [[nodiscard]] bool is_exclusive(std::string_view namespace_key,
                                  std::string_view test_string) const;
};

// Разбирает и валидирует один YAML-документ регистрации сервиса приложений
// (перевод _load_appservice из synapse/config/appservice.py).
[[nodiscard]] ApplicationService parse_appservice_config(
    std::string_view hostname,
    const YAML::Node& as_info,
    const std::string& config_filename = "<memory>");

// Загружает и проверяет все файлы регистрации сервисов приложений,
// гарантируя уникальность id, as_token и proxy_prefix между файлами
// (перевод load_appservices из synapse/config/appservice.py).
[[nodiscard]] std::vector<ApplicationService> load_appservices(
    std::string_view hostname,
    const std::vector<std::string>& config_files);

// Конфигурация секции appservice (перевод AppServiceConfig из synapse/config/appservice.py).
class AppServiceConfig final : public Config {
 public:
  explicit AppServiceConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "appservice";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  std::vector<std::string> app_service_config_files;
  bool track_appservice_user_ips = false;
  bool use_appservice_legacy_authorization = false;
};

}  // namespace pcp::config
