#pragma once

// Корневая конфигурация домашнего сервера PCP Server и CLI-утилита проверки/чтения ключей
// (перевод synapse/config/homeserver.py и synapse/config/__main__.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/config/api_ratelimit.hpp"
#include "pcp/config/auth.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/cache_redis.hpp"
#include "pcp/config/database.hpp"
#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/federation_rooms.hpp"
#include "pcp/config/key.hpp"
#include "pcp/config/notices_announcements.hpp"
#include "pcp/config/ops_observability.hpp"
#include "pcp/config/push_email.hpp"
#include "pcp/config/registration.hpp"
#include "pcp/config/repository.hpp"
#include "pcp/config/server.hpp"
#include "pcp/config/sso_oidc_saml.hpp"
#include "pcp/config/workers.hpp"

#include <yaml-cpp/yaml.h>

#include <array>
#include <concepts>
#include <iostream>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

namespace pcp::config {

// ============================================================================
// Константы корневой конфигурации (synapse/config/homeserver.py)
// ============================================================================

// Диагностика открытой регистрации без верификации (точное сообщение upstream Synapse).
inline constexpr std::string_view OPEN_REGISTRATION_WITHOUT_VERIFICATION_ERROR =
    "You have enabled open registration without any verification. This is a known vector for "
    "spam and abuse. If you would like to allow public registration, please consider adding email, "
    "captcha, or token-based verification. Otherwise this check can be removed by setting the "
    "`enable_registration_without_verification` config option to `true`.";

// Канонический порядок 48 секций конфигурации (точное соответствие HomeServerConfig.config_classes).
// MasConfig обязан идти последним, поскольку проверяет конфликты с остальными секциями.
inline constexpr std::array<std::string_view, 48> HOMESERVER_CONFIG_SECTIONS = {
    "modules",
    "server",
    "retention",
    "tls",
    "federation",
    "caches",
    "database",
    "logging",
    "ratelimiting",
    "media",
    "oembed",
    "captcha",
    "voip",
    "matrix_rtc",
    "registration",
    "account_validity",
    "metrics",
    "api",
    "appservice",
    "key",
    "saml2",
    "oidc",
    "cas",
    "sso",
    "jwt",
    "auth",
    "email",
    "authproviders",
    "push",
    "push_rules",
    "spamchecker",
    "room",
    "userdirectory",
    "consent",
    "stats",
    "serverannouncements",
    "servernotices",
    "roomdirectory",
    "thirdpartyrules",
    "tracing",
    "worker",
    "redis",
    "experimental",
    "background_updates",
    "auto_accept_invites",
    "user_types",
    "task_scheduler",
    "mas",
};

// ============================================================================
// HomeServerConfig (перевод synapse/config/homeserver.py)
// ============================================================================

// Верхнеуровневый объект конфигурации домашнего сервера (главного процесса и воркеров).
// Владеет всеми 48 секциями конфигурации как прямыми членами класса и регистрирует их
// в RootConfig в точном порядке HomeServerConfig.config_classes из Synapse v1.167.1.
class HomeServerConfig final : public RootConfig {
 public:
  explicit HomeServerConfig(const std::vector<std::string>& config_files_in = {});
  ~HomeServerConfig() override = default;

  HomeServerConfig(const HomeServerConfig&) = delete;
  HomeServerConfig& operator=(const HomeServerConfig&) = delete;
  HomeServerConfig(HomeServerConfig&&) = delete;
  HomeServerConfig& operator=(HomeServerConfig&&) = delete;

  // Возвращает список имён всех 48 секций конфигурации в каноническом порядке разбора.
  [[nodiscard]] static constexpr const std::array<std::string_view, 48>&
  section_names() noexcept {
    return HOMESERVER_CONFIG_SECTIONS;
  }

  // --- Статические фабрики (аналоги @classmethod RootConfig.load_config / load_or_generate_config) ---

  // Разбирает аргументы командной строки и загружает файлы конфигурации (для воркеров и CLI).
  [[nodiscard]] static std::unique_ptr<HomeServerConfig> load_config(
      const std::string& description,
      const std::vector<std::string>& argv_options);

  // Разбирает аргументы командной строки с поддержкой --generate-config / --generate-keys.
  // Возвращает nullptr, если генерация выполнена и процесс должен завершиться.
  [[nodiscard]] static std::unique_ptr<HomeServerConfig> load_or_generate_config(
      const std::string& description,
      const std::vector<std::string>& argv_options);

  // Создаёт и загружает HomeServerConfig из одного YAML-файла или каталога *.yaml.
  [[nodiscard]] static std::unique_ptr<HomeServerConfig> from_file(
      const std::string& file_path,
      const std::optional<std::string>& config_directory = std::nullopt,
      const std::optional<std::string>& data_directory = std::nullopt,
      bool allow_secrets_in_config_in = true,
      bool require_mandatory_keys = true);

  // Создаёт и загружает HomeServerConfig из YAML-строки.
  [[nodiscard]] static std::unique_ptr<HomeServerConfig> from_yaml(
      std::string_view yaml_content,
      const std::string& config_dir_path_in = ".",
      const std::string& data_dir_path_in = ".",
      bool allow_secrets_in_config_in = true,
      bool require_mandatory_keys = true,
      bool validate = true,
      std::string_view source_name = "<string>");

  // --- Загрузка, разбор и перезагрузка конфигурации на существующем экземпляре ---

  // Загружает и валидирует конфигурацию из одного файла (или каталога *.yaml).
  void load_from_file(
      const std::string& file_path,
      const std::optional<std::string>& config_directory = std::nullopt,
      const std::optional<std::string>& data_directory = std::nullopt,
      bool allow_secrets_in_config_in = true,
      bool require_mandatory_keys = true);

  // Загружает и валидирует конфигурацию из нескольких файлов и/или каталогов *.yaml.
  void load_from_files(
      const std::vector<std::string>& search_paths,
      const std::optional<std::string>& config_directory = std::nullopt,
      const std::optional<std::string>& data_directory = std::nullopt,
      bool allow_secrets_in_config_in = true,
      bool require_mandatory_keys = true);

  // Загружает конфигурацию из строки YAML с проверкой обязательных ключей и валидацией.
  void load_from_yaml(
      std::string_view yaml_content,
      const std::string& config_dir_path_in = ".",
      const std::string& data_dir_path_in = ".",
      bool allow_secrets_in_config_in = true,
      bool require_mandatory_keys = true,
      bool validate = true,
      std::string_view source_name = "<string>");

  // Загружает конфигурацию из готового YAML::Node с проверкой обязательных ключей и валидацией.
  void load_from_yaml(
      const YAML::Node& config_node,
      const std::string& config_dir_path_in = ".",
      const std::string& data_dir_path_in = ".",
      bool allow_secrets_in_config_in = true,
      bool require_mandatory_keys = true,
      bool validate = true);

  // Разбирает YAML-словарь во все 48 секций в порядке config_classes без запуска validate_config().
  void parse_config_dict(
      const YAML::Node& config_dict,
      const std::string& config_dir_path_in = ".",
      const std::string& data_dir_path_in = ".",
      bool allow_secrets_in_config_in = true);

  // Перегрузка для разбора JSON-словаря конфигурации во все 48 секций.
  template <typename T>
    requires std::same_as<std::remove_cvref_t<T>, pcp::Json>
  void parse_config_dict(
      const T& config_dict,
      const std::string& config_dir_path_in = ".",
      const std::string& data_dir_path_in = ".",
      bool allow_secrets_in_config_in = true) {
    parse_config_dict(
        json_to_yaml(config_dict),
        config_dir_path_in,
        data_dir_path_in,
        allow_secrets_in_config_in);
  }

  // Перезагружает указанную секцию из config_files (поддерживает псевдонимы matrixrtc / server_announcements).
  std::shared_ptr<Config> reload_config_section(const std::string& section_name);

  // Сбрасывает все 48 секций конфигурации и корневые метаданные к значениям по умолчанию.
  void reset_all();

  // Генерация полного homeserver.yaml и вспомогательных файлов из RootConfig.
  using RootConfig::generate_config;
  using RootConfig::generate_missing_files;

  // Межсекционная валидация конфигурации (перевод HomeServerConfig.validate_config).
  void validate_config() const override;

  // Формирует проекцию конфигурации для подсистем, переведённых из Rust (SynapseHomeServerConfig).
  [[nodiscard]] SynapseHomeServerConfig to_rust_config() const;

  // Сериализует текущее состояние всех секций конфигурации в структурированный JSON.
  [[nodiscard]] pcp::Json to_json() const;

  // Читает значение по точечному пути вида "server.server_name" (для synapse/config/__main__.py).
  [[nodiscard]] std::optional<pcp::Json> read_config_key(
      std::string_view dotted_key) const;

  // Читает значение по точечному пути и форматирует его для CLI-вывода.
  [[nodiscard]] std::optional<std::string> read_config_key_string(
      std::string_view dotted_key) const;

  // ==========================================================================
  // Все 48 секций конфигурации в точном порядке HomeServerConfig.config_classes
  // ==========================================================================

  ModulesConfig modules;
  ServerConfig server;
  RetentionConfig retention;
  TlsConfig tls;
  FederationConfig federation;
  CacheConfig caches;
  DatabaseConfig database;
  LoggingConfig logging;
  RatelimitConfig ratelimiting;
  ContentRepositoryConfig media;
  OembedConfig oembed;
  CaptchaConfig captcha;
  VoipConfig voip;
  MatrixRtcConfig matrix_rtc;
  RegistrationConfig registration;
  AccountValidityConfig account_validity;
  MetricsConfig metrics;
  ApiConfig api;
  AppServiceConfig appservice;
  KeyConfig key;
  SAML2Config saml2;
  OidcConfig oidc;
  CasConfig cas;
  SSOConfig sso;
  JwtConfig jwt;
  AuthConfig auth;
  EmailConfig email;
  PasswordAuthProviderConfig authproviders;
  PushConfig push;
  PushRulesConfig push_rules;
  SpamCheckerConfig spamchecker;
  RoomConfig room;
  UserDirectoryConfig userdirectory;
  ConsentConfig consent;
  StatsConfig stats;
  ServerAnnouncementsConfig serverannouncements;
  ServerNoticesConfig servernotices;
  RoomDirectoryConfig roomdirectory;
  ThirdPartyRulesConfig thirdpartyrules;
  TracerConfig tracing;
  WorkerConfig worker;
  RedisConfig redis;
  ExperimentalConfig experimental;
  BackgroundUpdateConfig background_updates;
  AutoAcceptInvitesConfig auto_accept_invites;
  UserTypesConfig user_types;
  TaskSchedulerConfig task_scheduler;
  // MasConfig обязан располагаться последним, т.к. проверяет конфликты с остальными секциями.
  MasConfig mas;

  // Удобные ссылочные псевдонимы для альтернативных имён секций.
  MatrixRtcConfig& matrixrtc;
  ServerAnnouncementsConfig& server_announcements;

 private:
  void register_all_sections();
  void sync_root_metadata();
};

// ============================================================================
// Точка входа CLI проверки и чтения конфигурации (перевод synapse/config/__main__.py)
// ============================================================================

// Запускает CLI-утилиту проверки конфигурации и чтения ключей ("read <key> -c <file>").
// Возвращает код выхода процесса (0 при успехе, 1 при ошибке конфигурации или отсутствии ключа).
[[nodiscard]] int config_cli_main(
    const std::vector<std::string>& args,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

// Перегрузка для прямого вызова из main(int argc, char** argv).
[[nodiscard]] int config_cli_main(
    int argc,
    char* const* argv,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::config
