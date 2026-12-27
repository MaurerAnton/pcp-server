#pragma once

// Конфигурация API, ограничения частоты запросов (ratelimiting), VoIP/TURN и MatrixRTC
// PCP Server (перевод synapse/config/api.py, synapse/config/ratelimiting.py,
// synapse/config/voip.py и synapse/config/matrixrtc.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/base.hpp"
#include "pcp/types/state.hpp"

#include <yaml-cpp/yaml.h>

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::config {

// ============================================================================
// Конфигурация клиентского/серверного API (synapse/config/api.py)
// ============================================================================

// Предупреждение об устаревшей опции room_invite_state_types.
inline constexpr std::string_view ROOM_INVITE_STATE_TYPES_WARNING =
    "WARNING: The 'room_invite_state_types' configuration setting is now deprecated,\n"
    "and replaced with 'room_prejoin_state'. New features may not work correctly\n"
    "unless 'room_invite_state_types' is removed. See the config documentation at\n"
    "    https://element-hq.github.io/synapse/latest/usage/configuration/config_documentation.html#room_prejoin_state\n"
    "for details of 'room_prejoin_state'.\n"
    "--------------------------------------------------------------------------------\n";

// Стандартные пары (event_type, state_key), включаемые в prejoin-состояние комнаты.
inline constexpr std::array<std::pair<std::string_view, std::string_view>, 7>
    DEFAULT_PREJOIN_STATE_TYPES_AND_STATE_KEYS = {{
        {pcp::api::EventTypes::JoinRules, ""},
        {pcp::api::EventTypes::CanonicalAlias, ""},
        {pcp::api::EventTypes::RoomAvatar, ""},
        {pcp::api::EventTypes::RoomEncryption, ""},
        {pcp::api::EventTypes::Name, ""},
        // По MSC1772.
        {pcp::api::EventTypes::Create, ""},
        // По MSC3173.
        {pcp::api::EventTypes::Topic, ""},
    }};

// JSON Schema валидации верхнеуровневых параметров секции api (_MAIN_SCHEMA).
[[nodiscard]] const pcp::Json& api_config_schema();

// Конфигурация секции api (перевод ApiConfig из synapse/config/api.py).
class ApiConfig final : public Config {
 public:
  explicit ApiConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "api";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Извлекает список пар (event_type, state_key | nullopt) для фильтра prejoin-состояния.
  [[nodiscard]] static std::vector<pcp::types::StateFilter::TypeStateKeyPair>
  get_prejoin_state_entries(const YAML::Node& config);

  // Фильтр состояния, отправляемого пользователям при приглашении/стуке (invite/knock).
  pcp::types::StateFilter room_prejoin_state;

  // Отслеживать ли IP-адреса при puppeting-запросах.
  bool track_puppeted_user_ips = false;
};

// ============================================================================
// Конфигурация ограничения частоты запросов (synapse/config/ratelimiting.py)
// ============================================================================

// Прямой псевдоним к pcp::api::RatelimitSettings для совместимости с pcp::api::Ratelimiter.
using RatelimitSettings = pcp::api::RatelimitSettings;

// Разбирает блок настроек rate-limiter по точечному пути (например "rc_login.address").
// При отсутствии пути или полей подставляет переданные значения по умолчанию.
[[nodiscard]] RatelimitSettings parse_ratelimit_settings(
    const YAML::Node& config,
    std::string_view key,
    double default_per_second = 0.17,
    std::int64_t default_burst_count = 3);

[[nodiscard]] RatelimitSettings parse_ratelimit_settings(
    const pcp::Json& config,
    std::string_view key,
    double default_per_second = 0.17,
    std::int64_t default_burst_count = 3);

// Параметры ограничения входящих федеративных запросов (FederationRatelimitSettings).
struct FederationRatelimitConfig {
  std::int64_t window_size = 1000;
  std::int64_t sleep_limit = 10;
  std::int64_t sleep_delay = 500;
  std::int64_t reject_limit = 50;
  std::int64_t concurrent = 3;

  [[nodiscard]] static FederationRatelimitConfig parse(
      const YAML::Node& node,
      const std::vector<std::string>& config_path = {"rc_federation"});

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const FederationRatelimitConfig&) const = default;
};

// Псевдоним, совпадающий по имени с upstream FederationRatelimitSettings.
using FederationRatelimitSettings = FederationRatelimitConfig;

// Конфигурация всех ограничителей частоты запросов (перевод RatelimitConfig).
class RatelimitConfig final : public Config {
 public:
  explicit RatelimitConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "ratelimiting";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Ограничители сообщений, федерации, регистрации, входа, приглашений и др.
  RatelimitSettings rc_message{"rc_message", 0.2, 10};
  FederationRatelimitConfig rc_federation;
  RatelimitSettings rc_registration{"rc_registration", 0.17, 3};
  RatelimitSettings rc_registration_token_validity{
      "rc_registration_token_validity", 0.1, 5};
  RatelimitSettings rc_login_address{"rc_login.address", 0.003, 5};
  RatelimitSettings rc_login_account{"rc_login.account", 0.003, 5};
  RatelimitSettings rc_login_failed_attempts{"rc_login.failed_attempts", 0.17, 3};
  std::int64_t federation_rr_transactions_per_room_per_second = 50;
  std::optional<RatelimitSettings> rc_admin_redaction;
  RatelimitSettings rc_joins_local{"rc_joins.local", 0.1, 10};
  RatelimitSettings rc_joins_remote{"rc_joins.remote", 0.01, 10};
  RatelimitSettings rc_joins_per_room{"rc_joins_per_room", 1.0, 10};
  RatelimitSettings rc_key_requests{"rc_key_requests", 20.0, 100};
  RatelimitSettings rc_3pid_validation{"rc_3pid_validation", 0.003, 5};
  RatelimitSettings rc_invites_per_room{"rc_invites.per_room", 0.3, 10};
  RatelimitSettings rc_invites_per_user{"rc_invites.per_user", 0.003, 5};
  RatelimitSettings rc_invites_per_issuer{"rc_invites.per_issuer", 0.3, 10};
  RatelimitSettings rc_third_party_invite{"rc_third_party_invite", 0.0025, 5};
  RatelimitSettings rc_media_create{"rc_media_create", 10.0, 50};
  RatelimitSettings remote_media_downloads{
      "rc_remote_media_downloads",
      static_cast<double>(87LL * 1024),
      500LL * 1024 * 1024};
  RatelimitSettings rc_presence_per_user{"rc_presence.per_user", 0.1, 1};
  RatelimitSettings rc_delayed_event_mgmt{"rc_delayed_event_mgmt", 1.0, 5};
  RatelimitSettings rc_room_creation{"rc_room_creation", 0.016, 10};
  RatelimitSettings rc_reports{"rc_reports", 1.0, 5};
  RatelimitSettings rc_user_directory{"rc_user_directory", 0.016, 200};
  RatelimitSettings rc_profile{"rc_profile", 1.0, 500};
};

// ============================================================================
// Конфигурация VoIP / TURN (synapse/config/voip.py)
// ============================================================================

inline constexpr std::string_view CONFLICTING_TURN_SHARED_SECRET_OPTS_ERROR =
    "You have configured both `turn_shared_secret` and `turn_shared_secret_path`.\n"
    "These are mutually incompatible.\n";

// Конфигурация TURN-сервера для VoIP (перевод VoipConfig из synapse/config/voip.py).
class VoipConfig final : public Config {
 public:
  explicit VoipConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "voip";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  // Явная перегрузка с флагом allow_secrets_in_config (аналог сигнатуры upstream).
  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path,
                   bool allow_secrets_in_config);

  void reset() override;

  std::vector<std::string> turn_uris;
  std::optional<std::string> turn_shared_secret;
  std::optional<std::string> turn_username;
  std::optional<std::string> turn_password;
  std::int64_t turn_user_lifetime = 60LL * 60 * 1000;  // "1h" по умолчанию.
  bool turn_allow_guests = true;
};

// ============================================================================
// Конфигурация MatrixRTC (synapse/config/matrixrtc.py)
// ============================================================================

// Валидированная модель одного транспорта MatrixRTC (перевод TransportConfigModel).
struct MatrixRtcTransportConfig {
  std::string type;
  // WebSocket URL LiveKit SFU (обязателен для type == "m.livekit").
  std::optional<std::string> url;
  // Устаревший HTTP URL сервиса авторизации LiveKit (для type == "livekit" нужен url или он).
  std::optional<std::string> livekit_service_url;

  [[nodiscard]] static MatrixRtcTransportConfig validate(
      const pcp::Json& transport);

  [[nodiscard]] bool operator==(const MatrixRtcTransportConfig&) const = default;
};

// Конфигурация MatrixRTC (перевод MatrixRtcConfig из synapse/config/matrixrtc.py).
class MatrixRtcConfig final : public Config {
 public:
  explicit MatrixRtcConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override {
    return "matrix_rtc";
  }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Проксируются ли эндпоинты MSC4195 LiveKit на сервис приложений (MSC4512).
  // Результат кэшируется аналогично @cached_property в Python.
  [[nodiscard]] bool livekit_proxied_to_appservice() const;

  // Объявлять ли флаг `org.matrix.msc4195.stable` в ответе `/versions`.
  // При встроенной реализации всегда true; при проксировании на AS — значение из конфига.
  [[nodiscard]] bool advertise_msc4195_stable() const;

  // Возвращает сырое значение опции advertise_msc4195_stable из YAML.
  [[nodiscard]] bool raw_advertise_msc4195_stable() const noexcept {
    return advertise_msc4195_stable_config_;
  }

  // Сбрасывает кэш вычисляемых свойств livekit_proxied_to_appservice / advertise_msc4195_stable.
  void invalidate_cache() const noexcept;

  // Формирует проекцию для подсистем, переведённых из Rust (SynapseHomeServerConfig).
  [[nodiscard]] SynapseHomeServerConfig::MatrixRtcConfig to_rust_config() const;

  // Список настроенных транспортов MatrixRTC (сырые валидированные словари).
  std::vector<pcp::Json> transports;

 private:
  bool advertise_msc4195_stable_config_ = false;
  mutable std::optional<bool> cached_livekit_proxied_to_appservice_;
  mutable std::optional<bool> cached_advertise_msc4195_stable_;
};

}  // namespace pcp::config
