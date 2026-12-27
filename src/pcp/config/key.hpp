#pragma once

// Конфигурация ключей подписи, доверенных серверов ключей и секретов PCP Server
// (перевод synapse/config/key.py и формата ключей signedjson.key Ed25519
// Matrix Synapse v1.167.1 с использованием OpenSSL 3 EVP).

#include "pcp/config/base.hpp"

#include <yaml-cpp/yaml.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <optional>
#include <ostream>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::config {

// ============================================================================
// Константы алгоритма Ed25519 и диагностические сообщения (synapse/config/key.py)
// ============================================================================

inline constexpr std::string_view NACL_ED25519 = "ed25519";
inline constexpr std::size_t ED25519_SEED_LEN = 32;
inline constexpr std::size_t ED25519_PUBLIC_KEY_LEN = 32;
inline constexpr std::size_t ED25519_SIGNATURE_LEN = 64;

inline constexpr std::int64_t DEFAULT_KEY_REFRESH_INTERVAL_MS =
    24LL * 60LL * 60LL * 1000LL;

inline constexpr std::string_view INSECURE_NOTARY_ERROR =
    "Your server is configured to accept key server responses without signature\n"
    "validation or TLS certificate validation. This is likely to be very insecure. If\n"
    "you are *sure* you want to do this, set 'accept_keys_insecurely' on the\n"
    "keyserver configuration.";

inline constexpr std::string_view RELYING_ON_MATRIX_KEY_ERROR =
    "Your server is configured to accept key server responses without TLS certificate\n"
    "validation, and which are only signed by the old (possibly compromised)\n"
    "matrix.org signing key 'ed25519:auto'. This likely isn't what you want to do,\n"
    "and you should enable 'federation_verify_certificates' in your configuration.\n"
    "\n"
    "If you are *sure* you want to do this, set 'accept_keys_insecurely' on the\n"
    "trusted_key_server configuration.";

inline constexpr std::string_view TRUSTED_KEY_SERVER_NOT_CONFIGURED_WARN =
    "Synapse requires that a list of trusted key servers are specified in order to\n"
    "provide signing keys for other servers in the federation.\n"
    "\n"
    "This homeserver does not have a trusted key server configured in\n"
    "homeserver.yaml and will fall back to the default of 'matrix.org'.\n"
    "\n"
    "Trusted key servers should be long-lived and stable which makes matrix.org a\n"
    "good choice for many admins, but some admins may wish to choose another. To\n"
    "suppress this warning, the admin should set 'trusted_key_servers' in\n"
    "homeserver.yaml to their desired key server and 'suppress_key_server_warning'\n"
    "to 'true'.\n"
    "\n"
    "In a future release the software-defined default will be removed entirely and\n"
    "the trusted key server will be defined exclusively by the value of\n"
    "'trusted_key_servers'.\n"
    "--------------------------------------------------------------------------------";

inline constexpr std::string_view TRUSTED_KEY_SERVER_CONFIGURED_AS_M_ORG_WARN =
    "This server is configured to use 'matrix.org' as its trusted key server via the\n"
    "'trusted_key_servers' config option. 'matrix.org' is a good choice for a key\n"
    "server since it is long-lived, stable and trusted. However, some admins may\n"
    "wish to use another server for this purpose.\n"
    "\n"
    "To suppress this warning and continue using 'matrix.org', admins should set\n"
    "'suppress_key_server_warning' to 'true' in homeserver.yaml.\n"
    "--------------------------------------------------------------------------------";

inline constexpr std::string_view CONFLICTING_MACAROON_SECRET_KEY_OPTS_ERROR =
    "\nConflicting options 'macaroon_secret_key' and 'macaroon_secret_key_path' are\n"
    "both defined in config file.\n";

inline constexpr std::string_view CONFLICTING_FORM_SECRET_OPTS_ERROR =
    "\nConflicting options 'form_secret' and 'form_secret_path' are both defined in\n"
    "config file.\n";

inline constexpr std::string_view CONFLICTING_REGISTRATION_SHARED_SECRET_OPTS_ERROR =
    "You have configured both `registration_shared_secret` and\n"
    "`registration_shared_secret_path`. These are mutually incompatible.";

// ============================================================================
// Ключи Ed25519 формата Matrix / signedjson (OpenSSL 3 EVP)
// ============================================================================

// Публичный ключ проверки подписи Ed25519 (аналог signedjson.key.VerifyKey).
struct VerifyKey {
  std::string alg = std::string(NACL_ED25519);
  std::string version;
  std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> key_bytes{};

  [[nodiscard]] std::string key_id() const { return alg + ":" + version; }

  // Кодирует публичный ключ в стандартный unpadded Base64.
  [[nodiscard]] std::string encode_base64() const;

  // Проверяет Ed25519-подпись сообщения через OpenSSL 3 EVP.
  [[nodiscard]] bool verify(const std::uint8_t* message,
                            std::size_t message_len,
                            const std::uint8_t* signature,
                            std::size_t signature_len) const;
  [[nodiscard]] bool verify(std::string_view message,
                            std::span<const std::uint8_t> signature) const;

  [[nodiscard]] bool operator==(const VerifyKey&) const = default;
};

// Устаревший публичный ключ подписи с меткой времени истечения (VerifyKeyWithExpiry).
struct VerifyKeyWithExpiry : VerifyKey {
  // Время истечения ключа в миллисекундах эпохи Unix (expired_ts).
  std::int64_t expired = 0;

  [[nodiscard]] bool operator==(const VerifyKeyWithExpiry&) const = default;
};

// Закрытый ключ подписи Ed25519 (аналог signedjson.key.SigningKey).
struct SigningKey {
  std::string alg = std::string(NACL_ED25519);
  std::string version;
  // 32-байтный секретный seed Ed25519 (соответствует bytes(signing_key) в PyNaCl).
  std::array<std::uint8_t, ED25519_SEED_LEN> seed{};
  // 32-байтный публичный ключ, вычисленный из seed через OpenSSL 3 EVP.
  std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> verify_key_bytes{};

  [[nodiscard]] std::string key_id() const { return alg + ":" + version; }

  // Возвращает соответствующий публичный VerifyKey.
  [[nodiscard]] VerifyKey verify_key() const;

  // Кодирует 32-байтный seed в стандартный unpadded Base64.
  [[nodiscard]] std::string encode_base64() const;

  // Форматирует строку файла ключей Synapse: "ed25519 <version> <base64>".
  [[nodiscard]] std::string format_line() const;

  // Подписывает сообщение ключом Ed25519 через OpenSSL 3 EVP.
  [[nodiscard]] std::array<std::uint8_t, ED25519_SIGNATURE_LEN> sign(
      const std::uint8_t* message,
      std::size_t message_len) const;
  [[nodiscard]] std::array<std::uint8_t, ED25519_SIGNATURE_LEN> sign(
      std::string_view message) const;

  [[nodiscard]] bool operator==(const SigningKey&) const = default;
};

// Проверяет, поддерживается ли алгоритм подписи для key_id (префикс "ed25519:").
[[nodiscard]] bool is_signing_algorithm_supported(std::string_view key_id) noexcept;

// Генерирует новую пару ключей Ed25519 через OpenSSL 3 EVP_PKEY_ED25519.
[[nodiscard]] SigningKey generate_signing_key(std::string version);

// Декодирует закрытый ключ подписи из unpadded/padded Base64 и вычисляет публичный ключ.
[[nodiscard]] SigningKey decode_signing_key_base64(
    std::string_view algorithm,
    std::string_view version,
    std::string_view key_base64);

// Декодирует и валидирует 32-байтный публичный ключ Ed25519 по key_id ("ed25519:<version>").
[[nodiscard]] VerifyKey decode_verify_key_bytes(
    std::string_view key_id,
    std::span<const std::uint8_t> key_bytes);

// Декодирует и валидирует публичный ключ Ed25519 из Base64.
[[nodiscard]] VerifyKey decode_verify_key_base64(
    std::string_view algorithm,
    std::string_view version,
    std::string_view key_base64);

// Разбирает строки формата Synapse "ed25519 <version> <base64>" (аналог signedjson.key.read_signing_keys).
[[nodiscard]] std::vector<SigningKey> parse_signing_keys(
    const std::vector<std::string>& lines);

// Форматирует список ключей подписи в текст файла Synapse (по одной строке на ключ с '\n').
[[nodiscard]] std::string format_signing_keys(const std::vector<SigningKey>& keys);

// Записывает ключи подписи в поток вывода в формате Synapse "ed25519 <version> <base64>\n".
void write_signing_keys(std::ostream& out, const std::vector<SigningKey>& keys);

// Записывает ключи подписи на диск в формате Synapse с POSIX-правами доступа (по умолчанию 0640).
void write_signing_keys_file(const std::string& file_path,
                             const std::vector<SigningKey>& keys,
                             int mode = 0640);

// ============================================================================
// TrustedKeyServer и вспомогательные функции разбора key servers
// ============================================================================

// Описание доверенного сервера ключей (TrustedKeyServer).
struct TrustedKeyServer {
  // Имя сервера ключей (например, "matrix.org").
  std::string server_name;

  // Отображение key_id -> VerifyKey, либо std::nullopt для отключения проверки подписи.
  std::optional<std::map<std::string, VerifyKey>> verify_keys;

  [[nodiscard]] bool operator==(const TrustedKeyServer&) const = default;
};

// JSON Schema для параметра trusted_key_servers (TRUSTED_KEY_SERVERS_SCHEMA).
[[nodiscard]] const pcp::Json& trusted_key_servers_schema();

// Преобразует устаревшую секцию `perspectives` в записи формата `trusted_key_servers`.
[[nodiscard]] std::vector<pcp::Json> perspectives_to_key_servers(
    const YAML::Node& config);

// Валидирует и разбирает список серверов ключей в объекты TrustedKeyServer.
[[nodiscard]] std::vector<TrustedKeyServer> parse_key_servers(
    const pcp::Json& key_servers,
    bool federation_verify_certificates);

// Проверяет, что сервер ключей имеет непустые verify_keys и не использует устаревший ed25519:auto matrix.org.
void assert_keyserver_has_verify_keys(const TrustedKeyServer& trusted_key_server);

// ============================================================================
// KeyConfig — секция конфигурации ключей и секретов (synapse/config/key.py)
// ============================================================================

class KeyConfig : public Config {
 public:
  explicit KeyConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return "key"; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  // Расширенная загрузка с явным управлением allow_secrets_in_config и межсекционными параметрами.
  void read_config_with_options(
      const YAML::Node& config,
      const std::string& config_dir_path,
      bool allow_secrets_in_config,
      std::optional<bool> federation_verify_certificates_override = std::nullopt,
      std::optional<std::string> registration_shared_secret_override = std::nullopt);

  [[nodiscard]] std::string generate_config_section(
      const std::string& data_dir_path,
      const std::string& server_name) const override;

  [[nodiscard]] std::string generate_config_section_with_options(
      const GenerateConfigOptions& opts) const override;

  void generate_files(const YAML::Node& config,
                      const std::string& config_dir_path) override;

  void reset() override;

  // Читает ключи подписи из файла в формате Synapse ("ed25519 <version> <base64>").
  [[nodiscard]] std::vector<SigningKey> read_signing_keys(
      const std::string& signing_key_path_in,
      const std::string& name) const;

  // Разбирает словарь old_signing_keys в map<key_id, VerifyKeyWithExpiry>.
  [[nodiscard]] std::map<std::string, VerifyKeyWithExpiry> read_old_signing_keys(
      const YAML::Node& old_signing_keys_node) const;

  // Возвращает байты macaroon_secret_key как std::string.
  [[nodiscard]] std::string macaroon_secret_key_string() const;

  // --- Поля конфигурации секции key ---

  // Основные ключи подписи сервера (из signing_key или signing_key_path).
  std::vector<SigningKey> signing_key;

  // Ключи подписи ответов сервера ключей (по умолчанию копия signing_key).
  std::vector<SigningKey> key_server_signing_keys;

  // Устаревшие публичные ключи подписи с временем истечения.
  std::map<std::string, VerifyKeyWithExpiry> old_signing_keys;

  // Интервал обновления ключей федерации в миллисекундах (по умолчанию "1d").
  std::int64_t key_refresh_interval = DEFAULT_KEY_REFRESH_INTERVAL_MS;

  // Подавление предупреждения об использовании matrix.org как доверенного сервера ключей.
  bool suppress_key_server_warning = false;

  // Список доверенных серверов ключей (self.key_servers в synapse/config/key.py).
  std::vector<TrustedKeyServer> key_servers;

  // Синхронизированный псевдоним списка доверенных серверов ключей (ключ YAML trusted_key_servers).
  std::vector<TrustedKeyServer> trusted_key_servers;

  // Секретный ключ подписи макарунов (сырые байты UTF-8 либо 32-байтный SHA-256 от seed).
  std::vector<std::uint8_t> macaroon_secret_key;

  // Секрет HMAC для форм (form_secret / form_secret_path).
  std::optional<std::string> form_secret;

  // Общий секрет регистрации (используется как fallback для macaroon_secret_key).
  std::optional<std::string> registration_shared_secret;

  // Разрешённый путь к файлу signing.key (если ключ загружен из файла).
  std::optional<std::string> signing_key_path;
};

}  // namespace pcp::config
