#pragma once

// Криптографическая реализация Macaroons (HMAC-SHA256, форматы V1 и V2,
// бинарная и Base64-сериализация) и генератор токенов Matrix Synapse
// (перевод synapse/util/macaroons.py из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/util/clock.hpp"

#include <array>
#include <cstdint>
#include <functional>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::util {

// ============================================================================
// Исключения и базовые типы Macaroons
// ============================================================================

class MacaroonException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Исключение сбоя проверки подписи или ограничений (caveats) макаруна.
class MacaroonVerificationFailedException : public MacaroonException {
 public:
  using MacaroonException::MacaroonException;
};

// Исключение некорректного формата при десериализации макаруна (V1/V2).
class MacaroonDeserializationException : public MacaroonException {
 public:
  using MacaroonException::MacaroonException;
};

// Версия формата сериализации макаруна (совместима с pymacaroons / libmacaroons).
enum class MacaroonVersion : std::uint8_t {
  V1 = 1,
  V2 = 2,
};

// Известные типы макарунов, используемые в Matrix Synapse.
struct MacaroonTypes {
  static constexpr std::string_view ACCESS = "access";
  static constexpr std::string_view DELETE_PUSHER = "delete_pusher";
  static constexpr std::string_view SESSION = "session";
  static constexpr std::string_view LOGIN = "login";
  static constexpr std::string_view REGISTRATION = "registration";
};

// Ограничение (caveat) первого или третьего лица внутри макаруна.
struct Caveat {
  // Идентификатор или предикат caveat (для 1st-party — строка вида "key = val").
  std::string caveat_id;
  // Зашифрованный ключ проверки (только для 3rd-party caveat; пуст для 1st-party).
  std::vector<std::uint8_t> verification_key_id;
  // Местоположение (location) стороннего сервиса (только для 3rd-party caveat).
  std::string location;

  bool first_party() const noexcept {
    return verification_key_id.empty() && location.empty();
  }
  bool third_party() const noexcept { return !first_party(); }

  bool operator==(const Caveat& other) const = default;
};

// ============================================================================
// Macaroon — полная реализация HMAC-SHA256 Macaroons (V1 и V2)
// ============================================================================

class Macaroon {
 public:
  // Стандартный ключ деривации libmacaroons / pymacaroons.
  inline static constexpr std::string_view MAGIC_KEY = "macaroons-key-generator";
  inline static constexpr std::size_t SIGNATURE_LEN = 32;

  Macaroon() = default;

  // Создаёт новый макарун, вычисляя производный ключ через HMAC-SHA256(MAGIC_KEY, key)
  // и начальную подпись через HMAC-SHA256(derived_key, identifier).
  Macaroon(std::string location,
           std::string identifier,
           std::string_view key,
           MacaroonVersion version = MacaroonVersion::V1);

  Macaroon(std::string location,
           std::string identifier,
           const std::vector<std::uint8_t>& key,
           MacaroonVersion version = MacaroonVersion::V1);

  // Вычисляет производный 32-байтный ключ HMAC-SHA256("macaroons-key-generator", key).
  static std::array<std::uint8_t, SIGNATURE_LEN> generate_derived_key(
      const std::uint8_t* key, std::size_t key_len);
  static std::array<std::uint8_t, SIGNATURE_LEN> generate_derived_key(
      std::string_view key);
  static std::array<std::uint8_t, SIGNATURE_LEN> generate_derived_key(
      const std::vector<std::uint8_t>& key);

  // Создаёт макарун из уже готового 32-байтного производного ключа.
  static Macaroon from_derived_key(
      std::string location,
      std::string identifier,
      const std::array<std::uint8_t, SIGNATURE_LEN>& derived_key,
      MacaroonVersion version = MacaroonVersion::V1);

  const std::string& location() const noexcept { return location_; }
  const std::string& identifier() const noexcept { return identifier_; }
  const std::vector<Caveat>& caveats() const noexcept { return caveats_; }
  std::vector<Caveat> first_party_caveats() const;
  std::vector<Caveat> third_party_caveats() const;

  const std::array<std::uint8_t, SIGNATURE_LEN>& signature_bytes() const noexcept {
    return signature_;
  }
  // Возвращает подпись в виде 64-символьной hex-строки в нижнем регистре.
  std::string signature() const;

  MacaroonVersion version() const noexcept { return version_; }
  void set_version(MacaroonVersion version) noexcept { version_ = version; }

  // Добавляет ограничение первого лица и обновляет цепочку HMAC-SHA256 подписи.
  Macaroon& add_first_party_caveat(std::string predicate);

  // Добавляет ограничение третьего лица (шифруя caveat_key на текущей подписи
  // с помощью OpenSSL AES-256-GCM и обновляя цепочку HMAC-SHA256 подписи).
  Macaroon& add_third_party_caveat(std::string location,
                                   std::string_view key,
                                   std::string key_id);
  Macaroon& add_third_party_caveat(std::string location,
                                   const std::vector<std::uint8_t>& key,
                                   std::string key_id);

  // Привязывает discharge-макарун к подписи данного корневого макаруна.
  Macaroon prepare_for_request(const Macaroon& discharge) const;

  Macaroon copy() const { return *this; }

  // Сериализация в бинарный формат V1 (hex-фреймы) или V2 (varint-пакеты).
  std::vector<std::uint8_t> serialize_binary(
      std::optional<MacaroonVersion> version = std::nullopt) const;

  // Сериализация в URL-safe unpadded Base64 (формат V1 или V2).
  std::string serialize(
      std::optional<MacaroonVersion> version = std::nullopt) const;

  // Десериализация из бинарных байтов (автоопределение V1 / V2).
  static Macaroon deserialize_binary(const std::uint8_t* data, std::size_t len);
  static Macaroon deserialize_binary(const std::vector<std::uint8_t>& data);

  // Десериализация из Base64-строки (V1 или V2, с padding или без) либо сырых V2-байтов.
  static Macaroon deserialize(std::string_view serialized);

  // Человекочитаемое отладочное представление макаруна (аналог Macaroon.inspect()).
  std::string inspect() const;

  bool operator==(const Macaroon& other) const;

 private:
  friend class Verifier;

  static std::array<std::uint8_t, SIGNATURE_LEN> bind_signature(
      const std::array<std::uint8_t, SIGNATURE_LEN>& root_sig,
      const std::array<std::uint8_t, SIGNATURE_LEN>& discharge_sig);

  static std::array<std::uint8_t, SIGNATURE_LEN> chain_third_party_signature(
      const std::array<std::uint8_t, SIGNATURE_LEN>& current_sig,
      const std::vector<std::uint8_t>& vid,
      std::string_view cid);

  static std::vector<std::uint8_t> encrypt_verification_id(
      const std::array<std::uint8_t, SIGNATURE_LEN>& key,
      const std::array<std::uint8_t, SIGNATURE_LEN>& plaintext);

  static std::array<std::uint8_t, SIGNATURE_LEN> decrypt_verification_id(
      const std::array<std::uint8_t, SIGNATURE_LEN>& key,
      const std::vector<std::uint8_t>& vid);

  std::string location_;
  std::string identifier_;
  std::vector<Caveat> caveats_;
  std::array<std::uint8_t, SIGNATURE_LEN> signature_{};
  MacaroonVersion version_ = MacaroonVersion::V1;
};

// ============================================================================
// Verifier — верификатор подписей и ограничений макаруна
// ============================================================================

class Verifier {
 public:
  using GeneralCallback = std::function<bool(const std::string&)>;

  Verifier() = default;

  // Разрешает точное совпадение предиката caveat первого лица.
  void satisfy_exact(std::string predicate);

  // Регистрирует общий предикат-валидатор для caveat первого лица.
  void satisfy_general(GeneralCallback callback);

  // Проверяет криптографическую подпись (в постоянное время) и выполнение всех caveats.
  // Возвращает true при успехе или бросает MacaroonVerificationFailedException.
  bool verify(const Macaroon& macaroon,
              std::string_view key,
              const std::vector<Macaroon>& discharge_macaroons = {}) const;

  bool verify(const Macaroon& macaroon,
              const std::vector<std::uint8_t>& key,
              const std::vector<Macaroon>& discharge_macaroons = {}) const;

  bool verify_with_derived_key(
      const Macaroon& macaroon,
      const std::array<std::uint8_t, Macaroon::SIGNATURE_LEN>& derived_key,
      const std::vector<Macaroon>& discharge_macaroons = {}) const;

 private:
  void verify_caveat_chain(
      const Macaroon& root_macaroon,
      const Macaroon& current_macaroon,
      const std::array<std::uint8_t, Macaroon::SIGNATURE_LEN>& derived_key,
      const std::vector<Macaroon>& discharge_macaroons,
      bool is_root,
      std::size_t depth) const;

  bool is_first_party_caveat_satisfied(const std::string& predicate) const;

  std::unordered_set<std::string> exact_caveats_;
  std::vector<GeneralCallback> general_callbacks_;
};

// ============================================================================
// Вспомогательные функции формирования и проверки caveats Synapse
// ============================================================================

// Формирует caveat истечения срока действия: "time < <expiry_ms>".
std::string gen_caveat_time(std::int64_t expiry_ms);

// Формирует caveat пользователя: "user_id = <user_id>".
std::string gen_caveat_user_id(std::string_view user_id);

// Формирует caveat типа макаруна: "type = <type>".
std::string gen_caveat_type(std::string_view type);

// Формирует caveat случайного nonce: "nonce = <nonce>" (генерирует 16 символов, если пусто).
std::string gen_caveat_nonce(std::string_view nonce = "");

// Извлекает единственное значение caveat вида "key = <val>" из макаруна.
// Бросает MacaroonVerificationFailedException при конфликте значений или отсутствии ключа.
std::string get_value_from_macaroon(const Macaroon& macaroon,
                                    std::string_view key);

// Добавляет к Verifier проверку caveats срока действия "time < <expiry_ms>".
void satisfy_expiry(Verifier& verifier,
                    std::function<std::int64_t()> get_time_ms);

// Данные OIDC-сессии, хранящиеся в подписанном cookie-макаруне (synapse/util/macaroons.py).
struct OidcSessionData {
  std::string idp_id;
  std::string nonce;
  std::string client_redirect_url;
  std::string ui_auth_session_id;
  std::string code_verifier;

  bool operator==(const OidcSessionData& other) const = default;
};

// Детализированный результат проверки access-токена макаруна.
struct VerifiedAccessToken {
  std::string user_id;
  bool is_guest = false;
  std::optional<std::string> nonce;
  std::optional<std::int64_t> expiry_ms;
};

// ============================================================================
// MacaroonGenerator — генератор и верификатор токенов Matrix Synapse
// ============================================================================

class MacaroonGenerator {
 public:
  static constexpr std::int64_t DEFAULT_OIDC_SESSION_DURATION_MS =
      60LL * 60 * 1000;
  static constexpr std::int64_t DEFAULT_SHORT_TERM_LOGIN_DURATION_MS =
      2LL * 60 * 1000;

  MacaroonGenerator(Clock& clock,
                    std::string location,
                    std::vector<std::uint8_t> secret_key);

  MacaroonGenerator(Clock& clock,
                    std::string location,
                    std::string_view secret_key);

  // Генерирует подписанный токен доступа пользователя (с опциональным сроком действия и caveats).
  std::string generate_access_token(
      const std::string& user_id,
      const std::vector<std::string>& extra_caveats = {},
      std::optional<std::int64_t> duration_in_ms = std::nullopt) const;

  // Проверяет подписанный access-токен макаруна и возвращает user_id.
  std::string verify_access_token(std::string_view token,
                                  bool allow_guest = true) const;

  // Проверяет access-токен и возвращает извлечённые метаданные (user_id, is_guest, nonce, expiry).
  VerifiedAccessToken verify_access_token_details(
      std::string_view token, bool allow_guest = true) const;

  // Генерирует гостевой access-токен (caveats: gen=1, type=access, user_id, nonce, guest=true).
  std::string generate_guest_access_token(const std::string& user_id) const;

  // Проверяет гостевой access-токен (обязательно требует caveat "guest = true").
  std::string verify_guest_token(std::string_view token) const;

  // Генерирует краткоживущий токен входа (например, для SSO/login_token).
  std::string generate_short_term_login_token(
      const std::string& user_id,
      std::int64_t duration_in_ms = DEFAULT_SHORT_TERM_LOGIN_DURATION_MS,
      const std::optional<std::string>& auth_provider_id = std::nullopt,
      const std::optional<std::string>& auth_provider_session_id = std::nullopt) const;

  // Проверяет краткоживущий токен входа и возвращает user_id.
  std::string verify_short_term_login_token(std::string_view token) const;

  // Генерирует подписанный токен отписки от email-уведомлений (delete_pusher).
  std::string generate_delete_pusher_token(const std::string& user_id,
                                           const std::string& app_id,
                                           const std::string& pushkey) const;

  // Проверяет токен delete_pusher для заданных app_id и pushkey, возвращает user_id.
  std::string verify_delete_pusher_token(std::string_view token,
                                         const std::string& app_id,
                                         const std::string& pushkey) const;

  // Генерирует подписанный регистрационный токен-макарун.
  std::string generate_registration_token(
      const std::string& user_id = "",
      std::optional<std::int64_t> duration_in_ms = std::nullopt,
      const std::vector<std::string>& extra_caveats = {}) const;

  // Проверяет регистрационный токен-макарун (возвращает user_id или пустую строку, если не задан).
  std::string verify_registration_token(std::string_view token) const;

  // Генерирует подписанный токен OIDC-сессии с заданным state и сроком жизни.
  std::string generate_oidc_session_token(
      const std::string& state,
      const OidcSessionData& session_data,
      std::int64_t duration_in_ms = DEFAULT_OIDC_SESSION_DURATION_MS) const;

  // Проверяет токен OIDC-сессии и извлекает OidcSessionData.
  OidcSessionData verify_oidc_session_token(std::string_view session,
                                            const std::string& state) const;

  // Создаёт базовый макарун с location, identifier="key", "gen = 1" и "type = <type>".
  Macaroon generate_base_macaroon(std::string_view type) const;

  // Создаёт базовый верификатор, удовлетворяющий "gen = 1" и "type = <type>".
  Verifier base_verifier(std::string_view type) const;

  const std::string& location() const noexcept { return location_; }

 private:
  Clock* clock_ = nullptr;
  std::string location_;
  std::vector<std::uint8_t> secret_key_;
};

}  // namespace pcp::util
