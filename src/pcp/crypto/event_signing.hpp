#pragma once

// Подпись и проверка событий, канонического JSON и федеративных HTTP-запросов Matrix
// (перевод synapse/crypto/event_signing.py, rust/src/federation_client/signing.rs,
// signedjson (Ed25519 через OpenSSL 3 EVP) и правил редакции rust/src/events/utils.rs
// из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/config/key.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::crypto {

// ============================================================================
// Константы Ed25519 (Matrix / signedjson)
// ============================================================================

inline constexpr std::string_view ED25519_ALGORITHM = "ed25519";
inline constexpr std::string_view NACL_ED25519 = ED25519_ALGORITHM;
inline constexpr std::size_t ED25519_SEED_LEN = 32;
inline constexpr std::size_t ED25519_PUBLIC_KEY_LEN = 32;
inline constexpr std::size_t ED25519_SIGNATURE_LEN = 64;

// ============================================================================
// Исключения подписи и проверки (signedjson + rust/src/federation_client/signing.rs)
// ============================================================================

// Исключение ошибки проверки криптографической подписи JSON (signedjson.sign.SignatureVerifyException).
class SignatureVerifyException : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Исключение некорректного 32-байтного seed ключа Ed25519 (SigningKeyError из signing.rs).
class SigningKeyError : public std::runtime_error {
 public:
  explicit SigningKeyError(const std::string& message = "invalid Ed25519 seed")
      : std::runtime_error(message) {}
};

// Коды ошибок подписи исходящего федеративного запроса (SigningError из signing.rs).
enum class SigningErrorCode : std::uint8_t {
  // Не задан ровно один непустой параметр из destination и destination_is.
  NoDestination,
  // Значение заголовка Authorization содержит недопустимые (непечатные или не-ASCII) символы.
  InvalidHeader,
};

// Исключение ошибки формирования заголовка X-Matrix Authorization (SigningError из signing.rs).
class SigningError : public std::runtime_error {
 public:
  explicit SigningError(SigningErrorCode code);
  SigningError(SigningErrorCode code, const std::string& message);

  [[nodiscard]] SigningErrorCode code() const noexcept { return code_; }

 private:
  static std::string default_message(SigningErrorCode code);

  SigningErrorCode code_;
};

// ============================================================================
// VerifyKey и SigningKey (Ed25519 через OpenSSL 3 EVP_PKEY_ED25519)
// ============================================================================

// Публичный ключ проверки подписи Ed25519 (совместим с signedjson.types.VerifyKey).
struct VerifyKey {
  std::string algorithm = std::string(ED25519_ALGORITHM);
  std::string version;
  std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> public_key{};

  VerifyKey() = default;
  VerifyKey(std::string algorithm_in,
            std::string version_in,
            std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> public_key_in)
      : algorithm(std::move(algorithm_in)),
        version(std::move(version_in)),
        public_key(public_key_in) {}

  // Возвращает идентификатор ключа в формате "<algorithm>:<version>" (например, "ed25519:a_1234").
  [[nodiscard]] std::string key_id() const { return algorithm + ":" + version; }

  // Псевдоним алгоритма для совместимости с signedjson (.alg).
  [[nodiscard]] const std::string& alg() const noexcept { return algorithm; }

  [[nodiscard]] std::span<const std::uint8_t, ED25519_PUBLIC_KEY_LEN> raw_bytes()
      const noexcept {
    return std::span<const std::uint8_t, ED25519_PUBLIC_KEY_LEN>(public_key);
  }

  // Проверяет Ed25519-подпись буфера байтов через OpenSSL 3 EVP_DigestVerify.
  [[nodiscard]] bool verify_bytes(const std::uint8_t* message,
                                  std::size_t message_len,
                                  const std::uint8_t* signature,
                                  std::size_t signature_len) const noexcept;
  [[nodiscard]] bool verify_bytes(std::span<const std::uint8_t> message,
                                  std::span<const std::uint8_t> signature) const noexcept;
  [[nodiscard]] bool verify_bytes(std::string_view message,
                                  std::span<const std::uint8_t> signature) const noexcept;
  [[nodiscard]] bool verify_bytes(std::string_view message,
                                  std::string_view signature_b64) const noexcept;

  // Кодирует 32-байтный публичный ключ в стандартный unpadded Base64.
  [[nodiscard]] std::string to_base64() const;

  // Создаёт и валидирует VerifyKey из сырых 32 байтов публичного ключа через OpenSSL 3 EVP.
  [[nodiscard]] static VerifyKey from_bytes(
      std::string_view key_id,
      std::span<const std::uint8_t> pubkey_bytes);
  [[nodiscard]] static VerifyKey from_bytes(
      std::string_view algorithm,
      std::string_view version,
      std::span<const std::uint8_t> pubkey_bytes);

  // Декодирует и валидирует VerifyKey из строки Base64 (unpadded или padded).
  [[nodiscard]] static VerifyKey from_base64(
      std::string_view key_id,
      std::string_view key_b64);
  [[nodiscard]] static VerifyKey from_base64(
      std::string_view algorithm,
      std::string_view version,
      std::string_view key_b64);

  // Преобразования между pcp::config::VerifyKey и pcp::crypto::VerifyKey.
  [[nodiscard]] static VerifyKey from_config(const pcp::config::VerifyKey& cfg_key);
  [[nodiscard]] pcp::config::VerifyKey to_config() const;

  [[nodiscard]] bool operator==(const VerifyKey&) const = default;
};

// Закрытый ключ подписи Ed25519 (совместим с signedjson.types.SigningKey).
// Хранит 32-байтный seed и вычисленный из него 32-байтный публичный ключ;
// очищает секретный seed в памяти при уничтожении (OPENSSL_cleanse).
struct SigningKey {
  std::string algorithm = std::string(ED25519_ALGORITHM);
  std::string version;
  std::array<std::uint8_t, ED25519_SEED_LEN> seed{};
  std::array<std::uint8_t, ED25519_PUBLIC_KEY_LEN> public_key{};

  SigningKey() = default;
  SigningKey(const SigningKey&) = default;
  SigningKey& operator=(const SigningKey&) = default;
  SigningKey(SigningKey&& other) noexcept;
  SigningKey& operator=(SigningKey&& other) noexcept;
  ~SigningKey() noexcept;

  // Возвращает идентификатор ключа в формате "<algorithm>:<version>".
  [[nodiscard]] std::string key_id() const { return algorithm + ":" + version; }

  // Псевдоним алгоритма для совместимости с signedjson (.alg).
  [[nodiscard]] const std::string& alg() const noexcept { return algorithm; }

  // Возвращает соответствующий публичный ключ проверки VerifyKey.
  [[nodiscard]] VerifyKey verify_key() const;

  // Кодирует 32-байтный seed в стандартный unpadded Base64.
  [[nodiscard]] std::string seed_base64() const;

  // Подписывает произвольный массив байтов через OpenSSL 3 EVP_DigestSign (Ed25519).
  [[nodiscard]] std::array<std::uint8_t, ED25519_SIGNATURE_LEN> sign_bytes(
      const std::uint8_t* message,
      std::size_t message_len) const;
  [[nodiscard]] std::array<std::uint8_t, ED25519_SIGNATURE_LEN> sign_bytes(
      std::span<const std::uint8_t> message) const;
  [[nodiscard]] std::array<std::uint8_t, ED25519_SIGNATURE_LEN> sign_bytes(
      std::string_view message) const;

  // Подписывает байты и возвращает 64-байтную подпись в стандартном unpadded Base64.
  [[nodiscard]] std::string sign_bytes_base64(
      std::span<const std::uint8_t> message) const;
  [[nodiscard]] std::string sign_bytes_base64(std::string_view message) const;

  // Форматирует строку файла ключей Synapse: "ed25519 <version> <unpadded_base64_seed>".
  [[nodiscard]] std::string to_synapse_key_file_line() const;

  // Генерирует новую криптографически стойкую пару ключей Ed25519 через OpenSSL 3 EVP_PKEY_keygen.
  [[nodiscard]] static SigningKey generate(std::string version = "1");

  // Создаёт SigningKey из сырого 32-байтного seed и вычисляет публичный ключ через OpenSSL 3 EVP.
  [[nodiscard]] static SigningKey from_seed(
      std::string version,
      std::span<const std::uint8_t> seed_bytes,
      std::string algorithm = std::string(ED25519_ALGORITHM));
  [[nodiscard]] static SigningKey from_seed(
      std::string version,
      const std::array<std::uint8_t, ED25519_SEED_LEN>& seed_bytes,
      std::string algorithm = std::string(ED25519_ALGORITHM));

  // Декодирует SigningKey из строки Base64 (unpadded или padded).
  [[nodiscard]] static SigningKey from_base64(
      std::string_view algorithm,
      std::string_view version,
      std::string_view seed_b64);

  // Разбирает одну строку файла ключей Synapse ("ed25519 <version> <base64>").
  [[nodiscard]] static SigningKey from_synapse_key_file_line(std::string_view line);

  // Разбирает содержимое файла ключей Synapse (пропуская пустые строки).
  [[nodiscard]] static std::vector<SigningKey> parse_synapse_key_file_content(
      std::string_view content);

  // Считывает ключи подписи из файла формата Synapse с диска.
  [[nodiscard]] static std::vector<SigningKey> from_synapse_key_file(
      const std::filesystem::path& file_path);

  // Преобразования между pcp::config::SigningKey и pcp::crypto::SigningKey.
  [[nodiscard]] static SigningKey from_config(const pcp::config::SigningKey& cfg_key);
  [[nodiscard]] pcp::config::SigningKey to_config() const;

  [[nodiscard]] bool operator==(const SigningKey&) const = default;
};

// Вспомогательные функции в стиле signedjson.key.
[[nodiscard]] bool is_signing_algorithm_supported(std::string_view key_id) noexcept;
[[nodiscard]] VerifyKey decode_verify_key_bytes(
    std::string_view key_id,
    std::span<const std::uint8_t> key_bytes);
[[nodiscard]] std::string encode_verify_key_base64(const VerifyKey& key);
[[nodiscard]] VerifyKey get_verify_key(const SigningKey& key);

// ============================================================================
// Подпись и проверка JSON-объектов (signedjson.sign)
// ============================================================================

// Возвращает список key_id, которыми объект подписан от имени signature_name.
// При supported_algorithms_only == true отфильтровываются неподдерживаемые алгоритмы.
[[nodiscard]] std::vector<std::string> signature_ids(
    const pcp::Json& obj,
    const std::string& signature_name,
    bool supported_algorithms_only = true);

// Подписывает JSON-объект по спецификации Matrix JSON Signing (исключая `signatures`
// и `unsigned` из канонической сериализации) и сохраняет подпись в `obj["signatures"]`.
// Возвращает ссылку на изменённый объект `obj`.
pcp::Json& sign_json(pcp::Json& obj,
                     const std::string& signing_name,
                     const SigningKey& key);

// Проверяет подпись JSON-объекта от имени signing_name заданным VerifyKey.
// Выбрасывает SignatureVerifyException при отсутствии подписи или несоответствии.
void verify_signed_json(const pcp::Json& obj,
                        const std::string& signing_name,
                        const VerifyKey& key);

// Невыбрасывающий вариант verify_signed_json; при неудаче опционально записывает описание ошибки.
[[nodiscard]] bool try_verify_signed_json(const pcp::Json& obj,
                                          const std::string& signing_name,
                                          const VerifyKey& key,
                                          std::string* error_out = nullptr) noexcept;

// ============================================================================
// Редакция (pruning), хеширование и подпись событий Matrix
// (перевод synapse/crypto/event_signing.py + rust/src/events/utils.rs)
// ============================================================================

// Тип алгоритма хеширования: принимает байты, возвращает (имя_алгоритма, сырой_дайджест).
using HashAlgorithm = std::function<
    std::pair<std::string, std::vector<std::uint8_t>>(std::span<const std::uint8_t>)>;

// Стандартный хешер SHA-256 через OpenSSL 3 EVP ("sha256", 32 байта).
[[nodiscard]] HashAlgorithm sha256_hash_algorithm();

// Стандартный хешер SHA-512 через OpenSSL 3 EVP ("sha512", 64 байта).
[[nodiscard]] HashAlgorithm sha512_hash_algorithm();

// Возвращает отредактированную (pruned) копию словаря события согласно правилам
// конкретной версии комнаты Matrix (точный перевод rust/src/events/utils.rs::redact).
[[nodiscard]] pcp::Json prune_event_dict(const pcp::api::RoomVersion& room_version,
                                         const pcp::Json& event_dict);

// Вычисляет content hash (хеш неотредактированного события за вычетом age_ts,
// unsigned, signatures, hashes, outlier, destinations).
[[nodiscard]] std::pair<std::string, std::vector<std::uint8_t>> compute_content_hash(
    const pcp::Json& event_dict,
    const HashAlgorithm& hash_algorithm = sha256_hash_algorithm());

// Проверяет, совпадает ли content hash в поле `hashes` события с вычисленным значением.
// Выбрасывает pcp::api::SynapseError(400, ..., Codes::UNAUTHORIZED) при некорректном поле `hashes`.
[[nodiscard]] bool check_event_content_hash(
    const pcp::Json& event_dict,
    const HashAlgorithm& hash_algorithm = sha256_hash_algorithm());

// Вычисляет reference hash (хеш отредактированного события без signatures, age_ts и unsigned).
[[nodiscard]] std::pair<std::string, std::vector<std::uint8_t>> compute_reference_hash(
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& event_dict,
    const HashAlgorithm& hash_algorithm = sha256_hash_algorithm());

// Псевдоним compute_reference_hash с точным именем из synapse/crypto/event_signing.py.
[[nodiscard]] std::pair<std::string, std::vector<std::uint8_t>>
compute_event_reference_hash(
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& event_dict,
    const HashAlgorithm& hash_algorithm = sha256_hash_algorithm());

// Вычисляет reference hash в Base64 (standard для room v3, url-safe для v4+).
[[nodiscard]] std::string compute_reference_hash_base64(
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& event_dict);

// Вычисляет event_id ("$" + reference_hash) для версий комнат v3+.
// Для v1/v2 выбрасывает std::invalid_argument.
[[nodiscard]] std::string calculate_event_id(
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& event_dict);

// Вычисляет словарь `signatures` для события (по отредактированному представлению без age_ts/unsigned).
[[nodiscard]] pcp::Json compute_event_signature(
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& event_dict,
    const std::string& signature_name,
    const SigningKey& signing_key);

// Добавляет SHA-256 content hash в `event_dict["hashes"]["sha256"]`.
void add_hashes(pcp::Json& event_dict);

// Вычисляет content hash и подписывает событие для указанной версии комнаты,
// записывая результаты в `event_dict["hashes"]` и `event_dict["signatures"]`.
void add_hashes_and_signatures(const pcp::api::RoomVersion& room_version,
                               pcp::Json& event_dict,
                               const std::string& signature_name,
                               const SigningKey& signing_key);

// Повторно подписывает событие новым ключом `signing_key`, заменяя существующие
// подписи сервера `server_name` единственной новой подписью и сохраняя подписи остальных серверов.
[[nodiscard]] pcp::Json resign_event(
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& event_dict,
    const std::string& server_name,
    const SigningKey& signing_key,
    std::optional<std::int64_t> time_now = std::nullopt);

// Проверяет, требуется ли повторная подпись события:
// возвращает true, если домен `sender` совпадает с `server_name` и событие ещё не
// подписано ключом `verify_key`.
[[nodiscard]] bool event_needs_resigning(const pcp::Json& event_dict,
                                         const std::string& server_name,
                                         const VerifyKey& verify_key);

// ============================================================================
// Подпись федеративных HTTP-запросов: X-Matrix Authorization
// (перевод rust/src/federation_client/signing.rs)
// ============================================================================

// Входные параметры подписываемого федеративного запроса (SigningInput из signing.rs).
struct SigningInput {
  std::string_view method;
  std::string_view uri;
  std::optional<std::string_view> destination;
  std::optional<std::string_view> destination_is;
  // Предварительно канонизированные байты JSON-тела запроса (вставляются в поле "content" без изменений).
  std::optional<std::span<const std::uint8_t>> content;
};

// Подписчик исходящих федеративных запросов (RequestSigner из rust/src/federation_client/signing.rs).
class RequestSigner {
 public:
  // Конструирует RequestSigner из имени исходного сервера, key_id и 32-байтного seed Ed25519.
  // Выбрасывает SigningKeyError при неверной длине seed.
  RequestSigner(std::string origin,
                std::string key_id,
                std::span<const std::uint8_t> seed);

  // Конструирует RequestSigner непосредственно из SigningKey.
  RequestSigner(std::string origin, const SigningKey& key);

  // Формирует значение заголовка `Authorization`:
  // `X-Matrix origin="<origin>",key="<key_id>",sig="<sig>",destination="<dest>"`.
  // Требует наличия ровно одного непустого поля из destination / destination_is и
  // исключительно печатных ASCII-символов (0x20..0x7E) в результирующем заголовке.
  [[nodiscard]] std::string authorization(const SigningInput& input) const;

  // Подписывает сырое сообщение ключом RequestSigner и возвращает unpadded Base64.
  [[nodiscard]] std::string sign(std::span<const std::uint8_t> message) const;
  [[nodiscard]] std::string sign(std::string_view message) const;

  [[nodiscard]] const std::string& origin() const noexcept { return origin_; }
  [[nodiscard]] const std::string& key_id() const noexcept { return key_id_; }
  [[nodiscard]] const SigningKey& signing_key() const noexcept { return key_; }

 private:
  SigningKey key_;
  std::string origin_;
  std::string key_id_;
};

// Формирует заголовок `X-Matrix` для федеративного HTTP-запроса (удобная функция верхнего уровня).
[[nodiscard]] std::string sign_federation_request(
    const std::string& origin,
    const SigningKey& key,
    std::string_view method,
    std::string_view uri,
    std::string_view destination,
    const std::optional<pcp::Json>& content = std::nullopt);

// Перегрузка с явной структурой SigningInput (поддерживает destination_is и сырые канонические байты content).
[[nodiscard]] std::string sign_federation_request(
    const std::string& origin,
    const SigningKey& key,
    const SigningInput& input);

}  // namespace pcp::crypto
