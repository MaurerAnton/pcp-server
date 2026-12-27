#pragma once

// Обработчики ключей сквозного шифрования устройств (E2EE), одноразовых ключей (OTK),
// резервных ключей (fallback keys), кросс-подписи (cross-signing) и резервных копий
// ключей комнат (server-side key backups).
// Полный перевод synapse/handlers/e2e_keys.py (1884 строки) и
// synapse/handlers/e2e_room_keys.py (455 строк) Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/e2e_room_keys.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/task_scheduler.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::appservice {
class ApplicationServiceApi;
}  // namespace pcp::appservice

namespace pcp::federation {
class FederationClient;
}  // namespace pcp::federation

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::handlers {

// Предварительные объявления смежных обработчиков для исключения циклических #include.
class DeviceHandler;
class DeviceWriterHandler;

// ============================================================================
// Константы и типы модуля e2e_keys (synapse/handlers/e2e_keys.py)
// ============================================================================

// Имя распределённой блокировки для сериализации загрузки OTK одного устройства.
inline constexpr std::string_view ONE_TIME_KEY_UPLOAD =
    "one_time_key_upload_lock";

// Максимальное число одноразовых ключей на один алгоритм для одного устройства.
inline constexpr std::int64_t MAX_ONE_TIME_KEYS_PER_ALGORITHM_PER_DEVICE = 500;

// Элемент списка кросс-подписей для сохранения в БД (совпадает со слоем хранения).
using SignatureListItem = pcp::storage::main::SignatureListItem;

// Карта полученных одноразовых ключей: user_id -> device_id -> key_id -> key_json.
using ClaimedOneTimeKeysMap =
    std::map<std::string,
             std::map<std::string, std::map<std::string, pcp::Json>>>;

// Карта запроса на получение одноразовых ключей: user_id -> device_id -> algorithm -> count.
using OneTimeKeyClaimRequestMap =
    std::map<std::string,
             std::map<std::string, std::map<std::string, std::int64_t>>>;

// Запрос ключей устройств: user_id -> optional<список device_id> (nullopt или пустой = все).
using DeviceKeysQueryMap =
    std::map<std::string, std::optional<std::vector<std::string>>>;

// Стандартный словарь ошибки при пропуске удалённого хоста, находящегося в backoff.
[[nodiscard]] const pcp::Json& not_ready_for_retry_failure();

// ============================================================================
// Свободные функции криптографической проверки и преобразования ошибок
// ============================================================================

// Проверяет корректность загружаемого ключа кросс-подписи (user_id, usage, 1 ключ)
// и при переданном signing_key валидирует Ed25519-подпись JSON.
void check_cross_signing_key(
    const pcp::Json& key,
    const std::string& user_id,
    const std::string& key_type,
    const std::optional<pcp::crypto::VerifyKey>& signing_key = std::nullopt);

// Псевдоним в стиле upstream Synapse.
inline void _check_cross_signing_key(
    const pcp::Json& key,
    const std::string& user_id,
    const std::string& key_type,
    const std::optional<pcp::crypto::VerifyKey>& signing_key = std::nullopt) {
  check_cross_signing_key(key, user_id, key_type, signing_key);
}

// Проверяет, что подписанный объект устройства/ключа совпадает с сохранённой копией
// (за исключением полей `signatures` и `unsigned`) и имеет валидную подпись verify_key.
void check_device_signature(const std::string& user_id,
                            const pcp::crypto::VerifyKey& verify_key,
                            const pcp::Json& signed_device,
                            const pcp::Json& stored_device);

// Псевдоним в стиле upstream Synapse.
inline void _check_device_signature(const std::string& user_id,
                                    const pcp::crypto::VerifyKey& verify_key,
                                    const pcp::Json& signed_device,
                                    const pcp::Json& stored_device) {
  check_device_signature(user_id, verify_key, signed_device, stored_device);
}

// Универсальная проверка кросс-подписи (перегрузки для ключа кросс-подписи и устройства).
void verify_cross_signing_signatures(
    const pcp::Json& key,
    const std::string& user_id,
    const std::string& key_type,
    const std::optional<pcp::crypto::VerifyKey>& signing_key = std::nullopt);

void verify_cross_signing_signatures(const std::string& user_id,
                                     const pcp::crypto::VerifyKey& verify_key,
                                     const pcp::Json& signed_device,
                                     const pcp::Json& stored_device);

// Преобразует перехваченное исключение в объект failure для ответа `/keys/query` и `/keys/claim`.
[[nodiscard]] pcp::Json exception_to_failure(const std::exception& e);

// Псевдоним в стиле upstream Synapse.
[[nodiscard]] inline pcp::Json _exception_to_failure(const std::exception& e) {
  return exception_to_failure(e);
}

// Сравнивает сохранённый (JSON-строка) и новый одноразовый ключ, игнорируя поле `signatures`
// у JSON-объектов (так как повторные загрузки могут иметь разные подписи).
[[nodiscard]] bool one_time_keys_match(const std::string& old_key_json,
                                       const pcp::Json& new_key);

// Псевдоним в стиле upstream Synapse.
[[nodiscard]] inline bool _one_time_keys_match(const std::string& old_key_json,
                                               const pcp::Json& new_key) {
  return one_time_keys_match(old_key_json, new_key);
}

// ============================================================================
// Структура внедрения зависимостей E2eKeysHandler и SigningKeyEduUpdater
// ============================================================================

struct E2eKeysHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  std::shared_ptr<pcp::util::Clock> clock;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::federation::FederationClient> federation_client;
  std::shared_ptr<pcp::federation::FederationHandlerRegistry>
      federation_registry;
  std::shared_ptr<DeviceHandler> device_handler;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler;
  std::shared_ptr<pcp::appservice::ApplicationServiceApi> as_api;

  // Необязательный хук получения распределённой блокировки (WorkerLocksHandler::acquire_lock).
  // При отсутствии используется прямой захват через store->locks с локальным Linearizer.
  std::function<pcp::storage::main::ScopedLock(const std::string& lock_name,
                                               const std::string& lock_key)>
      acquire_lock;

  // Необязательные хуки сервисов приложений MSC3984 (query_keys) и MSC3983 (claim OTKs).
  // При отсутствии выполняются прямые запросы через store->appservice и as_api.
  std::function<pcp::Json(const DeviceKeysQueryMap&)> appservice_query_keys;

  std::function<std::pair<
      ClaimedOneTimeKeysMap,
      std::vector<pcp::storage::main::OneTimeKeyClaimQuery>>(
      const std::vector<pcp::storage::main::OneTimeKeyClaimQuery>&)>
      appservice_claim_otks;

  // Необязательные переопределения имени сервера и инстанса (по умолчанию из config).
  std::string server_name;
  std::string instance_name;

  // Опциональный указатель на HomeServer (без циклического #include).
  pcp::HomeServer* hs = nullptr;
};

// ============================================================================
// SigningKeyEduUpdater (перевод synapse/handlers/e2e_keys.py:1801)
// ============================================================================

// Обработчик входящих федеративных EDU `m.signing_key_update` и
// `org.matrix.signing_key_update`: буферизует обновления по user_id,
// сериализует их через Linearizer и обновляет кэш кросс-подписи в БД.
class SigningKeyEduUpdater {
 public:
  SigningKeyEduUpdater(E2eKeysHandlerDependencies deps,
                       DeviceWriterHandler* device_writer_handler);
  ~SigningKeyEduUpdater() = default;

  SigningKeyEduUpdater(const SigningKeyEduUpdater&) = delete;
  SigningKeyEduUpdater& operator=(const SigningKeyEduUpdater&) = delete;

  // Принимает входящий EDU `m.signing_key_update` от удалённого сервера origin.
  void incoming_signing_key_update(const std::string& origin,
                                   pcp::Json edu_content);

  // Обрабатывает накопленные обновления ключей кросс-подписи для user_id.
  void _handle_signing_key_updates(const std::string& user_id);

 private:
  struct PendingKeyUpdate {
    std::optional<pcp::Json> master_key;
    std::optional<pcp::Json> self_signing_key;
  };

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::federation::FederationClient> federation_;
  std::shared_ptr<pcp::util::Clock> clock_;
  DeviceWriterHandler* device_handler_ = nullptr;

  pcp::util::Linearizer remote_edu_linearizer_;

  mutable std::mutex pending_updates_mutex_;
  std::unordered_map<std::string, std::vector<PendingKeyUpdate>>
      pending_updates_;
};

// ============================================================================
// E2eKeysHandler (перевод synapse/handlers/e2e_keys.py:78)
// ============================================================================

// Обработчик всех операций с E2EE-ключами устройств, OTK, fallback keys и кросс-подписью
// для Client-Server API (`/keys/{query,upload,claim}`, `/keys/device_signing/upload`,
// `/keys/signatures/upload`) и Federation API (`client_keys`, `claim`).
class E2eKeysHandler final : public pcp::federation::E2EKeysHandlerInterface {
 public:
  explicit E2eKeysHandler(E2eKeysHandlerDependencies deps);
  ~E2eKeysHandler() override;

  E2eKeysHandler(const E2eKeysHandler&) = delete;
  E2eKeysHandler& operator=(const E2eKeysHandler&) = delete;

  void shutdown();

  // --- Запрос ключей устройств и кросс-подписи ---

  // Обрабатывает клиентский запрос POST /_matrix/client/v3/keys/query.
  [[nodiscard]] pcp::Json query_devices(
      const pcp::Json& query_body,
      std::int64_t timeout,
      const std::string& from_user_id,
      const std::optional<std::string>& from_device_id);

  // Запрашивает устройства и ключи кросс-подписи у удалённого сервера destination
  // (сначала через multi_user_device_resync для пользователей в общих комнатах,
  // затем пакетным query_client_keys для оставшихся).
  void _query_devices_for_destination(
      pcp::Json& results,
      pcp::Json& cross_signing_keys,
      pcp::Json& failures,
      const std::string& destination,
      std::map<std::string, std::vector<std::string>> destination_query,
      std::int64_t timeout,
      std::mutex* output_mutex = nullptr);

  // Публичная обёртка над _query_devices_for_destination для прямого запроса
  // удалённых устройств одного домена.
  void query_remote_devices(
      pcp::Json& results,
      pcp::Json& cross_signing_keys,
      pcp::Json& failures,
      const std::string& destination,
      std::map<std::string, std::vector<std::string>> destination_query,
      std::int64_t timeout);

  // Загружает кэшированные ключи кросс-подписи (`master_keys`, `self_signing_keys`,
  // `user_signing_keys`) для указанных пользователей.
  [[nodiscard]] pcp::Json get_cross_signing_keys_from_cache(
      const std::vector<std::string>& user_ids,
      const std::optional<std::string>& from_user_id);

  // Получает E2EE-ключи устройств локальных пользователей (включая MSC3984 appservices).
  [[nodiscard]] std::map<std::string, std::map<std::string, pcp::Json>>
  query_local_devices(const DeviceKeysQueryMap& query,
                      bool include_displaynames = true);

  // Обрабатывает входящий федеративный запрос POST /_matrix/federation/v1/user/keys/query.
  [[nodiscard]] pcp::Json on_federation_query_client_keys(
      const pcp::Json& query_body);

  // --- Получение (claim) одноразовых и fallback ключей ---

  // Реализация E2EKeysHandlerInterface: возвращает {otk_results, appservice_results, fallback_results}.
  [[nodiscard]] std::vector<pcp::Json> claim_local_one_time_keys(
      const std::vector<pcp::federation::OneTimeKeyClaimItem>& query,
      bool always_include_fallback_keys) override;

  // Обрабатывает клиентский запрос POST /_matrix/client/v3/keys/claim (локально и по федерации).
  [[nodiscard]] pcp::Json claim_one_time_keys(
      const OneTimeKeyClaimRequestMap& query,
      const pcp::types::UserID& user,
      std::optional<std::int64_t> timeout,
      bool always_include_fallback_keys);

  // Перегрузка для JSON-карты `{user_id: {device_id: {algorithm: count}}}` или
  // `{user_id: {device_id: algorithm}}` (для v3 /keys/claim).
  [[nodiscard]] pcp::Json claim_one_time_keys(
      const pcp::Json& query,
      const pcp::types::UserID& user,
      std::optional<std::int64_t> timeout,
      bool always_include_fallback_keys);

  // --- Загрузка ключей устройства, OTK и fallback ключей ---

  // Обрабатывает POST /_matrix/client/v3/keys/upload.
  [[nodiscard]] pcp::Json upload_keys_for_user(const std::string& user_id,
                                               const std::string& device_id,
                                               const pcp::Json& keys);

  // Сохраняет device_keys устройства, рассылает уведомление при изменении и
  // гарантирует регистрацию устройства в таблице `devices`.
  void upload_device_keys_for_user(const std::string& user_id,
                                   const std::string& device_id,
                                   const pcp::Json& keys);

  // Загружает одноразовые ключи устройства под распределённой блокировкой ONE_TIME_KEY_UPLOAD.
  void _upload_one_time_keys_for_user(const std::string& user_id,
                                      const std::string& device_id,
                                      std::int64_t time_now,
                                      const pcp::Json& one_time_keys);

  // --- Ключи и подписи кросс-подписи (cross-signing) ---

  // Обрабатывает POST /_matrix/client/v3/keys/device_signing/upload.
  [[nodiscard]] pcp::Json upload_signing_keys_for_user(
      const std::string& user_id,
      const pcp::Json& keys);

  // Обрабатывает POST /_matrix/client/v3/keys/signatures/upload.
  [[nodiscard]] pcp::Json upload_signatures_for_device_keys(
      const std::string& user_id,
      const pcp::Json& signatures);

  // Псевдоним, совпадающий с именем метода в спецификации задачи.
  [[nodiscard]] pcp::Json upload_signatures_for_user(
      const std::string& user_id,
      const pcp::Json& signatures) {
    return upload_signatures_for_device_keys(user_id, signatures);
  }

  // Проверяет загруженные подписи собственных ключей (устройства -> self_signing,
  // master_key -> устройства пользователя).
  [[nodiscard]] std::pair<std::vector<SignatureListItem>, pcp::Json>
  _process_self_signatures(const std::string& user_id,
                           const pcp::Json& signatures);

  // Проверяет подписи master-ключа, сделанные устройствами пользователя.
  [[nodiscard]] std::vector<SignatureListItem> _check_master_key_signature(
      const std::string& user_id,
      const std::string& master_key_id,
      const pcp::Json& signed_master_key,
      const pcp::Json& stored_master_key,
      const std::map<std::string, pcp::Json>& devices);

  // Проверяет загруженные подписи master-ключей других пользователей ключом user_signing.
  [[nodiscard]] std::pair<std::vector<SignatureListItem>, pcp::Json>
  _process_other_signatures(const std::string& user_id,
                            const pcp::Json& signatures);

  // Получает ключ кросс-подписи из БД или (для удалённого пользователя) по федерации.
  [[nodiscard]] std::tuple<pcp::Json, std::string, pcp::crypto::VerifyKey>
  _get_e2e_cross_signing_verify_key(
      const std::string& user_id,
      const std::string& key_type,
      const std::optional<std::string>& from_user_id = std::nullopt);

  // Запрашивает master/self_signing ключи удалённого пользователя через /user/devices
  // и сохраняет их в локальной БД.
  [[nodiscard]] std::optional<
      std::tuple<pcp::Json, std::string, pcp::crypto::VerifyKey>>
  _retrieve_cross_signing_keys_for_remote_user(
      const pcp::types::UserID& user,
      const std::string& desired_key_type);

  // Статические методы проверки кросс-подписей (совместимость со спецификацией задачи).
  static void verify_cross_signing_signatures(
      const pcp::Json& key,
      const std::string& user_id,
      const std::string& key_type,
      const std::optional<pcp::crypto::VerifyKey>& signing_key = std::nullopt) {
    pcp::handlers::verify_cross_signing_signatures(key, user_id, key_type,
                                                   signing_key);
  }

  static void verify_cross_signing_signatures(
      const std::string& user_id,
      const pcp::crypto::VerifyKey& verify_key,
      const pcp::Json& signed_device,
      const pcp::Json& stored_device) {
    pcp::handlers::verify_cross_signing_signatures(user_id, verify_key,
                                                   signed_device, stored_device);
  }

  // Проверяет, настроена ли кросс-подпись и можно ли заменить master-ключ без UIA.
  [[nodiscard]] std::pair<bool, bool> check_cross_signing_setup(
      const std::string& user_id);

  // Проверяет, отличается ли хотя бы один ключ из тела запроса от сохранённого в БД.
  [[nodiscard]] bool has_different_keys(const std::string& user_id,
                                        const pcp::Json& body);

  // Фоновая задача TaskScheduler (`delete_old_otks`) удаления старых OTK libolm.
  [[nodiscard]] pcp::util::TaskResult _delete_old_one_time_keys_task(
      const pcp::util::ScheduledTask& task);

  [[nodiscard]] bool is_mine(const pcp::types::UserID& user) const noexcept;
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }
  [[nodiscard]] SigningKeyEduUpdater* signing_key_edu_updater() const noexcept {
    return signing_key_edu_updater_.get();
  }

 private:
  [[nodiscard]] pcp::storage::main::ScopedLock acquire_one_time_key_upload_lock(
      const std::string& lock_key);

  [[nodiscard]] pcp::Json query_appservices_for_keys(
      const DeviceKeysQueryMap& query);

  [[nodiscard]] std::pair<
      ClaimedOneTimeKeysMap,
      std::vector<pcp::storage::main::OneTimeKeyClaimQuery>>
  claim_appservices_one_time_keys(
      const std::vector<pcp::storage::main::OneTimeKeyClaimQuery>& not_found);

  E2eKeysHandlerDependencies deps_;
  std::string server_name_;
  std::string instance_name_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::federation::FederationClient> federation_;
  std::shared_ptr<DeviceHandler> device_handler_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler_;
  std::shared_ptr<pcp::appservice::ApplicationServiceApi> as_api_;

  pcp::util::Linearizer query_devices_linearizer_;
  pcp::util::Linearizer one_time_key_upload_linearizer_;

  bool query_appservices_for_otks_ = false;
  bool query_appservices_for_keys_ = false;
  bool limit_key_queries_to_shared_rooms_ = false;
  bool allow_device_name_lookup_over_federation_ = false;

  std::unique_ptr<SigningKeyEduUpdater> signing_key_edu_updater_;
  std::shared_ptr<std::atomic<bool>> alive_flag_;
};

// ============================================================================
// E2eRoomKeysHandler (перевод synapse/handlers/e2e_room_keys.py:43)
// ============================================================================

// Структура внедрения зависимостей для E2eRoomKeysHandler.
struct E2eRoomKeysHandlerDependencies {
  std::shared_ptr<pcp::storage::main::DataStore> store;
  pcp::HomeServer* hs = nullptr;
};

// Обработчик серверных резервных копий ключей комнат Megolm (`/room_keys/*`):
// управление версиями, конкурентная загрузка с правилами слияния и подсчётом etag,
// чтение и удаление ключей под поключевой блокировкой чтения-записи ReadWriteLock.
class E2eRoomKeysHandler {
 public:
  explicit E2eRoomKeysHandler(E2eRoomKeysHandlerDependencies deps);
  explicit E2eRoomKeysHandler(
      std::shared_ptr<pcp::storage::main::DataStore> store);
  ~E2eRoomKeysHandler() = default;

  E2eRoomKeysHandler(const E2eRoomKeysHandler&) = delete;
  E2eRoomKeysHandler& operator=(const E2eRoomKeysHandler&) = delete;

  // Возвращает резервные ключи комнат `{"rooms": {room_id: {"sessions": {session_id: ...}}}}`.
  [[nodiscard]] pcp::Json get_room_keys(
      const std::string& user_id,
      const std::string& version,
      const std::optional<std::string>& room_id = std::nullopt,
      const std::optional<std::string>& session_id = std::nullopt);

  // Удаляет ключи из версии резервной копии, увеличивает etag и возвращает `{etag, count}`.
  [[nodiscard]] pcp::Json delete_room_keys(
      const std::string& user_id,
      const std::string& version,
      const std::optional<std::string>& room_id = std::nullopt,
      const std::optional<std::string>& session_id = std::nullopt);

  // Массово загружает и сливает ключи комнат в текущую версию резервной копии,
  // возвращает `{etag, count}`. Бросает NotFoundError или RoomKeysVersionError.
  [[nodiscard]] pcp::Json upload_room_keys(const std::string& user_id,
                                           const std::string& version,
                                           const pcp::Json& room_keys);

  // Определяет, должен ли новый ключ заменить существующий в резервной копии:
  // приоритет: is_verified > меньший first_message_index > меньший forwarded_count.
  [[nodiscard]] static bool should_replace_room_key(
      const std::optional<pcp::storage::main::RoomKey>& current_room_key,
      const pcp::storage::main::RoomKey& room_key) noexcept;

  [[nodiscard]] static bool should_replace_room_key(
      const std::optional<pcp::Json>& current_room_key,
      const pcp::Json& room_key);

  // Псевдонимы в стиле upstream Synapse.
  [[nodiscard]] static bool _should_replace_room_key(
      const std::optional<pcp::storage::main::RoomKey>& current_room_key,
      const pcp::storage::main::RoomKey& room_key) noexcept {
    return should_replace_room_key(current_room_key, room_key);
  }

  [[nodiscard]] static bool _should_replace_room_key(
      const std::optional<pcp::Json>& current_room_key,
      const pcp::Json& room_key) {
    return should_replace_room_key(current_room_key, room_key);
  }

  // Создаёт новую версию резервной копии и возвращает её строковый идентификатор.
  [[nodiscard]] std::string create_version(const std::string& user_id,
                                           const pcp::Json& version_info);

  // Возвращает метаданные указанной (или текущей) версии с полями `count` и строковым `etag`.
  [[nodiscard]] pcp::Json get_version_info(
      const std::string& user_id,
      const std::optional<std::string>& version = std::nullopt);

  // Удаляет указанную (или текущую) версию резервной копии и все её ключи.
  void delete_version(const std::string& user_id,
                      const std::optional<std::string>& version = std::nullopt);

  // Обновляет метаданные (auth_data) версии с проверкой совпадения version и algorithm.
  [[nodiscard]] pcp::Json update_version(const std::string& user_id,
                                         const std::string& version,
                                         pcp::Json version_info);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  pcp::util::ReadWriteLock upload_lock_;
};

}  // namespace pcp::handlers
