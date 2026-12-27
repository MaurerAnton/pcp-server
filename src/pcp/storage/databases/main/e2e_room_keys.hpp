#pragma once

// Хранилище резервных копий ключей комнат E2EE (server-side key backups).
// Перевод synapse/storage/databases/main/e2e_room_keys.py (включая логику слияния
// и вычисления etag резервных копий из synapse/handlers/e2e_room_keys.py)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/util/clock.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Структуры данных резервных копий ключей комнат (KeyBackupData / VersionInfo)
// ============================================================================

// Запись одного зашифрованного ключа сессии комнаты (`KeyBackupData` в спецификации Matrix).
struct RoomKey {
  int64_t first_message_index = 0;
  int64_t forwarded_count = 0;
  bool is_verified = false;
  pcp::Json session_data = pcp::Json::object();

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RoomKey from_json(const pcp::Json& j,
                                         std::string_view room_id = "",
                                         std::string_view session_id = "");

  [[nodiscard]] bool operator==(const RoomKey&) const = default;
};

void to_json(pcp::Json& j, const RoomKey& key);
void from_json(const pcp::Json& j, RoomKey& key);

// Элемент пакетного добавления ключей комнаты (room_id, session_id, room_key).
struct RoomKeyEntry {
  std::string room_id;
  std::string session_id;
  RoomKey room_key;

  [[nodiscard]] bool operator==(const RoomKeyEntry&) const = default;
};

// Метаданные версии резервной копии ключей комнат (e2e_room_keys_versions).
struct RoomKeyVersionInfo {
  std::string version;
  std::string algorithm;
  pcp::Json auth_data = pcp::Json::object();
  int64_t etag = 0;

  // Сериализация в формате хранилища Synapse (etag как int64_t).
  [[nodiscard]] pcp::Json to_json() const;

  // Сериализация в формате Client-Server API (etag как строка + count).
  [[nodiscard]] pcp::Json to_cs_api_json(int64_t count) const;

  [[nodiscard]] bool operator==(const RoomKeyVersionInfo&) const = default;
};

void to_json(pcp::Json& j, const RoomKeyVersionInfo& info);

// Результат изменения набора ключей в резервной копии (обновлённый etag и count).
struct RoomKeysUpdateResult {
  std::string etag;
  int64_t count = 0;

  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const RoomKeysUpdateResult&) const = default;
};

void to_json(pcp::Json& j, const RoomKeysUpdateResult& result);

// Карта room_id -> session_id -> RoomKey.
using RoomKeysByRoomMap = std::map<std::string, std::map<std::string, RoomKey>>;

// ============================================================================
// EndToEndRoomKeyBackgroundStore — фоновые обновления таблиц резервных копий
// ============================================================================

class EndToEndRoomKeyBackgroundStore : public virtual pcp::storage::SQLBaseStore {
 public:
  EndToEndRoomKeyBackgroundStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  EndToEndRoomKeyBackgroundStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  EndToEndRoomKeyBackgroundStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  ~EndToEndRoomKeyBackgroundStore() override = default;

  // Регистрирует фоновые обновления таблиц e2e_room_keys в BackgroundUpdater.
  void register_e2e_room_key_background_updates(BackgroundUpdater& updates);

  // Удаляет резервные копии ключей комнат для уже деактивированных пользователей.
  [[nodiscard]] int64_t delete_e2e_backup_keys_for_deactivated_users(
      const pcp::Json& progress, int64_t batch_size);

 protected:
  // Удаляет все ключи и версии резервных копий пользователя в рамках транзакции.
  void delete_keys_txn(LoggingTransaction& txn, const std::string& user_id);

  BackgroundUpdater* room_key_background_updates_ = nullptr;
};

// ============================================================================
// EndToEndRoomKeyStore — хранилище резервных копий ключей комнат E2EE
// ============================================================================

class EndToEndRoomKeyStore : public EndToEndRoomKeyBackgroundStore {
 public:
  EndToEndRoomKeyStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  EndToEndRoomKeyStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  EndToEndRoomKeyStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      BackgroundUpdater* updates = nullptr);

  ~EndToEndRoomKeyStore() override = default;

  // --- Статические хелперы версий, правил замены ключей и etag ---

  // Строго разбирает строковый идентификатор версии в int64_t (нечисловые -> std::nullopt).
  [[nodiscard]] static std::optional<int64_t> parse_backup_version(
      std::string_view version) noexcept;

  // Правило слияния ключей при загрузке в резервную копию (Synapse _should_replace_room_key):
  // приоритет: проверенный ключ > меньший first_message_index > меньший forwarded_count.
  [[nodiscard]] static bool should_replace_room_key(
      const std::optional<RoomKey>& current_room_key,
      const RoomKey& new_room_key) noexcept;

  // Вычисляет следующий etag резервной копии (увеличивает на 1 при наличии изменений).
  [[nodiscard]] static int64_t compute_next_etag(int64_t current_etag,
                                                 bool changed) noexcept {
    return changed ? (current_etag + 1) : current_etag;
  }

  // Возвращает номер текущей (максимальной неудалённой) версии резервной копии пользователя.
  // Выбрасывает pcp::api::StoreError(404, "No current backup version") при отсутствии.
  [[nodiscard]] static int64_t get_current_version_txn(
      LoggingTransaction& txn, const std::string& user_id);

  // Пакетно читает запрошенные сессии из e2e_room_keys внутри транзакции.
  [[nodiscard]] static RoomKeysByRoomMap get_e2e_room_keys_multi_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      int64_t version,
      const std::map<std::string, std::vector<std::string>>& room_sessions);

  // --- Операции с версиями резервных копий ---

  // Атомарно создаёт новую версию резервной копии (MAX(version) + 1) и возвращает её строковый ID.
  [[nodiscard]] std::string create_e2e_room_keys_version(
      const std::string& user_id, const pcp::Json& info);

  [[nodiscard]] std::string create_e2e_room_keys_version(
      const std::string& user_id,
      const std::string& algorithm,
      const pcp::Json& auth_data);

  // Возвращает метаданные указанной (или текущей при version == std::nullopt) версии.
  // Выбрасывает pcp::api::StoreError(404, ...) при отсутствии версии.
  [[nodiscard]] RoomKeyVersionInfo get_e2e_room_keys_version_info(
      const std::string& user_id,
      const std::optional<std::string>& version = std::nullopt);

  // Обновляет `auth_data` и/или `etag` указанной версии резервной копии.
  void update_e2e_room_keys_version(
      const std::string& user_id,
      const std::string& version,
      const std::optional<pcp::Json>& info = std::nullopt,
      std::optional<int64_t> version_etag = std::nullopt);

  // Удаляет все ключи версии и помечает версию `deleted = 1` в одной транзакции.
  // Выбрасывает pcp::api::StoreError(404, ...) при отсутствии версии.
  void delete_e2e_room_keys_version(
      const std::string& user_id,
      const std::optional<std::string>& version = std::nullopt);

  // Полностью удаляет все ключи и все версии резервных копий пользователя.
  void bulk_delete_backup_keys_and_versions_for_user(const std::string& user_id);

  // --- Операции с ключами комнат ---

  // Заменяет зашифрованный ключ конкретной сессии в заданной версии.
  void update_e2e_room_key(const std::string& user_id,
                           const std::string& version,
                           const std::string& room_id,
                           const std::string& session_id,
                           const RoomKey& room_key);

  // Пакетно добавляет новые ключи комнат в заданную версию.
  void add_e2e_room_keys(const std::string& user_id,
                         const std::string& version,
                         const std::vector<RoomKeyEntry>& room_keys);

  void add_e2e_room_keys(
      const std::string& user_id,
      const std::string& version,
      const std::vector<std::tuple<std::string, std::string, RoomKey>>& room_keys);

  // Атомарно сливает переданные ключи комнат в текущую версию резервной копии с
  // применением правил замены (should_replace_room_key), пересчётом etag и подсчётом count.
  // Выбрасывает StoreError(404) при отсутствии версии или RoomKeysVersionError при несовпадении.
  [[nodiscard]] RoomKeysUpdateResult set_e2e_room_keys(
      const std::string& user_id,
      const std::string& version,
      const RoomKeysByRoomMap& room_keys);

  // Перегрузка, принимающая JSON-структуру Client-Server API:
  // `{"rooms": {room_id: {"sessions": {session_id: RoomKey}}}}`.
  [[nodiscard]] RoomKeysUpdateResult set_e2e_room_keys(
      const std::string& user_id,
      const std::string& version,
      const pcp::Json& room_keys_json);

  // Возвращает ключи комнат в формате `{"rooms": {room_id: {"sessions": {session_id: RoomKey}}}}`,
  // опционально отфильтрованные по room_id и session_id.
  [[nodiscard]] pcp::Json get_e2e_room_keys(
      const std::string& user_id,
      const std::string& version,
      const std::optional<std::string>& room_id = std::nullopt,
      const std::optional<std::string>& session_id = std::nullopt);

  // Выбирает несколько конкретных пар (room_id, session_id) из заданной версии.
  [[nodiscard]] RoomKeysByRoomMap get_e2e_room_keys_multi(
      const std::string& user_id,
      const std::string& version,
      const std::map<std::string, std::vector<std::string>>& room_sessions);

  // Перегрузка, принимающая отображение `{room_id: {"sessions": {session_id: ...} | [...]}}`.
  [[nodiscard]] RoomKeysByRoomMap get_e2e_room_keys_multi(
      const std::string& user_id,
      const std::string& version,
      const pcp::Json& rooms_json);

  // Возвращает количество сохранённых ключей в указанной версии резервной копии.
  [[nodiscard]] int64_t count_e2e_room_keys(const std::string& user_id,
                                            const std::string& version);

  // Удаляет ключи комнат из заданной версии (все, по комнате или по конкретной сессии).
  void delete_e2e_room_keys(
      const std::string& user_id,
      const std::string& version,
      const std::optional<std::string>& room_id = std::nullopt,
      const std::optional<std::string>& session_id = std::nullopt);

  // Атомарно удаляет ключи, инкрементирует etag версии и возвращает {etag, count}.
  [[nodiscard]] RoomKeysUpdateResult delete_e2e_room_keys_and_update_etag(
      const std::string& user_id,
      const std::string& version,
      const std::optional<std::string>& room_id = std::nullopt,
      const std::optional<std::string>& session_id = std::nullopt);
};

}  // namespace pcp::storage::main
