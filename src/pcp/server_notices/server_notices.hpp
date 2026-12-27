#pragma once

// Подсистема системных уведомлений сервера (Server Notices) PCP Server.
// Перевод:
// - synapse/server_notices/server_notices_manager.py (395 строк)
// - synapse/server_notices/server_notices_sender.py (67 строк)
// - synapse/server_notices/worker_server_notices_sender.py (46 строк)
// - synapse/server_notices/consent_server_notices.py (136 строк)
// - synapse/server_notices/resource_limits_server_notices.py (215 строк)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/auth_blocking.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/notifier.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::server_notices {

// ============================================================================
// Константы и вспомогательные функции
// ============================================================================

// Тег комнаты системных уведомлений сервера (SERVER_NOTICE_ROOM_TAG).
inline constexpr std::string_view SERVER_NOTICE_ROOM_TAG = "m.server_notice";

// Рекурсивно копирует JSON-структуру, выполняя подстановку Python-шаблонов
// `%(key)s` и экранированного `%%` во всех строковых значениях
// (перевод _copy_with_str_subst из consent_server_notices.py).
[[nodiscard]] pcp::Json copy_with_str_subst(
    const pcp::Json& value, const std::map<std::string, std::string>& substs);

// ============================================================================
// Хуки и среда выполнения подсистемы Server Notices
// ============================================================================

// Хуки обработчиков создания комнат, отправки событий, членства и тегов.
struct ServerNoticesHooks {
  // Создаёт комнату системных уведомлений от имени server_notices_mxid.
  // Возвращает (room_id, optional_room_alias).
  std::function<std::pair<std::string, std::optional<std::string>>(
      const pcp::types::Requester& requester,
      const pcp::Json& config,
      bool ratelimit,
      const std::optional<pcp::Json>& creator_join_profile,
      bool ignore_forced_encryption)>
      create_room;

  // Создаёт и отправляет не-member событие в комнату уведомлений.
  // Возвращает (event, stream_ordering).
  std::function<std::pair<pcp::events::EventPtr, std::int64_t>(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      bool ratelimit)>
      create_and_send_nonmember_event;

  // Обновляет членство (invite / join) пользователя в комнате уведомлений.
  // Возвращает (event_id, stream_ordering).
  std::function<std::pair<std::string, std::int64_t>(
      const pcp::types::Requester& requester,
      const pcp::types::UserID& target,
      const std::string& room_id,
      const std::string& action,
      bool ratelimit)>
      update_membership;

  // Необязательный хук добавления тега комнаты (если не задан, используется
  // store->tags->add_tag_to_room + notifier->on_new_event).
  std::function<void(const std::string& user_id,
                     const std::string& room_id,
                     const std::string& tag,
                     const pcp::Json& content)>
      add_tag_to_room;
};

// Зависимости подсистемы системных уведомлений сервера.
struct ServerNoticesRuntime {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking;
  std::shared_ptr<pcp::Notifier> notifier;
  ServerNoticesHooks hooks;
};

// ============================================================================
// ServerNoticesManager (synapse/server_notices/server_notices_manager.py)
// ============================================================================

class ServerNoticesManager {
 public:
  explicit ServerNoticesManager(ServerNoticesRuntime runtime);

  ServerNoticesManager(const ServerNoticesManager&) = delete;
  ServerNoticesManager& operator=(const ServerNoticesManager&) = delete;

  // Возвращает MXID системного отправителя уведомлений (если настроен).
  [[nodiscard]] const std::optional<std::string>& server_notices_mxid()
      const noexcept {
    return server_notices_mxid_;
  }

  // Возвращает true, если системные уведомления включены в конфигурации.
  [[nodiscard]] bool is_enabled() const noexcept {
    return server_notices_mxid_.has_value();
  }

  // Отправляет событие системного уведомления пользователю user_id
  // (создавая или обновляя комнату уведомлений при необходимости).
  [[nodiscard]] pcp::events::EventPtr send_notice(
      const std::string& user_id,
      const pcp::Json& event_content,
      std::string_view type = pcp::api::EventTypes::Message,
      const std::optional<std::string>& state_key = std::nullopt);

  // Возвращает room_id существующей комнаты уведомлений для user_id либо std::nullopt
  // (результат кэшируется в LRU-кэше с привязкой к инвалидации членства).
  [[nodiscard]] std::optional<std::string> maybe_get_notice_room_for_user(
      const std::string& user_id);

  // Возвращает room_id комнаты уведомлений для user_id, создавая новую комнату
  // при её отсутствии или синхронизируя имя/аватар/тему существующей комнаты.
  // Линеаризован по user_id для предотвращения гонок создания дубликатов.
  [[nodiscard]] std::string get_or_create_notice_room_for_user(
      const std::string& user_id);

  // Приглашает user_id в комнату уведомлений (и автоматически присоединяет при
  // server_notices_auto_join == true), если пользователь ещё не приглашён/не в комнате.
  void maybe_invite_user_to_room(const std::string& user_id,
                                 const std::string& room_id);

  // Ручная инвалидация кэша комнат уведомлений (для тестов и репликации).
  void invalidate_notice_room_cache(const std::string& user_id);
  void invalidate_all_notice_room_cache();

 private:
  // Сравнивает текущее state-событие комнаты уведомлений с целевым значением из конфига
  // и при расхождении отправляет обновлённое state-событие.
  void update_room_info(const std::string& room_id,
                        std::string_view state_type,
                        std::string_view info_content_key,
                        const std::optional<std::string>& info_value);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::Notifier> notifier_;
  ServerNoticesHooks hooks_;

  std::optional<std::string> server_notices_mxid_;
  pcp::util::Linearizer get_notice_room_lock_;
  pcp::util::caches::LruCache<std::string, std::optional<std::string>>
      notice_room_cache_;
};

// ============================================================================
// Абстрактный интерфейс обработчика системных уведомлений
// ============================================================================

class ServerNoticeBackend {
 public:
  virtual ~ServerNoticeBackend() = default;

  virtual void maybe_send_server_notice_to_user(const std::string& user_id) = 0;
};

// ============================================================================
// ConsentServerNotices (synapse/server_notices/consent_server_notices.py)
// ============================================================================

// Отправляет пользователям системное уведомление с персональной подписанной
// ссылкой принятия политики конфиденциальности (consent_uri).
class ConsentServerNotices final : public ServerNoticeBackend {
 public:
  ConsentServerNotices(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<ServerNoticesManager> server_notices_manager);

  ~ConsentServerNotices() override = default;

  ConsentServerNotices(const ConsentServerNotices&) = delete;
  ConsentServerNotices& operator=(const ConsentServerNotices&) = delete;

  [[nodiscard]] bool is_enabled() const noexcept { return enabled_; }

  // Проверяет, требуется ли пользователю уведомление о согласии текущей версии,
  // и отправляет его не более одного раза на версию (с защитой от конкурентных вызовов).
  void maybe_send_server_notice_to_user(const std::string& user_id) override;

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<ServerNoticesManager> server_notices_manager_;
  std::unique_ptr<pcp::api::ConsentURIBuilder> consent_uri_builder_;
  bool enabled_ = false;

  mutable std::mutex in_progress_mutex_;
  std::unordered_set<std::string> users_in_progress_;
};

// ============================================================================
// ResourceLimitsServerNotices
// (synapse/server_notices/resource_limits_server_notices.py)
// ============================================================================

// Отправляет и закрепляет (m.room.pinned_events) уведомления о достижении
// ресурсных лимитов сервера (MAU / hs_disabled), а также снимает закрепление
// после устранения блокировки.
class ResourceLimitsServerNotices final : public ServerNoticeBackend {
 public:
  ResourceLimitsServerNotices(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          storage_controllers,
      std::shared_ptr<pcp::api::AuthBlocking> auth_blocking,
      std::shared_ptr<ServerNoticesManager> server_notices_manager);

  ~ResourceLimitsServerNotices() override = default;

  ResourceLimitsServerNotices(const ResourceLimitsServerNotices&) = delete;
  ResourceLimitsServerNotices& operator=(const ResourceLimitsServerNotices&) =
      delete;

  [[nodiscard]] bool is_enabled() const noexcept { return enabled_; }

  // Проверяет текущее состояние блокировки ресурсов и закреплённых уведомлений
  // пользователя, добавляя или снимая уведомление о лимите при необходимости.
  void maybe_send_server_notice_to_user(const std::string& user_id) override;

  // Проверяет, закреплено ли в комнате уведомление типа m.server_notice.
  // Возвращает (currently_blocked, remaining_non_notice_pinned_event_ids).
  [[nodiscard]] std::pair<bool, std::vector<std::string>>
  is_room_currently_blocked(const std::string& room_id) const;

 private:
  void remove_limit_block_notice(
      const std::string& user_id,
      const std::vector<std::string>& remaining_pinned);

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::api::AuthBlocking> auth_blocking_;
  std::shared_ptr<ServerNoticesManager> server_notices_manager_;
  bool enabled_ = false;
};

// ============================================================================
// WorkerServerNoticesSender и ServerNoticesSender
// (synapse/server_notices/worker_server_notices_sender.py и
//  synapse/server_notices/server_notices_sender.py)
// ============================================================================

// Базовый отправитель системных уведомлений для воркеров (no-op на on_user_syncing,
// ошибка программирования на on_user_ip).
class WorkerServerNoticesSender {
 public:
  virtual ~WorkerServerNoticesSender() = default;

  // Вызывается при синхронизации пользователя (/sync).
  virtual void on_user_syncing(const std::string& user_id);

  // Вызывается при обновлении client IP пользователя (только на главном процессе).
  virtual void on_user_ip(const std::string& user_id);
};

// Основной отправитель системных уведомлений главного процесса, координирующий
// ConsentServerNotices и ResourceLimitsServerNotices.
class ServerNoticesSender final : public WorkerServerNoticesSender {
 public:
  ServerNoticesSender(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          storage_controllers,
      std::shared_ptr<pcp::api::AuthBlocking> auth_blocking,
      std::shared_ptr<ServerNoticesManager> server_notices_manager);

  ~ServerNoticesSender() override = default;

  ServerNoticesSender(const ServerNoticesSender&) = delete;
  ServerNoticesSender& operator=(const ServerNoticesSender&) = delete;

  void on_user_syncing(const std::string& user_id) override;
  void on_user_ip(const std::string& user_id) override;

  [[nodiscard]] ConsentServerNotices& consent_notices() noexcept {
    return *consent_notices_;
  }
  [[nodiscard]] const ConsentServerNotices& consent_notices() const noexcept {
    return *consent_notices_;
  }

  [[nodiscard]] ResourceLimitsServerNotices& resource_limits_notices() noexcept {
    return *resource_limits_notices_;
  }
  [[nodiscard]] const ResourceLimitsServerNotices& resource_limits_notices()
      const noexcept {
    return *resource_limits_notices_;
  }

 private:
  void notify_all(const std::string& user_id);

  std::unique_ptr<ConsentServerNotices> consent_notices_;
  std::unique_ptr<ResourceLimitsServerNotices> resource_limits_notices_;
};

}  // namespace pcp::server_notices
