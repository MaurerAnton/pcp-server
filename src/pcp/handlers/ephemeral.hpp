#pragma once

// Обработчики эфемерных событий Matrix Synapse:
// - Уведомления о наборе текста (synapse/handlers/typing.py — 621 строка)
// - Квитанции прочтения (synapse/handlers/receipts.py — 462 строки)
// - Маркеры полного прочтения (synapse/handlers/read_marker.py — 83 строки)
//
// Полный перевод на C++23 Matrix Synapse v1.167.1 в пространстве имён pcp::handlers.
// Без циклических зависимостей между заголовками обработчиков.

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/federation/federation_base.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/replication/http/endpoints.hpp"
#include "pcp/replication/tcp/streams.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/task_scheduler.hpp"
#include "pcp/util/wheel_timer.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::handlers {

// ============================================================================
// Общие колбэки для разрыва циклических зависимостей с соседними обработчиками
// ============================================================================

// Проверка участия удалённого сервера в комнате (EventAuthHandler::is_host_in_room).
using IsHostInRoomFn =
    std::function<bool(const std::string& room_id, const std::string& host)>;

// Получение события комнаты с проверкой видимости пользователем (EventHandler::get_event).
using GetEventForUserFn = std::function<pcp::events::EventPtr(
    const pcp::types::UserID& user,
    const std::string& room_id,
    const std::string& event_id)>;

// ============================================================================
// Часть 1: Уведомления о наборе текста (synapse/handlers/typing.py)
// ============================================================================

// Константы таймаутов набора текста (мс), точное соответствие typing.py.
inline constexpr std::int64_t TYPING_FEDERATION_TIMEOUT_MS = 60LL * 1000;
inline constexpr std::int64_t TYPING_FEDERATION_PING_INTERVAL_MS = 40LL * 1000;
inline constexpr std::int64_t TYPING_FORGET_TIMEOUT_MS = 10LL * 60 * 1000;
inline constexpr std::int64_t TYPING_HANDLE_TIMEOUTS_INTERVAL_MS = 5LL * 1000;

// Метрики Prometheus подсистемы typing (синглтоны Мейерса без SIOF).
[[nodiscard]] pcp::metrics::Counter& typing_notified_rooms_counter();
[[nodiscard]] pcp::metrics::Counter& typing_federation_edus_counter();

// Пара (room_id, user_id) для индексации печатающих участников комнат.
struct RoomMember {
  std::string room_id;
  std::string user_id;

  [[nodiscard]] bool operator==(const RoomMember&) const = default;
  [[nodiscard]] auto operator<=>(const RoomMember&) const = default;
};

struct RoomMemberHash {
  [[nodiscard]] std::size_t operator()(
      const RoomMember& member) const noexcept {
    const std::size_t h1 = std::hash<std::string>{}(member.room_id);
    const std::size_t h2 = std::hash<std::string>{}(member.user_id);
    return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6U) + (h1 >> 2U));
  }
};

// Результат get_all_typing_updates для потока репликации typing.
struct TypingUpdatesBatch {
  std::vector<std::pair<std::int64_t, pcp::replication::tcp::TypingStreamRow>>
      updates;
  std::int64_t upper_bound = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(const TypingUpdatesBatch&) const = default;
};

// Инъекция зависимостей для FollowerTypingHandler / TypingWriterHandler.
struct TypingHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender;
  std::shared_ptr<pcp::federation::FederationHandlerRegistry>
      federation_registry;
  std::shared_ptr<pcp::api::BaseAuth> auth;
  std::shared_ptr<pcp::util::Distributor> distributor;
  IsHostInRoomFn is_host_in_room_fn;
  std::string instance_name;
  bool start_background_tasks = true;
};

// Ведомый обработчик набора текста (для воркеров, не записывающих поток typing,
// а также базовый класс для TypingWriterHandler).
// Реализует pcp::streams::TypingStateProvider для прямой интеграции с
// TypingNotificationEventSource.
class FollowerTypingHandler : public pcp::streams::TypingStateProvider {
 public:
  static constexpr std::int64_t FEDERATION_TIMEOUT =
      TYPING_FEDERATION_TIMEOUT_MS;
  static constexpr std::int64_t FEDERATION_PING_INTERVAL =
      TYPING_FEDERATION_PING_INTERVAL_MS;
  static constexpr std::int64_t FORGET_TIMEOUT = TYPING_FORGET_TIMEOUT_MS;

  explicit FollowerTypingHandler(TypingHandlerDependencies deps);
  ~FollowerTypingHandler() override;

  FollowerTypingHandler(const FollowerTypingHandler&) = delete;
  FollowerTypingHandler& operator=(const FollowerTypingHandler&) = delete;

  // Сбрасывает всё локальное состояние набора текста и таймеры.
  virtual void reset();

  // Возвращает true, если user_id сейчас печатает в room_id.
  [[nodiscard]] bool is_typing(const std::string& room_id,
                               const std::string& user_id) const;

  // Возвращает множество user_id, печатающих в room_id.
  [[nodiscard]] std::set<std::string> get_typing_users(
      const std::string& room_id) const;

  // Возвращает текущий порядковый токен потока typing.
  [[nodiscard]] std::int64_t get_current_token() const noexcept;

  // Интерфейс pcp::streams::TypingStateProvider.
  [[nodiscard]] std::int64_t latest_room_serial() const override;
  [[nodiscard]] pcp::streams::TypingSnapshot snapshot() const override;

  // Обработка строк потока репликации `typing` от писателя.
  virtual void process_replication_rows(
      std::string_view stream_name,
      std::string_view instance_name,
      std::int64_t token,
      const std::vector<pcp::storage::ReplicationRow>& rows);

  virtual void process_typing_replication_rows(
      std::int64_t token,
      const std::vector<pcp::replication::tcp::TypingStreamRow>& rows);

  // Шаг проверки таймаутов набора текста, федеративных пингов и очистки комнат.
  void handle_timeouts();

  // Очищает неактивные пустые комнаты старше FORGET_TIMEOUT.
  void prune_old_typing(std::int64_t now_ms);

  // Останавливает фоновый таймер таймаутов.
  virtual void shutdown();

 protected:
  // Обработка таймаута конкретного участника комнаты (переопределяется в TypingWriterHandler).
  virtual void handle_timeout_for_member(const RoomMember& member,
                                         std::int64_t now_ms);

  // Отправляет EDU m.typing удалённым серверам комнаты (с учётом retry limiter).
  void push_remote(const RoomMember& member, bool typing);

  // Отправляет изменения статуса печати локальных пользователей на удалённые серверы.
  void send_changes_in_typing_to_remotes(
      const std::string& room_id,
      const std::set<std::string>& old_users,
      const std::set<std::string>& new_users);

  [[nodiscard]] bool is_mine(const pcp::types::UserID& user) const noexcept;
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;
  [[nodiscard]] bool check_host_in_room(const std::string& room_id,
                                        const std::string& host) const;

  const pcp::config::HomeServerConfig& config_;
  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender_;
  std::shared_ptr<pcp::federation::FederationHandlerRegistry>
      federation_registry_;
  std::shared_ptr<pcp::api::BaseAuth> auth_;
  std::shared_ptr<pcp::util::Distributor> distributor_;
  IsHostInRoomFn is_host_in_room_fn_;

  std::string server_name_;
  std::string instance_name_;
  bool send_federation_ = true;
  bool start_background_tasks_ = true;

  mutable std::mutex mutex_;
  std::int64_t latest_room_serial_ = 0;
  std::unordered_map<std::string, std::int64_t> room_serials_;
  std::unordered_map<std::string, std::set<std::string>> room_typing_;

  // Тайминги истечения печати (на писателе) и периодических пингов по федерации.
  std::unordered_map<RoomMember, std::int64_t, RoomMemberHash>
      member_expiry_time_;
  std::unordered_map<RoomMember, std::int64_t, RoomMemberHash>
      federation_ping_time_;
  pcp::util::WheelTimer<RoomMember, RoomMemberHash> member_expiry_timer_;

  // Очистка пустых записей комнат через FORGET_TIMEOUT (10 минут).
  std::unordered_map<std::string, std::int64_t> room_forget_time_;
  pcp::util::WheelTimer<std::string> room_forget_timer_;

  std::shared_ptr<std::atomic<bool>> alive_;
  std::shared_ptr<pcp::util::LoopingCall> timeout_loop_;
};

// Главный обработчик-писатель уведомлений о наборе текста (synapse/handlers/typing.py).
class TypingWriterHandler : public FollowerTypingHandler {
 public:
  explicit TypingWriterHandler(TypingHandlerDependencies deps);
  ~TypingWriterHandler() override;

  void reset() override;

  // Пользователь начал (или продлил) набор текста в комнате room_id на timeout_ms мс.
  void started_typing(const pcp::types::UserID& target_user,
                      const pcp::types::Requester& requester,
                      const std::string& room_id,
                      std::int64_t timeout_ms);

  // Пользователь завершил набор текста в комнате room_id.
  void stopped_typing(const pcp::types::UserID& target_user,
                      const pcp::types::Requester& requester,
                      const std::string& room_id);

  // Вызывается при выходе пользователя из комнаты (сигнал Distributor "user_left_room").
  void user_left_room(const pcp::types::UserID& user,
                      const std::string& room_id);

  // Обработка входящего EDU m.typing от удалённого сервера origin.
  void recv_edu(const std::string& origin, const pcp::Json& content);

  // Выборка обновлений потока typing для репликации в диапазоне (from_key, to_key].
  [[nodiscard]] TypingUpdatesBatch get_all_typing_updates(
      std::string_view instance_name,
      std::int64_t from_key,
      std::int64_t to_key,
      std::int64_t limit = 100) const;

  // На писателе обработка репликационных строк typing запрещена (как в upstream).
  void process_typing_replication_rows(
      std::int64_t token,
      const std::vector<pcp::replication::tcp::TypingStreamRow>& rows) override;

 protected:
  void handle_timeout_for_member(const RoomMember& member,
                                 std::int64_t now_ms) override;

 private:
  void stopped_typing_internal(const RoomMember& member);

  void push_update(const RoomMember& member,
                   bool typing,
                   std::optional<std::int64_t> expiry_ms);

  void push_update_local(const RoomMember& member,
                         bool typing,
                         std::optional<std::int64_t> expiry_ms);

  void apply_shadow_ban_delay();

  pcp::util::caches::StreamChangeCache typing_stream_change_cache_;
};

// Псевдоним с именем из верхнеуровневого API Synapse и промпта.
using TypingNotificationHandler = TypingWriterHandler;

// Реэкспорт TypingNotificationEventSource и фабрика подключения к провайдеру.
using pcp::streams::TypingNotificationEventSource;

[[nodiscard]] std::shared_ptr<TypingNotificationEventSource>
make_typing_event_source(
    std::shared_ptr<pcp::storage::main::DataStore> store,
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<FollowerTypingHandler> typing_handler);

// ============================================================================
// Часть 2: Квитанции прочтения (synapse/handlers/receipts.py)
// ============================================================================

// Инъекция зависимостей для ReceiptsHandler.
struct ReceiptsHandlerDependencies {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::Notifier> notifier;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender;
  std::shared_ptr<pcp::federation::FederationHandlerRegistry>
      federation_registry;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool;
  IsHostInRoomFn is_host_in_room_fn;
  GetEventForUserFn get_event_fn;
  std::string instance_name;
};

// Обработчик входящих клиентских и федеративных квитанций прочтения (m.read / m.read.private).
class ReceiptsHandler {
 public:
  explicit ReceiptsHandler(ReceiptsHandlerDependencies deps);
  ~ReceiptsHandler();

  ReceiptsHandler(const ReceiptsHandler&) = delete;
  ReceiptsHandler& operator=(const ReceiptsHandler&) = delete;

  // Обрабатывает входящий EDU m.receipt от удалённого сервера origin.
  void received_remote_receipt(const std::string& origin,
                               const pcp::Json& content);

  // Обрабатывает клиентскую квитанцию прочтения (PUT /rooms/{roomId}/receipt/{receiptType}/{eventId}).
  void received_client_receipt(
      const std::string& room_id,
      const std::string& receipt_type,
      const pcp::types::UserID& user_id,
      const std::string& event_id,
      const std::optional<std::string>& thread_id = std::nullopt);

  // Сохраняет пакет квитанций в БД, уведомляет Notifier (с учётом приватных квитанций
  // и комнат объявлений) и будит PusherPool для затронутых локальных пользователей.
  // Возвращает true, если хотя бы одна квитанция продвинула состояние.
  [[nodiscard]] bool handle_new_receipts(
      const std::vector<pcp::types::ReadReceipt>& receipts);

  // Проверяет, следует ли показывать квитанцию другим участникам комнаты.
  [[nodiscard]] static bool read_receipt_should_be_shared(
      std::string_view receipt_type,
      const std::string& room_id,
      const std::set<std::string>& announcement_room_ids);

  // Деактивирует колбэк федерации при остановке.
  void shutdown();

 private:
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;
  [[nodiscard]] bool check_host_in_room(const std::string& room_id,
                                        const std::string& host) const;
  [[nodiscard]] bool is_valid_receipt_type(
      std::string_view receipt_type) const noexcept;

  pcp::util::Clock& clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::shared_ptr<pcp::federation::AbstractFederationSender> federation_sender_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  IsHostInRoomFn is_host_in_room_fn_;
  GetEventForUserFn get_event_fn_;

  std::string server_name_;
  std::shared_ptr<std::atomic<bool>> alive_;
};

// Реэкспорт ReceiptEventSource и фабрика создания.
using pcp::streams::ReceiptEventSource;

[[nodiscard]] std::shared_ptr<ReceiptEventSource> make_receipt_event_source(
    std::shared_ptr<pcp::storage::main::DataStore> store);

// ============================================================================
// Часть 3: Маркер полного прочтения (synapse/handlers/read_marker.py)
// ============================================================================

struct UserRoomPairHash {
  [[nodiscard]] std::size_t operator()(
      const std::pair<std::string, std::string>& p) const noexcept {
    const std::size_t h1 = std::hash<std::string>{}(p.first);
    const std::size_t h2 = std::hash<std::string>{}(p.second);
    return h1 ^ (h2 + 0x9e3779b97f4a7c15ULL + (h1 << 6U) + (h1 >> 2U));
  }
};

// Обработчик обновления маркера полного прочтения (m.fully_read) в room account data.
// Использует AccountDataHandlerInterface для полного исключения зависимости от
// заголовка profile_account_data.hpp.
class ReadMarkerHandler {
 public:
  ReadMarkerHandler(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::replication::http::AccountDataHandlerInterface>
          account_data_handler);

  ~ReadMarkerHandler() = default;

  ReadMarkerHandler(const ReadMarkerHandler&) = delete;
  ReadMarkerHandler& operator=(const ReadMarkerHandler&) = delete;

  // Обновляет маркер m.fully_read для пары (user_id, room_id).
  // При allow_backward == false проверяет порядок событий (get_event_ordering)
  // и не откатывает маркер назад.
  void received_client_read_marker(const std::string& room_id,
                                   const std::string& user_id,
                                   const std::string& event_id,
                                   bool allow_backward = false);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::replication::http::AccountDataHandlerInterface>
      account_data_handler_;
  pcp::util::KeyedLinearizer<std::pair<std::string, std::string>,
                             UserRoomPairHash>
      read_marker_linearizer_;
};

}  // namespace pcp::handlers
