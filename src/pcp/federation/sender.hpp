#pragma once

// Исходящий отправитель федерации Matrix Synapse:
// - TransactionManager (сборка и отправка транзакций /_matrix/federation/v1/send/{txnId})
// - PerDestinationQueue и StickyEventBacklogTracker (очереди PDU/EDU, catch-up, backoff)
// - DestinationWakeupQueue и FederationSender (координация всех очередей и цикла событий)
// Перевод synapse/federation/sender/{transaction_manager.py,per_destination_queue.py,__init__.py}
// и связанных интерфейсов transport/client.py + module_api/callbacks/federation.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/config/base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/federation/federation_base.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/replication/tcp/streams.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/visibility.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <future>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::http {
class MatrixFederationHttpClient;
}  // namespace pcp::http

namespace pcp::replication::tcp {
class ExternalCache;
}  // namespace pcp::replication::tcp

namespace pcp::state {
class StateHandler;
}  // namespace pcp::state

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::federation {

// ============================================================================
// Константы и метрики Prometheus отправителя федерации
// ============================================================================

// Если интервал backoff превышает 1 час (мс), очередь переходит в режим catch-up
// и сбрасывает эфемерные EDU / очередь PDU из памяти.
inline constexpr std::int64_t CATCHUP_RETRY_INTERVAL = 60LL * 60LL * 1000LL;

// Максимальное количество состояний присутствия в одном EDU m.presence.
inline constexpr std::size_t MAX_PRESENCE_STATES_PER_EDU = 50;

// Максимальное количество PDU в одной федеративной транзакции (лимит спецификации Matrix).
inline constexpr std::size_t MAX_PDUS_PER_TRANSACTION = 50;

// Период проверки серверов, которым требуется догоняющая синхронизация (catch-up).
inline constexpr pcp::util::Duration WAKEUP_RETRY_PERIOD =
    pcp::util::Duration::from_minutes(1);

// Пауза между последовательными пробуждениями серверов в цикле catch-up.
inline constexpr pcp::util::Duration WAKEUP_INTERVAL_BETWEEN_DESTINATIONS =
    pcp::util::Duration::from_seconds(5);

// Метрики Prometheus (синглтоны Мейерса без SIOF).
[[nodiscard]] pcp::metrics::Gauge& last_pdu_ts_metric();
[[nodiscard]] pcp::metrics::Counter& sent_edus_counter();
[[nodiscard]] pcp::metrics::Counter& sent_edus_by_type();
[[nodiscard]] pcp::metrics::Counter& sent_pdus_destination_dist_count();
[[nodiscard]] pcp::metrics::Counter& sent_pdus_destination_dist_total();
[[nodiscard]] pcp::metrics::LaterGauge&
transaction_queue_pending_destinations_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& transaction_queue_pending_pdus_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& transaction_queue_pending_edus_gauge();

// ============================================================================
// Интерфейсы транспортного уровня и колбэков модулей федерации
// ============================================================================

// Способ доставки события удалённому серверу
// (перевод FederatedEventDeliveryMethod из synapse/module_api/callbacks/federation.py).
enum class FederatedEventDeliveryMethod : std::uint8_t {
  SEND,
  BACKFILL,
  GET_MISSING_EVENTS,
  EVENT,
  STATE,
  STATE_IDS,
  EVENT_AUTH,
  SEND_JOIN,
  SEND_LEAVE,
  SEND_KNOCK,
  INVITE,
  TIMESTAMP_TO_EVENT,
};

[[nodiscard]] std::string_view federated_event_delivery_method_to_string(
    FederatedEventDeliveryMethod method) noexcept;

// Интерфейс колбэков модулей, отслеживающих доставку событий по федерации
// (перевод FederationModuleApiCallbacks).
class FederationModuleCallbacksInterface {
 public:
  virtual ~FederationModuleCallbacksInterface() = default;

  [[nodiscard]] virtual bool interested_in_events_delivered_over_federation()
      const = 0;

  virtual void notify_on_event_delivered_over_federation(
      const std::string& destination,
      const std::vector<pcp::events::EventPtr>& events,
      FederatedEventDeliveryMethod method) = 0;
};

// Интерфейс клиентского транспортного уровня федерации (TransportLayerClient::send_transaction).
class FederationTransportClientInterface {
 public:
  virtual ~FederationTransportClientInterface() = default;

  // Отправляет транзакцию удалённому серверу по PUT /_matrix/federation/v1/send/{txnId},
  // вызывая json_data_callback для получения актуального тела JSON при каждой попытке.
  [[nodiscard]] virtual pcp::Json send_transaction(
      const Transaction& transaction,
      std::function<pcp::Json()> json_data_callback) = 0;

  // Сигнализирует остановку транспорта (прерывает ожидания повторов).
  virtual void shutdown() = 0;
};

// Стандартная реализация FederationTransportClientInterface поверх MatrixFederationHttpClient
// (перевод TransportLayerClient::send_transaction из synapse/federation/transport/client.py).
class HttpFederationTransportClient final
    : public FederationTransportClientInterface {
 public:
  explicit HttpFederationTransportClient(
      std::shared_ptr<pcp::http::MatrixFederationHttpClient> http_client);

  [[nodiscard]] pcp::Json send_transaction(
      const Transaction& transaction,
      std::function<pcp::Json()> json_data_callback) override;

  void shutdown() override;

 private:
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> http_client_;
};

// ============================================================================
// TransactionManager (synapse/federation/sender/transaction_manager.py)
// ============================================================================

struct TransactionManagerDependencies {
  std::string server_name = "localhost";
  std::shared_ptr<pcp::util::Clock> clock;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<FederationTransportClientInterface> transport_layer;
  // Необязательный HTTP-клиент: если transport_layer == nullptr, создаётся
  // HttpFederationTransportClient поверх http_client.
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> http_client;
  std::shared_ptr<FederationModuleCallbacksInterface> federation_callbacks;
  std::set<std::string> federation_metrics_domains;
};

// Вспомогательный класс, формирующий и отправляющий транзакции федерации;
// разделяется между всеми экземплярами PerDestinationQueue.
class TransactionManager {
 public:
  explicit TransactionManager(TransactionManagerDependencies deps);
  ~TransactionManager() = default;

  TransactionManager(const TransactionManager&) = delete;
  TransactionManager& operator=(const TransactionManager&) = delete;

  // Останавливает отправку новых транзакций и вызывает shutdown() на транспорте.
  void shutdown();

  [[nodiscard]] bool is_shutdown() const noexcept {
    return is_shutdown_.load(std::memory_order_acquire);
  }

  // Строит и отправляет новую транзакцию на сервер destination.
  // Связывает спан OpenTracing с контекстами всех EDU, фиксирует ошибки PDU в логе,
  // уведомляет модули о подтверждённых PDU и обновляет метрику last_pdu_ts_metric.
  void send_new_transaction(const std::string& destination,
                            const std::vector<pcp::events::EventPtr>& pdus,
                            std::vector<Edu> edus);

  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::util::Clock>& clock() const noexcept {
    return clock_;
  }
  [[nodiscard]] TransactionActions& transaction_actions() noexcept {
    return transaction_actions_;
  }

 private:
  std::string server_name_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  TransactionActions transaction_actions_;
  std::shared_ptr<FederationTransportClientInterface> transport_layer_;
  std::shared_ptr<FederationModuleCallbacksInterface> federation_callbacks_;
  std::set<std::string> federation_metrics_domains_;

  std::atomic<std::int64_t> next_txn_id_{0};
  std::atomic<bool> is_shutdown_{false};
};

// ============================================================================
// Структуры подготовленной транзакции и StickyEventBacklogTracker
// (synapse/federation/sender/per_destination_queue.py)
// ============================================================================

// Метаданные транзакции отправки отложенных (backlogged) sticky-событий (MSC4354).
struct StickyEventsTransactionInfo {
  pcp::types::RoomID room_id;
  pcp::replication::tcp::StickyEventStreamPosition
      max_sent_sticky_events_stream_position = 0;

  [[nodiscard]] bool operator==(const StickyEventsTransactionInfo&) const =
      default;
};

using _StickyEventsTransactionInfo = StickyEventsTransactionInfo;

// Подготовленная к отправке транзакция и метаданные продвижения потоков
// при её успешном завершении.
struct PreparedTransaction {
  std::vector<pcp::events::EventPtr> pdus;
  std::vector<Edu> edus;
  // Максимальный stream_id to-device сообщений (`device_federation_outbox`),
  // подлежащих удалению после успешной отправки.
  std::optional<std::int64_t> to_device_message_stream_id;
  // Максимальный stream_id обновлений списков устройств для mark_as_sent.
  std::optional<std::int64_t> device_list_stream_id;
  // stream_ordering последнего отправленного PDU для сохранения в таблице destinations.
  std::optional<std::int64_t> last_stream_ordering;
  // Сведения для продвижения backlog sticky-событий после отправки.
  std::optional<StickyEventsTransactionInfo> sticky_events;

  [[nodiscard]] bool has_anything_to_send() const noexcept {
    return !pdus.empty() || !edus.empty();
  }
};

using _PreparedTransaction = PreparedTransaction;

// Трекер отложенной отправки закреплённых событий (MSC4354) для одного сервера.
class StickyEventBacklogTracker {
 public:
  StickyEventBacklogTracker(
      std::string destination,
      std::string own_server_name,
      std::shared_ptr<pcp::util::Clock> clock,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::VisibilityStorage> visibility_storage,
      bool msc4354_enabled);

  // Возвращает true, если MSC4354 включён и потенциально существует backlog.
  [[nodiscard]] bool is_backlogged() const noexcept {
    return msc4354_enabled_ && backlogged_.load(std::memory_order_acquire);
  }

  // Пытается подготовить транзакцию из backlog sticky-событий одной комнаты.
  // Возвращает std::nullopt, если backlog пуст или MSC4354 отключён.
  [[nodiscard]] std::optional<PreparedTransaction> prepare_transaction();

  // Продвигает позицию backlog в БД после успешной отправки транзакции.
  void complete_transaction(const StickyEventsTransactionInfo& info);

  // Помечает возможное появление нового backlog sticky-событий для этого сервера.
  void notify_potential_new_backlog() noexcept {
    backlogged_.store(true, std::memory_order_release);
  }

 private:
  std::atomic<bool> backlogged_{true};
  std::string destination_;
  std::string own_server_name_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
  bool msc4354_enabled_ = false;
};

// ============================================================================
// PerDestinationQueue (synapse/federation/sender/per_destination_queue.py)
// ============================================================================

struct PerDestinationQueueDependencies {
  std::string destination;
  std::string server_name = "localhost";
  std::string instance_name =
      std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
  pcp::config::ShardedWorkerHandlingConfig federation_shard_config{
      {std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME)}};
  pcp::util::RetryConfig retry_config{};
  bool msc4354_enabled = false;

  std::shared_ptr<pcp::util::Clock> clock;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::state::StateHandler> state_handler;
  std::shared_ptr<TransactionManager> transaction_manager;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage;

  // Опциональные хуки RetryLimiter при восстановлении связи с удалённым сервером.
  pcp::util::RemoteServerUpCallback on_notify_remote_server_up;
  pcp::util::RemoteServerUpCallback on_replication_remote_server_up;

  // Опциональный планировщик фоновых задач. Если не задан, используется std::async
  // (при run_background_threads == true) либо синхронный запуск (при false).
  pcp::util::BackgroundRunner background_runner;
  bool run_background_threads = true;
};

// Управляет очередями отправки PDU, presence, квитанций прочтения, typing/keyed EDU,
// to-device, device-list обновлений, catch-up и sticky backlog для одного удалённого сервера.
class PerDestinationQueue {
 public:
  explicit PerDestinationQueue(PerDestinationQueueDependencies deps);
  ~PerDestinationQueue();

  PerDestinationQueue(const PerDestinationQueue&) = delete;
  PerDestinationQueue& operator=(const PerDestinationQueue&) = delete;

  [[nodiscard]] std::string to_string() const {
    return "PerDestinationQueue[" + destination_ + "]";
  }

  // Останавливает цикл передачи, закрывает TransactionManager и дожидается завершения фонового потока.
  void shutdown();

  // Дожидается завершения текущего цикла передачи (удобно для детерминированных тестов).
  void wait_for_idle();

  [[nodiscard]] const std::string& destination() const noexcept {
    return destination_;
  }
  [[nodiscard]] bool transmission_loop_running() const noexcept {
    return transmission_loop_running_.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool has_new_data_to_send() const noexcept {
    return new_data_to_send_.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool is_catching_up() const noexcept;
  [[nodiscard]] bool rrs_pending_flush() const noexcept;

  [[nodiscard]] std::size_t pending_pdu_count() const;
  [[nodiscard]] std::size_t pending_edu_count() const;

  [[nodiscard]] const std::shared_ptr<pcp::state::StateHandler>& state_handler()
      const noexcept {
    return state_handler_;
  }
  [[nodiscard]] const std::shared_ptr<
      pcp::storage::controllers::StorageControllers>&
  storage_controllers() const noexcept {
    return storage_controllers_;
  }

  // Добавляет PDU в очередь (или фиксирует stream_ordering при catch-up) и запускает цикл отправки.
  void send_pdu(const pcp::events::EventPtr& pdu);

  // Добавляет состояния присутствия в очередь (опционально запуская цикл отправки).
  void send_presence(const std::vector<pcp::api::UserPresenceState>& states,
                     bool start_loop = true);

  // Ставит квитанцию прочтения в очередь (с замещением по (room_id, receipt_type, user_id, thread_id))
  // без немедленного запуска цикла отправки.
  void queue_read_receipt(const pcp::types::ReadReceipt& receipt);

  // Ставит keyed EDU в очередь (с замещением по (edu_type, key)) и запускает цикл отправки.
  void send_keyed_edu(const Edu& edu, const EduKey& key);

  // Ставит обычный EDU в очередь и запускает цикл отправки.
  void send_edu(const Edu& edu);

  // Помечает наличие новых данных без немедленного запуска новой транзакции.
  void mark_new_data() noexcept;

  // Помечает потенциальное появление backlog sticky-событий и запускает цикл отправки.
  void notify_sticky_event_backlog();

  // Пытается запустить фоновый цикл передачи транзакций, если он ещё не активен.
  void attempt_new_transaction();

  // Внутренние методы (открыты для модульных тестов и совместимости с upstream).
  void _transaction_transmission_loop();
  void _catch_up_transmission_loop();
  [[nodiscard]] std::optional<PreparedTransaction> _prepare_transaction();
  [[nodiscard]] std::optional<PreparedTransaction>
  _prepare_main_queue_transaction();
  void _complete_transaction(const PreparedTransaction& transaction);

 private:
  // Вспомогательные методы извлечения EDU под мьютексом или из БД.
  [[nodiscard]] std::vector<Edu> get_receipt_edus_locked(std::size_t limit);
  [[nodiscard]] std::vector<Edu> pop_pending_edus_locked(std::size_t limit);
  [[nodiscard]] std::pair<std::vector<Edu>, std::int64_t>
  get_device_update_edus(std::size_t limit);
  [[nodiscard]] std::pair<std::vector<Edu>, std::int64_t>
  get_to_device_message_edus(std::size_t limit);
  void start_catching_up_locked();

  // FIFO-упорядоченные операции над очередями PDU и присутствия (аналог OrderedDict).
  void upsert_pending_pdu_locked(const pcp::events::EventPtr& pdu);
  void erase_pending_pdu_locked(const std::string& event_id);
  void clear_pending_pdus_locked();
  [[nodiscard]] std::vector<pcp::events::EventPtr> peek_pending_pdus_locked(
      std::size_t max_count) const;

  void upsert_pending_presence_locked(const pcp::api::UserPresenceState& state);
  [[nodiscard]] std::vector<pcp::api::UserPresenceState>
  pop_pending_presence_locked(std::size_t max_count);
  void clear_pending_presence_locked();

  std::string destination_;
  std::string server_name_;
  std::string instance_name_;
  pcp::config::ShardedWorkerHandlingConfig federation_shard_config_;
  pcp::util::RetryConfig retry_config_;

  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::state::StateHandler> state_handler_;
  std::shared_ptr<TransactionManager> transaction_manager_;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
  StickyEventBacklogTracker sticky_event_backlog_tracker_;

  pcp::util::RemoteServerUpCallback on_notify_remote_server_up_;
  pcp::util::RemoteServerUpCallback on_replication_remote_server_up_;
  pcp::util::BackgroundRunner background_runner_;
  bool run_background_threads_ = true;

  bool should_send_on_this_instance_ = true;
  std::atomic<bool> transmission_loop_running_{false};
  std::atomic<bool> transmission_loop_enabled_{true};
  std::atomic<bool> new_data_to_send_{false};
  std::atomic<bool> shutdown_called_{false};

  // Синхронизация состояния очередей.
  mutable std::mutex state_mutex_;

  bool sticky_backlog_turn_ = false;
  bool catching_up_ = true;
  std::int64_t catchup_last_skipped_ = 0;
  std::optional<std::int64_t> last_successful_stream_ordering_;

  // Упорядоченная очередь PDU (сохраняет порядок вставки event_id -> EventPtr).
  using PduList = std::list<std::pair<std::string, pcp::events::EventPtr>>;
  PduList pending_pdus_list_;
  std::unordered_map<std::string, PduList::iterator> pending_pdus_index_;

  // Обычные (неключевые) EDU.
  std::deque<Edu> pending_edus_;

  // Keyed EDU с замещением по паре (edu_type, key).
  std::map<std::pair<std::string, EduKey>, Edu> pending_edus_keyed_;

  // Упорядоченная очередь присутствия (сохраняет порядок вставки user_id -> UserPresenceState).
  using PresenceList =
      std::list<std::pair<std::string, pcp::api::UserPresenceState>>;
  PresenceList pending_presence_list_;
  std::unordered_map<std::string, PresenceList::iterator>
      pending_presence_index_;

  // Очередь сгруппированных EDU квитанций прочтения:
  // каждый элемент имеет вид { room_id: { receipt_type: { user_id: serialized_receipt } } }.
  std::vector<pcp::Json> pending_receipt_edus_;
  bool rrs_pending_flush_ = false;

  std::int64_t last_device_stream_id_ = 0;
  std::int64_t last_device_list_stream_id_ = 0;

  // Управление фоновым потоком цикла передачи (без удержания state_mutex_ при join).
  std::mutex loop_thread_mutex_;
  std::optional<std::future<void>> active_transmission_future_;
  std::atomic<std::thread::id> active_loop_thread_id_{std::thread::id{}};
};

// ============================================================================
// DestinationWakeupQueue и FederationSender (synapse/federation/sender/__init__.py)
// ============================================================================

class FederationSender;

// Очередь постепенного (staggered) пробуждения очередей удалённых серверов,
// предотвращающая одновременное установление сотен TLS-соединений и скачки CPU.
class DestinationWakeupQueue {
 public:
  // Максимальное целевое время (сек) между добавлением сервера в очередь и пробуждением.
  static constexpr double MAX_TIME_IN_QUEUE_S = 30.0;

  DestinationWakeupQueue(FederationSender& sender,
                         std::string server_name,
                         std::shared_ptr<pcp::util::Clock> clock,
                         double max_delay_s,
                         pcp::util::BackgroundRunner background_runner = {},
                         bool run_background_threads = true);
  ~DestinationWakeupQueue();

  DestinationWakeupQueue(const DestinationWakeupQueue&) = delete;
  DestinationWakeupQueue& operator=(const DestinationWakeupQueue&) = delete;

  // Добавляет удалённый сервер в очередь пробуждения и при необходимости запускает цикл.
  void add_to_queue(const std::string& destination);

  // Останавливает цикл пробуждения и дожидается завершения фоновой задачи.
  void shutdown();
  void wait_for_idle();

  // Внутренний обработчик очереди (аналог _DestinationWakeupQueue._handle).
  void handle();
  void _handle() { handle(); }

  [[nodiscard]] bool processing() const noexcept {
    return processing_.load(std::memory_order_acquire);
  }
  [[nodiscard]] std::size_t size() const;

 private:
  FederationSender& sender_;
  std::string server_name_;
  std::shared_ptr<pcp::util::Clock> clock_;
  double max_delay_s_ = 0.02;
  pcp::util::BackgroundRunner background_runner_;
  bool run_background_threads_ = true;

  mutable std::mutex mutex_;
  std::list<std::string> queue_list_;
  std::unordered_map<std::string, std::list<std::string>::iterator>
      queue_index_;

  std::atomic<bool> processing_{false};
  std::atomic<bool> shutdown_called_{false};

  std::mutex worker_mutex_;
  std::optional<std::future<void>> worker_future_;
  std::atomic<std::thread::id> worker_thread_id_{std::thread::id{}};
};

using _DestinationWakeupQueue = DestinationWakeupQueue;

// Зависимости FederationSender (инъекция через HomeServer или автономно в тестах).
struct FederationSenderDependencies {
  std::string server_name = "localhost";
  std::string homeserver_instance_id;
  std::string instance_name =
      std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);

  // Конфигурация (если задана, параметры федерации/шардинга/лимитов берутся из неё).
  const pcp::config::HomeServerConfig* config = nullptr;

  // Явные переопределения (используются, если config == nullptr).
  pcp::config::ShardedWorkerHandlingConfig federation_shard_config{
      {std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME)}};
  std::optional<std::set<std::string>> federation_domain_whitelist;
  std::set<std::string> federation_metrics_domains;
  pcp::util::RetryConfig retry_config{};
  bool track_presence = true;
  bool msc4354_enabled = false;
  std::int64_t federation_rr_transactions_per_room_per_second = 50;

  std::function<bool(std::string_view)> is_mine_id;
  std::function<bool(std::string_view)> is_mine_server_name;

  std::shared_ptr<pcp::util::Clock> clock;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::state::StateHandler> state_handler;
  std::shared_ptr<pcp::replication::tcp::ExternalCache> external_cache;

  // Транспортный слой и колбэки модулей (либо готовый TransactionManager).
  std::shared_ptr<TransactionManager> transaction_manager;
  std::shared_ptr<FederationTransportClientInterface> transport_layer;
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> http_client;
  std::shared_ptr<FederationModuleCallbacksInterface> federation_callbacks;

  // Опциональное переопределение VisibilityStorage (по умолчанию строится из store + controllers).
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage;

  // Хуки RetryLimiter для уведомления о возвращении удалённого сервера в сеть.
  pcp::util::RemoteServerUpCallback on_notify_remote_server_up;
  pcp::util::RemoteServerUpCallback on_replication_remote_server_up;

  // Управление фоновыми циклами и потоками (удобно настраивать в тестах).
  pcp::util::BackgroundRunner background_runner;
  bool run_background_threads = true;
  bool enable_catchup_wakeup_loop = true;
};

// Главный координатор исходящей федерации Matrix Synapse:
// управляет очередями PerDestinationQueue, циклом чтения потока новых событий,
// квитанциями прочтения (с rate-limiting через DestinationWakeupQueue),
// присутствием, EDU, сообщениями устройств и периодическим пробуждением catch-up.
class FederationSender final : public AbstractFederationSender {
 public:
  explicit FederationSender(FederationSenderDependencies deps);
  ~FederationSender() override;

  FederationSender(const FederationSender&) = delete;
  FederationSender& operator=(const FederationSender&) = delete;

  void shutdown() override;

  // Дожидается завершения активного цикла обработки событий, wakeup-очереди и очередей серверов.
  void wait_for_idle();

  void notify_new_server_joined(const std::string& server,
                                const std::string& room_id) override;

  void notify_new_events(const pcp::types::RoomStreamToken& max_token) override;

  void send_read_receipt(const pcp::types::ReadReceipt& receipt) override;

  void send_presence_to_destinations(
      const std::vector<pcp::api::UserPresenceState>& states,
      const std::vector<std::string>& destinations) override;

  void build_and_send_edu(
      const std::string& destination,
      const std::string& edu_type,
      pcp::Json content,
      const std::optional<EduKey>& key = std::nullopt) override;

  // Ставит готовый Edu в очередь соответствующего сервера (с ключом замещения или без).
  void send_edu(const Edu& edu,
                const std::optional<EduKey>& key = std::nullopt);

  void send_device_messages(const pcp::types::StrCollection& destinations,
                            bool immediate = true) override;

  void wake_destination(const std::string& destination) override;

  [[nodiscard]] std::int64_t get_current_token() const override;

  void federation_ack(const std::string& instance_name,
                      std::int64_t token) override;

  [[nodiscard]] pcp::replication::tcp::StreamUpdateResult get_replication_rows(
      const std::string& instance_name,
      std::int64_t from_token,
      std::int64_t to_token,
      std::int64_t target_row_count) override;

  // Возвращает (или создаёт) очередь PerDestinationQueue для сервера destination;
  // возвращает nullptr, если домен запрещён белым списком федерации.
  [[nodiscard]] std::shared_ptr<PerDestinationQueue> get_per_destination_queue(
      const std::string& destination);
  [[nodiscard]] std::shared_ptr<PerDestinationQueue> _get_per_destination_queue(
      const std::string& destination) {
    return get_per_destination_queue(destination);
  }

  // Внутренние циклы и методы (открыты для модульных тестов и совместимости с upstream).
  void _process_event_queue_loop();
  void _send_pdu(const pcp::events::EventPtr& pdu,
                 const std::set<std::string>& destinations);
  void _wake_destinations_needing_catchup();

  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::shared_ptr<TransactionManager>& transaction_manager()
      const noexcept {
    return transaction_manager_;
  }

 private:
  [[nodiscard]] bool is_domain_allowed(std::string_view domain) const;

  void handle_event_for_federation(
      const pcp::events::EventPtr& event,
      const std::unordered_map<std::string, std::optional<std::int64_t>>&
          event_to_received_ts);

  std::string server_name_;
  std::string homeserver_instance_id_;
  std::string instance_name_;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::config::ShardedWorkerHandlingConfig federation_shard_config_;
  std::optional<std::set<std::string>> federation_domain_whitelist_;
  pcp::util::RetryConfig retry_config_;
  bool track_presence_ = true;
  bool msc4354_enabled_ = false;

  std::function<bool(std::string_view)> is_mine_id_;
  std::function<bool(std::string_view)> is_mine_server_name_;

  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::state::StateHandler> state_;
  std::shared_ptr<pcp::replication::tcp::ExternalCache> external_cache_;
  std::shared_ptr<pcp::VisibilityStorage> visibility_storage_;
  std::shared_ptr<TransactionManager> transaction_manager_;

  pcp::util::RemoteServerUpCallback on_notify_remote_server_up_;
  pcp::util::RemoteServerUpCallback on_replication_remote_server_up_;
  pcp::util::BackgroundRunner background_runner_;
  bool run_background_threads_ = true;

  mutable std::mutex queues_mutex_;
  std::unordered_map<std::string, std::shared_ptr<PerDestinationQueue>>
      per_destination_queues_;

  std::unique_ptr<DestinationWakeupQueue> destination_wakeup_queue_;

  std::atomic<bool> is_processing_{false};
  std::atomic<std::int64_t> last_poked_id_{-1};
  std::atomic<bool> is_shutdown_{false};

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> catchup_wakeup_loop_;

  std::mutex event_loop_mutex_;
  std::optional<std::future<void>> event_loop_future_;
  std::atomic<std::thread::id> event_loop_thread_id_{std::thread::id{}};
};

}  // namespace pcp::federation
