#pragma once

// Обработчики данных и команд TCP/Redis-репликации, серверная фабрика и стример,
// клиентский коннектор и полноценный клиент/Pub-Sub поверх протокола Redis RESP.
// Перевод synapse/replication/tcp/{client.py,handler.py,resource.py,redis.py}
// из Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/config/cache_redis.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/context_factory.hpp"
#include "pcp/http/client.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/replication/tcp/protocol.hpp"
#include "pcp/replication/tcp/streams.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/task_scheduler.hpp"

#include <sys/types.h>

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::storage::controllers {
class StateStorageController;
}  // namespace pcp::storage::controllers

namespace pcp::replication::tcp {

// ============================================================================
// Константы и вспомогательные функции группировки пакетов
// ============================================================================

// Таймаут ожидания достижения потоком заданной позиции (client.py).
inline constexpr double WAIT_FOR_REPLICATION_TIMEOUT_SECONDS = 5.0;

// Группирует последовательные обновления с одинаковым токеном
// (перевод _batch_updates из synapse/replication/tcp/handler.py):
// [(1, a), (1, b), (2, c)] -> [(1, [a, b]), (2, [c])].
template <typename TokenT, typename RowT>
[[nodiscard]] std::vector<std::pair<TokenT, std::vector<RowT>>>
batch_updates_by_token(const std::vector<std::pair<TokenT, RowT>>& updates) {
  std::vector<std::pair<TokenT, std::vector<RowT>>> result;
  if (updates.empty()) {
    return result;
  }
  TokenT current_token = updates.front().first;
  std::vector<RowT> current_batch;
  current_batch.push_back(updates.front().second);

  for (std::size_t i = 1; i < updates.size(); ++i) {
    if (updates[i].first != current_token) {
      result.emplace_back(current_token, std::move(current_batch));
      current_token = updates[i].first;
      current_batch.clear();
    }
    current_batch.push_back(updates[i].second);
  }
  result.emplace_back(current_token, std::move(current_batch));
  return result;
}

// Заменяет токены всех строк, за которыми следует строка с тем же токеном,
// на std::nullopt ("batch") для потоковой отправки RDATA
// (перевод _batch_updates из synapse/replication/tcp/resource.py):
// [(1, a), (1, b), (2, c)] -> [(nullopt, a), (1, b), (2, c)].
[[nodiscard]] std::vector<std::pair<std::optional<Token>, StreamRow>>
batch_updates_for_wire(const std::vector<StreamUpdate>& updates);

// ============================================================================
// Интерфейсы и хуки интеграции с верхними слоями HomeServer
// (Notifier, Presence, Typing, FederationSender, PusherPool, ServerNotices)
// ============================================================================

struct ReplicationNotifierHooks {
  // Универсальное уведомление о новом событии потока (целочисленный токен).
  std::function<void(pcp::types::StreamKeyType key,
                     Token token,
                     const std::vector<std::string>& users,
                     const std::vector<std::string>& rooms)>
      on_new_event;

  // Уведомление для многописательских потоков (RECEIPT, STICKY_EVENTS).
  std::function<void(pcp::types::StreamKeyType key,
                     const pcp::types::MultiWriterStreamToken& token,
                     const std::vector<std::string>& users,
                     const std::vector<std::string>& rooms)>
      on_new_event_multi_writer;

  // Уведомление о новом событии комнаты из потока events.
  std::function<void(const pcp::types::PersistedEventPosition& event_pos,
                     const std::vector<pcp::types::UserID>& extra_users,
                     const std::string& room_id,
                     const std::string& event_type,
                     const std::optional<std::string>& state_key,
                     const std::optional<std::string>& membership,
                     const std::string& event_id,
                     const pcp::types::RoomStreamToken& max_token)>
      notify_new_room_event;

  // Уведомление о входе пользователя в комнату (межворкерный rate-limit).
  std::function<void(const std::string& event_id, const std::string& room_id)>
      notify_user_joined_room;

  // Уведомление о снятии partial state с комнаты.
  std::function<void(const std::string& room_id, Token token)>
      on_un_partial_stated_room;

  // Пробуждение подписчиков репликации (notifier.notify_replication()).
  std::function<void()> notify_replication;

  // Регистрация колбэков репликации и освобождения распределённых блокировок.
  std::function<void(std::function<void()>)> add_replication_callback;
  std::function<void(
      std::function<void(const std::string& instance_name,
                         const std::string& lock_name,
                         const std::string& lock_key)>)>
      add_lock_released_callback;

  // Уведомления команд REMOTE_SERVER_UP, NEW_SERVER_JOINED, LOCK_RELEASED.
  std::function<void(const std::string& server)> notify_remote_server_up;
  std::function<void(const std::string& server, const std::string& room_id)>
      notify_new_server_joined;
  std::function<void(const std::string& instance_name,
                     const std::string& lock_name,
                     const std::string& lock_key)>
      notify_lock_released;
};

struct PresenceReplicationHooks {
  std::function<void(std::string_view stream_name,
                     std::string_view instance_name,
                     Token token,
                     const std::vector<ParsedStreamRow>& rows)>
      process_replication_rows;

  std::function<void(const std::string& instance_id,
                     const std::string& user_id,
                     const std::optional<std::string>& device_id,
                     bool is_syncing,
                     std::int64_t last_sync_ms)>
      update_external_syncs_row;

  std::function<void(const std::string& instance_id)>
      update_external_syncs_clear;

  std::function<std::vector<
      std::pair<std::string, std::optional<std::string>>>()>
      get_currently_syncing_users_for_replication;
};

struct TypingReplicationHooks {
  std::function<void(Token token, const std::vector<TypingStreamRow>& rows)>
      process_replication_rows;
};

struct PusherPoolReplicationHooks {
  std::function<void(const std::set<std::string>& user_ids)> on_new_receipts;
  std::function<void(const std::string& user_id,
                     const std::string& app_id,
                     const std::string& pushkey)>
      stop_pusher;
  std::function<void(const std::string& app_id,
                     const std::string& pushkey,
                     const std::string& user_id)>
      process_pusher_change_by_id;
};

struct FederationSenderReplicationHooks {
  std::function<void(const std::vector<FederationStreamRow>& rows)>
      process_rows_for_federation;
  std::function<void(const std::set<std::string>& hosts, bool immediate)>
      send_device_messages;
  std::function<void(const pcp::types::ReadReceipt& receipt)> send_read_receipt;
  std::function<void(const std::string& instance_name, Token token)>
      federation_ack;
};

struct ServerNoticesReplicationHooks {
  std::function<void(const std::string& user_id)> on_user_ip;
};

// Полный набор зависимостей подсистемы TCP/Redis-репликации.
struct ReplicationRuntime {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StateStorageController>
      state_storage_controller;
  std::shared_ptr<pcp::util::TaskScheduler> task_scheduler;
  std::shared_ptr<pcp::http::ReplicationClient> http_client;
  std::shared_ptr<IRedisConnection> outbound_redis_connection;

  std::string instance_id;
  StreamRuntime stream_runtime;

  ReplicationNotifierHooks notifier;
  PresenceReplicationHooks presence;
  TypingReplicationHooks typing;
  PusherPoolReplicationHooks pusher_pool;
  FederationSenderReplicationHooks federation_sender;
  ServerNoticesReplicationHooks server_notices;
  BackgroundProcessRunner bg_runner;

  // Предикат принадлежности MXID локальному серверу (по умолчанию по домену config).
  std::function<bool(std::string_view user_id)> is_mine_id;

  [[nodiscard]] std::string server_name() const;
  [[nodiscard]] std::string instance_name() const;
  [[nodiscard]] bool is_main_process() const noexcept;
  [[nodiscard]] bool should_send_federation() const noexcept;
  [[nodiscard]] bool check_is_mine_id(std::string_view user_id) const;
};

// ============================================================================
// Метрики Prometheus (handler.py, resource.py)
// ============================================================================

[[nodiscard]] pcp::metrics::Counter& inbound_rdata_count();
[[nodiscard]] pcp::metrics::Counter& user_sync_counter();
[[nodiscard]] pcp::metrics::Counter& federation_ack_counter();
[[nodiscard]] pcp::metrics::Counter& remove_pusher_counter();
[[nodiscard]] pcp::metrics::Counter& user_ip_cache_counter();
[[nodiscard]] pcp::metrics::LaterGauge& tcp_resource_total_connections_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& tcp_command_queue_gauge();
[[nodiscard]] pcp::metrics::Counter& stream_updates_counter();

// ============================================================================
// FederationSenderHandler и ReplicationDataHandler (client.py)
// ============================================================================

class ReplicationCommandHandler;

// Обработчик исходящего федеративного потока на воркере-отправителе федерации.
class FederationSenderHandler {
 public:
  FederationSenderHandler(
      const ReplicationRuntime& runtime,
      std::function<void(Token)> send_federation_ack_fn = {});

  void process_replication_rows(std::string_view stream_name,
                                Token token,
                                const std::vector<ParsedStreamRow>& rows);

  void on_new_receipts(const std::vector<ReceiptsStreamRow>& rows);

  // Сохраняет позицию в federation_stream_position и отправляет FEDERATION_ACK.
  void update_token(Token token);

  void set_send_federation_ack_callback(std::function<void(Token)> fn) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    send_federation_ack_fn_ = std::move(fn);
  }

  [[nodiscard]] std::optional<Token> federation_position() const noexcept;

 private:
  void save_and_send_ack();

  std::string server_name_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::function<bool(std::string_view)> is_mine_id_;
  FederationSenderReplicationHooks federation_hooks_;
  BackgroundProcessRunner bg_runner_;

  mutable std::mutex state_mutex_;
  std::optional<Token> federation_position_;
  std::function<void(Token)> send_federation_ack_fn_;

  pcp::util::KeyedLinearizer<std::string> fed_position_linearizer_;
};

// Обработчик входящих данных потоков репликации (RDATA / POSITION).
class ReplicationDataHandler {
 public:
  ReplicationDataHandler(
      const ReplicationRuntime& runtime,
      std::map<std::string, std::shared_ptr<Stream>> streams = {});

  virtual ~ReplicationDataHandler() = default;

  // Привязывает набор потоков (для wait_for_stream_position).
  void set_streams(std::map<std::string, std::shared_ptr<Stream>> streams);

  // Устанавливает обратный вызов FEDERATION_ACK для внутреннего FederationSenderHandler.
  void set_send_federation_ack_callback(std::function<void(Token)> fn);

  // Обрабатывает пакет разобранных строк потока репликации с токеном token.
  virtual void on_rdata(const std::string& stream_name,
                        const std::string& instance_name,
                        Token token,
                        const std::vector<ParsedStreamRow>& rows);

  // Обрабатывает продвижение позиции потока без строк данных.
  virtual void on_position(const std::string& stream_name,
                           const std::string& instance_name,
                           Token token);

  // Ожидает получения обновлений потока от instance_name до position включительно
  // (с таймаутом WAIT_FOR_REPLICATION_TIMEOUT_SECONDS = 5с).
  void wait_for_stream_position(const std::string& instance_name,
                                const std::string& stream_name,
                                Token position);

  void stop_pusher(const std::string& user_id,
                   const std::string& app_id,
                   const std::string& pushkey);

  void process_pusher_change(const std::string& user_id,
                             const std::string& app_id,
                             const std::string& pushkey);

  [[nodiscard]] FederationSenderHandler* send_handler() noexcept {
    return send_handler_.get();
  }

 private:
  struct StreamWaiter {
    Token position = 0;
    pcp::util::Deferred<void> deferred;
  };

  void notify_waiters(const std::string& stream_name,
                      const std::string& instance_name,
                      Token token);

  std::string server_name_;
  std::string instance_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StateStorageController>
      state_storage_controller_;
  bool notify_pushers_ = false;

  ReplicationNotifierHooks notifier_hooks_;
  PresenceReplicationHooks presence_hooks_;
  TypingReplicationHooks typing_hooks_;
  PusherPoolReplicationHooks pusher_pool_hooks_;

  std::unique_ptr<FederationSenderHandler> send_handler_;

  mutable std::mutex streams_mutex_;
  std::map<std::string, std::shared_ptr<Stream>> streams_;

  mutable std::mutex waiters_mutex_;
  std::map<std::pair<std::string, std::string>, std::vector<StreamWaiter>>
      streams_to_waiters_;
};

// ============================================================================
// Протокол Redis RESP2/RESP3 и клиентское подключение (redis.py)
// ============================================================================

class RedisProtocolError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

class RedisConnectionError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Значение протокола Redis Serialization Protocol (RESP2/RESP3).
struct RespValue {
  enum class Type : std::uint8_t {
    Null,
    SimpleString,
    Error,
    Integer,
    BulkString,
    Array,
    Boolean,
    Double,
  };

  Type type = Type::Null;
  std::string str_val;
  std::int64_t int_val = 0;
  double double_val = 0.0;
  bool bool_val = false;
  std::vector<RespValue> array_val;

  [[nodiscard]] static RespValue make_null() noexcept {
    return RespValue{Type::Null, {}, 0, 0.0, false, {}};
  }
  [[nodiscard]] static RespValue make_simple_string(std::string s) {
    return RespValue{Type::SimpleString, std::move(s), 0, 0.0, false, {}};
  }
  [[nodiscard]] static RespValue make_error(std::string s) {
    return RespValue{Type::Error, std::move(s), 0, 0.0, false, {}};
  }
  [[nodiscard]] static RespValue make_integer(std::int64_t v) noexcept {
    return RespValue{Type::Integer, {}, v, 0.0, false, {}};
  }
  [[nodiscard]] static RespValue make_bulk_string(std::string s) {
    return RespValue{Type::BulkString, std::move(s), 0, 0.0, false, {}};
  }
  [[nodiscard]] static RespValue make_array(std::vector<RespValue> elems) {
    return RespValue{Type::Array, {}, 0, 0.0, false, std::move(elems)};
  }
  [[nodiscard]] static RespValue make_boolean(bool b) noexcept {
    return RespValue{Type::Boolean, {}, 0, 0.0, b, {}};
  }
  [[nodiscard]] static RespValue make_double(double d) noexcept {
    return RespValue{Type::Double, {}, 0, d, false, {}};
  }

  [[nodiscard]] bool is_null() const noexcept { return type == Type::Null; }
  [[nodiscard]] bool is_error() const noexcept { return type == Type::Error; }
  [[nodiscard]] bool is_array() const noexcept { return type == Type::Array; }
  [[nodiscard]] bool is_string() const noexcept {
    return type == Type::SimpleString || type == Type::BulkString;
  }
  [[nodiscard]] bool is_integer() const noexcept {
    return type == Type::Integer;
  }

  [[nodiscard]] std::string as_string() const;
  [[nodiscard]] std::int64_t as_int() const;
};

// Кодирует команду Redis (массив аргументов) в бинарно-безопасный формат RESP2.
[[nodiscard]] std::string encode_resp_command(
    const std::vector<std::string>& args);

// Потоковый инкрементальный парсер ответов RESP2/RESP3.
class RespParser {
 public:
  void feed(std::string_view data);
  [[nodiscard]] std::optional<RespValue> try_parse_one();
  void clear() noexcept {
    buffer_.clear();
    offset_ = 0;
  }
  [[nodiscard]] std::size_t buffered_bytes() const noexcept {
    return buffer_.size() - offset_;
  }

 private:
  struct ParseResult {
    bool complete = false;
    RespValue value;
    std::size_t next_pos = 0;
  };

  ParseResult parse_at(std::size_t pos) const;
  std::optional<std::size_t> find_crlf(std::size_t pos) const noexcept;

  std::string buffer_;
  std::size_t offset_ = 0;
};

// Описание адреса подключения к Redis (TCP, TLS или UNIX-сокет).
struct RedisEndpoint {
  std::string host = "localhost";
  int port = 6379;
  std::optional<std::string> unix_path;
  bool use_tls = false;
  std::optional<pcp::config::RedisConfig> tls_config;
  std::optional<int> dbid;
  std::optional<std::string> username;
  std::optional<std::string> password;
  int connect_timeout_sec = 30;
  int reply_timeout_sec = 30;

  [[nodiscard]] static RedisEndpoint from_redis_config(
      const pcp::config::RedisConfig& cfg);
};

// Форматирует адрес Redis-сервера для логов (перевод format_address из redis.py).
[[nodiscard]] std::string format_address(const RedisEndpoint& address);

// Низкоуровневый блокирующе-таймаутный POSIX/OpenSSL сокет для Redis RESP.
class RedisSocket {
 public:
  RedisSocket() = default;
  ~RedisSocket();

  RedisSocket(const RedisSocket&) = delete;
  RedisSocket& operator=(const RedisSocket&) = delete;

  void connect(const RedisEndpoint& endpoint);
  void close() noexcept;
  [[nodiscard]] bool is_open() const noexcept;
  [[nodiscard]] int fd() const noexcept;

  void send_all(std::string_view data, int timeout_ms);
  // Возвращает >0 байт при успехе, 0 при EOF, -1 при таймауте ожидания.
  [[nodiscard]] ssize_t recv_some(char* buf,
                                  std::size_t max_len,
                                  int timeout_ms);

 private:
  mutable std::mutex mutex_;
  int fd_ = -1;
  pcp::crypto::SslUniquePtr ssl_;
};

// Потокобезопасный клиент Redis RESP (перевод ConnectionHandler / UnixConnectionHandler).
// Реализует IRedisConnection для ExternalCache и исходящего PUBLISH.
class RedisConnectionHandler : public IRedisConnection {
 public:
  explicit RedisConnectionHandler(RedisEndpoint endpoint,
                                  bool is_lazy = false,
                                  bool reconnect = true);
  ~RedisConnectionHandler() override;

  RedisConnectionHandler(const RedisConnectionHandler&) = delete;
  RedisConnectionHandler& operator=(const RedisConnectionHandler&) = delete;

  void connect();
  void disconnect() noexcept;

  // Выполняет произвольную команду Redis RESP с авто-переподключением.
  [[nodiscard]] RespValue execute_command(const std::vector<std::string>& args);

  // Отправляет PING и возвращает ответ (обычно "PONG").
  [[nodiscard]] std::string ping();

  // Реализация IRedisConnection.
  [[nodiscard]] std::optional<std::string> get(const std::string& key) override;
  void set(const std::string& key,
           const std::string& value,
           std::optional<std::int64_t> pexpire_ms = std::nullopt) override;
  std::int64_t publish(const std::string& channel,
                       const std::string& message) override;
  [[nodiscard]] bool is_connected() const noexcept override;

  [[nodiscard]] const RedisEndpoint& endpoint() const noexcept {
    return endpoint_;
  }
  [[nodiscard]] bool is_lazy() const noexcept { return is_lazy_; }
  void set_reconnect(bool enabled) noexcept {
    reconnect_.store(enabled, std::memory_order_release);
  }

 private:
  void ensure_connected_locked();
  RespValue send_and_read_locked(const std::vector<std::string>& args);
  void authenticate_and_select_locked();

  RedisEndpoint endpoint_;
  bool is_lazy_ = false;
  std::atomic<bool> reconnect_{true};
  std::atomic<bool> connected_{false};

  mutable std::mutex io_mutex_;
  RedisSocket socket_;
  RespParser parser_;
};

// Подписчик Redis Pub/Sub, реализующий IReplicationConnection (перевод RedisSubscriber).
class RedisSubscriber final
    : public IReplicationConnection,
      public std::enable_shared_from_this<RedisSubscriber> {
 public:
  RedisSubscriber(std::string server_name,
                  RedisEndpoint endpoint,
                  IReplicationCommandReceiver* command_handler,
                  std::shared_ptr<IRedisConnection> outbound_redis_connection,
                  std::string stream_prefix,
                  std::vector<std::string> channel_names,
                  BackgroundProcessRunner bg_runner = {},
                  std::function<void()> on_connected_cb = {},
                  double max_reconnect_delay_sec = 5.0);

  ~RedisSubscriber() override;

  RedisSubscriber(const RedisSubscriber&) = delete;
  RedisSubscriber& operator=(const RedisSubscriber&) = delete;

  // Запускает фоновый поток подключения, SUBSCRIBE и чтения входящих сообщений.
  void start();

  // Останавливает цикл подписки и закрывает сокет.
  void stop();

  // Сбрасывает задержку экспоненциального переподключения (resetDelay).
  void reset_delay() noexcept;

  // Отправка исходящей команды репликации через outbound_redis_connection->publish().
  void send_command(const std::shared_ptr<Command>& cmd) override;

  // Обрабатывает одно входящее сообщение из Redis Pub/Sub (доступно напрямую для тестов).
  void message_received(std::string_view pattern,
                        std::string_view channel,
                        std::string_view message);

  [[nodiscard]] std::string id() const override;
  [[nodiscard]] std::string connection_name() const override { return "redis"; }
  [[nodiscard]] bool is_subscribed() const noexcept {
    return subscribed_.load(std::memory_order_acquire);
  }
  [[nodiscard]] bool is_running() const noexcept {
    return running_.load(std::memory_order_acquire);
  }

 private:
  void run_loop();
  void parse_and_dispatch_message(std::string_view message);
  void handle_command(const std::shared_ptr<Command>& cmd);
  void publish_command_sync(const std::shared_ptr<Command>& cmd);
  void ensure_bg_context();
  void finish_bg_context();

  std::string server_name_;
  RedisEndpoint endpoint_;
  IReplicationCommandReceiver* command_handler_ = nullptr;
  std::shared_ptr<IRedisConnection> outbound_redis_connection_;
  std::string stream_prefix_;
  std::vector<std::string> channel_names_;
  BackgroundProcessRunner bg_runner_;
  std::function<void()> on_connected_cb_;
  double max_reconnect_delay_sec_ = 5.0;

  std::atomic<bool> running_{false};
  std::atomic<bool> subscribed_{false};
  std::atomic<bool> continue_trying_{true};
  std::atomic<double> current_delay_sec_{1.0};

  mutable std::mutex wake_mutex_;
  std::condition_variable wake_cv_;
  RedisSocket socket_;
  std::thread reader_thread_;

  mutable std::mutex bg_ctx_mutex_;
  std::shared_ptr<pcp::metrics::BackgroundProcessContext> bg_process_ctx_;
};

// Базовая переподключаемая фабрика Redis с периодическим 30с PING (SynapseRedisFactory).
class SynapseRedisFactory {
 public:
  SynapseRedisFactory(std::string server_name,
                      pcp::util::Clock& clock,
                      RedisEndpoint endpoint,
                      std::string uuid,
                      std::size_t pool_size = 1,
                      bool is_lazy = false,
                      bool reconnect = true);

  virtual ~SynapseRedisFactory();

  SynapseRedisFactory(const SynapseRedisFactory&) = delete;
  SynapseRedisFactory& operator=(const SynapseRedisFactory&) = delete;

  // Запускает соединения и периодический PING каждые 30 секунд.
  virtual void start();
  virtual void stop();
  virtual void reset_delay() noexcept;

  [[nodiscard]] std::shared_ptr<RedisConnectionHandler> handler() const;
  [[nodiscard]] const std::string& uuid() const noexcept { return uuid_; }
  [[nodiscard]] const RedisEndpoint& endpoint() const noexcept {
    return endpoint_;
  }
  [[nodiscard]] bool continue_trying() const noexcept {
    return continue_trying_.load(std::memory_order_acquire);
  }
  void set_continue_trying(bool enabled) noexcept {
    continue_trying_.store(enabled, std::memory_order_release);
  }

 protected:
  void send_ping_to_pool();
  void started_connecting() const;
  void client_connection_failed(std::string_view reason) const;
  void client_connection_lost(std::string_view reason) const;

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  RedisEndpoint endpoint_;
  std::string uuid_;
  std::size_t pool_size_ = 1;
  bool is_lazy_ = false;
  std::atomic<bool> continue_trying_{true};

  mutable std::mutex pool_mutex_;
  std::vector<std::shared_ptr<RedisConnectionHandler>> pool_;
  std::shared_ptr<pcp::util::LoopingCall> ping_loop_;
};

// Фабрика подключения Redis Pub/Sub для репликации
// (перевод RedisDirectTcpReplicationClientFactory из redis.py).
class RedisDirectTcpReplicationClientFactory final
    : public SynapseRedisFactory {
 public:
  static constexpr double MAX_DELAY_SEC = 5.0;

  RedisDirectTcpReplicationClientFactory(
      const ReplicationRuntime& runtime,
      IReplicationCommandReceiver* command_handler,
      std::shared_ptr<IRedisConnection> outbound_redis_connection,
      std::vector<std::string> channel_names);

  ~RedisDirectTcpReplicationClientFactory() override;

  void start() override;
  void stop() override;
  void reset_delay() noexcept override;

  [[nodiscard]] std::shared_ptr<RedisSubscriber> subscriber() const noexcept {
    return subscriber_;
  }

 private:
  std::shared_ptr<RedisSubscriber> subscriber_;
};

// Псевдоним RedisDirectTcpReplication для прямого соответствия имени в спецификации.
using RedisDirectTcpReplication = RedisDirectTcpReplicationClientFactory;

// Создаёт ленивое TCP/TLS-соединение к Redis (перевод lazyConnection из redis.py).
[[nodiscard]] std::shared_ptr<RedisConnectionHandler> lazy_connection(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::string host = "localhost",
    int port = 6379,
    std::optional<int> dbid = std::nullopt,
    bool reconnect = true,
    std::optional<std::string> username = std::nullopt,
    std::optional<std::string> password = std::nullopt,
    int reply_timeout_sec = 30);

// Создаёт ленивое UNIX-сокет соединение к Redis (перевод lazyUnixConnection из redis.py).
[[nodiscard]] std::shared_ptr<RedisConnectionHandler> lazy_unix_connection(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::string path = "/tmp/redis.sock",
    std::optional<int> dbid = std::nullopt,
    bool reconnect = true,
    std::optional<std::string> username = std::nullopt,
    std::optional<std::string> password = std::nullopt,
    int reply_timeout_sec = 30);

// ============================================================================
// ReplicationCommandHandler (synapse/replication/tcp/handler.py)
// ============================================================================

class ReplicationStreamer;

class ReplicationCommandHandler : public IReplicationCommandReceiver {
 public:
  ReplicationCommandHandler(
      ReplicationRuntime runtime,
      std::shared_ptr<ReplicationDataHandler> data_handler = nullptr);

  ~ReplicationCommandHandler() override;

  ReplicationCommandHandler(const ReplicationCommandHandler&) = delete;
  ReplicationCommandHandler& operator=(const ReplicationCommandHandler&) = delete;

  // Регистрирует дополнительный суффикс Redis-канала до старта репликации.
  // Бросает std::runtime_error, если репликация уже запущена.
  void subscribe_to_channel(const std::string& channel_name);

  // Запускает репликацию поверх Redis (создаёт стример, outbound и subscriber).
  void start_replication();

  // Останавливает фоновые очереди потоков, стример и Redis-подписчик.
  void shutdown();

  // Возвращает карту всех потоков и список потоков, источником которых является данный инстанс.
  [[nodiscard]] const std::map<std::string, std::shared_ptr<Stream>>&
  get_streams() const noexcept {
    return streams_;
  }
  [[nodiscard]] const std::vector<std::shared_ptr<Stream>>&
  get_streams_to_replicate() const noexcept {
    return streams_to_replicate_;
  }

  [[nodiscard]] const std::shared_ptr<ReplicationDataHandler>&
  replication_data_handler() const noexcept {
    return replication_data_handler_;
  }

  [[nodiscard]] std::shared_ptr<ReplicationStreamer>
  get_or_create_replication_streamer();

  // --- Реализация IReplicationCommandReceiver ---

  void new_connection(
      const std::shared_ptr<IReplicationConnection>& conn) override;
  void lost_connection(
      const std::shared_ptr<IReplicationConnection>& conn) override;
  void dispatch_command(const std::shared_ptr<IReplicationConnection>& conn,
                        const std::shared_ptr<Command>& cmd) override;

  // --- Обработчики всех команд репликации (handler.py) ---

  void on_REPLICATE(const std::shared_ptr<IReplicationConnection>& conn,
                    const ReplicateCommand& cmd);
  void on_USER_SYNC(const std::shared_ptr<IReplicationConnection>& conn,
                    const UserSyncCommand& cmd);
  void on_CLEAR_USER_SYNC(const std::shared_ptr<IReplicationConnection>& conn,
                          const ClearUserSyncsCommand& cmd);
  void on_FEDERATION_ACK(const std::shared_ptr<IReplicationConnection>& conn,
                         const FederationAckCommand& cmd);
  void on_USER_IP(const std::shared_ptr<IReplicationConnection>& conn,
                  const UserIpCommand& cmd);
  void on_RDATA(const std::shared_ptr<IReplicationConnection>& conn,
                const std::shared_ptr<RdataCommand>& cmd);
  void on_POSITION(const std::shared_ptr<IReplicationConnection>& conn,
                   const std::shared_ptr<PositionCommand>& cmd);
  void on_REMOTE_SERVER_UP(const std::shared_ptr<IReplicationConnection>& conn,
                           const RemoteServerUpCommand& cmd);
  void on_NEW_SERVER_JOINED(const std::shared_ptr<IReplicationConnection>& conn,
                            const NewServerJoinedCommand& cmd);
  void on_LOCK_RELEASED(const std::shared_ptr<IReplicationConnection>& conn,
                        const LockReleasedCommand& cmd);
  void on_NEW_ACTIVE_TASK(const std::shared_ptr<IReplicationConnection>& conn,
                          const NewActiveTaskCommand& cmd);
  void on_CANCEL_TASK(const std::shared_ptr<IReplicationConnection>& conn,
                      const CancelTaskCommand& cmd);
  void on_REMOVE_PUSHER(const std::shared_ptr<IReplicationConnection>& conn,
                        const RemovePusherCommand& cmd);
  void on_INVALIDATE_CACHE(const std::shared_ptr<IReplicationConnection>& conn,
                           const InvalidateCacheCommand& cmd);
  void on_SYNC(const std::shared_ptr<IReplicationConnection>& conn,
               const SyncCommand& cmd);

  // Передаёт разобранный пакет строк в ReplicationDataHandler.
  void on_rdata(const std::string& stream_name,
                const std::string& instance_name,
                Token token,
                const std::vector<ParsedStreamRow>& rows);

  // Координация анонса POSITION со стримером ReplicationStreamer.
  void send_positions_to_connection();
  [[nodiscard]] bool should_announce_positions() const noexcept {
    return should_announce_positions_.load(std::memory_order_acquire);
  }
  void will_announce_positions() noexcept {
    should_announce_positions_.store(false, std::memory_order_release);
  }

  // Проверяет, подключён ли поток stream_name на соединении conn.
  [[nodiscard]] bool is_stream_connected(
      const std::shared_ptr<IReplicationConnection>& conn,
      const std::string& stream_name) const;

  // Есть ли хотя бы одно активное соединение репликации.
  [[nodiscard]] bool connected() const;

  // --- Исходящая отправка команд (handler.py) ---

  void send_command(const std::shared_ptr<Command>& cmd);
  void send_federation_ack(Token token);
  void send_user_sync(const std::string& instance_id,
                      const std::string& user_id,
                      const std::optional<std::string>& device_id,
                      bool is_syncing,
                      std::int64_t last_sync_ms);
  void send_clear_user_syncs(const std::string& instance_id);
  void send_user_ip(const std::string& user_id,
                    const std::string& access_token,
                    const std::string& ip,
                    const std::string& user_agent,
                    const std::optional<std::string>& device_id,
                    std::int64_t last_seen);
  void send_remote_server_up(const std::string& server);
  void send_new_server_joined(const std::string& server,
                              const std::string& room_id);
  void stream_update(const std::string& stream_name,
                     std::optional<Token> token,
                     const StreamRow& data);
  void on_lock_released(const std::string& instance_name,
                        const std::string& lock_name,
                        const std::string& lock_key);
  void send_new_active_task(const std::string& task_id);
  void send_cancel_task(const std::string& task_id);

  // Дожидается опустошения всех очередей обработки потоков (удобно в тестах и shutdown).
  void flush_stream_queues();

  [[nodiscard]] const ReplicationRuntime& runtime() const noexcept {
    return runtime_;
  }
  [[nodiscard]] const std::vector<std::string>& subscribed_channels()
      const noexcept {
    return channels_to_subscribe_to_;
  }

 private:
  struct StreamQueueItem {
    std::shared_ptr<Command> cmd;
    std::shared_ptr<IReplicationConnection> conn;
  };

  void add_command_to_stream_queue(
      const std::shared_ptr<IReplicationConnection>& conn,
      const std::shared_ptr<Command>& cmd,
      const std::string& stream_name);
  void unsafe_process_item(StreamQueueItem item);
  void process_rdata(const std::string& stream_name,
                     const std::shared_ptr<IReplicationConnection>& conn,
                     const RdataCommand& cmd);
  void process_position(const std::string& stream_name,
                        const std::shared_ptr<IReplicationConnection>& conn,
                        const PositionCommand& cmd);
  void handle_user_ip(const UserIpCommand& cmd);
  void run_background(const std::string& desc, std::function<void()> fn);

  ReplicationRuntime runtime_;
  std::string server_name_;
  std::string instance_id_;
  std::string instance_name_;
  bool is_master_ = true;
  bool is_presence_writer_ = true;
  bool should_insert_client_ips_ = true;

  std::shared_ptr<ReplicationDataHandler> replication_data_handler_;
  std::map<std::string, std::shared_ptr<Stream>> streams_;
  std::vector<std::shared_ptr<Stream>> streams_to_replicate_;
  std::vector<std::string> channels_to_subscribe_to_;

  // Очереди последовательной обработки RDATA/POSITION по каждому потоку.
  std::map<std::string, std::unique_ptr<pcp::util::BackgroundQueue<StreamQueueItem>>>
      command_queues_by_stream_;

  // Накопленные батчи RDATA (token == nullopt) по имени потока.
  mutable std::mutex batch_mutex_;
  std::map<std::string, std::vector<ParsedStreamRow>> pending_batches_;

  // Активные соединения и подключённые на них потоки.
  mutable std::mutex connections_mutex_;
  std::vector<std::shared_ptr<IReplicationConnection>> connections_;
  std::map<const IReplicationConnection*, std::set<std::string>>
      streams_by_connection_;

  std::shared_ptr<RedisDirectTcpReplicationClientFactory> factory_;
  std::shared_ptr<ReplicationStreamer> streamer_;
  std::atomic<bool> should_announce_positions_{true};
  std::atomic<bool> shutdown_done_{false};
};

// ============================================================================
// ReplicationStreamer, ReplicationStreamProtocolFactory (resource.py)
// и ReplicationClientHandler (прямой TCP/UNIX клиент)
// ============================================================================

// Выталкивает новые обновления потоков из БД/памяти всем подключённым подписчикам.
class ReplicationStreamer {
 public:
  ReplicationStreamer(const ReplicationRuntime& runtime,
                      ReplicationCommandHandler& command_handler);

  ~ReplicationStreamer();

  ReplicationStreamer(const ReplicationStreamer&) = delete;
  ReplicationStreamer& operator=(const ReplicationStreamer&) = delete;

  // Проверяет наличие новых обновлений и запускает цикл рассылки.
  void on_notifier_poke();

  // Останавливает периодический таймер POSITION (для потока events).
  void stop();

 private:
  void run_notifier_loop();
  void send_position_command(const std::string& stream_name,
                             Token prev_token,
                             Token new_token);

  std::string server_name_;
  std::string instance_name_;
  pcp::util::Clock* clock_ = nullptr;
  ReplicationCommandHandler* command_handler_ = nullptr;
  BackgroundProcessRunner bg_runner_;
  std::optional<std::int64_t> replication_torture_level_;
  std::vector<std::shared_ptr<Stream>> streams_;

  mutable std::mutex loop_mutex_;
  bool is_looping_ = false;
  bool pending_updates_ = false;
  std::shared_ptr<pcp::util::LoopingCall> events_position_loop_;
};

// Серверная фабрика TCP/UNIX-соединений репликации с реальным POSIX accept/poll сервером.
class ReplicationStreamProtocolFactory {
 public:
  ReplicationStreamProtocolFactory(const ReplicationRuntime& runtime,
                                   ReplicationCommandHandler& command_handler);

  ~ReplicationStreamProtocolFactory();

  ReplicationStreamProtocolFactory(const ReplicationStreamProtocolFactory&) =
      delete;
  ReplicationStreamProtocolFactory& operator=(
      const ReplicationStreamProtocolFactory&) = delete;

  // Создаёт новый экземпляр серверного протокола (перевод buildProtocol).
  [[nodiscard]] std::shared_ptr<ServerReplicationStreamProtocol> build_protocol(
      std::string_view peer_addr = "");

  // Открывает реальный TCP-слушатель и запускает цикл accept + poll.
  // Возвращает фактически назначенный порт (поддерживает port == 0).
  [[nodiscard]] int listen_tcp(const std::string& bind_host,
                               int port,
                               int backlog = 128);

  // Открывает реальный UNIX-сокет слушатель и запускает цикл accept + poll.
  void listen_unix(const std::string& socket_path, int backlog = 128);

  // Останавливает серверный цикл и закрывает все активные соединения.
  void stop();

  [[nodiscard]] bool is_listening() const noexcept {
    return running_.load(std::memory_order_acquire);
  }
  [[nodiscard]] int bound_port() const noexcept {
    return bound_port_.load(std::memory_order_acquire);
  }

 private:
  struct ClientSession {
    std::shared_ptr<PosixTcpTransport> transport;
    std::shared_ptr<ServerReplicationStreamProtocol> protocol;
  };

  void start_io_thread();
  void io_loop();

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  ReplicationCommandHandler* command_handler_ = nullptr;
  BackgroundProcessRunner bg_runner_;

  int listen_fd_ = -1;
  std::string unix_socket_path_;
  std::atomic<int> bound_port_{0};
  std::atomic<bool> running_{false};
  std::thread io_thread_;

  mutable std::mutex sessions_mutex_;
  std::vector<ClientSession> sessions_;
};

// Клиентский обработчик прямого TCP/UNIX-соединения репликации с переподключением.
class ReplicationClientHandler {
 public:
  ReplicationClientHandler(std::string client_name,
                           std::string server_name,
                           pcp::util::Clock& clock,
                           IReplicationCommandReceiver& command_handler,
                           BackgroundProcessRunner bg_runner = {},
                           double max_reconnect_delay_sec = 5.0);

  ~ReplicationClientHandler();

  ReplicationClientHandler(const ReplicationClientHandler&) = delete;
  ReplicationClientHandler& operator=(const ReplicationClientHandler&) = delete;

  void connect_tcp(const std::string& host, int port, bool reconnect = true);
  void connect_unix(const std::string& path, bool reconnect = true);
  void stop();

  [[nodiscard]] bool is_connected() const noexcept {
    return connected_.load(std::memory_order_acquire);
  }
  [[nodiscard]] std::shared_ptr<ClientReplicationStreamProtocol> protocol()
      const;

 private:
  void run_client_loop();
  int open_client_socket(std::string* peer_out) const;

  std::string client_name_;
  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  IReplicationCommandReceiver* command_handler_ = nullptr;
  BackgroundProcessRunner bg_runner_;
  double max_reconnect_delay_sec_ = 5.0;

  std::string host_;
  int port_ = 0;
  std::optional<std::string> unix_path_;
  std::atomic<bool> reconnect_{true};
  std::atomic<bool> running_{false};
  std::atomic<bool> connected_{false};

  mutable std::mutex proto_mutex_;
  std::shared_ptr<ClientReplicationStreamProtocol> protocol_;
  std::shared_ptr<PosixTcpTransport> transport_;

  std::mutex wake_mutex_;
  std::condition_variable wake_cv_;
  std::thread io_thread_;
};

}  // namespace pcp::replication::tcp
