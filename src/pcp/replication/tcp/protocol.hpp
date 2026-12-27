#pragma once

// Протокол TCP/Redis-репликации Matrix Synapse, команды проволочного уровня,
// фабрика клиентских TLS-контекстов для Redis и внешний кэш ExternalCache.
// Перевод synapse/replication/tcp/{commands.py,protocol.py,context.py,external_cache.py}
// из Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/config/cache_redis.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/crypto/context_factory.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/clock.hpp"

#include <sys/types.h>

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace pcp::replication::tcp {

// ============================================================================
// Базовые типы протокола репликации и таймауты keep-alive
// ============================================================================

using Token = std::int64_t;
using StreamRow = pcp::Json;

// Интервал отправки PING и порог таймаута соединения (мс).
inline constexpr std::int64_t PING_TIME = 5000;
inline constexpr std::int64_t PING_TIMEOUT_MULTIPLIER = 5;
inline constexpr std::int64_t PING_TIMEOUT_MS =
    PING_TIME * PING_TIMEOUT_MULTIPLIER;

// Состояния жизненного цикла TCP-соединения репликации (ConnectionStates).
struct ConnectionStates {
  static constexpr std::string_view CONNECTING = "connecting";
  static constexpr std::string_view ESTABLISHED = "established";
  static constexpr std::string_view PAUSED = "paused";
  static constexpr std::string_view CLOSED = "closed";
};

// Исключение разбора или валидации команды репликации.
class ReplicationProtocolError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// ============================================================================
// Команды протокола репликации (synapse/replication/tcp/commands.py)
// ============================================================================

// Базовый абстрактный класс команды протокола репликации.
// Полная строка на проводе имеет вид: "<NAME> <to_line()>".
class Command {
 public:
  virtual ~Command() = default;

  // Имя команды на проводе (например, "RDATA", "POSITION", "PING").
  [[nodiscard]] virtual std::string_view name() const noexcept = 0;

  // Сериализует аргументы команды (без префикса имени команды).
  [[nodiscard]] virtual std::string to_line() const = 0;

  // Возвращает идентификатор контекста логирования при обработке команды.
  [[nodiscard]] virtual std::string get_logcontext_id() const {
    return std::string(name());
  }

  // Возвращает имя Redis-канала публикации для данной команды.
  [[nodiscard]] virtual std::string redis_channel_name(
      std::string_view prefix) const {
    return std::string(prefix);
  }

  // Формирует полную строку команды для отправки по проводу ("NAME to_line()").
  [[nodiscard]] std::string format_wire_line() const;

  // Человекочитаемое представление команды для логов.
  [[nodiscard]] virtual std::string repr() const;
};

// Базовая команда с единственным строковым аргументом data (_SimpleCommand).
class SimpleCommand : public Command {
 public:
  explicit SimpleCommand(std::string data_in = "")
      : data(std::move(data_in)) {}

  [[nodiscard]] std::string to_line() const override { return data; }

  std::string data;
};

// SERVER <server_name> — отправляется сервером при установке соединения.
class ServerCommand final : public SimpleCommand {
 public:
  static constexpr std::string_view NAME = "SERVER";

  explicit ServerCommand(std::string server_name)
      : SimpleCommand(std::move(server_name)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }

  [[nodiscard]] static std::shared_ptr<ServerCommand> from_line(
      std::string_view line);
};

// RDATA <stream_name> <instance_name> <token|"batch"> <row_json>
// Отправляется при появлении обновления в потоке репликации.
// token == std::nullopt соответствует маркеру "batch" на проводе.
class RdataCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "RDATA";

  RdataCommand(std::string stream_name_in,
               std::string instance_name_in,
               std::optional<Token> token_in,
               StreamRow row_in);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string get_logcontext_id() const override;
  [[nodiscard]] std::string repr() const override;

  [[nodiscard]] static std::shared_ptr<RdataCommand> from_line(
      std::string_view line);

  std::string stream_name;
  std::string instance_name;
  std::optional<Token> token;
  StreamRow row;
};

// POSITION <stream_name> <instance_name> <prev_token> <new_token>
// Сообщает другим инстансам текущую позицию потока без отправки RDATA.
class PositionCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "POSITION";

  PositionCommand(std::string stream_name_in,
                  std::string instance_name_in,
                  Token prev_token_in,
                  Token new_token_in);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string repr() const override;

  [[nodiscard]] static std::shared_ptr<PositionCommand> from_line(
      std::string_view line);

  std::string stream_name;
  std::string instance_name;
  Token prev_token = 0;
  Token new_token = 0;
};

// ERROR <message> — уведомление об ошибке с последующим закрытием соединения.
class ErrorCommand final : public SimpleCommand {
 public:
  static constexpr std::string_view NAME = "ERROR";

  explicit ErrorCommand(std::string message)
      : SimpleCommand(std::move(message)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }

  [[nodiscard]] static std::shared_ptr<ErrorCommand> from_line(
      std::string_view line);
};

// PING <data> — периодическая проверка активности соединения (обычно timestamp).
class PingCommand final : public SimpleCommand {
 public:
  static constexpr std::string_view NAME = "PING";

  explicit PingCommand(std::string payload)
      : SimpleCommand(std::move(payload)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }

  [[nodiscard]] static std::shared_ptr<PingCommand> from_line(
      std::string_view line);
};

// NAME <client_name> — идентификация клиента перед сервером.
class NameCommand final : public SimpleCommand {
 public:
  static constexpr std::string_view NAME = "NAME";

  explicit NameCommand(std::string client_name)
      : SimpleCommand(std::move(client_name)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }

  [[nodiscard]] static std::shared_ptr<NameCommand> from_line(
      std::string_view line);
};

// REPLICATE — запрос подписки на потоки репликации и обмена позициями.
class ReplicateCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "REPLICATE";

  ReplicateCommand() = default;

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override { return ""; }

  [[nodiscard]] static std::shared_ptr<ReplicateCommand> from_line(
      std::string_view line);
};

// USER_SYNC <instance_id> <user_id> <device_id|"None"> <"start"|"end"> <last_sync_ms>
class UserSyncCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "USER_SYNC";

  UserSyncCommand(std::string instance_id_in,
                  std::string user_id_in,
                  std::optional<std::string> device_id_in,
                  bool is_syncing_in,
                  std::int64_t last_sync_ms_in);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string repr() const override;

  [[nodiscard]] static std::shared_ptr<UserSyncCommand> from_line(
      std::string_view line);

  std::string instance_id;
  std::string user_id;
  std::optional<std::string> device_id;
  bool is_syncing = false;
  std::int64_t last_sync_ms = 0;
};

// CLEAR_USER_SYNC <instance_id> — сброс всех активных синхронизаций инстанса.
class ClearUserSyncsCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "CLEAR_USER_SYNC";

  explicit ClearUserSyncsCommand(std::string instance_id_in)
      : instance_id(std::move(instance_id_in)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override { return instance_id; }

  [[nodiscard]] static std::shared_ptr<ClearUserSyncsCommand> from_line(
      std::string_view line);

  std::string instance_id;
};

// FEDERATION_ACK <instance_name> <token> — подтверждение обработки потока федерации.
class FederationAckCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "FEDERATION_ACK";

  FederationAckCommand(std::string instance_name_in, Token token_in)
      : instance_name(std::move(instance_name_in)), token(token_in) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string repr() const override;

  [[nodiscard]] static std::shared_ptr<FederationAckCommand> from_line(
      std::string_view line);

  std::string instance_name;
  Token token = 0;
};

// USER_IP <user_id> [<access_token>, <ip>, <user_agent>, <device_id>, <last_seen>]
// Публикуется в выделенный канал Redis `<prefix>/USER_IP`.
class UserIpCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "USER_IP";

  UserIpCommand(std::string user_id_in,
                std::string access_token_in,
                std::string ip_in,
                std::string user_agent_in,
                std::optional<std::string> device_id_in,
                std::int64_t last_seen_in);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string repr() const override;
  [[nodiscard]] std::string redis_channel_name(
      std::string_view prefix) const override;

  [[nodiscard]] static std::shared_ptr<UserIpCommand> from_line(
      std::string_view line);

  std::string user_id;
  std::string access_token;
  std::string ip;
  std::string user_agent;
  std::optional<std::string> device_id;
  std::int64_t last_seen = 0;
};

// REMOTE_SERVER_UP <server> — сброс таймеров повтора для восстановившегося сервера.
class RemoteServerUpCommand final : public SimpleCommand {
 public:
  static constexpr std::string_view NAME = "REMOTE_SERVER_UP";

  explicit RemoteServerUpCommand(std::string server_in)
      : SimpleCommand(std::move(server_in)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }

  [[nodiscard]] static std::shared_ptr<RemoteServerUpCommand> from_line(
      std::string_view line);
};

// NEW_SERVER_JOINED <server> <room_id> — новый удалённый сервер вошёл в комнату.
class NewServerJoinedCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "NEW_SERVER_JOINED";

  NewServerJoinedCommand(std::string server_in, std::string room_id_in)
      : server(std::move(server_in)), room_id(std::move(room_id_in)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string repr() const override;

  [[nodiscard]] static std::shared_ptr<NewServerJoinedCommand> from_line(
      std::string_view line);

  std::string server;
  std::string room_id;
};

// LOCK_RELEASED ["<instance_name>", "<lock_name>", "<lock_key>"]
class LockReleasedCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "LOCK_RELEASED";

  LockReleasedCommand(std::string instance_name_in,
                      std::string lock_name_in,
                      std::string lock_key_in)
      : instance_name(std::move(instance_name_in)),
        lock_name(std::move(lock_name_in)),
        lock_key(std::move(lock_key_in)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string repr() const override;

  [[nodiscard]] static std::shared_ptr<LockReleasedCommand> from_line(
      std::string_view line);

  std::string instance_name;
  std::string lock_name;
  std::string lock_key;
};

// NEW_ACTIVE_TASK <task_id> — уведомление планировщика о новой активной задаче.
class NewActiveTaskCommand final : public SimpleCommand {
 public:
  static constexpr std::string_view NAME = "NEW_ACTIVE_TASK";

  explicit NewActiveTaskCommand(std::string task_id)
      : SimpleCommand(std::move(task_id)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }

  [[nodiscard]] static std::shared_ptr<NewActiveTaskCommand> from_line(
      std::string_view line);
};

// CANCEL_TASK <task_id> — уведомление планировщика об отмене задачи.
class CancelTaskCommand final : public SimpleCommand {
 public:
  static constexpr std::string_view NAME = "CANCEL_TASK";

  explicit CancelTaskCommand(std::string task_id)
      : SimpleCommand(std::move(task_id)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }

  [[nodiscard]] static std::shared_ptr<CancelTaskCommand> from_line(
      std::string_view line);
};

// REMOVE_PUSHER ["<app_id>", "<pushkey>", "<user_id>"] — совместимая команда удаления пушера.
class RemovePusherCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "REMOVE_PUSHER";

  RemovePusherCommand(std::string app_id_in,
                      std::string pushkey_in,
                      std::string user_id_in)
      : app_id(std::move(app_id_in)),
        pushkey(std::move(pushkey_in)),
        user_id(std::move(user_id_in)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string repr() const override;

  [[nodiscard]] static std::shared_ptr<RemovePusherCommand> from_line(
      std::string_view line);

  std::string app_id;
  std::string pushkey;
  std::string user_id;
};

// INVALIDATE_CACHE <cache_name> <keys_json> — совместимая команда инвалидации кэша.
class InvalidateCacheCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "INVALIDATE_CACHE";

  InvalidateCacheCommand(
      std::string cache_name_in,
      std::optional<std::vector<std::string>> keys_in = std::nullopt)
      : cache_name(std::move(cache_name_in)), keys(std::move(keys_in)) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string repr() const override;

  [[nodiscard]] static std::shared_ptr<InvalidateCacheCommand> from_line(
      std::string_view line);

  std::string cache_name;
  std::optional<std::vector<std::string>> keys;
};

// SYNC <stream_name> <token> — совместимая команда подписки на конкретный поток.
class SyncCommand final : public Command {
 public:
  static constexpr std::string_view NAME = "SYNC";

  SyncCommand(std::string stream_name_in, Token token_in)
      : stream_name(std::move(stream_name_in)), token(token_in) {}

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] std::string to_line() const override;
  [[nodiscard]] std::string repr() const override;

  [[nodiscard]] static std::shared_ptr<SyncCommand> from_line(
      std::string_view line);

  std::string stream_name;
  Token token = 0;
};

// Реестр фабрик команд и наборы допустимых серверных/клиентских команд.
using CommandFactory =
    std::function<std::shared_ptr<Command>(std::string_view)>;

[[nodiscard]] const std::unordered_map<std::string, CommandFactory>&
command_map();

[[nodiscard]] const std::unordered_set<std::string>& valid_server_commands();

[[nodiscard]] const std::unordered_set<std::string>& valid_client_commands();

// Разбирает очищенную непустую строку проволочного протокола в объект Command.
// Бросает ReplicationProtocolError при неизвестной команде или неверном формате.
[[nodiscard]] std::shared_ptr<Command> parse_command_from_line(
    std::string_view line);

// Сериализует команду в полную строку протокола ("<NAME> <to_line()>").
[[nodiscard]] std::string serialize_command_line(const Command& cmd);

// ============================================================================
// ClientContextFactory — фабрика OpenSSL SSL_CTX для TLS-подключений к Redis
// (перевод synapse/replication/tcp/context.py)
// ============================================================================

class ClientContextFactory {
 public:
  explicit ClientContextFactory(pcp::config::RedisConfig redis_config);

  // Создаёт и настраивает новый клиентский SSL_CTX на базе RedisConfig.
  [[nodiscard]] pcp::crypto::SslCtxPtr get_context() const;
  [[nodiscard]] pcp::crypto::SslCtxPtr getContext() const {
    return get_context();
  }

  // Создаёт клиентский SSL* с выставленным SNI (если задано имя хоста).
  [[nodiscard]] pcp::crypto::SslUniquePtr create_client_ssl(
      std::string_view server_hostname = "") const;

  [[nodiscard]] const pcp::config::RedisConfig& redis_config() const noexcept {
    return redis_config_;
  }

 private:
  pcp::config::RedisConfig redis_config_;
};

// ============================================================================
// Интерфейс Redis-соединения и ExternalCache (external_cache.py)
// ============================================================================

// Абстрактное соединение с Redis для ExternalCache и публикатора репликации.
class IRedisConnection {
 public:
  virtual ~IRedisConnection() = default;

  // Возвращает значение ключа (std::nullopt, если ключ отсутствует).
  [[nodiscard]] virtual std::optional<std::string> get(
      const std::string& key) = 0;

  // Устанавливает значение ключа с необязательным временем жизни PX (в мс).
  virtual void set(const std::string& key,
                   const std::string& value,
                   std::optional<std::int64_t> pexpire_ms = std::nullopt) = 0;

  // Публикует сообщение в Redis Pub/Sub-канал; возвращает число подписчиков.
  virtual std::int64_t publish(const std::string& channel,
                               const std::string& message) = 0;

  [[nodiscard]] virtual bool is_connected() const noexcept = 0;
};

// Метрики Prometheus внешнего кэша ExternalCache (без SIOF).
[[nodiscard]] pcp::metrics::Counter& external_cache_set_counter();
[[nodiscard]] pcp::metrics::Counter& external_cache_get_counter();
[[nodiscard]] pcp::metrics::Histogram& external_cache_response_timer();

// Внешний распределённый кэш поверх Redis (перевод ExternalCache).
// При отключённом Redis безопасно работает как no-op.
class ExternalCache {
 public:
  ExternalCache(std::string server_name,
                bool redis_enabled,
                std::shared_ptr<IRedisConnection> redis_connection = nullptr);

  ExternalCache(const pcp::config::HomeServerConfig& config,
                std::shared_ptr<IRedisConnection> redis_connection = nullptr);

  [[nodiscard]] bool is_enabled() const noexcept {
    return redis_connection_ != nullptr;
  }

  [[nodiscard]] static std::string get_redis_key(std::string_view cache_name,
                                                 std::string_view key);

  // Записывает JSON-значение в кэш с временем жизни expiry_ms миллисекунд.
  void set(const std::string& cache_name,
           const std::string& key,
           const pcp::Json& value,
           std::int64_t expiry_ms);

  // Читает JSON-значение из кэша; возвращает std::nullopt при промахе или отключении.
  [[nodiscard]] std::optional<pcp::Json> get(const std::string& cache_name,
                                             const std::string& key);

  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }

  void set_redis_connection(std::shared_ptr<IRedisConnection> conn) noexcept {
    redis_connection_ = std::move(conn);
  }

 private:
  std::string server_name_;
  std::shared_ptr<IRedisConnection> redis_connection_;
};

// ============================================================================
// Транспорт, обратное давление, построчное кадрирование LineProtocol
// и протокол TCP-репликации (synapse/replication/tcp/protocol.py)
// ============================================================================

// Интерфейс соединения репликации (TCP или RedisSubscriber).
class IReplicationConnection {
 public:
  virtual ~IReplicationConnection() = default;

  virtual void send_command(const std::shared_ptr<Command>& cmd) = 0;

  [[nodiscard]] virtual std::string id() const = 0;
  [[nodiscard]] virtual std::string connection_name() const = 0;
};

// Абстрактный приёмник событий протокола (реализуется ReplicationCommandHandler).
class IReplicationCommandReceiver {
 public:
  virtual ~IReplicationCommandReceiver() = default;

  virtual void new_connection(
      const std::shared_ptr<IReplicationConnection>& conn) = 0;
  virtual void lost_connection(
      const std::shared_ptr<IReplicationConnection>& conn) = 0;
  virtual void dispatch_command(
      const std::shared_ptr<IReplicationConnection>& conn,
      const std::shared_ptr<Command>& cmd) = 0;
};

// Интерфейс производителя для управления обратным давлением (IPushProducer).
class IProducer {
 public:
  virtual ~IProducer() = default;

  virtual void pause_producing() = 0;
  virtual void resume_producing() = 0;
  virtual void stop_producing() = 0;
};

// Абстрактный TCP/UNIX-транспорт для LineProtocol и BaseReplicationStreamProtocol.
class ITcpTransport {
 public:
  virtual ~ITcpTransport() = default;

  virtual void write(std::string_view data) = 0;
  virtual void lose_connection() = 0;
  virtual void abort_connection() = 0;
  virtual void register_producer(IProducer* producer, bool streaming) = 0;
  virtual void unregister_producer() = 0;

  [[nodiscard]] virtual std::string peer_address() const = 0;
  [[nodiscard]] virtual int fileno() const noexcept = 0;
  [[nodiscard]] virtual std::size_t write_buffer_size() const noexcept = 0;

  // Сбрасывает накопленный буфер отправки в сокет; возвращает число записанных байт.
  virtual std::size_t flush_write_buffer() = 0;
  [[nodiscard]] virtual bool is_closing() const noexcept = 0;
};

// Реальный POSIX/OpenSSL транспорт поверх файлового дескриптора сокета.
// Поддерживает неблокирующую запись, буферизацию с high/low watermark и TLS.
class PosixTcpTransport final : public ITcpTransport {
 public:
  static constexpr std::size_t DEFAULT_HIGH_WATER_MARK = 65536;
  static constexpr std::size_t DEFAULT_LOW_WATER_MARK = 16384;

  explicit PosixTcpTransport(
      int fd,
      std::string peer_addr = "",
      pcp::crypto::SslUniquePtr ssl = nullptr,
      std::size_t high_water_mark = DEFAULT_HIGH_WATER_MARK,
      std::size_t low_water_mark = DEFAULT_LOW_WATER_MARK);
  ~PosixTcpTransport() override;

  PosixTcpTransport(const PosixTcpTransport&) = delete;
  PosixTcpTransport& operator=(const PosixTcpTransport&) = delete;

  void write(std::string_view data) override;
  void lose_connection() override;
  void abort_connection() override;
  void register_producer(IProducer* producer, bool streaming) override;
  void unregister_producer() override;

  [[nodiscard]] std::string peer_address() const override;
  [[nodiscard]] int fileno() const noexcept override;
  [[nodiscard]] std::size_t write_buffer_size() const noexcept override;
  std::size_t flush_write_buffer() override;
  [[nodiscard]] bool is_closing() const noexcept override;

  // Читает доступные байты из сокета (неблокирующе).
  // Возвращает: >0 — прочитано байт; 0 — EOF (удалённый узел закрыл соединение);
  // -1 — данных пока нет (EAGAIN/EWOULDBLOCK/SSL_ERROR_WANT_READ);
  // -2 — ошибка ввода-вывода (errno / OpenSSL error).
  [[nodiscard]] ssize_t read_some(char* buffer,
                                  std::size_t max_len,
                                  std::string* error_out = nullptr);

  [[nodiscard]] bool has_pending_writes() const noexcept {
    return write_buffer_size() > 0;
  }

 private:
  void close_socket_locked() noexcept;
  std::size_t flush_locked();

  mutable std::mutex mutex_;
  int fd_ = -1;
  std::string peer_address_;
  pcp::crypto::SslUniquePtr ssl_;
  std::size_t high_water_mark_ = DEFAULT_HIGH_WATER_MARK;
  std::size_t low_water_mark_ = DEFAULT_LOW_WATER_MARK;

  std::string write_buffer_;
  std::size_t write_offset_ = 0;
  IProducer* producer_ = nullptr;
  bool producer_paused_ = false;
  bool closing_ = false;
  bool closed_ = false;
};

// Построчный приёмник/передатчик протокола (аналог twisted.protocols.basic.LineOnlyReceiver).
// Выполняет потоковую дефрагментацию по '\n' с проверкой максимальной длины строки.
class LineProtocol {
 public:
  static constexpr char DELIMITER = '\n';
  static constexpr std::size_t MAX_LENGTH = 16384;

  virtual ~LineProtocol() = default;

  // Присоединяет транспорт к протоколу.
  void set_transport(std::shared_ptr<ITcpTransport> transport) noexcept {
    transport_ = std::move(transport);
  }

  [[nodiscard]] std::shared_ptr<ITcpTransport> transport() const noexcept {
    return transport_;
  }

  // Подаёт очередную порцию сырых байт из сокета в построчный парсер.
  void data_received(std::string_view data);

  // Отправляет одну строку с завершающим разделителем '\n' через транспорт.
  void send_line(std::string_view line);

  // Очищает незавершённый входной буфер.
  void clear_line_buffer() noexcept { line_buffer_.clear(); }

  // Обработчики завершённой строки и переполнения длины строки.
  virtual void line_received(std::string_view line) = 0;
  virtual void line_length_exceeded(std::string_view line);

 protected:
  std::shared_ptr<ITcpTransport> transport_;
  std::string line_buffer_;
  std::size_t max_length_ = MAX_LENGTH;
};

// ============================================================================
// BaseReplicationStreamProtocol / ServerReplicationStreamProtocol /
// ClientReplicationStreamProtocol (synapse/replication/tcp/protocol.py)
// ============================================================================

// Опциональный планировщик фоновых процессов (аналог hs.run_as_background_process).
using BackgroundProcessRunner =
    std::function<void(const std::string& desc, std::function<void()> fn)>;

class BaseReplicationStreamProtocol
    : public LineProtocol,
      public IReplicationConnection,
      public IProducer,
      public std::enable_shared_from_this<BaseReplicationStreamProtocol> {
 public:
  static constexpr std::size_t MAX_LINE_BUFFER = 10000;

  BaseReplicationStreamProtocol(
      std::string server_name,
      pcp::util::Clock& clock,
      IReplicationCommandReceiver* command_handler,
      BackgroundProcessRunner bg_runner = {});

  ~BaseReplicationStreamProtocol() override;

  BaseReplicationStreamProtocol(const BaseReplicationStreamProtocol&) = delete;
  BaseReplicationStreamProtocol& operator=(
      const BaseReplicationStreamProtocol&) = delete;

  // Жизненный цикл соединения (аналог Twisted connectionMade / connectionLost).
  virtual void connection_made();
  virtual void connection_lost(std::string_view reason_type,
                               std::string_view reason_detail = "");

  // Периодическая отправка PING и контроль таймаутов удалённой стороны / закрытия.
  void send_ping();

  // LineProtocol overrides.
  void line_received(std::string_view line) override;
  void line_length_exceeded(std::string_view line) override;

  // Отправка команды (IReplicationConnection) и расширенная версия с do_buffer.
  void send_command(const std::shared_ptr<Command>& cmd) override {
    send_command(cmd, true);
  }
  void send_command(const std::shared_ptr<Command>& cmd, bool do_buffer);

  // Отправка ERROR и инициирование корректного закрытия соединения.
  void send_error(const std::string& error_string);
  void close();

  // Управление обратным давлением (IProducer).
  void pause_producing() override;
  void resume_producing() override;
  void stop_producing() override;

  // Допустимые наборы входящих и исходящих команд (переопределяются в Server/Client).
  [[nodiscard]] virtual const std::unordered_set<std::string>&
  valid_inbound_commands() const;
  [[nodiscard]] virtual const std::unordered_set<std::string>&
  valid_outbound_commands() const;

  // Свойства и идентификация соединения.
  [[nodiscard]] std::string id() const override;
  [[nodiscard]] std::string connection_name() const override;
  [[nodiscard]] std::string to_string() const;

  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::string& conn_id() const noexcept { return conn_id_; }
  [[nodiscard]] std::string state() const;
  [[nodiscard]] std::size_t pending_commands_count() const;
  [[nodiscard]] bool received_ping() const noexcept {
    return received_ping_.load(std::memory_order_acquire);
  }

  void set_max_line_buffer(std::size_t max_buf) noexcept {
    max_line_buffer_ = max_buf;
  }

 protected:
  void parse_and_dispatch_line(std::string_view line);
  void handle_command(const std::shared_ptr<Command>& cmd);
  virtual bool handle_protocol_command(const std::shared_ptr<Command>& cmd);

  void queue_command(const std::shared_ptr<Command>& cmd);
  void send_pending_commands();
  void on_connection_closed();

  void on_ping(const PingCommand& cmd);
  void on_error(const ErrorCommand& cmd);

  void run_background(const std::string& desc, std::function<void()> fn);

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  IReplicationCommandReceiver* command_handler_ = nullptr;
  BackgroundProcessRunner bg_runner_;

  std::atomic<std::int64_t> last_received_command_{0};
  std::atomic<std::int64_t> last_sent_command_{0};
  std::atomic<bool> received_ping_{false};

  mutable std::mutex state_mutex_;
  std::optional<std::int64_t> time_we_closed_;
  std::string state_{ConnectionStates::CONNECTING};
  std::string name_{"anon"};
  std::string conn_id_;
  std::size_t max_line_buffer_ = MAX_LINE_BUFFER;
  std::deque<std::shared_ptr<Command>> pending_commands_;
  std::shared_ptr<pcp::util::LoopingCall> send_ping_loop_;
  bool connection_closed_handled_ = false;

  std::shared_ptr<pcp::metrics::BackgroundProcessContext> bg_process_ctx_;
};

// Серверная сторона TCP-репликации (перевод ServerReplicationStreamProtocol).
class ServerReplicationStreamProtocol final
    : public BaseReplicationStreamProtocol {
 public:
  ServerReplicationStreamProtocol(
      std::string server_name,
      pcp::util::Clock& clock,
      IReplicationCommandReceiver* command_handler,
      BackgroundProcessRunner bg_runner = {});

  void connection_made() override;

  [[nodiscard]] const std::unordered_set<std::string>&
  valid_inbound_commands() const override;
  [[nodiscard]] const std::unordered_set<std::string>&
  valid_outbound_commands() const override;

 protected:
  bool handle_protocol_command(const std::shared_ptr<Command>& cmd) override;

 private:
  void on_name(const NameCommand& cmd);
};

// Клиентская сторона TCP-репликации (перевод ClientReplicationStreamProtocol).
class ClientReplicationStreamProtocol final
    : public BaseReplicationStreamProtocol {
 public:
  ClientReplicationStreamProtocol(
      std::string client_name,
      std::string server_name,
      pcp::util::Clock& clock,
      IReplicationCommandReceiver* command_handler,
      BackgroundProcessRunner bg_runner = {});

  void connection_made() override;

  // Отправляет команду подписки REPLICATE на сервер.
  void replicate();

  [[nodiscard]] const std::unordered_set<std::string>&
  valid_inbound_commands() const override;
  [[nodiscard]] const std::unordered_set<std::string>&
  valid_outbound_commands() const override;

  [[nodiscard]] const std::string& client_name() const noexcept {
    return client_name_;
  }

 protected:
  bool handle_protocol_command(const std::shared_ptr<Command>& cmd) override;

 private:
  void on_server(const ServerCommand& cmd);

  std::string client_name_;
};

// ============================================================================
// Метрики Prometheus и инспекция буферов ядра (SIOCINQ / SIOCOUTQ)
// ============================================================================

[[nodiscard]] pcp::metrics::Counter& connection_close_counter();
[[nodiscard]] pcp::metrics::Counter& tcp_inbound_commands_counter();
[[nodiscard]] pcp::metrics::Counter& tcp_outbound_commands_counter();
[[nodiscard]] pcp::metrics::LaterGauge& pending_commands_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& transport_send_buffer_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& tcp_transport_kernel_send_buffer_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& tcp_transport_kernel_read_buffer_gauge();

// Возвращает размер прикладного буфера отправки транспорта (в байтах).
[[nodiscard]] std::size_t transport_buffer_size(
    const BaseReplicationStreamProtocol& protocol) noexcept;

// Возвращает размер очереди чтения (read=true, SIOCINQ) или отправки
// (read=false, SIOCOUTQ) в буфере ядра ОС для сокета транспорта (в байтах).
[[nodiscard]] std::size_t transport_kernel_read_buffer_size(
    const BaseReplicationStreamProtocol& protocol,
    bool read = true) noexcept;

// Возвращает снимок всех активных TCP-соединений репликации.
[[nodiscard]] std::vector<std::shared_ptr<BaseReplicationStreamProtocol>>
get_connected_connections();

// Гарантирует регистрацию всех LaterGauge-хуков протокола в глобальном реестре.
void ensure_protocol_metrics_registered();

}  // namespace pcp::replication::tcp
