// Реализация протокола TCP/Redis-репликации, всех команд проволочного уровня,
// клиентской TLS-фабрики Redis и внешнего кэша ExternalCache.
// Перевод synapse/replication/tcp/{commands.py,protocol.py,context.py,external_cache.py}
// из Matrix Synapse v1.167.1 в C++23.

#include "pcp/replication/tcp/protocol.hpp"

#include "pcp/logging/opentracing.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/stringutils.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifdef __linux__
#include <linux/sockios.h>
#endif

#include <algorithm>
#include <sstream>

namespace pcp::replication::tcp {

namespace {

// Логгеры модулей протокола и внешнего кэша.
std::shared_ptr<pcp::logging::Logger> protocol_logger() {
  return pcp::logging::get_logger("synapse.replication.tcp.protocol");
}

std::shared_ptr<pcp::logging::Logger> commands_logger() {
  return pcp::logging::get_logger("synapse.replication.tcp.commands");
}

std::shared_ptr<pcp::logging::Logger> external_cache_logger() {
  return pcp::logging::get_logger("synapse.replication.tcp.external_cache");
}

// Формирует описание последней ошибки OpenSSL.
std::string openssl_last_error_string() {
  unsigned long err = ::ERR_get_error();
  if (err == 0) {
    return "unknown OpenSSL error";
  }
  std::string out;
  while (err != 0) {
    char buf[256] = {};
    ::ERR_error_string_n(err, buf, sizeof(buf));
    if (!out.empty()) {
      out += "; ";
    }
    out += buf;
    err = ::ERR_get_error();
  }
  return out;
}

// Разбивает строку по пробелу не более чем на max_splits частей (аналог str.split(" ", max_splits)).
std::vector<std::string_view> split_space_max(std::string_view input,
                                              std::size_t max_splits) {
  std::vector<std::string_view> parts;
  parts.reserve(max_splits + 1);
  std::size_t start = 0;
  for (std::size_t i = 0; i < max_splits; ++i) {
    const std::size_t pos = input.find(' ', start);
    if (pos == std::string_view::npos) {
      break;
    }
    parts.push_back(input.substr(start, pos - start));
    start = pos + 1;
  }
  parts.push_back(input.substr(start));
  return parts;
}

// Строго разбирает знаковое 64-битное целое (аналог int(s) в Python).
std::int64_t parse_int64_strict(std::string_view text,
                                std::string_view field_name) {
  if (text.empty()) {
    throw ReplicationProtocolError(
        "Empty integer value for field '" + std::string(field_name) + "'");
  }
  std::int64_t value = 0;
  const char* begin = text.data();
  const char* end = text.data() + text.size();
  const auto [ptr, ec] = std::from_chars(begin, end, value);
  if (ec != std::errc{} || ptr != end) {
    throw ReplicationProtocolError(
        "Invalid integer '" + std::string(text) + "' for field '" +
        std::string(field_name) + "'");
  }
  return value;
}

// Проверяет, состоит ли строка исключительно из пробельных символов ASCII.
bool is_ascii_whitespace_only(std::string_view s) noexcept {
  for (const unsigned char ch : s) {
    if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' && ch != '\v' &&
        ch != '\f') {
      return false;
    }
  }
  return true;
}

// Проверяет валидность UTF-8 (делегируя в pcp::util::is_valid_utf8).
void ensure_valid_utf8(std::string_view s) {
  if (!pcp::util::is_valid_utf8(s)) {
    throw ReplicationProtocolError("Invalid UTF-8 byte sequence in wire line");
  }
}

// Потокобезопасный реестр всех активных TCP-соединений репликации для метрик.
struct ConnectedConnectionsRegistry {
  std::mutex mutex;
  std::vector<std::weak_ptr<BaseReplicationStreamProtocol>> connections;

  void add(const std::shared_ptr<BaseReplicationStreamProtocol>& conn) {
    std::lock_guard<std::mutex> lock(mutex);
    prune_expired_locked();
    for (const auto& w : connections) {
      if (auto sp = w.lock(); sp && sp.get() == conn.get()) {
        return;
      }
    }
    connections.emplace_back(conn);
  }

  void remove(const BaseReplicationStreamProtocol* conn) {
    std::lock_guard<std::mutex> lock(mutex);
    connections.erase(
        std::remove_if(connections.begin(), connections.end(),
                       [conn](const auto& w) {
                         auto sp = w.lock();
                         return !sp || sp.get() == conn;
                       }),
        connections.end());
  }

  std::vector<std::shared_ptr<BaseReplicationStreamProtocol>> snapshot() {
    std::lock_guard<std::mutex> lock(mutex);
    std::vector<std::shared_ptr<BaseReplicationStreamProtocol>> result;
    result.reserve(connections.size());
    for (auto it = connections.begin(); it != connections.end();) {
      if (auto sp = it->lock()) {
        result.push_back(std::move(sp));
        ++it;
      } else {
        it = connections.erase(it);
      }
    }
    return result;
  }

 private:
  void prune_expired_locked() {
    connections.erase(
        std::remove_if(connections.begin(), connections.end(),
                       [](const auto& w) { return w.expired(); }),
        connections.end());
  }
};

ConnectedConnectionsRegistry& connections_registry() {
  static ConnectedConnectionsRegistry registry;
  return registry;
}

// Определяет адрес удалённого узла по файловому дескриптору сокета.
std::string resolve_peer_address_from_fd(int fd) {
  if (fd < 0) {
    return "unknown";
  }
  ::sockaddr_storage ss{};
  ::socklen_t len = sizeof(ss);
  if (::getpeername(fd, reinterpret_cast<::sockaddr*>(&ss), &len) != 0) {
    return "fd:" + std::to_string(fd);
  }
  char host_buf[INET6_ADDRSTRLEN] = {};
  if (ss.ss_family == AF_INET) {
    const auto* sin = reinterpret_cast<const ::sockaddr_in*>(&ss);
    if (::inet_ntop(AF_INET, &sin->sin_addr, host_buf, sizeof(host_buf)) !=
        nullptr) {
      return std::string(host_buf) + ":" +
             std::to_string(ntohs(sin->sin_port));
    }
  } else if (ss.ss_family == AF_INET6) {
    const auto* sin6 = reinterpret_cast<const ::sockaddr_in6*>(&ss);
    if (::inet_ntop(AF_INET6, &sin6->sin6_addr, host_buf, sizeof(host_buf)) !=
        nullptr) {
      return "[" + std::string(host_buf) +
             "]:" + std::to_string(ntohs(sin6->sin6_port));
    }
  } else if (ss.ss_family == AF_UNIX) {
    const auto* sun = reinterpret_cast<const ::sockaddr_un*>(&ss);
    if (sun->sun_path[0] != '\0') {
      return std::string("unix:") + sun->sun_path;
    }
    return "unix:anonymous";
  }
  return "fd:" + std::to_string(fd);
}

}  // namespace

// ============================================================================
// Команды протокола репликации (commands.py)
// ============================================================================

std::string Command::format_wire_line() const {
  std::string out;
  const std::string_view cmd_name = name();
  const std::string payload = to_line();
  out.reserve(cmd_name.size() + 1 + payload.size());
  out.append(cmd_name);
  out.push_back(' ');
  out.append(payload);
  return out;
}

std::string Command::repr() const {
  return std::string(name()) + "(" + to_line() + ")";
}

std::shared_ptr<ServerCommand> ServerCommand::from_line(std::string_view line) {
  return std::make_shared<ServerCommand>(std::string(line));
}

RdataCommand::RdataCommand(std::string stream_name_in,
                           std::string instance_name_in,
                           std::optional<Token> token_in,
                           StreamRow row_in)
    : stream_name(std::move(stream_name_in)),
      instance_name(std::move(instance_name_in)),
      token(token_in),
      row(std::move(row_in)) {}

std::shared_ptr<RdataCommand> RdataCommand::from_line(std::string_view line) {
  const auto parts = split_space_max(line, 3);
  if (parts.size() != 4) {
    throw ReplicationProtocolError(
        "Invalid RDATA command: expected 4 space-separated fields");
  }
  std::optional<Token> parsed_token;
  if (parts[2] != "batch") {
    parsed_token = parse_int64_strict(parts[2], "RDATA.token");
  }
  StreamRow parsed_row = pcp::util::decode_json(parts[3]);
  return std::make_shared<RdataCommand>(std::string(parts[0]),
                                        std::string(parts[1]),
                                        parsed_token,
                                        std::move(parsed_row));
}

std::string RdataCommand::to_line() const {
  std::string out;
  const std::string token_str =
      token.has_value() ? std::to_string(*token) : std::string("batch");
  const std::string row_json = pcp::util::encode_json(row);
  out.reserve(stream_name.size() + instance_name.size() + token_str.size() +
              row_json.size() + 3);
  out.append(stream_name);
  out.push_back(' ');
  out.append(instance_name);
  out.push_back(' ');
  out.append(token_str);
  out.push_back(' ');
  out.append(row_json);
  return out;
}

std::string RdataCommand::get_logcontext_id() const {
  return "RDATA-" + stream_name;
}

std::string RdataCommand::repr() const {
  return "RdataCommand(stream=" + stream_name + ", instance=" + instance_name +
         ", token=" + (token.has_value() ? std::to_string(*token) : "batch") +
         ")";
}

PositionCommand::PositionCommand(std::string stream_name_in,
                                 std::string instance_name_in,
                                 Token prev_token_in,
                                 Token new_token_in)
    : stream_name(std::move(stream_name_in)),
      instance_name(std::move(instance_name_in)),
      prev_token(prev_token_in),
      new_token(new_token_in) {}

std::shared_ptr<PositionCommand> PositionCommand::from_line(
    std::string_view line) {
  const auto parts = split_space_max(line, 3);
  if (parts.size() != 4) {
    throw ReplicationProtocolError(
        "Invalid POSITION command: expected 4 space-separated fields");
  }
  return std::make_shared<PositionCommand>(
      std::string(parts[0]),
      std::string(parts[1]),
      parse_int64_strict(parts[2], "POSITION.prev_token"),
      parse_int64_strict(parts[3], "POSITION.new_token"));
}

std::string PositionCommand::to_line() const {
  return stream_name + " " + instance_name + " " + std::to_string(prev_token) +
         " " + std::to_string(new_token);
}

std::string PositionCommand::repr() const {
  return "PositionCommand(stream=" + stream_name +
         ", instance=" + instance_name +
         ", prev_token=" + std::to_string(prev_token) +
         ", new_token=" + std::to_string(new_token) + ")";
}

std::shared_ptr<ErrorCommand> ErrorCommand::from_line(std::string_view line) {
  return std::make_shared<ErrorCommand>(std::string(line));
}

std::shared_ptr<PingCommand> PingCommand::from_line(std::string_view line) {
  return std::make_shared<PingCommand>(std::string(line));
}

std::shared_ptr<NameCommand> NameCommand::from_line(std::string_view line) {
  return std::make_shared<NameCommand>(std::string(line));
}

std::shared_ptr<ReplicateCommand> ReplicateCommand::from_line(
    std::string_view line) {
  (void)line;
  return std::make_shared<ReplicateCommand>();
}

UserSyncCommand::UserSyncCommand(std::string instance_id_in,
                                 std::string user_id_in,
                                 std::optional<std::string> device_id_in,
                                 bool is_syncing_in,
                                 std::int64_t last_sync_ms_in)
    : instance_id(std::move(instance_id_in)),
      user_id(std::move(user_id_in)),
      device_id(std::move(device_id_in)),
      is_syncing(is_syncing_in),
      last_sync_ms(last_sync_ms_in) {}

std::shared_ptr<UserSyncCommand> UserSyncCommand::from_line(
    std::string_view line) {
  const auto parts = split_space_max(line, 4);
  if (parts.size() != 5) {
    throw ReplicationProtocolError(
        "Invalid USER_SYNC command: expected 5 space-separated fields");
  }
  std::optional<std::string> parsed_device_id;
  if (parts[2] != "None") {
    parsed_device_id = std::string(parts[2]);
  }
  const std::string_view state = parts[3];
  if (state != "start" && state != "end") {
    throw ReplicationProtocolError("Invalid USER_SYNC state '" +
                                   std::string(state) + "'");
  }
  return std::make_shared<UserSyncCommand>(
      std::string(parts[0]),
      std::string(parts[1]),
      std::move(parsed_device_id),
      state == "start",
      parse_int64_strict(parts[4], "USER_SYNC.last_sync_ms"));
}

std::string UserSyncCommand::to_line() const {
  return instance_id + " " + user_id + " " +
         (device_id.has_value() ? *device_id : std::string("None")) + " " +
         (is_syncing ? "start" : "end") + " " + std::to_string(last_sync_ms);
}

std::string UserSyncCommand::repr() const {
  return "UserSyncCommand(instance_id=" + instance_id + ", user_id=" + user_id +
         ", device_id=" + (device_id.has_value() ? *device_id : "None") +
         ", is_syncing=" + (is_syncing ? "true" : "false") +
         ", last_sync_ms=" + std::to_string(last_sync_ms) + ")";
}

std::shared_ptr<ClearUserSyncsCommand> ClearUserSyncsCommand::from_line(
    std::string_view line) {
  return std::make_shared<ClearUserSyncsCommand>(std::string(line));
}

std::shared_ptr<FederationAckCommand> FederationAckCommand::from_line(
    std::string_view line) {
  const auto parts = split_space_max(line, 1);
  if (parts.size() != 2) {
    throw ReplicationProtocolError(
        "Invalid FEDERATION_ACK command: expected 2 space-separated fields");
  }
  return std::make_shared<FederationAckCommand>(
      std::string(parts[0]),
      parse_int64_strict(parts[1], "FEDERATION_ACK.token"));
}

std::string FederationAckCommand::to_line() const {
  return instance_name + " " + std::to_string(token);
}

std::string FederationAckCommand::repr() const {
  return "FederationAckCommand(instance_name=" + instance_name +
         ", token=" + std::to_string(token) + ")";
}

UserIpCommand::UserIpCommand(std::string user_id_in,
                             std::string access_token_in,
                             std::string ip_in,
                             std::string user_agent_in,
                             std::optional<std::string> device_id_in,
                             std::int64_t last_seen_in)
    : user_id(std::move(user_id_in)),
      access_token(std::move(access_token_in)),
      ip(std::move(ip_in)),
      user_agent(std::move(user_agent_in)),
      device_id(std::move(device_id_in)),
      last_seen(last_seen_in) {}

std::shared_ptr<UserIpCommand> UserIpCommand::from_line(std::string_view line) {
  const auto parts = split_space_max(line, 1);
  if (parts.size() != 2) {
    throw ReplicationProtocolError(
        "Invalid USER_IP command: expected '<user_id> <json_tuple>'");
  }
  const pcp::Json arr = pcp::util::decode_json(parts[1]);
  if (!arr.is_array() || arr.size() != 5) {
    throw ReplicationProtocolError(
        "Invalid USER_IP payload: expected JSON array of length 5");
  }
  std::optional<std::string> parsed_device_id;
  if (!arr[3].is_null()) {
    parsed_device_id = arr[3].get<std::string>();
  }
  return std::make_shared<UserIpCommand>(std::string(parts[0]),
                                         arr[0].get<std::string>(),
                                         arr[1].get<std::string>(),
                                         arr[2].get<std::string>(),
                                         std::move(parsed_device_id),
                                         arr[4].get<std::int64_t>());
}

std::string UserIpCommand::to_line() const {
  pcp::Json arr = pcp::Json::array({
      access_token,
      ip,
      user_agent,
      device_id.has_value() ? pcp::Json(*device_id) : pcp::Json(nullptr),
      last_seen,
  });
  return user_id + " " + pcp::util::encode_json(arr);
}

std::string UserIpCommand::repr() const {
  return "UserIpCommand('" + user_id + "', .., '" + ip + "', '" + user_agent +
         "', " + (device_id.has_value() ? ("'" + *device_id + "'") : "None") +
         ", " + std::to_string(last_seen) + ")";
}

std::string UserIpCommand::redis_channel_name(std::string_view prefix) const {
  return std::string(prefix) + "/USER_IP";
}

std::shared_ptr<RemoteServerUpCommand> RemoteServerUpCommand::from_line(
    std::string_view line) {
  return std::make_shared<RemoteServerUpCommand>(std::string(line));
}

std::shared_ptr<NewServerJoinedCommand> NewServerJoinedCommand::from_line(
    std::string_view line) {
  const auto parts = split_space_max(line, 1);
  if (parts.size() != 2) {
    throw ReplicationProtocolError(
        "Invalid NEW_SERVER_JOINED command: expected '<server> <room_id>'");
  }
  return std::make_shared<NewServerJoinedCommand>(std::string(parts[0]),
                                                  std::string(parts[1]));
}

std::string NewServerJoinedCommand::to_line() const {
  return server + " " + room_id;
}

std::string NewServerJoinedCommand::repr() const {
  return "NewServerJoinedCommand(server=" + server + ", room_id=" + room_id +
         ")";
}

std::shared_ptr<LockReleasedCommand> LockReleasedCommand::from_line(
    std::string_view line) {
  const pcp::Json arr = pcp::util::decode_json(line);
  if (!arr.is_array() || arr.size() != 3) {
    throw ReplicationProtocolError(
        "Invalid LOCK_RELEASED payload: expected JSON array of length 3");
  }
  return std::make_shared<LockReleasedCommand>(arr[0].get<std::string>(),
                                               arr[1].get<std::string>(),
                                               arr[2].get<std::string>());
}

std::string LockReleasedCommand::to_line() const {
  return pcp::util::encode_json(
      pcp::Json::array({instance_name, lock_name, lock_key}));
}

std::string LockReleasedCommand::repr() const {
  return "LockReleasedCommand(instance_name=" + instance_name +
         ", lock_name=" + lock_name + ", lock_key=" + lock_key + ")";
}

std::shared_ptr<NewActiveTaskCommand> NewActiveTaskCommand::from_line(
    std::string_view line) {
  return std::make_shared<NewActiveTaskCommand>(std::string(line));
}

std::shared_ptr<CancelTaskCommand> CancelTaskCommand::from_line(
    std::string_view line) {
  return std::make_shared<CancelTaskCommand>(std::string(line));
}

std::shared_ptr<RemovePusherCommand> RemovePusherCommand::from_line(
    std::string_view line) {
  const pcp::Json arr = pcp::util::decode_json(line);
  if (!arr.is_array() || arr.size() != 3) {
    throw ReplicationProtocolError(
        "Invalid REMOVE_PUSHER payload: expected JSON array of length 3");
  }
  return std::make_shared<RemovePusherCommand>(arr[0].get<std::string>(),
                                               arr[1].get<std::string>(),
                                               arr[2].get<std::string>());
}

std::string RemovePusherCommand::to_line() const {
  return pcp::util::encode_json(pcp::Json::array({app_id, pushkey, user_id}));
}

std::string RemovePusherCommand::repr() const {
  return "RemovePusherCommand(app_id=" + app_id + ", user_id=" + user_id + ")";
}

std::shared_ptr<InvalidateCacheCommand> InvalidateCacheCommand::from_line(
    std::string_view line) {
  const auto parts = split_space_max(line, 1);
  if (parts.empty() || parts[0].empty()) {
    throw ReplicationProtocolError(
        "Invalid INVALIDATE_CACHE command: missing cache name");
  }
  std::optional<std::vector<std::string>> parsed_keys;
  if (parts.size() == 2 && !parts[1].empty()) {
    const pcp::Json j = pcp::util::decode_json(parts[1]);
    if (!j.is_null()) {
      if (!j.is_array()) {
        throw ReplicationProtocolError(
            "Invalid INVALIDATE_CACHE keys: expected JSON array or null");
      }
      std::vector<std::string> vec;
      vec.reserve(j.size());
      for (const auto& elem : j) {
        vec.push_back(elem.is_string() ? elem.get<std::string>() : elem.dump());
      }
      parsed_keys = std::move(vec);
    }
  }
  return std::make_shared<InvalidateCacheCommand>(std::string(parts[0]),
                                                  std::move(parsed_keys));
}

std::string InvalidateCacheCommand::to_line() const {
  pcp::Json keys_json = nullptr;
  if (keys.has_value()) {
    keys_json = *keys;
  }
  return cache_name + " " + pcp::util::encode_json(keys_json);
}

std::string InvalidateCacheCommand::repr() const {
  return "InvalidateCacheCommand(cache_name=" + cache_name + ")";
}

std::shared_ptr<SyncCommand> SyncCommand::from_line(std::string_view line) {
  const auto parts = split_space_max(line, 1);
  if (parts.size() != 2) {
    throw ReplicationProtocolError(
        "Invalid SYNC command: expected '<stream_name> <token>'");
  }
  return std::make_shared<SyncCommand>(
      std::string(parts[0]), parse_int64_strict(parts[1], "SYNC.token"));
}

std::string SyncCommand::to_line() const {
  return stream_name + " " + std::to_string(token);
}

std::string SyncCommand::repr() const {
  return "SyncCommand(stream_name=" + stream_name +
         ", token=" + std::to_string(token) + ")";
}

const std::unordered_map<std::string, CommandFactory>& command_map() {
  static const std::unordered_map<std::string, CommandFactory> kMap = {
      {std::string(ServerCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return ServerCommand::from_line(l);
       }},
      {std::string(RdataCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return RdataCommand::from_line(l);
       }},
      {std::string(PositionCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return PositionCommand::from_line(l);
       }},
      {std::string(ErrorCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return ErrorCommand::from_line(l);
       }},
      {std::string(PingCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return PingCommand::from_line(l);
       }},
      {std::string(NameCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return NameCommand::from_line(l);
       }},
      {std::string(ReplicateCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return ReplicateCommand::from_line(l);
       }},
      {std::string(UserSyncCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return UserSyncCommand::from_line(l);
       }},
      {std::string(FederationAckCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return FederationAckCommand::from_line(l);
       }},
      {std::string(UserIpCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return UserIpCommand::from_line(l);
       }},
      {std::string(RemoteServerUpCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return RemoteServerUpCommand::from_line(l);
       }},
      {std::string(NewServerJoinedCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return NewServerJoinedCommand::from_line(l);
       }},
      {std::string(ClearUserSyncsCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return ClearUserSyncsCommand::from_line(l);
       }},
      {std::string(LockReleasedCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return LockReleasedCommand::from_line(l);
       }},
      {std::string(NewActiveTaskCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return NewActiveTaskCommand::from_line(l);
       }},
      {std::string(CancelTaskCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return CancelTaskCommand::from_line(l);
       }},
      {std::string(RemovePusherCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return RemovePusherCommand::from_line(l);
       }},
      {std::string(InvalidateCacheCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return InvalidateCacheCommand::from_line(l);
       }},
      {std::string(SyncCommand::NAME),
       [](std::string_view l) -> std::shared_ptr<Command> {
         return SyncCommand::from_line(l);
       }},
  };
  return kMap;
}

const std::unordered_set<std::string>& valid_server_commands() {
  static const std::unordered_set<std::string> kServer = {
      std::string(ServerCommand::NAME),
      std::string(RdataCommand::NAME),
      std::string(PositionCommand::NAME),
      std::string(ErrorCommand::NAME),
      std::string(PingCommand::NAME),
      std::string(RemoteServerUpCommand::NAME),
      std::string(NewServerJoinedCommand::NAME),
      std::string(LockReleasedCommand::NAME),
  };
  return kServer;
}

const std::unordered_set<std::string>& valid_client_commands() {
  static const std::unordered_set<std::string> kClient = {
      std::string(NameCommand::NAME),
      std::string(ReplicateCommand::NAME),
      std::string(PingCommand::NAME),
      std::string(UserSyncCommand::NAME),
      std::string(ClearUserSyncsCommand::NAME),
      std::string(FederationAckCommand::NAME),
      std::string(UserIpCommand::NAME),
      std::string(ErrorCommand::NAME),
      std::string(RemoteServerUpCommand::NAME),
      std::string(NewServerJoinedCommand::NAME),
      std::string(LockReleasedCommand::NAME),
  };
  return kClient;
}

std::shared_ptr<Command> parse_command_from_line(std::string_view line) {
  const std::size_t idx = line.find(' ');
  std::string_view cmd_name;
  std::string_view rest_of_line;
  if (idx != std::string_view::npos) {
    cmd_name = line.substr(0, idx);
    rest_of_line = line.substr(idx + 1);
  } else {
    cmd_name = line;
    rest_of_line = {};
  }

  const auto& cmap = command_map();
  const auto it = cmap.find(std::string(cmd_name));
  if (it == cmap.end()) {
    commands_logger()->error("Unknown replication command: " +
                             std::string(cmd_name));
    throw ReplicationProtocolError("Unknown replication command: '" +
                                   std::string(cmd_name) + "'");
  }
  return it->second(rest_of_line);
}

std::string serialize_command_line(const Command& cmd) {
  return cmd.format_wire_line();
}

// ============================================================================
// ClientContextFactory (synapse/replication/tcp/context.py)
// ============================================================================

ClientContextFactory::ClientContextFactory(
    pcp::config::RedisConfig redis_config)
    : redis_config_(std::move(redis_config)) {}

pcp::crypto::SslCtxPtr ClientContextFactory::get_context() const {
  ::SSL_CTX* raw_ctx = ::SSL_CTX_new(::TLS_client_method());
  if (raw_ctx == nullptr) {
    throw pcp::crypto::TlsError::setup(
        "Failed to allocate OpenSSL SSL_CTX for Redis client: " +
        openssl_last_error_string());
  }
  pcp::crypto::SslCtxPtr ctx(raw_ctx, pcp::crypto::SslCtxDeleter{});

  ::SSL_CTX_set_min_proto_version(ctx.get(), TLS1_2_VERSION);
  ::SSL_CTX_set_options(ctx.get(), SSL_OP_NO_COMPRESSION);

  if (redis_config_.redis_certificate.has_value() &&
      !redis_config_.redis_certificate->empty()) {
    if (::SSL_CTX_use_certificate_chain_file(
            ctx.get(), redis_config_.redis_certificate->c_str()) != 1) {
      // Резервный вызов для одиночного PEM-сертификата.
      if (::SSL_CTX_use_certificate_file(
              ctx.get(),
              redis_config_.redis_certificate->c_str(),
              SSL_FILETYPE_PEM) != 1) {
        throw pcp::crypto::TlsError::setup(
            "Failed to load Redis TLS certificate '" +
            *redis_config_.redis_certificate +
            "': " + openssl_last_error_string());
      }
    }
  }

  if (redis_config_.redis_private_key.has_value() &&
      !redis_config_.redis_private_key->empty()) {
    if (::SSL_CTX_use_PrivateKey_file(
            ctx.get(),
            redis_config_.redis_private_key->c_str(),
            SSL_FILETYPE_PEM) != 1) {
      throw pcp::crypto::TlsError::setup(
          "Failed to load Redis TLS private key '" +
          *redis_config_.redis_private_key +
          "': " + openssl_last_error_string());
    }
    if (redis_config_.redis_certificate.has_value() &&
        !redis_config_.redis_certificate->empty()) {
      if (::SSL_CTX_check_private_key(ctx.get()) != 1) {
        throw pcp::crypto::TlsError::setup(
            "Redis TLS private key does not match certificate: " +
            openssl_last_error_string());
      }
    }
  }

  if (redis_config_.redis_ca_file.has_value() &&
      !redis_config_.redis_ca_file->empty()) {
    if (::SSL_CTX_load_verify_locations(
            ctx.get(), redis_config_.redis_ca_file->c_str(), nullptr) != 1) {
      throw pcp::crypto::TlsError::setup(
          "Failed to load Redis CA file '" + *redis_config_.redis_ca_file +
          "': " + openssl_last_error_string());
    }
    ::SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
  } else if (redis_config_.redis_ca_path.has_value() &&
             !redis_config_.redis_ca_path->empty()) {
    if (::SSL_CTX_load_verify_locations(
            ctx.get(), nullptr, redis_config_.redis_ca_path->c_str()) != 1) {
      throw pcp::crypto::TlsError::setup(
          "Failed to load Redis CA path '" + *redis_config_.redis_ca_path +
          "': " + openssl_last_error_string());
    }
    ::SSL_CTX_set_verify(ctx.get(), SSL_VERIFY_PEER, nullptr);
  } else {
    ::SSL_CTX_set_default_verify_paths(ctx.get());
  }

  return ctx;
}

pcp::crypto::SslUniquePtr ClientContextFactory::create_client_ssl(
    std::string_view server_hostname) const {
  auto ctx = get_context();
  ::SSL* raw_ssl = ::SSL_new(ctx.get());
  if (raw_ssl == nullptr) {
    throw pcp::crypto::TlsError::setup(
        "Failed to allocate OpenSSL SSL object for Redis client: " +
        openssl_last_error_string());
  }
  pcp::crypto::SslUniquePtr ssl(raw_ssl);
  ::SSL_set_connect_state(ssl.get());
  if (!server_hostname.empty() && !pcp::crypto::is_ip_address(server_hostname)) {
    const std::string host_str(server_hostname);
    ::SSL_set_tlsext_host_name(ssl.get(), host_str.c_str());
  }
  return ssl;
}

// ============================================================================
// ExternalCache (synapse/replication/tcp/external_cache.py)
// ============================================================================

pcp::metrics::Counter& external_cache_set_counter() {
  static pcp::metrics::Counter counter(
      "synapse_external_cache_set",
      "Number of times we set a cache",
      {"cache_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& external_cache_get_counter() {
  static pcp::metrics::Counter counter(
      "synapse_external_cache_get",
      "Number of times we get a cache",
      {"cache_name", "hit", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Histogram& external_cache_response_timer() {
  static pcp::metrics::Histogram hist(
      "synapse_external_cache_response_time_seconds",
      "Time taken to get a response from Redis for a cache get/set request",
      {"method", std::string(pcp::metrics::SERVER_NAME_LABEL)},
      {0.001, 0.002, 0.005, 0.01, 0.02, 0.05});
  return hist;
}

ExternalCache::ExternalCache(std::string server_name,
                             bool redis_enabled,
                             std::shared_ptr<IRedisConnection> redis_connection)
    : server_name_(std::move(server_name)),
      redis_connection_(redis_enabled ? std::move(redis_connection) : nullptr) {
}

ExternalCache::ExternalCache(const pcp::config::HomeServerConfig& config,
                             std::shared_ptr<IRedisConnection> redis_connection)
    : ExternalCache(config.server.server_name,
                    config.redis.redis_enabled,
                    std::move(redis_connection)) {}

std::string ExternalCache::get_redis_key(std::string_view cache_name,
                                         std::string_view key) {
  std::string out;
  out.reserve(9 + cache_name.size() + 1 + key.size());
  out.append("cache_v1:");
  out.append(cache_name);
  out.push_back(':');
  out.append(key);
  return out;
}

void ExternalCache::set(const std::string& cache_name,
                        const std::string& key,
                        const pcp::Json& value,
                        std::int64_t expiry_ms) {
  if (!redis_connection_) {
    return;
  }

  external_cache_set_counter()
      .labels(pcp::metrics::LabelValues{cache_name, server_name_})
      .inc();

  const std::string encoded_value = pcp::util::encode_json(value);
  external_cache_logger()->debug("Caching " + cache_name + " " + key + ": " +
                                 encoded_value);

  auto span_scope = pcp::logging::start_active_span(
      "ExternalCache.set",
      std::nullopt,
      {},
      {{std::string(pcp::logging::SynapseTags::CACHE_NAME), cache_name}});

  auto timer_guard = external_cache_response_timer()
                         .labels(pcp::metrics::LabelValues{"set", server_name_})
                         .time();
  redis_connection_->set(
      get_redis_key(cache_name, key), encoded_value, expiry_ms);
}

std::optional<pcp::Json> ExternalCache::get(const std::string& cache_name,
                                            const std::string& key) {
  if (!redis_connection_) {
    return std::nullopt;
  }

  std::optional<std::string> result;
  {
    auto span_scope = pcp::logging::start_active_span(
        "ExternalCache.get",
        std::nullopt,
        {},
        {{std::string(pcp::logging::SynapseTags::CACHE_NAME), cache_name}});

    auto timer_guard = external_cache_response_timer()
                           .labels(pcp::metrics::LabelValues{"get", server_name_})
                           .time();
    result = redis_connection_->get(get_redis_key(cache_name, key));
  }

  external_cache_logger()->debug(
      "Got cache result " + cache_name + " " + key + ": " +
      (result.has_value() ? *result : std::string("<null>")));

  external_cache_get_counter()
      .labels(pcp::metrics::LabelValues{cache_name, result.has_value() ? "True" : "False", server_name_})
      .inc();

  if (!result.has_value() || result->empty()) {
    return std::nullopt;
  }

  return pcp::util::decode_json(*result);
}

// ============================================================================
// PosixTcpTransport — неблокирующий POSIX/OpenSSL транспорт
// ============================================================================

PosixTcpTransport::PosixTcpTransport(int fd,
                                     std::string peer_addr,
                                     pcp::crypto::SslUniquePtr ssl,
                                     std::size_t high_water_mark,
                                     std::size_t low_water_mark)
    : fd_(fd),
      peer_address_(peer_addr.empty() ? resolve_peer_address_from_fd(fd)
                                      : std::move(peer_addr)),
      ssl_(std::move(ssl)),
      high_water_mark_(high_water_mark),
      low_water_mark_(std::min(low_water_mark, high_water_mark)) {
  if (fd_ >= 0) {
    const int flags = ::fcntl(fd_, F_GETFL, 0);
    if (flags >= 0 && (flags & O_NONBLOCK) == 0) {
      ::fcntl(fd_, F_SETFL, flags | O_NONBLOCK);
    }
  }
}

PosixTcpTransport::~PosixTcpTransport() {
  std::lock_guard<std::mutex> lock(mutex_);
  close_socket_locked();
}

void PosixTcpTransport::write(std::string_view data) {
  if (data.empty()) {
    return;
  }
  IProducer* producer_to_pause = nullptr;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_ || closing_) {
      return;
    }
    write_buffer_.append(data.data(), data.size());
    (void)flush_locked();
    const std::size_t remaining = write_buffer_.size() - write_offset_;
    if (producer_ != nullptr && !producer_paused_ &&
        remaining >= high_water_mark_) {
      producer_paused_ = true;
      producer_to_pause = producer_;
    }
  }
  if (producer_to_pause != nullptr) {
    producer_to_pause->pause_producing();
  }
}

void PosixTcpTransport::lose_connection() {
  IProducer* producer_to_stop = nullptr;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_) {
      return;
    }
    closing_ = true;
    (void)flush_locked();
    if (write_offset_ >= write_buffer_.size()) {
      close_socket_locked();
      producer_to_stop = producer_;
      producer_ = nullptr;
    }
  }
  if (producer_to_stop != nullptr) {
    producer_to_stop->stop_producing();
  }
}

void PosixTcpTransport::abort_connection() {
  IProducer* producer_to_stop = nullptr;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    closing_ = true;
    write_buffer_.clear();
    write_offset_ = 0;
    close_socket_locked();
    producer_to_stop = producer_;
    producer_ = nullptr;
  }
  if (producer_to_stop != nullptr) {
    producer_to_stop->stop_producing();
  }
}

void PosixTcpTransport::register_producer(IProducer* producer, bool streaming) {
  (void)streaming;
  std::lock_guard<std::mutex> lock(mutex_);
  producer_ = producer;
  producer_paused_ = false;
}

void PosixTcpTransport::unregister_producer() {
  std::lock_guard<std::mutex> lock(mutex_);
  producer_ = nullptr;
  producer_paused_ = false;
}

std::string PosixTcpTransport::peer_address() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return peer_address_;
}

int PosixTcpTransport::fileno() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return fd_;
}

std::size_t PosixTcpTransport::write_buffer_size() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return write_buffer_.size() - write_offset_;
}

std::size_t PosixTcpTransport::flush_write_buffer() {
  IProducer* producer_to_resume = nullptr;
  IProducer* producer_to_stop = nullptr;
  std::size_t written = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (closed_) {
      return 0;
    }
    written = flush_locked();
    const std::size_t remaining = write_buffer_.size() - write_offset_;
    if (closing_ && remaining == 0) {
      close_socket_locked();
      producer_to_stop = producer_;
      producer_ = nullptr;
    } else if (producer_ != nullptr && producer_paused_ &&
               remaining <= low_water_mark_) {
      producer_paused_ = false;
      producer_to_resume = producer_;
    }
  }
  if (producer_to_stop != nullptr) {
    producer_to_stop->stop_producing();
  } else if (producer_to_resume != nullptr) {
    producer_to_resume->resume_producing();
  }
  return written;
}

bool PosixTcpTransport::is_closing() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return closing_ || closed_;
}

ssize_t PosixTcpTransport::read_some(char* buffer,
                                     std::size_t max_len,
                                     std::string* error_out) {
  if (buffer == nullptr || max_len == 0) {
    return -1;
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (closed_ || fd_ < 0) {
    return 0;
  }
  if (ssl_) {
    const int n = ::SSL_read(
        ssl_.get(), buffer, static_cast<int>(std::min<std::size_t>(max_len, 1U << 20)));
    if (n > 0) {
      return static_cast<ssize_t>(n);
    }
    const int ssl_err = ::SSL_get_error(ssl_.get(), n);
    if (ssl_err == SSL_ERROR_WANT_READ || ssl_err == SSL_ERROR_WANT_WRITE) {
      return -1;
    }
    if (ssl_err == SSL_ERROR_ZERO_RETURN) {
      return 0;
    }
    if (error_out != nullptr) {
      *error_out = "SSL_read failed: " + openssl_last_error_string();
    }
    return -2;
  }

  while (true) {
    const ssize_t n = ::recv(fd_, buffer, max_len, MSG_DONTWAIT);
    if (n >= 0) {
      return n;
    }
    if (errno == EINTR) {
      continue;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
      return -1;
    }
    if (error_out != nullptr) {
      *error_out = std::string("recv failed: ") + std::strerror(errno);
    }
    return -2;
  }
}

std::size_t PosixTcpTransport::flush_locked() {
  std::size_t total_written = 0;
  if (closed_ || fd_ < 0) {
    return 0;
  }

  while (write_offset_ < write_buffer_.size()) {
    const char* ptr = write_buffer_.data() + write_offset_;
    const std::size_t len = write_buffer_.size() - write_offset_;
    ssize_t n = 0;
    if (ssl_) {
      const int chunk =
          static_cast<int>(std::min<std::size_t>(len, 1U << 20));
      const int rc = ::SSL_write(ssl_.get(), ptr, chunk);
      if (rc > 0) {
        n = static_cast<ssize_t>(rc);
      } else {
        const int ssl_err = ::SSL_get_error(ssl_.get(), rc);
        if (ssl_err == SSL_ERROR_WANT_WRITE || ssl_err == SSL_ERROR_WANT_READ) {
          break;
        }
        close_socket_locked();
        break;
      }
    } else {
      n = ::send(fd_, ptr, len, MSG_NOSIGNAL | MSG_DONTWAIT);
      if (n < 0) {
        if (errno == EINTR) {
          continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          break;
        }
        close_socket_locked();
        break;
      }
    }

    if (n == 0) {
      break;
    }
    write_offset_ += static_cast<std::size_t>(n);
    total_written += static_cast<std::size_t>(n);
  }

  if (write_offset_ >= write_buffer_.size()) {
    write_buffer_.clear();
    write_offset_ = 0;
  } else if (write_offset_ > 4096) {
    write_buffer_.erase(0, write_offset_);
    write_offset_ = 0;
  }

  return total_written;
}

void PosixTcpTransport::close_socket_locked() noexcept {
  if (closed_) {
    return;
  }
  closed_ = true;
  if (ssl_) {
    ::SSL_shutdown(ssl_.get());
    ssl_.reset();
  }
  if (fd_ >= 0) {
    ::shutdown(fd_, SHUT_RDWR);
    ::close(fd_);
    fd_ = -1;
  }
}

// ============================================================================
// LineProtocol (аналог twisted.protocols.basic.LineOnlyReceiver)
// ============================================================================

void LineProtocol::data_received(std::string_view data) {
  if (data.empty()) {
    return;
  }
  line_buffer_.append(data.data(), data.size());

  std::size_t start = 0;
  while (true) {
    const std::size_t nl = line_buffer_.find(DELIMITER, start);
    if (nl == std::string::npos) {
      break;
    }
    std::string_view line(line_buffer_.data() + start, nl - start);
    if (!line.empty() && line.back() == '\r') {
      line.remove_suffix(1);
    }
    start = nl + 1;

    if (line.size() > max_length_) {
      line_buffer_.clear();
      line_length_exceeded(line);
      return;
    }

    line_received(line);
    if (transport_ && transport_->is_closing()) {
      line_buffer_.clear();
      return;
    }
  }

  if (start > 0) {
    line_buffer_.erase(0, start);
  }

  if (line_buffer_.size() > max_length_) {
    std::string oversized = std::move(line_buffer_);
    line_buffer_.clear();
    line_length_exceeded(oversized);
  }
}

void LineProtocol::send_line(std::string_view line) {
  if (!transport_) {
    return;
  }
  std::string framed;
  framed.reserve(line.size() + 1);
  framed.append(line.data(), line.size());
  framed.push_back(DELIMITER);
  transport_->write(framed);
}

void LineProtocol::line_length_exceeded(std::string_view line) {
  (void)line;
  if (transport_) {
    transport_->lose_connection();
  }
}

// ============================================================================
// Метрики Prometheus протокола TCP-репликации
// ============================================================================

pcp::metrics::Counter& connection_close_counter() {
  static pcp::metrics::Counter counter(
      "synapse_replication_tcp_protocol_close_reason",
      "",
      {"reason_type", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& tcp_inbound_commands_counter() {
  static pcp::metrics::Counter counter(
      "synapse_replication_tcp_protocol_inbound_commands",
      "Number of commands received from replication, by command and name of process connected to",
      {"command", "name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& tcp_outbound_commands_counter() {
  static pcp::metrics::Counter counter(
      "synapse_replication_tcp_protocol_outbound_commands",
      "Number of commands sent to replication, by command and name of process connected to",
      {"command", "name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::LaterGauge& pending_commands_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_replication_tcp_protocol_pending_commands",
      "",
      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& transport_send_buffer_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_replication_tcp_protocol_transport_send_buffer",
      "",
      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& tcp_transport_kernel_send_buffer_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_replication_tcp_protocol_transport_kernel_send_buffer",
      "",
      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& tcp_transport_kernel_read_buffer_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_replication_tcp_protocol_transport_kernel_read_buffer",
      "",
      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

std::size_t transport_buffer_size(
    const BaseReplicationStreamProtocol& protocol) noexcept {
  auto tr = protocol.transport();
  return tr ? tr->write_buffer_size() : 0;
}

std::size_t transport_kernel_read_buffer_size(
    const BaseReplicationStreamProtocol& protocol,
    bool read) noexcept {
  auto tr = protocol.transport();
  if (!tr) {
    return 0;
  }
  const int fd = tr->fileno();
  if (fd < 0) {
    return 0;
  }

#ifdef SIOCINQ
  constexpr unsigned long kSiocInq = SIOCINQ;
#else
  constexpr unsigned long kSiocInq = 0x541B;
#endif

#ifdef SIOCOUTQ
  constexpr unsigned long kSiocOutq = SIOCOUTQ;
#elif defined(TIOCOUTQ)
  constexpr unsigned long kSiocOutq = TIOCOUTQ;
#else
  constexpr unsigned long kSiocOutq = 0x5411;
#endif

  int bytes_in_queue = 0;
  const unsigned long op = read ? kSiocInq : kSiocOutq;
  if (::ioctl(fd, op, &bytes_in_queue) != 0 || bytes_in_queue < 0) {
    return 0;
  }
  return static_cast<std::size_t>(bytes_in_queue);
}

std::vector<std::shared_ptr<BaseReplicationStreamProtocol>>
get_connected_connections() {
  return connections_registry().snapshot();
}

void ensure_protocol_metrics_registered() {
  static std::once_flag once;
  std::call_once(once, []() {
    pending_commands_gauge().register_hook(
        std::nullopt, []() -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues vals;
          for (const auto& conn : get_connected_connections()) {
            vals[{conn->connection_name(), conn->server_name()}] =
                static_cast<double>(conn->pending_commands_count());
          }
          return vals;
        });

    transport_send_buffer_gauge().register_hook(
        std::nullopt, []() -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues vals;
          for (const auto& conn : get_connected_connections()) {
            vals[{conn->connection_name(), conn->server_name()}] =
                static_cast<double>(transport_buffer_size(*conn));
          }
          return vals;
        });

    tcp_transport_kernel_send_buffer_gauge().register_hook(
        std::nullopt, []() -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues vals;
          for (const auto& conn : get_connected_connections()) {
            vals[{conn->connection_name(), conn->server_name()}] =
                static_cast<double>(
                    transport_kernel_read_buffer_size(*conn, false));
          }
          return vals;
        });

    tcp_transport_kernel_read_buffer_gauge().register_hook(
        std::nullopt, []() -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues vals;
          for (const auto& conn : get_connected_connections()) {
            vals[{conn->connection_name(), conn->server_name()}] =
                static_cast<double>(
                    transport_kernel_read_buffer_size(*conn, true));
          }
          return vals;
        });
  });
}

// ============================================================================
// BaseReplicationStreamProtocol (synapse/replication/tcp/protocol.py)
// ============================================================================

BaseReplicationStreamProtocol::BaseReplicationStreamProtocol(
    std::string server_name,
    pcp::util::Clock& clock,
    IReplicationCommandReceiver* command_handler,
    BackgroundProcessRunner bg_runner)
    : server_name_(std::move(server_name)),
      clock_(&clock),
      command_handler_(command_handler),
      bg_runner_(std::move(bg_runner)),
      last_received_command_(clock.time_msec()),
      conn_id_(pcp::util::random_string(5)) {
  ensure_protocol_metrics_registered();

  // Создаём фоновый контекст учёта CPU-статистики, изолированный от текущего контекста.
  pcp::metrics::PreserveBackgroundProcessContext preserve(nullptr);
  bg_process_ctx_ = std::make_shared<pcp::metrics::BackgroundProcessContext>(
      pcp::metrics::BackgroundProcessMetrics::instance(),
      "replication-conn",
      server_name_,
      conn_id_);
}

BaseReplicationStreamProtocol::~BaseReplicationStreamProtocol() {
  connections_registry().remove(this);
  std::shared_ptr<pcp::util::LoopingCall> ping_loop;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    ping_loop = std::move(send_ping_loop_);
  }
  if (ping_loop && ping_loop->running()) {
    ping_loop->stop();
  }
  if (bg_process_ctx_ && !bg_process_ctx_->finished()) {
    bg_process_ctx_->finish();
  }
}

void BaseReplicationStreamProtocol::connection_made() {
  protocol_logger()->info("[" + id() + "] Connection established");

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    state_ = std::string(ConnectionStates::ESTABLISHED);
  }

  connections_registry().add(shared_from_this());

  if (transport_) {
    transport_->register_producer(this, true);
  }

  send_pending_commands();

  std::weak_ptr<BaseReplicationStreamProtocol> weak_self = shared_from_this();
  auto ping_loop = clock_->looping_call(
      [weak_self]() {
        if (auto self = weak_self.lock()) {
          self->send_ping();
        }
      },
      pcp::util::Duration::from_seconds(5).to_chrono());

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    send_ping_loop_ = std::move(ping_loop);
  }

  // Всегда отправляем стартовый PING, чтобы удалённая сторона могла отслеживать таймаут.
  send_command(
      std::make_shared<PingCommand>(std::to_string(clock_->time_msec())));

  if (command_handler_ != nullptr) {
    command_handler_->new_connection(shared_from_this());
  }
}

void BaseReplicationStreamProtocol::send_ping() {
  const std::int64_t now = clock_->time_msec();

  std::optional<std::int64_t> closed_at;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    closed_at = time_we_closed_;
  }

  if (closed_at.has_value()) {
    if (now - *closed_at > PING_TIMEOUT_MS) {
      protocol_logger()->info("[" + id() +
                              "] Failed to close connection gracefully, aborting");
      if (transport_) {
        transport_->abort_connection();
      }
    }
    return;
  }

  if (now - last_sent_command_.load(std::memory_order_acquire) >= PING_TIME) {
    send_command(std::make_shared<PingCommand>(std::to_string(now)));
  }

  const std::int64_t last_rx =
      last_received_command_.load(std::memory_order_acquire);
  if (received_ping_.load(std::memory_order_acquire) &&
      (now - last_rx) > PING_TIMEOUT_MS) {
    protocol_logger()->info("[" + id() +
                            "] Connection hasn't received command in " +
                            std::to_string(now - last_rx) + " ms. Closing.");
    send_error("ping timeout");
  }
}

void BaseReplicationStreamProtocol::line_received(std::string_view line) {
  pcp::metrics::PreserveBackgroundProcessContext bg_scope(
      bg_process_ctx_.get());
  parse_and_dispatch_line(line);
}

void BaseReplicationStreamProtocol::parse_and_dispatch_line(
    std::string_view line) {
  if (is_ascii_whitespace_only(line)) {
    return;
  }

  std::shared_ptr<Command> cmd;
  try {
    ensure_valid_utf8(line);
    cmd = parse_command_from_line(line);
  } catch (const std::exception& e) {
    protocol_logger()->exception("[" + id() + "] failed to parse line: '" +
                                 std::string(line) + "' (" + e.what() + ")");
    send_error(std::string("failed to parse line: ") + e.what() + " ('" +
               std::string(line) + "'):");
    return;
  }

  const std::string cmd_name(cmd->name());
  if (!valid_inbound_commands().contains(cmd_name)) {
    protocol_logger()->error("[" + id() + "] invalid command " + cmd_name);
    send_error("invalid command: " + cmd_name);
    return;
  }

  last_received_command_.store(clock_->time_msec(), std::memory_order_release);

  tcp_inbound_commands_counter()
      .labels(pcp::metrics::LabelValues{cmd_name, connection_name(), server_name_})
      .inc();

  handle_command(cmd);
}

void BaseReplicationStreamProtocol::handle_command(
    const std::shared_ptr<Command>& cmd) {
  bool handled = handle_protocol_command(cmd);

  if (command_handler_ != nullptr) {
    auto self = shared_from_this();
    command_handler_->dispatch_command(self, cmd);
    handled = true;
  }

  if (!handled) {
    protocol_logger()->warning("Unhandled command: " + cmd->repr());
  }
}

bool BaseReplicationStreamProtocol::handle_protocol_command(
    const std::shared_ptr<Command>& cmd) {
  if (const auto* ping = dynamic_cast<const PingCommand*>(cmd.get())) {
    on_ping(*ping);
    return true;
  }
  if (const auto* err = dynamic_cast<const ErrorCommand*>(cmd.get())) {
    on_error(*err);
    return true;
  }
  return false;
}

void BaseReplicationStreamProtocol::close() {
  protocol_logger()->warning("[" + id() + "] Closing connection");
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    time_we_closed_ = clock_->time_msec();
  }
  if (transport_) {
    transport_->lose_connection();
  }
  on_connection_closed();
}

void BaseReplicationStreamProtocol::send_error(const std::string& error_string) {
  send_command(std::make_shared<ErrorCommand>(error_string), true);
  close();
}

void BaseReplicationStreamProtocol::send_command(
    const std::shared_ptr<Command>& cmd,
    bool do_buffer) {
  if (!cmd) {
    return;
  }

  std::string current_state;
  std::string current_name;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    current_state = state_;
    current_name = name_;
  }

  if (current_state == ConnectionStates::CLOSED) {
    protocol_logger()->debug("[" + id() + "] Not sending, connection closed");
    return;
  }

  if (do_buffer && current_state != ConnectionStates::ESTABLISHED) {
    queue_command(cmd);
    return;
  }

  const std::string cmd_name(cmd->name());
  tcp_outbound_commands_counter()
      .labels(pcp::metrics::LabelValues{cmd_name, current_name, server_name_})
      .inc();

  const std::string wire = cmd->format_wire_line();
  if (wire.find('\n') != std::string::npos) {
    throw ReplicationProtocolError("Unexpected newline in command: " + wire);
  }
  if (wire.size() > max_length_) {
    throw ReplicationProtocolError(
        "Failed to send command " + cmd_name + " as too long (" +
        std::to_string(wire.size()) + " > " + std::to_string(max_length_) + ")");
  }

  send_line(wire);
  last_sent_command_.store(clock_->time_msec(), std::memory_order_release);
}

void BaseReplicationStreamProtocol::queue_command(
    const std::shared_ptr<Command>& cmd) {
  std::size_t pending_size = 0;
  std::size_t limit = 0;
  std::string cur_state;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    pending_commands_.push_back(cmd);
    pending_size = pending_commands_.size();
    limit = max_line_buffer_;
    cur_state = state_;
  }
  protocol_logger()->debug("[" + id() + "] Queueing as conn " + cur_state +
                           ", cmd: " + cmd->repr());

  if (pending_size > limit) {
    protocol_logger()->error("[" + id() + "] Remote failed to keep up");
    send_command(std::make_shared<ErrorCommand>("Failed to keep up"), false);
    close();
  }
}

void BaseReplicationStreamProtocol::send_pending_commands() {
  std::deque<std::shared_ptr<Command>> pending;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    pending.swap(pending_commands_);
  }
  for (const auto& cmd : pending) {
    send_command(cmd, true);
  }
}

void BaseReplicationStreamProtocol::on_ping(const PingCommand& cmd) {
  (void)cmd;
  received_ping_.store(true, std::memory_order_release);
}

void BaseReplicationStreamProtocol::on_error(const ErrorCommand& cmd) {
  protocol_logger()->error("[" + id() + "] Remote reported error: '" +
                           cmd.data + "'");
}

void BaseReplicationStreamProtocol::pause_producing() {
  protocol_logger()->info("[" + id() + "] Pause producing");
  std::lock_guard<std::mutex> lock(state_mutex_);
  if (state_ != ConnectionStates::CLOSED) {
    state_ = std::string(ConnectionStates::PAUSED);
  }
}

void BaseReplicationStreamProtocol::resume_producing() {
  protocol_logger()->info("[" + id() + "] Resume producing");
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (state_ == ConnectionStates::CLOSED) {
      return;
    }
    state_ = std::string(ConnectionStates::ESTABLISHED);
  }
  send_pending_commands();
}

void BaseReplicationStreamProtocol::stop_producing() {
  protocol_logger()->info("[" + id() + "] Stop producing");
  on_connection_closed();
}

void BaseReplicationStreamProtocol::connection_lost(
    std::string_view reason_type,
    std::string_view reason_detail) {
  protocol_logger()->info("[" + id() + "] Replication connection closed: " +
                          std::string(reason_type) + " (" +
                          std::string(reason_detail) + ")");

  connection_close_counter()
      .labels(pcp::metrics::LabelValues{std::string(reason_type), server_name_})
      .inc();

  connections_registry().remove(this);

  std::shared_ptr<pcp::util::LoopingCall> ping_loop;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    ping_loop = std::move(send_ping_loop_);
  }
  if (ping_loop && ping_loop->running()) {
    ping_loop->stop();
  }

  on_connection_closed();
}

void BaseReplicationStreamProtocol::on_connection_closed() {
  bool first_close = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    state_ = std::string(ConnectionStates::CLOSED);
    pending_commands_.clear();
    if (!connection_closed_handled_) {
      connection_closed_handled_ = true;
      first_close = true;
    }
  }

  if (!first_close) {
    return;
  }

  protocol_logger()->info("[" + id() + "] Connection was closed");

  if (command_handler_ != nullptr) {
    if (auto self = weak_from_this().lock()) {
      command_handler_->lost_connection(self);
    }
  }

  if (transport_) {
    transport_->unregister_producer();
  }

  if (bg_process_ctx_ && !bg_process_ctx_->finished()) {
    bg_process_ctx_->finish();
  }
}

const std::unordered_set<std::string>&
BaseReplicationStreamProtocol::valid_inbound_commands() const {
  static const std::unordered_set<std::string> kEmpty;
  return kEmpty;
}

const std::unordered_set<std::string>&
BaseReplicationStreamProtocol::valid_outbound_commands() const {
  static const std::unordered_set<std::string> kEmpty;
  return kEmpty;
}

std::string BaseReplicationStreamProtocol::id() const {
  return connection_name() + "-" + conn_id_;
}

std::string BaseReplicationStreamProtocol::connection_name() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return name_;
}

std::string BaseReplicationStreamProtocol::state() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return state_;
}

std::size_t BaseReplicationStreamProtocol::pending_commands_count() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return pending_commands_.size();
}

std::string BaseReplicationStreamProtocol::to_string() const {
  const std::string addr = transport_ ? transport_->peer_address() : "None";
  return "ReplicationConnection<name=" + connection_name() +
         ",conn_id=" + conn_id_ + ",addr=" + addr + ">";
}

void BaseReplicationStreamProtocol::line_length_exceeded(std::string_view line) {
  (void)line;
  send_error("Line length exceeded");
}

void BaseReplicationStreamProtocol::run_background(const std::string& desc,
                                                   std::function<void()> fn) {
  if (bg_runner_) {
    bg_runner_(desc, std::move(fn));
  } else {
    pcp::metrics::run_as_background_process(desc, server_name_, std::move(fn));
  }
}

// ============================================================================
// ServerReplicationStreamProtocol
// ============================================================================

ServerReplicationStreamProtocol::ServerReplicationStreamProtocol(
    std::string server_name,
    pcp::util::Clock& clock,
    IReplicationCommandReceiver* command_handler,
    BackgroundProcessRunner bg_runner)
    : BaseReplicationStreamProtocol(std::move(server_name),
                                    clock,
                                    command_handler,
                                    std::move(bg_runner)) {}

void ServerReplicationStreamProtocol::connection_made() {
  send_command(std::make_shared<ServerCommand>(server_name_), true);
  BaseReplicationStreamProtocol::connection_made();
}

const std::unordered_set<std::string>&
ServerReplicationStreamProtocol::valid_inbound_commands() const {
  return valid_client_commands();
}

const std::unordered_set<std::string>&
ServerReplicationStreamProtocol::valid_outbound_commands() const {
  return valid_server_commands();
}

bool ServerReplicationStreamProtocol::handle_protocol_command(
    const std::shared_ptr<Command>& cmd) {
  if (const auto* name_cmd = dynamic_cast<const NameCommand*>(cmd.get())) {
    on_name(*name_cmd);
    return true;
  }
  return BaseReplicationStreamProtocol::handle_protocol_command(cmd);
}

void ServerReplicationStreamProtocol::on_name(const NameCommand& cmd) {
  protocol_logger()->info("[" + id() + "] Renamed to '" + cmd.data + "'");
  std::lock_guard<std::mutex> lock(state_mutex_);
  name_ = cmd.data;
}

// ============================================================================
// ClientReplicationStreamProtocol
// ============================================================================

ClientReplicationStreamProtocol::ClientReplicationStreamProtocol(
    std::string client_name,
    std::string server_name,
    pcp::util::Clock& clock,
    IReplicationCommandReceiver* command_handler,
    BackgroundProcessRunner bg_runner)
    : BaseReplicationStreamProtocol(std::move(server_name),
                                    clock,
                                    command_handler,
                                    std::move(bg_runner)),
      client_name_(std::move(client_name)) {}

void ClientReplicationStreamProtocol::connection_made() {
  send_command(std::make_shared<NameCommand>(client_name_), true);
  BaseReplicationStreamProtocol::connection_made();
  replicate();
}

void ClientReplicationStreamProtocol::replicate() {
  protocol_logger()->info("[" + id() + "] Subscribing to replication streams");
  send_command(std::make_shared<ReplicateCommand>(), true);
}

const std::unordered_set<std::string>&
ClientReplicationStreamProtocol::valid_inbound_commands() const {
  return valid_server_commands();
}

const std::unordered_set<std::string>&
ClientReplicationStreamProtocol::valid_outbound_commands() const {
  return valid_client_commands();
}

bool ClientReplicationStreamProtocol::handle_protocol_command(
    const std::shared_ptr<Command>& cmd) {
  if (const auto* srv_cmd = dynamic_cast<const ServerCommand*>(cmd.get())) {
    on_server(*srv_cmd);
    return true;
  }
  return BaseReplicationStreamProtocol::handle_protocol_command(cmd);
}

void ClientReplicationStreamProtocol::on_server(const ServerCommand& cmd) {
  if (cmd.data != server_name_) {
    protocol_logger()->error("[" + id() + "] Connected to wrong remote: '" +
                             cmd.data + "'");
    send_error("Wrong remote");
  }
}

}  // namespace pcp::replication::tcp
