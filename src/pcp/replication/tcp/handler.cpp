// Реализация ReplicationDataHandler, FederationSenderHandler,
// ReplicationCommandHandler, ReplicationStreamer, ReplicationStreamProtocolFactory,
// ReplicationClientHandler и стека Redis RESP2/RESP3 (RedisSocket,
// RedisConnectionHandler, RedisSubscriber, SynapseRedisFactory,
// RedisDirectTcpReplicationClientFactory).
// Перевод synapse/replication/tcp/{client.py,handler.py,resource.py,redis.py}
// из Matrix Synapse v1.167.1 в C++23.

#include "pcp/replication/tcp/handler.hpp"

#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <cstring>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <chrono>
#include <random>
#include <sstream>

namespace pcp::replication::tcp {

namespace {

std::shared_ptr<pcp::logging::Logger> client_logger() {
  return pcp::logging::get_logger("synapse.replication.tcp.client");
}

std::shared_ptr<pcp::logging::Logger> handler_logger() {
  return pcp::logging::get_logger("synapse.replication.tcp.handler");
}

std::shared_ptr<pcp::logging::Logger> resource_logger() {
  return pcp::logging::get_logger("synapse.replication.tcp.resource");
}

std::shared_ptr<pcp::logging::Logger> redis_logger() {
  return pcp::logging::get_logger("synapse.replication.tcp.redis");
}

bool contains_instance(const std::vector<std::string>& writers,
                       std::string_view instance_name) {
  return std::find(writers.begin(), writers.end(), instance_name) !=
         writers.end();
}

bool is_ascii_whitespace_only(std::string_view s) noexcept {
  for (const unsigned char ch : s) {
    if (ch != ' ' && ch != '\t' && ch != '\r' && ch != '\n' && ch != '\v' &&
        ch != '\f') {
      return false;
    }
  }
  return true;
}

std::string openssl_error_summary() {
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

// Устанавливает неблокирующий режим и TCP_NODELAY (для TCP-сокетов).
void configure_socket_nonblocking(int fd, bool is_tcp) noexcept {
  const int flags = ::fcntl(fd, F_GETFL, 0);
  if (flags >= 0) {
    ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
  }
  if (is_tcp) {
    int one = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
  }
}

// Выполняет неблокирующее connect() с ожиданием готовности через poll().
int wait_for_nonblocking_connect(int fd, int timeout_ms) {
  ::pollfd pfd{};
  pfd.fd = fd;
  pfd.events = POLLOUT;
  const int rc = ::poll(&pfd, 1, timeout_ms);
  if (rc == 0) {
    errno = ETIMEDOUT;
    return -1;
  }
  if (rc < 0) {
    return -1;
  }
  int so_err = 0;
  ::socklen_t len = sizeof(so_err);
  if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &len) != 0) {
    return -1;
  }
  if (so_err != 0) {
    errno = so_err;
    return -1;
  }
  return 0;
}

}  // namespace

// ============================================================================
// Вспомогательные функции batch_updates_for_wire и ReplicationRuntime
// ============================================================================

std::vector<std::pair<std::optional<Token>, StreamRow>> batch_updates_for_wire(
    const std::vector<StreamUpdate>& updates) {
  std::vector<std::pair<std::optional<Token>, StreamRow>> out;
  if (updates.empty()) {
    return out;
  }
  out.reserve(updates.size());
  for (std::size_t i = 0; i + 1 < updates.size(); ++i) {
    if (updates[i].first == updates[i + 1].first) {
      out.emplace_back(std::nullopt, updates[i].second);
    } else {
      out.emplace_back(updates[i].first, updates[i].second);
    }
  }
  out.emplace_back(updates.back().first, updates.back().second);
  return out;
}

std::string ReplicationRuntime::server_name() const {
  if (config != nullptr && !config->server.server_name.empty()) {
    return config->server.server_name;
  }
  return "localhost";
}

std::string ReplicationRuntime::instance_name() const {
  if (config != nullptr && !config->worker.instance_name.empty()) {
    return config->worker.instance_name;
  }
  return std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
}

bool ReplicationRuntime::is_main_process() const noexcept {
  if (config == nullptr) {
    return true;
  }
  return !config->worker.worker_app.has_value();
}

bool ReplicationRuntime::should_send_federation() const noexcept {
  if (config == nullptr) {
    return false;
  }
  if (!config->worker.send_federation) {
    return false;
  }
  const auto& instances = config->worker.federation_shard_config.instances;
  if (instances.empty()) {
    return config->worker.is_main_process();
  }
  return contains_instance(instances, config->worker.instance_name);
}

bool ReplicationRuntime::check_is_mine_id(std::string_view user_id) const {
  if (is_mine_id) {
    return is_mine_id(user_id);
  }
  const std::string srv = server_name();
  const std::size_t colon = user_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return user_id.substr(colon + 1) == srv;
}

// ============================================================================
// Метрики Prometheus (handler.py, resource.py)
// ============================================================================

pcp::metrics::Counter& inbound_rdata_count() {
  static pcp::metrics::Counter counter(
      "synapse_replication_tcp_protocol_inbound_rdata_count",
      "",
      {"stream_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& user_sync_counter() {
  static pcp::metrics::Counter counter(
      "synapse_replication_tcp_resource_user_sync",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& federation_ack_counter() {
  static pcp::metrics::Counter counter(
      "synapse_replication_tcp_resource_federation_ack",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& remove_pusher_counter() {
  static pcp::metrics::Counter counter(
      "synapse_replication_tcp_resource_remove_pusher",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& user_ip_cache_counter() {
  static pcp::metrics::Counter counter(
      "synapse_replication_tcp_resource_user_ip_cache",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::LaterGauge& tcp_resource_total_connections_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_replication_tcp_resource_total_connections",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& tcp_command_queue_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_replication_tcp_command_queue",
      "Number of inbound RDATA/POSITION commands queued for processing",
      {"stream_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Counter& stream_updates_counter() {
  static pcp::metrics::Counter counter(
      "synapse_replication_tcp_resource_stream_updates",
      "",
      {"stream_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// ============================================================================
// FederationSenderHandler (synapse/replication/tcp/client.py)
// ============================================================================

FederationSenderHandler::FederationSenderHandler(
    const ReplicationRuntime& runtime,
    std::function<void(Token)> send_federation_ack_fn)
    : server_name_(runtime.server_name()),
      store_(runtime.store),
      is_mine_id_([is_mine_fn = runtime.is_mine_id,
                   srv = runtime.server_name()](std::string_view uid) {
        if (is_mine_fn) {
          return is_mine_fn(uid);
        }
        const std::size_t colon = uid.find(':');
        return colon != std::string_view::npos && uid.substr(colon + 1) == srv;
      }),
      federation_hooks_(runtime.federation_sender),
      bg_runner_(runtime.bg_runner),
      send_federation_ack_fn_(std::move(send_federation_ack_fn)),
      fed_position_linearizer_("_fed_position_linearizer", runtime.clock, 1) {}

void FederationSenderHandler::process_replication_rows(
    std::string_view stream_name,
    Token token,
    const std::vector<ParsedStreamRow>& rows) {
  if (stream_name == FederationStream::NAME) {
    if (federation_hooks_.process_rows_for_federation) {
      std::vector<FederationStreamRow> fed_rows;
      fed_rows.reserve(rows.size());
      for (const auto& r : rows) {
        if (const auto* fr = std::get_if<FederationStreamRow>(&r)) {
          fed_rows.push_back(*fr);
        }
      }
      federation_hooks_.process_rows_for_federation(fed_rows);
    }
    update_token(token);
  } else if (stream_name == ReceiptsStream::NAME) {
    std::vector<ReceiptsStreamRow> receipt_rows;
    receipt_rows.reserve(rows.size());
    for (const auto& r : rows) {
      if (const auto* rr = std::get_if<ReceiptsStreamRow>(&r)) {
        receipt_rows.push_back(*rr);
      }
    }
    on_new_receipts(receipt_rows);
  } else if (stream_name == DeviceListsStream::NAME) {
    bool any_hosts_calculated = false;
    for (const auto& r : rows) {
      if (const auto* dr = std::get_if<DeviceListsStreamRow>(&r)) {
        if (dr->hosts_calculated) {
          any_hosts_calculated = true;
          break;
        }
      }
    }
    if (any_hosts_calculated && store_ && store_->devices &&
        federation_hooks_.send_device_messages) {
      const auto hosts_vec = store_->devices->get_destinations_for_device(token);
      std::set<std::string> hosts(hosts_vec.begin(), hosts_vec.end());
      federation_hooks_.send_device_messages(hosts, /*immediate=*/false);
    }
  } else if (stream_name == ToDeviceStream::NAME) {
    if (federation_hooks_.send_device_messages) {
      std::set<std::string> hosts;
      for (const auto& r : rows) {
        if (const auto* td = std::get_if<ToDeviceStreamRow>(&r)) {
          if (!td->entity.empty() && td->entity[0] != '@') {
            hosts.insert(td->entity);
          }
        }
      }
      if (!hosts.empty()) {
        federation_hooks_.send_device_messages(hosts, /*immediate=*/true);
      }
    }
  }
}

void FederationSenderHandler::on_new_receipts(
    const std::vector<ReceiptsStreamRow>& rows) {
  if (!federation_hooks_.send_read_receipt) {
    return;
  }
  for (const auto& receipt : rows) {
    if (!is_mine_id_(receipt.user_id)) {
      continue;
    }
    // Приватные квитанции прочтения никогда не пересылаются по федерации.
    if (receipt.receipt_type == pcp::api::ReceiptTypes::READ_PRIVATE) {
      continue;
    }
    pcp::types::ReadReceipt info;
    info.room_id = receipt.room_id;
    info.receipt_type = receipt.receipt_type;
    info.user_id = receipt.user_id;
    info.event_ids = {receipt.event_id};
    info.thread_id = receipt.thread_id;
    info.data = receipt.data;
    federation_hooks_.send_read_receipt(info);
  }
}

void FederationSenderHandler::update_token(Token token) {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    federation_position_ = token;
  }

  static const std::string kLinearizerKey = "federation";
  if (fed_position_linearizer_.is_queued(kLinearizerKey)) {
    return;
  }

  auto task = [this]() { save_and_send_ack(); };
  if (bg_runner_) {
    bg_runner_("_save_and_send_ack", std::move(task));
  } else {
    pcp::metrics::run_as_background_process(
        "_save_and_send_ack", server_name_, std::move(task));
  }
}

std::optional<Token> FederationSenderHandler::federation_position()
    const noexcept {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return federation_position_;
}

void FederationSenderHandler::save_and_send_ack() {
  static const std::string kLinearizerKey = "federation";
  try {
    auto guard = fed_position_linearizer_.queue(kLinearizerKey);
    std::optional<Token> current_position;
    std::function<void(Token)> ack_cb;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      current_position = federation_position_;
      ack_cb = send_federation_ack_fn_;
    }
    if (!current_position.has_value()) {
      return;
    }
    if (store_) {
      update_federation_out_pos_in_store(
          *store_, "federation", *current_position);
    }
    if (ack_cb) {
      ack_cb(*current_position);
    }
  } catch (const std::exception&) {
    client_logger()->exception("Error updating federation stream position");
  }
}

// ============================================================================
// ReplicationDataHandler (synapse/replication/tcp/client.py)
// ============================================================================

ReplicationDataHandler::ReplicationDataHandler(
    const ReplicationRuntime& runtime,
    std::map<std::string, std::shared_ptr<Stream>> streams)
    : server_name_(runtime.server_name()),
      instance_name_(runtime.instance_name()),
      clock_(runtime.clock),
      store_(runtime.store),
      state_storage_controller_(runtime.state_storage_controller),
      notify_pushers_(runtime.config != nullptr &&
                      runtime.config->worker.start_pushers),
      notifier_hooks_(runtime.notifier),
      presence_hooks_(runtime.presence),
      typing_hooks_(runtime.typing),
      pusher_pool_hooks_(runtime.pusher_pool),
      streams_(std::move(streams)) {
  if (runtime.should_send_federation()) {
    send_handler_ = std::make_unique<FederationSenderHandler>(runtime);
  }
}

void ReplicationDataHandler::set_streams(
    std::map<std::string, std::shared_ptr<Stream>> streams) {
  std::lock_guard<std::mutex> lock(streams_mutex_);
  streams_ = std::move(streams);
}

void ReplicationDataHandler::set_send_federation_ack_callback(
    std::function<void(Token)> fn) {
  if (send_handler_) {
    send_handler_->set_send_federation_ack_callback(std::move(fn));
  }
}

void ReplicationDataHandler::on_rdata(
    const std::string& stream_name,
    const std::string& instance_name,
    Token token,
    const std::vector<ParsedStreamRow>& rows) {
  std::set<std::string> all_room_ids;

  if (stream_name == DeviceListsStream::NAME && store_ && store_->devices) {
    bool need_room_changes = false;
    bool any_hosts_calculated = false;
    for (const auto& r : rows) {
      if (const auto* dr = std::get_if<DeviceListsStreamRow>(&r)) {
        if (!dr->is_signature && !dr->hosts_calculated) {
          need_room_changes = true;
        }
        if (dr->hosts_calculated) {
          any_hosts_calculated = true;
        }
      }
    }
    if (need_room_changes) {
      const Token prev_token = store_->devices->get_device_stream_token().stream;
      all_room_ids = store_->devices->get_all_device_list_changes(
          prev_token, token);
      std::vector<std::string> room_vec(all_room_ids.begin(),
                                        all_room_ids.end());
      store_->devices->device_lists_in_rooms_have_changed(room_vec, token);
    }
    if (send_handler_ && any_hosts_calculated) {
      const auto hosts = store_->devices->get_destinations_for_device(token);
      store_->devices->device_lists_outbound_pokes_have_changed(hosts, token);
    }
  }

  // Передаём строки и затем позицию в DataStore (сначала инвалидации, потом позиция!).
  if (store_) {
    std::vector<pcp::storage::ReplicationRow> storage_rows;
    storage_rows.reserve(rows.size());
    for (const auto& r : rows) {
      storage_rows.push_back(to_storage_replication_row(r));
    }
    store_->process_replication_rows(
        stream_name, instance_name, token, storage_rows);
    // Дополнительно уведомляем EventsWorkerStore для потока un_partial_stated_event,
    // использующего константу "un_partial_stated_events" во внутреннем фильтре.
    if (stream_name == UnPartialStatedEventStream::NAME &&
        store_->events_worker && !storage_rows.empty()) {
      store_->events_worker->process_replication_rows(
          pcp::storage::main::ReplicationStreamNames::UN_PARTIAL_STATED_EVENTS,
          instance_name,
          token,
          storage_rows);
    }
    store_->process_replication_position(stream_name, instance_name, token);
  }

  if (send_handler_) {
    send_handler_->process_replication_rows(stream_name, token, rows);
  }

  // Потоко-специфичные уведомления верхних слоёв.
  if (stream_name == TypingStream::NAME) {
    std::vector<TypingStreamRow> typing_rows;
    std::vector<std::string> rooms;
    typing_rows.reserve(rows.size());
    rooms.reserve(rows.size());
    for (const auto& r : rows) {
      if (const auto* tr = std::get_if<TypingStreamRow>(&r)) {
        typing_rows.push_back(*tr);
        rooms.push_back(tr->room_id);
      }
    }
    if (typing_hooks_.process_replication_rows) {
      typing_hooks_.process_replication_rows(token, typing_rows);
    }
    if (notifier_hooks_.on_new_event) {
      notifier_hooks_.on_new_event(
          pcp::types::StreamKeyType::TYPING, token, {}, rooms);
    }
  } else if (stream_name == PushRulesStream::NAME) {
    std::vector<std::string> users;
    users.reserve(rows.size());
    for (const auto& r : rows) {
      if (const auto* pr = std::get_if<PushRulesStreamRow>(&r)) {
        users.push_back(pr->user_id);
      }
    }
    if (notifier_hooks_.on_new_event) {
      notifier_hooks_.on_new_event(
          pcp::types::StreamKeyType::PUSH_RULES, token, users, {});
    }
  } else if (stream_name == AccountDataStream::NAME ||
             stream_name == TagAccountDataStream::NAME) {
    std::vector<std::string> users;
    users.reserve(rows.size());
    for (const auto& r : rows) {
      if (const auto* ar = std::get_if<AccountDataStreamRow>(&r)) {
        users.push_back(ar->user_id);
      } else if (const auto* tr = std::get_if<TagAccountDataStreamRow>(&r)) {
        users.push_back(tr->user_id);
      }
    }
    if (notifier_hooks_.on_new_event) {
      notifier_hooks_.on_new_event(
          pcp::types::StreamKeyType::ACCOUNT_DATA, token, users, {});
    }
  } else if (stream_name == ReceiptsStream::NAME) {
    pcp::types::MultiWriterStreamToken new_token{token};
    if (store_ && store_->receipts) {
      new_token = store_->receipts->get_max_receipt_stream_id();
    }
    std::set<std::string> announcement_room_ids;
    if (store_ && store_->announcements) {
      announcement_room_ids =
          store_->announcements->get_server_announcement_room_ids();
    }
    std::set<std::string> users_set;
    std::set<std::string> rooms_set;
    std::set<std::string> all_receipt_users;
    for (const auto& r : rows) {
      if (const auto* rr = std::get_if<ReceiptsStreamRow>(&r)) {
        all_receipt_users.insert(rr->user_id);
        if (announcement_room_ids.contains(rr->room_id)) {
          users_set.insert(rr->user_id);
        } else {
          rooms_set.insert(rr->room_id);
        }
      }
    }
    if (notifier_hooks_.on_new_event_multi_writer) {
      notifier_hooks_.on_new_event_multi_writer(
          pcp::types::StreamKeyType::RECEIPT,
          new_token,
          std::vector<std::string>(users_set.begin(), users_set.end()),
          std::vector<std::string>(rooms_set.begin(), rooms_set.end()));
    } else if (notifier_hooks_.on_new_event) {
      notifier_hooks_.on_new_event(
          pcp::types::StreamKeyType::RECEIPT,
          new_token.stream,
          std::vector<std::string>(users_set.begin(), users_set.end()),
          std::vector<std::string>(rooms_set.begin(), rooms_set.end()));
    }
    if (pusher_pool_hooks_.on_new_receipts && !all_receipt_users.empty()) {
      pusher_pool_hooks_.on_new_receipts(all_receipt_users);
    }
  } else if (stream_name == ToDeviceStream::NAME) {
    std::vector<std::string> entities;
    for (const auto& r : rows) {
      if (const auto* td = std::get_if<ToDeviceStreamRow>(&r)) {
        if (!td->entity.empty() && td->entity[0] == '@') {
          entities.push_back(td->entity);
        }
      }
    }
    if (!entities.empty() && notifier_hooks_.on_new_event) {
      notifier_hooks_.on_new_event(
          pcp::types::StreamKeyType::TO_DEVICE, token, entities, {});
    }
  } else if (stream_name == DeviceListsStream::NAME) {
    if (!all_room_ids.empty() && notifier_hooks_.on_new_event) {
      const auto batches = pcp::util::batch_iter(all_room_ids, 100);
      for (const auto& batched_room_ids : batches) {
        notifier_hooks_.on_new_event(
            pcp::types::StreamKeyType::DEVICE_LIST, token, {}, batched_room_ids);
        std::this_thread::yield();
      }
    }
  } else if (stream_name == PushersStream::NAME) {
    for (const auto& r : rows) {
      if (const auto* pr = std::get_if<PushersStreamRow>(&r)) {
        if (pr->deleted) {
          stop_pusher(pr->user_id, pr->app_id, pr->pushkey);
        } else {
          process_pusher_change(pr->user_id, pr->app_id, pr->pushkey);
        }
      }
    }
  } else if (stream_name == EventsStream::NAME) {
    for (const auto& r : rows) {
      const auto* ev_row = std::get_if<EventsStreamRow>(&r);
      if (ev_row == nullptr) {
        continue;
      }

      // Инвалидация кэша Server ACL в StateStorageController.
      if (state_storage_controller_) {
        if (const auto* ev = std::get_if<EventsStreamEventRow>(&ev_row->data)) {
          if (ev->type == pcp::api::EventTypes::ServerACL) {
            state_storage_controller_->invalidate_server_acl_for_room(
                ev->room_id);
          }
        } else if (const auto* st = std::get_if<EventsStreamCurrentStateRow>(
                       &ev_row->data)) {
          if (st->type == pcp::api::EventTypes::ServerACL) {
            state_storage_controller_->invalidate_server_acl_for_room(
                st->room_id);
          }
        } else if (const auto* all_st = std::get_if<EventsStreamAllStateRow>(
                       &ev_row->data)) {
          state_storage_controller_->invalidate_server_acl_for_room(
              all_st->room_id);
        }
      }

      const auto* ev = std::get_if<EventsStreamEventRow>(&ev_row->data);
      if (ev == nullptr) {
        // Строка state / state-all: будим колбэки репликации при пересчёте состояния.
        if (notifier_hooks_.notify_replication) {
          notifier_hooks_.notify_replication();
        }
        continue;
      }

      if (ev->rejected) {
        continue;
      }

      std::vector<pcp::types::UserID> extra_users;
      if (ev->type == pcp::api::EventTypes::Member &&
          ev->state_key.has_value() && !ev->state_key->empty()) {
        try {
          extra_users.push_back(pcp::types::UserID::from_string(*ev->state_key));
        } catch (const std::exception&) {
        }
      }

      pcp::types::RoomStreamToken max_token(token);
      if (store_) {
        max_token = store_->get_room_max_token();
      }
      const pcp::types::PersistedEventPosition event_pos(instance_name, token);
      if (notifier_hooks_.notify_new_room_event) {
        notifier_hooks_.notify_new_room_event(event_pos,
                                              extra_users,
                                              ev->room_id,
                                              ev->type,
                                              ev->state_key,
                                              ev->membership,
                                              ev->event_id,
                                              max_token);
      }

      if (ev->type == pcp::api::EventTypes::Member &&
          ev->membership.has_value() &&
          *ev->membership == pcp::api::Membership::JOIN && !ev->outlier) {
        if (notifier_hooks_.notify_user_joined_room) {
          notifier_hooks_.notify_user_joined_room(ev->event_id, ev->room_id);
        }
      }
    }
  } else if (stream_name == UnPartialStatedRoomStream::NAME) {
    for (const auto& r : rows) {
      if (const auto* ur = std::get_if<UnPartialStatedRoomStreamRow>(&r)) {
        if (state_storage_controller_) {
          state_storage_controller_->notify_room_un_partial_stated(ur->room_id);
        }
        if (notifier_hooks_.on_un_partial_stated_room) {
          notifier_hooks_.on_un_partial_stated_room(ur->room_id, token);
        }
      }
    }
  } else if (stream_name == UnPartialStatedEventStream::NAME) {
    for (const auto& r : rows) {
      if (const auto* ue = std::get_if<UnPartialStatedEventStreamRow>(&r)) {
        if (state_storage_controller_) {
          state_storage_controller_->notify_event_un_partial_stated(
              ue->event_id);
        }
      }
    }
  } else if (stream_name == ThreadSubscriptionsStream::NAME) {
    std::vector<std::string> users;
    users.reserve(rows.size());
    for (const auto& r : rows) {
      if (const auto* ts = std::get_if<ThreadSubscriptionsStreamRow>(&r)) {
        users.push_back(ts->user_id);
      }
    }
    if (notifier_hooks_.on_new_event) {
      notifier_hooks_.on_new_event(
          pcp::types::StreamKeyType::THREAD_SUBSCRIPTIONS, token, users, {});
    }
  } else if (stream_name == ProfileUpdatesStream::NAME) {
    std::set<std::string> updated_user_ids;
    for (const auto& r : rows) {
      if (const auto* pu = std::get_if<ProfileUpdatesStreamRow>(&r)) {
        updated_user_ids.insert(pu->user_id.to_string());
      }
    }
    if (!updated_user_ids.empty() && store_ && store_->roommember) {
      std::vector<std::string> uids(updated_user_ids.begin(),
                                    updated_user_ids.end());
      const auto users_and_rooms = store_->roommember->get_rooms_for_users(uids);
      std::set<std::string> room_ids;
      for (const auto& [_, user_rooms] : users_and_rooms) {
        room_ids.insert(user_rooms.begin(), user_rooms.end());
      }
      if (!room_ids.empty() && notifier_hooks_.on_new_event) {
        notifier_hooks_.on_new_event(
            pcp::types::StreamKeyType::PROFILE_UPDATES,
            token,
            {},
            std::vector<std::string>(room_ids.begin(), room_ids.end()));
      }
    }
  } else if (stream_name == StickyEventsStream::NAME) {
    std::vector<std::string> rooms;
    rooms.reserve(rows.size());
    for (const auto& r : rows) {
      if (const auto* se = std::get_if<StickyEventsStreamRow>(&r)) {
        rooms.push_back(se->room_id);
      }
    }
    pcp::types::MultiWriterStreamToken sticky_token{token};
    if (store_ && store_->msc.sticky_events) {
      sticky_token =
          store_->msc.sticky_events->get_sticky_events_stream_token();
    }
    if (notifier_hooks_.on_new_event_multi_writer) {
      notifier_hooks_.on_new_event_multi_writer(
          pcp::types::StreamKeyType::STICKY_EVENTS, sticky_token, {}, rooms);
    } else if (notifier_hooks_.on_new_event) {
      notifier_hooks_.on_new_event(
          pcp::types::StreamKeyType::STICKY_EVENTS,
          sticky_token.stream,
          {},
          rooms);
    }
  }

  if (presence_hooks_.process_replication_rows) {
    presence_hooks_.process_replication_rows(
        stream_name, instance_name, token, rows);
  }

  notify_waiters(stream_name, instance_name, token);
}

void ReplicationDataHandler::notify_waiters(const std::string& stream_name,
                                            const std::string& instance_name,
                                            Token token) {
  std::vector<pcp::util::Deferred<void>> to_callback;
  {
    std::lock_guard<std::mutex> lock(waiters_mutex_);
    auto it = streams_to_waiters_.find({stream_name, instance_name});
    if (it == streams_to_waiters_.end() || it->second.empty()) {
      return;
    }
    auto& waiting_list = it->second;
    std::size_t first_not_called = waiting_list.size();
    for (std::size_t i = 0; i < waiting_list.size(); ++i) {
      if (waiting_list[i].position <= token) {
        to_callback.push_back(waiting_list[i].deferred);
      } else {
        first_not_called = i;
        break;
      }
    }
    waiting_list.erase(
        waiting_list.begin(),
        waiting_list.begin() + static_cast<std::ptrdiff_t>(first_not_called));
  }

  for (auto& d : to_callback) {
    try {
      pcp::logging::PreserveLoggingContext preserve;
      d.try_callback();
    } catch (const std::exception&) {
    }
  }
}

void ReplicationDataHandler::on_position(const std::string& stream_name,
                                         const std::string& instance_name,
                                         Token token) {
  on_rdata(stream_name, instance_name, token, {});
  if (notifier_hooks_.notify_replication) {
    notifier_hooks_.notify_replication();
  }
}

void ReplicationDataHandler::wait_for_stream_position(
    const std::string& instance_name,
    const std::string& stream_name,
    Token position) {
  if (instance_name == instance_name_) {
    return;
  }

  std::shared_ptr<Stream> stream;
  {
    std::lock_guard<std::mutex> lock(streams_mutex_);
    auto it = streams_.find(stream_name);
    if (it == streams_.end()) {
      throw std::out_of_range("Unknown replication stream: " + stream_name);
    }
    stream = it->second;
  }

  const Token current_position = stream->current_token(instance_name);
  if (position <= current_position) {
    return;
  }

  pcp::util::Deferred<void> raw_deferred;
  pcp::util::Deferred<void> timed_deferred =
      clock_ != nullptr
          ? pcp::util::timeout_deferred(
                raw_deferred, WAIT_FOR_REPLICATION_TIMEOUT_SECONDS, *clock_)
          : raw_deferred;

  {
    std::lock_guard<std::mutex> lock(waiters_mutex_);
    auto& waiting_list = streams_to_waiters_[{stream_name, instance_name}];
    auto insert_pos = std::upper_bound(
        waiting_list.begin(),
        waiting_list.end(),
        position,
        [](Token pos, const StreamWaiter& w) { return pos < w.position; });
    waiting_list.insert(insert_pos, StreamWaiter{position, raw_deferred});
  }

  std::optional<pcp::util::Measure> measure;
  if (clock_ != nullptr) {
    measure.emplace(
        *clock_, "repl.wait_for_stream_position", server_name_, true);
  }

  client_logger()->info("Waiting for repl stream '" + stream_name +
                        "' to reach " + std::to_string(position) + " (" +
                        instance_name + "); currently at: " +
                        std::to_string(current_position));

  try {
    timed_deferred.wait();
  } catch (const pcp::util::TimeoutError&) {
    client_logger()->warning(
        "Timed out waiting for repl stream '" + stream_name + "' to reach " +
        std::to_string(position) + " (" + instance_name + "); currently at: " +
        std::to_string(stream->current_token(instance_name)));
    return;
  }

  client_logger()->info("Finished waiting for repl stream '" + stream_name +
                        "' to reach " + std::to_string(position) + " (" +
                        instance_name + ")");
}

void ReplicationDataHandler::stop_pusher(const std::string& user_id,
                                         const std::string& app_id,
                                         const std::string& pushkey) {
  if (!notify_pushers_) {
    return;
  }
  client_logger()->info("Stopping pusher '" + user_id + "' / '" + app_id + ":" +
                        pushkey + "'");
  if (pusher_pool_hooks_.stop_pusher) {
    pusher_pool_hooks_.stop_pusher(user_id, app_id, pushkey);
  }
}

void ReplicationDataHandler::process_pusher_change(const std::string& user_id,
                                                   const std::string& app_id,
                                                   const std::string& pushkey) {
  if (!notify_pushers_) {
    return;
  }
  client_logger()->info("Starting pusher '" + user_id + "' / '" + app_id + ":" +
                        pushkey + "'");
  if (pusher_pool_hooks_.process_pusher_change_by_id) {
    pusher_pool_hooks_.process_pusher_change_by_id(app_id, pushkey, user_id);
  }
}

// ============================================================================
// RESP2/RESP3 кодировщик и инкрементальный парсер
// ============================================================================

std::string RespValue::as_string() const {
  if (type == Type::SimpleString || type == Type::BulkString ||
      type == Type::Error) {
    return str_val;
  }
  if (type == Type::Integer) {
    return std::to_string(int_val);
  }
  throw RedisProtocolError("RESP value is not convertible to string");
}

std::int64_t RespValue::as_int() const {
  if (type == Type::Integer) {
    return int_val;
  }
  if (type == Type::SimpleString || type == Type::BulkString) {
    std::int64_t v = 0;
    const auto [ptr, ec] =
        std::from_chars(str_val.data(), str_val.data() + str_val.size(), v);
    if (ec == std::errc{} && ptr == str_val.data() + str_val.size()) {
      return v;
    }
  }
  throw RedisProtocolError("RESP value is not convertible to integer");
}

std::string encode_resp_command(const std::vector<std::string>& args) {
  std::size_t approx = 16;
  for (const auto& a : args) {
    approx += a.size() + 16;
  }
  std::string out;
  out.reserve(approx);
  out.push_back('*');
  out.append(std::to_string(args.size()));
  out.append("\r\n");
  for (const auto& arg : args) {
    out.push_back('$');
    out.append(std::to_string(arg.size()));
    out.append("\r\n");
    out.append(arg);
    out.append("\r\n");
  }
  return out;
}

void RespParser::feed(std::string_view data) {
  if (data.empty()) {
    return;
  }
  if (offset_ > 0 && offset_ >= buffer_.size()) {
    buffer_.clear();
    offset_ = 0;
  } else if (offset_ > 8192) {
    buffer_.erase(0, offset_);
    offset_ = 0;
  }
  buffer_.append(data.data(), data.size());
}

std::optional<std::size_t> RespParser::find_crlf(std::size_t pos) const noexcept {
  const std::size_t found = buffer_.find("\r\n", pos);
  if (found == std::string::npos) {
    return std::nullopt;
  }
  return found;
}

RespParser::ParseResult RespParser::parse_at(std::size_t pos) const {
  if (pos >= buffer_.size()) {
    return ParseResult{false, {}, pos};
  }

  const char prefix = buffer_[pos];
  const auto crlf = find_crlf(pos + 1);
  if (!crlf.has_value()) {
    return ParseResult{false, {}, pos};
  }

  const std::string_view line(buffer_.data() + pos + 1, *crlf - (pos + 1));
  const std::size_t after_line = *crlf + 2;

  auto parse_signed = [&](std::string_view sv) -> std::int64_t {
    std::int64_t val = 0;
    const auto [ptr, ec] =
        std::from_chars(sv.data(), sv.data() + sv.size(), val);
    if (ec != std::errc{} || ptr != sv.data() + sv.size()) {
      throw RedisProtocolError("Malformed RESP integer: '" + std::string(sv) +
                               "'");
    }
    return val;
  };

  switch (prefix) {
    case '+':
      return ParseResult{
          true, RespValue::make_simple_string(std::string(line)), after_line};
    case '-':
      return ParseResult{
          true, RespValue::make_error(std::string(line)), after_line};
    case ':':
      return ParseResult{
          true, RespValue::make_integer(parse_signed(line)), after_line};
    case '_':
      return ParseResult{true, RespValue::make_null(), after_line};
    case '#':
      if (line == "t") {
        return ParseResult{true, RespValue::make_boolean(true), after_line};
      }
      if (line == "f") {
        return ParseResult{true, RespValue::make_boolean(false), after_line};
      }
      throw RedisProtocolError("Malformed RESP3 boolean");
    case ',': {
      double d = 0.0;
      try {
        d = std::stod(std::string(line));
      } catch (const std::exception&) {
        throw RedisProtocolError("Malformed RESP3 double");
      }
      return ParseResult{true, RespValue::make_double(d), after_line};
    }
    case '$': {
      const std::int64_t len = parse_signed(line);
      if (len < 0) {
        return ParseResult{true, RespValue::make_null(), after_line};
      }
      const std::size_t ulen = static_cast<std::size_t>(len);
      if (after_line + ulen + 2 > buffer_.size()) {
        return ParseResult{false, {}, pos};
      }
      if (buffer_[after_line + ulen] != '\r' ||
          buffer_[after_line + ulen + 1] != '\n') {
        throw RedisProtocolError("RESP bulk string missing trailing CRLF");
      }
      std::string payload(buffer_.data() + after_line, ulen);
      return ParseResult{true,
                         RespValue::make_bulk_string(std::move(payload)),
                         after_line + ulen + 2};
    }
    case '*':
    case '~':
    case '>': {
      const std::int64_t count = parse_signed(line);
      if (count < 0) {
        return ParseResult{true, RespValue::make_null(), after_line};
      }
      std::vector<RespValue> elems;
      elems.reserve(static_cast<std::size_t>(count));
      std::size_t cur = after_line;
      for (std::int64_t i = 0; i < count; ++i) {
        auto elem = parse_at(cur);
        if (!elem.complete) {
          return ParseResult{false, {}, pos};
        }
        elems.push_back(std::move(elem.value));
        cur = elem.next_pos;
      }
      return ParseResult{true, RespValue::make_array(std::move(elems)), cur};
    }
    case '%': {
      const std::int64_t pair_count = parse_signed(line);
      if (pair_count < 0) {
        return ParseResult{true, RespValue::make_null(), after_line};
      }
      std::vector<RespValue> flat;
      flat.reserve(static_cast<std::size_t>(pair_count) * 2);
      std::size_t cur = after_line;
      for (std::int64_t i = 0; i < pair_count * 2; ++i) {
        auto elem = parse_at(cur);
        if (!elem.complete) {
          return ParseResult{false, {}, pos};
        }
        flat.push_back(std::move(elem.value));
        cur = elem.next_pos;
      }
      return ParseResult{true, RespValue::make_array(std::move(flat)), cur};
    }
    default:
      throw RedisProtocolError(std::string("Unexpected RESP prefix byte: '") +
                               prefix + "'");
  }
}

std::optional<RespValue> RespParser::try_parse_one() {
  if (offset_ >= buffer_.size()) {
    return std::nullopt;
  }
  auto res = parse_at(offset_);
  if (!res.complete) {
    return std::nullopt;
  }
  offset_ = res.next_pos;
  if (offset_ >= buffer_.size()) {
    buffer_.clear();
    offset_ = 0;
  }
  return std::move(res.value);
}

// ============================================================================
// RedisEndpoint, format_address и RedisSocket (POSIX TCP/UNIX + OpenSSL TLS)
// ============================================================================

RedisEndpoint RedisEndpoint::from_redis_config(
    const pcp::config::RedisConfig& cfg) {
  RedisEndpoint ep;
  ep.host = cfg.redis_host;
  ep.port = cfg.redis_port;
  ep.unix_path = cfg.redis_path;
  ep.use_tls = cfg.redis_use_tls;
  ep.tls_config = cfg;
  ep.dbid = cfg.redis_dbid;
  ep.username = cfg.redis_username;
  ep.password = cfg.redis_password;
  return ep;
}

std::string format_address(const RedisEndpoint& address) {
  if (address.unix_path.has_value() && !address.unix_path->empty()) {
    return *address.unix_path;
  }
  if (address.host.find(':') != std::string::npos &&
      address.host.front() != '[') {
    return "[" + address.host + "]:" + std::to_string(address.port);
  }
  return address.host + ":" + std::to_string(address.port);
}

RedisSocket::~RedisSocket() { close(); }

void RedisSocket::connect(const RedisEndpoint& endpoint) {
  close();

  const int timeout_ms = std::max(1, endpoint.connect_timeout_sec) * 1000;
  int sock_fd = -1;

  if (endpoint.unix_path.has_value() && !endpoint.unix_path->empty()) {
    sock_fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (sock_fd < 0) {
      throw RedisConnectionError(
          std::string("Failed to create UNIX socket: ") + std::strerror(errno));
    }
    configure_socket_nonblocking(sock_fd, false);

    ::sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (endpoint.unix_path->size() >= sizeof(addr.sun_path)) {
      ::close(sock_fd);
      throw RedisConnectionError("Redis UNIX socket path too long: " +
                                 *endpoint.unix_path);
    }
    std::memcpy(addr.sun_path,
                endpoint.unix_path->c_str(),
                endpoint.unix_path->size() + 1);

    const int rc = ::connect(
        sock_fd, reinterpret_cast<const ::sockaddr*>(&addr), sizeof(addr));
    if (rc != 0) {
      if (errno != EINPROGRESS) {
        const std::string err = std::strerror(errno);
        ::close(sock_fd);
        throw RedisConnectionError("Failed to connect to Redis UNIX socket '" +
                                   *endpoint.unix_path + "': " + err);
      }
      if (wait_for_nonblocking_connect(sock_fd, timeout_ms) != 0) {
        const std::string err = std::strerror(errno);
        ::close(sock_fd);
        throw RedisConnectionError(
            "Timed out/failed connecting to Redis UNIX socket '" +
            *endpoint.unix_path + "': " + err);
      }
    }
  } else {
    ::addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    ::addrinfo* res = nullptr;
    const std::string port_str = std::to_string(endpoint.port);
    const int gai_rc =
        ::getaddrinfo(endpoint.host.c_str(), port_str.c_str(), &hints, &res);
    if (gai_rc != 0 || res == nullptr) {
      throw RedisConnectionError("DNS resolution failed for Redis host '" +
                                 endpoint.host +
                                 "': " + ::gai_strerror(gai_rc));
    }

    std::string last_err = "no address succeeded";
    for (::addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
      int candidate = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
      if (candidate < 0) {
        last_err = std::strerror(errno);
        continue;
      }
      configure_socket_nonblocking(candidate, true);
      const int rc = ::connect(candidate, ai->ai_addr, ai->ai_addrlen);
      if (rc == 0) {
        sock_fd = candidate;
        break;
      }
      if (errno == EINPROGRESS &&
          wait_for_nonblocking_connect(candidate, timeout_ms) == 0) {
        sock_fd = candidate;
        break;
      }
      last_err = std::strerror(errno);
      ::close(candidate);
    }
    ::freeaddrinfo(res);

    if (sock_fd < 0) {
      throw RedisConnectionError("Failed to connect to Redis at " +
                                 format_address(endpoint) + ": " + last_err);
    }
  }

  pcp::crypto::SslUniquePtr ssl;
  if (endpoint.use_tls && !endpoint.unix_path.has_value()) {
    const pcp::config::RedisConfig cfg =
        endpoint.tls_config.value_or(pcp::config::RedisConfig{});
    ClientContextFactory ctx_factory(cfg);
    ssl = ctx_factory.create_client_ssl(endpoint.host);
    if (::SSL_set_fd(ssl.get(), sock_fd) != 1) {
      ::close(sock_fd);
      throw RedisConnectionError("SSL_set_fd failed for Redis TLS: " +
                                 openssl_error_summary());
    }

    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(timeout_ms);
    while (true) {
      const int rc = ::SSL_connect(ssl.get());
      if (rc == 1) {
        break;
      }
      const int ssl_err = ::SSL_get_error(ssl.get(), rc);
      if (ssl_err != SSL_ERROR_WANT_READ && ssl_err != SSL_ERROR_WANT_WRITE) {
        ::close(sock_fd);
        throw RedisConnectionError("Redis TLS handshake failed: " +
                                   openssl_error_summary());
      }
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline) {
        ::close(sock_fd);
        throw RedisConnectionError("Redis TLS handshake timed out");
      }
      const int rem_ms = static_cast<int>(
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
              .count());
      ::pollfd pfd{};
      pfd.fd = sock_fd;
      pfd.events = (ssl_err == SSL_ERROR_WANT_READ) ? POLLIN : POLLOUT;
      if (::poll(&pfd, 1, std::max(1, rem_ms)) <= 0) {
        ::close(sock_fd);
        throw RedisConnectionError("Redis TLS handshake poll failed/timed out");
      }
    }
  }

  std::lock_guard<std::mutex> lock(mutex_);
  fd_ = sock_fd;
  ssl_ = std::move(ssl);
}

void RedisSocket::close() noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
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

bool RedisSocket::is_open() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return fd_ >= 0;
}

int RedisSocket::fd() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return fd_;
}

void RedisSocket::send_all(std::string_view data, int timeout_ms) {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(std::max(1, timeout_ms));
  std::size_t offset = 0;

  while (offset < data.size()) {
    int fd_copy = -1;
    bool has_ssl = false;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      fd_copy = fd_;
      has_ssl = (ssl_ != nullptr);
      if (fd_copy < 0) {
        throw RedisConnectionError("Redis socket closed during write");
      }
      if (has_ssl) {
        const int chunk = static_cast<int>(
            std::min<std::size_t>(data.size() - offset, 1U << 20));
        const int rc = ::SSL_write(ssl_.get(), data.data() + offset, chunk);
        if (rc > 0) {
          offset += static_cast<std::size_t>(rc);
          continue;
        }
        const int ssl_err = ::SSL_get_error(ssl_.get(), rc);
        if (ssl_err != SSL_ERROR_WANT_WRITE && ssl_err != SSL_ERROR_WANT_READ) {
          throw RedisConnectionError("Redis SSL_write failed: " +
                                     openssl_error_summary());
        }
      } else {
        const ssize_t n = ::send(fd_copy,
                                 data.data() + offset,
                                 data.size() - offset,
                                 MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n > 0) {
          offset += static_cast<std::size_t>(n);
          continue;
        }
        if (n < 0 && errno == EINTR) {
          continue;
        }
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
          throw RedisConnectionError(std::string("Redis send failed: ") +
                                     std::strerror(errno));
        }
      }
    }

    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      throw RedisConnectionError("Redis write timed out");
    }
    const int rem_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count());
    ::pollfd pfd{};
    pfd.fd = fd_copy;
    pfd.events = POLLOUT;
    const int prc = ::poll(&pfd, 1, std::max(1, rem_ms));
    if (prc <= 0) {
      if (prc < 0 && errno == EINTR) {
        continue;
      }
      throw RedisConnectionError("Redis write poll failed or timed out");
    }
  }
}

ssize_t RedisSocket::recv_some(char* buf, std::size_t max_len, int timeout_ms) {
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::milliseconds(std::max(1, timeout_ms));

  while (true) {
    int fd_copy = -1;
    short poll_events = POLLIN;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      fd_copy = fd_;
      if (fd_copy < 0) {
        return 0;
      }
      if (ssl_) {
        const int chunk =
            static_cast<int>(std::min<std::size_t>(max_len, 1U << 20));
        const int rc = ::SSL_read(ssl_.get(), buf, chunk);
        if (rc > 0) {
          return static_cast<ssize_t>(rc);
        }
        const int ssl_err = ::SSL_get_error(ssl_.get(), rc);
        if (ssl_err == SSL_ERROR_ZERO_RETURN) {
          return 0;
        }
        if (ssl_err == SSL_ERROR_WANT_READ) {
          poll_events = POLLIN;
        } else if (ssl_err == SSL_ERROR_WANT_WRITE) {
          poll_events = POLLOUT;
        } else {
          throw RedisConnectionError("Redis SSL_read failed: " +
                                     openssl_error_summary());
        }
      } else {
        const ssize_t n = ::recv(fd_copy, buf, max_len, MSG_DONTWAIT);
        if (n >= 0) {
          return n;
        }
        if (errno == EINTR) {
          continue;
        }
        if (errno != EAGAIN && errno != EWOULDBLOCK) {
          throw RedisConnectionError(std::string("Redis recv failed: ") +
                                     std::strerror(errno));
        }
      }
    }

    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
      return -1;
    }
    const int rem_ms = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
            .count());
    ::pollfd pfd{};
    pfd.fd = fd_copy;
    pfd.events = poll_events;
    const int prc = ::poll(&pfd, 1, std::max(1, rem_ms));
    if (prc == 0) {
      return -1;
    }
    if (prc < 0) {
      if (errno == EINTR) {
        continue;
      }
      return 0;
    }
    if ((pfd.revents & (POLLERR | POLLNVAL)) != 0) {
      return 0;
    }
  }
}

// ============================================================================
// RedisConnectionHandler (перевод ConnectionHandler / UnixConnectionHandler)
// ============================================================================

RedisConnectionHandler::RedisConnectionHandler(RedisEndpoint endpoint,
                                               bool is_lazy,
                                               bool reconnect)
    : endpoint_(std::move(endpoint)),
      is_lazy_(is_lazy),
      reconnect_(reconnect) {}

RedisConnectionHandler::~RedisConnectionHandler() { disconnect(); }

void RedisConnectionHandler::connect() {
  std::lock_guard<std::mutex> lock(io_mutex_);
  ensure_connected_locked();
}

void RedisConnectionHandler::disconnect() noexcept {
  connected_.store(false, std::memory_order_release);
  std::lock_guard<std::mutex> lock(io_mutex_);
  socket_.close();
  parser_.clear();
}

bool RedisConnectionHandler::is_connected() const noexcept {
  return connected_.load(std::memory_order_acquire) && socket_.is_open();
}

void RedisConnectionHandler::ensure_connected_locked() {
  if (connected_.load(std::memory_order_acquire) && socket_.is_open()) {
    return;
  }
  parser_.clear();
  socket_.connect(endpoint_);
  try {
    authenticate_and_select_locked();
  } catch (...) {
    socket_.close();
    connected_.store(false, std::memory_order_release);
    throw;
  }
  connected_.store(true, std::memory_order_release);
}

void RedisConnectionHandler::authenticate_and_select_locked() {
  if (endpoint_.password.has_value() && !endpoint_.password->empty()) {
    std::vector<std::string> auth_cmd;
    auth_cmd.push_back("AUTH");
    if (endpoint_.username.has_value() && !endpoint_.username->empty()) {
      auth_cmd.push_back(*endpoint_.username);
    }
    auth_cmd.push_back(*endpoint_.password);
    const RespValue auth_resp = send_and_read_locked(auth_cmd);
    if (auth_resp.is_error()) {
      throw RedisConnectionError("Redis AUTH failed: " + auth_resp.str_val);
    }
  }

  if (endpoint_.dbid.has_value()) {
    const RespValue sel_resp =
        send_and_read_locked({"SELECT", std::to_string(*endpoint_.dbid)});
    if (sel_resp.is_error()) {
      throw RedisConnectionError("Redis SELECT failed: " + sel_resp.str_val);
    }
  }
}

RespValue RedisConnectionHandler::send_and_read_locked(
    const std::vector<std::string>& args) {
  const int timeout_ms = std::max(1, endpoint_.reply_timeout_sec) * 1000;
  const std::string wire = encode_resp_command(args);
  socket_.send_all(wire, timeout_ms);

  char buf[4096];
  while (true) {
    if (auto parsed = parser_.try_parse_one(); parsed.has_value()) {
      return std::move(*parsed);
    }
    const ssize_t n = socket_.recv_some(buf, sizeof(buf), timeout_ms);
    if (n == 0) {
      throw RedisConnectionError("Redis server closed connection unexpectedly");
    }
    if (n < 0) {
      throw RedisConnectionError("Timed out waiting for Redis reply");
    }
    parser_.feed(std::string_view(buf, static_cast<std::size_t>(n)));
  }
}

RespValue RedisConnectionHandler::execute_command(
    const std::vector<std::string>& args) {
  std::lock_guard<std::mutex> lock(io_mutex_);
  for (int attempt = 0; attempt < 2; ++attempt) {
    try {
      ensure_connected_locked();
      RespValue resp = send_and_read_locked(args);
      if (resp.is_error()) {
        throw RedisProtocolError("Redis error reply: " + resp.str_val);
      }
      return resp;
    } catch (const RedisConnectionError&) {
      socket_.close();
      parser_.clear();
      connected_.store(false, std::memory_order_release);
      if (attempt == 0 && reconnect_.load(std::memory_order_acquire)) {
        continue;
      }
      throw;
    }
  }
  throw RedisConnectionError("Redis command failed after reconnect attempt");
}

std::string RedisConnectionHandler::ping() {
  const RespValue resp = execute_command({"PING"});
  return resp.as_string();
}

std::optional<std::string> RedisConnectionHandler::get(const std::string& key) {
  const RespValue resp = execute_command({"GET", key});
  if (resp.is_null()) {
    return std::nullopt;
  }
  return resp.as_string();
}

void RedisConnectionHandler::set(const std::string& key,
                                 const std::string& value,
                                 std::optional<std::int64_t> pexpire_ms) {
  std::vector<std::string> cmd = {"SET", key, value};
  if (pexpire_ms.has_value() && *pexpire_ms > 0) {
    cmd.push_back("PX");
    cmd.push_back(std::to_string(*pexpire_ms));
  }
  (void)execute_command(cmd);
}

std::int64_t RedisConnectionHandler::publish(const std::string& channel,
                                             const std::string& message) {
  const RespValue resp = execute_command({"PUBLISH", channel, message});
  return resp.is_integer() ? resp.as_int() : 0;
}

// ============================================================================
// RedisSubscriber (synapse/replication/tcp/redis.py)
// ============================================================================

RedisSubscriber::RedisSubscriber(
    std::string server_name,
    RedisEndpoint endpoint,
    IReplicationCommandReceiver* command_handler,
    std::shared_ptr<IRedisConnection> outbound_redis_connection,
    std::string stream_prefix,
    std::vector<std::string> channel_names,
    BackgroundProcessRunner bg_runner,
    std::function<void()> on_connected_cb,
    double max_reconnect_delay_sec)
    : server_name_(std::move(server_name)),
      endpoint_(std::move(endpoint)),
      command_handler_(command_handler),
      outbound_redis_connection_(std::move(outbound_redis_connection)),
      stream_prefix_(std::move(stream_prefix)),
      channel_names_(std::move(channel_names)),
      bg_runner_(std::move(bg_runner)),
      on_connected_cb_(std::move(on_connected_cb)),
      max_reconnect_delay_sec_(max_reconnect_delay_sec) {}

RedisSubscriber::~RedisSubscriber() { stop(); }

void RedisSubscriber::start() {
  bool expected = false;
  if (!running_.compare_exchange_strong(expected, true)) {
    return;
  }
  continue_trying_.store(true, std::memory_order_release);
  reader_thread_ = std::thread([this]() { run_loop(); });
}

void RedisSubscriber::stop() {
  continue_trying_.store(false, std::memory_order_release);
  running_.store(false, std::memory_order_release);
  socket_.close();
  wake_cv_.notify_all();
  if (reader_thread_.joinable()) {
    reader_thread_.join();
  }
  finish_bg_context();
}

void RedisSubscriber::reset_delay() noexcept {
  current_delay_sec_.store(1.0, std::memory_order_release);
}

std::string RedisSubscriber::id() const {
  return "redis-" + stream_prefix_;
}

void RedisSubscriber::ensure_bg_context() {
  std::lock_guard<std::mutex> lock(bg_ctx_mutex_);
  if (!bg_process_ctx_ || bg_process_ctx_->finished()) {
    pcp::metrics::PreserveBackgroundProcessContext preserve(nullptr);
    bg_process_ctx_ = std::make_shared<pcp::metrics::BackgroundProcessContext>(
        pcp::metrics::BackgroundProcessMetrics::instance(),
        "replication_command_handler",
        server_name_);
  }
}

void RedisSubscriber::finish_bg_context() {
  std::shared_ptr<pcp::metrics::BackgroundProcessContext> ctx;
  {
    std::lock_guard<std::mutex> lock(bg_ctx_mutex_);
    ctx = std::move(bg_process_ctx_);
  }
  if (ctx && !ctx->finished()) {
    ctx->finish();
  }
}

void RedisSubscriber::send_command(const std::shared_ptr<Command>& cmd) {
  if (!cmd) {
    return;
  }
  auto task = [this, cmd]() { publish_command_sync(cmd); };
  if (bg_runner_) {
    bg_runner_("send-cmd", std::move(task));
    return;
  }
  // В upstream send_command использует bg_start_span=False, чтобы избежать
  // 15-кратного роста количества спанов трассировки.
  pcp::metrics::BackgroundProcessOptions opts;
  opts.bg_start_span = false;
  pcp::metrics::run_as_background_process(
      "send-cmd", server_name_, opts, std::move(task));
}

void RedisSubscriber::publish_command_sync(const std::shared_ptr<Command>& cmd) {
  const std::string wire = cmd->format_wire_line();
  if (wire.find('\n') != std::string::npos) {
    throw ReplicationProtocolError("Unexpected newline in command: " + wire);
  }

  tcp_outbound_commands_counter()
      .labels(pcp::metrics::LabelValues{std::string(cmd->name()), "redis", server_name_})
      .inc();

  const std::string channel_name = cmd->redis_channel_name(stream_prefix_);
  if (!outbound_redis_connection_) {
    redis_logger()->warning(
        "No outbound Redis connection available for channel '" + channel_name +
        "'");
    return;
  }
  (void)outbound_redis_connection_->publish(channel_name, wire);
}

void RedisSubscriber::message_received(std::string_view pattern,
                                       std::string_view channel,
                                       std::string_view message) {
  (void)pattern;
  (void)channel;
  ensure_bg_context();
  std::shared_ptr<pcp::metrics::BackgroundProcessContext> ctx;
  {
    std::lock_guard<std::mutex> lock(bg_ctx_mutex_);
    ctx = bg_process_ctx_;
  }
  pcp::metrics::PreserveBackgroundProcessContext scope(ctx.get());
  parse_and_dispatch_message(message);
}

void RedisSubscriber::parse_and_dispatch_message(std::string_view message) {
  if (is_ascii_whitespace_only(message)) {
    return;
  }
  std::shared_ptr<Command> cmd;
  try {
    cmd = parse_command_from_line(message);
  } catch (const std::exception&) {
    redis_logger()->exception("Failed to parse replication line: '" +
                              std::string(message) + "'");
    return;
  }

  tcp_inbound_commands_counter()
      .labels(pcp::metrics::LabelValues{std::string(cmd->name()), "redis", server_name_})
      .inc();

  handle_command(cmd);
}

void RedisSubscriber::handle_command(const std::shared_ptr<Command>& cmd) {
  if (command_handler_ == nullptr) {
    redis_logger()->warning("Unhandled command (no handler): " + cmd->repr());
    return;
  }
  command_handler_->dispatch_command(weak_from_this().lock(), cmd);
}

void RedisSubscriber::run_loop() {
  while (running_.load(std::memory_order_acquire)) {
    bool announced_connection = false;
    try {
      redis_logger()->info("Connecting to redis server " +
                           format_address(endpoint_));
      socket_.connect(endpoint_);
      redis_logger()->info("Connected to redis");

      RespParser parser;
      const int timeout_ms = std::max(1, endpoint_.reply_timeout_sec) * 1000;

      auto read_next_reply = [&](int wait_ms) -> std::optional<RespValue> {
        char buf[8192];
        while (running_.load(std::memory_order_acquire)) {
          if (auto val = parser.try_parse_one(); val.has_value()) {
            return val;
          }
          const ssize_t n = socket_.recv_some(buf, sizeof(buf), wait_ms);
          if (n == 0) {
            throw RedisConnectionError("Redis subscriber EOF");
          }
          if (n < 0) {
            return std::nullopt;
          }
          parser.feed(std::string_view(buf, static_cast<std::size_t>(n)));
        }
        return std::nullopt;
      };

      // Аутентификация (AUTH) при необходимости.
      if (endpoint_.password.has_value() && !endpoint_.password->empty()) {
        std::vector<std::string> auth_cmd = {"AUTH"};
        if (endpoint_.username.has_value() && !endpoint_.username->empty()) {
          auth_cmd.push_back(*endpoint_.username);
        }
        auth_cmd.push_back(*endpoint_.password);
        socket_.send_all(encode_resp_command(auth_cmd), timeout_ms);
        auto auth_reply = read_next_reply(timeout_ms);
        if (!auth_reply.has_value() || auth_reply->is_error()) {
          throw RedisConnectionError(
              "Redis subscriber AUTH failed: " +
              (auth_reply.has_value() ? auth_reply->str_val : "timeout"));
        }
      }

      // Формируем список каналов: [<prefix>/<suffix>..., <prefix>].
      std::vector<std::string> sub_cmd;
      sub_cmd.reserve(channel_names_.size() + 2);
      sub_cmd.push_back("SUBSCRIBE");
      for (const auto& suffix : channel_names_) {
        sub_cmd.push_back(stream_prefix_ + "/" + suffix);
      }
      sub_cmd.push_back(stream_prefix_);

      redis_logger()->info(
          "Sending redis SUBSCRIBE for " + std::to_string(sub_cmd.size() - 1) +
          " channel(s) with prefix '" + stream_prefix_ + "'");
      socket_.send_all(encode_resp_command(sub_cmd), timeout_ms);

      // Ожидаем подтверждения подписки на каждый канал до отправки REPLICATE.
      std::size_t confirmed = 0;
      const std::size_t expected_subs = sub_cmd.size() - 1;
      while (confirmed < expected_subs &&
             running_.load(std::memory_order_acquire)) {
        auto reply = read_next_reply(timeout_ms);
        if (!reply.has_value()) {
          throw RedisConnectionError("Timed out waiting for SUBSCRIBE ack");
        }
        if (reply->is_error()) {
          throw RedisConnectionError("Redis SUBSCRIBE error: " + reply->str_val);
        }
        if (reply->is_array() && reply->array_val.size() >= 3 &&
            reply->array_val[0].is_string() &&
            reply->array_val[0].str_val == "subscribe") {
          ++confirmed;
        }
      }

      if (!running_.load(std::memory_order_acquire)) {
        break;
      }

      subscribed_.store(true, std::memory_order_release);
      reset_delay();
      if (on_connected_cb_) {
        on_connected_cb_();
      }

      redis_logger()->info(
          "Successfully subscribed to redis stream, sending REPLICATE command");
      if (command_handler_ != nullptr) {
        if (auto self = weak_from_this().lock()) {
          command_handler_->new_connection(self);
          announced_connection = true;
        }
      }
      publish_command_sync(std::make_shared<ReplicateCommand>());
      redis_logger()->info("REPLICATE successfully sent");

      // Рассылаем наши текущие позиции при новом подключении к Redis.
      if (auto* cmd_handler =
              dynamic_cast<ReplicationCommandHandler*>(command_handler_)) {
        cmd_handler->send_positions_to_connection();
      }

      // Основной цикл чтения Pub/Sub сообщений с периодическим пробуждением (500мс)
      // для быстрой реакции на stop().
      while (running_.load(std::memory_order_acquire)) {
        auto msg = read_next_reply(500);
        if (!msg.has_value()) {
          continue;
        }
        if (!msg->is_array() || msg->array_val.size() < 3 ||
            !msg->array_val[0].is_string()) {
          continue;
        }
        const std::string& kind = msg->array_val[0].str_val;
        if (kind == "message" && msg->array_val.size() >= 3 &&
            msg->array_val[1].is_string() && msg->array_val[2].is_string()) {
          message_received(
              "", msg->array_val[1].str_val, msg->array_val[2].str_val);
        } else if (kind == "pmessage" && msg->array_val.size() >= 4 &&
                   msg->array_val[1].is_string() &&
                   msg->array_val[2].is_string() &&
                   msg->array_val[3].is_string()) {
          message_received(msg->array_val[1].str_val,
                           msg->array_val[2].str_val,
                           msg->array_val[3].str_val);
        }
      }
    } catch (const std::exception& e) {
      if (running_.load(std::memory_order_acquire)) {
        redis_logger()->info("Connection to redis server " +
                             format_address(endpoint_) + " lost/failed: " +
                             e.what());
      }
    }

    subscribed_.store(false, std::memory_order_release);
    socket_.close();

    if (announced_connection) {
      redis_logger()->info("Lost connection to redis");
      if (command_handler_ != nullptr) {
        if (auto self = weak_from_this().lock()) {
          command_handler_->lost_connection(self);
        }
      }
      finish_bg_context();
    }

    if (!running_.load(std::memory_order_acquire) ||
        !continue_trying_.load(std::memory_order_acquire)) {
      break;
    }

    const double delay = current_delay_sec_.load(std::memory_order_acquire);
    const double next_delay =
        std::min(max_reconnect_delay_sec_, std::max(0.5, delay * 2.0));
    current_delay_sec_.store(next_delay, std::memory_order_release);

    std::unique_lock<std::mutex> wlock(wake_mutex_);
    wake_cv_.wait_for(
        wlock,
        std::chrono::milliseconds(static_cast<std::int64_t>(delay * 1000.0)),
        [this]() { return !running_.load(std::memory_order_acquire); });
  }
}

// ============================================================================
// SynapseRedisFactory, RedisDirectTcpReplicationClientFactory,
// lazy_connection и lazy_unix_connection (redis.py)
// ============================================================================

SynapseRedisFactory::SynapseRedisFactory(std::string server_name,
                                         pcp::util::Clock& clock,
                                         RedisEndpoint endpoint,
                                         std::string uuid,
                                         std::size_t pool_size,
                                         bool is_lazy,
                                         bool reconnect)
    : server_name_(std::move(server_name)),
      clock_(&clock),
      endpoint_(std::move(endpoint)),
      uuid_(std::move(uuid)),
      pool_size_(std::max<std::size_t>(1, pool_size)),
      is_lazy_(is_lazy),
      continue_trying_(reconnect) {
  pool_.reserve(pool_size_);
  for (std::size_t i = 0; i < pool_size_; ++i) {
    pool_.push_back(
        std::make_shared<RedisConnectionHandler>(endpoint_, is_lazy_, reconnect));
  }
}

SynapseRedisFactory::~SynapseRedisFactory() { stop(); }

void SynapseRedisFactory::start() {
  started_connecting();
  if (!is_lazy_) {
    std::lock_guard<std::mutex> lock(pool_mutex_);
    for (const auto& conn : pool_) {
      try {
        conn->connect();
      } catch (const std::exception& e) {
        client_connection_failed(e.what());
      }
    }
  }

  if (clock_ != nullptr && !ping_loop_) {
    ping_loop_ = clock_->looping_call(
        [this]() {
          pcp::metrics::run_as_background_process(
              "redis_ping", server_name_, [this]() { send_ping_to_pool(); });
        },
        pcp::util::Duration::from_seconds(30).to_chrono());
  }
}

void SynapseRedisFactory::stop() {
  if (ping_loop_ && ping_loop_->running()) {
    ping_loop_->stop();
  }
  ping_loop_.reset();

  std::lock_guard<std::mutex> lock(pool_mutex_);
  for (const auto& conn : pool_) {
    conn->disconnect();
  }
}

void SynapseRedisFactory::reset_delay() noexcept {}

std::shared_ptr<RedisConnectionHandler> SynapseRedisFactory::handler() const {
  std::lock_guard<std::mutex> lock(pool_mutex_);
  return pool_.empty() ? nullptr : pool_.front();
}

void SynapseRedisFactory::send_ping_to_pool() {
  std::vector<std::shared_ptr<RedisConnectionHandler>> snapshot;
  {
    std::lock_guard<std::mutex> lock(pool_mutex_);
    snapshot = pool_;
  }
  for (const auto& conn : snapshot) {
    if (!conn->is_connected()) {
      continue;
    }
    try {
      (void)conn->ping();
    } catch (const std::exception&) {
      redis_logger()->warning("Failed to send ping to a redis connection");
    }
  }
}

void SynapseRedisFactory::started_connecting() const {
  redis_logger()->info("Connecting to redis server " +
                       format_address(endpoint_));
}

void SynapseRedisFactory::client_connection_failed(
    std::string_view reason) const {
  redis_logger()->info("Connection to redis server " +
                       format_address(endpoint_) + " failed: " +
                       std::string(reason));
}

void SynapseRedisFactory::client_connection_lost(std::string_view reason) const {
  redis_logger()->info("Connection to redis server " +
                       format_address(endpoint_) + " lost: " +
                       std::string(reason));
}

RedisDirectTcpReplicationClientFactory::RedisDirectTcpReplicationClientFactory(
    const ReplicationRuntime& runtime,
    IReplicationCommandReceiver* command_handler,
    std::shared_ptr<IRedisConnection> outbound_redis_connection,
    std::vector<std::string> channel_names)
    : SynapseRedisFactory(
          runtime.server_name(),
          *runtime.clock,
          runtime.config != nullptr
              ? [&]() {
                  RedisEndpoint ep =
                      RedisEndpoint::from_redis_config(runtime.config->redis);
                  ep.dbid = std::nullopt;
                  return ep;
                }()
              : RedisEndpoint{},
          "subscriber",
          1,
          /*is_lazy=*/true,
          /*reconnect=*/true) {
  subscriber_ = std::make_shared<RedisSubscriber>(
      runtime.server_name(),
      endpoint_,
      command_handler,
      std::move(outbound_redis_connection),
      runtime.server_name(),
      std::move(channel_names),
      runtime.bg_runner,
      std::function<void()>{},
      MAX_DELAY_SEC);
}

RedisDirectTcpReplicationClientFactory::
    ~RedisDirectTcpReplicationClientFactory() {
  stop();
}

void RedisDirectTcpReplicationClientFactory::start() {
  if (subscriber_) {
    subscriber_->start();
  }
}

void RedisDirectTcpReplicationClientFactory::stop() {
  if (subscriber_) {
    subscriber_->stop();
  }
  SynapseRedisFactory::stop();
}

void RedisDirectTcpReplicationClientFactory::reset_delay() noexcept {
  if (subscriber_) {
    subscriber_->reset_delay();
  }
}

std::shared_ptr<RedisConnectionHandler> lazy_connection(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::string host,
    int port,
    std::optional<int> dbid,
    bool reconnect,
    std::optional<std::string> username,
    std::optional<std::string> password,
    int reply_timeout_sec) {
  (void)clock;
  RedisEndpoint ep;
  ep.host = std::move(host);
  ep.port = port;
  ep.dbid = dbid;
  ep.use_tls = config.redis.redis_use_tls;
  ep.tls_config = config.redis;
  ep.username = std::move(username);
  ep.password = std::move(password);
  ep.reply_timeout_sec = reply_timeout_sec;
  return std::make_shared<RedisConnectionHandler>(
      std::move(ep), /*is_lazy=*/true, reconnect);
}

std::shared_ptr<RedisConnectionHandler> lazy_unix_connection(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::string path,
    std::optional<int> dbid,
    bool reconnect,
    std::optional<std::string> username,
    std::optional<std::string> password,
    int reply_timeout_sec) {
  (void)config;
  (void)clock;
  RedisEndpoint ep;
  ep.unix_path = std::move(path);
  ep.dbid = dbid;
  ep.use_tls = false;
  ep.username = std::move(username);
  ep.password = std::move(password);
  ep.reply_timeout_sec = reply_timeout_sec;
  return std::make_shared<RedisConnectionHandler>(
      std::move(ep), /*is_lazy=*/true, reconnect);
}

// ============================================================================
// ReplicationCommandHandler (synapse/replication/tcp/handler.py)
// ============================================================================

ReplicationCommandHandler::ReplicationCommandHandler(
    ReplicationRuntime runtime,
    std::shared_ptr<ReplicationDataHandler> data_handler)
    : runtime_(std::move(runtime)),
      server_name_(runtime_.server_name()),
      instance_id_(runtime_.instance_id.empty() ? runtime_.instance_name()
                                                : runtime_.instance_id),
      instance_name_(runtime_.instance_name()),
      is_master_(runtime_.is_main_process()) {
  if (runtime_.stream_runtime.config == nullptr) {
    runtime_.stream_runtime.config = runtime_.config;
  }
  if (runtime_.stream_runtime.clock == nullptr) {
    runtime_.stream_runtime.clock = runtime_.clock;
  }
  if (!runtime_.stream_runtime.store) {
    runtime_.stream_runtime.store = runtime_.store;
  }
  if (!runtime_.stream_runtime.http_client) {
    runtime_.stream_runtime.http_client = runtime_.http_client;
  }

  is_presence_writer_ =
      runtime_.config == nullptr ||
      contains_instance(runtime_.config->worker.writers.presence,
                        instance_name_);

  streams_ = create_all_streams(runtime_.stream_runtime);

  if (data_handler) {
    replication_data_handler_ = std::move(data_handler);
    replication_data_handler_->set_streams(streams_);
  } else {
    replication_data_handler_ =
        std::make_shared<ReplicationDataHandler>(runtime_, streams_);
  }
  replication_data_handler_->set_send_federation_ack_callback(
      [this](Token tok) { send_federation_ack(tok); });

  // Определяем набор потоков, источником которых является данный процесс
  // (1:1 с логикой handler.py:154-264).
  const bool redis_enabled =
      runtime_.config != nullptr && runtime_.config->redis.redis_enabled;
  const pcp::config::WriterLocations default_writers;
  const pcp::config::WriterLocations& writers =
      runtime_.config != nullptr ? runtime_.config->worker.writers
                                 : default_writers;

  for (const auto& [stream_name, stream] : streams_) {
    if (redis_enabled && stream_name == CachesStream::NAME) {
      streams_to_replicate_.push_back(stream);
      continue;
    }
    if (stream_name == EventsStream::NAME ||
        stream_name == BackfillStream::NAME) {
      if (contains_instance(writers.events, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == ToDeviceStream::NAME) {
      if (contains_instance(writers.to_device, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == TypingStream::NAME) {
      if (contains_instance(writers.typing, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == AccountDataStream::NAME) {
      if (contains_instance(writers.account_data, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == ReceiptsStream::NAME) {
      if (contains_instance(writers.receipts, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == PresenceStream::NAME ||
        stream_name == PresenceFederationStream::NAME) {
      if (is_presence_writer_) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == PushRulesStream::NAME) {
      if (contains_instance(writers.push_rules, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == ThreadSubscriptionsStream::NAME) {
      if (contains_instance(writers.thread_subscriptions, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == ProfileUpdatesStream::NAME ||
        stream_name == StickyEventsStream::NAME) {
      if (contains_instance(writers.events, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == DeviceListsStream::NAME) {
      if (contains_instance(writers.device_lists, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }
    if (stream_name == QuarantinedMediaStream::NAME) {
      if (contains_instance(writers.quarantined_media_changes, instance_name_)) {
        streams_to_replicate_.push_back(stream);
      }
      continue;
    }

    // Все прочие потоки реплицируются только на главном процессе (master).
    if (!is_master_) {
      continue;
    }
    if (stream_name == FederationStream::NAME && runtime_.config != nullptr &&
        runtime_.config->worker.send_federation) {
      continue;
    }
    streams_to_replicate_.push_back(stream);
  }

  // Попоточные фоновые очереди для последовательной обработки RDATA/POSITION.
  if (runtime_.clock != nullptr) {
    for (const auto& [stream_name, _] : streams_) {
      command_queues_by_stream_.emplace(
          stream_name,
          std::make_unique<pcp::util::BackgroundQueue<StreamQueueItem>>(
              *runtime_.clock,
              "process-replication-data",
              server_name_,
              [this](StreamQueueItem item) {
                unsafe_process_item(std::move(item));
              }));
    }
  }

  if (redis_enabled) {
    should_insert_client_ips_ = runtime_.config->worker.run_background_tasks;
  } else {
    should_insert_client_ips_ =
        (instance_name_ == pcp::config::MAIN_PROCESS_INSTANCE_NAME);
  }

  if (is_master_ || should_insert_client_ips_) {
    subscribe_to_channel("USER_IP");
  }

  if (redis_enabled && runtime_.notifier.add_lock_released_callback) {
    runtime_.notifier.add_lock_released_callback(
        [this](const std::string& inst,
               const std::string& lock_name,
               const std::string& lock_key) {
          on_lock_released(inst, lock_name, lock_key);
        });
  }

  // Регистрируем метрики Prometheus (с привязкой к instance_id для корректной очистки).
  tcp_resource_total_connections_gauge().register_hook(
      instance_id_, [this]() -> pcp::metrics::LaterGauge::HookResult {
        std::lock_guard<std::mutex> lock(connections_mutex_);
        pcp::metrics::LaterGauge::LabeledValues vals;
        vals[{server_name_}] = static_cast<double>(connections_.size());
        return vals;
      });

  tcp_command_queue_gauge().register_hook(
      instance_id_, [this]() -> pcp::metrics::LaterGauge::HookResult {
        pcp::metrics::LaterGauge::LabeledValues vals;
        for (const auto& [stream_name, queue] : command_queues_by_stream_) {
          vals[{stream_name, server_name_}] = static_cast<double>(queue->size());
        }
        return vals;
      });
}

ReplicationCommandHandler::~ReplicationCommandHandler() { shutdown(); }

void ReplicationCommandHandler::shutdown() {
  bool expected = false;
  if (!shutdown_done_.compare_exchange_strong(expected, true)) {
    return;
  }

  tcp_resource_total_connections_gauge()
      .unregister_hooks_for_homeserver_instance_id(instance_id_);
  tcp_command_queue_gauge().unregister_hooks_for_homeserver_instance_id(
      instance_id_);

  if (factory_) {
    factory_->stop();
    factory_.reset();
  }
  if (streamer_) {
    streamer_->stop();
    streamer_.reset();
  }
  for (auto& [_, queue] : command_queues_by_stream_) {
    if (queue) {
      queue->stop();
    }
  }
}

void ReplicationCommandHandler::subscribe_to_channel(
    const std::string& channel_name) {
  if (factory_ != nullptr) {
    throw std::runtime_error(
        "Cannot subscribe to more channels after replication started.");
  }
  if (std::find(channels_to_subscribe_to_.begin(),
                channels_to_subscribe_to_.end(),
                channel_name) == channels_to_subscribe_to_.end()) {
    channels_to_subscribe_to_.push_back(channel_name);
  }
}

std::shared_ptr<ReplicationStreamer>
ReplicationCommandHandler::get_or_create_replication_streamer() {
  if (!streamer_) {
    streamer_ = std::make_shared<ReplicationStreamer>(runtime_, *this);
  }
  return streamer_;
}

void ReplicationCommandHandler::start_replication() {
  if (runtime_.config == nullptr || runtime_.clock == nullptr) {
    throw std::runtime_error(
        "start_replication requires HomeServerConfig and Clock in ReplicationRuntime");
  }

  (void)get_or_create_replication_streamer();

  std::shared_ptr<IRedisConnection> outbound = runtime_.outbound_redis_connection;
  if (!outbound) {
    const auto& rcfg = runtime_.config->redis;
    if (rcfg.redis_path.has_value() && !rcfg.redis_path->empty()) {
      outbound = lazy_unix_connection(*runtime_.config,
                                      *runtime_.clock,
                                      *rcfg.redis_path,
                                      rcfg.redis_dbid,
                                      true,
                                      rcfg.redis_username,
                                      rcfg.redis_password,
                                      30);
    } else {
      outbound = lazy_connection(*runtime_.config,
                                 *runtime_.clock,
                                 rcfg.redis_host,
                                 rcfg.redis_port,
                                 rcfg.redis_dbid,
                                 true,
                                 rcfg.redis_username,
                                 rcfg.redis_password,
                                 30);
    }
    runtime_.outbound_redis_connection = outbound;
  }

  factory_ = std::make_shared<RedisDirectTcpReplicationClientFactory>(
      runtime_, this, std::move(outbound), channels_to_subscribe_to_);
  factory_->start();
}

void ReplicationCommandHandler::add_command_to_stream_queue(
    const std::shared_ptr<IReplicationConnection>& conn,
    const std::shared_ptr<Command>& cmd,
    const std::string& stream_name) {
  auto it = command_queues_by_stream_.find(stream_name);
  if (it == command_queues_by_stream_.end() || !it->second) {
    // Если Clock не передан (синхронный режим), обрабатываем напрямую, если поток известен.
    if (streams_.contains(stream_name)) {
      unsafe_process_item(StreamQueueItem{cmd, conn});
      return;
    }
    handler_logger()->error("Got " + std::string(cmd->name()) +
                            " for unknown stream: " + stream_name);
    return;
  }
  it->second->add(StreamQueueItem{cmd, conn});
}

void ReplicationCommandHandler::unsafe_process_item(StreamQueueItem item) {
  if (!item.cmd) {
    return;
  }
  if (const auto* pos = dynamic_cast<const PositionCommand*>(item.cmd.get())) {
    process_position(pos->stream_name, item.conn, *pos);
  } else if (const auto* rdata =
                 dynamic_cast<const RdataCommand*>(item.cmd.get())) {
    process_rdata(rdata->stream_name, item.conn, *rdata);
  } else {
    throw ReplicationProtocolError(
        "Unrecognised command '" + std::string(item.cmd->name()) +
        "' in stream queue");
  }
}

void ReplicationCommandHandler::flush_stream_queues() {
  for (auto& [_, queue] : command_queues_by_stream_) {
    if (queue) {
      queue->flush();
    }
  }
}

void ReplicationCommandHandler::dispatch_command(
    const std::shared_ptr<IReplicationConnection>& conn,
    const std::shared_ptr<Command>& cmd) {
  if (!cmd) {
    return;
  }
  if (auto rdata = std::dynamic_pointer_cast<RdataCommand>(cmd)) {
    on_RDATA(conn, rdata);
  } else if (auto pos = std::dynamic_pointer_cast<PositionCommand>(cmd)) {
    on_POSITION(conn, pos);
  } else if (const auto* rep = dynamic_cast<const ReplicateCommand*>(cmd.get())) {
    on_REPLICATE(conn, *rep);
  } else if (const auto* us = dynamic_cast<const UserSyncCommand*>(cmd.get())) {
    on_USER_SYNC(conn, *us);
  } else if (const auto* cus =
                 dynamic_cast<const ClearUserSyncsCommand*>(cmd.get())) {
    on_CLEAR_USER_SYNC(conn, *cus);
  } else if (const auto* ack =
                 dynamic_cast<const FederationAckCommand*>(cmd.get())) {
    on_FEDERATION_ACK(conn, *ack);
  } else if (const auto* uip = dynamic_cast<const UserIpCommand*>(cmd.get())) {
    on_USER_IP(conn, *uip);
  } else if (const auto* rsu =
                 dynamic_cast<const RemoteServerUpCommand*>(cmd.get())) {
    on_REMOTE_SERVER_UP(conn, *rsu);
  } else if (const auto* nsj =
                 dynamic_cast<const NewServerJoinedCommand*>(cmd.get())) {
    on_NEW_SERVER_JOINED(conn, *nsj);
  } else if (const auto* lr =
                 dynamic_cast<const LockReleasedCommand*>(cmd.get())) {
    on_LOCK_RELEASED(conn, *lr);
  } else if (const auto* nat =
                 dynamic_cast<const NewActiveTaskCommand*>(cmd.get())) {
    on_NEW_ACTIVE_TASK(conn, *nat);
  } else if (const auto* ct =
                 dynamic_cast<const CancelTaskCommand*>(cmd.get())) {
    on_CANCEL_TASK(conn, *ct);
  } else if (const auto* rp =
                 dynamic_cast<const RemovePusherCommand*>(cmd.get())) {
    on_REMOVE_PUSHER(conn, *rp);
  } else if (const auto* ic =
                 dynamic_cast<const InvalidateCacheCommand*>(cmd.get())) {
    on_INVALIDATE_CACHE(conn, *ic);
  } else if (const auto* sc = dynamic_cast<const SyncCommand*>(cmd.get())) {
    on_SYNC(conn, *sc);
  }
}

void ReplicationCommandHandler::on_REPLICATE(
    const std::shared_ptr<IReplicationConnection>& conn,
    const ReplicateCommand& cmd) {
  (void)conn;
  (void)cmd;
  send_positions_to_connection();
}

void ReplicationCommandHandler::send_positions_to_connection() {
  should_announce_positions_.store(true, std::memory_order_release);
  if (runtime_.notifier.notify_replication) {
    runtime_.notifier.notify_replication();
  }
}

void ReplicationCommandHandler::on_USER_SYNC(
    const std::shared_ptr<IReplicationConnection>& conn,
    const UserSyncCommand& cmd) {
  (void)conn;
  user_sync_counter().labels(pcp::metrics::LabelValues{server_name_}).inc();
  if (is_presence_writer_ && runtime_.presence.update_external_syncs_row) {
    run_background("replication-USER_SYNC", [this, cmd]() {
      runtime_.presence.update_external_syncs_row(
          cmd.instance_id,
          cmd.user_id,
          cmd.device_id,
          cmd.is_syncing,
          cmd.last_sync_ms);
    });
  }
}

void ReplicationCommandHandler::on_CLEAR_USER_SYNC(
    const std::shared_ptr<IReplicationConnection>& conn,
    const ClearUserSyncsCommand& cmd) {
  (void)conn;
  if (is_presence_writer_ && runtime_.presence.update_external_syncs_clear) {
    run_background("replication-CLEAR_USER_SYNC", [this, id = cmd.instance_id]() {
      runtime_.presence.update_external_syncs_clear(id);
    });
  }
}

void ReplicationCommandHandler::on_FEDERATION_ACK(
    const std::shared_ptr<IReplicationConnection>& conn,
    const FederationAckCommand& cmd) {
  (void)conn;
  federation_ack_counter().labels(pcp::metrics::LabelValues{server_name_}).inc();
  if (is_master_ && runtime_.config != nullptr &&
      !runtime_.config->worker.send_federation &&
      runtime_.federation_sender.federation_ack) {
    runtime_.federation_sender.federation_ack(cmd.instance_name, cmd.token);
  }
}

void ReplicationCommandHandler::on_USER_IP(
    const std::shared_ptr<IReplicationConnection>& conn,
    const UserIpCommand& cmd) {
  (void)conn;
  user_ip_cache_counter().labels(pcp::metrics::LabelValues{server_name_}).inc();
  if (is_master_ || should_insert_client_ips_) {
    run_background("replication-USER_IP",
                   [this, cmd]() { handle_user_ip(cmd); });
  }
}

void ReplicationCommandHandler::handle_user_ip(const UserIpCommand& cmd) {
  if (is_master_ && runtime_.server_notices.on_user_ip) {
    runtime_.server_notices.on_user_ip(cmd.user_id);
  }
  if (should_insert_client_ips_ && runtime_.store &&
      runtime_.store->client_ips) {
    runtime_.store->client_ips->insert_client_ip(cmd.user_id,
                                                 cmd.access_token,
                                                 cmd.ip,
                                                 cmd.user_agent,
                                                 cmd.device_id,
                                                 cmd.last_seen);
  }
}

void ReplicationCommandHandler::on_RDATA(
    const std::shared_ptr<IReplicationConnection>& conn,
    const std::shared_ptr<RdataCommand>& cmd) {
  if (cmd->instance_name == instance_name_) {
    return;
  }
  inbound_rdata_count().labels(pcp::metrics::LabelValues{cmd->stream_name, server_name_}).inc();
  add_command_to_stream_queue(conn, cmd, cmd->stream_name);
}

void ReplicationCommandHandler::process_rdata(
    const std::string& stream_name,
    const std::shared_ptr<IReplicationConnection>& conn,
    const RdataCommand& cmd) {
  ParsedStreamRow row;
  try {
    row = parse_stream_row_by_name(stream_name, cmd.row);
  } catch (const std::exception& e) {
    throw ReplicationProtocolError(
        "Failed to parse RDATA: '" + stream_name + "' (" + e.what() + ")");
  }

  if (!is_stream_connected(conn, stream_name)) {
    handler_logger()->debug(
        "Discarding RDATA for unconnected stream " + stream_name + " -> " +
        (cmd.token.has_value() ? std::to_string(*cmd.token)
                               : std::string("batch")));
    return;
  }

  if (!cmd.token.has_value()) {
    std::lock_guard<std::mutex> lock(batch_mutex_);
    pending_batches_[stream_name].push_back(std::move(row));
    return;
  }

  std::vector<ParsedStreamRow> rows;
  {
    std::lock_guard<std::mutex> lock(batch_mutex_);
    auto it = pending_batches_.find(stream_name);
    if (it != pending_batches_.end()) {
      rows = std::move(it->second);
      pending_batches_.erase(it);
    }
  }
  rows.push_back(std::move(row));

  const auto stream_it = streams_.find(stream_name);
  if (stream_it == streams_.end()) {
    return;
  }
  const Token current_token = stream_it->second->current_token(cmd.instance_name);
  if (*cmd.token <= current_token) {
    handler_logger()->debug("Discarding RDATA from stream " + stream_name +
                            " at position " + std::to_string(*cmd.token) +
                            " before previous position " +
                            std::to_string(current_token));
    return;
  }

  on_rdata(stream_name, cmd.instance_name, *cmd.token, rows);
}

void ReplicationCommandHandler::on_rdata(
    const std::string& stream_name,
    const std::string& instance_name,
    Token token,
    const std::vector<ParsedStreamRow>& rows) {
  handler_logger()->debug("Received rdata " + stream_name + " (" +
                          instance_name + ") -> " + std::to_string(token));
  if (replication_data_handler_) {
    replication_data_handler_->on_rdata(stream_name, instance_name, token, rows);
  }
}

void ReplicationCommandHandler::on_POSITION(
    const std::shared_ptr<IReplicationConnection>& conn,
    const std::shared_ptr<PositionCommand>& cmd) {
  if (cmd->instance_name == instance_name_) {
    return;
  }

  handler_logger()->debug("Handling '" + std::string(cmd->name()) + " " +
                          cmd->to_line() + "'");

  const auto it = streams_.find(cmd->stream_name);
  if (it == streams_.end()) {
    handler_logger()->error("Got POSITION for unknown stream: " +
                            cmd->stream_name);
    return;
  }

  if (it->second->can_discard_position(
          cmd->instance_name, cmd->prev_token, cmd->new_token) &&
      is_stream_connected(conn, cmd->stream_name)) {
    handler_logger()->debug("Discarding redundant POSITION " +
                            cmd->instance_name + "/" + cmd->stream_name + " " +
                            std::to_string(cmd->prev_token) + " " +
                            std::to_string(cmd->new_token));
    return;
  }

  add_command_to_stream_queue(conn, cmd, cmd->stream_name);
}

void ReplicationCommandHandler::process_position(
    const std::string& stream_name,
    const std::shared_ptr<IReplicationConnection>& conn,
    const PositionCommand& cmd) {
  const auto it = streams_.find(stream_name);
  if (it == streams_.end()) {
    return;
  }
  const auto& stream = it->second;

  if (stream->can_discard_position(
          cmd.instance_name, cmd.prev_token, cmd.new_token) &&
      is_stream_connected(conn, cmd.stream_name)) {
    handler_logger()->debug("Discarding redundant POSITION " +
                            cmd.instance_name + "/" + cmd.stream_name + " " +
                            std::to_string(cmd.prev_token) + " " +
                            std::to_string(cmd.new_token));
    return;
  }

  // Снимаем поток из множества подключённых на время догоняющей выборки.
  {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    for (auto& [_, stream_set] : streams_by_connection_) {
      stream_set.erase(stream_name);
    }
  }
  {
    std::lock_guard<std::mutex> lock(batch_mutex_);
    pending_batches_.erase(stream_name);
  }

  Token current_token = stream->current_token(cmd.instance_name);
  bool missing_updates =
      !(cmd.prev_token <= current_token && current_token <= cmd.new_token);

  while (missing_updates) {
    handler_logger()->info("Fetching replication rows for '" + stream_name +
                           "' / " + cmd.instance_name + " between " +
                           std::to_string(current_token) + " and " +
                           std::to_string(cmd.new_token));

    const StreamUpdateResult res = stream->get_updates_since(
        cmd.instance_name, current_token, cmd.new_token);
    current_token = res.new_last_token;
    missing_updates = res.limited;

    const auto batches = batch_updates_by_token(res.updates);
    for (const auto& [tok, raw_rows] : batches) {
      std::vector<ParsedStreamRow> parsed_rows;
      parsed_rows.reserve(raw_rows.size());
      for (const auto& rr : raw_rows) {
        parsed_rows.push_back(stream->parse_row(rr));
      }
      on_rdata(stream_name, cmd.instance_name, tok, parsed_rows);
    }

    handler_logger()->info("Caught up with stream '" + stream_name + "' to " +
                           std::to_string(current_token));
  }

  if (replication_data_handler_) {
    replication_data_handler_->on_position(
        cmd.stream_name, cmd.instance_name, cmd.new_token);
  }

  {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    streams_by_connection_[conn.get()].insert(stream_name);
  }
}

bool ReplicationCommandHandler::is_stream_connected(
    const std::shared_ptr<IReplicationConnection>& conn,
    const std::string& stream_name) const {
  std::lock_guard<std::mutex> lock(connections_mutex_);
  auto it = streams_by_connection_.find(conn.get());
  if (it == streams_by_connection_.end()) {
    return false;
  }
  return it->second.contains(stream_name);
}

void ReplicationCommandHandler::on_REMOTE_SERVER_UP(
    const std::shared_ptr<IReplicationConnection>& conn,
    const RemoteServerUpCommand& cmd) {
  (void)conn;
  if (runtime_.notifier.notify_remote_server_up) {
    runtime_.notifier.notify_remote_server_up(cmd.data);
  }
}

void ReplicationCommandHandler::on_NEW_SERVER_JOINED(
    const std::shared_ptr<IReplicationConnection>& conn,
    const NewServerJoinedCommand& cmd) {
  (void)conn;
  if (runtime_.notifier.notify_new_server_joined) {
    runtime_.notifier.notify_new_server_joined(cmd.server, cmd.room_id);
  }
}

void ReplicationCommandHandler::on_LOCK_RELEASED(
    const std::shared_ptr<IReplicationConnection>& conn,
    const LockReleasedCommand& cmd) {
  (void)conn;
  if (cmd.instance_name == instance_name_) {
    return;
  }
  if (runtime_.notifier.notify_lock_released) {
    runtime_.notifier.notify_lock_released(
        cmd.instance_name, cmd.lock_name, cmd.lock_key);
  }
}

void ReplicationCommandHandler::on_NEW_ACTIVE_TASK(
    const std::shared_ptr<IReplicationConnection>& conn,
    const NewActiveTaskCommand& cmd) {
  (void)conn;
  if (runtime_.task_scheduler &&
      (runtime_.config == nullptr ||
       runtime_.config->worker.run_background_tasks)) {
    runtime_.task_scheduler->on_new_task(cmd.data);
  }
}

void ReplicationCommandHandler::on_CANCEL_TASK(
    const std::shared_ptr<IReplicationConnection>& conn,
    const CancelTaskCommand& cmd) {
  (void)conn;
  if (runtime_.task_scheduler &&
      (runtime_.config == nullptr ||
       runtime_.config->worker.run_background_tasks)) {
    run_background("replication-CANCEL_TASK", [this, task_id = cmd.data]() {
      runtime_.task_scheduler->on_cancel_task(task_id);
    });
  }
}

void ReplicationCommandHandler::on_REMOVE_PUSHER(
    const std::shared_ptr<IReplicationConnection>& conn,
    const RemovePusherCommand& cmd) {
  (void)conn;
  remove_pusher_counter().labels(pcp::metrics::LabelValues{server_name_}).inc();
  if (replication_data_handler_) {
    replication_data_handler_->stop_pusher(
        cmd.user_id, cmd.app_id, cmd.pushkey);
  }
}

void ReplicationCommandHandler::on_INVALIDATE_CACHE(
    const std::shared_ptr<IReplicationConnection>& conn,
    const InvalidateCacheCommand& cmd) {
  (void)conn;
  if (!runtime_.store) {
    return;
  }
  std::optional<pcp::storage::CacheKey> cache_key;
  if (cmd.keys.has_value()) {
    pcp::storage::CacheKey ck;
    ck.reserve(cmd.keys->size());
    for (const auto& k : *cmd.keys) {
      ck.emplace_back(k);
    }
    cache_key = std::move(ck);
  }
  (void)runtime_.store->attempt_to_invalidate_all_substore_caches(
      cmd.cache_name, cache_key);
}

void ReplicationCommandHandler::on_SYNC(
    const std::shared_ptr<IReplicationConnection>& conn,
    const SyncCommand& cmd) {
  const auto it = streams_.find(cmd.stream_name);
  if (it == streams_.end() || !conn) {
    return;
  }
  const Token current_tok = it->second->current_token(instance_name_);
  conn->send_command(std::make_shared<PositionCommand>(
      cmd.stream_name, instance_name_, cmd.token, current_tok));
}

void ReplicationCommandHandler::new_connection(
    const std::shared_ptr<IReplicationConnection>& connection) {
  {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    connections_.push_back(connection);
  }

  if (factory_) {
    factory_->reset_delay();
  }

  if (runtime_.presence.get_currently_syncing_users_for_replication) {
    const auto currently_syncing =
        runtime_.presence.get_currently_syncing_users_for_replication();
    const std::int64_t now =
        runtime_.clock != nullptr ? runtime_.clock->time_msec() : 0;
    for (const auto& [user_id, device_id] : currently_syncing) {
      connection->send_command(std::make_shared<UserSyncCommand>(
          instance_id_, user_id, device_id, true, now));
    }
  }
}

void ReplicationCommandHandler::lost_connection(
    const std::shared_ptr<IReplicationConnection>& connection) {
  std::set<std::string> lost_streams;
  {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    auto sit = streams_by_connection_.find(connection.get());
    if (sit != streams_by_connection_.end()) {
      lost_streams = std::move(sit->second);
      streams_by_connection_.erase(sit);
    }
    connections_.erase(
        std::remove_if(connections_.begin(),
                       connections_.end(),
                       [&](const auto& c) { return c.get() == connection.get(); }),
        connections_.end());
  }

  if (!lost_streams.empty()) {
    std::string names;
    for (const auto& s : lost_streams) {
      if (!names.empty()) {
        names += ", ";
      }
      names += s;
    }
    handler_logger()->info(
        "Lost replication connection; streams now disconnected: [" + names +
        "]");
  }
}

bool ReplicationCommandHandler::connected() const {
  std::lock_guard<std::mutex> lock(connections_mutex_);
  return !connections_.empty();
}

void ReplicationCommandHandler::send_command(
    const std::shared_ptr<Command>& cmd) {
  if (!cmd) {
    return;
  }
  std::vector<std::shared_ptr<IReplicationConnection>> snapshot;
  {
    std::lock_guard<std::mutex> lock(connections_mutex_);
    snapshot = connections_;
  }
  if (snapshot.empty()) {
    handler_logger()->warning("Dropping command as not connected: '" +
                              std::string(cmd->name()) + "'");
    return;
  }
  for (const auto& conn : snapshot) {
    try {
      conn->send_command(cmd);
    } catch (const std::exception&) {
      handler_logger()->exception("Failed to write command " +
                                  std::string(cmd->name()) +
                                  " to connection " + conn->id());
    }
  }
}

void ReplicationCommandHandler::send_federation_ack(Token token) {
  send_command(std::make_shared<FederationAckCommand>(instance_name_, token));
}

void ReplicationCommandHandler::send_user_sync(
    const std::string& instance_id,
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    bool is_syncing,
    std::int64_t last_sync_ms) {
  send_command(std::make_shared<UserSyncCommand>(
      instance_id, user_id, device_id, is_syncing, last_sync_ms));
}

void ReplicationCommandHandler::send_clear_user_syncs(
    const std::string& instance_id) {
  send_command(std::make_shared<ClearUserSyncsCommand>(instance_id));
}

void ReplicationCommandHandler::send_user_ip(
    const std::string& user_id,
    const std::string& access_token,
    const std::string& ip,
    const std::string& user_agent,
    const std::optional<std::string>& device_id,
    std::int64_t last_seen) {
  send_command(std::make_shared<UserIpCommand>(
      user_id, access_token, ip, user_agent, device_id, last_seen));
}

void ReplicationCommandHandler::send_remote_server_up(
    const std::string& server) {
  send_command(std::make_shared<RemoteServerUpCommand>(server));
}

void ReplicationCommandHandler::send_new_server_joined(
    const std::string& server,
    const std::string& room_id) {
  send_command(std::make_shared<NewServerJoinedCommand>(server, room_id));
}

void ReplicationCommandHandler::stream_update(const std::string& stream_name,
                                              std::optional<Token> token,
                                              const StreamRow& data) {
  send_command(
      std::make_shared<RdataCommand>(stream_name, instance_name_, token, data));
}

void ReplicationCommandHandler::on_lock_released(
    const std::string& instance_name,
    const std::string& lock_name,
    const std::string& lock_key) {
  if (instance_name == instance_name_) {
    send_command(
        std::make_shared<LockReleasedCommand>(instance_name, lock_name, lock_key));
  }
}

void ReplicationCommandHandler::send_new_active_task(
    const std::string& task_id) {
  send_command(std::make_shared<NewActiveTaskCommand>(task_id));
}

void ReplicationCommandHandler::send_cancel_task(const std::string& task_id) {
  send_command(std::make_shared<CancelTaskCommand>(task_id));
}

void ReplicationCommandHandler::run_background(const std::string& desc,
                                               std::function<void()> fn) {
  if (runtime_.bg_runner) {
    runtime_.bg_runner(desc, std::move(fn));
  } else {
    pcp::metrics::run_as_background_process(desc, server_name_, std::move(fn));
  }
}

// ============================================================================
// ReplicationStreamer (synapse/replication/tcp/resource.py)
// ============================================================================

ReplicationStreamer::ReplicationStreamer(
    const ReplicationRuntime& runtime,
    ReplicationCommandHandler& command_handler)
    : server_name_(runtime.server_name()),
      instance_name_(runtime.instance_name()),
      clock_(runtime.clock),
      command_handler_(&command_handler),
      bg_runner_(runtime.bg_runner),
      replication_torture_level_(
          runtime.config != nullptr ? runtime.config->server.replication_torture_level
                                    : std::nullopt),
      streams_(command_handler.get_streams_to_replicate()) {
  if (runtime.notifier.add_replication_callback) {
    runtime.notifier.add_replication_callback([this]() { on_notifier_poke(); });
  }

  // Периодический 1-секундный опрос POSITION при репликации потока events.
  const bool replicates_events = std::any_of(
      streams_.begin(), streams_.end(), [](const std::shared_ptr<Stream>& s) {
        return s && s->name() == EventsStream::NAME;
      });
  if (replicates_events && clock_ != nullptr) {
    events_position_loop_ = clock_->looping_call(
        [this]() { on_notifier_poke(); },
        pcp::util::Duration::from_seconds(1).to_chrono());
  }
}

ReplicationStreamer::~ReplicationStreamer() { stop(); }

void ReplicationStreamer::stop() {
  if (events_position_loop_ && events_position_loop_->running()) {
    events_position_loop_->stop();
  }
  events_position_loop_.reset();
}

void ReplicationStreamer::on_notifier_poke() {
  if (!command_handler_->connected() || streams_.empty()) {
    for (const auto& stream : streams_) {
      stream->discard_updates_and_advance();
    }
    return;
  }

  if (!command_handler_->should_announce_positions()) {
    bool any_changed = false;
    for (const auto& stream : streams_) {
      if (stream->last_token() != stream->current_token(instance_name_)) {
        any_changed = true;
        break;
      }
    }
    if (!any_changed) {
      return;
    }
  }

  {
    std::lock_guard<std::mutex> lock(loop_mutex_);
    pending_updates_ = true;
    if (is_looping_) {
      resource_logger()->debug("Notifier poke loop already running");
      return;
    }
    is_looping_ = true;
  }

  auto run_fn = [this]() { run_notifier_loop(); };
  if (bg_runner_) {
    bg_runner_("replication_notifier", std::move(run_fn));
  } else {
    pcp::metrics::run_as_background_process(
        "replication_notifier", server_name_, std::move(run_fn));
  }
}

void ReplicationStreamer::run_notifier_loop() {
  struct LoopExitGuard {
    ReplicationStreamer* self;
    ~LoopExitGuard() noexcept {
      std::lock_guard<std::mutex> lock(self->loop_mutex_);
      self->pending_updates_ = false;
      self->is_looping_ = false;
    }
  } exit_guard{this};

  std::mt19937 rng{std::random_device{}()};

  while (true) {
    {
      std::lock_guard<std::mutex> lock(loop_mutex_);
      if (!pending_updates_) {
        break;
      }
      pending_updates_ = false;
    }

    std::optional<pcp::util::Measure> measure;
    if (clock_ != nullptr) {
      measure.emplace(*clock_, "repl.stream.get_updates", server_name_, true);
    }

    std::vector<std::shared_ptr<Stream>> all_streams = streams_;
    if (replication_torture_level_.has_value()) {
      std::shuffle(all_streams.begin(), all_streams.end(), rng);
    }

    if (command_handler_->should_announce_positions()) {
      command_handler_->will_announce_positions();
      for (const auto& stream : all_streams) {
        send_position_command(
            std::string(stream->name()), stream->last_token(), stream->last_token());
      }
    }

    for (const auto& stream : all_streams) {
      const Token cur_tok_before = stream->current_token(instance_name_);
      if (stream->last_token() == cur_tok_before) {
        continue;
      }

      if (replication_torture_level_.has_value() &&
          *replication_torture_level_ > 0 && clock_ != nullptr) {
        clock_->sleep(static_cast<double>(*replication_torture_level_) / 1000.0);
      }

      const Token last_token = stream->last_token();
      resource_logger()->debug("Getting stream updates for " +
                               std::string(stream->name()) + ": " +
                               std::to_string(last_token) + " -> " +
                               std::to_string(cur_tok_before));

      StreamUpdateResult res;
      try {
        res = stream->get_updates();
      } catch (const std::exception&) {
        resource_logger()->info("Failed to handle stream " +
                                std::string(stream->name()));
        throw;
      }

      if (res.limited) {
        std::lock_guard<std::mutex> lock(loop_mutex_);
        pending_updates_ = true;
      }

      if (res.updates.empty()) {
        if (stream->name() == CachesStream::NAME &&
            stream->minimal_local_current_token() <= last_token) {
          continue;
        }
        send_position_command(
            std::string(stream->name()), last_token, res.new_last_token);
        continue;
      }

      resource_logger()->info(
          "Sending update for " + std::string(stream->name()) + ": " +
          std::to_string(last_token) + " -> " +
          std::to_string(res.updates.back().first) +
          " (limited: " + (res.limited ? "true" : "false") +
          ", updates: " + std::to_string(res.updates.size()) +
          ", max token: " + std::to_string(res.new_last_token) + ")");

      stream_updates_counter()
          .labels(pcp::metrics::LabelValues{std::string(stream->name()), server_name_})
          .inc(static_cast<double>(res.updates.size()));

      const auto batched = batch_updates_for_wire(res.updates);
      for (const auto& [tok_opt, row] : batched) {
        try {
          command_handler_->stream_update(
              std::string(stream->name()), tok_opt, row);
        } catch (const std::exception&) {
          resource_logger()->exception("Failed to replicate");
        }
      }

      if (res.updates.back().first < res.new_last_token) {
        send_position_command(std::string(stream->name()),
                              res.updates.back().first,
                              res.new_last_token);
      }
    }
  }

  resource_logger()->debug("No more pending updates, breaking poke loop");
}

void ReplicationStreamer::send_position_command(const std::string& stream_name,
                                                Token prev_token,
                                                Token new_token) {
  resource_logger()->info("Sending position for " + stream_name + ": " +
                          std::to_string(prev_token) + " -> " +
                          std::to_string(new_token));
  command_handler_->send_command(std::make_shared<PositionCommand>(
      stream_name, instance_name_, prev_token, new_token));
}

// ============================================================================
// ReplicationStreamProtocolFactory (resource.py + POSIX accept/poll сервер)
// ============================================================================

ReplicationStreamProtocolFactory::ReplicationStreamProtocolFactory(
    const ReplicationRuntime& runtime,
    ReplicationCommandHandler& command_handler)
    : server_name_(runtime.server_name()),
      clock_(runtime.clock),
      command_handler_(&command_handler),
      bg_runner_(runtime.bg_runner) {
  // Гарантируем запуск ReplicationStreamer при создании серверной фабрики.
  (void)command_handler.get_or_create_replication_streamer();
}

ReplicationStreamProtocolFactory::~ReplicationStreamProtocolFactory() {
  stop();
}

std::shared_ptr<ServerReplicationStreamProtocol>
ReplicationStreamProtocolFactory::build_protocol(std::string_view peer_addr) {
  (void)peer_addr;
  return std::make_shared<ServerReplicationStreamProtocol>(
      server_name_, *clock_, command_handler_, bg_runner_);
}

int ReplicationStreamProtocolFactory::listen_tcp(const std::string& bind_host,
                                                 int port,
                                                 int backlog) {
  stop();

  ::addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_flags = AI_PASSIVE;

  const std::string port_str = std::to_string(port);
  const char* node = bind_host.empty() ? nullptr : bind_host.c_str();
  ::addrinfo* res = nullptr;
  const int rc = ::getaddrinfo(node, port_str.c_str(), &hints, &res);
  if (rc != 0 || res == nullptr) {
    throw std::runtime_error("getaddrinfo failed for replication bind '" +
                             bind_host + "': " + ::gai_strerror(rc));
  }

  int fd = -1;
  std::string last_err = "bind failed";
  for (::addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    int candidate = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (candidate < 0) {
      last_err = std::strerror(errno);
      continue;
    }
    int one = 1;
    ::setsockopt(candidate, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (::bind(candidate, ai->ai_addr, ai->ai_addrlen) == 0 &&
        ::listen(candidate, backlog) == 0) {
      fd = candidate;
      break;
    }
    last_err = std::strerror(errno);
    ::close(candidate);
  }
  ::freeaddrinfo(res);

  if (fd < 0) {
    throw std::runtime_error("Failed to listen TCP replication on " +
                             bind_host + ":" + std::to_string(port) + ": " +
                             last_err);
  }

  configure_socket_nonblocking(fd, true);
  listen_fd_ = fd;

  ::sockaddr_storage ss{};
  ::socklen_t len = sizeof(ss);
  int actual_port = port;
  if (::getsockname(fd, reinterpret_cast<::sockaddr*>(&ss), &len) == 0) {
    if (ss.ss_family == AF_INET) {
      actual_port = ntohs(reinterpret_cast<const ::sockaddr_in*>(&ss)->sin_port);
    } else if (ss.ss_family == AF_INET6) {
      actual_port =
          ntohs(reinterpret_cast<const ::sockaddr_in6*>(&ss)->sin6_port);
    }
  }
  bound_port_.store(actual_port, std::memory_order_release);
  start_io_thread();
  return actual_port;
}

void ReplicationStreamProtocolFactory::listen_unix(
    const std::string& socket_path,
    int backlog) {
  stop();

  ::unlink(socket_path.c_str());
  const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
  if (fd < 0) {
    throw std::runtime_error(
        std::string("Failed to create UNIX replication socket: ") +
        std::strerror(errno));
  }

  ::sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (socket_path.size() >= sizeof(addr.sun_path)) {
    ::close(fd);
    throw std::runtime_error("UNIX replication socket path too long: " +
                             socket_path);
  }
  std::memcpy(addr.sun_path, socket_path.c_str(), socket_path.size() + 1);

  if (::bind(fd, reinterpret_cast<const ::sockaddr*>(&addr), sizeof(addr)) !=
          0 ||
      ::listen(fd, backlog) != 0) {
    const std::string err = std::strerror(errno);
    ::close(fd);
    throw std::runtime_error("Failed to listen UNIX replication socket '" +
                             socket_path + "': " + err);
  }

  configure_socket_nonblocking(fd, false);
  listen_fd_ = fd;
  unix_socket_path_ = socket_path;
  start_io_thread();
}

void ReplicationStreamProtocolFactory::start_io_thread() {
  running_.store(true, std::memory_order_release);
  io_thread_ = std::thread([this]() { io_loop(); });
}

void ReplicationStreamProtocolFactory::stop() {
  running_.store(false, std::memory_order_release);
  if (io_thread_.joinable()) {
    io_thread_.join();
  }
  if (listen_fd_ >= 0) {
    ::close(listen_fd_);
    listen_fd_ = -1;
  }
  if (!unix_socket_path_.empty()) {
    ::unlink(unix_socket_path_.c_str());
    unix_socket_path_.clear();
  }

  std::vector<ClientSession> to_close;
  {
    std::lock_guard<std::mutex> lock(sessions_mutex_);
    to_close.swap(sessions_);
  }
  for (auto& s : to_close) {
    if (s.transport) {
      s.transport->abort_connection();
    }
    if (s.protocol) {
      s.protocol->connection_lost("ConnectionDone", "server stopped");
    }
  }
}

void ReplicationStreamProtocolFactory::io_loop() {
  char read_buf[8192];

  while (running_.load(std::memory_order_acquire)) {
    std::vector<::pollfd> pfds;
    std::vector<ClientSession> snapshot;
    {
      std::lock_guard<std::mutex> lock(sessions_mutex_);
      snapshot = sessions_;
    }

    pfds.reserve(snapshot.size() + 1);
    pfds.push_back(::pollfd{listen_fd_, POLLIN, 0});
    for (const auto& s : snapshot) {
      const int cfd = s.transport ? s.transport->fileno() : -1;
      short ev = POLLIN;
      if (s.transport && s.transport->has_pending_writes()) {
        ev |= POLLOUT;
      }
      pfds.push_back(::pollfd{cfd, ev, 0});
    }

    const int ready =
        ::poll(pfds.data(), static_cast<::nfds_t>(pfds.size()), 50);
    if (ready < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }

    // Принимаем новые входящие подключения.
    if ((pfds[0].revents & POLLIN) != 0) {
      while (true) {
        ::sockaddr_storage peer{};
        ::socklen_t peer_len = sizeof(peer);
        const int cfd = ::accept(
            listen_fd_, reinterpret_cast<::sockaddr*>(&peer), &peer_len);
        if (cfd < 0) {
          if (errno == EINTR) {
            continue;
          }
          break;
        }
        configure_socket_nonblocking(cfd, unix_socket_path_.empty());
        auto transport = std::make_shared<PosixTcpTransport>(cfd);
        auto proto = build_protocol(transport->peer_address());
        proto->set_transport(transport);
        {
          std::lock_guard<std::mutex> lock(sessions_mutex_);
          sessions_.push_back(ClientSession{transport, proto});
        }
        proto->connection_made();
      }
    }

    // Обслуживаем чтение/запись активных соединений.
    std::vector<std::size_t> closed_indices;
    for (std::size_t i = 0; i < snapshot.size(); ++i) {
      const ::pollfd& pfd = pfds[i + 1];
      auto& sess = snapshot[i];
      if (!sess.transport || sess.transport->fileno() < 0) {
        closed_indices.push_back(i);
        continue;
      }

      if ((pfd.revents & POLLOUT) != 0 || sess.transport->has_pending_writes()) {
        (void)sess.transport->flush_write_buffer();
      }

      if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
        bool conn_ended = false;
        std::string reason_type = "ConnectionDone";
        std::string reason_detail;
        while (true) {
          const ssize_t n =
              sess.transport->read_some(read_buf, sizeof(read_buf), &reason_detail);
          if (n > 0) {
            sess.protocol->data_received(
                std::string_view(read_buf, static_cast<std::size_t>(n)));
            if (sess.transport->is_closing() || sess.transport->fileno() < 0) {
              conn_ended = true;
              break;
            }
          } else if (n == 0) {
            conn_ended = true;
            break;
          } else if (n == -1) {
            break;
          } else {
            reason_type = "ConnectionLost";
            conn_ended = true;
            break;
          }
        }
        if (conn_ended) {
          sess.transport->abort_connection();
          sess.protocol->connection_lost(reason_type, reason_detail);
          closed_indices.push_back(i);
        }
      }
    }

    if (!closed_indices.empty()) {
      std::lock_guard<std::mutex> lock(sessions_mutex_);
      for (const std::size_t idx : closed_indices) {
        const auto* dead_proto = snapshot[idx].protocol.get();
        sessions_.erase(
            std::remove_if(sessions_.begin(),
                           sessions_.end(),
                           [dead_proto](const ClientSession& s) {
                             return s.protocol.get() == dead_proto;
                           }),
            sessions_.end());
      }
    }
  }
}

// ============================================================================
// ReplicationClientHandler (прямой TCP/UNIX клиент репликации)
// ============================================================================

ReplicationClientHandler::ReplicationClientHandler(
    std::string client_name,
    std::string server_name,
    pcp::util::Clock& clock,
    IReplicationCommandReceiver& command_handler,
    BackgroundProcessRunner bg_runner,
    double max_reconnect_delay_sec)
    : client_name_(std::move(client_name)),
      server_name_(std::move(server_name)),
      clock_(&clock),
      command_handler_(&command_handler),
      bg_runner_(std::move(bg_runner)),
      max_reconnect_delay_sec_(max_reconnect_delay_sec) {}

ReplicationClientHandler::~ReplicationClientHandler() { stop(); }

void ReplicationClientHandler::connect_tcp(const std::string& host,
                                           int port,
                                           bool reconnect) {
  stop();
  host_ = host;
  port_ = port;
  unix_path_.reset();
  reconnect_.store(reconnect, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  io_thread_ = std::thread([this]() { run_client_loop(); });
}

void ReplicationClientHandler::connect_unix(const std::string& path,
                                            bool reconnect) {
  stop();
  host_.clear();
  port_ = 0;
  unix_path_ = path;
  reconnect_.store(reconnect, std::memory_order_release);
  running_.store(true, std::memory_order_release);
  io_thread_ = std::thread([this]() { run_client_loop(); });
}

void ReplicationClientHandler::stop() {
  reconnect_.store(false, std::memory_order_release);
  running_.store(false, std::memory_order_release);
  wake_cv_.notify_all();
  {
    std::lock_guard<std::mutex> lock(proto_mutex_);
    if (transport_) {
      transport_->abort_connection();
    }
  }
  if (io_thread_.joinable()) {
    io_thread_.join();
  }
}

std::shared_ptr<ClientReplicationStreamProtocol>
ReplicationClientHandler::protocol() const {
  std::lock_guard<std::mutex> lock(proto_mutex_);
  return protocol_;
}

int ReplicationClientHandler::open_client_socket(std::string* peer_out) const {
  if (unix_path_.has_value() && !unix_path_->empty()) {
    const int fd = ::socket(AF_UNIX, SOCK_STREAM, 0);
    if (fd < 0) {
      return -1;
    }
    configure_socket_nonblocking(fd, false);
    ::sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (unix_path_->size() >= sizeof(addr.sun_path)) {
      ::close(fd);
      return -1;
    }
    std::memcpy(addr.sun_path, unix_path_->c_str(), unix_path_->size() + 1);
    const int rc =
        ::connect(fd, reinterpret_cast<const ::sockaddr*>(&addr), sizeof(addr));
    if (rc != 0 && (errno != EINPROGRESS ||
                    wait_for_nonblocking_connect(fd, 10000) != 0)) {
      ::close(fd);
      return -1;
    }
    if (peer_out != nullptr) {
      *peer_out = "unix:" + *unix_path_;
    }
    return fd;
  }

  ::addrinfo hints{};
  hints.ai_family = AF_UNSPEC;
  hints.ai_socktype = SOCK_STREAM;
  ::addrinfo* res = nullptr;
  const std::string port_str = std::to_string(port_);
  if (::getaddrinfo(host_.c_str(), port_str.c_str(), &hints, &res) != 0 ||
      res == nullptr) {
    return -1;
  }

  int sock_fd = -1;
  for (::addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
    int candidate = ::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
    if (candidate < 0) {
      continue;
    }
    configure_socket_nonblocking(candidate, true);
    const int rc = ::connect(candidate, ai->ai_addr, ai->ai_addrlen);
    if (rc == 0 ||
        (errno == EINPROGRESS &&
         wait_for_nonblocking_connect(candidate, 10000) == 0)) {
      sock_fd = candidate;
      break;
    }
    ::close(candidate);
  }
  ::freeaddrinfo(res);

  if (sock_fd >= 0 && peer_out != nullptr) {
    *peer_out = host_ + ":" + std::to_string(port_);
  }
  return sock_fd;
}

void ReplicationClientHandler::run_client_loop() {
  double delay_sec = 1.0;
  char read_buf[8192];

  while (running_.load(std::memory_order_acquire)) {
    std::string peer_addr;
    const int fd = open_client_socket(&peer_addr);
    if (fd >= 0) {
      delay_sec = 1.0;
      auto transport = std::make_shared<PosixTcpTransport>(fd, peer_addr);
      auto proto = std::make_shared<ClientReplicationStreamProtocol>(
          client_name_, server_name_, *clock_, command_handler_, bg_runner_);
      proto->set_transport(transport);
      {
        std::lock_guard<std::mutex> lock(proto_mutex_);
        transport_ = transport;
        protocol_ = proto;
      }

      connected_.store(true, std::memory_order_release);
      proto->connection_made();

      std::string reason_type = "ConnectionDone";
      std::string reason_detail;
      while (running_.load(std::memory_order_acquire) &&
             transport->fileno() >= 0) {
        if (transport->has_pending_writes()) {
          (void)transport->flush_write_buffer();
        }
        ::pollfd pfd{};
        pfd.fd = transport->fileno();
        pfd.events = static_cast<short>(
            POLLIN | (transport->has_pending_writes() ? POLLOUT : 0));
        const int rc = ::poll(&pfd, 1, 50);
        if (rc < 0) {
          if (errno == EINTR) {
            continue;
          }
          reason_type = "ConnectionLost";
          reason_detail = std::strerror(errno);
          break;
        }
        if (rc == 0) {
          continue;
        }
        if ((pfd.revents & POLLOUT) != 0) {
          (void)transport->flush_write_buffer();
        }
        if ((pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0) {
          bool ended = false;
          while (true) {
            const ssize_t n =
                transport->read_some(read_buf, sizeof(read_buf), &reason_detail);
            if (n > 0) {
              proto->data_received(
                  std::string_view(read_buf, static_cast<std::size_t>(n)));
              if (transport->is_closing() || transport->fileno() < 0) {
                ended = true;
                break;
              }
            } else if (n == 0) {
              ended = true;
              break;
            } else if (n == -1) {
              break;
            } else {
              reason_type = "ConnectionLost";
              ended = true;
              break;
            }
          }
          if (ended) {
            break;
          }
        }
      }

      connected_.store(false, std::memory_order_release);
      transport->abort_connection();
      proto->connection_lost(reason_type, reason_detail);
      {
        std::lock_guard<std::mutex> lock(proto_mutex_);
        transport_.reset();
        protocol_.reset();
      }
    }

    if (!running_.load(std::memory_order_acquire) ||
        !reconnect_.load(std::memory_order_acquire)) {
      break;
    }

    std::unique_lock<std::mutex> wlock(wake_mutex_);
    wake_cv_.wait_for(
        wlock,
        std::chrono::milliseconds(static_cast<std::int64_t>(delay_sec * 1000.0)),
        [this]() { return !running_.load(std::memory_order_acquire); });
    delay_sec = std::min(max_reconnect_delay_sec_, delay_sec * 2.0);
  }
}

}  // namespace pcp::replication::tcp
