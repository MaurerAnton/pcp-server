#include "pcp/handlers/ephemeral.hpp"

#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <algorithm>
#include <chrono>
#include <random>
#include <stdexcept>

namespace pcp::handlers {

namespace {

pcp::logging::LoggerPtr typing_logger() {
  return pcp::logging::get_logger("synapse.handlers.typing");
}

pcp::logging::LoggerPtr receipts_logger() {
  return pcp::logging::get_logger("synapse.handlers.receipts");
}

pcp::logging::LoggerPtr read_marker_logger() {
  return pcp::logging::get_logger("synapse.handlers.read_marker");
}

// Преобразует pcp::types::Requester в pcp::api::AuthRequester для BaseAuth.
[[nodiscard]] pcp::api::AuthRequester to_auth_requester(
    const pcp::types::Requester& requester) {
  std::unordered_set<std::string> scopes(requester.scope.begin(),
                                         requester.scope.end());
  return pcp::api::create_auth_requester(
      requester.user_id, requester.access_token_id, requester.is_guest,
      std::move(scopes), requester.shadow_banned, requester.device_id,
      requester.app_service_id,
      requester.authenticated_entity.empty()
          ? std::optional<std::string>{std::nullopt}
          : std::optional<std::string>{requester.authenticated_entity});
}

// Преобразует обобщённую ReplicationRow в TypingStreamRow.
[[nodiscard]] std::optional<pcp::replication::tcp::TypingStreamRow>
decode_typing_replication_row(const pcp::storage::ReplicationRow& row) {
  pcp::replication::tcp::TypingStreamRow out;

  if (row.data.is_object() && row.data.contains("room_id")) {
    out.room_id = row.data.value("room_id", std::string{});
    if (row.data.contains("user_ids") && row.data["user_ids"].is_array()) {
      for (const auto& uid : row.data["user_ids"]) {
        if (uid.is_string()) {
          out.user_ids.push_back(uid.get<std::string>());
        }
      }
    }
    if (!out.room_id.empty()) {
      return out;
    }
  }

  if (row.data.is_array() && row.data.size() >= 2 && row.data[0].is_string() &&
      row.data[1].is_array()) {
    out.room_id = row.data[0].get<std::string>();
    for (const auto& uid : row.data[1]) {
      if (uid.is_string()) {
        out.user_ids.push_back(uid.get<std::string>());
      }
    }
    if (!out.room_id.empty()) {
      return out;
    }
  }

  if (!row.values.empty()) {
    if (const auto* room_id = std::get_if<std::string>(&row.values[0]);
        room_id != nullptr && !room_id->empty()) {
      out.room_id = *room_id;
      if (row.values.size() >= 2) {
        if (const auto* users_json = std::get_if<std::string>(&row.values[1])) {
          try {
            auto parsed = pcp::Json::parse(*users_json);
            if (parsed.is_array()) {
              for (const auto& uid : parsed) {
                if (uid.is_string()) {
                  out.user_ids.push_back(uid.get<std::string>());
                }
              }
            }
          } catch (...) {
          }
        }
      }
      return out;
    }
  }

  return std::nullopt;
}

// Проверяет, входит ли instance_name в список инстансов-писателей.
[[nodiscard]] bool is_instance_in_list(const std::vector<std::string>& writers,
                                       std::string_view instance_name) {
  return std::find(writers.begin(), writers.end(), instance_name) !=
         writers.end();
}

}  // namespace

// ============================================================================
// Метрики Prometheus подсистемы typing
// ============================================================================

pcp::metrics::Counter& typing_notified_rooms_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_typing_notified_rooms",
      "Number of room typing notifications dispatched",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& typing_federation_edus_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_typing_federation_edus",
      "Number of outgoing typing EDUs queued for federation",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// ============================================================================
// FollowerTypingHandler (перевод FollowerTypingHandler из typing.py)
// ============================================================================

FollowerTypingHandler::FollowerTypingHandler(TypingHandlerDependencies deps)
    : config_([&deps]() -> const pcp::config::HomeServerConfig& {
        if (deps.config == nullptr) {
          throw std::invalid_argument(
              "FollowerTypingHandler requires non-null HomeServerConfig");
        }
        return *deps.config;
      }()),
      clock_([&deps]() -> pcp::util::Clock& {
        if (deps.clock == nullptr) {
          throw std::invalid_argument(
              "FollowerTypingHandler requires non-null Clock");
        }
        return *deps.clock;
      }()),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      notifier_(std::move(deps.notifier)),
      federation_sender_(std::move(deps.federation_sender)),
      federation_registry_(std::move(deps.federation_registry)),
      auth_(std::move(deps.auth)),
      distributor_(std::move(deps.distributor)),
      is_host_in_room_fn_(std::move(deps.is_host_in_room_fn)),
      server_name_(config_.server.server_name),
      instance_name_(deps.instance_name.empty() ? config_.worker.instance_name
                                                : std::move(deps.instance_name)),
      send_federation_(config_.worker.send_federation),
      start_background_tasks_(deps.start_background_tasks),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  // На ведомом воркере перенаправляем входящие EDU m.typing на писателя typing.
  if (federation_registry_ &&
      !is_instance_in_list(config_.worker.writers.typing, instance_name_) &&
      !config_.worker.writers.typing.empty()) {
    federation_registry_->register_instances_for_edu(
        std::string(pcp::api::EduTypes::TYPING), config_.worker.writers.typing);
  }

  if (start_background_tasks_) {
    auto alive = alive_;
    timeout_loop_ = clock_.looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          pcp::metrics::run_as_background_process(
              "typing.handle_timeouts", server_name_,
              [this]() { handle_timeouts(); });
        },
        std::chrono::milliseconds(TYPING_HANDLE_TIMEOUTS_INTERVAL_MS));
  }
}

FollowerTypingHandler::~FollowerTypingHandler() { shutdown(); }

void FollowerTypingHandler::shutdown() {
  if (!alive_->exchange(false, std::memory_order_acq_rel)) {
    return;
  }
  if (timeout_loop_) {
    timeout_loop_->stop();
    timeout_loop_.reset();
  }
}

void FollowerTypingHandler::reset() {
  std::lock_guard<std::mutex> lock(mutex_);
  latest_room_serial_ = 0;
  room_serials_.clear();
  room_typing_.clear();
  member_expiry_time_.clear();
  federation_ping_time_.clear();
  member_expiry_timer_.clear();
  room_forget_time_.clear();
  room_forget_timer_.clear();
}

bool FollowerTypingHandler::is_typing(const std::string& room_id,
                                      const std::string& user_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = room_typing_.find(room_id);
  if (it == room_typing_.end()) {
    return false;
  }
  return it->second.contains(user_id);
}

std::set<std::string> FollowerTypingHandler::get_typing_users(
    const std::string& room_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = room_typing_.find(room_id);
  if (it == room_typing_.end()) {
    return {};
  }
  return it->second;
}

std::int64_t FollowerTypingHandler::get_current_token() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return latest_room_serial_;
}

std::int64_t FollowerTypingHandler::latest_room_serial() const {
  return get_current_token();
}

pcp::streams::TypingSnapshot FollowerTypingHandler::snapshot() const {
  std::lock_guard<std::mutex> lock(mutex_);
  pcp::streams::TypingSnapshot snap;
  snap.latest_room_serial = latest_room_serial_;
  snap.room_serials = room_serials_;
  snap.room_typing = room_typing_;
  return snap;
}

bool FollowerTypingHandler::is_mine(
    const pcp::types::UserID& user) const noexcept {
  return user.domain == server_name_;
}

bool FollowerTypingHandler::is_mine_id(
    std::string_view user_id) const noexcept {
  try {
    return pcp::types::get_domain_from_id(user_id) == server_name_;
  } catch (...) {
    return false;
  }
}

bool FollowerTypingHandler::check_host_in_room(const std::string& room_id,
                                               const std::string& host) const {
  if (is_host_in_room_fn_) {
    return is_host_in_room_fn_(room_id, host);
  }
  if (storage_controllers_ && storage_controllers_->state) {
    auto hosts =
        storage_controllers_->state
            ->get_current_hosts_in_room_or_partial_state_approximation(room_id);
    return hosts.contains(host);
  }
  if (store_ && store_->roommember) {
    auto hosts = store_->roommember->get_current_hosts_in_room(room_id);
    return hosts.contains(host);
  }
  return false;
}

void FollowerTypingHandler::push_remote(const RoomMember& member, bool typing) {
  if (!send_federation_ || !federation_sender_ || !store_) {
    return;
  }

  std::set<std::string> hosts;
  if (storage_controllers_ && storage_controllers_->state) {
    hosts = storage_controllers_->state->get_current_hosts_in_room(
        member.room_id);
  } else if (store_->roommember) {
    hosts = store_->roommember->get_current_hosts_in_room(member.room_id);
  }

  std::vector<std::string> remote_hosts;
  remote_hosts.reserve(hosts.size());
  for (const auto& host : hosts) {
    if (host != server_name_) {
      remote_hosts.push_back(host);
    }
  }
  if (remote_hosts.empty()) {
    return;
  }

  // Отфильтровываем недоступные серверы в backoff через retry limiter
  // (точное соответствие filter_destinations_by_retry_limiter в typing.py).
  if (store_->transactions) {
    remote_hosts = pcp::util::filter_destinations_by_retry_limiter(
        remote_hosts, clock_, *store_->transactions);
  }
  if (remote_hosts.empty()) {
    return;
  }

  pcp::Json content = {
      {"room_id", member.room_id},
      {"user_id", member.user_id},
      {"typing", typing},
  };
  const pcp::federation::EduKey edu_key{member.room_id, member.user_id};

  for (const auto& destination : remote_hosts) {
    federation_sender_->build_and_send_edu(
        destination, std::string(pcp::api::EduTypes::TYPING), content, edu_key);
  }

  typing_federation_edus_counter()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc(static_cast<double>(remote_hosts.size()));
}

void FollowerTypingHandler::send_changes_in_typing_to_remotes(
    const std::string& room_id,
    const std::set<std::string>& old_users,
    const std::set<std::string>& new_users) {
  if (!send_federation_) {
    return;
  }

  const std::int64_t now_ms = clock_.time_msec();
  std::vector<std::pair<RoomMember, bool>> outgoing;

  // Пользователи, начавшие печатать (локальные).
  for (const auto& uid : new_users) {
    if (!old_users.contains(uid) && is_mine_id(uid)) {
      RoomMember member{room_id, uid};
      {
        std::lock_guard<std::mutex> lock(mutex_);
        const std::int64_t next_ping = now_ms + FEDERATION_PING_INTERVAL;
        federation_ping_time_[member] = next_ping;
        member_expiry_timer_.insert(now_ms, member, next_ping);
      }
      outgoing.emplace_back(std::move(member), true);
    }
  }

  // Пользователи, переставшие печатать (локальные).
  for (const auto& uid : old_users) {
    if (!new_users.contains(uid) && is_mine_id(uid)) {
      RoomMember member{room_id, uid};
      {
        std::lock_guard<std::mutex> lock(mutex_);
        federation_ping_time_.erase(member);
      }
      outgoing.emplace_back(std::move(member), false);
    }
  }

  for (const auto& [member, typing] : outgoing) {
    push_remote(member, typing);
  }
}

void FollowerTypingHandler::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<pcp::storage::ReplicationRow>& rows) {
  (void)instance_name;
  if (stream_name != "typing" || rows.empty()) {
    return;
  }

  std::vector<pcp::replication::tcp::TypingStreamRow> parsed;
  parsed.reserve(rows.size());
  for (const auto& row : rows) {
    auto decoded = decode_typing_replication_row(row);
    if (decoded.has_value()) {
      parsed.push_back(std::move(*decoded));
    }
  }
  if (!parsed.empty()) {
    process_typing_replication_rows(token, parsed);
  }
}

void FollowerTypingHandler::process_typing_replication_rows(
    std::int64_t token,
    const std::vector<pcp::replication::tcp::TypingStreamRow>& rows) {
  if (rows.empty()) {
    return;
  }

  const std::int64_t now_ms = clock_.time_msec();
  std::vector<std::string> affected_rooms;
  affected_rooms.reserve(rows.size());

  // Сохраняем старый и новый наборы пользователей по комнатам для федерации.
  std::vector<std::tuple<std::string, std::set<std::string>, std::set<std::string>>>
      diffs;
  diffs.reserve(rows.size());

  {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& row : rows) {
      std::set<std::string> new_users(row.user_ids.begin(), row.user_ids.end());
      std::set<std::string> old_users;
      auto prev_it = room_typing_.find(row.room_id);
      if (prev_it != room_typing_.end()) {
        old_users = prev_it->second;
      }

      if (new_users.empty()) {
        room_typing_[row.room_id].clear();
        const std::int64_t forget_at = now_ms + FORGET_TIMEOUT;
        room_forget_time_[row.room_id] = forget_at;
        room_forget_timer_.insert(now_ms, row.room_id, forget_at);
      } else {
        room_typing_[row.room_id] = new_users;
        room_forget_time_.erase(row.room_id);
      }

      room_serials_[row.room_id] = token;
      latest_room_serial_ = std::max(latest_room_serial_, token);
      affected_rooms.push_back(row.room_id);
      diffs.emplace_back(row.room_id, std::move(old_users),
                         std::move(new_users));
    }
  }

  if (send_federation_) {
    for (const auto& [room_id, old_users, new_users] : diffs) {
      send_changes_in_typing_to_remotes(room_id, old_users, new_users);
    }
  }

  if (notifier_ && !affected_rooms.empty()) {
    typing_notified_rooms_counter()
        .labels(pcp::metrics::LabelValues{server_name_})
        .inc(static_cast<double>(affected_rooms.size()));
    notifier_->on_new_event(pcp::types::StreamKeyType::TYPING, token,
                            std::vector<std::string>{}, affected_rooms);
  }
}

void FollowerTypingHandler::handle_timeouts() {
  const std::int64_t now_ms = clock_.time_msec();

  std::vector<RoomMember> due_members;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    due_members = member_expiry_timer_.fetch(now_ms);
  }

  for (const auto& member : due_members) {
    handle_timeout_for_member(member, now_ms);
  }

  prune_old_typing(now_ms);
}

void FollowerTypingHandler::handle_timeout_for_member(const RoomMember& member,
                                                      std::int64_t now_ms) {
  if (!send_federation_ || !is_mine_id(member.user_id)) {
    return;
  }

  bool should_ping = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto ping_it = federation_ping_time_.find(member);
    if (ping_it == federation_ping_time_.end() || ping_it->second > now_ms) {
      return;
    }

    auto room_it = room_typing_.find(member.room_id);
    if (room_it != room_typing_.end() &&
        room_it->second.contains(member.user_id)) {
      const std::int64_t next_ping = now_ms + FEDERATION_PING_INTERVAL;
      ping_it->second = next_ping;
      member_expiry_timer_.insert(now_ms, member, next_ping);
      should_ping = true;
    } else {
      federation_ping_time_.erase(ping_it);
    }
  }

  if (should_ping) {
    push_remote(member, true);
  }
}

void FollowerTypingHandler::prune_old_typing(std::int64_t now_ms) {
  std::lock_guard<std::mutex> lock(mutex_);
  auto due_rooms = room_forget_timer_.fetch(now_ms);
  for (const auto& room_id : due_rooms) {
    auto forget_it = room_forget_time_.find(room_id);
    if (forget_it == room_forget_time_.end() || forget_it->second > now_ms) {
      continue;
    }
    room_forget_time_.erase(forget_it);

    auto typing_it = room_typing_.find(room_id);
    if (typing_it != room_typing_.end() && typing_it->second.empty()) {
      room_typing_.erase(typing_it);
      room_serials_.erase(room_id);
    }
  }
}

// ============================================================================
// TypingWriterHandler (перевод TypingWriterHandler из typing.py)
// ============================================================================

TypingWriterHandler::TypingWriterHandler(TypingHandlerDependencies deps)
    : FollowerTypingHandler(std::move(deps)),
      typing_stream_change_cache_("typing_stream_change_cache",
                                  server_name_,
                                  0) {
  // Регистрируем обработчик входящих EDU m.typing на писателе.
  if (federation_registry_) {
    auto alive = alive_;
    federation_registry_->register_edu_handler(
        std::string(pcp::api::EduTypes::TYPING),
        [this, alive](const std::string& origin, const pcp::Json& content) {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          recv_edu(origin, content);
        });
  }

  // Подписываемся на выход пользователя из комнаты для немедленного снятия typing.
  if (distributor_) {
    auto alive = alive_;
    distributor_->observe(
        "user_left_room", [this, alive](const pcp::Json& args) {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          if (!args.is_object() || !args.contains("user_id") ||
              !args.contains("room_id") || !args["user_id"].is_string() ||
              !args["room_id"].is_string()) {
            return;
          }
          try {
            const auto uid =
                pcp::types::UserID::from_string(args["user_id"].get<std::string>());
            user_left_room(uid, args["room_id"].get<std::string>());
          } catch (const std::exception& e) {
            typing_logger()->warning(
                std::string("Failed handling user_left_room for typing: ") +
                e.what());
          }
        });
  }
}

TypingWriterHandler::~TypingWriterHandler() = default;

void TypingWriterHandler::reset() {
  FollowerTypingHandler::reset();
  typing_stream_change_cache_.all_entities_changed(0);
}

void TypingWriterHandler::apply_shadow_ban_delay() {
  // В upstream Synapse теневой бан (shadow-ban) делает случайную задержку 1–10 с
  // и выбрасывает ShadowBanError (клиент получает 200 OK без фактической рассылки).
  thread_local std::mt19937_64 rng(std::random_device{}());
  std::uniform_real_distribution<double> dist(1.0, 10.0);
  clock_.sleep(dist(rng));
  throw pcp::api::ShadowBanError();
}

void TypingWriterHandler::started_typing(const pcp::types::UserID& target_user,
                                         const pcp::types::Requester& requester,
                                         const std::string& room_id,
                                         std::int64_t timeout_ms) {
  if (!is_mine(target_user)) {
    throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
  }

  if (requester.shadow_banned) {
    apply_shadow_ban_delay();
  }

  if (auth_) {
    (void)auth_->check_user_in_room(room_id, to_auth_requester(requester));
  }

  const std::int64_t now_ms = clock_.time_msec();
  const std::int64_t clamped_timeout = std::max<std::int64_t>(0, timeout_ms);
  const RoomMember member{room_id, target_user.to_string()};
  push_update(member, /*typing=*/true, now_ms + clamped_timeout);
}

void TypingWriterHandler::stopped_typing(const pcp::types::UserID& target_user,
                                         const pcp::types::Requester& requester,
                                         const std::string& room_id) {
  if (!is_mine(target_user)) {
    throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
  }

  if (requester.shadow_banned) {
    apply_shadow_ban_delay();
  }

  if (auth_) {
    (void)auth_->check_user_in_room(room_id, to_auth_requester(requester));
  }

  stopped_typing_internal(RoomMember{room_id, target_user.to_string()});
}

void TypingWriterHandler::user_left_room(const pcp::types::UserID& user,
                                         const std::string& room_id) {
  if (is_mine(user)) {
    stopped_typing_internal(RoomMember{room_id, user.to_string()});
  }
}

void TypingWriterHandler::stopped_typing_internal(const RoomMember& member) {
  // Проверяем, действительно ли пользователь печатает, чтобы не слать лишних обновлений.
  if (!is_typing(member.room_id, member.user_id)) {
    return;
  }
  push_update(member, /*typing=*/false, std::nullopt);
}

void TypingWriterHandler::recv_edu(const std::string& origin,
                                   const pcp::Json& content) {
  if (!content.is_object()) {
    return;
  }
  if (!content.contains("room_id") || !content["room_id"].is_string() ||
      !content.contains("user_id") || !content["user_id"].is_string() ||
      !content.contains("typing") || !content["typing"].is_boolean()) {
    return;
  }

  const std::string room_id = content["room_id"].get<std::string>();
  const std::string user_id = content["user_id"].get<std::string>();
  const bool typing = content["typing"].get<bool>();

  // Проверяем, что отправитель origin действительно присутствует в комнате.
  if (!check_host_in_room(room_id, origin)) {
    typing_logger()->info(
        "Ignoring typing EDU for room " + room_id + " from " + origin +
        " which is not in the room");
    return;
  }

  // Проверяем, что user_id принадлежит серверу origin и соответствует формату MXID.
  if (!pcp::types::is_compliant_user_id(user_id)) {
    typing_logger()->info(
        "Ignoring typing EDU with non-compliant user_id " + user_id +
        " from " + origin);
    return;
  }

  std::string domain;
  try {
    domain = pcp::types::get_domain_from_id(user_id);
  } catch (...) {
    return;
  }
  if (domain != origin) {
    typing_logger()->info(
        "Got typing update from " + origin + " with bad user_id: " + user_id);
    return;
  }

  const std::int64_t now_ms = clock_.time_msec();
  const RoomMember member{room_id, user_id};
  push_update_local(
      member, typing,
      typing ? std::optional<std::int64_t>{now_ms + FEDERATION_TIMEOUT}
             : std::nullopt);
}

void TypingWriterHandler::handle_timeout_for_member(const RoomMember& member,
                                                    std::int64_t now_ms) {
  bool expired = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto exp_it = member_expiry_time_.find(member);
    if (exp_it != member_expiry_time_.end() && exp_it->second <= now_ms) {
      member_expiry_time_.erase(exp_it);
      expired = true;
    }
  }

  if (expired) {
    if (is_mine_id(member.user_id)) {
      push_update(member, /*typing=*/false, std::nullopt);
    } else {
      push_update_local(member, /*typing=*/false, std::nullopt);
    }
    return;
  }

  // Если локальный пользователь ещё печатает, проверяем необходимость федеративного пинга.
  FollowerTypingHandler::handle_timeout_for_member(member, now_ms);
}

void TypingWriterHandler::push_update(const RoomMember& member,
                                      bool typing,
                                      std::optional<std::int64_t> expiry_ms) {
  push_update_local(member, typing, expiry_ms);

  if (send_federation_ && is_mine_id(member.user_id)) {
    const std::int64_t now_ms = clock_.time_msec();
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (typing) {
        const std::int64_t next_ping = now_ms + FEDERATION_PING_INTERVAL;
        federation_ping_time_[member] = next_ping;
        member_expiry_timer_.insert(now_ms, member, next_ping);
      } else {
        federation_ping_time_.erase(member);
      }
    }
    push_remote(member, typing);
  }
}

void TypingWriterHandler::push_update_local(
    const RoomMember& member,
    bool typing,
    std::optional<std::int64_t> expiry_ms) {
  const std::int64_t now_ms = clock_.time_msec();
  bool changed = false;
  std::int64_t new_serial = 0;

  {
    std::lock_guard<std::mutex> lock(mutex_);
    auto& room_users = room_typing_[member.room_id];

    if (typing) {
      if (expiry_ms.has_value()) {
        member_expiry_time_[member] = *expiry_ms;
        member_expiry_timer_.insert(now_ms, member, *expiry_ms);
      }
      room_forget_time_.erase(member.room_id);
      auto [it, inserted] = room_users.insert(member.user_id);
      (void)it;
      changed = inserted;
    } else {
      member_expiry_time_.erase(member);
      changed = (room_users.erase(member.user_id) > 0);
      if (room_users.empty()) {
        const std::int64_t forget_at = now_ms + FORGET_TIMEOUT;
        room_forget_time_[member.room_id] = forget_at;
        room_forget_timer_.insert(now_ms, member.room_id, forget_at);
      }
    }

    if (changed) {
      latest_room_serial_ += 1;
      new_serial = latest_room_serial_;
      room_serials_[member.room_id] = new_serial;
      typing_stream_change_cache_.entity_has_changed(member.room_id, new_serial);
    }
  }

  if (changed && notifier_) {
    typing_notified_rooms_counter().labels(pcp::metrics::LabelValues{server_name_}).inc();
    notifier_->on_new_event(pcp::types::StreamKeyType::TYPING, new_serial,
                            std::vector<std::string>{},
                            std::vector<std::string>{member.room_id});
    notifier_->on_new_replication_data();
  }
}

TypingUpdatesBatch TypingWriterHandler::get_all_typing_updates(
    std::string_view instance_name,
    std::int64_t from_key,
    std::int64_t to_key,
    std::int64_t limit) const {
  (void)instance_name;
  TypingUpdatesBatch batch;

  std::lock_guard<std::mutex> lock(mutex_);
  const std::int64_t effective_to = std::min(to_key, latest_room_serial_);
  batch.upper_bound = effective_to;
  if (from_key >= effective_to) {
    return batch;
  }

  // Пытаемся получить изменившиеся комнаты за O(k) через StreamChangeCache.
  auto cache_res =
      typing_stream_change_cache_.get_all_entities_changed(from_key);

  std::vector<std::pair<std::int64_t, std::string>> serial_rooms;
  if (cache_res.hit()) {
    for (const auto& room_id : cache_res.entities()) {
      auto ser_it = room_serials_.find(room_id);
      if (ser_it != room_serials_.end() && ser_it->second > from_key &&
          ser_it->second <= effective_to) {
        serial_rooms.emplace_back(ser_it->second, room_id);
      }
    }
  } else {
    for (const auto& [room_id, serial] : room_serials_) {
      if (serial > from_key && serial <= effective_to) {
        serial_rooms.emplace_back(serial, room_id);
      }
    }
  }

  std::sort(serial_rooms.begin(), serial_rooms.end(),
            [](const auto& a, const auto& b) { return a.first < b.first; });

  for (const auto& [serial, room_id] : serial_rooms) {
    if (limit > 0 && static_cast<std::int64_t>(batch.updates.size()) >= limit) {
      batch.limited = true;
      batch.upper_bound = batch.updates.back().first;
      break;
    }

    pcp::replication::tcp::TypingStreamRow row;
    row.room_id = room_id;
    auto typing_it = room_typing_.find(room_id);
    if (typing_it != room_typing_.end()) {
      row.user_ids.assign(typing_it->second.begin(), typing_it->second.end());
    }
    batch.updates.emplace_back(serial, std::move(row));
  }

  return batch;
}

void TypingWriterHandler::process_typing_replication_rows(
    std::int64_t token,
    const std::vector<pcp::replication::tcp::TypingStreamRow>& rows) {
  (void)token;
  (void)rows;
  throw std::logic_error(
      "Cannot process typing replication rows on typing writer");
}

std::shared_ptr<TypingNotificationEventSource> make_typing_event_source(
    std::shared_ptr<pcp::storage::main::DataStore> store,
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<FollowerTypingHandler> typing_handler) {
  return std::make_shared<TypingNotificationEventSource>(
      std::move(store), config.server.server_name, std::move(typing_handler));
}

// ============================================================================
// Часть 2: ReceiptsHandler (перевод synapse/handlers/receipts.py)
// ============================================================================

ReceiptsHandler::ReceiptsHandler(ReceiptsHandlerDependencies deps)
    : clock_([&deps]() -> pcp::util::Clock& {
        if (deps.config == nullptr) {
          throw std::invalid_argument(
              "ReceiptsHandler requires non-null HomeServerConfig");
        }
        if (deps.clock == nullptr) {
          throw std::invalid_argument(
              "ReceiptsHandler requires non-null Clock");
        }
        return *deps.clock;
      }()),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      notifier_(std::move(deps.notifier)),
      federation_sender_(std::move(deps.federation_sender)),
      pusher_pool_(std::move(deps.pusher_pool)),
      is_host_in_room_fn_(std::move(deps.is_host_in_room_fn)),
      get_event_fn_(std::move(deps.get_event_fn)),
      server_name_(deps.config->server.server_name),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  const std::string instance_name = deps.instance_name.empty()
                                        ? deps.config->worker.instance_name
                                        : deps.instance_name;
  if (deps.federation_registry) {
    const auto& writers = deps.config->worker.writers.receipts;
    if (is_instance_in_list(writers, instance_name)) {
      auto alive = alive_;
      deps.federation_registry->register_edu_handler(
          std::string(pcp::api::EduTypes::RECEIPT),
          [this, alive](const std::string& origin, const pcp::Json& content) {
            if (!alive->load(std::memory_order_acquire)) {
              return;
            }
            received_remote_receipt(origin, content);
          });
    } else if (!writers.empty()) {
      deps.federation_registry->register_instances_for_edu(
          std::string(pcp::api::EduTypes::RECEIPT), writers);
    }
  }
}

ReceiptsHandler::~ReceiptsHandler() { shutdown(); }

void ReceiptsHandler::shutdown() {
  alive_->store(false, std::memory_order_release);
}

bool ReceiptsHandler::is_mine_id(std::string_view user_id) const noexcept {
  try {
    return pcp::types::get_domain_from_id(user_id) == server_name_;
  } catch (...) {
    return false;
  }
}

bool ReceiptsHandler::check_host_in_room(const std::string& room_id,
                                         const std::string& host) const {
  if (is_host_in_room_fn_) {
    return is_host_in_room_fn_(room_id, host);
  }
  if (storage_controllers_ && storage_controllers_->state) {
    auto hosts =
        storage_controllers_->state
            ->get_current_hosts_in_room_or_partial_state_approximation(room_id);
    return hosts.contains(host);
  }
  if (store_ && store_->roommember) {
    auto hosts = store_->roommember->get_current_hosts_in_room(room_id);
    return hosts.contains(host);
  }
  return false;
}

bool ReceiptsHandler::is_valid_receipt_type(
    std::string_view receipt_type) const noexcept {
  return receipt_type == pcp::api::ReceiptTypes::READ ||
         receipt_type == pcp::api::ReceiptTypes::READ_PRIVATE;
}

bool ReceiptsHandler::read_receipt_should_be_shared(
    std::string_view receipt_type,
    const std::string& room_id,
    const std::set<std::string>& announcement_room_ids) {
  return pcp::streams::ReceiptEventSource::read_receipt_should_be_shared(
      receipt_type, room_id, announcement_room_ids);
}

void ReceiptsHandler::received_remote_receipt(const std::string& origin,
                                              const pcp::Json& content) {
  if (!content.is_object()) {
    return;
  }

  std::vector<pcp::types::ReadReceipt> receipts;

  for (const auto& [room_id, room_values] : content.items()) {
    if (!room_values.is_object()) {
      continue;
    }

    // Проверяем, что наш сервер знает о комнате и origin является её участником
    // (с учётом partial-state аппроксимации, как в upstream receipts.py).
    if (!check_host_in_room(room_id, origin)) {
      receipts_logger()->info(
          "Ignoring receipt for room " + room_id + " from " + origin +
          " which is not in the room");
      continue;
    }

    for (const auto& [receipt_type, receipt_type_values] : room_values.items()) {
      // По федерации принимаются только публичные квитанции m.read;
      // приватные квитанции m.read.private никогда не должны приходить извне.
      if (receipt_type != pcp::api::ReceiptTypes::READ) {
        receipts_logger()->info(
            "Ignoring remote receipt of unsupported type '" + receipt_type +
            "' from " + origin);
        continue;
      }

      if (!receipt_type_values.is_object() ||
          !receipt_type_values.contains("data") ||
          !receipt_type_values["data"].is_object()) {
        continue;
      }

      const auto& users_map = receipt_type_values["data"];
      for (const auto& [user_id, user_values] : users_map.items()) {
        if (!user_values.is_object()) {
          continue;
        }

        // Проверяем валидность MXID и соответствие домену origin.
        if (!pcp::types::is_compliant_user_id(user_id)) {
          receipts_logger()->info(
              "Ignoring receipt with non-compliant user_id " + user_id +
              " from " + origin);
          continue;
        }
        std::string domain;
        try {
          domain = pcp::types::get_domain_from_id(user_id);
        } catch (...) {
          continue;
        }
        if (domain != origin) {
          receipts_logger()->info(
              "Received receipt for " + user_id + " from " + origin +
              ", ignoring");
          continue;
        }

        if (!user_values.contains("event_ids") ||
            !user_values["event_ids"].is_array()) {
          continue;
        }

        std::vector<std::string> event_ids;
        bool valid_event_ids = true;
        for (const auto& eid : user_values["event_ids"]) {
          if (!eid.is_string()) {
            valid_event_ids = false;
            break;
          }
          event_ids.push_back(eid.get<std::string>());
        }
        if (!valid_event_ids || event_ids.empty()) {
          continue;
        }

        pcp::Json data = pcp::Json::object();
        if (user_values.contains("data")) {
          if (!user_values["data"].is_object()) {
            continue;
          }
          data = user_values["data"];
        }

        std::optional<std::string> thread_id;
        if (data.contains("thread_id") && !data["thread_id"].is_null()) {
          if (!data["thread_id"].is_string()) {
            receipts_logger()->info(
                "Ignoring remote receipt with non-string thread_id from " +
                origin);
            continue;
          }
          thread_id = data["thread_id"].get<std::string>();
        }

        pcp::types::ReadReceipt receipt;
        receipt.room_id = room_id;
        receipt.receipt_type = receipt_type;
        receipt.user_id = user_id;
        receipt.event_ids = std::move(event_ids);
        receipt.thread_id = std::move(thread_id);
        receipt.data = std::move(data);
        receipts.push_back(std::move(receipt));
      }
    }
  }

  if (!receipts.empty()) {
    (void)handle_new_receipts(receipts);
  }
}

bool ReceiptsHandler::handle_new_receipts(
    const std::vector<pcp::types::ReadReceipt>& receipts) {
  if (receipts.empty() || !store_ || !store_->receipts) {
    return false;
  }

  std::set<std::string> announcement_rooms;
  if (store_->announcements) {
    announcement_rooms =
        store_->announcements->get_server_announcement_room_ids();
  }

  std::optional<pcp::types::PersistedPosition> max_pos;
  std::set<std::string> rooms_to_notify;
  std::set<std::string> users_to_notify;
  std::set<std::string> local_users_affected;

  for (const auto& receipt : receipts) {
    auto pos = store_->receipts->insert_receipt(
        receipt.room_id, receipt.receipt_type, receipt.user_id,
        receipt.event_ids, receipt.thread_id, receipt.data);
    if (!pos.has_value()) {
      continue;
    }

    if (!max_pos.has_value() || pos->stream > max_pos->stream) {
      max_pos = *pos;
    }

    // Публичные квитанции в обычных комнатах будят всех участников комнаты;
    // приватные квитанции и квитанции в комнатах объявлений будят только самого пользователя.
    if (read_receipt_should_be_shared(receipt.receipt_type, receipt.room_id,
                                      announcement_rooms)) {
      rooms_to_notify.insert(receipt.room_id);
    } else {
      users_to_notify.insert(receipt.user_id);
    }

    if (is_mine_id(receipt.user_id)) {
      local_users_affected.insert(receipt.user_id);
    }
  }

  if (!max_pos.has_value()) {
    return false;
  }

  if (notifier_) {
    const auto stream_token = store_->receipts->get_max_receipt_stream_id();
    std::vector<std::string> users_vec(users_to_notify.begin(),
                                       users_to_notify.end());
    std::vector<std::string> rooms_vec(rooms_to_notify.begin(),
                                       rooms_to_notify.end());
    notifier_->on_new_event(pcp::types::StreamKeyType::RECEIPT, stream_token,
                            users_vec, rooms_vec);
  }

  if (pusher_pool_ && !local_users_affected.empty()) {
    pcp::types::StrCollection affected(local_users_affected.begin(),
                                       local_users_affected.end());
    pusher_pool_->on_new_receipts(affected);
  }

  return true;
}

void ReceiptsHandler::received_client_receipt(
    const std::string& room_id,
    const std::string& receipt_type,
    const pcp::types::UserID& user_id,
    const std::string& event_id,
    const std::optional<std::string>& thread_id) {
  if (!is_valid_receipt_type(receipt_type)) {
    throw pcp::api::SynapseError(
        400, "Unknown receipt type: " + receipt_type,
        pcp::api::Codes::INVALID_PARAM);
  }

  if (thread_id.has_value()) {
    // По спецификации MSC3771 thread_id должен быть "main" или event_id ('$...').
    if (*thread_id != "main" &&
        (thread_id->empty() || (*thread_id)[0] != '$')) {
      throw pcp::api::SynapseError(
          400, "Invalid thread_id in receipt", pcp::api::Codes::INVALID_PARAM);
    }
  }

  // Проверяем существование и видимость целевого события в комнате.
  pcp::events::EventPtr event;
  if (get_event_fn_) {
    event = get_event_fn_(user_id, room_id, event_id);
  } else if (store_ && store_->events_worker) {
    event = store_->events_worker->get_event(
        event_id, pcp::storage::main::EventRedactBehaviour::redact, false,
        false, /*allow_none=*/true, room_id);
  }
  if (!event) {
    receipts_logger()->info(
        "Ignoring receipt for unknown or invisible event " + event_id +
        " in room " + room_id + " by " + user_id.to_string());
    return;
  }

  pcp::Json data = {{"ts", clock_.time_msec()}};
  if (thread_id.has_value()) {
    data["thread_id"] = *thread_id;
  }

  pcp::types::ReadReceipt receipt;
  receipt.room_id = room_id;
  receipt.receipt_type = receipt_type;
  receipt.user_id = user_id.to_string();
  receipt.event_ids = {event_id};
  receipt.thread_id = thread_id;
  receipt.data = std::move(data);

  const bool is_new = handle_new_receipts({receipt});
  if (!is_new) {
    return;
  }

  // Приватные квитанции (m.read.private) и квитанции в комнатах объявлений
  // никогда не отправляются по федерации.
  if (federation_sender_ && receipt_type != pcp::api::ReceiptTypes::READ_PRIVATE) {
    std::set<std::string> announcement_rooms;
    if (store_ && store_->announcements) {
      announcement_rooms =
          store_->announcements->get_server_announcement_room_ids();
    }
    if (read_receipt_should_be_shared(receipt_type, room_id,
                                      announcement_rooms)) {
      federation_sender_->send_read_receipt(receipt);
    }
  }
}

std::shared_ptr<ReceiptEventSource> make_receipt_event_source(
    std::shared_ptr<pcp::storage::main::DataStore> store) {
  return std::make_shared<ReceiptEventSource>(std::move(store));
}

// ============================================================================
// Часть 3: ReadMarkerHandler (перевод synapse/handlers/read_marker.py)
// ============================================================================

ReadMarkerHandler::ReadMarkerHandler(
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<pcp::replication::http::AccountDataHandlerInterface>
        account_data_handler)
    : store_(std::move(store)),
      account_data_handler_(std::move(account_data_handler)),
      read_marker_linearizer_("read_marker") {}

void ReadMarkerHandler::received_client_read_marker(
    const std::string& room_id,
    const std::string& user_id,
    const std::string& event_id,
    bool allow_backward) {
  if (!store_ || !store_->account_data || !account_data_handler_) {
    return;
  }

  auto guard = read_marker_linearizer_.queue({user_id, room_id});

  const std::string fully_read_type(pcp::api::ReceiptTypes::FULLY_READ);
  auto existing_content =
      store_->account_data->get_account_data_for_room_and_type(
          user_id, room_id, fully_read_type);

  std::optional<std::string> existing_event_id;
  if (existing_content.has_value() && existing_content->is_object() &&
      existing_content->contains("event_id") &&
      (*existing_content)["event_id"].is_string()) {
    existing_event_id = (*existing_content)["event_id"].get<std::string>();
  }

  bool should_update = true;

  if (existing_event_id.has_value()) {
    if (*existing_event_id == event_id) {
      should_update = false;
    } else if (!allow_backward && store_->events_worker) {
      // Сравниваем (topological_ordering, stream_ordering) нового и старого событий.
      const auto new_ordering =
          store_->events_worker->get_event_ordering(event_id, room_id);
      try {
        const auto existing_ordering = store_->events_worker->get_event_ordering(
            *existing_event_id, room_id);
        if (new_ordering <= existing_ordering) {
          should_update = false;
        }
      } catch (const pcp::api::SynapseError&) {
        // Предыдущее событие маркера могло быть удалено (purged) — разрешаем обновление.
        read_marker_logger()->debug(
            "Previous read marker event " + *existing_event_id +
            " not found in room " + room_id + "; allowing update to " +
            event_id);
      }
    }
  }

  if (should_update) {
    const pcp::Json content = {{"event_id", event_id}};
    (void)account_data_handler_->add_account_data_to_room(
        user_id, room_id, fully_read_type, content);
  }
}

}  // namespace pcp::handlers
