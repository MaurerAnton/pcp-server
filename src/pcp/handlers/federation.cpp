// Реализация основного обработчика федерации Matrix FederationHandler.
// Полный перевод synapse/handlers/federation.py (2701 строка)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/federation.hpp"

#include "pcp/crypto/event_signing.hpp"
#include "pcp/event_auth.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/federation/federation_base.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/handlers/federation_event.hpp"
#include "pcp/http/client.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/visibility.hpp"

#include <algorithm>
#include <chrono>
#include <limits>
#include <random>
#include <sstream>
#include <stdexcept>
#include <thread>
#include <unordered_set>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> logger() {
  return pcp::logging::get_logger("synapse.handlers.federation");
}

// Максимальная длина отдельных строковых полей в stripped state событиях (MSC4311).
constexpr std::size_t kMaxStrippedStateFieldLen = 255;

// Максимальное число элементов stripped state в одном invite/knock (защита от DoS).
constexpr std::size_t kMaxStrippedStateEvents = 100;

// Задержка (мс) между неудачными попытками фоновой досинхронизации partial-state комнаты.
constexpr std::int64_t kPartialStateResyncInitialBackoffMs = 5LL * 1000LL;
constexpr std::int64_t kPartialStateResyncMaxBackoffMs = 5LL * 60LL * 1000LL;

// Адаптер DataStore + StorageControllers -> pcp::VisibilityStorage для
// pcp::filter_events_for_server (соответствует адаптеру в notifier.cpp).
class DataStoreVisibilityStorage final : public pcp::VisibilityStorage {
 public:
  DataStoreVisibilityStorage(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          storage_controllers,
      const pcp::util::Clock& clock,
      bool msc4354_enabled)
      : store_(std::move(store)),
        storage_controllers_(std::move(storage_controllers)),
        clock_(&clock),
        msc4354_enabled_(msc4354_enabled) {}

  [[nodiscard]] const pcp::util::Clock& clock() const override {
    return *clock_;
  }

  [[nodiscard]] bool msc4354_enabled() const noexcept override {
    return msc4354_enabled_;
  }

  [[nodiscard]] pcp::AdminClientConfig get_admin_client_config_for_user(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      return store_->account_data->get_admin_client_config_for_user(
          std::string(user_id));
    }
    return {};
  }

  [[nodiscard]] bool is_server_admin(std::string_view user_id) const override {
    if (store_ && store_->registration) {
      const auto info =
          store_->registration->get_user_by_id(std::string(user_id));
      return info.has_value() && info->is_admin;
    }
    return false;
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_users(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      const auto set_val =
          store_->account_data->ignored_users(std::string(user_id));
      return {set_val.begin(), set_val.end()};
    }
    return {};
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_by(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      const auto set_val =
          store_->account_data->ignored_by(std::string(user_id));
      return {set_val.begin(), set_val.end()};
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids) const override {
    std::unordered_map<std::string, bool> out;
    if (store_ && store_->user_erasure && !user_ids.empty()) {
      const auto map_val = store_->user_erasure->are_users_erased(user_ids);
      out.reserve(map_val.size());
      for (const auto& [uid, erased] : map_val) {
        out.emplace(uid, erased);
      }
    }
    return out;
  }

  [[nodiscard]] pcp::types::RetentionPolicy get_retention_policy_for_room(
      std::string_view room_id) const override {
    if (store_ && store_->room) {
      return store_->room->get_retention_policy_for_room(std::string(room_id));
    }
    return {};
  }

  [[nodiscard]] bool is_partial_state_room(
      std::string_view room_id) const override {
    if (store_ && store_->room) {
      return store_->room->is_partial_state_room(std::string(room_id));
    }
    return false;
  }

  [[nodiscard]] std::unordered_set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      std::string_view room_id) const override {
    if (storage_controllers_ && storage_controllers_->state) {
      const auto hosts =
          storage_controllers_->state
              ->get_current_hosts_in_room_or_partial_state_approximation(
                  std::string(room_id));
      return {hosts.begin(), hosts.end()};
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  get_events(const std::vector<std::string>& event_ids,
             bool get_prev_content = false) const override {
    if (store_ && store_->events_worker && !event_ids.empty()) {
      return store_->events_worker->get_events(
          event_ids,
          pcp::events::EventRedactBehaviour::redact,
          get_prev_content,
          /*allow_rejected=*/false);
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<
      std::string,
      pcp::types::StateMap<pcp::events::EventPtr>>
  get_state_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (storage_controllers_ && storage_controllers_->state &&
        !event_ids.empty()) {
      return storage_controllers_->state->get_state_for_events(
          event_ids, state_filter);
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<
      std::string,
      pcp::types::StateMap<std::string>>
  get_state_ids_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (storage_controllers_ && storage_controllers_->state &&
        !event_ids.empty()) {
      return storage_controllers_->state->get_state_ids_for_events(
          event_ids, state_filter, /*await_full_state=*/false);
    }
    return {};
  }

  [[nodiscard]] std::optional<pcp::ServerAclEvaluator> get_server_acl_for_room(
      std::string_view room_id) const override {
    if (storage_controllers_ && storage_controllers_->state) {
      const auto acl_event =
          storage_controllers_->state->get_current_state_event(
              std::string(room_id),
              std::string(pcp::api::EventTypes::ServerACL),
              "");
      if (acl_event) {
        return pcp::server_acl_evaluator_from_event(*acl_event);
      }
    }
    return std::nullopt;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  const pcp::util::Clock* clock_ = nullptr;
  bool msc4354_enabled_ = false;
};

// Возвращает список версий комнат, поддерживаемых данным сервером, в виде
// QueryParams {{"ver", {...}}} для /make_join и /make_knock.
pcp::http::QueryParams supported_room_versions_query_params() {
  const auto keys = pcp::api::known_room_versions().keys();
  std::vector<std::string> ver_strings;
  ver_strings.reserve(keys.size());
  for (std::string_view k : keys) {
    ver_strings.emplace_back(k);
  }
  return pcp::http::QueryParams{{"ver", std::move(ver_strings)}};
}

// Ставит указанный сервер origin в начало списка кандидатов без дубликатов.
std::vector<std::string> prepend_host_unique(
    const std::string& first_host,
    const std::vector<std::string>& other_hosts) {
  std::vector<std::string> out;
  std::unordered_set<std::string> seen;
  out.reserve(other_hosts.size() + 1);
  if (!first_host.empty() && seen.insert(first_host).second) {
    out.push_back(first_host);
  }
  for (const auto& h : other_hosts) {
    if (!h.empty() && seen.insert(h).second) {
      out.push_back(h);
    }
  }
  return out;
}

// Простая RAII-обёртка, гарантирующая снятие и обработку room_queue при выходе из do_invite_join.
class ScopedRoomQueueCleanup {
 public:
  ScopedRoomQueueCleanup(
      std::shared_ptr<FederationEventHandler> fed_event_handler,
      std::string room_id)
      : handler_(std::move(fed_event_handler)), room_id_(std::move(room_id)) {}

  ~ScopedRoomQueueCleanup() noexcept {
    if (active_ && handler_) {
      try {
        (void)handler_->pop_room_queue(room_id_);
      } catch (...) {
      }
    }
  }

  ScopedRoomQueueCleanup(const ScopedRoomQueueCleanup&) = delete;
  ScopedRoomQueueCleanup& operator=(const ScopedRoomQueueCleanup&) = delete;

  std::vector<QueuedPdu> release_and_pop() {
    active_ = false;
    if (!handler_) {
      return {};
    }
    return handler_->pop_room_queue(room_id_);
  }

 private:
  std::shared_ptr<FederationEventHandler> handler_;
  std::string room_id_;
  bool active_ = true;
};

}  // namespace

// ============================================================================
// Глобальные метрики Prometheus и prioritise_destinations_for_partial_state_resync
// ============================================================================

pcp::metrics::Counter& backfill_events_counter() {
  static pcp::metrics::Counter counter(
      "synapse_federation_backfill_events",
      "Number of historical events fetched via federation backfill",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& partial_state_resync_events_counter() {
  static pcp::metrics::Counter counter(
      "synapse_federation_partial_state_resync_events",
      "Number of partial-state events un-partial-stated during resync",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Gauge& partial_state_resync_rooms_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_federation_partial_state_resync_rooms",
      "Number of rooms currently undergoing partial-state resync",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

std::vector<std::string> prioritise_destinations_for_partial_state_resync(
    const std::set<std::string>& servers_in_room,
    const std::optional<std::string>& joined_via,
    const std::string& our_server_name) {
  std::vector<std::string> result;
  std::vector<std::string> others;
  others.reserve(servers_in_room.size());

  const bool has_valid_joined_via =
      joined_via.has_value() && !joined_via->empty() &&
      *joined_via != our_server_name;

  if (has_valid_joined_via) {
    result.push_back(*joined_via);
  }

  for (const auto& srv : servers_in_room) {
    if (srv.empty() || srv == our_server_name) {
      continue;
    }
    if (has_valid_joined_via && srv == *joined_via) {
      continue;
    }
    others.push_back(srv);
  }

  // Перемешиваем остальные серверы, чтобы не нагружать один и тот же сервер
  // (соответствует random.shuffle в _prioritise_destinations_for_partial_state_resync).
  if (others.size() > 1) {
    thread_local std::mt19937_64 rng{std::random_device{}()};
    std::shuffle(others.begin(), others.end(), rng);
  }

  result.insert(result.end(), others.begin(), others.end());
  return result;
}

// ============================================================================
// Конструктор, деструктор и базовые вспомогательные методы FederationHandler
// ============================================================================

FederationHandler::FederationHandler(Dependencies deps)
    : deps_(std::move(deps)),
      server_name_(deps_.server_name),
      instance_name_(deps_.instance_name),
      backfill_linearizer_("fed_backfill", deps_.clock),
      is_partial_state_room_linearizer_("fed_partial_state_room", deps_.clock) {
  if (deps_.clock != nullptr) {
    clock_ = deps_.clock;
  } else {
    owned_clock_ = std::make_unique<pcp::util::SystemClock>();
    clock_ = owned_clock_.get();
  }

  if (deps_.config != nullptr) {
    if (server_name_.empty() || server_name_ == "localhost") {
      if (!deps_.config->server.server_name.empty()) {
        server_name_ = deps_.config->server.server_name;
      }
    }
    if (instance_name_.empty()) {
      instance_name_ = deps_.config->worker.instance_name;
    }
  }

  if (deps_.replication_runtime.has_value()) {
    clean_room_client_ =
        pcp::replication::http::ReplicationCleanRoomRestServlet::make_client(
            *deps_.replication_runtime);
    store_room_on_outlier_client_ =
        pcp::replication::http::
            ReplicationStoreRoomOnOutlierMembershipRestServlet::make_client(
                *deps_.replication_runtime);
  }

  // На главном процессе (или при run_background_tasks) возобновляем незавершённую
  // досинхронизацию комнат с частичным состоянием (faster joins / MSC3706).
  const bool should_resume =
      deps_.resume_partial_state_sync_on_startup &&
      (deps_.config == nullptr || deps_.config->worker.is_main_process());
  if (should_resume && deps_.store && deps_.store->room &&
      deps_.federation_event_handler) {
    spawn_background_task(
        "resume_partial_state_room_sync",
        [this]() { _resume_partial_state_room_sync(); });
  }
}

FederationHandler::~FederationHandler() {
  shutdown();
}

void FederationHandler::shutdown() {
  alive_->store(false, std::memory_order_release);

  std::vector<std::future<void>> pending;
  {
    std::lock_guard<std::mutex> lock(bg_tasks_mutex_);
    pending.swap(bg_tasks_);
  }
  for (auto& fut : pending) {
    if (fut.valid()) {
      try {
        fut.get();
      } catch (...) {
      }
    }
  }
}

bool FederationHandler::is_mine_id(std::string_view entity_id) const noexcept {
  if (deps_.is_mine_id) {
    return deps_.is_mine_id(entity_id);
  }
  const auto colon = entity_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return is_mine_server_name(entity_id.substr(colon + 1));
}

bool FederationHandler::is_mine_server_name(
    std::string_view host) const noexcept {
  if (deps_.is_mine_server_name) {
    return deps_.is_mine_server_name(host);
  }
  return host == server_name_;
}

pcp::crypto::SigningKey FederationHandler::resolve_signing_key() const {
  if (!deps_.signing_key.version.empty()) {
    return deps_.signing_key;
  }
  if (deps_.config != nullptr && !deps_.config->key.signing_key.empty()) {
    return pcp::crypto::SigningKey::from_config(
        deps_.config->key.signing_key.front());
  }
  throw std::runtime_error(
      "FederationHandler: no Ed25519 signing key configured");
}

std::shared_ptr<void> FederationHandler::acquire_rw_lock(
    std::string_view lock_name, const std::string& lock_key, bool write) {
  if (deps_.worker_locks) {
    return deps_.worker_locks->acquire_read_write_lock(
        std::string(lock_name), lock_key, write);
  }
  const std::string composite_key = std::string(lock_name) + ":" + lock_key;
  if (write) {
    auto guard = std::make_shared<pcp::util::ReadWriteLock::WriteGuard>(
        local_rw_lock_.write(composite_key));
    return std::static_pointer_cast<void>(std::move(guard));
  }
  auto guard = std::make_shared<pcp::util::ReadWriteLock::ReadGuard>(
      local_rw_lock_.read(composite_key));
  return std::static_pointer_cast<void>(std::move(guard));
}

void FederationHandler::spawn_background_task(
    std::string desc, std::function<void()> task) {
  if (!alive_->load(std::memory_order_acquire)) {
    return;
  }
  auto alive_flag = alive_;
  auto fut = pcp::metrics::run_as_background_process_async(
      std::move(desc),
      server_name_,
      [alive_flag = std::move(alive_flag), fn = std::move(task)]() mutable {
        if (!alive_flag->load(std::memory_order_acquire)) {
          return;
        }
        fn();
      });

  std::lock_guard<std::mutex> lock(bg_tasks_mutex_);
  std::erase_if(bg_tasks_, [](const std::future<void>& f) {
    return !f.valid() ||
           f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
  });
  bg_tasks_.push_back(std::move(fut));
}

void FederationHandler::check_server_acl_for_room(
    const std::string& room_id, const std::string& origin) const {
  if (deps_.event_auth_handler) {
    deps_.event_auth_handler->check_host_in_room_acl(room_id, origin);
    return;
  }
  if (deps_.storage_controllers && deps_.storage_controllers->state) {
    const auto acl =
        deps_.storage_controllers->state->get_server_acl_for_room(room_id);
    if (acl.has_value()) {
      const auto [host_no_port, port_opt] = pcp::util::parse_server_name(origin);
      (void)port_opt;
      if (!acl->server_matches_acl_event(host_no_port)) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN, "Server is banned from room");
      }
    }
  }
}

void FederationHandler::clean_room_for_join(const std::string& room_id) {
  bool handle_locally = true;
  std::string target_writer = instance_name_;
  if (deps_.config != nullptr) {
    target_writer =
        deps_.config->worker.events_shard_config.get_instance(room_id);
    handle_locally = (target_writer == instance_name_);
  }

  if (!handle_locally) {
    if (!clean_room_client_) {
      throw std::runtime_error(
          "FederationHandler: cannot proxy clean_room_for_join to writer '" +
          target_writer + "' without replication client");
    }
    (void)clean_room_client_(room_id, target_writer);
    return;
  }

  if (deps_.store && deps_.store->federation) {
    deps_.store->federation->clean_room_for_join(room_id);
  }
}

void FederationHandler::store_room_on_outlier_membership(
    const std::string& room_id, const pcp::api::RoomVersion& room_version) {
  bool handle_locally = true;
  std::string target_writer = instance_name_;
  if (deps_.config != nullptr) {
    target_writer =
        deps_.config->worker.events_shard_config.get_instance(room_id);
    handle_locally = (target_writer == instance_name_);
  }

  if (!handle_locally && store_room_on_outlier_client_) {
    (void)store_room_on_outlier_client_(room_id, room_version, target_writer);
    return;
  }

  if (deps_.store && deps_.store->room) {
    deps_.store->room->maybe_store_room_on_outlier_membership(
        room_id, room_version);
  }
}

std::vector<pcp::events::EventPtr>
FederationHandler::filter_events_for_remote_server(
    const std::string& origin,
    const std::vector<pcp::events::EventPtr>& events,
    bool redact,
    bool filter_out_erased_senders,
    bool filter_out_remote_partial_state_events,
    bool filter_by_server_acl) const {
  if (events.empty()) {
    return {};
  }
  const bool msc4354_enabled =
      deps_.config != nullptr && deps_.config->experimental.msc4354_enabled;
  DataStoreVisibilityStorage vis_storage(
      deps_.store, deps_.storage_controllers, *clock_, msc4354_enabled);
  return pcp::filter_events_for_server(
      vis_storage,
      *clock_,
      origin,
      server_name_,
      events,
      redact,
      filter_out_erased_senders,
      filter_out_remote_partial_state_events,
      filter_by_server_acl);
}

// ============================================================================
// Backfill: backfill, maybe_backfill, _maybe_backfill_inner, on_backfill_request
// ============================================================================

std::vector<pcp::events::EventPtr> FederationHandler::backfill(
    const std::string& dest,
    const std::string& room_id,
    std::int64_t limit,
    const std::vector<std::string>& extremities) {
  auto span = pcp::logging::start_active_span("federation.backfill");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("dest", dest);
  pcp::logging::set_tag("limit", limit);

  if (!deps_.federation_client || !deps_.federation_event_handler) {
    return {};
  }
  if (is_mine_server_name(dest) || extremities.empty() || limit <= 0) {
    return {};
  }

  const auto pdus_opt =
      deps_.federation_client->backfill(dest, room_id, limit, extremities);
  if (!pdus_opt.has_value() || pdus_opt->empty()) {
    return {};
  }

  auto persisted =
      deps_.federation_event_handler->backfill_events(dest, room_id, *pdus_opt);
  if (!persisted.empty()) {
    backfill_events_counter()
        .labels(pcp::metrics::LabelValues{server_name_})
        .inc(static_cast<double>(persisted.size()));
  }
  return persisted;
}

bool FederationHandler::maybe_backfill(
    const std::string& room_id,
    std::int64_t current_depth,
    std::int64_t limit) {
  auto span = pcp::logging::start_active_span("maybe_backfill");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("current_depth", current_depth);
  pcp::logging::set_tag("limit", limit);

  // Сериализуем backfill по комнате и защищаем его от конкурентного purge_history.
  auto room_guard = backfill_linearizer_.queue(room_id);
  auto purge_lock = acquire_rw_lock(PURGE_PAGINATION_LOCK_NAME, room_id, false);
  return _maybe_backfill_inner(room_id, current_depth, limit);
}

bool FederationHandler::_maybe_backfill_inner(
    const std::string& room_id,
    std::int64_t current_depth,
    std::int64_t limit) {
  if (!deps_.store || !deps_.store->room || !deps_.store->federation ||
      !deps_.federation_client || !deps_.federation_event_handler) {
    return false;
  }

  // В комнатах с частичным состоянием backfill отключён до завершения resync
  // (события до join могут опираться на ещё не синхронизированное состояние).
  if (deps_.store->room->is_partial_state_room(room_id)) {
    logger()->debug(
        "Not backfilling partial-state room " + room_id);
    return false;
  }

  const std::int64_t fetch_limit =
      std::max<std::int64_t>(limit, NUMBER_OF_EVENTS_TO_BACKFILL);

  // Запрашиваем точки обратного обхода (backward extremities) около current_depth.
  const auto backfill_points =
      deps_.store->federation->get_backfill_points_in_room(
          room_id, current_depth, fetch_limit);
  if (backfill_points.empty()) {
    return false;
  }

  // Отбираем backward extremities, не находящиеся в backoff.
  std::vector<std::string> candidate_ids;
  candidate_ids.reserve(backfill_points.size());
  for (const auto& [eid, depth] : backfill_points) {
    (void)depth;
    candidate_ids.push_back(eid);
  }

  const auto backoff_map =
      deps_.store->federation->get_event_ids_to_not_pull_from_backoff(
          room_id, candidate_ids);

  std::vector<BackfillPoint> usable_points;
  usable_points.reserve(backfill_points.size());
  for (const auto& [eid, depth] : backfill_points) {
    if (backoff_map.contains(eid)) {
      continue;
    }
    // Если точка находится значительно выше current_depth, она не поможет
    // закрыть разрыв в запрошенной глубине.
    if (depth > current_depth && usable_points.size() >= MAX_VISIBLE_EXTREMITIES_FOR_BACKFILL) {
      continue;
    }
    usable_points.push_back(
        BackfillPoint{BackfillPointType::BACKWARD_EXTREMITY, eid, depth});
    if (usable_points.size() >= MAX_VISIBLE_EXTREMITIES_FOR_BACKFILL) {
      break;
    }
  }

  if (usable_points.empty()) {
    return false;
  }

  std::vector<std::string> extremities;
  extremities.reserve(usable_points.size());
  for (const auto& pt : usable_points) {
    extremities.push_back(pt.event_id);
  }

  // Формируем список удалённых серверов комнаты для опроса /backfill.
  std::vector<std::string> likely_domains;
  if (deps_.storage_controllers && deps_.storage_controllers->state) {
    likely_domains =
        deps_.storage_controllers->state->get_current_hosts_in_room_ordered(
            room_id);
  } else if (deps_.store->roommember) {
    likely_domains =
        deps_.store->roommember->get_current_hosts_in_room_ordered(room_id);
  }

  // Дополнительно добавляем домены отправителей самих backward extremities.
  if (deps_.store->events_worker) {
    const auto ext_events = deps_.store->events_worker->get_events(
        extremities,
        pcp::events::EventRedactBehaviour::as_is,
        /*get_prev_content=*/false,
        /*allow_rejected=*/true);
    std::unordered_set<std::string> known_hosts(
        likely_domains.begin(), likely_domains.end());
    for (const auto& [eid, ev] : ext_events) {
      (void)eid;
      if (!ev) {
        continue;
      }
      const std::string dom = pcp::types::get_domain_from_id(ev->sender());
      if (!dom.empty() && known_hosts.insert(dom).second) {
        likely_domains.push_back(dom);
      }
    }
  }

  std::size_t denied_domains_count = 0;

  for (const auto& dom : likely_domains) {
    if (dom.empty() || is_mine_server_name(dom)) {
      continue;
    }

    try {
      const auto persisted = backfill(dom, room_id, fetch_limit, extremities);
      if (!persisted.empty()) {
        return true;
      }
    } catch (const pcp::api::HttpResponseException& e) {
      if (e.code == pcp::api::HttpStatus::FORBIDDEN ||
          e.code == pcp::api::HttpStatus::NOT_FOUND) {
        ++denied_domains_count;
        logger()->info(
            "Backfill from " + dom + " for " + room_id + " denied with HTTP " +
            std::to_string(e.code) + " (" + std::to_string(denied_domains_count) +
            "/" + std::to_string(MAX_DENIED_BACKFILL_DOMAINS) + ")");
        if (denied_domains_count >= MAX_DENIED_BACKFILL_DOMAINS) {
          logger()->info(
              "Stopping backfill attempts for " + room_id + " after " +
              std::to_string(denied_domains_count) + " denied responses");
          break;
        }
      } else {
        logger()->warning(
            "Backfill from " + dom + " for " + room_id + " failed with HTTP " +
            std::to_string(e.code) + ": " + e.msg);
      }
    } catch (const pcp::util::NotRetryingDestination& e) {
      logger()->debug(
          "Skipping backfill server " + dom + " in backoff: " +
          std::string(e.what()));
    } catch (const pcp::api::RequestSendFailed& e) {
      logger()->info(
          "Backfill request to " + dom + " for " + room_id +
          " failed to send: " + std::string(e.what()));
    } catch (const pcp::api::SynapseError& e) {
      logger()->warning(
          "Backfill from " + dom + " for " + room_id +
          " failed with SynapseError: " + e.msg);
    } catch (const std::exception& e) {
      logger()->warning(
          "Unexpected error during backfill from " + dom + " for " + room_id +
          ": " + std::string(e.what()));
    }
  }

  return false;
}

std::vector<pcp::events::EventPtr> FederationHandler::on_backfill_request(
    const std::string& origin,
    const std::string& room_id,
    const std::vector<std::string>& versions,
    std::int64_t limit) {
  auto span = pcp::logging::start_active_span("on_backfill_request");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("origin", origin);
  pcp::logging::set_tag("limit", limit);

  if (!deps_.store || !deps_.store->federation) {
    return {};
  }

  if (deps_.event_auth_handler) {
    deps_.event_auth_handler->assert_host_in_room(
        room_id, origin, /*allow_partial_state=*/true);
  }
  check_server_acl_for_room(room_id, origin);

  const std::int64_t clamped_limit =
      std::clamp<std::int64_t>(limit, 0, NUMBER_OF_EVENTS_TO_BACKFILL);
  if (clamped_limit == 0 || versions.empty()) {
    return {};
  }

  const auto events = deps_.store->federation->get_backfill_events(
      room_id, versions, clamped_limit);

  return filter_events_for_remote_server(
      origin,
      events,
      /*redact=*/true,
      /*filter_out_erased_senders=*/true,
      /*filter_out_remote_partial_state_events=*/true,
      /*filter_by_server_acl=*/false);
}

// ============================================================================
// Состояние, PDU, auth chain и missing events
// ============================================================================

std::vector<std::string> FederationHandler::get_state_ids_for_pdu(
    const std::string& room_id, const std::string& event_id) {
  auto span = pcp::logging::start_active_span("get_state_ids_for_pdu");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);

  if (!deps_.storage_controllers || !deps_.storage_controllers->state) {
    return {};
  }

  // Проверяем, что событие существует и относится к запрошенной комнате.
  if (deps_.store && deps_.store->events_worker) {
    const auto ev = deps_.store->events_worker->get_event(
        event_id,
        pcp::events::EventRedactBehaviour::as_is,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        /*allow_none=*/true,
        room_id);
    if (!ev) {
      throw pcp::api::NotFoundError("Event not found");
    }
  }

  const auto state_ids_map =
      deps_.storage_controllers->state->get_state_ids_for_event(
          event_id, std::nullopt, /*await_full_state=*/true);

  std::vector<std::string> ids;
  ids.reserve(state_ids_map.size());
  for (const auto& [state_key, state_event_id] : state_ids_map) {
    (void)state_key;
    ids.push_back(state_event_id);
  }
  return ids;
}

std::pair<std::vector<std::string>, std::vector<std::string>>
FederationHandler::get_state_ids_for_room(
    const std::string& room_id, const std::string& event_id) {
  auto span = pcp::logging::start_active_span("get_state_ids_for_room");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);

  const std::vector<std::string> state_ids =
      get_state_ids_for_pdu(room_id, event_id);

  std::vector<std::string> auth_ids;
  if (deps_.store && deps_.store->federation && !state_ids.empty()) {
    const auto auth_set = deps_.store->federation->get_auth_chain_ids(
        room_id, state_ids, /*include_given=*/false);
    auth_ids.assign(auth_set.begin(), auth_set.end());
  }

  return {state_ids, auth_ids};
}

std::pair<std::vector<pcp::events::EventPtr>,
          std::vector<pcp::events::EventPtr>>
FederationHandler::get_state_for_room(
    const std::string& room_id, const std::string& event_id) {
  auto span = pcp::logging::start_active_span("get_state_for_room");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);

  const auto [state_ids, auth_ids] = get_state_ids_for_room(room_id, event_id);
  if (!deps_.store || !deps_.store->events_worker) {
    return {};
  }

  auto state_events = deps_.store->events_worker->get_events_as_list(
      state_ids,
      pcp::events::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      room_id);
  auto auth_events = deps_.store->events_worker->get_events_as_list(
      auth_ids,
      pcp::events::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      room_id);

  return {std::move(state_events), std::move(auth_events)};
}

pcp::events::EventPtr FederationHandler::get_persisted_pdu(
    const std::string& origin, const std::string& event_id) {
  auto span = pcp::logging::start_active_span("get_persisted_pdu");
  pcp::logging::set_tag("origin", origin);
  pcp::logging::set_tag("event_id", event_id);

  if (!deps_.store || !deps_.store->events_worker) {
    return nullptr;
  }

  const auto event = deps_.store->events_worker->get_event(
      event_id,
      pcp::events::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true);
  if (!event) {
    return nullptr;
  }

  if (deps_.event_auth_handler) {
    deps_.event_auth_handler->assert_host_in_room(
        event->room_id(), origin, /*allow_partial_state=*/true);
  }
  check_server_acl_for_room(event->room_id(), origin);

  const auto filtered = filter_events_for_remote_server(
      origin,
      {event},
      /*redact=*/true,
      /*filter_out_erased_senders=*/true,
      /*filter_out_remote_partial_state_events=*/true,
      /*filter_by_server_acl=*/false);
  if (filtered.empty()) {
    return nullptr;
  }
  return filtered.front();
}

std::vector<pcp::events::EventPtr> FederationHandler::on_event_auth(
    const std::string& event_id, const std::string& room_id) {
  auto span = pcp::logging::start_active_span("on_event_auth");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);

  if (!deps_.store || !deps_.store->events_worker || !deps_.store->federation) {
    throw pcp::api::NotFoundError("Event not found");
  }

  const auto ev = deps_.store->events_worker->get_event(
      event_id,
      pcp::events::EventRedactBehaviour::as_is,
      /*get_prev_content=*/false,
      /*allow_rejected=*/true,
      /*allow_none=*/true,
      room_id);
  if (!ev) {
    throw pcp::api::NotFoundError("Event not found");
  }

  return deps_.store->federation->get_auth_chain(
      room_id, {event_id}, /*include_given=*/true);
}

std::vector<pcp::events::EventPtr> FederationHandler::on_get_missing_events(
    const std::string& origin,
    const std::string& room_id,
    const std::vector<std::string>& earliest_events,
    const std::vector<std::string>& latest_events,
    std::int64_t limit) {
  auto span = pcp::logging::start_active_span("on_get_missing_events");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("origin", origin);
  pcp::logging::set_tag("limit", limit);

  if (!deps_.store || !deps_.store->federation || !deps_.store->events_worker) {
    return {};
  }

  if (deps_.event_auth_handler) {
    deps_.event_auth_handler->assert_host_in_room(
        room_id, origin, /*allow_partial_state=*/true);
  }
  check_server_acl_for_room(room_id, origin);

  const std::int64_t clamped_limit = std::clamp<std::int64_t>(limit, 0, 20);
  if (clamped_limit == 0 || latest_events.empty()) {
    return {};
  }

  // Проверяем видимость стартовых latest_events, чтобы удалённый сервер не мог
  // вытянуть события, опираясь на скрытые от него event_id.
  const auto latest_map = deps_.store->events_worker->get_events(
      latest_events,
      pcp::events::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      room_id);

  std::vector<pcp::events::EventPtr> latest_present;
  latest_present.reserve(latest_map.size());
  for (const auto& [eid, ev] : latest_map) {
    (void)eid;
    if (ev) {
      latest_present.push_back(ev);
    }
  }

  const auto visible_latest = filter_events_for_remote_server(
      origin,
      latest_present,
      /*redact=*/false,
      /*filter_out_erased_senders=*/false,
      /*filter_out_remote_partial_state_events=*/true,
      /*filter_by_server_acl=*/false);

  std::vector<std::string> visible_latest_ids;
  visible_latest_ids.reserve(visible_latest.size());
  for (const auto& ev : visible_latest) {
    if (ev) {
      visible_latest_ids.push_back(ev->event_id());
    }
  }

  // Если удалённый сервер передал latest_events, которых у нас ещё нет (например,
  // сам входящий PDU), также допускаем их как входные точки, если у нас есть их prev_events.
  if (visible_latest_ids.empty()) {
    visible_latest_ids = latest_events;
  }

  const auto missing = deps_.store->federation->get_missing_events(
      room_id, earliest_events, visible_latest_ids, clamped_limit);

  return filter_events_for_remote_server(
      origin,
      missing,
      /*redact=*/true,
      /*filter_out_erased_senders=*/true,
      /*filter_out_remote_partial_state_events=*/true,
      /*filter_by_server_acl=*/false);
}

std::vector<pcp::events::EventPtr>
FederationHandler::on_get_missing_events_state_dag(
    const std::string& origin,
    const std::string& room_id,
    const std::vector<std::string>& earliest_events,
    const std::vector<std::string>& latest_events,
    std::int64_t limit) {
  auto span =
      pcp::logging::start_active_span("on_get_missing_events_state_dag");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("origin", origin);
  pcp::logging::set_tag("limit", limit);

  if (!deps_.store || !deps_.store->room || !deps_.store->federation ||
      !deps_.store->events_worker) {
    return {};
  }

  const pcp::api::RoomVersion room_version =
      deps_.store->room->get_room_version(room_id);
  if (!room_version.msc4242_state_dags) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Room version does not support MSC4242 State DAGs",
        pcp::api::Codes::INVALID_PARAM);
  }

  if (deps_.event_auth_handler) {
    deps_.event_auth_handler->assert_host_in_room(
        room_id, origin, /*allow_partial_state=*/true);
  }
  check_server_acl_for_room(room_id, origin);

  const std::int64_t max_limit =
      static_cast<std::int64_t>(pcp::api::StateDag::MAX_MISSING_EVENTS);
  const std::int64_t clamped_limit =
      std::clamp<std::int64_t>(limit, 0, max_limit);
  if (clamped_limit == 0 || latest_events.empty()) {
    return {};
  }

  // Первый шаг обхода MSC4242: если среди latest_events переданы не-state события
  // основной ленты, разворачиваем их в их prev_state_events (корни State DAG).
  const auto latest_map = deps_.store->events_worker->get_events(
      latest_events,
      pcp::events::EventRedactBehaviour::as_is,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      room_id);

  std::vector<std::string> state_dag_seeds;
  std::unordered_set<std::string> seed_dedup;
  for (const auto& lid : latest_events) {
    auto it = latest_map.find(lid);
    if (it != latest_map.end() && it->second) {
      const auto& ev = it->second;
      if (pcp::events::event_exists_in_state_dag(*ev)) {
        if (seed_dedup.insert(ev->event_id()).second) {
          state_dag_seeds.push_back(ev->event_id());
        }
      } else {
        const auto prev_state = ev->try_prev_state_events();
        if (prev_state.has_value()) {
          for (const auto& ps_id : *prev_state) {
            if (seed_dedup.insert(ps_id).second) {
              state_dag_seeds.push_back(ps_id);
            }
          }
        }
      }
    } else if (seed_dedup.insert(lid).second) {
      state_dag_seeds.push_back(lid);
    }
  }

  if (state_dag_seeds.empty()) {
    return {};
  }

  const auto missing = deps_.store->federation->get_missing_events_state_dag(
      room_id, earliest_events, state_dag_seeds, clamped_limit);

  return filter_events_for_remote_server(
      origin,
      missing,
      /*redact=*/true,
      /*filter_out_erased_senders=*/true,
      /*filter_out_remote_partial_state_events=*/true,
      /*filter_by_server_acl=*/false);
}

// ============================================================================
// Разбор и валидация stripped room state (MSC4311)
// ============================================================================

std::vector<pcp::events::StrippedStateEvent>
FederationHandler::_minimal_parse_stripped_room_state(
    const pcp::Json& raw_state,
    InvalidStrippedStateBehaviour invalid_behaviour) {
  if (!raw_state.is_array()) {
    if (invalid_behaviour == InvalidStrippedStateBehaviour::FAIL) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Stripped room state must be a JSON list",
          pcp::api::Codes::BAD_JSON);
    }
    return {};
  }

  std::vector<pcp::events::StrippedStateEvent> parsed;
  parsed.reserve(std::min(raw_state.size(), kMaxStrippedStateEvents));

  for (const auto& item : raw_state) {
    if (parsed.size() >= kMaxStrippedStateEvents) {
      break;
    }
    const auto maybe_event = pcp::events::StrippedStateEvent::from_json_dict(item);
    if (!maybe_event.has_value()) {
      if (invalid_behaviour == InvalidStrippedStateBehaviour::FAIL) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Invalid stripped state event",
            pcp::api::Codes::BAD_JSON);
      }
      continue;
    }
    parsed.push_back(*maybe_event);
  }

  return parsed;
}

std::vector<pcp::Json> FederationHandler::_parse_stripped_room_state(
    const pcp::Json& raw_state,
    const pcp::api::RoomVersion& room_version,
    InvalidStrippedStateBehaviour invalid_behaviour) {
  const auto minimal =
      _minimal_parse_stripped_room_state(raw_state, invalid_behaviour);

  std::vector<pcp::Json> sanitized;
  sanitized.reserve(minimal.size());
  std::set<pcp::types::StateKey> seen_keys;

  for (const auto& ev : minimal) {
    const bool valid_lengths =
        ev.type.size() <= kMaxStrippedStateFieldLen &&
        ev.state_key.size() <= kMaxStrippedStateFieldLen &&
        ev.sender.size() <= kMaxStrippedStateFieldLen;
    const bool valid_sender = pcp::types::UserID::is_valid(ev.sender);
    const bool valid_content = ev.content.is_object();

    // Для MSC4311 дополнительно проверяем допустимый размер канонического JSON.
    bool valid_size = true;
    if (room_version.msc4311_stripped_state) {
      const std::string dumped = ev.as_json_dict().dump();
      if (dumped.size() > pcp::api::MAX_PDU_SIZE) {
        valid_size = false;
      }
    }

    if (!valid_lengths || !valid_sender || !valid_content || !valid_size) {
      if (invalid_behaviour == InvalidStrippedStateBehaviour::FAIL) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Invalid stripped state event fields",
            pcp::api::Codes::BAD_JSON);
      }
      continue;
    }

    const pcp::types::StateKey key{ev.type, ev.state_key};
    if (!seen_keys.insert(key).second) {
      // Дублирующийся ключ состояния (type, state_key): в строгом режиме отклоняем,
      // в мягком — оставляем первое вхождение.
      if (invalid_behaviour == InvalidStrippedStateBehaviour::FAIL) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Duplicate (type, state_key) in stripped state",
            pcp::api::Codes::BAD_JSON);
      }
      continue;
    }

    sanitized.push_back(ev.as_json_dict());
  }

  return sanitized;
}

// ============================================================================
// do_invite_join — удалённое присоединение к комнате (с faster joins / MSC3706)
// ============================================================================

std::optional<pcp::Json> FederationHandler::get_room_complexity(
    const std::vector<std::string>& remote_room_hosts,
    const std::string& room_id) {
  if (!deps_.federation_client) {
    return std::nullopt;
  }

  for (const auto& host : remote_room_hosts) {
    if (host.empty() || is_mine_server_name(host)) {
      continue;
    }
    try {
      const auto resp =
          deps_.federation_client->get_room_complexity(host, room_id);
      if (resp.has_value() && resp->is_object() && !resp->empty()) {
        return resp;
      }
    } catch (const std::exception& e) {
      logger()->info(
          "get_room_complexity(" + host + ", " + room_id +
          ") failed: " + std::string(e.what()));
    }
  }
  return std::nullopt;
}

void FederationHandler::_handle_queued_pdus(
    const std::string& room_id, const std::vector<QueuedPdu>& pdus) {
  if (pdus.empty() || !deps_.federation_event_handler) {
    return;
  }
  logger()->info(
      "Processing " + std::to_string(pdus.size()) +
      " queued PDUs received during join to " + room_id);
  for (const auto& item : pdus) {
    if (!item.event) {
      continue;
    }
    try {
      deps_.federation_event_handler->on_receive_pdu(item.origin, item.event);
    } catch (const std::exception& e) {
      logger()->warning(
          "Failed to process queued PDU " + item.event->event_id() + " in " +
          room_id + ": " + std::string(e.what()));
    }
  }
}

void FederationHandler::maybe_transfer_room_state_on_upgrade(
    const std::string& room_id) {
  if (!deps_.room_member_handler || !deps_.store || !deps_.store->state ||
      !deps_.storage_controllers || !deps_.storage_controllers->state) {
    return;
  }

  try {
    const auto predecessor = deps_.store->state->get_room_predecessor(room_id);
    if (!predecessor.has_value() || !predecessor->is_object()) {
      return;
    }
    const auto old_room_it = predecessor->find("room_id");
    if (old_room_it == predecessor->end() || !old_room_it->is_string()) {
      return;
    }
    const std::string old_room_id = old_room_it->get<std::string>();
    if (old_room_id.empty() || old_room_id == room_id) {
      return;
    }

    // Проверяем, что в старой комнате действительно есть событие m.room.tombstone,
    // указывающее на новую комнату room_id (защита от поддельного predecessor).
    const auto tombstone =
        deps_.storage_controllers->state->get_current_state_event(
            old_room_id, std::string(pcp::api::EventTypes::Tombstone), "");
    if (!tombstone) {
      return;
    }
    const auto repl_it = tombstone->content().find(
        std::string(pcp::api::EventContentFields::TOMBSTONE_SUCCESSOR_ROOM));
    if (repl_it == tombstone->content().end() || !repl_it->is_string() ||
        repl_it->get_ref<const std::string&>() != room_id) {
      return;
    }

    deps_.room_member_handler->transfer_room_state_on_room_upgrade(
        old_room_id, room_id);
  } catch (const pcp::api::NotFoundError&) {
  } catch (const std::exception& e) {
    logger()->warning(
        "Failed to transfer room state on room upgrade for " + room_id + ": " +
        std::string(e.what()));
  }
}

std::pair<std::string, std::int64_t> FederationHandler::do_invite_join(
    const std::vector<std::string>& remote_room_hosts,
    const std::string& room_id,
    const std::string& user_id,
    const pcp::Json& content) {
  auto span = pcp::logging::start_active_span("do_invite_join");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("user_id", user_id);

  if (!is_mine_id(user_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Cannot perform remote join for non-local user",
        pcp::api::Codes::INVALID_PARAM);
  }

  if (!deps_.store || !deps_.store->room || !deps_.federation_client ||
      !deps_.federation_event_handler) {
    throw std::runtime_error(
        "FederationHandler::do_invite_join: required dependencies not configured");
  }

  if (deps_.store->room->is_room_blocked(room_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This room has been blocked on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  // Проверяем ограничение сложности удалённых комнат (limit_remote_rooms).
  if (deps_.config != nullptr &&
      deps_.config->server.limit_remote_rooms.enabled) {
    bool is_admin = false;
    if (deps_.config->server.limit_remote_rooms.admins_can_join &&
        deps_.store->registration) {
      const auto info = deps_.store->registration->get_user_by_id(user_id);
      is_admin = info.has_value() && info->is_admin;
    }
    if (!is_admin) {
      const auto complexity = get_room_complexity(remote_room_hosts, room_id);
      if (complexity.has_value() && complexity->is_object()) {
        if (const auto v1_it = complexity->find("v1");
            v1_it != complexity->end() && v1_it->is_number() &&
            v1_it->get<double>() >
                deps_.config->server.limit_remote_rooms.complexity) {
          throw pcp::api::ResourceLimitError(
              pcp::api::HttpStatus::BAD_REQUEST,
              deps_.config->server.limit_remote_rooms.complexity_error,
              pcp::api::Codes::RESOURCE_LIMIT_EXCEEDED);
        }
      }
    }
  }

  // 1. Запрашиваем шаблон события входа по /make_join.
  const auto ver_params = supported_room_versions_query_params();
  const auto make_result = deps_.federation_client->make_membership_event(
      remote_room_hosts,
      room_id,
      user_id,
      std::string(pcp::api::Membership::JOIN),
      content,
      ver_params);

  const pcp::events::EventPtr& join_event = make_result.event;
  const pcp::api::RoomVersion& room_version = make_result.room_version;
  const std::string& make_origin = make_result.origin;

  if (!join_event) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "make_join returned empty event",
        pcp::api::Codes::UNKNOWN);
  }

  if (deps_.config != nullptr) {
    pcp::events::EventValidator().validate_new(*join_event, *deps_.config);
  }

  // 2. Активируем очередь входящих PDU на время выполнения /send_join и сохранения дерева.
  deps_.federation_event_handler->create_room_queue(room_id);
  ScopedRoomQueueCleanup queue_guard(deps_.federation_event_handler, room_id);

  // 3. Отправляем подписанное событие входа по /send_join (сначала серверу make_origin).
  const auto send_hosts = prepend_host_unique(make_origin, remote_room_hosts);
  const auto send_join_result = deps_.federation_client->send_join(
      send_hosts,
      join_event,
      room_version,
      deps_.request_partial_state_on_join);

  const pcp::events::EventPtr final_join_event =
      send_join_result.event ? send_join_result.event : join_event;

  PersistAuthTreeResult persist_result;

  // 4. Под эксклюзивной блокировкой inbound_event_handling и partial_state_linearizer
  // очищаем старые следы комнаты, записываем комнату, сохраняем auth_chain + state + join_event
  // и при необходимости запускаем фоновую досинхронизацию partial-state.
  {
    auto inbound_lock =
        acquire_rw_lock(INBOUND_EVENT_HANDLING_LOCK_NAME, room_id, /*write=*/true);
    auto partial_lock = is_partial_state_room_linearizer_.queue(room_id);

    // Очищаем возможные устаревшие записи комнаты от предыдущего пребывания.
    clean_room_for_join(room_id);

    // Создаём или обновляем запись комнаты в таблице `rooms`.
    deps_.store->room->upsert_room_on_join(
        room_id, room_version, send_join_result.state);

    // При получении partial_state (faster joins / MSC3706) регистрируем комнату
    // в таблице partial_state_rooms до сохранения событий.
    if (send_join_result.partial_state) {
      std::int64_t device_stream_id = 0;
      if (deps_.store->devices) {
        device_stream_id = deps_.store->devices->get_device_stream_token().stream;
      }
      std::set<std::string> servers = send_join_result.servers_in_room;
      if (!send_join_result.origin.empty()) {
        servers.insert(send_join_result.origin);
      }
      servers.insert(server_name_);

      deps_.store->room->store_partial_state_room(
          room_id, servers, device_stream_id, send_join_result.origin);
    }

    // Сохраняем дерево auth_chain + state + (MSC4242 state_dag) + событие входа.
    persist_result = deps_.federation_event_handler->persist_auth_tree(
        send_join_result.origin,
        room_id,
        send_join_result.auth_chain,
        send_join_result.state,
        final_join_event,
        room_version,
        send_join_result.partial_state,
        send_join_result.state_dag);

    if (send_join_result.partial_state) {
      deps_.store->room->write_partial_state_rooms_join_event_id(
          room_id, persist_result.event_id);
      _start_partial_state_room_sync(
          room_id,
          send_join_result.servers_in_room,
          send_join_result.origin);
    }
  }

  // 5. Проверяем, является ли комната результатом room upgrade (predecessor + tombstone).
  maybe_transfer_room_state_on_upgrade(room_id);

  // 6. Освобождаем очередь room_queues и обрабатываем накопленные за время join PDU.
  const auto queued_pdus = queue_guard.release_and_pop();
  _handle_queued_pdus(room_id, queued_pdus);

  return {persist_result.event_id, persist_result.stream_ordering};
}

// ============================================================================
// do_knock — удалённый knock в комнату с валидацией stripped state (MSC4311)
// ============================================================================

std::pair<std::string, std::int64_t> FederationHandler::do_knock(
    const std::vector<std::string>& remote_room_hosts,
    const std::string& room_id,
    const std::string& user_id,
    const pcp::Json& content) {
  auto span = pcp::logging::start_active_span("do_knock");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("user_id", user_id);

  if (!is_mine_id(user_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Cannot perform remote knock for non-local user",
        pcp::api::Codes::INVALID_PARAM);
  }

  if (!deps_.store || !deps_.store->room || !deps_.federation_client ||
      !deps_.federation_event_handler) {
    throw std::runtime_error(
        "FederationHandler::do_knock: required dependencies not configured");
  }

  if (deps_.store->room->is_room_blocked(room_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This room has been blocked on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  const auto ver_params = supported_room_versions_query_params();
  const auto make_result = deps_.federation_client->make_membership_event(
      remote_room_hosts,
      room_id,
      user_id,
      std::string(pcp::api::Membership::KNOCK),
      content,
      ver_params);

  const pcp::events::EventPtr& knock_event = make_result.event;
  const pcp::api::RoomVersion& room_version = make_result.room_version;

  if (!room_version.knock_join_rule && !room_version.knock_restricted_join_rule) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Room version does not support knocking",
        pcp::api::Codes::FORBIDDEN);
  }

  if (deps_.config != nullptr) {
    pcp::events::EventValidator().validate_new(*knock_event, *deps_.config);
  }

  const auto send_hosts =
      prepend_host_unique(make_result.origin, remote_room_hosts);
  const pcp::Json send_knock_resp =
      deps_.federation_client->send_knock(send_hosts, knock_event);

  // Извлекаем и валидируем knock_room_state согласно правилам версии комнаты (MSC4311).
  if (send_knock_resp.is_object() &&
      send_knock_resp.contains("knock_room_state")) {
    const auto invalid_behaviour =
        room_version.msc4311_stripped_state
            ? InvalidStrippedStateBehaviour::FAIL
            : InvalidStrippedStateBehaviour::DROP_INVALID_EVENTS;
    const auto parsed_state = _parse_stripped_room_state(
        send_knock_resp.at("knock_room_state"), room_version, invalid_behaviour);
    knock_event->unsigned_data().set_knock_room_state(parsed_state);
  }

  // Сохраняем запись комнаты для out-of-band membership и само событие knock как outlier.
  store_room_on_outlier_membership(room_id, room_version);

  knock_event->internal_metadata().set_outlier(true);
  knock_event->internal_metadata().set_out_of_band_membership(true);

  auto outlier_ctx = pcp::state::EventContext::for_outlier(
      deps_.storage_controllers ? deps_.storage_controllers->state : nullptr);
  const std::int64_t max_stream =
      deps_.federation_event_handler->persist_event_and_notify(
          room_id, knock_event, outlier_ctx, /*backfilled=*/false);

  return {knock_event->event_id(), max_stream};
}

// ============================================================================
// do_remotely_reject_invite и send_invite
// ============================================================================

std::pair<pcp::events::EventPtr, std::int64_t>
FederationHandler::do_remotely_reject_invite(
    const std::vector<std::string>& target_hosts,
    const std::string& room_id,
    const std::string& user_id,
    const pcp::Json& content) {
  auto span = pcp::logging::start_active_span("do_remotely_reject_invite");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("user_id", user_id);

  if (!deps_.federation_client || !deps_.federation_event_handler) {
    throw std::runtime_error(
        "FederationHandler::do_remotely_reject_invite: required dependencies not configured");
  }

  const auto make_result = deps_.federation_client->make_membership_event(
      target_hosts,
      room_id,
      user_id,
      std::string(pcp::api::Membership::LEAVE),
      content);

  const auto send_hosts =
      prepend_host_unique(make_result.origin, target_hosts);
  deps_.federation_client->send_leave(send_hosts, make_result.event);

  store_room_on_outlier_membership(room_id, make_result.room_version);

  make_result.event->internal_metadata().set_outlier(true);
  make_result.event->internal_metadata().set_out_of_band_membership(true);

  auto outlier_ctx = pcp::state::EventContext::for_outlier(
      deps_.storage_controllers ? deps_.storage_controllers->state : nullptr);
  const std::int64_t stream_ordering =
      deps_.federation_event_handler->persist_event_and_notify(
          room_id, make_result.event, outlier_ctx, /*backfilled=*/false);

  return {make_result.event, stream_ordering};
}

pcp::events::EventPtr FederationHandler::send_invite(
    const std::string& target_host,
    const pcp::events::EventPtr& event,
    const pcp::events::EventContext& context) {
  auto span = pcp::logging::start_active_span("send_invite");
  if (!event) {
    throw std::invalid_argument("FederationHandler::send_invite: event is null");
  }
  pcp::logging::set_tag("room_id", event->room_id());
  pcp::logging::set_tag("event_id", event->event_id());
  pcp::logging::set_tag("target_host", target_host);

  if (!deps_.federation_client) {
    throw std::runtime_error(
        "FederationHandler::send_invite: FederationClient is not configured");
  }

  const auto signed_pdu = deps_.federation_client->send_invite(
      target_host, event->room_id(), event, context);
  if (signed_pdu) {
    event->signatures().update(signed_pdu->signatures().as_dict());
  }
  return event;
}

// ============================================================================
// Входящие /make_{join,leave,knock} и /send_{join,leave,knock}
// ============================================================================

pcp::events::EventPtr FederationHandler::_make_and_verify_event(
    const std::string& origin,
    const std::string& room_id,
    const std::string& user_id,
    const std::string& membership,
    const pcp::Json& content) {
  if (!deps_.store || !deps_.store->room || !deps_.event_builder_factory ||
      !deps_.storage_controllers || !deps_.storage_controllers->state) {
    throw std::runtime_error(
        "FederationHandler::_make_and_verify_event: required dependencies not configured");
  }

  const pcp::api::RoomVersion room_version =
      deps_.store->room->get_room_version(room_id);

  pcp::Json event_content = content.is_object() ? content : pcp::Json::object();
  event_content[std::string(pcp::api::EventContentFields::MEMBERSHIP)] =
      membership;

  // Получаем текущее состояние комнаты и forward extremities.
  const auto current_state_ids =
      deps_.storage_controllers->state->get_current_state_ids(
          room_id, std::nullopt, /*await_full_state=*/false);

  // Для /make_join в restricted / knock_restricted комнате проверяем право входа
  // и выставляем join_authorised_via_users_server.
  if (membership == pcp::api::Membership::JOIN && deps_.event_auth_handler &&
      deps_.event_auth_handler->has_restricted_join_rules(
          current_state_ids, room_version)) {
    std::optional<std::string> prev_membership;
    const pcp::types::StateKey member_key{
        std::string(pcp::api::EventTypes::Member), user_id};
    if (auto mit = current_state_ids.find(member_key);
        mit != current_state_ids.end() && deps_.store->events_worker) {
      const auto prev_ev = deps_.store->events_worker->get_event(
          mit->second,
          pcp::events::EventRedactBehaviour::as_is,
          /*get_prev_content=*/false,
          /*allow_rejected=*/false,
          /*allow_none=*/true);
      if (prev_ev) {
        prev_membership = prev_ev->membership();
      }
    }

    // Если комната в partial_state, а пользователь не приглашён, мы не можем
    // надёжно проверить членство в разрешённых комнатах -> 503 UNABLE_DUE_TO_PARTIAL_STATE.
    if (deps_.store->room->is_partial_state_room(room_id) &&
        prev_membership != std::string(pcp::api::Membership::INVITE)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::SERVICE_UNAVAILABLE,
          "Unable to authorise join due to partial state",
          pcp::api::Codes::UNABLE_DUE_TO_PARTIAL_STATE);
    }

    deps_.event_auth_handler->check_restricted_join_rules(
        current_state_ids, room_version, user_id, prev_membership);

    if (prev_membership != std::string(pcp::api::Membership::INVITE) &&
        prev_membership != std::string(pcp::api::Membership::JOIN)) {
      const std::string authorising_user =
          deps_.event_auth_handler->get_user_which_could_invite(
              room_id, current_state_ids);
      if (authorising_user.empty()) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Unable to authorise join: no local user can invite",
            pcp::api::Codes::UNABLE_TO_GRANT_JOIN);
      }
      event_content[std::string(pcp::api::EventContentFields::AUTHORISING_USER)] =
          authorising_user;
    }
  }

  // Строим прото-событие через EventBuilderFactory.
  pcp::Json key_values = {
      {"type", std::string(pcp::api::EventTypes::Member)},
      {"room_id", room_id},
      {"sender", user_id},
      {"state_key", user_id},
      {"content", event_content},
      {"origin", origin},
  };

  pcp::events::EventBuilder builder =
      deps_.event_builder_factory->for_room_version(room_version, key_values);

  // Определяем prev_events (и prev_state_events для MSC4242 State DAG).
  std::vector<std::string> prev_event_ids;
  std::optional<std::vector<std::string>> prev_state_events;
  if (deps_.store->federation) {
    const auto latest =
        deps_.store->federation->get_latest_event_ids_in_room(room_id);
    prev_event_ids.assign(latest.begin(), latest.end());
    if (prev_event_ids.size() > 10) {
      prev_event_ids.resize(10);
    }

    if (room_version.msc4242_state_dags) {
      const auto sd_extrems =
          deps_.store->federation->get_state_dag_extremities(room_id);
      std::vector<std::string> sd_vec(sd_extrems.begin(), sd_extrems.end());
      if (sd_vec.size() > pcp::api::StateDag::MAX_PREV_STATE_EVENTS) {
        sd_vec.resize(pcp::api::StateDag::MAX_PREV_STATE_EVENTS);
      }
      prev_state_events = std::move(sd_vec);
    }
  }

  // Вычисляем auth_events из текущего состояния (для не-MSC4242 комнат).
  std::optional<std::vector<std::string>> auth_event_ids;
  if (!room_version.msc4242_state_dags) {
    const auto auth_types =
        pcp::events::auth_types_for_event(room_version, builder);
    std::vector<std::string> ids;
    ids.reserve(auth_types.size());
    for (const auto& state_key : auth_types) {
      auto it = current_state_ids.find(state_key);
      if (it != current_state_ids.end()) {
        ids.push_back(it->second);
      }
    }
    auth_event_ids = std::move(ids);
  }

  pcp::events::EventPtr event =
      builder.build(prev_event_ids, auth_event_ids, std::nullopt, prev_state_events);

  // Проверяем, что шаблон события проходит правила авторизации в текущем состоянии.
  pcp::AuthEventsMap auth_events_map;
  const auto needed_auth_types =
      pcp::auth_types_for_event(room_version, *event);
  std::vector<std::string> needed_ids;
  needed_ids.reserve(needed_auth_types.size());
  for (const auto& state_key : needed_auth_types) {
    auto it = current_state_ids.find(state_key);
    if (it != current_state_ids.end()) {
      needed_ids.push_back(it->second);
    }
  }
  if (!needed_ids.empty() && deps_.store->events_worker) {
    const auto fetched = deps_.store->events_worker->get_events(
        needed_ids,
        pcp::events::EventRedactBehaviour::as_is,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false);
    for (const auto& [eid, aev] : fetched) {
      (void)eid;
      if (aev && aev->is_state()) {
        auth_events_map.try_emplace(
            pcp::types::StateKey{aev->type(), *aev->state_key()}, aev);
      }
    }
  }
  pcp::check_state_dependent_auth_rules(*event, auth_events_map);

  return event;
}

pcp::events::EventPtr FederationHandler::on_make_join_request(
    const std::string& origin,
    const std::string& room_id,
    const std::string& user_id) {
  auto span = pcp::logging::start_active_span("on_make_join_request");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("user_id", user_id);
  pcp::logging::set_tag("origin", origin);

  if (pcp::types::get_domain_from_id(user_id) != origin) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "User ID domain does not match origin");
  }

  if (!deps_.store || !deps_.store->room) {
    throw pcp::api::NotFoundError("Unknown room");
  }

  if (deps_.store->room->is_room_blocked(room_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This room has been blocked on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  // Проверяем, что мы состоим в комнате.
  if (deps_.event_auth_handler &&
      !deps_.event_auth_handler->is_host_in_room(room_id, server_name_)) {
    throw pcp::api::NotFoundError("Not in room");
  }

  check_server_acl_for_room(room_id, origin);

  return _make_and_verify_event(
      origin, room_id, user_id, std::string(pcp::api::Membership::JOIN));
}

pcp::events::EventPtr FederationHandler::on_make_leave_request(
    const std::string& origin,
    const std::string& room_id,
    const std::string& user_id) {
  auto span = pcp::logging::start_active_span("on_make_leave_request");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("user_id", user_id);
  pcp::logging::set_tag("origin", origin);

  if (pcp::types::get_domain_from_id(user_id) != origin) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "User ID domain does not match origin");
  }

  if (deps_.event_auth_handler &&
      !deps_.event_auth_handler->is_host_in_room(room_id, server_name_)) {
    throw pcp::api::NotFoundError("Not in room");
  }

  check_server_acl_for_room(room_id, origin);

  return _make_and_verify_event(
      origin, room_id, user_id, std::string(pcp::api::Membership::LEAVE));
}

pcp::events::EventPtr FederationHandler::on_make_knock_request(
    const std::string& origin,
    const std::string& room_id,
    const std::string& user_id) {
  auto span = pcp::logging::start_active_span("on_make_knock_request");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("user_id", user_id);
  pcp::logging::set_tag("origin", origin);

  if (pcp::types::get_domain_from_id(user_id) != origin) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "User ID domain does not match origin");
  }

  if (!deps_.store || !deps_.store->room) {
    throw pcp::api::NotFoundError("Unknown room");
  }

  if (deps_.store->room->is_room_blocked(room_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This room has been blocked on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  const pcp::api::RoomVersion room_version =
      deps_.store->room->get_room_version(room_id);
  if (!room_version.knock_join_rule && !room_version.knock_restricted_join_rule) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Room version does not support knocking",
        pcp::api::Codes::FORBIDDEN);
  }

  if (deps_.event_auth_handler &&
      !deps_.event_auth_handler->is_host_in_room(room_id, server_name_)) {
    throw pcp::api::NotFoundError("Not in room");
  }

  check_server_acl_for_room(room_id, origin);

  return _make_and_verify_event(
      origin, room_id, user_id, std::string(pcp::api::Membership::KNOCK));
}

pcp::events::EventPersistencePair FederationHandler::on_send_join_request(
    const std::string& origin, const pcp::events::EventPtr& event) {
  if (!event || event->type() != pcp::api::EventTypes::Member ||
      event->membership() != std::string(pcp::api::Membership::JOIN)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Event is not a join membership event",
        pcp::api::Codes::BAD_JSON);
  }
  if (!deps_.federation_event_handler) {
    throw std::runtime_error(
        "FederationHandler::on_send_join_request: FederationEventHandler is not configured");
  }
  return deps_.federation_event_handler->on_send_membership_event(origin, event);
}

pcp::events::EventPersistencePair FederationHandler::on_send_leave_request(
    const std::string& origin, const pcp::events::EventPtr& event) {
  if (!event || event->type() != pcp::api::EventTypes::Member ||
      event->membership() != std::string(pcp::api::Membership::LEAVE)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Event is not a leave membership event",
        pcp::api::Codes::BAD_JSON);
  }
  if (!deps_.federation_event_handler) {
    throw std::runtime_error(
        "FederationHandler::on_send_leave_request: FederationEventHandler is not configured");
  }
  return deps_.federation_event_handler->on_send_membership_event(origin, event);
}

pcp::events::EventPersistencePair FederationHandler::on_send_knock_request(
    const std::string& origin, const pcp::events::EventPtr& event) {
  if (!event || event->type() != pcp::api::EventTypes::Member ||
      event->membership() != std::string(pcp::api::Membership::KNOCK)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Event is not a knock membership event",
        pcp::api::Codes::BAD_JSON);
  }
  if (!deps_.federation_event_handler) {
    throw std::runtime_error(
        "FederationHandler::on_send_knock_request: FederationEventHandler is not configured");
  }
  return deps_.federation_event_handler->on_send_membership_event(origin, event);
}

// ============================================================================
// on_invite_request — входящее приглашение по федерации (/invite v1/v2)
// ============================================================================

pcp::events::EventPtr FederationHandler::on_invite_request(
    const std::string& origin,
    const pcp::events::EventPtr& event,
    const pcp::api::RoomVersion& room_version) {
  auto span = pcp::logging::start_active_span("on_invite_request");
  if (!event) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing invite event",
        pcp::api::Codes::BAD_JSON);
  }

  const std::string& room_id = event->room_id();
  const std::string& event_id = event->event_id();
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);
  pcp::logging::set_tag("origin", origin);

  if (event->type() != pcp::api::EventTypes::Member ||
      event->membership() != std::string(pcp::api::Membership::INVITE) ||
      !event->state_key().has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Event is not an invite membership event",
        pcp::api::Codes::BAD_JSON);
  }

  const std::string& target_user_id = *event->state_key();
  if (!is_mine_id(target_user_id)) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Invitee user does not belong to this homeserver");
  }

  if (pcp::types::get_domain_from_id(event->sender()) != origin) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Invite sender domain does not match origin");
  }

  if (!deps_.store || !deps_.store->room || !deps_.federation_event_handler) {
    throw std::runtime_error(
        "FederationHandler::on_invite_request: required dependencies not configured");
  }

  // 1. Проверка блокировки комнаты.
  if (deps_.store->room->is_room_blocked(room_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This room has been blocked on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  // 2. Проверка политики block_non_admin_invites (удалённые приглашения всегда не-админы).
  if (deps_.config != nullptr &&
      deps_.config->server.block_non_admin_invites) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Invites have been disabled on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  // 3. Проверка существования и активности приглашаемого локального пользователя.
  if (deps_.store->registration) {
    const auto user_info =
        deps_.store->registration->get_user_by_id(target_user_id);
    if (!user_info.has_value()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "User does not exist on this server",
          pcp::api::Codes::FORBIDDEN);
    }
    if (user_info->is_deactivated) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "User account has been deactivated",
          pcp::api::Codes::FORBIDDEN);
    }
  }

  // 4. Проверка персональной политики блокировки приглашений (MSC4380 / MSC4155).
  if (deps_.store->account_data) {
    const auto invite_cfg =
        deps_.store->account_data->get_invite_config_for_user(target_user_id);
    if (invite_cfg &&
        invite_cfg->get_invite_rule(event->sender()) ==
            pcp::push::InviteRule::Block) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Invitee has blocked invites from this user",
          pcp::api::Codes::INVITE_BLOCKED);
    }
  }

  // 5. Проверка спам-чекером (federated_user_may_invite).
  if (deps_.spam_checker) {
    const auto spam_result =
        deps_.spam_checker->federated_user_may_invite(event);
    if (!pcp::module_api::is_not_spam(spam_result)) {
      if (const auto* err_pair =
              std::get_if<pcp::module_api::SpamErrorPair>(&spam_result)) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::FORBIDDEN,
            "Invite rejected by spam checker",
            err_pair->first,
            err_pair->second);
      }
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Invite rejected by spam checker",
          pcp::api::Codes::FORBIDDEN);
    }
  }

  // 6. Валидация и очистка unsigned.invite_room_state согласно MSC4311.
  const auto raw_invite_state = event->unsigned_data().get("invite_room_state");
  if (raw_invite_state.has_value()) {
    const auto invalid_behaviour =
        room_version.msc4311_stripped_state
            ? InvalidStrippedStateBehaviour::FAIL
            : InvalidStrippedStateBehaviour::DROP_INVALID_EVENTS;
    const auto sanitized_state = _parse_stripped_room_state(
        *raw_invite_state, room_version, invalid_behaviour);
    event->unsigned_data().set_invite_room_state(sanitized_state);
  }

  // 7. Проверка сторонних правил событий (third_party_event_rules).
  if (deps_.third_party_event_rules &&
      deps_.third_party_event_rules->has_check_event_allowed_callbacks()) {
    const auto [allowed, replacement] =
        deps_.third_party_event_rules->check_event_allowed(
            event, pcp::types::StateMap<std::string>{});
    (void)replacement;
    if (!allowed) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN,
          "Invite disallowed by third-party rules",
          pcp::api::Codes::FORBIDDEN);
    }
  }

  // 8. Rate-limiting входящих приглашений для приглашаемого пользователя.
  if (deps_.room_member_handler) {
    deps_.room_member_handler->ratelimit_invite(
        std::nullopt, room_id, target_user_id);
  }

  // 9. Проверка базовых ограничений размера и версии комнаты.
  pcp::validate_event_for_room_version(*event);

  // 10. Подписываем приглашение ключом нашего домашнего сервера (Ed25519).
  const pcp::crypto::SigningKey signing_key = resolve_signing_key();
  const pcp::Json sigs = pcp::crypto::compute_event_signature(
      room_version, event->get_dict(), server_name_, signing_key);
  event->signatures().update(sigs);

  // 11. Если мы не состоим в комнате — сохраняем приглашение как out-of-band outlier.
  // (Если уже состоим — оно придёт и сохранится по обычной ленте федерации, либо
  // сохраняется сразу при отсутствии в ленте.)
  const bool host_in_room =
      deps_.event_auth_handler
          ? deps_.event_auth_handler->is_host_in_room(room_id, server_name_)
          : (deps_.store->roommember &&
             deps_.store->roommember->is_host_joined(room_id, server_name_));

  if (!host_in_room) {
    store_room_on_outlier_membership(room_id, room_version);
    event->internal_metadata().set_outlier(true);
    event->internal_metadata().set_out_of_band_membership(true);

    auto outlier_ctx = pcp::state::EventContext::for_outlier(
        deps_.storage_controllers ? deps_.storage_controllers->state : nullptr);
    (void)deps_.federation_event_handler->persist_event_and_notify(
        room_id, event, outlier_ctx, /*backfilled=*/false);
  }

  return event;
}

// ============================================================================
// Обмен 3PID-приглашений (exchange_third_party_invite и криптопроверки)
// ============================================================================

void FederationHandler::add_display_name_to_third_party_invite(
    const std::string& room_id, pcp::Json& content) {
  if (!content.is_object() || !content.contains("third_party_invite") ||
      !content.at("third_party_invite").is_object()) {
    return;
  }
  auto& tpi = content.at("third_party_invite");
  if (!tpi.contains("signed") || !tpi.at("signed").is_object()) {
    return;
  }
  const auto& signed_obj = tpi.at("signed");
  if (!signed_obj.contains("token") || !signed_obj.at("token").is_string()) {
    return;
  }
  const std::string token = signed_obj.at("token").get<std::string>();

  if (!deps_.storage_controllers || !deps_.storage_controllers->state) {
    return;
  }
  const auto tpi_event =
      deps_.storage_controllers->state->get_current_state_event(
          room_id, std::string(pcp::api::EventTypes::ThirdPartyInvite), token);
  if (!tpi_event) {
    return;
  }

  const auto dn_it = tpi_event->content().find("display_name");
  if (dn_it != tpi_event->content().end() && dn_it->is_string()) {
    tpi["display_name"] = *dn_it;
  }
}

bool FederationHandler::_check_key_revocation(
    const std::string& key_validity_url, const std::string& public_key_b64) {
  if (!deps_.http_client || key_validity_url.empty()) {
    return false;
  }

  try {
    const pcp::http::QueryParams args{{"public_key", {public_key_b64}}};
    const pcp::Json resp = deps_.http_client->get_json(key_validity_url, args);
    return resp.is_object() && resp.contains("valid") &&
           resp.at("valid").is_boolean() && resp.at("valid").get<bool>();
  } catch (const std::exception& e) {
    logger()->warning(
        "Failed to check third-party invite key validity at " +
        key_validity_url + ": " + std::string(e.what()));
    return false;
  }
}

bool FederationHandler::_check_signature(
    const pcp::Json& signed_dict,
    const std::string& server_name,
    const std::string& public_key_b64,
    const std::optional<std::string>& key_validity_url) {
  if (!signed_dict.is_object() || !signed_dict.contains("signatures") ||
      !signed_dict.at("signatures").is_object()) {
    return false;
  }

  const auto& signatures = signed_dict.at("signatures");
  const auto srv_it = signatures.find(server_name);
  if (srv_it == signatures.end() || !srv_it->is_object()) {
    return false;
  }

  for (const auto& [key_id, sig_val] : srv_it->items()) {
    (void)sig_val;
    if (!pcp::crypto::is_signing_algorithm_supported(key_id)) {
      continue;
    }

    try {
      const pcp::crypto::VerifyKey verify_key =
          pcp::crypto::VerifyKey::from_base64(key_id, public_key_b64);
      pcp::crypto::verify_signed_json(signed_dict, server_name, verify_key);

      // Если задан key_validity_url, дополнительно проверяем, что ключ не отозван.
      if (key_validity_url.has_value() && !key_validity_url->empty()) {
        if (!_check_key_revocation(*key_validity_url, public_key_b64)) {
          logger()->info(
              "Third-party invite key " + key_id +
              " failed revocation check at " + *key_validity_url);
          continue;
        }
      }
      return true;
    } catch (const pcp::crypto::SignatureVerifyException&) {
      continue;
    } catch (const std::exception& e) {
      logger()->debug(
          "Signature verification attempt failed for key " + key_id + ": " +
          std::string(e.what()));
      continue;
    }
  }

  return false;
}

void FederationHandler::exchange_third_party_invite(
    const std::string& sender_user_id,
    const std::string& target_user_id,
    const std::string& room_id,
    const pcp::Json& signed_dict) {
  auto span = pcp::logging::start_active_span("exchange_third_party_invite");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("sender_user_id", sender_user_id);
  pcp::logging::set_tag("target_user_id", target_user_id);

  pcp::Json event_dict = {
      {"type", std::string(pcp::api::EventTypes::Member)},
      {"room_id", room_id},
      {"sender", sender_user_id},
      {"state_key", target_user_id},
      {"content",
       {
           {"membership", std::string(pcp::api::Membership::INVITE)},
           {"third_party_invite",
            {
                {"display_name", ""},
                {"signed", signed_dict},
            }},
       }},
  };

  // Если сервер отправителя — наш собственный сервер, обрабатываем локально.
  const std::string sender_domain = pcp::types::get_domain_from_id(sender_user_id);
  if (is_mine_server_name(sender_domain)) {
    on_exchange_third_party_invite_request(server_name_, room_id, event_dict);
    return;
  }

  if (!deps_.federation_client) {
    throw std::runtime_error(
        "FederationHandler::exchange_third_party_invite: FederationClient is not configured");
  }

  // Пересылаем запрос серверу, отправившему 3PID-приглашение (и иным хостам комнаты).
  std::vector<std::string> destinations{sender_domain};
  if (deps_.storage_controllers && deps_.storage_controllers->state) {
    try {
      const auto room_hosts =
          deps_.storage_controllers->state->get_current_hosts_in_room_ordered(
              room_id);
      for (const auto& h : room_hosts) {
        if (!is_mine_server_name(h) && h != sender_domain) {
          destinations.push_back(h);
        }
      }
    } catch (const std::exception&) {
    }
  }

  deps_.federation_client->exchange_third_party_invite(
      destinations, room_id, event_dict);
}

void FederationHandler::on_exchange_third_party_invite_request(
    const std::string& origin,
    const std::string& room_id,
    const pcp::Json& event_dict) {
  auto span = pcp::logging::start_active_span(
      "on_exchange_third_party_invite_request");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("origin", origin);

  // 1. Строго валидируем структуру входящего события обмена 3PID invite.
  pcp::util::ExchangeThirdPartyInviteEvent validated;
  try {
    validated = pcp::util::ExchangeThirdPartyInviteEvent::validate(event_dict);
  } catch (const pcp::util::EventValidationError& e) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        std::string("Invalid exchange_third_party_invite event: ") + e.what(),
        pcp::api::Codes::BAD_JSON);
  }

  if (validated.room_id != room_id) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "room_id in event does not match request path",
        pcp::api::Codes::BAD_JSON);
  }

  if (validated.content.membership != pcp::api::Membership::INVITE) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "exchange_third_party_invite membership must be 'invite'",
        pcp::api::Codes::BAD_JSON);
  }

  if (!is_mine_id(validated.sender)) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Third-party invite sender is not on this server");
  }

  if (!deps_.store || !deps_.store->room || !deps_.storage_controllers ||
      !deps_.storage_controllers->state || !deps_.event_builder_factory ||
      !deps_.event_creation_handler || !deps_.room_member_handler) {
    throw std::runtime_error(
        "FederationHandler::on_exchange_third_party_invite_request: required dependencies not configured");
  }

  // 2. Извлекаем событие m.room.third_party_invite по token из текущего состояния комнаты.
  const pcp::Json signed_dict = validated.content.third_party_invite.signed_data.to_json();
  const std::string& token = validated.content.third_party_invite.signed_data.token;
  const std::string& signed_mxid =
      validated.content.third_party_invite.signed_data.mxid;

  if (signed_mxid != validated.state_key) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Signed mxid does not match target state_key");
  }

  const auto tpi_event =
      deps_.storage_controllers->state->get_current_state_event(
          room_id, std::string(pcp::api::EventTypes::ThirdPartyInvite), token);
  if (!tpi_event) {
    throw pcp::api::NotFoundError("Could not find third-party invite event");
  }

  // 3. Извлекаем публичные ключи из m.room.third_party_invite и проверяем подпись `signed`.
  const std::vector<pcp::Json> public_keys = pcp::get_public_keys(*tpi_event);
  if (public_keys.empty()) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Third-party invite has no public keys");
  }

  // Сервер, подписавший 3PID-блок (обычно identity server — ключ в signatures).
  bool signature_valid = false;
  if (signed_dict.contains("signatures") &&
      signed_dict.at("signatures").is_object()) {
    for (const auto& [signing_server, unused_sigs] :
         signed_dict.at("signatures").items()) {
      (void)unused_sigs;
      for (const auto& pk_entry : public_keys) {
        if (!pk_entry.is_object() || !pk_entry.contains("public_key") ||
            !pk_entry.at("public_key").is_string()) {
          continue;
        }
        const std::string pub_b64 = pk_entry.at("public_key").get<std::string>();
        std::optional<std::string> validity_url;
        if (pk_entry.contains("key_validity_url") &&
            pk_entry.at("key_validity_url").is_string()) {
          validity_url = pk_entry.at("key_validity_url").get<std::string>();
        }
        if (_check_signature(signed_dict, signing_server, pub_b64, validity_url)) {
          signature_valid = true;
          break;
        }
      }
      if (signature_valid) {
        break;
      }
    }
  }

  if (!signature_valid) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Could not verify third-party invite signature");
  }

  // 4. Формируем content с корректным display_name и создаём событие m.room.member (invite).
  pcp::Json sanitized = validated.to_json();
  add_display_name_to_third_party_invite(room_id, sanitized["content"]);

  const pcp::api::RoomVersion room_version =
      deps_.store->room->get_room_version(room_id);

  pcp::events::EventBuilder builder =
      deps_.event_builder_factory->for_room_version(room_version, sanitized);

  auto [invite_event, unpersisted_ctx] =
      deps_.event_creation_handler->create_new_client_event(builder);
  pcp::state::EventContext persisted_ctx = unpersisted_ctx.persist(*invite_event);

  const pcp::types::Requester requester =
      pcp::types::create_requester(validated.sender);
  deps_.room_member_handler->send_membership_event(
      requester, invite_event, persisted_ctx);
}

// ============================================================================
// Фоновая досинхронизация комнат с частичным состоянием (Faster Joins / MSC3706)
// ============================================================================

void FederationHandler::_resume_partial_state_room_sync() {
  if (!deps_.store || !deps_.store->room) {
    return;
  }

  try {
    const auto rooms_info =
        deps_.store->room->get_partial_state_room_resync_info();
    if (rooms_info.empty()) {
      return;
    }

    logger()->info(
        "Resuming partial-state room resync for " +
        std::to_string(rooms_info.size()) + " room(s)");

    for (const auto& [room_id, resync_info] : rooms_info) {
      if (!alive_->load(std::memory_order_acquire)) {
        break;
      }
      _start_partial_state_room_sync(
          room_id, resync_info.servers_in_room, resync_info.joined_via);
    }
  } catch (const std::exception& e) {
    logger()->error(
        "Failed to resume partial-state room resyncs on startup: " +
        std::string(e.what()));
  }
}

void FederationHandler::_start_partial_state_room_sync(
    const std::string& room_id,
    const std::set<std::string>& servers_in_room,
    const std::optional<std::string>& joined_via) {
  {
    std::lock_guard<std::mutex> lock(partial_resync_mutex_);
    if (!partial_state_resync_rooms_.insert(room_id).second) {
      // Для этой комнаты досинхронизация уже запущена.
      return;
    }
    partial_state_resync_rooms_gauge()
        .labels(pcp::metrics::LabelValues{server_name_})
        .set(static_cast<double>(partial_state_resync_rooms_.size()));
  }

  spawn_background_task(
      "partial_state_room_resync:" + room_id,
      [this, room_id, servers_in_room, joined_via]() {
        struct CleanupGuard {
          FederationHandler* self;
          std::string rid;
          ~CleanupGuard() noexcept {
            std::lock_guard<std::mutex> lock(self->partial_resync_mutex_);
            self->partial_state_resync_rooms_.erase(rid);
            partial_state_resync_rooms_gauge()
                .labels(pcp::metrics::LabelValues{self->server_name_})
                .set(static_cast<double>(
                    self->partial_state_resync_rooms_.size()));
          }
        } cleanup{this, room_id};

        std::int64_t backoff_ms = kPartialStateResyncInitialBackoffMs;
        while (alive_->load(std::memory_order_acquire)) {
          try {
            _sync_partial_state_room(room_id, servers_in_room, joined_via);
            return;
          } catch (const std::exception& e) {
            logger()->warning(
                "Partial-state resync for room " + room_id + " failed: " +
                std::string(e.what()) + "; retrying in " +
                std::to_string(backoff_ms) + " ms");

            // Ждём backoff небольшими шагами, чтобы мгновенно реагировать на shutdown().
            constexpr std::int64_t kSleepSliceMs = 200;
            std::int64_t remaining = backoff_ms;
            while (remaining > 0 && alive_->load(std::memory_order_acquire)) {
              const std::int64_t step = std::min(remaining, kSleepSliceMs);
              std::this_thread::sleep_for(std::chrono::milliseconds(step));
              remaining -= step;
            }
            backoff_ms =
                std::min(backoff_ms * 2, kPartialStateResyncMaxBackoffMs);
          }
        }
      });
}

void FederationHandler::_sync_partial_state_room(
    const std::string& room_id,
    const std::set<std::string>& servers_in_room,
    const std::optional<std::string>& joined_via) {
  auto span = pcp::logging::start_active_span("_sync_partial_state_room");
  pcp::logging::set_tag("room_id", room_id);

  if (!deps_.store || !deps_.store->room || !deps_.store->events_worker ||
      !deps_.federation_event_handler) {
    return;
  }

  if (!deps_.store->room->is_partial_state_room(room_id)) {
    logger()->info(
        "Room " + room_id + " is no longer a partial-state room; resync complete");
    return;
  }

  const pcp::api::RoomVersion room_version =
      deps_.store->room->get_room_version(room_id);

  const std::vector<std::string> destinations =
      prioritise_destinations_for_partial_state_resync(
          servers_in_room, joined_via, server_name_);

  logger()->info(
      "Starting partial-state resync for room " + room_id + " using " +
      std::to_string(destinations.size()) + " candidate remote server(s)");

  // Итеративно снимаем флаг partial_state с пакетов событий комнаты.
  while (alive_->load(std::memory_order_acquire)) {
    const auto batch =
        deps_.store->events_worker->get_partial_state_events_batch(room_id);
    if (batch.empty()) {
      // Захватываем _is_partial_state_room_linearizer и повторно проверяем очередь,
      // чтобы исключить гонку с параллельно сохраняемым partial-state событием.
      auto partial_lock = is_partial_state_room_linearizer_.queue(room_id);

      const auto final_check =
          deps_.store->events_worker->get_partial_state_events_batch(room_id);
      if (!final_check.empty()) {
        const std::size_t done =
            deps_.federation_event_handler->un_partial_state_events(
                room_id, final_check, destinations, room_version);
        partial_state_resync_events_counter()
            .labels(pcp::metrics::LabelValues{server_name_})
            .inc(static_cast<double>(done));
        continue;
      }

      // Все события комнаты получили полное состояние: пересчитываем текущее состояние,
      // снимаем флаг partial_state комнаты и уведомляем Notifier / StateStorageController /
      // DeviceHandler.
      if (deps_.state_handler) {
        deps_.state_handler->update_current_state(room_id);
      } else if (deps_.storage_controllers &&
                 deps_.storage_controllers->persistence) {
        deps_.storage_controllers->persistence->update_current_state(room_id);
      }

      const auto stream_id_opt =
          deps_.store->room->clear_partial_state_room(room_id);

      if (deps_.storage_controllers && deps_.storage_controllers->state) {
        deps_.storage_controllers->state->notify_room_un_partial_stated(room_id);
      }

      if (stream_id_opt.has_value() && deps_.notifier) {
        deps_.notifier->on_un_partial_stated_room(room_id, *stream_id_opt);
      }

      if (deps_.device_handler) {
        try {
          deps_.device_handler->handle_room_un_partial_stated(room_id);
        } catch (const std::exception& e) {
          logger()->warning(
              "DeviceHandler::handle_room_un_partial_stated failed for " +
              room_id + ": " + std::string(e.what()));
        }
      }

      logger()->info(
          "Completed partial-state resync for room " + room_id);
      return;
    }

    const std::size_t updated =
        deps_.federation_event_handler->un_partial_state_events(
            room_id, batch, destinations, room_version);
    partial_state_resync_events_counter()
        .labels(pcp::metrics::LabelValues{server_name_})
        .inc(static_cast<double>(updated));
  }
}

}  // namespace pcp::handlers
