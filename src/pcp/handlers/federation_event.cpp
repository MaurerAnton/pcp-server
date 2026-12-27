// Реализация обработчика входящих федеративных событий FederationEventHandler.
// Полный перевод synapse/handlers/federation_event.py (3052 строки)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/federation_event.hpp"

#include "pcp/event_auth.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/federation/federation_base.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/event_push_actions.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cmath>
#include <deque>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <tuple>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> logger() {
  return pcp::logging::get_logger("synapse.handlers.federation_event");
}

// Преобразует pcp::EventRedactBehaviour в pcp::events::EventRedactBehaviour.
pcp::events::EventRedactBehaviour to_events_redact_behaviour(
    pcp::EventRedactBehaviour behaviour) noexcept {
  switch (behaviour) {
    case pcp::EventRedactBehaviour::AsIs:
      return pcp::events::EventRedactBehaviour::as_is;
    case pcp::EventRedactBehaviour::Redact:
      return pcp::events::EventRedactBehaviour::redact;
    case pcp::EventRedactBehaviour::Block:
      return pcp::events::EventRedactBehaviour::block;
  }
  return pcp::events::EventRedactBehaviour::as_is;
}

// Адаптер DataStore -> pcp::EventSourceStore для вызова
// pcp::check_state_independent_auth_rules и pcp::check_auth_rules_for_event.
class DataStoreEventSourceAdapter final : public pcp::EventSourceStore {
 public:
  explicit DataStoreEventSourceAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  [[nodiscard]] pcp::EventIdMap get_events(
      const std::vector<std::string>& event_ids,
      pcp::EventRedactBehaviour redact_behaviour =
          pcp::EventRedactBehaviour::AsIs,
      bool get_prev_content = false,
      bool allow_rejected = false) const override {
    if (!store_ || !store_->events_worker || event_ids.empty()) {
      return {};
    }
    return store_->events_worker->get_events(
        event_ids,
        to_events_redact_behaviour(redact_behaviour),
        get_prev_content,
        allow_rejected);
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Адаптер pcp::state::EventContext -> pcp::push::PushEventContext для
// BulkPushRuleEvaluator::action_for_events_by_user.
class StateEventContextPushAdapter final : public pcp::push::PushEventContext {
 public:
  explicit StateEventContextPushAdapter(const pcp::state::EventContext& ctx)
      : ctx_(ctx) {}

  [[nodiscard]] std::optional<std::string> rejected() const override {
    return ctx_.rejected;
  }

  [[nodiscard]] pcp::types::StateMap<std::string> get_prev_state_ids(
      const pcp::types::StateFilter& state_filter) const override {
    return ctx_.get_prev_state_ids(state_filter);
  }

 private:
  pcp::state::EventContext ctx_;
};

// Адаптер pcp::storage::controllers::StateStorageController ->
// pcp::events::EventContextStateStoreInterface для возврата
// pcp::events::EventPersistencePair из on_send_membership_event.
class StateControllerEventsAdapter final
    : public pcp::events::EventContextStateStoreInterface {
 public:
  explicit StateControllerEventsAdapter(
      std::shared_ptr<pcp::storage::controllers::StateStorageController> ctrl)
      : ctrl_(std::move(ctrl)) {}

  pcp::types::StateMap<std::string> get_state_ids_for_group(
      std::int64_t state_group,
      const std::optional<pcp::types::StateFilter>& state_filter =
          std::nullopt) override {
    if (!ctrl_) {
      return {};
    }
    return ctrl_->get_state_ids_for_group(state_group, state_filter);
  }

  std::int64_t store_state_group(
      const std::string& event_id,
      const std::string& room_id,
      std::optional<std::int64_t> prev_group,
      const std::optional<pcp::types::StateMap<std::string>>& delta_ids,
      const std::optional<pcp::types::StateMap<std::string>>&
          current_state_ids) override {
    if (!ctrl_) {
      throw std::runtime_error(
          "StateControllerEventsAdapter: null StateStorageController");
    }
    return ctrl_->store_state_group(
        event_id, room_id, prev_group, delta_ids, current_state_ids);
  }

  std::vector<std::pair<pcp::events::EventPtr,
                        std::shared_ptr<pcp::events::UnpersistedEventContext>>>
  store_state_deltas_for_batched(
      const std::vector<
          std::pair<pcp::events::EventPtr,
                    std::shared_ptr<pcp::events::UnpersistedEventContextBase>>>&
          events_and_context,
      const std::string& room_id,
      std::int64_t last_known_state_group) override {
    std::vector<
        std::pair<pcp::events::EventPtr,
                  std::shared_ptr<pcp::events::UnpersistedEventContext>>>
        result;
    result.reserve(events_and_context.size());

    std::int64_t prev_sg = last_known_state_group;
    for (const auto& [ev, base_ctx] : events_and_context) {
      if (!ev || !base_ctx) {
        continue;
      }
      auto unpersisted =
          std::dynamic_pointer_cast<pcp::events::UnpersistedEventContext>(
              base_ctx);
      if (!unpersisted) {
        continue;
      }
      if (!unpersisted->state_group_before_event.has_value()) {
        unpersisted->state_group_before_event = prev_sg;
      }
      if (unpersisted->state_delta_due_to_event.has_value() &&
          !unpersisted->state_delta_due_to_event->empty()) {
        const std::int64_t new_sg = store_state_group(
            ev->event_id(),
            room_id,
            prev_sg,
            unpersisted->state_delta_due_to_event,
            std::nullopt);
        unpersisted->state_group_after_event = new_sg;
        prev_sg = new_sg;
      } else {
        unpersisted->state_group_after_event = prev_sg;
      }
      result.emplace_back(ev, std::move(unpersisted));
    }
    return result;
  }

 private:
  std::shared_ptr<pcp::storage::controllers::StateStorageController> ctrl_;
};

// Возвращает уникальный список непустых серверов-кандидатов, исключая собственный сервер.
std::vector<std::string> deduplicate_destinations(
    const std::vector<std::string>& candidates,
    const std::function<bool(std::string_view)>& is_mine_server) {
  std::vector<std::string> out;
  std::unordered_set<std::string> seen;
  out.reserve(candidates.size());
  for (const auto& host : candidates) {
    if (host.empty()) {
      continue;
    }
    if (is_mine_server && is_mine_server(host)) {
      continue;
    }
    if (seen.insert(host).second) {
      out.push_back(host);
    }
  }
  return out;
}

// Сортирует события в топологическом порядке по рёбрам auth_events + prev_events
// (+ prev_state_events для MSC4242) с детерминированным тай-брейком по (depth, event_id).
std::vector<pcp::events::EventPtr> sort_events_topologically(
    const std::vector<pcp::events::EventPtr>& events,
    bool include_prev_events = true,
    bool include_auth_events = true) {
  std::unordered_map<std::string, pcp::events::EventPtr> by_id;
  by_id.reserve(events.size());
  for (const auto& ev : events) {
    if (ev) {
      by_id.try_emplace(ev->event_id(), ev);
    }
  }
  if (by_id.empty()) {
    return {};
  }

  // Строим граф зависимостей node -> dependencies.
  std::map<std::string, std::vector<std::string>> graph;
  std::vector<std::string> nodes;
  nodes.reserve(by_id.size());

  for (const auto& [event_id, ev] : by_id) {
    nodes.push_back(event_id);
    auto& deps = graph[event_id];
    if (include_prev_events) {
      for (const auto& prev_id : ev->prev_event_ids()) {
        if (by_id.contains(prev_id)) {
          deps.push_back(prev_id);
        }
      }
    }
    if (ev->room_version().msc4242_state_dags) {
      const auto prev_state = ev->try_prev_state_events();
      if (prev_state.has_value()) {
        for (const auto& ps_id : *prev_state) {
          if (by_id.contains(ps_id)) {
            deps.push_back(ps_id);
          }
        }
      }
    }
    if (include_auth_events && !ev->room_version().msc4242_state_dags) {
      for (const auto& auth_id : ev->auth_event_ids()) {
        if (by_id.contains(auth_id)) {
          deps.push_back(auth_id);
        }
      }
    }
  }

  std::sort(nodes.begin(), nodes.end(), [&](const std::string& a,
                                            const std::string& b) {
    const auto& eva = by_id.at(a);
    const auto& evb = by_id.at(b);
    if (eva->depth() != evb->depth()) {
      return eva->depth() < evb->depth();
    }
    return a < b;
  });

  const std::vector<std::string> sorted_ids =
      pcp::util::sorted_topologically(nodes, graph);

  std::vector<pcp::events::EventPtr> result;
  result.reserve(by_id.size());
  std::unordered_set<std::string> emitted;
  emitted.reserve(by_id.size());

  for (const auto& id : sorted_ids) {
    auto it = by_id.find(id);
    if (it != by_id.end() && emitted.insert(id).second) {
      result.push_back(it->second);
    }
  }

  // На случай циклов в некорректном удалённом графе добавляем оставшиеся события
  // в порядке возрастания depth, чтобы ни одно событие не потерялось.
  if (result.size() < by_id.size()) {
    for (const auto& id : nodes) {
      if (emitted.insert(id).second) {
        result.push_back(by_id.at(id));
      }
    }
  }

  return result;
}

// Собирает все event_id, на которые ссылается событие в auth_events или prev_state_events.
std::vector<std::string> collect_event_auth_or_state_deps(
    const pcp::events::EventBase& event) {
  std::vector<std::string> deps;
  if (event.room_version().msc4242_state_dags) {
    auto ps = event.try_prev_state_events();
    if (ps.has_value()) {
      deps.insert(deps.end(), ps->begin(), ps->end());
    }
    const auto calc_auth = event.internal_metadata().calculated_auth_event_ids();
    if (calc_auth.has_value()) {
      deps.insert(deps.end(), calc_auth->begin(), calc_auth->end());
    }
  } else {
    auto auth_ids = event.auth_event_ids();
    deps.insert(deps.end(), auth_ids.begin(), auth_ids.end());
  }
  return deps;
}

// Проверяет, следует ли считать событие отклонённым при проверке в конкретной комнате.
bool event_matches_room(const pcp::events::EventPtr& ev,
                        const std::string& room_id) noexcept {
  return ev != nullptr && ev->room_id() == room_id;
}

}  // namespace

// ============================================================================
// Глобальные метрики Prometheus (без SIOF)
// ============================================================================

pcp::metrics::Counter& received_pdu_counter() {
  static pcp::metrics::Counter counter(
      "synapse_federation_event_received_pdu",
      "Number of incoming federation PDUs received",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Histogram& received_pdu_latency_histogram() {
  static pcp::metrics::Histogram histogram(
      "synapse_federation_event_received_pdu_latency",
      "Latency in seconds between event origin_server_ts and receipt",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)},
      {0.1,
       0.25,
       0.5,
       1.0,
       2.5,
       5.0,
       10.0,
       30.0,
       60.0,
       300.0,
       600.0,
       std::numeric_limits<double>::infinity()});
  return histogram;
}

pcp::metrics::Counter& event_persist_counter() {
  static pcp::metrics::Counter counter(
      "synapse_federation_event_persist_count",
      "Number of federation events persisted",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& soft_failed_events_counter() {
  static pcp::metrics::Counter counter(
      "synapse_federation_event_soft_failed_count",
      "Number of federation events marked soft-failed",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& rejected_events_counter() {
  static pcp::metrics::Counter counter(
      "synapse_federation_event_rejected_count",
      "Number of federation events persisted as rejected",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// ============================================================================
// is_state_dag_connected (MSC4242 State DAG)
// ============================================================================

bool is_state_dag_connected(
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& state_dag,
    const std::vector<std::string>& targets,
    const std::set<std::string>& existing_events) {
  // Индексируем переданные события State DAG этой комнаты.
  std::unordered_map<std::string, pcp::events::EventPtr> dag_map;
  dag_map.reserve(state_dag.size());
  for (const auto& ev : state_dag) {
    if (!ev || ev->room_id() != room_id) {
      continue;
    }
    if (!pcp::events::event_exists_in_state_dag(*ev)) {
      continue;
    }
    dag_map.try_emplace(ev->event_id(), ev);
  }

  // Обходим граф назад от targets: каждый узел должен либо уже быть в existing_events,
  // либо быть m.room.create с пустым prev_state_events, либо иметь все prev_state_events
  // достижимыми до existing_events / m.room.create.
  std::deque<std::string> queue;
  std::unordered_set<std::string> visited;

  for (const auto& target_id : targets) {
    if (visited.insert(target_id).second) {
      queue.push_back(target_id);
    }
  }

  while (!queue.empty()) {
    const std::string current_id = std::move(queue.front());
    queue.pop_front();

    if (existing_events.contains(current_id)) {
      continue;
    }

    auto it = dag_map.find(current_id);
    if (it == dag_map.end()) {
      // Неизвестное событие, отсутствующее и в БД, и в полученном state_dag -> разрыв графа.
      return false;
    }

    const auto& ev = it->second;
    const auto prev_state_opt = ev->try_prev_state_events();
    if (!prev_state_opt.has_value()) {
      return false;
    }

    if (prev_state_opt->empty()) {
      // Единственное событие State DAG с пустым prev_state_events — m.room.create.
      if (ev->type() != pcp::api::EventTypes::Create) {
        return false;
      }
      continue;
    }

    for (const auto& parent_id : *prev_state_opt) {
      if (visited.insert(parent_id).second) {
        queue.push_back(parent_id);
      }
    }
  }

  return true;
}

// ============================================================================
// Конструктор, деструктор и вспомогательные утилиты FederationEventHandler
// ============================================================================

FederationEventHandler::FederationEventHandler(Dependencies deps)
    : deps_(std::move(deps)),
      server_name_(deps_.server_name),
      instance_name_(deps_.instance_name),
      pdu_linearizer_("fed_event_pdu", deps_.clock),
      missing_events_linearizer_("fed_event_missing", deps_.clock),
      auth_chain_linearizer_("fed_event_auth_chain", deps_.clock),
      local_room_lock_("fed_event_room_lock", deps_.clock) {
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

  if (deps_.storage_controllers && deps_.storage_controllers->state) {
    events_ctx_state_adapter_ = std::make_shared<StateControllerEventsAdapter>(
        deps_.storage_controllers->state);
  }

  if (deps_.replication_runtime.has_value()) {
    send_events_client_ =
        pcp::replication::http::ReplicationFederationSendEventsRestServlet::
            make_client(*deps_.replication_runtime);
  }
}

FederationEventHandler::~FederationEventHandler() {
  shutdown();
}

void FederationEventHandler::shutdown() {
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

bool FederationEventHandler::is_mine_id(std::string_view entity_id) const noexcept {
  if (deps_.is_mine_id) {
    return deps_.is_mine_id(entity_id);
  }
  const auto colon = entity_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return is_mine_server_name(entity_id.substr(colon + 1));
}

bool FederationEventHandler::is_mine_server_name(
    std::string_view host) const noexcept {
  if (deps_.is_mine_server_name) {
    return deps_.is_mine_server_name(host);
  }
  return host == server_name_;
}

void FederationEventHandler::spawn_background_task(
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
  // Подчищаем уже завершившиеся future, чтобы вектор не рос бесконечно.
  std::erase_if(bg_tasks_, [](const std::future<void>& f) {
    return !f.valid() ||
           f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
  });
  bg_tasks_.push_back(std::move(fut));
}

std::shared_ptr<void> FederationEventHandler::acquire_room_lock(
    const std::string& room_id) {
  if (deps_.worker_locks) {
    return deps_.worker_locks->acquire_lock("federation_room_event", room_id);
  }
  auto guard = std::make_shared<pcp::util::Linearizer::Guard>(
      local_room_lock_.queue(room_id));
  return std::static_pointer_cast<void>(std::move(guard));
}

// ============================================================================
// Очереди входящих PDU на время удалённого join (room_queues)
// ============================================================================

bool FederationEventHandler::has_room_queue(const std::string& room_id) const {
  std::lock_guard<std::mutex> lock(room_queues_mutex_);
  return room_queues_.contains(room_id);
}

void FederationEventHandler::create_room_queue(const std::string& room_id) {
  std::lock_guard<std::mutex> lock(room_queues_mutex_);
  room_queues_.try_emplace(room_id);
}

std::vector<QueuedPdu> FederationEventHandler::pop_room_queue(
    const std::string& room_id) {
  std::lock_guard<std::mutex> lock(room_queues_mutex_);
  auto it = room_queues_.find(room_id);
  if (it == room_queues_.end()) {
    return {};
  }
  std::vector<QueuedPdu> queued = std::move(it->second);
  room_queues_.erase(it);
  return queued;
}

bool FederationEventHandler::try_enqueue_pdu_if_joining(
    const std::string& room_id,
    const pcp::events::EventPtr& pdu,
    const std::string& origin) {
  std::lock_guard<std::mutex> lock(room_queues_mutex_);
  auto it = room_queues_.find(room_id);
  if (it == room_queues_.end()) {
    return false;
  }
  it->second.push_back(QueuedPdu{pdu, origin});
  return true;
}

// ============================================================================
// Вспомогательная проверка backoff при загрузке событий
// ============================================================================

void FederationEventHandler::check_pull_backoff_or_throw(
    const std::string& room_id,
    const std::vector<std::string>& event_ids) const {
  if (!deps_.store || !deps_.store->federation || event_ids.empty()) {
    return;
  }
  const auto backoff_map =
      deps_.store->federation->get_event_ids_to_not_pull_from_backoff(
          room_id, event_ids);
  if (backoff_map.empty()) {
    return;
  }

  std::vector<std::string> backed_off_ids;
  backed_off_ids.reserve(backoff_map.size());
  std::int64_t max_retry_after = 0;
  for (const auto& [eid, retry_after_ms] : backoff_map) {
    backed_off_ids.push_back(eid);
    if (retry_after_ms > max_retry_after) {
      max_retry_after = retry_after_ms;
    }
  }

  if (backed_off_ids.size() == event_ids.size()) {
    throw pcp::api::FederationPullAttemptBackoffError(
        std::move(backed_off_ids),
        "Not pulling events due to backoff",
        max_retry_after);
  }
}

// ============================================================================
// build_state_map_from_events и MSC4242 auth_event_ids
// ============================================================================

pcp::types::StateMap<std::string>
FederationEventHandler::build_state_map_from_events(
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& state_events) {
  pcp::types::StateMap<std::string> state_map;
  for (const auto& ev : state_events) {
    if (!ev || ev->room_id() != room_id || !ev->is_state()) {
      continue;
    }
    state_map.insert_or_assign(
        pcp::types::StateKey{ev->type(), *ev->state_key()}, ev->event_id());
  }
  return state_map;
}

void FederationEventHandler::compute_msc4242_auth_event_ids(
    const pcp::events::EventPtr& event,
    const pcp::types::StateMap<std::string>& prev_state_ids) {
  if (!event || !event->room_version().msc4242_state_dags) {
    return;
  }
  if (event->internal_metadata().calculated_auth_event_ids().has_value()) {
    return;
  }

  std::vector<std::string> auth_ids;
  if (deps_.event_auth_handler) {
    auth_ids = deps_.event_auth_handler->compute_auth_events(
        *event, prev_state_ids, /*for_verification=*/true);
  } else {
    const auto auth_types =
        pcp::auth_types_for_event(event->room_version(), *event);
    auth_ids.reserve(auth_types.size());
    for (const auto& key : auth_types) {
      auto it = prev_state_ids.find(key);
      if (it != prev_state_ids.end()) {
        auth_ids.push_back(it->second);
      }
    }
  }
  event->internal_metadata().set_calculated_auth_event_ids(std::move(auth_ids));
}

// ============================================================================
// on_receive_pdu — точка входа для PDU из входящей федеративной транзакции
// ============================================================================

void FederationEventHandler::on_receive_pdu(
    const std::string& origin, const pcp::events::EventPtr& event) {
  if (!event) {
    throw pcp::api::FederationError(
        "ERROR",
        pcp::api::HttpStatus::BAD_REQUEST,
        "Received null PDU",
        "");
  }

  auto span = pcp::logging::start_active_span("on_receive_pdu");
  const std::string& room_id = event->room_id();
  const std::string& event_id = event->event_id();
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);
  pcp::logging::set_tag("origin", origin);

  received_pdu_counter().labels(pcp::metrics::LabelValues{server_name_}).inc(1.0);

  // Фиксируем задержку доставки PDU относительно origin_server_ts.
  const std::int64_t now_ms = clock_->time_msec();
  if (event->origin_server_ts() > 0 && now_ms >= event->origin_server_ts()) {
    const double latency_sec =
        static_cast<double>(now_ms - event->origin_server_ts()) / 1000.0;
    received_pdu_latency_histogram()
        .labels(pcp::metrics::LabelValues{server_name_})
        .observe(latency_sec);
  }

  // Если комната сейчас в процессе удалённого join, ставим PDU в очередь room_queues_.
  if (try_enqueue_pdu_if_joining(room_id, event, origin)) {
    logger()->info(
        "Queued incoming PDU " + event_id + " in " + room_id +
        " from " + origin + " while join is in progress");
    return;
  }

  // Проверяем, что мы знаем эту комнату и состоим в ней (или принимаем событие для неё).
  if (!deps_.store || !deps_.store->room) {
    throw std::runtime_error("FederationEventHandler: DataStore is not configured");
  }

  if (deps_.store->room->is_room_blocked(room_id)) {
    logger()->info(
        "Ignoring incoming PDU " + event_id + " for blocked room " + room_id);
    throw pcp::api::FederationError(
        "ERROR",
        pcp::api::HttpStatus::FORBIDDEN,
        "Room is blocked",
        event_id,
        origin);
  }

  // Проверяем известность комнаты и валидность версии комнаты.
  try {
    (void)deps_.store->room->get_room_version(room_id);
  } catch (const pcp::api::NotFoundError&) {
    logger()->info(
        "Ignoring incoming PDU " + event_id + " for unknown room " + room_id);
    throw pcp::api::FederationError(
        "ERROR",
        pcp::api::HttpStatus::FORBIDDEN,
        "Unknown room",
        event_id,
        origin);
  } catch (const pcp::api::UnsupportedRoomVersionError& e) {
    logger()->warning(
        "Ignoring incoming PDU " + event_id + " in room " + room_id +
        " with unsupported version: " + std::string(e.what()));
    throw pcp::api::FederationError(
        "ERROR",
        pcp::api::HttpStatus::FORBIDDEN,
        "Unsupported room version",
        event_id,
        origin);
  }

  // Проверяем, что наш сервер состоит в комнате (если подключён EventAuthHandler).
  if (deps_.event_auth_handler &&
      !deps_.event_auth_handler->is_host_in_room(room_id, server_name_)) {
    logger()->info(
        "Ignoring incoming PDU " + event_id + " for room " + room_id +
        " where local server is not joined");
    throw pcp::api::FederationError(
        "ERROR",
        pcp::api::HttpStatus::FORBIDDEN,
        "Host not in room",
        event_id,
        origin);
  }

  // Проверяем серверные ACL комнаты на отправителя транзакции (origin).
  if (deps_.event_auth_handler) {
    deps_.event_auth_handler->check_host_in_room_acl(room_id, origin);
  } else if (deps_.storage_controllers && deps_.storage_controllers->state) {
    const auto acl = deps_.storage_controllers->state->get_server_acl_for_room(room_id);
    if (acl.has_value()) {
      const auto [host_no_port, port_opt] = pcp::util::parse_server_name(origin);
      (void)port_opt;
      if (!acl->server_matches_acl_event(host_no_port)) {
        throw pcp::api::FederationError(
            "ERROR",
            pcp::api::HttpStatus::FORBIDDEN,
            "Server is banned from room",
            event_id,
            origin);
      }
    }
  }

  // Сериализуем обработку PDU в рамках комнаты для предотвращения гонок
  // при подтягивании общих prev_events и вычислении состояния.
  auto room_guard = pdu_linearizer_.queue(room_id);

  // Повторная проверка room_queues_ под блокировкой (join мог начаться в момент ожидания).
  if (try_enqueue_pdu_if_joining(room_id, event, origin)) {
    return;
  }

  _process_received_pdu(origin, event);
}

// ============================================================================
// _process_received_pdu — ядро обработки входящего PDU
// ============================================================================

void FederationEventHandler::_process_received_pdu(
    const std::string& origin, const pcp::events::EventPtr& event) {
  auto span = pcp::logging::start_active_span("_process_received_pdu");
  const std::string& room_id = event->room_id();
  const std::string& event_id = event->event_id();
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);

  // 1. Быстрая проверка: видели ли мы уже это событие (не-outlier или в БД)?
  if (deps_.store->events_worker &&
      deps_.store->events_worker->have_seen_event(room_id, event_id)) {
    // Если событие ранее сохранялось только как outlier, его всё равно нужно
    // «поднять» (de-outlier) в основную ленту!
    const auto in_timeline =
        deps_.store->events_worker->have_events_in_timeline({event_id});
    if (in_timeline.contains(event_id)) {
      logger()->debug("Already persisted event " + event_id + " in " + room_id);
      return;
    }
  }

  // 2. Валидация базовых инвариантов события (глубина, версия комнаты, размер).
  if (event->depth() < 0 || event->depth() > pcp::api::MAX_DEPTH) {
    throw pcp::api::FederationError(
        "ERROR",
        pcp::api::HttpStatus::BAD_REQUEST,
        "Event depth out of range",
        event_id,
        origin);
  }

  const pcp::api::RoomVersion room_version =
      deps_.store->room->get_room_version(room_id);

  if (event->room_version().identifier != room_version.identifier) {
    logger()->warning(
        "Event " + event_id + " room_version (" +
        std::string(event->room_version().identifier) +
        ") does not match room " + room_id + " version (" +
        std::string(room_version.identifier) + ")");
  }

  // 3. Проверка глубины относительно min_depth комнаты: если событие старее
  // минимальной известной глубины, его нельзя принимать как живой PDU (должно идти через backfill).
  std::optional<std::int64_t> min_depth;
  if (deps_.store->federation) {
    min_depth = deps_.store->federation->get_min_depth(room_id);
  }
  if (min_depth.has_value() && event->depth() < *min_depth) {
    logger()->info(
        "Ignoring incoming PDU " + event_id + " with depth " +
        std::to_string(event->depth()) + " < min_depth " +
        std::to_string(*min_depth) + " in room " + room_id);
    return;
  }

  // 4. Проверяем, какие prev_events (и prev_state_events для MSC4242) уже есть в ленте.
  const std::vector<std::string> prev_event_ids = event->prev_event_ids();
  std::unordered_set<std::string> known_prev_ids;
  if (deps_.store->events_worker && !prev_event_ids.empty()) {
    known_prev_ids =
        deps_.store->events_worker->have_events_in_timeline(prev_event_ids);
  }

  std::vector<std::string> missing_prevs;
  for (const auto& prev_id : prev_event_ids) {
    if (!known_prev_ids.contains(prev_id)) {
      missing_prevs.push_back(prev_id);
    }
  }

  // 5. Если есть недостающие prev_events — запрашиваем их через /get_missing_events.
  if (!missing_prevs.empty()) {
    logger()->info(
        "Event " + event_id + " in " + room_id + " has " +
        std::to_string(missing_prevs.size()) +
        " missing prev_events: " + pcp::util::shortstr(missing_prevs));

    try {
      const auto pulled =
          _get_missing_events_for_pdu(origin, event, missing_prevs, min_depth);
      if (!pulled.empty()) {
        (void)_process_pulled_events(
            origin, room_id, pulled, room_version, /*backfilled=*/false);
      }
    } catch (const pcp::api::FederationPullAttemptBackoffError& e) {
      logger()->info(
          "Skipping missing events pull for " + event_id + " due to backoff: " +
          std::string(e.what()));
    } catch (const std::exception& e) {
      logger()->warning(
          "Failed to fetch missing events for " + event_id + " from " + origin +
          ": " + std::string(e.what()));
    }
  }

  // 6. Для комнат MSC4242 State DAG также проверяем недостающие prev_state_events.
  if (room_version.msc4242_state_dags) {
    const auto prev_state_opt = event->try_prev_state_events();
    if (prev_state_opt.has_value() && !prev_state_opt->empty()) {
      std::unordered_set<std::string> seen_state_events;
      if (deps_.store->events_worker) {
        seen_state_events = deps_.store->events_worker->have_seen_events(
            room_id, *prev_state_opt);
      }
      std::vector<std::string> missing_state_prevs;
      for (const auto& ps_id : *prev_state_opt) {
        if (!seen_state_events.contains(ps_id)) {
          missing_state_prevs.push_back(ps_id);
        }
      }
      if (!missing_state_prevs.empty()) {
        try {
          const auto state_dag_events =
              _get_missing_state_dag_events_for_pdu(
                  origin, event, missing_state_prevs);
          if (!state_dag_events.empty()) {
            const auto sorted_dag = sort_events_topologically(
                state_dag_events, /*include_prev_events=*/false,
                /*include_auth_events=*/false);
            // Сохраняем недостающие события State DAG как outliers, чтобы их
            // состояние было доступно при разрешении текущего события.
            std::vector<pcp::storage::controllers::EventPersistencePair>
                dag_pairs;
            dag_pairs.reserve(sorted_dag.size());
            for (const auto& dag_ev : sorted_dag) {
              if (!dag_ev || dag_ev->room_id() != room_id) {
                continue;
              }
              if (deps_.store->events_worker &&
                  deps_.store->events_worker->have_seen_event(
                      room_id, dag_ev->event_id())) {
                continue;
              }
              dag_ev->internal_metadata().set_outlier(true);
              auto dag_ctx = pcp::state::EventContext::for_outlier(
                  deps_.storage_controllers ? deps_.storage_controllers->state
                                            : nullptr);
              (void)_check_event_auth(origin, dag_ev, dag_ctx, false);
              dag_pairs.emplace_back(dag_ev, std::move(dag_ctx));
            }
            if (!dag_pairs.empty()) {
              (void)persist_events_and_notify(
                  room_id, dag_pairs, /*backfilled=*/false);
            }
          }
        } catch (const std::exception& e) {
          logger()->warning(
              "Failed to fetch missing MSC4242 state DAG events for " +
              event_id + " from " + origin + ": " + std::string(e.what()));
        }
      }
    }
  }

  // 7. Проверяем, что все auth_events (или prev_state_events) присутствуют в БД;
  // отсутствующие догружаем как outliers.
  const std::vector<std::string> destinations =
      deduplicate_destinations({origin}, [this](std::string_view h) {
        return is_mine_server_name(h);
      });
  ensure_auth_events_persisted(destinations, event, room_version);

  // 8. Вычисляем EventContext (с циклом повтора при PartialStateConflictError,
  // когда комната завершила un-partial-stating параллельно с обработкой PDU).
  constexpr int kMaxPartialStateRetries = 3;
  for (int attempt = 0; attempt < kMaxPartialStateRetries; ++attempt) {
    const bool is_partial_room = deps_.store->room->is_partial_state_room(room_id);
    pcp::state::EventContext context =
        _resolve_state_at_event(destinations, event, room_version, is_partial_room);

    // 9. Проверяем правила авторизации события (размер, room_version, state-independent,
    // state-dependent и EventAuthHandler). При отказе событие помечается rejected и
    // всё равно сохраняется (для предотвращения бесконечного повторного вытягивания).
    const auto rejection =
        _check_event_auth(origin, event, context, /*throw_on_auth_error=*/false);

    // 10. Если событие не отклонено — проверяем soft-fail относительно текущих extremities
    // и сторонние правила событий (third_party_event_rules).
    if (!rejection.has_value()) {
      _check_for_soft_fail(event, context);

      if (deps_.third_party_event_rules &&
          deps_.third_party_event_rules->has_check_event_allowed_callbacks()) {
        const auto [allowed, replacement] =
            deps_.third_party_event_rules->check_event_allowed(
                event, [&context]() { return context.get_prev_state_ids(); });
        (void)replacement;
        if (!allowed) {
          logger()->info(
              "Third-party event rules rejected incoming PDU " + event_id +
              " in room " + room_id + "; marking as soft-failed");
          event->internal_metadata().set_soft_failed(true);
          soft_failed_events_counter()
              .labels(pcp::metrics::LabelValues{server_name_})
              .inc(1.0);
        }
      }
    }

    // 11. Сохраняем событие и уведомляем слушателей. При гонке с un-partial-state
    // повторяем вычисление контекста в полном состоянии.
    try {
      (void)persist_event_and_notify(
          room_id, event, context, /*backfilled=*/false);
      return;
    } catch (const pcp::api::PartialStateConflictError&) {
      if (attempt + 1 >= kMaxPartialStateRetries) {
        throw;
      }
      logger()->info(
          "PartialStateConflictError while persisting " + event_id + " in " +
          room_id + "; retrying with updated room state (attempt " +
          std::to_string(attempt + 1) + ")");
    }
  }
}

// ============================================================================
// on_send_membership_event — обработка /send_join, /send_leave и /send_knock
// ============================================================================

pcp::events::EventPersistencePair
FederationEventHandler::on_send_membership_event(
    const std::string& origin, const pcp::events::EventPtr& event) {
  auto span = pcp::logging::start_active_span("on_send_membership_event");
  if (!event) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing membership event",
        pcp::api::Codes::BAD_JSON);
  }

  const std::string& room_id = event->room_id();
  const std::string& event_id = event->event_id();
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);
  pcp::logging::set_tag("origin", origin);

  if (event->type() != pcp::api::EventTypes::Member) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Not a membership event",
        pcp::api::Codes::BAD_JSON);
  }

  const std::string sender_domain = pcp::types::get_domain_from_id(event->sender());
  if (sender_domain != origin) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN,
        "Event sender domain does not match origin");
  }

  if (!event->state_key().has_value()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Membership event missing state_key",
        pcp::api::Codes::BAD_JSON);
  }

  if (event->internal_metadata().is_outlier()) {
    throw std::logic_error(
        "on_send_membership_event called with an outlier event");
  }

  if (!deps_.store || !deps_.store->room) {
    throw std::runtime_error("FederationEventHandler: DataStore is not configured");
  }

  if (deps_.store->room->is_room_blocked(room_id)) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "This room has been blocked on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  const pcp::api::RoomVersion room_version =
      deps_.store->room->get_room_version(room_id);

  // Проверяем серверные ACL комнаты перед обработкой членства.
  if (deps_.event_auth_handler) {
    deps_.event_auth_handler->check_host_in_room_acl(room_id, origin);
  } else if (deps_.storage_controllers && deps_.storage_controllers->state) {
    const auto acl = deps_.storage_controllers->state->get_server_acl_for_room(room_id);
    if (acl.has_value()) {
      const auto [host_no_port, port_opt] = pcp::util::parse_server_name(origin);
      (void)port_opt;
      if (!acl->server_matches_acl_event(host_no_port)) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN, "Server is banned from room");
      }
    }
  }

  auto room_guard = pdu_linearizer_.queue(room_id);

  // Если событие уже сохранено в ленте, возвращаем его и вычисленный контекст
  // (идемпотентность повторного вызова /send_join / /send_leave / /send_knock).
  if (deps_.store->events_worker) {
    const auto in_timeline =
        deps_.store->events_worker->have_events_in_timeline({event_id});
    if (in_timeline.contains(event_id)) {
      auto existing_ev = deps_.store->events_worker->get_event(
          event_id,
          pcp::events::EventRedactBehaviour::as_is,
          /*get_prev_content=*/false,
          /*allow_rejected=*/true,
          /*allow_none=*/true);
      if (existing_ev) {
        if (existing_ev->rejected_reason().has_value()) {
          throw pcp::api::AuthError(
              pcp::api::HttpStatus::FORBIDDEN,
              "Event was previously rejected: " + *existing_ev->rejected_reason());
        }
        pcp::state::EventContext existing_ctx = compute_context_for_event(
            {origin}, existing_ev, room_version);
        return {existing_ev, to_events_event_context(existing_ctx)};
      }
    }
  }

  // Помечаем send_on_behalf_of для рассылки события от имени удалённого сервера
  // остальным участникам комнаты (спецификация /send_join, /send_leave, /send_knock).
  event->internal_metadata().set_send_on_behalf_of(origin);

  const std::vector<std::string> destinations =
      deduplicate_destinations({origin}, [this](std::string_view h) {
        return is_mine_server_name(h);
      });

  // Догружаем недостающие prev_events и auth_events.
  const std::vector<std::string> prev_ids = event->prev_event_ids();
  if (deps_.store->events_worker && !prev_ids.empty()) {
    const auto known_prevs =
        deps_.store->events_worker->have_events_in_timeline(prev_ids);
    std::vector<std::string> missing_prevs;
    for (const auto& pid : prev_ids) {
      if (!known_prevs.contains(pid)) {
        missing_prevs.push_back(pid);
      }
    }
    if (!missing_prevs.empty()) {
      std::optional<std::int64_t> min_depth;
      if (deps_.store->federation) {
        min_depth = deps_.store->federation->get_min_depth(room_id);
      }
      try {
        const auto pulled =
            _get_missing_events_for_pdu(origin, event, missing_prevs, min_depth);
        if (!pulled.empty()) {
          (void)_process_pulled_events(
              origin, room_id, pulled, room_version, /*backfilled=*/false);
        }
      } catch (const std::exception& e) {
        logger()->warning(
            "on_send_membership_event: failed to pull missing events for " +
            event_id + " from " + origin + ": " + std::string(e.what()));
      }
    }
  }

  ensure_auth_events_persisted(destinations, event, room_version);

  // Вычисляем контекст, строго проверяем авторизацию (при отказе выбрасываем AuthError)
  // и сохраняем с повтором при PartialStateConflictError.
  constexpr int kMaxPartialStateRetries = 3;
  for (int attempt = 0; attempt < kMaxPartialStateRetries; ++attempt) {
    const bool is_partial_room = deps_.store->room->is_partial_state_room(room_id);
    pcp::state::EventContext context =
        _resolve_state_at_event(destinations, event, room_version, is_partial_room);

    // В /send_{join,leave,knock} ошибка авторизации должна возвращаться вызывающему
    // серверу как 403 M_FORBIDDEN, а не молча сохраняться как rejected!
    (void)_check_event_auth(
        origin, event, context, /*throw_on_auth_error=*/true);

    // Проверяем сторонние правила событий (third_party_event_rules).
    if (deps_.third_party_event_rules &&
        deps_.third_party_event_rules->has_check_event_allowed_callbacks()) {
      const auto [allowed, replacement] =
          deps_.third_party_event_rules->check_event_allowed(
              event, [&context]() { return context.get_prev_state_ids(); });
      (void)replacement;
      if (!allowed) {
        throw pcp::api::AuthError(
            pcp::api::HttpStatus::FORBIDDEN,
            "Membership event disallowed by third-party rules");
      }
    }

    try {
      (void)persist_event_and_notify(
          room_id, event, context, /*backfilled=*/false);
      return {event, to_events_event_context(context)};
    } catch (const pcp::api::PartialStateConflictError&) {
      if (attempt + 1 >= kMaxPartialStateRetries) {
        throw;
      }
      logger()->info(
          "PartialStateConflictError in on_send_membership_event for " +
          event_id + "; retrying");
    }
  }

  throw pcp::api::PartialStateConflictError();
}

// ============================================================================
// _get_missing_events_for_pdu и _get_missing_state_dag_events_for_pdu
// ============================================================================

std::vector<pcp::events::EventPtr>
FederationEventHandler::_get_missing_events_for_pdu(
    const std::string& origin,
    const pcp::events::EventPtr& pdu,
    const std::vector<std::string>& prev_event_ids,
    std::optional<std::int64_t> min_depth) {
  auto span = pcp::logging::start_active_span("_get_missing_events_for_pdu");
  const std::string& room_id = pdu->room_id();
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", pdu->event_id());
  pcp::logging::set_tag("origin", origin);

  if (!deps_.federation_client || is_mine_server_name(origin)) {
    return {};
  }

  // Проверяем backoff для недостающих prev_event_ids.
  check_pull_backoff_or_throw(room_id, prev_event_ids);

  auto missing_lock = missing_events_linearizer_.queue(room_id);

  // Определяем текущие forward extremities комнаты (earliest_events для /get_missing_events).
  std::vector<std::string> earliest_events;
  if (deps_.store && deps_.store->federation) {
    const auto latest_set =
        deps_.store->federation->get_latest_event_ids_in_room(room_id);
    earliest_events.assign(latest_set.begin(), latest_set.end());
  }

  const std::int64_t effective_min_depth = min_depth.value_or(0);

  std::vector<pcp::events::EventPtr> missing_events;
  try {
    missing_events = deps_.federation_client->get_missing_events(
        origin,
        room_id,
        earliest_events,
        {pdu},
        MAX_MISSING_EVENTS_PER_REQUEST,
        effective_min_depth,
        GET_MISSING_EVENTS_TIMEOUT_MS,
        /*state_dag=*/false);
  } catch (const pcp::api::HttpResponseException& e) {
    logger()->warning(
        "get_missing_events from " + origin + " for " + room_id +
        " failed with HTTP " + std::to_string(e.code) + ": " + e.msg);
    if (deps_.store && deps_.store->federation) {
      for (const auto& prev_id : prev_event_ids) {
        deps_.store->federation->record_event_failed_pull_attempt(
            room_id, prev_id, "HTTP " + std::to_string(e.code) + ": " + e.msg);
      }
    }
    return {};
  } catch (const pcp::api::RequestSendFailed& e) {
    logger()->warning(
        "get_missing_events from " + origin + " for " + room_id +
        " failed to send: " + std::string(e.what()));
    return {};
  } catch (const pcp::util::NotRetryingDestination& e) {
    logger()->debug(
        "Not calling get_missing_events on " + origin + " (backoff): " +
        std::string(e.what()));
    return {};
  }

  // Отфильтровываем события из чужих комнат, дубликаты самого pdu и уже сохранённые в ленте.
  std::vector<pcp::events::EventPtr> candidate_events;
  std::vector<std::string> candidate_ids;
  std::unordered_set<std::string> dedup;
  candidate_events.reserve(missing_events.size());
  candidate_ids.reserve(missing_events.size());

  for (const auto& ev : missing_events) {
    if (!event_matches_room(ev, room_id)) {
      continue;
    }
    if (ev->event_id() == pdu->event_id()) {
      continue;
    }
    if (min_depth.has_value() && ev->depth() < *min_depth) {
      logger()->debug(
          "Dropping missing event " + ev->event_id() + " with depth " +
          std::to_string(ev->depth()) + " < min_depth " +
          std::to_string(*min_depth));
      continue;
    }
    if (dedup.insert(ev->event_id()).second) {
      candidate_events.push_back(ev);
      candidate_ids.push_back(ev->event_id());
    }
  }

  if (candidate_events.empty()) {
    return {};
  }

  std::unordered_set<std::string> already_in_timeline;
  if (deps_.store && deps_.store->events_worker) {
    already_in_timeline =
        deps_.store->events_worker->have_events_in_timeline(candidate_ids);
  }

  std::vector<pcp::events::EventPtr> filtered;
  filtered.reserve(candidate_events.size());
  for (const auto& ev : candidate_events) {
    if (!already_in_timeline.contains(ev->event_id())) {
      filtered.push_back(ev);
    }
  }

  return sort_events_topologically(
      filtered, /*include_prev_events=*/true, /*include_auth_events=*/true);
}

std::vector<pcp::events::EventPtr>
FederationEventHandler::_get_missing_state_dag_events_for_pdu(
    const std::string& origin,
    const pcp::events::EventPtr& pdu,
    const std::vector<std::string>& missing_prev_state_event_ids) {
  auto span =
      pcp::logging::start_active_span("_get_missing_state_dag_events_for_pdu");
  const std::string& room_id = pdu->room_id();
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", pdu->event_id());

  if (!deps_.federation_client || is_mine_server_name(origin) ||
      missing_prev_state_event_ids.empty()) {
    return {};
  }

  check_pull_backoff_or_throw(room_id, missing_prev_state_event_ids);

  std::vector<std::string> earliest_state_dag;
  if (deps_.store && deps_.store->federation) {
    const auto state_extrems =
        deps_.store->federation->get_state_dag_extremities(room_id);
    earliest_state_dag.assign(state_extrems.begin(), state_extrems.end());
  }

  const std::int64_t limit =
      static_cast<std::int64_t>(pcp::api::StateDag::MAX_MISSING_EVENTS);

  std::vector<pcp::events::EventPtr> fetched;
  try {
    fetched = deps_.federation_client->get_missing_events(
        origin,
        room_id,
        earliest_state_dag,
        {pdu},
        limit,
        /*min_depth=*/0,
        GET_MISSING_EVENTS_TIMEOUT_MS,
        /*state_dag=*/true);
  } catch (const std::exception& e) {
    logger()->warning(
        "get_missing_events(state_dag=true) from " + origin + " for " +
        room_id + " failed: " + std::string(e.what()));
    return {};
  }

  std::vector<pcp::events::EventPtr> valid;
  valid.reserve(fetched.size());
  for (const auto& ev : fetched) {
    if (event_matches_room(ev, room_id) &&
        pcp::events::event_exists_in_state_dag(*ev)) {
      valid.push_back(ev);
    }
  }

  // Проверяем связность полученного MSC4242 State DAG.
  std::set<std::string> existing_set(
      earliest_state_dag.begin(), earliest_state_dag.end());
  if (!is_state_dag_connected(
          room_id, valid, missing_prev_state_event_ids, existing_set)) {
    logger()->warning(
        "Fetched MSC4242 state DAG from " + origin + " for room " + room_id +
        " is not connected to existing state DAG extremities");
  }

  return valid;
}

// ============================================================================
// _process_pulled_event и _process_pulled_events
// ============================================================================

PulledEventResult FederationEventHandler::_process_pulled_event(
    const std::string& origin,
    const pcp::events::EventPtr& event,
    const pcp::api::RoomVersion& room_version,
    bool backfilled,
    bool check_soft_fail) {
  PulledEventResult result;
  result.event = event;

  if (!event) {
    return result;
  }

  const std::string& room_id = event->room_id();
  const std::string& event_id = event->event_id();

  // Если событие уже присутствует в ленте, пропускаем повторную обработку.
  if (deps_.store && deps_.store->events_worker) {
    const auto in_timeline =
        deps_.store->events_worker->have_events_in_timeline({event_id});
    if (in_timeline.contains(event_id)) {
      result.already_persisted = true;
      return result;
    }
  }

  const std::vector<std::string> destinations =
      deduplicate_destinations({origin}, [this](std::string_view h) {
        return is_mine_server_name(h);
      });

  // Гарантируем, что auth_events события сохранены в БД (как outliers при необходимости).
  ensure_auth_events_persisted(destinations, event, room_version);

  const bool is_partial_room =
      deps_.store && deps_.store->room &&
      deps_.store->room->is_partial_state_room(room_id);

  pcp::state::EventContext context =
      _resolve_state_at_event(destinations, event, room_version, is_partial_room);

  const auto rejection =
      _check_event_auth(origin, event, context, /*throw_on_auth_error=*/false);
  if (rejection.has_value()) {
    result.rejected = true;
  } else if (check_soft_fail && !backfilled) {
    _check_for_soft_fail(event, context);
  }

  result.context = std::move(context);
  return result;
}

std::vector<pcp::events::EventPtr>
FederationEventHandler::_process_pulled_events(
    const std::string& origin,
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& events,
    const pcp::api::RoomVersion& room_version,
    bool backfilled) {
  auto span = pcp::logging::start_active_span("_process_pulled_events");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_count", static_cast<std::int64_t>(events.size()));

  if (events.empty()) {
    return {};
  }

  const auto sorted = sort_events_topologically(
      events, /*include_prev_events=*/true, /*include_auth_events=*/true);

  std::vector<pcp::events::EventPtr> persisted;
  persisted.reserve(sorted.size());

  // Обрабатываем события по порядку, чтобы каждое последующее событие видело
  // сохранённые состояния своих prev_events в БД.
  for (const auto& ev : sorted) {
    if (!event_matches_room(ev, room_id)) {
      continue;
    }

    constexpr int kMaxRetries = 3;
    for (int attempt = 0; attempt < kMaxRetries; ++attempt) {
      try {
        auto pulled_res = _process_pulled_event(
            origin,
            ev,
            room_version,
            backfilled,
            /*check_soft_fail=*/!backfilled);
        if (pulled_res.already_persisted) {
          break;
        }
        if (pulled_res.context.has_value()) {
          (void)persist_event_and_notify(
              room_id, ev, *pulled_res.context, backfilled);
          persisted.push_back(ev);
        }
        break;
      } catch (const pcp::api::PartialStateConflictError&) {
        if (attempt + 1 >= kMaxRetries) {
          throw;
        }
        logger()->info(
            "PartialStateConflictError while persisting pulled event " +
            ev->event_id() + "; retrying");
      } catch (const pcp::api::FederationPullAttemptBackoffError& e) {
        logger()->info(
            "Backoff error processing pulled event " + ev->event_id() + ": " +
            std::string(e.what()));
        break;
      } catch (const std::exception& e) {
        logger()->warning(
            "Failed to process pulled event " + ev->event_id() + " in " +
            room_id + ": " + std::string(e.what()));
        if (deps_.store && deps_.store->federation) {
          deps_.store->federation->record_event_failed_pull_attempt(
              room_id, ev->event_id(), e.what());
        }
        break;
      }
    }
  }

  return persisted;
}

// ============================================================================
// Загрузка outliers и цепочек авторизации
// ============================================================================

std::unordered_map<std::string, pcp::events::EventPtr>
FederationEventHandler::fetch_and_persist_outliers(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    const pcp::api::RoomVersion& room_version,
    bool ignore_backoff) {
  auto span = pcp::logging::start_active_span("fetch_and_persist_outliers");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("count", static_cast<std::int64_t>(event_ids.size()));

  return get_events_and_persist_outliers_internal(
      destinations, room_id, event_ids, room_version, ignore_backoff);
}

std::unordered_map<std::string, pcp::events::EventPtr>
FederationEventHandler::get_events_and_persist_outliers_internal(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    const pcp::api::RoomVersion& room_version,
    bool ignore_backoff) {
  std::unordered_map<std::string, pcp::events::EventPtr> result;
  if (event_ids.empty() || !deps_.store || !deps_.store->events_worker) {
    return result;
  }

  // Дедуплицируем входной список event_ids.
  std::vector<std::string> unique_ids;
  std::unordered_set<std::string> seen_input;
  unique_ids.reserve(event_ids.size());
  for (const auto& id : event_ids) {
    if (!id.empty() && seen_input.insert(id).second) {
      unique_ids.push_back(id);
    }
  }

  // Сначала проверяем, какие события уже есть в БД (включая rejected/outliers).
  auto existing = deps_.store->events_worker->get_events(
      unique_ids,
      pcp::events::EventRedactBehaviour::as_is,
      /*get_prev_content=*/false,
      /*allow_rejected=*/true,
      room_id);
  for (auto& [id, ev] : existing) {
    if (ev) {
      result.emplace(id, std::move(ev));
    }
  }

  std::vector<std::string> missing_ids;
  for (const auto& id : unique_ids) {
    if (!result.contains(id)) {
      missing_ids.push_back(id);
    }
  }

  if (missing_ids.empty() || !deps_.federation_client) {
    return result;
  }

  const std::vector<std::string> remote_dests =
      deduplicate_destinations(destinations, [this](std::string_view h) {
        return is_mine_server_name(h);
      });
  if (remote_dests.empty()) {
    return result;
  }

  // Фильтруем события, находящиеся в backoff (если ignore_backoff == false).
  std::vector<std::string> ids_to_pull;
  if (!ignore_backoff && deps_.store->federation) {
    const auto backoff_map =
        deps_.store->federation->get_event_ids_to_not_pull_from_backoff(
            room_id, missing_ids);
    for (const auto& id : missing_ids) {
      if (!backoff_map.contains(id)) {
        ids_to_pull.push_back(id);
      }
    }
  } else {
    ids_to_pull = std::move(missing_ids);
  }

  if (ids_to_pull.empty()) {
    return result;
  }

  // Параллельно загружаем недостающие PDU с ограничением MAX_CONCURRENT_OUTLIER_FETCHES.
  std::mutex fetched_mutex;
  std::vector<pcp::events::EventPtr> pulled_events;
  std::unordered_map<std::string, std::string> pull_origins;

  pcp::util::concurrently_execute(
      [&](const std::string& target_event_id) {
        try {
          const auto pdu_info = deps_.federation_client->get_pdu(
              remote_dests, target_event_id, room_version);
          if (!pdu_info.has_value() || !pdu_info->pdu) {
            if (deps_.store->federation) {
              deps_.store->federation->record_event_failed_pull_attempt(
                  room_id, target_event_id, "PDU not found on remote servers");
            }
            return;
          }
          if (pdu_info->pdu->room_id() != room_id) {
            logger()->warning(
                "Remote server " + pdu_info->pull_origin + " returned event " +
                target_event_id + " for wrong room " + pdu_info->pdu->room_id() +
                " (expected " + room_id + ")");
            return;
          }
          std::lock_guard<std::mutex> lock(fetched_mutex);
          pulled_events.push_back(pdu_info->pdu);
          pull_origins[pdu_info->pdu->event_id()] = pdu_info->pull_origin;
        } catch (const std::exception& e) {
          logger()->warning(
              "Failed to fetch outlier event " + target_event_id + " in " +
              room_id + ": " + std::string(e.what()));
          if (deps_.store->federation) {
            deps_.store->federation->record_event_failed_pull_attempt(
                room_id, target_event_id, e.what());
          }
        }
      },
      ids_to_pull,
      MAX_CONCURRENT_OUTLIER_FETCHES);

  if (pulled_events.empty()) {
    return result;
  }

  // Догружаем недостающие звенья цепочек авторизации для всех вытянутых событий.
  const auto auth_chain_events = _get_auth_chain_for_events(
      remote_dests, room_id, pulled_events, room_version);

  // Объединяем вытянутые события и их цепочку авторизации, сортируем топологически.
  std::vector<pcp::events::EventPtr> all_to_persist;
  all_to_persist.reserve(auth_chain_events.size() + pulled_events.size());
  for (const auto& ev : auth_chain_events) {
    if (event_matches_room(ev, room_id)) {
      all_to_persist.push_back(ev);
    }
  }
  for (const auto& ev : pulled_events) {
    if (event_matches_room(ev, room_id)) {
      all_to_persist.push_back(ev);
    }
  }

  const auto sorted_outliers = sort_events_topologically(
      all_to_persist, /*include_prev_events=*/false,
      /*include_auth_events=*/true);

  // Сохраняем пакетами как outliers с проверкой авторизации каждого события.
  const auto batches =
      pcp::util::batch_iter(sorted_outliers, PERSIST_OUTLIERS_BATCH_SIZE);
  for (const auto& batch : batches) {
    std::vector<std::string> batch_ids;
    batch_ids.reserve(batch.size());
    for (const auto& ev : batch) {
      batch_ids.push_back(ev->event_id());
    }
    const auto already_seen =
        deps_.store->events_worker->have_seen_events(room_id, batch_ids);

    std::vector<pcp::storage::controllers::EventPersistencePair> pairs;
    pairs.reserve(batch.size());
    for (const auto& ev : batch) {
      if (already_seen.contains(ev->event_id())) {
        result.try_emplace(ev->event_id(), ev);
        continue;
      }
      ev->internal_metadata().set_outlier(true);
      auto ctx = pcp::state::EventContext::for_outlier(
          deps_.storage_controllers ? deps_.storage_controllers->state : nullptr);

      std::optional<std::string> ev_origin;
      if (auto oit = pull_origins.find(ev->event_id()); oit != pull_origins.end()) {
        ev_origin = oit->second;
      } else if (!remote_dests.empty()) {
        ev_origin = remote_dests.front();
      }

      (void)_check_event_auth(ev_origin, ev, ctx, /*throw_on_auth_error=*/false);
      pairs.emplace_back(ev, std::move(ctx));
      result.try_emplace(ev->event_id(), ev);
    }

    if (!pairs.empty()) {
      (void)persist_events_and_notify(room_id, pairs, /*backfilled=*/false);
    }
  }

  return result;
}

std::vector<pcp::events::EventPtr>
FederationEventHandler::_get_auth_chain_for_events(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& events,
    const pcp::api::RoomVersion& room_version) {
  auto span = pcp::logging::start_active_span("_get_auth_chain_for_events");
  pcp::logging::set_tag("room_id", room_id);

  if (events.empty() || !deps_.federation_client || !deps_.store ||
      !deps_.store->events_worker) {
    return {};
  }

  auto auth_lock = auth_chain_linearizer_.queue(room_id);

  // Собираем все auth_events / prev_state_events, которые отсутствуют в БД и в текущем наборе.
  std::unordered_map<std::string, pcp::events::EventPtr> collected;
  for (const auto& ev : events) {
    if (ev && ev->room_id() == room_id) {
      collected.try_emplace(ev->event_id(), ev);
    }
  }

  std::deque<std::string> pending_check;
  std::unordered_set<std::string> checked_deps;
  for (const auto& ev : events) {
    if (!ev) {
      continue;
    }
    for (const auto& dep_id : collect_event_auth_or_state_deps(*ev)) {
      if (!collected.contains(dep_id) && checked_deps.insert(dep_id).second) {
        pending_check.push_back(dep_id);
      }
    }
  }

  std::vector<pcp::events::EventPtr> newly_fetched;
  // Запрашиваем /event_auth для событий, у которых не хватает зависимостей в БД.
  std::unordered_set<std::string> queried_event_auth;

  while (!pending_check.empty()) {
    std::vector<std::string> batch_ids;
    while (!pending_check.empty() && batch_ids.size() < 200) {
      batch_ids.push_back(std::move(pending_check.front()));
      pending_check.pop_front();
    }

    const auto seen_in_db =
        deps_.store->events_worker->have_seen_events(room_id, batch_ids);

    std::vector<std::string> missing_from_db;
    for (const auto& id : batch_ids) {
      if (!seen_in_db.contains(id) && !collected.contains(id)) {
        missing_from_db.push_back(id);
      }
    }
    if (missing_from_db.empty()) {
      continue;
    }

    // Сначала пробуем вытянуть целую auth-цепочку через /event_auth у первого
    // доступного удалённого сервера.
    for (const auto& missing_id : missing_from_db) {
      if (collected.contains(missing_id)) {
        continue;
      }
      if (!queried_event_auth.insert(missing_id).second) {
        continue;
      }

      bool fetched_via_auth_endpoint = false;
      for (const auto& dest : destinations) {
        if (is_mine_server_name(dest)) {
          continue;
        }
        try {
          const auto auth_chain =
              deps_.federation_client->get_event_auth(dest, room_id, missing_id);
          if (!auth_chain.empty()) {
            fetched_via_auth_endpoint = true;
            for (const auto& auth_ev : auth_chain) {
              if (!event_matches_room(auth_ev, room_id)) {
                continue;
              }
              if (collected.try_emplace(auth_ev->event_id(), auth_ev).second) {
                newly_fetched.push_back(auth_ev);
                for (const auto& sub_dep :
                     collect_event_auth_or_state_deps(*auth_ev)) {
                  if (!collected.contains(sub_dep) &&
                      checked_deps.insert(sub_dep).second) {
                    pending_check.push_back(sub_dep);
                  }
                }
              }
            }
            break;
          }
        } catch (const std::exception& e) {
          logger()->debug(
              "get_event_auth(" + dest + ", " + room_id + ", " + missing_id +
              ") failed: " + std::string(e.what()));
        }
      }

      // Если /event_auth не вернул само событие missing_id, догружаем его напрямую через get_pdu.
      if (!fetched_via_auth_endpoint || !collected.contains(missing_id)) {
        try {
          const auto pdu_info = deps_.federation_client->get_pdu(
              destinations, missing_id, room_version);
          if (pdu_info.has_value() && event_matches_room(pdu_info->pdu, room_id)) {
            if (collected.try_emplace(missing_id, pdu_info->pdu).second) {
              newly_fetched.push_back(pdu_info->pdu);
              for (const auto& sub_dep :
                   collect_event_auth_or_state_deps(*pdu_info->pdu)) {
                if (!collected.contains(sub_dep) &&
                    checked_deps.insert(sub_dep).second) {
                  pending_check.push_back(sub_dep);
                }
              }
            }
          }
        } catch (const std::exception& e) {
          logger()->warning(
              "Fallback get_pdu for auth event " + missing_id + " failed: " +
              std::string(e.what()));
        }
      }
    }
  }

  return newly_fetched;
}

void FederationEventHandler::ensure_auth_events_persisted(
    const std::vector<std::string>& destinations,
    const pcp::events::EventPtr& event,
    const pcp::api::RoomVersion& room_version) {
  if (!event || !deps_.store || !deps_.store->events_worker) {
    return;
  }

  const std::vector<std::string> deps = collect_event_auth_or_state_deps(*event);
  if (deps.empty()) {
    return;
  }

  const auto seen =
      deps_.store->events_worker->have_seen_events(event->room_id(), deps);
  std::vector<std::string> missing;
  for (const auto& dep_id : deps) {
    if (!seen.contains(dep_id)) {
      missing.push_back(dep_id);
    }
  }

  if (!missing.empty()) {
    (void)get_events_and_persist_outliers_internal(
        destinations,
        event->room_id(),
        missing,
        room_version,
        /*ignore_backoff=*/false);
  }
}

// ============================================================================
// Разрешение состояния комнаты на точке события (_resolve_state_at_event)
// ============================================================================

pcp::types::StateMap<std::string>
FederationEventHandler::fetch_remote_state_ids_at_event(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    const std::string& event_id,
    const pcp::api::RoomVersion& room_version) {
  auto span = pcp::logging::start_active_span("fetch_remote_state_ids_at_event");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);

  if (!deps_.federation_client) {
    throw pcp::api::FederationError(
        "ERROR",
        pcp::api::HttpStatus::INTERNAL_SERVER_ERROR,
        "FederationClient unavailable for remote state fetch",
        event_id);
  }

  const std::vector<std::string> remote_dests =
      deduplicate_destinations(destinations, [this](std::string_view h) {
        return is_mine_server_name(h);
      });

  std::string last_error = "No remote destinations available";

  for (const auto& dest : remote_dests) {
    try {
      // 1. Сначала пробуем лёгкий эндпоинт /state_ids.
      const auto [state_event_ids, auth_event_ids] =
          deps_.federation_client->get_room_state_ids(dest, room_id, event_id);

      std::vector<std::string> all_ids;
      all_ids.reserve(auth_event_ids.size() + state_event_ids.size());
      all_ids.insert(all_ids.end(), auth_event_ids.begin(), auth_event_ids.end());
      all_ids.insert(
          all_ids.end(), state_event_ids.begin(), state_event_ids.end());

      // Загружаем и сохраняем недостающие события состояния и auth-цепочки как outliers.
      const auto events_map = get_events_and_persist_outliers_internal(
          {dest}, room_id, all_ids, room_version, /*ignore_backoff=*/false);

      std::vector<pcp::events::EventPtr> resolved_state_events;
      resolved_state_events.reserve(state_event_ids.size());
      for (const auto& sid : state_event_ids) {
        if (auto it = events_map.find(sid); it != events_map.end() && it->second) {
          resolved_state_events.push_back(it->second);
        }
      }

      if (resolved_state_events.size() == state_event_ids.size()) {
        return build_state_map_from_events(room_id, resolved_state_events);
      }

      logger()->info(
          "Incomplete state from /state_ids on " + dest + " for " + event_id +
          " (" + std::to_string(resolved_state_events.size()) + "/" +
          std::to_string(state_event_ids.size()) +
          "); falling back to /state");
    } catch (const std::exception& e) {
      last_error = e.what();
      logger()->info(
          "get_room_state_ids(" + dest + ", " + room_id + ", " + event_id +
          ") failed: " + last_error + "; trying /state");
    }

    // 2. Откат на полный /state.
    try {
      const auto [state_events, auth_events] =
          deps_.federation_client->get_room_state(
              dest, room_id, event_id, room_version);

      std::vector<pcp::events::EventPtr> all_events;
      all_events.reserve(auth_events.size() + state_events.size());
      all_events.insert(all_events.end(), auth_events.begin(), auth_events.end());
      all_events.insert(all_events.end(), state_events.begin(), state_events.end());

      const auto sorted = sort_events_topologically(
          all_events, /*include_prev_events=*/false,
          /*include_auth_events=*/true);

      const auto batches =
          pcp::util::batch_iter(sorted, PERSIST_OUTLIERS_BATCH_SIZE);
      for (const auto& batch : batches) {
        std::vector<std::string> batch_ids;
        batch_ids.reserve(batch.size());
        for (const auto& ev : batch) {
          if (ev) {
            batch_ids.push_back(ev->event_id());
          }
        }
        const auto seen = deps_.store && deps_.store->events_worker
                              ? deps_.store->events_worker->have_seen_events(
                                    room_id, batch_ids)
                              : std::unordered_set<std::string>{};

        std::vector<pcp::storage::controllers::EventPersistencePair> pairs;
        pairs.reserve(batch.size());
        for (const auto& ev : batch) {
          if (!event_matches_room(ev, room_id) || seen.contains(ev->event_id())) {
            continue;
          }
          ev->internal_metadata().set_outlier(true);
          auto ctx = pcp::state::EventContext::for_outlier(
              deps_.storage_controllers ? deps_.storage_controllers->state
                                        : nullptr);
          (void)_check_event_auth(dest, ev, ctx, /*throw_on_auth_error=*/false);
          pairs.emplace_back(ev, std::move(ctx));
        }
        if (!pairs.empty()) {
          (void)persist_events_and_notify(room_id, pairs, /*backfilled=*/false);
        }
      }

      return build_state_map_from_events(room_id, state_events);
    } catch (const std::exception& e) {
      last_error = e.what();
      logger()->warning(
          "get_room_state(" + dest + ", " + room_id + ", " + event_id +
          ") failed: " + last_error);
    }
  }

  throw pcp::api::FederationError(
      "ERROR",
      pcp::api::HttpStatus::BAD_GATEWAY,
      "Failed to retrieve remote state at event: " + last_error,
      event_id);
}

pcp::state::EventContext FederationEventHandler::compute_context_for_event(
    const std::vector<std::string>& destinations,
    const pcp::events::EventPtr& event,
    const pcp::api::RoomVersion& room_version,
    const std::optional<pcp::types::StateMap<std::string>>&
        explicit_prev_state_ids,
    std::optional<bool> partial_state_override) {
  if (!deps_.state_handler) {
    throw std::runtime_error(
        "FederationEventHandler: StateHandler is not configured");
  }

  if (explicit_prev_state_ids.has_value()) {
    compute_msc4242_auth_event_ids(event, *explicit_prev_state_ids);
    if (explicit_prev_state_ids->empty()) {
      // StateHandler::calculate_context_info запрещает передавать partial_state
      // при пустом state_ids_before_event (вычисляет его из prev_events).
      return deps_.state_handler->compute_event_context(
          *event, std::nullopt, std::nullopt);
    }
    return deps_.state_handler->compute_event_context(
        *event, explicit_prev_state_ids, partial_state_override.value_or(false));
  }

  // Для комнат MSC4242 State DAG состояние определяется разрешением по prev_state_events.
  if (room_version.msc4242_state_dags) {
    const auto prev_state_opt = event->try_prev_state_events();
    if (prev_state_opt.has_value()) {
      if (prev_state_opt->empty()) {
        pcp::types::StateMap<std::string> empty_state;
        compute_msc4242_auth_event_ids(event, empty_state);
        return deps_.state_handler->compute_event_context(
            *event, std::nullopt, std::nullopt);
      }

      // Если для всех prev_state_events уже есть state_group, StateHandler разрешит их.
      const auto resolved_state = deps_.state_handler->compute_state_after_events(
          event->room_id(), *prev_state_opt, std::nullopt,
          /*await_full_state=*/false);
      compute_msc4242_auth_event_ids(event, resolved_state);
      if (resolved_state.empty()) {
        return deps_.state_handler->compute_event_context(
            *event, std::nullopt, std::nullopt);
      }
      return deps_.state_handler->compute_event_context(
          *event, resolved_state, partial_state_override.value_or(false));
    }
  }

  // Обычный путь: проверяем наличие всех prev_events в ленте (с state_group).
  const std::vector<std::string> prev_ids = event->prev_event_ids();
  if (prev_ids.empty()) {
    // m.room.create (без prev_events) имеет пустое состояние до события.
    return deps_.state_handler->compute_event_context(
        *event, std::nullopt, std::nullopt);
  }

  std::unordered_set<std::string> known_prev_ids;
  if (deps_.store && deps_.store->events_worker) {
    known_prev_ids =
        deps_.store->events_worker->have_events_in_timeline(prev_ids);
  }

  bool all_prevs_known = (known_prev_ids.size() == prev_ids.size());
  if (all_prevs_known && deps_.storage_controllers &&
      deps_.storage_controllers->state) {
    try {
      const auto sg_map =
          deps_.storage_controllers->state->get_state_group_for_events(
              prev_ids, /*await_full_state=*/false);
      all_prevs_known = (sg_map.size() == prev_ids.size());
    } catch (const std::exception&) {
      all_prevs_known = false;
    }
  }

  if (all_prevs_known) {
    // При вычислении из prev_events StateHandler сам определяет partial_state
    // по get_partial_state_events(prev_ids) и требует partial_state == nullopt.
    return deps_.state_handler->compute_event_context(
        *event, std::nullopt, std::nullopt);
  }

  // Часть prev_events отсутствует локально: запрашиваем состояние перед событием
  // у удалённого сервера (и объединяем с локальным состоянием известных prev_events
  // через State Resolution).
  std::vector<pcp::state::StateMap> state_sets;
  if (!known_prev_ids.empty()) {
    std::vector<std::string> known_vec(
        known_prev_ids.begin(), known_prev_ids.end());
    try {
      state_sets.push_back(deps_.state_handler->compute_state_after_events(
          event->room_id(), known_vec, std::nullopt,
          /*await_full_state=*/false));
    } catch (const std::exception& e) {
      logger()->debug(
          "Could not compute local state for known prevs of " +
          event->event_id() + ": " + std::string(e.what()));
    }
  }

  const auto remote_state = fetch_remote_state_ids_at_event(
      destinations, event->room_id(), event->event_id(), room_version);
  state_sets.push_back(remote_state);

  pcp::types::StateMap<std::string> resolved_prev_state;
  if (state_sets.size() == 1) {
    resolved_prev_state = std::move(state_sets.front());
  } else {
    resolved_prev_state = deps_.state_handler->resolve_events(
        event->room_id(), room_version, state_sets);
  }

  compute_msc4242_auth_event_ids(event, resolved_prev_state);
  if (resolved_prev_state.empty()) {
    return deps_.state_handler->compute_event_context(
        *event, std::nullopt, std::nullopt);
  }
  return deps_.state_handler->compute_event_context(
      *event, resolved_prev_state, partial_state_override.value_or(false));
}

pcp::state::EventContext FederationEventHandler::_resolve_state_at_event(
    const std::vector<std::string>& destinations,
    const pcp::events::EventPtr& event,
    const pcp::api::RoomVersion& room_version,
    bool is_partial_state_room) {
  auto span = pcp::logging::start_active_span("_resolve_state_at_event");
  pcp::logging::set_tag("room_id", event->room_id());
  pcp::logging::set_tag("event_id", event->event_id());
  pcp::logging::set_tag("is_partial_state_room", is_partial_state_room);

  // Для partial-state комнаты контекст помечается partial_state = true, если
  // хотя бы одно из prev_events также partial_state либо сама комната ещё не досинхронизирована.
  std::optional<bool> partial_flag =
      is_partial_state_room ? std::optional<bool>(true) : std::nullopt;

  return compute_context_for_event(
      destinations, event, room_version, std::nullopt, partial_flag);
}

// ============================================================================
// Проверка авторизации и soft-fail (_check_event_auth, _check_for_soft_fail)
// ============================================================================

std::optional<std::string> FederationEventHandler::_check_event_auth(
    const std::optional<std::string>& origin,
    const pcp::events::EventPtr& event,
    pcp::state::EventContext& context,
    bool throw_on_auth_error) {
  auto span = pcp::logging::start_active_span("_check_event_auth");
  pcp::logging::set_tag("room_id", event->room_id());
  pcp::logging::set_tag("event_id", event->event_id());

  auto handle_rejection = [&](std::string_view reason,
                              const std::string& detail_msg,
                              const std::exception_ptr& eptr)
      -> std::optional<std::string> {
    if (throw_on_auth_error && eptr) {
      std::rethrow_exception(eptr);
    }
    logger()->warning(
        "Rejecting event " + event->event_id() + " in room " +
        event->room_id() +
        (origin.has_value() ? (" from " + *origin) : std::string{}) + ": " +
        detail_msg + " (reason=" + std::string(reason) + ")");
    context.rejected = std::string(reason);
    event->internal_metadata().set_rejected_reason(context.rejected);
    rejected_events_counter()
        .labels(pcp::metrics::LabelValues{server_name_})
        .inc(1.0);
    return context.rejected;
  };

  try {
    // 1. Проверка ограничений размера и соответствия версии комнаты.
    pcp::validate_event_for_room_version(*event);

    // 2. State-independent проверка правил авторизации (m.room.create, дубликаты
    // auth_events, типы auth_events, отсутствие отклонённых auth_events и MSC4242 prev_state).
    DataStoreEventSourceAdapter event_source(deps_.store);
    pcp::check_state_independent_auth_rules(event_source, *event);

    // 3. Проверка правил авторизации, зависящих от состояния:
    // - для outlier-событий (без состояния комнаты) — проверяем по собственным auth_events;
    // - для событий с вычисленным контекстом — сначала по auth_events, затем по контексту.
    if (event->internal_metadata().is_outlier()) {
      pcp::check_auth_rules_for_event(event_source, *event);
    } else {
      // Сначала проверяем против собственных auth_events события (спецификация Matrix шаг 4).
      pcp::check_auth_rules_for_event(event_source, *event);

      // Для MSC4242 State DAG auth_events вычисляются прямо из состояния до события,
      // поэтому шаг 4 совпадает с шагом 5.
      if (!pcp::events::supports_msc4242_state_dag(*event)) {
        // Шаг 5 спецификации: проверяем против разрешённого состояния до события.
        // В partial-state комнате объединяем локальное частичное состояние с
        // заявленными auth_events через State Resolution, чтобы баны и правила
        // гарантированно применялись.
        pcp::types::StateMap<std::string> state_for_auth_ids;
        if (context.partial_state && deps_.state_handler && deps_.store &&
            deps_.store->events_worker) {
          const auto local_state_ids = context.get_prev_state_ids();
          const auto claimed_events = deps_.store->events_worker->get_events(
              event->auth_event_ids(),
              pcp::events::EventRedactBehaviour::as_is,
              /*get_prev_content=*/false,
              /*allow_rejected=*/false);
          pcp::types::StateMap<std::string> claimed_state_ids;
          for (const auto& [cid, cev] : claimed_events) {
            (void)cid;
            if (cev && cev->is_state()) {
              claimed_state_ids.insert_or_assign(
                  pcp::types::StateKey{cev->type(), *cev->state_key()},
                  cev->event_id());
            }
          }
          std::vector<pcp::state::StateMap> sets_to_resolve{
              local_state_ids, claimed_state_ids};
          state_for_auth_ids = deps_.state_handler->resolve_events(
              event->room_id(), event->room_version(), sets_to_resolve);
        } else {
          state_for_auth_ids = context.get_prev_state_ids();
        }

        const auto auth_types =
            pcp::auth_types_for_event(event->room_version(), *event);
        std::vector<std::string> needed_ids;
        needed_ids.reserve(auth_types.size());
        for (const auto& state_key : auth_types) {
          auto it = state_for_auth_ids.find(state_key);
          if (it != state_for_auth_ids.end()) {
            needed_ids.push_back(it->second);
          }
        }
        pcp::AuthEventsMap state_auth_map;
        if (!needed_ids.empty() && deps_.store && deps_.store->events_worker) {
          const auto fetched = deps_.store->events_worker->get_events(
              needed_ids,
              pcp::events::EventRedactBehaviour::as_is,
              /*get_prev_content=*/false,
              /*allow_rejected=*/false);
          for (const auto& [eid, auth_ev] : fetched) {
            (void)eid;
            if (auth_ev && auth_ev->is_state()) {
              state_auth_map.try_emplace(
                  pcp::types::StateKey{auth_ev->type(), *auth_ev->state_key()},
                  auth_ev);
            }
          }
        }
        pcp::check_state_dependent_auth_rules(*event, state_auth_map);
      }
    }

    return std::nullopt;
  } catch (const pcp::api::EventSizeError& e) {
    if (e.unpersistable) {
      throw;
    }
    return handle_rejection(
        pcp::api::RejectedReason::OVERSIZED_EVENT,
        e.what(),
        std::current_exception());
  } catch (const pcp::api::AuthError& e) {
    return handle_rejection(
        pcp::api::RejectedReason::AUTH_ERROR,
        e.what(),
        std::current_exception());
  } catch (const pcp::api::SynapseError& e) {
    if (e.code == pcp::api::HttpStatus::FORBIDDEN ||
        e.code == pcp::api::HttpStatus::BAD_REQUEST) {
      return handle_rejection(
          pcp::api::RejectedReason::AUTH_ERROR,
          e.what(),
          std::current_exception());
    }
    throw;
  }
}

void FederationEventHandler::_check_for_soft_fail(
    const pcp::events::EventPtr& event,
    const pcp::state::EventContext& context) {
  auto span = pcp::logging::start_active_span("_check_for_soft_fail");
  if (!event || event->internal_metadata().is_outlier() ||
      event->internal_metadata().is_soft_failed() ||
      context.rejected.has_value()) {
    return;
  }

  // В комнатах с partial state пропускаем проверку soft-fail, т.к. текущее состояние
  // на extremities может не содержать удалённых участников.
  if (context.partial_state) {
    return;
  }

  // Событие m.room.create (без prev_events) никогда не soft-fail-ится.
  const std::string& room_id = event->room_id();
  if (event->prev_event_ids().empty() ||
      event->type() == pcp::api::EventTypes::Create) {
    return;
  }

  if (!deps_.store || !deps_.store->federation || !deps_.state_handler) {
    return;
  }

  // Получаем текущие forward extremities комнаты (или State DAG extremities для MSC4242).
  std::vector<std::string> extremities;
  if (event->room_version().msc4242_state_dags) {
    const auto sd_extrems =
        deps_.store->federation->get_state_dag_extremities(room_id);
    extremities.assign(sd_extrems.begin(), sd_extrems.end());
  } else {
    const auto fwd_extrems =
        deps_.store->federation->get_latest_event_ids_in_room(room_id);
    extremities.assign(fwd_extrems.begin(), fwd_extrems.end());
  }

  if (extremities.empty()) {
    return;
  }

  // Вычисляем объединённое состояние на текущих extremities и проверяем,
  // авторизовано ли событие относительно этого состояния.
  try {
    const auto current_state_ids =
        deps_.state_handler->compute_state_after_events(
            room_id, extremities, std::nullopt, /*await_full_state=*/false);

    const auto auth_types =
        pcp::auth_types_for_event(event->room_version(), *event);
    std::vector<std::string> needed_ids;
    needed_ids.reserve(auth_types.size());
    for (const auto& state_key : auth_types) {
      auto it = current_state_ids.find(state_key);
      if (it != current_state_ids.end()) {
        needed_ids.push_back(it->second);
      }
    }

    pcp::AuthEventsMap current_auth_map;
    if (!needed_ids.empty() && deps_.store->events_worker) {
      const auto fetched = deps_.store->events_worker->get_events(
          needed_ids,
          pcp::events::EventRedactBehaviour::as_is,
          /*get_prev_content=*/false,
          /*allow_rejected=*/false);
      for (const auto& [eid, auth_ev] : fetched) {
        (void)eid;
        if (auth_ev && auth_ev->is_state()) {
          current_auth_map.try_emplace(
              pcp::types::StateKey{auth_ev->type(), *auth_ev->state_key()},
              auth_ev);
        }
      }
    }

    pcp::check_state_dependent_auth_rules(*event, current_auth_map);
  } catch (const pcp::api::AuthError& e) {
    logger()->info(
        "Soft-failing event " + event->event_id() + " in room " + room_id +
        " as it fails auth against current extremities: " +
        std::string(e.what()));
    event->internal_metadata().set_soft_failed(true);
    soft_failed_events_counter()
        .labels(pcp::metrics::LabelValues{server_name_})
        .inc(1.0);
  } catch (const std::exception& e) {
    logger()->warning(
        "Error checking soft-fail for event " + event->event_id() + " in " +
        room_id + ": " + std::string(e.what()));
  }
}

// ============================================================================
// Сохранение и уведомление (persist_events_and_notify)
// ============================================================================

std::int64_t FederationEventHandler::persist_event_and_notify(
    const std::string& room_id,
    const pcp::events::EventPtr& event,
    const pcp::state::EventContext& context,
    bool backfilled) {
  std::vector<pcp::storage::controllers::EventPersistencePair> single;
  single.emplace_back(event, context);
  return persist_events_and_notify(room_id, single, backfilled);
}

std::int64_t FederationEventHandler::persist_events_and_notify(
    const std::string& room_id,
    const std::vector<pcp::storage::controllers::EventPersistencePair>&
        event_and_contexts,
    bool backfilled) {
  return _persist_events_and_notify(room_id, event_and_contexts, backfilled);
}

std::int64_t FederationEventHandler::_persist_events_and_notify(
    const std::string& room_id,
    const std::vector<pcp::storage::controllers::EventPersistencePair>&
        event_and_contexts,
    bool backfilled) {
  auto span = pcp::logging::start_active_span("_persist_events_and_notify");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag(
      "event_count", static_cast<std::int64_t>(event_and_contexts.size()));
  pcp::logging::set_tag("backfilled", backfilled);

  if (event_and_contexts.empty()) {
    return deps_.store ? deps_.store->get_room_max_stream_ordering() : 0;
  }

  // 1. Проверяем, обслуживает ли текущий инстанс запись событий для этой комнаты.
  // Если запись шардирована на другой event-writer воркер — проксируем через
  // ReplicationFederationSendEventsRestServlet.
  bool handle_locally = true;
  std::string target_writer = instance_name_;
  if (deps_.config != nullptr) {
    target_writer = deps_.config->worker.events_shard_config.get_instance(room_id);
    handle_locally = (target_writer == instance_name_);
  }

  if (!handle_locally) {
    if (!send_events_client_) {
      throw std::runtime_error(
          "FederationEventHandler: room " + room_id +
          " is assigned to event writer '" + target_writer +
          "', but replication client is not configured");
    }
    const pcp::Json resp = send_events_client_(
        room_id, event_and_contexts, backfilled, target_writer);
    return resp.value("max_stream_id", std::int64_t{0});
  }

  // 2. Вычисляем push-действия и записываем их в event_push_actions_staging
  // для не-backfill и не-soft-failed событий (как в synapse/handlers/federation_event.py).
  std::vector<std::string> staged_push_event_ids;
  if (!backfilled && deps_.bulk_push_rule_evaluator &&
      deps_.bulk_push_rule_evaluator->should_calculate_push_rules()) {
    std::vector<pcp::push::PushEventPersistencePair> push_batch;
    push_batch.reserve(event_and_contexts.size());
    for (const auto& [ev, ctx] : event_and_contexts) {
      if (!ev || ctx.rejected.has_value() ||
          ev->internal_metadata().is_soft_failed()) {
        continue;
      }
      if (!ev->internal_metadata().is_notifiable()) {
        continue;
      }
      push_batch.push_back(pcp::push::PushEventPersistencePair{
          ev, std::make_shared<StateEventContextPushAdapter>(ctx)});
      staged_push_event_ids.push_back(ev->event_id());
    }
    if (!push_batch.empty()) {
      deps_.bulk_push_rule_evaluator->action_for_events_by_user(push_batch);
    }
  }

  // Вспомогательная очистка event_push_actions_staging при любой ошибке сохранения.
  auto cleanup_staging = [&]() noexcept {
    if (!deps_.store || !deps_.store->push_actions ||
        staged_push_event_ids.empty()) {
      return;
    }
    for (const auto& eid : staged_push_event_ids) {
      try {
        deps_.store->push_actions->remove_push_actions_from_staging(eid);
      } catch (...) {
      }
    }
  };

  // 3. Сохраняем пакет событий через EventsPersistenceStorageController.
  std::vector<pcp::events::EventPtr> persisted_events;
  pcp::types::RoomStreamToken max_stream_token;
  try {
    if (!deps_.storage_controllers || !deps_.storage_controllers->persistence) {
      throw std::runtime_error(
          "FederationEventHandler: EventsPersistenceStorageController is not configured");
    }

    auto [events_out, token_out] =
        deps_.storage_controllers->persistence->persist_events(
            event_and_contexts, backfilled);
    persisted_events = std::move(events_out);
    max_stream_token = std::move(token_out);
  } catch (...) {
    cleanup_staging();
    throw;
  }

  event_persist_counter()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc(static_cast<double>(persisted_events.size()));

  // 4. Прогреваем кэш joined_hosts для сохранённых событий.
  if (deps_.event_creation_handler) {
    deps_.event_creation_handler->cache_joined_hosts_for_events(
        event_and_contexts);
  }

  // 5. Уведомляем Notifier о новых (не-backfill и не-outlier либо out-of-band membership) событиях.
  if (!backfilled && deps_.notifier && !persisted_events.empty()) {
    std::vector<
        std::pair<pcp::events::EventPtr, pcp::types::PersistedEventPosition>>
        notify_pairs;
    notify_pairs.reserve(persisted_events.size());

    for (const auto& ev : persisted_events) {
      if (!ev) {
        continue;
      }
      if (ev->internal_metadata().is_outlier() &&
          !ev->internal_metadata().is_out_of_band_membership()) {
        continue;
      }
      const auto stream_ord = ev->internal_metadata().stream_ordering();
      if (!stream_ord.has_value()) {
        continue;
      }
      pcp::types::PersistedEventPosition pos(
          ev->internal_metadata().instance_name().value_or(instance_name_),
          *stream_ord);
      notify_pairs.emplace_back(ev, std::move(pos));
    }

    if (!notify_pairs.empty()) {
      deps_.notifier->on_new_room_events(notify_pairs, max_stream_token);
    }
  }

  // 6. Пост-хуки после сохранения: инвалидация ServerACL, гостевой кик,
  // E2EE-устройства, расписание истечения событий (MSC2228).
  run_post_persist_hooks(room_id, event_and_contexts, backfilled);

  return max_stream_token.stream;
}

void FederationEventHandler::run_post_persist_hooks(
    const std::string& room_id,
    const std::vector<pcp::storage::controllers::EventPersistencePair>&
        events_and_contexts,
    bool backfilled) {
  bool server_acl_changed = false;
  bool guest_access_restricted = false;
  std::vector<std::string> remote_users_to_resync;

  for (const auto& [ev, ctx] : events_and_contexts) {
    if (!ev || ctx.rejected.has_value() ||
        ev->internal_metadata().is_soft_failed()) {
      continue;
    }

    // Инвалидация кэша m.room.server_acl.
    if (ev->is_state() && ev->type() == pcp::api::EventTypes::ServerACL &&
        ev->state_key() == "") {
      server_acl_changed = true;
    }

    // При изменении m.room.guest_access на значение, отличное от can_join,
    // необходимо исключить локальных гостевых пользователей из комнаты.
    if (!backfilled && !ev->internal_metadata().is_outlier() &&
        ev->is_state() && ev->type() == pcp::api::EventTypes::GuestAccess &&
        ev->state_key() == "") {
      const auto ga_it = ev->content().find(
          std::string(pcp::api::EventContentFields::GUEST_ACCESS));
      if (ga_it == ev->content().end() || !ga_it->is_string() ||
          ga_it->get_ref<const std::string&>() !=
              pcp::api::GuestAccess::CAN_JOIN) {
        guest_access_restricted = true;
      }
    }

    // При вступлении удалённого пользователя в комнату (или получении m.room.encrypted
    // от удалённого пользователя с пустым кэшем устройств) помечаем кэш устройств
    // устаревшим и при необходимости инициируем фоновую ресинхронизацию.
    if (!backfilled && !ev->internal_metadata().is_outlier() &&
        deps_.store && deps_.store->devices) {
      if (ev->type() == pcp::api::EventTypes::Member &&
          ev->membership() == std::string(pcp::api::Membership::JOIN) &&
          ev->state_key().has_value() && !is_mine_id(*ev->state_key())) {
        remote_users_to_resync.push_back(*ev->state_key());
      } else if (ev->type() == pcp::api::EventTypes::Encrypted &&
                 !is_mine_id(ev->sender())) {
        const auto cached =
            deps_.store->devices->get_cached_devices_for_user(ev->sender());
        if (cached.empty()) {
          remote_users_to_resync.push_back(ev->sender());
        }
      }
    }

    // Планирование истечения события с org.matrix.self_destruct_after (MSC2228).
    if (!ev->internal_metadata().is_outlier() && deps_.message_handler) {
      if (ev->content().contains(
              std::string(pcp::api::EventContentFields::SELF_DESTRUCT_AFTER))) {
        try {
          deps_.message_handler->maybe_schedule_expiry(ev);
        } catch (const std::exception& e) {
          logger()->warning(
              "Failed to schedule expiry for event " + ev->event_id() + ": " +
              std::string(e.what()));
        }
      }
    }
  }

  if (server_acl_changed && deps_.storage_controllers &&
      deps_.storage_controllers->state) {
    deps_.storage_controllers->state->invalidate_server_acl_for_room(room_id);
  }

  if (guest_access_restricted && deps_.room_member_handler &&
      deps_.storage_controllers && deps_.storage_controllers->state) {
    try {
      const auto current_state =
          deps_.storage_controllers->state->get_current_state(
              room_id, std::nullopt, /*await_full_state=*/false);
      std::vector<pcp::events::EventPtr> state_events;
      state_events.reserve(current_state.size());
      for (const auto& [k, sev] : current_state) {
        (void)k;
        if (sev) {
          state_events.push_back(sev);
        }
      }
      deps_.room_member_handler->kick_guest_users(state_events);
    } catch (const std::exception& e) {
      logger()->warning(
          "Failed to kick guest users in " + room_id + ": " +
          std::string(e.what()));
    }
  }

  if (!remote_users_to_resync.empty() && deps_.store && deps_.store->devices) {
    std::sort(remote_users_to_resync.begin(), remote_users_to_resync.end());
    remote_users_to_resync.erase(
        std::unique(remote_users_to_resync.begin(), remote_users_to_resync.end()),
        remote_users_to_resync.end());
    try {
      deps_.store->devices->mark_remote_users_device_caches_as_stale(
          remote_users_to_resync);
    } catch (const std::exception& e) {
      logger()->warning(
          "Failed to mark remote device caches stale: " + std::string(e.what()));
    }
    if (deps_.device_list_updater) {
      auto updater = deps_.device_list_updater;
      auto users = std::move(remote_users_to_resync);
      spawn_background_task(
          "resync_remote_device_lists",
          [updater = std::move(updater), users = std::move(users)]() {
            try {
              (void)updater->multi_user_device_resync(users);
            } catch (const std::exception& e) {
              logger()->warning(
                  "Background multi_user_device_resync failed: " +
                  std::string(e.what()));
            }
          });
    }
  }
}

// ============================================================================
// persist_auth_tree — сохранение дерева авторизации и состояния при join
// ============================================================================

PersistAuthTreeResult FederationEventHandler::persist_auth_tree(
    const std::string& origin,
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& auth_events,
    const std::vector<pcp::events::EventPtr>& state,
    const pcp::events::EventPtr& join_event,
    const pcp::api::RoomVersion& room_version,
    bool partial_state,
    const std::optional<std::vector<pcp::events::EventPtr>>& state_dag) {
  auto span = pcp::logging::start_active_span("persist_auth_tree");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("origin", origin);
  pcp::logging::set_tag("partial_state", partial_state);

  if (!join_event) {
    throw std::invalid_argument("persist_auth_tree: join_event is null");
  }

  // 1. Собираем и дедуплицируем все события дерева (auth_chain + state + MSC4242 state_dag).
  std::unordered_map<std::string, pcp::events::EventPtr> tree_map;
  auto add_to_tree = [&](const std::vector<pcp::events::EventPtr>& list) {
    for (const auto& ev : list) {
      if (!event_matches_room(ev, room_id)) {
        continue;
      }
      if (ev->event_id() == join_event->event_id()) {
        continue;
      }
      tree_map.try_emplace(ev->event_id(), ev);
    }
  };

  add_to_tree(auth_events);
  add_to_tree(state);
  if (state_dag.has_value()) {
    add_to_tree(*state_dag);
  }

  // 2. Для MSC4242 State DAG проверяем связность графа состояния до m.room.create.
  if (room_version.msc4242_state_dags && state_dag.has_value()) {
    const auto prev_state_opt = join_event->try_prev_state_events();
    if (prev_state_opt.has_value() && !prev_state_opt->empty()) {
      if (!is_state_dag_connected(
              room_id, *state_dag, *prev_state_opt, /*existing_events=*/{})) {
        throw pcp::api::FederationError(
            "ERROR",
            pcp::api::HttpStatus::BAD_GATEWAY,
            "State DAG returned from send_join is not connected to m.room.create",
            join_event->event_id(),
            origin);
      }
    }
  }

  std::vector<pcp::events::EventPtr> tree_events;
  tree_events.reserve(tree_map.size());
  for (const auto& [id, ev] : tree_map) {
    (void)id;
    tree_events.push_back(ev);
  }

  // 3. Сортируем дерево топологически и сохраняем как outliers пакетами.
  const auto sorted_tree = sort_events_topologically(
      tree_events, /*include_prev_events=*/false,
      /*include_auth_events=*/true);

  const auto batches =
      pcp::util::batch_iter(sorted_tree, PERSIST_OUTLIERS_BATCH_SIZE);
  for (const auto& batch : batches) {
    std::vector<std::string> batch_ids;
    batch_ids.reserve(batch.size());
    for (const auto& ev : batch) {
      batch_ids.push_back(ev->event_id());
    }

    const auto seen = deps_.store && deps_.store->events_worker
                          ? deps_.store->events_worker->have_seen_events(
                                room_id, batch_ids)
                          : std::unordered_set<std::string>{};

    std::vector<pcp::storage::controllers::EventPersistencePair> pairs;
    pairs.reserve(batch.size());
    for (const auto& ev : batch) {
      if (seen.contains(ev->event_id())) {
        continue;
      }
      ev->internal_metadata().set_outlier(true);
      auto ctx = pcp::state::EventContext::for_outlier(
          deps_.storage_controllers ? deps_.storage_controllers->state : nullptr);
      (void)_check_event_auth(origin, ev, ctx, /*throw_on_auth_error=*/false);
      pairs.emplace_back(ev, std::move(ctx));
    }

    if (!pairs.empty()) {
      (void)persist_events_and_notify(room_id, pairs, /*backfilled=*/false);
    }
  }

  // 4. Формируем карту состояния комнаты до join_event из проверенных state-событий.
  pcp::types::StateMap<std::string> state_ids_before_join =
      build_state_map_from_events(room_id, state);

  // Удаляем из state_ids_before_join само join_event, если удалённый сервер включил его в state.
  if (join_event->is_state()) {
    const pcp::types::StateKey join_key{
        join_event->type(), *join_event->state_key()};
    auto it = state_ids_before_join.find(join_key);
    if (it != state_ids_before_join.end() &&
        it->second == join_event->event_id()) {
      state_ids_before_join.erase(it);
    }
  }

  // 5. Вычисляем контекст для join_event и проверяем его авторизацию.
  // Удалённый сервер сам отвечает за рассылку join_event остальной федерации,
  // поэтому отключаем proactively_send (как в process_remote_join).
  join_event->internal_metadata().set_outlier(false);
  join_event->internal_metadata().set_proactively_send(false);
  pcp::state::EventContext join_ctx = compute_context_for_event(
      {origin},
      join_event,
      room_version,
      state_ids_before_join,
      partial_state);

  (void)_check_event_auth(
      origin, join_event, join_ctx, /*throw_on_auth_error=*/true);

  const std::int64_t max_stream = persist_event_and_notify(
      room_id, join_event, join_ctx, /*backfilled=*/false);

  PersistAuthTreeResult result;
  result.event_id = join_event->event_id();
  result.stream_ordering = max_stream;
  result.join_event_context = std::move(join_ctx);
  return result;
}

// ============================================================================
// backfill_event_id — точечная дозагрузка одного события как не-outlier
// ============================================================================

pcp::federation::PulledPduInfo FederationEventHandler::backfill_event_id(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    const std::string& event_id) {
  auto span = pcp::logging::start_active_span("backfill_event_id");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("event_id", event_id);

  logger()->info("backfill_event_id: event_id=" + event_id);

  if (!deps_.store || !deps_.store->room || !deps_.federation_client) {
    throw std::runtime_error(
        "FederationEventHandler::backfill_event_id: required dependencies not configured");
  }

  const pcp::api::RoomVersion room_version =
      deps_.store->room->get_room_version(room_id);

  const std::vector<std::string> remote_dests =
      deduplicate_destinations(destinations, [this](std::string_view h) {
        return is_mine_server_name(h);
      });

  const auto pulled_pdu_info =
      deps_.federation_client->get_pdu(remote_dests, event_id, room_version);

  if (!pulled_pdu_info.has_value() || !pulled_pdu_info->pdu) {
    throw pcp::api::FederationError(
        "ERROR",
        pcp::api::HttpStatus::NOT_FOUND,
        "Unable to find event_id=" + event_id +
            " from remote servers to backfill.",
        event_id);
  }

  if (pulled_pdu_info->pdu->room_id() != room_id) {
    throw pcp::api::FederationError(
        "ERROR",
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Remote server returned event for wrong room during backfill_event_id",
        event_id,
        pulled_pdu_info->pull_origin);
  }

  // Сохраняем загруженное событие как не-outlier (вытягивая недостающие состояние и auth)
  // с флагом backfilled=true, чтобы не отправлять push-уведомления клиентам.
  (void)_process_pulled_events(
      pulled_pdu_info->pull_origin,
      room_id,
      {pulled_pdu_info->pdu},
      room_version,
      /*backfilled=*/true);

  return *pulled_pdu_info;
}

// ============================================================================
// backfill_events — обработка исторических событий из /backfill
// ============================================================================

std::vector<pcp::events::EventPtr> FederationEventHandler::backfill_events(
    const std::string& origin,
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& pdus) {
  auto span = pcp::logging::start_active_span("backfill_events");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag("origin", origin);
  pcp::logging::set_tag("pdu_count", static_cast<std::int64_t>(pdus.size()));

  if (pdus.empty() || !deps_.store || !deps_.store->room ||
      !deps_.store->events_worker) {
    return {};
  }

  const pcp::api::RoomVersion room_version =
      deps_.store->room->get_room_version(room_id);

  // Отфильтровываем события из чужих комнат и уже присутствующие в ленте.
  std::vector<std::string> candidate_ids;
  candidate_ids.reserve(pdus.size());
  for (const auto& ev : pdus) {
    if (event_matches_room(ev, room_id)) {
      candidate_ids.push_back(ev->event_id());
    }
  }

  const auto already_in_timeline =
      deps_.store->events_worker->have_events_in_timeline(candidate_ids);

  std::vector<pcp::events::EventPtr> to_ingest;
  std::unordered_set<std::string> dedup;
  to_ingest.reserve(pdus.size());
  for (const auto& ev : pdus) {
    if (!event_matches_room(ev, room_id)) {
      continue;
    }
    if (already_in_timeline.contains(ev->event_id())) {
      continue;
    }
    if (dedup.insert(ev->event_id()).second) {
      to_ingest.push_back(ev);
    }
  }

  if (to_ingest.empty()) {
    return {};
  }

  return _process_pulled_events(
      origin, room_id, to_ingest, room_version, /*backfilled=*/true);
}

// ============================================================================
// un_partial_state_events — пересчёт полного состояния при resync (MSC3706)
// ============================================================================

std::size_t FederationEventHandler::un_partial_state_events(
    const std::string& room_id,
    const std::vector<std::string>& event_ids,
    const std::vector<std::string>& destinations,
    const pcp::api::RoomVersion& room_version) {
  auto span = pcp::logging::start_active_span("un_partial_state_events");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::set_tag(
      "event_count", static_cast<std::int64_t>(event_ids.size()));

  if (event_ids.empty() || !deps_.store || !deps_.store->events_worker ||
      !deps_.store->state || !deps_.state_handler) {
    return 0;
  }

  const auto events_map = deps_.store->events_worker->get_events(
      event_ids,
      pcp::events::EventRedactBehaviour::as_is,
      /*get_prev_content=*/false,
      /*allow_rejected=*/true,
      room_id);

  std::vector<pcp::events::EventPtr> loaded;
  loaded.reserve(events_map.size());
  for (const auto& id : event_ids) {
    auto it = events_map.find(id);
    if (it != events_map.end() && it->second) {
      loaded.push_back(it->second);
    }
  }

  // Сортируем события топологически, чтобы более ранние события получили полное
  // состояние прежде, чем будут пересчитаны их потомки.
  const auto sorted = sort_events_topologically(
      loaded, /*include_prev_events=*/true, /*include_auth_events=*/true);

  const std::vector<std::string> remote_dests =
      deduplicate_destinations(destinations, [this](std::string_view h) {
        return is_mine_server_name(h);
      });

  std::size_t updated_count = 0;

  for (const auto& ev : sorted) {
    if (!ev) {
      continue;
    }

    // Проверяем, действительно ли событие всё ещё помечено partial_state.
    if (!deps_.store->events_worker->is_partial_state_event(ev->event_id())) {
      continue;
    }

    // Проверяем, все ли prev_events события уже имеют полное состояние.
    const std::vector<std::string> prev_ids = ev->prev_event_ids();
    bool can_compute_from_prevs = !prev_ids.empty();

    if (can_compute_from_prevs) {
      const auto known_prevs =
          deps_.store->events_worker->have_events_in_timeline(prev_ids);
      if (known_prevs.size() != prev_ids.size()) {
        can_compute_from_prevs = false;
      } else {
        const auto partial_map =
            deps_.store->events_worker->get_partial_state_events(prev_ids);
        for (const auto& pid : prev_ids) {
          if (auto pit = partial_map.find(pid);
              pit != partial_map.end() && pit->second) {
            can_compute_from_prevs = false;
            break;
          }
        }
      }
    }

    pcp::state::EventContext full_ctx =
        can_compute_from_prevs
            ? deps_.state_handler->compute_event_context(
                  *ev, std::nullopt, std::nullopt)
            : [&]() {
                if (prev_ids.empty()) {
                  return deps_.state_handler->compute_event_context(
                      *ev, std::nullopt, std::nullopt);
                }
                const auto remote_state = fetch_remote_state_ids_at_event(
                    remote_dests, room_id, ev->event_id(), room_version);
                compute_msc4242_auth_event_ids(ev, remote_state);
                return deps_.state_handler->compute_event_context(
                    *ev, remote_state, /*partial_state=*/false);
              }();

    // Повторно проверяем авторизацию события относительно полного состояния.
    (void)_check_event_auth(
        std::nullopt, ev, full_ctx, /*throw_on_auth_error=*/false);

    // Записываем обновлённый полный state_group и снимаем флаг partial_state в БД.
    deps_.store->state->update_state_for_partial_state_event(*ev, full_ctx);

    if (deps_.storage_controllers && deps_.storage_controllers->state) {
      deps_.storage_controllers->state->notify_event_un_partial_stated(
          ev->event_id());
    }

    ++updated_count;
  }

  return updated_count;
}

// ============================================================================
// Преобразование pcp::state::EventContext -> pcp::events::EventContext
// ============================================================================

std::shared_ptr<pcp::events::EventContext>
FederationEventHandler::to_events_event_context(
    const pcp::state::EventContext& state_ctx) const {
  pcp::events::EventContextStorage ctx_storage;
  ctx_storage.state = events_ctx_state_adapter_.get();

  std::optional<std::int64_t> sg;
  if (!state_ctx.rejected.has_value()) {
    sg = state_ctx.state_group();
  }

  return std::make_shared<pcp::events::EventContext>(
      ctx_storage,
      state_ctx.state_group_deltas,
      state_ctx.rejected,
      sg,
      state_ctx.state_group_before_event,
      state_ctx.state_delta_due_to_event(),
      nullptr,
      state_ctx.partial_state);
}

}  // namespace pcp::handlers
