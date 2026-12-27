// Реализация исходящего отправителя федерации Matrix Synapse:
// - HttpFederationTransportClient (transport/client.py:send_transaction)
// - TransactionManager (transaction_manager.py)
// - StickyEventBacklogTracker и PerDestinationQueue (per_destination_queue.py)
// - DestinationWakeupQueue и FederationSender (sender/__init__.py)
// Перевод Matrix Synapse v1.167.1 в C++23.

#include "pcp/federation/sender.hpp"

#include "pcp/api/presence.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/http/matrixfederationclient.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/replication/tcp/protocol.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <algorithm>
#include <cmath>
#include <ctime>
#include <exception>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <unordered_set>

namespace pcp::federation {

namespace {

std::shared_ptr<pcp::logging::Logger> txn_logger() {
  return pcp::logging::get_logger(
      "synapse.federation.sender.transaction_manager");
}

std::shared_ptr<pcp::logging::Logger> issue_8631_logger() {
  return pcp::logging::get_logger("synapse.8631_debug");
}

std::shared_ptr<pcp::logging::Logger> queue_logger() {
  return pcp::logging::get_logger(
      "synapse.federation.sender.per_destination_queue");
}

std::shared_ptr<pcp::logging::Logger> sender_logger() {
  return pcp::logging::get_logger("synapse.federation.sender");
}

std::string generate_sender_instance_id() {
  static std::atomic<std::uint64_t> counter{1};
  return "federation-sender-" +
         std::to_string(counter.fetch_add(1, std::memory_order_relaxed));
}

// Форматирует временную метку (мс эпохи Unix) в человекочитаемую строку UTC для логов.
std::string format_timestamp_ms(std::int64_t ts_ms) {
  const std::time_t secs = static_cast<std::time_t>(ts_ms / 1000);
  const std::int64_t rem_ms = std::abs(ts_ms % 1000);
  std::tm tm_utc{};
  ::gmtime_r(&secs, &tm_utc);
  std::ostringstream oss;
  oss << std::put_time(&tm_utc, "%Y-%m-%d %H:%M:%S") << '.' << std::setw(3)
      << std::setfill('0') << rem_ms;
  return oss.str();
}

// Извлекает HTTP-код из исключений Synapse/Matrix для RetryLimiter.
std::optional<int> extract_http_status_code(std::exception_ptr eptr) {
  if (!eptr) {
    return std::nullopt;
  }
  try {
    std::rethrow_exception(eptr);
  } catch (const pcp::api::HttpResponseException& e) {
    return e.code;
  } catch (const pcp::api::CodeMessageException& e) {
    return e.code;
  } catch (const pcp::util::HttpCodeException& e) {
    return e.code();
  } catch (...) {
    return std::nullopt;
  }
}

// Разбирает JSON-строку контекста OpenTracing в HeaderMap для extract_text_map.
std::optional<pcp::logging::SpanContext> parse_edu_span_context(
    const std::string& context_str) {
  if (context_str.empty() || context_str == "{}") {
    return std::nullopt;
  }
  try {
    const pcp::Json parsed = pcp::Json::parse(context_str);
    if (!parsed.is_object() || parsed.empty()) {
      return std::nullopt;
    }
    pcp::logging::HeaderMap carrier;
    for (auto it = parsed.begin(); it != parsed.end(); ++it) {
      if (it.value().is_string()) {
        carrier.emplace(it.key(), it.value().get<std::string>());
      }
    }
    if (carrier.empty()) {
      return std::nullopt;
    }
    return pcp::logging::extract_text_map(carrier);
  } catch (...) {
    return std::nullopt;
  }
}

// Форматирует множество строк для отладочного вывода.
std::string format_string_set(const std::set<std::string>& items) {
  std::ostringstream oss;
  oss << '{';
  bool first = true;
  for (const auto& s : items) {
    if (!first) {
      oss << ", ";
    }
    first = false;
    oss << '\'' << s << '\'';
  }
  oss << '}';
  return oss.str();
}

// Адаптер DataStore + StorageControllers к интерфейсу pcp::VisibilityStorage
// для вызовов pcp::filter_events_for_server в catch-up и StickyEventBacklogTracker.
class FederationVisibilityStorage final : public pcp::VisibilityStorage {
 public:
  FederationVisibilityStorage(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers,
      std::shared_ptr<pcp::util::Clock> clock,
      bool msc4354_enabled)
      : store_(std::move(store)),
        controllers_(std::move(controllers)),
        clock_(std::move(clock)),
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
    return pcp::AdminClientConfig{};
  }

  [[nodiscard]] bool is_server_admin(std::string_view user_id) const override {
    if (store_ && store_->registration) {
      return store_->registration->is_server_admin(std::string(user_id));
    }
    return false;
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_users(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      const auto ignored =
          store_->account_data->ignored_users(std::string(user_id));
      return std::unordered_set<std::string>(ignored.begin(), ignored.end());
    }
    return {};
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_by(
      std::string_view user_id) const override {
    if (store_ && store_->account_data) {
      const auto ignored =
          store_->account_data->ignored_by(std::string(user_id));
      return std::unordered_set<std::string>(ignored.begin(), ignored.end());
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids) const override {
    if (store_ && store_->user_erasure) {
      const auto erased = store_->user_erasure->are_users_erased(user_ids);
      return std::unordered_map<std::string, bool>(erased.begin(),
                                                   erased.end());
    }
    return {};
  }

  [[nodiscard]] pcp::types::RetentionPolicy get_retention_policy_for_room(
      std::string_view room_id) const override {
    if (store_ && store_->room) {
      return store_->room->get_retention_policy_for_room(std::string(room_id));
    }
    return pcp::types::RetentionPolicy{};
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
    if (controllers_ && controllers_->state) {
      const auto hosts =
          controllers_->state
              ->get_current_hosts_in_room_or_partial_state_approximation(
                  std::string(room_id));
      return std::unordered_set<std::string>(hosts.begin(), hosts.end());
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  get_events(const std::vector<std::string>& event_ids,
             bool get_prev_content = false) const override {
    if (controllers_ && controllers_->main) {
      const auto raw = controllers_->main->get_events_ext(
          event_ids, /*allow_rejected=*/false, get_prev_content);
      std::unordered_map<std::string, pcp::events::EventPtr> out;
      out.reserve(raw.size());
      for (const auto& [eid, ev] : raw) {
        out.emplace(eid, ev);
      }
      return out;
    }
    if (store_ && store_->events_worker) {
      return store_->events_worker->get_events(
          event_ids,
          pcp::events::EventRedactBehaviour::redact,
          get_prev_content,
          /*allow_rejected=*/false);
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string,
                                   pcp::types::StateMap<pcp::events::EventPtr>>
  get_state_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (controllers_ && controllers_->state) {
      return controllers_->state->get_state_for_events(event_ids, state_filter);
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string,
                                   pcp::types::StateMap<std::string>>
  get_state_ids_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (controllers_ && controllers_->state) {
      return controllers_->state->get_state_ids_for_events(event_ids,
                                                           state_filter);
    }
    return {};
  }

  [[nodiscard]] std::optional<pcp::ServerAclEvaluator> get_server_acl_for_room(
      std::string_view room_id) const override {
    if (controllers_ && controllers_->state) {
      const auto acl_event = controllers_->state->get_current_state_event(
          std::string(room_id), std::string(pcp::api::EventTypes::ServerACL),
          "");
      if (acl_event) {
        return pcp::server_acl_evaluator_from_event(*acl_event);
      }
    }
    return std::nullopt;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers_;
  std::shared_ptr<pcp::util::Clock> clock_;
  bool msc4354_enabled_ = false;
};

}  // namespace

// ============================================================================
// Глобальные метрики Prometheus (синглтоны Мейерса без SIOF)
// ============================================================================

pcp::metrics::Gauge& last_pdu_ts_metric() {
  static pcp::metrics::Gauge metric(
      "synapse_federation_last_sent_pdu_time",
      "The timestamp of the last PDU which was successfully sent to the given "
      "domain",
      pcp::metrics::LabelNames{"destination_server_name",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& sent_edus_counter() {
  static pcp::metrics::Counter counter(
      "synapse_federation_client_sent_edus",
      "Total number of EDUs successfully sent",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& sent_edus_by_type() {
  static pcp::metrics::Counter counter(
      "synapse_federation_client_sent_edus_by_type",
      "Number of sent EDUs successfully sent, by event type",
      pcp::metrics::LabelNames{"type",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& sent_pdus_destination_dist_count() {
  static pcp::metrics::Counter counter(
      "synapse_federation_client_sent_pdu_destinations_count",
      "Number of PDUs queued for sending to one or more destinations",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& sent_pdus_destination_dist_total() {
  static pcp::metrics::Counter counter(
      "synapse_federation_client_sent_pdu_destinations",
      "Total number of PDUs queued for sending across all destinations",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::LaterGauge& transaction_queue_pending_destinations_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_federation_transaction_queue_pending_destinations",
      "",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& transaction_queue_pending_pdus_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_federation_transaction_queue_pending_pdus",
      "",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::LaterGauge& transaction_queue_pending_edus_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_federation_transaction_queue_pending_edus",
      "",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

// ============================================================================
// FederatedEventDeliveryMethod и HttpFederationTransportClient
// ============================================================================

std::string_view federated_event_delivery_method_to_string(
    FederatedEventDeliveryMethod method) noexcept {
  switch (method) {
    case FederatedEventDeliveryMethod::SEND:
      return "send";
    case FederatedEventDeliveryMethod::BACKFILL:
      return "backfill";
    case FederatedEventDeliveryMethod::GET_MISSING_EVENTS:
      return "get_missing_events";
    case FederatedEventDeliveryMethod::EVENT:
      return "event";
    case FederatedEventDeliveryMethod::STATE:
      return "state";
    case FederatedEventDeliveryMethod::STATE_IDS:
      return "state_ids";
    case FederatedEventDeliveryMethod::EVENT_AUTH:
      return "event_auth";
    case FederatedEventDeliveryMethod::SEND_JOIN:
      return "send_join";
    case FederatedEventDeliveryMethod::SEND_LEAVE:
      return "send_leave";
    case FederatedEventDeliveryMethod::SEND_KNOCK:
      return "send_knock";
    case FederatedEventDeliveryMethod::INVITE:
      return "invite";
    case FederatedEventDeliveryMethod::TIMESTAMP_TO_EVENT:
      return "timestamp_to_event";
  }
  return "unknown";
}

HttpFederationTransportClient::HttpFederationTransportClient(
    std::shared_ptr<pcp::http::MatrixFederationHttpClient> http_client)
    : http_client_(std::move(http_client)) {}

pcp::Json HttpFederationTransportClient::send_transaction(
    const Transaction& transaction,
    std::function<pcp::Json()> json_data_callback) {
  if (!http_client_) {
    throw std::logic_error(
        "HttpFederationTransportClient has no MatrixFederationHttpClient");
  }

  const std::string path =
      std::string(pcp::api::FEDERATION_V1_PREFIX) + "/send/" +
      pcp::api::url_quote(transaction.transaction_id, "");

  return http_client_->put_json(
      transaction.destination,
      path,
      /*args=*/std::nullopt,
      /*data=*/std::nullopt,
      std::move(json_data_callback),
      /*long_retries=*/true,
      /*timeout_ms=*/std::nullopt,
      /*ignore_backoff=*/false,
      /*backoff_on_404=*/false,
      /*try_trailing_slash_on_400=*/true,
      /*backoff_on_all_error_codes=*/true);
}

void HttpFederationTransportClient::shutdown() {
  if (http_client_) {
    http_client_->shutdown();
  }
}

// ============================================================================
// TransactionManager (synapse/federation/sender/transaction_manager.py)
// ============================================================================

TransactionManager::TransactionManager(TransactionManagerDependencies deps)
    : server_name_(std::move(deps.server_name)),
      clock_(deps.clock ? std::move(deps.clock)
                        : std::make_shared<pcp::util::SystemClock>(server_name_)),
      store_(std::move(deps.store)),
      transaction_actions_(store_),
      transport_layer_(
          deps.transport_layer
              ? std::move(deps.transport_layer)
              : (deps.http_client
                     ? std::make_shared<HttpFederationTransportClient>(
                           std::move(deps.http_client))
                     : nullptr)),
      federation_callbacks_(std::move(deps.federation_callbacks)),
      federation_metrics_domains_(std::move(deps.federation_metrics_domains)),
      next_txn_id_(clock_->time_msec()) {}

void TransactionManager::shutdown() {
  is_shutdown_.store(true, std::memory_order_release);
  if (transport_layer_) {
    transport_layer_->shutdown();
  }
}

void TransactionManager::send_new_transaction(
    const std::string& destination,
    const std::vector<pcp::events::EventPtr>& pdus,
    std::vector<Edu> edus) {
  pcp::util::Measure measure(*clock_, "_send_new_transaction", server_name_);

  auto log = txn_logger();

  if (is_shutdown_.load(std::memory_order_acquire)) {
    log->warning(
        "TransactionManager has been shutdown, not sending transaction");
    return;
  }

  if (!transport_layer_) {
    throw std::logic_error(
        "TransactionManager has no FederationTransportClientInterface");
  }

  // Строим спан OpenTracing для отправки транзакции, связанный через FOLLOWS_FROM
  // с контекстами всех EDU внутри транзакции.
  std::vector<pcp::logging::SpanContext> span_contexts;
  const bool keep_destination = pcp::logging::whitelisted_homeserver(destination);

  for (auto& edu : edus) {
    const std::string context = edu.get_context();
    if (!context.empty()) {
      if (auto extracted = parse_edu_span_context(context);
          extracted.has_value()) {
        span_contexts.push_back(std::move(*extracted));
      }
    }
    if (keep_destination) {
      edu.strip_context();
    }
  }

  auto span = pcp::logging::start_active_span_follows_from(
      "send_transaction", span_contexts);

  log->debug("TX [" + destination + "] _attempt_new_transaction");

  const std::int64_t txn_num =
      next_txn_id_.fetch_add(1, std::memory_order_relaxed);
  const std::string txn_id = std::to_string(txn_num);

  log->debug("TX [" + destination + "] {" + txn_id +
             "} Attempting new transaction (pdus: " +
             std::to_string(pdus.size()) +
             ", edus: " + std::to_string(edus.size()) + ")");

  std::vector<pcp::Json> serialized_edus;
  serialized_edus.reserve(edus.size());
  for (const auto& edu : edus) {
    serialized_edus.push_back(edu.get_dict());
  }

  Transaction transaction(txn_id,
                          server_name_,
                          destination,
                          clock_->time_msec(),
                          serialize_and_filter_pdus(pdus),
                          std::move(serialized_edus));

  log->info("TX [" + destination + "] {" + txn_id + "} Sending transaction [" +
            transaction.transaction_id +
            "], (PDUs: " + std::to_string(pdus.size()) +
            ", EDUs: " + std::to_string(edus.size()) + ")");

  auto debug_8631 = issue_8631_logger();
  if (debug_8631->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    pcp::Json device_list_updates = pcp::Json::array();
    for (const auto& edu : edus) {
      if (edu.edu_type == pcp::api::EduTypes::DEVICE_LIST_UPDATE ||
          edu.edu_type == pcp::api::EduTypes::SIGNING_KEY_UPDATE) {
        device_list_updates.push_back(edu.content);
      }
    }
    if (!device_list_updates.empty()) {
      debug_8631->debug("about to send txn [" + transaction.transaction_id +
                        "] including device list updates: " +
                        device_list_updates.dump());
    }
  }

  // Формируем отложенный колбэк сериализации тела транзакции, преобразующий
  // верхнеуровневый age_ts (если присутствует) в unsigned.age при каждой попытке.
  auto json_data_cb = [transaction, clock = clock_]() -> pcp::Json {
    pcp::Json data = transaction.get_dict();
    const std::int64_t now = clock->time_msec();
    const auto pdus_it = data.find("pdus");
    if (pdus_it != data.end() && pdus_it->is_array()) {
      for (auto& p : *pdus_it) {
        if (!p.is_object()) {
          continue;
        }
        const auto age_ts_it = p.find("age_ts");
        if (age_ts_it != p.end() && age_ts_it->is_number_integer()) {
          if (!p.contains("unsigned") || !p["unsigned"].is_object()) {
            p["unsigned"] = pcp::Json::object();
          }
          p["unsigned"]["age"] = now - age_ts_it->get<std::int64_t>();
          p.erase(age_ts_it);
        }
      }
    }
    return data;
  };

  pcp::Json response;
  try {
    response = transport_layer_->send_transaction(transaction,
                                                  std::move(json_data_cb));
  } catch (const pcp::api::HttpResponseException& e) {
    pcp::logging::set_tag(std::string(pcp::logging::tags::ERROR), true);
    log->info("TX [" + destination + "] {" + txn_id + "} got " +
              std::to_string(e.code) + " response");
    throw;
  }

  log->info("TX [" + destination + "] {" + txn_id + "} got 200 response");

  const pcp::Json pdu_responses =
      (response.is_object() && response.contains("pdus"))
          ? response.at("pdus")
          : pcp::Json::object();

  if (!pdu_responses.is_object()) {
    log->warning("TX [" + destination + "] {" + txn_id +
                 "} Remote returned invalid type for `pdus`");
  } else {
    for (auto it = pdu_responses.begin(); it != pdu_responses.end(); ++it) {
      if (!it.value().is_object() || it.value().contains("error")) {
        log->warning("TX [" + destination + "] {" + txn_id +
                     "} Remote returned error for " + it.key() + ": " +
                     it.value().dump());
      }
    }

    // Уведомляем заинтересованные модули о PDU, подтверждённых удалённым сервером без ошибки.
    if (federation_callbacks_ &&
        federation_callbacks_
            ->interested_in_events_delivered_over_federation()) {
      std::unordered_set<std::string> acknowledged_pdu_ids;
      for (auto it = pdu_responses.begin(); it != pdu_responses.end(); ++it) {
        if (it.value().is_object() && !it.value().contains("error")) {
          acknowledged_pdu_ids.insert(it.key());
        }
      }

      std::vector<pcp::events::EventPtr> acked_pdus;
      acked_pdus.reserve(acknowledged_pdu_ids.size());
      for (const auto& pdu : pdus) {
        if (pdu && acknowledged_pdu_ids.contains(pdu->event_id())) {
          acked_pdus.push_back(pdu);
        }
      }

      federation_callbacks_->notify_on_event_delivered_over_federation(
          destination, acked_pdus, FederatedEventDeliveryMethod::SEND);
    }
  }

  if (!pdus.empty() && federation_metrics_domains_.contains(destination)) {
    const auto& last_pdu = pdus.back();
    if (last_pdu) {
      last_pdu_ts_metric()
          .labels(pcp::metrics::LabelValues{destination, server_name_})
          .set(static_cast<double>(last_pdu->origin_server_ts()) / 1000.0);
    }
  }
}

// ============================================================================
// StickyEventBacklogTracker (synapse/federation/sender/per_destination_queue.py)
// ============================================================================

StickyEventBacklogTracker::StickyEventBacklogTracker(
    std::string destination,
    std::string own_server_name,
    std::shared_ptr<pcp::util::Clock> clock,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<pcp::VisibilityStorage> visibility_storage,
    bool msc4354_enabled)
    : destination_(std::move(destination)),
      own_server_name_(std::move(own_server_name)),
      clock_(std::move(clock)),
      store_(std::move(store)),
      visibility_storage_(std::move(visibility_storage)),
      msc4354_enabled_(msc4354_enabled) {}

std::optional<PreparedTransaction>
StickyEventBacklogTracker::prepare_transaction() {
  if (!msc4354_enabled_) {
    return std::nullopt;
  }
  if (!backlogged_.load(std::memory_order_acquire)) {
    return std::nullopt;
  }
  if (!store_ || !store_->msc.sticky_events || !store_->events_worker) {
    backlogged_.store(false, std::memory_order_release);
    return std::nullopt;
  }

  auto log = queue_logger();

  // Выбираем одну комнату и до 50 отложенных sticky-событий для одной транзакции.
  const auto backlog =
      store_->msc.sticky_events->get_backlogged_sticky_events_for_destination(
          destination_, static_cast<std::int64_t>(MAX_PDUS_PER_TRANSACTION));

  if (!backlog.has_value()) {
    log->info("Caught up on federation sticky event backlog for destination '" +
              destination_ + "'");
    backlogged_.store(false, std::memory_order_release);
    return std::nullopt;
  }

  log->debug("Selected " + std::to_string(backlog->event_ids.size()) +
             " backlogged sticky events to send to destination '" +
             destination_ + "' in room '" + backlog->room_id.to_string() +
             "' (up to stream position " +
             std::to_string(backlog->max_stream_position) + ")");

  auto sticky_events =
      store_->events_worker->get_events_as_list(backlog->event_ids);

  if (visibility_storage_ && clock_) {
    sticky_events = pcp::filter_events_for_server(
        *visibility_storage_,
        *clock_,
        destination_,
        own_server_name_,
        sticky_events,
        /*redact=*/false,
        /*filter_out_erased_senders=*/true,
        /*filter_out_remote_partial_state_events=*/false);
  }

  PreparedTransaction prepared;
  prepared.pdus = std::move(sticky_events);
  prepared.sticky_events = StickyEventsTransactionInfo{
      backlog->room_id,
      backlog->max_stream_position,
  };
  return prepared;
}

void StickyEventBacklogTracker::complete_transaction(
    const StickyEventsTransactionInfo& info) {
  if (store_ && store_->msc.sticky_events) {
    store_->msc.sticky_events->mark_backlogged_sticky_events_sent(
        destination_, info.room_id, info.max_sent_sticky_events_stream_position);
  }
}

// ============================================================================
// PerDestinationQueue (synapse/federation/sender/per_destination_queue.py)
// ============================================================================

PerDestinationQueue::PerDestinationQueue(PerDestinationQueueDependencies deps)
    : destination_(std::move(deps.destination)),
      server_name_(std::move(deps.server_name)),
      instance_name_(std::move(deps.instance_name)),
      federation_shard_config_(std::move(deps.federation_shard_config)),
      retry_config_(deps.retry_config),
      clock_(deps.clock ? std::move(deps.clock)
                        : std::make_shared<pcp::util::SystemClock>(server_name_)),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      state_handler_(std::move(deps.state_handler)),
      transaction_manager_(std::move(deps.transaction_manager)),
      visibility_storage_(
          deps.visibility_storage
              ? std::move(deps.visibility_storage)
              : std::make_shared<FederationVisibilityStorage>(
                    store_, storage_controllers_, clock_, deps.msc4354_enabled)),
      sticky_event_backlog_tracker_(destination_,
                                    server_name_,
                                    clock_,
                                    store_,
                                    visibility_storage_,
                                    deps.msc4354_enabled),
      on_notify_remote_server_up_(std::move(deps.on_notify_remote_server_up)),
      on_replication_remote_server_up_(
          std::move(deps.on_replication_remote_server_up)),
      background_runner_(std::move(deps.background_runner)),
      run_background_threads_(deps.run_background_threads) {
  if (!federation_shard_config_.should_handle(instance_name_, destination_)) {
    // Не бросаем исключение, чтобы не ломать прочую обработку; защита в
    // attempt_new_transaction не даст начать отправку на чужом воркере.
    queue_logger()->error("Create a per destination queue for " + destination_ +
                          " on wrong worker");
    should_send_on_this_instance_ = false;
  }
}

PerDestinationQueue::~PerDestinationQueue() { shutdown(); }

void PerDestinationQueue::shutdown() {
  if (shutdown_called_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  transmission_loop_enabled_.store(false, std::memory_order_release);

  // Сначала останавливаем TransactionManager, чтобы цикл передачи не ушёл в
  // очередной цикл ожидания повтора.
  if (transaction_manager_) {
    transaction_manager_->shutdown();
  }

  wait_for_idle();
}

void PerDestinationQueue::wait_for_idle() {
  std::optional<std::future<void>> fut;
  {
    std::lock_guard<std::mutex> lock(loop_thread_mutex_);
    if (!active_transmission_future_.has_value()) {
      return;
    }
    if (active_loop_thread_id_.load(std::memory_order_acquire) ==
        std::this_thread::get_id()) {
      return;
    }
    fut = std::move(active_transmission_future_);
    active_transmission_future_.reset();
  }
  if (fut.has_value() && fut->valid()) {
    try {
      pcp::logging::PreserveLoggingContext preserve;
      fut->wait();
    } catch (...) {
      // Исключения уже перехватываются и логируются внутри фонового процесса.
    }
  }
}

bool PerDestinationQueue::is_catching_up() const noexcept {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return catching_up_;
}

bool PerDestinationQueue::rrs_pending_flush() const noexcept {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return rrs_pending_flush_;
}

std::size_t PerDestinationQueue::pending_pdu_count() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return pending_pdus_index_.size();
}

std::size_t PerDestinationQueue::pending_edu_count() const {
  std::lock_guard<std::mutex> lock(state_mutex_);
  return pending_edus_.size() + pending_presence_index_.size() +
         pending_edus_keyed_.size();
}

void PerDestinationQueue::upsert_pending_pdu_locked(
    const pcp::events::EventPtr& pdu) {
  if (!pdu) {
    return;
  }
  const std::string& event_id = pdu->event_id();
  const auto it = pending_pdus_index_.find(event_id);
  if (it != pending_pdus_index_.end()) {
    it->second->second = pdu;
  } else {
    pending_pdus_list_.emplace_back(event_id, pdu);
    auto last_it = std::prev(pending_pdus_list_.end());
    pending_pdus_index_.emplace(event_id, last_it);
  }
}

void PerDestinationQueue::erase_pending_pdu_locked(const std::string& event_id) {
  const auto it = pending_pdus_index_.find(event_id);
  if (it != pending_pdus_index_.end()) {
    pending_pdus_list_.erase(it->second);
    pending_pdus_index_.erase(it);
  }
}

void PerDestinationQueue::clear_pending_pdus_locked() {
  pending_pdus_index_.clear();
  pending_pdus_list_.clear();
}

std::vector<pcp::events::EventPtr> PerDestinationQueue::peek_pending_pdus_locked(
    std::size_t max_count) const {
  std::vector<pcp::events::EventPtr> out;
  out.reserve(std::min(max_count, pending_pdus_list_.size()));
  for (const auto& [event_id, pdu] : pending_pdus_list_) {
    (void)event_id;
    if (out.size() >= max_count) {
      break;
    }
    out.push_back(pdu);
  }
  return out;
}

void PerDestinationQueue::upsert_pending_presence_locked(
    const pcp::api::UserPresenceState& state) {
  const auto it = pending_presence_index_.find(state.user_id);
  if (it != pending_presence_index_.end()) {
    it->second->second = state;
  } else {
    pending_presence_list_.emplace_back(state.user_id, state);
    auto last_it = std::prev(pending_presence_list_.end());
    pending_presence_index_.emplace(state.user_id, last_it);
  }
}

std::vector<pcp::api::UserPresenceState>
PerDestinationQueue::pop_pending_presence_locked(std::size_t max_count) {
  std::vector<pcp::api::UserPresenceState> out;
  out.reserve(std::min(max_count, pending_presence_list_.size()));
  while (!pending_presence_list_.empty() && out.size() < max_count) {
    auto front = std::move(pending_presence_list_.front());
    pending_presence_index_.erase(front.first);
    pending_presence_list_.pop_front();
    out.push_back(std::move(front.second));
  }
  return out;
}

void PerDestinationQueue::clear_pending_presence_locked() {
  pending_presence_index_.clear();
  pending_presence_list_.clear();
}

void PerDestinationQueue::send_pdu(const pcp::events::EventPtr& pdu) {
  if (!pdu) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    if (!catching_up_ || !last_successful_stream_ordering_.has_value()) {
      // Ставим PDU в очередь только если мы не в режиме catch-up либо ещё не
      // знаем, есть ли пропущенные события в БД.
      upsert_pending_pdu_locked(pdu);
    } else {
      const auto ordering = pdu->internal_metadata().stream_ordering();
      if (!ordering.has_value() || *ordering == 0) {
        throw std::logic_error(
            "Expected non-zero stream_ordering on persisted PDU " +
            pdu->event_id());
      }
      catchup_last_skipped_ = std::max(catchup_last_skipped_, *ordering);
    }
  }

  attempt_new_transaction();
}

void PerDestinationQueue::send_presence(
    const std::vector<pcp::api::UserPresenceState>& states, bool start_loop) {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& state : states) {
      upsert_pending_presence_locked(state);
    }
  }
  mark_new_data();

  if (start_loop) {
    attempt_new_transaction();
  }
}

void PerDestinationQueue::queue_read_receipt(
    const pcp::types::ReadReceipt& receipt) {
  pcp::Json receipt_data =
      receipt.data.is_object() ? receipt.data : pcp::Json::object();
  if (receipt.thread_id.has_value()) {
    receipt_data["thread_id"] = *receipt.thread_id;
  }

  pcp::Json serialized_receipt = pcp::Json{
      {"event_ids", receipt.event_ids},
      {"data", std::move(receipt_data)},
  };

  {
    std::lock_guard<std::mutex> lock(state_mutex_);

    // Размещаем квитанцию в подходящий EDU согласно кортежу
    // (room_id, receipt_type, user_id, thread_id):
    // 1) полное совпадение -> замещаем;
    // 2) user_id отсутствует -> добавляем в этот EDU;
    // 3) совпал (room_id, receipt_type, user_id), но другой thread_id -> ищем следующий EDU.
    bool placed = false;
    for (auto& edu : pending_receipt_edus_) {
      if (!edu.contains(receipt.room_id) ||
          !edu[receipt.room_id].is_object()) {
        edu[receipt.room_id] = pcp::Json::object();
      }
      pcp::Json& room_entry = edu[receipt.room_id];
      if (!room_entry.contains(receipt.receipt_type) ||
          !room_entry[receipt.receipt_type].is_object()) {
        room_entry[receipt.receipt_type] = pcp::Json::object();
      }
      pcp::Json& receipt_content = room_entry[receipt.receipt_type];

      const auto user_it = receipt_content.find(receipt.user_id);
      if (user_it == receipt_content.end()) {
        receipt_content[receipt.user_id] = std::move(serialized_receipt);
        placed = true;
        break;
      }

      std::optional<std::string> existing_thread_id;
      if (user_it->is_object()) {
        const auto data_it = user_it->find("data");
        if (data_it != user_it->end() && data_it->is_object()) {
          const auto tid_it = data_it->find("thread_id");
          if (tid_it != data_it->end() && tid_it->is_string()) {
            existing_thread_id = tid_it->get<std::string>();
          }
        }
      }

      if (existing_thread_id == receipt.thread_id) {
        receipt_content[receipt.user_id] = std::move(serialized_receipt);
        placed = true;
        break;
      }
    }

    if (!placed) {
      pending_receipt_edus_.push_back(pcp::Json{
          {receipt.room_id,
           pcp::Json{
               {receipt.receipt_type,
                pcp::Json{{receipt.user_id, std::move(serialized_receipt)}}},
           }},
      });
    }
    rrs_pending_flush_ = true;
  }

  mark_new_data();
}

void PerDestinationQueue::send_keyed_edu(const Edu& edu, const EduKey& key) {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    pending_edus_keyed_[std::make_pair(edu.edu_type, key)] = edu;
  }
  attempt_new_transaction();
}

void PerDestinationQueue::send_edu(const Edu& edu) {
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    pending_edus_.push_back(edu);
  }
  attempt_new_transaction();
}

void PerDestinationQueue::mark_new_data() noexcept {
  new_data_to_send_.store(true, std::memory_order_seq_cst);
}

void PerDestinationQueue::notify_sticky_event_backlog() {
  sticky_event_backlog_tracker_.notify_potential_new_backlog();
  attempt_new_transaction();
}

void PerDestinationQueue::attempt_new_transaction() {
  // Помечаем наличие новых данных с барьером seq_cst до проверки флага цикла
  // (барьер Деккера исключает потерю пробуждения при завершении цикла передачи).
  new_data_to_send_.store(true, std::memory_order_seq_cst);

  auto log = queue_logger();

  if (transmission_loop_running_.load(std::memory_order_seq_cst)) {
    log->debug("TX [" + destination_ + "] Transaction already in progress");
    return;
  }

  if (!should_send_on_this_instance_) {
    log->error("Trying to start a transaction to " + destination_ +
               " on wrong worker");
    return;
  }

  if (!transmission_loop_enabled_.load(std::memory_order_acquire)) {
    log->warning("Shutdown has been requested. Not sending transaction");
    return;
  }

  // Атомарно захватываем право на запуск единственного цикла передачи для destination.
  bool expected = false;
  if (!transmission_loop_running_.compare_exchange_strong(
          expected, true, std::memory_order_seq_cst)) {
    log->debug("TX [" + destination_ + "] Transaction already in progress");
    return;
  }

  log->debug("TX [" + destination_ + "] Starting transaction loop");

  auto run_loop = [this]() {
    active_loop_thread_id_.store(std::this_thread::get_id(),
                                 std::memory_order_release);
    struct ThreadIdReset {
      std::atomic<std::thread::id>& id;
      ~ThreadIdReset() {
        id.store(std::thread::id{}, std::memory_order_release);
      }
    } tid_reset{active_loop_thread_id_};

    _transaction_transmission_loop();
  };

  if (background_runner_) {
    background_runner_("federation_transaction_transmission_loop",
                       std::move(run_loop));
    return;
  }

  if (!run_background_threads_) {
    pcp::metrics::run_as_background_process(
        "federation_transaction_transmission_loop",
        server_name_,
        std::move(run_loop));
    return;
  }

  std::optional<std::future<void>> previous_future;
  {
    std::lock_guard<std::mutex> lock(loop_thread_mutex_);
    previous_future = std::move(active_transmission_future_);
    active_transmission_future_ = pcp::metrics::run_as_background_process_async(
        "federation_transaction_transmission_loop",
        server_name_,
        std::move(run_loop));
  }

  // Дожидаемся финализации предыдущего уже завершившегося future вне мьютекса.
  if (previous_future.has_value() && previous_future->valid()) {
    try {
      previous_future->wait();
    } catch (...) {
    }
  }
}

void PerDestinationQueue::_transaction_transmission_loop() {
  auto log = queue_logger();
  std::optional<PreparedTransaction> transaction;

  // Гарантируем сброс флага transmission_loop_running_ при любом выходе из цикла.
  transmission_loop_running_.store(true, std::memory_order_seq_cst);
  bool owns_running_flag = true;
  struct RunningGuard {
    std::atomic<bool>& flag;
    bool& owns;
    ~RunningGuard() {
      if (owns) {
        flag.store(false, std::memory_order_seq_cst);
      }
    }
  } running_guard{transmission_loop_running_, owns_running_flag};

  try {
    // Быстрая проверка backoff до подготовки транзакции (повторно проверяется в HTTP-клиенте).
    if (store_ && store_->transactions) {
      pcp::util::RetryLimiterOptions opts;
      opts.destination = destination_;
      opts.our_server_name = server_name_;
      opts.clock = clock_.get();
      opts.store = store_->transactions.get();
      opts.config = retry_config_;
      opts.on_notify_remote_server_up = on_notify_remote_server_up_;
      opts.on_replication_remote_server_up = on_replication_remote_server_up_;
      opts.background_runner = background_runner_;
      opts.exception_code_extractor = extract_http_status_code;
      (void)pcp::util::get_retry_limiter(opts);
    }

    if (is_catching_up()) {
      // Сначала догоняем пропущенные события в БД.
      _catch_up_transmission_loop();
      if (is_catching_up()) {
        return;
      }
    }

    while (transmission_loop_enabled_.load(std::memory_order_acquire)) {
      new_data_to_send_.store(false, std::memory_order_seq_cst);
      transaction.reset();
      transaction = _prepare_transaction();

      if (transaction.has_value() && !transaction->has_anything_to_send()) {
        // Все PDU отфильтрованы проверками видимости; тем не менее для backlog
        // sticky-событий нужно зафиксировать продвижение позиции.
        _complete_transaction(*transaction);
        continue;
      }

      if (!transaction.has_value()) {
        log->debug("TX [" + destination_ + "] Nothing to send");

        if (new_data_to_send_.load(std::memory_order_seq_cst)) {
          // За время проверки очередей пришли новые данные — делаем повторный проход.
          continue;
        }

        // Отпускаем флаг с барьером seq_cst и перепроверяем new_data_to_send_
        // для исключения гонки потерянного пробуждения (Dekker barrier).
        owns_running_flag = false;
        transmission_loop_running_.store(false, std::memory_order_seq_cst);
        if (new_data_to_send_.load(std::memory_order_seq_cst) &&
            transmission_loop_enabled_.load(std::memory_order_acquire)) {
          bool expected = false;
          if (transmission_loop_running_.compare_exchange_strong(
                  expected, true, std::memory_order_seq_cst)) {
            owns_running_flag = true;
            continue;
          }
        }
        return;
      }

      if (!transaction->pdus.empty()) {
        log->debug("TX [" + destination_ +
                   "] len(pending_pdus_by_dest[dest]) = " +
                   std::to_string(transaction->pdus.size()));
      }

      if (!transaction_manager_) {
        throw std::logic_error(
            "PerDestinationQueue has no TransactionManager");
      }

      transaction_manager_->send_new_transaction(
          destination_, transaction->pdus, transaction->edus);

      pcp::metrics::sent_transactions_counter()
          .labels(pcp::metrics::LabelValues{server_name_})
          .inc();
      sent_edus_counter()
          .labels(pcp::metrics::LabelValues{server_name_})
          .inc(static_cast<double>(transaction->edus.size()));
      for (const auto& edu : transaction->edus) {
        sent_edus_by_type()
            .labels(pcp::metrics::LabelValues{edu.edu_type, server_name_})
            .inc();
      }

      _complete_transaction(*transaction);
    }
  } catch (const pcp::util::NotRetryingDestination& e) {
    log->debug("TX [" + destination_ +
               "] not ready for retry yet (next retry at " +
               format_timestamp_ms(e.retry_last_ts() + e.retry_interval()) +
               ") - dropping transaction for now");

    if (e.retry_interval() > CATCHUP_RETRY_INTERVAL) {
      // Длительный простой удалённого сервера (> 1 часа): сбрасываем летучие
      // эфемерные EDU (typing, квитанции, presence) и переходим в режим catch-up.
      std::lock_guard<std::mutex> lock(state_mutex_);
      pending_edus_.clear();
      pending_edus_keyed_.clear();
      clear_pending_presence_locked();
      pending_receipt_edus_.clear();
      rrs_pending_flush_ = false;
      start_catching_up_locked();
    }
  } catch (const pcp::api::FederationDeniedError& e) {
    log->info(e.what());
  } catch (const pcp::api::HttpResponseException& e) {
    log->warning("TX [" + destination_ + "] Received " +
                 std::to_string(e.code) + " response to transaction: " +
                 e.what());
  } catch (const pcp::api::RequestSendFailed& e) {
    log->warning("TX [" + destination_ + "] Failed to send transaction: " +
                 e.what());
    if (transaction.has_value()) {
      for (const auto& p : transaction->pdus) {
        if (p) {
          log->info("Failed to send event " + p->event_id() + " to " +
                    destination_);
        }
      }
    }
  } catch (const std::exception& e) {
    log->exception("TX [" + destination_ +
                   "] Failed to send transaction: " + e.what());
    if (transaction.has_value()) {
      for (const auto& p : transaction->pdus) {
        if (p) {
          log->info("Failed to send event " + p->event_id() + " to " +
                    destination_);
        }
      }
    }
  } catch (...) {
    log->exception("TX [" + destination_ + "] Failed to send transaction");
    if (transaction.has_value()) {
      for (const auto& p : transaction->pdus) {
        if (p) {
          log->info("Failed to send event " + p->event_id() + " to " +
                    destination_);
        }
      }
    }
  }
}

void PerDestinationQueue::_catch_up_transmission_loop() {
  if (!store_ || !store_->transactions || !store_->events_worker) {
    std::lock_guard<std::mutex> lock(state_mutex_);
    catching_up_ = false;
    return;
  }

  auto log = queue_logger();

  bool first_catch_up_check = false;
  std::optional<std::int64_t> last_successful;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    first_catch_up_check = !last_successful_stream_ordering_.has_value();
    last_successful = last_successful_stream_ordering_;
  }

  if (first_catch_up_check) {
    // Первая проверка catch-up: загружаем last_successful_stream_ordering из БД.
    last_successful =
        store_->transactions->get_destination_last_successful_stream_ordering(
            destination_);
    std::lock_guard<std::mutex> lock(state_mutex_);
    last_successful_stream_ordering_ = last_successful;
  }

  if (!last_successful.has_value()) {
    // Нет сведений об успешно доставленных PDU в БД — выходим из catch-up.
    std::lock_guard<std::mutex> lock(state_mutex_);
    catching_up_ = false;
    return;
  }

  // Забираем за итерацию не более 50 комнат/PDU, требующих догоняющей отправки.
  while (transmission_loop_enabled_.load(std::memory_order_acquire)) {
    std::int64_t current_last_successful = 0;
    {
      std::lock_guard<std::mutex> lock(state_mutex_);
      if (!last_successful_stream_ordering_.has_value()) {
        catching_up_ = false;
        return;
      }
      current_last_successful = *last_successful_stream_ordering_;
    }

    const auto event_ids = store_->transactions->get_catch_up_room_event_ids(
        destination_, current_last_successful);

    if (event_ids.empty()) {
      // Проверяем гонку: не было ли пропущено новых PDU во время catch-up.
      std::lock_guard<std::mutex> lock(state_mutex_);
      if (catchup_last_skipped_ != 0 &&
          last_successful_stream_ordering_.has_value() &&
          catchup_last_skipped_ > *last_successful_stream_ordering_) {
        // Сбрасываем маркер во избежание бесконечного цикла, если комната была очищена.
        catchup_last_skipped_ = 0;
        continue;
      }

      catching_up_ = false;
      break;
    }

    if (first_catch_up_check) {
      // Очищаем очередь PDU, накопленных до того, как мы узнали о необходимости catch-up.
      std::lock_guard<std::mutex> lock(state_mutex_);
      start_catching_up_locked();
      first_catch_up_check = false;
    }

    const auto catchup_pdus =
        store_->events_worker->get_events_as_list(event_ids);
    if (catchup_pdus.empty()) {
      throw std::logic_error(
          "No events retrieved when we asked for catch-up event_ids. "
          "This should not happen.");
    }

    log->info("Catching up destination " + destination_ + " with " +
              std::to_string(catchup_pdus.size()) + " PDUs");

    // Отправляем по одной комнате за транзакцию, чтобы не перегружать удалённый сервер.
    for (const auto& pdu : catchup_pdus) {
      if (!transmission_loop_enabled_.load(std::memory_order_acquire)) {
        return;
      }
      if (!pdu) {
        continue;
      }

      std::vector<pcp::events::EventPtr> room_catchup_pdus;

      // Шаг 1: получаем текущие forward extremities комнаты.
      std::vector<std::string> extrems;
      if (store_->federation) {
        extrems = store_->federation->get_prev_events_for_room(pdu->room_id());
      }

      const bool pdu_in_extrems =
          std::find(extrems.begin(), extrems.end(), pdu->event_id()) !=
          extrems.end();
      const bool is_partial_room =
          store_->room && store_->room->is_partial_state_room(pdu->room_id());

      if (pdu_in_extrems) {
        room_catchup_pdus = {pdu};
      } else if (is_partial_room) {
        // При частичном состоянии комнаты отправляем именно наш новейший PDU.
        room_catchup_pdus = {pdu};
      } else {
        const auto extrem_events =
            store_->events_worker->get_events_as_list(extrems);

        std::int64_t threshold_ordering = 0;
        {
          std::lock_guard<std::mutex> lock(state_mutex_);
          threshold_ordering = last_successful_stream_ordering_.value_or(0);
        }

        std::vector<pcp::events::EventPtr> new_pdus;
        new_pdus.reserve(extrem_events.size());
        for (const auto& p : extrem_events) {
          if (!p) {
            continue;
          }
          const auto ordering = p->internal_metadata().stream_ordering();
          if (!ordering.has_value() || *ordering == 0) {
            throw std::logic_error(
                "Expected non-zero stream_ordering on extremity event " +
                p->event_id());
          }
          // Пропускаем события, произошедшие до того, как удалённый сервер пропал.
          if (*ordering < threshold_ordering) {
            continue;
          }
          new_pdus.push_back(p);
        }

        if (visibility_storage_ && clock_) {
          new_pdus = pcp::filter_events_for_server(
              *visibility_storage_,
              *clock_,
              destination_,
              server_name_,
              new_pdus,
              /*redact=*/false,
              /*filter_out_erased_senders=*/true,
              /*filter_out_remote_partial_state_events=*/true);
        }

        if (!new_pdus.empty()) {
          room_catchup_pdus = std::move(new_pdus);
        } else {
          room_catchup_pdus = {pdu};
        }
      }

      log->info("Catching up rooms to " + destination_ + ": '" +
                pdu->room_id() + "'");

      if (!transaction_manager_) {
        throw std::logic_error("PerDestinationQueue has no TransactionManager");
      }

      transaction_manager_->send_new_transaction(
          destination_, room_catchup_pdus, {});

      pcp::metrics::sent_transactions_counter()
          .labels(pcp::metrics::LabelValues{server_name_})
          .inc();

      const auto pdu_ordering = pdu->internal_metadata().stream_ordering();
      if (!pdu_ordering.has_value() || *pdu_ordering == 0) {
        throw std::logic_error(
            "Expected non-zero stream_ordering on catchup PDU " +
            pdu->event_id());
      }

      std::int64_t old_ordering = 0;
      {
        std::lock_guard<std::mutex> lock(state_mutex_);
        old_ordering = last_successful_stream_ordering_.value_or(0);
      }

      // Фиксируем пропущенные в интервале sticky-события в backlog MSC4354.
      if (store_->msc.sticky_events) {
        std::set<std::int64_t> sent_orderings_set;
        for (const auto& sent_pdu : room_catchup_pdus) {
          if (sent_pdu) {
            sent_orderings_set.insert(
                pcp::types::unwrap(sent_pdu->internal_metadata().stream_ordering()));
          }
        }
        std::vector<std::int64_t> sent_orderings(sent_orderings_set.begin(),
                                                 sent_orderings_set.end());
        store_->msc.sticky_events
            ->mark_backlogged_sticky_events_after_catchup_transaction(
                destination_, old_ordering, *pdu_ordering, sent_orderings);
      }
      sticky_event_backlog_tracker_.notify_potential_new_backlog();

      // Продвигаем last_successful_stream_ordering до позиции исходного PDU комнаты.
      {
        std::lock_guard<std::mutex> lock(state_mutex_);
        last_successful_stream_ordering_ = *pdu_ordering;
      }
      store_->transactions->set_destination_last_successful_stream_ordering(
          destination_, *pdu_ordering);
    }
  }
}

std::vector<Edu> PerDestinationQueue::get_receipt_edus_locked(
    std::size_t limit) {
  std::vector<Edu> edus;
  if (pending_receipt_edus_.empty() || limit == 0) {
    return edus;
  }

  const std::size_t count = std::min(limit, pending_receipt_edus_.size());
  edus.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    edus.emplace_back(std::string(pcp::api::EduTypes::RECEIPT),
                      std::move(pending_receipt_edus_[i]),
                      server_name_,
                      destination_);
  }
  pending_receipt_edus_.erase(
      pending_receipt_edus_.begin(),
      pending_receipt_edus_.begin() + static_cast<std::ptrdiff_t>(count));

  if (pending_receipt_edus_.empty()) {
    rrs_pending_flush_ = false;
  }
  return edus;
}

std::vector<Edu> PerDestinationQueue::pop_pending_edus_locked(
    std::size_t limit) {
  std::vector<Edu> out;
  const std::size_t count = std::min(limit, pending_edus_.size());
  out.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    out.push_back(std::move(pending_edus_.front()));
    pending_edus_.pop_front();
  }
  return out;
}

std::pair<std::vector<Edu>, std::int64_t>
PerDestinationQueue::get_device_update_edus(std::size_t limit) {
  std::int64_t last_device_list = 0;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    last_device_list = last_device_list_stream_id_;
  }

  if (!store_ || !store_->devices || limit == 0) {
    return {{}, last_device_list};
  }

  auto [now_stream_id, results] =
      store_->devices->get_device_updates_by_remote(
          destination_, last_device_list, static_cast<std::int64_t>(limit));

  std::vector<Edu> edus;
  edus.reserve(results.size());
  for (auto& [edu_type, content] : results) {
    edus.emplace_back(std::move(edu_type),
                      std::move(content),
                      server_name_,
                      destination_);
  }

  if (edus.size() > limit) {
    throw std::logic_error("get_device_updates_by_remote returned too many EDUs");
  }

  return {std::move(edus), now_stream_id};
}

std::pair<std::vector<Edu>, std::int64_t>
PerDestinationQueue::get_to_device_message_edus(std::size_t limit) {
  std::int64_t last_device_stream_id = 0;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    last_device_stream_id = last_device_stream_id_;
  }

  if (!store_ || !store_->deviceinbox || limit == 0) {
    return {{}, last_device_stream_id};
  }

  const std::int64_t to_device_stream_id =
      store_->deviceinbox->get_to_device_stream_token();

  auto [contents, stream_id] =
      store_->deviceinbox->get_new_device_msgs_for_remote(
          destination_,
          last_device_stream_id,
          to_device_stream_id,
          static_cast<std::int64_t>(limit));

  for (const auto& content : contents) {
    if (!content.is_object()) {
      continue;
    }
    const auto msg_it = content.find("message_id");
    if (msg_it != content.end() && msg_it->is_string() &&
        !msg_it->get_ref<const std::string&>().empty()) {
      pcp::logging::set_tag(
          std::string(pcp::logging::SynapseTags::TO_DEVICE_EDU_ID),
          msg_it->get<std::string>());
    }
  }

  std::vector<Edu> edus;
  edus.reserve(contents.size());
  for (auto& content : contents) {
    edus.emplace_back(std::string(pcp::api::EduTypes::DIRECT_TO_DEVICE),
                      std::move(content),
                      server_name_,
                      destination_);
  }

  if (!edus.empty()) {
    pcp::logging::issue9533_logger()->debug(
        "Sending " + std::to_string(edus.size()) + " to-device messages to " +
        destination_ + ", up to stream id " + std::to_string(stream_id));
  }

  return {std::move(edus), stream_id};
}

void PerDestinationQueue::start_catching_up_locked() {
  catching_up_ = true;
  clear_pending_pdus_locked();
}

std::optional<PreparedTransaction> PerDestinationQueue::_prepare_transaction() {
  bool take_sticky_turn = false;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    take_sticky_turn = sticky_backlog_turn_;
    if (take_sticky_turn) {
      // Следующий ход отдаём основной очереди.
      sticky_backlog_turn_ = false;
    }
  }

  if (take_sticky_turn) {
    auto backlog_transaction =
        sticky_event_backlog_tracker_.prepare_transaction();
    if (backlog_transaction.has_value()) {
      return backlog_transaction;
    }
    // Если backlog оказался пуст, переходим к основной очереди.
    return _prepare_main_queue_transaction();
  }

  auto transaction = _prepare_main_queue_transaction();

  const bool has_sticky_backlog = sticky_event_backlog_tracker_.is_backlogged();
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    sticky_backlog_turn_ = has_sticky_backlog;
  }

  if (transaction.has_value()) {
    return transaction;
  }

  if (has_sticky_backlog) {
    return sticky_event_backlog_tracker_.prepare_transaction();
  }

  return std::nullopt;
}

std::optional<PreparedTransaction>
PerDestinationQueue::_prepare_main_queue_transaction() {
  std::vector<Edu> pending_edus;

  // 1. Присутствие (не более 50 пользователей в одном EDU m.presence) и
  //    квитанции прочтения (до 5 EDU за транзакцию).
  {
    std::lock_guard<std::mutex> lock(state_mutex_);

    if (!pending_presence_list_.empty()) {
      auto popped_presence =
          pop_pending_presence_locked(MAX_PRESENCE_STATES_PER_EDU);
      const std::int64_t now_ms = clock_->time_msec();
      pcp::Json presence_to_add = pcp::Json::array();
      for (const auto& presence : popped_presence) {
        presence_to_add.push_back(
            pcp::api::format_user_presence_state(presence, now_ms));
      }
      pending_edus.emplace_back(
          std::string(pcp::api::EduTypes::PRESENCE),
          pcp::Json{{"push", std::move(presence_to_add)}},
          server_name_,
          destination_);
    }

    auto receipt_edus = get_receipt_edus_locked(/*limit=*/5);
    for (auto& edu : receipt_edus) {
      pending_edus.push_back(std::move(edu));
    }
  }

  std::size_t edu_limit =
      (pcp::api::MAX_EDUS_PER_TRANSACTION > pending_edus.size())
          ? (pcp::api::MAX_EDUS_PER_TRANSACTION - pending_edus.size())
          : 0;

  // 2. Сообщения to-device с резервированием слотов под обновления списков устройств.
  const std::size_t to_device_limit =
      (edu_limit > pcp::api::NUMBER_OF_RESERVED_EDUS_PER_TRANSACTION)
          ? (edu_limit - pcp::api::NUMBER_OF_RESERVED_EDUS_PER_TRANSACTION)
          : 0;
  auto [to_device_edus, device_stream_id] =
      get_to_device_message_edus(to_device_limit);

  std::optional<std::int64_t> device_stream_id_upon_completion;
  if (!to_device_edus.empty()) {
    device_stream_id_upon_completion = device_stream_id;
  } else {
    std::lock_guard<std::mutex> lock(state_mutex_);
    last_device_stream_id_ = device_stream_id;
  }

  const std::size_t to_device_count = to_device_edus.size();
  for (auto& edu : to_device_edus) {
    pending_edus.push_back(std::move(edu));
  }
  edu_limit = (edu_limit > to_device_count) ? (edu_limit - to_device_count) : 0;

  // 3. Обновления списков устройств (device_list_update / signing_key_update).
  auto [device_update_edus, dev_list_id] = get_device_update_edus(edu_limit);

  std::optional<std::int64_t> device_list_id_upon_completion;
  if (!device_update_edus.empty()) {
    device_list_id_upon_completion = dev_list_id;
  } else {
    std::lock_guard<std::mutex> lock(state_mutex_);
    last_device_list_stream_id_ = dev_list_id;
  }

  const std::size_t device_update_count = device_update_edus.size();
  for (auto& edu : device_update_edus) {
    pending_edus.push_back(std::move(edu));
  }
  edu_limit =
      (edu_limit > device_update_count) ? (edu_limit - device_update_count) : 0;

  // 4. Прочие обычные и keyed EDU (typing и т.п.) на оставшиеся слоты, плюс до 50 PDU.
  std::vector<pcp::events::EventPtr> pdus;
  {
    std::lock_guard<std::mutex> lock(state_mutex_);

    auto other_edus = pop_pending_edus_locked(edu_limit);
    const std::size_t other_count = other_edus.size();
    for (auto& edu : other_edus) {
      pending_edus.push_back(std::move(edu));
    }
    edu_limit = (edu_limit > other_count) ? (edu_limit - other_count) : 0;

    while (edu_limit > 0 && !pending_edus_keyed_.empty()) {
      auto last_it = std::prev(pending_edus_keyed_.end());
      pending_edus.push_back(std::move(last_it->second));
      pending_edus_keyed_.erase(last_it);
      --edu_limit;
    }

    pdus = peek_pending_pdus_locked(MAX_PDUS_PER_TRANSACTION);
  }

  if (pdus.empty() && pending_edus.empty()) {
    return std::nullopt;
  }

  std::optional<std::int64_t> last_stream_ordering;
  if (!pdus.empty()) {
    last_stream_ordering = pdus.back()->internal_metadata().stream_ordering();
    if (!last_stream_ordering.has_value() || *last_stream_ordering == 0) {
      throw std::logic_error(
          "Expected non-zero stream_ordering on queued PDU " +
          pdus.back()->event_id());
    }
  }

  PreparedTransaction prepared;
  prepared.pdus = std::move(pdus);
  prepared.edus = std::move(pending_edus);
  prepared.to_device_message_stream_id = device_stream_id_upon_completion;
  prepared.device_list_stream_id = device_list_id_upon_completion;
  prepared.last_stream_ordering = last_stream_ordering;
  prepared.sticky_events = std::nullopt;
  return prepared;
}

void PerDestinationQueue::_complete_transaction(
    const PreparedTransaction& transaction) {
  // Удаляем успешно отправленные PDU из очереди в памяти.
  {
    std::lock_guard<std::mutex> lock(state_mutex_);
    for (const auto& pdu : transaction.pdus) {
      if (pdu) {
        erase_pending_pdu_locked(pdu->event_id());
      }
    }
  }

  // Продвигаем позиции в потоках to-device, device_lists, destinations и sticky backlog.
  if (transaction.to_device_message_stream_id.has_value() &&
      *transaction.to_device_message_stream_id != 0) {
    if (store_ && store_->deviceinbox) {
      store_->deviceinbox->delete_device_msgs_for_remote(
          destination_, *transaction.to_device_message_stream_id);
    }
    std::lock_guard<std::mutex> lock(state_mutex_);
    last_device_stream_id_ = *transaction.to_device_message_stream_id;
  }

  if (transaction.device_list_stream_id.has_value() &&
      *transaction.device_list_stream_id != 0) {
    queue_logger()->info(
        "Marking as sent '" + destination_ + "' " +
        std::to_string(*transaction.device_list_stream_id));
    if (store_ && store_->devices) {
      store_->devices->mark_as_sent_devices_by_remote(
          destination_, *transaction.device_list_stream_id);
    }
    std::lock_guard<std::mutex> lock(state_mutex_);
    last_device_list_stream_id_ = *transaction.device_list_stream_id;
  }

  if (transaction.last_stream_ordering.has_value() &&
      *transaction.last_stream_ordering != 0) {
    if (store_ && store_->transactions) {
      store_->transactions->set_destination_last_successful_stream_ordering(
          destination_, *transaction.last_stream_ordering);
    }
    std::lock_guard<std::mutex> lock(state_mutex_);
    last_successful_stream_ordering_ = *transaction.last_stream_ordering;
  }

  if (transaction.sticky_events.has_value()) {
    sticky_event_backlog_tracker_.complete_transaction(
        *transaction.sticky_events);
  }
}

// ============================================================================
// DestinationWakeupQueue (synapse/federation/sender/__init__.py)
// ============================================================================

DestinationWakeupQueue::DestinationWakeupQueue(
    FederationSender& sender,
    std::string server_name,
    std::shared_ptr<pcp::util::Clock> clock,
    double max_delay_s,
    pcp::util::BackgroundRunner background_runner,
    bool run_background_threads)
    : sender_(sender),
      server_name_(std::move(server_name)),
      clock_(std::move(clock)),
      max_delay_s_(max_delay_s > 0.0 ? max_delay_s : 0.02),
      background_runner_(std::move(background_runner)),
      run_background_threads_(run_background_threads) {}

DestinationWakeupQueue::~DestinationWakeupQueue() { shutdown(); }

std::size_t DestinationWakeupQueue::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return queue_index_.size();
}

void DestinationWakeupQueue::add_to_queue(const std::string& destination) {
  if (shutdown_called_.load(std::memory_order_acquire)) {
    return;
  }

  bool should_start = false;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!queue_index_.contains(destination)) {
      queue_list_.push_back(destination);
      queue_index_.emplace(destination, std::prev(queue_list_.end()));
    }
    if (!processing_.load(std::memory_order_acquire)) {
      processing_.store(true, std::memory_order_release);
      should_start = true;
    }
  }

  if (!should_start) {
    return;
  }

  auto run_handle = [this]() {
    worker_thread_id_.store(std::this_thread::get_id(),
                            std::memory_order_release);
    struct ThreadIdReset {
      std::atomic<std::thread::id>& id;
      ~ThreadIdReset() {
        id.store(std::thread::id{}, std::memory_order_release);
      }
    } tid_reset{worker_thread_id_};

    handle();
  };

  if (background_runner_) {
    background_runner_("_DestinationWakeupQueue.handle", std::move(run_handle));
    return;
  }

  if (!run_background_threads_) {
    pcp::metrics::run_as_background_process(
        "_DestinationWakeupQueue.handle", server_name_, std::move(run_handle));
    return;
  }

  std::optional<std::future<void>> prev_future;
  {
    std::lock_guard<std::mutex> lock(worker_mutex_);
    prev_future = std::move(worker_future_);
    worker_future_ = pcp::metrics::run_as_background_process_async(
        "_DestinationWakeupQueue.handle", server_name_, std::move(run_handle));
  }

  if (prev_future.has_value() && prev_future->valid()) {
    try {
      prev_future->wait();
    } catch (...) {
    }
  }
}

void DestinationWakeupQueue::shutdown() {
  shutdown_called_.store(true, std::memory_order_release);
  wait_for_idle();
}

void DestinationWakeupQueue::wait_for_idle() {
  std::optional<std::future<void>> fut;
  {
    std::lock_guard<std::mutex> lock(worker_mutex_);
    if (!worker_future_.has_value()) {
      return;
    }
    if (worker_thread_id_.load(std::memory_order_acquire) ==
        std::this_thread::get_id()) {
      return;
    }
    fut = std::move(worker_future_);
    worker_future_.reset();
  }
  if (fut.has_value() && fut->valid()) {
    try {
      pcp::logging::PreserveLoggingContext preserve;
      fut->wait();
    } catch (...) {
    }
  }
}

void DestinationWakeupQueue::handle() {
  bool owns_processing = true;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    processing_.store(true, std::memory_order_release);
  }
  struct ProcessingGuard {
    std::mutex& mtx;
    std::atomic<bool>& flag;
    bool& owns;
    ~ProcessingGuard() {
      if (owns) {
        std::lock_guard<std::mutex> lock(mtx);
        flag.store(false, std::memory_order_release);
      }
    }
  } guard{mutex_, processing_, owns_processing};

  std::size_t initial_size = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    initial_size = queue_list_.size();
    if (initial_size == 0) {
      processing_.store(false, std::memory_order_release);
      owns_processing = false;
      return;
    }
  }

  // Начинаем с задержки, позволяющей обработать всю очередь не дольше чем за
  // MAX_TIME_IN_QUEUE_S секунд, но не больше max_delay_s_.
  double current_sleep_seconds =
      std::min(max_delay_s_,
               MAX_TIME_IN_QUEUE_S / static_cast<double>(initial_size));

  while (!shutdown_called_.load(std::memory_order_acquire)) {
    std::string destination;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (queue_list_.empty()) {
        processing_.store(false, std::memory_order_release);
        owns_processing = false;
        break;
      }
      destination = std::move(queue_list_.front());
      queue_index_.erase(destination);
      queue_list_.pop_front();
    }

    auto queue = sender_.get_per_destination_queue(destination);
    if (!queue) {
      continue;
    }

    if (!queue->has_new_data_to_send()) {
      // Очередь этого сервера уже была пробуждена ранее другим событием.
      continue;
    }

    queue->attempt_new_transaction();

    if (shutdown_called_.load(std::memory_order_acquire)) {
      break;
    }

    if (clock_ && current_sleep_seconds > 0.0 && !clock_->is_shutdown()) {
      clock_->sleep(current_sleep_seconds);
    }

    if (shutdown_called_.load(std::memory_order_acquire)) {
      break;
    }

    std::size_t remaining = 0;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      remaining = queue_list_.size();
      if (remaining == 0) {
        processing_.store(false, std::memory_order_release);
        owns_processing = false;
        break;
      }
    }

    // Если за время ожидания в очередь добавились новые серверы, ускоряем цикл.
    current_sleep_seconds =
        std::min(current_sleep_seconds,
                 MAX_TIME_IN_QUEUE_S / static_cast<double>(remaining));
  }
}

// ============================================================================
// FederationSender (synapse/federation/sender/__init__.py)
// ============================================================================

FederationSender::FederationSender(FederationSenderDependencies deps)
    : server_name_(deps.config ? deps.config->server.server_name
                               : std::move(deps.server_name)),
      homeserver_instance_id_(deps.homeserver_instance_id.empty()
                                  ? generate_sender_instance_id()
                                  : std::move(deps.homeserver_instance_id)),
      instance_name_(deps.config ? deps.config->worker.instance_name
                                 : std::move(deps.instance_name)),
      config_(deps.config),
      federation_shard_config_(
          deps.config ? deps.config->worker.federation_shard_config
                      : std::move(deps.federation_shard_config)),
      federation_domain_whitelist_(
          deps.config ? deps.config->federation.federation_domain_whitelist
                      : std::move(deps.federation_domain_whitelist)),
      retry_config_(
          deps.config
              ? pcp::util::RetryConfig{
                    deps.config->federation.destination_min_retry_interval_ms,
                    deps.config->federation.destination_retry_multiplier,
                    deps.config->federation.destination_max_retry_interval_ms}
              : deps.retry_config),
      track_presence_(deps.config ? deps.config->server.track_presence
                                  : deps.track_presence),
      msc4354_enabled_(deps.config ? deps.config->experimental.msc4354_enabled
                                   : deps.msc4354_enabled),
      is_mine_id_(std::move(deps.is_mine_id)),
      is_mine_server_name_(std::move(deps.is_mine_server_name)),
      clock_(deps.clock ? std::move(deps.clock)
                        : std::make_shared<pcp::util::SystemClock>(server_name_)),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      state_(std::move(deps.state_handler)),
      external_cache_(std::move(deps.external_cache)),
      visibility_storage_(
          deps.visibility_storage
              ? std::move(deps.visibility_storage)
              : std::make_shared<FederationVisibilityStorage>(
                    store_, storage_controllers_, clock_, msc4354_enabled_)),
      on_notify_remote_server_up_(std::move(deps.on_notify_remote_server_up)),
      on_replication_remote_server_up_(
          std::move(deps.on_replication_remote_server_up)),
      background_runner_(std::move(deps.background_runner)),
      run_background_threads_(deps.run_background_threads),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (!is_mine_server_name_) {
    const std::string local_server = server_name_;
    is_mine_server_name_ = [local_server](std::string_view name) {
      return name == local_server;
    };
  }
  if (!is_mine_id_) {
    const std::string local_server = server_name_;
    is_mine_id_ = [local_server](std::string_view entity_id) {
      const auto colon = entity_id.find(':');
      return colon != std::string_view::npos &&
             entity_id.substr(colon + 1) == local_server;
    };
  }

  if (deps.transaction_manager) {
    transaction_manager_ = std::move(deps.transaction_manager);
  } else {
    TransactionManagerDependencies tm_deps;
    tm_deps.server_name = server_name_;
    tm_deps.clock = clock_;
    tm_deps.store = store_;
    tm_deps.transport_layer = std::move(deps.transport_layer);
    tm_deps.http_client = std::move(deps.http_client);
    tm_deps.federation_callbacks = std::move(deps.federation_callbacks);
    tm_deps.federation_metrics_domains =
        deps.config ? deps.config->federation.federation_metrics_domains
                    : std::move(deps.federation_metrics_domains);
    transaction_manager_ =
        std::make_shared<TransactionManager>(std::move(tm_deps));
  }

  // Регистрируем метрики LaterGauge очередей транзакций федерации.
  {
    auto alive = alive_flag_;
    transaction_queue_pending_destinations_gauge().register_hook(
        homeserver_instance_id_,
        [this, alive]() -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues values;
          if (!alive->load(std::memory_order_acquire)) {
            return values;
          }
          std::size_t running = 0;
          std::lock_guard<std::mutex> lock(queues_mutex_);
          for (const auto& [dest, queue] : per_destination_queues_) {
            (void)dest;
            if (queue && queue->transmission_loop_running()) {
              ++running;
            }
          }
          values[pcp::metrics::LabelValues{server_name_}] =
              static_cast<double>(running);
          return values;
        });

    transaction_queue_pending_pdus_gauge().register_hook(
        homeserver_instance_id_,
        [this, alive]() -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues values;
          if (!alive->load(std::memory_order_acquire)) {
            return values;
          }
          std::size_t total_pdus = 0;
          std::lock_guard<std::mutex> lock(queues_mutex_);
          for (const auto& [dest, queue] : per_destination_queues_) {
            (void)dest;
            if (queue) {
              total_pdus += queue->pending_pdu_count();
            }
          }
          values[pcp::metrics::LabelValues{server_name_}] =
              static_cast<double>(total_pdus);
          return values;
        });

    transaction_queue_pending_edus_gauge().register_hook(
        homeserver_instance_id_,
        [this, alive]() -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues values;
          if (!alive->load(std::memory_order_acquire)) {
            return values;
          }
          std::size_t total_edus = 0;
          std::lock_guard<std::mutex> lock(queues_mutex_);
          for (const auto& [dest, queue] : per_destination_queues_) {
            (void)dest;
            if (queue) {
              total_edus += queue->pending_edu_count();
            }
          }
          values[pcp::metrics::LabelValues{server_name_}] =
              static_cast<double>(total_edus);
          return values;
        });
  }

  const std::int64_t rr_txns_per_sec =
      deps.config
          ? deps.config->ratelimiting.federation_rr_transactions_per_room_per_second
          : deps.federation_rr_transactions_per_room_per_second;
  const double rr_txn_interval_per_room_s =
      (rr_txns_per_sec > 0) ? (1.0 / static_cast<double>(rr_txns_per_sec))
                            : 0.02;

  destination_wakeup_queue_ = std::make_unique<DestinationWakeupQueue>(
      *this,
      server_name_,
      clock_,
      rr_txn_interval_per_room_s,
      background_runner_,
      run_background_threads_);

  // Периодически пробуждаем серверы, у которых есть несинхронизированные catch-up PDU.
  if (deps.enable_catchup_wakeup_loop && clock_) {
    auto alive = alive_flag_;
    catchup_wakeup_loop_ = clock_->looping_call_now(
        [this, alive = std::move(alive)]() {
          if (!alive->load(std::memory_order_acquire) ||
              is_shutdown_.load(std::memory_order_acquire)) {
            return;
          }
          auto task = [this, alive]() {
            if (!alive->load(std::memory_order_acquire) ||
                is_shutdown_.load(std::memory_order_acquire)) {
              return;
            }
            _wake_destinations_needing_catchup();
          };
          if (background_runner_) {
            background_runner_("wake_destinations_needing_catchup",
                               std::move(task));
          } else {
            pcp::metrics::run_as_background_process(
                "wake_destinations_needing_catchup",
                server_name_,
                std::move(task));
          }
        },
        WAKEUP_RETRY_PERIOD.as_secs());
  }
}

FederationSender::~FederationSender() { shutdown(); }

void FederationSender::shutdown() {
  if (is_shutdown_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  alive_flag_->store(false, std::memory_order_release);

  if (catchup_wakeup_loop_) {
    catchup_wakeup_loop_->stop();
    catchup_wakeup_loop_.reset();
  }

  transaction_queue_pending_destinations_gauge()
      .unregister_hooks_for_homeserver_instance_id(homeserver_instance_id_);
  transaction_queue_pending_pdus_gauge()
      .unregister_hooks_for_homeserver_instance_id(homeserver_instance_id_);
  transaction_queue_pending_edus_gauge()
      .unregister_hooks_for_homeserver_instance_id(homeserver_instance_id_);

  if (destination_wakeup_queue_) {
    destination_wakeup_queue_->shutdown();
  }

  // Останавливаем цикл обработки событий.
  {
    std::optional<std::future<void>> fut;
    {
      std::lock_guard<std::mutex> lock(event_loop_mutex_);
      if (event_loop_future_.has_value() &&
          event_loop_thread_id_.load(std::memory_order_acquire) !=
              std::this_thread::get_id()) {
        fut = std::move(event_loop_future_);
        event_loop_future_.reset();
      }
    }
    if (fut.has_value() && fut->valid()) {
      try {
        pcp::logging::PreserveLoggingContext preserve;
        fut->wait();
      } catch (...) {
      }
    }
  }

  std::vector<std::shared_ptr<PerDestinationQueue>> queues_snapshot;
  {
    std::lock_guard<std::mutex> lock(queues_mutex_);
    queues_snapshot.reserve(per_destination_queues_.size());
    for (const auto& [dest, queue] : per_destination_queues_) {
      (void)dest;
      if (queue) {
        queues_snapshot.push_back(queue);
      }
    }
  }
  for (const auto& queue : queues_snapshot) {
    queue->shutdown();
  }

  if (transaction_manager_) {
    transaction_manager_->shutdown();
  }
}

void FederationSender::wait_for_idle() {
  {
    std::optional<std::future<void>> fut;
    {
      std::lock_guard<std::mutex> lock(event_loop_mutex_);
      if (event_loop_future_.has_value() &&
          event_loop_thread_id_.load(std::memory_order_acquire) !=
              std::this_thread::get_id()) {
        fut = std::move(event_loop_future_);
        event_loop_future_.reset();
      }
    }
    if (fut.has_value() && fut->valid()) {
      try {
        fut->wait();
      } catch (...) {
      }
    }
  }

  if (destination_wakeup_queue_) {
    destination_wakeup_queue_->wait_for_idle();
  }

  std::vector<std::shared_ptr<PerDestinationQueue>> queues_snapshot;
  {
    std::lock_guard<std::mutex> lock(queues_mutex_);
    queues_snapshot.reserve(per_destination_queues_.size());
    for (const auto& [dest, queue] : per_destination_queues_) {
      (void)dest;
      if (queue) {
        queues_snapshot.push_back(queue);
      }
    }
  }
  for (const auto& queue : queues_snapshot) {
    queue->wait_for_idle();
  }
}

bool FederationSender::is_domain_allowed(std::string_view domain) const {
  if (config_ != nullptr) {
    return config_->federation
        .is_domain_allowed_according_to_federation_whitelist(domain);
  }
  if (!federation_domain_whitelist_.has_value()) {
    return true;
  }
  return federation_domain_whitelist_->contains(std::string(domain));
}

std::shared_ptr<PerDestinationQueue>
FederationSender::get_per_destination_queue(const std::string& destination) {
  if (!is_domain_allowed(destination)) {
    return nullptr;
  }

  std::lock_guard<std::mutex> lock(queues_mutex_);
  const auto it = per_destination_queues_.find(destination);
  if (it != per_destination_queues_.end()) {
    return it->second;
  }

  PerDestinationQueueDependencies q_deps;
  q_deps.destination = destination;
  q_deps.server_name = server_name_;
  q_deps.instance_name = instance_name_;
  q_deps.federation_shard_config = federation_shard_config_;
  q_deps.retry_config = retry_config_;
  q_deps.msc4354_enabled = msc4354_enabled_;
  q_deps.clock = clock_;
  q_deps.store = store_;
  q_deps.storage_controllers = storage_controllers_;
  q_deps.state_handler = state_;
  q_deps.transaction_manager = transaction_manager_;
  q_deps.visibility_storage = visibility_storage_;
  q_deps.on_notify_remote_server_up = on_notify_remote_server_up_;
  q_deps.on_replication_remote_server_up = on_replication_remote_server_up_;
  q_deps.background_runner = background_runner_;
  q_deps.run_background_threads = run_background_threads_;

  auto queue = std::make_shared<PerDestinationQueue>(std::move(q_deps));
  per_destination_queues_.emplace(destination, queue);
  return queue;
}

void FederationSender::notify_new_server_joined(
    const std::string& server, const std::string& /*room_id*/) {
  // В настоящее время используется исключительно для MSC4354 (Sticky Events).
  if (!msc4354_enabled_) {
    return;
  }

  if (!federation_shard_config_.should_handle(instance_name_, server)) {
    return;
  }

  auto queue = get_per_destination_queue(server);
  if (!queue) {
    return;
  }

  queue->notify_sticky_event_backlog();
}

void FederationSender::notify_new_events(
    const pcp::types::RoomStreamToken& max_token) {
  // Используем только минимальный stream_ordering, игнорируя vector clock.
  const std::int64_t current_id = max_token.stream;

  std::int64_t observed = last_poked_id_.load(std::memory_order_seq_cst);
  while (current_id > observed &&
         !last_poked_id_.compare_exchange_weak(
             observed, current_id, std::memory_order_seq_cst)) {
  }

  if (is_shutdown_.load(std::memory_order_acquire)) {
    return;
  }

  bool expected = false;
  if (!is_processing_.compare_exchange_strong(
          expected, true, std::memory_order_seq_cst)) {
    return;
  }

  auto run_loop = [this]() {
    event_loop_thread_id_.store(std::this_thread::get_id(),
                                std::memory_order_release);
    struct ThreadIdReset {
      std::atomic<std::thread::id>& id;
      ~ThreadIdReset() {
        id.store(std::thread::id{}, std::memory_order_release);
      }
    } tid_reset{event_loop_thread_id_};

    _process_event_queue_loop();
  };

  if (background_runner_) {
    background_runner_("process_event_queue_for_federation",
                       std::move(run_loop));
    return;
  }

  if (!run_background_threads_) {
    pcp::metrics::run_as_background_process(
        "process_event_queue_for_federation", server_name_, std::move(run_loop));
    return;
  }

  std::optional<std::future<void>> prev_future;
  {
    std::lock_guard<std::mutex> lock(event_loop_mutex_);
    prev_future = std::move(event_loop_future_);
    event_loop_future_ = pcp::metrics::run_as_background_process_async(
        "process_event_queue_for_federation", server_name_, std::move(run_loop));
  }

  if (prev_future.has_value() && prev_future->valid()) {
    try {
      prev_future->wait();
    } catch (...) {
    }
  }
}

void FederationSender::handle_event_for_federation(
    const pcp::events::EventPtr& event,
    const std::unordered_map<std::string, std::optional<std::int64_t>>&
        event_to_received_ts) {
  if (!event) {
    return;
  }

  auto log = sender_logger();

  // Отправляем только события нашего сервера либо события send_on_behalf_of.
  const auto send_on_behalf_of = event->internal_metadata().get_send_on_behalf_of();
  const bool is_mine = is_mine_id_(event->sender());
  if (!is_mine && !send_on_behalf_of.has_value()) {
    log->debug("Not sending remote-origin event " + event->repr());
    return;
  }

  // Не отправляем out-of-band события членства (приглашения, отказы, knock).
  if (event->internal_metadata().is_out_of_band_membership()) {
    log->debug("Not sending OOB membership event " + event->repr());
    return;
  }

  // Не отправляем события с флагом proactively_send = false.
  if (!event->internal_metadata().should_proactively_send()) {
    log->debug("Not sending event with proactively_send=false: " +
               event->repr());
    return;
  }

  std::optional<std::set<std::string>> destinations;

  const auto prev_event_ids = event->prev_event_ids();
  if (prev_event_ids.empty()) {
    // Без prev_events состояние комнаты пусто — удалённых серверов в комнате нет.
    destinations.emplace();
  }

  if (!destinations.has_value() && store_ && store_->room) {
    // Для комнат в режиме partial state используем множество серверов,
    // зафиксированное при входе в комнату.
    auto partial_state_destinations =
        store_->room->get_partial_state_servers_at_join(event->room_id());
    if (partial_state_destinations.has_value()) {
      destinations = std::move(*partial_state_destinations);
    }
  }

  if (!destinations.has_value() && external_cache_) {
    // Проверяем внешний кэш (Redis) для state group до события и списка хостов.
    const auto sg = external_cache_->get("event_to_prev_state_group",
                                         event->event_id());
    if (sg.has_value() && !sg->is_null()) {
      const std::string sg_key =
          sg->is_string() ? sg->get<std::string>() : sg->dump();
      const auto cached_dests =
          external_cache_->get("get_joined_hosts", sg_key);
      if (cached_dests.has_value() && cached_dests->is_array()) {
        std::set<std::string> host_set;
        for (const auto& entry : *cached_dests) {
          if (entry.is_string()) {
            host_set.insert(entry.get<std::string>());
          }
        }
        destinations = std::move(host_set);
      } else {
        log->info("Unexpectedly did not have cached destinations for " +
                  sg_key + " / " + event->event_id());
      }
    } else if (external_cache_->is_enabled()) {
      log->info("Unexpectedly did not have cached prev group for " +
                event->event_id());
    }
  }

  if (!destinations.has_value()) {
    if (!state_) {
      log->error("Cannot calculate hosts in room for event " +
                 event->event_id() + ": StateHandler is null");
      return;
    }
    try {
      // Берём состояние ДО события (по prev_state_events для MSC4242 или prev_events),
      // чтобы последний заблокированный участник на удалённом сервере всё равно
      // получил событие собственного бана/кика.
      const std::vector<std::string> state_event_ids =
          pcp::events::supports_msc4242_state_dag(*event)
              ? event->prev_state_events()
              : prev_event_ids;
      destinations = state_->get_hosts_in_room_at_events(event->room_id(),
                                                         state_event_ids);
    } catch (const std::exception& e) {
      log->exception("Failed to calculate hosts in room for event: " +
                     event->event_id() + ": " + e.what());
      return;
    } catch (...) {
      log->exception("Failed to calculate hosts in room for event: " +
                     event->event_id());
      return;
    }
  }

  // Если это отзыв приглашения (m.room.member leave, sender != state_key и среди
  // auth_events есть invite для того же state_key), уведомляем сервер приглашённого.
  if (event->type() == pcp::api::EventTypes::Member &&
      event->membership() == std::string(pcp::api::Membership::LEAVE) &&
      event->state_key().has_value() &&
      event->sender() != *event->state_key() && store_ &&
      store_->events_worker) {
    const auto auth_events =
        store_->events_worker->get_events_as_list(event->auth_event_ids());
    for (const auto& auth_event : auth_events) {
      if (auth_event &&
          auth_event->type() == pcp::api::EventTypes::Member &&
          auth_event->state_key() == event->state_key() &&
          auth_event->membership() ==
              std::string(pcp::api::Membership::INVITE)) {
        destinations->insert(pcp::types::get_domain_from_id(*event->state_key()));
        break;
      }
    }
  }

  std::set<std::string> sharded_destinations;
  for (const auto& d : *destinations) {
    if (federation_shard_config_.should_handle(instance_name_, d)) {
      sharded_destinations.insert(d);
    }
  }

  if (send_on_behalf_of.has_value()) {
    // Сервер, от имени которого мы отправляем событие, уже обладает этим событием.
    sharded_destinations.erase(*send_on_behalf_of);
  }

  log->debug("Sending " + event->repr() + " to " +
             format_string_set(sharded_destinations));

  if (!sharded_destinations.empty()) {
    _send_pdu(event, sharded_destinations);

    const std::int64_t now = clock_->time_msec();
    const auto ts_it = event_to_received_ts.find(event->event_id());
    if (ts_it != event_to_received_ts.end() && ts_it->second.has_value()) {
      pcp::metrics::event_processing_lag_by_event()
          .labels(pcp::metrics::LabelValues{"federation_sender", server_name_})
          .observe(static_cast<double>(now - *ts_it->second) / 1000.0);
    }
  }
}

void FederationSender::_process_event_queue_loop() {
  is_processing_.store(true, std::memory_order_seq_cst);
  bool owns_processing = true;
  struct ProcessingGuard {
    std::atomic<bool>& flag;
    bool& owns;
    ~ProcessingGuard() {
      if (owns) {
        flag.store(false, std::memory_order_seq_cst);
      }
    }
  } guard{is_processing_, owns_processing};

  if (!store_ || !store_->events_worker) {
    return;
  }

  auto log = sender_logger();

  while (!is_shutdown_.load(std::memory_order_acquire)) {
    const std::int64_t last_token =
        detail::stream_get_federation_out_pos(*store_, "events");
    const std::int64_t poked_id = last_poked_id_.load(std::memory_order_seq_cst);

    const auto stream_res = detail::stream_get_all_new_event_ids_stream(
        *store_, last_token, poked_id, /*limit=*/100);
    const std::int64_t next_token = stream_res.next_id;

    std::vector<std::string> event_ids;
    event_ids.reserve(stream_res.event_to_received_ts.size());
    std::unordered_map<std::string, std::optional<std::int64_t>>
        event_to_received_ts;
    event_to_received_ts.reserve(stream_res.event_to_received_ts.size());

    for (const auto& [eid, rec_ts] : stream_res.event_to_received_ts) {
      event_ids.push_back(eid);
      event_to_received_ts[eid] = rec_ts;
    }

    const auto event_entries =
        store_->events_worker->get_unredacted_events_from_cache_or_db(
            event_ids);

    log->debug("Handling " + std::to_string(last_token) + " -> " +
               std::to_string(next_token) + ": " +
               std::to_string(event_entries.size()) +
               " events to send (current id " +
               std::to_string(last_poked_id_.load(std::memory_order_seq_cst)) +
               ")");

    if (event_entries.empty() &&
        next_token >= last_poked_id_.load(std::memory_order_seq_cst)) {
      // Отпускаем флаг с барьером seq_cst и перепроверяем last_poked_id_,
      // чтобы не потерять событие, пришедшее одновременно с выходом цикла.
      owns_processing = false;
      is_processing_.store(false, std::memory_order_seq_cst);
      if (!is_shutdown_.load(std::memory_order_acquire) &&
          last_poked_id_.load(std::memory_order_seq_cst) > next_token) {
        bool expected = false;
        if (is_processing_.compare_exchange_strong(
                expected, true, std::memory_order_seq_cst)) {
          owns_processing = true;
          continue;
        }
      }
      log->debug("All events processed");
      break;
    }

    // Группируем события по комнатам, строго сохраняя порядок event_ids.
    std::vector<std::string> room_order;
    std::unordered_map<std::string, std::vector<pcp::events::EventPtr>>
        events_by_room;

    for (const auto& event_id : event_ids) {
      const auto entry_it = event_entries.find(event_id);
      if (entry_it != event_entries.end() && entry_it->second.event) {
        const auto& ev = entry_it->second.event;
        auto [room_it, inserted] = events_by_room.emplace(
            ev->room_id(), std::vector<pcp::events::EventPtr>{});
        if (inserted) {
          room_order.push_back(ev->room_id());
        }
        room_it->second.push_back(ev);
      }
    }

    for (const auto& room_id : room_order) {
      const auto& room_events = events_by_room.at(room_id);
      if (room_events.empty()) {
        continue;
      }
      log->debug("Handling " + std::to_string(room_events.size()) +
                 " events in room " + room_id);
      pcp::util::Measure room_measure(*clock_, "handle_room_events",
                                      server_name_);
      for (const auto& ev : room_events) {
        handle_event_for_federation(ev, event_to_received_ts);
      }
    }

    log->debug("Successfully handled up to " + std::to_string(next_token));
    detail::stream_update_federation_out_pos(*store_, "events", next_token);

    if (!event_entries.empty()) {
      const std::int64_t now = clock_->time_msec();
      std::optional<std::int64_t> max_ts;
      for (const auto& [eid, ts] : event_to_received_ts) {
        (void)eid;
        if (ts.has_value() && *ts != 0) {
          if (!max_ts.has_value() || *ts > *max_ts) {
            max_ts = *ts;
          }
        }
      }

      if (max_ts.has_value()) {
        pcp::metrics::event_processing_lag()
            .labels(pcp::metrics::LabelValues{"federation_sender", server_name_})
            .set(static_cast<double>(now - *max_ts));
        pcp::metrics::event_processing_last_ts()
            .labels(pcp::metrics::LabelValues{"federation_sender", server_name_})
            .set(static_cast<double>(*max_ts));
      }

      pcp::metrics::events_processed_counter()
          .labels(pcp::metrics::LabelValues{server_name_})
          .inc(static_cast<double>(event_entries.size()));

      pcp::metrics::event_processing_loop_room_count()
          .labels(pcp::metrics::LabelValues{"federation_sender", server_name_})
          .inc(static_cast<double>(events_by_room.size()));
    }

    pcp::metrics::event_processing_loop_counter()
        .labels(pcp::metrics::LabelValues{"federation_sender", server_name_})
        .inc();

    pcp::metrics::event_processing_positions()
        .labels(pcp::metrics::LabelValues{"federation_sender", server_name_})
        .set(static_cast<double>(next_token));
  }
}

void FederationSender::_send_pdu(const pcp::events::EventPtr& pdu,
                                 const std::set<std::string>& destinations_in) {
  if (!pdu) {
    return;
  }

  std::set<std::string> destinations = destinations_in;
  destinations.erase(server_name_);

  sender_logger()->debug("Sending to: " + format_string_set(destinations));

  if (destinations.empty()) {
    return;
  }

  sent_pdus_destination_dist_total()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc(static_cast<double>(destinations.size()));
  sent_pdus_destination_dist_count()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc();

  const auto stream_ordering = pdu->internal_metadata().stream_ordering();
  if (!stream_ordering.has_value() || *stream_ordering == 0) {
    throw std::logic_error(
        "Expected non-zero stream_ordering on PDU being sent over federation: " +
        pdu->event_id());
  }

  // Фильтруем серверы по белому списку федерации, чтобы не отслеживать запрещённые домены.
  std::vector<std::string> allowed_destinations;
  allowed_destinations.reserve(destinations.size());
  for (const auto& d : destinations) {
    if (is_domain_allowed(d)) {
      allowed_destinations.push_back(d);
    }
  }

  if (allowed_destinations.empty()) {
    return;
  }

  if (store_ && store_->transactions) {
    store_->transactions->store_destination_rooms_entries(
        allowed_destinations, pdu->room_id(), *stream_ordering);

    allowed_destinations = pcp::util::filter_destinations_by_retry_limiter(
        allowed_destinations,
        *clock_,
        *store_->transactions,
        CATCHUP_RETRY_INTERVAL);
  }

  for (const auto& destination : allowed_destinations) {
    auto queue = get_per_destination_queue(destination);
    if (!queue) {
      throw std::logic_error(
          "Expected non-null PerDestinationQueue for whitelisted destination " +
          destination);
    }
    queue->send_pdu(pdu);
  }
}

void FederationSender::send_read_receipt(
    const pcp::types::ReadReceipt& receipt) {
  if (receipt.event_ids.empty()) {
    return;
  }

  const std::string& room_id = receipt.room_id;
  // Локальные квитанции прочтения всегда содержат 1 event_id.
  const std::string& event_id = receipt.event_ids[0];

  if (!storage_controllers_ || !storage_controllers_->state) {
    return;
  }

  const auto domains_set =
      storage_controllers_->state
          ->get_current_hosts_in_room_or_partial_state_approximation(room_id);

  std::vector<std::string> domains;
  domains.reserve(domains_set.size());
  for (const auto& d : domains_set) {
    if (!is_mine_server_name_(d) &&
        federation_shard_config_.should_handle(instance_name_, d)) {
      domains.push_back(d);
    }
  }

  if (store_ && store_->transactions) {
    domains = pcp::util::filter_destinations_by_retry_limiter(
        domains, *clock_, *store_->transactions, CATCHUP_RETRY_INTERVAL);
  }

  if (domains.empty()) {
    return;
  }

  // Разделяем серверы на немедленное пробуждение и отложенное (через DestinationWakeupQueue).
  std::vector<std::string> immediate_domains;
  std::vector<std::string> delay_domains;

  if (domains.size() < 10) {
    // Для небольших комнат (< 10 серверов) пробуждаем все домены сразу.
    immediate_domains = std::move(domains);
  } else {
    if (!store_ || !store_->events_worker) {
      immediate_domains = std::move(domains);
    } else {
      const auto metadata =
          store_->events_worker->get_metadata_for_event(room_id, event_id);
      if (!metadata.has_value()) {
        throw std::logic_error(
            "Missing event metadata for read receipt event " + event_id);
      }

      const std::string sender_domain =
          pcp::types::get_domain_from_id(metadata->sender);

      if (metadata->received_ts.has_value() &&
          (clock_->time_msec() - *metadata->received_ts < 60'000)) {
        // Для недавних сообщений (< 60 секунд) квитанции отправляем сразу.
        immediate_domains = std::move(domains);
      } else {
        // Иначе немедленно отправляем только домену отправителя события,
        // а остальные серверы ставим в очередь плавного пробуждения.
        for (auto& domain : domains) {
          if (domain == sender_domain) {
            immediate_domains.push_back(std::move(domain));
          } else {
            delay_domains.push_back(std::move(domain));
          }
        }
      }
    }
  }

  for (const auto& domain : immediate_domains) {
    auto queue = get_per_destination_queue(domain);
    if (!queue) {
      continue;
    }
    queue->queue_read_receipt(receipt);
    queue->attempt_new_transaction();
  }

  for (const auto& domain : delay_domains) {
    auto queue = get_per_destination_queue(domain);
    if (!queue) {
      continue;
    }
    queue->queue_read_receipt(receipt);
    destination_wakeup_queue_->add_to_queue(domain);
  }
}

void FederationSender::send_presence_to_destinations(
    const std::vector<pcp::api::UserPresenceState>& states,
    const std::vector<std::string>& destinations_in) {
  if (states.empty() || !track_presence_) {
    return;
  }

  // Отправляем по федерации только присутствие локальных пользователей.
  for (const auto& state : states) {
    if (!is_mine_id_(state.user_id)) {
      throw std::invalid_argument(
          "Attempted to send presence for remote user " + state.user_id);
    }
  }

  std::vector<std::string> destinations;
  destinations.reserve(destinations_in.size());
  for (const auto& d : destinations_in) {
    if (federation_shard_config_.should_handle(instance_name_, d)) {
      destinations.push_back(d);
    }
  }

  if (store_ && store_->transactions) {
    destinations = pcp::util::filter_destinations_by_retry_limiter(
        destinations, *clock_, *store_->transactions, CATCHUP_RETRY_INTERVAL);
  }

  for (const auto& destination : destinations) {
    if (is_mine_server_name_(destination)) {
      continue;
    }

    auto queue = get_per_destination_queue(destination);
    if (!queue) {
      continue;
    }
    queue->send_presence(states, /*start_loop=*/false);
    destination_wakeup_queue_->add_to_queue(destination);
  }
}

void FederationSender::build_and_send_edu(const std::string& destination,
                                          const std::string& edu_type,
                                          pcp::Json content,
                                          const std::optional<EduKey>& key) {
  if (is_mine_server_name_(destination)) {
    sender_logger()->info("Not sending EDU to ourselves");
    return;
  }

  if (!federation_shard_config_.should_handle(instance_name_, destination)) {
    return;
  }

  Edu edu(edu_type, std::move(content), server_name_, destination);
  send_edu(edu, key);
}

void FederationSender::send_edu(const Edu& edu,
                                const std::optional<EduKey>& key) {
  if (!federation_shard_config_.should_handle(instance_name_,
                                              edu.destination)) {
    return;
  }

  auto queue = get_per_destination_queue(edu.destination);
  if (!queue) {
    return;
  }

  if (key.has_value() && !key->empty()) {
    queue->send_keyed_edu(edu, *key);
  } else {
    queue->send_edu(edu);
  }
}

void FederationSender::send_device_messages(
    const pcp::types::StrCollection& destinations_in, bool immediate) {
  std::vector<std::string> destinations;
  destinations.reserve(destinations_in.size());
  for (const auto& destination : destinations_in) {
    if (federation_shard_config_.should_handle(instance_name_, destination) &&
        !is_mine_server_name_(destination)) {
      destinations.push_back(destination);
    }
  }

  if (store_ && store_->transactions) {
    destinations = pcp::util::filter_destinations_by_retry_limiter(
        destinations, *clock_, *store_->transactions, CATCHUP_RETRY_INTERVAL);
  }

  for (const auto& destination : destinations) {
    auto queue = get_per_destination_queue(destination);
    if (!queue) {
      continue;
    }
    if (immediate) {
      queue->attempt_new_transaction();
    } else {
      queue->mark_new_data();
      destination_wakeup_queue_->add_to_queue(destination);
    }
  }
}

void FederationSender::wake_destination(const std::string& destination) {
  if (is_mine_server_name_(destination)) {
    sender_logger()->warning("Not waking up ourselves");
    return;
  }

  if (!federation_shard_config_.should_handle(instance_name_, destination)) {
    return;
  }

  auto queue = get_per_destination_queue(destination);
  if (queue) {
    queue->attempt_new_transaction();
  }
}

std::int64_t FederationSender::get_current_token() const {
  // Фиктивный токен, когда отправка федерации не вынесена на отдельный воркер.
  return 0;
}

void FederationSender::federation_ack(const std::string& /*instance_name*/,
                                      std::int64_t /*token*/) {
  throw std::logic_error(
      "FederationSender::federation_ack is not expected to be called directly");
}

pcp::replication::tcp::StreamUpdateResult
FederationSender::get_replication_rows(
    const std::string& /*instance_name*/,
    std::int64_t /*from_token*/,
    std::int64_t /*to_token*/,
    std::int64_t /*target_row_count*/) {
  // Пустой результат, когда отправка федерации выполняется в текущем процессе.
  return pcp::replication::tcp::StreamUpdateResult{{}, 0, false};
}

void FederationSender::_wake_destinations_needing_catchup() {
  if (!store_ || !store_->transactions) {
    return;
  }

  auto log = sender_logger();
  std::optional<std::string> last_processed;

  while (!is_shutdown_.load(std::memory_order_acquire)) {
    auto destinations_to_wake =
        store_->transactions->get_catch_up_outstanding_destinations(
            last_processed);

    if (destinations_to_wake.empty()) {
      break;
    }

    last_processed = destinations_to_wake.back();

    std::vector<std::string> filtered;
    filtered.reserve(destinations_to_wake.size());
    for (auto& d : destinations_to_wake) {
      if (federation_shard_config_.should_handle(instance_name_, d) &&
          is_domain_allowed(d)) {
        filtered.push_back(std::move(d));
      }
    }

    for (const auto& destination : filtered) {
      if (is_shutdown_.load(std::memory_order_acquire)) {
        return;
      }
      log->info("Destination " + destination +
                " has outstanding catch-up, waking up.");
      wake_destination(destination);
      if (clock_ && !clock_->is_shutdown() &&
          !is_shutdown_.load(std::memory_order_acquire)) {
        clock_->sleep(WAKEUP_INTERVAL_BETWEEN_DESTINATIONS.as_secs());
      }
    }
  }
}

}  // namespace pcp::federation
