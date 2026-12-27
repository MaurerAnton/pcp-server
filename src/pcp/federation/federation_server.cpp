// Реализация сервера федерации Matrix, реестра EDU/Query, аутентификации X-Matrix,
// всех HTTP-сервлетов Federation API v1/v2/unstable, прокси сервисов приложений
// (MSC4512) и TransportLayerServer.
// Перевод synapse/federation/federation_server.py и
// synapse/federation/transport/server/{_base.py,federation.py,appservice_proxy.py,__init__.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/federation/federation_server.hpp"

#include "pcp/logging/context.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/events_bg_updates.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/keys.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/version.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <future>
#include <limits>
#include <random>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace pcp::federation {

namespace {

std::shared_ptr<pcp::logging::Logger> server_logger() {
  return pcp::logging::get_logger("synapse.federation.federation_server");
}

std::shared_ptr<pcp::logging::Logger> transport_base_logger() {
  return pcp::logging::get_logger("synapse.federation.transport.server._base");
}

std::shared_ptr<pcp::logging::Logger> transport_fed_logger() {
  return pcp::logging::get_logger("synapse.federation.transport.server.federation");
}

std::shared_ptr<pcp::logging::Logger> issue_8631_logger() {
  return pcp::logging::get_logger("synapse.8631_debug");
}

std::shared_ptr<pcp::logging::Logger> appservice_proxy_logger() {
  return pcp::logging::get_logger(
      "synapse.federation.transport.server.appservice_proxy");
}

std::shared_ptr<pcp::logging::Logger> transport_init_logger() {
  return pcp::logging::get_logger("synapse.federation.transport.server");
}

// Преобразует строку в нижний регистр ASCII.
std::string ascii_lower(std::string_view input) {
  std::string out(input);
  std::transform(out.begin(), out.end(), out.begin(), [](unsigned char c) {
    return static_cast<char>(std::tolower(c));
  });
  return out;
}

// Удаляет внешние двойные кавычки и раскрывает backslash-экранирование (\" -> ").
std::string strip_auth_quotes(std::string_view value) {
  if (value.size() >= 2 && value.front() == '"' && value.back() == '"') {
    std::string out;
    out.reserve(value.size() - 2);
    for (std::size_t i = 1; i + 1 < value.size(); ++i) {
      if (value[i] == '\\' && i + 2 < value.size()) {
        ++i;
      }
      out.push_back(value[i]);
    }
    return out;
  }
  return std::string(value);
}

// Экранирует литерал для вставки в регулярное выражение ECMAScript.
std::string escape_regex_literal(std::string_view input) {
  static constexpr std::string_view kSpecial = R"(\.^$|()[]{}*+?)";
  std::string out;
  out.reserve(input.size() + 8);
  for (char c : input) {
    if (kSpecial.find(c) != std::string_view::npos) {
      out.push_back('\\');
    }
    out.push_back(c);
  }
  return out;
}

// Извлекает именованный параметр из path_captures или бросает SynapseError(400).
const std::string& require_path_capture(const pcp::http::PathCaptures& captures,
                                        const std::string& key) {
  auto it = captures.find(key);
  if (it == captures.end()) {
    throw pcp::api::SynapseError(
        400, "Missing path parameter: " + key, pcp::api::Codes::MISSING_PARAM);
  }
  return it->second;
}

// Возвращает аутентифицированный origin или бросает SynapseError(401).
const std::string& require_origin(const std::optional<std::string>& origin) {
  if (!origin.has_value()) {
    throw NoAuthenticationError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Missing Authorization headers",
        pcp::api::Codes::UNAUTHORIZED);
  }
  return *origin;
}

// Возвращает разобранный JSON-объект тела запроса или пустой объект.
const pcp::Json& require_content_object(const std::optional<pcp::Json>& content) {
  if (!content.has_value() || !content->is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Content must be a JSON object.",
        pcp::api::Codes::BAD_JSON);
  }
  return *content;
}

// Возвращает параметры форматирования ошибок из конфигурации HomeServerConfig.
pcp::api::ErrorFormatOptions make_error_format_options(
    const pcp::config::HomeServerConfig* config) noexcept {
  pcp::api::ErrorFormatOptions opts{};
  if (config != nullptr) {
    opts.msc3848_enabled = config->experimental.msc3848_enabled;
  }
  return opts;
}

// Извлекает строгое целое число int64 из JSON (поддерживая целые числа без bool).
bool parse_json_int64(const pcp::Json& val, std::int64_t& out) noexcept {
  if (val.is_number_integer()) {
    out = val.get<std::int64_t>();
    return true;
  }
  if (val.is_number_unsigned()) {
    const auto u = val.get<std::uint64_t>();
    if (u <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      out = static_cast<std::int64_t>(u);
      return true;
    }
  }
  return false;
}

// Конвертирует pcp::http::HttpHeaders в pcp::http::Headers для appservice_proxy.
pcp::http::Headers to_client_headers(const pcp::http::HttpHeaders& src) {
  pcp::http::Headers dst;
  for (const auto& [_, entry] : src.entries()) {
    dst.set_raw_headers(entry.name, entry.values);
  }
  return dst;
}

// Потокобезопасный генератор случайных чисел для перемешивания комнат и выбора воркера.
std::mt19937_64& thread_rng() {
  thread_local std::mt19937_64 rng(std::random_device{}());
  return rng;
}

// Возвращает текущий Unix timestamp в секундах (для OpenTracing start_time).
double wall_time_seconds() noexcept {
  const auto now = std::chrono::system_clock::now().time_since_epoch();
  return std::chrono::duration<double>(now).count();
}

}  // namespace

// ============================================================================
// Валидаторы и метрики сервера федерации
// ============================================================================

pcp::api::SynapseError no_local_sfu_error() {
  return pcp::api::SynapseError(
      pcp::api::HttpStatus::BAD_REQUEST,
      "The request `url` does not match a LiveKit SFU of this server",
      pcp::api::Codes::INVALID_PARAM);
}

void validate_third_party_invite_signed(const pcp::Json& signed_obj) {
  if (!signed_obj.is_object()) {
    throw std::invalid_argument("signed must be a JSON object");
  }
  auto mxid_it = signed_obj.find("mxid");
  if (mxid_it == signed_obj.end() || !mxid_it->is_string()) {
    throw std::invalid_argument("signed.mxid must be a string");
  }
  auto token_it = signed_obj.find("token");
  if (token_it == signed_obj.end() || !token_it->is_string()) {
    throw std::invalid_argument("signed.token must be a string");
  }
  auto sigs_it = signed_obj.find("signatures");
  if (sigs_it == signed_obj.end() || !sigs_it->is_object()) {
    throw std::invalid_argument("signed.signatures must be a JSON object");
  }
  for (const auto& [server, key_map] : sigs_it->items()) {
    if (!key_map.is_object()) {
      throw std::invalid_argument(
          "signed.signatures[" + server + "] must be a JSON object");
    }
    for (const auto& [key_id, sig_val] : key_map.items()) {
      if (!sig_val.is_string()) {
        throw std::invalid_argument("signed.signatures[" + server + "][" + key_id +
                                    "] must be a string");
      }
    }
  }
}

pcp::metrics::Counter& received_pdus_counter() {
  static pcp::metrics::Counter instance(
      "synapse_federation_server_received_pdus",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return instance;
}

pcp::metrics::Counter& received_edus_counter() {
  static pcp::metrics::Counter instance(
      "synapse_federation_server_received_edus",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return instance;
}

pcp::metrics::Counter& received_queries_counter() {
  static pcp::metrics::Counter instance(
      "synapse_federation_server_received_queries",
      "",
      {"type", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return instance;
}

pcp::metrics::Histogram& pdu_process_time_histogram() {
  static pcp::metrics::Histogram instance(
      "synapse_federation_server_pdu_process_time",
      "Time taken to process an event",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return instance;
}

pcp::metrics::Gauge& last_received_pdu_ts_metric() {
  static pcp::metrics::Gauge instance(
      "synapse_federation_last_received_pdu_time",
      "The timestamp of the last PDU which was successfully received from the given domain",
      {"origin_server_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return instance;
}

std::unordered_set<std::string> get_event_ids_for_partial_state_join(
    const pcp::events::EventBase& join_event,
    const pcp::types::StateMap<std::string>& prev_state_ids,
    const std::map<std::string, pcp::storage::MemberSummary>& summary) {
  std::unordered_set<std::string> state_event_ids;

  // Возвращаем все не-member события состояния.
  for (const auto& [key, event_id] : prev_state_ids) {
    if (key.first != pcp::api::EventTypes::Member) {
      state_event_ids.insert(event_id);
    }
  }

  // Добавляем текущее событие членства самого входящего пользователя (auth event).
  const std::string& join_state_key = join_event.require_state_key();
  if (auto it = prev_state_ids.find(
          {std::string(pcp::api::EventTypes::Member), join_state_key});
      it != prev_state_ids.end()) {
    state_event_ids.insert(it->second);
  }

  // Если в комнате нет имени и канонического алиаса, добавляем героев для DM-комнат.
  const bool has_name =
      prev_state_ids.contains({std::string(pcp::api::EventTypes::Name), ""});
  const bool has_canonical_alias = prev_state_ids.contains(
      {std::string(pcp::api::EventTypes::CanonicalAlias), ""});
  if (!has_name && !has_canonical_alias) {
    const auto heroes = pcp::storage::main::extract_heroes_from_room_summary(
        summary, join_state_key);
    for (const auto& hero : heroes) {
      if (auto it = prev_state_ids.find(
              {std::string(pcp::api::EventTypes::Member), hero});
          it != prev_state_ids.end() && !it->second.empty()) {
        state_event_ids.insert(it->second);
      }
    }
  }

  return state_event_ids;
}

// ============================================================================
// DataStoreFederationServerAdapter
// ============================================================================

pcp::api::RoomVersion DataStoreFederationServerAdapter::get_room_version(
    const std::string& room_id) {
  return store_->room->get_room_version(room_id);
}

pcp::events::EventPtr DataStoreFederationServerAdapter::get_event(
    const std::string& event_id,
    bool allow_rejected,
    bool allow_none) {
  return store_->events_worker->get_event(
      event_id,
      pcp::storage::main::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      allow_rejected,
      allow_none);
}

std::unordered_map<std::string, pcp::events::EventPtr>
DataStoreFederationServerAdapter::get_events(
    const std::vector<std::string>& event_ids) {
  return store_->events_worker->get_events(event_ids);
}

void DataStoreFederationServerAdapter::record_event_failed_pull_attempt(
    const std::string& room_id,
    const std::string& event_id,
    const std::string& cause) {
  store_->federation->record_event_failed_pull_attempt(room_id, event_id, cause);
}

std::vector<std::string>
DataStoreFederationServerAdapter::get_stripped_room_state_ids_from_event_context(
    const pcp::events::EventBase& event,
    const pcp::events::EventContext& context) {
  return store_->events_worker->get_stripped_room_state_ids_from_event_context(
      event, context);
}

std::optional<std::pair<int, pcp::Json>>
DataStoreFederationServerAdapter::get_received_txn_response(
    const std::string& transaction_id,
    const std::string& origin) {
  auto res = store_->transactions->get_received_txn_response(transaction_id, origin);
  if (!res.has_value()) {
    return std::nullopt;
  }
  return std::make_pair(res->code, std::move(res->response_json));
}

void DataStoreFederationServerAdapter::set_received_txn_response(
    const std::string& transaction_id,
    const std::string& origin,
    int code,
    const pcp::Json& response_dict) {
  store_->transactions->set_received_txn_response(
      transaction_id, origin, code, response_dict);
}

std::optional<pcp::util::DestinationRetryTimings>
DataStoreFederationServerAdapter::get_destination_retry_timings(
    const std::string& destination) {
  return store_->transactions->get_destination_retry_timings(destination);
}

void DataStoreFederationServerAdapter::set_destination_retry_timings(
    const std::string& destination,
    std::optional<std::int64_t> failure_ts,
    std::int64_t retry_last_ts,
    std::int64_t retry_interval) {
  store_->transactions->set_destination_retry_timings(
      destination, failure_ts, retry_last_ts, retry_interval);
}

std::string DataStoreFederationServerAdapter::get_room_version_id(
    const std::string& room_id) {
  return store_->room->get_room_version_id(room_id);
}

bool DataStoreFederationServerAdapter::is_partial_state_room(
    const std::string& room_id) {
  return store_->room->is_partial_state_room(room_id);
}

bool DataStoreFederationServerAdapter::
    is_room_world_readable_or_publicly_joinable(const std::string& room_id) {
  return store_->user_directory->is_room_world_readable_or_publicly_joinable(
      room_id);
}

std::map<std::string, double>
DataStoreFederationServerAdapter::get_room_complexity(
    const std::string& room_id) {
  return store_->events_worker->get_room_complexity(room_id);
}

std::vector<pcp::events::EventPtr>
DataStoreFederationServerAdapter::get_events_as_list(
    const std::vector<std::string>& event_ids) {
  return store_->events_worker->get_events_as_list(event_ids);
}

std::vector<pcp::events::EventPtr>
DataStoreFederationServerAdapter::get_auth_chain(
    const std::string& room_id,
    const std::vector<std::string>& event_ids) {
  return store_->federation->get_auth_chain(room_id, event_ids);
}

std::unordered_set<std::string>
DataStoreFederationServerAdapter::get_auth_chain_ids(
    const std::string& room_id,
    const std::vector<std::string>& event_ids) {
  return store_->federation->get_auth_chain_ids(room_id, event_ids);
}

std::unordered_map<std::string, pcp::events::EventPtr>
DataStoreFederationServerAdapter::get_state_dag(
    const std::string& room_id,
    const std::unordered_set<std::string>& forward_extrems) {
  return store_->federation->get_state_dag(room_id, forward_extrems);
}

std::vector<pcp::storage::main::ForwardExtremityInfo>
DataStoreFederationServerAdapter::get_forward_extremities_for_room(
    const std::string& room_id) {
  return store_->forward_extremities->get_forward_extremities_for_room(room_id);
}

std::vector<std::string> DataStoreFederationServerAdapter::
    get_forward_extremities_for_room_at_stream_ordering(
        const std::string& room_id,
        std::int64_t stream_ordering) {
  return store_->federation->get_forward_extremities_for_room_at_stream_ordering(
      room_id, stream_ordering);
}

pcp::types::PersistedEventPosition
DataStoreFederationServerAdapter::get_position_for_event(
    const std::string& event_id) {
  return detail::stream_get_position_for_event(*store_, event_id);
}

std::optional<std::string>
DataStoreFederationServerAdapter::get_event_id_for_timestamp(
    const std::string& room_id,
    std::int64_t timestamp,
    pcp::api::Direction direction) {
  return store_->events_worker->get_event_id_for_timestamp(
      room_id, timestamp, direction);
}

std::map<std::string, pcp::storage::MemberSummary>
DataStoreFederationServerAdapter::get_room_summary(const std::string& room_id) {
  return store_->roommember->get_room_summary(room_id);
}

std::optional<std::string>
DataStoreFederationServerAdapter::get_user_id_for_open_id_token(
    const std::string& token,
    std::int64_t ts_now_ms) {
  return store_->openid->get_user_id_for_open_id_token(token, ts_now_ms);
}

void DataStoreFederationServerAdapter::insert_received_event_to_staging(
    const std::string& origin,
    const pcp::events::EventBase& event) {
  store_->federation->insert_received_event_to_staging(origin, event);
}

std::optional<std::int64_t>
DataStoreFederationServerAdapter::remove_received_event_from_staging(
    const std::string& origin,
    const std::string& event_id) {
  return store_->federation->remove_received_event_from_staging(origin, event_id);
}

std::optional<std::pair<std::string, std::string>>
DataStoreFederationServerAdapter::get_next_staged_event_id_for_room(
    const std::string& room_id) {
  return store_->federation->get_next_staged_event_id_for_room(room_id);
}

std::optional<std::pair<std::string, pcp::events::EventPtr>>
DataStoreFederationServerAdapter::get_next_staged_event_for_room(
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version) {
  return store_->federation->get_next_staged_event_for_room(
      room_id, room_version);
}

bool DataStoreFederationServerAdapter::prune_staged_events_in_room(
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version) {
  return store_->federation->prune_staged_events_in_room(room_id, room_version);
}

std::vector<std::string>
DataStoreFederationServerAdapter::get_all_rooms_with_staged_incoming_events() {
  return store_->federation->get_all_rooms_with_staged_incoming_events();
}

std::shared_ptr<pcp::storage::main::Lock>
DataStoreFederationServerAdapter::try_acquire_lock(
    const std::string& lock_name,
    const std::string& lock_key) {
  return store_->locks->try_acquire_lock(lock_name, lock_key);
}

std::optional<pcp::state::ServerAclEvaluator>
DataStoreFederationServerAdapter::get_server_acl_for_room(
    const std::string& room_id) {
  if (state_storage_ == nullptr) {
    return std::nullopt;
  }
  return state_storage_->get_server_acl_for_room(room_id);
}

std::vector<pcp::config::ApplicationService>
DataStoreFederationServerAdapter::get_app_services() const {
  return store_->appservice->get_app_services();
}

// ============================================================================
// FederationHandlerRegistry (synapse/federation/federation_server.py:1647)
// ============================================================================

FederationHandlerRegistry::FederationHandlerRegistry(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::string instance_name,
    SendEduReplicationFn send_edu_fn)
    : config_(&config),
      clock_(&clock),
      instance_name_(std::move(instance_name)),
      send_edu_fn_(std::move(send_edu_fn)) {}

void FederationHandlerRegistry::register_edu_handler(const std::string& edu_type,
                                                     EduHandlerFn handler) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (edu_handlers_.contains(edu_type)) {
    throw std::runtime_error("Already have an EDU handler for " + edu_type);
  }
  server_logger()->infof("Registering federation EDU handler for '%s'",
                         edu_type.c_str());
  edu_handlers_.emplace(edu_type, std::move(handler));
}

void FederationHandlerRegistry::register_query_handler(
    const std::string& query_type,
    QueryHandlerFn handler) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (query_handlers_.contains(query_type)) {
    throw std::runtime_error("Already have a Query handler for " + query_type);
  }
  server_logger()->infof("Registering federation query handler for '%s'",
                         query_type.c_str());
  query_handlers_.emplace(query_type, std::move(handler));
}

void FederationHandlerRegistry::register_instances_for_edu(
    const std::string& edu_type,
    std::vector<std::string> instance_names) {
  std::lock_guard<std::mutex> lock(mutex_);
  edu_type_to_instance_[edu_type] = std::move(instance_names);
}

void FederationHandlerRegistry::on_edu(const std::string& edu_type,
                                       const std::string& origin,
                                       const pcp::Json& content) {
  if (config_ != nullptr && !config_->server.track_presence &&
      edu_type == pcp::api::EduTypes::PRESENCE) {
    return;
  }

  EduHandlerFn handler;
  std::vector<std::string> instances;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = edu_handlers_.find(edu_type); it != edu_handlers_.end()) {
      handler = it->second;
    } else if (auto inst_it = edu_type_to_instance_.find(edu_type);
               inst_it != edu_type_to_instance_.end()) {
      instances = inst_it->second;
    } else {
      instances = {"master"};
    }
  }

  if (handler) {
    auto scope = pcp::logging::start_active_span_from_edu(content, "handle_edu");
    handler(origin, content);
    return;
  }

  const bool handled_locally =
      std::find(instances.begin(), instances.end(), instance_name_) !=
      instances.end();
  if (!handled_locally && !instances.empty() && send_edu_fn_) {
    std::uniform_int_distribution<std::size_t> dist(0, instances.size() - 1);
    const std::string& route_to = instances[dist(thread_rng())];
    send_edu_fn_(route_to, edu_type, origin, content);
    return;
  }

  server_logger()->warningf("No handler registered for EDU type %s",
                            edu_type.c_str());
}

pcp::Json FederationHandlerRegistry::on_query(
    const std::string& query_type,
    const std::map<std::string, std::string>& args) {
  QueryHandlerFn handler;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (auto it = query_handlers_.find(query_type); it != query_handlers_.end()) {
      handler = it->second;
    }
  }

  if (handler) {
    return handler(args);
  }

  server_logger()->warningf("No handler registered for query type %s",
                            query_type.c_str());
  throw pcp::api::NotFoundError("No handler for Query type '" + query_type + "'");
}

// ============================================================================
// FederationServer (synapse/federation/federation_server.py)
// ============================================================================

FederationServer::FederationServer(Dependencies deps)
    : FederationBase(std::move(deps.base)),
      config_(deps.config),
      signing_key_(std::move(deps.signing_key)),
      is_mine_user_(std::move(deps.is_mine_user)),
      owned_server_store_(
          deps.server_store == nullptr && store_ != nullptr
              ? std::make_unique<DataStoreFederationServerAdapter>(
                    *store_,
                    storage_controllers_ ? storage_controllers_->state.get()
                                         : nullptr)
              : nullptr),
      server_store_(deps.server_store != nullptr ? deps.server_store
                                                 : owned_server_store_.get()),
      server_spam_checker_(deps.server_spam_checker),
      handler_(deps.handler),
      federation_event_handler_(deps.federation_event_handler),
      state_handler_(deps.state_handler),
      event_auth_handler_(deps.event_auth_handler),
      join_rate_per_room_limiter_(deps.join_rate_per_room_limiter),
      e2e_keys_handler_(deps.e2e_keys_handler),
      device_handler_(deps.device_handler),
      worker_lock_handler_(deps.worker_lock_handler),
      federation_callbacks_(deps.federation_callbacks),
      registry_(deps.registry),
      room_list_handler_(deps.room_list_handler),
      room_summary_handler_(deps.room_summary_handler),
      event_creation_handler_provider_(
          std::move(deps.event_creation_handler_provider)),
      transaction_actions_(store_),
      server_linearizer_("fed_server", clock_.get()),
      transaction_resp_cache_(*clock_,
                              "fed_txn_handler",
                              server_name_,
                              pcp::util::Duration::from_seconds(30)),
      state_resp_cache_(*clock_,
                        "state_resp",
                        server_name_,
                        pcp::util::Duration::from_seconds(30)),
      state_ids_resp_cache_(*clock_,
                            "state_ids_resp",
                            server_name_,
                            pcp::util::Duration::from_seconds(30)) {
  if (!is_mine_user_) {
    is_mine_user_ = [this](const pcp::types::UserID& uid) {
      return is_mine_server_name(uid.domain);
    };
  }
  if (config_ != nullptr) {
    federation_metrics_domains_ = config_->federation.federation_metrics_domains;
  }
}

FederationServer::~FederationServer() {
  alive_->store(false, std::memory_order_release);
  if (staged_events_loop_) {
    staged_events_loop_->stop();
  }
}

std::string FederationServer::linearizer_key(const std::string& origin,
                                             const std::string& room_id) {
  std::string key;
  key.reserve(origin.size() + 1 + room_id.size());
  key.append(origin);
  key.push_back('\0');
  key.append(room_id);
  return key;
}

void FederationServer::handle_old_staged_events() {
  pcp::metrics::run_as_background_process(
      "_handle_old_staged_events", server_name_, [this]() {
        if (server_store_ == nullptr) {
          return;
        }
        auto room_ids = server_store_->get_all_rooms_with_staged_incoming_events();
        std::shuffle(room_ids.begin(), room_ids.end(), thread_rng());

        std::uniform_real_distribution<double> sleep_dist(0.0, 0.1);
        for (const auto& room_id : room_ids) {
          if (!alive_->load(std::memory_order_acquire)) {
            break;
          }
          const auto room_version = server_store_->get_room_version(room_id);
          auto lock = server_store_->try_acquire_lock(
              std::string(INBOUND_EVENT_HANDLING_LOCK_NAME), room_id);
          if (lock) {
            server_logger()->infof("Handling old staged inbound events in %s",
                                   room_id.c_str());
            auto alive_flag = alive_;
            std::thread([this,
                         alive_flag = std::move(alive_flag),
                         room_id,
                         room_version,
                         lock = std::move(lock)]() mutable {
              if (!alive_flag->load(std::memory_order_acquire)) {
                lock->release();
                return;
              }
              process_incoming_pdus_in_room_inner(
                  room_id, room_version, std::move(lock));
            }).detach();
          }
          if (clock_ != nullptr) {
            clock_->sleep(sleep_dist(thread_rng()));
          }
        }
      });
}

void FederationServer::assert_not_state_dag_room(const std::string& room_id,
                                                 std::string_view endpoint) {
  const auto room_version = server_store_->get_room_version(room_id);
  if (room_version.msc4242_state_dags) {
    // Возвращаем 400 (а не 5xx), чтобы удалённый сервер не уходил в backoff.
    throw pcp::api::SynapseError(
        400,
        std::string(endpoint) +
            " is not implemented for MSC4242 state DAG rooms",
        pcp::api::Codes::UNRECOGNIZED);
  }
}

std::pair<int, pcp::Json> FederationServer::on_backfill_request(
    const std::string& origin,
    const std::string& room_id,
    const std::vector<std::string>& versions,
    std::int64_t limit) {
  auto guard = server_linearizer_.queue(linearizer_key(origin, room_id));
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, room_id);
  assert_not_state_dag_room(room_id, "/backfill");

  auto pdus = handler_->on_backfill_request(origin, room_id, versions, limit);
  pcp::Json res = transaction_dict_from_pdus(pdus);

  if (federation_callbacks_ != nullptr) {
    federation_callbacks_->notify_on_event_delivered_over_federation(
        origin, pdus, FederatedEventDeliveryMethod::BACKFILL);
  }

  return {200, std::move(res)};
}

std::pair<int, pcp::Json> FederationServer::on_timestamp_to_event_request(
    const std::string& origin,
    const std::string& room_id,
    std::int64_t timestamp,
    pcp::api::Direction direction) {
  {
    auto guard = server_linearizer_.queue(linearizer_key(origin, room_id));
    event_auth_handler_->assert_host_in_room(room_id, origin);
    const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
    check_server_matches_acl(origin_host, room_id);

    if (server_store_->get_room_version(room_id).msc4242_state_dags) {
      throw pcp::api::SynapseError(
          404,
          "This endpoint is not yet implemented in MSC4242 rooms",
          pcp::api::Codes::NOT_FOUND);
    }

    auto event_id =
        server_store_->get_event_id_for_timestamp(room_id, timestamp, direction);
    if (event_id.has_value() && !event_id->empty()) {
      auto event = server_store_->get_event(
          *event_id, /*allow_rejected=*/false, /*allow_none=*/false);
      return {
          200,
          pcp::Json{
              {"event_id", *event_id},
              {"origin_server_ts", event->origin_server_ts()},
          },
      };
    }
  }

  throw pcp::api::SynapseError(
      404,
      "Unable to find event from " + std::to_string(timestamp) + " in direction " +
          std::string(pcp::api::to_string(direction)),
      pcp::api::Codes::NOT_FOUND);
}

std::pair<int, pcp::Json> FederationServer::on_incoming_transaction(
    const std::string& origin,
    const std::string& transaction_id,
    const std::string& destination,
    const pcp::Json& transaction_data) {
  auto log = server_logger();

  // При получении первой транзакции запускаем обработку отложенных staged-событий
  // и периодическую проверку раз в минуту (на случай протухших блокировок).
  bool expected = false;
  if (started_handling_of_staged_events_.compare_exchange_strong(expected, true)) {
    std::weak_ptr<std::atomic<bool>> weak_alive = alive_;
    std::thread([this, weak_alive]() {
      if (auto alive = weak_alive.lock();
          alive && alive->load(std::memory_order_acquire)) {
        this->handle_old_staged_events();
      }
    }).detach();

    if (clock_ != nullptr) {
      staged_events_loop_ = clock_->looping_call(
          [this, weak_alive]() {
            if (auto alive = weak_alive.lock();
                alive && alive->load(std::memory_order_acquire)) {
              this->handle_old_staged_events();
            }
          },
          std::chrono::minutes(1));
    }
  }

  const std::int64_t request_time = clock_->time_msec();

  if (transaction_id.empty()) {
    throw std::runtime_error("Transaction missing transaction_id");
  }

  Transaction transaction;
  transaction.transaction_id = transaction_id;
  transaction.destination = destination;
  transaction.origin = origin;
  if (transaction_data.is_object()) {
    if (auto ts_it = transaction_data.find("origin_server_ts");
        ts_it != transaction_data.end()) {
      std::int64_t ts = 0;
      if (parse_json_int64(*ts_it, ts)) {
        transaction.origin_server_ts = ts;
      }
    }
    if (auto pdus_it = transaction_data.find("pdus");
        pdus_it != transaction_data.end() && pdus_it->is_array()) {
      transaction.pdus.reserve(pdus_it->size());
      for (const auto& p : *pdus_it) {
        transaction.pdus.push_back(p);
      }
    }
    if (auto edus_it = transaction_data.find("edus");
        edus_it != transaction_data.end() && edus_it->is_array()) {
      transaction.edus.reserve(edus_it->size());
      for (const auto& e : *edus_it) {
        transaction.edus.push_back(e);
      }
    }
  }

  log->debugf("[%s] Got transaction", transaction_id.c_str());

  // Ранняя проверка ограничений протокола (<= 50 PDU, <= 100 EDU).
  if (transaction.pdus.size() > 50 || transaction.edus.size() > 100) {
    log->info("Transaction PDU or EDU count too large. Returning 400");
    return {400, pcp::Json::object()};
  }

  // От каждого origin одновременно обрабатываем не более одной транзакции.
  // Проверку выполняем до ResponseCache, чтобы не кэшировать 429-отказ.
  {
    std::lock_guard<std::mutex> lock(active_txn_mutex_);
    if (auto it = active_transactions_.find(origin);
        it != active_transactions_.end() && it->second != transaction_id) {
      log->warningf("Received another txn %s from %s while still processing %s",
                    transaction_id.c_str(),
                    origin.c_str(),
                    it->second.c_str());
      return {
          429,
          pcp::Json{
              {"errcode", std::string(pcp::api::Codes::UNKNOWN)},
              {"error", "Too many concurrent transactions"},
          },
      };
    }
  }

  return transaction_resp_cache_.wrap(
      std::make_pair(origin, transaction_id),
      [this, origin, transaction = std::move(transaction), request_time]() {
        return on_incoming_transaction_inner(origin, transaction, request_time);
      });
}

std::pair<int, pcp::Json> FederationServer::on_incoming_transaction_inner(
    const std::string& origin,
    const Transaction& transaction,
    std::int64_t request_time) {
  {
    std::lock_guard<std::mutex> lock(active_txn_mutex_);
    if (auto it = active_transactions_.find(origin);
        it != active_transactions_.end() &&
        it->second != transaction.transaction_id) {
      server_logger()->warningf(
          "Received another txn %s from %s while still processing %s",
          transaction.transaction_id.c_str(),
          origin.c_str(),
          it->second.c_str());
      return {
          429,
          pcp::Json{
              {"errcode", std::string(pcp::api::Codes::UNKNOWN)},
              {"error", "Too many concurrent transactions"},
          },
      };
    }
    active_transactions_[origin] = transaction.transaction_id;
  }

  struct ActiveTxnGuard {
    std::mutex& mutex;
    std::unordered_map<std::string, std::string>& map;
    std::string key;
    ~ActiveTxnGuard() noexcept {
      std::lock_guard<std::mutex> lock(mutex);
      map.erase(key);
    }
  } guard{active_txn_mutex_, active_transactions_, origin};

  return handle_incoming_transaction(origin, transaction, request_time);
}

std::pair<int, pcp::Json> FederationServer::handle_incoming_transaction(
    const std::string& origin,
    const Transaction& transaction,
    std::int64_t request_time) {
  auto log = server_logger();

  std::optional<std::pair<int, pcp::Json>> existing;
  if (server_store_ != nullptr) {
    if (transaction.transaction_id.empty()) {
      throw std::runtime_error(
          "Cannot persist a transaction with no transaction_id");
    }
    existing = server_store_->get_received_txn_response(
        transaction.transaction_id, origin);
  } else {
    existing = transaction_actions_.have_responded(origin, transaction);
  }

  if (existing.has_value()) {
    log->debugf("[%s] We've already responded to this request",
                transaction.transaction_id.c_str());
    return *existing;
  }

  log->debugf("[%s] Transaction is new", transaction.transaction_id.c_str());

  // Обрабатываем PDU и EDU параллельно, чтобы to-device и другие EDU не
  // блокировались за тяжёлой обработкой PDU.
  auto edu_future = pcp::logging::defer_to_thread(
      [this, &origin, &transaction]() { handle_edus_in_txn(origin, transaction); });

  std::exception_ptr pdu_error;
  pcp::Json pdu_results = pcp::Json::object();
  try {
    pdu_results = handle_pdus_in_txn(origin, transaction, request_time);
  } catch (...) {
    pdu_error = std::current_exception();
  }

  std::exception_ptr edu_error;
  try {
    edu_future.get();
  } catch (...) {
    edu_error = std::current_exception();
  }

  if (pdu_error) {
    std::rethrow_exception(pdu_error);
  }
  if (edu_error) {
    std::rethrow_exception(edu_error);
  }

  pcp::Json response = {{"pdus", std::move(pdu_results)}};
  log->debugf("Returning: %s", response.dump().c_str());

  if (server_store_ != nullptr) {
    server_store_->set_received_txn_response(
        transaction.transaction_id, origin, 200, response);
  } else {
    transaction_actions_.set_response(origin, transaction, 200, response);
  }
  return {200, std::move(response)};
}

pcp::Json FederationServer::handle_pdus_in_txn(const std::string& origin,
                                               const Transaction& transaction,
                                               std::int64_t request_time) {
  auto log = server_logger();

  received_pdus_counter()
      .labels(pcp::metrics::LabelMap{
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
      .inc(static_cast<double>(transaction.pdus.size()));

  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);

  std::map<std::string, std::vector<pcp::events::EventPtr>> pdus_by_room;
  std::int64_t newest_pdu_ts = 0;

  for (const auto& p : transaction.pdus) {
    if (!p.is_object()) {
      log->info("Ignoring PDU that is not a JSON object");
      continue;
    }

    const std::string possible_event_id =
        (p.contains("event_id") && p["event_id"].is_string())
            ? p["event_id"].get<std::string>()
            : std::string("<Unknown>");

    auto room_it = p.find("room_id");
    if (room_it == p.end() || !room_it->is_string() ||
        room_it->get<std::string_view>().empty()) {
      log->infof("Ignoring PDU as does not have a room_id. Event ID: %s",
                 possible_event_id.c_str());
      continue;
    }
    const std::string room_id = room_it->get<std::string>();

    std::optional<pcp::api::RoomVersion> room_version;
    try {
      room_version = server_store_->get_room_version(room_id);
    } catch (const pcp::api::NotFoundError&) {
      log->infof("Ignoring PDU for unknown room_id: %s", room_id.c_str());
      continue;
    } catch (const pcp::api::UnsupportedRoomVersionError& e) {
      log->infof("Ignoring PDU: %s", e.what());
      continue;
    }

    pcp::events::EventPtr event;
    try {
      event = event_from_pdu_json(p, *room_version, request_time);
    } catch (const pcp::api::SynapseError& e) {
      log->infof("Ignoring PDU for failing to deserialize: %s", e.what());
      continue;
    } catch (const std::exception& e) {
      log->errorf("Error deserializing PDU: %s", e.what());
      continue;
    }

    pdus_by_room[room_id].push_back(event);
    if (event->origin_server_ts() > newest_pdu_ts) {
      newest_pdu_ts = event->origin_server_ts();
    }
  }

  pcp::Json pdu_results = pcp::Json::object();
  std::mutex results_mutex;

  std::vector<std::string> room_ids;
  room_ids.reserve(pdus_by_room.size());
  for (const auto& [rid, _] : pdus_by_room) {
    room_ids.push_back(rid);
  }

  auto process_pdu = [&](const pcp::events::EventPtr& pdu) -> pcp::Json {
    const std::string& event_id = pdu->event_id();
    pcp::logging::LoggingContextGuard ctx_guard(
        pcp::logging::nested_logging_context(event_id));
    try {
      handle_received_pdu(origin, pdu);
      return pcp::Json::object();
    } catch (const pcp::api::FederationError& e) {
      log->warningf("Error handling PDU %s: %s", event_id.c_str(), e.what());
      return pcp::Json{{"error", e.what()}};
    } catch (const std::exception& e) {
      log->errorf("Failed to handle PDU %s: %s", event_id.c_str(), e.what());
      return pcp::Json{{"error", e.what()}};
    }
  };

  auto process_pdus_for_room = [&](const std::string& room_id) {
    pcp::logging::LoggingContextGuard room_ctx(
        pcp::logging::nested_logging_context(room_id));
    log->debugf("Processing PDUs for %s", room_id.c_str());

    const auto& room_pdus = pdus_by_room.at(room_id);
    try {
      check_server_matches_acl(origin_host, room_id);
    } catch (const pcp::api::AuthError& e) {
      log->warningf("Ignoring PDUs for room %s from banned server",
                    room_id.c_str());
      const pcp::Json err_json = e.error_dict(make_error_format_options(config_));
      std::lock_guard<std::mutex> lock(results_mutex);
      for (const auto& pdu : room_pdus) {
        pdu_results[pdu->event_id()] = err_json;
      }
      return;
    }

    for (const auto& pdu : room_pdus) {
      pcp::Json res = process_pdu(pdu);
      std::lock_guard<std::mutex> lock(results_mutex);
      pdu_results[pdu->event_id()] = std::move(res);
    }
  };

  if (!room_ids.empty()) {
    pcp::util::concurrently_execute(
        process_pdus_for_room, room_ids, TRANSACTION_CONCURRENCY_LIMIT);
  }

  if (newest_pdu_ts > 0 && federation_metrics_domains_.contains(origin)) {
    last_received_pdu_ts_metric()
        .labels(pcp::metrics::LabelMap{
            {"origin_server_name", origin},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
        .set(static_cast<double>(newest_pdu_ts) / 1000.0);
  }

  return pdu_results;
}

void FederationServer::handle_edus_in_txn(const std::string& origin,
                                          const Transaction& transaction) {
  auto log = server_logger();

  auto process_edu = [&](const pcp::Json& edu_dict) {
    received_edus_counter()
        .labels(pcp::metrics::LabelMap{
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
        .inc();

    if (!edu_dict.is_object() || !edu_dict.contains("edu_type") ||
        !edu_dict["edu_type"].is_string() || !edu_dict.contains("content")) {
      throw pcp::api::SynapseError(500, "Error handing malformed EDU");
    }

    // Делаем независимую копию content, т.к. ниже можем удалять комнаты по ACL.
    Edu edu(edu_dict.at("edu_type").get<std::string>(),
            edu_dict.at("content"),
            origin,
            server_name_);

    try {
      // MSC4163: применяем Server ACL к m.typing.
      if (edu.edu_type == pcp::api::EduTypes::TYPING) {
        const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
        const std::string room_id = edu.content.at("room_id").get<std::string>();
        try {
          check_server_matches_acl(origin_host, room_id);
        } catch (const pcp::api::AuthError&) {
          log->warningf(
              "Ignoring typing EDU for room %s from banned server because of ACL's",
              room_id.c_str());
          return;
        }
      }

      // MSC4163: применяем Server ACL к m.receipt по каждой комнате в content.
      if (edu.edu_type == pcp::api::EduTypes::RECEIPT && edu.content.is_object()) {
        const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
        std::set<std::string> to_remove_room_ids;
        for (const auto& [room_id, _] : edu.content.items()) {
          try {
            check_server_matches_acl(origin_host, room_id);
          } catch (const pcp::api::AuthError&) {
            to_remove_room_ids.insert(room_id);
          }
        }

        if (!to_remove_room_ids.empty()) {
          log->warningf(
              "Ignoring receipts in EDU for %zu rooms from banned server %s "
              "because of ACL's",
              to_remove_room_ids.size(),
              origin_host.c_str());
          for (const auto& room_id : to_remove_room_ids) {
            edu.content.erase(room_id);
          }
          if (edu.content.empty()) {
            return;
          }
        }
      }

      if (registry_ != nullptr) {
        registry_->on_edu(edu.edu_type, origin, edu.content);
      }
    } catch (const std::exception& e) {
      log->errorf("Error handling EDU of type %s: %s",
                  edu.edu_type.c_str(),
                  e.what());
      throw pcp::api::SynapseError(
          500, "Error handing EDU of type " + edu.edu_type);
    }
  };

  if (!transaction.edus.empty()) {
    pcp::util::concurrently_execute(
        process_edu, transaction.edus, TRANSACTION_CONCURRENCY_LIMIT);
  }
}

std::pair<int, pcp::Json> FederationServer::on_room_state_request(
    const std::string& origin,
    const std::string& room_id,
    const std::string& event_id) {
  event_auth_handler_->assert_host_in_room(room_id, origin);
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, room_id);
  assert_not_state_dag_room(room_id, "/state");

  auto guard = server_linearizer_.queue(linearizer_key(origin, room_id));

  const bool track_deliveries =
      federation_callbacks_ != nullptr &&
      federation_callbacks_->interested_in_events_delivered_over_federation();
  if (!track_deliveries) {
    pcp::Json resp = state_resp_cache_.wrap(
        std::make_pair(room_id, event_id), [this, &room_id, &event_id]() {
          return on_context_state_request_compute(room_id, event_id);
        });
    return {200, std::move(resp)};
  }

  auto [resp, events] =
      on_context_state_request_compute_with_events(room_id, event_id);
  federation_callbacks_->notify_on_event_delivered_over_federation(
      origin, events, FederatedEventDeliveryMethod::STATE);
  return {200, std::move(resp)};
}

std::pair<int, pcp::Json> FederationServer::on_state_ids_request(
    const std::string& origin,
    const std::string& room_id,
    const std::string& event_id) {
  auto scope = pcp::logging::start_active_span("on_state_ids_request");
  pcp::logging::tag_args({
      {"origin", origin},
      {"room_id", room_id},
      {"event_id", event_id},
  });

  if (event_id.empty()) {
    throw std::logic_error("Specify an event");
  }

  event_auth_handler_->assert_host_in_room(room_id, origin);
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, room_id);
  assert_not_state_dag_room(room_id, "/state_ids");

  pcp::Json resp = state_ids_resp_cache_.wrap(
      std::make_pair(room_id, event_id), [this, &room_id, &event_id]() {
        return on_state_ids_request_compute(room_id, event_id);
      });
  return {200, std::move(resp)};
}

pcp::Json FederationServer::on_state_ids_request_compute(
    const std::string& room_id,
    const std::string& event_id) {
  auto scope = pcp::logging::start_active_span("_on_state_ids_request_compute");
  pcp::logging::tag_args({
      {"room_id", room_id},
      {"event_id", event_id},
  });

  const auto state_ids = handler_->get_state_ids_for_pdu(room_id, event_id);
  const auto auth_chain_ids_set =
      server_store_->get_auth_chain_ids(room_id, state_ids);
  std::vector<std::string> auth_chain_ids(
      auth_chain_ids_set.begin(), auth_chain_ids_set.end());

  return pcp::Json{
      {"pdu_ids", state_ids},
      {"auth_chain_ids", std::move(auth_chain_ids)},
  };
}

pcp::Json FederationServer::on_context_state_request_compute(
    const std::string& room_id,
    const std::string& event_id) {
  auto [resp, _events] =
      on_context_state_request_compute_with_events(room_id, event_id);
  return resp;
}

std::pair<pcp::Json, std::vector<pcp::events::EventPtr>>
FederationServer::on_context_state_request_compute_with_events(
    const std::string& room_id,
    const std::string& event_id) {
  const auto event_ids = handler_->get_state_ids_for_pdu(room_id, event_id);
  const auto pdus = server_store_->get_events_as_list(event_ids);

  std::vector<std::string> pdu_event_ids;
  pdu_event_ids.reserve(pdus.size());
  for (const auto& pdu : pdus) {
    if (pdu) {
      pdu_event_ids.push_back(pdu->event_id());
    }
  }
  const auto auth_chain = server_store_->get_auth_chain(room_id, pdu_event_ids);

  pcp::Json resp = {
      {"pdus", serialize_and_filter_pdus(pdus)},
      {"auth_chain", serialize_and_filter_pdus(auth_chain)},
  };

  std::vector<pcp::events::EventPtr> all_events;
  all_events.reserve(pdus.size() + auth_chain.size());
  all_events.insert(all_events.end(), pdus.begin(), pdus.end());
  all_events.insert(all_events.end(), auth_chain.begin(), auth_chain.end());

  return {std::move(resp), std::move(all_events)};
}

std::pair<int, pcp::Json> FederationServer::on_pdu_request(
    const std::string& origin,
    const std::string& event_id) {
  auto pdu = handler_->get_persisted_pdu(origin, event_id);
  if (pdu) {
    if (federation_callbacks_ != nullptr) {
      federation_callbacks_->notify_on_event_delivered_over_federation(
          origin, {pdu}, FederatedEventDeliveryMethod::EVENT);
    }
    return {200, transaction_dict_from_pdus({pdu})};
  }
  return {404, pcp::Json("")};
}

std::pair<int, pcp::Json> FederationServer::on_query_request(
    const std::string& query_type,
    const std::map<std::string, std::string>& args) {
  received_queries_counter()
      .labels(pcp::metrics::LabelMap{
          {"type", query_type},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
      .inc();
  pcp::Json resp = registry_->on_query(query_type, args);
  return {200, std::move(resp)};
}

pcp::Json FederationServer::on_get_extremities_request(
    const std::string& origin,
    const std::string& room_id) {
  // Сначала проверяем участие хоста в комнате, чтобы не раскрывать содержимое ACL.
  event_auth_handler_->assert_host_in_room(room_id, origin);
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, room_id);

  const auto extremities =
      server_store_->get_forward_extremities_for_room(room_id);
  std::vector<std::string> prev_event_ids;
  prev_event_ids.reserve(extremities.size());
  for (const auto& info : extremities) {
    prev_event_ids.push_back(info.event_id);
  }
  if (prev_event_ids.empty()) {
    throw pcp::api::SynapseError(500, "Room has no forward extremities");
  }
  return pcp::Json{{"prev_events", std::move(prev_event_ids)}};
}

pcp::Json FederationServer::on_make_join_request(
    const std::string& origin,
    const std::string& room_id,
    const std::string& user_id,
    const std::vector<std::string>& supported_versions) {
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, room_id);

  const std::string room_version = server_store_->get_room_version_id(room_id);
  if (std::find(supported_versions.begin(), supported_versions.end(),
                room_version) == supported_versions.end()) {
    server_logger()->warningf(
        "Room version %s not in supported_versions", room_version.c_str());
    throw pcp::api::IncompatibleRoomVersionError(room_version);
  }

  if (join_rate_per_room_limiter_ != nullptr) {
    join_rate_per_room_limiter_->ratelimit(
        std::nullopt,
        room_id,
        /*rate_hz=*/std::nullopt,
        /*burst_count=*/std::nullopt,
        /*update=*/false);
  }

  auto pdu = handler_->on_make_join_request(origin, room_id, user_id);
  return pcp::Json{
      {"event", pdu->get_templated_pdu_json()},
      {"room_version", room_version},
  };
}

pcp::Json FederationServer::on_invite_request(
    const std::string& origin,
    const std::string& expected_room_id,
    const std::string& expected_event_id,
    const pcp::Json& event_json,
    const std::string& room_version_id) {
  auto room_version_opt = pcp::api::KNOWN_ROOM_VERSIONS.get(room_version_id);
  if (!room_version_opt.has_value()) {
    throw pcp::api::SynapseError(
        400,
        "Homeserver does not support this room version",
        pcp::api::Codes::UNSUPPORTED_ROOM_VERSION);
  }
  const auto& room_version = *room_version_opt;

  pcp::events::EventPtr pdu = event_from_pdu_json(event_json, room_version);
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, pdu->room_id());

  if (pdu->event_id() != expected_event_id) {
    throw pcp::api::SynapseError(
        400,
        "Invite event ID must match event ID specified in the federation `/invite` request",
        pcp::api::Codes::INVALID_PARAM);
  }
  if (pdu->room_id() != expected_room_id) {
    throw pcp::api::SynapseError(
        400,
        "The room_id specified in the invite event must match room ID specified in the federation `/invite` request",
        pcp::api::Codes::INVALID_PARAM);
  }

  if (server_spam_checker_ != nullptr &&
      server_spam_checker_->should_drop_federated_event(*pdu)) {
    server_logger()->infof("Federated event contains spam, dropping %s",
                           pdu->event_id().c_str());
    throw pcp::api::SynapseError(403, pcp::api::Codes::FORBIDDEN);
  }

  try {
    pdu = check_sigs_and_hash(room_version, pdu);
  } catch (const InvalidEventSignatureError& e) {
    const std::string errmsg = "event id " + pdu->event_id() + ": " + e.what();
    server_logger()->warning(errmsg);
    throw pcp::api::SynapseError(403, errmsg, pcp::api::Codes::FORBIDDEN);
  }

  auto ret_pdu = handler_->on_invite_request(origin, pdu, room_version);
  const std::int64_t time_now = clock_->time_msec();
  return pcp::Json{{"event", ret_pdu->get_pdu_json(time_now)}};
}

pcp::Json FederationServer::on_send_join_request(
    const std::string& origin,
    const pcp::Json& content,
    const std::string& room_id,
    bool caller_supports_partial_state) {
  pcp::logging::set_tag(
      std::string(pcp::logging::SynapseTags::SEND_JOIN_RESPONSE_IS_PARTIAL_STATE),
      caller_supports_partial_state);

  if (join_rate_per_room_limiter_ != nullptr) {
    join_rate_per_room_limiter_->ratelimit(
        std::nullopt,
        room_id,
        /*rate_hz=*/std::nullopt,
        /*burst_count=*/std::nullopt,
        /*update=*/false);
  }

  auto [event, context] = on_send_membership_event(
      origin, content, pcp::api::Membership::JOIN, room_id);

  const bool is_state_dag = pcp::events::supports_msc4242_state_dag(*event);
  if (is_state_dag) {
    // Ускоренный вход пока не поддерживается для MSC4242 State DAG комнат.
    caller_supports_partial_state = false;
  }

  const std::int64_t stream_ordering_of_join =
      server_store_->get_position_for_event(event->event_id()).stream;

  const auto prev_state_ids = context->get_prev_state_ids();

  std::vector<std::string> state_event_ids;
  std::optional<std::set<std::string>> servers_in_room;
  if (caller_supports_partial_state) {
    const auto summary = server_store_->get_room_summary(room_id);
    const auto partial_ids =
        get_event_ids_for_partial_state_join(*event, prev_state_ids, summary);
    state_event_ids.assign(partial_ids.begin(), partial_ids.end());
    if (state_handler_ != nullptr) {
      servers_in_room = state_handler_->get_hosts_in_room_at_events(
          room_id, event->prev_event_ids());
    }
  } else {
    state_event_ids.reserve(prev_state_ids.size());
    for (const auto& [_, eid] : prev_state_ids) {
      state_event_ids.push_back(eid);
    }
  }

  std::vector<pcp::events::EventPtr> state_dag;
  std::vector<pcp::events::EventPtr> state_events;
  std::vector<pcp::events::EventPtr> auth_chain_events;

  if (is_state_dag) {
    const auto prev_state_vec = event->prev_state_events();
    std::unordered_set<std::string> prev_state_set(prev_state_vec.begin(),
                                                   prev_state_vec.end());
    const auto state_dag_map = server_store_->get_state_dag(room_id, prev_state_set);
    state_dag.reserve(state_dag_map.size());
    for (const auto& [_, ev] : state_dag_map) {
      if (ev) {
        state_dag.push_back(ev);
      }
    }
  } else {
    auto auth_chain_ids_set =
        server_store_->get_auth_chain_ids(room_id, state_event_ids);

    // Если вызывающий запросил partial_state, исключаем из auth_chain события,
    // которые уже присутствуют в state_event_ids.
    if (caller_supports_partial_state) {
      for (const auto& eid : state_event_ids) {
        auth_chain_ids_set.erase(eid);
      }
    }

    std::vector<std::string> auth_chain_ids(
        auth_chain_ids_set.begin(), auth_chain_ids_set.end());
    auth_chain_events = server_store_->get_events_as_list(auth_chain_ids);
    state_events = server_store_->get_events_as_list(state_event_ids);
  }

  const std::int64_t time_now = clock_->time_msec();
  pcp::Json resp = {
      {"event", event->get_pdu_json(time_now)},
      {"members_omitted", caller_supports_partial_state},
  };
  if (is_state_dag) {
    resp["state_dag"] = serialize_and_filter_pdus(state_dag, time_now);
  } else {
    resp["state"] = serialize_and_filter_pdus(state_events, time_now);
    resp["auth_chain"] = serialize_and_filter_pdus(auth_chain_events, time_now);
  }

  // Если на момент входа в комнате более одного forward extremity, отправляем
  // служебное dummy-событие, чтобы связать ветки и позволить новому серверу backfill.
  const auto forward_extremities =
      server_store_->get_forward_extremities_for_room_at_stream_ordering(
          room_id, stream_ordering_of_join);
  if (forward_extremities.size() > 1 && event_creation_handler_provider_) {
    if (auto* creation_handler = event_creation_handler_provider_();
        creation_handler != nullptr) {
      creation_handler->send_dummy_event_after_room_join(room_id);
    }
  }

  if (servers_in_room.has_value()) {
    resp["servers_in_room"] = std::vector<std::string>(
        servers_in_room->begin(), servers_in_room->end());
  }

  if (federation_callbacks_ != nullptr) {
    std::vector<pcp::events::EventPtr> delivered;
    delivered.reserve(1 + state_dag.size() + state_events.size() +
                      auth_chain_events.size());
    delivered.push_back(event);
    delivered.insert(delivered.end(), state_dag.begin(), state_dag.end());
    delivered.insert(delivered.end(), state_events.begin(), state_events.end());
    delivered.insert(
        delivered.end(), auth_chain_events.begin(), auth_chain_events.end());
    federation_callbacks_->notify_on_event_delivered_over_federation(
        origin, delivered, FederatedEventDeliveryMethod::SEND_JOIN);
  }

  return resp;
}

pcp::Json FederationServer::on_make_leave_request(const std::string& origin,
                                                  const std::string& room_id,
                                                  const std::string& user_id) {
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, room_id);

  auto pdu = handler_->on_make_leave_request(origin, room_id, user_id);
  const std::string room_version = server_store_->get_room_version_id(room_id);

  return pcp::Json{
      {"event", pdu->get_templated_pdu_json()},
      {"room_version", room_version},
  };
}

pcp::Json FederationServer::on_send_leave_request(const std::string& origin,
                                                  const pcp::Json& content,
                                                  const std::string& room_id) {
  server_logger()->debugf("on_send_leave_request: content: %s",
                          content.dump().c_str());
  (void)on_send_membership_event(
      origin, content, pcp::api::Membership::LEAVE, room_id);
  return pcp::Json::object();
}

pcp::Json FederationServer::on_make_knock_request(
    const std::string& origin,
    const std::string& room_id,
    const std::string& user_id,
    const std::vector<std::string>& supported_versions) {
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);

  if (server_store_->is_partial_state_room(room_id)) {
    throw pcp::api::SynapseError(
        404,
        "Unable to handle /make_knock right now; this server is not fully joined.",
        pcp::api::Codes::NOT_FOUND);
  }

  check_server_matches_acl(origin_host, room_id);

  const auto room_version = server_store_->get_room_version(room_id);
  if (std::find(supported_versions.begin(), supported_versions.end(),
                std::string(room_version.identifier)) ==
      supported_versions.end()) {
    server_logger()->warningf(
        "Room version %s not in supported_versions",
        std::string(room_version.identifier).c_str());
    throw pcp::api::IncompatibleRoomVersionError(room_version.identifier);
  }

  if (!room_version.knock_join_rule) {
    throw pcp::api::SynapseError(
        403,
        "This room version does not support knocking",
        pcp::api::Codes::FORBIDDEN);
  }

  auto pdu = handler_->on_make_knock_request(origin, room_id, user_id);
  return pcp::Json{
      {"event", pdu->get_templated_pdu_json()},
      {"room_version", std::string(room_version.identifier)},
  };
}

pcp::Json FederationServer::on_send_knock_request(const std::string& origin,
                                                  const pcp::Json& content,
                                                  const std::string& room_id) {
  const std::int64_t time_now = clock_->time_msec();

  auto [event, context] = on_send_membership_event(
      origin, content, pcp::api::Membership::KNOCK, room_id);

  // MSC4311: возвращаем knock_room_state как полные PDU.
  const auto state_ids =
      server_store_->get_stripped_room_state_ids_from_event_context(
          *event, *context);
  const auto state_events = server_store_->get_events(state_ids);
  if (state_events.size() !=
      std::unordered_set<std::string>(state_ids.begin(), state_ids.end()).size()) {
    throw std::runtime_error(
        "We should have all events available that were set as stripped state.");
  }

  pcp::Json knock_room_state = pcp::Json::array();
  for (const auto& [_, state_event] : state_events) {
    if (state_event) {
      knock_room_state.push_back(state_event->get_pdu_json(time_now));
    }
  }

  return pcp::Json{{"knock_room_state", std::move(knock_room_state)}};
}

pcp::events::EventPersistencePair FederationServer::on_send_membership_event(
    const std::string& origin,
    const pcp::Json& content,
    std::string_view membership_type,
    const std::string& room_id) {
  pcp::http::assert_params_in_dict(content, {"room_id"});
  if (!content["room_id"].is_string() ||
      content["room_id"].get<std::string_view>() != room_id) {
    throw pcp::api::SynapseError(
        400,
        "Room ID in body does not match that in request path",
        pcp::api::Codes::BAD_JSON);
  }

  const auto room_version = server_store_->get_room_version(room_id);

  if (room_version.msc4242_state_dags &&
      membership_type != pcp::api::Membership::JOIN) {
    throw pcp::api::SynapseError(
        400,
        "/send_" + std::string(membership_type) +
            " is not implemented for MSC4242 state DAG rooms",
        pcp::api::Codes::UNRECOGNIZED);
  }

  if (server_store_->is_partial_state_room(room_id)) {
    server_logger()->infof(
        "Rejecting /send_%s to %s because it's a partial state room",
        std::string(membership_type).c_str(),
        room_id.c_str());
    throw pcp::api::SynapseError(
        404,
        "Unable to handle /send_" + std::string(membership_type) +
            " right now; this server is not fully joined.",
        pcp::api::Codes::NOT_FOUND);
  }

  if (membership_type == pcp::api::Membership::KNOCK &&
      !room_version.knock_join_rule) {
    throw pcp::api::SynapseError(
        403,
        "This room version does not support knocking",
        pcp::api::Codes::FORBIDDEN);
  }

  pcp::events::EventPtr event = event_from_pdu_json(content, room_version);

  if (event->type() != pcp::api::EventTypes::Member || !event->is_state()) {
    throw pcp::api::SynapseError(
        400, "Not an m.room.member event", pcp::api::Codes::BAD_JSON);
  }

  if (event->membership() != membership_type) {
    throw pcp::api::SynapseError(
        400,
        "Not a " + std::string(membership_type) + " event",
        pcp::api::Codes::BAD_JSON);
  }

  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, event->room_id());

  server_logger()->debugf("_on_send_membership_event: pdu sigs: %s",
                          event->signatures().repr().c_str());

  // Подписываем событие, если мы выступаем авторизующим сервером для restricted join.
  const std::string auth_user_key(pcp::api::EventContentFields::AUTHORISING_USER);
  if (room_version.restricted_join_rule &&
      event->membership() == pcp::api::Membership::JOIN &&
      event->content().is_object() && event->content().contains(auth_user_key) &&
      event->content().at(auth_user_key).is_string()) {
    const std::string authorising_server = pcp::types::get_domain_from_id(
        event->content().at(auth_user_key).get<std::string>());
    if (!is_mine_server_name(authorising_server)) {
      throw pcp::api::SynapseError(
          400,
          "Cannot authorise membership event for " + authorising_server +
              ". We can only authorise requests from our own homeserver");
    }

    const pcp::Json sigs = pcp::crypto::compute_event_signature(
        room_version, event->get_dict(), server_name_, signing_key_);
    event->signatures().update(sigs);
  }

  try {
    event = check_sigs_and_hash(room_version, event);
  } catch (const InvalidEventSignatureError& e) {
    const std::string errmsg = "event id " + event->event_id() + ": " + e.what();
    server_logger()->warning(errmsg);
    throw pcp::api::SynapseError(403, errmsg, pcp::api::Codes::FORBIDDEN);
  }

  try {
    return federation_event_handler_->on_send_membership_event(origin, event);
  } catch (const pcp::api::PartialStateConflictError&) {
    server_logger()->infof(
        "Room %s was un-partial stated during `on_send_membership_event`, trying again.",
        room_id.c_str());
    return federation_event_handler_->on_send_membership_event(origin, event);
  }
}

std::pair<int, pcp::Json> FederationServer::on_event_auth(
    const std::string& origin,
    const std::string& room_id,
    const std::string& event_id) {
  auto guard = server_linearizer_.queue(linearizer_key(origin, room_id));
  event_auth_handler_->assert_host_in_room(room_id, origin);
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, room_id);
  assert_not_state_dag_room(room_id, "/event_auth");

  const std::int64_t time_now = clock_->time_msec();
  const auto auth_pdus = handler_->on_event_auth(event_id, room_id);
  pcp::Json res = {{"auth_chain", serialize_and_filter_pdus(auth_pdus, time_now)}};

  if (federation_callbacks_ != nullptr) {
    federation_callbacks_->notify_on_event_delivered_over_federation(
        origin, auth_pdus, FederatedEventDeliveryMethod::EVENT_AUTH);
  }

  return {200, std::move(res)};
}

std::pair<int, pcp::Json> FederationServer::on_query_client_keys(
    const std::string& /*origin*/,
    const pcp::Json& content) {
  // Передаём запрос обработчику query "client_keys", сериализуя JSON-поля в словарь.
  std::map<std::string, std::string> args;
  if (content.is_object()) {
    for (const auto& [k, v] : content.items()) {
      args[k] = v.is_string() ? v.get<std::string>() : v.dump();
    }
    args["_raw_json"] = content.dump();
  }
  return on_query_request("client_keys", args);
}

std::pair<int, pcp::Json> FederationServer::on_query_user_devices(
    const std::string& /*origin*/,
    const std::string& user_id) {
  pcp::Json keys = device_handler_->on_federation_query_user_devices(user_id);
  return {200, std::move(keys)};
}

pcp::Json FederationServer::on_claim_client_keys(
    const std::vector<OneTimeKeyClaimItem>& query,
    bool always_include_fallback_keys) {
  auto scope = pcp::logging::start_active_span("on_claim_client_keys");

  for (const auto& item : query) {
    if (!is_mine_user_(pcp::types::UserID::from_string(item.user_id))) {
      throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
    }
  }

  pcp::Json pairs_log = pcp::Json::array();
  for (const auto& item : query) {
    pairs_log.push_back(pcp::Json::array(
        {item.user_id, item.device_id, item.algorithm, item.count}));
  }
  pcp::logging::log_kv({
      {"message", "Claiming one time keys."},
      {"user, device pairs", std::move(pairs_log)},
  });

  const auto results = e2e_keys_handler_->claim_local_one_time_keys(
      query, always_include_fallback_keys);

  pcp::Json json_result = pcp::Json::object();
  for (const auto& result : results) {
    if (!result.is_object()) {
      continue;
    }
    for (const auto& [user_id, device_keys] : result.items()) {
      if (!device_keys.is_object()) {
        continue;
      }
      for (const auto& [device_id, keys] : device_keys.items()) {
        if (!keys.is_object()) {
          continue;
        }
        for (const auto& [key_id, key] : keys.items()) {
          json_result[user_id][device_id][key_id] = key;
        }
      }
    }
  }

  std::string claimed_summary;
  for (const auto& [user_id, user_keys] : json_result.items()) {
    for (const auto& [device_id, device_keys] : user_keys.items()) {
      for (const auto& [key_id, _] : device_keys.items()) {
        if (!claimed_summary.empty()) {
          claimed_summary += ",";
        }
        claimed_summary += key_id + " for " + user_id + ":" + device_id;
      }
    }
  }
  server_logger()->infof("Claimed one-time-keys: %s", claimed_summary.c_str());

  return pcp::Json{{"one_time_keys", std::move(json_result)}};
}

pcp::Json FederationServer::on_get_missing_events(
    const std::string& origin,
    const std::string& room_id,
    const std::vector<std::string>& earliest_events,
    const std::vector<std::string>& latest_events,
    std::int64_t limit,
    bool walk_state_dag) {
  auto log = server_logger();
  auto guard = server_linearizer_.queue(linearizer_key(origin, room_id));
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, room_id);

  log->debugf(
      "on_get_missing_events: earliest_events=%zu, latest_events=%zu, limit=%lld",
      earliest_events.size(),
      latest_events.size(),
      static_cast<long long>(limit));

  std::vector<pcp::events::EventPtr> missing_events;
  if (walk_state_dag) {
    missing_events = handler_->on_get_missing_events_state_dag(
        origin, room_id, earliest_events, latest_events, limit);
  } else {
    assert_not_state_dag_room(room_id, "/get_missing_events");
    missing_events = handler_->on_get_missing_events(
        origin, room_id, earliest_events, latest_events, limit);
  }

  log->debugf("Returning %zu events", missing_events.size());

  if (federation_callbacks_ != nullptr) {
    federation_callbacks_->notify_on_event_delivered_over_federation(
        origin, missing_events, FederatedEventDeliveryMethod::GET_MISSING_EVENTS);
  }

  const std::int64_t time_now = clock_->time_msec();
  return pcp::Json{
      {"events", serialize_and_filter_pdus(missing_events, time_now)},
  };
}

std::optional<std::string> FederationServer::on_openid_userinfo(
    const std::string& token) {
  const std::int64_t ts_now_ms = clock_->time_msec();
  return server_store_->get_user_id_for_open_id_token(token, ts_now_ms);
}

std::pair<int, pcp::Json> FederationServer::on_public_rooms_requested(
    const std::string& origin,
    std::optional<std::int64_t> limit,
    const std::optional<std::string>& since_token,
    const std::optional<pcp::Json>& search_filter,
    bool include_all_networks,
    const std::optional<std::string>& third_party_instance_id) {
  if (config_ == nullptr || !config_->server.allow_public_rooms_over_federation) {
    throw pcp::api::FederationDeniedError(origin);
  }

  std::optional<pcp::types::ThirdPartyInstanceID> network_tuple;
  if (include_all_networks) {
    if (third_party_instance_id.has_value()) {
      throw pcp::api::SynapseError(
          400, "Can't use include_all_networks with an explicit network");
    }
    network_tuple = std::nullopt;
  } else if (third_party_instance_id.has_value() &&
             !third_party_instance_id->empty()) {
    network_tuple =
        pcp::types::ThirdPartyInstanceID::from_string(*third_party_instance_id);
  } else {
    network_tuple = pcp::types::ThirdPartyInstanceID(std::nullopt, std::nullopt);
  }

  if (limit.has_value() && *limit == 0) {
    limit = std::nullopt;
  }

  pcp::Json data = room_list_handler_->get_local_public_room_list(
      limit, since_token, search_filter, network_tuple, origin);
  return {200, std::move(data)};
}

std::pair<int, pcp::Json> FederationServer::on_get_room_hierarchy(
    const std::string& origin,
    const std::string& room_id,
    bool suggested_only) {
  pcp::Json data = room_summary_handler_->get_federation_hierarchy(
      origin, room_id, suggested_only);
  return {200, std::move(data)};
}

pcp::Json FederationServer::transaction_dict_from_pdus(
    const std::vector<pcp::events::EventPtr>& pdu_list) const {
  const std::int64_t time_now = clock_->time_msec();
  std::vector<pcp::Json> pdus;
  pdus.reserve(pdu_list.size());
  for (const auto& p : pdu_list) {
    if (p) {
      pdus.push_back(p->get_pdu_json(time_now));
    }
  }
  Transaction txn("", server_name_, "", time_now, std::move(pdus), {});
  return txn.get_dict();
}

void FederationServer::handle_received_pdu(const std::string& origin,
                                           const pcp::events::EventPtr& pdu) {
  const auto room_version = server_store_->get_room_version(pdu->room_id());

  pcp::events::EventPtr checked_pdu = pdu;
  try {
    checked_pdu = check_sigs_and_hash(room_version, checked_pdu);
  } catch (const InvalidEventSignatureError& e) {
    server_logger()->warningf(
        "event id %s: %s", checked_pdu->event_id().c_str(), e.what());
    throw pcp::api::FederationError(
        "ERROR", 403, e.what(), checked_pdu->event_id());
  }

  if (server_spam_checker_ != nullptr &&
      server_spam_checker_->should_drop_federated_event(*checked_pdu)) {
    server_logger()->warningf(
        "Unstaged federated event contains spam, dropping %s",
        checked_pdu->event_id().c_str());
    return;
  }

  // Помещаем событие в таблицу staging.
  server_store_->insert_received_event_to_staging(origin, *checked_pdu);

  // Пытаемся захватить эксклюзивную блокировку комнаты; при успехе запускаем фоновую обработку.
  auto lock = server_store_->try_acquire_lock(
      std::string(INBOUND_EVENT_HANDLING_LOCK_NAME), checked_pdu->room_id());
  if (lock) {
    auto alive_flag = alive_;
    const std::string room_id = checked_pdu->room_id();
    std::thread([this,
                 alive_flag = std::move(alive_flag),
                 room_id,
                 room_version,
                 lock = std::move(lock),
                 origin,
                 checked_pdu]() mutable {
      if (!alive_flag->load(std::memory_order_acquire)) {
        lock->release();
        return;
      }
      process_incoming_pdus_in_room_inner(
          room_id, room_version, std::move(lock), origin, std::move(checked_pdu));
    }).detach();
  }
}

std::optional<std::pair<std::string, pcp::events::EventPtr>>
FederationServer::get_next_nonspam_staged_event_for_room(
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version) {
  while (true) {
    auto next =
        server_store_->get_next_staged_event_for_room(room_id, room_version);
    if (!next.has_value()) {
      return std::nullopt;
    }

    const auto& [origin, event] = *next;
    if (server_spam_checker_ != nullptr && event &&
        server_spam_checker_->should_drop_federated_event(*event)) {
      server_logger()->warningf(
          "Staged federated event contains spam, dropping %s",
          event->event_id().c_str());
      continue;
    }

    return next;
  }
}

void FederationServer::process_incoming_pdus_in_room_inner(
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version,
    std::shared_ptr<pcp::storage::main::Lock> lock,
    std::optional<std::string> latest_origin,
    pcp::events::EventPtr latest_event) {
  pcp::metrics::run_as_background_process(
      "_process_incoming_pdus_in_room_inner", server_name_, [&]() {
        auto log = server_logger();

        // Быстрый путь: если полученное событие единственное в staging-очереди
        // комнаты, избегаем повторного чтения и десериализации из БД.
        if (latest_event && latest_origin.has_value()) {
          auto next_id = server_store_->get_next_staged_event_id_for_room(room_id);
          if (!next_id.has_value() || next_id->first != *latest_origin ||
              next_id->second != latest_event->event_id()) {
            latest_origin.reset();
            latest_event.reset();
          }
        }

        std::string origin;
        pcp::events::EventPtr event;
        if (!latest_origin.has_value() || !latest_event) {
          auto next = server_store_->get_next_staged_event_for_room(
              room_id, room_version);
          if (!next.has_value()) {
            if (lock) {
              lock->release();
            }
            return;
          }
          origin = std::move(next->first);
          event = std::move(next->second);
        } else {
          origin = std::move(*latest_origin);
          event = std::move(latest_event);
        }

        while (alive_->load(std::memory_order_acquire)) {
          {
            pcp::storage::main::ScopedLock lock_guard(std::move(lock));
            log->infof("handling received PDU in room %s: %s",
                       room_id.c_str(),
                       event->repr().c_str());

            try {
              pcp::logging::LoggingContextGuard ev_ctx(
                  pcp::logging::nested_logging_context(event->event_id()));
              if (worker_lock_handler_ != nullptr) {
                auto rw_lock = worker_lock_handler_->acquire_read_write_lock(
                    std::string(NEW_EVENT_DURING_PURGE_LOCK_NAME),
                    room_id,
                    /*write=*/false);
                federation_event_handler_->on_receive_pdu(origin, event);
              } else {
                federation_event_handler_->on_receive_pdu(origin, event);
              }
            } catch (const pcp::api::FederationError& e) {
              log->warningf("Error handling PDU %s: %s",
                            event->event_id().c_str(),
                            e.what());
            } catch (const std::exception& e) {
              log->errorf("Failed to handle PDU %s: %s",
                          event->event_id().c_str(),
                          e.what());
            }

            const auto received_ts =
                server_store_->remove_received_event_from_staging(
                    origin, event->event_id());
            if (received_ts.has_value()) {
              pdu_process_time_histogram()
                  .labels(pcp::metrics::LabelMap{
                      {std::string(pcp::metrics::SERVER_NAME_LABEL),
                       server_name_}})
                  .observe(static_cast<double>(clock_->time_msec() - *received_ts) /
                           1000.0);
            }
          }

          auto next = get_next_nonspam_staged_event_for_room(room_id, room_version);
          if (!next.has_value()) {
            break;
          }
          origin = std::move(next->first);
          event = std::move(next->second);

          // Подрезаем очередь staging при её разрастании (после первого события).
          if (server_store_->prune_staged_events_in_room(room_id, room_version)) {
            auto refetched = server_store_->get_next_staged_event_for_room(
                room_id, room_version);
            if (!refetched.has_value()) {
              break;
            }
            origin = std::move(refetched->first);
            event = std::move(refetched->second);
          }

          auto new_lock = server_store_->try_acquire_lock(
              std::string(INBOUND_EVENT_HANDLING_LOCK_NAME), room_id);
          if (!new_lock) {
            return;
          }
          lock = std::move(new_lock);
        }
      });
}

void FederationServer::exchange_third_party_invite(
    const std::string& sender_user_id,
    const std::string& target_user_id,
    const std::string& room_id,
    const pcp::Json& signed_dict) {
  handler_->exchange_third_party_invite(
      sender_user_id, target_user_id, room_id, signed_dict);
}

void FederationServer::on_exchange_third_party_invite_request(
    const std::string& origin,
    const std::string& room_id,
    const pcp::Json& event_dict) {
  const auto [origin_host, _port] = pcp::util::parse_server_name(origin);
  check_server_matches_acl(origin_host, room_id);
  handler_->on_exchange_third_party_invite_request(origin, room_id, event_dict);
}

void FederationServer::check_server_matches_acl(const std::string& server_name,
                                                const std::string& room_id) {
  const auto evaluator = server_store_->get_server_acl_for_room(room_id);
  if (evaluator.has_value() && !evaluator->server_matches_acl_event(server_name)) {
    throw pcp::api::AuthError(403, "Server is banned from room");
  }
}

// ============================================================================
// Разбор заголовка X-Matrix и Authenticator (_base.py)
// ============================================================================

ParsedAuthHeader parse_auth_header(std::string_view header_value) {
  try {
    // Заголовок должен начинаться с "X-Matrix " (один или более пробелов).
    constexpr std::string_view kScheme = "X-Matrix";
    if (!header_value.starts_with(kScheme) || header_value.size() <= kScheme.size() ||
        header_value[kScheme.size()] != ' ') {
      throw std::invalid_argument("Missing X-Matrix scheme prefix");
    }

    std::size_t pos = kScheme.size();
    while (pos < header_value.size() && header_value[pos] == ' ') {
      ++pos;
    }
    const std::string_view remainder = header_value.substr(pos);

    // Разбиваем по запятым с необязательными пробелами/табами вокруг них.
    // Учитываем, что кавычки могут содержать запятые или экранированные символы.
    std::map<std::string, std::string> param_dict;
    std::size_t start = 0;
    bool in_quotes = false;
    bool escaped = false;

    auto process_param = [&](std::string_view token) {
      while (!token.empty() && (token.front() == ' ' || token.front() == '\t')) {
        token.remove_prefix(1);
      }
      while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) {
        token.remove_suffix(1);
      }
      const std::size_t eq = token.find('=');
      if (eq == std::string_view::npos) {
        throw std::invalid_argument("Missing '=' in X-Matrix parameter");
      }
      const std::string key = ascii_lower(token.substr(0, eq));
      const std::string val(token.substr(eq + 1));
      param_dict[key] = val;
    };

    for (std::size_t i = 0; i <= remainder.size(); ++i) {
      if (i == remainder.size()) {
        process_param(remainder.substr(start));
        break;
      }
      const char c = remainder[i];
      if (escaped) {
        escaped = false;
        continue;
      }
      if (c == '\\' && in_quotes) {
        escaped = true;
        continue;
      }
      if (c == '"') {
        in_quotes = !in_quotes;
        continue;
      }
      if (c == ',' && !in_quotes) {
        process_param(remainder.substr(start, i - start));
        start = i + 1;
      }
    }

    const std::string origin = strip_auth_quotes(param_dict.at("origin"));
    // Валидируем синтаксис server_name.
    (void)pcp::util::parse_and_validate_server_name(origin);

    const std::string key = strip_auth_quotes(param_dict.at("key"));
    const std::string sig = strip_auth_quotes(param_dict.at("sig"));

    std::optional<std::string> destination;
    if (auto it = param_dict.find("destination"); it != param_dict.end()) {
      destination = strip_auth_quotes(it->second);
    }

    return ParsedAuthHeader{
        .origin = origin,
        .key = key,
        .sig = sig,
        .destination = std::move(destination),
    };
  } catch (const std::exception& e) {
    transport_base_logger()->warningf(
        "Error parsing auth header '%s': %s",
        pcp::http::sanitize_ascii(header_value).c_str(),
        e.what());
    throw AuthenticationError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Malformed Authorization header",
        pcp::api::Codes::UNAUTHORIZED);
  }
}

Authenticator::Authenticator(Dependencies deps)
    : clock_(deps.clock),
      keyring_(deps.keyring),
      server_name_(deps.config != nullptr ? deps.config->server.server_name : ""),
      is_mine_server_name_(std::move(deps.is_mine_server_name)),
      store_(deps.store),
      federation_domain_whitelist_(
          deps.config != nullptr ? deps.config->federation.federation_domain_whitelist
                                 : std::nullopt),
      notifier_(deps.notifier),
      send_replication_remote_server_up_(
          std::move(deps.send_replication_remote_server_up)) {
  if (!is_mine_server_name_) {
    is_mine_server_name_ = [own = server_name_](std::string_view candidate) {
      return candidate == own;
    };
  }
}

std::string Authenticator::authenticate_request(
    pcp::http::SynapseRequest& request,
    const std::optional<pcp::Json>& content) {
  const std::int64_t now = clock_ != nullptr ? clock_->time_msec() : 0;

  pcp::Json json_request = {
      {"method", request.method},
      {"uri", request.raw_uri},
      {"destination", server_name_},
      {"signatures", pcp::Json::object()},
  };
  if (content.has_value()) {
    json_request["content"] = *content;
  }

  std::optional<std::string> origin;
  const auto auth_headers = request.get_raw_headers("Authorization");
  if (auth_headers.empty()) {
    throw NoAuthenticationError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Missing Authorization headers",
        pcp::api::Codes::UNAUTHORIZED);
  }

  for (const auto& auth : auth_headers) {
    if (auth.starts_with("X-Matrix")) {
      const ParsedAuthHeader parsed = parse_auth_header(auth);
      origin = parsed.origin;
      json_request["origin"] = parsed.origin;
      json_request["signatures"][parsed.origin][parsed.key] = parsed.sig;

      if (parsed.destination.has_value() &&
          !is_mine_server_name_(*parsed.destination)) {
        throw AuthenticationError(
            pcp::api::HttpStatus::UNAUTHORIZED,
            "Destination mismatch in auth header, received: '" +
                *parsed.destination + "'",
            pcp::api::Codes::UNAUTHORIZED);
      }
    }
  }

  if (federation_domain_whitelist_.has_value() &&
      (!origin.has_value() || !federation_domain_whitelist_->contains(*origin))) {
    throw pcp::api::FederationDeniedError(origin);
  }

  if (!origin.has_value() || json_request["signatures"].empty()) {
    throw NoAuthenticationError(
        pcp::api::HttpStatus::UNAUTHORIZED,
        "Missing Authorization headers",
        pcp::api::Codes::UNAUTHORIZED);
  }

  keyring_->verify_json_for_server(*origin, json_request, now);

  transport_base_logger()->debugf("Request from %s", origin->c_str());
  request.set_requester(*origin);

  // Если получен корректно подписанный запрос, сбрасываем backoff для этого сервера.
  if (store_ != nullptr) {
    const auto retry_timings = store_->get_destination_retry_timings(*origin);
    if (retry_timings.has_value() && retry_timings->retry_last_ts != 0) {
      (void)pcp::logging::run_in_background(
          [this, origin_copy = *origin]() { reset_retry_timings(origin_copy); });
    }
  }

  return *origin;
}

void Authenticator::reset_retry_timings(const std::string& origin) {
  try {
    transport_base_logger()->infof("Marking origin '%s' as up", origin.c_str());
    if (store_ != nullptr) {
      store_->set_destination_retry_timings(origin, std::nullopt, 0, 0);
    }
    if (notifier_ != nullptr) {
      notifier_->notify_remote_server_up(origin);
    }
    if (send_replication_remote_server_up_) {
      send_replication_remote_server_up_(origin);
    }
  } catch (const std::exception& e) {
    transport_base_logger()->errorf("Error resetting retry timings on %s: %s",
                                    origin.c_str(),
                                    e.what());
  }
}

// ============================================================================
// BaseFederationServlet и BaseFederationServerServlet (_base.py, federation.py)
// ============================================================================

BaseFederationServlet::BaseFederationServlet(
    const FederationServletContext& ctx,
    Authenticator& authenticator,
    pcp::util::FederationRateLimiter& ratelimiter,
    std::string server_name)
    : ctx_(ctx),
      authenticator_(&authenticator),
      ratelimiter_(&ratelimiter),
      server_name_(std::move(server_name)) {}

pcp::http::ServletResult BaseFederationServlet::on_GET(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  throw pcp::http::ServletMethodNotHandledError();
}

pcp::http::ServletResult BaseFederationServlet::on_PUT(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  throw pcp::http::ServletMethodNotHandledError();
}

pcp::http::ServletResult BaseFederationServlet::on_POST(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  throw pcp::http::ServletMethodNotHandledError();
}

pcp::http::ServletResult BaseFederationServlet::on_GET_raw(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    pcp::http::SynapseRequest& /*request*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  throw pcp::http::ServletMethodNotHandledError();
}

pcp::http::ServletCallback BaseFederationServlet::wrap_method(
    std::string method) {
  auto self = shared_from_this();
  return [self = std::move(self), method = std::move(method)](
             pcp::http::SynapseRequest& request,
             const pcp::http::PathCaptures& path_args) -> pcp::http::ServletResult {
    auto log = transport_base_logger();

    std::optional<pcp::Json> content;
    if (request.method == "PUT" || request.method == "POST") {
      content = pcp::http::parse_json_object_from_request(request);
    }

    std::optional<std::string> origin;
    try {
      auto auth_scope = pcp::logging::start_active_span("authenticate_request");
      origin = self->authenticator_->authenticate_request(request, content);
    } catch (const NoAuthenticationError&) {
      origin.reset();
      if (self->require_auth()) {
        log->warning("authenticate_request failed: missing authentication");
        throw;
      }
    } catch (const std::exception& e) {
      log->warningf("authenticate_request failed: %s", e.what());
      throw;
    }

    pcp::logging::set_tag("authenticated_entity",
                          origin.has_value() ? *origin : std::string("None"));

    // Если origin в белом списке OpenTracing, связываем спан с родительским контекстом.
    std::optional<pcp::logging::SpanContext> parent_ctx;
    if (origin.has_value() && pcp::logging::whitelisted_homeserver(*origin)) {
      parent_ctx = pcp::logging::span_context_from_request(
          request.headers.to_raw_header_dict());
    }

    const double processing_start_time = wall_time_seconds();
    pcp::logging::Scope scope;
    if (parent_ctx.has_value()) {
      std::vector<pcp::logging::SpanContext> contexts;
      if (auto servlet_span = pcp::logging::active_span(); servlet_span) {
        contexts.push_back(servlet_span->context());
      }
      scope = pcp::logging::start_active_span_follows_from(
          "incoming-federation-request",
          contexts,
          parent_ctx,
          {},
          processing_start_time);
    } else {
      scope = pcp::logging::start_active_span("incoming-federation-request");
    }

    // RAII-финализатор для добавления связывающего спана process-federation_request.
    struct FollowUpSpanGuard {
      bool enabled;
      pcp::logging::Scope& outer_scope;
      double start_time;
      ~FollowUpSpanGuard() noexcept {
        if (!enabled) {
          return;
        }
        try {
          std::vector<pcp::logging::SpanContext> ctxs;
          if (auto sp = outer_scope.span(); sp) {
            ctxs.push_back(sp->context());
          }
          auto scope2 = pcp::logging::start_active_span_follows_from(
              "process-federation_request",
              ctxs,
              std::nullopt,
              {},
              start_time);
          scope2.close();
        } catch (...) {
        }
      }
    } follow_up_guard{parent_ctx.has_value(), scope, processing_start_time};

    auto dispatch = [&]() -> pcp::http::ServletResult {
      if (method == "GET") {
        if (self->passes_raw_request()) {
          return self->on_GET_raw(origin, content, request, path_args);
        }
        return self->on_GET(origin, content, request.query_params, path_args);
      }
      if (method == "PUT") {
        return self->on_PUT(origin, content, request.query_params, path_args);
      }
      if (method == "POST") {
        return self->on_POST(origin, content, request.query_params, path_args);
      }
      throw pcp::http::ServletMethodNotHandledError();
    };

    if (origin.has_value() && self->ratelimit()) {
      pcp::util::RateLimitGuard rl_guard;
      try {
        rl_guard = self->ratelimiter_->ratelimit(*origin);
        rl_guard.wait();
      } catch (const pcp::util::RateLimitExceededError& e) {
        throw pcp::api::LimitExceededError(
            e.limiter_name(), e.http_status(), e.retry_after_ms(), e.errcode());
      }
      if (request.disconnected) {
        log->warning("client disconnected before we started processing request");
        return std::nullopt;
      }
      return dispatch();
    }

    return dispatch();
  };
}

void BaseFederationServlet::register_servlet(pcp::http::HttpServer& server) {
  const std::string full_pattern = "^" + prefix() + path() + "$";
  const std::vector<pcp::http::CompiledRoutePattern> patterns{
      pcp::http::CompiledRoutePattern(full_pattern),
  };

  for (const auto& method : supported_methods()) {
    if (method != "GET" && method != "PUT" && method != "POST") {
      continue;
    }
    if (is_cancellable(method)) {
      throw std::runtime_error(
          servlet_name() + ".on_" + method +
          " has been marked as cancellable, but federation servlets do not "
          "support cancellation yet.");
    }
    server.register_paths(
        method, patterns, wrap_method(method), servlet_name(), false);
  }
}

BaseFederationServerServlet::BaseFederationServerServlet(
    const FederationServletContext& ctx,
    Authenticator& authenticator,
    pcp::util::FederationRateLimiter& ratelimiter,
    std::string server_name)
    : BaseFederationServlet(
          ctx, authenticator, ratelimiter, std::move(server_name)),
      handler_(ctx.federation_server) {}

// ============================================================================
// Реализация всех федеративных сервлетов (federation.py & __init__.py)
// ============================================================================

pcp::http::ServletResult FederationSendServlet::on_PUT(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  const std::string& orig = require_origin(origin);
  const std::string& transaction_id =
      require_path_capture(path_args, "transaction_id");

  pcp::Json transaction_data;
  try {
    transaction_data = require_content_object(content);
    auto log = transport_fed_logger();
    log->debugf("Decoded %s: %s",
                transaction_id.c_str(),
                transaction_data.dump().c_str());

    const std::size_t pdu_count =
        (transaction_data.contains("pdus") && transaction_data["pdus"].is_array())
            ? transaction_data["pdus"].size()
            : 0;
    const std::size_t edu_count =
        (transaction_data.contains("edus") && transaction_data["edus"].is_array())
            ? transaction_data["edus"].size()
            : 0;
    log->infof("Received txn %s from %s. (PDUs: %zu, EDUs: %zu)",
               transaction_id.c_str(),
               orig.c_str(),
               pdu_count,
               edu_count);

    auto dbg8631 = issue_8631_logger();
    if (dbg8631->is_enabled_for(pcp::logging::LogLevel::DEBUG) &&
        transaction_data.contains("edus") && transaction_data["edus"].is_array()) {
      pcp::Json device_list_updates = pcp::Json::array();
      for (const auto& edu : transaction_data["edus"]) {
        if (!edu.is_object() || !edu.contains("edu_type") ||
            !edu["edu_type"].is_string()) {
          continue;
        }
        const auto etype = edu["edu_type"].get<std::string_view>();
        if (etype == pcp::api::EduTypes::DEVICE_LIST_UPDATE ||
            etype == pcp::api::EduTypes::SIGNING_KEY_UPDATE) {
          device_list_updates.push_back(edu.contains("content")
                                            ? edu["content"]
                                            : pcp::Json::object());
        }
      }
      if (!device_list_updates.empty()) {
        dbg8631->debugf(
            "received transaction [%s] including device list updates: %s",
            transaction_id.c_str(),
            device_list_updates.dump().c_str());
      }
    }
  } catch (const std::exception& e) {
    transport_fed_logger()->errorf("Invalid transaction %s: %s",
                                   transaction_id.c_str(),
                                   e.what());
    return std::make_pair(400, pcp::Json{{"error", "Invalid transaction"}});
  }

  return handler_->on_incoming_transaction(
      orig, transaction_id, server_name_, transaction_data);
}

pcp::http::ServletResult FederationEventServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  return handler_->on_pdu_request(require_origin(origin),
                                  require_path_capture(path_args, "event_id"));
}

pcp::http::ServletResult FederationStateV1Servlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& path_args) {
  const auto event_id = pcp::http::parse_string_from_args(
      query, "event_id", std::nullopt, /*required=*/true);
  return handler_->on_room_state_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      *event_id);
}

pcp::http::ServletResult FederationStateIdsServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& path_args) {
  const auto event_id = pcp::http::parse_string_from_args(
      query, "event_id", std::nullopt, /*required=*/true);
  return handler_->on_state_ids_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      *event_id);
}

pcp::http::ServletResult FederationBackfillServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& path_args) {
  const auto versions = pcp::http::parse_strings_from_args(
      query, "v", std::nullopt, /*required=*/true, std::nullopt, "ascii");
  const auto limit = pcp::http::parse_integer_from_args(query, "limit", std::nullopt);
  if (!limit.has_value() || *limit == 0) {
    return std::make_pair(400, pcp::Json{{"error", "Did not include limit param"}});
  }
  return handler_->on_backfill_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      *versions,
      *limit);
}

pcp::http::ServletResult FederationTimestampLookupServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& path_args) {
  const auto timestamp = pcp::http::parse_integer_from_args(
      query, "ts", std::nullopt, /*required=*/true);
  const auto dir_str = pcp::http::parse_string_from_args(
      query,
      "dir",
      std::nullopt,
      /*required=*/true,
      std::vector<std::string>{"f", "b"});
  const auto direction = pcp::api::direction_from_string(*dir_str);
  return handler_->on_timestamp_to_event_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      *timestamp,
      *direction);
}

pcp::http::ServletResult FederationQueryServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& path_args) {
  std::map<std::string, std::string> args;
  for (const auto& [k, vals] : query) {
    if (!vals.empty()) {
      args[k] = vals.front();
    }
  }
  args["origin"] = require_origin(origin);
  return handler_->on_query_request(
      require_path_capture(path_args, "query_type"), args);
}

pcp::http::ServletResult FederationUnstableGetExtremitiesServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  pcp::Json result = handler_->on_get_extremities_request(
      require_origin(origin), require_path_capture(path_args, "room_id"));
  return std::make_pair(200, std::move(result));
}

pcp::http::ServletResult FederationMakeJoinServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& path_args) {
  auto supported_versions = pcp::http::parse_strings_from_args(
      query, "ver", std::nullopt, /*required=*/false, std::nullopt, "utf-8");
  if (!supported_versions.has_value()) {
    supported_versions = std::vector<std::string>{"1"};
  }
  pcp::Json result = handler_->on_make_join_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      require_path_capture(path_args, "user_id"),
      *supported_versions);
  return std::make_pair(200, std::move(result));
}

pcp::http::ServletResult FederationMakeLeaveServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  pcp::Json result = handler_->on_make_leave_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      require_path_capture(path_args, "user_id"));
  return std::make_pair(200, std::move(result));
}

pcp::http::ServletResult FederationV1SendLeaveServlet::on_PUT(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  pcp::Json result = handler_->on_send_leave_request(
      require_origin(origin),
      require_content_object(content),
      require_path_capture(path_args, "room_id"));
  return std::make_pair(200, pcp::Json::array({200, std::move(result)}));
}

pcp::http::ServletResult FederationV2SendLeaveServlet::on_PUT(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  pcp::Json result = handler_->on_send_leave_request(
      require_origin(origin),
      require_content_object(content),
      require_path_capture(path_args, "room_id"));
  return std::make_pair(200, std::move(result));
}

pcp::http::ServletResult FederationMakeKnockServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& path_args) {
  const auto supported_versions = pcp::http::parse_strings_from_args(
      query, "ver", std::nullopt, /*required=*/true, std::nullopt, "utf-8");
  pcp::Json result = handler_->on_make_knock_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      require_path_capture(path_args, "user_id"),
      *supported_versions);
  return std::make_pair(200, std::move(result));
}

pcp::http::ServletResult FederationV1SendKnockServlet::on_PUT(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  pcp::Json result = handler_->on_send_knock_request(
      require_origin(origin),
      require_content_object(content),
      require_path_capture(path_args, "room_id"));
  return std::make_pair(200, std::move(result));
}

pcp::http::ServletResult FederationEventAuthServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  return handler_->on_event_auth(require_origin(origin),
                                 require_path_capture(path_args, "room_id"),
                                 require_path_capture(path_args, "event_id"));
}

pcp::http::ServletResult FederationV1SendJoinServlet::on_PUT(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  pcp::Json result = handler_->on_send_join_request(
      require_origin(origin),
      require_content_object(content),
      require_path_capture(path_args, "room_id"),
      /*caller_supports_partial_state=*/false);
  return std::make_pair(200, pcp::Json::array({200, std::move(result)}));
}

pcp::http::ServletResult FederationV2SendJoinServlet::on_PUT(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& path_args) {
  const bool partial_state =
      pcp::http::parse_boolean_from_args(query, "omit_members", false)
          .value_or(false);
  pcp::Json result = handler_->on_send_join_request(
      require_origin(origin),
      require_content_object(content),
      require_path_capture(path_args, "room_id"),
      partial_state);
  return std::make_pair(200, std::move(result));
}

pcp::http::ServletResult FederationV1InviteServlet::on_PUT(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  pcp::Json result = handler_->on_invite_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      require_path_capture(path_args, "event_id"),
      require_content_object(content),
      std::string(pcp::api::RoomVersions::V1.identifier));
  // V1 Federation API исторически возвращает кортеж [200, {...}].
  return std::make_pair(200, pcp::Json::array({200, std::move(result)}));
}

pcp::http::ServletResult FederationV2InviteServlet::on_PUT(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  const auto& body = require_content_object(content);
  pcp::http::assert_params_in_dict(body, {"room_version", "event"});

  if (!body.at("room_version").is_string() || !body.at("event").is_object()) {
    throw pcp::api::SynapseError(
        400, "Invalid room_version or event in /v2/invite", pcp::api::Codes::BAD_JSON);
  }

  const std::string room_version = body.at("room_version").get<std::string>();
  pcp::Json event = body.at("event");
  pcp::Json invite_room_state = pcp::Json::array();
  if (auto it = body.find("invite_room_state");
      it != body.end() && it->is_array()) {
    invite_room_state = *it;
  }

  // Помещаем invite_room_state внутрь unsigned, как ожидает внутренний обработчик.
  if (!event.contains("unsigned") || !event["unsigned"].is_object()) {
    event["unsigned"] = pcp::Json::object();
  }
  event["unsigned"]["invite_room_state"] = std::move(invite_room_state);

  pcp::Json result = handler_->on_invite_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      require_path_capture(path_args, "event_id"),
      event,
      room_version);

  // Удаляем внутренний invite_room_state перед возвратом ответа удалённому серверу.
  if (result.is_object() && result.contains("event") &&
      result["event"].is_object() && result["event"].contains("unsigned") &&
      result["event"]["unsigned"].is_object()) {
    result["event"]["unsigned"].erase("invite_room_state");
  }

  return std::make_pair(200, std::move(result));
}

pcp::http::ServletResult FederationThirdPartyInviteExchangeServlet::on_PUT(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  handler_->on_exchange_third_party_invite_request(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      require_content_object(content));
  return std::make_pair(200, pcp::Json::object());
}

pcp::http::ServletResult FederationClientKeysQueryServlet::on_POST(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  return handler_->on_query_client_keys(require_origin(origin),
                                        require_content_object(content));
}

pcp::http::ServletResult FederationUserDevicesQueryServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  return handler_->on_query_user_devices(
      require_origin(origin), require_path_capture(path_args, "user_id"));
}

pcp::http::ServletResult FederationClientKeysClaimServlet::on_POST(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  const auto& body = require_content_object(content);
  std::vector<OneTimeKeyClaimItem> key_query;

  if (auto otk_it = body.find("one_time_keys");
      otk_it != body.end() && otk_it->is_object()) {
    for (const auto& [user_id, device_keys] : otk_it->items()) {
      if (!device_keys.is_object()) {
        continue;
      }
      for (const auto& [device_id, algorithm] : device_keys.items()) {
        if (!algorithm.is_string()) {
          throw pcp::api::SynapseError(
              400,
              "Invalid algorithm in one_time_keys",
              pcp::api::Codes::BAD_JSON);
        }
        key_query.push_back(OneTimeKeyClaimItem{
            .user_id = user_id,
            .device_id = device_id,
            .algorithm = algorithm.get<std::string>(),
            .count = 1,
        });
      }
    }
  }

  pcp::Json response = handler_->on_claim_client_keys(
      key_query, /*always_include_fallback_keys=*/false);
  return std::make_pair(200, std::move(response));
}

pcp::http::ServletResult FederationUnstableClientKeysClaimServlet::on_POST(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  const auto& body = require_content_object(content);
  std::vector<OneTimeKeyClaimItem> key_query;

  if (auto otk_it = body.find("one_time_keys");
      otk_it != body.end() && otk_it->is_object()) {
    for (const auto& [user_id, device_keys] : otk_it->items()) {
      if (!device_keys.is_object()) {
        continue;
      }
      for (const auto& [device_id, algorithms] : device_keys.items()) {
        if (!algorithms.is_array()) {
          throw pcp::api::SynapseError(
              400,
              "Expected list of algorithms in unstable one_time_keys",
              pcp::api::Codes::BAD_JSON);
        }
        std::map<std::string, std::int64_t> counts;
        for (const auto& alg : algorithms) {
          if (!alg.is_string()) {
            throw pcp::api::SynapseError(
                400,
                "Invalid algorithm entry in unstable one_time_keys",
                pcp::api::Codes::BAD_JSON);
          }
          counts[alg.get<std::string>()] += 1;
        }
        for (const auto& [algorithm, count] : counts) {
          key_query.push_back(OneTimeKeyClaimItem{
              .user_id = user_id,
              .device_id = device_id,
              .algorithm = algorithm,
              .count = count,
          });
        }
      }
    }
  }

  pcp::Json response = handler_->on_claim_client_keys(
      key_query, /*always_include_fallback_keys=*/true);
  return std::make_pair(200, std::move(response));
}

pcp::http::ServletResult FederationGetMissingEventsServlet::on_POST(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  const auto& body = require_content_object(content);

  std::int64_t limit = 10;
  if (auto it = body.find("limit"); it != body.end()) {
    if (!parse_json_int64(*it, limit)) {
      throw pcp::api::SynapseError(
          400, "'limit' must be an integer", pcp::api::Codes::BAD_JSON);
    }
  }

  std::vector<std::string> earliest_events;
  if (auto it = body.find("earliest_events");
      it != body.end() && it->is_array()) {
    earliest_events.reserve(it->size());
    for (const auto& e : *it) {
      if (e.is_string()) {
        earliest_events.push_back(e.get<std::string>());
      }
    }
  }

  std::vector<std::string> latest_events;
  if (auto it = body.find("latest_events"); it != body.end() && it->is_array()) {
    latest_events.reserve(it->size());
    for (const auto& e : *it) {
      if (e.is_string()) {
        latest_events.push_back(e.get<std::string>());
      }
    }
  }

  bool walk_state_dag = false;
  const std::string dag_field(pcp::api::StateDag::GET_MISSING_EVENTS_FIELD);
  if (auto it = body.find(dag_field); it != body.end() && it->is_boolean()) {
    walk_state_dag = it->get<bool>();
  }

  pcp::Json result = handler_->on_get_missing_events(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      earliest_events,
      latest_events,
      limit,
      walk_state_dag);
  return std::make_pair(200, std::move(result));
}

pcp::http::ServletResult On3pidBindServlet::on_POST(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  const auto& body = require_content_object(content);

  if (auto invites_it = body.find("invites");
      invites_it != body.end() && invites_it->is_array()) {
    std::exception_ptr last_exception;
    for (const auto& invite : *invites_it) {
      try {
        if (!invite.is_object()) {
          const std::string message =
              "Rejecting received notification of third-party invite without "
              "signed: " +
              invite.dump();
          transport_fed_logger()->info(message);
          throw pcp::api::SynapseError(400, message);
        }
        try {
          const pcp::Json signed_val =
              invite.contains("signed") ? invite["signed"] : pcp::Json(nullptr);
          validate_third_party_invite_signed(signed_val);
        } catch (const std::invalid_argument&) {
          const std::string message =
              "Rejecting received notification of third-party invite without "
              "signed: " +
              invite.dump();
          transport_fed_logger()->info(message);
          throw pcp::api::SynapseError(400, message);
        }

        handler_->exchange_third_party_invite(
            invite.at("sender").get<std::string>(),
            invite.at("mxid").get<std::string>(),
            invite.at("room_id").get<std::string>(),
            invite.at("signed"));
      } catch (...) {
        last_exception = std::current_exception();
      }
    }
    if (last_exception) {
      std::rethrow_exception(last_exception);
    }
  }

  return std::make_pair(200, pcp::Json::object());
}

pcp::http::ServletResult FederationVersionServlet::on_GET(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  return std::make_pair(
      200,
      pcp::Json{
          {"server",
           {
               {"name", "Synapse"},
               {"version", std::string(pcp::SYNAPSE_VERSION)},
           }},
      });
}

pcp::http::ServletResult FederationRoomHierarchyServlet::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& path_args) {
  const bool suggested_only =
      pcp::http::parse_boolean_from_args(query, "suggested_only", false)
          .value_or(false);
  pcp::Json data = ctx_.room_summary_handler->get_federation_hierarchy(
      require_origin(origin),
      require_path_capture(path_args, "room_id"),
      suggested_only);
  return std::make_pair(200, std::move(data));
}

pcp::http::ServletResult RoomComplexityServlet::on_GET(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& path_args) {
  const std::string& room_id = require_path_capture(path_args, "room_id");
  const bool is_public =
      ctx_.store->is_room_world_readable_or_publicly_joinable(room_id);
  if (!is_public) {
    throw pcp::api::SynapseError(
        404, "Room not found", pcp::api::Codes::INVALID_PARAM);
  }

  const auto complexity = ctx_.store->get_room_complexity(room_id);
  pcp::Json out = pcp::Json::object();
  for (const auto& [k, v] : complexity) {
    out[k] = v;
  }
  return std::make_pair(200, std::move(out));
}

pcp::http::ServletResult FederationAccountStatusServlet::on_POST(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  const auto& body = require_content_object(content);
  if (!body.contains("user_ids") || !body["user_ids"].is_array()) {
    throw pcp::api::SynapseError(
        400,
        "Required parameter 'user_ids' is missing",
        pcp::api::Codes::MISSING_PARAM);
  }

  std::vector<std::string> user_ids;
  user_ids.reserve(body["user_ids"].size());
  for (const auto& uid : body["user_ids"]) {
    if (!uid.is_string()) {
      throw pcp::api::SynapseError(
          400, "Entries in 'user_ids' must be strings", pcp::api::Codes::BAD_JSON);
    }
    user_ids.push_back(uid.get<std::string>());
  }

  auto [statuses, failures] = ctx_.account_handler->get_account_statuses(
      user_ids, /*allow_remote=*/false);
  return std::make_pair(
      200,
      pcp::Json{
          {"account_statuses", std::move(statuses)},
          {"failures", std::move(failures)},
      });
}

pcp::http::ServletResult FederationMediaDownloadServlet::on_GET_raw(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    pcp::http::SynapseRequest& request,
    const pcp::http::PathCaptures& path_args) {
  const std::string& media_id = require_path_capture(path_args, "media_id");
  std::int64_t max_timeout_ms =
      pcp::http::parse_integer(request, "timeout_ms", DEFAULT_MAX_MEDIA_TIMEOUT_MS)
          .value_or(DEFAULT_MAX_MEDIA_TIMEOUT_MS);
  max_timeout_ms = std::min(max_timeout_ms, MAXIMUM_ALLOWED_MAX_MEDIA_TIMEOUT_MS);

  ctx_.media_repository->get_local_media(
      request, media_id, std::nullopt, max_timeout_ms, /*federation=*/true);
  return std::nullopt;
}

pcp::http::ServletResult FederationMediaThumbnailServlet::on_GET_raw(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    pcp::http::SynapseRequest& request,
    const pcp::http::PathCaptures& path_args) {
  const std::string& media_id = require_path_capture(path_args, "media_id");
  const std::int64_t width = pcp::http::parse_integer_required(request, "width");
  const std::int64_t height = pcp::http::parse_integer_required(request, "height");
  const std::string method = pcp::http::parse_string_or(request, "method", "scale");
  const bool animated = pcp::http::parse_boolean_or(request, "animated", false);
  const std::string m_type =
      animated ? std::string(ANIMATED_THUMBNAIL_TYPE) : std::string("image/png");
  std::int64_t max_timeout_ms =
      pcp::http::parse_integer(request, "timeout_ms", DEFAULT_MAX_MEDIA_TIMEOUT_MS)
          .value_or(DEFAULT_MAX_MEDIA_TIMEOUT_MS);
  max_timeout_ms = std::min(max_timeout_ms, MAXIMUM_ALLOWED_MAX_MEDIA_TIMEOUT_MS);

  const bool dynamic_thumbnails =
      ctx_.config != nullptr && ctx_.config->media.dynamic_thumbnails;
  if (dynamic_thumbnails) {
    ctx_.media_repository->select_or_generate_local_thumbnail(
        request,
        media_id,
        width,
        height,
        method,
        m_type,
        max_timeout_ms,
        /*federation=*/true,
        animated);
  } else {
    ctx_.media_repository->respond_local_thumbnail(
        request,
        media_id,
        width,
        height,
        method,
        m_type,
        max_timeout_ms,
        /*federation=*/true);
  }
  ctx_.media_repository->mark_recently_accessed(std::nullopt, media_id);
  return std::nullopt;
}

pcp::http::ServletResult FederationMatrixRtcLiveKitGetTokenServlet::on_POST(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  throw no_local_sfu_error();
}

pcp::http::ServletResult PublicRoomList::on_GET(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& /*path_args*/) {
  const std::string& orig = require_origin(origin);
  if (ctx_.config == nullptr ||
      !ctx_.config->server.allow_public_rooms_over_federation) {
    throw pcp::api::FederationDeniedError(orig);
  }

  std::optional<std::int64_t> limit =
      pcp::http::parse_integer_from_args(query, "limit", 0);
  const auto since_token =
      pcp::http::parse_string_from_args(query, "since", std::nullopt);
  const bool include_all_networks =
      pcp::http::parse_boolean_from_args(query, "include_all_networks", false)
          .value_or(false);
  const auto third_party_instance_id = pcp::http::parse_string_from_args(
      query, "third_party_instance_id", std::nullopt);

  std::optional<pcp::types::ThirdPartyInstanceID> network_tuple;
  if (include_all_networks) {
    network_tuple = std::nullopt;
  } else if (third_party_instance_id.has_value() &&
             !third_party_instance_id->empty()) {
    network_tuple =
        pcp::types::ThirdPartyInstanceID::from_string(*third_party_instance_id);
  } else {
    network_tuple = pcp::types::ThirdPartyInstanceID(std::nullopt, std::nullopt);
  }

  if (limit.has_value() && *limit == 0) {
    // 0 — специальное значение, означающее отсутствие ограничения.
    limit = std::nullopt;
  }

  pcp::Json data = ctx_.room_list_handler->get_local_public_room_list(
      limit, since_token, std::nullopt, network_tuple, orig);
  return std::make_pair(200, std::move(data));
}

pcp::http::ServletResult PublicRoomList::on_POST(
    const std::optional<std::string>& origin,
    const std::optional<pcp::Json>& content,
    const pcp::http::QueryArgsMap& /*query*/,
    const pcp::http::PathCaptures& /*path_args*/) {
  // MSC2197: фильтрация поиска публичных комнат по федерации.
  const std::string& orig = require_origin(origin);
  if (ctx_.config == nullptr ||
      !ctx_.config->server.allow_public_rooms_over_federation) {
    throw pcp::api::FederationDeniedError(orig);
  }

  const auto& body = require_content_object(content);
  std::optional<std::int64_t> limit = 100;
  if (auto it = body.find("limit"); it != body.end() && !it->is_null()) {
    std::int64_t parsed_limit = 0;
    if (!parse_json_int64(*it, parsed_limit)) {
      throw pcp::api::SynapseError(
          400, "'limit' must be an integer", pcp::api::Codes::BAD_JSON);
    }
    limit = parsed_limit;
  }

  std::optional<std::string> since_token;
  if (auto it = body.find("since"); it != body.end() && it->is_string()) {
    since_token = it->get<std::string>();
  }

  std::optional<pcp::Json> search_filter;
  if (auto it = body.find("filter"); it != body.end() && !it->is_null()) {
    search_filter = *it;
  } else {
    transport_init_logger()->warning("Nonefilter");
  }

  const bool include_all_networks =
      body.contains("include_all_networks") &&
      body["include_all_networks"].is_boolean() &&
      body["include_all_networks"].get<bool>();

  std::optional<std::string> third_party_instance_id;
  if (auto it = body.find("third_party_instance_id");
      it != body.end() && !it->is_null()) {
    if (!it->is_string()) {
      throw pcp::api::SynapseError(
          400,
          "'third_party_instance_id' must be a string",
          pcp::api::Codes::BAD_JSON);
    }
    third_party_instance_id = it->get<std::string>();
  }

  std::optional<pcp::types::ThirdPartyInstanceID> network_tuple;
  if (include_all_networks) {
    if (third_party_instance_id.has_value()) {
      throw pcp::api::SynapseError(
          400, "Can't use include_all_networks with an explicit network");
    }
    network_tuple = std::nullopt;
  } else if (!third_party_instance_id.has_value()) {
    network_tuple = pcp::types::ThirdPartyInstanceID(std::nullopt, std::nullopt);
  } else {
    network_tuple =
        pcp::types::ThirdPartyInstanceID::from_string(*third_party_instance_id);
  }

  if (limit.has_value() && *limit == 0) {
    limit = std::nullopt;
  }

  pcp::Json data = ctx_.room_list_handler->get_local_public_room_list(
      limit, since_token, search_filter, network_tuple, orig);
  return std::make_pair(200, std::move(data));
}

pcp::http::ServletResult OpenIdUserInfo::on_GET(
    const std::optional<std::string>& /*origin*/,
    const std::optional<pcp::Json>& /*content*/,
    const pcp::http::QueryArgsMap& query,
    const pcp::http::PathCaptures& /*path_args*/) {
  const auto token =
      pcp::http::parse_string_from_args(query, "access_token", std::nullopt);
  if (!token.has_value()) {
    return std::make_pair(
        401,
        pcp::Json{
            {"errcode", "M_MISSING_TOKEN"},
            {"error", "Access Token required"},
        });
  }

  const auto user_id = handler_->on_openid_userinfo(*token);
  if (!user_id.has_value()) {
    return std::make_pair(
        401,
        pcp::Json{
            {"errcode", "M_UNKNOWN_TOKEN"},
            {"error", "Access Token unknown or expired"},
        });
  }

  return std::make_pair(200, pcp::Json{{"sub", *user_id}});
}

// ============================================================================
// Проксирование входящих запросов федерации к appservice (appservice_proxy.py)
// ============================================================================

pcp::http::ServletCallback make_appservice_proxy_callback(
    const FederationServletContext& ctx,
    Authenticator& authenticator,
    pcp::util::FederationRateLimiter& ratelimiter,
    const pcp::config::ApplicationService& appservice) {
  return [ctx,
          auth_ptr = &authenticator,
          rl_ptr = &ratelimiter,
          appservice](
             pcp::http::SynapseRequest& request,
             const pcp::http::PathCaptures& /*path_args*/)
             -> pcp::http::ServletResult {
    std::optional<pcp::Json> content;
    std::string raw_body;

    if (request.method == "PUT" || request.method == "POST") {
      raw_body = request.body_as_string();
      try {
        content = pcp::Json::parse(raw_body);
      } catch (const std::exception&) {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "Content not JSON.",
            pcp::api::Codes::NOT_JSON);
      }
    }

    const std::string origin = auth_ptr->authenticate_request(request, content);

    pcp::util::RateLimitGuard rl_guard;
    try {
      rl_guard = rl_ptr->ratelimit(origin);
      rl_guard.wait();
    } catch (const pcp::util::RateLimitExceededError& e) {
      throw pcp::api::LimitExceededError(
          e.limiter_name(), e.http_status(), e.retry_after_ms(), e.errcode());
    }

    if (request.disconnected) {
      appservice_proxy_logger()->warning(
          "client disconnected before we started processing request");
      return std::nullopt;
    }

    if (ctx.appservice_proxy_agent == nullptr) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_GATEWAY,
          "Application service proxy HTTP agent is not configured",
          pcp::api::Codes::UNKNOWN);
    }

    pcp::http::InboundProxyRequest inbound{
        .method = request.method,
        .uri = request.raw_uri,
        .headers = to_client_headers(request.headers),
        .body = raw_body,
    };

    const pcp::http::OutboundProxyResponse proxied =
        pcp::http::proxy_request_to_appservice(
            inbound,
            *ctx.appservice_proxy_agent,
            appservice,
            {{"X-Matrix-Origin", origin}});

    request.set_response_code(proxied.code);
    for (const auto& [name, values] : proxied.headers.entries()) {
      for (const auto& val : values) {
        request.add_response_header(name, val);
      }
    }
    request.write(proxied.body);
    request.finish();
    return std::nullopt;
  };
}

void register_appservice_proxy_servlets(
    const FederationServletContext& ctx,
    pcp::http::HttpServer& resource,
    Authenticator& authenticator,
    pcp::util::FederationRateLimiter& ratelimiter) {
  if (ctx.config == nullptr || !ctx.config->experimental.msc4512_enabled ||
      ctx.store == nullptr) {
    return;
  }

  for (const auto& appservice : ctx.store->get_app_services()) {
    if (!appservice.proxy_prefix.has_value() ||
        !appservice.proxy_url.has_value()) {
      continue;
    }

    const std::string pattern_str =
        "^/_matrix/federation/(?:unstable/[^/]+|v[^/]+)/" +
        escape_regex_literal(appservice.proxy_prefix->path_prefix) + "(/.*)?$";
    const std::vector<pcp::http::CompiledRoutePattern> patterns{
        pcp::http::CompiledRoutePattern(pattern_str),
    };
    auto callback =
        make_appservice_proxy_callback(ctx, authenticator, ratelimiter, appservice);

    for (std::string_view method : {"GET", "POST", "PUT", "DELETE"}) {
      resource.register_paths(
          method, patterns, callback, "ApplicationServiceFederationProxy", false);
    }
  }
}

// ============================================================================
// register_servlets и TransportLayerServer (__init__.py)
// ============================================================================

std::vector<std::shared_ptr<BaseFederationServlet>> register_servlets(
    const FederationServletContext& ctx,
    pcp::http::HttpServer& resource,
    Authenticator& authenticator,
    pcp::util::FederationRateLimiter& ratelimiter,
    const std::optional<std::vector<std::string>>& servlet_groups) {
  std::vector<std::string> groups;
  if (!servlet_groups.has_value() || servlet_groups->empty()) {
    groups = {"federation", "room_list", "openid", "media"};
  } else {
    groups = *servlet_groups;
  }

  const std::string server_name =
      !ctx.server_name.empty()
          ? ctx.server_name
          : (ctx.config != nullptr ? ctx.config->server.server_name : "");

  std::vector<std::shared_ptr<BaseFederationServlet>> registered;
  auto add = [&]<typename ServletT>() {
    auto servlet = std::make_shared<ServletT>(
        ctx, authenticator, ratelimiter, server_name);
    servlet->register_servlet(resource);
    registered.push_back(std::move(servlet));
  };

  const bool msc3720_enabled =
      ctx.config != nullptr && ctx.config->experimental.msc3720_enabled;
  const bool msc3983_enabled =
      ctx.config != nullptr &&
      ctx.config->experimental.msc3983_appservice_otk_claims;
  const bool msc4370_enabled =
      ctx.config != nullptr && ctx.config->experimental.msc4370_enabled;
  const bool can_load_media =
      ctx.config == nullptr || ctx.config->media.can_load_media_repo;
  const bool livekit_proxied =
      ctx.config != nullptr &&
      ctx.config->matrix_rtc.livekit_proxied_to_appservice();

  bool has_federation_group = false;

  for (const auto& group : groups) {
    if (group == "federation") {
      has_federation_group = true;
      add.template operator()<FederationSendServlet>();
      add.template operator()<FederationEventServlet>();
      add.template operator()<FederationStateV1Servlet>();
      add.template operator()<FederationStateIdsServlet>();
      add.template operator()<FederationBackfillServlet>();
      add.template operator()<FederationTimestampLookupServlet>();
      add.template operator()<FederationQueryServlet>();
      if (msc4370_enabled) {
        add.template operator()<FederationUnstableGetExtremitiesServlet>();
      }
      add.template operator()<FederationMakeJoinServlet>();
      add.template operator()<FederationMakeLeaveServlet>();
      add.template operator()<FederationV1SendJoinServlet>();
      add.template operator()<FederationV2SendJoinServlet>();
      add.template operator()<FederationV1SendLeaveServlet>();
      add.template operator()<FederationV2SendLeaveServlet>();
      add.template operator()<FederationV1InviteServlet>();
      add.template operator()<FederationV2InviteServlet>();
      add.template operator()<FederationGetMissingEventsServlet>();
      add.template operator()<FederationEventAuthServlet>();
      add.template operator()<FederationClientKeysQueryServlet>();
      add.template operator()<FederationUserDevicesQueryServlet>();
      add.template operator()<FederationClientKeysClaimServlet>();
      if (msc3983_enabled) {
        add.template operator()<FederationUnstableClientKeysClaimServlet>();
      }
      add.template operator()<FederationThirdPartyInviteExchangeServlet>();
      add.template operator()<On3pidBindServlet>();
      add.template operator()<FederationVersionServlet>();
      add.template operator()<RoomComplexityServlet>();
      add.template operator()<FederationRoomHierarchyServlet>();
      add.template operator()<FederationV1SendKnockServlet>();
      add.template operator()<FederationMakeKnockServlet>();
      if (msc3720_enabled) {
        add.template operator()<FederationAccountStatusServlet>();
      }
      if (!livekit_proxied) {
        add.template operator()<FederationMatrixRtcLiveKitGetTokenServlet>();
        add.template operator()<FederationUnstableMatrixRtcLiveKitGetTokenServlet>();
      }
    } else if (group == "room_list") {
      add.template operator()<PublicRoomList>();
    } else if (group == "openid") {
      add.template operator()<OpenIdUserInfo>();
    } else if (group == "media") {
      if (can_load_media) {
        add.template operator()<FederationMediaDownloadServlet>();
        add.template operator()<FederationMediaThumbnailServlet>();
      }
    } else {
      throw std::runtime_error(
          "Attempting to register unknown federation servlet: '" + group + "'");
    }
  }

  if (has_federation_group) {
    register_appservice_proxy_servlets(ctx, resource, authenticator, ratelimiter);
  }

  return registered;
}

TransportLayerServer::TransportLayerServer(
    FederationServletContext ctx,
    std::shared_ptr<Authenticator> authenticator,
    pcp::util::FederationRateLimiter& ratelimiter,
    std::optional<std::vector<std::string>> servlet_groups)
    : pcp::http::JsonResource(ctx.clock, ctx.config, /*canonical_json=*/false),
      ctx_(std::move(ctx)),
      authenticator_(std::move(authenticator)),
      ratelimiter_(&ratelimiter),
      servlet_groups_(std::move(servlet_groups)) {
  register_all_servlets();
}

void TransportLayerServer::register_all_servlets() {
  servlets_ = register_servlets(
      ctx_, *this, *authenticator_, *ratelimiter_, servlet_groups_);
}

}  // namespace pcp::federation
