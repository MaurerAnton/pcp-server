// Реализация всех потоков репликации Matrix Synapse, разбора строк RDATA,
// многоисточникового слияния (EventsStream, DeviceListsStream, AccountDataStream)
// и HTTP-функции дозагрузки обновлений между воркерами.
// Перевод synapse/replication/tcp/streams/{_base.py,events.py,federation.py,
// partial_state.py,__init__.py} из Matrix Synapse v1.167.1 в C++23.

#include "pcp/replication/tcp/streams.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/stream.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/util/canonical_json.hpp"

#include <algorithm>
#include <cassert>
#include <stdexcept>

namespace pcp::replication::tcp {

namespace {

std::shared_ptr<pcp::logging::Logger> streams_logger() {
  return pcp::logging::get_logger("synapse.replication.tcp.streams._base");
}

// Проверяет, что JSON является массивом с точным либо минимальным размером.
void ensure_array_size(const pcp::Json& row,
                       std::size_t expected,
                       std::string_view context,
                       bool exact = true) {
  if (!row.is_array()) {
    throw ReplicationProtocolError(std::string(context) +
                                   ": expected JSON array row");
  }
  if (exact ? (row.size() != expected) : (row.size() < expected)) {
    throw ReplicationProtocolError(
        std::string(context) + ": expected " +
        (exact ? "" : "at least ") + std::to_string(expected) +
        " elements, got " + std::to_string(row.size()));
  }
}

std::optional<std::string> opt_string_from_json(const pcp::Json& val) {
  if (val.is_null()) {
    return std::nullopt;
  }
  return val.get<std::string>();
}

pcp::Json opt_string_to_json(const std::optional<std::string>& val) {
  return val.has_value() ? pcp::Json(*val) : pcp::Json(nullptr);
}

bool bool_from_json(const pcp::Json& val) {
  if (val.is_boolean()) {
    return val.get<bool>();
  }
  if (val.is_number_integer()) {
    return val.get<std::int64_t>() != 0;
  }
  return false;
}

bool contains_writer(const std::vector<std::string>& writers,
                     std::string_view instance_name) {
  return std::find(writers.begin(), writers.end(), instance_name) !=
         writers.end();
}

// Объединяет несколько уже отсортированных списков StreamUpdate с сохранением порядка
// (устойчивая сортировка по stream_id, аналогичная heapq.merge(..., key=lambda r: r[0])).
std::vector<StreamUpdate> merge_sorted_updates_by_token(
    std::vector<std::vector<StreamUpdate>> sources) {
  std::size_t total = 0;
  for (const auto& s : sources) {
    total += s.size();
  }
  std::vector<StreamUpdate> merged;
  merged.reserve(total);
  for (auto& s : sources) {
    for (auto& item : s) {
      merged.push_back(std::move(item));
    }
  }
  std::stable_sort(
      merged.begin(),
      merged.end(),
      [](const StreamUpdate& a, const StreamUpdate& b) {
        return a.first < b.first;
      });
  return merged;
}

// Преобразует произвольное JSON-значение ключа кэша в строку для DataStore.
std::string cache_key_elem_to_string(const pcp::Json& elem) {
  if (elem.is_string()) {
    return elem.get<std::string>();
  }
  if (elem.is_null()) {
    return {};
  }
  return pcp::util::encode_json(elem);
}

}  // namespace

// ============================================================================
// Вспомогательные функции StreamRuntime и make_http_update_function
// ============================================================================

CurrentTokenFunction current_token_without_instance(std::function<Token()> fn) {
  return [func = std::move(fn)](const std::string&) -> Token {
    return func ? func() : 0;
  };
}

std::string StreamRuntime::instance_name() const {
  if (config != nullptr) {
    return config->worker.instance_name;
  }
  return std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
}

bool StreamRuntime::should_send_federation() const noexcept {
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
  return contains_writer(instances, config->worker.instance_name);
}

bool StreamRuntime::is_main_process() const noexcept {
  if (config == nullptr) {
    return true;
  }
  return !config->worker.worker_app.has_value();
}

UpdateFunction make_http_update_function(const StreamRuntime& runtime,
                                         std::string stream_name) {
  const pcp::config::HomeServerConfig* config = runtime.config;
  auto http_client = runtime.http_client;

  return [config,
          http_client = std::move(http_client),
          stream_name = std::move(stream_name)](
             const std::string& instance_name,
             Token from_token,
             Token upto_token,
             std::int64_t limit) -> StreamUpdateResult {
    (void)limit;
    if (config == nullptr || !http_client) {
      throw std::runtime_error(
          "make_http_update_function requires HomeServerConfig and ReplicationClient");
    }

    // Определяем адрес удалённого инстанса из worker.instance_map.
    std::string lookup_name = instance_name;
    auto it = config->worker.instance_map.find(lookup_name);
    if (it == config->worker.instance_map.end() &&
        lookup_name == pcp::config::MAIN_PROCESS_INSTANCE_NAME) {
      it = config->worker.instance_map.find(
          std::string(pcp::config::MAIN_PROCESS_INSTANCE_MAP_NAME));
    }
    if (it == config->worker.instance_map.end()) {
      throw std::runtime_error(
          "Instance '" + instance_name +
          "' not found in worker.instance_map for HTTP stream fetch of '" +
          stream_name + "'");
    }

    const pcp::config::InstanceLocationConfig& loc = it->second;
    std::string uri;
    if (loc.is_unix()) {
      // Для UNIX-сокета ReplicationClient использует схему unix://<path>/<endpoint>.
      uri = "unix://" + loc.netloc() +
            "/_synapse/replication/get_repl_stream_updates/" + stream_name;
    } else {
      uri = loc.scheme() + "://" + loc.netloc() +
            "/_synapse/replication/get_repl_stream_updates/" + stream_name;
    }

    pcp::http::QueryParams args{
        {"from_token", {std::to_string(from_token)}},
        {"upto_token", {std::to_string(upto_token)}},
    };

    std::optional<pcp::http::RawHeaders> headers;
    if (config->worker.worker_replication_secret.has_value() &&
        !config->worker.worker_replication_secret->empty()) {
      pcp::http::RawHeaders h;
      h["Authorization"] = {
          "Bearer " + *config->worker.worker_replication_secret};
      headers = std::move(h);
    }

    const pcp::Json resp = http_client->get_json(uri, args, headers);

    StreamUpdateResult out;
    out.new_last_token = resp.at("upto_token").get<Token>();
    out.limited = bool_from_json(resp.at("limited"));
    const auto& updates_json = resp.at("updates");
    if (updates_json.is_array()) {
      out.updates.reserve(updates_json.size());
      for (const auto& entry : updates_json) {
        if (!entry.is_array() || entry.size() != 2) {
          throw ReplicationProtocolError(
              "Invalid update entry returned by get_repl_stream_updates for " +
              stream_name);
        }
        out.updates.emplace_back(entry[0].get<Token>(), entry[1]);
      }
    }
    return out;
  };
}

// ============================================================================
// Сериализация и разбор типизированных строк потоков
// ============================================================================

EventsStreamEventRow EventsStreamEventRow::from_data(const pcp::Json& data) {
  ensure_array_size(data, 9, "EventsStreamEventRow", /*exact=*/false);
  EventsStreamEventRow row;
  row.event_id = data[0].get<std::string>();
  row.room_id = data[1].get<std::string>();
  row.type = data[2].get<std::string>();
  row.state_key = opt_string_from_json(data[3]);
  row.redacts = opt_string_from_json(data[4]);
  row.relates_to = opt_string_from_json(data[5]);
  row.membership = opt_string_from_json(data[6]);
  row.rejected = bool_from_json(data[7]);
  row.outlier = bool_from_json(data[8]);
  return row;
}

pcp::Json EventsStreamEventRow::to_wire_data() const {
  return pcp::Json::array({
      event_id,
      room_id,
      type,
      opt_string_to_json(state_key),
      opt_string_to_json(redacts),
      opt_string_to_json(relates_to),
      opt_string_to_json(membership),
      rejected,
      outlier,
  });
}

EventsStreamCurrentStateRow EventsStreamCurrentStateRow::from_data(
    const pcp::Json& data) {
  ensure_array_size(data, 4, "EventsStreamCurrentStateRow", /*exact=*/true);
  EventsStreamCurrentStateRow row;
  row.room_id = data[0].get<std::string>();
  row.type = data[1].get<std::string>();
  row.state_key = data[2].get<std::string>();
  row.event_id = opt_string_from_json(data[3]);
  return row;
}

pcp::Json EventsStreamCurrentStateRow::to_wire_data() const {
  return pcp::Json::array({
      room_id,
      type,
      state_key,
      opt_string_to_json(event_id),
  });
}

EventsStreamAllStateRow EventsStreamAllStateRow::from_data(
    const pcp::Json& data) {
  ensure_array_size(data, 1, "EventsStreamAllStateRow", /*exact=*/true);
  return EventsStreamAllStateRow{data[0].get<std::string>()};
}

pcp::Json EventsStreamAllStateRow::to_wire_data() const {
  return pcp::Json::array({room_id});
}

pcp::Json EventsStreamRow::to_wire_row() const {
  return std::visit(
      [&](const auto& inner) -> pcp::Json {
        return pcp::Json::array({type, inner.to_wire_data()});
      },
      data);
}

pcp::Json BackfillStreamRow::to_wire_row() const {
  return pcp::Json::array({
      event_id,
      room_id,
      type,
      opt_string_to_json(state_key),
      opt_string_to_json(redacts),
      opt_string_to_json(relates_to),
  });
}

pcp::Json PresenceStreamRow::to_wire_row() const {
  return pcp::Json::array({
      user_id,
      state,
      last_active_ts,
      last_federation_update_ts,
      last_user_sync_ts,
      opt_string_to_json(status_msg),
      currently_active,
  });
}

pcp::Json PresenceFederationStreamRow::to_wire_row() const {
  return pcp::Json::array({destination, user_id});
}

pcp::Json TypingStreamRow::to_wire_row() const {
  return pcp::Json::array({room_id, user_ids});
}

pcp::Json ReceiptsStreamRow::to_wire_row() const {
  return pcp::Json::array({
      room_id,
      receipt_type,
      user_id,
      event_id,
      opt_string_to_json(thread_id),
      data,
  });
}

pcp::Json PushRulesStreamRow::to_wire_row() const {
  return pcp::Json::array({user_id});
}

pcp::Json PushersStreamRow::to_wire_row() const {
  return pcp::Json::array({user_id, app_id, pushkey, deleted});
}

pcp::Json CachesStreamRow::to_wire_row() const {
  pcp::Json keys_val = nullptr;
  if (keys.has_value()) {
    keys_val = *keys;
  }
  return pcp::Json::array({cache_func, std::move(keys_val), invalidation_ts});
}

pcp::Json DeviceListsStreamRow::to_wire_row() const {
  return pcp::Json::array({user_id, is_signature, hosts_calculated});
}

pcp::Json ToDeviceStreamRow::to_wire_row() const {
  return pcp::Json::array({entity});
}

pcp::Json FederationStreamRow::to_wire_row() const {
  return pcp::Json::array({type, data});
}

pcp::Json AccountDataStreamRow::to_wire_row() const {
  return pcp::Json::array({user_id, opt_string_to_json(room_id), data_type});
}

pcp::Json TagAccountDataStreamRow::to_wire_row() const {
  return pcp::Json::array({user_id, room_id});
}

pcp::Json ThreadSubscriptionsStreamRow::to_wire_row() const {
  return pcp::Json::array({user_id, room_id, event_id});
}

pcp::Json ProfileUpdatesStreamRow::to_wire_row() const {
  pcp::Json fields_val = nullptr;
  if (affected_fields.has_value()) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& f : *affected_fields) {
      arr.push_back(f);
    }
    fields_val = std::move(arr);
  }
  return pcp::Json::array({
      user_id.to_string(),
      std::string(pcp::api::to_string(action)),
      std::move(fields_val),
  });
}

pcp::Json StickyEventsStreamRow::to_wire_row() const {
  return pcp::Json::array({room_id, event_id});
}

pcp::Json UnPartialStatedRoomStreamRow::to_wire_row() const {
  return pcp::Json::array({room_id});
}

pcp::Json UnPartialStatedEventStreamRow::to_wire_row() const {
  return pcp::Json::array({event_id, rejection_status_changed});
}

pcp::Json QuarantinedMediaStreamRow::to_wire_row() const {
  return pcp::Json::array(
      {opt_string_to_json(origin), media_id, quarantined});
}

pcp::Json PublicRoomsStreamRow::to_wire_row() const {
  return pcp::Json::array({
      room_id,
      visibility,
      opt_string_to_json(appservice_id),
      opt_string_to_json(network_id),
  });
}

// Преобразование ParsedStreamRow -> pcp::storage::ReplicationRow для DataStore.
pcp::storage::ReplicationRow to_storage_replication_row(
    const ParsedStreamRow& parsed_row) {
  pcp::storage::ReplicationRow out;
  std::visit(
      [&](const auto& r) {
        using T = std::decay_t<decltype(r)>;
        if constexpr (std::is_same_v<T, EventsStreamRow>) {
          if (const auto* ev = std::get_if<EventsStreamEventRow>(&r.data)) {
            out.data = pcp::Json{
                {"type", std::string(EventsStreamEventRow::TypeId)},
                {"data",
                 {
                     {"event_id", ev->event_id},
                     {"room_id", ev->room_id},
                     {"type", ev->type},
                     {"event_type", ev->type},
                     {"state_key", opt_string_to_json(ev->state_key)},
                     {"redacts", opt_string_to_json(ev->redacts)},
                     {"relates_to", opt_string_to_json(ev->relates_to)},
                     {"membership", opt_string_to_json(ev->membership)},
                     {"rejected", ev->rejected},
                     {"outlier", ev->outlier},
                 }},
            };
          } else if (const auto* st =
                         std::get_if<EventsStreamCurrentStateRow>(&r.data)) {
            out.data = pcp::Json{
                {"type", std::string(EventsStreamCurrentStateRow::TypeId)},
                {"data",
                 {
                     {"room_id", st->room_id},
                     {"type", st->type},
                     {"event_type", st->type},
                     {"state_key", st->state_key},
                     {"event_id", opt_string_to_json(st->event_id)},
                 }},
            };
          } else if (const auto* all_st =
                         std::get_if<EventsStreamAllStateRow>(&r.data)) {
            // Хранилище CacheInvalidationWorkerStore использует строковый тег "all_state".
            out.data = pcp::Json{
                {"type",
                 std::string(pcp::storage::main::EventsStreamAllStateRow::TYPE_ID)},
                {"data", {{"room_id", all_st->room_id}}},
            };
          }
        } else if constexpr (std::is_same_v<T, BackfillStreamRow>) {
          out.data = pcp::Json{
              {"event_id", r.event_id},
              {"room_id", r.room_id},
              {"type", r.type},
              {"state_key", opt_string_to_json(r.state_key)},
              {"redacts", opt_string_to_json(r.redacts)},
              {"relates_to", opt_string_to_json(r.relates_to)},
          };
        } else if constexpr (std::is_same_v<T, PresenceStreamRow>) {
          out.data = pcp::Json{
              {"user_id", r.user_id},
              {"state", r.state},
              {"last_active_ts", r.last_active_ts},
              {"last_federation_update_ts", r.last_federation_update_ts},
              {"last_user_sync_ts", r.last_user_sync_ts},
              {"status_msg", opt_string_to_json(r.status_msg)},
              {"currently_active", r.currently_active},
          };
        } else if constexpr (std::is_same_v<T, PresenceFederationStreamRow>) {
          out.data = pcp::Json{
              {"destination", r.destination},
              {"user_id", r.user_id},
          };
        } else if constexpr (std::is_same_v<T, TypingStreamRow>) {
          out.data = pcp::Json{
              {"room_id", r.room_id},
              {"user_ids", r.user_ids},
          };
        } else if constexpr (std::is_same_v<T, ReceiptsStreamRow>) {
          out.data = pcp::Json{
              {"room_id", r.room_id},
              {"receipt_type", r.receipt_type},
              {"user_id", r.user_id},
              {"event_id", r.event_id},
              {"thread_id", opt_string_to_json(r.thread_id)},
              {"data", r.data},
          };
        } else if constexpr (std::is_same_v<T, PushRulesStreamRow>) {
          out.data = pcp::Json{{"user_id", r.user_id}};
        } else if constexpr (std::is_same_v<T, PushersStreamRow>) {
          out.data = pcp::Json{
              {"user_id", r.user_id},
              {"app_id", r.app_id},
              {"pushkey", r.pushkey},
              {"deleted", r.deleted},
          };
        } else if constexpr (std::is_same_v<T, CachesStreamRow>) {
          pcp::Json keys_json = nullptr;
          if (r.keys.has_value()) {
            pcp::Json arr = pcp::Json::array();
            for (const auto& elem : *r.keys) {
              arr.push_back(cache_key_elem_to_string(elem));
            }
            keys_json = std::move(arr);
          }
          out.data = pcp::Json{
              {"cache_func", r.cache_func},
              {"keys", std::move(keys_json)},
              {"invalidation_ts", r.invalidation_ts},
          };
        } else if constexpr (std::is_same_v<T, DeviceListsStreamRow>) {
          out.data = pcp::Json{
              {"user_id", r.user_id},
              {"is_signature", r.is_signature},
              {"hosts_calculated", r.hosts_calculated},
          };
        } else if constexpr (std::is_same_v<T, ToDeviceStreamRow>) {
          out.data = pcp::Json{{"entity", r.entity}};
        } else if constexpr (std::is_same_v<T, FederationStreamRow>) {
          out.data = pcp::Json{
              {"type", r.type},
              {"data", r.data},
          };
        } else if constexpr (std::is_same_v<T, AccountDataStreamRow>) {
          out.data = pcp::Json{
              {"user_id", r.user_id},
              {"room_id", opt_string_to_json(r.room_id)},
              {"data_type", r.data_type},
          };
        } else if constexpr (std::is_same_v<T, TagAccountDataStreamRow>) {
          out.data = pcp::Json{
              {"user_id", r.user_id},
              {"room_id", r.room_id},
              {"data_type", std::string(pcp::api::AccountDataTypes::TAG)},
          };
        } else if constexpr (std::is_same_v<T, ThreadSubscriptionsStreamRow>) {
          out.data = pcp::Json{
              {"user_id", r.user_id},
              {"room_id", r.room_id},
              {"event_id", r.event_id},
          };
        } else if constexpr (std::is_same_v<T, ProfileUpdatesStreamRow>) {
          pcp::Json fields_json = nullptr;
          if (r.affected_fields.has_value()) {
            pcp::Json arr = pcp::Json::array();
            for (const auto& f : *r.affected_fields) {
              arr.push_back(f);
            }
            fields_json = std::move(arr);
          }
          out.data = pcp::Json{
              {"user_id", r.user_id.to_string()},
              {"action", std::string(pcp::api::to_string(r.action))},
              {"affected_fields", std::move(fields_json)},
          };
        } else if constexpr (std::is_same_v<T, StickyEventsStreamRow>) {
          out.data = pcp::Json{
              {"room_id", r.room_id},
              {"event_id", r.event_id},
          };
        } else if constexpr (std::is_same_v<T, UnPartialStatedRoomStreamRow>) {
          out.data = pcp::Json{{"room_id", r.room_id}};
        } else if constexpr (std::is_same_v<T, UnPartialStatedEventStreamRow>) {
          out.data = pcp::Json{
              {"event_id", r.event_id},
              {"rejection_status_changed", r.rejection_status_changed},
          };
        } else if constexpr (std::is_same_v<T, QuarantinedMediaStreamRow>) {
          out.data = pcp::Json{
              {"origin", opt_string_to_json(r.origin)},
              {"media_id", r.media_id},
              {"quarantined", r.quarantined},
          };
        } else if constexpr (std::is_same_v<T, PublicRoomsStreamRow>) {
          out.data = pcp::Json{
              {"room_id", r.room_id},
              {"visibility", r.visibility},
              {"appservice_id", opt_string_to_json(r.appservice_id)},
              {"network_id", opt_string_to_json(r.network_id)},
          };
        }
      },
      parsed_row);
  return out;
}

// ============================================================================
// Stream и StreamFromIdGen (streams/_base.py)
// ============================================================================

Stream::Stream(std::string local_instance_name, UpdateFunction update_function)
    : local_instance_name_(std::move(local_instance_name)),
      update_function_(std::move(update_function)) {}

void Stream::init_last_token() {
  last_token_ = current_token(local_instance_name_);
  initialized_ = true;
}

bool Stream::can_discard_position(const std::string& instance_name,
                                  Token prev_token,
                                  Token new_token) const {
  (void)instance_name;
  (void)prev_token;
  (void)new_token;
  return false;
}

void Stream::discard_updates_and_advance() {
  last_token_ = current_token(local_instance_name_);
}

StreamUpdateResult Stream::get_updates() {
  if (!initialized_) {
    init_last_token();
  }
  Token cur = current_token(local_instance_name_);

  // Если минимальная локальная позиция <= last_token_, новых локальных записей нет.
  if (last_token_ >= minimal_local_current_token()) {
    last_token_ = cur;
    return StreamUpdateResult{{}, cur, false};
  }

  StreamUpdateResult res =
      get_updates_since(local_instance_name_, last_token_, cur);
  last_token_ = res.new_last_token;
  return res;
}

StreamUpdateResult Stream::get_updates_since(const std::string& instance_name,
                                             Token from_token,
                                             Token upto_token) {
  if (from_token == upto_token) {
    return StreamUpdateResult{{}, upto_token, false};
  }
  if (!update_function_) {
    return StreamUpdateResult{{}, upto_token, false};
  }
  return update_function_(
      instance_name, from_token, upto_token, STREAM_UPDATE_TARGET_ROW_COUNT);
}

StreamFromIdGen::StreamFromIdGen(
    std::string local_instance_name,
    UpdateFunction update_function,
    const pcp::storage::util::AbstractStreamIdGenerator* id_gen)
    : Stream(std::move(local_instance_name), std::move(update_function)),
      stream_id_gen_(id_gen) {}

Token StreamFromIdGen::current_token(const std::string& instance_name) const {
  if (stream_id_gen_ == nullptr) {
    return 0;
  }
  return stream_id_gen_->get_current_token_for_writer(instance_name);
}

Token StreamFromIdGen::minimal_local_current_token() const {
  if (stream_id_gen_ == nullptr) {
    return 0;
  }
  return stream_id_gen_->get_minimal_local_current_token();
}

bool StreamFromIdGen::can_discard_position(const std::string& instance_name,
                                           Token prev_token,
                                           Token new_token) const {
  (void)prev_token;
  return new_token <= current_token(instance_name);
}

// ============================================================================
// EventsStream (synapse/replication/tcp/streams/events.py)
// ============================================================================

EventsStream::EventsStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [this](const std::string& inst,
                 Token from_tok,
                 Token cur_tok,
                 std::int64_t target) {
            return fetch_updates(inst, from_tok, cur_tok, target);
          },
          (runtime.store && runtime.store->events_worker)
              ? &runtime.store->events_worker->stream_id_gen()
              : nullptr),
      store_(runtime.store) {
  init_last_token();
}

StreamUpdateResult EventsStream::fetch_updates(const std::string& instance_name,
                                               Token from_token,
                                               Token current_token,
                                               std::int64_t target_row_count) {
  if (from_token >= current_token || !store_ || !store_->events_worker) {
    return StreamUpdateResult{{}, current_token, false};
  }

  // Делим целевой бюджет строк пополам между новыми событиями и дельтами состояния.
  const std::int64_t half_target = std::max<std::int64_t>(1, target_row_count / 2);

  const auto event_rows =
      store_->events_worker->get_all_new_forward_event_rows(
          instance_name, from_token, current_token, half_target);

  if (static_cast<std::int64_t>(event_rows.size()) > half_target) {
    throw std::logic_error(
        "get_all_new_forward_event_rows did not honour row limit");
  }

  bool limited = false;
  Token upper_limit = current_token;
  if (static_cast<std::int64_t>(event_rows.size()) == half_target) {
    limited = true;
    upper_limit = event_rows.back().stream_ordering;
  }

  const auto state_res =
      store_->events_worker->get_all_updated_current_state_deltas(
          instance_name, from_token, upper_limit, half_target);
  upper_limit = state_res.new_last_token;
  limited = limited || state_res.limited;

  const auto ex_outliers_rows =
      store_->events_worker->get_ex_outlier_stream_rows(
          instance_name, from_token, upper_limit);

  // Преобразуем новые события, отсекая по итоговому upper_limit.
  std::vector<StreamUpdate> event_updates;
  event_updates.reserve(event_rows.size());
  for (const auto& r : event_rows) {
    if (r.stream_ordering <= upper_limit) {
      EventsStreamEventRow ev{r.event_id,
                              r.room_id,
                              r.type,
                              r.state_key,
                              r.redacts,
                              r.relates_to_id,
                              r.membership,
                              r.rejected,
                              r.outlier};
      event_updates.emplace_back(
          r.stream_ordering,
          pcp::Json::array(
              {std::string(EventsStreamEventRow::TypeId), ev.to_wire_data()}));
    }
  }

  // Выделяем комнаты с числом обновлений состояния >= MAX_STATE_UPDATES_PER_ROOM,
  // заменяя их одиночной строкой "state-all".
  std::map<std::string, std::vector<Token>> state_updates_by_room;
  for (const auto& sr : state_res.updates) {
    state_updates_by_room[sr.room_id].push_back(sr.stream_id);
  }

  std::set<std::string> state_all_rooms;
  std::vector<StreamUpdate> state_all_updates;
  for (const auto& [room_id, stream_ids] : state_updates_by_room) {
    if (stream_ids.size() >= MAX_STATE_UPDATES_PER_ROOM) {
      state_all_rooms.insert(room_id);
      EventsStreamAllStateRow all_row{room_id};
      state_all_updates.emplace_back(
          stream_ids.back(),
          pcp::Json::array({std::string(EventsStreamAllStateRow::TypeId),
                            all_row.to_wire_data()}));
    }
  }
  std::sort(state_all_updates.begin(),
            state_all_updates.end(),
            [](const StreamUpdate& a, const StreamUpdate& b) {
              return a.first < b.first;
            });

  // Оставшиеся дельты состояния отправляются поштучно.
  std::vector<StreamUpdate> state_updates;
  state_updates.reserve(state_res.updates.size());
  for (const auto& sr : state_res.updates) {
    if (!state_all_rooms.contains(sr.room_id)) {
      EventsStreamCurrentStateRow st{
          sr.room_id, sr.type, sr.state_key, sr.event_id};
      state_updates.emplace_back(
          sr.stream_id,
          pcp::Json::array({std::string(EventsStreamCurrentStateRow::TypeId),
                            st.to_wire_data()}));
    }
  }

  std::vector<StreamUpdate> ex_outliers_updates;
  ex_outliers_updates.reserve(ex_outliers_rows.size());
  for (const auto& r : ex_outliers_rows) {
    EventsStreamEventRow ev{r.event_id,
                            r.room_id,
                            r.type,
                            r.state_key,
                            r.redacts,
                            r.relates_to_id,
                            r.membership,
                            r.rejected,
                            r.outlier};
    ex_outliers_updates.emplace_back(
        r.stream_ordering,
        pcp::Json::array(
            {std::string(EventsStreamEventRow::TypeId), ev.to_wire_data()}));
  }

  auto merged = merge_sorted_updates_by_token({
      std::move(event_updates),
      std::move(state_all_updates),
      std::move(state_updates),
      std::move(ex_outliers_updates),
  });
  return StreamUpdateResult{std::move(merged), upper_limit, limited};
}

EventsStreamRow EventsStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 2, "EventsStreamRow", /*exact=*/true);
  const std::string typ = row[0].get<std::string>();
  const pcp::Json& data = row[1];
  if (typ == EventsStreamEventRow::TypeId) {
    return EventsStreamRow{typ, EventsStreamEventRow::from_data(data)};
  }
  if (typ == EventsStreamCurrentStateRow::TypeId) {
    return EventsStreamRow{typ, EventsStreamCurrentStateRow::from_data(data)};
  }
  if (typ == EventsStreamAllStateRow::TypeId) {
    return EventsStreamRow{typ, EventsStreamAllStateRow::from_data(data)};
  }
  throw ReplicationProtocolError("Unknown EventsStreamRow type: '" + typ + "'");
}

ParsedStreamRow EventsStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// BackfillStream
// ============================================================================

BackfillStream::BackfillStream(const StreamRuntime& runtime)
    : Stream(runtime.instance_name(),
             [this](const std::string& inst,
                    Token from_tok,
                    Token cur_tok,
                    std::int64_t limit) {
               return fetch_updates(inst, from_tok, cur_tok, limit);
             }),
      store_(runtime.store) {
  init_last_token();
}

Token BackfillStream::current_token(const std::string& instance_name) const {
  if (!store_ || !store_->events_worker) {
    return 0;
  }
  // Поток backfill по репликации оперирует положительными токенами (инверсия знака).
  return -store_->events_worker->backfill_id_gen().get_current_token_for_writer(
      instance_name);
}

Token BackfillStream::minimal_local_current_token() const {
  if (!store_ || !store_->events_worker) {
    return 0;
  }
  return -store_->events_worker->backfill_id_gen()
              .get_minimal_local_current_token();
}

bool BackfillStream::can_discard_position(const std::string& instance_name,
                                          Token prev_token,
                                          Token new_token) const {
  (void)prev_token;
  return new_token <= current_token(instance_name);
}

StreamUpdateResult BackfillStream::fetch_updates(
    const std::string& instance_name,
    Token from_token,
    Token current_token,
    std::int64_t limit) {
  if (!store_ || !store_->events_worker) {
    return StreamUpdateResult{{}, current_token, false};
  }
  const auto res = store_->events_worker->get_all_new_backfill_event_rows(
      instance_name, from_token, current_token, limit);
  std::vector<StreamUpdate> updates;
  updates.reserve(res.updates.size());
  for (const auto& r : res.updates) {
    BackfillStreamRow row{r.event_id,
                          r.room_id,
                          r.type,
                          r.state_key,
                          r.redacts,
                          r.relates_to_id};
    updates.emplace_back(r.stream_ordering, row.to_wire_row());
  }
  return StreamUpdateResult{
      std::move(updates), res.upper_bound, res.limited};
}

BackfillStreamRow BackfillStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 6, "BackfillStreamRow", /*exact=*/true);
  return BackfillStreamRow{
      row[0].get<std::string>(),
      row[1].get<std::string>(),
      row[2].get<std::string>(),
      opt_string_from_json(row[3]),
      opt_string_from_json(row[4]),
      opt_string_from_json(row[5]),
  };
}

ParsedStreamRow BackfillStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// PresenceStream и PresenceFederationStream
// ============================================================================

PresenceStream::PresenceStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [&]() -> UpdateFunction {
            const bool is_writer =
                runtime.config == nullptr ||
                contains_writer(runtime.config->worker.writers.presence,
                                runtime.instance_name());
            if (is_writer) {
              if (runtime.presence_updates_fn) {
                return runtime.presence_updates_fn;
              }
              auto store = runtime.store;
              return [store](const std::string& inst,
                             Token last_id,
                             Token cur_id,
                             std::int64_t limit) -> StreamUpdateResult {
                if (!store || !store->presence) {
                  return StreamUpdateResult{{}, cur_id, false};
                }
                const auto batch = store->presence->get_all_presence_updates(
                    inst, last_id, cur_id, limit);
                std::vector<StreamUpdate> updates;
                updates.reserve(batch.updates.size());
                for (const auto& item : batch.updates) {
                  PresenceStreamRow r{
                      item.state.user_id,
                      item.state.state,
                      item.state.last_active_ts,
                      item.state.last_federation_update_ts,
                      item.state.last_user_sync_ts,
                      item.state.status_msg,
                      item.state.currently_active,
                  };
                  updates.emplace_back(item.stream_id, r.to_wire_row());
                }
                return StreamUpdateResult{
                    std::move(updates), batch.upper_bound, batch.limited};
              };
            }
            if (runtime.http_client && runtime.config != nullptr) {
              return make_http_update_function(runtime, std::string(NAME));
            }
            return [](const std::string&, Token, Token upto, std::int64_t) {
              return StreamUpdateResult{{}, upto, false};
            };
          }(),
          (runtime.store && runtime.store->presence)
              ? &runtime.store->presence->get_presence_stream_id_gen()
              : nullptr) {
  init_last_token();
}

PresenceStreamRow PresenceStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 7, "PresenceStreamRow", /*exact=*/true);
  return PresenceStreamRow{
      row[0].get<std::string>(),
      row[1].get<std::string>(),
      row[2].get<std::int64_t>(),
      row[3].get<std::int64_t>(),
      row[4].get<std::int64_t>(),
      opt_string_from_json(row[5]),
      bool_from_json(row[6]),
  };
}

ParsedStreamRow PresenceStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

PresenceFederationStream::PresenceFederationStream(const StreamRuntime& runtime)
    : Stream(runtime.instance_name(), runtime.presence_federation_updates_fn),
      current_token_fn_(runtime.presence_federation_token_fn) {
  // Ленивая инициализация в Stream::get_updates() разрывает цикл presence_handler -> replication_streams -> presence_handler.
}

Token PresenceFederationStream::current_token(
    const std::string& instance_name) const {
  return current_token_fn_ ? current_token_fn_(instance_name) : 0;
}

Token PresenceFederationStream::minimal_local_current_token() const {
  return current_token(local_instance_name_);
}

PresenceFederationStreamRow PresenceFederationStream::parse_typed_row(
    const StreamRow& row) {
  ensure_array_size(row, 2, "PresenceFederationStreamRow", /*exact=*/true);
  return PresenceFederationStreamRow{
      row[0].get<std::string>(),
      row[1].get<std::string>(),
  };
}

ParsedStreamRow PresenceFederationStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// TypingStream
// ============================================================================

TypingStream::TypingStream(const StreamRuntime& runtime)
    : Stream(runtime.instance_name(),
             [&]() -> UpdateFunction {
               const bool is_writer =
                   runtime.config == nullptr ||
                   contains_writer(runtime.config->worker.writers.typing,
                                   runtime.instance_name());
               if (is_writer) {
                 return runtime.typing_updates_fn;
               }
               if (runtime.http_client && runtime.config != nullptr) {
                 return make_http_update_function(runtime, std::string(NAME));
               }
               return [](const std::string&, Token, Token upto, std::int64_t) {
                 return StreamUpdateResult{{}, upto, false};
               };
             }()),
      current_token_fn_(runtime.typing_current_token_fn) {
  init_last_token();
}

Token TypingStream::current_token(const std::string& instance_name) const {
  (void)instance_name;
  return current_token_fn_ ? current_token_fn_() : 0;
}

Token TypingStream::minimal_local_current_token() const {
  return current_token_fn_ ? current_token_fn_() : 0;
}

TypingStreamRow TypingStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 2, "TypingStreamRow", /*exact=*/true);
  std::vector<std::string> users;
  if (row[1].is_array()) {
    users.reserve(row[1].size());
    for (const auto& u : row[1]) {
      users.push_back(u.get<std::string>());
    }
  }
  return TypingStreamRow{row[0].get<std::string>(), std::move(users)};
}

ParsedStreamRow TypingStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// ReceiptsStream, PushRulesStream, PushersStream
// ============================================================================

ReceiptsStream::ReceiptsStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [store = runtime.store](const std::string& inst,
                                  Token last_id,
                                  Token cur_id,
                                  std::int64_t limit) -> StreamUpdateResult {
            if (!store || !store->receipts) {
              return StreamUpdateResult{{}, cur_id, false};
            }
            const auto batch = store->receipts->get_all_updated_receipts(
                inst, last_id, cur_id, limit);
            std::vector<StreamUpdate> updates;
            updates.reserve(batch.updates.size());
            for (const auto& r : batch.updates) {
              ReceiptsStreamRow row{r.room_id,
                                    r.receipt_type,
                                    r.user_id,
                                    r.event_id,
                                    r.thread_id,
                                    r.data};
              updates.emplace_back(r.stream_id, row.to_wire_row());
            }
            return StreamUpdateResult{
                std::move(updates), batch.upper_bound, batch.limited};
          },
          (runtime.store && runtime.store->receipts)
              ? &runtime.store->receipts->get_receipts_stream_id_gen()
              : nullptr) {
  init_last_token();
}

ReceiptsStreamRow ReceiptsStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 6, "ReceiptsStreamRow", /*exact=*/true);
  return ReceiptsStreamRow{
      row[0].get<std::string>(),
      row[1].get<std::string>(),
      row[2].get<std::string>(),
      row[3].get<std::string>(),
      opt_string_from_json(row[4]),
      row[5],
  };
}

ParsedStreamRow ReceiptsStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

PushRulesStream::PushRulesStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [store = runtime.store](const std::string& inst,
                                  Token last_id,
                                  Token cur_id,
                                  std::int64_t limit) -> StreamUpdateResult {
            if (!store || !store->push_rules) {
              return StreamUpdateResult{{}, cur_id, false};
            }
            const auto batch = store->push_rules->get_all_push_rule_updates(
                inst, last_id, cur_id, limit);
            std::vector<StreamUpdate> updates;
            updates.reserve(batch.updates.size());
            for (const auto& r : batch.updates) {
              PushRulesStreamRow row{r.user_id};
              updates.emplace_back(r.stream_id, row.to_wire_row());
            }
            return StreamUpdateResult{
                std::move(updates), batch.upper_bound, batch.limited};
          },
          (runtime.store && runtime.store->push_rules)
              ? &runtime.store->push_rules->get_push_rules_stream_id_gen()
              : nullptr) {
  init_last_token();
}

PushRulesStreamRow PushRulesStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 1, "PushRulesStreamRow", /*exact=*/true);
  return PushRulesStreamRow{row[0].get<std::string>()};
}

ParsedStreamRow PushRulesStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

PushersStream::PushersStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [store = runtime.store](const std::string& inst,
                                  Token last_id,
                                  Token cur_id,
                                  std::int64_t limit) -> StreamUpdateResult {
            if (!store || !store->pushers) {
              return StreamUpdateResult{{}, cur_id, false};
            }
            const auto batch = store->pushers->get_all_updated_pushers_rows(
                inst, last_id, cur_id, limit);
            std::vector<StreamUpdate> updates;
            updates.reserve(batch.updates.size());
            for (const auto& r : batch.updates) {
              PushersStreamRow row{r.user_id, r.app_id, r.pushkey, r.deleted};
              updates.emplace_back(r.stream_id, row.to_wire_row());
            }
            return StreamUpdateResult{
                std::move(updates), batch.upper_bound, batch.limited};
          },
          (runtime.store && runtime.store->pushers)
              ? &runtime.store->pushers->get_pushers_stream_id_gen()
              : nullptr) {
  init_last_token();
}

PushersStreamRow PushersStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 4, "PushersStreamRow", /*exact=*/true);
  return PushersStreamRow{
      row[0].get<std::string>(),
      row[1].get<std::string>(),
      row[2].get<std::string>(),
      bool_from_json(row[3]),
  };
}

ParsedStreamRow PushersStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// CachesStream
// ============================================================================

CachesStream::CachesStream(const StreamRuntime& runtime)
    : Stream(runtime.instance_name(),
             [store = runtime.store](const std::string& inst,
                                     Token last_id,
                                     Token cur_id,
                                     std::int64_t limit) -> StreamUpdateResult {
               if (!store || !store->cache) {
                 return StreamUpdateResult{{}, cur_id, false};
               }
               const auto res = store->cache->get_all_updated_caches(
                   inst, last_id, cur_id, limit);
               std::vector<StreamUpdate> updates;
               updates.reserve(res.updates.size());
               for (const auto& item : res.updates) {
                 CachesStreamRow row;
                 row.cache_func = item.row.cache_func;
                 if (item.row.keys.has_value()) {
                   std::vector<pcp::Json> json_keys;
                   json_keys.reserve(item.row.keys->size());
                   for (const auto& k : *item.row.keys) {
                     json_keys.emplace_back(k);
                   }
                   row.keys = std::move(json_keys);
                 }
                 row.invalidation_ts = item.row.invalidation_ts;
                 updates.emplace_back(item.stream_id, row.to_wire_row());
               }
               return StreamUpdateResult{
                   std::move(updates), res.upto_token, res.limited};
             }),
      store_(runtime.store),
      cache_id_gen_(runtime.cache_id_gen) {
  init_last_token();
}

Token CachesStream::current_token(const std::string& instance_name) const {
  if (!store_ || !store_->cache) {
    return 0;
  }
  return store_->cache->get_cache_stream_token_for_writer(instance_name);
}

Token CachesStream::minimal_local_current_token() const {
  if (cache_id_gen_ != nullptr) {
    return cache_id_gen_->get_minimal_local_current_token();
  }
  return current_token(local_instance_name_);
}

bool CachesStream::can_discard_position(const std::string& instance_name,
                                        Token prev_token,
                                        Token new_token) const {
  (void)prev_token;
  return new_token <= current_token(instance_name);
}

CachesStreamRow CachesStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 3, "CachesStreamRow", /*exact=*/true);
  CachesStreamRow out;
  out.cache_func = row[0].get<std::string>();
  if (!row[1].is_null()) {
    if (!row[1].is_array()) {
      throw ReplicationProtocolError(
          "CachesStreamRow: keys field must be JSON array or null");
    }
    std::vector<pcp::Json> parsed_keys;
    parsed_keys.reserve(row[1].size());
    for (const auto& elem : row[1]) {
      parsed_keys.push_back(elem);
    }
    out.keys = std::move(parsed_keys);
  }
  out.invalidation_ts = row[2].get<std::int64_t>();
  return out;
}

ParsedStreamRow CachesStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// DeviceListsStream и ToDeviceStream
// ============================================================================

DeviceListsStream::DeviceListsStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [this](const std::string& inst,
                 Token from_tok,
                 Token cur_tok,
                 std::int64_t target) {
            return fetch_updates(inst, from_tok, cur_tok, target);
          },
          (runtime.store && runtime.store->devices)
              ? &runtime.store->devices->get_device_stream_id_generator()
              : nullptr),
      store_(runtime.store) {
  init_last_token();
}

StreamUpdateResult DeviceListsStream::fetch_updates(
    const std::string& instance_name,
    Token from_token,
    Token current_token,
    std::int64_t target_row_count) {
  if (!store_ || !store_->devices) {
    return StreamUpdateResult{{}, current_token, false};
  }

  const auto [dev_updates_raw, devices_to_token, devices_limited] =
      store_->devices->get_all_device_list_changes_for_remotes(
          instance_name, from_token, current_token, target_row_count);

  pcp::storage::main::UserSignatureChangesResult sig_res;
  sig_res.upto_token = current_token;
  if (store_->e2e_keys) {
    sig_res = store_->e2e_keys->get_all_user_signature_changes_for_remotes(
        instance_name, from_token, current_token, target_row_count);
  }

  Token upper_limit_token = current_token;
  if (devices_limited) {
    upper_limit_token = std::min(upper_limit_token, devices_to_token);
  }
  if (sig_res.limited) {
    upper_limit_token = std::min(upper_limit_token, sig_res.upto_token);
  }

  std::vector<StreamUpdate> dev_updates;
  dev_updates.reserve(dev_updates_raw.size());
  for (const auto& [stream_id, entity_hosts] : dev_updates_raw) {
    if (stream_id <= upper_limit_token) {
      DeviceListsStreamRow row{entity_hosts.first, false, entity_hosts.second};
      dev_updates.emplace_back(stream_id, row.to_wire_row());
    }
  }

  std::vector<StreamUpdate> sig_updates;
  sig_updates.reserve(sig_res.updates.size());
  for (const auto& [stream_id, entity] : sig_res.updates) {
    if (stream_id <= upper_limit_token) {
      DeviceListsStreamRow row{entity, true, false};
      sig_updates.emplace_back(stream_id, row.to_wire_row());
    }
  }

  auto merged = merge_sorted_updates_by_token(
      {std::move(dev_updates), std::move(sig_updates)});
  return StreamUpdateResult{
      std::move(merged),
      upper_limit_token,
      devices_limited || sig_res.limited};
}

DeviceListsStreamRow DeviceListsStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 3, "DeviceListsStreamRow", /*exact=*/true);
  return DeviceListsStreamRow{
      row[0].get<std::string>(),
      bool_from_json(row[1]),
      bool_from_json(row[2]),
  };
}

ParsedStreamRow DeviceListsStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

ToDeviceStream::ToDeviceStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [store = runtime.store](const std::string& inst,
                                  Token last_id,
                                  Token cur_id,
                                  std::int64_t limit) -> StreamUpdateResult {
            if (!store || !store->deviceinbox) {
              return StreamUpdateResult{{}, cur_id, false};
            }
            const auto [raw_updates, upto_tok, limited] =
                store->deviceinbox->get_all_new_device_messages(
                    inst, last_id, cur_id, limit);
            std::vector<StreamUpdate> updates;
            updates.reserve(raw_updates.size());
            for (const auto& [stream_id, entity] : raw_updates) {
              ToDeviceStreamRow row{entity};
              updates.emplace_back(stream_id, row.to_wire_row());
            }
            return StreamUpdateResult{std::move(updates), upto_tok, limited};
          },
          (runtime.store && runtime.store->deviceinbox)
              ? &runtime.store->deviceinbox->get_to_device_id_generator()
              : nullptr) {
  init_last_token();
}

ToDeviceStreamRow ToDeviceStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 1, "ToDeviceStreamRow", /*exact=*/true);
  return ToDeviceStreamRow{row[0].get<std::string>()};
}

ParsedStreamRow ToDeviceStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// FederationStream (streams/federation.py)
// ============================================================================

FederationStream::FederationStream(const StreamRuntime& runtime)
    : Stream(runtime.instance_name(),
             [&]() -> UpdateFunction {
               if (runtime.is_main_process()) {
                 if (runtime.federation_updates_fn) {
                   return runtime.federation_updates_fn;
                 }
                 return &FederationStream::stub_update_function;
               }
               if (runtime.should_send_federation() && runtime.http_client &&
                   runtime.config != nullptr) {
                 return make_http_update_function(runtime, std::string(NAME));
               }
               return &FederationStream::stub_update_function;
             }()),
      current_token_fn_([&]() -> CurrentTokenFunction {
        if (runtime.is_main_process() && runtime.federation_current_token_fn) {
          return current_token_without_instance(
              runtime.federation_current_token_fn);
        }
        return &FederationStream::stub_current_token;
      }()) {
  init_last_token();
}

Token FederationStream::current_token(const std::string& instance_name) const {
  return current_token_fn_ ? current_token_fn_(instance_name) : 0;
}

Token FederationStream::minimal_local_current_token() const {
  return current_token(local_instance_name_);
}

FederationStreamRow FederationStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 2, "FederationStreamRow", /*exact=*/true);
  return FederationStreamRow{row[0].get<std::string>(), row[1]};
}

ParsedStreamRow FederationStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

Token FederationStream::stub_current_token(
    const std::string& instance_name) noexcept {
  (void)instance_name;
  return 0;
}

StreamUpdateResult FederationStream::stub_update_function(
    const std::string& instance_name,
    Token from_token,
    Token upto_token,
    std::int64_t limit) {
  (void)instance_name;
  (void)from_token;
  (void)limit;
  return StreamUpdateResult{{}, upto_token, false};
}

// ============================================================================
// AccountDataStream и TagAccountDataStream
// ============================================================================

AccountDataStream::AccountDataStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [this](const std::string& inst,
                 Token from_tok,
                 Token to_tok,
                 std::int64_t limit) {
            return fetch_updates(inst, from_tok, to_tok, limit);
          },
          (runtime.store && runtime.store->account_data)
              ? &runtime.store->account_data->get_account_data_id_generator()
              : nullptr),
      store_(runtime.store) {
  init_last_token();
}

StreamUpdateResult AccountDataStream::fetch_updates(
    const std::string& instance_name,
    Token from_token,
    Token to_token,
    std::int64_t limit) {
  if (!store_ || !store_->account_data) {
    return StreamUpdateResult{{}, to_token, false};
  }

  bool limited = false;
  const auto global_results =
      store_->account_data->get_updated_global_account_data(
          from_token, to_token, limit);

  if (static_cast<std::int64_t>(global_results.size()) >= limit &&
      !global_results.empty()) {
    to_token = global_results.back().stream_id;
    limited = true;
  }

  const auto room_results = store_->account_data->get_updated_room_account_data(
      from_token, to_token, limit);

  if (static_cast<std::int64_t>(room_results.size()) >= limit &&
      !room_results.empty()) {
    to_token = room_results.back().stream_id;
    limited = true;
  }

  pcp::storage::main::AllUpdatedTagsResult tags_res;
  tags_res.upto_token = to_token;
  if (store_->tags) {
    tags_res = store_->tags->get_all_updated_tags(
        instance_name, from_token, to_token, limit);
    if (tags_res.limited) {
      to_token = tags_res.upto_token;
      limited = true;
    }
  }

  std::vector<StreamUpdate> room_rows;
  room_rows.reserve(room_results.size());
  for (const auto& r : room_results) {
    if (r.stream_id <= to_token) {
      AccountDataStreamRow row{r.user_id, r.room_id, r.account_data_type};
      room_rows.emplace_back(r.stream_id, row.to_wire_row());
    }
  }

  std::vector<StreamUpdate> global_rows;
  global_rows.reserve(global_results.size());
  for (const auto& r : global_results) {
    if (r.stream_id <= to_token) {
      AccountDataStreamRow row{r.user_id, std::nullopt, r.account_data_type};
      global_rows.emplace_back(r.stream_id, row.to_wire_row());
    }
  }

  std::vector<StreamUpdate> tag_rows;
  tag_rows.reserve(tags_res.updates.size());
  for (const auto& r : tags_res.updates) {
    if (r.stream_id <= to_token) {
      AccountDataStreamRow row{
          r.user_id, r.room_id, std::string(pcp::api::AccountDataTypes::TAG)};
      tag_rows.emplace_back(r.stream_id, row.to_wire_row());
    }
  }

  auto merged = merge_sorted_updates_by_token(
      {std::move(room_rows), std::move(global_rows), std::move(tag_rows)});
  return StreamUpdateResult{std::move(merged), to_token, limited};
}

AccountDataStreamRow AccountDataStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 3, "AccountDataStreamRow", /*exact=*/true);
  return AccountDataStreamRow{
      row[0].get<std::string>(),
      opt_string_from_json(row[1]),
      row[2].get<std::string>(),
  };
}

ParsedStreamRow AccountDataStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

TagAccountDataStream::TagAccountDataStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [store = runtime.store](const std::string& inst,
                                  Token from_tok,
                                  Token to_tok,
                                  std::int64_t limit) -> StreamUpdateResult {
            if (!store || !store->tags) {
              return StreamUpdateResult{{}, to_tok, false};
            }
            const auto res = store->tags->get_all_updated_tags(
                inst, from_tok, to_tok, limit);
            std::vector<StreamUpdate> updates;
            updates.reserve(res.updates.size());
            for (const auto& r : res.updates) {
              TagAccountDataStreamRow row{r.user_id, r.room_id};
              updates.emplace_back(r.stream_id, row.to_wire_row());
            }
            return StreamUpdateResult{
                std::move(updates), res.upto_token, res.limited};
          },
          (runtime.store && runtime.store->account_data)
              ? &runtime.store->account_data->get_account_data_id_generator()
              : nullptr) {
  init_last_token();
}

TagAccountDataStreamRow TagAccountDataStream::parse_typed_row(
    const StreamRow& row) {
  ensure_array_size(row, 2, "TagAccountDataStreamRow", /*exact=*/true);
  return TagAccountDataStreamRow{
      row[0].get<std::string>(),
      row[1].get<std::string>(),
  };
}

ParsedStreamRow TagAccountDataStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// ThreadSubscriptionsStream, ProfileUpdatesStream, StickyEventsStream
// ============================================================================

ThreadSubscriptionsStream::ThreadSubscriptionsStream(
    const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [this](const std::string& inst,
                 Token from_tok,
                 Token to_tok,
                 std::int64_t limit) {
            return fetch_updates(inst, from_tok, to_tok, limit);
          },
          (runtime.store && runtime.store->msc.thread_subscriptions)
              ? &runtime.store->msc.thread_subscriptions
                     ->get_thread_subscriptions_stream_id_generator()
              : nullptr),
      store_(runtime.store) {
  init_last_token();
}

StreamUpdateResult ThreadSubscriptionsStream::fetch_updates(
    const std::string& instance_name,
    Token from_token,
    Token to_token,
    std::int64_t limit) {
  (void)instance_name;
  if (!store_ || !store_->msc.thread_subscriptions) {
    return StreamUpdateResult{{}, to_token, false};
  }
  const auto updates =
      store_->msc.thread_subscriptions->get_updated_thread_subscriptions(
          from_token, to_token, limit);
  if (updates.empty()) {
    return StreamUpdateResult{{}, to_token, false};
  }
  std::vector<StreamUpdate> rows;
  rows.reserve(updates.size());
  for (const auto& u : updates) {
    ThreadSubscriptionsStreamRow row{
        u.user_id, u.room_id, u.thread_root_event_id};
    rows.emplace_back(u.stream_id, row.to_wire_row());
  }
  const Token last = rows.back().first;
  const bool limited = static_cast<std::int64_t>(updates.size()) == limit;
  return StreamUpdateResult{std::move(rows), last, limited};
}

ThreadSubscriptionsStreamRow ThreadSubscriptionsStream::parse_typed_row(
    const StreamRow& row) {
  ensure_array_size(row, 3, "ThreadSubscriptionsStreamRow", /*exact=*/true);
  return ThreadSubscriptionsStreamRow{
      row[0].get<std::string>(),
      row[1].get<std::string>(),
      row[2].get<std::string>(),
  };
}

ParsedStreamRow ThreadSubscriptionsStream::parse_row(
    const StreamRow& row) const {
  return parse_typed_row(row);
}

ProfileUpdatesStream::ProfileUpdatesStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [this](const std::string& inst,
                 Token from_tok,
                 Token to_tok,
                 std::int64_t limit) {
            return fetch_updates(inst, from_tok, to_tok, limit);
          },
          (runtime.store && runtime.store->profile)
              ? &runtime.store->profile->get_profile_updates_stream_id_generator()
              : nullptr),
      store_(runtime.store) {
  init_last_token();
}

StreamUpdateResult ProfileUpdatesStream::fetch_updates(
    const std::string& instance_name,
    Token from_token,
    Token to_token,
    std::int64_t limit) {
  (void)instance_name;
  if (!store_ || !store_->profile) {
    return StreamUpdateResult{{}, to_token, false};
  }
  const auto updates = store_->profile->get_updated_profile_updates(
      from_token, to_token, limit);
  if (updates.empty()) {
    return StreamUpdateResult{{}, to_token, false};
  }
  std::vector<StreamUpdate> rows;
  rows.reserve(updates.size());
  for (const auto& u : updates) {
    pcp::Json fields_val = nullptr;
    if (u.affected_fields.has_value()) {
      pcp::Json arr = pcp::Json::array();
      for (const auto& f : *u.affected_fields) {
        arr.push_back(f);
      }
      fields_val = std::move(arr);
    }
    rows.emplace_back(u.stream_id,
                      pcp::Json::array({u.user_id, u.action, fields_val}));
  }
  const Token last = rows.back().first;
  const bool limited = static_cast<std::int64_t>(updates.size()) == limit;
  return StreamUpdateResult{std::move(rows), last, limited};
}

ProfileUpdatesStreamRow ProfileUpdatesStream::parse_typed_row(
    const StreamRow& row) {
  ensure_array_size(row, 3, "ProfileUpdatesStreamRow", /*exact=*/true);
  ProfileUpdatesStreamRow out;
  out.user_id = pcp::types::UserID::from_string(row[0].get<std::string>());
  const std::string action_str = row[1].get<std::string>();
  const auto parsed_action =
      pcp::api::profile_update_action_from_string(action_str);
  if (!parsed_action.has_value()) {
    throw ReplicationProtocolError(
        "Unknown ProfileUpdateAction: '" + action_str + "'");
  }
  out.action = *parsed_action;
  if (!row[2].is_null()) {
    if (!row[2].is_array()) {
      throw ReplicationProtocolError(
          "ProfileUpdatesStreamRow: affected_fields must be array or null");
    }
    std::set<std::string> fields;
    for (const auto& elem : row[2]) {
      fields.insert(elem.get<std::string>());
    }
    out.affected_fields = std::move(fields);
  }
  return out;
}

ParsedStreamRow ProfileUpdatesStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

StickyEventsStream::StickyEventsStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [this](const std::string& inst,
                 Token from_tok,
                 Token to_tok,
                 std::int64_t limit) {
            return fetch_updates(inst, from_tok, to_tok, limit);
          },
          (runtime.store && runtime.store->msc.sticky_events)
              ? &runtime.store->msc.sticky_events
                     ->get_sticky_events_stream_id_generator()
              : nullptr),
      store_(runtime.store) {
  init_last_token();
}

StreamUpdateResult StickyEventsStream::fetch_updates(
    const std::string& instance_name,
    Token from_token,
    Token to_token,
    std::int64_t limit) {
  (void)instance_name;
  if (!store_ || !store_->msc.sticky_events) {
    return StreamUpdateResult{{}, to_token, false};
  }
  const auto updates = store_->msc.sticky_events->get_updated_sticky_events(
      from_token, to_token, limit);
  if (updates.empty()) {
    return StreamUpdateResult{{}, to_token, false};
  }
  std::vector<StreamUpdate> rows;
  rows.reserve(updates.size());
  for (const auto& u : updates) {
    StickyEventsStreamRow row{u.room_id, u.event_id};
    rows.emplace_back(u.stream_id, row.to_wire_row());
  }
  const Token last = rows.back().first;
  const bool limited = static_cast<std::int64_t>(updates.size()) == limit;
  return StreamUpdateResult{std::move(rows), last, limited};
}

StickyEventsStreamRow StickyEventsStream::parse_typed_row(
    const StreamRow& row) {
  ensure_array_size(row, 2, "StickyEventsStreamRow", /*exact=*/true);
  return StickyEventsStreamRow{
      row[0].get<std::string>(),
      row[1].get<std::string>(),
  };
}

ParsedStreamRow StickyEventsStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// UnPartialStatedRoomStream, UnPartialStatedEventStream, QuarantinedMediaStream,
// PublicRoomsStream
// ============================================================================

UnPartialStatedRoomStream::UnPartialStatedRoomStream(
    const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [store = runtime.store](const std::string& inst,
                                  Token last_id,
                                  Token cur_id,
                                  std::int64_t limit) -> StreamUpdateResult {
            if (!store || !store->room) {
              return StreamUpdateResult{{}, cur_id, false};
            }
            const auto res =
                store->room->get_un_partial_stated_rooms_from_stream(
                    inst, last_id, cur_id, limit);
            std::vector<StreamUpdate> updates;
            updates.reserve(res.updates.size());
            for (const auto& u : res.updates) {
              UnPartialStatedRoomStreamRow row{u.room_id};
              updates.emplace_back(u.stream_id, row.to_wire_row());
            }
            return StreamUpdateResult{
                std::move(updates), res.upto_token, res.limited};
          },
          (runtime.store && runtime.store->room)
              ? &runtime.store->room->get_un_partial_stated_rooms_id_generator()
              : nullptr) {
  init_last_token();
}

UnPartialStatedRoomStreamRow UnPartialStatedRoomStream::parse_typed_row(
    const StreamRow& row) {
  ensure_array_size(row, 1, "UnPartialStatedRoomStreamRow", /*exact=*/true);
  return UnPartialStatedRoomStreamRow{row[0].get<std::string>()};
}

ParsedStreamRow UnPartialStatedRoomStream::parse_row(
    const StreamRow& row) const {
  return parse_typed_row(row);
}

UnPartialStatedEventStream::UnPartialStatedEventStream(
    const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [store = runtime.store](const std::string& inst,
                                  Token last_id,
                                  Token cur_id,
                                  std::int64_t limit) -> StreamUpdateResult {
            if (!store || !store->events_worker) {
              return StreamUpdateResult{{}, cur_id, false};
            }
            const auto res =
                store->events_worker->get_un_partial_stated_events_from_stream(
                    inst, last_id, cur_id, limit);
            std::vector<StreamUpdate> updates;
            updates.reserve(res.updates.size());
            for (const auto& u : res.updates) {
              UnPartialStatedEventStreamRow row{
                  u.event_id, u.rejection_status_changed};
              updates.emplace_back(u.stream_id, row.to_wire_row());
            }
            return StreamUpdateResult{
                std::move(updates), res.upto_token, res.limited};
          },
          (runtime.store && runtime.store->events_worker)
              ? &runtime.store->events_worker
                     ->un_partial_stated_events_stream_id_gen()
              : nullptr) {
  init_last_token();
}

UnPartialStatedEventStreamRow UnPartialStatedEventStream::parse_typed_row(
    const StreamRow& row) {
  ensure_array_size(row, 2, "UnPartialStatedEventStreamRow", /*exact=*/true);
  return UnPartialStatedEventStreamRow{
      row[0].get<std::string>(),
      bool_from_json(row[1]),
  };
}

ParsedStreamRow UnPartialStatedEventStream::parse_row(
    const StreamRow& row) const {
  return parse_typed_row(row);
}

QuarantinedMediaStream::QuarantinedMediaStream(const StreamRuntime& runtime)
    : StreamFromIdGen(
          runtime.instance_name(),
          [this](const std::string& inst,
                 Token from_tok,
                 Token to_tok,
                 std::int64_t limit) {
            return fetch_updates(inst, from_tok, to_tok, limit);
          },
          (runtime.store && runtime.store->room)
              ? &runtime.store->room->get_quarantined_media_stream_id_generator()
              : nullptr),
      store_(runtime.store) {
  init_last_token();
}

StreamUpdateResult QuarantinedMediaStream::fetch_updates(
    const std::string& instance_name,
    Token from_token,
    Token to_token,
    std::int64_t limit) {
  (void)instance_name;
  if (!store_ || !store_->room) {
    return StreamUpdateResult{{}, to_token, false};
  }
  const auto updates = store_->room->get_quarantined_media_changes(
      from_token, to_token, limit);
  if (updates.empty()) {
    return StreamUpdateResult{{}, to_token, false};
  }
  std::vector<StreamUpdate> rows;
  rows.reserve(updates.size());
  for (const auto& u : updates) {
    QuarantinedMediaStreamRow row{u.origin, u.media_id, u.quarantined};
    rows.emplace_back(u.stream_id, row.to_wire_row());
  }
  const Token last = rows.back().first;
  const bool limited = static_cast<std::int64_t>(updates.size()) == limit;
  return StreamUpdateResult{std::move(rows), last, limited};
}

QuarantinedMediaStreamRow QuarantinedMediaStream::parse_typed_row(
    const StreamRow& row) {
  ensure_array_size(row, 3, "QuarantinedMediaStreamRow", /*exact=*/true);
  return QuarantinedMediaStreamRow{
      opt_string_from_json(row[0]),
      row[1].get<std::string>(),
      bool_from_json(row[2]),
  };
}

ParsedStreamRow QuarantinedMediaStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

PublicRoomsStream::PublicRoomsStream(const StreamRuntime& runtime)
    : Stream(runtime.instance_name(), runtime.public_rooms_updates_fn),
      current_token_fn_(runtime.public_rooms_token_fn) {
  init_last_token();
}

Token PublicRoomsStream::current_token(const std::string& instance_name) const {
  return current_token_fn_ ? current_token_fn_(instance_name) : 0;
}

Token PublicRoomsStream::minimal_local_current_token() const {
  return current_token(local_instance_name_);
}

PublicRoomsStreamRow PublicRoomsStream::parse_typed_row(const StreamRow& row) {
  ensure_array_size(row, 2, "PublicRoomsStreamRow", /*exact=*/false);
  PublicRoomsStreamRow out;
  out.room_id = row[0].get<std::string>();
  out.visibility = row[1].get<std::string>();
  if (row.size() > 2) {
    out.appservice_id = opt_string_from_json(row[2]);
  }
  if (row.size() > 3) {
    out.network_id = opt_string_from_json(row[3]);
  }
  return out;
}

ParsedStreamRow PublicRoomsStream::parse_row(const StreamRow& row) const {
  return parse_typed_row(row);
}

// ============================================================================
// Реестр STREAMS_MAP (synapse/replication/tcp/streams/__init__.py)
// ============================================================================

namespace {

template <typename StreamT>
std::pair<std::string, StreamDescriptor> make_descriptor() {
  std::string key(StreamT::NAME);
  StreamDescriptor desc{
      key,
      [](const StreamRuntime& rt) -> std::shared_ptr<Stream> {
        return std::make_shared<StreamT>(rt);
      },
      [](const StreamRow& row) -> ParsedStreamRow {
        return StreamT::parse_typed_row(row);
      },
  };
  return {std::move(key), std::move(desc)};
}

}  // namespace

const std::map<std::string, StreamDescriptor>& streams_map() {
  static const std::map<std::string, StreamDescriptor> kStreams = []() {
    std::map<std::string, StreamDescriptor> m;
    m.emplace(make_descriptor<EventsStream>());
    m.emplace(make_descriptor<BackfillStream>());
    m.emplace(make_descriptor<PresenceStream>());
    m.emplace(make_descriptor<PresenceFederationStream>());
    m.emplace(make_descriptor<TypingStream>());
    m.emplace(make_descriptor<ReceiptsStream>());
    m.emplace(make_descriptor<PushRulesStream>());
    m.emplace(make_descriptor<PushersStream>());
    m.emplace(make_descriptor<CachesStream>());
    m.emplace(make_descriptor<DeviceListsStream>());
    m.emplace(make_descriptor<ToDeviceStream>());
    m.emplace(make_descriptor<FederationStream>());
    m.emplace(make_descriptor<AccountDataStream>());
    m.emplace(make_descriptor<ProfileUpdatesStream>());
    m.emplace(make_descriptor<StickyEventsStream>());
    m.emplace(make_descriptor<ThreadSubscriptionsStream>());
    m.emplace(make_descriptor<UnPartialStatedRoomStream>());
    m.emplace(make_descriptor<UnPartialStatedEventStream>());
    m.emplace(make_descriptor<QuarantinedMediaStream>());
    return m;
  }();
  return kStreams;
}

std::map<std::string, std::shared_ptr<Stream>> create_all_streams(
    const StreamRuntime& runtime) {
  std::map<std::string, std::shared_ptr<Stream>> out;
  for (const auto& [name, desc] : streams_map()) {
    out.emplace(name, desc.factory(runtime));
  }
  return out;
}

ParsedStreamRow parse_stream_row_by_name(std::string_view stream_name,
                                         const StreamRow& row) {
  const auto& smap = streams_map();
  if (const auto it = smap.find(std::string(stream_name)); it != smap.end()) {
    return it->second.parse_row(row);
  }
  if (stream_name == TagAccountDataStream::NAME) {
    return TagAccountDataStream::parse_typed_row(row);
  }
  if (stream_name == PublicRoomsStream::NAME) {
    return PublicRoomsStream::parse_typed_row(row);
  }
  streams_logger()->error("Unknown replication stream name: " +
                          std::string(stream_name));
  throw ReplicationProtocolError("Unknown replication stream: '" +
                                 std::string(stream_name) + "'");
}

void update_federation_out_pos_in_store(pcp::storage::main::DataStore& store,
                                        const std::string& typ,
                                        Token stream_id) {
  if (store.stream) {
    store.stream->update_federation_out_pos(typ, stream_id);
  }
}

}  // namespace pcp::replication::tcp
