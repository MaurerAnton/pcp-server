// Реализация SlidingSyncHandler, SlidingSyncConnectionStore,
// required_state_changes и мостов к StateStore / StateDeltasStore /
// StateStorageController.
// Перевод synapse/handlers/sliding_sync/__init__.py и
// synapse/handlers/sliding_sync/store.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/sliding_sync.hpp"

#include "pcp/api/auth_blocking.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/sliding_sync.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/visibility.hpp"

#include <algorithm>
#include <cassert>
#include <mutex>
#include <stdexcept>

namespace pcp::handlers {

namespace {

using pcp::api::AuthBlockingRequester;
using pcp::api::Codes;
using pcp::api::Direction;
using pcp::api::EventTypes;
using pcp::api::HttpStatus;
using pcp::api::Membership;
using pcp::api::StickyEvent;
using pcp::api::SynapseError;
using pcp::events::BundledAggregationsMap;
using pcp::events::BundledAggregationsStoreInterface;
using pcp::events::EventClientSerializer;
using pcp::events::EventFormat;
using pcp::events::EventPtr;
using pcp::events::EventSerializerAuthInterface;
using pcp::events::EventSerializerStoreInterface;
using pcp::events::SerializeEventConfig;
using pcp::events::SerializeEventFilter;
using pcp::events::ThreadAggregation;
using pcp::logging::SynapseTags;
using pcp::storage::MemberSummary;
using pcp::storage::controllers::StorageControllers;
using pcp::storage::main::DataStore;
using pcp::storage::main::extract_heroes_from_room_summary;
using pcp::storage::main::is_room_unknown;
using pcp::storage::main::RoomStringOrUnknown;
using pcp::types::HaveSentRoomFlag;
using pcp::types::JsonDict;
using pcp::types::MutablePerConnectionState;
using pcp::types::PerConnectionState;
using pcp::types::PersistedEventPosition;
using pcp::types::Requester;
using pcp::types::RoomLazyMembershipChanges;
using pcp::types::RoomStreamToken;
using pcp::types::RoomSyncConfig;
using pcp::types::SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES;
using pcp::types::SlidingSyncConfig;
using pcp::types::SlidingSyncResult;
using pcp::types::SlidingSyncStreamToken;
using pcp::types::StateFilter;
using pcp::types::StateKey;
using pcp::types::StateMap;
using pcp::types::StateValues;
using pcp::types::StreamKeyType;
using pcp::types::StreamToken;

[[nodiscard]] const std::shared_ptr<pcp::logging::Logger>& sync_logger() {
  static const auto logger =
      pcp::logging::get_logger("synapse.handlers.sliding_sync");
  return logger;
}

// ============================================================================
// Внутренние адаптеры к VisibilityStorage, EventClientSerializer и Relations
// ============================================================================

class SlidingSyncVisibilityStorage final : public pcp::VisibilityStorage {
 public:
  SlidingSyncVisibilityStorage(std::shared_ptr<DataStore> store,
                               std::shared_ptr<StorageControllers> controllers,
                               pcp::util::Clock* clock)
      : store_(std::move(store)),
        controllers_(std::move(controllers)),
        clock_(clock) {}

  [[nodiscard]] const pcp::util::Clock& clock() const override {
    if (clock_ != nullptr) {
      return *clock_;
    }
    return store_->clock();
  }

  [[nodiscard]] bool msc4354_enabled() const noexcept override {
    return (store_ && store_->config_ptr() != nullptr)
               ? store_->config().experimental.msc4354_enabled
               : false;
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

  [[nodiscard]] std::unordered_map<std::string, EventPtr> get_events(
      const std::vector<std::string>& event_ids,
      bool get_prev_content = false) const override {
    if (controllers_ && controllers_->main) {
      const auto raw = controllers_->main->get_events_ext(
          event_ids, /*allow_rejected=*/false, get_prev_content);
      std::unordered_map<std::string, EventPtr> out;
      out.reserve(raw.size());
      for (const auto& [eid, ev] : raw) {
        out.emplace(eid, ev);
      }
      return out;
    }
    if (store_ && store_->events_worker) {
      return store_->events_worker->get_events(
          event_ids, pcp::events::EventRedactBehaviour::redact,
          get_prev_content);
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, StateMap<EventPtr>>
  get_state_for_events(
      const std::vector<std::string>& event_ids,
      const StateFilter& state_filter) const override {
    if (controllers_ && controllers_->state) {
      return controllers_->state->get_state_for_events(event_ids, state_filter);
    }
    return {};
  }

  [[nodiscard]] std::unordered_map<std::string, StateMap<std::string>>
  get_state_ids_for_events(
      const std::vector<std::string>& event_ids,
      const StateFilter& state_filter) const override {
    if (controllers_ && controllers_->state) {
      return controllers_->state->get_state_ids_for_events(event_ids,
                                                           state_filter);
    }
    return {};
  }

  [[nodiscard]] std::optional<pcp::ServerAclEvaluator>
  get_server_acl_for_room(std::string_view room_id) const override {
    if (controllers_ && controllers_->state) {
      const auto acl_event = controllers_->state->get_current_state_event(
          std::string(room_id), std::string(EventTypes::ServerACL), "");
      if (acl_event) {
        return pcp::server_acl_evaluator_from_event(*acl_event);
      }
    }
    return std::nullopt;
  }

 private:
  std::shared_ptr<DataStore> store_;
  std::shared_ptr<StorageControllers> controllers_;
  pcp::util::Clock* clock_ = nullptr;
};

class DataStoreEventSerializerStore final
    : public EventSerializerStoreInterface {
 public:
  explicit DataStoreEventSerializerStore(std::shared_ptr<DataStore> store)
      : store_(std::move(store)) {}

  pcp::events::RedactionMap get_events(
      const std::vector<std::string>& event_ids) override {
    if (store_ && store_->events_worker) {
      return store_->events_worker->get_events(event_ids);
    }
    return {};
  }

 private:
  std::shared_ptr<DataStore> store_;
};

class DataStoreEventSerializerAuth final : public EventSerializerAuthInterface {
 public:
  explicit DataStoreEventSerializerAuth(std::shared_ptr<DataStore> store)
      : store_(std::move(store)) {}

  [[nodiscard]] bool is_server_admin(
      const Requester& requester) const override {
    if (store_ && store_->registration) {
      return store_->registration->is_server_admin(requester.user_id);
    }
    return false;
  }

 private:
  std::shared_ptr<DataStore> store_;
};

// Полноценная реализация BundledAggregationsStoreInterface поверх DataStore
// (используется, если внешний RelationsHandler / колбэк не передан).
class DataStoreBundledAggregationsStore final
    : public BundledAggregationsStoreInterface {
 public:
  explicit DataStoreBundledAggregationsStore(std::shared_ptr<DataStore> store)
      : store_(std::move(store)) {}

  std::unordered_set<std::string> ignored_users(
      const std::string& user_id) override {
    if (store_ && store_->account_data) {
      const auto ignored = store_->account_data->ignored_users(user_id);
      return std::unordered_set<std::string>(ignored.begin(), ignored.end());
    }
    return {};
  }

  std::unordered_map<std::string, ThreadAggregation> get_threads_for_events(
      const std::unordered_map<std::string, EventPtr>& events_by_id,
      const std::unordered_map<std::string, std::string>& relations_by_id,
      const std::string& user_id,
      const std::unordered_set<std::string>& ignored_user_set) override {
    (void)relations_by_id;
    std::unordered_map<std::string, ThreadAggregation> out;
    if (!store_ || !store_->relations || events_by_id.empty()) {
      return out;
    }

    std::vector<std::string> event_ids;
    event_ids.reserve(events_by_id.size());
    for (const auto& [eid, _] : events_by_id) {
      event_ids.push_back(eid);
    }

    const auto summaries = store_->relations->get_thread_summaries(event_ids);
    std::vector<std::string> active_thread_ids;
    for (const auto& [eid, summary_opt] : summaries) {
      if (summary_opt.has_value() && summary_opt->count > 0 &&
          summary_opt->latest_event) {
        active_thread_ids.push_back(eid);
      }
    }
    if (active_thread_ids.empty()) {
      return out;
    }

    const auto participated_map =
        store_->relations->get_threads_participated(active_thread_ids, user_id);

    std::map<std::pair<std::string, std::string>, std::int64_t> ignored_counts;
    if (!ignored_user_set.empty()) {
      const std::set<std::string> ignored_ordered(ignored_user_set.begin(),
                                                  ignored_user_set.end());
      ignored_counts = store_->relations->get_threaded_messages_per_user(
          active_thread_ids, ignored_ordered);
    }

    for (const auto& thread_id : active_thread_ids) {
      const auto& summary = *summaries.at(thread_id);
      std::int64_t count = summary.count;
      if (!ignored_counts.empty()) {
        for (const auto& [pair_key, sender_count] : ignored_counts) {
          if (pair_key.first == thread_id) {
            count -= sender_count;
          }
        }
      }
      if (count <= 0) {
        continue;
      }

      bool participated = false;
      if (const auto it = participated_map.find(thread_id);
          it != participated_map.end()) {
        participated = it->second;
      }

      out.emplace(thread_id,
                  ThreadAggregation(summary.latest_event, count, participated));
    }

    return out;
  }

  std::unordered_map<std::string, std::vector<EventPtr>>
  get_references_for_events(
      const std::vector<std::string>& event_ids,
      const std::unordered_set<std::string>& ignored_user_set) override {
    std::unordered_map<std::string, std::vector<EventPtr>> out;
    if (!store_ || !store_->relations || !store_->events_worker ||
        event_ids.empty()) {
      return out;
    }

    const auto raw_refs =
        store_->relations->get_references_for_events(event_ids);
    std::vector<std::string> ref_event_ids;
    for (const auto& [_, related_list] : raw_refs) {
      for (const auto& rel : related_list) {
        if (!ignored_user_set.contains(rel.sender)) {
          ref_event_ids.push_back(rel.event_id);
        }
      }
    }
    if (ref_event_ids.empty()) {
      return out;
    }

    const auto loaded_events = store_->events_worker->get_events(ref_event_ids);
    for (const auto& [parent_id, related_list] : raw_refs) {
      std::vector<EventPtr> parent_refs;
      for (const auto& rel : related_list) {
        if (ignored_user_set.contains(rel.sender)) {
          continue;
        }
        if (const auto ev_it = loaded_events.find(rel.event_id);
            ev_it != loaded_events.end() && ev_it->second) {
          parent_refs.push_back(ev_it->second);
        }
      }
      if (!parent_refs.empty()) {
        out.emplace(parent_id, std::move(parent_refs));
      }
    }
    return out;
  }

  std::unordered_map<std::string, EventPtr> get_applicable_edits(
      const std::vector<std::string>& event_ids) override {
    if (!store_ || !store_->relations || event_ids.empty()) {
      return {};
    }
    return store_->relations->get_applicable_edits(event_ids);
  }

 private:
  std::shared_ptr<DataStore> store_;
};

// Конвертирует pcp::FilteredEvent (visibility.hpp) -> pcp::events::FilteredEvent.
[[nodiscard]] std::vector<pcp::events::FilteredEvent>
to_events_filtered_list(const std::vector<pcp::FilteredEvent>& in) {
  std::vector<pcp::events::FilteredEvent> out;
  out.reserve(in.size());
  for (const auto& item : in) {
    out.emplace_back(item.event, item.membership);
  }
  return out;
}

// Хелпер преобразования RoomStringOrUnknown -> sliding_sync_detail::RoomStringLookupResult.
[[nodiscard]] sliding_sync_detail::RoomStringLookupResult
convert_room_string_or_unknown(const RoomStringOrUnknown& value) {
  if (is_room_unknown(value)) {
    return sliding_sync_detail::RoomStringLookupResult{
        .unknown = true,
        .value = std::nullopt,
    };
  }
  return sliding_sync_detail::RoomStringLookupResult{
      .unknown = false,
      .value = std::get<std::optional<std::string>>(value),
  };
}

// Хелперы множеств строк для лаконичной и точной записи required_state_changes.
[[nodiscard]] std::set<std::string> set_difference(
    const std::set<std::string>& a, const std::set<std::string>& b) {
  std::set<std::string> out;
  for (const auto& x : a) {
    if (!b.contains(x)) {
      out.insert(x);
    }
  }
  return out;
}

[[nodiscard]] std::set<std::string> set_intersection(
    const std::set<std::string>& a, const std::set<std::string>& b) {
  std::set<std::string> out;
  for (const auto& x : a) {
    if (b.contains(x)) {
      out.insert(x);
    }
  }
  return out;
}

[[nodiscard]] std::set<std::string> set_union(
    const std::set<std::string>& a, const std::set<std::string>& b) {
  std::set<std::string> out = a;
  out.insert(b.begin(), b.end());
  return out;
}

[[nodiscard]] bool is_default_bump_event_type(std::string_view event_type) {
  for (const auto t : SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES) {
    if (t == event_type) {
      return true;
    }
  }
  return false;
}

}  // namespace

// ============================================================================
// Мосты к StateStore / StateDeltasStore / StateStorageController
// (единственная единица трансляции с controllers.hpp / main/state.hpp)
// ============================================================================

namespace sliding_sync_detail {

std::unordered_map<std::string, RoomStringLookupResult>
state_bulk_get_room_type(DataStore& store,
                         const std::set<std::string>& room_ids) {
  std::unordered_map<std::string, RoomStringLookupResult> out;
  if (!store.state || room_ids.empty()) {
    return out;
  }
  const auto raw = store.state->bulk_get_room_type(room_ids);
  out.reserve(raw.size());
  for (const auto& [rid, val] : raw) {
    out.emplace(rid, convert_room_string_or_unknown(val));
  }
  return out;
}

std::unordered_map<std::string, RoomStringLookupResult>
state_bulk_get_room_encryption(DataStore& store,
                               const std::set<std::string>& room_ids) {
  std::unordered_map<std::string, RoomStringLookupResult> out;
  if (!store.state || room_ids.empty()) {
    return out;
  }
  const auto raw = store.state->bulk_get_room_encryption(room_ids);
  out.reserve(raw.size());
  for (const auto& [rid, val] : raw) {
    out.emplace(rid, convert_room_string_or_unknown(val));
  }
  return out;
}

RoomStringLookupResult state_get_room_type(DataStore& store,
                                           const std::string& room_id) {
  if (!store.state) {
    return RoomStringLookupResult{.unknown = true, .value = std::nullopt};
  }
  return convert_room_string_or_unknown(store.state->get_room_type(room_id));
}

StateMap<std::string> state_get_partial_filtered_current_state_ids(
    DataStore& store,
    const std::string& room_id,
    const StateFilter& state_filter) {
  if (!store.state) {
    return {};
  }
  return store.state
      ->get_partial_filtered_current_state_ids(room_id, state_filter)
      .to_state_map();
}

StateMap<EventPtr> state_controller_get_state_at(
    StorageControllers& controllers,
    const std::string& room_id,
    const StreamToken& stream_position,
    const std::optional<StateFilter>& state_filter,
    bool await_full_state) {
  if (!controllers.state) {
    return {};
  }
  return controllers.state->get_state_at(
      room_id, stream_position, state_filter, await_full_state);
}

std::vector<StateDeltaSummary> state_get_current_state_deltas_for_room(
    DataStore& store,
    const std::string& room_id,
    const std::optional<RoomStreamToken>& from_token,
    const std::optional<RoomStreamToken>& to_token) {
  std::vector<StateDeltaSummary> out;
  if (!store.state_deltas) {
    return out;
  }
  const auto raw = store.state_deltas->get_current_state_deltas_for_room(
      room_id, from_token, to_token);
  out.reserve(raw.size());
  for (const auto& d : raw) {
    out.push_back(StateDeltaSummary{
        .stream_id = d.stream_id,
        .room_id = d.room_id,
        .event_type = d.event_type,
        .state_key = d.state_key,
        .event_id = d.event_id,
        .prev_event_id = d.prev_event_id,
    });
  }
  return out;
}

}  // namespace sliding_sync_detail

// ============================================================================
// Глобальная метрика Prometheus (синглтон Мейерса)
// ============================================================================

pcp::metrics::Histogram& sliding_sync_processing_time_histogram() {
  static pcp::metrics::Histogram histogram(
      "synapse_sliding_sync_processing_time",
      "Time taken to generate a sliding sync response, ignoring wait times.",
      pcp::metrics::LabelNames{"initial",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return histogram;
}

// ============================================================================
// SlidingSyncConnectionPosition и SlidingSyncConnectionStore (store.py)
// ============================================================================

SlidingSyncConnectionPosition SlidingSyncConnectionPosition::from_sync_config(
    const SlidingSyncConfig& sync_config,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  return SlidingSyncConnectionPosition{
      .user_id = sync_config.user.to_string(),
      .device_id = sync_config.requester.device_id.value_or(""),
      .conn_id = sync_config.conn_id.value_or(""),
      .connection_position =
          from_token.has_value() ? from_token->connection_position : 0,
  };
}

SlidingSyncConnectionStore::SlidingSyncConnectionStore(
    pcp::util::Clock* clock, std::shared_ptr<DataStore> store)
    : clock_(clock), store_(std::move(store)) {
  if (clock_ == nullptr && store_) {
    clock_ = &store_->clock();
  }
}

PerConnectionState
SlidingSyncConnectionStore::get_and_clear_connection_positions(
    const SlidingSyncConfig& sync_config,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  if (!from_token.has_value() || from_token->connection_position == 0) {
    PerConnectionState empty_state;
    empty_state.last_used_ts = std::nullopt;
    return empty_state;
  }

  const std::string conn_id = sync_config.conn_id.value_or("");
  assert(sync_config.requester.device_id.has_value());
  const std::string device_id = sync_config.requester.device_id.value_or("");

  if (!store_ || !store_->sliding_sync) {
    PerConnectionState empty_state;
    empty_state.last_used_ts = std::nullopt;
    return empty_state;
  }

  return store_->sliding_sync->get_and_clear_connection_positions(
      sync_config.user.to_string(),
      device_id,
      conn_id,
      from_token->connection_position);
}

std::int64_t SlidingSyncConnectionStore::record_new_state(
    const SlidingSyncConfig& sync_config,
    const std::optional<SlidingSyncStreamToken>& from_token,
    const MutablePerConnectionState& new_connection_state) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncConnectionStore.record_new_state");

  const bool has_updates =
      clock_ != nullptr ? new_connection_state.has_updates(*clock_)
                        : new_connection_state.has_updates(0);
  if (!has_updates) {
    return from_token.has_value() ? from_token->connection_position : 0;
  }

  std::optional<std::int64_t> previous_connection_position;
  if (from_token.has_value() && from_token->connection_position != 0) {
    previous_connection_position = from_token->connection_position;
  }

  const std::string conn_id = sync_config.conn_id.value_or("");
  assert(sync_config.requester.device_id.has_value());
  const std::string device_id = sync_config.requester.device_id.value_or("");

  if (!store_ || !store_->sliding_sync) {
    return previous_connection_position.value_or(0);
  }

  return store_->sliding_sync->persist_per_connection_state(
      sync_config.user.to_string(),
      device_id,
      conn_id,
      previous_connection_position,
      new_connection_state);
}

// ============================================================================
// required_state_changes (перевод _required_state_changes из __init__.py)
// ============================================================================

RequiredStateChangesReturn required_state_changes(
    const std::string& user_id,
    const std::map<std::string, std::set<std::string>>& prev_required_state_map,
    const std::map<std::string, std::set<std::string>>&
        request_required_state_map,
    const std::set<std::string>& previously_returned_lazy_user_ids,
    const std::set<std::string>& request_lazy_load_user_ids,
    const StateMap<std::string>& state_deltas) {
  const std::string kWildcard(StateValues::WILDCARD);
  const std::string kLazy(StateValues::LAZY);
  const std::string kMe(StateValues::ME);
  const std::string kMember(EventTypes::Member);

  // 1. Определяем лениво загруженных участников, чьё членство изменилось, но
  // мы не отправляем это изменение в данном ответе — их нужно инвалидировать.
  std::set<std::string> lazy_members_invalidated;
  for (const auto& [state_key_pair, _] : state_deltas) {
    const auto& [event_type, state_key] = state_key_pair;
    if (event_type != kMember) {
      continue;
    }
    if (request_lazy_load_user_ids.contains(state_key)) {
      continue;
    }
    if (!previously_returned_lazy_user_ids.contains(state_key)) {
      continue;
    }
    lazy_members_invalidated.insert(state_key);
  }

  // Быстрый путь: конфигурация required_state не изменилась — проверяем только
  // новых лениво загружаемых участников.
  if (prev_required_state_map == request_required_state_map) {
    const auto newly_returned_lazy_members = set_difference(
        request_lazy_load_user_ids, previously_returned_lazy_user_ids);
    StateFilter added_state_filter = StateFilter::none();
    if (!newly_returned_lazy_members.empty()) {
      std::vector<StateFilter::TypeStateKeyPair> added_types;
      added_types.reserve(newly_returned_lazy_members.size());
      for (const auto& new_user_id : newly_returned_lazy_members) {
        added_types.emplace_back(kMember, new_user_id);
      }
      added_state_filter = StateFilter::from_types(added_types);
    }
    return RequiredStateChangesReturn{
        .changed_required_state_map = std::nullopt,
        .added_state_filter = std::move(added_state_filter),
        .extra_users_to_add_to_lazy_cache = {},
        .lazy_members_invalidated = std::move(lazy_members_invalidated),
    };
  }

  static const std::set<std::string> kEmptySet;
  const auto& prev_wildcard = prev_required_state_map.contains(kWildcard)
                                  ? prev_required_state_map.at(kWildcard)
                                  : kEmptySet;
  const auto& request_wildcard = request_required_state_map.contains(kWildcard)
                                     ? request_required_state_map.at(kWildcard)
                                     : kEmptySet;

  // Если ранее уже запрашивалось всё ("*", "*"), просто сужаем сохранённый конфиг.
  if (prev_wildcard.contains(kWildcard)) {
    return RequiredStateChangesReturn{
        .changed_required_state_map = request_required_state_map,
        .added_state_filter = StateFilter::none(),
        .extra_users_to_add_to_lazy_cache = {},
        .lazy_members_invalidated = std::move(lazy_members_invalidated),
    };
  }

  // Добавлен wildcard типа события — дозагружаем всё состояние.
  if (!set_difference(request_wildcard, prev_wildcard).empty()) {
    return RequiredStateChangesReturn{
        .changed_required_state_map = request_required_state_map,
        .added_state_filter = StateFilter::all(),
        .extra_users_to_add_to_lazy_cache = {},
        .lazy_members_invalidated = std::move(lazy_members_invalidated),
    };
  }

  // Wildcard типа события только удалён — дозагрузка не нужна.
  if (!set_difference(prev_wildcard, request_wildcard).empty()) {
    return RequiredStateChangesReturn{
        .changed_required_state_map = request_required_state_map,
        .added_state_filter = StateFilter::none(),
        .extra_users_to_add_to_lazy_cache = {},
        .lazy_members_invalidated = std::move(lazy_members_invalidated),
    };
  }

  std::map<std::string, std::set<std::string>> changes;
  std::vector<StateFilter::TypeStateKeyPair> added;

  std::map<std::string, std::set<std::string>> changed_types_to_state_keys;
  for (const auto& [state_key_pair, _] : state_deltas) {
    changed_types_to_state_keys[state_key_pair.first].insert(
        state_key_pair.second);
  }

  std::set<std::string> all_event_types;
  for (const auto& [et, _] : prev_required_state_map) {
    all_event_types.insert(et);
  }
  for (const auto& [et, _] : request_required_state_map) {
    all_event_types.insert(et);
  }

  // 2. Вычисляем добавления в required_state по каждому типу событий.
  for (const auto& event_type : all_event_types) {
    const auto& old_state_keys = prev_required_state_map.contains(event_type)
                                     ? prev_required_state_map.at(event_type)
                                     : kEmptySet;
    const auto& req_state_keys =
        request_required_state_map.contains(event_type)
            ? request_required_state_map.at(event_type)
            : kEmptySet;
    const auto& changed_state_keys =
        changed_types_to_state_keys.contains(event_type)
            ? changed_types_to_state_keys.at(event_type)
            : kEmptySet;

    if (old_state_keys == req_state_keys) {
      continue;
    }

    const auto added_state_keys = set_difference(req_state_keys, old_state_keys);
    if (added_state_keys.empty()) {
      continue;
    }

    // Особый случай добавления $LAZY для m.room.member.
    if (event_type == kMember) {
      const bool old_lazy = old_state_keys.contains(kLazy);
      const bool req_lazy = req_state_keys.contains(kLazy);
      if (!old_lazy && req_lazy) {
        changes[event_type] = req_state_keys;
        continue;
      }
    }

    const auto removed_from_request =
        set_difference(old_state_keys, req_state_keys);
    const auto invalidated_state_keys =
        set_intersection(removed_from_request, changed_state_keys);

    // Сохраняем старые ключи (кроме "*" и "$LAZY"), которые не были инвалидированы.
    std::set<std::string> inheritable_previous_state_keys;
    for (const auto& sk : old_state_keys) {
      if (sk == kWildcard || sk == kLazy ||
          invalidated_state_keys.contains(sk)) {
        continue;
      }
      inheritable_previous_state_keys.insert(sk);
    }

    std::set<std::string> merged_keys =
        set_union(req_state_keys, inheritable_previous_state_keys);

    // Ограничиваем число запоминаемых state_key лимитом MAX_NUMBER_PREVIOUS_STATE_KEYS_TO_REMEMBER.
    if (merged_keys.size() > MAX_NUMBER_PREVIOUS_STATE_KEYS_TO_REMEMBER) {
      merged_keys = req_state_keys;
      if (req_state_keys.size() < MAX_NUMBER_PREVIOUS_STATE_KEYS_TO_REMEMBER) {
        const std::size_t remaining_slots =
            MAX_NUMBER_PREVIOUS_STATE_KEYS_TO_REMEMBER - req_state_keys.size();
        std::size_t taken = 0;
        for (const auto& prev_sk : inheritable_previous_state_keys) {
          if (taken >= remaining_slots) {
            break;
          }
          merged_keys.insert(prev_sk);
          ++taken;
        }
      }
    }
    changes[event_type] = std::move(merged_keys);

    if (old_state_keys.contains(kWildcard)) {
      continue;
    }

    if (req_state_keys.contains(kWildcard)) {
      added.emplace_back(event_type, std::nullopt);
    } else {
      for (const auto& state_key : added_state_keys) {
        if (state_key == kMe) {
          added.emplace_back(event_type, user_id);
        } else if (state_key == kLazy) {
          // Ленивые участники дозагружаются отдельно ниже.
          continue;
        } else if (event_type == kMember) {
          if (!previously_returned_lazy_user_ids.contains(state_key)) {
            added.emplace_back(event_type, state_key);
          }
        } else {
          added.emplace_back(event_type, state_key);
        }
      }
    }
  }

  // Дозагружаем ленивых участников, которых ещё не отправляли ни лениво, ни явно.
  std::set<std::string> previously_required_state_members;
  if (const auto it = prev_required_state_map.find(kMember);
      it != prev_required_state_map.end()) {
    previously_required_state_members = it->second;
  }
  if (previously_required_state_members.contains(kMe)) {
    previously_required_state_members.insert(user_id);
  }

  for (const auto& required_user_id : request_lazy_load_user_ids) {
    if (!previously_returned_lazy_user_ids.contains(required_user_id) &&
        !previously_required_state_members.contains(required_user_id)) {
      added.emplace_back(kMember, required_user_id);
    }
  }

  StateFilter added_state_filter = StateFilter::from_types(added);

  // 3. Обрабатываем удаления / инвалидацию ключей, изменившихся в дельтах состояния.
  for (auto& [event_type, changed_state_keys] : changed_types_to_state_keys) {
    const auto& old_state_keys = prev_required_state_map.contains(event_type)
                                     ? prev_required_state_map.at(event_type)
                                     : kEmptySet;
    const auto& req_state_keys =
        request_required_state_map.contains(event_type)
            ? request_required_state_map.at(event_type)
            : kEmptySet;

    if (old_state_keys == req_state_keys) {
      continue;
    }

    if (changed_state_keys.contains(user_id)) {
      changed_state_keys.insert(kMe);
    }

    const auto invalidated_state_keys = set_intersection(
        set_difference(old_state_keys, req_state_keys), changed_state_keys);

    // Расширение набора уже обработано на шаге 2.
    if (!set_difference(req_state_keys, old_state_keys).empty()) {
      continue;
    }

    const bool old_wildcard = old_state_keys.contains(kWildcard);
    const bool req_wildcard = req_state_keys.contains(kWildcard);
    if (old_wildcard != req_wildcard) {
      changes[event_type] = req_state_keys;
      continue;
    }

    if (event_type == kMember) {
      const bool old_lazy = old_state_keys.contains(kLazy);
      const bool req_lazy = req_state_keys.contains(kLazy);
      const bool has_lazy = old_lazy || req_lazy;

      if (old_lazy != req_lazy) {
        changes[event_type] = req_state_keys;
        continue;
      }
      if (has_lazy && !invalidated_state_keys.empty()) {
        changes[event_type] = req_state_keys;
        continue;
      }
    }

    if (!invalidated_state_keys.empty()) {
      changes[event_type] =
          set_difference(old_state_keys, invalidated_state_keys);
    }
  }

  // 4. Переносим ранее явно запрошенных участников в кэш ленивых участников при
  // включении $LAZY, если их членство не изменилось в state_deltas.
  std::set<std::string> users_to_add_to_lazy_cache;
  const bool has_member_changes =
      changes.contains(kMember) && !changes.at(kMember).empty();
  const bool request_has_lazy_members =
      request_required_state_map.contains(kMember) &&
      request_required_state_map.at(kMember).contains(kLazy);

  if (has_member_changes && request_has_lazy_members) {
    if (const auto prev_member_it = prev_required_state_map.find(kMember);
        prev_member_it != prev_required_state_map.end()) {
      for (std::string state_key : prev_member_it->second) {
        if (state_key == kWildcard || state_key == kLazy) {
          continue;
        }
        if (state_key == kMe) {
          state_key = user_id;
        }
        if (!state_deltas.contains(StateKey{kMember, state_key})) {
          users_to_add_to_lazy_cache.insert(std::move(state_key));
        }
      }
    }
  }

  std::optional<std::map<std::string, std::set<std::string>>>
      new_required_state_map;
  if (!changes.empty()) {
    auto updated = prev_required_state_map;
    for (auto& [event_type, state_keys] : changes) {
      if (!state_keys.empty()) {
        updated.insert_or_assign(event_type, std::move(state_keys));
      } else {
        updated.erase(event_type);
      }
    }
    new_required_state_map = std::move(updated);
  }

  return RequiredStateChangesReturn{
      .changed_required_state_map = std::move(new_required_state_map),
      .added_state_filter = std::move(added_state_filter),
      .extra_users_to_add_to_lazy_cache = std::move(users_to_add_to_lazy_cache),
      .lazy_members_invalidated = std::move(lazy_members_invalidated),
  };
}

// ============================================================================
// SlidingSyncHandler — конструктор, деструктор и высокоуровневый API
// ============================================================================

SlidingSyncHandler::SlidingSyncHandler(SlidingSyncHandlerDependencies deps)
    : server_name_(std::move(deps.server_name)),
      clock_(deps.clock),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      auth_blocking_(std::move(deps.auth_blocking)),
      notifier_(std::move(deps.notifier)),
      event_sources_(std::move(deps.event_sources)),
      visibility_storage_(std::move(deps.visibility_storage)),
      event_serializer_(std::move(deps.event_serializer)),
      bundled_aggregations_provider_(
          std::move(deps.bundled_aggregations_provider)),
      rooms_to_exclude_globally_(std::move(deps.rooms_to_exclude_globally)),
      is_mine_id_(std::move(deps.is_mine_id)),
      relations_handler_(deps.relations_handler),
      hs_(deps.hs) {
  if (deps.config != nullptr) {
    if (server_name_.empty()) {
      server_name_ = deps.config->server.server_name;
    }
    if (rooms_to_exclude_globally_.empty()) {
      rooms_to_exclude_globally_ =
          deps.config->server.rooms_to_exclude_from_sync;
    }
    msc4354_enabled_ = deps.config->experimental.msc4354_enabled;
  }
  if (server_name_.empty() && store_) {
    server_name_ = store_->server_name();
  }
  if (clock_ == nullptr && store_) {
    clock_ = &store_->clock();
  }
  if (!is_mine_id_) {
    const std::string local_server = server_name_;
    is_mine_id_ = [local_server](std::string_view entity_id) {
      if (local_server.empty()) {
        return false;
      }
      const auto pos = entity_id.find(':');
      if (pos == std::string_view::npos) {
        return false;
      }
      return entity_id.substr(pos + 1) == local_server;
    };
  }

  if (!visibility_storage_) {
    visibility_storage_ = std::make_shared<SlidingSyncVisibilityStorage>(
        store_, storage_controllers_, clock_);
  }
  if (!event_serializer_) {
    owned_serializer_store_ =
        std::make_unique<DataStoreEventSerializerStore>(store_);
    owned_serializer_auth_ =
        std::make_unique<DataStoreEventSerializerAuth>(store_);
    event_serializer_ = std::make_shared<EventClientSerializer>(
        owned_serializer_store_.get(),
        owned_serializer_auth_.get(),
        msc4354_enabled_,
        clock_);
  }
  if (store_) {
    bundled_aggregations_store_ =
        std::make_unique<DataStoreBundledAggregationsStore>(store_);
  }

  connection_store_ =
      std::make_unique<SlidingSyncConnectionStore>(clock_, store_);

  SlidingSyncExtensionHandlerDependencies ext_deps;
  ext_deps.store = store_;
  ext_deps.event_sources = event_sources_;
  ext_deps.storage_controllers = storage_controllers_;
  ext_deps.clock = clock_;
  ext_deps.config = deps.config;
  ext_deps.device_list_changes_provider =
      std::move(deps.device_list_changes_provider);
  ext_deps.push_rules_provider = std::move(deps.push_rules_provider);
  ext_deps.device_handler = deps.device_handler;
  ext_deps.push_rules_handler = deps.push_rules_handler;
  ext_deps.hs = hs_;
  extensions_ =
      std::make_unique<SlidingSyncExtensionHandler>(std::move(ext_deps));

  SlidingSyncRoomListsDependencies lists_deps;
  lists_deps.store = store_;
  lists_deps.storage_controllers = storage_controllers_;
  lists_deps.clock = clock_;
  lists_deps.config = deps.config;
  lists_deps.rooms_to_exclude_globally = rooms_to_exclude_globally_;
  lists_deps.is_mine_id = is_mine_id_;
  lists_deps.enable_sticky_events = msc4354_enabled_;
  lists_deps.hs = hs_;
  room_lists_ = std::make_unique<SlidingSyncRoomLists>(std::move(lists_deps));
}

SlidingSyncHandler::~SlidingSyncHandler() = default;

void SlidingSyncHandler::set_bundled_aggregations_provider(
    SlidingSyncHandlerDependencies::BundledAggregationsProvider provider) {
  bundled_aggregations_provider_ = std::move(provider);
}

PerConnectionState SlidingSyncHandler::check_connection_positions(
    const SlidingSyncConfig& sync_config,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  return connection_store_->get_and_clear_connection_positions(sync_config,
                                                               from_token);
}

// ============================================================================
// wait_for_sync_for_user и current_sync_for_user
// ============================================================================

std::pair<SlidingSyncResult, bool> SlidingSyncHandler::wait_for_sync_for_user(
    const Requester& requester,
    const SlidingSyncConfig& sync_config,
    const std::optional<SlidingSyncStreamToken>& from_token_in,
    std::int64_t timeout_ms,
    pcp::util::CancellationToken cancel_token) {
  bool did_wait = false;

  // Проверяем блокировку пользователя по MAU или hs_disabled.
  if (auth_blocking_ != nullptr) {
    auth_blocking_->check_auth_blocking(
        std::nullopt,
        std::nullopt,
        std::nullopt,
        AuthBlockingRequester{
            .authenticated_entity = requester.authenticated_entity,
            .app_service_id = requester.app_service_id,
        });
  }

  std::optional<SlidingSyncStreamToken> from_token = from_token_in;

  if (from_token.has_value()) {
    // Ограничиваем токен «из будущего» максимальными фактически сохранёнными позициями.
    if (event_sources_ != nullptr) {
      from_token = SlidingSyncStreamToken(
          event_sources_->bound_future_token(from_token->stream_token),
          from_token->connection_position);
    }

    // Ждём, пока текущий воркер догонит переданный поток from_token.
    const std::int64_t before_wait_ts =
        clock_ != nullptr ? clock_->time_msec() : 0;
    if (notifier_ != nullptr &&
        !notifier_->wait_for_stream_token(from_token->stream_token)) {
      sync_logger()->warning(
          "Timed out waiting for worker to catch up. Returning empty response");
      return {SlidingSyncResult::empty(*from_token), did_wait};
    }

    const std::int64_t after_wait_ts =
        clock_ != nullptr ? clock_->time_msec() : before_wait_ts;
    if (after_wait_ts - before_wait_ts > 1'000) {
      timeout_ms -= (after_wait_ts - before_wait_ts);
      timeout_ms = std::max<std::int64_t>(timeout_ms, 0);
    }
  }

  // Всегда сначала вычисляем немедленный ответ, так как конфигурация запроса
  // могла измениться (новые подписки, диапазоны и т.д.).
  const StreamToken now_token = event_sources_ != nullptr
                                    ? event_sources_->get_current_token()
                                    : StreamToken::START();
  SlidingSyncResult result =
      current_sync_for_user(sync_config, now_token, from_token);

  if (static_cast<bool>(result) || timeout_ms <= 0 || !from_token.has_value() ||
      notifier_ == nullptr) {
    return {std::move(result), did_wait};
  }

  // Ждём новых событий от now_token, но при пробуждении строим ответ от реального from_token.
  auto current_sync_callback =
      [this, &sync_config, &from_token](
          const StreamToken& /*before_token*/,
          const StreamToken& after_token) -> SlidingSyncResult {
    return current_sync_for_user(sync_config, after_token, from_token);
  };

  result = notifier_->wait_for_events(sync_config.user.to_string(),
                                      timeout_ms,
                                      current_sync_callback,
                                      /*room_ids=*/std::nullopt,
                                      /*from_token=*/now_token,
                                      std::move(cancel_token));
  did_wait = true;

  return {std::move(result), did_wait};
}

SlidingSyncResult SlidingSyncHandler::current_sync_for_user(
    const SlidingSyncConfig& sync_config,
    const StreamToken& to_token,
    const std::optional<SlidingSyncStreamToken>& from_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncHandler.current_sync_for_user");

  const double start_time_s = clock_ != nullptr ? clock_->time() : 0.0;
  const std::string user_id = sync_config.user.to_string();

  // Пользователи сервисов приложений не могут вызывать Sliding Sync напрямую.
  if (store_ && store_->appservice &&
      store_->appservice->get_app_service_by_user_id(user_id).has_value()) {
    throw SynapseError(
        HttpStatus::NOT_IMPLEMENTED,
        "Application services cannot use sliding sync directly",
        Codes::UNRECOGNIZED);
  }

  const PerConnectionState previous_connection_state =
      check_connection_positions(sync_config, from_token);

  const bool has_lists =
      sync_config.lists.has_value() && !sync_config.lists->empty();
  const bool has_room_subscriptions =
      sync_config.room_subscriptions.has_value() &&
      !sync_config.room_subscriptions->empty();

  const std::optional<StreamToken> from_stream_token =
      from_token.has_value()
          ? std::optional<StreamToken>(from_token->stream_token)
          : std::nullopt;

  const SlidingSyncInterestedRooms interested_rooms =
      room_lists_->compute_interested_rooms(
          sync_config, previous_connection_state, to_token, from_stream_token);

  const auto& lists = interested_rooms.lists;
  const auto& relevant_room_map = interested_rooms.relevant_room_map;
  const auto& room_membership_for_user_map =
      interested_rooms.room_membership_for_user_map;
  const auto& relevant_rooms_to_send_map =
      interested_rooms.relevant_rooms_to_send_map;

  std::map<std::string, SlidingSyncResult::RoomResult> rooms;
  MutablePerConnectionState new_connection_state =
      previous_connection_state.get_mutable();

  // Параллельно формируем данные по каждой комнате с обновлениями.
  if (!relevant_rooms_to_send_map.empty()) {
    auto rooms_span =
        pcp::logging::start_active_span("sliding_sync.generate_room_entries");

    std::vector<std::string> rooms_to_process;
    rooms_to_process.reserve(relevant_rooms_to_send_map.size());
    for (const auto& [rid, _] : relevant_rooms_to_send_map) {
      rooms_to_process.push_back(rid);
    }

    std::mutex rooms_mutex;
    std::mutex conn_state_mutex;

    auto handle_room = [&](const std::string& room_id) {
      auto room_span = pcp::logging::start_active_span("handle_room");
      pcp::logging::tag_args({{"room_id", room_id}});

      auto room_sync_result = get_room_sync_data_impl(
          sync_config,
          previous_connection_state,
          new_connection_state,
          &conn_state_mutex,
          room_id,
          relevant_rooms_to_send_map.at(room_id),
          room_membership_for_user_map.at(room_id),
          from_token,
          to_token,
          interested_rooms.newly_joined_rooms.contains(room_id),
          interested_rooms.newly_left_rooms.contains(room_id),
          interested_rooms.dm_room_ids.contains(room_id),
          interested_rooms.un_partial_stated_rooms.contains(room_id));

      std::lock_guard<std::mutex> lock(rooms_mutex);
      rooms.insert_or_assign(room_id, std::move(room_sync_result));
    };

    pcp::util::concurrently_execute(handle_room, rooms_to_process, 20);
  }

  // Передаём в расширения все room_id из relevant_room_map (не только те, у
  // которых были обычные события комнаты).
  std::set<std::string> actual_room_ids;
  for (const auto& [rid, _] : relevant_room_map) {
    actual_room_ids.insert(rid);
  }

  SlidingSyncResult::Extensions extensions_res =
      extensions_->get_extensions_response(sync_config,
                                           previous_connection_state,
                                           new_connection_state,
                                           lists,
                                           actual_room_ids,
                                           rooms,
                                           to_token,
                                           from_token);

  std::int64_t connection_position = 0;
  if (has_lists || has_room_subscriptions) {
    if (from_token.has_value()) {
      // Комнаты из all_rooms, не попавшие в текущие диапазоны/подписки.
      std::vector<std::string> missing_rooms;
      for (const auto& rid : interested_rooms.all_rooms) {
        if (!relevant_room_map.contains(rid)) {
          missing_rooms.push_back(rid);
        }
      }

      if (!missing_rooms.empty() && store_) {
        std::vector<std::string> unsent_room_ids;
        if (sliding_sync_detail::stream_have_finished_sliding_sync_background_jobs(
                *store_)) {
          const auto updated = sliding_sync_detail::
              stream_get_rooms_that_have_updates_since_sliding_sync_table(
                  *store_, missing_rooms, from_token->stream_token.room_key);
          unsent_room_ids.assign(updated.begin(), updated.end());
        } else {
          const auto missing_event_map =
              sliding_sync_detail::stream_get_room_events_stream_for_rooms(
                  *store_,
                  missing_rooms,
                  to_token.room_key,
                  from_token->stream_token.room_key,
                  Direction::BACKWARDS,
                  /*limit=*/1);
          unsent_room_ids.reserve(missing_event_map.size());
          for (const auto& [rid, _] : missing_event_map) {
            unsent_room_ids.push_back(rid);
          }
        }

        new_connection_state.rooms.record_unsent_rooms(
            unsent_room_ids, from_token->stream_token.room_key);
      }
    }

    std::set<std::string> sent_room_ids;
    for (const auto& [rid, _] : relevant_rooms_to_send_map) {
      sent_room_ids.insert(rid);
    }
    new_connection_state.rooms.record_sent_rooms(sent_room_ids);

    connection_position = connection_store_->record_new_state(
        sync_config, from_token, new_connection_state);
  } else if (from_token.has_value()) {
    connection_position = from_token->connection_position;
  } else {
    connection_position = 0;
  }

  SlidingSyncResult sliding_sync_result{
      .next_pos = SlidingSyncStreamToken(to_token, connection_position),
      .lists = lists,
      .rooms = std::move(rooms),
      .extensions = std::move(extensions_res),
  };

  pcp::logging::set_tag(std::string(SynapseTags::RESULT_PREFIX) + "result",
                        static_cast<bool>(sliding_sync_result));
  pcp::logging::set_tag(
      std::string(SynapseTags::FUNC_ARG_PREFIX) + "sync_config.user", user_id);

  const double end_time_s = clock_ != nullptr ? clock_->time() : start_time_s;
  // Сохраняем точное условие upstream Synapse (`initial=from_token is not None`).
  sliding_sync_processing_time_histogram()
      .labels(pcp::metrics::LabelMap{
          {"initial", from_token.has_value() ? "true" : "false"},
          {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
      })
      .observe(std::max(0.0, end_time_s - start_time_s));

  return sliding_sync_result;
}

// ============================================================================
// Чтение состояния комнаты и дельт с учётом членства пользователя
// ============================================================================

StateMap<std::string> SlidingSyncHandler::get_current_state_ids_at(
    const std::string& room_id,
    const RoomsForUserType& room_membership_for_user_at_to_token,
    const StateFilter& state_filter,
    const StreamToken& to_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncHandler.get_current_state_ids_at");

  if (!storage_controllers_ || !storage_controllers_->state) {
    return {};
  }

  const std::string& membership =
      room_for_user_membership(room_membership_for_user_at_to_token);
  if (membership == Membership::LEAVE || membership == Membership::BAN) {
    return storage_controllers_->state->get_state_ids_at(
        room_id,
        to_token.copy_and_replace(
            StreamKeyType::ROOM,
            room_for_user_event_pos(room_membership_for_user_at_to_token)
                .to_room_stream_token()),
        state_filter,
        /*await_full_state=*/false);
  }

  return storage_controllers_->state->get_current_state_ids(
      room_id, state_filter, /*await_full_state=*/false);
}

StateMap<EventPtr> SlidingSyncHandler::get_current_state_at(
    const std::string& room_id,
    const RoomsForUserType& room_membership_for_user_at_to_token,
    const StateFilter& state_filter,
    const StreamToken& to_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncHandler.get_current_state_at");

  const auto state_ids = get_current_state_ids_at(
      room_id, room_membership_for_user_at_to_token, state_filter, to_token);
  if (state_ids.empty() || !store_ || !store_->events_worker) {
    return {};
  }

  std::vector<std::string> event_ids;
  event_ids.reserve(state_ids.size());
  for (const auto& [_, eid] : state_ids) {
    event_ids.push_back(eid);
  }

  const auto events = store_->events_worker->get_events_as_list(event_ids);
  StateMap<EventPtr> state_map;
  for (const auto& event : events) {
    if (event && event->state_key().has_value()) {
      state_map.emplace(StateKey{event->type(), *event->state_key()}, event);
    }
  }
  return state_map;
}

std::vector<SlidingSyncStateDelta>
SlidingSyncHandler::get_current_state_deltas_for_room(
    const std::string& room_id,
    const RoomsForUserType& room_membership_for_user_at_to_token,
    const RoomStreamToken& from_token,
    const RoomStreamToken& to_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncHandler.get_current_state_deltas_for_room");

  const std::string& membership =
      room_for_user_membership(room_membership_for_user_at_to_token);

  RoomStreamToken to_bound;
  if (membership == Membership::LEAVE || membership == Membership::BAN) {
    to_bound = room_for_user_event_pos(room_membership_for_user_at_to_token)
                   .to_room_stream_token();
  } else if (membership == Membership::JOIN) {
    to_bound = to_token;
  } else if (membership == Membership::INVITE ||
             membership == Membership::KNOCK) {
    // Для invite/knock используется только stripped_state из события приглашения/запроса.
    return {};
  } else {
    throw std::logic_error("Unexpected membership '" + membership +
                           "' in get_current_state_deltas_for_room");
  }

  if (!store_) {
    return {};
  }
  return sliding_sync_detail::state_get_current_state_deltas_for_room(
      *store_, room_id, from_token, to_bound);
}

// ============================================================================
// Сборка данных отдельной комнаты (get_room_sync_data)
// ============================================================================

SlidingSyncResult::RoomResult SlidingSyncHandler::get_room_sync_data(
    const SlidingSyncConfig& sync_config,
    const PerConnectionState& previous_connection_state,
    MutablePerConnectionState& new_connection_state,
    const std::string& room_id,
    const RoomSyncConfig& room_sync_config,
    const RoomsForUserType& room_membership_for_user_at_to_token,
    const std::optional<SlidingSyncStreamToken>& from_token,
    const StreamToken& to_token,
    bool newly_joined,
    bool newly_left,
    bool is_dm,
    bool un_partial_stated) {
  return get_room_sync_data_impl(sync_config,
                                 previous_connection_state,
                                 new_connection_state,
                                 /*connection_state_mutex=*/nullptr,
                                 room_id,
                                 room_sync_config,
                                 room_membership_for_user_at_to_token,
                                 from_token,
                                 to_token,
                                 newly_joined,
                                 newly_left,
                                 is_dm,
                                 un_partial_stated);
}

SlidingSyncResult::RoomResult SlidingSyncHandler::get_room_sync_data_impl(
    const SlidingSyncConfig& sync_config,
    const PerConnectionState& previous_connection_state,
    MutablePerConnectionState& new_connection_state,
    std::mutex* connection_state_mutex,
    const std::string& room_id,
    const RoomSyncConfig& room_sync_config,
    const RoomsForUserType& room_membership_for_user_at_to_token,
    const std::optional<SlidingSyncStreamToken>& from_token,
    const StreamToken& to_token,
    bool newly_joined,
    bool newly_left,
    bool is_dm,
    bool un_partial_stated) {
  auto span =
      pcp::logging::start_active_span("SlidingSyncHandler.get_room_sync_data");

  const auto& user = sync_config.user;
  const std::string user_id = user.to_string();
  const std::string& membership =
      room_for_user_membership(room_membership_for_user_at_to_token);
  const auto membership_event_id =
      room_for_user_event_id(room_membership_for_user_at_to_token);

  pcp::logging::set_tag(
      std::string(SynapseTags::FUNC_ARG_PREFIX) + "membership", membership);
  pcp::logging::set_tag(
      std::string(SynapseTags::FUNC_ARG_PREFIX) + "timeline_limit",
      room_sync_config.timeline_limit);

  // Обработка state-reset: event_id отсутствует при непустом membership (LEAVE).
  bool state_reset_out_of_room = false;
  if (!membership_event_id.has_value() && !membership.empty()) {
    assert(membership == Membership::LEAVE);
    state_reset_out_of_room = true;
  }

  std::optional<RoomSyncConfig> prev_room_sync_config;
  if (const auto it = previous_connection_state.room_configs.find(room_id);
      it != previous_connection_state.room_configs.end()) {
    prev_room_sync_config = it->second;
  }

  std::optional<RoomStreamToken> from_bound;
  bool initial = true;
  bool ignore_timeline_bound = false;

  if (from_token.has_value() && !newly_joined && !state_reset_out_of_room) {
    const auto room_status =
        previous_connection_state.rooms.have_sent_room(room_id);
    switch (room_status.status) {
      case HaveSentRoomFlag::LIVE:
        from_bound = from_token->stream_token.room_key;
        initial = false;
        break;
      case HaveSentRoomFlag::PREVIOUSLY:
        assert(room_status.last_token.has_value());
        from_bound = *room_status.last_token;
        initial = false;
        break;
      case HaveSentRoomFlag::NEVER:
        from_bound = std::nullopt;
        initial = true;
        break;
    }

    pcp::logging::log_kv(pcp::Json{
        {"sliding_sync.room_status",
         std::string(
             pcp::types::have_sent_room_flag_to_string(room_status.status))},
    });

    // При увеличении timeline_limit игнорируем нижнюю границу, чтобы клиент
    // получил расширенный исторический кусок таймлайна (unstable_expanded_timeline).
    if (prev_room_sync_config.has_value() &&
        prev_room_sync_config->timeline_limit <
            room_sync_config.timeline_limit) {
      ignore_timeline_bound = true;
    }
  }

  pcp::logging::log_kv(pcp::Json{
      {"sliding_sync.from_bound",
       from_bound.has_value() ? pcp::Json(from_bound->debug_string())
                              : pcp::Json(nullptr)},
      {"sliding_sync.initial", initial},
      {"sliding_sync.ignore_timeline_bound", ignore_timeline_bound},
  });

  // 1. Загрузка и фильтрация событий таймлайна.
  std::vector<pcp::events::FilteredEvent> timeline_events;
  std::optional<BundledAggregationsMap> bundled_aggregations;
  std::optional<bool> limited;
  std::optional<StreamToken> prev_batch_token;
  std::optional<std::int64_t> num_live;

  const bool is_invite_or_knock =
      (membership == Membership::INVITE || membership == Membership::KNOCK);

  if (room_sync_config.timeline_limit > 0 && !is_invite_or_knock && store_) {
    limited = false;
    prev_batch_token = to_token;

    RoomStreamToken to_bound = to_token.room_key;
    if (membership == Membership::LEAVE || membership == Membership::BAN) {
      to_bound = room_for_user_event_pos(room_membership_for_user_at_to_token)
                     .to_room_stream_token();
    }

    const std::optional<RoomStreamToken> timeline_from_bound =
        ignore_timeline_bound ? std::nullopt : from_bound;

    // Для исторического среза пагинируем по topological_ordering,
    // для инкрементальных обновлений — по stream_ordering.
    auto paginate_res =
        !timeline_from_bound.has_value()
            ? sliding_sync_detail::
                  stream_paginate_room_events_by_topological_ordering(
                      *store_,
                      room_id,
                      to_bound,
                      timeline_from_bound,
                      Direction::BACKWARDS,
                      room_sync_config.timeline_limit)
            : sliding_sync_detail::
                  stream_paginate_room_events_by_stream_ordering(
                      *store_,
                      room_id,
                      to_bound,
                      timeline_from_bound,
                      Direction::BACKWARDS,
                      room_sync_config.timeline_limit);

    limited = paginate_res.limited;
    std::reverse(paginate_res.events.begin(), paginate_res.events.end());

    const auto vis_filtered = pcp::filter_and_transform_events_for_client(
        *visibility_storage_,
        user_id,
        paginate_res.events,
        /*is_peeking=*/membership != Membership::JOIN,
        /*always_include_ids=*/{},
        /*filter_send_to_client=*/true);
    timeline_events = to_events_filtered_list(vis_filtered);

    // Подсчёт количества «живых» (live) событий, поступивших после from_token.
    std::int64_t live_count = 0;
    if (from_token.has_value()) {
      for (auto it = timeline_events.rbegin(); it != timeline_events.rend();
           ++it) {
        if (!it->event) {
          continue;
        }
        const auto stream_ord = it->event->internal_metadata().stream_ordering();
        const auto inst_name = it->event->internal_metadata().instance_name();
        assert(stream_ord.has_value());
        assert(inst_name.has_value());
        if (!stream_ord.has_value() || !inst_name.has_value()) {
          break;
        }
        const PersistedEventPosition pos(*inst_name, *stream_ord);
        if (pos.persisted_after(from_token->stream_token.room_key)) {
          ++live_count;
        } else {
          break;
        }
      }
    }
    num_live = live_count;

    // При limited == true клиент не имеет всей истории для вычисления агрегаций.
    if (*limited) {
      bundled_aggregations =
          compute_bundled_aggregations(timeline_events, user_id);
    }

    prev_batch_token = prev_batch_token->copy_and_replace(
        StreamKeyType::ROOM, paginate_res.next_token);
  }

  // 2. Загрузка sticky-событий комнаты (MSC4354 / MSC4480), так как их
  // отправители учитываются при ленивой загрузке участников ($LAZY).
  std::optional<std::vector<pcp::events::FilteredEvent>> sticky_events;
  if (room_sync_config.sticky_events) {
    sticky_events = get_sticky_events_for_room(sync_config,
                                               previous_connection_state,
                                               new_connection_state,
                                               connection_state_mutex,
                                               room_id,
                                               initial,
                                               from_token,
                                               to_token);
  }

  // 3. Извлечение stripped_state для invite / knock комнат.
  std::vector<JsonDict> stripped_state;
  if (is_invite_or_knock && store_ && store_->events_worker) {
    assert(membership_event_id.has_value());
    if (membership_event_id.has_value()) {
      const auto invite_or_knock_event =
          store_->events_worker->get_event(*membership_event_id);
      if (invite_or_knock_event) {
        const auto ev_membership = invite_or_knock_event->membership();
        if (ev_membership.has_value() && *ev_membership == Membership::INVITE) {
          if (const auto invite_state =
                  invite_or_knock_event->unsigned_data().invite_room_state();
              invite_state.has_value()) {
            stripped_state.insert(
                stripped_state.end(), invite_state->begin(), invite_state->end());
          }
        } else if (ev_membership.has_value() &&
                   *ev_membership == Membership::KNOCK) {
          if (const auto knock_state =
                  invite_or_knock_event->unsigned_data().knock_room_state();
              knock_state.has_value()) {
            stripped_state.insert(
                stripped_state.end(), knock_state->begin(), knock_state->end());
          }
        }
        stripped_state.push_back(
            pcp::events::strip_event(*invite_or_knock_event));
      }
    }
  }

  // 4. Чтение дельт текущего состояния в диапазоне (from_bound, to_token].
  StateMap<std::string> room_state_delta_id_map;
  bool membership_changed = un_partial_stated;
  bool name_changed = false;
  bool avatar_changed = false;

  if (!initial) {
    assert(from_bound.has_value());

    // Для отклонения удалённых приглашений (out-of-band leave) событие не
    // попадает в current_state_delta_stream — добавляем его явно по newly_left.
    if (newly_left && membership_event_id.has_value() && store_ &&
        store_->events_worker) {
      membership_changed = true;
      const auto leave_event =
          store_->events_worker->get_event(*membership_event_id);
      if (leave_event && leave_event->state_key().has_value()) {
        room_state_delta_id_map.insert_or_assign(
            StateKey{leave_event->type(), *leave_event->state_key()},
            *membership_event_id);
      }
    }

    const auto deltas = get_current_state_deltas_for_room(
        room_id, room_membership_for_user_at_to_token, *from_bound,
        to_token.room_key);

    for (const auto& delta : deltas) {
      if (delta.event_id.has_value()) {
        room_state_delta_id_map.insert_or_assign(
            StateKey{delta.event_type, delta.state_key}, *delta.event_id);
      }
      if (delta.event_type == EventTypes::Member) {
        membership_changed = true;
      } else if (delta.event_type == EventTypes::Name &&
                 delta.state_key.empty()) {
        name_changed = true;
      } else if (delta.event_type == EventTypes::RoomAvatar &&
                 delta.state_key.empty()) {
        avatar_changed = true;
      }
    }
  }

  // 5. Имя комнаты (m.room.name).
  std::optional<std::string> room_name;
  if (initial || name_changed) {
    const auto name_states = get_current_state_at(
        room_id,
        room_membership_for_user_at_to_token,
        StateFilter::from_types({{std::string(EventTypes::Name),
                                  std::string("")}}),
        to_token);
    if (const auto it =
            name_states.find(StateKey{std::string(EventTypes::Name), ""});
        it != name_states.end() && it->second &&
        it->second->content().is_object()) {
      const auto& content = it->second->content();
      if (const auto name_it = content.find("name");
          name_it != content.end() && name_it->is_string()) {
        room_name = name_it->get<std::string>();
      }
    }
  }

  // 6. Герои (heroes) и сводка участников (room summary).
  std::optional<std::map<std::string, MemberSummary>> room_membership_summary;
  std::vector<std::string> hero_user_ids;
  const bool has_non_empty_room_name =
      room_name.has_value() && !room_name->empty();

  if (!has_non_empty_room_name && (initial || membership_changed)) {
    if (membership != Membership::JOIN) {
      room_membership_summary.emplace();
    } else if (store_ && store_->roommember) {
      room_membership_summary = store_->roommember->get_room_summary(room_id);
    } else {
      room_membership_summary.emplace();
    }
    hero_user_ids =
        extract_heroes_from_room_summary(*room_membership_summary, user_id);
  }

  // 7. Счётчики joined_count / invited_count для комнат в статусе join.
  std::optional<std::int64_t> joined_count;
  std::optional<std::int64_t> invited_count;
  if ((initial || membership_changed) && membership == Membership::JOIN) {
    if (room_membership_summary.has_value()) {
      const auto join_it =
          room_membership_summary->find(std::string(Membership::JOIN));
      joined_count =
          join_it != room_membership_summary->end() ? join_it->second.count : 0;

      const auto invite_it =
          room_membership_summary->find(std::string(Membership::INVITE));
      invited_count = invite_it != room_membership_summary->end()
                          ? invite_it->second.count
                          : 0;
    } else if (store_ && store_->roommember) {
      const auto member_counts = store_->roommember->get_member_counts(room_id);
      const auto join_it = member_counts.find(std::string(Membership::JOIN));
      joined_count = join_it != member_counts.end() ? join_it->second : 0;
      const auto invite_it =
          member_counts.find(std::string(Membership::INVITE));
      invited_count = invite_it != member_counts.end() ? invite_it->second : 0;
    }
  }

  // 8. Построение StateFilter для required_state и сбор списков ленивых/явных участников.
  StateFilter required_state_filter = StateFilter::none();
  std::set<std::string> explicit_user_state;
  std::set<std::string> lazy_load_user_ids;
  bool lazy_load_room_members = false;

  if (!is_invite_or_knock) {
    const std::string kWildcard(StateValues::WILDCARD);
    const auto wild_it = room_sync_config.required_state_map.find(kWildcard);
    if (wild_it != room_sync_config.required_state_map.end() &&
        wild_it->second.contains(kWildcard)) {
      pcp::logging::set_tag(
          std::string(SynapseTags::FUNC_ARG_PREFIX) + "required_state_wildcard",
          true);
      required_state_filter = StateFilter::all();
    } else if (wild_it != room_sync_config.required_state_map.end()) {
      pcp::logging::set_tag(std::string(SynapseTags::FUNC_ARG_PREFIX) +
                                "required_state_wildcard_event_type",
                            true);
      required_state_filter = StateFilter::all();
    } else {
      std::vector<StateFilter::TypeStateKeyPair> required_state_types;
      std::int64_t num_wild_state_keys = 0;
      std::int64_t num_others = 0;

      for (const auto& [state_type, state_key_set] :
           room_sync_config.required_state_map) {
        for (const auto& state_key : state_key_set) {
          if (state_key == StateValues::WILDCARD) {
            ++num_wild_state_keys;
            required_state_types.emplace_back(state_type, std::nullopt);
          } else if (state_type == EventTypes::Member &&
                     state_key == StateValues::LAZY) {
            lazy_load_room_members = true;

            std::set<std::string> timeline_membership;
            for (const auto& timeline_event : timeline_events) {
              if (!timeline_event.event) {
                continue;
              }
              timeline_membership.insert(timeline_event.event->sender());
              if (timeline_event.event->type() == EventTypes::Member &&
                  timeline_event.event->state_key().has_value()) {
                timeline_membership.insert(*timeline_event.event->state_key());
              }
            }
            if (sticky_events.has_value()) {
              for (const auto& sticky_event : *sticky_events) {
                if (sticky_event.event) {
                  timeline_membership.insert(sticky_event.event->sender());
                }
              }
            }

            lazy_load_user_ids.insert(timeline_membership.begin(),
                                      timeline_membership.end());

            if ((limited.has_value() && *limited) || initial) {
              for (const auto& uid : timeline_membership) {
                required_state_types.emplace_back(
                    std::string(EventTypes::Member), uid);
              }
            } else {
              // Для неограниченного таймлайна отправляем все изменения членства.
              required_state_types.emplace_back(std::string(EventTypes::Member),
                                                std::nullopt);
              for (const auto& [delta_key, _] : room_state_delta_id_map) {
                if (delta_key.first == EventTypes::Member) {
                  lazy_load_user_ids.insert(delta_key.second);
                }
              }
            }
          } else {
            ++num_others;
            const std::string normalized_state_key =
                (state_key == StateValues::ME) ? user_id : state_key;
            if (state_type == EventTypes::Member) {
              explicit_user_state.insert(normalized_state_key);
            }
            required_state_types.emplace_back(state_type, normalized_state_key);
          }
        }
      }

      pcp::logging::set_tag(std::string(SynapseTags::FUNC_ARG_PREFIX) +
                                "required_state_wildcard_state_key_count",
                            num_wild_state_keys);
      pcp::logging::set_tag(
          std::string(SynapseTags::FUNC_ARG_PREFIX) + "required_state_lazy",
          lazy_load_room_members);
      pcp::logging::set_tag(std::string(SynapseTags::FUNC_ARG_PREFIX) +
                                "required_state_other_count",
                            num_others);

      required_state_filter = StateFilter::from_types(required_state_types);
    }
  }

  // Явно запрошенные участники отслеживаются отдельно от ленивых.
  for (const auto& explicit_uid : explicit_user_state) {
    lazy_load_user_ids.erase(explicit_uid);
  }

  // Объединяем required_state_filter с базовыми метаданными (heroes + avatar).
  std::vector<StateFilter::TypeStateKeyPair> hero_room_state;
  hero_room_state.reserve(hero_user_ids.size());
  for (const auto& hero_uid : hero_user_ids) {
    hero_room_state.emplace_back(std::string(EventTypes::Member), hero_uid);
  }
  std::vector<StateFilter::TypeStateKeyPair> meta_room_state = hero_room_state;
  if (initial || avatar_changed) {
    meta_room_state.emplace_back(std::string(EventTypes::RoomAvatar),
                                 std::string(""));
  }

  StateFilter state_filter = StateFilter::all();
  if (required_state_filter != StateFilter::all()) {
    std::vector<StateFilter::TypeStateKeyPair> combined = meta_room_state;
    const auto req_types = required_state_filter.to_types();
    combined.insert(combined.end(), req_types.begin(), req_types.end());
    const StateFilter merged = StateFilter::from_types(combined);
    state_filter =
        StateFilter(merged.types(), required_state_filter.include_others());
  }

  std::optional<std::map<std::string, std::set<std::string>>>
      changed_required_state_map;
  StateMap<EventPtr> room_state;
  StateMap<EventPtr> hero_membership_state;

  RoomLazyMembershipChanges lazy_membership_changes;
  if (lazy_load_room_members) {
    for (const auto& uid : lazy_load_user_ids) {
      lazy_membership_changes.returned_user_id_to_last_seen_ts_map.emplace(
          uid, std::nullopt);
    }
  }

  if (initial) {
    room_state = get_current_state_at(
        room_id, room_membership_for_user_at_to_token, state_filter, to_token);
    hero_membership_state = room_state;
  } else {
    assert(from_token.has_value());
    assert(from_bound.has_value());

    if (prev_room_sync_config.has_value()) {
      std::set<std::string> all_required_user_state =
          set_union(explicit_user_state, lazy_load_user_ids);
      for (const auto& [delta_key, _] : room_state_delta_id_map) {
        if (delta_key.first == EventTypes::Member) {
          all_required_user_state.insert(delta_key.second);
        }
      }

      std::map<std::string, std::int64_t> previously_returned_user_to_last_seen;
      if (!all_required_user_state.empty() && store_ && store_->sliding_sync) {
        previously_returned_user_to_last_seen =
            store_->sliding_sync->get_sliding_sync_connection_lazy_members(
                from_token->connection_position,
                room_id,
                all_required_user_state);

        for (const auto& [uid, ts] : previously_returned_user_to_last_seen) {
          if (lazy_load_user_ids.contains(uid)) {
            lazy_membership_changes.returned_user_id_to_last_seen_ts_map
                .insert_or_assign(uid, ts);
          }
        }
      }

      std::set<std::string> previously_returned_lazy_user_ids;
      for (const auto& [uid, _] : previously_returned_user_to_last_seen) {
        previously_returned_lazy_user_ids.insert(uid);
      }

      const RequiredStateChangesReturn changes_return = required_state_changes(
          user_id,
          prev_room_sync_config->required_state_map,
          room_sync_config.required_state_map,
          previously_returned_lazy_user_ids,
          lazy_load_user_ids,
          room_state_delta_id_map);

      changed_required_state_map = changes_return.changed_required_state_map;
      lazy_membership_changes.invalidated_user_ids =
          changes_return.lazy_members_invalidated;

      for (const auto& uid : changes_return.extra_users_to_add_to_lazy_cache) {
        lazy_membership_changes.returned_user_id_to_last_seen_ts_map
            .try_emplace(uid, std::nullopt);
      }

      if (static_cast<bool>(changes_return.added_state_filter)) {
        const auto added_state_ids = get_current_state_ids_at(
            room_id,
            room_membership_for_user_at_to_token,
            changes_return.added_state_filter,
            to_token);
        for (const auto& [k, eid] : added_state_ids) {
          room_state_delta_id_map.insert_or_assign(k, eid);
        }
      }
    }

    const auto filtered_delta_ids =
        state_filter.filter_state(room_state_delta_id_map);
    if (!filtered_delta_ids.empty() && store_ && store_->events_worker) {
      std::vector<std::string> event_ids;
      event_ids.reserve(filtered_delta_ids.size());
      for (const auto& [_, eid] : filtered_delta_ids) {
        event_ids.push_back(eid);
      }
      const auto loaded_events = store_->events_worker->get_events(event_ids);
      for (const auto& [_, ev] : loaded_events) {
        if (ev && ev->state_key().has_value()) {
          room_state.insert_or_assign(StateKey{ev->type(), *ev->state_key()},
                                      ev);
        }
      }
    }

    if (!hero_user_ids.empty()) {
      hero_membership_state = get_current_state_at(
          room_id,
          room_membership_for_user_at_to_token,
          StateFilter::from_types(hero_room_state),
          to_token);
    }
  }

  // Сохраняем изменения ленивых участников в new_connection_state под мьютексом.
  {
    std::unique_lock<std::mutex> lock;
    if (connection_state_mutex != nullptr) {
      lock = std::unique_lock<std::mutex>(*connection_state_mutex);
    }
    new_connection_state.room_lazy_membership.insert_or_assign(
        room_id, std::move(lazy_membership_changes));
  }

  StateMap<EventPtr> required_room_state;
  if (required_state_filter != StateFilter::none()) {
    required_room_state = required_state_filter.filter_state(room_state);
  }

  // 9. Аватар комнаты (m.room.avatar).
  std::optional<std::string> room_avatar;
  if (const auto it =
          room_state.find(StateKey{std::string(EventTypes::RoomAvatar), ""});
      it != room_state.end() && it->second &&
      it->second->content().is_object()) {
    const auto& content = it->second->content();
    if (const auto url_it = content.find("url");
        url_it != content.end() && url_it->is_string()) {
      room_avatar = url_it->get<std::string>();
    }
  }

  // 10. Сборка объектов StrippedHero.
  std::vector<SlidingSyncResult::RoomResult::StrippedHero> heroes;
  heroes.reserve(hero_user_ids.size());
  for (const auto& hero_uid : hero_user_ids) {
    const auto it = hero_membership_state.find(
        StateKey{std::string(EventTypes::Member), hero_uid});
    if (it == hero_membership_state.end() || !it->second) {
      continue;
    }
    std::optional<std::string> display_name;
    std::optional<std::string> avatar_url;
    if (it->second->content().is_object()) {
      const auto& content = it->second->content();
      if (const auto dn_it = content.find("displayname");
          dn_it != content.end() && dn_it->is_string()) {
        display_name = dn_it->get<std::string>();
      }
      if (const auto av_it = content.find("avatar_url");
          av_it != content.end() && av_it->is_string()) {
        avatar_url = av_it->get<std::string>();
      }
    }
    heroes.push_back(SlidingSyncResult::RoomResult::StrippedHero{
        .user_id = hero_uid,
        .display_name = std::move(display_name),
        .avatar_url = std::move(avatar_url),
    });
  }

  // 11. Вычисление bump_stamp.
  std::optional<std::int64_t> bump_stamp;
  const bool always_return_bump_stamp =
      (membership != Membership::JOIN) || !limited.has_value() || *limited ||
      initial;

  if (membership == Membership::JOIN) {
    bump_stamp = get_bump_stamp(
        room_id, to_token, timeline_events, always_return_bump_stamp);
  }
  if (!bump_stamp.has_value() && always_return_bump_stamp) {
    bump_stamp =
        room_for_user_event_pos(room_membership_for_user_at_to_token).stream;
  }
  if (bump_stamp.has_value() && *bump_stamp < 0) {
    // Отрицательные stream_ordering (backfill) заменяем на 0.
    bump_stamp = 0;
  }

  // 12. Обновление сохранённого RoomSyncConfig в new_connection_state.
  const auto& required_state_to_persist =
      (changed_required_state_map.has_value() &&
       !changed_required_state_map->empty())
          ? *changed_required_state_map
          : room_sync_config.required_state_map;

  bool unstable_expanded_timeline = false;
  std::optional<RoomSyncConfig> updated_room_config;

  if (ignore_timeline_bound) {
    unstable_expanded_timeline = true;
    updated_room_config = RoomSyncConfig{
        .timeline_limit = room_sync_config.timeline_limit,
        .required_state_map = required_state_to_persist,
        .sticky_events = false,
    };
  } else if (prev_room_sync_config.has_value()) {
    if ((limited.has_value() && *limited &&
         prev_room_sync_config->timeline_limit >
             room_sync_config.timeline_limit) ||
        changed_required_state_map.has_value()) {
      updated_room_config = RoomSyncConfig{
          .timeline_limit = room_sync_config.timeline_limit,
          .required_state_map = required_state_to_persist,
          .sticky_events = false,
      };
    }
  } else {
    updated_room_config = RoomSyncConfig{
        .timeline_limit = room_sync_config.timeline_limit,
        .required_state_map = required_state_to_persist,
        .sticky_events = false,
    };
  }

  if (updated_room_config.has_value()) {
    std::unique_lock<std::mutex> lock;
    if (connection_state_mutex != nullptr) {
      lock = std::unique_lock<std::mutex>(*connection_state_mutex);
    }
    new_connection_state.set_room_config(room_id,
                                         std::move(*updated_room_config));
  }

  pcp::logging::set_tag(std::string(SynapseTags::RESULT_PREFIX) + "initial",
                        initial);

  // 13. Сериализация required_state, timeline_events и sticky_events в клиентский JSON
  // (EventFormat::ClientV2WithoutRoomId, аналогично synapse/rest/client/sync.py).
  const std::int64_t time_now = clock_ != nullptr ? clock_->time_msec() : 0;
  const SerializeEventConfig serialize_options =
      event_serializer_->create_config(
          /*as_client_event=*/true,
          EventFormat::ClientV2WithoutRoomId,
          sync_config.requester);

  std::vector<pcp::Json> serialized_required_state;
  if (!required_room_state.empty()) {
    std::vector<pcp::events::FilteredEvent> wrapped_state;
    wrapped_state.reserve(required_room_state.size());
    for (const auto& [_, ev] : required_room_state) {
      if (ev) {
        wrapped_state.push_back(pcp::events::FilteredEvent::state(ev));
      }
    }
    serialized_required_state = event_serializer_->serialize_events(
        wrapped_state, time_now, serialize_options);
  }

  std::vector<pcp::Json> serialized_timeline;
  std::optional<std::map<std::string, pcp::Json>> serialized_bundled_aggs;
  if (!timeline_events.empty()) {
    const BundledAggregationsMap* aggs_ptr =
        bundled_aggregations.has_value() ? &(*bundled_aggregations) : nullptr;
    serialized_timeline = event_serializer_->serialize_events(
        timeline_events, time_now, serialize_options, aggs_ptr);

    if (bundled_aggregations.has_value() && !bundled_aggregations->empty()) {
      std::map<std::string, pcp::Json> agg_json_map;
      for (const auto& ev_json : serialized_timeline) {
        if (!ev_json.is_object()) {
          continue;
        }
        const auto eid_it = ev_json.find("event_id");
        const auto unsigned_it = ev_json.find("unsigned");
        if (eid_it != ev_json.end() && eid_it->is_string() &&
            unsigned_it != ev_json.end() && unsigned_it->is_object()) {
          const auto rel_it = unsigned_it->find("m.relations");
          if (rel_it != unsigned_it->end() && rel_it->is_object() &&
              !rel_it->empty()) {
            agg_json_map.emplace(eid_it->get<std::string>(), *rel_it);
          }
        }
      }
      if (!agg_json_map.empty()) {
        serialized_bundled_aggs = std::move(agg_json_map);
      }
    }
  }

  std::optional<std::vector<pcp::Json>> serialized_sticky_events;
  if (sticky_events.has_value()) {
    const SerializeEventFilter sticky_filter{.sticky_only = true};
    serialized_sticky_events = event_serializer_->serialize_events(
        *sticky_events, time_now, serialize_options, nullptr, &sticky_filter);
  }

  return SlidingSyncResult::RoomResult{
      .name = std::move(room_name),
      .avatar = std::move(room_avatar),
      .heroes = std::move(heroes),
      .is_dm = is_dm,
      .initial = initial,
      .unstable_expanded_timeline = unstable_expanded_timeline,
      .required_state = std::move(serialized_required_state),
      .timeline_events = std::move(serialized_timeline),
      .bundled_aggregations = std::move(serialized_bundled_aggs),
      .sticky_events = std::move(serialized_sticky_events),
      .stripped_state = std::move(stripped_state),
      .prev_batch = std::move(prev_batch_token),
      .limited = limited,
      .num_live = num_live,
      .bump_stamp = bump_stamp,
      .joined_count = joined_count,
      .invited_count = invited_count,
      .notification_count = 0,
      .highlight_count = 0,
  };
}

// ============================================================================
// Sticky-события комнаты, расчёт bump_stamp и bundled aggregations
// ============================================================================

std::vector<pcp::events::FilteredEvent>
SlidingSyncHandler::get_sticky_events_for_room(
    const SlidingSyncConfig& sync_config,
    const PerConnectionState& previous_connection_state,
    MutablePerConnectionState& new_connection_state,
    std::mutex* connection_state_mutex,
    const std::string& room_id,
    bool initial,
    const std::optional<SlidingSyncStreamToken>& from_token,
    const StreamToken& to_token) {
  auto span = pcp::logging::start_active_span(
      "SlidingSyncHandler._get_sticky_events_for_room");

  assert(sync_config.extensions.has_value());
  assert(!sync_config.extensions->sticky_events.is_absent());
  const auto& sticky_req = sync_config.extensions->sticky_events.value();

  pcp::types::MultiWriterStreamToken sticky_from_token;
  if (initial) {
    sticky_from_token = StreamToken::START().sticky_events_key;
  } else {
    assert(from_token.has_value());
    const auto room_status =
        previous_connection_state.sticky_events.have_sent_room(room_id);
    switch (room_status.status) {
      case HaveSentRoomFlag::LIVE:
        sticky_from_token = from_token->stream_token.sticky_events_key;
        break;
      case HaveSentRoomFlag::PREVIOUSLY:
        assert(room_status.last_token.has_value());
        sticky_from_token = *room_status.last_token;
        break;
      case HaveSentRoomFlag::NEVER:
        sticky_from_token = StreamToken::START().sticky_events_key;
        break;
    }
  }

  if (!store_ || !store_->msc.sticky_events) {
    return {};
  }

  const std::int64_t limit = std::min<std::int64_t>(
      sticky_req.limit,
      static_cast<std::int64_t>(
          StickyEvent::MAX_EVENTS_PER_ROOM_IN_SLIDING_SYNC));
  const std::int64_t now_ms = clock_ != nullptr ? clock_->time_msec() : 0;

  auto [read_to_token, room_to_event_ids] =
      store_->msc.sticky_events->get_sticky_events_in_rooms(
          {room_id},
          sticky_from_token,
          to_token.sticky_events_key,
          now_ms,
          limit);

  std::vector<std::string> sticky_event_ids;
  if (const auto it = room_to_event_ids.find(room_id);
      it != room_to_event_ids.end()) {
    sticky_event_ids = std::move(it->second);
  }

  {
    std::unique_lock<std::mutex> lock;
    if (connection_state_mutex != nullptr) {
      lock = std::unique_lock<std::mutex>(*connection_state_mutex);
    }
    if (static_cast<std::int64_t>(sticky_event_ids.size()) >= limit) {
      new_connection_state.sticky_events.record_partially_sent_rooms(
          std::vector<std::string>{room_id}, read_to_token);
    } else {
      new_connection_state.sticky_events.record_sent_rooms(
          std::vector<std::string>{room_id});
    }
  }

  if (sticky_event_ids.empty() || !store_->events_worker) {
    return {};
  }

  const auto unfiltered_events =
      store_->events_worker->get_events_as_list(sticky_event_ids);
  const auto filtered = pcp::filter_and_transform_events_for_client(
      *visibility_storage_, sync_config.user.to_string(), unfiltered_events);
  return to_events_filtered_list(filtered);
}

std::optional<std::int64_t> SlidingSyncHandler::get_bump_stamp(
    const std::string& room_id,
    const StreamToken& to_token,
    const std::vector<pcp::events::FilteredEvent>& timeline,
    bool check_outside_timeline) {
  auto span =
      pcp::logging::start_active_span("SlidingSyncHandler._get_bump_stamp");

  // Сначала проверяем события возвращаемого таймлайна с конца.
  for (auto it = timeline.rbegin(); it != timeline.rend(); ++it) {
    if (!it->event) {
      continue;
    }
    if (is_default_bump_event_type(it->event->type())) {
      const auto new_bump_stamp =
          it->event->internal_metadata().stream_ordering();
      assert(new_bump_stamp.has_value());
      if (new_bump_stamp.has_value() && *new_bump_stamp > 0) {
        return *new_bump_stamp;
      }
    }
  }

  if (!check_outside_timeline || !store_) {
    return std::nullopt;
  }

  std::optional<std::int64_t> latest_room_bump_stamp;
  if (store_->sliding_sync) {
    latest_room_bump_stamp =
        store_->sliding_sync->get_latest_bump_stamp_for_room(room_id);
  }

  const std::int64_t min_to_token_position = to_token.room_key.stream;

  if (!latest_room_bump_stamp.has_value() &&
      sliding_sync_detail::stream_have_finished_sliding_sync_background_jobs(
          *store_)) {
    return std::nullopt;
  }

  if (latest_room_bump_stamp.has_value() &&
      *latest_room_bump_stamp < min_to_token_position) {
    if (*latest_room_bump_stamp > 0) {
      return *latest_room_bump_stamp;
    }
    return std::nullopt;
  }

  std::vector<std::string> bump_event_types;
  bump_event_types.reserve(SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES.size());
  for (const auto t : SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES) {
    bump_event_types.emplace_back(t);
  }

  const auto last_bump_event_result = sliding_sync_detail::
      stream_get_last_event_pos_in_room_before_stream_ordering(
          *store_, room_id, to_token.room_key, bump_event_types);
  if (last_bump_event_result.has_value() &&
      last_bump_event_result->second.stream > 0) {
    return last_bump_event_result->second.stream;
  }

  return std::nullopt;
}

BundledAggregationsMap SlidingSyncHandler::compute_bundled_aggregations(
    const std::vector<pcp::events::FilteredEvent>& filtered_events,
    const std::string& user_id) {
  if (bundled_aggregations_provider_) {
    return bundled_aggregations_provider_(filtered_events, user_id);
  }
  if (!bundled_aggregations_store_) {
    return {};
  }
  return pcp::events::get_bundled_aggregations(
      *bundled_aggregations_store_, filtered_events, user_id);
}

}  // namespace pcp::handlers
