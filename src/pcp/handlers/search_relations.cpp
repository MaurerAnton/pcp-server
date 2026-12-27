#include "pcp/handlers/search_relations.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/notifier.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/search.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/visibility.hpp"

#include <algorithm>
#include <future>
#include <set>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>
#include <variant>

namespace pcp::handlers {

namespace {

using pcp::api::AccountDataTypes;
using pcp::api::AuthError;
using pcp::api::Codes;
using pcp::api::Direction;
using pcp::api::EventTypes;
using pcp::api::HttpStatus;
using pcp::api::Membership;
using pcp::api::NotFoundError;
using pcp::api::RelationTypes;
using pcp::api::StoreError;
using pcp::api::SynapseError;
using pcp::types::EventOrderings;
using pcp::types::RoomStreamToken;
using pcp::types::StateFilter;
using pcp::types::StreamKeyType;
using pcp::types::StreamToken;
using pcp::types::UserID;

std::shared_ptr<pcp::logging::Logger> search_logger() {
  return pcp::logging::get_logger("synapse.handlers.search");
}

std::shared_ptr<pcp::logging::Logger> relations_logger() {
  return pcp::logging::get_logger("synapse.handlers.relations");
}

std::shared_ptr<pcp::logging::Logger> thread_subs_logger() {
  return pcp::logging::get_logger("synapse.handlers.thread_subscriptions");
}

pcp::api::AuthRequester to_auth_requester(const pcp::types::Requester& req) {
  pcp::api::AuthRequester out;
  out.user_id = req.user_id;
  out.access_token_id = req.access_token_id;
  out.is_guest = req.is_guest;
  out.scope.insert(req.scope.begin(), req.scope.end());
  out.shadow_banned = req.shadow_banned;
  out.device_id = req.device_id;
  out.app_service_id = req.app_service_id;
  out.authenticated_entity = req.authenticated_entity;
  return out;
}

std::vector<pcp::events::FilteredEvent> convert_filtered_events(
    std::vector<pcp::FilteredEvent>&& src) {
  std::vector<pcp::events::FilteredEvent> out;
  out.reserve(src.size());
  for (auto& fe : src) {
    out.emplace_back(std::move(fe.event), std::move(fe.membership));
  }
  return out;
}

// Адаптер поверх DataStore + StorageControllers для pcp::VisibilityStorage.
class DataStoreVisibilityAdapter final : public pcp::VisibilityStorage {
 public:
  DataStoreVisibilityAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          storage_controllers)
      : store_(std::move(store)),
        storage_controllers_(std::move(storage_controllers)) {}

  const pcp::util::Clock& clock() const override { return store_->clock(); }

  bool msc4354_enabled() const noexcept override {
    if (store_ != nullptr && store_->config_ptr() != nullptr) {
      return store_->config_ptr()->experimental.msc4354_enabled;
    }
    return false;
  }

  pcp::AdminClientConfig get_admin_client_config_for_user(
      std::string_view user_id) const override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    const auto data = store_->account_data->get_global_account_data_by_type_for_user(
        std::string(user_id),
        std::string(AccountDataTypes::SYNAPSE_ADMIN_CLIENT_CONFIG));
    return pcp::AdminClientConfig::from_account_data(data);
  }

  bool is_server_admin(std::string_view user_id) const override {
    if (!store_ || !store_->registration) {
      return false;
    }
    return store_->registration->is_server_admin(std::string(user_id));
  }

  std::unordered_set<std::string> ignored_users(
      std::string_view user_id) const override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    const auto s = store_->account_data->ignored_users(std::string(user_id));
    return std::unordered_set<std::string>(s.begin(), s.end());
  }

  std::unordered_set<std::string> ignored_by(
      std::string_view user_id) const override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    const auto s = store_->account_data->ignored_by(std::string(user_id));
    return std::unordered_set<std::string>(s.begin(), s.end());
  }

  std::unordered_map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids) const override {
    if (!store_ || !store_->user_erasure) {
      return {};
    }
    const auto m = store_->user_erasure->are_users_erased(user_ids);
    return std::unordered_map<std::string, bool>(m.begin(), m.end());
  }

  pcp::types::RetentionPolicy get_retention_policy_for_room(
      std::string_view room_id) const override {
    if (!store_ || !store_->room) {
      return {};
    }
    return store_->room->get_retention_policy_for_room(std::string(room_id));
  }

  bool is_partial_state_room(std::string_view room_id) const override {
    if (!store_ || !store_->room) {
      return false;
    }
    return store_->room->is_partial_state_room(std::string(room_id));
  }

  std::unordered_set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      std::string_view room_id) const override {
    if (!storage_controllers_ || !storage_controllers_->state) {
      return {};
    }
    const auto hosts =
        storage_controllers_->state
            ->get_current_hosts_in_room_or_partial_state_approximation(
                std::string(room_id));
    return std::unordered_set<std::string>(hosts.begin(), hosts.end());
  }

  std::unordered_map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids,
      bool get_prev_content) const override {
    if (!store_ || !store_->events_worker) {
      return {};
    }
    return store_->events_worker->get_events(
        event_ids, pcp::storage::main::EventRedactBehaviour::redact,
        get_prev_content);
  }

  std::unordered_map<std::string, pcp::types::StateMap<pcp::events::EventPtr>>
  get_state_for_events(const std::vector<std::string>& event_ids,
                       const StateFilter& state_filter) const override {
    if (!storage_controllers_ || !storage_controllers_->state) {
      return {};
    }
    return storage_controllers_->state->get_state_for_events(event_ids,
                                                             state_filter);
  }

  std::unordered_map<std::string, pcp::types::StateMap<std::string>>
  get_state_ids_for_events(const std::vector<std::string>& event_ids,
                           const StateFilter& state_filter) const override {
    if (!storage_controllers_ || !storage_controllers_->state) {
      return {};
    }
    return storage_controllers_->state->get_state_ids_for_events(event_ids,
                                                                 state_filter);
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
};

// Адаптер поверх DataStore для pcp::events::EventSerializerStoreInterface.
class DataStoreEventSerializerStoreAdapter final
    : public pcp::events::EventSerializerStoreInterface {
 public:
  explicit DataStoreEventSerializerStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  pcp::events::RedactionMap get_events(
      const std::vector<std::string>& event_ids) override {
    if (!store_ || !store_->events_worker) {
      return {};
    }
    return store_->events_worker->get_events(event_ids);
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Адаптер поверх BaseAuth для pcp::events::EventSerializerAuthInterface.
class BaseAuthEventSerializerAuthAdapter final
    : public pcp::events::EventSerializerAuthInterface {
 public:
  explicit BaseAuthEventSerializerAuthAdapter(pcp::api::BaseAuth* auth)
      : auth_(auth) {}

  bool is_server_admin(const pcp::types::Requester& requester) const override {
    if (auth_ == nullptr) {
      return false;
    }
    return auth_->is_server_admin(to_auth_requester(requester));
  }

 private:
  pcp::api::BaseAuth* auth_ = nullptr;
};

// Адаптер поверх DataStore для pcp::api::FilteringStoreInterface.
class DataStoreFilteringStoreAdapter final
    : public pcp::api::FilteringStoreInterface {
 public:
  explicit DataStoreFilteringStoreAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  pcp::Json get_user_filter(const std::string& user_id,
                            const std::string& filter_id) override {
    if (!store_ || !store_->filtering) {
      throw StoreError(404, "Filter not found");
    }
    return store_->filtering->get_user_filter(user_id, filter_id);
  }

  std::int64_t add_user_filter(const std::string& user_id,
                               const pcp::Json& user_filter) override {
    if (!store_ || !store_->filtering) {
      throw StoreError(500, "Filtering store unavailable");
    }
    return store_->filtering->add_user_filter(user_id, user_filter);
  }

  std::unordered_set<std::string> events_have_relations(
      const std::vector<std::string>& event_ids,
      const std::optional<std::vector<std::string>>& related_by_senders,
      const std::optional<std::vector<std::string>>& related_by_rel_types)
      override {
    if (!store_ || !store_->relations) {
      return {};
    }
    const auto matched = store_->relations->events_have_relations(
        event_ids, related_by_senders, related_by_rel_types);
    return std::unordered_set<std::string>(matched.begin(), matched.end());
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Встроенная реализация загрузки одного события с проверкой видимости
// (аналог EventHandler::get_event при отсутствии внешнего хука).
std::optional<pcp::events::FilteredEvent> default_get_event_for_user(
    const pcp::storage::main::DataStore& store,
    const pcp::VisibilityStorage& vis_storage,
    const UserID& user,
    const std::string& room_id,
    const std::string& event_id) {
  auto event = store.events_worker->get_event(
      event_id, pcp::storage::main::EventRedactBehaviour::redact,
      /*get_prev_content=*/false, /*allow_rejected=*/false,
      /*allow_none=*/true, room_id);
  if (!event) {
    return std::nullopt;
  }

  auto filtered = pcp::filter_and_transform_events_for_client(
      vis_storage, user.to_string(), {event});
  if (filtered.empty()) {
    return std::nullopt;
  }

  return pcp::events::FilteredEvent(std::move(filtered.front().event),
                                    std::move(filtered.front().membership));
}

// Строит FilterableEvent из EventBase для проверки pcp::api::Filter.
pcp::api::FilterableEvent to_filterable_event(
    const pcp::events::EventBase& ev) {
  pcp::api::FilterableEvent out;
  out.event_id = ev.event_id();
  out.type = ev.type();
  out.sender = ev.sender();
  out.room_id = ev.room_id();
  out.state_key = ev.state_key();
  out.content = ev.content();
  if (const auto rel = pcp::events::relation_from_event(ev); rel.has_value()) {
    out.rel_type = rel->rel_type;
  }
  out.is_room_event = true;
  return out;
}

// Извлекает EventOrderings из сохранённого EventBase.
EventOrderings event_orderings_from_event_base(
    const pcp::events::EventBase& event) {
  const auto ordering = event.internal_metadata().stream_ordering();
  if (!ordering.has_value()) {
    throw std::logic_error(
        "EventOrderings requires a persisted event with stream_ordering");
  }
  return EventOrderings(*ordering, event.depth());
}

}  // namespace

// ============================================================================
// Часть 1: RelationsHandler (synapse/handlers/relations.py)
// ============================================================================

std::string_view threads_list_include_to_string(
    ThreadsListInclude include) noexcept {
  switch (include) {
    case ThreadsListInclude::all:
      return "all";
    case ThreadsListInclude::participated:
      return "participated";
  }
  return "all";
}

std::optional<ThreadsListInclude> threads_list_include_from_string(
    std::string_view value) noexcept {
  if (value == "all") {
    return ThreadsListInclude::all;
  }
  if (value == "participated") {
    return ThreadsListInclude::participated;
  }
  return std::nullopt;
}

RelationsHandler::RelationsHandler(Dependencies deps)
    : config_(deps.config),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      auth_(deps.auth),
      clock_(deps.clock),
      external_event_serializer_(deps.event_serializer),
      external_visibility_storage_(deps.visibility_storage),
      get_event_(std::move(deps.get_event)),
      create_and_send_nonmember_event_(
          std::move(deps.create_and_send_nonmember_event)) {
  if (clock_ == nullptr && store_ != nullptr) {
    clock_ = &store_->clock();
  }
  if (config_ == nullptr && store_ != nullptr) {
    config_ = store_->config_ptr();
  }
  if (external_visibility_storage_ == nullptr && store_ != nullptr) {
    owned_visibility_storage_ = std::make_unique<DataStoreVisibilityAdapter>(
        store_, storage_controllers_);
  }
  if (external_event_serializer_ == nullptr && store_ != nullptr) {
    owned_serializer_store_ =
        std::make_unique<DataStoreEventSerializerStoreAdapter>(store_);
    owned_serializer_auth_ =
        std::make_unique<BaseAuthEventSerializerAuthAdapter>(auth_);
    const bool msc4354 =
        config_ != nullptr ? config_->experimental.msc4354_enabled : false;
    owned_event_serializer_ =
        std::make_unique<pcp::events::EventClientSerializer>(
            owned_serializer_store_.get(), owned_serializer_auth_.get(),
            msc4354, clock_);
  }
}

RelationsHandler::~RelationsHandler() = default;

const pcp::VisibilityStorage& RelationsHandler::visibility_storage() const {
  if (external_visibility_storage_ != nullptr) {
    return *external_visibility_storage_;
  }
  return *owned_visibility_storage_;
}

pcp::events::EventClientSerializer& RelationsHandler::event_serializer() {
  if (external_event_serializer_ != nullptr) {
    return *external_event_serializer_;
  }
  return *owned_event_serializer_;
}

std::string RelationsHandler::format_stream_token(
    const StreamToken& token) const {
  if (store_ != nullptr) {
    if (const auto* resolver = store_->instance_map_resolver();
        resolver != nullptr) {
      return token.to_string(*resolver);
    }
  }
  return token.to_string();
}

std::optional<pcp::events::FilteredEvent>
RelationsHandler::fetch_event_for_user(const UserID& user,
                                       const std::string& room_id,
                                       const std::string& event_id) {
  if (get_event_) {
    return get_event_(user, room_id, event_id);
  }
  return default_get_event_for_user(*store_, visibility_storage(), user,
                                    room_id, event_id);
}

pcp::Json RelationsHandler::get_relations(
    const pcp::types::Requester& requester,
    const std::string& event_id,
    const std::string& room_id,
    const pcp::streams::PaginationConfig& pagin_config,
    bool recurse,
    bool include_original_event,
    const std::optional<std::string>& relation_type,
    const std::optional<std::string>& event_type) {
  const std::string& user_id = requester.user_id;

  std::optional<std::string> member_event_id;
  if (auth_ != nullptr) {
    auto [unused_membership, mem_id] =
        auth_->check_user_in_room_or_world_readable(
            room_id, to_auth_requester(requester),
            /*allow_departed_users=*/true);
    member_event_id = std::move(mem_id);
  }

  // Проверяем, что исходное событие существует и доступно пользователю.
  auto event = fetch_event_for_user(requester.user(), room_id, event_id);
  if (!event.has_value() || !event->event) {
    throw SynapseError(404, "Unknown parent event.");
  }

  // Игнорируемые пользователи фильтруются на шаге visibility (для лучшего кэша).
  auto page = store_->relations->get_relations_for_event(
      room_id, event_id, *event->event, relation_type, event_type,
      pagin_config.limit, pagin_config.direction, pagin_config.from_token,
      pagin_config.to_token, recurse);

  std::vector<std::string> related_event_ids;
  related_event_ids.reserve(page.events.size());
  for (const auto& rel : page.events) {
    related_event_ids.push_back(rel.event_id);
  }

  const auto events = store_->events_worker->get_events_as_list(related_event_ids);

  auto filtered_events = convert_filtered_events(
      pcp::filter_and_transform_events_for_client(
          visibility_storage(), user_id, events,
          /*is_peeking=*/!member_event_id.has_value()));

  const auto aggregations = get_bundled_aggregations(filtered_events, user_id);

  const std::int64_t now = clock_ != nullptr ? clock_->time_msec() : 0;
  auto& serializer = event_serializer();
  const auto serialize_options = serializer.create_config(
      /*as_client_event=*/true, pcp::events::EventFormat::ClientV1, requester);

  pcp::Json return_value = {
      {"chunk", serializer.serialize_events(filtered_events, now,
                                            serialize_options, &aggregations)},
  };

  if (recurse) {
    return_value["recursion_depth"] = 3;
  }

  if (include_original_event) {
    // Для оригинального события bundled aggregations не подставляются.
    return_value["original_event"] = serializer.serialize_event(
        *event, now, serialize_options, /*bundle_aggregations=*/nullptr);
  }

  if (page.next_token.has_value()) {
    return_value["next_batch"] = format_stream_token(*page.next_token);
  }

  if (pagin_config.from_token.has_value()) {
    return_value["prev_batch"] = format_stream_token(*pagin_config.from_token);
  }

  return return_value;
}

void RelationsHandler::redact_events_related_to(
    const pcp::types::Requester& requester,
    const std::string& event_id,
    const pcp::events::EventBase& initial_redaction_event,
    const std::vector<std::string>& relation_types,
    const pcp::api::RoomVersion& room_version) {
  std::vector<std::string> related_event_ids;
  const bool redact_all =
      std::find(relation_types.begin(), relation_types.end(), "*") !=
      relation_types.end();
  if (redact_all) {
    related_event_ids = store_->relations->get_all_relations_for_event(event_id);
  } else {
    related_event_ids = store_->relations->get_all_relations_for_event_with_types(
        event_id, relation_types);
  }

  for (const auto& related_event_id : related_event_ids) {
    pcp::Json new_redaction_content =
        initial_redaction_event.content().is_object()
            ? initial_redaction_event.content()
            : pcp::Json::object();
    pcp::Json event_dict = {
        {"type", std::string(EventTypes::Redaction)},
        {"content", std::move(new_redaction_content)},
        {"room_id", initial_redaction_event.room_id()},
        {"sender", requester.user_id},
    };

    // В версиях комнат v11+ (updated_redaction_rules) поле redacts помещается в content.
    if (room_version.updated_redaction_rules) {
      event_dict["content"]["redacts"] = related_event_id;
    } else {
      event_dict["redacts"] = related_event_id;
    }

    if (!create_and_send_nonmember_event_) {
      relations_logger()->warningf(
          "No event creation hook configured; cannot redact related event %s",
          related_event_id.c_str());
      continue;
    }

    try {
      create_and_send_nonmember_event_(requester, event_dict,
                                       /*ratelimit=*/false);
    } catch (const SynapseError& e) {
      relations_logger()->warningf(
          "Failed to redact event %s (related to event %s): %s",
          related_event_id.c_str(), event_id.c_str(), e.msg.c_str());
    }
  }
}

std::unordered_map<std::string, std::vector<pcp::storage::main::RelatedEvent>>
RelationsHandler::get_references_for_events(
    const std::vector<std::string>& event_ids,
    const std::unordered_set<std::string>& ignored_users) {
  auto related_events = store_->relations->get_references_for_events(event_ids);

  std::unordered_map<std::string, std::vector<pcp::storage::main::RelatedEvent>>
      results;
  if (ignored_users.empty()) {
    for (auto& [eid, events] : related_events) {
      if (!events.empty()) {
        results.emplace(eid, std::move(events));
      }
    }
    return results;
  }

  for (auto& [eid, events] : related_events) {
    if (events.empty()) {
      continue;
    }
    std::vector<pcp::storage::main::RelatedEvent> filtered;
    filtered.reserve(events.size());
    for (auto& ev : events) {
      if (!ignored_users.contains(ev.sender)) {
        filtered.push_back(std::move(ev));
      }
    }
    if (!filtered.empty()) {
      results.emplace(eid, std::move(filtered));
    }
  }
  return results;
}

std::unordered_map<std::string, ThreadAggregation>
RelationsHandler::get_threads_for_events(
    const std::unordered_map<std::string, pcp::events::EventPtr>& events_by_id,
    const std::unordered_map<std::string, std::string>& relations_by_id,
    const std::string& user_id,
    const std::unordered_set<std::string>& ignored_users) {
  const UserID user = UserID::from_string(user_id);

  // Событие, само являющееся связью, не может быть корнем ветки.
  std::vector<std::string> event_ids;
  event_ids.reserve(events_by_id.size());
  for (const auto& [eid, _] : events_by_id) {
    if (!relations_by_id.contains(eid)) {
      event_ids.push_back(eid);
    }
  }

  const auto summaries = store_->relations->get_thread_summaries(event_ids);

  std::vector<std::string> thread_event_ids;
  for (const auto& [eid, summary] : summaries) {
    if (summary.has_value() && summary->latest_event) {
      thread_event_ids.push_back(eid);
    }
  }

  std::unordered_map<std::string, bool> participated;
  std::vector<std::string> to_check_participated;
  for (const auto& eid : thread_event_ids) {
    const auto it = events_by_id.find(eid);
    const bool is_sender =
        (it != events_by_id.end() && it->second && it->second->sender() == user_id);
    participated[eid] = is_sender;
    if (!is_sender) {
      to_check_participated.push_back(eid);
    }
  }

  if (!to_check_participated.empty()) {
    const auto db_part = store_->relations->get_threads_participated(
        to_check_participated, user_id);
    for (const auto& [eid, p] : db_part) {
      participated[eid] = p;
    }
  }

  const std::set<std::string> ignored_set(ignored_users.begin(),
                                          ignored_users.end());
  const auto ignored_results =
      store_->relations->get_threaded_messages_per_user(thread_event_ids,
                                                        ignored_set);

  std::unordered_map<std::string, ThreadAggregation> results;

  for (const auto& [event_id, summary_opt] : summaries) {
    if (!summary_opt.has_value() || !summary_opt->latest_event) {
      continue;
    }

    std::int64_t thread_count = summary_opt->count;
    pcp::events::EventPtr latest_thread_event = summary_opt->latest_event;

    for (const auto& ignored_user : ignored_users) {
      if (auto it = ignored_results.find({event_id, ignored_user});
          it != ignored_results.end()) {
        thread_count -= it->second;
      }
    }

    // Если последнее сообщение ветки от игнорируемого пользователя, ищем
    // последнее неигнорируемое событие в ветке.
    if (ignored_users.contains(latest_thread_event->sender())) {
      const std::string& room_id = latest_thread_event->room_id();

      auto root_event = fetch_event_for_user(user, room_id, event_id);
      if (!root_event.has_value() || !root_event->event) {
        continue;
      }

      auto page = store_->relations->get_relations_for_event(
          room_id, event_id, *root_event->event,
          std::string(RelationTypes::THREAD), std::nullopt, /*limit=*/5,
          Direction::FORWARDS);

      std::vector<pcp::storage::main::RelatedEvent> potential_events;
      for (auto& rel : page.events) {
        if (!ignored_users.contains(rel.sender)) {
          potential_events.push_back(std::move(rel));
        }
      }

      if (potential_events.empty()) {
        continue;
      }

      const std::string& latest_id = potential_events.back().event_id;
      auto fetched_latest = fetch_event_for_user(user, room_id, latest_id);
      if (!fetched_latest.has_value() || !fetched_latest->event) {
        relations_logger()->warningf(
            "Unable to fetch latest event in a thread with event ID: %s",
            latest_id.c_str());
        continue;
      }
      latest_thread_event = fetched_latest->event;
    }

    const auto orig_it = events_by_id.find(event_id);
    const bool user_sent_root =
        (orig_it != events_by_id.end() && orig_it->second &&
         orig_it->second->sender() == user_id);
    const bool user_participated = user_sent_root || participated[event_id];

    results.emplace(
        event_id,
        ThreadAggregation(std::move(latest_thread_event), thread_count,
                          user_participated));
  }

  return results;
}

BundledAggregationsMap RelationsHandler::get_bundled_aggregations(
    const std::vector<pcp::events::FilteredEvent>& filtered_events,
    const std::string& user_id) {
  auto span = pcp::logging::start_active_span(
      "RelationsHandler.get_bundled_aggregations");

  std::unordered_map<std::string, pcp::events::EventPtr> events_by_id;
  std::unordered_map<std::string, std::string> relations_by_id;

  for (const auto& filtered_event : filtered_events) {
    const auto& event = filtered_event.event;
    if (!event || event->is_state()) {
      continue;
    }

    if (const auto relates_to = pcp::events::relation_from_event(*event);
        relates_to.has_value()) {
      if (relates_to->rel_type == RelationTypes::ANNOTATION ||
          relates_to->rel_type == RelationTypes::REPLACE) {
        continue;
      }
      relations_by_id[event->event_id()] = relates_to->rel_type;
    }

    events_by_id[event->event_id()] = event;
  }

  if (events_by_id.empty()) {
    return {};
  }

  std::unordered_map<std::string, ThreadAggregation> thread_by_id;
  std::unordered_map<std::string, pcp::Json> references_by_id;
  std::unordered_map<std::string, pcp::events::EventPtr> replace_by_id;

  const auto ignored_set = store_->account_data->ignored_users(user_id);
  const std::unordered_set<std::string> ignored_users(ignored_set.begin(),
                                                      ignored_set.end());

  // Сначала вычисляем сводки веток, так как latest_event ветки также требует
  // подгрузки собственных агрегаций (редакций и ссылок).
  auto threads =
      get_threads_for_events(events_by_id, relations_by_id, user_id,
                             ignored_users);
  for (auto& [event_id, thread] : threads) {
    if (thread.latest_event &&
        !events_by_id.contains(thread.latest_event->event_id())) {
      const std::string latest_id = thread.latest_event->event_id();
      events_by_id.emplace(latest_id, thread.latest_event);
      relations_by_id[latest_id] = std::string(RelationTypes::THREAD);
    }
    thread_by_id.emplace(event_id, std::move(thread));
  }

  std::vector<std::string> all_event_ids;
  all_event_ids.reserve(events_by_id.size());
  std::vector<std::string> non_redacted_ids;
  non_redacted_ids.reserve(events_by_id.size());
  for (const auto& [eid, ev] : events_by_id) {
    all_event_ids.push_back(eid);
    if (ev && !ev->internal_metadata().is_redacted()) {
      non_redacted_ids.push_back(eid);
    }
  }

  // Загружаем ссылки (m.reference) и применимые редакции (m.replace).
  const auto references_by_event_id =
      get_references_for_events(all_event_ids, ignored_users);
  for (const auto& [event_id, references] : references_by_event_id) {
    if (!references.empty()) {
      pcp::Json chunk = pcp::Json::array();
      for (const auto& ref : references) {
        chunk.push_back(pcp::Json{{"event_id", ref.event_id}});
      }
      references_by_id.emplace(event_id, pcp::Json{{"chunk", std::move(chunk)}});
    }
  }

  if (!non_redacted_ids.empty()) {
    auto edits = store_->relations->get_applicable_edits(non_redacted_ids);
    for (auto& [event_id, edit] : edits) {
      if (edit != nullptr) {
        replace_by_id.emplace(event_id, std::move(edit));
      }
    }
  }

  std::unordered_set<std::string> aggregated_ids;
  for (const auto& [eid, _] : thread_by_id) {
    aggregated_ids.insert(eid);
  }
  for (const auto& [eid, _] : references_by_id) {
    aggregated_ids.insert(eid);
  }
  for (const auto& [eid, _] : replace_by_id) {
    aggregated_ids.insert(eid);
  }

  BundledAggregationsMap out;
  out.reserve(aggregated_ids.size());
  for (const auto& eid : aggregated_ids) {
    std::optional<pcp::Json> refs;
    if (auto it = references_by_id.find(eid); it != references_by_id.end()) {
      refs = std::move(it->second);
    }
    pcp::events::EventPtr replace_ev;
    if (auto it = replace_by_id.find(eid); it != replace_by_id.end()) {
      replace_ev = std::move(it->second);
    }
    std::optional<ThreadAggregation> thread_agg;
    if (auto it = thread_by_id.find(eid); it != thread_by_id.end()) {
      thread_agg = std::move(it->second);
    }
    out.emplace(eid, BundledAggregations(std::move(refs), std::move(replace_ev),
                                         std::move(thread_agg)));
  }

  return out;
}

pcp::Json RelationsHandler::get_threads(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    ThreadsListInclude include,
    std::int64_t limit,
    const std::optional<pcp::storage::main::ThreadsNextBatch>& from_token) {
  const std::string& user_id = requester.user_id;

  std::optional<std::string> member_event_id;
  if (auth_ != nullptr) {
    auto [unused_membership, mem_id] =
        auth_->check_user_in_room_or_world_readable(
            room_id, to_auth_requester(requester),
            /*allow_departed_users=*/true);
    member_event_id = std::move(mem_id);
  }

  const auto page =
      store_->relations->get_threads(room_id, limit, from_token);
  auto events = store_->events_worker->get_events_as_list(page.thread_ids);

  if (include == ThreadsListInclude::participated) {
    std::unordered_map<std::string, bool> participated;
    std::vector<std::string> to_check;
    for (const auto& ev : events) {
      if (!ev) {
        continue;
      }
      const bool sent_by_user = (ev->sender() == user_id);
      participated[ev->event_id()] = sent_by_user;
      if (!sent_by_user) {
        to_check.push_back(ev->event_id());
      }
    }
    if (!to_check.empty()) {
      const auto db_part =
          store_->relations->get_threads_participated(to_check, user_id);
      for (const auto& [eid, p] : db_part) {
        participated[eid] = p;
      }
    }
    std::vector<pcp::events::EventPtr> participated_events;
    participated_events.reserve(events.size());
    for (auto& ev : events) {
      if (ev && participated[ev->event_id()]) {
        participated_events.push_back(std::move(ev));
      }
    }
    events = std::move(participated_events);
  }

  auto filtered_events = convert_filtered_events(
      pcp::filter_and_transform_events_for_client(
          visibility_storage(), user_id, events,
          /*is_peeking=*/!member_event_id.has_value()));

  const auto aggregations = get_bundled_aggregations(filtered_events, user_id);

  const std::int64_t now = clock_ != nullptr ? clock_->time_msec() : 0;
  const auto serialized_events = event_serializer().serialize_events(
      filtered_events, now, std::nullopt, &aggregations);

  pcp::Json return_value = {{"chunk", serialized_events}};
  if (page.next_batch.has_value()) {
    return_value["next_batch"] = page.next_batch->to_string();
  }
  return return_value;
}

// ============================================================================
// Часть 2: SearchHandler (synapse/handlers/search.py)
// ============================================================================

SearchHandler::SearchHandler(Dependencies deps)
    : config_(deps.config),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      auth_(deps.auth),
      clock_(deps.clock),
      external_event_serializer_(deps.event_serializer),
      relations_handler_(deps.relations_handler),
      event_sources_(deps.event_sources),
      external_visibility_storage_(deps.visibility_storage),
      get_events_around_(std::move(deps.get_events_around)),
      get_current_token_(std::move(deps.get_current_token)) {
  if (clock_ == nullptr && store_ != nullptr) {
    clock_ = &store_->clock();
  }
  if (config_ == nullptr && store_ != nullptr) {
    config_ = store_->config_ptr();
  }
  if (store_ != nullptr) {
    owned_filtering_store_ =
        std::make_unique<DataStoreFilteringStoreAdapter>(store_);
  }
  if (external_visibility_storage_ == nullptr && store_ != nullptr) {
    owned_visibility_storage_ = std::make_unique<DataStoreVisibilityAdapter>(
        store_, storage_controllers_);
  }
  if (external_event_serializer_ == nullptr && store_ != nullptr) {
    owned_serializer_store_ =
        std::make_unique<DataStoreEventSerializerStoreAdapter>(store_);
    owned_serializer_auth_ =
        std::make_unique<BaseAuthEventSerializerAuthAdapter>(auth_);
    const bool msc4354 =
        config_ != nullptr ? config_->experimental.msc4354_enabled : false;
    owned_event_serializer_ =
        std::make_unique<pcp::events::EventClientSerializer>(
            owned_serializer_store_.get(), owned_serializer_auth_.get(),
            msc4354, clock_);
  }
}

SearchHandler::~SearchHandler() = default;

const pcp::VisibilityStorage& SearchHandler::visibility_storage() const {
  if (external_visibility_storage_ != nullptr) {
    return *external_visibility_storage_;
  }
  return *owned_visibility_storage_;
}

pcp::events::EventClientSerializer& SearchHandler::event_serializer() {
  if (external_event_serializer_ != nullptr) {
    return *external_event_serializer_;
  }
  return *owned_event_serializer_;
}

std::string SearchHandler::format_stream_token(
    const StreamToken& token) const {
  if (store_ != nullptr) {
    if (const auto* resolver = store_->instance_map_resolver();
        resolver != nullptr) {
      return token.to_string(*resolver);
    }
  }
  return token.to_string();
}

std::vector<std::string> SearchHandler::get_old_rooms_from_upgraded_room(
    const std::string& room_id) {
  std::vector<std::string> historical_room_ids;
  if (!store_ || !store_->state) {
    return historical_room_ids;
  }

  std::optional<pcp::Json> predecessor =
      store_->state->get_room_predecessor(room_id);
  std::unordered_set<std::string> visited{room_id};

  while (true) {
    if (!predecessor.has_value() || !predecessor->is_object()) {
      break;
    }
    auto it = predecessor->find("room_id");
    if (it == predecessor->end() || !it->is_string()) {
      break;
    }
    const std::string predecessor_room_id = it->get<std::string>();
    if (visited.contains(predecessor_room_id)) {
      break;
    }

    std::optional<pcp::Json> next_predecessor;
    try {
      next_predecessor =
          store_->state->get_room_predecessor(predecessor_room_id);
    } catch (const NotFoundError&) {
      break;
    }

    visited.insert(predecessor_room_id);
    historical_room_ids.push_back(predecessor_room_id);
    predecessor = std::move(next_predecessor);
  }

  return historical_room_ids;
}

pcp::Json SearchHandler::search(const pcp::types::Requester& requester,
                                const pcp::Json& content,
                                const std::optional<std::string>& batch) {
  if (config_ != nullptr && !config_->server.enable_search) {
    throw SynapseError(400, "Search is disabled on this homeserver");
  }

  std::optional<std::string> batch_group;
  std::optional<std::string> batch_group_key;
  std::optional<std::string> batch_token;

  if (batch.has_value() && !batch->empty()) {
    try {
      const std::string decoded = pcp::util::b64decode_unpadded_str(*batch);
      const std::size_t nl1 = decoded.find('\n');
      if (nl1 == std::string::npos) {
        throw SynapseError(400, "Invalid batch");
      }
      const std::size_t nl2 = decoded.find('\n', nl1 + 1);
      if (nl2 == std::string::npos ||
          decoded.find('\n', nl2 + 1) != std::string::npos) {
        throw SynapseError(400, "Invalid batch");
      }
      batch_group = decoded.substr(0, nl1);
      batch_group_key = decoded.substr(nl1 + 1, nl2 - nl1 - 1);
      batch_token = decoded.substr(nl2 + 1);
    } catch (const SynapseError&) {
      throw;
    } catch (const std::exception&) {
      throw SynapseError(400, "Invalid batch");
    }
  }

  search_logger()->infof(
      "Search batch properties: %s, %s, %s",
      batch_group.has_value() ? batch_group->c_str() : "None",
      batch_group_key.has_value() ? batch_group_key->c_str() : "None",
      batch_token.has_value() ? batch_token->c_str() : "None");

  if (!content.is_object() || !content.contains("search_categories") ||
      !content["search_categories"].is_object() ||
      !content["search_categories"].contains("room_events") ||
      !content["search_categories"]["room_events"].is_object()) {
    throw SynapseError(400, "Invalid search query");
  }

  const auto& room_cat = content["search_categories"]["room_events"];
  if (!room_cat.contains("search_term") || !room_cat["search_term"].is_string()) {
    throw SynapseError(400, "Invalid search query");
  }

  const std::string search_term = room_cat["search_term"].get<std::string>();

  std::vector<std::string> keys = {"content.body", "content.name",
                                   "content.topic"};
  if (room_cat.contains("keys") && room_cat["keys"].is_array()) {
    keys.clear();
    for (const auto& k : room_cat["keys"]) {
      if (k.is_string()) {
        keys.push_back(k.get<std::string>());
      }
    }
  }

  pcp::Json filter_dict = pcp::Json::object();
  if (room_cat.contains("filter") && room_cat["filter"].is_object()) {
    filter_dict = room_cat["filter"];
  }

  std::string order_by = "rank";
  if (room_cat.contains("order_by") && room_cat["order_by"].is_string()) {
    order_by = room_cat["order_by"].get<std::string>();
  }

  bool include_state = false;
  if (room_cat.contains("include_state") &&
      room_cat["include_state"].is_boolean()) {
    include_state = room_cat["include_state"].get<bool>();
  }

  bool has_event_context = false;
  std::optional<std::int64_t> before_limit;
  std::optional<std::int64_t> after_limit;
  bool include_profile = false;
  if (room_cat.contains("event_context") &&
      !room_cat["event_context"].is_null()) {
    has_event_context = true;
    const auto& ec = room_cat["event_context"];
    if (ec.is_object()) {
      before_limit = ec.value<std::int64_t>("before_limit", 5);
      after_limit = ec.value<std::int64_t>("after_limit", 5);
      include_profile = ec.value("include_profile", false);
    } else if (ec.is_boolean() && ec.get<bool>()) {
      before_limit = 5;
      after_limit = 5;
    } else {
      has_event_context = false;
    }
  }

  std::vector<std::string> group_keys;
  if (room_cat.contains("groupings") && room_cat["groupings"].is_object() &&
      room_cat["groupings"].contains("group_by") &&
      room_cat["groupings"]["group_by"].is_array()) {
    for (const auto& g : room_cat["groupings"]["group_by"]) {
      if (!g.is_object() || !g.contains("key") || !g["key"].is_string()) {
        throw SynapseError(400, "Invalid search query");
      }
      group_keys.push_back(g["key"].get<std::string>());
    }
  }

  if (order_by != "rank" && order_by != "recent") {
    throw SynapseError(400, "Invalid order by: " + order_by);
  }

  for (const auto& gk : group_keys) {
    if (gk != "room_id" && gk != "sender") {
      throw SynapseError(400, "Invalid group by keys: " + gk);
    }
  }

  return search_impl(requester, batch_group, batch_group_key, batch_token,
                     search_term, keys, filter_dict, order_by, include_state,
                     group_keys, has_event_context, before_limit, after_limit,
                     include_profile);
}

pcp::Json SearchHandler::search_impl(
    const pcp::types::Requester& requester,
    const std::optional<std::string>& batch_group,
    const std::optional<std::string>& batch_group_key,
    const std::optional<std::string>& batch_token,
    const std::string& search_term,
    const std::vector<std::string>& keys,
    const pcp::Json& filter_dict,
    const std::string& order_by,
    bool include_state,
    const std::vector<std::string>& group_keys,
    bool has_event_context,
    std::optional<std::int64_t> before_limit,
    std::optional<std::int64_t> after_limit,
    bool include_profile) {
  pcp::api::FilteringOptions filter_opts;
  if (config_ != nullptr) {
    filter_opts.msc3773_enabled = config_->experimental.msc3773_enabled;
    filter_opts.msc3874_enabled = config_->experimental.msc3874_enabled;
  }
  pcp::api::Filter search_filter(filter_dict, owned_filtering_store_.get(),
                                 filter_opts);

  const auto rooms =
      store_->roommember->get_rooms_for_local_user_where_membership_is(
          requester.user_id, {std::string(Membership::JOIN)});
  std::unordered_set<std::string> room_ids;
  room_ids.reserve(rooms.size());
  for (const auto& r : rooms) {
    room_ids.insert(r.room_id);
  }

  // Если задан поднабор комнат в фильтре — включаем также исторические комнаты
  // (predecessor) обновлённых комнат.
  if (search_filter.rooms().has_value() && !search_filter.rooms()->empty()) {
    std::vector<std::string> historical_room_ids;
    for (const auto& rid : *search_filter.rooms()) {
      auto old_ids = get_old_rooms_from_upgraded_room(rid);
      historical_room_ids.insert(historical_room_ids.end(),
                                 std::make_move_iterator(old_ids.begin()),
                                 std::make_move_iterator(old_ids.end()));
    }
    if (!historical_room_ids.empty()) {
      search_filter = search_filter.with_room_ids(historical_room_ids);
    }
  }

  room_ids = search_filter.filter_rooms(room_ids);

  if (batch_group.has_value() && *batch_group == "room_id") {
    std::unordered_set<std::string> narrowed;
    if (batch_group_key.has_value() && room_ids.contains(*batch_group_key)) {
      narrowed.insert(*batch_group_key);
    }
    room_ids = std::move(narrowed);
  }

  if (room_ids.empty()) {
    return pcp::Json{
        {"search_categories",
         {{"room_events",
           {{"results", pcp::Json::array()},
            {"count", 0},
            {"highlights", pcp::Json::array()}}}}}};
  }

  std::vector<std::string> room_id_vec(room_ids.begin(), room_ids.end());

  InternalSearchResult search_result;
  std::optional<std::map<std::string, pcp::Json>> sender_group;
  std::optional<std::string> global_next_batch;

  if (order_by == "rank") {
    auto [res, s_group] = search_by_rank(requester.user(), room_id_vec,
                                         search_term, keys, search_filter);
    search_result = std::move(res);
    sender_group = std::move(s_group);
  } else {
    auto [res, next_b] =
        search_by_recent(requester.user(), room_id_vec, search_term, keys,
                         search_filter, batch_group, batch_group_key,
                         batch_token);
    search_result = std::move(res);
    global_next_batch = std::move(next_b);
  }

  search_logger()->infof("Found %zu events to return",
                         search_result.allowed_events.size());

  std::unordered_map<std::string, EventContextData> contexts;
  if (has_event_context) {
    contexts = calculate_event_contexts(
        requester.user(), search_result.allowed_events,
        before_limit.value_or(5), after_limit.value_or(5), include_profile);
  }

  std::map<std::string, std::vector<pcp::events::EventPtr>> state_results;
  if (include_state && storage_controllers_ != nullptr &&
      storage_controllers_->state != nullptr) {
    std::unordered_set<std::string> unique_rooms;
    for (const auto& fe : search_result.allowed_events) {
      if (fe.event) {
        unique_rooms.insert(fe.event->room_id());
      }
    }
    for (const auto& rid : unique_rooms) {
      auto state_map = storage_controllers_->state->get_current_state(rid);
      std::vector<pcp::events::EventPtr> state_list;
      state_list.reserve(state_map.size());
      for (auto& [_, ev] : state_map) {
        if (ev) {
          state_list.push_back(std::move(ev));
        }
      }
      state_results.emplace(rid, std::move(state_list));
    }
  }

  // Собираем bundled aggregations для всех возвращаемых и контекстных событий.
  BundledAggregationsMap aggregations;
  if (relations_handler_ != nullptr) {
    std::vector<pcp::events::FilteredEvent> all_events_for_agg;
    for (const auto& [_, ctx] : contexts) {
      all_events_for_agg.insert(all_events_for_agg.end(),
                                ctx.events_before.begin(),
                                ctx.events_before.end());
      all_events_for_agg.insert(all_events_for_agg.end(),
                                ctx.events_after.begin(),
                                ctx.events_after.end());
    }
    all_events_for_agg.insert(all_events_for_agg.end(),
                              search_result.allowed_events.begin(),
                              search_result.allowed_events.end());
    aggregations = relations_handler_->get_bundled_aggregations(
        all_events_for_agg, requester.user_id);
  }

  // Сериализуем события с единой меткой времени для корректного поля age.
  const std::int64_t time_now = clock_ != nullptr ? clock_->time_msec() : 0;
  auto& serializer = event_serializer();
  const auto serialize_options = serializer.create_config(
      /*as_client_event=*/true, pcp::events::EventFormat::ClientV1, requester);

  std::unordered_map<std::string, pcp::Json> serialized_contexts;
  for (const auto& [eid, ctx] : contexts) {
    pcp::Json ctx_json = {
        {"events_before",
         serializer.serialize_events(ctx.events_before, time_now,
                                     serialize_options, &aggregations)},
        {"events_after",
         serializer.serialize_events(ctx.events_after, time_now,
                                     serialize_options, &aggregations)},
        {"start", ctx.start},
        {"end", ctx.end},
    };
    if (ctx.profile_info.has_value()) {
      ctx_json["profile_info"] = *ctx.profile_info;
    }
    serialized_contexts.emplace(eid, std::move(ctx_json));
  }

  pcp::Json results_json = pcp::Json::array();
  for (const auto& fe : search_result.allowed_events) {
    if (!fe.event) {
      continue;
    }
    const std::string& eid = fe.event->event_id();
    pcp::Json ctx_obj = pcp::Json::object();
    if (auto cit = serialized_contexts.find(eid);
        cit != serialized_contexts.end()) {
      ctx_obj = cit->second;
    }
    results_json.push_back(pcp::Json{
        {"rank", search_result.rank_map[eid]},
        {"result", serializer.serialize_event(fe, time_now, serialize_options,
                                              &aggregations)},
        {"context", std::move(ctx_obj)},
    });
  }

  pcp::Json highlights_json = pcp::Json::array();
  for (const auto& h : search_result.highlights) {
    highlights_json.push_back(h);
  }

  pcp::Json rooms_cat_res = {
      {"results", std::move(results_json)},
      {"count", search_result.count},
      {"highlights", std::move(highlights_json)},
  };

  if (!state_results.empty()) {
    pcp::Json state_json = pcp::Json::object();
    for (const auto& [rid, state_events] : state_results) {
      std::vector<pcp::events::FilteredEvent> wrapped;
      wrapped.reserve(state_events.size());
      for (const auto& ev : state_events) {
        if (ev && ev->is_state()) {
          wrapped.push_back(pcp::events::FilteredEvent::state(ev));
        }
      }
      state_json[rid] = serializer.serialize_events(wrapped, time_now,
                                                    serialize_options);
    }
    rooms_cat_res["state"] = std::move(state_json);
  }

  const bool want_room_group =
      std::find(group_keys.begin(), group_keys.end(), "room_id") !=
      group_keys.end();
  if (!search_result.room_groups.empty() && want_room_group) {
    pcp::Json rg = pcp::Json::object();
    for (const auto& [rid, grp] : search_result.room_groups) {
      rg[rid] = grp;
    }
    rooms_cat_res["groups"]["room_id"] = std::move(rg);
  }

  const bool want_sender_group =
      std::find(group_keys.begin(), group_keys.end(), "sender") !=
      group_keys.end();
  if (sender_group.has_value() && !sender_group->empty() && want_sender_group) {
    pcp::Json sg = pcp::Json::object();
    for (const auto& [sender, grp] : *sender_group) {
      sg[sender] = grp;
    }
    rooms_cat_res["groups"]["sender"] = std::move(sg);
  }

  if (global_next_batch.has_value()) {
    rooms_cat_res["next_batch"] = *global_next_batch;
  }

  return pcp::Json{
      {"search_categories", {{"room_events", std::move(rooms_cat_res)}}}};
}

std::vector<pcp::events::EventPtr> SearchHandler::apply_search_filter(
    const pcp::api::Filter& search_filter,
    const std::vector<pcp::events::EventPtr>& events) const {
  std::vector<pcp::api::FilterableEvent> filterable;
  filterable.reserve(events.size());
  std::unordered_map<std::string, pcp::events::EventPtr> by_id;
  by_id.reserve(events.size());
  for (const auto& ev : events) {
    if (!ev) {
      continue;
    }
    filterable.push_back(to_filterable_event(*ev));
    by_id.emplace(ev->event_id(), ev);
  }

  const auto matched = search_filter.filter_events(filterable);
  std::vector<pcp::events::EventPtr> out;
  out.reserve(matched.size());
  for (const auto& fe : matched) {
    if (fe.event_id.has_value()) {
      if (auto it = by_id.find(*fe.event_id); it != by_id.end()) {
        out.push_back(it->second);
      }
    }
  }
  return out;
}

std::pair<SearchHandler::InternalSearchResult, std::map<std::string, pcp::Json>>
SearchHandler::search_by_rank(const UserID& user,
                              const std::vector<std::string>& room_ids,
                              const std::string& search_term,
                              const std::vector<std::string>& keys,
                              const pcp::api::Filter& search_filter) {
  InternalSearchResult out;
  std::map<std::string, pcp::Json> sender_group;

  const auto search_result =
      store_->search->search_msgs(room_ids, search_term, keys);

  out.count = search_result.count;
  out.highlights.insert(search_result.highlights.begin(),
                        search_result.highlights.end());

  std::vector<pcp::events::EventPtr> raw_events;
  raw_events.reserve(search_result.results.size());
  for (const auto& r : search_result.results) {
    if (r.event) {
      out.rank_map[r.event->event_id()] = r.rank;
      raw_events.push_back(r.event);
    }
  }

  const auto filtered_events = apply_search_filter(search_filter, raw_events);

  auto events = convert_filtered_events(
      pcp::filter_and_transform_events_for_client(
          visibility_storage(), user.to_string(), filtered_events));

  std::stable_sort(
      events.begin(), events.end(),
      [&](const pcp::events::FilteredEvent& lhs,
          const pcp::events::FilteredEvent& rhs) {
        return out.rank_map[lhs.event->event_id()] >
               out.rank_map[rhs.event->event_id()];
      });

  const std::size_t limit = static_cast<std::size_t>(
      std::max<std::int64_t>(0, search_filter.limit()));
  if (events.size() > limit) {
    events.resize(limit);
  }
  out.allowed_events = std::move(events);

  for (const auto& fe : out.allowed_events) {
    const std::string& eid = fe.event->event_id();
    const std::string& rid = fe.event->room_id();
    const std::string& sender = fe.event->sender();
    const double rank = out.rank_map[eid];

    auto [rm_it, rm_inserted] = out.room_groups.try_emplace(
        rid, pcp::Json{{"results", pcp::Json::array()}, {"order", rank}});
    (void)rm_inserted;
    rm_it->second["results"].push_back(eid);

    auto [s_it, s_inserted] = sender_group.try_emplace(
        sender, pcp::Json{{"results", pcp::Json::array()}, {"order", rank}});
    (void)s_inserted;
    s_it->second["results"].push_back(eid);
  }

  return {std::move(out), std::move(sender_group)};
}

std::pair<SearchHandler::InternalSearchResult, std::optional<std::string>>
SearchHandler::search_by_recent(
    const UserID& user,
    const std::vector<std::string>& room_ids,
    const std::string& search_term,
    const std::vector<std::string>& keys,
    const pcp::api::Filter& search_filter,
    const std::optional<std::string>& batch_group,
    const std::optional<std::string>& batch_group_key,
    const std::optional<std::string>& batch_token) {
  InternalSearchResult out;
  std::optional<std::string> global_next_batch;

  const std::int64_t limit = std::max<std::int64_t>(0, search_filter.limit());
  const std::size_t limit_u = static_cast<std::size_t>(limit);

  std::optional<std::string> pagination_token = batch_token;
  std::unordered_map<std::string, std::optional<std::string>>
      event_pagination_tokens;
  int iteration = 0;

  // Ограничиваем цикл 5 итерациями, как в upstream Synapse.
  while (out.allowed_events.size() < limit_u && iteration < 5) {
    ++iteration;
    const auto search_result = store_->search->search_rooms(
        room_ids, search_term, keys, limit * 2, pagination_token);

    out.highlights.insert(search_result.highlights.begin(),
                          search_result.highlights.end());
    out.count = search_result.count;

    std::vector<pcp::events::EventPtr> raw_events;
    raw_events.reserve(search_result.results.size());
    for (const auto& r : search_result.results) {
      if (r.event) {
        const std::string& eid = r.event->event_id();
        out.rank_map[eid] = r.rank;
        event_pagination_tokens[eid] = r.pagination_token;
        raw_events.push_back(r.event);
      }
    }

    const auto filtered_events = apply_search_filter(search_filter, raw_events);

    auto events = convert_filtered_events(
        pcp::filter_and_transform_events_for_client(
            visibility_storage(), user.to_string(), filtered_events));

    for (auto& fe : events) {
      if (out.allowed_events.size() >= limit_u) {
        break;
      }
      out.allowed_events.push_back(std::move(fe));
    }

    if (static_cast<std::int64_t>(search_result.results.size()) < limit * 2) {
      break;
    }
    pagination_token = search_result.results.back().pagination_token;
  }

  for (const auto& fe : out.allowed_events) {
    const std::string& rid = fe.event->room_id();
    auto [it, inserted] = out.room_groups.try_emplace(
        rid, pcp::Json{{"results", pcp::Json::array()}});
    (void)inserted;
    it->second["results"].push_back(fe.event->event_id());
  }

  if (!out.allowed_events.empty() && out.allowed_events.size() >= limit_u) {
    const std::string& last_event_id = out.allowed_events.back().event->event_id();
    std::string last_pag_token;
    if (auto it = event_pagination_tokens.find(last_event_id);
        it != event_pagination_tokens.end() && it->second.has_value()) {
      last_pag_token = *it->second;
    }

    if (batch_group.has_value() && !batch_group->empty() &&
        batch_group_key.has_value() && !batch_group_key->empty()) {
      global_next_batch = pcp::util::b64encode_unpadded(
          *batch_group + "\n" + *batch_group_key + "\n" + last_pag_token);
    } else {
      global_next_batch = pcp::util::b64encode_unpadded(
          std::string("all\n\n") + last_pag_token);
    }

    for (auto& [rid, group] : out.room_groups) {
      group["next_batch"] = pcp::util::b64encode_unpadded(
          std::string("room_id\n") + rid + "\n" + last_pag_token);
    }
  }

  return {std::move(out), std::move(global_next_batch)};
}

SearchEventsAround SearchHandler::fetch_events_around(
    const std::string& room_id,
    const std::string& event_id,
    std::int64_t before_limit,
    std::int64_t after_limit) {
  if (get_events_around_) {
    return get_events_around_(room_id, event_id, before_limit, after_limit);
  }

  // Встроенная параметризованная SQL-реализация get_events_around поверх DataStore
  // (идентична StreamWorkerStore::get_events_around без подключения main/stream.hpp).
  using pcp::storage::LoggingTransaction;
  using pcp::storage::SqlValue;
  using pcp::storage::sql_as_int;
  using pcp::storage::sql_as_str;

  struct IdsResult {
    std::vector<std::string> before_ids;
    std::vector<std::string> after_ids;
    RoomStreamToken start_token;
    RoomStreamToken end_token;
  };

  const IdsResult ids = store_->db_pool().run_interaction(
      "get_events_around",
      [&](LoggingTransaction& txn) -> IdsResult {
        const auto row = store_->db_pool().simple_select_one_txn(
            txn, "events",
            {{"event_id", SqlValue(event_id)}, {"room_id", SqlValue(room_id)}},
            {"stream_ordering", "topological_ordering"},
            /*allow_none=*/false);
        if (!row.has_value() || row->size() < 2) {
          throw StoreError(404, "Event not found in room: " + event_id);
        }

        const std::int64_t ev_stream = sql_as_int((*row)[0]);
        const std::int64_t ev_topo = sql_as_int((*row)[1]);
        const std::int64_t safe_before = std::max<std::int64_t>(0, before_limit);
        const std::int64_t safe_after = std::max<std::int64_t>(0, after_limit);

        IdsResult res;
        res.start_token = RoomStreamToken(ev_stream, ev_topo - 1);
        res.end_token = RoomStreamToken(ev_stream, ev_topo);

        if (safe_before > 0) {
          constexpr std::string_view kBeforeSql = R"SQL(
              SELECT event.event_id, event.topological_ordering, event.stream_ordering
              FROM events AS event
              LEFT JOIN rejections USING (event_id)
              WHERE event.room_id = ?
                AND NOT event.outlier
                AND rejections.event_id IS NULL
                AND (event.topological_ordering < ?
                     OR (event.topological_ordering = ? AND event.stream_ordering <= ?))
              ORDER BY event.topological_ordering DESC, event.stream_ordering DESC
              LIMIT ?
          )SQL";
          txn.execute(kBeforeSql,
                      {SqlValue(room_id), SqlValue(ev_topo - 1),
                       SqlValue(ev_topo - 1), SqlValue(ev_stream),
                       SqlValue(safe_before)});
          const auto before_rows = txn.fetchall();
          res.before_ids.reserve(before_rows.size());
          for (const auto& r : before_rows) {
            if (r.size() >= 3) {
              res.before_ids.push_back(sql_as_str(r[0]));
              res.start_token =
                  RoomStreamToken(sql_as_int(r[2]), sql_as_int(r[1]));
            }
          }
        }

        if (safe_after > 0) {
          constexpr std::string_view kAfterSql = R"SQL(
              SELECT event.event_id, event.topological_ordering, event.stream_ordering
              FROM events AS event
              LEFT JOIN rejections USING (event_id)
              WHERE event.room_id = ?
                AND NOT event.outlier
                AND rejections.event_id IS NULL
                AND (event.topological_ordering > ?
                     OR (event.topological_ordering = ? AND event.stream_ordering > ?))
              ORDER BY event.topological_ordering ASC, event.stream_ordering ASC
              LIMIT ?
          )SQL";
          txn.execute(kAfterSql,
                      {SqlValue(room_id), SqlValue(ev_topo), SqlValue(ev_topo),
                       SqlValue(ev_stream), SqlValue(safe_after)});
          const auto after_rows = txn.fetchall();
          res.after_ids.reserve(after_rows.size());
          for (const auto& r : after_rows) {
            if (r.size() >= 3) {
              res.after_ids.push_back(sql_as_str(r[0]));
              res.end_token =
                  RoomStreamToken(sql_as_int(r[2]), sql_as_int(r[1]));
            }
          }
        }

        return res;
      });

  return SearchEventsAround{
      .events_before = store_->events_worker->get_events_as_list(
          ids.before_ids, pcp::storage::main::EventRedactBehaviour::redact,
          /*get_prev_content=*/true),
      .events_after = store_->events_worker->get_events_as_list(
          ids.after_ids, pcp::storage::main::EventRedactBehaviour::redact,
          /*get_prev_content=*/true),
      .start = ids.start_token,
      .end = ids.end_token,
  };
}

std::unordered_map<std::string, SearchHandler::EventContextData>
SearchHandler::calculate_event_contexts(
    const UserID& user,
    const std::vector<pcp::events::FilteredEvent>& allowed_events,
    std::int64_t before_limit,
    std::int64_t after_limit,
    bool include_profile) {
  StreamToken now_token = StreamToken::START();
  if (get_current_token_) {
    now_token = get_current_token_();
  } else if (event_sources_ != nullptr) {
    now_token = event_sources_->get_current_token();
  } else if (store_ != nullptr) {
    now_token = now_token.copy_and_replace(StreamKeyType::ROOM,
                                           store_->get_room_max_token());
  }

  std::unordered_map<std::string, EventContextData> contexts;

  for (const auto& event : allowed_events) {
    if (!event.event) {
      continue;
    }

    const auto res = fetch_events_around(
        event.event->room_id(), event.event->event_id(), before_limit,
        after_limit);

    search_logger()->infof("Context for search returned %zu and %zu events",
                           res.events_before.size(), res.events_after.size());

    auto events_before = convert_filtered_events(
        pcp::filter_and_transform_events_for_client(
            visibility_storage(), user.to_string(), res.events_before));
    auto events_after = convert_filtered_events(
        pcp::filter_and_transform_events_for_client(
            visibility_storage(), user.to_string(), res.events_after));

    EventContextData ctx;
    ctx.start = format_stream_token(
        now_token.copy_and_replace(StreamKeyType::ROOM, res.start));
    ctx.end = format_stream_token(
        now_token.copy_and_replace(StreamKeyType::ROOM, res.end));

    if (include_profile && storage_controllers_ != nullptr &&
        storage_controllers_->state != nullptr) {
      std::unordered_set<std::string> senders;
      for (const auto& ev : events_before) {
        if (ev.event) {
          senders.insert(ev.event->sender());
        }
      }
      senders.insert(event.event->sender());
      for (const auto& ev : events_after) {
        if (ev.event) {
          senders.insert(ev.event->sender());
        }
      }

      const std::string last_event_id =
          (!events_after.empty() && events_after.back().event)
              ? events_after.back().event->event_id()
              : event.event->event_id();

      std::vector<StateFilter::TypeStateKeyPair> types;
      types.reserve(senders.size());
      for (const auto& sender : senders) {
        types.emplace_back(std::string(EventTypes::Member), sender);
      }

      const auto state = storage_controllers_->state->get_state_for_event(
          last_event_id, StateFilter::from_types(types));

      pcp::Json profile_info = pcp::Json::object();
      for (const auto& [_, s] : state) {
        if (!s || s->type() != EventTypes::Member || !s->state_key().has_value()) {
          continue;
        }
        const std::string& sk = *s->state_key();
        if (!senders.contains(sk)) {
          continue;
        }
        pcp::Json dn = nullptr;
        pcp::Json av = nullptr;
        if (s->content().is_object()) {
          if (auto it = s->content().find("displayname");
              it != s->content().end()) {
            dn = *it;
          }
          if (auto it = s->content().find("avatar_url");
              it != s->content().end()) {
            av = *it;
          }
        }
        profile_info[sk] = pcp::Json{
            {"displayname", std::move(dn)},
            {"avatar_url", std::move(av)},
        };
      }
      ctx.profile_info = std::move(profile_info);
    }

    ctx.events_before = std::move(events_before);
    ctx.events_after = std::move(events_after);
    contexts.emplace(event.event->event_id(), std::move(ctx));
  }

  return contexts;
}

// ============================================================================
// Часть 3: ThreadSubscriptionsHandler (synapse/handlers/thread_subscriptions.py)
// ============================================================================

ThreadSubscriptionsHandler::ThreadSubscriptionsHandler(Dependencies deps)
    : store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      auth_(deps.auth),
      notifier_(deps.notifier),
      external_visibility_storage_(deps.visibility_storage),
      get_event_(std::move(deps.get_event)) {
  if (external_visibility_storage_ == nullptr && store_ != nullptr) {
    owned_visibility_storage_ = std::make_unique<DataStoreVisibilityAdapter>(
        store_, storage_controllers_);
  }
}

ThreadSubscriptionsHandler::~ThreadSubscriptionsHandler() = default;

const pcp::VisibilityStorage& ThreadSubscriptionsHandler::visibility_storage()
    const {
  if (external_visibility_storage_ != nullptr) {
    return *external_visibility_storage_;
  }
  return *owned_visibility_storage_;
}

std::optional<pcp::events::FilteredEvent>
ThreadSubscriptionsHandler::fetch_event_for_user(const UserID& user_id,
                                                 const std::string& room_id,
                                                 const std::string& event_id) {
  if (get_event_) {
    return get_event_(user_id, room_id, event_id);
  }
  return default_get_event_for_user(*store_, visibility_storage(), user_id,
                                    room_id, event_id);
}

std::optional<pcp::storage::main::ThreadSubscription>
ThreadSubscriptionsHandler::get_thread_subscription_settings(
    const UserID& user_id,
    const std::string& room_id,
    const std::string& thread_root_event_id) {
  std::optional<pcp::events::FilteredEvent> event;
  try {
    event = fetch_event_for_user(user_id, room_id, thread_root_event_id);
    if (!event.has_value() || !event->event) {
      throw NotFoundError("No such thread root");
    }
  } catch (const AuthError&) {
    throw NotFoundError("No such thread root");
  }

  return store_->msc.thread_subscriptions->get_subscription_for_thread(
      user_id.to_string(), event->event->room_id(), thread_root_event_id);
}

std::optional<std::int64_t> ThreadSubscriptionsHandler::subscribe_user_to_thread(
    const UserID& user_id,
    const std::string& room_id,
    const std::string& thread_root_event_id,
    const std::optional<std::string>& automatic_event_id) {
  try {
    const auto thread_root_event =
        fetch_event_for_user(user_id, room_id, thread_root_event_id);
    if (!thread_root_event.has_value() || !thread_root_event->event) {
      throw NotFoundError("No such thread root");
    }
  } catch (const AuthError&) {
    thread_subs_logger()->info(
        "rejecting thread subscriptions change (thread not accessible)");
    throw NotFoundError("No such thread root");
  }

  std::optional<EventOrderings> automatic_event_orderings;
  if (automatic_event_id.has_value() && !automatic_event_id->empty()) {
    const auto autosub_cause_event =
        fetch_event_for_user(user_id, room_id, *automatic_event_id);
    if (!autosub_cause_event.has_value() || !autosub_cause_event->event) {
      throw NotFoundError("Automatic subscription event not found");
    }

    const auto relation =
        pcp::events::relation_from_event(*autosub_cause_event->event);
    if (!relation.has_value() || relation->rel_type != RelationTypes::THREAD ||
        relation->parent_id != thread_root_event_id) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "Automatic subscription must use an event in the thread",
          Codes::MSC4306_NOT_IN_THREAD);
    }

    automatic_event_orderings =
        event_orderings_from_event_base(*autosub_cause_event->event);
  }

  const auto outcome =
      store_->msc.thread_subscriptions->subscribe_user_to_thread(
          user_id.to_string(), room_id, thread_root_event_id,
          automatic_event_orderings);

  if (std::holds_alternative<
          pcp::storage::main::AutomaticSubscriptionConflicted>(outcome)) {
    throw SynapseError(
        HttpStatus::CONFLICT,
        "Automatic subscription obsoleted by an unsubscription request.",
        Codes::MSC4306_CONFLICTING_UNSUBSCRIPTION);
  }

  if (const auto* stream_id = std::get_if<std::int64_t>(&outcome)) {
    if (notifier_ != nullptr) {
      notifier_->on_new_event(StreamKeyType::THREAD_SUBSCRIPTIONS, *stream_id,
                              std::vector<std::string>{user_id.to_string()});
    }
    return *stream_id;
  }

  return std::nullopt;
}

std::optional<std::int64_t>
ThreadSubscriptionsHandler::unsubscribe_user_from_thread(
    const UserID& user_id,
    const std::string& room_id,
    const std::string& thread_root_event_id) {
  std::optional<pcp::events::FilteredEvent> event;
  try {
    event = fetch_event_for_user(user_id, room_id, thread_root_event_id);
    if (!event.has_value() || !event->event) {
      throw NotFoundError("No such thread root");
    }
  } catch (const AuthError&) {
    thread_subs_logger()->info(
        "rejecting thread subscriptions change (thread not accessible)");
    throw NotFoundError("No such thread root");
  }

  const auto outcome =
      store_->msc.thread_subscriptions->unsubscribe_user_from_thread(
          user_id.to_string(), event->event->room_id(), thread_root_event_id);

  if (outcome.has_value() && notifier_ != nullptr) {
    notifier_->on_new_event(StreamKeyType::THREAD_SUBSCRIPTIONS, *outcome,
                            std::vector<std::string>{user_id.to_string()});
  }

  return outcome;
}

}  // namespace pcp::handlers
