// Реализация обработчиков чтения состояния комнат (MessageHandler) и полного
// конвейера создания, валидации, дедупликации, авторизации, сохранения и
// уведомления о клиентских событиях (EventCreationHandler), а также внутренних
// мостов изоляции main/state.hpp для pagination_events.cpp.
//
// Полный перевод synapse/handlers/message.py (2527 строк) Matrix Synapse v1.167.1
// в C++23 в пространстве имён pcp::handlers.

#include "pcp/handlers/message.hpp"
#include "pcp/handlers/pagination_events.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/auth_blocking.hpp"
#include "pcp/appservice/appservice.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/event_auth.hpp"
#include "pcp/events/helpers.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/server_notices/server_notices.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/event_push_actions.hpp"
#include "pcp/storage/databases/main/events.hpp"
#include "pcp/storage/databases/main/events_bg_updates.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/storage/databases/state/store.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/visibility.hpp"

#include <algorithm>
#include <chrono>
#include <exception>
#include <random>
#include <set>
#include <stdexcept>
#include <thread>
#include <unordered_set>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> message_logger() {
  return pcp::logging::get_logger("synapse.handlers.message");
}

pcp::api::AuthRequester to_auth_requester(
    const pcp::types::Requester& requester) {
  pcp::api::AuthRequester out;
  out.user_id = requester.user_id;
  out.access_token_id = requester.access_token_id;
  out.is_guest = requester.is_guest;
  out.scope.insert(requester.scope.begin(), requester.scope.end());
  out.shadow_banned = requester.shadow_banned;
  out.device_id = requester.device_id;
  out.app_service_id = requester.app_service_id;
  out.authenticated_entity = requester.authenticated_entity;
  return out;
}

pcp::api::AuthBlockingRequester to_auth_blocking_requester(
    const pcp::types::Requester& requester) {
  pcp::api::AuthBlockingRequester out;
  out.authenticated_entity = requester.authenticated_entity;
  out.app_service_id = requester.app_service_id;
  return out;
}

pcp::api::RatelimitRequester to_ratelimit_requester(
    const pcp::types::Requester& requester) {
  pcp::api::RatelimitRequester out;
  out.user_id = requester.user_id;
  out.authenticated_entity = requester.authenticated_entity;
  out.app_service_id = requester.app_service_id;
  return out;
}

bool default_is_mine_id(std::string_view entity_id,
                        std::string_view server_name) {
  if (server_name.empty()) {
    return false;
  }
  const std::size_t colon = entity_id.find(':');
  if (colon == std::string_view::npos || colon + 1 >= entity_id.size()) {
    return false;
  }
  return entity_id.substr(colon + 1) == server_name;
}

// Подсчитывает количество кодовых точек UTF-8 в строке (соответствует Python len(str)).
std::size_t utf8_codepoint_length(std::string_view s) noexcept {
  std::size_t count = 0;
  for (unsigned char c : s) {
    if ((c & 0xC0U) != 0x80U) {
      ++count;
    }
  }
  return count;
}

// Выполняет Python-подстановку `%(consent_uri)s` и экранированного `%%`.
std::string format_consent_error_message(std::string_view tmpl,
                                         std::string_view consent_uri) {
  std::string out;
  out.reserve(tmpl.size() + consent_uri.size());
  constexpr std::string_view kPlaceholder = "%(consent_uri)s";

  std::size_t i = 0;
  while (i < tmpl.size()) {
    if (tmpl.substr(i, kPlaceholder.size()) == kPlaceholder) {
      out.append(consent_uri);
      i += kPlaceholder.size();
    } else if (i + 1 < tmpl.size() && tmpl[i] == '%' && tmpl[i + 1] == '%') {
      out.push_back('%');
      i += 2;
    } else {
      out.push_back(tmpl[i]);
      ++i;
    }
  }
  return out;
}

// Адаптер DataStore + StorageControllers к pcp::VisibilityStorage.
class HandlersDataStoreVisibilityStorage final : public pcp::VisibilityStorage {
 public:
  HandlersDataStoreVisibilityStorage(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers,
      pcp::util::Clock* clock)
      : store_(std::move(store)),
        controllers_(std::move(controllers)),
        clock_(clock) {}

  [[nodiscard]] const pcp::util::Clock& clock() const override {
    if (clock_ != nullptr) {
      return *clock_;
    }
    if (store_) {
      return store_->clock();
    }
    throw std::logic_error("VisibilityStorage clock is not available");
  }

  [[nodiscard]] bool msc4354_enabled() const noexcept override {
    return store_ ? store_->config().experimental.msc4354_enabled : false;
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
      return std::unordered_map<std::string, bool>(erased.begin(), erased.end());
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

  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids,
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
          pcp::storage::main::EventRedactBehaviour::redact,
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
      return controllers_->state->get_state_ids_for_events(
          event_ids, state_filter);
    }
    return {};
  }

  [[nodiscard]] std::optional<pcp::ServerAclEvaluator> get_server_acl_for_room(
      std::string_view room_id) const override {
    if (controllers_ && controllers_->state) {
      const auto acl_event = controllers_->state->get_current_state_event(
          std::string(room_id), std::string(pcp::api::EventTypes::ServerACL), "");
      if (acl_event) {
        return pcp::server_acl_evaluator_from_event(*acl_event);
      }
    }
    return std::nullopt;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers_;
  pcp::util::Clock* clock_ = nullptr;
};

// Адаптер DataStore к pcp::events::BundledAggregationsStoreInterface.
class DataStoreBundledAggregationsStore final
    : public pcp::events::BundledAggregationsStoreInterface {
 public:
  explicit DataStoreBundledAggregationsStore(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::unordered_set<std::string> ignored_users(
      const std::string& user_id) override {
    if (store_ && store_->account_data) {
      const auto ignored = store_->account_data->ignored_users(user_id);
      return std::unordered_set<std::string>(ignored.begin(), ignored.end());
    }
    return {};
  }

  std::unordered_map<std::string, pcp::events::ThreadAggregation>
  get_threads_for_events(
      const std::unordered_map<std::string, pcp::events::EventPtr>& events_by_id,
      const std::unordered_map<std::string, std::string>& relations_by_id,
      const std::string& user_id,
      const std::unordered_set<std::string>& ignored_users_set) override {
    (void)relations_by_id;
    if (!store_ || !store_->relations || events_by_id.empty()) {
      return {};
    }

    std::vector<std::string> event_ids;
    event_ids.reserve(events_by_id.size());
    for (const auto& [eid, _] : events_by_id) {
      event_ids.push_back(eid);
    }

    const auto summaries = store_->relations->get_thread_summaries(event_ids);
    std::vector<std::string> threaded_ids;
    for (const auto& [eid, summary_opt] : summaries) {
      if (summary_opt.has_value() && summary_opt->latest_event) {
        threaded_ids.push_back(eid);
      }
    }
    if (threaded_ids.empty()) {
      return {};
    }

    const auto participated =
        store_->relations->get_threads_participated(threaded_ids, user_id);

    std::map<std::pair<std::string, std::string>, std::int64_t> ignored_counts;
    if (!ignored_users_set.empty()) {
      const std::set<std::string> ignored_ordered(
          ignored_users_set.begin(), ignored_users_set.end());
      ignored_counts = store_->relations->get_threaded_messages_per_user(
          threaded_ids, ignored_ordered);
    }

    std::unordered_map<std::string, pcp::events::ThreadAggregation> result;
    for (const auto& eid : threaded_ids) {
      const auto sit = summaries.find(eid);
      if (sit == summaries.end() || !sit->second.has_value()) {
        continue;
      }
      std::int64_t count = sit->second->count;
      for (const auto& ignored_uid : ignored_users_set) {
        const auto cit = ignored_counts.find({eid, ignored_uid});
        if (cit != ignored_counts.end()) {
          count -= cit->second;
        }
      }
      if (count <= 0) {
        continue;
      }

      const auto latest = sit->second->latest_event;
      if (!latest) {
        continue;
      }
      const auto pit = participated.find(eid);
      const bool user_part = (pit != participated.end()) && pit->second;
      result.emplace(
          eid, pcp::events::ThreadAggregation(latest, count, user_part));
    }

    return result;
  }

  std::unordered_map<std::string, std::vector<pcp::events::EventPtr>>
  get_references_for_events(
      const std::vector<std::string>& event_ids,
      const std::unordered_set<std::string>& ignored_users_set) override {
    if (!store_ || !store_->relations || !store_->events_worker ||
        event_ids.empty()) {
      return {};
    }

    const auto refs = store_->relations->get_references_for_events(event_ids);
    std::vector<std::string> ref_event_ids;
    for (const auto& [_, related_list] : refs) {
      for (const auto& rel : related_list) {
        if (!ignored_users_set.contains(rel.sender)) {
          ref_event_ids.push_back(rel.event_id);
        }
      }
    }
    if (ref_event_ids.empty()) {
      return {};
    }

    const auto fetched = store_->events_worker->get_events(ref_event_ids);
    std::unordered_map<std::string, std::vector<pcp::events::EventPtr>> out;
    for (const auto& [parent_id, related_list] : refs) {
      std::vector<pcp::events::EventPtr> events_list;
      for (const auto& rel : related_list) {
        if (ignored_users_set.contains(rel.sender)) {
          continue;
        }
        const auto fit = fetched.find(rel.event_id);
        if (fit != fetched.end() && fit->second) {
          events_list.push_back(fit->second);
        }
      }
      if (!events_list.empty()) {
        out.emplace(parent_id, std::move(events_list));
      }
    }
    return out;
  }

  std::unordered_map<std::string, pcp::events::EventPtr> get_applicable_edits(
      const std::vector<std::string>& event_ids) override {
    if (!store_ || !store_->relations || event_ids.empty()) {
      return {};
    }
    return store_->relations->get_applicable_edits(event_ids);
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Адаптер pcp::state::EventContext к pcp::push::PushEventContext для BulkPushRuleEvaluator.
class StateEventContextPushAdapter final : public pcp::push::PushEventContext {
 public:
  explicit StateEventContextPushAdapter(const pcp::state::EventContext* ctx)
      : ctx_(ctx) {}

  [[nodiscard]] std::optional<std::string> rejected() const override {
    return ctx_ != nullptr ? ctx_->rejected : std::nullopt;
  }

  [[nodiscard]] pcp::types::StateMap<std::string> get_prev_state_ids(
      const pcp::types::StateFilter& state_filter) const override {
    if (ctx_ == nullptr) {
      return {};
    }
    return ctx_->get_prev_state_ids(state_filter);
  }

 private:
  const pcp::state::EventContext* ctx_ = nullptr;
};

// Захватывает read/write блокировку через LockStore (резервный вариант при отсутствии WorkerLocksHandler).
std::shared_ptr<void> acquire_lock_store_rw_fallback(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    pcp::util::Clock* clock,
    const std::string& lock_name,
    const std::string& lock_key,
    bool write) {
  if (!store || !store->locks) {
    return nullptr;
  }
  constexpr int kMaxAttempts = 1200;
  for (int attempt = 0; attempt < kMaxAttempts; ++attempt) {
    if (auto lock = store->locks->try_acquire_read_write_lock(
            lock_name, lock_key, write)) {
      lock->enter();
      return std::shared_ptr<void>(
          new pcp::storage::main::ScopedLock(std::move(lock)),
          [](void* ptr) {
            delete static_cast<pcp::storage::main::ScopedLock*>(ptr);
          });
    }
    if (clock != nullptr) {
      clock->sleep(0.1);
    } else {
      std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
  }
  throw pcp::api::SynapseError(
      503, "Timed out waiting for lock " + lock_name + ":" + lock_key);
}

// Копирует все сохранённые внутренние метаданные из исходного события в новый построитель.
void copy_internal_metadata(const pcp::events::EventInternalMetadata& src,
                            pcp::events::EventInternalMetadata& dst) {
  dst.set_outlier(src.is_outlier());
  if (auto v = src.get_out_of_band_membership(); v.has_value()) {
    dst.set_out_of_band_membership(*v);
  }
  if (auto v = src.get_send_on_behalf_of(); v.has_value()) {
    dst.set_send_on_behalf_of(*v);
  }
  if (auto v = src.get_recheck_redaction(); v.has_value()) {
    dst.set_recheck_redaction(*v);
  }
  if (auto v = src.get_soft_failed(); v.has_value()) {
    dst.set_soft_failed(*v);
  }
  if (auto v = src.get_proactively_send(); v.has_value()) {
    dst.set_proactively_send(*v);
  }
  if (auto v = src.get_redacted(); v.has_value()) {
    dst.set_redacted(*v);
  }
  if (auto v = src.txn_id(); v.has_value()) {
    dst.set_txn_id(*v);
  }
  if (auto v = src.delay_id(); v.has_value()) {
    dst.set_delay_id(*v);
  }
  if (auto v = src.token_id(); v.has_value()) {
    dst.set_token_id(*v);
  }
  if (auto v = src.device_id(); v.has_value()) {
    dst.set_device_id(*v);
  }
}

}  // namespace

// ============================================================================
// Реализация внутренних мостов detail::* для pagination_events.cpp
// (изолируют main/state.hpp от main/stream.hpp)
// ============================================================================

namespace detail {

std::unordered_set<std::string>
controllers_get_current_hosts_in_room_or_partial_state_approximation(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& room_id) {
  if (!controllers || !controllers->state) {
    return {};
  }
  const auto hosts =
      controllers->state
          ->get_current_hosts_in_room_or_partial_state_approximation(room_id);
  return std::unordered_set<std::string>(hosts.begin(), hosts.end());
}

pcp::types::StateMap<std::string> controllers_get_state_ids_for_event(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& event_id,
    const pcp::types::StateFilter& state_filter,
    bool await_full_state) {
  if (!controllers || !controllers->state) {
    return {};
  }
  return controllers->state->get_state_ids_for_event(
      event_id, state_filter, await_full_state);
}

void controllers_purge_history(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& room_id,
    const std::string& token,
    bool delete_local_events) {
  if (!controllers || !controllers->purge_events) {
    throw pcp::api::SynapseError(
        500, "PurgeEventsStorageController is not configured");
  }
  controllers->purge_events->purge_history(room_id, token, delete_local_events);
}

void controllers_purge_room(
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    const std::string& room_id) {
  if (!controllers || !controllers->purge_events) {
    throw pcp::api::SynapseError(
        500, "PurgeEventsStorageController is not configured");
  }
  controllers->purge_events->purge_room(room_id);
}

std::shared_ptr<pcp::VisibilityStorage> make_datastore_visibility_storage(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
        controllers,
    pcp::util::Clock* clock) {
  return std::make_shared<HandlersDataStoreVisibilityStorage>(
      store, controllers, clock);
}

pcp::events::BundledAggregationsMap compute_bundled_aggregations_from_store(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::vector<pcp::events::FilteredEvent>& filtered_events,
    const std::string& user_id) {
  if (!store || filtered_events.empty()) {
    return {};
  }
  DataStoreBundledAggregationsStore agg_store(store);
  return pcp::events::get_bundled_aggregations(
      agg_store, filtered_events, user_id);
}

void server_notices_on_user_syncing(
    const std::shared_ptr<pcp::server_notices::WorkerServerNoticesSender>&
        sender,
    const std::string& user_id) {
  if (sender) {
    sender->on_user_syncing(user_id);
  }
}

SpamStateEventCheckOutcome spam_checker_user_may_send_state_event(
    const std::shared_ptr<pcp::module_api::SpamCheckerModuleApiCallbacks>&
        spam_checker,
    const std::string& user_id,
    const std::string& room_id,
    const std::string& event_type,
    const std::string& state_key,
    const pcp::Json& content) {
  SpamStateEventCheckOutcome out;
  if (!spam_checker) {
    return out;
  }
  const auto res = spam_checker->user_may_send_state_event(
      user_id, room_id, event_type, state_key, content);
  if (const auto* err_pair =
          std::get_if<pcp::module_api::SpamErrorPair>(&res)) {
    out.is_spam = true;
    out.errcode = std::string(pcp::api::errcode_to_string(err_pair->first));
    out.additional_fields = err_pair->second;
  }
  return out;
}

void event_creation_validate_builder_from_dict(
    EventCreationHandler& handler,
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& key_values) {
  if (!handler.event_builder_factory()) {
    throw pcp::api::SynapseError(500, "EventBuilderFactory is not configured");
  }
  const auto builder =
      handler.event_builder_factory()->for_room_version(room_version, key_values);
  handler.validator().validate_builder(builder);
}

std::pair<pcp::events::EventPtr, pcp::state::UnpersistedEventContext>
event_creation_create_event(EventCreationHandler& handler,
                            const pcp::types::Requester& requester,
                            const pcp::Json& event_dict) {
  auto [ev, ctx] = handler.create_event(requester, event_dict);
  return {std::move(ev), std::move(ctx.as_unpersisted())};
}

std::pair<pcp::events::EventPtr, std::int64_t>
event_creation_create_and_send_nonmember_event(
    EventCreationHandler& handler,
    const pcp::types::Requester& requester,
    const pcp::Json& event_dict,
    const std::optional<std::string>& txn_id,
    const std::optional<std::string>& delay_id) {
  return handler.create_and_send_nonmember_event(
      requester,
      event_dict,
      /*prev_event_ids=*/std::nullopt,
      /*state_event_ids=*/std::nullopt,
      /*ratelimit=*/true,
      txn_id,
      /*ignore_shadow_ban=*/false,
      /*outlier=*/false,
      /*depth=*/std::nullopt,
      /*prev_state_events=*/std::nullopt,
      delay_id);
}

}  // namespace detail

// ============================================================================
// CreatedEventContext
// ============================================================================

pcp::state::UnpersistedEventContext& CreatedEventContext::as_unpersisted() {
  return std::get<pcp::state::UnpersistedEventContext>(variant_);
}

const pcp::state::UnpersistedEventContext& CreatedEventContext::as_unpersisted()
    const {
  return std::get<pcp::state::UnpersistedEventContext>(variant_);
}

pcp::state::EventContext& CreatedEventContext::as_persisted() {
  return std::get<pcp::state::EventContext>(variant_);
}

const pcp::state::EventContext& CreatedEventContext::as_persisted() const {
  return std::get<pcp::state::EventContext>(variant_);
}

pcp::state::StateMap CreatedEventContext::get_prev_state_ids(
    const std::optional<pcp::types::StateFilter>& state_filter) const {
  return std::visit(
      [&state_filter](const auto& ctx) -> pcp::state::StateMap {
        return ctx.get_prev_state_ids(state_filter);
      },
      variant_);
}

void CreatedEventContext::set_app_service_id(
    std::optional<std::string> app_service_id) {
  std::visit(
      [&app_service_id](auto& ctx) {
        ctx.app_service_id = std::move(app_service_id);
      },
      variant_);
}

const std::optional<std::string>& CreatedEventContext::app_service_id()
    const noexcept {
  return std::visit(
      [](const auto& ctx) -> const std::optional<std::string>& {
        return ctx.app_service_id;
      },
      variant_);
}

pcp::state::EventContext CreatedEventContext::persist(
    const pcp::events::EventBase& event) {
  if (auto* unpersisted =
          std::get_if<pcp::state::UnpersistedEventContext>(&variant_)) {
    return unpersisted->persist(event);
  }
  return std::get<pcp::state::EventContext>(variant_);
}

// ============================================================================
// 1. MessageHandler (synapse/handlers/message.py:102-479)
// ============================================================================

MessageHandler::MessageHandler(MessageHandlerDeps deps)
    : config_(deps.config),
      clock_(deps.clock),
      auth_(std::move(deps.auth)),
      state_(std::move(deps.state_handler)),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      event_serializer_(std::move(deps.event_serializer)),
      pagination_handler_(deps.pagination_handler),
      event_handler_(deps.event_handler),
      server_name_(std::move(deps.server_name)),
      hooks_(std::move(deps.hooks)),
      hs_(deps.hs),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  if (config_ != nullptr) {
    if (server_name_.empty()) {
      server_name_ = config_->server.server_name;
    }
    ephemeral_events_enabled_ = config_->server.enable_ephemeral_messages;

    if (!config_->worker.worker_app.has_value()) {
      auto alive = alive_;
      dispatch_background("_schedule_next_expiry", [this, alive]() {
        if (!alive->load(std::memory_order_acquire)) {
          return;
        }
        _schedule_next_expiry();
      });
    }
  }
}

MessageHandler::~MessageHandler() {
  shutdown();
}

void MessageHandler::shutdown() {
  if (alive_) {
    alive_->store(false, std::memory_order_release);
  }
  {
    std::lock_guard<std::mutex> lock(expiry_mutex_);
    if (scheduled_expiry_) {
      if (clock_ != nullptr) {
        clock_->cancel_call_later(scheduled_expiry_, /*ignore_errs=*/true);
      } else {
        try {
          scheduled_expiry_->cancel();
        } catch (...) {
        }
      }
      scheduled_expiry_.reset();
    }
  }

  std::vector<std::future<void>> pending;
  {
    std::lock_guard<std::mutex> lock(bg_futures_mutex_);
    pending = std::move(bg_futures_);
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

void MessageHandler::dispatch_background(const std::string& desc,
                                         std::function<void()> task) {
  if (hooks_.run_background_process) {
    hooks_.run_background_process(desc, std::move(task));
    return;
  }
  auto fut = pcp::metrics::run_as_background_process_async(
      desc, server_name_, std::move(task));
  std::lock_guard<std::mutex> lock(bg_futures_mutex_);
  std::erase_if(bg_futures_, [](const std::future<void>& f) {
    return !f.valid() ||
           f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
  });
  bg_futures_.push_back(std::move(fut));
}

pcp::events::EventPtr MessageHandler::get_room_data(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const std::string& event_type,
    const std::string& state_key) {
  if (!auth_ || !storage_controllers_ || !storage_controllers_->state) {
    throw pcp::api::SynapseError(
        500, "MessageHandler dependencies are not configured");
  }

  const auto [membership, membership_event_id] =
      auth_->check_user_in_room_or_world_readable(
          room_id, to_auth_requester(requester), /*allow_departed_users=*/true);

  if (membership == pcp::api::Membership::JOIN) {
    return storage_controllers_->state->get_current_state_event(
        room_id, event_type, state_key);
  }
  if (membership == pcp::api::Membership::LEAVE) {
    if (!membership_event_id.has_value()) {
      throw std::logic_error(
          "check_user_in_room_or_world_readable returned invalid data");
    }
    const pcp::types::StateKey key{event_type, state_key};
    const auto room_state = storage_controllers_->state->get_state_for_events(
        {*membership_event_id}, pcp::types::StateFilter::from_types({key}));
    const auto rit = room_state.find(*membership_event_id);
    if (rit == room_state.end()) {
      return nullptr;
    }
    const auto kit = rit->second.find(key);
    return kit != rit->second.end() ? kit->second : nullptr;
  }

  message_logger()->error(
      "Attempted to retrieve data from a room for a user that has never been in it. "
      "This should not have happened.");
  throw pcp::api::UnstableSpecAuthError(
      403, "User not in room", pcp::api::Codes::NOT_JOINED);
}

std::vector<pcp::Json> MessageHandler::get_state_events(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const std::optional<pcp::types::StateFilter>& state_filter_opt,
    const std::optional<pcp::types::StreamToken>& at_token) {
  if (!store_ || !storage_controllers_ || !storage_controllers_->state) {
    throw pcp::api::SynapseError(
        500, "MessageHandler dependencies are not configured");
  }

  const pcp::types::StateFilter state_filter =
      state_filter_opt.has_value() ? *state_filter_opt
                                   : pcp::types::StateFilter::all();
  const std::string user_id = requester.user().to_string();

  std::vector<pcp::events::EventPtr> state_events;

  if (at_token.has_value()) {
    const auto last_event_id =
        store_->get_last_event_id_in_room_before_stream_ordering(
            room_id, at_token->room_key);

    if (!last_event_id.has_value()) {
      throw pcp::api::NotFoundError(
          "Can't find event for token " + at_token->to_string());
    }

    if (!_user_can_see_state_at_event(user_id, room_id, *last_event_id)) {
      throw pcp::api::AuthError(
          403,
          "User " + user_id + " not allowed to view events in room " + room_id +
              " at token " + at_token->to_string());
    }

    const auto room_state_events =
        storage_controllers_->state->get_state_for_events(
            {*last_event_id}, state_filter);
    const auto it = room_state_events.find(*last_event_id);
    if (it != room_state_events.end()) {
      state_events.reserve(it->second.size());
      for (const auto& [_, ev] : it->second) {
        if (ev) {
          state_events.push_back(ev);
        }
      }
    }
  } else {
    if (!auth_) {
      throw pcp::api::SynapseError(500, "BaseAuth is not configured");
    }
    const auto [membership, membership_event_id] =
        auth_->check_user_in_room_or_world_readable(
            room_id,
            to_auth_requester(requester),
            /*allow_departed_users=*/true);

    if (membership == pcp::api::Membership::JOIN) {
      const auto state_ids =
          storage_controllers_->state->get_current_state_ids(
              room_id, state_filter);
      std::vector<std::string> ids;
      ids.reserve(state_ids.size());
      for (const auto& [_, eid] : state_ids) {
        ids.push_back(eid);
      }
      if (store_->events_worker && !ids.empty()) {
        const auto room_state = store_->events_worker->get_events(ids);
        state_events.reserve(room_state.size());
        for (const auto& [_, ev] : room_state) {
          if (ev) {
            state_events.push_back(ev);
          }
        }
      }
    } else if (membership == pcp::api::Membership::LEAVE) {
      if (!membership_event_id.has_value()) {
        throw std::logic_error(
            "check_user_in_room_or_world_readable returned invalid data");
      }
      const auto room_state_events =
          storage_controllers_->state->get_state_for_events(
              {*membership_event_id}, state_filter);
      const auto it = room_state_events.find(*membership_event_id);
      if (it != room_state_events.end()) {
        state_events.reserve(it->second.size());
        for (const auto& [_, ev] : it->second) {
          if (ev) {
            state_events.push_back(ev);
          }
        }
      }
    }
  }

  std::vector<pcp::events::FilteredEvent> filtered;
  filtered.reserve(state_events.size());
  for (const auto& ev : state_events) {
    filtered.push_back(pcp::events::FilteredEvent::state(ev));
  }

  const std::int64_t time_now = clock_ != nullptr ? clock_->time_msec() : 0;
  if (event_serializer_) {
    const auto serialize_cfg = event_serializer_->create_config(
        /*as_client_event=*/true,
        pcp::events::EventFormat::ClientV1,
        requester);
    return event_serializer_->serialize_events(
        filtered, time_now, serialize_cfg);
  }

  std::vector<pcp::Json> out;
  out.reserve(filtered.size());
  for (const auto& fe : filtered) {
    if (fe.event) {
      out.push_back(fe.event->get_dict());
    }
  }
  return out;
}

bool MessageHandler::_user_can_see_state_at_event(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& event_id) {
  if (!storage_controllers_ || !storage_controllers_->state) {
    return false;
  }

  const auto state_map = storage_controllers_->state->get_state_for_event(
      event_id,
      pcp::types::StateFilter::from_types({
          {std::string(pcp::api::EventTypes::Member), user_id},
          {std::string(pcp::api::EventTypes::RoomHistoryVisibility), ""},
      }));

  std::optional<std::string> membership;
  const auto mit =
      state_map.find({std::string(pcp::api::EventTypes::Member), user_id});
  if (mit != state_map.end() && mit->second) {
    membership = mit->second->membership();
  }

  if (membership == pcp::api::Membership::JOIN) {
    return true;
  }

  const std::string visibility =
      pcp::get_effective_room_visibility_from_state(state_map);

  if (visibility == pcp::api::HistoryVisibility::JOINED) {
    return false;
  }

  if (membership == pcp::api::Membership::INVITE) {
    return true;
  }

  if (visibility == pcp::api::HistoryVisibility::INVITED) {
    return false;
  }

  if (visibility == pcp::api::HistoryVisibility::WORLD_READABLE) {
    return true;
  }

  // Для SHARED пользователь может видеть историю, если впоследствии вступил в комнату.
  if (!store_ || !store_->roommember) {
    return false;
  }
  const auto [current_membership, _ev_id] =
      store_->roommember->get_local_current_membership_for_user_in_room(
          user_id, room_id);
  return current_membership == pcp::api::Membership::JOIN;
}

pcp::Json MessageHandler::get_joined_members(
    const pcp::types::Requester& requester,
    const std::string& room_id) {
  if (!requester.app_service_id.has_value()) {
    if (!auth_) {
      throw pcp::api::SynapseError(500, "BaseAuth is not configured");
    }
    const auto [membership, _ev_id] =
        auth_->check_user_in_room_or_world_readable(
            room_id,
            to_auth_requester(requester),
            /*allow_departed_users=*/true);
    if (membership != pcp::api::Membership::JOIN) {
      throw pcp::api::SynapseError(
          403,
          "Getting joined members while not being a current member of the room is forbidden.",
          pcp::api::Codes::FORBIDDEN);
    }
  }

  if (!storage_controllers_ || !storage_controllers_->state) {
    throw pcp::api::SynapseError(
        500, "StateStorageController is not configured");
  }

  const auto users_with_profile =
      storage_controllers_->state->get_users_in_room_with_profiles(room_id);

  // Для AppService проверяем, состоит ли его бот в комнате или есть ли в комнате
  // хотя бы один пользователь, входящий в пространство имён данного AS.
  if (requester.app_service_id.has_value() && store_ && store_->appservice) {
    const auto as_cfg =
        store_->appservice->get_app_service_by_id(*requester.app_service_id);
    if (as_cfg.has_value()) {
      const auto app_service =
          pcp::appservice::ApplicationService::from_config(*as_cfg, clock_);
      const std::string requester_user_str = requester.user().to_string();
      if (!users_with_profile.contains(requester_user_str)) {
        bool found_interested = false;
        for (const auto& [uid, _prof] : users_with_profile) {
          if (app_service.is_interested_in_user(uid)) {
            found_interested = true;
            break;
          }
        }
        if (!found_interested) {
          throw pcp::api::UnstableSpecAuthError(
              403, "Appservice not in room", pcp::api::Codes::NOT_JOINED);
        }
      }
    }
  }

  pcp::Json result = pcp::Json::object();
  for (const auto& [uid, profile] : users_with_profile) {
    result[uid] = pcp::Json{
        {"avatar_url",
         profile.avatar_url.has_value() ? pcp::Json(*profile.avatar_url)
                                        : pcp::Json(nullptr)},
        {"display_name",
         profile.display_name.has_value() ? pcp::Json(*profile.display_name)
                                          : pcp::Json(nullptr)},
    };
  }
  return result;
}

void MessageHandler::maybe_schedule_expiry(
    const pcp::events::EventBase& event) {
  if (event.is_state() || !event.content().is_object()) {
    return;
  }

  const auto it = event.content().find(
      std::string(pcp::api::EventContentFields::SELF_DESTRUCT_AFTER));
  if (it == event.content().end() || !it->is_number_integer()) {
    return;
  }

  _schedule_expiry_for_event(event.event_id(), it->get<std::int64_t>());
}

void MessageHandler::_schedule_next_expiry() {
  if (!store_ || !store_->events_worker) {
    return;
  }
  const auto res = store_->events_worker->get_next_event_to_expire();
  if (res.has_value()) {
    _schedule_expiry_for_event(res->event_id, res->expiry_ts);
  }
}

void MessageHandler::_schedule_expiry_for_event(const std::string& event_id,
                                                std::int64_t expiry_ts) {
  if (clock_ == nullptr) {
    return;
  }

  std::lock_guard<std::mutex> lock(expiry_mutex_);
  if (scheduled_expiry_ && scheduled_expiry_->active()) {
    const double next_scheduled_expiry_ts =
        scheduled_expiry_->get_time() * 1000.0;
    if (static_cast<double>(expiry_ts) < next_scheduled_expiry_ts) {
      clock_->cancel_call_later(scheduled_expiry_, /*ignore_errs=*/true);
      scheduled_expiry_.reset();
    } else {
      return;
    }
  }

  const std::int64_t now_ms = clock_->time_msec();
  const auto delay = pcp::util::Duration::from_milliseconds(
      std::max<std::int64_t>(expiry_ts - now_ms, 0));

  message_logger()->infof(
      "Scheduling expiry for event %s in %.3fs",
      event_id.c_str(),
      delay.as_secs());

  auto alive = alive_;
  scheduled_expiry_ = clock_->call_later(
      delay.as_secs(),
      [this, alive, event_id]() {
        if (!alive->load(std::memory_order_acquire)) {
          return;
        }
        dispatch_background("_expire_event", [this, alive, event_id]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          _expire_event(event_id);
        });
      });
}

void MessageHandler::_expire_event(const std::string& event_id) {
  if (!ephemeral_events_enabled_) {
    throw std::logic_error(
        "_expire_event called while ephemeral messages are disabled");
  }

  {
    std::lock_guard<std::mutex> lock(expiry_mutex_);
    scheduled_expiry_.reset();
  }

  message_logger()->infof("Expiring event %s", event_id.c_str());

  try {
    if (store_ && store_->censor) {
      store_->censor->expire_event(event_id);
    }
  } catch (const std::exception& e) {
    message_logger()->exception(
        "Could not expire event " + event_id + ": " + e.what());
  } catch (...) {
    message_logger()->exception("Could not expire event " + event_id);
  }

  _schedule_next_expiry();
}

GetMessagesResult MessageHandler::get_messages(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const pcp::streams::PaginationConfig& pagin_config,
    bool as_client_event,
    const pcp::api::Filter* event_filter,
    bool use_admin_priviledge) {
  if (pagination_handler_ == nullptr) {
    throw pcp::api::SynapseError(500, "PaginationHandler is not attached");
  }
  return pagination_handler_->get_messages(
      requester,
      room_id,
      pagin_config,
      as_client_event,
      event_filter,
      use_admin_priviledge);
}

std::optional<pcp::events::FilteredEvent> MessageHandler::get_event(
    const pcp::types::UserID& user,
    const std::optional<std::string>& room_id,
    const std::string& event_id,
    bool show_redacted) {
  if (event_handler_ == nullptr) {
    throw pcp::api::SynapseError(500, "EventHandler is not attached");
  }
  return event_handler_->get_event(user, room_id, event_id, show_redacted);
}

void MessageHandler::maybe_kick_guest_users(
    const pcp::events::EventBase& event,
    const pcp::state::EventContext& context) {
  if (event.type() != pcp::api::EventTypes::GuestAccess) {
    return;
  }
  if (event.content().is_object()) {
    const auto it = event.content().find(
        std::string(pcp::api::EventContentFields::GUEST_ACCESS));
    if (it != event.content().end() && it->is_string() &&
        it->get<std::string>() == pcp::api::GuestAccess::CAN_JOIN) {
      return;
    }
  }

  const auto current_state_ids = context.get_current_state_ids();
  if (!store_ || !store_->events_worker) {
    return;
  }

  std::vector<std::string> ids;
  ids.reserve(current_state_ids.size());
  for (const auto& [_, eid] : current_state_ids) {
    ids.push_back(eid);
  }
  const auto current_state_dict = store_->events_worker->get_events(ids);
  std::vector<pcp::events::EventPtr> current_state;
  current_state.reserve(current_state_dict.size());
  for (const auto& [_, ev] : current_state_dict) {
    if (ev) {
      current_state.push_back(ev);
    }
  }

  message_logger()->infof(
      "maybe_kick_guest_users for room %s (%zu state events)",
      event.room_id().c_str(),
      current_state.size());
  if (hooks_.kick_guest_users) {
    hooks_.kick_guest_users(current_state);
  }
}

// ============================================================================
// 2. EventCreationHandler (synapse/handlers/message.py:488-2527)
// ============================================================================

EventCreationHandler::EventCreationHandler(EventCreationHandlerDeps deps)
    : event_builder_factory_(std::move(deps.event_builder_factory)),
      config_(deps.config),
      clock_(deps.clock),
      auth_blocking_(std::move(deps.auth_blocking)),
      event_auth_handler_(std::move(deps.event_auth_handler)),
      store_(std::move(deps.store)),
      state_store_(std::move(deps.state_store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      state_(std::move(deps.state_handler)),
      notifier_(std::move(deps.notifier)),
      request_ratelimiter_(std::move(deps.request_ratelimiter)),
      bulk_push_rule_evaluator_(std::move(deps.bulk_push_rule_evaluator)),
      spam_checker_module_callbacks_(
          std::move(deps.spam_checker_module_callbacks)),
      third_party_event_rules_(std::move(deps.third_party_event_rules)),
      message_handler_(deps.message_handler),
      server_name_(std::move(deps.server_name)),
      instance_name_(std::move(deps.instance_name)),
      is_mine_id_fn_(std::move(deps.is_mine_id)),
      hooks_(std::move(deps.hooks)),
      hs_(deps.hs),
      limiter_("room_event_creation_limit", deps.clock, 1),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  if (config_ != nullptr) {
    if (server_name_.empty()) {
      server_name_ = config_->server.server_name;
    }
    if (instance_name_.empty()) {
      instance_name_ = config_->worker.instance_name;
    }
    require_membership_for_aliases_ =
        config_->server.require_membership_for_aliases;
    ephemeral_events_enabled_ = config_->server.enable_ephemeral_messages;
    dummy_events_threshold_ = config_->server.dummy_events_threshold;
    block_events_without_consent_error_ =
        config_->consent.block_events_without_consent_error;

    if (block_events_without_consent_error_.has_value()) {
      consent_uri_builder_ = std::make_unique<pcp::api::ConsentURIBuilder>(
          config_->server.public_baseurl, config_->key.form_secret);
    }

    if (config_->worker.run_background_tasks &&
        config_->server.cleanup_extremities_with_dummy_events &&
        clock_ != nullptr) {
      auto alive = alive_;
      dummy_events_loop_ = clock_->looping_call(
          [this, alive]() {
            if (!alive->load(std::memory_order_acquire)) {
              return;
            }
            dispatch_background(
                "send_dummy_events_to_fill_extremities", [this, alive]() {
                  if (!alive->load(std::memory_order_acquire)) {
                    return;
                  }
                  _send_dummy_events_to_fill_extremities();
                });
          },
          pcp::util::Duration::from_minutes(5).as_secs());
    }
  } else if (instance_name_.empty()) {
    instance_name_ = std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
  }

  if (hooks_.external_cache.is_enabled && hooks_.external_cache.is_enabled() &&
      clock_ != nullptr) {
    external_cache_joined_hosts_updates_ = std::make_unique<
        pcp::util::caches::ExpiringCache<std::int64_t, bool>>(
        "_external_cache_joined_hosts_updates",
        server_name_,
        *clock_,
        /*max_len=*/0,
        /*expiry_ms=*/30LL * 60 * 1000);
  }
}

EventCreationHandler::~EventCreationHandler() {
  shutdown();
}

void EventCreationHandler::shutdown() {
  if (alive_) {
    alive_->store(false, std::memory_order_release);
  }
  if (dummy_events_loop_) {
    dummy_events_loop_->stop();
    dummy_events_loop_.reset();
  }

  std::vector<std::future<void>> pending;
  {
    std::lock_guard<std::mutex> lock(bg_futures_mutex_);
    pending = std::move(bg_futures_);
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

bool EventCreationHandler::is_mine_id(std::string_view user_id) const {
  if (is_mine_id_fn_) {
    return is_mine_id_fn_(user_id);
  }
  return default_is_mine_id(user_id, server_name_);
}

std::shared_ptr<void> EventCreationHandler::acquire_rw_lock(
    const std::string& lock_name,
    const std::string& lock_key,
    bool write) {
  if (hooks_.acquire_read_write_lock) {
    return hooks_.acquire_read_write_lock(lock_name, lock_key, write);
  }
  return acquire_lock_store_rw_fallback(
      store_, clock_, lock_name, lock_key, write);
}

void EventCreationHandler::dispatch_background(const std::string& desc,
                                               std::function<void()> task) {
  if (hooks_.run_background_process) {
    hooks_.run_background_process(desc, std::move(task));
    return;
  }
  auto fut = pcp::metrics::run_as_background_process_async(
      desc, server_name_, std::move(task));
  std::lock_guard<std::mutex> lock(bg_futures_mutex_);
  std::erase_if(bg_futures_, [](const std::future<void>& f) {
    return !f.valid() ||
           f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
  });
  bg_futures_.push_back(std::move(fut));
}

std::vector<pcp::Json> EventCreationHandler::build_stripped_room_state(
    const pcp::events::EventBase& event,
    const pcp::state::EventContext& context) const {
  if (!store_ || !store_->events_worker) {
    return {};
  }

  pcp::types::StateFilter state_filter =
      config_ != nullptr ? config_->api.room_prejoin_state
                         : pcp::types::StateFilter::none();

  // MSC4319: для invite включаем событие m.room.member пригласившего пользователя.
  const bool is_invite = event.type() == pcp::api::EventTypes::Member &&
                         event.membership() == pcp::api::Membership::INVITE;
  if (is_invite) {
    auto types = state_filter.to_types();
    types.emplace_back(
        std::string(pcp::api::EventTypes::Member), event.sender());
    state_filter = pcp::types::StateFilter::from_types(types);
  }

  auto selected_state_ids = context.get_current_state_ids(state_filter);
  selected_state_ids = state_filter.filter_state(selected_state_ids);

  std::vector<std::string> ids;
  ids.reserve(selected_state_ids.size());
  for (const auto& [_, eid] : selected_state_ids) {
    ids.push_back(eid);
  }

  const auto state_events = store_->events_worker->get_events(ids);
  std::vector<pcp::Json> stripped;
  stripped.reserve(state_events.size());
  for (const auto& [_, ev] : state_events) {
    if (ev) {
      stripped.push_back(pcp::events::strip_event(*ev));
    }
  }
  return stripped;
}

std::pair<pcp::events::EventPtr, CreatedEventContext>
EventCreationHandler::create_event(
    const pcp::types::Requester& requester,
    const pcp::Json& event_dict,
    const std::optional<std::string>& txn_id,
    const std::optional<std::vector<std::string>>& prev_event_ids,
    const std::optional<std::vector<std::string>>& auth_event_ids,
    const std::optional<std::vector<std::string>>& state_event_ids,
    bool require_consent,
    bool outlier,
    std::optional<std::int64_t> depth,
    const std::optional<pcp::types::StateMap<std::string>>& state_map,
    bool for_batch,
    std::optional<std::int64_t> current_state_group,
    const std::optional<std::vector<std::string>>& prev_state_events,
    const std::optional<std::string>& delay_id) {
  if (auth_blocking_) {
    auth_blocking_->check_auth_blocking(
        /*user_id=*/std::nullopt,
        /*threepid=*/std::nullopt,
        /*user_type=*/std::nullopt,
        to_auth_blocking_requester(requester));
  }

  const std::string event_type =
      event_dict.contains("type") && event_dict.at("type").is_string()
          ? event_dict.at("type").get<std::string>()
          : std::string{};

  // Инициатор может быть обычным пользователем, действующим через сервер (puppeting).
  const bool request_by_server =
      requester.authenticated_entity == server_name_;

  // Для клиентских запросов проверяем статус приостановки аккаунта (MSC3823) и
  // разрешённый период редакции сообщений.
  if (!request_by_server) {
    const std::string requester_user_str = requester.user().to_string();
    const bool requester_suspended =
        (store_ && store_->registration)
            ? store_->registration->get_user_suspended_status(requester_user_str)
            : false;

    if (requester_suspended) {
      // Приостановленным пользователям разрешены только «корректирующие» действия:
      // редакция собственных сообщений и выход (leave) из комнат.
      if (event_type == pcp::api::EventTypes::Redaction ||
          event_type == pcp::api::EventTypes::Member) {
        if (event_type == pcp::api::EventTypes::Redaction) {
          std::optional<std::string> redacts_id;
          if (event_dict.contains("content") &&
              event_dict.at("content").is_object() &&
              event_dict.at("content").contains("redacts") &&
              event_dict.at("content").at("redacts").is_string()) {
            redacts_id =
                event_dict.at("content").at("redacts").get<std::string>();
          } else if (event_dict.contains("redacts") &&
                     event_dict.at("redacts").is_string()) {
            redacts_id = event_dict.at("redacts").get<std::string>();
          }
          if (redacts_id.has_value() && store_ && store_->events_worker) {
            const auto target_event = store_->events_worker->get_event(
                *redacts_id,
                pcp::storage::main::EventRedactBehaviour::redact,
                /*get_prev_content=*/false,
                /*allow_rejected=*/false,
                /*allow_none=*/true);
            if (target_event && target_event->sender() != requester_user_str) {
              throw pcp::api::SynapseError(
                  403,
                  "You can only redact your own events while account is suspended.",
                  pcp::api::Codes::USER_ACCOUNT_SUSPENDED);
            }
          }
        }
        if (event_type == pcp::api::EventTypes::Member) {
          const std::string membership =
              (event_dict.contains("content") &&
               event_dict.at("content").is_object() &&
               event_dict.at("content").contains("membership") &&
               event_dict.at("content").at("membership").is_string())
                  ? event_dict.at("content").at("membership").get<std::string>()
                  : std::string{};
          if (membership != pcp::api::Membership::LEAVE) {
            throw pcp::api::SynapseError(
                403,
                "Changing membership while account is suspended is not allowed.",
                pcp::api::Codes::USER_ACCOUNT_SUSPENDED);
          }
        }
      } else {
        throw pcp::api::SynapseError(
            403,
            "Sending messages while account is suspended is not allowed.",
            pcp::api::Codes::USER_ACCOUNT_SUSPENDED);
      }
    }

    if (event_type == pcp::api::EventTypes::Redaction) {
      _check_redaction_allowed_period(event_dict);
    }
  }

  const bool is_create_event =
      event_type == pcp::api::EventTypes::Create &&
      event_dict.contains("state_key") &&
      event_dict.at("state_key").is_string() &&
      event_dict.at("state_key").get<std::string>().empty();

  pcp::api::RoomVersion room_version_obj = pcp::api::RoomVersion::V1;
  if (is_create_event) {
    const std::string room_version_id =
        (event_dict.contains("content") &&
         event_dict.at("content").is_object() &&
         event_dict.at("content").contains("room_version") &&
         event_dict.at("content").at("room_version").is_string())
            ? event_dict.at("content").at("room_version").get<std::string>()
            : std::string("1");
    const auto maybe_rv = pcp::api::KNOWN_ROOM_VERSIONS.get(room_version_id);
    if (!maybe_rv.has_value()) {
      throw pcp::api::UnsupportedRoomVersionError(room_version_id);
    }
    room_version_obj = *maybe_rv;
  } else {
    if (!event_dict.contains("room_id") ||
        !event_dict.at("room_id").is_string()) {
      throw pcp::api::AuthError(403, "Unknown room");
    }
    try {
      room_version_obj =
          store_->room->get_room_version(event_dict.at("room_id").get<std::string>());
    } catch (const pcp::api::NotFoundError&) {
      throw pcp::api::AuthError(403, "Unknown room");
    }
  }

  if (!event_builder_factory_) {
    throw pcp::api::SynapseError(500, "EventBuilderFactory is not configured");
  }

  auto builder =
      event_builder_factory_->for_room_version(room_version_obj, event_dict);

  validator_.validate_builder(builder);

  const bool is_exempt = _is_exempt_from_privacy_policy(builder, requester);
  if (require_consent && !is_exempt) {
    assert_accepted_privacy_policy(requester);
  }

  // Сохраняем device_id, txn_id, delay_id и outlier во внутренних метаданных события.
  if (requester.device_id.has_value()) {
    builder.internal_metadata.set_device_id(*requester.device_id);
  }
  if (txn_id.has_value()) {
    builder.internal_metadata.set_txn_id(*txn_id);
  }
  if (delay_id.has_value()) {
    builder.internal_metadata.set_delay_id(*delay_id);
  }
  builder.internal_metadata.set_outlier(outlier);

  auto [event, unpersisted_context] = create_new_client_event(
      builder,
      requester,
      prev_event_ids,
      auth_event_ids,
      state_event_ids,
      depth,
      state_map,
      for_batch,
      current_state_group,
      prev_state_events);

  // Дополнительная проверка членства для локально создаваемых m.room.aliases.
  if (builder.type == pcp::api::EventTypes::Aliases &&
      require_membership_for_aliases_) {
    std::optional<std::string> prev_event_id;
    const pcp::types::StateKey member_key{
        std::string(pcp::api::EventTypes::Member), event->sender()};
    if (for_batch) {
      if (!state_map.has_value()) {
        throw std::logic_error("state_map must be provided when for_batch=true");
      }
      const auto it = state_map->find(member_key);
      if (it != state_map->end()) {
        prev_event_id = it->second;
      }
    } else {
      const auto prev_state_ids = unpersisted_context.get_prev_state_ids(
          pcp::types::StateFilter::from_types({member_key}));
      const auto it = prev_state_ids.find(member_key);
      if (it != prev_state_ids.end()) {
        prev_event_id = it->second;
      }
    }

    pcp::events::EventPtr prev_event;
    if (prev_event_id.has_value() && store_ && store_->events_worker) {
      prev_event = store_->events_worker->get_event(
          *prev_event_id,
          pcp::storage::main::EventRedactBehaviour::redact,
          /*get_prev_content=*/false,
          /*allow_rejected=*/false,
          /*allow_none=*/true);
    }

    if (!prev_event || prev_event->membership() != pcp::api::Membership::JOIN) {
      const std::string mem_str =
          (prev_event && prev_event->membership().has_value())
              ? *prev_event->membership()
              : "None";
      message_logger()->warningf(
          "Attempt to send `m.room.aliases` in room %s by user %s but membership is %s",
          event->room_id().c_str(),
          event->sender().c_str(),
          mem_str.c_str());
      throw pcp::api::AuthError(
          403, "You must be in the room to create an alias for it");
    }
  }

  return {std::move(event), std::move(unpersisted_context)};
}

bool EventCreationHandler::_is_exempt_from_privacy_policy(
    const pcp::events::EventBuilder& builder,
    const pcp::types::Requester& requester) {
  if (builder.type == pcp::api::EventTypes::Member) {
    if (!builder.room_id.has_value()) {
      throw std::logic_error("m.room.member builder must have room_id");
    }
    std::optional<std::string> membership;
    if (builder.content.is_object() && builder.content.contains("membership") &&
        builder.content.at("membership").is_string()) {
      membership = builder.content.at("membership").get<std::string>();
    }
    if (membership == pcp::api::Membership::JOIN) {
      return (store_ && store_->roommember)
                 ? store_->roommember->is_server_notice_room(*builder.room_id)
                 : false;
    }
    if (membership == pcp::api::Membership::LEAVE) {
      return builder.is_state() &&
             builder.state_key() == requester.user().to_string();
    }
  }
  return false;
}

void EventCreationHandler::assert_accepted_privacy_policy(
    const pcp::types::Requester& requester) {
  if (!block_events_without_consent_error_.has_value()) {
    return;
  }

  // Пользователи AppService освобождены от требования согласия с политикой.
  if (requester.app_service_id.has_value()) {
    return;
  }

  const std::string& user_id = requester.authenticated_entity;
  if (user_id.empty() || user_id[0] != '@') {
    return;
  }

  const auto user = pcp::types::UserID::from_string(user_id);

  // Системный пользователь Server Notices освобождён.
  if (config_ != nullptr &&
      config_->servernotices.server_notices_mxid.has_value() &&
      user_id == *config_->servernotices.server_notices_mxid) {
    return;
  }

  if (!store_ || !store_->registration) {
    return;
  }
  const auto u = store_->registration->get_user_by_id(user_id);
  if (!u.has_value()) {
    throw std::logic_error("User not found for consent check: " + user_id);
  }
  if (u->user_type.has_value() &&
      (*u->user_type == pcp::api::UserTypes::SUPPORT ||
       *u->user_type == pcp::api::UserTypes::BOT)) {
    return;
  }
  if (u->appservice_id.has_value()) {
    return;
  }
  if (config_ != nullptr &&
      u->consent_version == config_->consent.user_consent_version) {
    return;
  }

  if (!consent_uri_builder_) {
    throw std::logic_error("ConsentURIBuilder is not initialized");
  }
  const std::string consent_uri =
      consent_uri_builder_->build_user_consent_uri(user.localpart);
  const std::string msg = format_consent_error_message(
      *block_events_without_consent_error_, consent_uri);
  throw pcp::api::ConsentNotGivenError(msg, consent_uri);
}

pcp::events::EventPtr EventCreationHandler::deduplicate_state_event(
    const pcp::events::EventBase& event,
    const pcp::state::EventContext& context) {
  if (event.internal_metadata().is_outlier() || !event.is_state()) {
    return nullptr;
  }

  const pcp::types::StateKey key{event.type(), event.require_state_key()};
  const auto prev_state_ids =
      context.get_prev_state_ids(pcp::types::StateFilter::from_types({key}));
  const auto it = prev_state_ids.find(key);
  if (it == prev_state_ids.end() || it->second.empty()) {
    return nullptr;
  }

  if (!store_ || !store_->events_worker) {
    return nullptr;
  }

  const auto prev_event = store_->events_worker->get_event(
      it->second,
      pcp::storage::main::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true);
  if (!prev_event) {
    return nullptr;
  }

  if (event.sender() == prev_event->sender()) {
    const std::string prev_content =
        pcp::util::encode_canonical_json(prev_event->content());
    const std::string next_content =
        pcp::util::encode_canonical_json(event.content());
    if (prev_content == next_content) {
      return prev_event;
    }
  }
  return nullptr;
}

std::optional<std::string> EventCreationHandler::get_event_id_from_transaction(
    const pcp::types::Requester& requester,
    const std::string& txn_id,
    const std::string& room_id) {
  if (requester.device_id.has_value() && !requester.device_id->empty() &&
      store_ && store_->events_worker) {
    auto existing_event_id =
        store_->events_worker->get_event_id_from_transaction_id_and_device_id(
            room_id, requester.user().to_string(), *requester.device_id, txn_id);
    if (existing_event_id.has_value()) {
      return existing_event_id;
    }
  }
  return std::nullopt;
}

pcp::events::EventPtr EventCreationHandler::get_event_from_transaction(
    const pcp::types::Requester& requester,
    const std::string& txn_id,
    const std::string& room_id) {
  const auto existing_event_id =
      get_event_id_from_transaction(requester, txn_id, room_id);
  if (existing_event_id.has_value() && store_ && store_->events_worker) {
    return store_->events_worker->get_event(*existing_event_id);
  }
  return nullptr;
}

std::pair<pcp::events::EventPtr, std::int64_t>
EventCreationHandler::create_and_send_nonmember_event(
    const pcp::types::Requester& requester,
    const pcp::Json& event_dict_in,
    const std::optional<std::vector<std::string>>& prev_event_ids,
    const std::optional<std::vector<std::string>>& state_event_ids,
    bool ratelimit,
    const std::optional<std::string>& txn_id,
    bool ignore_shadow_ban,
    bool outlier,
    std::optional<std::int64_t> depth,
    const std::optional<std::vector<std::string>>& prev_state_events,
    const std::optional<std::string>& delay_id) {
  pcp::Json event_dict = event_dict_in;

  const std::string event_type =
      event_dict.contains("type") && event_dict.at("type").is_string()
          ? event_dict.at("type").get<std::string>()
          : std::string{};

  if (event_type == pcp::api::EventTypes::Member) {
    throw pcp::api::SynapseError(
        500, "Tried to send member event through non-member codepath");
  }

  if (!ignore_shadow_ban && requester.shadow_banned) {
    // Случайная задержка от 1 до 10 секунд для shadow-banned пользователей.
    thread_local std::mt19937_64 rng{std::random_device{}()};
    std::uniform_int_distribution<int> dist(1, 10);
    if (clock_ != nullptr) {
      clock_->sleep(static_cast<double>(dist(rng)));
    }
    throw pcp::api::ShadowBanError();
  }

  std::optional<pcp::api::RoomVersion> room_version;

  // MSC4169: совместимость с отправкой поля `redacts` внутри content для старых комнат.
  if (event_type == pcp::api::EventTypes::Redaction &&
      event_dict.contains("content") && event_dict.at("content").is_object() &&
      event_dict.at("content").contains("redacts") &&
      config_ != nullptr && config_->experimental.msc4169_enabled) {
    const std::string room_id = event_dict.at("room_id").get<std::string>();
    try {
      room_version = store_->room->get_room_version(room_id);
    } catch (const pcp::api::NotFoundError&) {
      throw pcp::api::AuthError(
          403, "User " + requester.user().to_string() + " not in room " + room_id);
    }

    if (!room_version->updated_redaction_rules) {
      pcp::Json redacts_val;
      if (event_dict.contains("redacts") && !event_dict.at("redacts").is_null()) {
        redacts_val = event_dict.at("redacts");
      } else {
        redacts_val = event_dict["content"]["redacts"];
        event_dict["content"].erase("redacts");
      }
      if (!redacts_val.is_null() && !event_dict.contains("redacts")) {
        event_dict["redacts"] = std::move(redacts_val);
      }
    }
  }

  if (ratelimit && request_ratelimiter_) {
    const std::string room_id = event_dict.at("room_id").get<std::string>();
    if (!room_version.has_value()) {
      try {
        room_version = store_->room->get_room_version(room_id);
      } catch (const pcp::api::NotFoundError&) {
        throw pcp::api::AuthError(
            403,
            "User " + requester.user().to_string() + " not in room " + room_id);
      }
    }

    std::optional<std::string> redacts;
    if (room_version->updated_redaction_rules) {
      if (event_dict.contains("content") &&
          event_dict.at("content").is_object() &&
          event_dict.at("content").contains("redacts") &&
          event_dict.at("content").at("redacts").is_string()) {
        redacts = event_dict.at("content").at("redacts").get<std::string>();
      }
    } else if (event_dict.contains("redacts") &&
               event_dict.at("redacts").is_string()) {
      redacts = event_dict.at("redacts").get<std::string>();
    }

    const std::string sender = event_dict.at("sender").get<std::string>();
    const bool admin_redaction =
        is_admin_redaction(event_type, sender, redacts);
    request_ratelimiter_->ratelimit(
        to_ratelimit_requester(requester),
        /*update=*/false,
        admin_redaction);
  }

  const std::string room_id = event_dict.at("room_id").get<std::string>();
  {
    auto queue_guard = limiter_.queue(room_id);
    if (txn_id.has_value() && !txn_id->empty()) {
      const auto existing =
          get_event_from_transaction(requester, *txn_id, room_id);
      if (existing) {
        const auto stream_ordering =
            existing->internal_metadata().stream_ordering();
        if (!stream_ordering.has_value()) {
          throw std::logic_error(
              "Persisted deduplicated event is missing stream_ordering");
        }
        return {existing, *stream_ordering};
      }
    }
  }

  auto purge_lock = acquire_rw_lock(
      std::string(NEW_EVENT_DURING_PURGE_LOCK_NAME), room_id, /*write=*/false);

  return _create_and_send_nonmember_event_locked(
      requester,
      event_dict,
      prev_event_ids,
      state_event_ids,
      ratelimit,
      txn_id,
      ignore_shadow_ban,
      outlier,
      depth,
      prev_state_events,
      delay_id);
}

std::pair<pcp::events::EventPtr, std::int64_t>
EventCreationHandler::_create_and_send_nonmember_event_locked(
    const pcp::types::Requester& requester,
    const pcp::Json& event_dict,
    const std::optional<std::vector<std::string>>& prev_event_ids,
    const std::optional<std::vector<std::string>>& state_event_ids,
    bool ratelimit,
    const std::optional<std::string>& txn_id,
    bool ignore_shadow_ban,
    bool outlier,
    std::optional<std::int64_t> depth,
    const std::optional<std::vector<std::string>>& prev_state_events,
    const std::optional<std::string>& delay_id) {
  const std::string room_id = event_dict.at("room_id").get<std::string>();

  if (!prev_event_ids.has_value() || prev_event_ids->empty()) {
    const std::string user_id = requester.user().to_string();
    const bool is_user_in_room =
        (store_ && store_->roommember)
            ? store_->roommember->check_local_user_in_room(user_id, room_id)
            : false;
    if (!is_user_in_room) {
      throw pcp::api::AuthError(
          403, "User " + user_id + " not in room " + room_id);
    }
  }

  pcp::events::EventPtr persisted_ev;
  constexpr int kMaxRetries = 5;
  for (int i = 0; i < kMaxRetries; ++i) {
    try {
      auto [event, unpersisted_context] = create_event(
          requester,
          event_dict,
          txn_id,
          prev_event_ids,
          /*auth_event_ids=*/std::nullopt,
          state_event_ids,
          /*require_consent=*/true,
          outlier,
          depth,
          /*state_map=*/std::nullopt,
          /*for_batch=*/false,
          /*current_state_group=*/std::nullopt,
          prev_state_events,
          delay_id);
      auto context = unpersisted_context.persist(*event);

      if (!is_mine_id(event->sender())) {
        throw std::logic_error("User must be our own: " + event->sender());
      }

      // Проверяем политику сервера комнаты (policy server, MSC4284).
      if (hooks_.policy_hooks.ask_policy_server_to_sign_event) {
        hooks_.policy_hooks.ask_policy_server_to_sign_event(
            event, /*verify=*/false);
      }
      if (hooks_.policy_hooks.is_event_allowed) {
        const bool policy_allowed = hooks_.policy_hooks.is_event_allowed(event);
        if (!policy_allowed) {
          event->internal_metadata().set_policy_server_spammy(true);
          message_logger()->warningf(
              "Event not allowed by policy server, rejecting %s",
              event->event_id().c_str());
          throw pcp::api::SynapseError(
              403,
              "This message has been rejected as probable spam",
              pcp::api::Codes::FORBIDDEN);
        }
      }

      // Проверяем событие через модули spam_checker.
      if (spam_checker_module_callbacks_) {
        const auto spam_check_result =
            spam_checker_module_callbacks_->check_event_for_spam(event);
        if (pcp::module_api::is_spam(spam_check_result)) {
          if (const auto* err_pair =
                  std::get_if<pcp::module_api::SpamErrorPair>(
                      &spam_check_result)) {
            throw pcp::api::SynapseError(
                403,
                "This message has been rejected as probable spam",
                pcp::api::errcode_to_string(err_pair->first),
                err_pair->second);
          }
          if (const auto* custom_msg =
                  std::get_if<std::string>(&spam_check_result)) {
            throw pcp::api::SynapseError(
                403, *custom_msg, pcp::api::Codes::FORBIDDEN);
          }
          throw pcp::api::SynapseError(
              403,
              "This message has been rejected as probable spam",
              pcp::api::Codes::FORBIDDEN);
        }
      }

      persisted_ev = handle_new_client_event(
          requester,
          {{event, std::move(context)}},
          ratelimit,
          /*extra_users=*/{},
          ignore_shadow_ban);
      break;
    } catch (const pcp::api::PartialStateConflictError&) {
      // Комната успела перейти в полное состояние — пересчитываем контекст и повторяем.
      if (i == kMaxRetries - 1) {
        throw;
      }
    }
  }

  if (!persisted_ev ||
      !persisted_ev->internal_metadata().stream_ordering().has_value()) {
    throw std::logic_error("Persisted event is missing stream_ordering");
  }
  return {persisted_ev, *persisted_ev->internal_metadata().stream_ordering()};
}

std::pair<pcp::events::EventPtr, CreatedEventContext>
EventCreationHandler::create_new_client_event(
    pcp::events::EventBuilder& builder,
    const std::optional<pcp::types::Requester>& requester,
    const std::optional<std::vector<std::string>>& prev_event_ids_in,
    const std::optional<std::vector<std::string>>& auth_event_ids_in,
    const std::optional<std::vector<std::string>>& state_event_ids,
    std::optional<std::int64_t> depth,
    const std::optional<pcp::types::StateMap<std::string>>& state_map,
    bool for_batch,
    std::optional<std::int64_t> current_state_group,
    const std::optional<std::vector<std::string>>& prev_state_events_in) {
  auto trace_scope =
      pcp::logging::start_active_span("create_new_client_event");

  std::optional<std::vector<std::string>> auth_event_ids = auth_event_ids_in;
  std::optional<std::vector<std::string>> prev_state_events =
      prev_state_events_in;

  if (builder.room_version.msc4242_state_dags) {
    if (auth_event_ids.has_value()) {
      throw std::logic_error(
          "auth_event_ids must be None for MSC4242 state DAG rooms");
    }
    if (state_event_ids.has_value()) {
      throw std::logic_error(
          "state_event_ids must be None for MSC4242 state DAG rooms");
    }

    if (builder.room_id.has_value() && !builder.room_id->empty()) {
      if (!prev_state_events.has_value()) {
        const auto ext =
            store_->federation->get_state_dag_extremities(*builder.room_id);
        prev_state_events = std::vector<std::string>(ext.begin(), ext.end());
      }
    } else {
      if (builder.type != pcp::api::EventTypes::Create ||
          !builder.is_state() || !builder.state_key().empty()) {
        throw std::logic_error(
            "Only m.room.create may omit room_id in MSC4242 rooms");
      }
      prev_state_events = std::vector<std::string>{};
    }
  }

  // Усекаем state_event_ids только до необходимых auth_events.
  if (state_event_ids.has_value()) {
    if (!prev_event_ids_in.has_value()) {
      throw std::logic_error(
          "prev_event_ids must be provided when state_event_ids is specified");
    }
    const auto temp_event = builder.build(
        *prev_event_ids_in, *state_event_ids, depth, std::nullopt);
    const auto state_events =
        store_->events_worker->get_events_as_list(*state_event_ids);
    pcp::types::StateMap<std::string> current_state_ids;
    for (const auto& ev : state_events) {
      if (ev && ev->is_state()) {
        current_state_ids.emplace(
            pcp::types::StateKey{ev->type(), ev->require_state_key()},
            ev->event_id());
      }
    }
    if (event_auth_handler_) {
      auth_event_ids = event_auth_handler_->compute_auth_events(
          *temp_event, current_state_ids, /*for_verification=*/false);
    }
  }

  if (builder.room_version.msc4291_room_ids_as_hashes &&
      builder.type == pcp::api::EventTypes::Create && builder.is_state()) {
    if (builder.room_id.has_value()) {
      throw pcp::api::SynapseError(
          400, "Cannot resend m.room.create event", pcp::api::Codes::INVALID_PARAM);
    }
  } else if (!builder.room_id.has_value()) {
    throw std::logic_error("room_id must be set for non-MSC4291-create event");
  }

  std::vector<std::string> prev_event_ids;
  if (prev_event_ids_in.has_value()) {
    if (prev_event_ids_in->size() > 10) {
      throw std::logic_error(
          "Attempting to create an event with " +
          std::to_string(prev_event_ids_in->size()) + " prev_events");
    }
    prev_event_ids = *prev_event_ids_in;
  } else {
    if (builder.room_id.has_value() && !builder.room_id->empty()) {
      prev_event_ids =
          store_->federation->get_prev_events_for_room(*builder.room_id);
    } else {
      prev_event_ids = {};
    }
  }

  if (builder.type == pcp::api::EventTypes::Create && builder.is_state()) {
    if (!prev_event_ids.empty()) {
      throw pcp::api::SynapseError(
          400, "Cannot resend m.room.create event", pcp::api::Codes::INVALID_PARAM);
    }
  }

  if (builder.type != pcp::api::EventTypes::Create && prev_event_ids.empty()) {
    throw std::logic_error("Attempting to create an event with no prev_events");
  }

  pcp::events::EventPtr event;
  std::optional<CreatedEventContext> context_opt;

  if (for_batch) {
    if (!state_map.has_value()) {
      throw std::logic_error("state_map must be provided when for_batch=true");
    }
    const auto auth_ids =
        event_auth_handler_
            ? event_auth_handler_->compute_auth_events(builder, *state_map)
            : std::vector<std::string>{};
    event = builder.build(prev_event_ids, auth_ids, depth, prev_state_events);
    context_opt.emplace(state_->calculate_context_info(
        *event, state_map, /*partial_state=*/false, current_state_group));
  } else {
    event = builder.build(
        prev_event_ids, auth_event_ids, depth, prev_state_events);

    if (builder.internal_metadata.is_outlier()) {
      event->internal_metadata().set_outlier(true);
      context_opt.emplace(
          pcp::state::EventContext::for_outlier(storage_controllers_->state));
    } else {
      context_opt.emplace(state_->calculate_context_info(*event));
    }
  }

  CreatedEventContext context = std::move(*context_opt);

  if (requester.has_value() && requester->app_service_id.has_value()) {
    if (store_ && store_->appservice) {
      if (const auto as =
              store_->appservice->get_app_service_by_id(*requester->app_service_id);
          as.has_value()) {
        context.set_app_service_id(as->id);
      }
    } else {
      context.set_app_service_id(*requester->app_service_id);
    }
  }

  if (third_party_event_rules_) {
    const auto prev_state_ids = context.get_prev_state_ids();
    const auto [allowed, new_content] =
        third_party_event_rules_->check_event_allowed(event, prev_state_ids);
    if (!allowed) {
      message_logger()->infof(
          "Event %s forbidden by third-party rules", event->event_id().c_str());
      throw pcp::api::SynapseError(
          403,
          "This event is not allowed in this context",
          pcp::api::Codes::FORBIDDEN);
    }
    if (new_content.has_value()) {
      auto rebuilt =
          _rebuild_event_after_third_party_rules(*new_content, *event);
      event = std::move(rebuilt.first);
      context = std::move(rebuilt.second);
    }
  }

  if (config_ != nullptr) {
    validator_.validate_new(*event, *config_);
  }
  validate_event_relation(*event);

  if (event->type() == pcp::api::EventTypes::CallInvite) {
    const auto room_info = store_->room->get_room_with_stats(event->room_id());
    if (!room_info.has_value()) {
      throw std::logic_error(
          "Missing room stats for m.call.invite room " + event->room_id());
    }
    if (room_info->join_rules == pcp::api::JoinRules::PUBLIC) {
      throw pcp::api::SynapseError(
          403,
          "Call invites are not allowed in public rooms.",
          pcp::api::Codes::FORBIDDEN);
    }
  }

  message_logger()->debugf("Created event %s", event->event_id().c_str());
  return {std::move(event), std::move(context)};
}

void EventCreationHandler::validate_event_relation(
    const pcp::events::EventBase& event) {
  const auto relation = pcp::events::relation_from_event(event);
  if (!relation.has_value()) {
    return;
  }

  pcp::events::EventPtr parent_event;
  if (store_ && store_->events_worker) {
    parent_event = store_->events_worker->get_event(
        relation->parent_id,
        pcp::storage::main::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        /*allow_none=*/true);
  }

  if (parent_event) {
    if (parent_event->room_id() != event.room_id()) {
      throw pcp::api::SynapseError(400, "Relations must be in the same room");
    }
  } else {
    const bool is_target =
        (store_ && store_->relations)
            ? store_->relations->event_is_target_of_relation(relation->parent_id)
            : false;
    if (!is_target) {
      throw pcp::api::SynapseError(400, "Can't send relation to unknown event");
    }
  }

  if (relation->rel_type == pcp::api::RelationTypes::ANNOTATION) {
    if (!relation->aggregation_key.has_value()) {
      throw pcp::api::SynapseError(400, "Missing aggregation key");
    }
    if (utf8_codepoint_length(*relation->aggregation_key) > 500) {
      throw pcp::api::SynapseError(400, "Aggregation key is too long");
    }
    const bool already_exists =
        (store_ && store_->relations)
            ? store_->relations->has_user_annotated_event(
                  relation->parent_id,
                  event.type(),
                  *relation->aggregation_key,
                  event.sender())
            : false;
    if (already_exists) {
      throw pcp::api::SynapseError(
          400,
          "Can't send same reaction twice",
          pcp::api::Codes::DUPLICATE_ANNOTATION);
    }
  } else if (relation->rel_type == pcp::api::RelationTypes::THREAD) {
    const bool includes_relation =
        (store_ && store_->relations)
            ? store_->relations->event_includes_relation(relation->parent_id)
            : false;
    if (includes_relation) {
      throw pcp::api::SynapseError(
          400, "Cannot start threads from an event with a relation");
    }
  }
}

pcp::events::EventPtr EventCreationHandler::handle_new_client_event(
    const pcp::types::Requester& requester,
    const std::vector<EventPersistencePair>& events_and_context,
    bool ratelimit,
    const std::vector<pcp::types::UserID>& extra_users,
    bool ignore_shadow_ban) {
  auto trace_scope =
      pcp::logging::start_active_span("handle_new_client_event");

  if (events_and_context.empty()) {
    throw std::invalid_argument("events_and_context must not be empty");
  }

  pcp::EventIdMap event_id_to_event;
  event_id_to_event.reserve(events_and_context.size());
  for (const auto& [e, _ctx] : events_and_context) {
    if (e) {
      event_id_to_event.emplace(e->event_id(), e);
    }
  }

  for (const auto& [event, context] : events_and_context) {
    // Теневой бан не применяется к m.room.member здесь (join/leave разрешены,
    // invite блокируются выше по стеку).
    if (event->type() != pcp::api::EventTypes::Member && !ignore_shadow_ban &&
        requester.shadow_banned) {
      thread_local std::mt19937_64 rng{std::random_device{}()};
      std::uniform_int_distribution<int> dist(1, 10);
      if (clock_ != nullptr) {
        clock_->sleep(static_cast<double>(dist(rng)));
      }
      throw pcp::api::ShadowBanError();
    }

    if (event->is_state()) {
      const auto prev_event = deduplicate_state_event(*event, context);
      if (prev_event) {
        message_logger()->infof(
            "Not bothering to persist state event %s duplicated by %s",
            event->event_id().c_str(),
            prev_event->event_id().c_str());
        return prev_event;
      }
    }

    if (!event->is_state() &&
        (event->type() == pcp::api::EventTypes::Message ||
         event->type() == pcp::api::EventTypes::Encrypted)) {
      if (store_ && store_->roommember) {
        store_->roommember->set_room_participation(
            event->sender(), event->room_id());
      }
    }

    if (event->internal_metadata().is_out_of_band_membership()) {
      if (event->type() != pcp::api::EventTypes::Member ||
          event->membership() != pcp::api::Membership::LEAVE) {
        throw std::logic_error(
            "Out-of-band membership event must be m.room.member leave");
      }
    } else {
      try {
        pcp::validate_event_for_room_version(*event);

        pcp::EventIdMap batched_auth_events;
        for (const auto& eid : event->auth_event_ids()) {
          const auto it = event_id_to_event.find(eid);
          if (it != event_id_to_event.end()) {
            batched_auth_events.emplace(eid, it->second);
          }
        }
        if (event->room_version().msc4242_state_dags) {
          if (const auto prev_states = event->try_prev_state_events();
              prev_states.has_value()) {
            for (const auto& prev_state_event_id : *prev_states) {
              const auto it = event_id_to_event.find(prev_state_event_id);
              if (it != event_id_to_event.end()) {
                batched_auth_events.emplace(prev_state_event_id, it->second);
              }
            }
          }
        }

        if (event_auth_handler_) {
          event_auth_handler_->check_auth_rules_from_context(
              *event,
              batched_auth_events.empty() ? nullptr : &batched_auth_events);
        }
      } catch (const pcp::api::AuthError& err) {
        message_logger()->warningf(
            "Denying new event %s because %s",
            event->event_id().c_str(),
            err.what());
        throw;
      }
    }

    // Проверяем round-trip JSON перед сохранением в БД.
    try {
      const std::string dumped = event->content().dump();
      (void)pcp::Json::parse(dumped);
    } catch (...) {
      message_logger()->exception(
          "Failed to encode content for event " + event->event_id());
      throw;
    }
  }

  // Параллельно запускаем сохранение событий и предварительное кэширование joined_hosts.
  std::future<void> cache_future = std::async(
      std::launch::async, [this, &events_and_context]() {
        try {
          cache_joined_hosts_for_events(events_and_context);
        } catch (...) {
          message_logger()->exception("cache_joined_hosts_for_event failed");
        }
      });

  pcp::events::EventPtr result;
  std::exception_ptr persist_exc;
  try {
    result = _persist_events(
        requester, events_and_context, ratelimit, extra_users);
  } catch (...) {
    persist_exc = std::current_exception();
  }

  if (cache_future.valid()) {
    cache_future.wait();
  }

  if (persist_exc) {
    std::rethrow_exception(persist_exc);
  }
  return result;
}

void EventCreationHandler::create_and_send_new_client_events(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const std::optional<std::string>& prev_event_id_in,
    const std::vector<pcp::Json>& event_dicts,
    bool ratelimit,
    bool ignore_shadow_ban) {
  if (event_dicts.empty()) {
    return;
  }

  std::string prev_event_id;
  if (!prev_event_id_in.has_value()) {
    auto extremities =
        store_->forward_extremities->get_forward_extremities_for_room(room_id);
    if (extremities.empty()) {
      throw std::runtime_error("No forward extremities found for room " + room_id);
    }
    std::sort(extremities.begin(),
              extremities.end(),
              [](const auto& a, const auto& b) { return a.depth < b.depth; });
    prev_event_id = extremities.back().event_id;
  } else {
    prev_event_id = *prev_event_id_in;
  }

  const auto state_groups =
      storage_controllers_->state->get_state_group_for_events({prev_event_id});
  const auto sgit = state_groups.find(prev_event_id);
  if (sgit == state_groups.end()) {
    throw std::runtime_error("Previous event ID not found ");
  }

  const std::int64_t current_state_group = sgit->second;
  pcp::types::StateMap<std::string> state_map =
      storage_controllers_->state->get_state_ids_for_group(current_state_group);

  std::vector<
      std::pair<pcp::events::EventPtr, pcp::state::UnpersistedEventContext>>
      events_and_contexts_to_send;
  events_and_contexts_to_send.reserve(event_dicts.size());

  std::optional<std::int64_t> depth;
  for (const auto& event_dict : event_dicts) {
    auto [event, created_ctx] = create_event(
        requester,
        event_dict,
        /*txn_id=*/std::nullopt,
        std::vector<std::string>{prev_event_id},
        /*auth_event_ids=*/std::nullopt,
        /*state_event_ids=*/std::nullopt,
        /*require_consent=*/true,
        /*outlier=*/false,
        depth,
        state_map,
        /*for_batch=*/true,
        current_state_group);

    prev_event_id = event->event_id();
    depth = event->depth() + 1;
    if (event->is_state()) {
      state_map[{event->type(), event->require_state_key()}] =
          event->event_id();
    }

    events_and_contexts_to_send.emplace_back(
        std::move(event), std::move(created_ctx.as_unpersisted()));
  }

  std::vector<EventPersistencePair> events_and_context;
  events_and_context.reserve(events_and_contexts_to_send.size());

  if (state_store_) {
    auto updated = state_store_->store_state_deltas_for_batched(
        std::move(events_and_contexts_to_send), room_id, current_state_group);
    for (auto& [ev, uctx] : updated) {
      auto ec = pcp::state::EventContext::with_state(
          storage_controllers_->state,
          uctx.state_group_after_event,
          uctx.state_group_before_event,
          uctx.state_delta_due_to_event,
          uctx.partial_state,
          uctx.build_state_group_deltas());
      ec.app_service_id = uctx.app_service_id;
      events_and_context.emplace_back(std::move(ev), std::move(ec));
    }
  } else {
    for (auto& [ev, uctx] : events_and_contexts_to_send) {
      auto ec = uctx.persist(*ev);
      events_and_context.emplace_back(std::move(ev), std::move(ec));
    }
  }

  (void)handle_new_client_event(
      requester,
      events_and_context,
      ratelimit,
      /*extra_users=*/{},
      ignore_shadow_ban);
}

pcp::events::EventPtr EventCreationHandler::_persist_events(
    const pcp::types::Requester& requester,
    const std::vector<EventPersistencePair>& events_and_context,
    bool ratelimit,
    const std::vector<pcp::types::UserID>& extra_users) {
  if (bulk_push_rule_evaluator_) {
    std::vector<pcp::push::PushEventPersistencePair> push_pairs;
    push_pairs.reserve(events_and_context.size());
    for (const auto& [ev, ctx] : events_and_context) {
      push_pairs.push_back(pcp::push::PushEventPersistencePair{
          ev, std::make_shared<StateEventContextPushAdapter>(&ctx)});
    }
    bulk_push_rule_evaluator_->action_for_events_by_user(push_pairs);
  }

  try {
    const auto& first_event = events_and_context.front().first;
    const std::string writer_instance =
        config_ != nullptr
            ? config_->worker.events_shard_config.get_instance(
                  first_event->room_id())
            : instance_name_;

    if (writer_instance != instance_name_) {
      // Применяем ratelimit на воркере-создателе перед отправкой на event writer.
      if (ratelimit && request_ratelimiter_) {
        for (const auto& [ev, _ctx] : events_and_context) {
          const bool admin_redaction =
              is_admin_redaction(ev->type(), ev->sender(), ev->redacts());
          request_ratelimiter_->ratelimit(
              to_ratelimit_requester(requester),
              /*update=*/true,
              admin_redaction);
        }
      }

      if (!hooks_.send_events_client) {
        throw pcp::api::SynapseError(
            500, "Replication send_events client is not configured");
      }

      pcp::Json result;
      try {
        result = hooks_.send_events_client(
            events_and_context,
            requester,
            ratelimit,
            extra_users,
            writer_instance);
      } catch (const pcp::api::SynapseError& e) {
        if (e.code == 409) {
          throw pcp::api::PartialStateConflictError();
        }
        throw;
      }

      const std::string event_id = result.at("event_id").get<std::string>();
      pcp::events::EventPtr event = events_and_context.back().first;

      if (event_id != event->event_id()) {
        // Событие было дедуплицировано на воркере-писателе.
        event = store_->events_worker->get_event(event_id);
      } else if (!result.contains("received_ts") ||
                 result.at("received_ts").is_null()) {
        event = store_->events_worker->get_event(event_id);
      } else {
        event->internal_metadata().set_stream_ordering(
            result.at("stream_id").get<std::int64_t>());
        event->internal_metadata().set_received_ts(
            result.at("received_ts").get<std::int64_t>());
        event->internal_metadata().set_instance_name(writer_instance);
      }
      return event;
    }

    return persist_and_notify_client_events(
        requester, events_and_context, ratelimit, extra_users);
  } catch (...) {
    // При любом сбое очищаем staged push actions для всех событий пакета.
    if (store_ && store_->push_actions) {
      for (const auto& [ev, _ctx] : events_and_context) {
        if (ev) {
          try {
            store_->push_actions->remove_push_actions_from_staging(
                ev->event_id());
          } catch (...) {
          }
        }
      }
    }
    throw;
  }
}

void EventCreationHandler::cache_joined_hosts_for_events(
    const std::vector<EventPersistencePair>& events_and_context) {
  if (!hooks_.external_cache.is_enabled ||
      !hooks_.external_cache.is_enabled() || !hooks_.external_cache.set) {
    return;
  }
  if (!external_cache_joined_hosts_updates_ || !state_ ||
      !storage_controllers_ || !storage_controllers_->state) {
    return;
  }

  for (const auto& [event, event_context] : events_and_context) {
    if (!event || event_context.partial_state) {
      continue;
    }

    std::vector<std::string> target_event_ids;
    if (event->room_version().msc4242_state_dags) {
      if (const auto pse = event->try_prev_state_events(); pse.has_value()) {
        target_event_ids = *pse;
      }
    } else {
      target_event_ids = event->prev_event_ids();
    }

    const auto state_entry = state_->resolve_state_groups_for_events(
        event->room_id(), target_event_ids);

    if (!state_entry || !state_entry->state_group().has_value()) {
      continue;
    }
    const std::int64_t sg = *state_entry->state_group();

    hooks_.external_cache.set(
        "event_to_prev_state_group",
        event->event_id(),
        pcp::Json(sg),
        60LL * 60 * 1000);

    if (external_cache_joined_hosts_updates_->contains(sg)) {
      return;
    }

    std::set<std::string> joined_hosts;
    {
      auto span = pcp::logging::start_active_span("get_joined_hosts");
      joined_hosts = storage_controllers_->state->get_joined_hosts(
          event->room_id(), *state_entry);
    }

    pcp::Json hosts_json = pcp::Json::array();
    for (const auto& host : joined_hosts) {
      hosts_json.push_back(host);
    }

    hooks_.external_cache.set(
        "get_joined_hosts",
        std::to_string(sg),
        hosts_json,
        60LL * 60 * 1000);

    external_cache_joined_hosts_updates_->set(sg, true);
  }
}

void EventCreationHandler::_validate_canonical_alias(
    const std::string& room_alias_str,
    const std::string& expected_room_id) {
  const auto room_alias = pcp::types::RoomAlias::from_string(room_alias_str);
  if (!hooks_.directory_get_association) {
    throw pcp::api::SynapseError(
        500, "DirectoryHandler::get_association hook is not configured");
  }

  pcp::Json mapping;
  try {
    mapping = hooks_.directory_get_association(room_alias);
  } catch (const pcp::api::SynapseError& e) {
    if (e.errcode == pcp::api::Codes::NOT_FOUND) {
      throw pcp::api::SynapseError(
          400,
          "Room alias " + room_alias_str + " does not point to the room",
          pcp::api::Codes::BAD_ALIAS);
    }
    throw;
  }

  if (!mapping.is_object() || !mapping.contains("room_id") ||
      !mapping.at("room_id").is_string() ||
      mapping.at("room_id").get<std::string>() != expected_room_id) {
    throw pcp::api::SynapseError(
        400,
        "Room alias " + room_alias_str + " does not point to the room",
        pcp::api::Codes::BAD_ALIAS);
  }
}

pcp::events::EventPtr EventCreationHandler::persist_and_notify_client_events(
    const pcp::types::Requester& requester,
    const std::vector<EventPersistencePair>& events_and_context,
    bool ratelimit,
    const std::vector<pcp::types::UserID>& extra_users) {
  if (events_and_context.empty()) {
    throw std::invalid_argument("events_and_context must not be empty");
  }

  for (const auto& [event, context] : events_and_context) {
    if (config_ != nullptr &&
        !config_->worker.events_shard_config.should_handle(
            instance_name_, event->room_id())) {
      throw std::logic_error(
          "Instance " + instance_name_ + " should not handle persistence for " +
          event->room_id());
    }

    if (ratelimit && request_ratelimiter_) {
      const bool admin_redaction =
          is_admin_redaction(event->type(), event->sender(), event->redacts());
      request_ratelimiter_->ratelimit(
          to_ratelimit_requester(requester),
          /*update=*/true,
          admin_redaction);
    }

    // Уведомляем слушателей о реальном входе пользователя в комнату.
    if (event->type() == pcp::api::EventTypes::Member &&
        event->membership() == pcp::api::Membership::JOIN &&
        event->state_key().has_value()) {
      const auto [current_membership, _ev_id] =
          store_->roommember->get_local_current_membership_for_user_in_room(
              *event->state_key(), event->room_id());
      if (current_membership != pcp::api::Membership::JOIN && notifier_) {
        notifier_->notify_user_joined_room(event->event_id(), event->room_id());
      }
    }

    if (event->type() == pcp::api::EventTypes::ServerACL &&
        storage_controllers_ && storage_controllers_->state) {
      storage_controllers_->state->invalidate_server_acl_for_room(
          event->room_id());
    }

    maybe_kick_guest_users(*event, context);

    if (event->type() == pcp::api::EventTypes::CanonicalAlias) {
      std::optional<std::string> original_alias;
      std::set<std::string> original_alt_aliases_set;

      if (const auto original_event_id = event->unsigned_data().replaces_state();
          original_event_id.has_value() && store_ && store_->events_worker) {
        const auto original_alias_event =
            store_->events_worker->get_event(*original_event_id);
        if (original_alias_event && original_alias_event->content().is_object()) {
          const auto& oc = original_alias_event->content();
          if (oc.contains("alias") && oc.at("alias").is_string()) {
            original_alias = oc.at("alias").get<std::string>();
          }
          if (oc.contains("alt_aliases") && oc.at("alt_aliases").is_array()) {
            for (const auto& item : oc.at("alt_aliases")) {
              if (item.is_string()) {
                original_alt_aliases_set.insert(item.get<std::string>());
              }
            }
          }
        }
      }

      const auto& content = event->content();
      if (content.contains("alias") && !content.at("alias").is_null()) {
        if (!content.at("alias").is_string()) {
          throw pcp::api::SynapseError(
              400,
              "The alias must be of type string.",
              pcp::api::Codes::INVALID_PARAM);
        }
        const std::string room_alias_str = content.at("alias").get<std::string>();
        if (!room_alias_str.empty() && room_alias_str != original_alias) {
          _validate_canonical_alias(room_alias_str, event->room_id());
        }
      }

      if (content.contains("alt_aliases")) {
        const auto& alt_aliases = content.at("alt_aliases");
        if (!alt_aliases.is_array()) {
          throw pcp::api::SynapseError(
              400,
              "The alt_aliases property must be a list.",
              pcp::api::Codes::INVALID_PARAM);
        }
        std::set<std::string> checked_new_aliases;
        for (const auto& item : alt_aliases) {
          if (!item.is_string()) {
            throw pcp::api::SynapseError(
                400,
                "Each alt_alias must be of type string.",
                pcp::api::Codes::INVALID_PARAM);
          }
          const std::string alias_str = item.get<std::string>();
          if (!original_alt_aliases_set.contains(alias_str) &&
              checked_new_aliases.insert(alias_str).second) {
            _validate_canonical_alias(alias_str, event->room_id());
          }
        }
      }
    }

    if (event->type() == pcp::api::EventTypes::Member) {
      const auto membership = event->membership();
      if (membership == pcp::api::Membership::INVITE) {
        const auto stripped = build_stripped_room_state(*event, context);
        (void)pcp::events::maybe_upsert_event_field(
            *event,
            event->unsigned_data(),
            "invite_room_state",
            pcp::Json(stripped));

        const auto invitee =
            pcp::types::UserID::from_string(event->require_state_key());
        if (!is_mine_id(invitee.to_string())) {
          if (!hooks_.federation_send_invite) {
            throw pcp::api::SynapseError(
                500, "FederationHandler::send_invite hook is not configured");
          }
          const auto returned_invite =
              hooks_.federation_send_invite(invitee.domain, event, context);
          if (returned_invite) {
            event->signatures().update(returned_invite->signatures().as_dict());
          }
        }
      }

      if (membership == pcp::api::Membership::KNOCK) {
        const auto stripped = build_stripped_room_state(*event, context);
        (void)pcp::events::maybe_upsert_event_field(
            *event,
            event->unsigned_data(),
            "knock_room_state",
            pcp::Json(stripped));
      }
    }

    if (event->type() == pcp::api::EventTypes::Redaction) {
      const auto redacts_opt = event->redacts();
      if (!redacts_opt.has_value()) {
        throw std::logic_error("m.room.redaction event is missing redacts");
      }

      const auto original_event = store_->events_worker->get_event(
          *redacts_opt,
          pcp::storage::main::EventRedactBehaviour::as_is,
          /*get_prev_content=*/false,
          /*allow_rejected=*/false,
          /*allow_none=*/true);

      const std::string room_version_id =
          store_->room->get_room_version_id(event->room_id());
      const auto room_version_obj =
          pcp::api::KNOWN_ROOM_VERSIONS.at(room_version_id);

      if (original_event) {
        if (original_event->type() == pcp::api::EventTypes::Create) {
          throw pcp::api::AuthError(
              403, "Redacting create events is not permitted");
        }
        if (original_event->room_id() != event->room_id()) {
          throw pcp::api::SynapseError(
              400, "Cannot redact event from a different room");
        }
        if (original_event->type() == pcp::api::EventTypes::ServerACL) {
          throw pcp::api::AuthError(
              403, "Redacting server ACL events is not permitted");
        }
      }

      const auto auth_types =
          pcp::auth_types_for_event(event->room_version(), *event);
      std::vector<pcp::types::StateFilter::TypeStateKeyPair> filter_types;
      filter_types.reserve(auth_types.size());
      for (const auto& [etype, skey] : auth_types) {
        filter_types.emplace_back(etype, skey);
      }

      const auto prev_state_ids = context.get_prev_state_ids(
          pcp::types::StateFilter::from_types(filter_types));
      const auto auth_events_ids =
          event_auth_handler_
              ? event_auth_handler_->compute_auth_events(
                    *event, prev_state_ids, /*for_verification=*/true)
              : std::vector<std::string>{};
      const auto auth_events_map =
          store_->events_worker->get_events(auth_events_ids);

      pcp::AuthEventsMap auth_events;
      for (const auto& [_, ev] : auth_events_map) {
        if (ev && ev->is_state()) {
          auth_events.emplace(
              pcp::types::StateKey{ev->type(), ev->require_state_key()}, ev);
        }
      }

      if (pcp::check_redaction(room_version_obj, *event, auth_events)) {
        if (!original_event) {
          throw pcp::api::NotFoundError("Could not find event " + *redacts_opt);
        }
        if (event->sender() != original_event->sender()) {
          throw pcp::api::AuthError(
              403, "You don't have permission to redact events");
        }
        event->internal_metadata().set_recheck_redaction(false);
      }
    }

    if (event->type() == pcp::api::EventTypes::Create) {
      const auto prev_state_ids = context.get_prev_state_ids();
      if (!prev_state_ids.empty()) {
        throw pcp::api::AuthError(
            403, "Changing the room create event is forbidden");
      }
    }
  }

  if (!storage_controllers_ || !storage_controllers_->persistence) {
    throw pcp::api::SynapseError(
        500, "EventsPersistenceStorageController is not configured");
  }

  const auto [persisted_events, max_stream_token] =
      storage_controllers_->persistence->persist_events(events_and_context);

  std::vector<
      std::pair<pcp::events::EventPtr, pcp::types::PersistedEventPosition>>
      events_and_pos;
  events_and_pos.reserve(persisted_events.size());

  for (const auto& event : persisted_events) {
    if (ephemeral_events_enabled_ && message_handler_ != nullptr) {
      message_handler_->maybe_schedule_expiry(*event);
    }

    const auto stream_ordering = event->internal_metadata().stream_ordering();
    if (!stream_ordering.has_value()) {
      throw std::logic_error("Persisted event is missing stream_ordering");
    }
    events_and_pos.emplace_back(
        event,
        pcp::types::PersistedEventPosition(instance_name_, *stream_ordering));

    if (event->type() == pcp::api::EventTypes::Message) {
      const auto req_user = requester.user();
      const auto req_device = requester.device_id;
      auto alive = alive_;
      dispatch_background(
          "bump_presence_active_time", [this, alive, req_user, req_device]() {
            if (!alive->load(std::memory_order_acquire)) {
              return;
            }
            _bump_active_time(req_user, req_device);
          });
    }
  }

  // Асинхронно уведомляем Notifier о сохранённых событиях комнаты.
  if (notifier_) {
    auto notifier_ref = notifier_;
    auto events_copy = std::move(events_and_pos);
    auto token_copy = max_stream_token;
    auto extra_copy = extra_users;
    dispatch_background(
        "notify_new_room_events",
        [notifier_ref = std::move(notifier_ref),
         events_copy = std::move(events_copy),
         token_copy = std::move(token_copy),
         extra_copy = std::move(extra_copy)]() {
          try {
            notifier_ref->on_new_room_events(
                events_copy, token_copy, extra_copy);
          } catch (...) {
            message_logger()->exception(
                "Error notifying about new room events");
          }
        });
  }

  return persisted_events.back();
}

bool EventCreationHandler::is_admin_redaction(
    std::string_view event_type,
    const std::string& sender,
    const std::optional<std::string>& redacts) {
  if (event_type != pcp::api::EventTypes::Redaction) {
    return false;
  }
  if (!redacts.has_value()) {
    throw std::logic_error("Redaction event is missing redacts field");
  }
  if (!store_ || !store_->events_worker) {
    return false;
  }

  const auto original_event = store_->events_worker->get_event(
      *redacts,
      pcp::storage::main::EventRedactBehaviour::as_is,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true);

  return original_event != nullptr && sender != original_event->sender();
}

void EventCreationHandler::_check_redaction_allowed_period(
    const pcp::Json& event_dict) {
  if (config_ == nullptr ||
      !config_->server.redaction_allowed_period.has_value()) {
    return;
  }
  const std::int64_t period = *config_->server.redaction_allowed_period;

  std::optional<std::string> redacts;
  if (event_dict.contains("content") && event_dict.at("content").is_object() &&
      event_dict.at("content").contains("redacts") &&
      event_dict.at("content").at("redacts").is_string()) {
    redacts = event_dict.at("content").at("redacts").get<std::string>();
  } else if (event_dict.contains("redacts") &&
             event_dict.at("redacts").is_string()) {
    redacts = event_dict.at("redacts").get<std::string>();
  }

  if (!redacts.has_value() || !event_dict.contains("room_id") ||
      !event_dict.at("room_id").is_string()) {
    return;
  }
  const std::string room_id = event_dict.at("room_id").get<std::string>();

  if (!store_ || !store_->events_worker) {
    return;
  }

  auto target = store_->events_worker->get_event(
      *redacts,
      pcp::storage::main::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true,
      room_id);
  if (!target) {
    return;
  }

  // Если редактируется правка (m.replace), ориентируемся на исходное событие.
  if (const auto rel = pcp::events::relation_from_event(*target);
      rel.has_value() && rel->rel_type == pcp::api::RelationTypes::REPLACE) {
    const auto original = store_->events_worker->get_event(
        rel->parent_id,
        pcp::storage::main::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        /*allow_none=*/true,
        room_id);
    if (original) {
      target = original;
    }
  }

  if (target->type() != pcp::api::EventTypes::Message) {
    return;
  }

  const std::int64_t now_ms = clock_ != nullptr ? clock_->time_msec() : 0;
  if (target->origin_server_ts() < now_ms - period) {
    throw pcp::api::SynapseError(
        403,
        "Events older than " + std::to_string(period) +
            "ms cannot be redacted.",
        pcp::api::Codes::FORBIDDEN);
  }
}

void EventCreationHandler::maybe_kick_guest_users(
    const pcp::events::EventBase& event,
    const pcp::state::EventContext& context) {
  if (event.type() != pcp::api::EventTypes::GuestAccess) {
    return;
  }
  if (event.content().is_object()) {
    const auto it = event.content().find(
        std::string(pcp::api::EventContentFields::GUEST_ACCESS));
    if (it != event.content().end() && it->is_string() &&
        it->get<std::string>() == pcp::api::GuestAccess::CAN_JOIN) {
      return;
    }
  }

  const auto current_state_ids = context.get_current_state_ids();
  if (!store_ || !store_->events_worker) {
    return;
  }

  std::vector<std::string> ids;
  ids.reserve(current_state_ids.size());
  for (const auto& [_, eid] : current_state_ids) {
    ids.push_back(eid);
  }
  const auto current_state_dict = store_->events_worker->get_events(ids);
  std::vector<pcp::events::EventPtr> current_state;
  current_state.reserve(current_state_dict.size());
  for (const auto& [_, ev] : current_state_dict) {
    if (ev) {
      current_state.push_back(ev);
    }
  }

  message_logger()->infof(
      "maybe_kick_guest_users for room %s (%zu state events)",
      event.room_id().c_str(),
      current_state.size());
  if (hooks_.kick_guest_users) {
    hooks_.kick_guest_users(current_state);
  }
}

void EventCreationHandler::_bump_active_time(
    const pcp::types::UserID& user,
    const std::optional<std::string>& device_id) {
  try {
    if (hooks_.bump_presence_active_time) {
      hooks_.bump_presence_active_time(user, device_id);
    }
  } catch (...) {
    message_logger()->exception("Error bumping presence active time");
  }
}

void EventCreationHandler::_send_dummy_events_to_fill_extremities() {
  if (!store_ || !store_->federation) {
    return;
  }

  _expire_rooms_to_exclude_from_dummy_event_insertion();

  std::vector<std::string> excluded_rooms;
  {
    std::lock_guard<std::mutex> lock(dummy_exclusion_mutex_);
    excluded_rooms.reserve(rooms_to_exclude_from_dummy_event_insertion_.size());
    for (const auto& [rid, _ts] : rooms_to_exclude_from_dummy_event_insertion_) {
      excluded_rooms.push_back(rid);
    }
  }

  const auto room_ids = store_->federation->get_rooms_with_many_extremities(
      dummy_events_threshold_, /*limit=*/5, excluded_rooms);

  for (const auto& room_id : room_ids) {
    bool dummy_event_sent = false;
    {
      auto lock_guard = acquire_rw_lock(
          std::string(NEW_EVENT_DURING_PURGE_LOCK_NAME),
          room_id,
          /*write=*/false);
      dummy_event_sent = _send_dummy_event_for_room(room_id);
    }

    if (!dummy_event_sent) {
      message_logger()->infof(
          "Failed to send dummy event into room %s. Will exclude it from future attempts until cache expires",
          room_id.c_str());
      const std::int64_t now = clock_ != nullptr ? clock_->time_msec() : 0;
      std::lock_guard<std::mutex> lock(dummy_exclusion_mutex_);
      rooms_to_exclude_from_dummy_event_insertion_[room_id] = now;
    }
  }
}

void EventCreationHandler::_send_dummy_event_after_room_join(
    const std::string& room_id) {
  bool dummy_event_sent = false;
  {
    auto lock_guard = acquire_rw_lock(
        std::string(NEW_EVENT_DURING_PURGE_LOCK_NAME),
        room_id,
        /*write=*/false);
    dummy_event_sent =
        _send_dummy_event_for_room(room_id, /*proactively_send=*/true);
  }

  if (!dummy_event_sent) {
    message_logger()->warningf(
        "Failed to send dummy event into room %s after remote join; no local user with permission was found",
        room_id.c_str());
  }
}

bool EventCreationHandler::_send_dummy_event_for_room(
    const std::string& room_id,
    bool proactively_send) {
  if (!store_ || !store_->roommember) {
    return false;
  }

  const auto members = store_->roommember->get_local_users_in_room(room_id);
  for (const auto& user_id : members) {
    const auto requester = pcp::types::create_requester(
        user_id,
        /*access_token_id=*/std::nullopt,
        /*is_guest=*/false,
        /*scope=*/{},
        /*shadow_banned=*/false,
        /*device_id=*/std::nullopt,
        /*app_service_id=*/std::nullopt,
        server_name_);

    try {
      constexpr int kMaxRetries = 5;
      for (int i = 0; i < kMaxRetries; ++i) {
        try {
          auto [event, unpersisted_context] = create_event(
              requester,
              pcp::Json{
                  {"type", std::string(pcp::api::EventTypes::Dummy)},
                  {"content", pcp::Json::object()},
                  {"room_id", room_id},
                  {"sender", user_id},
              });
          auto context = unpersisted_context.persist(*event);
          event->internal_metadata().set_proactively_send(proactively_send);

          (void)handle_new_client_event(
              requester,
              {{event, std::move(context)}},
              /*ratelimit=*/false,
              /*extra_users=*/{},
              /*ignore_shadow_ban=*/true);
          break;
        } catch (const pcp::api::PartialStateConflictError&) {
          if (i == kMaxRetries - 1) {
            throw;
          }
        }
      }
      return true;
    } catch (const pcp::api::AuthError&) {
      message_logger()->infof(
          "Failed to send dummy event into room %s for user %s due to lack of power. Will try another user",
          room_id.c_str(),
          user_id.c_str());
    }
  }
  return false;
}

void EventCreationHandler::_expire_rooms_to_exclude_from_dummy_event_insertion() {
  const std::int64_t now_ms = clock_ != nullptr ? clock_->time_msec() : 0;
  const std::int64_t expire_before =
      now_ms - DUMMY_EVENT_ROOM_EXCLUSION_EXPIRY_MS;

  std::lock_guard<std::mutex> lock(dummy_exclusion_mutex_);
  for (auto it = rooms_to_exclude_from_dummy_event_insertion_.begin();
       it != rooms_to_exclude_from_dummy_event_insertion_.end();) {
    if (it->second < expire_before) {
      message_logger()->debugf(
          "Expiring room id %s from dummy event insertion exclusion cache",
          it->first.c_str());
      it = rooms_to_exclude_from_dummy_event_insertion_.erase(it);
    } else {
      ++it;
    }
  }
}

std::pair<pcp::events::EventPtr, CreatedEventContext>
EventCreationHandler::_rebuild_event_after_third_party_rules(
    const pcp::Json& third_party_result,
    const pcp::events::EventBase& original_event) {
  std::optional<pcp::events::EventBuilder> builder_opt;
  try {
    builder_opt.emplace(event_builder_factory_->for_room_version(
        original_event.room_version(), third_party_result));
    validator_.validate_builder(*builder_opt);
  } catch (const pcp::api::SynapseError& e) {
    throw pcp::api::SynapseError(
        500,
        "Third party rules module created an invalid event: " + e.msg,
        e.errcode,
        e.additional_fields,
        e.headers);
  }

  pcp::events::EventBuilder& builder = *builder_opt;

  // Проверяем неизменяемость room_id, type и state_key.
  const std::optional<std::string> orig_room_id =
      (original_event.room_version().msc4291_room_ids_as_hashes &&
       original_event.type() == pcp::api::EventTypes::Create &&
       original_event.is_state())
          ? std::optional<std::string>(std::nullopt)
          : std::optional<std::string>(original_event.room_id());

  if (builder.room_id != orig_room_id) {
    throw std::runtime_error(
        "Third party rules module created an invalid event: cannot change field room_id");
  }
  if (builder.type != original_event.type()) {
    throw std::runtime_error(
        "Third party rules module created an invalid event: cannot change field type");
  }
  if (builder.try_state_key() != original_event.state_key()) {
    throw std::runtime_error(
        "Third party rules module created an invalid event: cannot change field state_key");
  }

  if (!is_mine_id(builder.sender)) {
    throw std::runtime_error(
        "Third party rules module created an invalid event: invalid sender " +
        builder.sender);
  }

  copy_internal_metadata(
      original_event.internal_metadata(), builder.internal_metadata);

  std::vector<std::string> prev_event_ids;
  if (builder.room_id.has_value() &&
      !(builder.type == pcp::api::EventTypes::Create &&
        original_event.room_version().msc4291_room_ids_as_hashes)) {
    prev_event_ids =
        store_->federation->get_prev_events_for_room(*builder.room_id);
  }

  std::optional<std::vector<std::string>> prev_state_events;
  if (original_event.room_version().msc4242_state_dags) {
    if (builder.type != pcp::api::EventTypes::Create &&
        builder.room_id.has_value()) {
      const auto ext =
          store_->federation->get_state_dag_extremities(*builder.room_id);
      prev_state_events = std::vector<std::string>(ext.begin(), ext.end());
    } else {
      prev_state_events = std::vector<std::string>{};
    }
  }

  auto event = builder.build(
      prev_event_ids, std::nullopt, std::nullopt, prev_state_events);
  auto context = CreatedEventContext(state_->calculate_context_info(*event));

  return {std::move(event), std::move(context)};
}

}  // namespace pcp::handlers
