// Реализация обработчиков жизненного цикла комнат Matrix:
// RoomCreationHandler, RoomContextHandler, TimestampLookupHandler и
// RoomShutdownHandler (перевод synapse/handlers/room.py Matrix Synapse v1.167.1).

#include "pcp/handlers/room.hpp"

#include "pcp/event_auth.hpp"
#include "pcp/handlers/room_member.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/replication/tcp/handler.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/storage/databases/state/store.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cassert>
#include <cctype>
#include <cinttypes>
#include <cmath>
#include <cstdlib>
#include <random>
#include <set>
#include <stdexcept>
#include <unordered_map>
#include <unordered_set>

namespace pcp::handlers {

namespace {

// Логгер модуля synapse.handlers.room.
std::shared_ptr<pcp::logging::Logger> room_logger() {
  return pcp::logging::get_logger("synapse.handlers.room");
}

// Генератор случайных целых чисел в диапазоне [min_val, max_val] (для shadow-ban и retry).
int random_int_inclusive(int min_val, int max_val) {
  thread_local std::mt19937_64 rng{std::random_device{}()};
  std::uniform_int_distribution<int> dist(min_val, max_val);
  return dist(rng);
}

// Преобразование pcp::types::Requester -> pcp::api::AuthRequester.
pcp::api::AuthRequester to_auth_requester(
    const pcp::types::Requester& requester) {
  std::unordered_set<std::string> scopes(requester.scope.begin(),
                                         requester.scope.end());
  return pcp::api::create_auth_requester(
      requester.user_id,
      requester.access_token_id,
      requester.is_guest,
      std::move(scopes),
      requester.shadow_banned,
      requester.device_id,
      requester.app_service_id,
      requester.authenticated_entity);
}

// Преобразование pcp::types::Requester -> pcp::api::RatelimitRequester.
pcp::api::RatelimitRequester to_ratelimit_requester(
    const pcp::types::Requester& requester) {
  return pcp::api::RatelimitRequester{
      .user_id = requester.user_id,
      .authenticated_entity = requester.authenticated_entity,
      .app_service_id = requester.app_service_id,
  };
}

// Преобразование pcp::types::Requester -> pcp::api::AuthBlockingRequester.
pcp::api::AuthBlockingRequester to_auth_blocking_requester(
    const pcp::types::Requester& requester) {
  return pcp::api::AuthBlockingRequester{
      .authenticated_entity = requester.authenticated_entity.empty()
                                  ? requester.user_id
                                  : requester.authenticated_entity,
      .app_service_id = requester.app_service_id,
  };
}

// Преобразует JSON-значение уровня прав (число или строковое целое) в int64_t.
std::int64_t parse_power_level_int(const pcp::Json& value,
                                   std::int64_t fallback) noexcept {
  if (value.is_number_integer()) {
    return value.get<std::int64_t>();
  }
  if (value.is_number_unsigned()) {
    return static_cast<std::int64_t>(value.get<std::uint64_t>());
  }
  if (value.is_string()) {
    try {
      const std::string& s = value.get_ref<const std::string&>();
      std::size_t idx = 0;
      const std::int64_t parsed = std::stoll(s, &idx, 10);
      if (idx == s.size()) {
        return parsed;
      }
    } catch (...) {
    }
  }
  return fallback;
}

// Проверяет, содержит ли строка пробельные символы ASCII (аналог string.whitespace).
bool contains_whitespace(std::string_view text) noexcept {
  for (unsigned char ch : text) {
    if (std::isspace(ch) != 0) {
      return true;
    }
  }
  return false;
}

// ============================================================================
// Адаптер DataStore -> pcp::api::RatelimitStoreInterface
// ============================================================================

class RoomDataStoreRatelimitAdapter final
    : public pcp::api::RatelimitStoreInterface {
 public:
  explicit RoomDataStoreRatelimitAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_id(
      const std::string& as_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    auto as_opt = store_->appservice->get_app_service_by_id(as_id);
    if (!as_opt.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{
        .id = as_opt->id,
        .rate_limited = as_opt->is_rate_limited(),
    };
  }

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_user_id(
      const std::string& user_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    auto as_opt = store_->appservice->get_app_service_by_user_id(user_id);
    if (!as_opt.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{
        .id = as_opt->id,
        .rate_limited = as_opt->is_rate_limited(),
    };
  }

  std::optional<pcp::api::UserRatelimitOverride> get_ratelimit_for_user(
      const std::string& user_id) override {
    if (!store_ || !store_->room) {
      return std::nullopt;
    }
    auto ov = store_->room->get_ratelimit_for_user(user_id);
    if (!ov.has_value()) {
      return std::nullopt;
    }
    pcp::api::UserRatelimitOverride res;
    if (ov->messages_per_second.has_value()) {
      res.messages_per_second =
          static_cast<double>(*ov->messages_per_second);
    }
    res.burst_count = ov->burst_count;
    return res;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// Адаптер StateGroupStore -> pcp::events::EventContextStateStoreInterface
// ============================================================================

class StateGroupEventContextAdapter final
    : public pcp::events::EventContextStateStoreInterface {
 public:
  StateGroupEventContextAdapter(
      std::shared_ptr<pcp::storage::state::StateGroupStore> state_store,
      std::shared_ptr<pcp::storage::controllers::StateStorageController>
          state_controller)
      : state_store_(std::move(state_store)),
        state_controller_(std::move(state_controller)) {}

  pcp::types::StateMap<std::string> get_state_ids_for_group(
      std::int64_t state_group,
      const std::optional<pcp::types::StateFilter>& state_filter) override {
    if (state_controller_) {
      return state_controller_->get_state_ids_for_group(state_group,
                                                        state_filter);
    }
    if (state_store_) {
      auto groups = state_store_->_get_state_for_groups(
          std::vector<std::int64_t>{state_group}, state_filter);
      auto it = groups.find(state_group);
      if (it != groups.end()) {
        return std::move(it->second);
      }
    }
    return {};
  }

  std::int64_t store_state_group(
      const std::string& event_id,
      const std::string& room_id,
      std::optional<std::int64_t> prev_group,
      const std::optional<pcp::types::StateMap<std::string>>& delta_ids,
      const std::optional<pcp::types::StateMap<std::string>>& current_state_ids)
      override {
    if (state_store_) {
      return state_store_->store_state_group(
          event_id, room_id, prev_group, delta_ids, current_state_ids);
    }
    if (state_controller_) {
      return state_controller_->store_state_group(
          event_id, room_id, prev_group, delta_ids, current_state_ids);
    }
    throw std::runtime_error("StateGroupStore is not configured");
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
    if (!state_store_) {
      throw std::runtime_error("StateGroupStore is not configured");
    }

    // Конвертируем контексты pcp::events::UnpersistedEventContext в
    // pcp::state::UnpersistedEventContext для пакетной записи в БД состояния.
    std::vector<
        std::pair<pcp::events::EventPtr, pcp::state::UnpersistedEventContext>>
        state_batch;
    state_batch.reserve(events_and_context.size());

    std::vector<pcp::events::EventContextStorage> orig_storages;
    std::vector<std::shared_ptr<pcp::config::ApplicationService>> orig_as;
    orig_storages.reserve(events_and_context.size());
    orig_as.reserve(events_and_context.size());

    for (const auto& [event, ctx_base] : events_and_context) {
      auto* unpersisted =
          dynamic_cast<pcp::events::UnpersistedEventContext*>(ctx_base.get());
      if (!unpersisted) {
        throw std::invalid_argument(
            "Expected UnpersistedEventContext in store_state_deltas_for_batched");
      }
      orig_storages.push_back(unpersisted->storage());
      orig_as.push_back(unpersisted->app_service);

      pcp::state::UnpersistedEventContext state_ctx(
          state_controller_,
          unpersisted->state_group_before_event,
          unpersisted->state_group_after_event,
          unpersisted->state_delta_due_to_event,
          unpersisted->prev_group_for_state_group_before_event,
          unpersisted->delta_ids_to_state_group_before_event,
          unpersisted->partial_state,
          unpersisted->state_map_before_event);
      if (unpersisted->app_service) {
        state_ctx.app_service_id = unpersisted->app_service->id;
      }
      state_batch.emplace_back(event, std::move(state_ctx));
    }

    auto persisted_batch = state_store_->store_state_deltas_for_batched(
        std::move(state_batch), room_id, last_known_state_group);

    std::vector<
        std::pair<pcp::events::EventPtr,
                  std::shared_ptr<pcp::events::UnpersistedEventContext>>>
        result;
    result.reserve(persisted_batch.size());

    for (std::size_t i = 0; i < persisted_batch.size(); ++i) {
      const auto& [ev, sctx] = persisted_batch[i];
      pcp::events::EventContextStorage storage =
          (i < orig_storages.size()) ? orig_storages[i]
                                     : pcp::events::EventContextStorage{};
      storage.state = this;

      auto out_ctx = std::make_shared<pcp::events::UnpersistedEventContext>(
          storage,
          sctx.state_group_before_event,
          sctx.state_group_after_event,
          sctx.state_delta_due_to_event,
          sctx.prev_group_for_state_group_before_event,
          sctx.delta_ids_to_state_group_before_event,
          sctx.partial_state,
          sctx.state_map_before_event);
      if (i < orig_as.size()) {
        out_ctx->app_service = orig_as[i];
      }
      result.emplace_back(ev, std::move(out_ctx));
    }
    return result;
  }

 private:
  std::shared_ptr<pcp::storage::state::StateGroupStore> state_store_;
  std::shared_ptr<pcp::storage::controllers::StateStorageController>
      state_controller_;
};

// ============================================================================
// Адаптер DataStore + StorageControllers -> pcp::VisibilityStorage
// ============================================================================

class RoomDataStoreVisibilityAdapter final : public pcp::VisibilityStorage {
 public:
  RoomDataStoreVisibilityAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          controllers,
      const pcp::util::Clock& clock,
      bool msc4354_enabled)
      : store_(std::move(store)),
        controllers_(std::move(controllers)),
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
    if (!store_ || !store_->account_data) {
      return {};
    }
    return store_->account_data->get_admin_client_config_for_user(
        std::string(user_id));
  }

  [[nodiscard]] bool is_server_admin(std::string_view user_id) const override {
    if (!store_ || !store_->registration) {
      return false;
    }
    return store_->registration->is_server_admin(std::string(user_id));
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_users(
      std::string_view user_id) const override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    auto s = store_->account_data->ignored_users(std::string(user_id));
    return std::unordered_set<std::string>(s.begin(), s.end());
  }

  [[nodiscard]] std::unordered_set<std::string> ignored_by(
      std::string_view user_id) const override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    auto s = store_->account_data->ignored_by(std::string(user_id));
    return std::unordered_set<std::string>(s.begin(), s.end());
  }

  [[nodiscard]] std::unordered_map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids) const override {
    if (!store_ || !store_->user_erasure) {
      return {};
    }
    auto m = store_->user_erasure->are_users_erased(user_ids);
    return std::unordered_map<std::string, bool>(m.begin(), m.end());
  }

  [[nodiscard]] pcp::types::RetentionPolicy get_retention_policy_for_room(
      std::string_view room_id) const override {
    if (!store_ || !store_->room) {
      return {};
    }
    return store_->room->get_retention_policy_for_room(std::string(room_id));
  }

  [[nodiscard]] bool is_partial_state_room(
      std::string_view room_id) const override {
    if (!store_ || !store_->room) {
      return false;
    }
    return store_->room->is_partial_state_room(std::string(room_id));
  }

  [[nodiscard]] std::unordered_set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      std::string_view room_id) const override {
    if (!controllers_ || !controllers_->state) {
      return {};
    }
    auto hosts = controllers_->state
                     ->get_current_hosts_in_room_or_partial_state_approximation(
                         std::string(room_id));
    return std::unordered_set<std::string>(hosts.begin(), hosts.end());
  }

  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr>
  get_events(const std::vector<std::string>& event_ids,
             bool get_prev_content) const override {
    if (!store_ || !store_->events_worker) {
      return {};
    }
    return store_->events_worker->get_events(
        event_ids,
        pcp::events::EventRedactBehaviour::redact,
        get_prev_content,
        /*allow_rejected=*/false);
  }

  [[nodiscard]] std::unordered_map<std::string,
                                   pcp::types::StateMap<pcp::events::EventPtr>>
  get_state_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (!controllers_ || !controllers_->state) {
      return {};
    }
    return controllers_->state->get_state_for_events(event_ids, state_filter);
  }

  [[nodiscard]] std::unordered_map<std::string,
                                   pcp::types::StateMap<std::string>>
  get_state_ids_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override {
    if (!controllers_ || !controllers_->state) {
      return {};
    }
    return controllers_->state->get_state_ids_for_events(event_ids,
                                                         state_filter);
  }

  [[nodiscard]] std::optional<pcp::ServerAclEvaluator> get_server_acl_for_room(
      std::string_view room_id) const override {
    if (!controllers_ || !controllers_->state) {
      return std::nullopt;
    }
    auto acl_event = controllers_->state->get_current_state_event(
        std::string(room_id), std::string(pcp::api::EventTypes::ServerACL), "");
    if (!acl_event) {
      return std::nullopt;
    }
    return pcp::server_acl_evaluator_from_event(*acl_event);
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers> controllers_;
  const pcp::util::Clock* clock_ = nullptr;
  bool msc4354_enabled_ = false;
};

// ============================================================================
// Адаптер DataStore -> pcp::events::BundledAggregationsStoreInterface
// ============================================================================

class RoomDataStoreBundledAggregationsAdapter final
    : public pcp::events::BundledAggregationsStoreInterface {
 public:
  explicit RoomDataStoreBundledAggregationsAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::unordered_set<std::string> ignored_users(
      const std::string& user_id) override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    auto ignored = store_->account_data->ignored_users(user_id);
    return std::unordered_set<std::string>(ignored.begin(), ignored.end());
  }

  std::unordered_map<std::string, pcp::events::ThreadAggregation>
  get_threads_for_events(
      const std::unordered_map<std::string, pcp::events::EventPtr>&
          events_by_id,
      const std::unordered_map<std::string, std::string>& relations_by_id,
      const std::string& user_id,
      const std::unordered_set<std::string>& ignored_users_set) override {
    std::unordered_map<std::string, pcp::events::ThreadAggregation> result;
    if (!store_ || !store_->relations || events_by_id.empty()) {
      return result;
    }

    // Исключаем события, сами являющиеся ответами в тредах или редактированиями.
    std::vector<std::string> candidate_ids;
    candidate_ids.reserve(events_by_id.size());
    for (const auto& [ev_id, ev] : events_by_id) {
      (void)ev;
      auto rel_it = relations_by_id.find(ev_id);
      if (rel_it != relations_by_id.end() &&
          (rel_it->second == pcp::api::RelationTypes::THREAD ||
           rel_it->second == pcp::api::RelationTypes::REPLACE)) {
        continue;
      }
      candidate_ids.push_back(ev_id);
    }
    if (candidate_ids.empty()) {
      return result;
    }

    auto summaries = store_->relations->get_thread_summaries(candidate_ids);
    std::vector<std::string> thread_root_ids;
    thread_root_ids.reserve(summaries.size());
    for (const auto& [root_id, summary_opt] : summaries) {
      if (summary_opt.has_value() && summary_opt->latest_event != nullptr) {
        thread_root_ids.push_back(root_id);
      }
    }
    if (thread_root_ids.empty()) {
      return result;
    }

    auto participated =
        store_->relations->get_threads_participated(thread_root_ids, user_id);

    std::map<std::pair<std::string, std::string>, std::int64_t> ignored_counts;
    if (!ignored_users_set.empty()) {
      std::set<std::string> ignored_ordered(ignored_users_set.begin(),
                                            ignored_users_set.end());
      ignored_counts = store_->relations->get_threaded_messages_per_user(
          thread_root_ids, ignored_ordered);
    }

    for (const auto& root_id : thread_root_ids) {
      const auto& summary = *summaries.at(root_id);
      std::int64_t count = summary.count;
      if (!ignored_counts.empty()) {
        for (const auto& ignored_u : ignored_users_set) {
          auto ic_it = ignored_counts.find({root_id, ignored_u});
          if (ic_it != ignored_counts.end()) {
            count -= ic_it->second;
          }
        }
      }
      if (count <= 0) {
        continue;
      }
      // Если последнее событие ветки принадлежит игнорируемому пользователю,
      // всё равно возвращаем сводку с корректным числом неигнорируемых ответов.
      bool user_participated = false;
      if (auto p_it = participated.find(root_id); p_it != participated.end()) {
        user_participated = p_it->second;
      }
      result.emplace(
          root_id,
          pcp::events::ThreadAggregation(
              summary.latest_event, count, user_participated));
    }
    return result;
  }

  std::unordered_map<std::string, std::vector<pcp::events::EventPtr>>
  get_references_for_events(
      const std::vector<std::string>& event_ids,
      const std::unordered_set<std::string>& ignored_users_set) override {
    std::unordered_map<std::string, std::vector<pcp::events::EventPtr>> result;
    if (!store_ || !store_->relations || !store_->events_worker ||
        event_ids.empty()) {
      return result;
    }

    auto refs_map = store_->relations->get_references_for_events(event_ids);
    std::vector<std::string> needed_ref_ids;
    for (const auto& [parent_id, rel_list] : refs_map) {
      (void)parent_id;
      for (const auto& rel : rel_list) {
        if (!ignored_users_set.contains(rel.sender)) {
          needed_ref_ids.push_back(rel.event_id);
        }
      }
    }
    if (needed_ref_ids.empty()) {
      return result;
    }

    auto loaded = store_->events_worker->get_events(needed_ref_ids);
    for (const auto& [parent_id, rel_list] : refs_map) {
      std::vector<pcp::events::EventPtr> parent_refs;
      for (const auto& rel : rel_list) {
        if (ignored_users_set.contains(rel.sender)) {
          continue;
        }
        auto ev_it = loaded.find(rel.event_id);
        if (ev_it != loaded.end() && ev_it->second) {
          parent_refs.push_back(ev_it->second);
        }
      }
      if (!parent_refs.empty()) {
        result.emplace(parent_id, std::move(parent_refs));
      }
    }
    return result;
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

// ============================================================================
// Фильтрация списка EventPtr через pcp::api::Filter
// ============================================================================

std::vector<pcp::events::EventPtr> filter_event_ptrs(
    const pcp::api::Filter& filter,
    const std::vector<pcp::events::EventPtr>& events) {
  if (events.empty()) {
    return {};
  }
  std::vector<pcp::api::FilterableEvent> filterable;
  filterable.reserve(events.size());
  std::unordered_map<std::string, pcp::events::EventPtr> by_id;
  by_id.reserve(events.size());

  for (const auto& ev : events) {
    if (!ev) {
      continue;
    }
    pcp::api::FilterableEvent fe;
    fe.event_id = ev->event_id();
    fe.type = ev->type();
    fe.sender = ev->sender();
    fe.room_id = ev->room_id();
    fe.state_key = ev->state_key();
    fe.content = ev->content();
    if (auto rel = ev->get_relation(); rel.has_value()) {
      fe.rel_type = rel->rel_type;
    }
    fe.is_room_event = true;
    by_id.emplace(ev->event_id(), ev);
    filterable.push_back(std::move(fe));
  }

  auto matched = filter.filter_events(filterable);
  std::vector<pcp::events::EventPtr> result;
  result.reserve(matched.size());
  for (const auto& fe : matched) {
    if (fe.event_id.has_value()) {
      auto it = by_id.find(*fe.event_id);
      if (it != by_id.end()) {
        result.push_back(it->second);
      }
    }
  }
  return result;
}

// ============================================================================
// Резервная SQL-реализация get_events_around (соответствует stream.py:get_events_around)
// ============================================================================

RoomEventsAroundResult get_events_around_sql(
    pcp::storage::main::DataStore& store,
    const std::string& room_id,
    const std::string& event_id,
    std::int64_t before_limit,
    std::int64_t after_limit,
    const pcp::api::Filter* event_filter) {
  struct RawAroundIds {
    std::vector<std::string> before_ids;
    std::vector<std::string> after_ids;
    std::optional<std::pair<std::int64_t, std::int64_t>> start_pos;
    std::optional<std::pair<std::int64_t, std::int64_t>> end_pos;
    std::int64_t target_topo = 0;
    std::int64_t target_stream = 0;
  };

  auto raw = store.db_pool().run_interaction<RawAroundIds>(
      "get_events_around",
      [&](pcp::storage::LoggingTransaction& txn) -> RawAroundIds {
        txn.execute(
            "SELECT stream_ordering, topological_ordering "
            "FROM events "
            "WHERE event_id = ? AND room_id = ?",
            pcp::storage::SqlParams{event_id, room_id});
        auto row_opt = txn.fetchone();
        if (!row_opt.has_value()) {
          throw pcp::api::NotFoundError("Could not find event " + event_id);
        }

        RawAroundIds out;
        out.target_stream = pcp::storage::sql_as_int((*row_opt)[0], 0);
        out.target_topo = pcp::storage::sql_as_int((*row_opt)[1], 0);

        // Собираем условия WHERE для фильтрации типов/отправителей (если заданы).
        auto append_filter_clause =
            [&](std::string& sql, pcp::storage::SqlParams& params) {
              if (!event_filter) {
                return;
              }
              if (event_filter->types().has_value() &&
                  !event_filter->types()->empty()) {
                bool has_wildcard = false;
                for (const auto& t : *event_filter->types()) {
                  if (!t.empty() && t.back() == '*') {
                    has_wildcard = true;
                    break;
                  }
                }
                if (!has_wildcard) {
                  sql += " AND type IN (";
                  for (std::size_t i = 0; i < event_filter->types()->size();
                       ++i) {
                    if (i > 0) {
                      sql += ", ";
                    }
                    sql += "?";
                    params.push_back((*event_filter->types())[i]);
                  }
                  sql += ")";
                }
              }
              if (event_filter->senders().has_value() &&
                  !event_filter->senders()->empty()) {
                sql += " AND sender IN (";
                for (std::size_t i = 0; i < event_filter->senders()->size();
                     ++i) {
                  if (i > 0) {
                    sql += ", ";
                  }
                  sql += "?";
                  params.push_back((*event_filter->senders())[i]);
                }
                sql += ")";
              }
              if (!event_filter->not_senders().empty()) {
                sql += " AND sender NOT IN (";
                for (std::size_t i = 0; i < event_filter->not_senders().size();
                     ++i) {
                  if (i > 0) {
                    sql += ", ";
                  }
                  sql += "?";
                  params.push_back(event_filter->not_senders()[i]);
                }
                sql += ")";
              }
            };

        // События ДО целевого (в обратном порядке, как в stream.py).
        if (before_limit > 0) {
          std::string sql =
              "SELECT event_id, topological_ordering, stream_ordering "
              "FROM events "
              "WHERE room_id = ? AND NOT outlier "
              "AND (topological_ordering < ? "
              "     OR (topological_ordering = ? AND stream_ordering < ?))";
          pcp::storage::SqlParams params{
              room_id, out.target_topo, out.target_topo, out.target_stream};
          append_filter_clause(sql, params);
          sql +=
              " ORDER BY topological_ordering DESC, stream_ordering DESC "
              "LIMIT ?";
          params.push_back(before_limit);
          txn.execute(sql, params);
          auto rows = txn.fetchall();
          for (const auto& r : rows) {
            out.before_ids.push_back(pcp::storage::sql_as_str(r[0]));
            out.start_pos = {pcp::storage::sql_as_int(r[1], 0),
                             pcp::storage::sql_as_int(r[2], 0)};
          }
        }

        // События ПОСЛЕ целевого (в прямом порядке).
        if (after_limit > 0) {
          std::string sql =
              "SELECT event_id, topological_ordering, stream_ordering "
              "FROM events "
              "WHERE room_id = ? AND NOT outlier "
              "AND (topological_ordering > ? "
              "     OR (topological_ordering = ? AND stream_ordering > ?))";
          pcp::storage::SqlParams params{
              room_id, out.target_topo, out.target_topo, out.target_stream};
          append_filter_clause(sql, params);
          sql +=
              " ORDER BY topological_ordering ASC, stream_ordering ASC "
              "LIMIT ?";
          params.push_back(after_limit);
          txn.execute(sql, params);
          auto rows = txn.fetchall();
          for (const auto& r : rows) {
            out.after_ids.push_back(pcp::storage::sql_as_str(r[0]));
            out.end_pos = {pcp::storage::sql_as_int(r[1], 0),
                           pcp::storage::sql_as_int(r[2], 0)};
          }
        }

        return out;
      });

  RoomEventsAroundResult result;
  if (store.events_worker) {
    if (!raw.before_ids.empty()) {
      result.events_before = store.events_worker->get_events_as_list(
          raw.before_ids,
          pcp::events::EventRedactBehaviour::redact,
          /*get_prev_content=*/true,
          /*allow_rejected=*/false);
    }
    if (!raw.after_ids.empty()) {
      result.events_after = store.events_worker->get_events_as_list(
          raw.after_ids,
          pcp::events::EventRedactBehaviour::redact,
          /*get_prev_content=*/true,
          /*allow_rejected=*/false);
    }
  }

  // Формируем топологические токены начала и конца окна (аналог stream.py:2017-2031).
  if (raw.start_pos.has_value()) {
    result.start = pcp::types::RoomStreamToken(
        raw.start_pos->second - 1, raw.start_pos->first);
  } else {
    result.start =
        pcp::types::RoomStreamToken(raw.target_stream - 1, raw.target_topo);
  }

  if (raw.end_pos.has_value()) {
    result.end =
        pcp::types::RoomStreamToken(raw.end_pos->second, raw.end_pos->first);
  } else {
    result.end =
        pcp::types::RoomStreamToken(raw.target_stream, raw.target_topo);
  }

  return result;
}

}  // namespace

// ============================================================================
// OrderedStateMap
// ============================================================================

void OrderedStateMap::set(Key key, pcp::Json value) {
  for (auto& entry : entries_) {
    if (entry.first == key) {
      entry.second = std::move(value);
      return;
    }
  }
  entries_.emplace_back(std::move(key), std::move(value));
}

bool OrderedStateMap::contains(const Key& key) const {
  return find(key) != nullptr;
}

const pcp::Json* OrderedStateMap::find(const Key& key) const {
  for (const auto& entry : entries_) {
    if (entry.first == key) {
      return &entry.second;
    }
  }
  return nullptr;
}

pcp::Json* OrderedStateMap::find(const Key& key) {
  for (auto& entry : entries_) {
    if (entry.first == key) {
      return &entry.second;
    }
  }
  return nullptr;
}

std::optional<pcp::Json> OrderedStateMap::pop(const Key& key) {
  for (auto it = entries_.begin(); it != entries_.end(); ++it) {
    if (it->first == key) {
      pcp::Json val = std::move(it->second);
      entries_.erase(it);
      return val;
    }
  }
  return std::nullopt;
}

// ============================================================================
// assert_user_is_admin
// ============================================================================

void assert_user_is_admin(const pcp::api::BaseAuth& auth,
                          const pcp::types::Requester& requester) {
  if (!auth.is_server_admin(to_auth_requester(requester))) {
    throw pcp::api::AuthError(403, "You are not a server admin");
  }
}

// ============================================================================
// RoomCreationHandler
// ============================================================================

RoomCreationHandler::RoomCreationHandler(RoomCreationHandlerDeps deps)
    : config_(deps.config),
      owned_clock_(deps.clock
                       ? nullptr
                       : std::make_unique<pcp::util::SystemClock>(
                             deps.hostname.empty()
                                 ? (deps.config ? deps.config->server.server_name
                                                : std::string("localhost"))
                                 : deps.hostname)),
      clock_(deps.clock ? deps.clock : owned_clock_.get()),
      hostname_(std::move(deps.hostname)),
      server_name_(hostname_.empty() && config_ ? config_->server.server_name
                                                : hostname_),
      store_(std::move(deps.store)),
      state_store_(std::move(deps.state_store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      auth_(deps.auth),
      auth_blocking_(deps.auth_blocking),
      common_request_ratelimiter_(deps.request_ratelimiter),
      spam_checker_callbacks_(deps.spam_checker_callbacks),
      third_party_event_rules_(deps.third_party_event_rules),
      event_creation_handler_(deps.event_creation_handler),
      event_auth_handler_(deps.event_auth_handler),
      directory_handler_(deps.directory_handler),
      room_member_handler_(deps.room_member_handler),
      replication_(deps.replication),
      state_group_store_adapter_(deps.state_group_store_adapter),
      hs_(deps.hs),
      upgrade_response_cache_(
          *clock_,
          "room_upgrade",
          server_name_,
          pcp::util::Duration::from_minutes(5)) {
  if (hostname_.empty() && config_) {
    hostname_ = config_->server.server_name;
  }
  if (server_name_.empty()) {
    server_name_ = hostname_;
  }

  owned_ratelimit_store_ =
      std::make_unique<RoomDataStoreRatelimitAdapter>(store_);
  if (clock_ && config_) {
    creation_ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
        owned_ratelimit_store_.get(),
        *clock_,
        config_->ratelimiting.rc_room_creation,
        deps.ratelimit_callbacks);
  }

  // Настраиваем три стандартных пресета создания комнат Matrix.
  presets_dict_[std::string(pcp::api::RoomCreationPreset::PRIVATE_CHAT)] =
      RoomPresetConfig{
          .join_rules = std::string(pcp::api::JoinRules::INVITE),
          .history_visibility = std::string(pcp::api::HistoryVisibility::SHARED),
          .original_invitees_have_ops = false,
          .guest_can_join = true,
          .encrypted = false,
          .power_level_content_override = pcp::Json{{"invite", 0}},
      };

  presets_dict_[std::string(
      pcp::api::RoomCreationPreset::TRUSTED_PRIVATE_CHAT)] = RoomPresetConfig{
      .join_rules = std::string(pcp::api::JoinRules::INVITE),
      .history_visibility = std::string(pcp::api::HistoryVisibility::SHARED),
      .original_invitees_have_ops = true,
      .guest_can_join = true,
      .encrypted = false,
      .power_level_content_override = pcp::Json{{"invite", 0}},
  };

  presets_dict_[std::string(pcp::api::RoomCreationPreset::PUBLIC_CHAT)] =
      RoomPresetConfig{
          .join_rules = std::string(pcp::api::JoinRules::PUBLIC),
          .history_visibility = std::string(pcp::api::HistoryVisibility::SHARED),
          .original_invitees_have_ops = false,
          .guest_can_join = false,
          .encrypted = false,
          .power_level_content_override =
              pcp::Json{
                  {"events",
                   pcp::Json{
                       {std::string(pcp::api::EventTypes::CallInvite), 50},
                   }},
              },
      };

  // Применяем настройку принудительного шифрования по умолчанию для пресетов.
  if (config_) {
    for (auto& [preset_name, preset_cfg] : presets_dict_) {
      preset_cfg.encrypted =
          config_->room.encryption_enabled_by_default_for_room_presets.contains(
              preset_name);
    }
    default_power_level_content_override_ =
        config_->room.default_power_level_content_override;
    server_notices_mxid_ = config_->servernotices.server_notices_mxid;
  }
}

RoomCreationHandler::~RoomCreationHandler() = default;

bool RoomCreationHandler::is_mine_id(std::string_view entity_id) const noexcept {
  const auto colon = entity_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return entity_id.substr(colon + 1) == hostname_;
}

std::string RoomCreationHandler::upgrade_room(
    const pcp::types::Requester& requester,
    const std::string& old_room_id,
    const pcp::api::RoomVersion& new_version,
    const std::optional<std::vector<std::string>>& additional_creators,
    bool auto_member,
    bool ratelimit) {
  if (ratelimit) {
    const auto rl_req = to_ratelimit_requester(requester);
    if (creation_ratelimiter_) {
      creation_ratelimiter_->ratelimit(
          rl_req, std::nullopt, std::nullopt, std::nullopt, /*update=*/false);
    }
    if (common_request_ratelimiter_) {
      common_request_ratelimiter_->ratelimit(rl_req);
    }
    if (creation_ratelimiter_) {
      creation_ratelimiter_->ratelimit(rl_req);
    }
  }

  const std::string user_id = requester.user().to_string();

  // Проверяем, не обновляет ли эту же комнату прямо сейчас другой пользователь.
  for (const auto& key : upgrade_response_cache_.keys()) {
    if (key.first == old_room_id && key.second != user_id) {
      throw pcp::api::SynapseError(
          400, "An upgrade for this room is currently in progress");
    }
  }

  // Проверяем существование исходной комнаты до проверки прав (404 вместо 403).
  auto old_room_opt = store_->room->get_room(old_room_id);
  if (!old_room_opt.has_value()) {
    throw pcp::api::NotFoundError("Unknown room id " + old_room_id);
  }
  const auto old_room = *old_room_opt;
  const bool old_room_is_public = old_room.first;

  std::optional<pcp::events::EventPersistencePair> creation_event_with_context;
  std::string new_room_id;
  if (new_version.msc4291_room_ids_as_hashes) {
    auto old_room_create_event =
        store_->state->get_create_event_for_room(old_room_id);
    pcp::Json creation_content = _calculate_upgraded_room_creation_content(
        *old_room_create_event,
        /*tombstone_event_id=*/std::nullopt,
        new_version,
        additional_creators);
    creation_event_with_context = _generate_create_event_for_room_id(
        requester, creation_content, old_room_is_public, new_version);
    new_room_id = creation_event_with_context->first->room_id();
  } else {
    new_room_id = _generate_room_id();
  }

  // Повторяем до 5 раз при гонке un-partial-state (PartialStateConflictError).
  constexpr int kMaxRetries = 5;
  for (int attempt = 0; attempt < kMaxRetries; ++attempt) {
    try {
      // Создаём событие m.room.tombstone и проверяем права пользователя на апгрейд.
      pcp::Json tombstone_dict{
          {"type", std::string(pcp::api::EventTypes::Tombstone)},
          {"state_key", ""},
          {"room_id", old_room_id},
          {"sender", user_id},
          {"content",
           pcp::Json{
               {"body", "This room has been replaced"},
               {"replacement_room", new_room_id},
           }},
      };

      auto [tombstone_event, tombstone_unpersisted_ctx] =
          event_creation_handler_->create_event(requester, tombstone_dict);
      auto tombstone_context =
          tombstone_unpersisted_ctx->persist(*tombstone_event);
      pcp::validate_event_for_room_version(*tombstone_event);
      event_auth_handler_->check_auth_rules_from_context(tombstone_event);

      // Кэшируем/дедуплицируем повторные запросы апгрейда от того же пользователя.
      const std::pair<std::string, std::string> cache_key{old_room_id, user_id};
      return upgrade_response_cache_.wrap(
          cache_key,
          [this,
           &requester,
           &old_room_id,
           old_room,
           &new_room_id,
           &new_version,
           tombstone_event,
           tombstone_context,
           &additional_creators,
           &creation_event_with_context,
           auto_member]() -> std::string {
            return this->_upgrade_room(requester,
                                       old_room_id,
                                       old_room,
                                       new_room_id,
                                       new_version,
                                       tombstone_event,
                                       tombstone_context,
                                       additional_creators,
                                       creation_event_with_context,
                                       auto_member);
          });
    } catch (const pcp::api::PartialStateConflictError&) {
      upgrade_response_cache_.unset({old_room_id, user_id});
      if (attempt == kMaxRetries - 1) {
        throw;
      }
    }
  }

  throw pcp::api::PartialStateConflictError();
}

std::string RoomCreationHandler::_upgrade_room(
    const pcp::types::Requester& requester,
    const std::string& old_room_id,
    std::pair<bool, bool> old_room,
    const std::string& new_room_id,
    const pcp::api::RoomVersion& new_version,
    const pcp::events::EventPtr& tombstone_event,
    const std::shared_ptr<pcp::events::EventContext>& tombstone_context,
    const std::optional<std::vector<std::string>>& additional_creators,
    const std::optional<pcp::events::EventPersistencePair>&
        creation_event_with_context,
    bool auto_member) {
  const std::string user_id = requester.user().to_string();
  if (!is_mine_id(user_id)) {
    throw std::invalid_argument("User must be our own: " + user_id);
  }

  room_logger()->infof("Creating new room %s to replace %s",
                       new_room_id.c_str(),
                       old_room_id.c_str());

  // При наличии creation_event_with_context комната уже сохранена в таблице rooms.
  if (!creation_event_with_context.has_value()) {
    store_->room->store_room(new_room_id, user_id, old_room.first, new_version);
  }

  clone_existing_room(requester,
                      old_room_id,
                      new_room_id,
                      new_version,
                      tombstone_event->event_id(),
                      additional_creators,
                      creation_event_with_context,
                      auto_member);

  // Отправляем m.room.tombstone в старую комнату.
  (void)event_creation_handler_->handle_new_client_event(
      requester, {{tombstone_event, tombstone_context}});

  const auto state_filter = pcp::types::StateFilter::from_types({
      {std::string(pcp::api::EventTypes::CanonicalAlias), std::string("")},
      {std::string(pcp::api::EventTypes::PowerLevels), std::string("")},
  });
  const auto old_room_state =
      tombstone_context->get_current_state_ids(state_filter);

  // Переносим локальные псевдонимы и обновляем m.room.canonical_alias.
  _move_aliases_to_new_room(requester, old_room_id, new_room_id, old_room_state);

  // Копируем пользовательские теги, m.direct, push-правила и каталог комнат.
  if (room_member_handler_) {
    room_member_handler_->transfer_room_state_on_room_upgrade(old_room_id,
                                                              new_room_id);
  }

  // Блокируем отправку обычных сообщений в старой комнате и восстанавливаем PL в новой.
  _update_upgraded_room_pls(
      requester, old_room_id, new_room_id, old_room_state, additional_creators);

  return new_room_id;
}

void RoomCreationHandler::_update_upgraded_room_pls(
    const pcp::types::Requester& requester,
    const std::string& old_room_id,
    const std::string& new_room_id,
    const pcp::types::StateMap<std::string>& old_room_state,
    const std::optional<std::vector<std::string>>& additional_creators) {
  const auto pl_it = old_room_state.find(
      {std::string(pcp::api::EventTypes::PowerLevels), ""});
  if (pl_it == old_room_state.end()) {
    room_logger()->warning(
        "Not supported: upgrading a room with no PL event. Not setting PLs "
        "in old room.");
    return;
  }

  auto old_room_pl_state = store_->events_worker->get_event(pl_it->second);
  if (!old_room_pl_state) {
    return;
  }

  // Поднимаем требуемый PL для invite и events_default минимум до max(users_default + 1, 50).
  pcp::Json pl_content =
      pcp::events::copy_and_fixup_power_levels_contents(
          old_room_pl_state->content());
  const std::int64_t users_default =
      pl_content.contains("users_default")
          ? parse_power_level_int(pl_content["users_default"], 0)
          : 0;
  const std::int64_t restricted_level =
      std::max<std::int64_t>(users_default + 1, 50);

  bool updated = false;
  for (const char* field : {"invite", "events_default"}) {
    const std::int64_t current =
        pl_content.contains(field)
            ? parse_power_level_int(pl_content[field], 0)
            : 0;
    if (current < restricted_level) {
      room_logger()->debugf(
          "Setting level for %s in %s to %" PRId64 " (was %" PRId64 ")",
          field,
          old_room_id.c_str(),
          restricted_level,
          current);
      pl_content[field] = restricted_level;
      updated = true;
    } else {
      room_logger()->debugf(
          "Not setting level for %s (already %" PRId64 ")", field, current);
    }
  }

  if (updated) {
    try {
      (void)event_creation_handler_->create_and_send_nonmember_event(
          requester,
          pcp::Json{
              {"type", std::string(pcp::api::EventTypes::PowerLevels)},
              {"state_key", ""},
              {"room_id", old_room_id},
              {"sender", requester.user().to_string()},
              {"content", pl_content},
          },
          /*ratelimit=*/false);
    } catch (const pcp::api::AuthError& e) {
      room_logger()->warningf("Unable to update PLs in old room: %s", e.what());
    }
  }

  pcp::Json power_levels_content = old_room_pl_state->content();
  const auto new_room_version = store_->room->get_room_version(new_room_id);
  if (new_room_version.msc4289_creator_power_enabled) {
    power_levels_content = _copy_and_remove_creators_from_pl_users_map(
        power_levels_content, requester.user().to_string(), additional_creators);
  }

  (void)event_creation_handler_->create_and_send_nonmember_event(
      requester,
      pcp::Json{
          {"type", std::string(pcp::api::EventTypes::PowerLevels)},
          {"state_key", ""},
          {"room_id", new_room_id},
          {"sender", requester.user().to_string()},
          {"content",
           pcp::events::copy_and_fixup_power_levels_contents(
               power_levels_content)},
      },
      /*ratelimit=*/false);
}

pcp::Json RoomCreationHandler::_calculate_upgraded_room_creation_content(
    const pcp::events::EventBase& old_room_create_event,
    const std::optional<std::string>& tombstone_event_id,
    const pcp::api::RoomVersion& new_room_version,
    const std::optional<std::vector<std::string>>& additional_creators) const {
  pcp::Json predecessor{{"room_id", old_room_create_event.room_id()}};
  if (tombstone_event_id.has_value()) {
    predecessor["event_id"] = *tombstone_event_id;
  }

  pcp::Json creation_content{
      {"room_version", new_room_version.identifier},
      {"predecessor", std::move(predecessor)},
  };

  if (additional_creators.has_value() &&
      new_room_version.msc4289_creator_power_enabled) {
    creation_content["additional_creators"] = *additional_creators;
  }

  // Сохраняем запрет федерации, если старая комната не федеративна.
  const auto& old_content = old_room_create_event.content();
  const std::string federate_key(pcp::api::EventContentFields::FEDERATE);
  if (old_content.is_object() && old_content.contains(federate_key) &&
      old_content[federate_key].is_boolean() &&
      !old_content[federate_key].get<bool>()) {
    creation_content[federate_key] = false;
  }

  // Копируем тип комнаты (MSC3818), например m.space.
  const std::string room_type_key(pcp::api::EventContentFields::ROOM_TYPE);
  if (old_content.is_object() && old_content.contains(room_type_key) &&
      !old_content[room_type_key].is_null()) {
    creation_content[room_type_key] = old_content[room_type_key];
  }

  return creation_content;
}

void RoomCreationHandler::clone_existing_room(
    const pcp::types::Requester& requester,
    const std::string& old_room_id,
    const std::string& new_room_id,
    const pcp::api::RoomVersion& new_room_version,
    const std::string& tombstone_event_id,
    const std::optional<std::vector<std::string>>& additional_creators,
    const std::optional<pcp::events::EventPersistencePair>&
        creation_event_with_context,
    bool auto_member) {
  const std::string user_id = requester.user().to_string();

  auto old_room_create_event =
      store_->state->get_create_event_for_room(old_room_id);

  pcp::Json creation_content;
  if (creation_event_with_context.has_value()) {
    creation_content = creation_event_with_context->first->content();
  } else {
    creation_content = _calculate_upgraded_room_creation_content(
        *old_room_create_event,
        tombstone_event_id,
        new_room_version,
        additional_creators);
  }

  OrderedStateMap initial_state;

  // Перечень типов state-событий, переносимых при апгрейде комнаты.
  std::vector<pcp::types::StateFilter::TypeStateKeyPair> types_to_copy = {
      {std::string(pcp::api::EventTypes::JoinRules), std::string("")},
      {std::string(pcp::api::EventTypes::Name), std::string("")},
      {std::string(pcp::api::EventTypes::Topic), std::string("")},
      {std::string(pcp::api::EventTypes::RoomHistoryVisibility),
       std::string("")},
      {std::string(pcp::api::EventTypes::GuestAccess), std::string("")},
      {std::string(pcp::api::EventTypes::RoomAvatar), std::string("")},
      {std::string(pcp::api::EventTypes::RoomEncryption), std::string("")},
      {std::string(pcp::api::EventTypes::ServerACL), std::string("")},
      {std::string(pcp::api::EventTypes::PowerLevels), std::string("")},
      {std::string(pcp::api::EventTypes::RtcSlot), std::nullopt},
  };

  const std::string room_type_key(pcp::api::EventContentFields::ROOM_TYPE);
  if (old_room_create_event->content().is_object() &&
      old_room_create_event->content().contains(room_type_key) &&
      old_room_create_event->content()[room_type_key].is_string() &&
      old_room_create_event->content()[room_type_key].get<std::string>() ==
          pcp::api::RoomTypes::SPACE) {
    types_to_copy.emplace_back(std::string(pcp::api::EventTypes::SpaceChild),
                               std::nullopt);
  }

  const auto old_room_state_ids =
      storage_controllers_->state->get_current_state_ids(
          old_room_id, pcp::types::StateFilter::from_types(types_to_copy));

  std::vector<std::string> state_event_ids;
  state_event_ids.reserve(old_room_state_ids.size());
  for (const auto& [sk, ev_id] : old_room_state_ids) {
    (void)sk;
    state_event_ids.push_back(ev_id);
  }
  const auto old_room_state_events =
      store_->events_worker->get_events(state_event_ids);

  for (const auto& [sk, old_event_id] : old_room_state_ids) {
    auto ev_it = old_room_state_events.find(old_event_id);
    if (ev_it == old_room_state_events.end() || !ev_it->second) {
      continue;
    }
    const auto& old_event = ev_it->second;
    // Пустой m.space.child означает удалённую дочернюю комнату — не копируем.
    if (sk.first == pcp::api::EventTypes::SpaceChild &&
        (!old_event->content().is_object() || old_event->content().empty())) {
      continue;
    }
    initial_state.set(sk, old_event->content());
  }

  // Глубоко копируем и нормализуем m.room.power_levels перед временной модификацией.
  const pcp::types::StateKey pl_key{
      std::string(pcp::api::EventTypes::PowerLevels), ""};
  pcp::Json power_levels = pcp::Json::object();
  if (const auto* existing_pl = initial_state.find(pl_key)) {
    power_levels =
        pcp::events::copy_and_fixup_power_levels_contents(*existing_pl);
  }

  // Вычисляем минимальный PL, достаточный для копирования всех state-событий и банов.
  std::int64_t max_event_pl = 0;
  if (power_levels.contains("events") && power_levels["events"].is_object()) {
    for (const auto& [etype, lvl] : power_levels["events"].items()) {
      (void)etype;
      max_event_pl = std::max(max_event_pl, parse_power_level_int(lvl, 0));
    }
  }
  const std::int64_t state_default_int =
      power_levels.contains("state_default")
          ? parse_power_level_int(power_levels["state_default"], 50)
          : 50;
  const std::int64_t ban_int =
      power_levels.contains("ban")
          ? parse_power_level_int(power_levels["ban"], 50)
          : 50;
  const std::int64_t needed_power_level =
      std::max({state_default_int, ban_int, max_event_pl});

  if (!power_levels.contains("users") || !power_levels["users"].is_object()) {
    power_levels["users"] = pcp::Json::object();
  }
  auto& user_power_levels = power_levels["users"];
  const std::int64_t users_default =
      power_levels.contains("users_default")
          ? parse_power_level_int(power_levels["users_default"], 0)
          : 0;
  const std::int64_t current_power_level_int =
      user_power_levels.contains(user_id)
          ? parse_power_level_int(user_power_levels[user_id], 0)
          : users_default;

  if (current_power_level_int < needed_power_level) {
    user_power_levels[user_id] = needed_power_level;
  }

  if (new_room_version.msc4289_creator_power_enabled) {
    power_levels = _copy_and_remove_creators_from_pl_users_map(
        power_levels, user_id, additional_creators);
  }
  initial_state.set(pl_key, power_levels);

  // Проверяем разрешение спам-чекера на создание обновлённой комнаты.
  if (spam_checker_callbacks_) {
    pcp::Json spam_initial_state = pcp::Json::array();
    for (const auto& [sk, ev_content] : initial_state.entries()) {
      spam_initial_state.push_back(pcp::Json{
          {"type", sk.first},
          {"state_key", sk.second},
          {"content", ev_content},
      });
    }
    const pcp::Json spam_config{
        {"creation_content", creation_content},
        {"initial_state", std::move(spam_initial_state)},
    };
    const auto spam_check =
        spam_checker_callbacks_->user_may_create_room(user_id, spam_config);
    if (pcp::module_api::is_spam(spam_check)) {
      const auto& err = std::get<pcp::module_api::SpamErrorPair>(spam_check);
      throw pcp::api::SynapseError(
          403, "You are not permitted to create rooms", err.first, err.second);
    }
  }

  // Сохраняем копию join_rules до передачи initial_state в _send_events_for_new_room.
  bool cloned_room_is_public = false;
  if (const auto* jr = initial_state.find(
          {std::string(pcp::api::EventTypes::JoinRules), ""})) {
    if (jr->is_object() && jr->contains("join_rule") &&
        (*jr)["join_rule"].is_string()) {
      cloned_room_is_public =
          (*jr)["join_rule"].get<std::string>() == pcp::api::JoinRules::PUBLIC;
    }
  }

  auto [last_stream_id, last_event_id, next_depth] = _send_events_for_new_room(
      requester,
      new_room_id,
      new_room_version,
      pcp::Json{{"preset", std::string(pcp::api::RoomCreationPreset::PRIVATE_CHAT)}},
      /*invite_list=*/{},
      std::move(initial_state),
      std::move(creation_content),
      /*room_alias=*/std::nullopt,
      /*power_level_content_override=*/std::nullopt,
      /*creator_join_profile=*/std::nullopt,
      /*ignore_forced_encryption=*/false,
      creation_event_with_context);
  (void)last_stream_id;
  (void)next_depth;

  // Переносим активные баны из старой комнаты пакетами по 1000 событий.
  const auto ban_event_ids =
      store_->roommember->get_ban_event_ids_in_room(old_room_id);
  if (!ban_event_ids.empty()) {
    const auto ban_events =
        store_->events_worker->get_events_as_list(ban_event_ids);
    for (const auto& batch : pcp::util::batch_iter(ban_events, 1000)) {
      std::vector<pcp::Json> event_dicts;
      event_dicts.reserve(batch.size());
      for (const auto& ban_event : batch) {
        if (!ban_event) {
          continue;
        }
        event_dicts.push_back(pcp::Json{
            {"type", std::string(pcp::api::EventTypes::Member)},
            {"state_key", ban_event->require_state_key()},
            {"room_id", new_room_id},
            {"sender", user_id},
            {"content", ban_event->content()},
        });
      }
      if (!event_dicts.empty()) {
        event_creation_handler_->create_and_send_new_client_events(
            requester,
            new_room_id,
            last_event_id,
            event_dicts,
            /*ratelimit=*/false);
      }
    }
  }

  // При auto_member автоматически переносим локальных участников и рассылаем приглашения.
  if (auto_member) {
    room_logger()->infof("Joining local users to %s", new_room_id.c_str());

    const auto joined_profiles =
        store_->roommember->get_users_in_room_with_profiles(old_room_id);

    std::vector<std::string> local_user_ids;
    for (const auto& [uid, profile] : joined_profiles) {
      (void)profile;
      if (is_mine_id(uid)) {
        local_user_ids.push_back(uid);
      }
    }

    for (const auto& batch : pcp::util::batch_iter(local_user_ids, 1000)) {
      std::vector<pcp::Json> invites_to_send;
      invites_to_send.reserve(batch.size() * 2);

      for (const auto& local_user_id : batch) {
        if (local_user_id == user_id) {
          continue;
        }
        invites_to_send.push_back(pcp::Json{
            {"type", std::string(pcp::api::EventTypes::Member)},
            {"state_key", local_user_id},
            {"room_id", new_room_id},
            {"sender", user_id},
            {"content",
             pcp::Json{{"membership", std::string(pcp::api::Membership::INVITE)}}},
        });

        pcp::Json join_content{
            {"membership", std::string(pcp::api::Membership::JOIN)},
        };
        const auto& user_profile = joined_profiles.at(local_user_id);
        if (user_profile.display_name.has_value() &&
            !user_profile.display_name->empty()) {
          join_content["displayname"] = *user_profile.display_name;
        }
        if (user_profile.avatar_url.has_value() &&
            !user_profile.avatar_url->empty()) {
          join_content["avatar_url"] = *user_profile.avatar_url;
        }

        invites_to_send.push_back(pcp::Json{
            {"type", std::string(pcp::api::EventTypes::Member)},
            {"state_key", local_user_id},
            {"room_id", new_room_id},
            {"sender", local_user_id},
            {"content", std::move(join_content)},
        });
      }

      if (!invites_to_send.empty()) {
        event_creation_handler_->create_and_send_new_client_events(
            requester,
            new_room_id,
            /*prev_event_id=*/std::nullopt,
            invites_to_send,
            /*ratelimit=*/false);
      }
    }

    // Приглашаем остальных пользователей только для непубличных комнат.
    if (!cloned_room_is_public) {
      const auto invited_users =
          store_->roommember->get_invited_users_in_room(old_room_id);

      std::vector<std::string> local_invited_users;
      for (const auto& uid : invited_users) {
        if (is_mine_id(uid)) {
          local_invited_users.push_back(uid);
        }
      }

      for (const auto& batch :
           pcp::util::batch_iter(local_invited_users, 1000)) {
        std::vector<pcp::Json> leaves_to_send;
        std::vector<pcp::Json> invites_to_send;
        leaves_to_send.reserve(batch.size());
        invites_to_send.reserve(batch.size());

        for (const auto& local_user_id : batch) {
          leaves_to_send.push_back(pcp::Json{
              {"type", std::string(pcp::api::EventTypes::Member)},
              {"state_key", local_user_id},
              {"room_id", old_room_id},
              {"sender", local_user_id},
              {"content",
               pcp::Json{
                   {"membership", std::string(pcp::api::Membership::LEAVE)}}},
          });
          invites_to_send.push_back(pcp::Json{
              {"type", std::string(pcp::api::EventTypes::Member)},
              {"state_key", local_user_id},
              {"room_id", new_room_id},
              {"sender", user_id},
              {"content",
               pcp::Json{
                   {"membership", std::string(pcp::api::Membership::INVITE)}}},
          });
        }

        if (!leaves_to_send.empty()) {
          event_creation_handler_->create_and_send_new_client_events(
              requester,
              old_room_id,
              /*prev_event_id=*/std::nullopt,
              leaves_to_send,
              /*ratelimit=*/false);
        }
        if (!invites_to_send.empty()) {
          event_creation_handler_->create_and_send_new_client_events(
              requester,
              new_room_id,
              /*prev_event_id=*/std::nullopt,
              invites_to_send,
              /*ratelimit=*/false);
        }
      }

      // Удалённых пользователей (приглашённых и состоявших) приглашаем параллельно (до 10).
      std::vector<std::string> remote_user_ids;
      for (const auto& uid : invited_users) {
        if (!is_mine_id(uid)) {
          remote_user_ids.push_back(uid);
        }
      }
      for (const auto& [uid, profile] : joined_profiles) {
        (void)profile;
        if (!is_mine_id(uid)) {
          remote_user_ids.push_back(uid);
        }
      }

      if (!remote_user_ids.empty() && room_member_handler_) {
        pcp::util::concurrently_execute(
            [this, &requester, &new_room_id](const std::string& remote_user) {
              try {
                (void)room_member_handler_->update_membership(
                    requester,
                    pcp::types::UserID::from_string(remote_user),
                    new_room_id,
                    std::string(pcp::api::Membership::INVITE),
                    /*txn_id=*/std::nullopt,
                    /*remote_room_hosts=*/{},
                    /*third_party_signed=*/std::nullopt,
                    /*ratelimit=*/false);
              } catch (const pcp::api::SynapseError& e) {
                room_logger()->warningf(
                    "Failed to invite remote user %s to new room %s: %s",
                    remote_user.c_str(),
                    new_room_id.c_str(),
                    e.what());
              }
            },
            remote_user_ids,
            10);
      }
    }
  }
}

void RoomCreationHandler::_move_aliases_to_new_room(
    const pcp::types::Requester& requester,
    const std::string& old_room_id,
    const std::string& new_room_id,
    const pcp::types::StateMap<std::string>& old_room_state) {
  pcp::events::EventPtr canonical_alias_event;
  std::string canonical_alias_event_id;
  if (auto it = old_room_state.find(
          {std::string(pcp::api::EventTypes::CanonicalAlias), ""});
      it != old_room_state.end()) {
    canonical_alias_event_id = it->second;
    canonical_alias_event =
        store_->events_worker->get_event(canonical_alias_event_id);
  }

  store_->directory->update_aliases_for_room(old_room_id, new_room_id);

  if (!canonical_alias_event) {
    return;
  }

  pcp::Json old_canonical_alias_content =
      canonical_alias_event->content().is_object()
          ? canonical_alias_event->content()
          : pcp::Json::object();
  pcp::Json new_canonical_alias_content = pcp::Json::object();

  if (old_canonical_alias_content.contains("alias") &&
      old_canonical_alias_content["alias"].is_string()) {
    const std::string canonical =
        old_canonical_alias_content["alias"].get<std::string>();
    if (!canonical.empty() && is_mine_id(canonical)) {
      new_canonical_alias_content["alias"] = canonical;
      old_canonical_alias_content.erase("alias");
    }
  }

  if (old_canonical_alias_content.contains("alt_aliases") &&
      old_canonical_alias_content["alt_aliases"].is_array() &&
      !old_canonical_alias_content["alt_aliases"].empty()) {
    pcp::Json old_alt_aliases = pcp::Json::array();
    pcp::Json new_alt_aliases = pcp::Json::array();

    for (const auto& alias_val : old_canonical_alias_content["alt_aliases"]) {
      if (!alias_val.is_string()) {
        old_alt_aliases.push_back(alias_val);
        continue;
      }
      const std::string alias_str = alias_val.get<std::string>();
      try {
        if (is_mine_id(alias_str)) {
          new_alt_aliases.push_back(alias_str);
        } else {
          old_alt_aliases.push_back(alias_str);
        }
      } catch (...) {
        room_logger()->infof("Invalid alias %s in canonical alias event %s",
                             alias_str.c_str(),
                             canonical_alias_event_id.c_str());
        old_alt_aliases.push_back(alias_str);
      }
    }

    if (old_alt_aliases.empty()) {
      old_canonical_alias_content.erase("alt_aliases");
    } else {
      old_canonical_alias_content["alt_aliases"] = std::move(old_alt_aliases);
    }
    new_canonical_alias_content["alt_aliases"] = std::move(new_alt_aliases);
  }

  try {
    (void)event_creation_handler_->create_and_send_nonmember_event(
        requester,
        pcp::Json{
            {"type", std::string(pcp::api::EventTypes::CanonicalAlias)},
            {"state_key", ""},
            {"room_id", old_room_id},
            {"sender", requester.user().to_string()},
            {"content", old_canonical_alias_content},
        },
        /*ratelimit=*/false);
  } catch (const pcp::api::SynapseError& e) {
    room_logger()->errorf("Unable to send updated alias events in old room: %s",
                          e.what());
  }

  try {
    (void)event_creation_handler_->create_and_send_nonmember_event(
        requester,
        pcp::Json{
            {"type", std::string(pcp::api::EventTypes::CanonicalAlias)},
            {"state_key", ""},
            {"room_id", new_room_id},
            {"sender", requester.user().to_string()},
            {"content", new_canonical_alias_content},
        },
        /*ratelimit=*/false);
  } catch (const pcp::api::SynapseError& e) {
    room_logger()->errorf("Unable to send updated alias events in new room: %s",
                          e.what());
  }
}

std::tuple<std::string, std::optional<pcp::types::RoomAlias>, std::int64_t>
RoomCreationHandler::create_room(
    const pcp::types::Requester& requester,
    pcp::Json config,
    bool ratelimit,
    const std::optional<pcp::Json>& creator_join_profile,
    bool ignore_forced_encryption) {
  if (!config.is_object()) {
    config = pcp::Json::object();
  }

  const std::string user_id = requester.user().to_string();

  if (auth_blocking_) {
    auth_blocking_->check_auth_blocking(
        /*user_id=*/std::nullopt,
        /*threepid=*/std::nullopt,
        /*user_type=*/std::nullopt,
        to_auth_blocking_requester(requester));
  }

  if (ratelimit) {
    const auto rl_req = to_ratelimit_requester(requester);
    if (creation_ratelimiter_) {
      creation_ratelimiter_->ratelimit(
          rl_req, std::nullopt, std::nullopt, std::nullopt, /*update=*/false);
    }
    if (common_request_ratelimiter_) {
      common_request_ratelimiter_->ratelimit(rl_req);
    }
    if (creation_ratelimiter_) {
      creation_ratelimiter_->ratelimit(rl_req);
    }
  }

  bool is_requester_admin = false;
  if ((server_notices_mxid_.has_value() && user_id == *server_notices_mxid_) ||
      (config_ && !config_->serverannouncements.room_management_mxid.empty() &&
       user_id == config_->serverannouncements.room_management_mxid &&
       requester.authenticated_entity == hostname_)) {
    is_requester_admin = true;
  } else if (auth_) {
    is_requester_admin = auth_->is_server_admin(to_auth_requester(requester));
  }

  // Даём сторонним правилам возможность модифицировать config или отклонить создание.
  if (third_party_event_rules_) {
    third_party_event_rules_->on_create_room(
        requester, config, is_requester_admin);
  }

  std::vector<pcp::Json> invite_3pid_list;
  if (config.contains("invite_3pid") && config["invite_3pid"].is_array()) {
    for (const auto& entry : config["invite_3pid"]) {
      invite_3pid_list.push_back(entry);
    }
  }

  std::vector<std::string> invite_list;
  if (config.contains("invite") && config["invite"].is_array()) {
    for (const auto& entry : config["invite"]) {
      if (entry.is_string()) {
        invite_list.push_back(entry.get<std::string>());
      } else {
        throw pcp::api::SynapseError(400, "Invalid user_id: " + entry.dump());
      }
    }
  }

  // Проверяем обязательные поля каждого 3PID-приглашения.
  for (const auto& invite_3pid : invite_3pid_list) {
    if (!invite_3pid.is_object() || !invite_3pid.contains("medium") ||
        !invite_3pid.contains("address") || !invite_3pid.contains("id_server") ||
        !invite_3pid.contains("id_access_token")) {
      throw pcp::api::SynapseError(
          static_cast<int>(pcp::api::HttpStatus::BAD_REQUEST),
          "all of `medium`, `address`, `id_server` and `id_access_token` "
          "are required when making a 3pid invite",
          pcp::api::Codes::MISSING_PARAM);
    }
  }

  std::string room_version_id(
      config_ ? config_->server.default_room_version.identifier
              : pcp::api::RoomVersions::V12.identifier);
  if (config.contains("room_version")) {
    if (!config["room_version"].is_string()) {
      throw pcp::api::SynapseError(
          400, "room_version must be a string", pcp::api::Codes::BAD_JSON);
    }
    room_version_id = config["room_version"].get<std::string>();
  }

  const auto rv_opt = pcp::api::known_room_versions().get(room_version_id);
  if (!rv_opt.has_value()) {
    throw pcp::api::SynapseError(
        400,
        "Your homeserver does not support this room version",
        pcp::api::Codes::UNSUPPORTED_ROOM_VERSION);
  }
  const pcp::api::RoomVersion room_version = *rv_opt;

  std::optional<pcp::types::RoomAlias> room_alias;
  if (config.contains("room_alias_name") &&
      !config["room_alias_name"].is_null()) {
    if (!config["room_alias_name"].is_string()) {
      throw pcp::api::SynapseError(
          400, "room_alias_name must be a string", pcp::api::Codes::BAD_JSON);
    }
    const std::string alias_localpart =
        config["room_alias_name"].get<std::string>();
    if (contains_whitespace(alias_localpart)) {
      throw pcp::api::SynapseError(400, "Invalid characters in room alias");
    }
    if (alias_localpart.find(':') != std::string::npos) {
      throw pcp::api::SynapseError(
          400,
          "':' is not permitted in the room alias name. "
          "Please note this expects a local part — 'wombat', not '#wombat:example.com'.");
    }

    room_alias = pcp::types::RoomAlias(alias_localpart, hostname_);
    const auto mapping =
        store_->directory->get_association_from_room_alias(*room_alias);
    if (mapping.has_value()) {
      throw pcp::api::SynapseError(
          400, "Room alias already taken", pcp::api::Codes::ROOM_IN_USE);
    }
  }

  // Валидируем все MXID и доменные имена в списке invite.
  for (const auto& invitee : invite_list) {
    try {
      const auto uid = pcp::types::UserID::from_string(invitee);
      (void)pcp::util::parse_and_validate_server_name(uid.domain);
    } catch (...) {
      throw pcp::api::SynapseError(400, "Invalid user_id: " + invitee);
    }
  }

  // Для shadow-banned пользователей выдерживаем случайную паузу и молча убираем инвайты.
  if ((!invite_list.empty() || !invite_3pid_list.empty()) &&
      requester.shadow_banned) {
    if (clock_) {
      clock_->sleep(static_cast<double>(random_int_inclusive(1, 10)));
    }
    invite_3pid_list.clear();
    invite_list.clear();
  }

  // Проверяем квоту на массовую отправку приглашений.
  if ((!invite_list.empty() || !invite_3pid_list.empty()) &&
      room_member_handler_) {
    try {
      room_member_handler_->ratelimit_multiple_invites(
          requester,
          /*room_id=*/std::nullopt,
          static_cast<std::int64_t>(invite_list.size() +
                                    invite_3pid_list.size()),
          /*update=*/false);
    } catch (const pcp::api::LimitExceededError&) {
      throw pcp::api::SynapseError(400, "Cannot invite so many users at once");
    }
  }

  event_creation_handler_->assert_accepted_privacy_policy(requester);

  std::optional<pcp::Json> power_level_content_override;
  if (config.contains("power_level_content_override") &&
      config["power_level_content_override"].is_object() &&
      !config["power_level_content_override"].empty()) {
    power_level_content_override = config["power_level_content_override"];
    if (!room_version.msc4289_creator_power_enabled &&
        power_level_content_override->contains("users") &&
        (*power_level_content_override)["users"].is_object() &&
        !(*power_level_content_override)["users"].contains(user_id)) {
      throw pcp::api::SynapseError(
          400,
          "Not a valid power_level_content_override: 'users' did not contain " +
              user_id);
    }
  }

  std::string visibility = "private";
  if (config.contains("visibility") && config["visibility"].is_string()) {
    visibility = config["visibility"].get<std::string>();
  }
  const bool is_public = (visibility == "public");

  _validate_room_config(config, visibility);

  // Проверяем спам-чекер после всех базовых проверок параметров.
  if (!is_requester_admin && spam_checker_callbacks_) {
    const auto spam_check =
        spam_checker_callbacks_->user_may_create_room(user_id, config);
    if (pcp::module_api::is_spam(spam_check)) {
      const auto& err = std::get<pcp::module_api::SpamErrorPair>(spam_check);
      throw pcp::api::SynapseError(
          403, "You are not permitted to create rooms", err.first, err.second);
    }
  }

  pcp::Json creation_content = pcp::Json::object();
  if (config.contains("creation_content") &&
      config["creation_content"].is_object()) {
    creation_content = config["creation_content"];
  }
  // Запрещаем переопределение версии комнаты через creation_content.
  creation_content["room_version"] = room_version.identifier;

  // В trusted_private_chat для MSC4289-комнат приглашённые становятся additional_creators.
  const std::string preset_in_cfg =
      (config.contains("preset") && config["preset"].is_string())
          ? config["preset"].get<std::string>()
          : std::string{};
  if (room_version.msc4289_creator_power_enabled &&
      preset_in_cfg == pcp::api::RoomCreationPreset::TRUSTED_PRIVATE_CHAT &&
      !invite_list.empty()) {
    const std::string add_creators_key(
        pcp::api::EventContentFields::ADDITIONAL_CREATORS);
    std::set<std::string> merged_creators;
    if (creation_content.contains(add_creators_key) &&
        creation_content[add_creators_key].is_array()) {
      for (const auto& item : creation_content[add_creators_key]) {
        if (item.is_string()) {
          merged_creators.insert(item.get<std::string>());
        }
      }
    }
    for (const auto& invitee : invite_list) {
      merged_creators.insert(invitee);
    }
    pcp::Json creators_arr = pcp::Json::array();
    for (const auto& c : merged_creators) {
      creators_arr.push_back(c);
    }
    creation_content[add_creators_key] = std::move(creators_arr);
  }

  std::optional<pcp::events::EventPersistencePair> creation_event_with_context;
  std::string room_id;
  if (room_version.msc4291_room_ids_as_hashes) {
    creation_event_with_context = _generate_create_event_for_room_id(
        requester, creation_content, is_public, room_version);
    room_id = creation_event_with_context->first->room_id();
  } else {
    room_id = _generate_and_create_room_id(user_id, is_public, room_version);
  }

  // Проверяем разрешение сторонних модулей на выбранную видимость комнаты.
  if (third_party_event_rules_) {
    if (!third_party_event_rules_->check_visibility_can_be_modified(
            room_id, visibility)) {
      throw pcp::api::SynapseError(403, "Room visibility value not allowed.");
    }
  }

  // Проверяем ACL публикации комнаты в каталоге.
  if (is_public && config_) {
    std::vector<std::string> room_aliases;
    if (room_alias.has_value()) {
      room_aliases.push_back(room_alias->to_string());
    }
    if (!config_->roomdirectory.is_publishing_room_allowed(
            user_id, room_id, room_aliases)) {
      store_->room->set_room_is_public(room_id, false);
    }
  }

  if (room_alias.has_value()) {
    if (directory_handler_) {
      directory_handler_->create_association(
          requester,
          room_id,
          *room_alias,
          {hostname_},
          /*check_membership=*/false);
    } else if (store_ && store_->directory) {
      store_->directory->create_room_alias_association(
          *room_alias, room_id, {hostname_}, user_id);
    }
  }

  OrderedStateMap initial_state;
  if (config.contains("initial_state") && config["initial_state"].is_array()) {
    for (const auto& val : config["initial_state"]) {
      if (!val.is_object() || !val.contains("type") ||
          !val["type"].is_string() || !val.contains("content")) {
        throw pcp::api::SynapseError(
            400, "Invalid initial_state entry", pcp::api::Codes::BAD_JSON);
      }
      const std::string ev_type = val["type"].get<std::string>();
      const std::string sk =
          (val.contains("state_key") && val["state_key"].is_string())
              ? val["state_key"].get<std::string>()
              : std::string{};
      initial_state.set({ev_type, sk}, val["content"]);
    }
  }

  auto [last_stream_id, last_sent_event_id, depth] = _send_events_for_new_room(
      requester,
      room_id,
      room_version,
      config,
      invite_list,
      std::move(initial_state),
      std::move(creation_content),
      room_alias,
      power_level_content_override,
      creator_join_profile,
      ignore_forced_encryption,
      creation_event_with_context);

  // Удерживаем member_linearizer на всё время рассылки стартовых приглашений,
  // чтобы ранние join-ы не замедляли /createRoom.
  if (!invite_list.empty() && room_member_handler_) {
    auto guard = room_member_handler_->member_linearizer().queue(room_id);

    pcp::Json invite_content = pcp::Json::object();
    if (config.contains("is_direct") && config["is_direct"].is_boolean() &&
        config["is_direct"].get<bool>()) {
      invite_content["is_direct"] = true;
    }
    if (config_ && config_->experimental.msc4491_enabled &&
        config.contains("uk.timedout.msc4491.invite_reason") &&
        config["uk.timedout.msc4491.invite_reason"].is_string()) {
      const std::string reason =
          config["uk.timedout.msc4491.invite_reason"].get<std::string>();
      if (!reason.empty()) {
        invite_content["reason"] = reason;
      }
    }

    for (const auto& invitee : invite_list) {
      auto [member_event_id, stream_id] =
          room_member_handler_->update_membership_locked(
              requester,
              pcp::types::UserID::from_string(invitee),
              room_id,
              std::string(pcp::api::Membership::INVITE),
              /*txn_id=*/std::nullopt,
              /*remote_room_hosts=*/{},
              /*third_party_signed=*/std::nullopt,
              /*ratelimit=*/false,
              invite_content,
              /*new_room=*/true,
              /*require_consent=*/true,
              /*outlier=*/false,
              /*prev_event_ids=*/std::vector<std::string>{last_sent_event_id},
              /*state_event_ids=*/std::nullopt,
              /*depth=*/depth);
      last_sent_event_id = std::move(member_event_id);
      last_stream_id = stream_id;
      ++depth;
    }
  }

  if (room_member_handler_) {
    for (const auto& invite_3pid : invite_3pid_list) {
      auto [member_event_id, stream_id] =
          room_member_handler_->do_3pid_invite(
              room_id,
              requester.user(),
              invite_3pid.at("medium").get<std::string>(),
              invite_3pid.at("address").get<std::string>(),
              invite_3pid.at("id_server").get<std::string>(),
              requester,
              /*txn_id=*/std::nullopt,
              invite_3pid.at("id_access_token").get<std::string>(),
              /*prev_event_ids=*/std::vector<std::string>{last_sent_event_id},
              /*depth=*/depth);
      last_sent_event_id = std::move(member_event_id);
      last_stream_id = stream_id;
      ++depth;
    }
  }

  // Ждём репликации потока events до последнего созданного события комнаты.
  if (replication_ && config_) {
    replication_->wait_for_stream_position(
        config_->worker.events_shard_config.get_instance(room_id),
        "events",
        last_stream_id);
  }

  return {room_id, room_alias, last_stream_id};
}

pcp::events::EventPersistencePair
RoomCreationHandler::_generate_create_event_for_room_id(
    const pcp::types::Requester& creator,
    const pcp::Json& creation_content,
    bool is_public,
    const pcp::api::RoomVersion& room_version) {
  int attempts = 0;
  while (attempts < 5) {
    pcp::Json event_dict{
        {"content", creation_content},
        {"sender", creator.user().to_string()},
        {"type", std::string(pcp::api::EventTypes::Create)},
        {"state_key", ""},
    };
    if (attempts > 0 && clock_) {
      event_dict["origin_server_ts"] =
          clock_->time_msec() + random_int_inclusive(1, 10);
    }

    auto [creation_event, new_unpersisted_ctx] =
        event_creation_handler_->create_event(
            creator,
            event_dict,
            /*prev_event_ids=*/std::vector<std::string>{},
            /*prev_state_events=*/std::nullopt,
            /*depth=*/1,
            /*state_map=*/pcp::types::StateMap<std::string>{},
            /*for_batch=*/false);

    try {
      store_->room->store_room(creation_event->room_id(),
                               creator.user().to_string(),
                               is_public,
                               room_version);
    } catch (const pcp::api::StoreError&) {
      ++attempts;
      continue;
    }

    auto creation_context = new_unpersisted_ctx->persist(*creation_event);
    return {std::move(creation_event), std::move(creation_context)};
  }

  throw pcp::api::StoreError(500, "Couldn't generate a unique room ID.");
}

std::tuple<std::int64_t, std::string, std::int64_t>
RoomCreationHandler::_send_events_for_new_room(
    const pcp::types::Requester& creator,
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version,
    const pcp::Json& room_config,
    const std::vector<std::string>& invite_list,
    OrderedStateMap initial_state,
    pcp::Json creation_content,
    const std::optional<pcp::types::RoomAlias>& room_alias,
    const std::optional<pcp::Json>& power_level_content_override,
    const std::optional<pcp::Json>& creator_join_profile,
    bool ignore_forced_encryption,
    const std::optional<pcp::events::EventPersistencePair>&
        creation_event_with_context) {
  const std::string creator_id = creator.user().to_string();
  std::int64_t depth = 1;
  std::vector<std::string> prev_event;
  std::optional<std::vector<std::string>> prev_state_events;
  if (room_version.msc4242_state_dags) {
    prev_state_events = std::vector<std::string>{};
  }
  pcp::types::StateMap<std::string> state_map;

  auto create_ev =
      [&](std::string_view etype,
          const pcp::Json& content,
          bool for_batch,
          std::string_view state_key_override = "")
      -> std::pair<pcp::events::EventPtr,
                   std::shared_ptr<pcp::events::UnpersistedEventContextBase>> {
    pcp::Json event_dict{
        {"type", std::string(etype)},
        {"content", content},
        {"room_id", room_id},
        {"sender", creator_id},
        {"state_key", std::string(state_key_override)},
    };
    auto [new_event, new_unpersisted_ctx] =
        event_creation_handler_->create_event(
            creator,
            event_dict,
            prev_event,
            prev_state_events,
            depth,
            state_map,
            for_batch);

    ++depth;
    prev_event = {new_event->event_id()};
    state_map[{new_event->type(), new_event->require_state_key()}] =
        new_event->event_id();
    if (room_version.msc4242_state_dags &&
        pcp::events::event_exists_in_state_dag(*new_event)) {
      prev_state_events = std::vector<std::string>{new_event->event_id()};
    }
    return {std::move(new_event), std::move(new_unpersisted_ctx)};
  };

  const auto [preset_name, preset_config] = _room_preset_config(room_config);

  pcp::events::EventPtr creation_event;
  std::shared_ptr<pcp::events::EventContext> creation_context;

  if (!creation_event_with_context.has_value()) {
    if (!room_version.implicit_room_creator) {
      creation_content["creator"] = creator_id;
    }
    auto [ev, unpersisted_ctx] =
        create_ev(pcp::api::EventTypes::Create, creation_content, false);
    creation_event = std::move(ev);
    creation_context = unpersisted_ctx->persist(*creation_event);
  } else {
    creation_event = creation_event_with_context->first;
    creation_context = creation_event_with_context->second;
    depth = 2;
    prev_event = {creation_event->event_id()};
    state_map[{creation_event->type(), creation_event->require_state_key()}] =
        creation_event->event_id();
  }

  room_logger()->debugf("Sending %s in new room",
                        std::string(pcp::api::EventTypes::Member).c_str());

  auto sent_create = event_creation_handler_->handle_new_client_event(
      creator,
      {{creation_event, creation_context}},
      /*extra_users=*/{},
      /*ratelimit=*/false,
      /*ignore_shadow_ban=*/true);
  const std::string last_sent_event_id = sent_create->event_id();
  if (room_version.msc4242_state_dags) {
    prev_state_events = std::vector<std::string>{last_sent_event_id};
  }

  auto [member_event_id, join_stream_id] =
      room_member_handler_->update_membership(
          creator,
          creator.user(),
          room_id,
          std::string(pcp::api::Membership::JOIN),
          /*txn_id=*/std::nullopt,
          /*remote_room_hosts=*/{},
          /*third_party_signed=*/std::nullopt,
          /*ratelimit=*/false,
          creator_join_profile,
          /*new_room=*/true,
          /*require_consent=*/true,
          /*outlier=*/false,
          /*prev_event_ids=*/std::vector<std::string>{last_sent_event_id},
          /*state_event_ids=*/std::nullopt,
          /*depth=*/depth,
          /*origin_server_ts=*/std::nullopt,
          /*prev_state_events=*/prev_state_events);
  (void)join_stream_id;

  prev_event = {member_event_id};
  if (room_version.msc4242_state_dags) {
    prev_state_events = std::vector<std::string>{member_event_id};
  }
  ++depth;
  state_map[{std::string(pcp::api::EventTypes::Member), creator_id}] =
      member_event_id;

  // Получаем state_group события входа создателя для пакетного сохранения остальных событий.
  const auto event_to_state =
      storage_controllers_->state->get_state_group_for_events({member_event_id});
  const std::int64_t current_state_group = event_to_state.at(member_event_id);

  std::vector<
      std::pair<pcp::events::EventPtr,
                std::shared_ptr<pcp::events::UnpersistedEventContextBase>>>
      events_to_send;

  // 1. m.room.power_levels (должно идти одним из первых).
  auto pl_from_initial =
      initial_state.pop({std::string(pcp::api::EventTypes::PowerLevels), ""});
  if (pl_from_initial.has_value()) {
    events_to_send.push_back(
        create_ev(pcp::api::EventTypes::PowerLevels, *pl_from_initial, true));
  } else {
    pcp::Json users_map = pcp::Json::object();
    if (!room_version.msc4289_creator_power_enabled) {
      users_map[creator_id] = 100;
    }

    pcp::Json power_level_content{
        {"users", std::move(users_map)},
        {"users_default", 0},
        {"events",
         pcp::Json{
             {std::string(pcp::api::EventTypes::Name), 50},
             {std::string(pcp::api::EventTypes::PowerLevels), 100},
             {std::string(pcp::api::EventTypes::RoomHistoryVisibility), 100},
             {std::string(pcp::api::EventTypes::CanonicalAlias), 50},
             {std::string(pcp::api::EventTypes::RoomAvatar), 50},
             {std::string(pcp::api::EventTypes::Tombstone),
              room_version.msc4289_creator_power_enabled ? 150 : 100},
             {std::string(pcp::api::EventTypes::ServerACL), 100},
             {std::string(pcp::api::EventTypes::RoomEncryption), 100},
         }},
        {"events_default", 0},
        {"state_default", 50},
        {"ban", 50},
        {"kick", 50},
        {"redact", 50},
        {"invite", 50},
        {"historical", 100},
    };

    if (preset_config.original_invitees_have_ops &&
        !room_version.msc4289_creator_power_enabled) {
      for (const auto& invitee : invite_list) {
        power_level_content["users"][invitee] = 100;
      }
    }

    // Применяем переопределения пресета (глубокое слияние).
    power_level_content = _deepmerge_power_level_content(
        std::move(power_level_content),
        preset_config.power_level_content_override);

    // Применяем серверный default_power_level_content_override для пресета (поверхностно, как dict.update).
    if (default_power_level_content_override_.has_value()) {
      const auto ov_it =
          default_power_level_content_override_->find(preset_name);
      if (ov_it != default_power_level_content_override_->end() &&
          ov_it->second.is_object()) {
        for (const auto& [k, v] : ov_it->second.items()) {
          power_level_content[k] = v;
        }
      }
    }

    // Применяем клиентский power_level_content_override (побеждает серверный конфиг).
    if (power_level_content_override.has_value() &&
        power_level_content_override->is_object()) {
      for (const auto& [k, v] : power_level_content_override->items()) {
        power_level_content[k] = v;
      }
    }

    events_to_send.push_back(create_ev(
        pcp::api::EventTypes::PowerLevels, power_level_content, true));
  }

  // 2. m.room.canonical_alias
  if (room_alias.has_value() &&
      !initial_state.contains(
          {std::string(pcp::api::EventTypes::CanonicalAlias), ""})) {
    events_to_send.push_back(
        create_ev(pcp::api::EventTypes::CanonicalAlias,
                  pcp::Json{{"alias", room_alias->to_string()}},
                  true));
  }

  // 3. m.room.join_rules
  if (!initial_state.contains(
          {std::string(pcp::api::EventTypes::JoinRules), ""})) {
    events_to_send.push_back(
        create_ev(pcp::api::EventTypes::JoinRules,
                  pcp::Json{{"join_rule", preset_config.join_rules}},
                  true));
  }

  // 4. m.room.history_visibility
  if (!initial_state.contains(
          {std::string(pcp::api::EventTypes::RoomHistoryVisibility), ""})) {
    events_to_send.push_back(create_ev(
        pcp::api::EventTypes::RoomHistoryVisibility,
        pcp::Json{{"history_visibility", preset_config.history_visibility}},
        true));
  }

  // 5. m.room.guest_access
  if (preset_config.guest_can_join &&
      !initial_state.contains(
          {std::string(pcp::api::EventTypes::GuestAccess), ""})) {
    events_to_send.push_back(create_ev(
        pcp::api::EventTypes::GuestAccess,
        pcp::Json{{std::string(pcp::api::EventContentFields::GUEST_ACCESS),
                   std::string(pcp::api::GuestAccess::CAN_JOIN)}},
        true));
  }

  // 6. Пользовательские события initial_state (в точном порядке вставки).
  for (const auto& [sk, content] : initial_state.entries()) {
    events_to_send.push_back(create_ev(sk.first, content, true, sk.second));
  }

  // 7. Принудительное шифрование по умолчанию (если клиент не передал валидный m.room.encryption).
  const auto* supplied_encryption = initial_state.find(
      {std::string(pcp::api::EventTypes::RoomEncryption), ""});
  const bool supplied_encryption_is_valid =
      supplied_encryption != nullptr && supplied_encryption->is_object() &&
      supplied_encryption->contains("algorithm") &&
      (*supplied_encryption)["algorithm"].is_string();

  if (preset_config.encrypted && !ignore_forced_encryption &&
      !supplied_encryption_is_valid) {
    events_to_send.push_back(create_ev(
        pcp::api::EventTypes::RoomEncryption,
        pcp::Json{
            {"algorithm", std::string(pcp::api::RoomEncryptionAlgorithms::DEFAULT)},
        },
        true,
        ""));
  }

  // 8. m.room.name
  if (room_config.contains("name") && !room_config["name"].is_null()) {
    events_to_send.push_back(
        create_ev(pcp::api::EventTypes::Name,
                  pcp::Json{{"name", room_config["name"]}},
                  true));
  }

  // 9. m.room.topic (с поддержкой MSC1767 m.topic / m.text).
  if (room_config.contains("topic") && !room_config["topic"].is_null()) {
    const auto& topic = room_config["topic"];
    events_to_send.push_back(create_ev(
        pcp::api::EventTypes::Topic,
        pcp::Json{
            {std::string(pcp::api::EventContentFields::TOPIC), topic},
            {std::string(pcp::api::EventContentFields::M_TOPIC),
             pcp::Json{
                 {std::string(pcp::api::EventContentFields::M_TEXT),
                  pcp::Json::array(
                      {pcp::Json{{std::string(pcp::api::MTextFields::BODY),
                                  topic}}})},
             }},
        },
        true));
  }

  // Пакетно сохраняем все группы состояния линейной цепочки событий.
  std::unique_ptr<StateGroupEventContextAdapter> local_adapter;
  pcp::events::EventContextStateStoreInterface* state_adapter =
      state_group_store_adapter_;
  if (!state_adapter) {
    local_adapter = std::make_unique<StateGroupEventContextAdapter>(
        state_store_,
        storage_controllers_ ? storage_controllers_->state : nullptr);
    state_adapter = local_adapter.get();
  }

  auto events_and_context =
      pcp::events::UnpersistedEventContext::batch_persist_unpersisted_contexts(
          events_to_send, room_id, current_state_group, *state_adapter);

  auto last_event = event_creation_handler_->handle_new_client_event(
      creator,
      events_and_context,
      /*extra_users=*/{},
      /*ratelimit=*/false,
      /*ignore_shadow_ban=*/true);

  const auto stream_ordering =
      last_event->internal_metadata().stream_ordering();
  if (!stream_ordering.has_value()) {
    throw std::logic_error(
        "Persisted event from _send_events_for_new_room has no stream_ordering");
  }
  return {*stream_ordering, last_event->event_id(), depth};
}

void RoomCreationHandler::_validate_room_config(
    const pcp::Json& config, std::string_view /*visibility*/) const {
  const auto [preset_name, preset_config] = _room_preset_config(config);

  bool room_encryption_event = false;
  if (config.contains("initial_state") && config["initial_state"].is_array()) {
    for (const auto& s : config["initial_state"]) {
      if (s.is_object() && s.contains("type") && s["type"].is_string() &&
          s["type"].get<std::string>() == pcp::api::EventTypes::RoomEncryption) {
        room_encryption_event = true;
        break;
      }
    }
  }

  if (preset_config.encrypted || room_encryption_event) {
    if (config_ && config_->room.prevent_room_encryption_setup) {
      throw pcp::api::SynapseError(
          static_cast<int>(pcp::api::HttpStatus::FORBIDDEN),
          "Enabling end-to-end encryption is not allowed on this homeserver",
          pcp::api::Codes::FORBIDDEN);
    }

    if (default_power_level_content_override_.has_value()) {
      const auto ov_it =
          default_power_level_content_override_->find(preset_name);
      if (ov_it != default_power_level_content_override_->end() &&
          ov_it->second.is_object()) {
        std::int64_t room_admin_level = 100;
        std::int64_t encryption_level = 100;
        if (ov_it->second.contains("events") &&
            ov_it->second["events"].is_object()) {
          const auto& ev_levels = ov_it->second["events"];
          const std::string pl_type(pcp::api::EventTypes::PowerLevels);
          const std::string enc_type(pcp::api::EventTypes::RoomEncryption);
          if (ev_levels.contains(pl_type)) {
            room_admin_level = parse_power_level_int(ev_levels[pl_type], 100);
          }
          if (ev_levels.contains(enc_type)) {
            encryption_level = parse_power_level_int(ev_levels[enc_type], 100);
          }
        }
        if (encryption_level > room_admin_level) {
          throw pcp::api::SynapseError(
              403,
              "You cannot create an encrypted room. user_level (" +
                  std::to_string(room_admin_level) + ") < send_level (" +
                  std::to_string(encryption_level) + ")");
        }
      }
    }
  }
}

pcp::Json RoomCreationHandler::_deepmerge_power_level_content(
    pcp::Json power_level_content, const pcp::Json& override_json) const {
  if (!power_level_content.is_object() || !override_json.is_object()) {
    return power_level_content;
  }
  for (const auto& [key, value] : override_json.items()) {
    auto existing_it = power_level_content.find(key);
    if (existing_it != power_level_content.end() && existing_it->is_object() &&
        value.is_object()) {
      power_level_content[key] =
          _deepmerge_power_level_content(*existing_it, value);
    } else {
      power_level_content[key] = value;
    }
  }
  return power_level_content;
}

std::pair<std::string, RoomPresetConfig>
RoomCreationHandler::_room_preset_config(const pcp::Json& room_config) const {
  std::string visibility = "private";
  if (room_config.contains("visibility") &&
      room_config["visibility"].is_string()) {
    visibility = room_config["visibility"].get<std::string>();
  }

  std::string preset_name;
  if (room_config.contains("preset") && !room_config["preset"].is_null()) {
    if (!room_config["preset"].is_string()) {
      throw pcp::api::SynapseError(
          400,
          "'" + room_config["preset"].dump() + "' is not a valid preset",
          pcp::api::Codes::BAD_JSON);
    }
    preset_name = room_config["preset"].get<std::string>();
  } else {
    preset_name = (visibility == "private")
                      ? std::string(pcp::api::RoomCreationPreset::PRIVATE_CHAT)
                      : std::string(pcp::api::RoomCreationPreset::PUBLIC_CHAT);
  }

  const auto it = presets_dict_.find(preset_name);
  if (it == presets_dict_.end()) {
    throw pcp::api::SynapseError(400,
                                 "'" + preset_name + "' is not a valid preset",
                                 pcp::api::Codes::BAD_JSON);
  }
  return {preset_name, it->second};
}

pcp::Json RoomCreationHandler::_copy_and_remove_creators_from_pl_users_map(
    const pcp::Json& power_levels_content,
    const std::string& creator,
    const std::optional<std::vector<std::string>>& additional_creators) const {
  if (!power_levels_content.is_object() ||
      !power_levels_content.contains("users") ||
      !power_levels_content["users"].is_object() ||
      power_levels_content["users"].empty()) {
    return power_levels_content;
  }

  pcp::Json result = power_levels_content;
  auto& users_map = result["users"];
  users_map.erase(creator);
  if (additional_creators.has_value()) {
    for (const auto& extra : *additional_creators) {
      users_map.erase(extra);
    }
  }
  return result;
}

std::string RoomCreationHandler::_generate_room_id() const {
  const std::string rand_str = pcp::util::random_string(18);
  return pcp::types::RoomIdWithDomain(rand_str, hostname_).to_string();
}

std::string RoomCreationHandler::_generate_and_create_room_id(
    const std::string& creator_id,
    bool is_public,
    const pcp::api::RoomVersion& room_version) {
  int attempts = 0;
  while (attempts < 5) {
    try {
      std::string gen_room_id = _generate_room_id();
      store_->room->store_room(gen_room_id, creator_id, is_public, room_version);
      return gen_room_id;
    } catch (const pcp::api::StoreError&) {
      ++attempts;
    }
  }
  throw pcp::api::StoreError(500, "Couldn't generate a room ID.");
}

// ============================================================================
// RoomContextHandler
// ============================================================================

RoomContextHandler::RoomContextHandler(RoomContextHandlerDeps deps)
    : config_(deps.config),
      clock_(deps.clock),
      auth_(deps.auth),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      relations_handler_(deps.relations_handler),
      visibility_storage_(deps.visibility_storage),
      get_events_around_(std::move(deps.get_events_around)),
      hs_(deps.hs) {}

std::optional<EventContext> RoomContextHandler::get_event_context(
    const pcp::types::Requester& requester,
    const std::string& room_id,
    const std::string& event_id,
    std::int64_t limit,
    const pcp::api::Filter* event_filter,
    bool use_admin_priviledge) {
  const auto user = requester.user();
  const std::string user_id = user.to_string();

  if (use_admin_priviledge) {
    if (!auth_) {
      throw pcp::api::AuthError(403, "You are not a server admin");
    }
    assert_user_is_admin(*auth_, requester);
  }

  const std::int64_t before_limit =
      static_cast<std::int64_t>(std::floor(static_cast<double>(limit) / 2.0));
  const std::int64_t after_limit = limit - before_limit;

  const bool is_user_in_room =
      store_->roommember->check_local_user_in_room(user_id, room_id);
  const bool is_peeking = !is_user_in_room;

  std::unique_ptr<RoomDataStoreVisibilityAdapter> owned_vis;
  const pcp::VisibilityStorage* vis_storage = visibility_storage_;
  if (!vis_storage && clock_) {
    const bool msc4354 = config_ && config_->experimental.msc4354_enabled;
    owned_vis = std::make_unique<RoomDataStoreVisibilityAdapter>(
        store_, storage_controllers_, *clock_, msc4354);
    vis_storage = owned_vis.get();
  }

  auto filter_evts =
      [&](const std::vector<pcp::events::EventPtr>& events)
      -> std::vector<pcp::FilteredEvent> {
    if (use_admin_priviledge) {
      std::vector<pcp::FilteredEvent> out;
      out.reserve(events.size());
      for (const auto& ev : events) {
        out.push_back(pcp::FilteredEvent::admin_override(ev));
      }
      return out;
    }
    return pcp::filter_and_transform_events_for_client(
        *vis_storage, user_id, events, is_peeking);
  };

  auto event = store_->events_worker->get_event(
      event_id,
      pcp::events::EventRedactBehaviour::redact,
      /*get_prev_content=*/true,
      /*allow_rejected=*/false,
      /*allow_none=*/true);
  if (!event) {
    return std::nullopt;
  }

  auto filtered = filter_evts({event});
  if (filtered.empty()) {
    throw pcp::api::AuthError(
        403, "You don't have permission to access that event.");
  }

  // Out-of-band membership (приглашение, стук или их отклонение) не имеет
  // состояния комнаты и соседних событий на этом сервере.
  if (event->internal_metadata().is_outlier() &&
      event->type() == pcp::api::EventTypes::Member &&
      event->state_key().has_value() && *event->state_key() == user_id) {
    throw pcp::api::NotFoundError("No context is available for this event");
  }

  RoomEventsAroundResult results =
      get_events_around_
          ? get_events_around_(
                room_id, event_id, before_limit, after_limit, event_filter)
          : get_events_around_sql(
                *store_, room_id, event_id, before_limit, after_limit,
                event_filter);

  auto events_before = std::move(results.events_before);
  auto events_after = std::move(results.events_after);

  if (event_filter) {
    events_before = filter_event_ptrs(*event_filter, events_before);
    events_after = filter_event_ptrs(*event_filter, events_after);
  }

  auto filtered_events_before = filter_evts(events_before);
  auto filtered_events_after = filter_evts(events_after);
  auto filtered_event = std::move(filtered.front());

  // Собираем вложенные агрегации (threads, references, edits) для всех событий окна.
  std::vector<pcp::events::FilteredEvent> all_for_aggregations;
  all_for_aggregations.reserve(filtered_events_before.size() + 1 +
                               filtered_events_after.size());
  for (const auto& fe : filtered_events_before) {
    all_for_aggregations.emplace_back(fe.event, fe.membership);
  }
  all_for_aggregations.emplace_back(filtered_event.event,
                                    filtered_event.membership);
  for (const auto& fe : filtered_events_after) {
    all_for_aggregations.emplace_back(fe.event, fe.membership);
  }

  pcp::events::BundledAggregationsMap aggregations;
  if (relations_handler_) {
    aggregations = relations_handler_->get_bundled_aggregations(
        all_for_aggregations, user_id);
  } else {
    RoomDataStoreBundledAggregationsAdapter agg_store(store_);
    aggregations = pcp::events::get_bundled_aggregations(
        agg_store, all_for_aggregations, user_id);
  }

  const std::string last_event_id =
      !filtered_events_after.empty()
          ? filtered_events_after.back().event->event_id()
          : event_id;

  pcp::types::StateFilter state_filter = pcp::types::StateFilter::all();
  if (event_filter && event_filter->lazy_load_members()) {
    std::vector<std::string> senders;
    senders.reserve(all_for_aggregations.size());
    for (const auto& fe : all_for_aggregations) {
      if (fe.event) {
        senders.push_back(fe.event->sender());
      }
    }
    state_filter = pcp::types::StateFilter::from_lazy_load_member_list(senders);
  }

  const auto state_map = storage_controllers_->state->get_state_for_events(
      {last_event_id}, state_filter);

  std::vector<pcp::events::EventPtr> state_events;
  if (auto st_it = state_map.find(last_event_id); st_it != state_map.end()) {
    state_events.reserve(st_it->second.size());
    for (const auto& [sk, ev] : st_it->second) {
      (void)sk;
      state_events.push_back(ev);
    }
  }

  if (event_filter) {
    state_events = filter_event_ptrs(*event_filter, state_events);
  }

  const auto token = pcp::types::StreamToken::START();
  const auto* resolver = store_->instance_map_resolver();
  const auto start_tok =
      token.copy_and_replace(pcp::types::StreamKeyType::ROOM, results.start);
  const auto end_tok =
      token.copy_and_replace(pcp::types::StreamKeyType::ROOM, results.end);

  return EventContext{
      .events_before = std::move(filtered_events_before),
      .event = std::move(filtered_event),
      .events_after = std::move(filtered_events_after),
      .state = std::move(state_events),
      .aggregations = std::move(aggregations),
      .start = resolver ? start_tok.to_string(*resolver) : start_tok.to_string(),
      .end = resolver ? end_tok.to_string(*resolver) : end_tok.to_string(),
  };
}

// ============================================================================
// TimestampLookupHandler
// ============================================================================

TimestampLookupHandler::TimestampLookupHandler(TimestampLookupHandlerDeps deps)
    : store_(std::move(deps.store)),
      state_handler_(deps.state_handler),
      federation_client_(deps.federation_client),
      federation_event_handler_(deps.federation_event_handler),
      storage_controllers_(std::move(deps.storage_controllers)),
      hs_(deps.hs) {}

std::pair<std::string, std::int64_t>
TimestampLookupHandler::get_event_for_timestamp(
    const pcp::types::Requester& /*requester*/,
    const std::string& room_id,
    std::int64_t timestamp,
    pcp::api::Direction direction) {
  const std::string dir_str(pcp::api::to_string(direction));
  room_logger()->debugf(
      "get_event_for_timestamp(room_id=%s, timestamp=%" PRId64
      ", direction=%s) Finding closest event...",
      room_id.c_str(),
      timestamp,
      dir_str.c_str());

  const auto local_event_id = store_->events_worker->get_event_id_for_timestamp(
      room_id, timestamp, direction);
  room_logger()->debugf(
      "get_event_for_timestamp: locally, we found event_id=%s closest to "
      "timestamp=%" PRId64,
      local_event_id.has_value() ? local_event_id->c_str() : "None",
      timestamp);

  // Проверяем наличие разрывов истории (gap), в которых могли скрываться более близкие события.
  bool is_event_next_to_backward_gap = false;
  bool is_event_next_to_forward_gap = false;
  pcp::events::EventPtr local_event;

  if (local_event_id.has_value()) {
    local_event = store_->events_worker->get_event(
        *local_event_id,
        pcp::events::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        /*allow_none=*/false);

    if (direction == pcp::api::Direction::FORWARDS) {
      is_event_next_to_backward_gap =
          store_->events_worker->is_event_next_to_backward_gap(*local_event);
    } else if (direction == pcp::api::Direction::BACKWARDS) {
      is_event_next_to_forward_gap =
          store_->events_worker->is_event_next_to_forward_gap(*local_event);
    }
  }

  // Если событие не найдено локально или примыкает к разрыву — опрашиваем федерацию.
  if ((!local_event_id.has_value() || is_event_next_to_backward_gap ||
       is_event_next_to_forward_gap) &&
      federation_client_ && federation_event_handler_) {
    room_logger()->debugf(
        "get_event_for_timestamp: locally, we found event_id=%s closest to "
        "timestamp=%" PRId64
        " which is next to a gap in event history so we're asking other "
        "homeservers first",
        local_event_id.has_value() ? local_event_id->c_str() : "None",
        timestamp);

    const auto likely_domains =
        storage_controllers_->state->get_current_hosts_in_room_ordered(room_id);

    const auto remote_response = federation_client_->timestamp_to_event(
        likely_domains, room_id, timestamp, direction);

    if (remote_response.has_value()) {
      const std::string& remote_event_id = remote_response->event_id;
      const std::int64_t remote_origin_server_ts =
          remote_response->origin_server_ts;

      // Дозагружаем удалённое событие в локальную БД для пагинации /context и /messages.
      const auto pulled_pdu_info = federation_event_handler_->backfill_event_id(
          likely_domains, room_id, remote_event_id);
      const auto& remote_event = pulled_pdu_info.pdu;

      if (remote_event &&
          remote_origin_server_ts != remote_event->origin_server_ts()) {
        room_logger()->infof(
            "get_event_for_timestamp: Remote server (%s) claimed that "
            "remote_event_id=%s occured at remote_origin_server_ts=%" PRId64
            " but that isn't true (actually occured at %" PRId64
            "). Their claims are dubious and we should consider not trusting them.",
            pulled_pdu_info.pull_origin.c_str(),
            remote_event_id.c_str(),
            remote_origin_server_ts,
            remote_event->origin_server_ts());
      }

      if (remote_event &&
          (!local_event ||
           std::llabs(remote_event->origin_server_ts() - timestamp) <
               std::llabs(local_event->origin_server_ts() - timestamp))) {
        room_logger()->infof(
            "get_event_for_timestamp: returning remote_event_id=%s (%" PRId64
            ") since it's closer to timestamp=%" PRId64
            " than local_event=%s (%" PRId64 ")",
            remote_event_id.c_str(),
            remote_event->origin_server_ts(),
            timestamp,
            local_event ? local_event->event_id().c_str() : "None",
            local_event ? local_event->origin_server_ts() : 0);
        return {remote_event_id, remote_origin_server_ts};
      }
    }
  }

  if (!local_event_id.has_value() || !local_event) {
    throw pcp::api::SynapseError(
        404,
        "Unable to find event from " + std::to_string(timestamp) +
            " in direction " + dir_str,
        pcp::api::Codes::NOT_FOUND);
  }

  return {*local_event_id, local_event->origin_server_ts()};
}

// ============================================================================
// RoomShutdownHandler
// ============================================================================

RoomShutdownHandler::RoomShutdownHandler(RoomShutdownHandlerDeps deps)
    : config_(deps.config),
      hostname_(std::move(deps.hostname)),
      room_member_handler_(deps.room_member_handler),
      room_creation_handler_(deps.room_creation_handler),
      replication_(deps.replication),
      third_party_rules_(deps.third_party_rules),
      event_creation_handler_(deps.event_creation_handler),
      store_(std::move(deps.store)),
      hs_(deps.hs) {
  if (hostname_.empty() && config_) {
    hostname_ = config_->server.server_name;
  }
}

bool RoomShutdownHandler::is_mine_id(std::string_view entity_id) const noexcept {
  const auto colon = entity_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return entity_id.substr(colon + 1) == hostname_;
}

pcp::types::ShutdownRoomResponse RoomShutdownHandler::shutdown_room(
    const std::string& room_id,
    const pcp::types::ShutdownRoomParams& params,
    std::optional<pcp::types::ShutdownRoomResponse> result_opt,
    UpdateResultCallback update_result_fct) {
  const auto& requester_user_id = params.requester_user_id;
  const auto& new_room_user_id = params.new_room_user_id;
  const bool block = params.block;

  const std::string new_room_name =
      (params.new_room_name.has_value() && !params.new_room_name->empty())
          ? *params.new_room_name
          : std::string(DEFAULT_ROOM_NAME);
  const std::string message =
      (params.message.has_value() && !params.message->empty())
          ? *params.message
          : std::string(DEFAULT_MESSAGE);

  if (!pcp::types::RoomID::is_valid(room_id)) {
    throw pcp::api::SynapseError(400, room_id + " is not a legal room ID");
  }

  if (third_party_rules_ &&
      !third_party_rules_->check_can_shutdown_room(requester_user_id,
                                                   room_id)) {
    throw pcp::api::SynapseError(
        403, "Shutdown of this room is forbidden", pcp::api::Codes::FORBIDDEN);
  }

  pcp::types::ShutdownRoomResponse result =
      result_opt.has_value() ? std::move(*result_opt)
                             : pcp::types::ShutdownRoomResponse{};

  // Блокируем комнату в первую очередь (даже если она ещё не существует локально).
  if (block) {
    if (!requester_user_id.has_value()) {
      throw std::invalid_argument(
          "shutdown_room: block=True not allowed when requester_user_id is None.");
    }
    store_->room->block_room(room_id, *requester_user_id);
  }

  if (!store_->room->get_room(room_id).has_value()) {
    return result;
  }

  std::optional<std::string> new_room_id = result.new_room_id;
  if (new_room_user_id.has_value() && !new_room_id.has_value()) {
    if (!is_mine_id(*new_room_user_id)) {
      throw pcp::api::SynapseError(
          400, "User must be our own: " + *new_room_user_id);
    }

    const auto room_creator_requester = pcp::types::create_requester(
        *new_room_user_id,
        /*access_token_id=*/std::nullopt,
        /*is_guest=*/false,
        /*scope=*/{},
        /*shadow_banned=*/false,
        /*device_id=*/std::nullopt,
        /*app_service_id=*/std::nullopt,
        /*authenticated_entity=*/requester_user_id);

    auto [created_room_id, alias_opt, stream_id] =
        room_creation_handler_->create_room(
            room_creator_requester,
            pcp::Json{
                {"preset",
                 std::string(pcp::api::RoomCreationPreset::PUBLIC_CHAT)},
                {"name", new_room_name},
                {"power_level_content_override",
                 pcp::Json{{"users_default", -10}}},
            },
            /*ratelimit=*/false);
    (void)alias_opt;

    new_room_id = std::move(created_room_id);
    result.new_room_id = new_room_id;
    if (update_result_fct) {
      update_result_fct(result);
    }

    room_logger()->infof("Shutting down room %s, joining to new room: %s",
                         room_id.c_str(),
                         new_room_id->c_str());

    if (replication_ && config_) {
      replication_->wait_for_stream_position(
          config_->worker.events_shard_config.get_instance(*new_room_id),
          "events",
          stream_id);
    }
  } else {
    room_logger()->infof("Shutting down room %s", room_id.c_str());
  }

  const auto users =
      store_->roommember->get_local_users_related_to_room(room_id);
  for (const auto& [user_id, membership] : users) {
    if (membership != pcp::api::Membership::JOIN &&
        membership != pcp::api::Membership::INVITE &&
        membership != pcp::api::Membership::KNOCK) {
      continue;
    }

    room_logger()->infof("Kicking %s from %s...",
                         user_id.c_str(),
                         room_id.c_str());

    try {
      const bool is_announcement_manager =
          config_ && !config_->serverannouncements.room_management_mxid.empty() &&
          user_id == config_->serverannouncements.room_management_mxid &&
          store_->announcements &&
          store_->announcements->get_server_announcement_id(room_id)
              .has_value() &&
          !store_->registration->get_user_by_id(user_id).has_value();

      const auto target_requester = pcp::types::create_requester(
          user_id,
          /*access_token_id=*/std::nullopt,
          /*is_guest=*/false,
          /*scope=*/{},
          /*shadow_banned=*/false,
          /*device_id=*/std::nullopt,
          /*app_service_id=*/std::nullopt,
          /*authenticated_entity=*/is_announcement_manager
              ? std::optional<std::string>(hostname_)
              : requester_user_id);

      auto [leave_event_id, stream_id] =
          room_member_handler_->update_membership(
              target_requester,
              target_requester.user(),
              room_id,
              std::string(pcp::api::Membership::LEAVE),
              /*txn_id=*/std::nullopt,
              /*remote_room_hosts=*/{},
              /*third_party_signed=*/std::nullopt,
              /*ratelimit=*/false,
              /*content=*/pcp::Json::object(),
              /*new_room=*/false,
              /*require_consent=*/false);
      (void)leave_event_id;

      if (replication_ && config_) {
        replication_->wait_for_stream_position(
            config_->worker.events_shard_config.get_instance(room_id),
            "events",
            stream_id);
      }

      room_member_handler_->forget(
          target_requester.user(), room_id, /*do_not_schedule_purge=*/true);

      if (new_room_user_id.has_value() && !is_announcement_manager &&
          membership == pcp::api::Membership::JOIN) {
        if (!new_room_id.has_value()) {
          throw std::logic_error("new_room_id must be set when new_room_user_id is provided");
        }
        (void)room_member_handler_->update_membership(
            target_requester,
            target_requester.user(),
            *new_room_id,
            std::string(pcp::api::Membership::JOIN),
            /*txn_id=*/std::nullopt,
            /*remote_room_hosts=*/{},
            /*third_party_signed=*/std::nullopt,
            /*ratelimit=*/false,
            /*content=*/pcp::Json::object(),
            /*new_room=*/false,
            /*require_consent=*/false);
      }

      result.kicked_users.push_back(user_id);
      if (update_result_fct) {
        update_result_fct(result);
      }
    } catch (const pcp::api::SynapseError& exc) {
      if (exc.errcode == pcp::api::Codes::USER_ACCOUNT_SUSPENDED) {
        room_logger()->warningf(
            "Failed to leave old room and join new room for suspended user "
            "(probably expected) %s",
            user_id.c_str());
      } else {
        room_logger()->errorf(
            "Failed to leave old room and join new room for %s: %s",
            user_id.c_str(),
            exc.what());
      }
      result.failed_to_kick_users.push_back(user_id);
      if (update_result_fct) {
        update_result_fct(result);
      }
    } catch (const std::exception& exc) {
      room_logger()->errorf(
          "Failed to leave old room and join new room for %s: %s",
          user_id.c_str(),
          exc.what());
      result.failed_to_kick_users.push_back(user_id);
      if (update_result_fct) {
        update_result_fct(result);
      }
    }
  }

  // Отправляем объясняющее сообщение в новую комнату и переносим локальные псевдонимы.
  if (new_room_user_id.has_value()) {
    if (!new_room_id.has_value()) {
      throw std::logic_error("new_room_id must be set when new_room_user_id is provided");
    }
    const auto room_creator_requester = pcp::types::create_requester(
        *new_room_user_id,
        /*access_token_id=*/std::nullopt,
        /*is_guest=*/false,
        /*scope=*/{},
        /*shadow_banned=*/false,
        /*device_id=*/std::nullopt,
        /*app_service_id=*/std::nullopt,
        /*authenticated_entity=*/requester_user_id);

    (void)event_creation_handler_->create_and_send_nonmember_event(
        room_creator_requester,
        pcp::Json{
            {"type", std::string(pcp::api::EventTypes::Message)},
            {"content",
             pcp::Json{
                 {"body", message},
                 {"msgtype", "m.text"},
             }},
            {"room_id", *new_room_id},
            {"sender", *new_room_user_id},
        },
        /*ratelimit=*/false);

    result.local_aliases = store_->directory->get_aliases_for_room(room_id);
    store_->directory->update_aliases_for_room(
        room_id, *new_room_id, requester_user_id);
  } else {
    result.local_aliases.clear();
  }

  return result;
}

}  // namespace pcp::handlers
