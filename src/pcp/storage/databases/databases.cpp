// Реализация инициализации всех физических баз данных, адаптеров контроллеров
// и внутреннего моста StateStore/StateDeltasStore для main::DataStore.
// Перевод synapse/storage/databases/__init__.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/storage/databases/databases.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/events.hpp"
#include "pcp/storage/databases/main/events_bg_updates.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

// ============================================================================
// Мост StateStore / StateDeltasStore для main::DataStore
// (вынесен в databases.cpp, так как controllers.hpp включает main/state.hpp,
// а datastore.cpp включает main/stream.hpp — так обе единицы трансляции
// компилируются без конфликтов объявлений)
// ============================================================================

namespace pcp::storage::main::detail {

StateStoresBundle create_state_stores_for_datastore(
    DataStore& owner,
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream) {
  std::weak_ptr<EventsWorkerStore> weak_events = owner.events_worker;
  std::weak_ptr<RoomMemberStore> weak_roommember = owner.roommember;
  std::weak_ptr<DeviceStore> weak_devices = owner.devices;

  StateStoreHooks state_hooks;
  state_hooks.get_events =
      [weak_events](const std::vector<std::string>& event_ids,
                    bool allow_rejected)
      -> std::unordered_map<std::string, pcp::events::EventPtr> {
    if (auto ew = weak_events.lock()) {
      return ew->get_events(
          event_ids,
          pcp::events::EventRedactBehaviour::redact,
          /*get_prev_content=*/false,
          allow_rejected);
    }
    return {};
  };

  state_hooks.get_event = [weak_events](const std::string& event_id,
                                        bool allow_none) -> pcp::events::EventPtr {
    if (auto ew = weak_events.lock()) {
      return ew->get_event(
          event_id,
          pcp::events::EventRedactBehaviour::redact,
          /*get_prev_content=*/false,
          /*allow_rejected=*/false,
          allow_none);
    }
    return nullptr;
  };

  state_hooks.mark_event_rejected_txn =
      [weak_events](LoggingTransaction& txn,
                    const std::string& event_id,
                    const std::optional<std::string>& rejection_reason) {
        if (auto ew = weak_events.lock()) {
          ew->mark_event_rejected_txn(txn, event_id, rejection_reason);
        }
      };

  state_hooks.invalidate_is_partial_state_event =
      [weak_events](const std::string& event_id) {
        if (auto ew = weak_events.lock()) {
          ew->invalidate_is_partial_state_event(event_id);
        }
      };

  state_hooks.get_users_server_still_shares_room_with =
      [weak_roommember](const std::set<std::string>& user_ids)
      -> std::set<std::string> {
    if (auto rm = weak_roommember.lock()) {
      std::vector<std::string> vec(user_ids.begin(), user_ids.end());
      return rm->get_users_server_still_shares_room_with(vec);
    }
    return {};
  };

  state_hooks.mark_remote_user_device_list_as_unsubscribed =
      [weak_devices](const std::string& user_id) {
        if (auto dev = weak_devices.lock()) {
          dev->mark_remote_user_device_list_as_unsubscribed(user_id);
        }
      };

  state_hooks.on_new_replication_data = std::move(notify_replication);

  StateDeltasStoreHooks deltas_hooks;
  deltas_hooks.get_room_max_stream_ordering = [&owner]() -> std::int64_t {
    return owner.get_room_max_stream_ordering();
  };
  deltas_hooks.has_events_stream_changed =
      [weak_events](const std::string& room_id, std::int64_t stream_pos) -> bool {
    if (auto ew = weak_events.lock()) {
      return ew->events_stream_cache().has_entity_changed(room_id, stream_pos);
    }
    return true;
  };

  StateStoresBundle bundle;
  bundle.state = std::make_shared<StateStore>(
      database,
      db_conn,
      clock,
      config,
      updates,
      std::move(state_hooks),
      cache_invalidation_stream);

  bundle.state_deltas = std::make_shared<StateDeltasStore>(
      std::move(database),
      db_conn,
      clock,
      config,
      updates,
      std::move(deltas_hooks),
      std::move(cache_invalidation_stream));

  return bundle;
}

void wire_state_dependent_callbacks(DataStore& owner) {
  if (owner.shared_cache_registry_ != nullptr) {
    if (owner.state != nullptr) {
      owner.state->attach_shared_cache_registry(owner.shared_cache_registry_);
    }
    if (owner.state_deltas != nullptr) {
      owner.state_deltas->attach_shared_cache_registry(
          owner.shared_cache_registry_);
    }
  }

  if (owner.cache != nullptr && owner.state_deltas != nullptr) {
    owner.cache->attach_curr_state_delta_stream_cache(
        &owner.state_deltas->curr_state_delta_stream_cache());
  }

  if (owner.msc.sticky_events != nullptr && owner.state != nullptr) {
    std::weak_ptr<StateStore> weak_state = owner.state;
    owner.msc.sticky_events->set_get_partial_filtered_current_state_ids_callback(
        [weak_state](const std::string& room_id,
                     const pcp::types::StateFilter& state_filter)
            -> pcp::types::StateMap<std::string> {
          if (auto st = weak_state.lock()) {
            return st->get_partial_filtered_current_state_ids(
                         room_id, state_filter)
                .to_state_map();
          }
          return {};
        });
  }
}

std::int64_t state_deltas_get_max_stream_id(const DataStore& owner) {
  if (owner.state_deltas != nullptr) {
    return owner.state_deltas->get_max_stream_id_in_current_state_deltas();
  }
  return 0;
}

std::vector<StateDeltaRecord> state_deltas_get_for_room_txn(
    const DataStore& owner,
    LoggingTransaction& txn,
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  std::vector<StateDeltaRecord> out;
  if (owner.state_deltas == nullptr) {
    return out;
  }
  const auto deltas = owner.state_deltas->get_current_state_deltas_for_room_txn(
      txn, room_id, from_token, to_token);
  out.reserve(deltas.size());
  for (const auto& d : deltas) {
    StateDeltaRecord rec;
    rec.stream_id = d.stream_id;
    rec.room_id = d.room_id;
    rec.event_type = d.event_type;
    rec.state_key = d.state_key;
    rec.event_id = d.event_id;
    rec.prev_event_id = d.prev_event_id;
    out.push_back(std::move(rec));
  }
  return out;
}

pcp::types::StateMap<std::string> state_get_partial_filtered_current_state_ids(
    const DataStore& owner,
    const std::string& room_id,
    const pcp::types::StateFilter& state_filter) {
  if (owner.state != nullptr) {
    return owner.state
        ->get_partial_filtered_current_state_ids(room_id, state_filter)
        .to_state_map();
  }
  return {};
}

void state_prefill_state_group_for_event(
    const DataStore& owner,
    const std::string& event_id,
    std::optional<std::int64_t> state_group) {
  if (owner.state != nullptr) {
    owner.state->prefill_state_group_for_event(event_id, state_group);
  }
}

void state_process_replication_rows(
    const DataStore& owner,
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (owner.state != nullptr) {
    owner.state->process_replication_rows(
        stream_name, instance_name, token, rows);
  }
  if (owner.state_deltas != nullptr) {
    owner.state_deltas->process_replication_rows(
        stream_name, instance_name, token, rows);
  }
}

void state_process_replication_position(
    const DataStore& owner,
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token) {
  if (owner.state != nullptr) {
    owner.state->process_replication_position(
        stream_name, instance_name, token);
  }
  if (owner.state_deltas != nullptr) {
    owner.state_deltas->process_replication_position(
        stream_name, instance_name, token);
  }
}

bool state_attempt_to_invalidate_cache(const DataStore& owner,
                                       const std::string& cache_name,
                                       const std::optional<CacheKey>& key) {
  bool invalidated = false;
  if (owner.state != nullptr &&
      owner.state->attempt_to_invalidate_cache(cache_name, key)) {
    invalidated = true;
  }
  if (owner.state_deltas != nullptr &&
      owner.state_deltas->attempt_to_invalidate_cache(cache_name, key)) {
    invalidated = true;
  }
  return invalidated;
}

}  // namespace pcp::storage::main::detail

// ============================================================================
// DataStores — инициализация БД, метрики и адаптеры StorageControllers
// ============================================================================

namespace pcp::storage {

namespace {

std::shared_ptr<pcp::logging::Logger> databases_logger() {
  return pcp::logging::get_logger("synapse.storage.databases");
}

// Генерирует уникальный homeserver_instance_id, если вызывающий код его не передал.
std::string generate_default_instance_id() {
  static std::atomic<std::uint64_t> counter{1};
  return "pcp-datastores-" +
         std::to_string(counter.fetch_add(1, std::memory_order_relaxed));
}

// Проверяет, настроена ли БД как SQLite in-memory (`:memory:` или пустой путь).
bool is_sqlite_in_memory(const config::DatabaseConnectionConfig& db_cfg) {
  if (!db_cfg.is_sqlite()) {
    return false;
  }
  const auto path = db_cfg.database_path();
  return !path.has_value() || path->empty() || *path == ":memory:";
}

// Форматирует список имён хранилищ БД для логов (аналог `%r` в Python).
std::string format_databases_list(const std::vector<std::string>& dbs) {
  std::ostringstream oss;
  oss << '[';
  for (std::size_t i = 0; i < dbs.size(); ++i) {
    if (i > 0) {
      oss << ", ";
    }
    oss << '\'' << dbs[i] << '\'';
  }
  oss << ']';
  return oss.str();
}

// RAII-охранник гарантированного закрытия стартового соединения БД
// (аналог `with make_conn(...) as db_conn: ...; db_conn.close()`).
struct StartupConnGuard {
  std::unique_ptr<LoggingDatabaseConnection> conn;

  ~StartupConnGuard() {
    if (conn != nullptr && !conn->is_closed()) {
      try {
        conn->close();
      } catch (...) {
      }
    }
  }
};

// Преобразует контроллерный EventRedactBehaviour в pcp::events::EventRedactBehaviour.
pcp::events::EventRedactBehaviour convert_redact_behaviour(
    controllers::EventRedactBehaviour behaviour) noexcept {
  switch (behaviour) {
    case controllers::EventRedactBehaviour::AsIs:
      return pcp::events::EventRedactBehaviour::as_is;
    case controllers::EventRedactBehaviour::Redact:
      return pcp::events::EventRedactBehaviour::redact;
    case controllers::EventRedactBehaviour::Block:
      return pcp::events::EventRedactBehaviour::block;
  }
  return pcp::events::EventRedactBehaviour::redact;
}

// Конвертирует controllers::DeltaState в main::DeltaState.
main::DeltaState to_main_delta_state(const controllers::DeltaState& src) {
  main::DeltaState dst;
  dst.to_delete = src.to_delete;
  dst.to_insert = src.to_insert;
  dst.no_longer_in_room = src.no_longer_in_room;
  return dst;
}

// Конвертирует main::NewEventChainLinks -> controllers::EventChainCoverLinks (без потерь).
controllers::EventChainCoverLinks to_controller_chain_links(
    const std::unordered_map<std::string, main::NewEventChainLinks>& src) {
  controllers::EventChainCoverLinks dst;
  for (const auto& [event_id, nel] : src) {
    dst.event_to_chain_seq.emplace(
        event_id, std::make_pair(nel.chain_id, nel.sequence_number));
    for (const auto& [target_chain, target_seq] : nel.links) {
      dst.links.emplace_back(
          nel.chain_id, nel.sequence_number, target_chain, target_seq);
    }
  }
  return dst;
}

// Конвертирует controllers::EventChainCoverLinks -> main::NewEventChainLinks (без потерь).
std::unordered_map<std::string, main::NewEventChainLinks> to_main_chain_links(
    const controllers::EventChainCoverLinks& src) {
  using ChainPos = std::pair<std::int64_t, std::int64_t>;
  std::map<ChainPos, std::vector<ChainPos>> links_by_origin;
  for (const auto& [orig_c, orig_s, tgt_c, tgt_s] : src.links) {
    links_by_origin[{orig_c, orig_s}].emplace_back(tgt_c, tgt_s);
  }

  std::unordered_map<std::string, main::NewEventChainLinks> dst;
  dst.reserve(src.event_to_chain_seq.size());
  for (const auto& [event_id, pos] : src.event_to_chain_seq) {
    std::vector<ChainPos> edges;
    if (const auto it = links_by_origin.find(pos); it != links_by_origin.end()) {
      edges = it->second;
    }
    dst.emplace(event_id,
                main::NewEventChainLinks(pos.first, pos.second, std::move(edges)));
  }
  return dst;
}

// ----------------------------------------------------------------------------
// DataStoreMainBackend — адаптер controllers::MainStoreBackend поверх main::DataStore
// ----------------------------------------------------------------------------

class DataStoreMainBackend final : public controllers::MainStoreBackend {
 public:
  explicit DataStoreMainBackend(main::DataStore& main_store)
      : controllers::MainStoreBackend(main_store.state,
                                      main_store.state_deltas),
        main_(main_store) {}

  ~DataStoreMainBackend() override = default;

  pcp::state::EventMap get_events_ext(
      const std::vector<std::string>& event_ids,
      bool allow_rejected = false,
      bool get_prev_content = false,
      controllers::EventRedactBehaviour redact_behaviour =
          controllers::EventRedactBehaviour::Redact) override {
    if (main_.events_worker != nullptr) {
      return main_.events_worker->get_events(
          event_ids,
          convert_redact_behaviour(redact_behaviour),
          get_prev_content,
          allow_rejected);
    }
    return controllers::MainStoreBackend::get_events_ext(
        event_ids, allow_rejected, get_prev_content, redact_behaviour);
  }

  pcp::events::EventPtr get_event(const std::string& event_id,
                                  bool allow_none = false) override {
    if (main_.events_worker != nullptr) {
      return main_.events_worker->get_event(
          event_id,
          pcp::events::EventRedactBehaviour::redact,
          /*get_prev_content=*/false,
          /*allow_rejected=*/false,
          allow_none);
    }
    return controllers::MainStoreBackend::get_event(event_id, allow_none);
  }

  pcp::state::StateDifference get_auth_chain_difference_extended(
      const std::string& room_id,
      const std::vector<std::set<std::string>>& state_sets,
      const std::optional<std::set<std::string>>& conflicted_state,
      const std::optional<std::set<std::string>>&
          additional_backwards_reachable_conflicted_events) override {
    if (main_.federation == nullptr) {
      return controllers::MainStoreBackend::get_auth_chain_difference_extended(
          room_id,
          state_sets,
          conflicted_state,
          additional_backwards_reachable_conflicted_events);
    }

    std::vector<std::unordered_set<std::string>> u_sets;
    u_sets.reserve(state_sets.size());
    for (const auto& s : state_sets) {
      u_sets.emplace_back(s.begin(), s.end());
    }

    std::optional<std::unordered_set<std::string>> u_conflicted;
    if (conflicted_state.has_value()) {
      u_conflicted.emplace(conflicted_state->begin(), conflicted_state->end());
    }

    std::optional<std::unordered_set<std::string>> u_additional;
    if (additional_backwards_reachable_conflicted_events.has_value()) {
      u_additional.emplace(
          additional_backwards_reachable_conflicted_events->begin(),
          additional_backwards_reachable_conflicted_events->end());
    }

    const auto fed_diff = main_.federation->get_auth_chain_difference_extended(
        room_id, u_sets, u_conflicted, u_additional);

    pcp::state::StateDifference out;
    out.auth_difference.insert(
        fed_diff.auth_difference.begin(), fed_diff.auth_difference.end());
    if (fed_diff.conflicted_subgraph.has_value()) {
      out.conflicted_subgraph.emplace(
          fed_diff.conflicted_subgraph->begin(),
          fed_diff.conflicted_subgraph->end());
    }
    return out;
  }

  std::unordered_map<std::string, bool> get_partial_state_events(
      const std::vector<std::string>& event_ids) override {
    if (main_.events_worker != nullptr) {
      return main_.events_worker->get_partial_state_events(event_ids);
    }
    return controllers::MainStoreBackend::get_partial_state_events(event_ids);
  }

  bool is_partial_state_room(const std::string& room_id) override {
    if (main_.room != nullptr) {
      return main_.room->is_partial_state_room(room_id);
    }
    return controllers::MainStoreBackend::is_partial_state_room(room_id);
  }

  std::optional<std::string> get_last_event_id_in_room_before_stream_ordering(
      const std::string& room_id,
      const pcp::types::RoomStreamToken& end_token) override {
    if (main_.stream != nullptr) {
      return main_.get_last_event_id_in_room_before_stream_ordering(
          room_id, end_token);
    }
    return controllers::MainStoreBackend::
        get_last_event_id_in_room_before_stream_ordering(room_id, end_token);
  }

  std::set<std::string> get_current_hosts_in_room(
      const std::string& room_id) override {
    if (main_.roommember != nullptr) {
      return main_.roommember->get_current_hosts_in_room(room_id);
    }
    return controllers::MainStoreBackend::get_current_hosts_in_room(room_id);
  }

  std::vector<std::string> get_current_hosts_in_room_ordered(
      const std::string& room_id) override {
    if (main_.roommember != nullptr) {
      return main_.roommember->get_current_hosts_in_room_ordered(room_id);
    }
    return controllers::MainStoreBackend::get_current_hosts_in_room_ordered(
        room_id);
  }

  std::optional<std::set<std::string>> get_partial_state_servers_at_join(
      const std::string& room_id) override {
    if (main_.room != nullptr) {
      return main_.room->get_partial_state_servers_at_join(room_id);
    }
    return controllers::MainStoreBackend::get_partial_state_servers_at_join(
        room_id);
  }

  std::unordered_map<std::string, pcp::storage::ProfileInfo>
  get_users_in_room_with_profiles(const std::string& room_id) override {
    if (main_.roommember != nullptr) {
      const auto ordered =
          main_.roommember->get_users_in_room_with_profiles(room_id);
      return std::unordered_map<std::string, pcp::storage::ProfileInfo>(
          ordered.begin(), ordered.end());
    }
    return controllers::MainStoreBackend::get_users_in_room_with_profiles(
        room_id);
  }

  std::unordered_map<std::string, std::string>
  _get_approximate_current_memberships_in_room(
      const std::string& room_id) override {
    if (main_.roommember != nullptr) {
      const auto approx =
          main_.roommember->get_approximate_current_memberships_in_room(room_id);
      std::unordered_map<std::string, std::string> out;
      out.reserve(approx.size());
      for (const auto& [uid, membership] : approx) {
        if (membership.has_value()) {
          out.emplace(uid, *membership);
        }
      }
      return out;
    }
    return controllers::MainStoreBackend::
        _get_approximate_current_memberships_in_room(room_id);
  }

  std::vector<std::string> get_joined_user_ids_from_state(
      const std::string& room_id,
      const pcp::types::StateMap<std::string>& state_map) override {
    if (main_.roommember != nullptr) {
      const auto users =
          main_.roommember->get_joined_user_ids_from_state(room_id, state_map);
      return std::vector<std::string>(users.begin(), users.end());
    }
    return controllers::MainStoreBackend::get_joined_user_ids_from_state(
        room_id, state_map);
  }

  std::unordered_map<std::string, std::string> get_already_persisted_events(
      const std::vector<pcp::events::EventPtr>& events) override {
    if (main_.events_worker != nullptr) {
      return main_.events_worker->get_already_persisted_events(events);
    }
    return controllers::MainStoreBackend::get_already_persisted_events(events);
  }

  std::set<std::string> have_seen_events(
      const std::string& room_id,
      const std::vector<std::string>& event_ids) override {
    if (main_.events_worker != nullptr) {
      const auto seen =
          main_.events_worker->have_seen_events(room_id, event_ids);
      return std::set<std::string>(seen.begin(), seen.end());
    }
    return controllers::MainStoreBackend::have_seen_events(room_id, event_ids);
  }

  std::set<std::string> get_latest_event_ids_in_room(
      const std::string& room_id) override {
    if (main_.federation != nullptr) {
      const auto extrems =
          main_.federation->get_latest_event_ids_in_room(room_id);
      return std::set<std::string>(extrems.begin(), extrems.end());
    }
    return controllers::MainStoreBackend::get_latest_event_ids_in_room(room_id);
  }

  std::set<std::string> get_state_dag_extremities(
      const std::string& room_id) override {
    if (main_.federation != nullptr) {
      const auto extrems =
          main_.federation->get_state_dag_extremities(room_id);
      return std::set<std::string>(extrems.begin(), extrems.end());
    }
    return controllers::MainStoreBackend::get_state_dag_extremities(room_id);
  }

  pcp::types::RoomStreamToken get_room_max_token() override {
    if (main_.stream != nullptr) {
      return main_.get_room_max_token();
    }
    return controllers::MainStoreBackend::get_room_max_token();
  }

  std::unordered_map<std::string, std::optional<controllers::MembershipInfo>>
  get_membership_from_event_ids(
      const std::vector<std::string>& event_ids) override {
    if (main_.roommember != nullptr) {
      const auto raw =
          main_.roommember->get_membership_from_event_ids(event_ids);
      std::unordered_map<std::string, std::optional<controllers::MembershipInfo>>
          out;
      out.reserve(raw.size());
      for (const auto& [ev_id, entry] : raw) {
        if (entry.has_value()) {
          out.emplace(ev_id,
                      controllers::MembershipInfo{
                          entry->membership, entry->user_id});
        } else {
          out.emplace(ev_id, std::nullopt);
        }
      }
      return out;
    }
    return controllers::MainStoreBackend::get_membership_from_event_ids(
        event_ids);
  }

  bool is_local_host_in_room_ignoring_users(
      const std::string& room_id,
      const std::vector<std::string>& users_to_ignore) override {
    if (main_.roommember != nullptr) {
      return main_.roommember->is_local_host_in_room_ignoring_users(
          room_id, users_to_ignore);
    }
    return controllers::MainStoreBackend::is_local_host_in_room_ignoring_users(
        room_id, users_to_ignore);
  }

  void purge_room(const std::string& room_id) override {
    if (main_.purge != nullptr) {
      main_.purge->purge_room(room_id);
      return;
    }
    controllers::MainStoreBackend::purge_room(room_id);
  }

  std::set<std::int64_t> purge_history(const std::string& room_id,
                                       const std::string& token,
                                       bool delete_local_events) override {
    if (main_.purge != nullptr) {
      return main_.purge->purge_history(room_id, token, delete_local_events);
    }
    return controllers::MainStoreBackend::purge_history(
        room_id, token, delete_local_events);
  }

 private:
  main::DataStore& main_;
};

// ----------------------------------------------------------------------------
// Адаптеры EventContextStorage для моста pcp::state::EventContext ->
// pcp::events::EventContext внутри DataStorePersistEventsBackend
// ----------------------------------------------------------------------------

class EventContextMainAdapter final
    : public pcp::events::EventContextMainStoreInterface {
 public:
  explicit EventContextMainAdapter(main::DataStore& main_store)
      : main_(main_store) {}

  std::shared_ptr<config::ApplicationService> get_app_service_by_id(
      const std::string& app_service_id) override {
    if (main_.appservice == nullptr) {
      return nullptr;
    }
    auto svc = main_.appservice->get_app_service_by_id(app_service_id);
    if (!svc.has_value()) {
      return nullptr;
    }
    return std::make_shared<config::ApplicationService>(std::move(*svc));
  }

 private:
  main::DataStore& main_;
};

class EventContextStateAdapter final
    : public pcp::events::EventContextStateStoreInterface {
 public:
  explicit EventContextStateAdapter(state::StateGroupStore& state_store)
      : state_(state_store) {}

  pcp::types::StateMap<std::string> get_state_ids_for_group(
      std::int64_t state_group,
      const std::optional<pcp::types::StateFilter>& state_filter) override {
    const auto groups = state_._get_state_for_groups(
        std::vector<std::int64_t>{state_group}, state_filter);
    if (const auto it = groups.find(state_group); it != groups.end()) {
      return it->second;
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
    return state_.store_state_group(
        event_id, room_id, prev_group, delta_ids, current_state_ids);
  }

  std::vector<
      std::pair<pcp::events::EventPtr,
                std::shared_ptr<pcp::events::UnpersistedEventContext>>>
  store_state_deltas_for_batched(
      const std::vector<
          std::pair<pcp::events::EventPtr,
                    std::shared_ptr<pcp::events::UnpersistedEventContextBase>>>&
      /*events_and_context*/,
      const std::string& /*room_id*/,
      std::int64_t /*last_known_state_group*/) override {
    throw std::logic_error(
        "store_state_deltas_for_batched is not invoked through persisted EventContext");
  }

 private:
  state::StateGroupStore& state_;
};

// ----------------------------------------------------------------------------
// DataStorePersistEventsBackend — адаптер controllers::PersistEventsStoreBackend
// поверх main::PersistEventsStore
// ----------------------------------------------------------------------------

class DataStorePersistEventsBackend final
    : public controllers::PersistEventsStoreBackend {
 public:
  DataStorePersistEventsBackend(
      std::shared_ptr<DatabasePool> db_pool,
      std::shared_ptr<main::PersistEventsStore> persist_events,
      main::DataStore& main_store,
      state::StateGroupStore& state_store)
      : controllers::PersistEventsStoreBackend(std::move(db_pool)),
        persist_events_(std::move(persist_events)),
        main_adapter_(main_store),
        state_adapter_(state_store) {}

  ~DataStorePersistEventsBackend() override = default;

  controllers::SlidingSyncTableChanges _calculate_sliding_sync_table_changes(
      const std::string& room_id,
      const std::vector<controllers::EventPersistencePair>& events_and_contexts,
      const std::optional<controllers::DeltaState>& delta) override {
    if (!delta.has_value()) {
      return {};
    }
    auto converted_pairs = convert_pairs(events_and_contexts);
    const auto main_delta = to_main_delta_state(*delta);
    auto changes = persist_events_->_calculate_sliding_sync_table_changes(
        room_id, converted_pairs, main_delta);

    const std::uint64_t handle_id =
        next_ss_handle_.fetch_add(1, std::memory_order_relaxed);
    {
      std::lock_guard<std::mutex> lock(ss_mutex_);
      pending_ss_changes_.emplace(handle_id, std::move(changes));
    }

    controllers::SlidingSyncTableChanges out;
    out.payload = pcp::Json{
        {"_handle_id", handle_id},
        {"room_id", room_id},
    };
    return out;
  }

  void update_current_state(
      const std::string& room_id,
      const controllers::DeltaState& delta,
      const controllers::SlidingSyncTableChanges& sliding_sync_table_changes)
      override {
    main::SlidingSyncTableChanges ss_changes;
    ss_changes.room_id = room_id;

    if (sliding_sync_table_changes.payload.is_object() &&
        sliding_sync_table_changes.payload.contains("_handle_id") &&
        sliding_sync_table_changes.payload["_handle_id"].is_number_unsigned()) {
      const auto handle_id =
          sliding_sync_table_changes.payload["_handle_id"].get<std::uint64_t>();
      std::lock_guard<std::mutex> lock(ss_mutex_);
      if (const auto it = pending_ss_changes_.find(handle_id);
          it != pending_ss_changes_.end()) {
        ss_changes = std::move(it->second);
        pending_ss_changes_.erase(it);
      }
    }

    const auto main_delta = to_main_delta_state(delta);
    persist_events_->update_current_state(room_id, main_delta, ss_changes);
  }

  controllers::EventChainCoverLinks calculate_chain_cover_index_for_events(
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& events) override {
    const auto main_links =
        persist_events_->calculate_chain_cover_index_for_events(room_id, events);
    return to_controller_chain_links(main_links);
  }

  std::set<std::string> _get_events_which_are_prevs(
      const std::set<std::string>& event_ids) override {
    std::vector<std::string> ids(event_ids.begin(), event_ids.end());
    const auto prevs = persist_events_->_get_events_which_are_prevs(ids);
    return std::set<std::string>(prevs.begin(), prevs.end());
  }

  std::set<std::string> _get_prevs_before_rejected(
      const std::vector<std::string>& event_ids,
      bool include_soft_failed = true) override {
    const auto prevs = persist_events_->_get_prevs_before_rejected(
        event_ids, include_soft_failed);
    return std::set<std::string>(prevs.begin(), prevs.end());
  }

  void _persist_events_and_state_updates(
      const std::string& room_id,
      const std::vector<controllers::EventPersistencePair>& events_and_contexts,
      const std::optional<controllers::DeltaState>& state_delta_for_room,
      const std::optional<std::set<std::string>>& new_forward_extremities,
      bool use_negative_stream_ordering,
      bool inhibit_local_membership_updates,
      const controllers::EventChainCoverLinks& new_event_links,
      const std::optional<std::set<std::string>>&
          new_state_dag_forward_extremities,
      const std::set<std::string>& newly_joined_servers) override {
    auto converted_pairs = convert_pairs(events_and_contexts);

    std::optional<main::DeltaState> main_delta;
    if (state_delta_for_room.has_value()) {
      main_delta = to_main_delta_state(*state_delta_for_room);
    }

    std::optional<std::unordered_set<std::string>> fwd_extrems;
    if (new_forward_extremities.has_value()) {
      fwd_extrems.emplace(
          new_forward_extremities->begin(), new_forward_extremities->end());
    }

    std::optional<std::unordered_set<std::string>> state_dag_extrems;
    if (new_state_dag_forward_extremities.has_value()) {
      state_dag_extrems.emplace(
          new_state_dag_forward_extremities->begin(),
          new_state_dag_forward_extremities->end());
    }

    const auto main_links = to_main_chain_links(new_event_links);
    std::unordered_set<std::string> joined_servers(
        newly_joined_servers.begin(), newly_joined_servers.end());

    persist_events_->_persist_events_and_state_updates(
        room_id,
        converted_pairs,
        main_delta.has_value() ? &(*main_delta) : nullptr,
        fwd_extrems,
        main_links,
        use_negative_stream_ordering,
        inhibit_local_membership_updates,
        state_dag_extrems,
        joined_servers);
  }

 private:
  [[nodiscard]] std::vector<pcp::events::EventPersistencePair> convert_pairs(
      const std::vector<controllers::EventPersistencePair>& pairs) {
    pcp::events::EventContextStorage ctx_storage{
        &main_adapter_, &state_adapter_};

    std::vector<pcp::events::EventPersistencePair> out;
    out.reserve(pairs.size());
    for (const auto& [event, ctx] : pairs) {
      // Не вызываем ctx.state_group() для отклонённых событий — метод бросает исключение.
      const std::optional<std::int64_t> sg =
          ctx.rejected.has_value() ? std::nullopt : ctx.state_group();

      std::shared_ptr<config::ApplicationService> app_svc;
      if (ctx.app_service_id.has_value()) {
        app_svc = main_adapter_.get_app_service_by_id(*ctx.app_service_id);
      }

      auto ev_ctx = std::make_shared<pcp::events::EventContext>(
          ctx_storage,
          ctx.state_group_deltas,
          ctx.rejected,
          sg,
          ctx.state_group_before_event,
          ctx.state_delta_due_to_event(),
          std::move(app_svc),
          ctx.partial_state);
      out.emplace_back(event, std::move(ev_ctx));
    }
    return out;
  }

  std::shared_ptr<main::PersistEventsStore> persist_events_;
  EventContextMainAdapter main_adapter_;
  EventContextStateAdapter state_adapter_;

  std::atomic<std::uint64_t> next_ss_handle_{1};
  std::mutex ss_mutex_;
  std::unordered_map<std::uint64_t, main::SlidingSyncTableChanges>
      pending_ss_changes_;
};

}  // namespace

// ============================================================================
// Глобальная метрика synapse_background_update_status
// ============================================================================

pcp::metrics::LaterGauge& background_update_status_gauge() {
  static pcp::metrics::LaterGauge gauge(
      "synapse_background_update_status",
      "Background update status",
      {"database_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

// ============================================================================
// DataStores — фабрика create(), управление жизненным циклом и деструктор
// ============================================================================

DataStores::~DataStores() {
  shutdown();
}

void DataStores::start_background_updates() {
  for (const auto& [db_name, updater] : database_updaters) {
    (void)db_name;
    if (updater != nullptr && updater->is_enabled()) {
      updater->start_doing_background_updates();
    }
  }
}

void DataStores::shutdown() {
  if (shutdown_called_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }

  // 1. Деактивируем метрику LaterGauge до разрушения планировщиков и пулов.
  if (alive_flag_ != nullptr) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (!homeserver_instance_id_.empty()) {
    background_update_status_gauge().unregister_hooks_for_homeserver_instance_id(
        homeserver_instance_id_);
  }

  // 2. Останавливаем фоновые обновления баз данных.
  for (const auto& [db_name, updater] : database_updaters) {
    (void)db_name;
    if (updater != nullptr) {
      updater->shutdown();
    }
  }

  // 3. Останавливаем и уничтожаем контроллеры (очереди сохранения и цикл удаления state groups).
  controllers.reset();
  state_resolution_handler.reset();

  // 4. Останавливаем фоновые задачи DataStore (censor, client_ips, locks, metrics),
  //    пока пулы соединений ещё открыты.
  if (main != nullptr) {
    main->shutdown();
  }

  // 5. Уничтожаем все хранилища и планировщики до закрытия физических пулов БД.
  persist_events.reset();
  main.reset();
  state.reset();
  state_deletion.reset();
  main_updates.reset();
  state_updates.reset();
  database_updaters.clear();
  databases.clear();

  // 6. Закрываем и освобождаем пулы соединений в последнюю очередь.
  for (auto& extra : extra_dbs) {
    if (extra != nullptr) {
      extra->close();
    }
  }
  extra_dbs.clear();

  if (state_db != nullptr) {
    state_db->close();
    state_db.reset();
  }
  if (main_db != nullptr) {
    main_db->close();
    main_db.reset();
  }
}

std::unique_ptr<DataStores> DataStores::create(
    const config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    const PrepareDatabaseOptions& prepare_options,
    std::string homeserver_instance_id,
    util::NotifyReplicationCallback notify_replication) {
  auto log = databases_logger();
  auto result = std::make_unique<DataStores>();

  result->homeserver_instance_id_ = homeserver_instance_id.empty()
                                        ? generate_default_instance_id()
                                        : std::move(homeserver_instance_id);
  result->cache_invalidation_stream =
      std::make_shared<CacheInvalidationStream>();

  const std::string server_name = config.server.server_name.empty()
                                      ? std::string("localhost")
                                      : config.server.server_name;

  for (const auto& database_config : config.database.databases) {
    const std::string& db_name = database_config.name;
    std::shared_ptr<DatabaseEngine> engine = create_engine(database_config);

    const bool has_main =
        std::ranges::find(database_config.databases, std::string("main")) !=
        database_config.databases.end();
    const bool has_state =
        std::ranges::find(database_config.databases, std::string("state")) !=
        database_config.databases.end();

    std::unique_ptr<DatabasePool> pool;
    StartupConnGuard startup_guard;
    LoggingDatabaseConnection* init_conn = nullptr;

    if (is_sqlite_in_memory(database_config)) {
      // Для SQLite :memory: готовим схему на единственном нативном соединении,
      // фиксируем транзакцию и передаём это соединение в DatabasePool через
      // adopt_connection(), чтобы все хранилища видели подготовленную БД.
      auto native_conn = engine->open_connection(/*init_connection=*/true);
      LoggingDatabaseConnection startup_conn(
          *native_conn, *engine, "startup", server_name);

      log->info("[database config '" + db_name + "']: Checking database server");
      engine->check_database(startup_conn);

      log->info("[database config '" + db_name + "']: Preparing for databases " +
                format_databases_list(database_config.databases));
      prepare_database(startup_conn,
                       *engine,
                       &config,
                       database_config.databases,
                       prepare_options);
      startup_conn.commit();

      pool = std::make_unique<DatabasePool>(
          config, clock, database_config, engine);
      pool->adopt_connection(std::move(native_conn));
      // Хранилища используют единое усыновлённое соединение через пул.
      init_conn = nullptr;
    } else {
      startup_guard.conn =
          make_conn(database_config, *engine, "startup", server_name);
      LoggingDatabaseConnection& db_conn = *startup_guard.conn;

      log->info("[database config '" + db_name + "']: Checking database server");
      engine->check_database(db_conn);

      log->info("[database config '" + db_name + "']: Preparing for databases " +
                format_databases_list(database_config.databases));
      prepare_database(
          db_conn, *engine, &config, database_config.databases, prepare_options);
      // Фиксируем миграцию до создания пула, чтобы пул видел актуальную схему
      // без конфликтов блокировок на файловом SQLite.
      db_conn.commit();

      pool = std::make_unique<DatabasePool>(
          config, clock, database_config, engine);
      init_conn = &db_conn;
    }

    // Проверяем дублирование конфигураций 'main' и 'state' до передачи владения
    // пулом в DataStores, чтобы при исключении не затереть уже открытый пул.
    if (has_main) {
      log->info("[database config '" + db_name + "']: Starting 'main' database");
      if (result->main != nullptr) {
        throw std::runtime_error("'main' data store already configured");
      }
    }
    if (has_state && result->state != nullptr) {
      log->info("[database config '" + db_name + "']: Starting 'state' database");
      throw std::runtime_error("'state' data store already configured");
    }

    // Передаём владение пулом в DataStores ДО создания BackgroundUpdater и хранилищ:
    // это гарантирует строгую безопасность при исключениях (pool всегда переживает
    // все хранящие на него pool_view объекты во время раскрутки стека).
    DatabasePool* pool_raw = pool.get();
    if (has_main) {
      result->main_db = std::move(pool);
    } else if (has_state) {
      result->state_db = std::move(pool);
    } else {
      result->extra_dbs.push_back(std::move(pool));
    }
    result->databases.push_back(pool_raw);

    std::shared_ptr<DatabasePool> pool_view(pool_raw, [](DatabasePool*) {});

    auto db_updater = std::make_shared<BackgroundUpdater>(
        pool_raw, &clock, server_name, config.background_updates);
    if (!config.worker.run_background_tasks) {
      db_updater->set_enabled(false);
    }
    result->database_updaters.emplace_back(db_name, db_updater);

    if (has_main) {
      result->main_updates = db_updater;
      result->main = std::make_unique<main::DataStore>(
          pool_view,
          init_conn,
          clock,
          config,
          db_updater,
          result->cache_invalidation_stream,
          notify_replication,
          result->homeserver_instance_id_);

      // Если текущий процесс входит в writers.events, DataStore уже создал
      // PersistEventsStore с подключёнными хуками — переиспользуем его.
      result->persist_events = result->main->events;
    }

    if (has_state) {
      log->info("[database config '" + db_name + "']: Starting 'state' database");

      result->state_updates = db_updater;
      result->state_deletion = std::make_shared<state::StateGroupDeletionStore>(
          pool_view,
          init_conn,
          clock,
          config,
          result->cache_invalidation_stream);
      result->state = std::make_unique<state::StateGroupStore>(
          pool_view,
          init_conn,
          clock,
          config,
          result->state_deletion,
          db_updater.get(),
          result->cache_invalidation_stream);
    }

    if (init_conn != nullptr) {
      init_conn->commit();
      init_conn->close();
    }

    log->info("[database config '" + db_name + "']: prepared");
  }

  // Регистрируем метрику статуса фоновых обновлений для каждой физической БД
  // (synapse/storage/databases/__init__.py:155-161).
  {
    auto alive = result->alive_flag_;
    auto updaters_snapshot = result->database_updaters;
    background_update_status_gauge().register_hook(
        result->homeserver_instance_id_,
        [alive = std::move(alive),
         updaters = std::move(updaters_snapshot),
         server_name]() -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues values;
          if (!alive->load(std::memory_order_acquire)) {
            return values;
          }
          for (const auto& [db_name, updater] : updaters) {
            if (updater != nullptr) {
              values.emplace(
                  pcp::metrics::LabelValues{db_name, server_name},
                  static_cast<double>(static_cast<int>(updater->get_status())));
            }
          }
          return values;
        });
  }

  // Проверяем, что все обязательные хранилища настроены (databases/__init__.py:164-168).
  if (result->main == nullptr) {
    throw std::runtime_error("No 'main' database configured");
  }
  if (result->state == nullptr || result->state_deletion == nullptr) {
    throw std::runtime_error("No 'state' database configured");
  }

  // --- Сборка высокоуровневых контроллеров хранилища (StorageControllers) ---

  auto main_backend = std::make_shared<DataStoreMainBackend>(*result->main);

  std::shared_ptr<controllers::PersistEventsStoreBackend> persist_backend;
  if (result->persist_events != nullptr) {
    std::shared_ptr<DatabasePool> main_pool_view(
        result->main_db.get(), [](DatabasePool*) {});
    persist_backend = std::make_shared<DataStorePersistEventsBackend>(
        std::move(main_pool_view),
        result->persist_events,
        *result->main,
        *result->state);
  }

  result->state_resolution_handler =
      std::make_shared<pcp::state::StateResolutionHandler>(server_name, clock);

  controllers::ControllerRuntime runtime;
  runtime.config = &config;
  runtime.clock = &clock;
  runtime.server_name = server_name;
  runtime.instance_name = config.worker.instance_name;
  runtime.is_mine_id = [server_name](std::string_view entity_id) -> bool {
    const auto colon = entity_id.find(':');
    if (colon == std::string_view::npos || colon + 1 >= entity_id.size()) {
      return false;
    }
    return entity_id.substr(colon + 1) == server_name;
  };
  runtime.state_resolution_handler = result->state_resolution_handler;
  runtime.worker_locks = std::make_shared<pcp::util::ReadWriteLock>();

  controllers::Databases ctrl_dbs;
  ctrl_dbs.main = std::move(main_backend);
  ctrl_dbs.state = std::shared_ptr<state::StateGroupStore>(
      result->state.get(), [](state::StateGroupStore*) {});
  ctrl_dbs.state_deletion = result->state_deletion;
  ctrl_dbs.persist_events = std::move(persist_backend);
  ctrl_dbs.state_background_updater = result->state_updates.get();

  result->controllers = std::make_unique<controllers::StorageControllers>(
      std::move(runtime), std::move(ctrl_dbs));

  return result;
}

}  // namespace pcp::storage
