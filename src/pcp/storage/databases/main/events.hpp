#pragma once

// Транзакционное сохранение событий Matrix Synapse и обновление всех
// производных таблиц (events, event_json, event_edges, event_auth,
// event_auth_chains, event_auth_chain_links, event_forward_extremities,
// event_backward_extremities, current_state_events, current_state_delta_stream,
// event_to_state_groups, redactions, room_ban_redactions, event_txn_id_device_id,
// room_memberships, local_current_membership, event_relations, threads,
// event_push_actions, event_push_actions_staging, sliding_sync_joined_rooms,
// sliding_sync_membership_snapshots, event_labels, event_expiry, room_retention,
// timeline_gaps, msc4242_state_dag_edges, msc4242_state_dag_forward_extremities).
// Перевод synapse/storage/databases/main/events.py (4361 строка) Matrix Synapse v1.167.1.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/storage/util/sequence.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/clock.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Метрики Prometheus и константы сохранения событий
// ============================================================================

[[nodiscard]] pcp::metrics::Counter& persist_event_counter();
[[nodiscard]] pcp::metrics::Counter& event_counter();
[[nodiscard]] pcp::metrics::Gauge& event_persisted_position_gauge();

// Типы событий, учитываемые в метрике synapse_storage_events_persisted_events_sep.
inline constexpr std::array<std::string_view, 7> TRACKED_EVENT_TYPES = {
    pcp::api::EventTypes::Message,
    pcp::api::EventTypes::Encrypted,
    pcp::api::EventTypes::Member,
    pcp::api::EventTypes::ThirdPartyInvite,
    pcp::api::EventTypes::Redaction,
    pcp::api::EventTypes::Create,
    pcp::api::EventTypes::Tombstone,
};

// Пары (event_type, state_key), влияющие на таблицы sliding_sync_joined_rooms
// и sliding_sync_membership_snapshots.
inline constexpr std::array<std::pair<std::string_view, std::string_view>, 4>
    SLIDING_SYNC_RELEVANT_STATE_SET = {{
        {pcp::api::EventTypes::Create, ""},
        {pcp::api::EventTypes::RoomEncryption, ""},
        {pcp::api::EventTypes::Name, ""},
        {pcp::api::EventTypes::Tombstone, ""},
    }};

// Типы событий, сдвигающие bump_stamp в Sliding Sync
// (synapse/types/handlers/__init__.py: SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES).
inline constexpr std::array<std::string_view, 7>
    SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES = {
        pcp::api::EventTypes::Create,
        pcp::api::EventTypes::Message,
        pcp::api::EventTypes::Encrypted,
        pcp::api::EventTypes::Sticker,
        pcp::api::EventTypes::CallInvite,
        pcp::api::EventTypes::PollStart,
        pcp::api::EventTypes::LiveLocationShareStart,
};

[[nodiscard]] bool is_tracked_event_type(std::string_view event_type) noexcept;
[[nodiscard]] bool is_sliding_sync_relevant_state_key(
    const pcp::types::StateKey& key) noexcept;
[[nodiscard]] bool is_sliding_sync_default_bump_event_type(
    std::string_view event_type) noexcept;

// Извлекает текстовую тему комнаты из content события m.room.topic
// (перевод synapse/util/events.py:get_plain_text_topic_from_event_content).
[[nodiscard]] std::optional<std::string>
get_plain_text_topic_from_event_content(const pcp::Json& content);

// ============================================================================
// Структуры данных сохранения событий, Sliding Sync и Auth Chain Cover Index
// ============================================================================

// Дельта изменений текущего состояния комнаты для current_state_events.
struct DeltaState {
  std::vector<pcp::types::StateKey> to_delete;
  pcp::types::StateMap<std::string> to_insert;
  bool no_longer_in_room = false;

  [[nodiscard]] bool is_noop() const noexcept {
    return to_delete.empty() && to_insert.empty() && !no_longer_in_room;
  }

  [[nodiscard]] bool operator==(const DeltaState&) const = default;
};

// Значения столбцов состояния для таблиц sliding_sync_joined_rooms и
// sliding_sync_membership_snapshots (точный аналог TypedDict(total=False)).
struct SlidingSyncStateInsertValues {
  pcp::util::AllowMissing<std::optional<std::string>> room_type;
  pcp::util::AllowMissing<std::optional<bool>> is_encrypted;
  pcp::util::AllowMissing<std::optional<std::string>> room_name;
  pcp::util::AllowMissing<std::optional<std::string>> tombstone_successor_room_id;

  [[nodiscard]] bool empty() const noexcept {
    return room_type.is_absent() && is_encrypted.is_absent() &&
           room_name.is_absent() && tombstone_successor_room_id.is_absent();
  }

  // Возвращает только присутствующие столбцы с их типизированными SqlValue
  // (имена столбцов строго из фиксированного белого списка).
  [[nodiscard]] std::vector<std::pair<std::string_view, SqlValue>>
  to_column_values() const;

  [[nodiscard]] bool operator==(const SlidingSyncStateInsertValues&) const =
      default;
};

// Расширение SlidingSyncStateInsertValues полем has_known_state для снимков членств.
struct SlidingSyncMembershipSnapshotSharedInsertValues
    : SlidingSyncStateInsertValues {
  pcp::util::AllowMissing<std::optional<bool>> has_known_state;

  void merge_state_values(const SlidingSyncStateInsertValues& state_vals);

  [[nodiscard]] bool empty() const noexcept {
    return SlidingSyncStateInsertValues::empty() && has_known_state.is_absent();
  }

  [[nodiscard]] std::vector<std::pair<std::string_view, SqlValue>>
  to_column_values() const;

  [[nodiscard]] bool operator==(
      const SlidingSyncMembershipSnapshotSharedInsertValues&) const = default;
};

// Сведения об одном обновлении членства для sliding_sync_membership_snapshots.
struct SlidingSyncMembershipInfo {
  std::string user_id;
  std::string sender;
  std::string membership_event_id;
  std::string membership;

  [[nodiscard]] bool operator==(const SlidingSyncMembershipInfo&) const = default;
};

// Расширение SlidingSyncMembershipInfo позицией события членства в потоке.
struct SlidingSyncMembershipInfoWithEventPos : SlidingSyncMembershipInfo {
  std::int64_t membership_event_stream_ordering = 0;
  std::string membership_event_instance_name = "master";

  [[nodiscard]] bool operator==(
      const SlidingSyncMembershipInfoWithEventPos&) const = default;
};

// Вычисленный набор изменений таблиц Sliding Sync для одной транзакции сохранения.
struct SlidingSyncTableChanges {
  std::string room_id;
  std::optional<std::int64_t> joined_room_bump_stamp_to_fully_insert;
  SlidingSyncStateInsertValues joined_room_updates;
  SlidingSyncMembershipSnapshotSharedInsertValues
      membership_snapshot_shared_insert_values;
  std::vector<SlidingSyncMembershipInfo> to_insert_membership_snapshots;
  std::vector<std::string> to_delete_membership_snapshots;
};

// Новые ссылки в индексе покрытия auth-цепочек (event_auth_chains / event_auth_chain_links).
struct NewEventChainLinks {
  std::int64_t chain_id = 0;
  std::int64_t sequence_number = 0;
  std::vector<std::pair<std::int64_t, std::int64_t>> links;

  NewEventChainLinks() = default;
  NewEventChainLinks(std::int64_t chain_id_in,
                     std::int64_t sequence_number_in,
                     std::vector<std::pair<std::int64_t, std::int64_t>> links_in = {})
      : chain_id(chain_id_in),
        sequence_number(sequence_number_in),
        links(std::move(links_in)) {}

  [[nodiscard]] bool operator==(const NewEventChainLinks&) const = default;
};

// Внутренняя структура сведений о редакции (для _apply_existing_redaction_txn).
struct RedactionInfo {
  std::string event_id;
  std::string redacts_event_id;
  std::string event_sender;
  bool event_needs_v3_recheck = false;
};

// Запись полнотекстового поиска (перевод SearchEntry из search.py).
struct SearchEntry {
  std::string key;
  std::string value;
  std::string event_id;
  std::string room_id;
  std::optional<std::int64_t> stream_ordering;
  std::int64_t origin_server_ts = 0;
};

// Структура отслеживания ссылок между auth-цепочками без избыточных рёбер
// (перевод _LinkMap из events.py).
class LinkMap {
 public:
  using ChainPos = std::pair<std::int64_t, std::int64_t>;
  using LinkQuad = std::tuple<std::int64_t, std::int64_t, std::int64_t, std::int64_t>;

  // Добавляет направленную ссылку src -> target, отбрасывая пересекающие/избыточные ссылки.
  bool add_link(ChainPos src_tuple, ChainPos target_tuple, bool is_new = true);

  // Возвращает все вновь добавленные (is_new=true) актуальные ссылки.
  [[nodiscard]] std::vector<LinkQuad> get_additions() const;

  // Проверяет достижимость target_tuple из src_tuple в графе цепей.
  [[nodiscard]] bool exists_path_from(ChainPos src_tuple,
                                      ChainPos target_tuple) const;

  std::unordered_map<
      std::int64_t,
      std::unordered_map<std::int64_t, std::unordered_map<std::int64_t, std::int64_t>>>
      maps;
  std::set<LinkQuad> additions;
};

// Рекурсивная загрузка ссылок auth-цепочек из event_auth_chain_links
// (перевод EventFederationStore._get_chain_links).
[[nodiscard]] std::vector<
    std::unordered_map<std::int64_t,
                       std::vector<std::tuple<std::int64_t, std::int64_t, std::int64_t>>>>
fetch_chain_links_txn(LoggingTransaction& txn,
                      std::unordered_set<std::int64_t> chains_to_fetch);

// Опциональные хуки взаимодействия PersistEventsStore со смежными хранилищами DataStore.
// Для каждого метода предусмотрена полноценная SQL-реализация по умолчанию.
struct PersistEventsHooks {
  // Кэш последних экстремумов комнаты (get_latest_event_ids_in_room.prefill).
  std::function<void(const std::string& room_id,
                     const std::unordered_set<std::string>& extremities)>
      prefill_latest_event_ids_in_room;

  // Кэш event_to_state_groups (_get_state_group_for_event.prefill).
  std::function<void(const std::string& event_id,
                     std::optional<std::int64_t> state_group)>
      prefill_state_group_for_event;

  // Полнотекстовая индексация (store_search_entries_txn).
  std::function<void(LoggingTransaction& txn,
                     const std::vector<SearchEntry>& entries)>
      store_search_entries_txn;

  // Sticky events (MSC4354).
  std::function<std::unordered_set<std::string>(
      const std::string& room_id,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
      const DeltaState& state_delta_for_room)>
      compute_sticky_events_to_un_soft_fail;
  std::function<void(LoggingTransaction& txn,
                     const std::vector<pcp::events::EventPtr>& events)>
      insert_sticky_events_txn;
  std::function<void(LoggingTransaction& txn,
                     const std::unordered_set<std::string>& event_ids)>
      delete_sticky_events_txn;
  std::function<void(LoggingTransaction& txn,
                     const std::unordered_set<std::string>& event_ids)>
      un_soft_fail_sticky_events_txn;
  std::function<void(LoggingTransaction& txn,
                     const std::string& room_id,
                     const std::unordered_set<std::string>& destinations)>
      mark_backlogged_sticky_events_for_newly_joined_servers_txn;

  // Отписка от списков устройств потенциально покинувших все общие комнаты пользователей.
  std::function<void(LoggingTransaction& txn,
                     const std::unordered_set<std::string>& remote_users)>
      handle_potentially_left_users_txn;

  // Поток обновлений профилей (MSC4262 / include_profile_updates_in_sync).
  std::function<void(LoggingTransaction& txn,
                     const std::string& room_id,
                     const std::unordered_set<std::string>& joined_users)>
      record_profile_updates_for_user_joined_room_txn;
  std::function<void(LoggingTransaction& txn,
                     const std::unordered_set<std::string>& users,
                     pcp::api::ProfileUpdateAction action,
                     const std::vector<std::string>& field_names,
                     const std::unordered_set<std::string>& target_users)>
      record_profile_updates_txn;
  std::function<std::unordered_map<std::string, std::string>(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::unordered_set<std::string>& other_user_ids)>
      do_users_share_a_room_txn;

  // Частично отфильтрованное текущее состояние комнаты.
  std::function<pcp::types::StateMap<std::string>(
      const std::string& room_id, const pcp::types::StateFilter& state_filter)>
      get_partial_filtered_current_state_ids;

  // Позиция последнего события в комнате (для вычисления bump_stamp Sliding Sync).
  std::function<std::optional<std::pair<std::string, pcp::types::PersistedEventPosition>>(
      const std::string& room_id,
      const std::optional<std::vector<std::string>>& event_types)>
      get_last_event_pos_in_room;

  // Список пользователей в комнате внутри транзакции.
  std::function<std::vector<std::string>(LoggingTransaction& txn,
                                         const std::string& room_id)>
      get_users_in_room_txn;

  // Минимальная глубина комнаты (room_depth).
  std::function<std::optional<std::int64_t>(LoggingTransaction& txn,
                                            const std::string& room_id)>
      get_min_depth_interaction;
};

// ============================================================================
// PersistEventsStore — хранилище транзакционной записи событий
// (перевод synapse/storage/databases/main/events.py:PersistEventsStore)
// ============================================================================

class PersistEventsStore {
 public:
  PersistEventsStore(std::shared_ptr<DatabasePool> db,
                     EventsWorkerStore& main_data_store,
                     pcp::util::Clock& clock,
                     const config::HomeServerConfig& config,
                     PersistEventsHooks hooks = {});

  ~PersistEventsStore() = default;

  PersistEventsStore(const PersistEventsStore&) = delete;
  PersistEventsStore& operator=(const PersistEventsStore&) = delete;

  // --- Основные точки входа сохранения событий ---

  void _persist_events_and_state_updates(
      const std::string& room_id,
      std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
      const DeltaState* state_delta_for_room,
      const std::optional<std::unordered_set<std::string>>&
          new_forward_extremities,
      const std::unordered_map<std::string, NewEventChainLinks>& new_event_links,
      bool use_negative_stream_ordering = false,
      bool inhibit_local_membership_updates = false,
      const std::optional<std::unordered_set<std::string>>&
          new_state_dag_forward_extremities = std::nullopt,
      const std::unordered_set<std::string>& newly_joined_servers = {});

  // Публичные псевдонимы для оркестратора сохранения событий.
  void persist_events_and_state_updates(
      const std::string& room_id,
      std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
      const DeltaState* state_delta_for_room,
      const std::optional<std::unordered_set<std::string>>&
          new_forward_extremities,
      const std::unordered_map<std::string, NewEventChainLinks>& new_event_links,
      bool use_negative_stream_ordering = false,
      bool inhibit_local_membership_updates = false,
      const std::optional<std::unordered_set<std::string>>&
          new_state_dag_forward_extremities = std::nullopt,
      const std::unordered_set<std::string>& newly_joined_servers = {}) {
    _persist_events_and_state_updates(room_id,
                                      events_and_contexts,
                                      state_delta_for_room,
                                      new_forward_extremities,
                                      new_event_links,
                                      use_negative_stream_ordering,
                                      inhibit_local_membership_updates,
                                      new_state_dag_forward_extremities,
                                      newly_joined_servers);
  }

  void _handle_event_persistence(
      const std::string& room_id,
      std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
      const DeltaState* state_delta_for_room,
      const std::optional<std::unordered_set<std::string>>&
          new_forward_extremities,
      const std::unordered_map<std::string, NewEventChainLinks>& new_event_links,
      bool use_negative_stream_ordering = false,
      bool inhibit_local_membership_updates = false,
      const std::optional<std::unordered_set<std::string>>&
          new_state_dag_forward_extremities = std::nullopt,
      const std::unordered_set<std::string>& newly_joined_servers = {}) {
    _persist_events_and_state_updates(room_id,
                                      events_and_contexts,
                                      state_delta_for_room,
                                      new_forward_extremities,
                                      new_event_links,
                                      use_negative_stream_ordering,
                                      inhibit_local_membership_updates,
                                      new_state_dag_forward_extremities,
                                      newly_joined_servers);
  }

  // Проверяет права отправителя события m.room.member на редакцию (MSC4293).
  [[nodiscard]] bool _can_sender_redact(const pcp::events::EventBase& event);

  // Вычисляет изменения таблиц Sliding Sync по дельте состояния комнаты.
  [[nodiscard]] SlidingSyncTableChanges _calculate_sliding_sync_table_changes(
      const std::string& room_id,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
      const DeltaState& delta_state);

  // Вычисление и сохранение индекса покрытия auth-цепочек (Chain Cover Index).
  [[nodiscard]] std::unordered_map<std::string, NewEventChainLinks>
  calculate_chain_cover_index_for_events(
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& events);

  [[nodiscard]] std::unordered_map<std::string, NewEventChainLinks>
  calculate_chain_cover_index_for_events_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<pcp::events::EventPtr>& state_events);

  static void _add_chain_cover_index(
      LoggingTransaction& txn,
      DatabasePool& db_pool,
      pcp::storage::util::SequenceGenerator& event_chain_id_gen,
      const std::unordered_map<std::string, std::string>& event_to_room_id,
      std::unordered_map<std::string, pcp::types::StateKey> event_to_types,
      std::unordered_map<std::string, std::vector<std::string>>
          event_to_auth_chain);

  [[nodiscard]] static std::unordered_map<std::string, NewEventChainLinks>
  _calculate_chain_cover_index(
      LoggingTransaction& txn,
      DatabasePool& db_pool,
      pcp::storage::util::SequenceGenerator& event_chain_id_gen,
      const std::unordered_map<std::string, std::string>& event_to_room_id,
      std::unordered_map<std::string, pcp::types::StateKey> event_to_types,
      std::unordered_map<std::string, std::vector<std::string>>
          event_to_auth_chain);

  static void _persist_chain_cover_index(
      LoggingTransaction& txn,
      DatabasePool& db_pool,
      const std::unordered_map<std::string, NewEventChainLinks>&
          new_event_links);

  [[nodiscard]] static std::unordered_map<std::string,
                                          std::pair<std::int64_t, std::int64_t>>
  _allocate_chain_ids(
      LoggingTransaction& txn,
      DatabasePool& db_pool,
      pcp::storage::util::SequenceGenerator& event_chain_id_gen,
      const std::unordered_map<std::string, std::string>& event_to_room_id,
      const std::unordered_map<std::string, pcp::types::StateKey>& event_to_types,
      const std::unordered_map<std::string, std::vector<std::string>>&
          event_to_auth_chain,
      const std::unordered_set<std::string>& events_to_calc_chain_id_for,
      const std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>&
          chain_map);

  // Помощники расчёта forward extremities.
  [[nodiscard]] std::vector<std::string> _get_events_which_are_prevs(
      const std::vector<std::string>& event_ids);

  [[nodiscard]] std::unordered_set<std::string> _get_prevs_before_rejected(
      const std::vector<std::string>& event_ids,
      bool include_soft_failed = true);

  // --- Транзакционные методы записи событий ---

  void _persist_events_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      std::vector<pcp::events::EventPersistencePair> events_and_contexts,
      bool inhibit_local_membership_updates,
      const DeltaState* state_delta_for_room,
      const std::optional<std::unordered_set<std::string>>&
          new_forward_extremities,
      const std::unordered_map<std::string, NewEventChainLinks>& new_event_links,
      const SlidingSyncTableChanges* sliding_sync_table_changes,
      const std::optional<std::unordered_set<std::string>>&
          new_state_dag_forward_extremities = std::nullopt,
      const std::unordered_set<std::string>& sticky_events_to_un_soft_fail = {},
      const std::unordered_set<std::string>& newly_joined_servers = {});

  void _persist_event_auth_chain_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPtr>& events,
      const std::unordered_map<std::string, NewEventChainLinks>&
          new_event_links);

  void _persist_transaction_ids_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  void update_current_state(
      const std::string& room_id,
      const DeltaState& state_delta,
      const SlidingSyncTableChanges& sliding_sync_table_changes);

  void _update_current_state_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const DeltaState& delta_state,
      std::int64_t stream_id,
      const SlidingSyncTableChanges& sliding_sync_table_changes);

  void _record_profile_updates_for_user_left_room_txn(
      LoggingTransaction& txn,
      const pcp::types::UserID& user_id,
      const std::string& room_id);

  [[nodiscard]] static pcp::types::MutableStateMap<std::string>
  _get_relevant_sliding_sync_current_state_event_ids_txn(
      LoggingTransaction& txn, const std::string& room_id);

  [[nodiscard]] static SlidingSyncStateInsertValues
  _get_sliding_sync_insert_values_from_state_map(
      const pcp::types::StateMap<pcp::events::EventPtr>& state_map);

  [[nodiscard]] static SlidingSyncMembershipSnapshotSharedInsertValues
  _get_sliding_sync_insert_values_from_stripped_state(
      const std::optional<std::vector<pcp::Json>>& unsigned_stripped_state_events);

  void _update_sliding_sync_tables_with_new_persisted_events_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  void _upsert_room_version_txn(LoggingTransaction& txn,
                                const std::string& room_id);

  void _update_forward_extremities_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::unordered_set<std::string>& new_forward_extremities,
      std::int64_t max_stream_order);

  // Псевдоним для _update_forward_extremities_txn.
  void _update_extremities_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::unordered_set<std::string>& new_forward_extremities,
      std::int64_t max_stream_order) {
    _update_forward_extremities_txn(
        txn, room_id, new_forward_extremities, max_stream_order);
  }

  void _set_state_dag_extremities_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::unordered_set<std::string>& new_extrems);

  [[nodiscard]] static std::vector<pcp::events::EventPersistencePair>
  _filter_events_and_contexts_for_duplicates(
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  void _update_room_depths_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  [[nodiscard]] std::vector<pcp::events::EventPersistencePair>
  _update_outliers_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  [[nodiscard]] std::vector<pcp::events::EventPersistencePair>
  _apply_existing_redaction_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  [[nodiscard]] std::unordered_set<std::string>
  _compute_newly_redacted_event_ids_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  void _store_event_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  [[nodiscard]] std::vector<pcp::events::EventPersistencePair>
  _store_rejected_events_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  void _update_metadata_tables_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
      const std::vector<pcp::events::EventPersistencePair>&
          all_events_and_contexts,
      bool inhibit_local_membership_updates = false);

  void _add_to_cache(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  void _store_state_dag_edges(LoggingTransaction& txn,
                              const pcp::events::EventBase& event);

  void _store_redaction(LoggingTransaction& txn,
                        const pcp::events::EventBase& event);

  // Пакетный псевдоним _store_redactions_txn для набора событий редакции.
  void _store_redactions_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPtr>& redaction_events);

  void insert_labels_for_event_txn(LoggingTransaction& txn,
                                   const std::string& event_id,
                                   const std::vector<std::string>& labels,
                                   const std::string& room_id,
                                   std::int64_t topological_ordering);

  void _insert_event_expiry_txn(LoggingTransaction& txn,
                                const std::string& event_id,
                                std::int64_t expiry_ts);

  void _store_room_members_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPtr>& events,
      bool inhibit_local_membership_updates = false);

  void _handle_event_relations(LoggingTransaction& txn,
                               const pcp::events::EventBase& event);

  // Псевдоним для _handle_event_relations.
  void _store_relations_txn(LoggingTransaction& txn,
                            const pcp::events::EventBase& event) {
    _handle_event_relations(txn, event);
  }

  void _handle_redact_relations(LoggingTransaction& txn,
                                const std::string& room_id,
                                const std::string& redacted_event_id);

  void _store_room_topic_txn(LoggingTransaction& txn,
                             const pcp::events::EventBase& event);

  void _store_room_name_txn(LoggingTransaction& txn,
                            const pcp::events::EventBase& event);

  void _store_room_message_txn(LoggingTransaction& txn,
                               const pcp::events::EventBase& event);

  void _store_retention_policy_for_room_txn(
      LoggingTransaction& txn, const pcp::events::EventBase& event);

  void store_event_search_txn(LoggingTransaction& txn,
                              const pcp::events::EventBase& event,
                              const std::string& key,
                              const std::string& value);

  void _set_push_actions_for_event_and_users_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
      const std::vector<pcp::events::EventPersistencePair>&
          all_events_and_contexts);

  // Псевдоним для _set_push_actions_for_event_and_users_txn.
  void _store_push_actions_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
      const std::vector<pcp::events::EventPersistencePair>&
          all_events_and_contexts) {
    _set_push_actions_for_event_and_users_txn(
        txn, events_and_contexts, all_events_and_contexts);
  }

  void _remove_push_actions_for_event_id_txn(LoggingTransaction& txn,
                                             const std::string& room_id,
                                             const std::string& event_id);

  void _store_rejections_txn(LoggingTransaction& txn,
                             const std::string& event_id,
                             const std::string& reason);

  void _store_event_state_mappings_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPersistencePair>& events_and_contexts);

  void _update_min_depth_for_room_txn(LoggingTransaction& txn,
                                      const std::string& room_id,
                                      std::int64_t depth);

  void _handle_mult_prev_events(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPtr>& events);

  // Сохраняем точное имя из upstream (_update_backward_extremeties) + исправленный псевдоним.
  void _update_backward_extremeties(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPtr>& events);

  void _update_backward_extremities(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPtr>& events) {
    _update_backward_extremeties(txn, events);
  }

  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const noexcept;

  [[nodiscard]] DatabasePool& db_pool() noexcept { return *db_pool_; }
  [[nodiscard]] const DatabasePool& db_pool() const noexcept { return *db_pool_; }
  [[nodiscard]] EventsWorkerStore& store() noexcept { return *store_; }
  [[nodiscard]] const EventsWorkerStore& store() const noexcept { return *store_; }

 private:
  // SQL-реализации по умолчанию для операций смежных хранилищ при отсутствии хука.
  [[nodiscard]] pcp::types::StateMap<std::string>
  default_get_partial_filtered_current_state_ids(
      const std::string& room_id,
      const pcp::types::StateFilter& state_filter);

  [[nodiscard]] std::optional<
      std::pair<std::string, pcp::types::PersistedEventPosition>>
  default_get_last_event_pos_in_room(
      const std::string& room_id,
      const std::optional<std::vector<std::string>>& event_types);

  [[nodiscard]] std::vector<std::string> default_get_users_in_room_txn(
      LoggingTransaction& txn, const std::string& room_id);

  [[nodiscard]] std::optional<std::int64_t> default_get_min_depth_interaction(
      LoggingTransaction& txn, const std::string& room_id);

  void default_store_search_entries_txn(
      LoggingTransaction& txn, const std::vector<SearchEntry>& entries);

  void default_delete_sticky_events_txn(
      LoggingTransaction& txn,
      const std::unordered_set<std::string>& event_ids);

  void default_insert_sticky_events_txn(
      LoggingTransaction& txn,
      const std::vector<pcp::events::EventPtr>& events);

  void default_un_soft_fail_sticky_events_txn(
      LoggingTransaction& txn,
      const std::unordered_set<std::string>& event_ids);

  void default_mark_backlogged_sticky_events_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::unordered_set<std::string>& destinations);

  [[nodiscard]] std::unordered_map<std::string, std::string>
  default_do_users_share_a_room_txn(
      LoggingTransaction& txn,
      const std::string& user_id,
      const std::unordered_set<std::string>& other_user_ids);

  std::shared_ptr<DatabasePool> db_pool_;
  EventsWorkerStore* store_ = nullptr;
  const DatabaseEngine* database_engine_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  const config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  std::string instance_name_ = "master";

  bool msc4354_enabled_ = false;
  bool msc4293_enabled_ = false;
  bool include_profile_updates_in_sync_ = false;
  bool ephemeral_messages_enabled_ = false;
  bool enable_search_ = true;

  pcp::storage::util::AbstractStreamIdGenerator* backfill_id_gen_ = nullptr;
  pcp::storage::util::AbstractStreamIdGenerator* stream_id_gen_ = nullptr;

  PersistEventsHooks hooks_;
};

}  // namespace pcp::storage::main
