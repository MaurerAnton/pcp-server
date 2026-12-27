// Реализация PersistEventsStore и вспомогательных структур (перевод
// synapse/storage/databases/main/events.py Matrix Synapse v1.167.1).

#include "pcp/storage/databases/main/events.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cassert>
#include <set>
#include <sstream>
#include <stdexcept>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> persist_events_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.events");
}

// Проверяет, содержит ли строка нулевой байт (U+0000), запрещённый в TEXT PostgreSQL.
bool contains_null_byte(std::string_view s) noexcept {
  return s.find('\0') != std::string_view::npos;
}

// Заменяет нулевые кодовые точки на пробелы перед вставкой в FTS-таблицы
// (перевод _clean_value_for_search из synapse/storage/databases/main/search.py).
std::string clean_value_for_search(std::string value) {
  std::replace(value.begin(), value.end(), '\0', ' ');
  return value;
}

SqlParams strings_to_params(const std::vector<std::string>& items) {
  SqlParams out;
  out.reserve(items.size());
  for (const auto& s : items) {
    out.emplace_back(s);
  }
  return out;
}

SqlParams string_set_to_params(const std::unordered_set<std::string>& items) {
  SqlParams out;
  out.reserve(items.size());
  for (const auto& s : items) {
    out.emplace_back(s);
  }
  return out;
}

// Строит фильтр состояния StateFilter из фиксированного набора SLIDING_SYNC_RELEVANT_STATE_SET.
pcp::types::StateFilter make_sliding_sync_state_filter() {
  std::vector<pcp::types::StateFilter::TypeStateKeyPair> types;
  types.reserve(SLIDING_SYNC_RELEVANT_STATE_SET.size());
  for (const auto& [etype, skey] : SLIDING_SYNC_RELEVANT_STATE_SET) {
    types.emplace_back(std::string(etype), std::string(skey));
  }
  return pcp::types::StateFilter::from_types(types);
}

// Строит строгий JSON-объект события для event_json (удаляя redacted / redacted_because).
pcp::Json build_event_dict_for_persistence(const pcp::events::EventBase& event) {
  pcp::Json d = event.get_dict_for_persistence();
  if (d.is_object()) {
    d.erase("redacted");
    d.erase("redacted_because");
  }
  return d;
}

// Извлекает строгое целое значение из JSON (исключая bool и float).
std::optional<std::int64_t> strict_json_int(const pcp::Json& obj,
                                            std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || !it->is_number_integer() || it->is_boolean()) {
    return std::nullopt;
  }
  return it->get<std::int64_t>();
}

}  // namespace

// ============================================================================
// Метрики Prometheus и хелперы констант
// ============================================================================

pcp::metrics::Counter& persist_event_counter() {
  static pcp::metrics::Counter counter(
      "synapse_storage_events_persisted_events",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& event_counter() {
  static pcp::metrics::Counter counter(
      "synapse_storage_events_persisted_events_sep",
      "",
      {"type", "origin_type", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Gauge& event_persisted_position_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_event_persisted_position",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

bool is_tracked_event_type(std::string_view event_type) noexcept {
  for (const auto tracked : TRACKED_EVENT_TYPES) {
    if (tracked == event_type) {
      return true;
    }
  }
  return false;
}

bool is_sliding_sync_relevant_state_key(const pcp::types::StateKey& key) noexcept {
  for (const auto& [etype, skey] : SLIDING_SYNC_RELEVANT_STATE_SET) {
    if (key.first == etype && key.second == skey) {
      return true;
    }
  }
  return false;
}

bool is_sliding_sync_default_bump_event_type(std::string_view event_type) noexcept {
  for (const auto bump_type : SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES) {
    if (bump_type == event_type) {
      return true;
    }
  }
  return false;
}

std::optional<std::string> get_plain_text_topic_from_event_content(
    const pcp::Json& content) {
  if (!content.is_object()) {
    return std::nullopt;
  }
  const auto topic_it =
      content.find(std::string(pcp::api::EventContentFields::TOPIC));
  if (topic_it == content.end() || !topic_it->is_string()) {
    return std::nullopt;
  }
  const std::string fallback_topic = topic_it->get<std::string>();

  // Предпочитаем text/plain из m.topic -> m.text (Matrix v1.15).
  const auto m_topic_it =
      content.find(std::string(pcp::api::EventContentFields::M_TOPIC));
  if (m_topic_it != content.end() && m_topic_it->is_object()) {
    const auto m_text_it =
        m_topic_it->find(std::string(pcp::api::EventContentFields::M_TEXT));
    if (m_text_it != m_topic_it->end() && m_text_it->is_array()) {
      for (const auto& elem : *m_text_it) {
        if (!elem.is_object()) {
          continue;
        }
        const auto body_it =
            elem.find(std::string(pcp::api::MTextFields::BODY));
        if (body_it == elem.end() || !body_it->is_string()) {
          continue;
        }
        const auto mime_it =
            elem.find(std::string(pcp::api::MTextFields::MIMETYPE));
        if (mime_it == elem.end() || mime_it->is_null()) {
          return body_it->get<std::string>();
        }
        if (mime_it->is_string()) {
          const auto& mime = mime_it->get_ref<const std::string&>();
          if (mime.empty() || mime == "text/plain") {
            return body_it->get<std::string>();
          }
        }
      }
    }
  }

  return fallback_topic;
}

// ============================================================================
// SlidingSyncStateInsertValues / SlidingSyncMembershipSnapshotSharedInsertValues
// ============================================================================

std::vector<std::pair<std::string_view, SqlValue>>
SlidingSyncStateInsertValues::to_column_values() const {
  std::vector<std::pair<std::string_view, SqlValue>> cols;
  cols.reserve(4);
  if (room_type.is_some()) {
    const auto& v = room_type.value();
    cols.emplace_back("room_type", v.has_value() ? SqlValue(*v) : SqlValue(SQL_NULL));
  }
  if (is_encrypted.is_some()) {
    const auto& v = is_encrypted.value();
    cols.emplace_back("is_encrypted",
                      v.has_value() ? SqlValue(*v) : SqlValue(SQL_NULL));
  }
  if (room_name.is_some()) {
    const auto& v = room_name.value();
    cols.emplace_back("room_name", v.has_value() ? SqlValue(*v) : SqlValue(SQL_NULL));
  }
  if (tombstone_successor_room_id.is_some()) {
    const auto& v = tombstone_successor_room_id.value();
    cols.emplace_back("tombstone_successor_room_id",
                      v.has_value() ? SqlValue(*v) : SqlValue(SQL_NULL));
  }
  return cols;
}

void SlidingSyncMembershipSnapshotSharedInsertValues::merge_state_values(
    const SlidingSyncStateInsertValues& state_vals) {
  if (state_vals.room_type.is_some()) {
    room_type = state_vals.room_type;
  }
  if (state_vals.is_encrypted.is_some()) {
    is_encrypted = state_vals.is_encrypted;
  }
  if (state_vals.room_name.is_some()) {
    room_name = state_vals.room_name;
  }
  if (state_vals.tombstone_successor_room_id.is_some()) {
    tombstone_successor_room_id = state_vals.tombstone_successor_room_id;
  }
}

std::vector<std::pair<std::string_view, SqlValue>>
SlidingSyncMembershipSnapshotSharedInsertValues::to_column_values() const {
  auto cols = SlidingSyncStateInsertValues::to_column_values();
  if (has_known_state.is_some()) {
    const auto& v = has_known_state.value();
    cols.emplace_back("has_known_state",
                      v.has_value() ? SqlValue(*v) : SqlValue(SQL_NULL));
  }
  return cols;
}

// ============================================================================
// LinkMap и рекурсивная загрузка ссылок event_auth_chain_links
// ============================================================================

bool LinkMap::add_link(ChainPos src_tuple, ChainPos target_tuple, bool is_new) {
  const auto [src_chain, src_seq] = src_tuple;
  const auto [target_chain, target_seq] = target_tuple;

  if (src_chain == target_chain) {
    throw std::logic_error("LinkMap::add_link requires src_chain != target_chain");
  }

  auto& current_links = maps[src_chain][target_chain];
  if (is_new) {
    // Отбрасываем избыточные пересекающиеся ссылки.
    for (const auto& [current_seq_src, current_seq_target] : current_links) {
      if (current_seq_src <= src_seq && target_seq <= current_seq_target) {
        return false;
      }
    }
    additions.emplace(src_chain, src_seq, target_chain, target_seq);
  }

  current_links[src_seq] = target_seq;
  return true;
}

std::vector<LinkMap::LinkQuad> LinkMap::get_additions() const {
  std::vector<LinkQuad> out;
  out.reserve(additions.size());
  for (const auto& [src_chain, src_seq, target_chain, _unused] : additions) {
    const auto src_it = maps.find(src_chain);
    if (src_it == maps.end()) {
      continue;
    }
    const auto tgt_it = src_it->second.find(target_chain);
    if (tgt_it == src_it->second.end()) {
      continue;
    }
    const auto seq_it = tgt_it->second.find(src_seq);
    if (seq_it != tgt_it->second.end()) {
      out.emplace_back(src_chain, src_seq, target_chain, seq_it->second);
    }
  }
  return out;
}

bool LinkMap::exists_path_from(ChainPos src_tuple, ChainPos target_tuple) const {
  const auto [src_chain, src_seq] = src_tuple;
  const auto [target_chain, target_seq] = target_tuple;

  if (src_chain == target_chain) {
    return target_seq <= src_seq;
  }

  std::unordered_map<std::int64_t, std::int64_t> visited_chains;
  std::vector<ChainPos> search;
  search.emplace_back(src_chain, src_seq);

  while (!search.empty()) {
    const auto [chain, seq] = search.back();
    search.pop_back();

    auto& best_seen = visited_chains[chain];
    if (seq > best_seen) {
      best_seen = seq;
    }

    const auto chain_it = maps.find(chain);
    if (chain_it == maps.end()) {
      continue;
    }

    for (const auto& [tc, links] : chain_it->second) {
      const auto vis_it = visited_chains.find(tc);
      const std::int64_t visited_tc_seq =
          (vis_it != visited_chains.end()) ? vis_it->second : 0;

      for (const auto& [ss, ts] : links) {
        if (ts <= visited_tc_seq) {
          continue;
        }
        if (ss <= seq) {
          if (tc == target_chain) {
            if (target_seq <= ts) {
              return true;
            }
          } else {
            search.emplace_back(tc, ts);
          }
        }
      }
    }
  }

  return false;
}

std::vector<std::unordered_map<
    std::int64_t,
    std::vector<std::tuple<std::int64_t, std::int64_t, std::int64_t>>>>
fetch_chain_links_txn(LoggingTransaction& txn,
                      std::unordered_set<std::int64_t> chains_to_fetch) {
  std::vector<std::unordered_map<
      std::int64_t,
      std::vector<std::tuple<std::int64_t, std::int64_t, std::int64_t>>>>
      batches;

  while (!chains_to_fetch.empty()) {
    std::vector<std::int64_t> batch;
    batch.reserve(std::min<std::size_t>(chains_to_fetch.size(), 1000));
    auto it = chains_to_fetch.begin();
    while (it != chains_to_fetch.end() && batch.size() < 1000) {
      batch.push_back(*it);
      it = chains_to_fetch.erase(it);
    }

    auto [clause, args] = make_in_list_sql_clause(
        txn.database_engine(), "origin_chain_id", batch);

    const std::string sql =
        "WITH RECURSIVE links(chain_id) AS ("
        "    SELECT DISTINCT origin_chain_id"
        "    FROM event_auth_chain_links WHERE " +
        clause +
        "    UNION"
        "    SELECT target_chain_id"
        "    FROM event_auth_chain_links"
        "    INNER JOIN links ON (chain_id = origin_chain_id)"
        ")"
        " SELECT origin_chain_id, origin_sequence_number,"
        "        target_chain_id, target_sequence_number"
        " FROM links"
        " INNER JOIN event_auth_chain_links ON (chain_id = origin_chain_id)";

    txn.execute(sql, args);

    std::unordered_map<
        std::int64_t,
        std::vector<std::tuple<std::int64_t, std::int64_t, std::int64_t>>>
        links;
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 4) {
        continue;
      }
      const std::int64_t origin_chain_id = sql_as_int(row[0]);
      const std::int64_t origin_seq = sql_as_int(row[1]);
      const std::int64_t target_chain_id = sql_as_int(row[2]);
      const std::int64_t target_seq = sql_as_int(row[3]);
      links[origin_chain_id].emplace_back(
          origin_seq, target_chain_id, target_seq);
    }

    for (const auto& [origin_cid, _] : links) {
      chains_to_fetch.erase(origin_cid);
    }

    if (!links.empty()) {
      batches.push_back(std::move(links));
    }
  }

  return batches;
}

// ============================================================================
// Конструктор PersistEventsStore и базовые предикаты
// ============================================================================

PersistEventsStore::PersistEventsStore(std::shared_ptr<DatabasePool> db,
                                       EventsWorkerStore& main_data_store,
                                       pcp::util::Clock& clock,
                                       const config::HomeServerConfig& config,
                                       PersistEventsHooks hooks)
    : db_pool_(std::move(db)),
      store_(&main_data_store),
      database_engine_(&db_pool_->db_engine()),
      clock_(&clock),
      config_(&config),
      server_name_(config.server.server_name),
      instance_name_(config.worker.instance_name),
      msc4354_enabled_(config.experimental.msc4354_enabled),
      msc4293_enabled_(config.experimental.msc4293_enabled),
      include_profile_updates_in_sync_(
          config.server.include_profile_updates_in_sync),
      ephemeral_messages_enabled_(config.server.enable_ephemeral_messages),
      enable_search_(config.server.enable_search),
      backfill_id_gen_(&main_data_store.backfill_id_gen()),
      stream_id_gen_(&main_data_store.stream_id_gen()),
      hooks_(std::move(hooks)) {
  const auto& writers = config.worker.writers.events;
  const bool is_writer =
      std::find(writers.begin(), writers.end(), instance_name_) != writers.end();
  if (!is_writer) {
    throw std::logic_error("Can only instantiate PersistEventsStore on an events writer");
  }
}

bool PersistEventsStore::is_mine_id(std::string_view entity_id) const noexcept {
  const auto colon = entity_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return entity_id.substr(colon + 1) == server_name_;
}

// ============================================================================
// Основная точка входа _persist_events_and_state_updates
// ============================================================================

void PersistEventsStore::_persist_events_and_state_updates(
    const std::string& room_id,
    std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
    const DeltaState* state_delta_for_room,
    const std::optional<std::unordered_set<std::string>>& new_forward_extremities,
    const std::unordered_map<std::string, NewEventChainLinks>& new_event_links,
    bool use_negative_stream_ordering,
    bool inhibit_local_membership_updates,
    const std::optional<std::unordered_set<std::string>>&
        new_state_dag_forward_extremities,
    const std::unordered_set<std::string>& newly_joined_servers) {
  pcp::logging::Scope span;
  if (pcp::logging::is_tracing_enabled()) {
    span = pcp::logging::start_active_span("_persist_events_and_state_updates");
  }

  if (events_and_contexts.empty()) {
    return;
  }

  auto stream_ordering_guard =
      use_negative_stream_ordering
          ? backfill_id_gen_->get_next_mult(events_and_contexts.size())
          : stream_id_gen_->get_next_mult(events_and_contexts.size());

  const auto& stream_orderings = stream_ordering_guard.ids();
  for (std::size_t i = 0; i < events_and_contexts.size(); ++i) {
    const auto& ev = events_and_contexts[i].first;
    ev->internal_metadata().set_stream_ordering(stream_orderings[i]);
    ev->internal_metadata().set_received_ts(clock_->time_msec());
    ev->internal_metadata().set_instance_name(instance_name_);
  }

  std::optional<SlidingSyncTableChanges> sliding_sync_table_changes;
  if (state_delta_for_room != nullptr) {
    sliding_sync_table_changes = _calculate_sliding_sync_table_changes(
        room_id, events_and_contexts, *state_delta_for_room);
  }

  std::unordered_set<std::string> sticky_events_to_un_soft_fail;
  if (msc4354_enabled_ && state_delta_for_room != nullptr &&
      hooks_.compute_sticky_events_to_un_soft_fail) {
    sticky_events_to_un_soft_fail =
        hooks_.compute_sticky_events_to_un_soft_fail(
            room_id, events_and_contexts, *state_delta_for_room);
  }

  db_pool_->run_interaction("persist_events", [&](LoggingTransaction& txn) {
    _persist_events_txn(
        txn,
        room_id,
        events_and_contexts,
        inhibit_local_membership_updates,
        state_delta_for_room,
        new_forward_extremities,
        new_event_links,
        sliding_sync_table_changes.has_value() ? &(*sliding_sync_table_changes)
                                               : nullptr,
        new_state_dag_forward_extremities,
        sticky_events_to_un_soft_fail,
        newly_joined_servers);
  });

  persist_event_counter()
      .labels(pcp::metrics::LabelValues{server_name_})
      .inc(static_cast<double>(events_and_contexts.size()));

  if (!use_negative_stream_ordering && !stream_orderings.empty()) {
    event_persisted_position_gauge()
        .labels(pcp::metrics::LabelValues{server_name_})
        .set(static_cast<double>(stream_orderings.back()));
  }

  for (const auto& [event, context] : events_and_contexts) {
    std::string origin_type;
    if (context && context->app_service != nullptr) {
      origin_type = "application_service";
    } else if (is_mine_id(event->sender())) {
      origin_type = "local";
    } else {
      origin_type = "remote";
    }

    const std::string metrics_event_type =
        is_tracked_event_type(event->type()) ? event->type()
                                             : std::string("*other*");

    event_counter()
        .labels(pcp::metrics::LabelMap{
            {"type", metrics_event_type},
            {"origin_type", origin_type},
            {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
        })
        .inc();

    if (!msc4293_enabled_ || event->type() != pcp::api::EventTypes::Member ||
        !event->state_key().has_value()) {
      continue;
    }

    const auto membership = event->membership();
    const std::string& state_key = *event->state_key();

    // MSC4293: разбан / повторный вход завершает активную ban/kick редакцию.
    if (membership == pcp::api::Membership::LEAVE ||
        membership == pcp::api::Membership::JOIN) {
      if (!(membership == pcp::api::Membership::LEAVE &&
            event->sender() == state_key)) {
        const auto stream_opt = event->internal_metadata().stream_ordering();
        if (!stream_opt.has_value()) {
          throw std::logic_error(
              "Persisted event missing stream_ordering in MSC4293 handling");
        }
        std::int64_t end_ordering = *stream_opt;
        if (end_ordering < 0) {
          end_ordering = stream_id_gen_->get_current_token();
        }
        db_pool_->simple_update(
            "room_ban_redactions",
            SqlKeyValues{{"room_id", event->room_id()}, {"user_id", state_key}},
            SqlKeyValues{{"redact_end_ordering", end_ordering}},
            "room_ban_redactions update redact_end_ordering");
      }
    }

    // MSC4293: флаг org.matrix.msc4293.redact_events в событиях leave/ban.
    if (membership != pcp::api::Membership::LEAVE &&
        membership != pcp::api::Membership::BAN) {
      continue;
    }
    const auto& content = event->content();
    const auto redact_it = content.find("org.matrix.msc4293.redact_events");
    if (redact_it == content.end() || !redact_it->is_boolean() ||
        !redact_it->get<bool>()) {
      continue;
    }
    if (membership == pcp::api::Membership::BAN &&
        event->sender() == state_key) {
      continue;
    }

    if (_can_sender_redact(*event)) {
      db_pool_->simple_upsert(
          "room_ban_redactions",
          SqlKeyValues{{"room_id", event->room_id()}, {"user_id", state_key}},
          SqlKeyValues{
              {"redacting_event_id", event->event_id()},
              {"redact_end_ordering", SQL_NULL},
          },
          SqlKeyValues{
              {"room_id", event->room_id()},
              {"user_id", state_key},
              {"redacting_event_id", event->event_id()},
              {"redact_end_ordering", SQL_NULL},
          });

      // Инвалидируем кэш событий комнаты, т.к. отдельные события редакции не создаются.
      store_->_invalidate_local_get_event_cache_room_id(event->room_id());
      store_->_invalidate_async_get_event_cache_room_id(event->room_id());
    }
  }

  if (new_forward_extremities.has_value() && !new_forward_extremities->empty() &&
      hooks_.prefill_latest_event_ids_in_room) {
    hooks_.prefill_latest_event_ids_in_room(room_id, *new_forward_extremities);
  }
}

bool PersistEventsStore::_can_sender_redact(
    const pcp::events::EventBase& event) {
  const auto state_filter = pcp::types::StateFilter::from_types({
      {std::string(pcp::api::EventTypes::PowerLevels), ""},
      {std::string(pcp::api::EventTypes::Create), ""},
  });
  const auto state = hooks_.get_partial_filtered_current_state_ids
                         ? hooks_.get_partial_filtered_current_state_ids(
                               event.room_id(), state_filter)
                         : default_get_partial_filtered_current_state_ids(
                               event.room_id(), state_filter);

  pcp::events::EventPtr pl_event;
  if (const auto pl_it =
          state.find({std::string(pcp::api::EventTypes::PowerLevels), ""});
      pl_it != state.end()) {
    pl_event = store_->get_event(pl_it->second,
                                 EventRedactBehaviour::redact,
                                 /*get_prev_content=*/false,
                                 /*allow_rejected=*/false,
                                 /*allow_none=*/true);
  }

  pcp::events::EventPtr create_event;
  if (const auto create_it =
          state.find({std::string(pcp::api::EventTypes::Create), ""});
      create_it != state.end()) {
    create_event = store_->get_event(create_it->second,
                                     EventRedactBehaviour::redact,
                                     /*get_prev_content=*/false,
                                     /*allow_rejected=*/false,
                                     /*allow_none=*/true);
  }

  if (create_event == nullptr) {
    persist_events_logger()->warningf("No create event found for room %s",
                                      event.room_id().c_str());
    return false;
  }

  if (create_event->room_version().msc4289_creator_power_enabled) {
    if (pcp::events::is_creator(*create_event, event.sender())) {
      return true;
    }
    if (pl_event == nullptr) {
      return false;
    }
  } else {
    if (pl_event == nullptr) {
      return create_event->sender() == event.sender();
    }
  }

  const auto& pl_content = pl_event->content();
  std::int64_t sender_level = 0;
  bool found_sender_level = false;
  if (const auto users_it = pl_content.find("users");
      users_it != pl_content.end() && users_it->is_object()) {
    if (const auto u_it = users_it->find(event.sender());
        u_it != users_it->end() && u_it->is_number_integer() &&
        !u_it->is_boolean()) {
      sender_level = u_it->get<std::int64_t>();
      found_sender_level = true;
    }
  }
  if (!found_sender_level) {
    sender_level = strict_json_int(pl_content, "users_default").value_or(0);
  }

  std::int64_t redact_level =
      strict_json_int(pl_content, "redact")
          .value_or(strict_json_int(pl_content, "events_default").value_or(0));

  if (const auto events_it = pl_content.find("events");
      events_it != pl_content.end() && events_it->is_object()) {
    if (const auto r_it = events_it->find("m.room.redaction");
        r_it != events_it->end() && r_it->is_number_integer() &&
        !r_it->is_boolean()) {
      if (sender_level < r_it->get<std::int64_t>()) {
        return false;
      }
    }
  }

  return sender_level >= redact_level;
}

// ============================================================================
// Вычисление изменений таблиц Sliding Sync
// ============================================================================

SlidingSyncTableChanges
PersistEventsStore::_calculate_sliding_sync_table_changes(
    const std::string& room_id,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
    const DeltaState& delta_state) {
  const auto& to_insert = delta_state.to_insert;
  const auto& to_delete = delta_state.to_delete;

  if (to_insert.empty() && to_delete.empty()) {
    return SlidingSyncTableChanges{
        .room_id = room_id,
        .joined_room_bump_stamp_to_fully_insert = std::nullopt,
        .joined_room_updates = {},
        .membership_snapshot_shared_insert_values = {},
        .to_insert_membership_snapshots = {},
        .to_delete_membership_snapshots = {},
    };
  }

  std::unordered_map<std::string, pcp::events::EventPtr> event_map;
  event_map.reserve(events_and_contexts.size());
  for (const auto& [ev, _ctx] : events_and_contexts) {
    if (ev != nullptr) {
      event_map.emplace(ev->event_id(), ev);
    }
  }

  // Пользователи, удалённые из состояния (например, при state reset).
  std::vector<std::string> user_ids_to_delete_membership_snapshots;
  for (const auto& [etype, skey] : to_delete) {
    if (etype == pcp::api::EventTypes::Member && is_mine_id(skey)) {
      user_ids_to_delete_membership_snapshots.push_back(skey);
    }
  }

  SlidingSyncMembershipSnapshotSharedInsertValues
      membership_snapshot_shared_insert_values;
  std::vector<SlidingSyncMembershipInfo>
      membership_infos_to_insert_membership_snapshots;

  const auto ss_state_filter = make_sliding_sync_state_filter();

  if (!to_insert.empty()) {
    std::map<std::string, std::string> membership_event_id_to_user_id_map;
    for (const auto& [skey_pair, event_id] : to_insert) {
      if (skey_pair.first == pcp::api::EventTypes::Member &&
          is_mine_id(skey_pair.second)) {
        membership_event_id_to_user_id_map.emplace(event_id, skey_pair.second);
      }
    }

    std::unordered_map<std::string, pcp::events::EventPtr> membership_event_map;
    std::vector<std::string> missing_membership_event_ids;
    for (const auto& [ev_id, _uid] : membership_event_id_to_user_id_map) {
      if (const auto it = event_map.find(ev_id); it != event_map.end()) {
        membership_event_map.emplace(ev_id, it->second);
      } else {
        missing_membership_event_ids.push_back(ev_id);
      }
    }

    if (!missing_membership_event_ids.empty()) {
      auto remaining = store_->get_events(missing_membership_event_ids);
      for (const auto& req_id : missing_membership_event_ids) {
        if (!remaining.contains(req_id)) {
          throw std::logic_error(
              "Missing membership events while calculating Sliding Sync changes");
        }
      }
      for (auto& [eid, ev] : remaining) {
        membership_event_map.emplace(eid, std::move(ev));
      }
    }

    for (const auto& [membership_event_id, user_id] :
         membership_event_id_to_user_id_map) {
      const auto& ev = membership_event_map.at(membership_event_id);
      membership_infos_to_insert_membership_snapshots.push_back(
          SlidingSyncMembershipInfo{
              .user_id = user_id,
              .sender = ev->sender(),
              .membership_event_id = membership_event_id,
              .membership = ev->membership().value_or(""),
          });
    }

    if (!membership_infos_to_insert_membership_snapshots.empty()) {
      auto current_state_ids_map =
          hooks_.get_partial_filtered_current_state_ids
              ? hooks_.get_partial_filtered_current_state_ids(room_id,
                                                              ss_state_filter)
              : default_get_partial_filtered_current_state_ids(room_id,
                                                               ss_state_filter);

      for (const auto& skey : to_delete) {
        current_state_ids_map.erase(skey);
      }
      for (const auto& [skey, ev_id] : to_insert) {
        if (is_sliding_sync_relevant_state_key(skey)) {
          current_state_ids_map[skey] = ev_id;
        }
      }

      pcp::types::MutableStateMap<pcp::events::EventPtr> current_state_map;
      std::vector<std::string> missing_state_event_ids;
      for (const auto& [skey, ev_id] : current_state_ids_map) {
        if (const auto it = event_map.find(ev_id); it != event_map.end()) {
          current_state_map.emplace(skey, it->second);
        } else {
          missing_state_event_ids.push_back(ev_id);
        }
      }

      if (!missing_state_event_ids.empty()) {
        auto remaining = store_->get_events(missing_state_event_ids);
        for (const auto& req_id : missing_state_event_ids) {
          if (!remaining.contains(req_id)) {
            throw std::logic_error(
                "Missing state events while calculating Sliding Sync snapshot changes");
          }
        }
        for (auto& [_eid, ev] : remaining) {
          current_state_map.emplace(
              pcp::types::StateKey{ev->type(), ev->require_state_key()},
              std::move(ev));
        }
      }

      if (!current_state_map.empty()) {
        const auto state_vals =
            _get_sliding_sync_insert_values_from_state_map(current_state_map);
        membership_snapshot_shared_insert_values.merge_state_values(state_vals);
        membership_snapshot_shared_insert_values.has_known_state =
            pcp::util::AllowMissing<std::optional<bool>>::some(true);
      } else {
        if (!delta_state.no_longer_in_room) {
          throw std::logic_error(
              "Expected delta_state.no_longer_in_room when current_state_map is empty");
        }
      }
    }
  }

  // Вычисление обновлений таблицы sliding_sync_joined_rooms.
  SlidingSyncStateInsertValues joined_room_updates;
  std::optional<std::int64_t> bump_stamp_to_fully_insert;

  if (!delta_state.no_longer_in_room) {
    pcp::types::MutableStateMap<std::string> current_state_ids_map;

    const auto existing_row = db_pool_->simple_select_one_onecol(
        "sliding_sync_joined_rooms",
        SqlKeyValues{{"room_id", room_id}},
        "room_id",
        /*allow_none=*/true);

    if (!existing_row.has_value()) {
      std::vector<std::string> bump_types;
      bump_types.reserve(SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES.size());
      for (const auto t : SLIDING_SYNC_DEFAULT_BUMP_EVENT_TYPES) {
        bump_types.emplace_back(t);
      }

      const auto most_recent_bump =
          hooks_.get_last_event_pos_in_room
              ? hooks_.get_last_event_pos_in_room(room_id, bump_types)
              : default_get_last_event_pos_in_room(room_id, bump_types);

      if (most_recent_bump.has_value() && most_recent_bump->second.stream > 0) {
        bump_stamp_to_fully_insert = most_recent_bump->second.stream;
      }

      current_state_ids_map =
          hooks_.get_partial_filtered_current_state_ids
              ? hooks_.get_partial_filtered_current_state_ids(room_id,
                                                              ss_state_filter)
              : default_get_partial_filtered_current_state_ids(room_id,
                                                               ss_state_filter);
    }

    for (const auto& [skey, ev_id] : to_insert) {
      if (is_sliding_sync_relevant_state_key(skey)) {
        current_state_ids_map[skey] = ev_id;
      }
    }

    pcp::types::MutableStateMap<pcp::events::EventPtr> current_state_map;
    std::vector<std::string> missing_event_ids;
    for (const auto& [skey, ev_id] : current_state_ids_map) {
      if (const auto it = event_map.find(ev_id); it != event_map.end()) {
        current_state_map.emplace(skey, it->second);
      } else {
        missing_event_ids.push_back(ev_id);
      }
    }

    if (!missing_event_ids.empty()) {
      auto remaining = store_->get_events(missing_event_ids);
      for (const auto& req_id : missing_event_ids) {
        if (!remaining.contains(req_id)) {
          throw std::logic_error(
              "Missing state events while calculating Sliding Sync joined room updates");
        }
      }
      for (auto& [_eid, ev] : remaining) {
        current_state_map.emplace(
            pcp::types::StateKey{ev->type(), ev->require_state_key()},
            std::move(ev));
      }
    }

    joined_room_updates =
        _get_sliding_sync_insert_values_from_state_map(current_state_map);

    for (const auto& skey : to_delete) {
      if (skey.first == pcp::api::EventTypes::Create && skey.second.empty()) {
        joined_room_updates.room_type =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                std::nullopt);
      } else if (skey.first == pcp::api::EventTypes::RoomEncryption &&
                 skey.second.empty()) {
        joined_room_updates.is_encrypted =
            pcp::util::AllowMissing<std::optional<bool>>::some(false);
      } else if (skey.first == pcp::api::EventTypes::Name &&
                 skey.second.empty()) {
        joined_room_updates.room_name =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                std::nullopt);
      }
    }
  }

  return SlidingSyncTableChanges{
      .room_id = room_id,
      .joined_room_bump_stamp_to_fully_insert = bump_stamp_to_fully_insert,
      .joined_room_updates = std::move(joined_room_updates),
      .membership_snapshot_shared_insert_values =
          std::move(membership_snapshot_shared_insert_values),
      .to_insert_membership_snapshots =
          std::move(membership_infos_to_insert_membership_snapshots),
      .to_delete_membership_snapshots =
          std::move(user_ids_to_delete_membership_snapshots),
  };
}

// ============================================================================
// Индекс покрытия auth-цепочек (Chain Cover Index)
// ============================================================================

std::unordered_map<std::string, NewEventChainLinks>
PersistEventsStore::calculate_chain_cover_index_for_events(
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& events) {
  std::vector<pcp::events::EventPtr> state_events;
  std::unordered_set<std::string_view> seen;
  for (const auto& ev : events) {
    if (ev == nullptr || !ev->is_state() || !seen.insert(ev->event_id()).second) {
      continue;
    }
    state_events.push_back(ev);
  }
  if (state_events.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "_calculate_chain_cover_index_for_events",
      [&](LoggingTransaction& txn) {
        return calculate_chain_cover_index_for_events_txn(
            txn, room_id, state_events);
      });
}

std::unordered_map<std::string, NewEventChainLinks>
PersistEventsStore::calculate_chain_cover_index_for_events_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<pcp::events::EventPtr>& state_events) {
  const auto row = txn.simple_select_one_txn(
      "rooms",
      SqlKeyValues{{"room_id", room_id}},
      {"room_id", "has_auth_chain_index"},
      /*allow_none=*/true);
  if (!row.has_value() || row->size() < 2 || !sql_as_bool((*row)[1], true)) {
    return {};
  }

  SqlParams ev_id_params;
  ev_id_params.reserve(state_events.size());
  for (const auto& ev : state_events) {
    ev_id_params.emplace_back(ev->event_id());
  }

  const auto existing_rows = txn.simple_select_many_txn(
      "event_auth_chains", "event_id", ev_id_params, SqlKeyValues{}, {"event_id"});
  std::unordered_set<std::string> already_persisted;
  already_persisted.reserve(existing_rows.size());
  for (const auto& r : existing_rows) {
    if (!r.empty()) {
      already_persisted.insert(sql_as_str(r[0]));
    }
  }

  std::unordered_map<std::string, std::string> event_to_room_id;
  std::unordered_map<std::string, pcp::types::StateKey> event_to_types;
  std::unordered_map<std::string, std::vector<std::string>> event_to_auth_chain;

  for (const auto& ev : state_events) {
    if (already_persisted.contains(ev->event_id())) {
      continue;
    }
    event_to_room_id.emplace(ev->event_id(), ev->room_id());
    event_to_types.emplace(
        ev->event_id(),
        pcp::types::StateKey{ev->type(), ev->require_state_key()});
    event_to_auth_chain.emplace(ev->event_id(), ev->auth_event_ids());
  }

  if (event_to_room_id.empty()) {
    return {};
  }

  return _calculate_chain_cover_index(txn,
                                      *db_pool_,
                                      store_->event_chain_id_gen(),
                                      event_to_room_id,
                                      std::move(event_to_types),
                                      std::move(event_to_auth_chain));
}

void PersistEventsStore::_add_chain_cover_index(
    LoggingTransaction& txn,
    DatabasePool& db_pool,
    pcp::storage::util::SequenceGenerator& event_chain_id_gen,
    const std::unordered_map<std::string, std::string>& event_to_room_id,
    std::unordered_map<std::string, pcp::types::StateKey> event_to_types,
    std::unordered_map<std::string, std::vector<std::string>>
        event_to_auth_chain) {
  const auto new_event_links =
      _calculate_chain_cover_index(txn,
                                   db_pool,
                                   event_chain_id_gen,
                                   event_to_room_id,
                                   std::move(event_to_types),
                                   std::move(event_to_auth_chain));
  _persist_chain_cover_index(txn, db_pool, new_event_links);
}

std::unordered_map<std::string, NewEventChainLinks>
PersistEventsStore::_calculate_chain_cover_index(
    LoggingTransaction& txn,
    DatabasePool& db_pool,
    pcp::storage::util::SequenceGenerator& event_chain_id_gen,
    const std::unordered_map<std::string, std::string>& event_to_room_id,
    std::unordered_map<std::string, pcp::types::StateKey> event_to_types,
    std::unordered_map<std::string, std::vector<std::string>>
        event_to_auth_chain) {
  std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>
      chain_map;
  std::unordered_set<std::string> events_to_calc_chain_id_for;
  events_to_calc_chain_id_for.reserve(event_to_room_id.size());

  std::unordered_set<std::string> room_ids;
  for (const auto& [eid, rid] : event_to_room_id) {
    events_to_calc_chain_id_for.insert(eid);
    room_ids.insert(rid);
  }

  // Подхватываем отложенные события из event_auth_chain_to_calculate (out-of-band).
  if (!room_ids.empty()) {
    const auto to_calc_rows = txn.simple_select_many_txn(
        "event_auth_chain_to_calculate",
        "room_id",
        string_set_to_params(room_ids),
        SqlKeyValues{},
        {"event_id", "type", "state_key"});

    for (const auto& row : to_calc_rows) {
      if (row.size() < 3) {
        continue;
      }
      const std::string event_id = sql_as_str(row[0]);
      const std::string event_type = sql_as_str(row[1]);
      const std::string state_key = sql_as_str(row[2]);

      const auto auth_vals = txn.simple_select_onecol_txn(
          "event_auth", SqlKeyValues{{"event_id", event_id}}, "auth_id");
      std::vector<std::string> auth_events;
      auth_events.reserve(auth_vals.size());
      for (const auto& v : auth_vals) {
        auth_events.push_back(sql_as_str(v));
      }

      events_to_calc_chain_id_for.insert(event_id);
      event_to_types[event_id] = {event_type, state_key};
      event_to_auth_chain[event_id] = std::move(auth_events);
    }
  }

  // Загружаем chain_id и sequence_number для всех auth-событий.
  std::unordered_set<std::string> missing_auth_chains;
  for (const auto& [_eid, auth_events] : event_to_auth_chain) {
    for (const auto& a_id : auth_events) {
      if (!events_to_calc_chain_id_for.contains(a_id)) {
        missing_auth_chains.insert(a_id);
      }
    }
  }

  while (!missing_auth_chains.empty()) {
    std::vector<std::string> missing_vec(missing_auth_chains.begin(),
                                         missing_auth_chains.end());
    missing_auth_chains.clear();

    auto [clause, args] =
        make_in_list_sql_clause(txn.database_engine(), "event_id", missing_vec);
    const std::string sql =
        "SELECT event_id, events.type, se.state_key, chain_id, sequence_number "
        "FROM events "
        "INNER JOIN state_events AS se USING (event_id) "
        "LEFT JOIN event_auth_chains USING (event_id) "
        "WHERE " +
        clause;
    txn.execute(sql, args);

    for (const auto& row : txn.fetchall()) {
      if (row.size() < 5) {
        continue;
      }
      const std::string auth_id = sql_as_str(row[0]);
      const std::string event_type = sql_as_str(row[1]);
      const std::string state_key = sql_as_str(row[2]);
      const auto chain_id = sql_as_opt_int(row[3]);
      const auto sequence_number = sql_as_opt_int(row[4]);

      event_to_types[auth_id] = {event_type, state_key};

      if (!chain_id.has_value()) {
        // Событие было сохранено out-of-band без chain_id — включаем в расчёт.
        events_to_calc_chain_id_for.insert(auth_id);
        const auto auth_vals = txn.simple_select_onecol_txn(
            "event_auth", SqlKeyValues{{"event_id", auth_id}}, "auth_id");
        std::vector<std::string> sub_auth;
        sub_auth.reserve(auth_vals.size());
        for (const auto& v : auth_vals) {
          std::string sub_id = sql_as_str(v);
          if (!event_to_types.contains(sub_id)) {
            missing_auth_chains.insert(sub_id);
          }
          sub_auth.push_back(std::move(sub_id));
        }
        event_to_auth_chain[auth_id] = std::move(sub_auth);
      } else {
        chain_map[auth_id] = {*chain_id, sequence_number.value_or(0)};
      }
    }
  }

  // Откладываем события, для которых отсутствует часть auth-цепочки (out-of-band).
  std::vector<std::string> all_auth_keys;
  all_auth_keys.reserve(event_to_auth_chain.size());
  for (const auto& [eid, _] : event_to_auth_chain) {
    all_auth_keys.push_back(eid);
  }

  for (const auto& event_id :
       pcp::util::sorted_topologically(all_auth_keys, event_to_auth_chain)) {
    const auto auth_it = event_to_auth_chain.find(event_id);
    if (auth_it == event_to_auth_chain.end()) {
      continue;
    }
    for (const auto& auth_id : auth_it->second) {
      if (!chain_map.contains(auth_id) &&
          !events_to_calc_chain_id_for.contains(auth_id)) {
        events_to_calc_chain_id_for.erase(event_id);

        if (const auto room_it = event_to_room_id.find(event_id);
            room_it != event_to_room_id.end()) {
          const auto& [e_type, skey] = event_to_types.at(event_id);
          db_pool.simple_upsert_txn(
              txn,
              "event_auth_chain_to_calculate",
              SqlKeyValues{{"event_id", event_id}},
              SqlKeyValues{
                  {"room_id", room_it->second},
                  {"type", e_type},
                  {"state_key", skey},
              });
        }
        break;
      }
    }
  }

  if (events_to_calc_chain_id_for.empty()) {
    return {};
  }

  const auto new_chain_tuples = _allocate_chain_ids(txn,
                                                    db_pool,
                                                    event_chain_id_gen,
                                                    event_to_room_id,
                                                    event_to_types,
                                                    event_to_auth_chain,
                                                    events_to_calc_chain_id_for,
                                                    chain_map);
  for (const auto& [eid, pair] : new_chain_tuples) {
    chain_map[eid] = pair;
  }

  std::unordered_map<std::string, NewEventChainLinks> to_return;
  to_return.reserve(new_chain_tuples.size());
  for (const auto& [eid, pair] : new_chain_tuples) {
    to_return.emplace(eid, NewEventChainLinks(pair.first, pair.second));
  }

  // Шаг 1: загружаем все существующие ссылки между задействованными цепями.
  std::unordered_set<std::int64_t> all_chains;
  all_chains.reserve(chain_map.size());
  for (const auto& [_eid, pair] : chain_map) {
    all_chains.insert(pair.first);
  }

  LinkMap chain_links;
  for (const auto& links_batch :
       fetch_chain_links_txn(txn, std::move(all_chains))) {
    for (const auto& [origin_cid, inner_links] : links_batch) {
      for (const auto& [origin_seq, target_cid, target_seq] : inner_links) {
        chain_links.add_link(
            {origin_cid, origin_seq}, {target_cid, target_seq}, /*is_new=*/false);
      }
    }
  }

  // Шаг 2: в топологическом порядке вычисляем минимальный набор новых ссылок.
  for (const auto& event_id : pcp::util::sorted_topologically(
           events_to_calc_chain_id_for, event_to_auth_chain)) {
    const auto [chain_id, sequence_number] = chain_map.at(event_id);

    const auto auth_it = event_to_auth_chain.find(event_id);
    if (auth_it == event_to_auth_chain.end()) {
      continue;
    }
    const auto& auth_list = auth_it->second;

    std::unordered_set<std::string> reduction;
    for (const auto& a_id : auth_list) {
      if (chain_map.at(a_id).first != chain_id) {
        reduction.insert(a_id);
      }
    }

    // Удаляем auth-события, уже достижимые через другие auth-события данного события.
    for (std::size_t i = 0; i < auth_list.size(); ++i) {
      for (std::size_t j = 0; j < auth_list.size(); ++j) {
        if (i == j) {
          continue;
        }
        const auto& start_auth_id = auth_list[i];
        const auto& end_auth_id = auth_list[j];
        if (chain_links.exists_path_from(chain_map.at(start_auth_id),
                                         chain_map.at(end_auth_id))) {
          reduction.erase(end_auth_id);
        }
      }
    }

    auto& entry = to_return.at(event_id);
    for (const auto& auth_id : reduction) {
      const auto [auth_chain_id, auth_seq] = chain_map.at(auth_id);
      entry.links.emplace_back(auth_chain_id, auth_seq);
      chain_links.add_link({chain_id, sequence_number},
                           {auth_chain_id, auth_seq},
                           /*is_new=*/true);
    }
  }

  return to_return;
}

void PersistEventsStore::_persist_chain_cover_index(
    LoggingTransaction& txn,
    DatabasePool& db_pool,
    const std::unordered_map<std::string, NewEventChainLinks>& new_event_links) {
  if (new_event_links.empty()) {
    return;
  }

  std::vector<SqlParams> chain_rows;
  chain_rows.reserve(new_event_links.size());
  SqlParams event_id_params;
  event_id_params.reserve(new_event_links.size());
  std::vector<SqlParams> link_rows;

  for (const auto& [event_id, new_links] : new_event_links) {
    chain_rows.push_back(
        SqlParams{event_id, new_links.chain_id, new_links.sequence_number});
    event_id_params.emplace_back(event_id);
    for (const auto& [target_chain_id, target_seq] : new_links.links) {
      link_rows.push_back(SqlParams{new_links.chain_id,
                                    new_links.sequence_number,
                                    target_chain_id,
                                    target_seq});
    }
  }

  db_pool.simple_insert_many_txn(
      txn, "event_auth_chains", {"event_id", "chain_id", "sequence_number"}, chain_rows);

  db_pool.simple_delete_many_txn(
      txn, "event_auth_chain_to_calculate", "event_id", event_id_params, SqlKeyValues{});

  if (!link_rows.empty()) {
    db_pool.simple_insert_many_txn(txn,
                                   "event_auth_chain_links",
                                   {"origin_chain_id",
                                    "origin_sequence_number",
                                    "target_chain_id",
                                    "target_sequence_number"},
                                   link_rows);
  }
}

std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>
PersistEventsStore::_allocate_chain_ids(
    LoggingTransaction& txn,
    DatabasePool& db_pool,
    pcp::storage::util::SequenceGenerator& event_chain_id_gen,
    const std::unordered_map<std::string, std::string>& /*event_to_room_id*/,
    const std::unordered_map<std::string, pcp::types::StateKey>& event_to_types,
    const std::unordered_map<std::string, std::vector<std::string>>&
        event_to_auth_chain,
    const std::unordered_set<std::string>& events_to_calc_chain_id_for,
    const std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>&
        chain_map) {
  std::unordered_set<std::int64_t> existing_chains;
  std::vector<std::pair<std::string, std::optional<std::string>>> tree;
  tree.reserve(events_to_calc_chain_id_for.size());

  for (const auto& event_id : pcp::util::sorted_topologically(
           events_to_calc_chain_id_for, event_to_auth_chain)) {
    std::optional<std::string> matched_auth;
    const auto auth_it = event_to_auth_chain.find(event_id);
    const auto ev_type_it = event_to_types.find(event_id);
    if (auth_it != event_to_auth_chain.end() && ev_type_it != event_to_types.end()) {
      for (const auto& auth_id : auth_it->second) {
        const auto a_type_it = event_to_types.find(auth_id);
        if (a_type_it != event_to_types.end() &&
            a_type_it->second == ev_type_it->second) {
          if (const auto c_it = chain_map.find(auth_id); c_it != chain_map.end()) {
            existing_chains.insert(c_it->second.first);
          }
          matched_auth = auth_id;
          break;
        }
      }
    }
    tree.emplace_back(event_id, std::move(matched_auth));
  }

  std::unordered_map<std::int64_t, std::int64_t> chain_to_max_seq_no;
  if (!existing_chains.empty()) {
    std::vector<std::int64_t> existing_vec(existing_chains.begin(),
                                           existing_chains.end());
    auto [clause, args] =
        make_in_list_sql_clause(db_pool.db_engine(), "chain_id", existing_vec);
    txn.execute(
        "SELECT chain_id, MAX(sequence_number) FROM event_auth_chains WHERE " +
            clause + " GROUP BY chain_id",
        args);
    for (const auto& row : txn.fetchall()) {
      if (row.size() >= 2) {
        chain_to_max_seq_no[sql_as_int(row[0])] = sql_as_int(row[1]);
      }
    }
  }

  // Для временных новых chain_id используем отрицательные ID (-1, -2, ...),
  // затем пакетно выделяем реальные положительные ID через event_chain_id_gen.
  std::int64_t next_temp_chain_id = -1;
  std::vector<std::int64_t> unallocated_chain_ids;
  std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>>
      new_chain_tuples;

  for (const auto& [event_id, auth_event_id] : tree) {
    std::optional<std::pair<std::int64_t, std::int64_t>> existing_chain_id;
    if (auth_event_id.has_value()) {
      if (const auto it = new_chain_tuples.find(*auth_event_id);
          it != new_chain_tuples.end()) {
        existing_chain_id = it->second;
      } else if (const auto cm_it = chain_map.find(*auth_event_id);
                 cm_it != chain_map.end()) {
        existing_chain_id = cm_it->second;
      }
    }

    std::optional<std::pair<std::int64_t, std::int64_t>> new_chain_tuple;
    if (existing_chain_id.has_value()) {
      const std::int64_t proposed_id = existing_chain_id->first;
      const std::int64_t proposed_seq = existing_chain_id->second + 1;
      const auto max_it = chain_to_max_seq_no.find(proposed_id);
      if (max_it != chain_to_max_seq_no.end() && max_it->second < proposed_seq) {
        new_chain_tuple = {proposed_id, proposed_seq};
      }
    }

    if (!new_chain_tuple.has_value()) {
      const std::int64_t temp_id = next_temp_chain_id--;
      new_chain_tuple = {temp_id, 1};
      unallocated_chain_ids.push_back(temp_id);
    }

    new_chain_tuples[event_id] = *new_chain_tuple;
    chain_to_max_seq_no[new_chain_tuple->first] = new_chain_tuple->second;
  }

  std::unordered_map<std::int64_t, std::int64_t> chain_id_to_allocated_map;
  for (const std::int64_t cid : existing_chains) {
    chain_id_to_allocated_map[cid] = cid;
  }

  if (!unallocated_chain_ids.empty()) {
    const auto newly_allocated =
        event_chain_id_gen.get_next_mult_txn(txn, unallocated_chain_ids.size());
    for (std::size_t i = 0; i < unallocated_chain_ids.size(); ++i) {
      chain_id_to_allocated_map[unallocated_chain_ids[i]] = newly_allocated[i];
    }
  }

  std::unordered_map<std::string, std::pair<std::int64_t, std::int64_t>> result;
  result.reserve(new_chain_tuples.size());
  for (const auto& [event_id, pair] : new_chain_tuples) {
    result.emplace(event_id,
                   std::pair<std::int64_t, std::int64_t>{
                       chain_id_to_allocated_map.at(pair.first), pair.second});
  }
  return result;
}

// ============================================================================
// Помощники расчёта forward extremities (_get_events_which_are_prevs и т.д.)
// ============================================================================

std::vector<std::string> PersistEventsStore::_get_events_which_are_prevs(
    const std::vector<std::string>& event_ids) {
  std::vector<std::string> results;
  if (event_ids.empty()) {
    return results;
  }

  for (const auto& chunk : pcp::util::batch_iter(event_ids, 100)) {
    db_pool_->run_interaction(
        "_get_events_which_are_prevs", [&](LoggingTransaction& txn) {
          constexpr std::string_view kSql = R"(
              SELECT prev_event_id, internal_metadata
              FROM event_edges
                  INNER JOIN events USING (event_id)
                  LEFT JOIN rejections USING (event_id)
                  LEFT JOIN event_json USING (event_id)
              WHERE
                  NOT events.outlier
                  AND rejections.event_id IS NULL
                  AND )";
          auto [clause, args] = make_in_list_sql_clause(
              *database_engine_, "prev_event_id", chunk);
          txn.execute(std::string(kSql) + clause, args);
          for (const auto& row : txn.fetchall()) {
            if (row.size() < 2) {
              continue;
            }
            const auto meta = db_to_json(row[1]);
            const bool soft_failed = meta.is_object() &&
                                     meta.contains("soft_failed") &&
                                     meta["soft_failed"].is_boolean() &&
                                     meta["soft_failed"].get<bool>();
            if (!soft_failed) {
              results.push_back(sql_as_str(row[0]));
            }
          }
        });
  }

  return results;
}

std::unordered_set<std::string> PersistEventsStore::_get_prevs_before_rejected(
    const std::vector<std::string>& event_ids, bool include_soft_failed) {
  std::unordered_set<std::string> existing_prevs;
  if (event_ids.empty()) {
    return existing_prevs;
  }

  for (const auto& chunk : pcp::util::batch_iter(event_ids, 100)) {
    db_pool_->run_interaction(
        "_get_prevs_before_rejected", [&](LoggingTransaction& txn) {
          std::vector<std::string> to_recursively_check = chunk;
          while (!to_recursively_check.empty()) {
            constexpr std::string_view kSql = R"(
                SELECT
                    event_edges.event_id,
                    event_edges.prev_event_id,
                    event_json.internal_metadata,
                    rejections.event_id IS NOT NULL
                FROM event_edges
                    INNER JOIN events USING (event_id)
                    LEFT JOIN rejections USING (event_id)
                    LEFT JOIN event_json USING (event_id)
                WHERE
                    NOT events.outlier
                    AND )";

            auto [clause, args] = make_in_list_sql_clause(
                *database_engine_, "event_edges.event_id", to_recursively_check);
            txn.execute(std::string(kSql) + clause, args);

            std::vector<std::string> next_check;
            for (const auto& row : txn.fetchall()) {
              if (row.size() < 4) {
                continue;
              }
              const std::string prev_event_id = sql_as_str(row[1]);
              if (existing_prevs.contains(prev_event_id)) {
                continue;
              }
              const auto meta = db_to_json(row[2]);
              const bool soft_failed = meta.is_object() &&
                                       meta.contains("soft_failed") &&
                                       meta["soft_failed"].is_boolean() &&
                                       meta["soft_failed"].get<bool>();
              const bool rejected = sql_as_bool(row[3], false);
              if ((include_soft_failed && soft_failed) || rejected) {
                next_check.push_back(prev_event_id);
                existing_prevs.insert(prev_event_id);
              }
            }
            to_recursively_check = std::move(next_check);
          }
        });
  }

  return existing_prevs;
}

// ============================================================================
// Главная транзакция сохранения событий _persist_events_txn
// ============================================================================

void PersistEventsStore::_persist_events_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    std::vector<pcp::events::EventPersistencePair> events_and_contexts,
    bool inhibit_local_membership_updates,
    const DeltaState* state_delta_for_room,
    const std::optional<std::unordered_set<std::string>>& new_forward_extremities,
    const std::unordered_map<std::string, NewEventChainLinks>& new_event_links,
    const SlidingSyncTableChanges* sliding_sync_table_changes,
    const std::optional<std::unordered_set<std::string>>&
        new_state_dag_forward_extremities,
    const std::unordered_set<std::string>& sticky_events_to_un_soft_fail,
    const std::unordered_set<std::string>& newly_joined_servers) {
  if (events_and_contexts.empty()) {
    return;
  }

  const auto all_events_and_contexts = events_and_contexts;

  const auto min_stream_opt =
      events_and_contexts.front().first->internal_metadata().stream_ordering();
  const auto max_stream_opt =
      events_and_contexts.back().first->internal_metadata().stream_ordering();
  if (!min_stream_opt.has_value() || !max_stream_opt.has_value()) {
    throw std::logic_error(
        "Stream orderings must be assigned before _persist_events_txn");
  }
  const std::int64_t min_stream_order = *min_stream_opt;
  const std::int64_t max_stream_order = *max_stream_opt;
  const pcp::api::RoomVersion room_version =
      events_and_contexts.front().first->room_version();

  // На PostgreSQL берём FOR SHARE-блокировку на строку комнаты, чтобы
  // исключить гонку с параллельным удалением комнаты.
  if (database_engine_->is_postgres()) {
    txn.execute("SELECT room_version FROM rooms WHERE room_id = ? FOR SHARE",
                {room_id});
    if (!txn.fetchone().has_value()) {
      throw std::runtime_error("Room does not exist " + room_id);
    }
  }

  // Планируем инвалидацию кэшей после коммита транзакции для всего пакета.
  for (const auto& [event, _ctx] : events_and_contexts) {
    store_->invalidate_get_event_cache_after_txn(txn, event->event_id());
    if (const auto redacts = event->redacts(); redacts.has_value()) {
      store_->invalidate_get_event_cache_after_txn(txn, *redacts);
    }

    std::optional<std::string> relates_to;
    if (const auto rel = pcp::events::relation_from_event(*event);
        rel.has_value()) {
      relates_to = rel->parent_id;
    }

    const auto ev_stream = event->internal_metadata().stream_ordering();
    if (!ev_stream.has_value()) {
      throw std::logic_error("Event missing stream_ordering in _persist_events_txn");
    }

    store_->invalidate_caches_for_event_txn(txn,
                                            *ev_stream,
                                            event->event_id(),
                                            event->room_id(),
                                            event->type(),
                                            event->state_key(),
                                            event->redacts(),
                                            relates_to,
                                            /*backfilled=*/false,
                                            event->membership());
  }

  // Дедупликация событий внутри пакета.
  events_and_contexts =
      _filter_events_and_contexts_for_duplicates(events_and_contexts);

  _update_room_depths_txn(txn, room_id, events_and_contexts);

  // Отсеиваем уже сохранённые события и переводим бывшие outliers в ex-outliers.
  events_and_contexts = _update_outliers_txn(txn, events_and_contexts);

  // Предварительно применяем уже существующие или внутрипакетные редакции.
  events_and_contexts = _apply_existing_redaction_txn(
      txn, room_id, room_version, events_and_contexts);

  // Определяем уже сохранённые события, ставшие отредактированными этим пакетом.
  const auto confirmed_redacted_already_persisted =
      _compute_newly_redacted_event_ids_txn(
          txn, room_id, room_version, events_and_contexts);
  if (!confirmed_redacted_already_persisted.empty()) {
    if (hooks_.delete_sticky_events_txn) {
      hooks_.delete_sticky_events_txn(txn, confirmed_redacted_already_persisted);
    } else {
      default_delete_sticky_events_txn(txn, confirmed_redacted_already_persisted);
    }
  }

  _store_event_txn(txn, events_and_contexts);

  if (new_forward_extremities.has_value() && !new_forward_extremities->empty()) {
    _update_forward_extremities_txn(
        txn, room_id, *new_forward_extremities, max_stream_order);
  }

  if (new_state_dag_forward_extremities.has_value() &&
      !new_state_dag_forward_extremities->empty()) {
    _set_state_dag_extremities_txn(
        txn, room_id, *new_state_dag_forward_extremities);
  }

  _persist_transaction_ids_txn(txn, events_and_contexts);

  // Сохраняем привязки к группам состояния (event_to_state_groups / partial_state_events).
  _store_event_state_mappings_txn(txn, events_and_contexts);

  {
    std::vector<pcp::events::EventPtr> just_events;
    just_events.reserve(events_and_contexts.size());
    for (const auto& [ev, _ctx] : events_and_contexts) {
      just_events.push_back(ev);
    }
    _persist_event_auth_chain_txn(txn, just_events, new_event_links);
  }

  // Сохраняем отклонения в rejections и отфильтровываем отклонённые события.
  events_and_contexts = _store_rejected_events_txn(txn, events_and_contexts);

  // Обновляем производные таблицы метаданных для неотклонённых событий.
  _update_metadata_tables_txn(txn,
                              events_and_contexts,
                              all_events_and_contexts,
                              inhibit_local_membership_updates);

  // Обновляем current_state_events, current_state_delta_stream и таблицы Sliding Sync.
  if (state_delta_for_room != nullptr) {
    if (sliding_sync_table_changes == nullptr) {
      throw std::logic_error(
          "sliding_sync_table_changes must not be null when state_delta_for_room is set");
    }
    _update_current_state_txn(txn,
                              room_id,
                              *state_delta_for_room,
                              min_stream_order,
                              *sliding_sync_table_changes);
  }

  if (msc4354_enabled_) {
    std::vector<pcp::events::EventPtr> accepted_events;
    accepted_events.reserve(events_and_contexts.size());
    for (const auto& [ev, _ctx] : events_and_contexts) {
      accepted_events.push_back(ev);
    }
    if (hooks_.insert_sticky_events_txn) {
      hooks_.insert_sticky_events_txn(txn, accepted_events);
    } else {
      default_insert_sticky_events_txn(txn, accepted_events);
    }

    if (!sticky_events_to_un_soft_fail.empty()) {
      if (hooks_.un_soft_fail_sticky_events_txn) {
        hooks_.un_soft_fail_sticky_events_txn(txn,
                                              sticky_events_to_un_soft_fail);
      } else {
        default_un_soft_fail_sticky_events_txn(txn,
                                               sticky_events_to_un_soft_fail);
      }
    }

    if (!newly_joined_servers.empty()) {
      if (hooks_.mark_backlogged_sticky_events_for_newly_joined_servers_txn) {
        hooks_.mark_backlogged_sticky_events_for_newly_joined_servers_txn(
            txn, room_id, newly_joined_servers);
      } else {
        default_mark_backlogged_sticky_events_txn(
            txn, room_id, newly_joined_servers);
      }
    }
  }

  _update_sliding_sync_tables_with_new_persisted_events_txn(
      txn, room_id, events_and_contexts);
}

void PersistEventsStore::_persist_event_auth_chain_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPtr>& events,
    const std::unordered_map<std::string, NewEventChainLinks>& new_event_links) {
  if (!new_event_links.empty()) {
    _persist_chain_cover_index(txn, *db_pool_, new_event_links);
  }

  std::vector<SqlParams> auth_rows;
  for (const auto& event : events) {
    if (event == nullptr || !event->is_state()) {
      continue;
    }
    for (const auto& auth_id : event->auth_event_ids()) {
      auth_rows.push_back(
          SqlParams{event->event_id(), event->room_id(), auth_id});
    }
  }

  if (!auth_rows.empty()) {
    txn.simple_insert_many_txn(
        "event_auth", {"event_id", "room_id", "auth_id"}, auth_rows);
  }
}

void PersistEventsStore::_persist_transaction_ids_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  const std::int64_t inserted_ts = clock_->time_msec();
  std::vector<SqlParams> to_insert_device_id;
  for (const auto& [event, _ctx] : events_and_contexts) {
    if (event == nullptr) {
      continue;
    }
    const auto txn_id = event->internal_metadata().txn_id();
    const auto device_id = event->internal_metadata().device_id();
    if (txn_id.has_value() && device_id.has_value()) {
      to_insert_device_id.push_back(SqlParams{
          event->event_id(),
          event->room_id(),
          event->sender(),
          *device_id,
          *txn_id,
          inserted_ts,
      });
    }
  }

  if (!to_insert_device_id.empty()) {
    txn.simple_insert_many_txn(
        "event_txn_id_device_id",
        {"event_id", "room_id", "user_id", "device_id", "txn_id", "inserted_ts"},
        to_insert_device_id);
  }
}

// ============================================================================
// Обновление текущего состояния (current_state_events / Sliding Sync / профили)
// ============================================================================

void PersistEventsStore::update_current_state(
    const std::string& room_id,
    const DeltaState& state_delta,
    const SlidingSyncTableChanges& sliding_sync_table_changes) {
  if (state_delta.is_noop()) {
    return;
  }

  auto stream_guard = stream_id_gen_->get_next();
  const std::int64_t stream_ordering = stream_guard.id();

  db_pool_->run_interaction("update_current_state", [&](LoggingTransaction& txn) {
    _update_current_state_txn(
        txn, room_id, state_delta, stream_ordering, sliding_sync_table_changes);
  });
}

void PersistEventsStore::_update_current_state_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const DeltaState& delta_state,
    std::int64_t stream_id,
    const SlidingSyncTableChanges& sliding_sync_table_changes) {
  const auto& to_delete = delta_state.to_delete;
  const auto& to_insert = delta_state.to_insert;

  if (room_id != sliding_sync_table_changes.room_id) {
    throw std::invalid_argument(
        "room_id mismatch between _update_current_state_txn and sliding_sync_table_changes");
  }

  std::unordered_set<std::string> members_to_cache_bust;
  for (const auto& [etype, skey] : to_delete) {
    if (etype == pcp::api::EventTypes::Member) {
      members_to_cache_bust.insert(skey);
    }
  }
  for (const auto& [skey_pair, _ev_id] : to_insert) {
    if (skey_pair.first == pcp::api::EventTypes::Member) {
      members_to_cache_bust.insert(skey_pair.second);
    }
  }

  if (delta_state.no_longer_in_room) {
    _upsert_room_version_txn(txn, room_id);

    txn.execute(
        "INSERT INTO current_state_delta_stream"
        " (stream_id, instance_name, room_id, type, state_key, event_id, prev_event_id)"
        " SELECT ?, ?, room_id, type, state_key, NULL, event_id"
        " FROM current_state_events"
        " WHERE room_id = ?",
        {stream_id, instance_name_, room_id});

    const auto users_in_room =
        hooks_.get_users_in_room_txn
            ? hooks_.get_users_in_room_txn(txn, room_id)
            : default_get_users_in_room_txn(txn, room_id);
    members_to_cache_bust.insert(users_in_room.begin(), users_in_room.end());

    txn.simple_delete_txn("current_state_events",
                          SqlKeyValues{{"room_id", room_id}});
    txn.simple_delete_txn("sliding_sync_joined_rooms",
                          SqlKeyValues{{"room_id", room_id}});
  } else {
    // Записываем дельты в current_state_delta_stream до изменения current_state_events.
    std::vector<SqlParams> delta_batch;
    std::vector<SqlParams> delete_batch;
    delta_batch.reserve(to_delete.size() + to_insert.size());
    delete_batch.reserve(to_delete.size() + to_insert.size());

    auto push_delta_and_delete = [&](const std::string& etype,
                                     const std::string& skey) {
      SqlValue new_ev_id = SQL_NULL;
      if (const auto it = to_insert.find({etype, skey}); it != to_insert.end()) {
        new_ev_id = it->second;
      }
      delta_batch.push_back(SqlParams{
          stream_id,
          instance_name_,
          room_id,
          etype,
          skey,
          std::move(new_ev_id),
          room_id,
          etype,
          skey,
      });
      delete_batch.push_back(SqlParams{room_id, etype, skey});
    };

    for (const auto& [etype, skey] : to_delete) {
      push_delta_and_delete(etype, skey);
    }
    for (const auto& [skey_pair, _ev_id] : to_insert) {
      push_delta_and_delete(skey_pair.first, skey_pair.second);
    }

    if (!delta_batch.empty()) {
      txn.execute_batch(
          "INSERT INTO current_state_delta_stream"
          " (stream_id, instance_name, room_id, type, state_key, event_id, prev_event_id)"
          " SELECT ?, ?, ?, ?, ?, ?, ("
          "   SELECT event_id FROM current_state_events"
          "   WHERE room_id = ? AND type = ? AND state_key = ?"
          " )",
          delta_batch);

      txn.execute_batch(
          "DELETE FROM current_state_events"
          " WHERE room_id = ? AND type = ? AND state_key = ?",
          delete_batch);
    }

    if (!to_insert.empty()) {
      std::vector<SqlParams> insert_batch;
      insert_batch.reserve(to_insert.size());
      for (const auto& [skey_pair, ev_id] : to_insert) {
        insert_batch.push_back(SqlParams{
            room_id,
            skey_pair.first,
            skey_pair.second,
            ev_id,
            ev_id,
            ev_id,
        });
      }
      txn.execute_batch(
          "INSERT INTO current_state_events"
          " (room_id, type, state_key, event_id, membership, event_stream_ordering)"
          " VALUES ("
          "   ?, ?, ?, ?,"
          "   (SELECT membership FROM room_memberships WHERE event_id = ?),"
          "   (SELECT stream_ordering FROM events WHERE event_id = ?)"
          " )",
          insert_batch);
    }

    // Обновление столбцов состояния в sliding_sync_joined_rooms.
    const auto joined_cols =
        sliding_sync_table_changes.joined_room_updates.to_column_values();
    if (!joined_cols.empty()) {
      std::ostringstream cols_sql;
      std::ostringstream placeholders_sql;
      std::ostringstream update_sql;
      SqlParams args;
      args.reserve(3 + joined_cols.size());
      args.emplace_back(room_id);
      args.emplace_back(room_id);
      args.emplace_back(
          sliding_sync_table_changes.joined_room_bump_stamp_to_fully_insert
                  .has_value()
              ? SqlValue(*sliding_sync_table_changes
                              .joined_room_bump_stamp_to_fully_insert)
              : SqlValue(SQL_NULL));

      for (std::size_t i = 0; i < joined_cols.size(); ++i) {
        if (i > 0) {
          cols_sql << ", ";
          placeholders_sql << ", ";
          update_sql << ", ";
        }
        cols_sql << joined_cols[i].first;
        placeholders_sql << "?";
        update_sql << joined_cols[i].first << " = EXCLUDED."
                   << joined_cols[i].first;
        args.push_back(joined_cols[i].second);
      }

      const std::string sql =
          "INSERT INTO sliding_sync_joined_rooms"
          " (room_id, event_stream_ordering, bump_stamp, " +
          cols_sql.str() +
          ") VALUES ("
          " ?, (SELECT stream_ordering FROM events WHERE room_id = ?"
          "     ORDER BY stream_ordering DESC LIMIT 1), ?, " +
          placeholders_sql.str() +
          ") ON CONFLICT (room_id) DO UPDATE SET " + update_sql.str();
      txn.execute(sql, args);
    }
  }

  // Обновление local_current_membership независимо от no_longer_in_room.
  if (!to_delete.empty() || !to_insert.empty()) {
    std::vector<SqlParams> local_del_batch;
    for (const auto& [etype, skey] : to_delete) {
      if (etype == pcp::api::EventTypes::Member && is_mine_id(skey)) {
        local_del_batch.push_back(SqlParams{room_id, skey});
      }
    }
    for (const auto& [skey_pair, _ev_id] : to_insert) {
      if (skey_pair.first == pcp::api::EventTypes::Member &&
          is_mine_id(skey_pair.second)) {
        local_del_batch.push_back(SqlParams{room_id, skey_pair.second});
      }
    }
    if (!local_del_batch.empty()) {
      txn.execute_batch(
          "DELETE FROM local_current_membership WHERE room_id = ? AND user_id = ?",
          local_del_batch);
    }
  }

  if (!to_insert.empty()) {
    std::vector<SqlParams> local_ins_batch;
    for (const auto& [skey_pair, ev_id] : to_insert) {
      if (skey_pair.first == pcp::api::EventTypes::Member &&
          is_mine_id(skey_pair.second)) {
        local_ins_batch.push_back(
            SqlParams{room_id, skey_pair.second, ev_id, ev_id, ev_id});
      }
    }
    if (!local_ins_batch.empty()) {
      txn.execute_batch(
          "INSERT INTO local_current_membership"
          " (room_id, user_id, event_id, membership, event_stream_ordering)"
          " VALUES ("
          "   ?, ?, ?,"
          "   (SELECT membership FROM room_memberships WHERE event_id = ?),"
          "   (SELECT stream_ordering FROM events WHERE event_id = ?)"
          " )",
          local_ins_batch);
    }
  }

  // Удаление записей в sliding_sync_membership_snapshots (при state reset).
  if (!sliding_sync_table_changes.to_delete_membership_snapshots.empty()) {
    txn.simple_delete_many_txn(
        "sliding_sync_membership_snapshots",
        "user_id",
        strings_to_params(
            sliding_sync_table_changes.to_delete_membership_snapshots),
        SqlKeyValues{{"room_id", room_id}});
  }

  // Upsert записей в sliding_sync_membership_snapshots.
  if (!sliding_sync_table_changes.to_insert_membership_snapshots.empty()) {
    const auto shared_cols =
        sliding_sync_table_changes.membership_snapshot_shared_insert_values
            .to_column_values();

    std::ostringstream extra_cols;
    std::ostringstream extra_placeholders;
    std::ostringstream extra_updates;
    for (const auto& [col_name, _val] : shared_cols) {
      extra_cols << ", " << col_name;
      extra_placeholders << ", ?";
      extra_updates << ", " << col_name << " = EXCLUDED." << col_name;
    }

    const std::string sql =
        "INSERT INTO sliding_sync_membership_snapshots"
        " (room_id, user_id, sender, membership_event_id, membership,"
        "  forgotten, event_stream_ordering, event_instance_name" +
        extra_cols.str() +
        ") VALUES ("
        " ?, ?, ?, ?, ?, ?,"
        " (SELECT stream_ordering FROM events WHERE event_id = ?),"
        " (SELECT COALESCE(instance_name, 'master') FROM events WHERE event_id = ?)" +
        extra_placeholders.str() +
        ") ON CONFLICT (room_id, user_id) DO UPDATE SET"
        " sender = EXCLUDED.sender,"
        " membership_event_id = EXCLUDED.membership_event_id,"
        " membership = EXCLUDED.membership,"
        " forgotten = EXCLUDED.forgotten,"
        " event_stream_ordering = EXCLUDED.event_stream_ordering,"
        " event_instance_name = EXCLUDED.event_instance_name" +
        extra_updates.str();

    std::vector<SqlParams> batch;
    batch.reserve(
        sliding_sync_table_changes.to_insert_membership_snapshots.size());
    for (const auto& info :
         sliding_sync_table_changes.to_insert_membership_snapshots) {
      SqlParams row_args;
      row_args.reserve(8 + shared_cols.size());
      row_args.emplace_back(room_id);
      row_args.emplace_back(info.user_id);
      row_args.emplace_back(info.sender);
      row_args.emplace_back(info.membership_event_id);
      row_args.emplace_back(info.membership);
      row_args.emplace_back(std::int64_t{0});
      row_args.emplace_back(info.membership_event_id);
      row_args.emplace_back(info.membership_event_id);
      for (const auto& [_col, val] : shared_cols) {
        row_args.push_back(val);
      }
      batch.push_back(std::move(row_args));
    }

    txn.execute_batch(sql, batch);
  }

  // Продвигаем потоковые кэши после коммита транзакции.
  EventsWorkerStore* store_ptr = store_;
  txn.call_after([store_ptr, room_id, stream_id]() {
    store_ptr->curr_state_delta_stream_cache().entity_has_changed(room_id,
                                                                  stream_id);
  });

  std::vector<std::string> members_vec(members_to_cache_bust.begin(),
                                       members_to_cache_bust.end());
  for (const auto& uid : members_vec) {
    txn.call_after([store_ptr, uid, stream_id]() {
      store_ptr->membership_stream_cache().entity_has_changed(uid, stream_id);
    });
  }

  store_->invalidate_state_caches_and_stream_txn(txn, room_id, members_vec);

  // Уведомляем подсистему списков устройств об удалённых пользователях,
  // чьё членство в комнате изменилось.
  if (hooks_.handle_potentially_left_users_txn) {
    std::unordered_set<std::string> remote_members;
    for (const auto& m : members_to_cache_bust) {
      if (!is_mine_id(m)) {
        remote_members.insert(m);
      }
    }
    if (!remote_members.empty()) {
      hooks_.handle_potentially_left_users_txn(txn, remote_members);
    }
  }

  // Поток обновлений профилей (include_profile_updates_in_sync).
  if (include_profile_updates_in_sync_) {
    std::unordered_set<std::string> profile_update_additions;
    std::unordered_set<std::string> profile_update_leaves(
        sliding_sync_table_changes.to_delete_membership_snapshots.begin(),
        sliding_sync_table_changes.to_delete_membership_snapshots.end());

    for (const auto& c :
         sliding_sync_table_changes.to_insert_membership_snapshots) {
      if (!is_mine_id(c.user_id)) {
        continue;
      }
      if (c.membership == pcp::api::Membership::JOIN) {
        profile_update_additions.insert(c.user_id);
      } else {
        profile_update_leaves.insert(c.user_id);
      }
    }

    if (!profile_update_additions.empty() &&
        hooks_.record_profile_updates_for_user_joined_room_txn) {
      hooks_.record_profile_updates_for_user_joined_room_txn(
          txn, room_id, profile_update_additions);
    }
    for (const auto& uid : profile_update_leaves) {
      _record_profile_updates_for_user_left_room_txn(
          txn, pcp::types::UserID::from_string(uid), room_id);
    }
  }
}

void PersistEventsStore::_record_profile_updates_for_user_left_room_txn(
    LoggingTransaction& txn,
    const pcp::types::UserID& user_id,
    const std::string& room_id) {
  const auto room_member_vals = txn.simple_select_onecol_txn(
      "local_current_membership",
      SqlKeyValues{
          {"membership", std::string(pcp::api::Membership::JOIN)},
          {"room_id", room_id},
      },
      "user_id");

  std::unordered_set<std::string> room_members;
  room_members.reserve(room_member_vals.size());
  for (const auto& v : room_member_vals) {
    room_members.insert(sql_as_str(v));
  }

  const std::string user_id_str = user_id.to_string();
  const auto users_sharing_rooms =
      hooks_.do_users_share_a_room_txn
          ? hooks_.do_users_share_a_room_txn(txn, user_id_str, room_members)
          : default_do_users_share_a_room_txn(txn, user_id_str, room_members);

  std::unordered_set<std::string> users_no_longer_sharing_rooms;
  for (const auto& member : room_members) {
    if (!users_sharing_rooms.contains(member)) {
      users_no_longer_sharing_rooms.insert(member);
    }
  }

  if (users_no_longer_sharing_rooms.empty()) {
    return;
  }

  std::vector<std::string> no_share_vec(users_no_longer_sharing_rooms.begin(),
                                        users_no_longer_sharing_rooms.end());
  auto [user_clause, user_args] =
      make_in_list_sql_clause(txn.database_engine(), "user_id", no_share_vec);

  // Очищаем старые строки обновлений профиля от ушедшего пользователя для остальных.
  {
    SqlParams params = user_args;
    params.emplace_back(user_id_str);
    txn.execute(
        "DELETE FROM profile_updates_per_user WHERE " + user_clause +
            " AND stream_id IN ("
            "   SELECT stream_id FROM profile_updates WHERE user_id = ?"
            " )",
        params);
  }

  if (hooks_.record_profile_updates_txn) {
    hooks_.record_profile_updates_txn(txn,
                                      {user_id_str},
                                      pcp::api::ProfileUpdateAction::LEFT_ROOM,
                                      {},
                                      users_no_longer_sharing_rooms);
  }

  // Симметрично: очищаем старые строки для самого ушедшего пользователя.
  {
    SqlParams params;
    params.reserve(1 + user_args.size());
    params.emplace_back(user_id_str);
    params.insert(params.end(), user_args.begin(), user_args.end());
    txn.execute(
        "DELETE FROM profile_updates_per_user WHERE user_id = ?"
        " AND stream_id IN ("
        "   SELECT stream_id FROM profile_updates WHERE " +
            user_clause + " )",
        params);
  }

  if (hooks_.record_profile_updates_txn) {
    hooks_.record_profile_updates_txn(txn,
                                      users_no_longer_sharing_rooms,
                                      pcp::api::ProfileUpdateAction::LEFT_ROOM,
                                      {},
                                      {user_id_str});
  }
}

pcp::types::MutableStateMap<std::string>
PersistEventsStore::_get_relevant_sliding_sync_current_state_event_ids_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  std::vector<SqlRow> tuples;
  tuples.reserve(SLIDING_SYNC_RELEVANT_STATE_SET.size());
  for (const auto& [etype, skey] : SLIDING_SYNC_RELEVANT_STATE_SET) {
    tuples.push_back(SqlRow{std::string(etype), std::string(skey)});
  }

  auto [tuple_clause, tuple_args] = make_tuple_in_list_sql_clause(
      txn.database_engine(), {"type", "state_key"}, tuples);

  SqlParams args;
  args.reserve(1 + tuple_args.size());
  args.emplace_back(room_id);
  args.insert(args.end(), tuple_args.begin(), tuple_args.end());

  txn.execute(
      "SELECT c.event_id, c.type, c.state_key"
      " FROM current_state_events AS c"
      " WHERE c.room_id = ? AND " +
          tuple_clause,
      args);

  pcp::types::MutableStateMap<std::string> current_state_map;
  for (const auto& row : txn.fetchall()) {
    if (row.size() >= 3) {
      current_state_map.emplace(
          pcp::types::StateKey{sql_as_str(row[1]), sql_as_str(row[2])},
          sql_as_str(row[0]));
    }
  }
  return current_state_map;
}

SlidingSyncStateInsertValues
PersistEventsStore::_get_sliding_sync_insert_values_from_state_map(
    const pcp::types::StateMap<pcp::events::EventPtr>& state_map) {
  SlidingSyncStateInsertValues result;

  for (const auto& [state_key, event] : state_map) {
    if (event == nullptr) {
      continue;
    }
    const auto& content = event->content();

    if (state_key.first == pcp::api::EventTypes::Create &&
        state_key.second.empty()) {
      const auto it =
          content.find(std::string(pcp::api::EventContentFields::ROOM_TYPE));
      if (it == content.end() || it->is_null()) {
        result.room_type =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                std::nullopt);
      } else if (it->is_string() &&
                 !contains_null_byte(it->get_ref<const std::string&>())) {
        result.room_type =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                it->get<std::string>());
      }
    } else if (state_key.first == pcp::api::EventTypes::RoomEncryption &&
               state_key.second.empty()) {
      const auto it = content.find(
          std::string(pcp::api::EventContentFields::ENCRYPTION_ALGORITHM));
      const bool is_enc = (it != content.end() && !it->is_null());
      result.is_encrypted =
          pcp::util::AllowMissing<std::optional<bool>>::some(is_enc);
    } else if (state_key.first == pcp::api::EventTypes::Name &&
               state_key.second.empty()) {
      const auto it =
          content.find(std::string(pcp::api::EventContentFields::ROOM_NAME));
      if (it == content.end() || it->is_null()) {
        result.room_name =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                std::nullopt);
      } else if (it->is_string() &&
                 !contains_null_byte(it->get_ref<const std::string&>())) {
        result.room_name =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                it->get<std::string>());
      }
    } else if (state_key.first == pcp::api::EventTypes::Tombstone &&
               state_key.second.empty()) {
      const auto it = content.find(
          std::string(pcp::api::EventContentFields::TOMBSTONE_SUCCESSOR_ROOM));
      if (it == content.end() || it->is_null()) {
        result.tombstone_successor_room_id =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                std::nullopt);
      } else if (it->is_string() &&
                 !contains_null_byte(it->get_ref<const std::string&>())) {
        result.tombstone_successor_room_id =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                it->get<std::string>());
      }
    } else {
      throw std::logic_error(
          "Unexpected event outside SLIDING_SYNC_RELEVANT_STATE_SET: (" +
          state_key.first + ", " + state_key.second + ") " + event->event_id());
    }
  }

  return result;
}

SlidingSyncMembershipSnapshotSharedInsertValues
PersistEventsStore::_get_sliding_sync_insert_values_from_stripped_state(
    const std::optional<std::vector<pcp::Json>>& unsigned_stripped_state_events) {
  SlidingSyncMembershipSnapshotSharedInsertValues out;

  auto set_unknown_state = [&out]() {
    out.has_known_state =
        pcp::util::AllowMissing<std::optional<bool>>::some(false);
    out.room_type =
        pcp::util::AllowMissing<std::optional<std::string>>::some(std::nullopt);
    out.room_name =
        pcp::util::AllowMissing<std::optional<std::string>>::some(std::nullopt);
    out.is_encrypted =
        pcp::util::AllowMissing<std::optional<bool>>::some(false);
  };

  if (!unsigned_stripped_state_events.has_value()) {
    set_unknown_state();
    return out;
  }

  pcp::types::MutableStateMap<pcp::events::StrippedStateEvent> stripped_map;
  for (const auto& raw_ev : *unsigned_stripped_state_events) {
    if (auto parsed = pcp::events::StrippedStateEvent::from_json_dict(raw_ev);
        parsed.has_value()) {
      pcp::types::StateKey skey{parsed->type, parsed->state_key};
      stripped_map.insert_or_assign(std::move(skey), std::move(*parsed));
    }
  }

  const auto create_it =
      stripped_map.find({std::string(pcp::api::EventTypes::Create), ""});
  if (create_it == stripped_map.end()) {
    set_unknown_state();
    return out;
  }

  out.has_known_state =
      pcp::util::AllowMissing<std::optional<bool>>::some(true);

  // room_type
  {
    const auto& content = create_it->second.content;
    const auto it =
        content.find(std::string(pcp::api::EventContentFields::ROOM_TYPE));
    if (it == content.end() || it->is_null()) {
      out.room_type =
          pcp::util::AllowMissing<std::optional<std::string>>::some(
              std::nullopt);
    } else if (it->is_string() &&
               !contains_null_byte(it->get_ref<const std::string&>())) {
      out.room_type =
          pcp::util::AllowMissing<std::optional<std::string>>::some(
              it->get<std::string>());
    }
  }

  // is_encrypted
  {
    bool encrypted = false;
    if (const auto enc_it = stripped_map.find(
            {std::string(pcp::api::EventTypes::RoomEncryption), ""});
        enc_it != stripped_map.end()) {
      const auto alg_it = enc_it->second.content.find(
          std::string(pcp::api::EventContentFields::ENCRYPTION_ALGORITHM));
      encrypted = (alg_it != enc_it->second.content.end() && !alg_it->is_null());
    }
    out.is_encrypted =
        pcp::util::AllowMissing<std::optional<bool>>::some(encrypted);
  }

  // room_name
  {
    const auto name_it =
        stripped_map.find({std::string(pcp::api::EventTypes::Name), ""});
    if (name_it == stripped_map.end()) {
      out.room_name =
          pcp::util::AllowMissing<std::optional<std::string>>::some(
              std::nullopt);
    } else {
      const auto it = name_it->second.content.find(
          std::string(pcp::api::EventContentFields::ROOM_NAME));
      if (it == name_it->second.content.end() || it->is_null()) {
        out.room_name =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                std::nullopt);
      } else if (it->is_string() &&
                 !contains_null_byte(it->get_ref<const std::string&>())) {
        out.room_name =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                it->get<std::string>());
      }
    }
  }

  // tombstone_successor_room_id
  {
    const auto tomb_it =
        stripped_map.find({std::string(pcp::api::EventTypes::Tombstone), ""});
    if (tomb_it == stripped_map.end()) {
      out.tombstone_successor_room_id =
          pcp::util::AllowMissing<std::optional<std::string>>::some(
              std::nullopt);
    } else {
      const auto it = tomb_it->second.content.find(
          std::string(pcp::api::EventContentFields::TOMBSTONE_SUCCESSOR_ROOM));
      if (it == tomb_it->second.content.end() || it->is_null()) {
        out.tombstone_successor_room_id =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                std::nullopt);
      } else if (it->is_string() &&
                 !contains_null_byte(it->get_ref<const std::string&>())) {
        out.tombstone_successor_room_id =
            pcp::util::AllowMissing<std::optional<std::string>>::some(
                it->get<std::string>());
      }
    }
  }

  return out;
}

void PersistEventsStore::_update_sliding_sync_tables_with_new_persisted_events_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  if (events_and_contexts.empty()) {
    return;
  }

  const auto max_stream_opt =
      events_and_contexts.back().first->internal_metadata().stream_ordering();
  if (!max_stream_opt.has_value()) {
    throw std::logic_error(
        "Persisted event missing stream_ordering in Sliding Sync update");
  }
  const std::int64_t max_stream_ordering = *max_stream_opt;

  // Для backfilled-событий (отрицательный stream_ordering) таблицу не обновляем.
  if (max_stream_ordering < 0) {
    return;
  }

  std::optional<std::int64_t> max_bump_stamp;
  for (auto it = events_and_contexts.rbegin(); it != events_and_contexts.rend();
       ++it) {
    const auto& ev = it->first;
    if (ev->room_id() != room_id) {
      throw std::logic_error("All events in batch must belong to room_id");
    }
    if (is_sliding_sync_default_bump_event_type(ev->type())) {
      const auto so = ev->internal_metadata().stream_ordering();
      if (!so.has_value()) {
        throw std::logic_error("Bump event missing stream_ordering");
      }
      max_bump_stamp = *so;
      break;
    }
  }

  const SqlValue bump_sql =
      max_bump_stamp.has_value() ? SqlValue(*max_bump_stamp) : SqlValue(SQL_NULL);

  txn.execute(
      "UPDATE sliding_sync_joined_rooms SET"
      " event_stream_ordering = CASE"
      "   WHEN event_stream_ordering IS NULL OR event_stream_ordering < ? THEN ?"
      "   ELSE event_stream_ordering"
      " END,"
      " bump_stamp = CASE"
      "   WHEN bump_stamp IS NULL OR bump_stamp < ? THEN ?"
      "   ELSE bump_stamp"
      " END"
      " WHERE room_id = ?",
      {max_stream_ordering, max_stream_ordering, bump_sql, bump_sql, room_id});
}

void PersistEventsStore::_upsert_room_version_txn(LoggingTransaction& txn,
                                                  const std::string& room_id) {
  txn.execute(
      "SELECT json FROM event_json"
      " INNER JOIN current_state_events USING (room_id, event_id)"
      " WHERE room_id = ? AND type = ? AND state_key = ?",
      {room_id, std::string(pcp::api::EventTypes::Create), std::string("")});
  const auto row = txn.fetchone();
  if (!row.has_value() || row->empty()) {
    return;
  }

  const auto event_json = db_to_json((*row)[0]);
  std::optional<std::string> creator;
  std::string room_version_id(pcp::api::RoomVersion::V1.identifier);
  if (event_json.is_object()) {
    if (const auto cit = event_json.find("content");
        cit != event_json.end() && cit->is_object()) {
      if (const auto cr = cit->find("creator");
          cr != cit->end() && cr->is_string()) {
        creator = cr->get<std::string>();
      }
      if (const auto rv = cit->find("room_version");
          rv != cit->end() && rv->is_string()) {
        room_version_id = rv->get<std::string>();
      }
    }
  }

  txn.simple_upsert_txn(
      "rooms",
      SqlKeyValues{{"room_id", room_id}},
      SqlKeyValues{{"room_version", room_version_id}},
      SqlKeyValues{
          {"is_public", false},
          {"creator",
           creator.has_value() ? SqlValue(*creator) : SqlValue(SQL_NULL)},
      });
}

// ============================================================================
// Экстремумы, глубина комнаты, дедупликация, outliers и редакции
// ============================================================================

void PersistEventsStore::_update_forward_extremities_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::unordered_set<std::string>& new_forward_extremities,
    std::int64_t max_stream_order) {
  txn.simple_delete_txn("event_forward_extremities",
                        SqlKeyValues{{"room_id", room_id}});

  std::vector<SqlParams> ext_rows;
  std::vector<SqlParams> stream_ext_rows;
  ext_rows.reserve(new_forward_extremities.size());
  stream_ext_rows.reserve(new_forward_extremities.size());

  for (const auto& ev_id : new_forward_extremities) {
    ext_rows.push_back(SqlParams{ev_id, room_id});
    stream_ext_rows.push_back(SqlParams{room_id, ev_id, max_stream_order});
  }

  if (!ext_rows.empty()) {
    txn.simple_insert_many_txn(
        "event_forward_extremities", {"event_id", "room_id"}, ext_rows);
    txn.simple_insert_many_txn(
        "stream_ordering_to_exterm",
        {"room_id", "event_id", "stream_ordering"},
        stream_ext_rows);
  }
}

void PersistEventsStore::_set_state_dag_extremities_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::unordered_set<std::string>& new_extrems) {
  txn.simple_delete_txn("msc4242_state_dag_forward_extremities",
                        SqlKeyValues{{"room_id", room_id}});
  if (new_extrems.empty()) {
    return;
  }
  std::vector<SqlParams> rows;
  rows.reserve(new_extrems.size());
  for (const auto& ev_id : new_extrems) {
    rows.push_back(SqlParams{room_id, ev_id});
  }
  txn.simple_insert_many_txn(
      "msc4242_state_dag_forward_extremities", {"room_id", "event_id"}, rows);
}

std::vector<pcp::events::EventPersistencePair>
PersistEventsStore::_filter_events_and_contexts_for_duplicates(
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  // Сохраняем порядок вставки (как OrderedDict в Python): если для одного
  // event_id сначала шёл outlier, а затем non-outlier, переносим non-outlier в конец.
  std::vector<std::string> order;
  order.reserve(events_and_contexts.size());
  std::unordered_map<std::string, pcp::events::EventPersistencePair> chosen;
  chosen.reserve(events_and_contexts.size());

  for (const auto& ec : events_and_contexts) {
    const std::string& eid = ec.first->event_id();
    auto it = chosen.find(eid);
    if (it != chosen.end()) {
      if (!ec.first->internal_metadata().is_outlier() &&
          it->second.first->internal_metadata().is_outlier()) {
        order.erase(std::remove(order.begin(), order.end(), eid), order.end());
        order.push_back(eid);
        it->second = ec;
      }
    } else {
      order.push_back(eid);
      chosen.emplace(eid, ec);
    }
  }

  std::vector<pcp::events::EventPersistencePair> out;
  out.reserve(order.size());
  for (const auto& eid : order) {
    out.push_back(std::move(chosen.at(eid)));
  }
  return out;
}

void PersistEventsStore::_update_room_depths_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  std::optional<std::int64_t> stream_ordering;
  std::int64_t depth_update = 0;

  for (const auto& [event, context] : events_and_contexts) {
    const auto so = event->internal_metadata().stream_ordering();
    if (!so.has_value()) {
      throw std::logic_error(
          "Event missing stream_ordering in _update_room_depths_txn");
    }
    if (*so >= 0) {
      if (!stream_ordering.has_value()) {
        stream_ordering = *so;
      } else {
        stream_ordering = std::max(*stream_ordering, *so);
      }
    }

    if (!event->internal_metadata().is_outlier() &&
        !(context && context->rejected.has_value())) {
      depth_update = std::max(event->depth(), depth_update);
    }
  }

  if (stream_ordering.has_value()) {
    EventsWorkerStore* store_ptr = store_;
    const std::int64_t so_val = *stream_ordering;
    txn.call_after([store_ptr, room_id, so_val]() {
      store_ptr->events_stream_cache().entity_has_changed(room_id, so_val);
    });
  }

  _update_min_depth_for_room_txn(txn, room_id, depth_update);
}

std::vector<pcp::events::EventPersistencePair>
PersistEventsStore::_update_outliers_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  if (events_and_contexts.empty()) {
    return {};
  }

  SqlParams ev_ids;
  ev_ids.reserve(events_and_contexts.size());
  for (const auto& [ev, _ctx] : events_and_contexts) {
    ev_ids.emplace_back(ev->event_id());
  }

  const auto rows = txn.simple_select_many_txn(
      "events", "event_id", ev_ids, SqlKeyValues{}, {"event_id", "outlier"});

  std::unordered_map<std::string, bool> have_persisted;
  have_persisted.reserve(rows.size());
  for (const auto& r : rows) {
    if (r.size() >= 2) {
      have_persisted.emplace(sql_as_str(r[0]), sql_as_bool(r[1], false));
    }
  }

  auto log = persist_events_logger();
  std::unordered_set<std::string> to_remove;

  for (const auto& [event, context] : events_and_contexts) {
    const auto it = have_persisted.find(event->event_id());
    if (it == have_persisted.end()) {
      continue;
    }

    const bool outlier_persisted = it->second;
    to_remove.insert(event->event_id());

    if (context && context->rejected.has_value()) {
      continue;
    }

    if (!event->internal_metadata().is_outlier() && outlier_persisted) {
      log->infof(
          "_update_outliers_txn: Updating state for ex-outlier event %s",
          event->event_id().c_str());

      _store_event_state_mappings_txn(txn, {{event, context}});

      const auto stream_order = event->internal_metadata().stream_ordering();
      const auto state_group_id =
          context ? context->state_group() : std::nullopt;

      txn.simple_insert_txn(
          "ex_outlier_stream",
          SqlKeyValues{
              {"event_stream_ordering",
               stream_order.has_value() ? SqlValue(*stream_order)
                                        : SqlValue(SQL_NULL)},
              {"event_id", event->event_id()},
              {"state_group",
               state_group_id.has_value() ? SqlValue(*state_group_id)
                                          : SqlValue(SQL_NULL)},
              {"instance_name", instance_name_},
          });

      txn.execute("UPDATE events SET outlier = FALSE WHERE event_id = ?",
                  {event->event_id()});

      _update_backward_extremeties(txn, {event});

      if (msc4354_enabled_ && event->sticky_duration().has_value()) {
        if (hooks_.insert_sticky_events_txn) {
          hooks_.insert_sticky_events_txn(txn, {event});
        } else {
          default_insert_sticky_events_txn(txn, {event});
        }
      }
    }
  }

  std::vector<pcp::events::EventPersistencePair> remaining;
  remaining.reserve(events_and_contexts.size());
  for (const auto& ec : events_and_contexts) {
    if (!to_remove.contains(ec.first->event_id())) {
      remaining.push_back(ec);
    }
  }
  return remaining;
}

std::vector<pcp::events::EventPersistencePair>
PersistEventsStore::_apply_existing_redaction_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const pcp::api::RoomVersion& room_version,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  std::unordered_set<std::string> event_ids;
  std::unordered_map<std::string, pcp::events::EventPtr> events_by_id;

  for (const auto& [ev, _ctx] : events_and_contexts) {
    if (ev->room_id() != room_id) {
      throw std::logic_error(
          "All events in _apply_existing_redaction_txn must match room_id");
    }
    events_by_id.emplace(ev->event_id(), ev);
    if (ev->type() != pcp::api::EventTypes::Redaction) {
      event_ids.insert(ev->event_id());
    }
  }

  if (event_ids.empty()) {
    return events_and_contexts;
  }

  std::vector<RedactionInfo> candidate_redactions;

  // 1. Уже сохранённые в БД редакции, затрагивающие события этого пакета.
  {
    std::vector<std::string> ids_vec(event_ids.begin(), event_ids.end());
    auto [in_clause, in_args] =
        make_in_list_sql_clause(txn.database_engine(), "redactions.redacts", ids_vec);
    SqlParams params;
    params.reserve(1 + in_args.size());
    params.emplace_back(room_id);
    params.insert(params.end(), in_args.begin(), in_args.end());

    txn.execute(
        "SELECT redactions.event_id, redactions.redacts,"
        "       redaction_events.sender, redactions.recheck"
        " FROM redactions"
        " INNER JOIN events AS redaction_events"
        "   ON redactions.event_id = redaction_events.event_id"
        "  AND redaction_events.room_id = ?"
        " WHERE " +
            in_clause,
        params);

    for (const auto& row : txn.fetchall()) {
      if (row.size() >= 4) {
        candidate_redactions.push_back(RedactionInfo{
            .event_id = sql_as_str(row[0]),
            .redacts_event_id = sql_as_str(row[1]),
            .event_sender = sql_as_str(row[2]),
            .event_needs_v3_recheck = sql_as_bool(row[3], false),
        });
      }
    }
  }

  // 2. Редакции внутри этого же пакета.
  for (const auto& [ev, ctx] : events_and_contexts) {
    const auto redacts = ev->redacts();
    if (ev->type() == pcp::api::EventTypes::Redaction && redacts.has_value() &&
        event_ids.contains(*redacts) && !(ctx && ctx->rejected.has_value())) {
      candidate_redactions.push_back(RedactionInfo{
          .event_id = ev->event_id(),
          .redacts_event_id = *redacts,
          .event_sender = ev->sender(),
          .event_needs_v3_recheck =
              ev->internal_metadata().need_to_check_redaction(),
      });
    }
  }

  auto log = persist_events_logger();
  std::unordered_map<std::string, std::string> redacted_event_id_map;

  for (const auto& redaction : candidate_redactions) {
    if (redacted_event_id_map.contains(redaction.redacts_event_id)) {
      continue;
    }
    const auto& event = events_by_id.at(redaction.redacts_event_id);

    if (redaction.event_needs_v3_recheck &&
        room_version.event_format != pcp::api::EventFormatVersions::ROOM_V1_V2) {
      if (pcp::types::get_domain_from_id(redaction.event_sender) !=
          pcp::types::get_domain_from_id(event->sender())) {
        log->debugf(
            "redaction of %s by %s skipped as it required a v3 recheck and "
            "sender servers differ: %s != %s",
            redaction.redacts_event_id.c_str(),
            redaction.event_id.c_str(),
            redaction.event_sender.c_str(),
            event->sender().c_str());
        continue;
      }
    }

    redacted_event_id_map.emplace(redaction.redacts_event_id,
                                  redaction.event_id);
    log->debugf("%s redacted at persistence time by %s",
                redaction.redacts_event_id.c_str(),
                redaction.event_id.c_str());
  }

  std::vector<pcp::events::EventPersistencePair> out;
  out.reserve(events_and_contexts.size());
  for (const auto& [event, context] : events_and_contexts) {
    if (const auto it = redacted_event_id_map.find(event->event_id());
        it != redacted_event_id_map.end()) {
      auto redacted_ev = pcp::events::redact_event(*event);
      redacted_ev->internal_metadata().set_redacted_by(it->second);
      out.emplace_back(std::move(redacted_ev), context);
    } else {
      out.emplace_back(event, context);
    }
  }
  return out;
}

std::unordered_set<std::string>
PersistEventsStore::_compute_newly_redacted_event_ids_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const pcp::api::RoomVersion& /*room_version*/,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  std::vector<pcp::events::EventPtr> redaction_events;
  SqlParams target_event_ids;
  for (const auto& [event, _ctx] : events_and_contexts) {
    if (event->redacts().has_value() && !event->rejected_reason().has_value()) {
      redaction_events.push_back(event);
      target_event_ids.emplace_back(*event->redacts());
    }
  }
  if (redaction_events.empty()) {
    return {};
  }

  const auto raw_rows = txn.simple_select_many_txn(
      "events",
      "event_id",
      target_event_ids,
      SqlKeyValues{{"room_id", room_id}},
      {"event_id", "sender", "type"});

  std::unordered_map<std::string, std::pair<std::string, std::string>>
      redacted_event_rows;
  redacted_event_rows.reserve(raw_rows.size());
  for (const auto& row : raw_rows) {
    if (row.size() >= 3) {
      redacted_event_rows.emplace(
          sql_as_str(row[0]),
          std::pair<std::string, std::string>{
              pcp::types::get_domain_from_id(sql_as_str(row[1])),
              sql_as_str(row[2])});
    }
  }

  std::unordered_set<std::string> confirmed_targets;
  for (const auto& redaction_event : redaction_events) {
    const std::string target_id = *redaction_event->redacts();
    const auto it = redacted_event_rows.find(target_id);
    if (it == redacted_event_rows.end()) {
      continue;
    }

    const auto& [target_sender_domain, target_type] = it->second;
    if (target_type == pcp::api::EventTypes::Create) {
      continue;
    }

    if (redaction_event->internal_metadata().need_to_check_redaction()) {
      if (pcp::types::get_domain_from_id(redaction_event->sender()) !=
          target_sender_domain) {
        continue;
      }
      redaction_event->internal_metadata().set_recheck_redaction(false);
    }

    confirmed_targets.insert(target_id);
  }

  return confirmed_targets;
}

// ============================================================================
// Запись в таблицы events / event_json / state_events / rejections / метаданные
// ============================================================================

void PersistEventsStore::_store_event_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  if (events_and_contexts.empty()) {
    return;
  }

  std::vector<SqlParams> json_rows;
  std::vector<SqlParams> event_rows;
  std::vector<SqlParams> state_rows;
  std::vector<std::string> unredacted_events;

  json_rows.reserve(events_and_contexts.size());
  event_rows.reserve(events_and_contexts.size());

  for (const auto& [event, context] : events_and_contexts) {
    const std::string meta_encoded =
        pcp::util::encode_json(event->internal_metadata().get_dict());
    const std::string json_encoded =
        pcp::util::encode_json(build_event_dict_for_persistence(*event));

    json_rows.push_back(SqlParams{
        event->event_id(),
        event->room_id(),
        meta_encoded,
        json_encoded,
        static_cast<std::int64_t>(event->format_version()),
    });

    const auto so = event->internal_metadata().stream_ordering();
    const auto rts = event->internal_metadata().received_ts();
    const auto& content = event->content();
    const bool contains_url = content.is_object() && content.contains("url") &&
                              content["url"].is_string();
    const auto& skey = event->get_state_key();
    const std::optional<std::string> rej =
        context ? context->rejected : std::nullopt;

    event_rows.push_back(SqlParams{
        instance_name_,
        so.has_value() ? SqlValue(*so) : SqlValue(SQL_NULL),
        event->depth(),
        event->depth(),
        event->event_id(),
        event->room_id(),
        event->type(),
        true,
        event->internal_metadata().is_outlier(),
        event->origin_server_ts(),
        rts.has_value() ? SqlValue(*rts) : SqlValue(SQL_NULL),
        event->sender(),
        contains_url,
        skey.has_value() ? SqlValue(*skey) : SqlValue(SQL_NULL),
        rej.has_value() ? SqlValue(*rej) : SqlValue(SQL_NULL),
    });

    if (!event->internal_metadata().is_redacted()) {
      unredacted_events.push_back(event->event_id());
    }

    if (event->is_state()) {
      state_rows.push_back(SqlParams{
          event->event_id(),
          event->room_id(),
          event->type(),
          event->require_state_key(),
      });
    }
  }

  txn.simple_insert_many_txn(
      "event_json",
      {"event_id", "room_id", "internal_metadata", "json", "format_version"},
      json_rows);

  txn.simple_insert_many_txn("events",
                             {"instance_name",
                              "stream_ordering",
                              "topological_ordering",
                              "depth",
                              "event_id",
                              "room_id",
                              "type",
                              "processed",
                              "outlier",
                              "origin_server_ts",
                              "received_ts",
                              "sender",
                              "contains_url",
                              "state_key",
                              "rejection_reason"},
                             event_rows);

  if (!unredacted_events.empty()) {
    auto [clause, args] = make_in_list_sql_clause(
        *database_engine_, "redacts", unredacted_events);
    txn.execute("UPDATE redactions SET have_censored = FALSE WHERE " + clause,
                args);
  }

  if (!state_rows.empty()) {
    txn.simple_insert_many_txn(
        "state_events", {"event_id", "room_id", "type", "state_key"}, state_rows);
  }
}

std::vector<pcp::events::EventPersistencePair>
PersistEventsStore::_store_rejected_events_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  std::vector<pcp::events::EventPersistencePair> accepted;
  accepted.reserve(events_and_contexts.size());

  for (const auto& ec : events_and_contexts) {
    if (ec.second && ec.second->rejected.has_value()) {
      _store_rejections_txn(txn, ec.first->event_id(), *ec.second->rejected);
    } else {
      accepted.push_back(ec);
    }
  }
  return accepted;
}

void PersistEventsStore::_update_metadata_tables_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
    const std::vector<pcp::events::EventPersistencePair>&
        all_events_and_contexts,
    bool inhibit_local_membership_updates) {
  _set_push_actions_for_event_and_users_txn(
      txn, events_and_contexts, all_events_and_contexts);

  if (events_and_contexts.empty()) {
    return;
  }

  for (const auto& [event, _ctx] : events_and_contexts) {
    if (event->type() == pcp::api::EventTypes::Redaction &&
        event->redacts().has_value()) {
      _remove_push_actions_for_event_id_txn(
          txn, event->room_id(), *event->redacts());
      _handle_redact_relations(txn, event->room_id(), *event->redacts());
    }
  }

  std::vector<pcp::events::EventPtr> just_events;
  just_events.reserve(events_and_contexts.size());
  for (const auto& [ev, _ctx] : events_and_contexts) {
    just_events.push_back(ev);
  }
  _handle_mult_prev_events(txn, just_events);

  std::vector<pcp::events::EventPtr> member_events;
  for (const auto& [event, _ctx] : events_and_contexts) {
    const auto& etype = event->type();
    if (etype == pcp::api::EventTypes::Name) {
      _store_room_name_txn(txn, *event);
    } else if (etype == pcp::api::EventTypes::Topic) {
      _store_room_topic_txn(txn, *event);
    } else if (etype == pcp::api::EventTypes::Message) {
      _store_room_message_txn(txn, *event);
    } else if (etype == pcp::api::EventTypes::Redaction &&
               event->redacts().has_value()) {
      _store_redaction(txn, *event);
    } else if (etype == pcp::api::EventTypes::Retention) {
      _store_retention_policy_for_room_txn(txn, *event);
    }

    _handle_event_relations(txn, *event);

    if (pcp::events::supports_msc4242_state_dag(*event) &&
        pcp::events::event_exists_in_state_dag(*event)) {
      _store_state_dag_edges(txn, *event);
    }

    // Метки события (MSC2326).
    const auto& content = event->content();
    if (content.is_object()) {
      if (const auto lit =
              content.find(std::string(pcp::api::EventContentFields::LABELS));
          lit != content.end() && lit->is_array() && !lit->empty()) {
        std::vector<std::string> labels;
        for (const auto& item : *lit) {
          if (item.is_string()) {
            labels.push_back(item.get<std::string>());
          }
        }
        if (!labels.empty()) {
          insert_labels_for_event_txn(
              txn, event->event_id(), labels, event->room_id(), event->depth());
        }
      }

      if (ephemeral_messages_enabled_ && !event->is_state()) {
        if (const auto expiry_ts = strict_json_int(
                content, pcp::api::EventContentFields::SELF_DESTRUCT_AFTER);
            expiry_ts.has_value()) {
          _insert_event_expiry_txn(txn, event->event_id(), *expiry_ts);
        }
      }
    }

    if (etype == pcp::api::EventTypes::Member) {
      member_events.push_back(event);
    }
  }

  if (!member_events.empty()) {
    _store_room_members_txn(
        txn, member_events, inhibit_local_membership_updates);
  }

  _add_to_cache(txn, events_and_contexts);
}

void PersistEventsStore::_add_to_cache(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  if (events_and_contexts.empty()) {
    return;
  }

  std::unordered_map<std::string, pcp::events::EventPtr> ev_map;
  std::vector<std::string> ev_ids;
  ev_map.reserve(events_and_contexts.size());
  ev_ids.reserve(events_and_contexts.size());

  for (const auto& [ev, _ctx] : events_and_contexts) {
    ev_map.emplace(ev->event_id(), ev);
    ev_ids.push_back(ev->event_id());
  }

  auto [clause, args] =
      make_in_list_sql_clause(*database_engine_, "e.event_id", ev_ids);
  txn.execute(
      "SELECT e.event_id as event_id, r.redacts as redacts, rej.event_id as rejects"
      " FROM events as e"
      " LEFT JOIN rejections as rej USING (event_id)"
      " LEFT JOIN redactions as r ON e.event_id = r.redacts"
      " WHERE " +
          clause,
      args);

  std::vector<EventCacheEntry> to_prefill;
  for (const auto& row : txn.fetchall()) {
    if (row.size() < 3) {
      continue;
    }
    const std::string event_id = sql_as_str(row[0]);
    const bool has_redacts = !sql_is_null(row[1]);
    const bool has_rejects = !sql_is_null(row[2]);
    if (!has_rejects && !has_redacts) {
      if (const auto it = ev_map.find(event_id); it != ev_map.end()) {
        to_prefill.emplace_back(it->second, nullptr);
      }
    }
  }

  if (to_prefill.empty()) {
    return;
  }

  EventsWorkerStore* store_ptr = store_;
  txn.async_call_after([store_ptr, to_prefill]() {
    for (const auto& entry : to_prefill) {
      store_ptr->cache_persisted_event(
          entry.event->event_id(), entry.event, entry.redacted_event, true);
    }
  });
  txn.call_after([store_ptr, to_prefill = std::move(to_prefill)]() {
    for (const auto& entry : to_prefill) {
      store_ptr->cache_persisted_event(
          entry.event->event_id(), entry.event, entry.redacted_event, false);
    }
  });
}

void PersistEventsStore::_store_state_dag_edges(
    LoggingTransaction& txn, const pcp::events::EventBase& event) {
  const auto prev_state_events = event.prev_state_events();
  if (prev_state_events.empty() &&
      event.type() == pcp::api::EventTypes::Create) {
    txn.simple_insert_txn(
        "msc4242_state_dag_edges",
        SqlKeyValues{
            {"room_id", event.room_id()},
            {"event_id", event.event_id()},
            {"prev_state_event_id", SQL_NULL},
        });
    return;
  }

  if (prev_state_events.empty()) {
    throw std::logic_error(
        "Non-create MSC4242 state DAG event must have prev_state_events");
  }

  std::vector<SqlParams> key_values;
  key_values.reserve(prev_state_events.size());
  for (const auto& prev_id : prev_state_events) {
    key_values.push_back(SqlParams{event.room_id(), event.event_id(), prev_id});
  }

  txn.simple_upsert_many_txn("msc4242_state_dag_edges",
                             {"room_id", "event_id", "prev_state_event_id"},
                             key_values,
                             {},
                             {});
}

void PersistEventsStore::_store_redaction(LoggingTransaction& txn,
                                          const pcp::events::EventBase& event) {
  const auto redacts = event.redacts();
  if (!redacts.has_value()) {
    throw std::logic_error("_store_redaction called for event without redacts");
  }

  txn.simple_upsert_txn(
      "redactions",
      SqlKeyValues{{"event_id", event.event_id()}},
      SqlKeyValues{
          {"redacts", *redacts},
          {"received_ts", clock_->time_msec()},
          {"recheck", event.internal_metadata().need_to_check_redaction()},
      });
}

void PersistEventsStore::_store_redactions_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPtr>& redaction_events) {
  for (const auto& ev : redaction_events) {
    if (ev != nullptr && ev->type() == pcp::api::EventTypes::Redaction &&
        ev->redacts().has_value()) {
      _store_redaction(txn, *ev);
    }
  }
}

void PersistEventsStore::insert_labels_for_event_txn(
    LoggingTransaction& txn,
    const std::string& event_id,
    const std::vector<std::string>& labels,
    const std::string& room_id,
    std::int64_t topological_ordering) {
  if (labels.empty()) {
    return;
  }
  std::vector<SqlParams> rows;
  rows.reserve(labels.size());
  for (const auto& label : labels) {
    rows.push_back(SqlParams{event_id, label, room_id, topological_ordering});
  }
  txn.simple_insert_many_txn(
      "event_labels",
      {"event_id", "label", "room_id", "topological_ordering"},
      rows);
}

void PersistEventsStore::_insert_event_expiry_txn(LoggingTransaction& txn,
                                                  const std::string& event_id,
                                                  std::int64_t expiry_ts) {
  txn.simple_insert_txn(
      "event_expiry",
      SqlKeyValues{{"event_id", event_id}, {"expiry_ts", expiry_ts}});
}

void PersistEventsStore::_store_room_members_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPtr>& events,
    bool inhibit_local_membership_updates) {
  if (events.empty()) {
    return;
  }

  std::vector<SqlParams> member_rows;
  member_rows.reserve(events.size());
  for (const auto& event : events) {
    const auto so = event->internal_metadata().stream_ordering();
    const auto& content = event->content();
    const auto displayname =
        content.is_object() && content.contains("displayname")
            ? pcp::util::non_null_str_or_none(content["displayname"])
            : std::nullopt;
    const auto avatar_url =
        content.is_object() && content.contains("avatar_url")
            ? pcp::util::non_null_str_or_none(content["avatar_url"])
            : std::nullopt;

    member_rows.push_back(SqlParams{
        event->event_id(),
        so.has_value() ? SqlValue(*so) : SqlValue(SQL_NULL),
        event->require_state_key(),
        event->sender(),
        event->room_id(),
        event->membership().value_or(""),
        displayname.has_value() ? SqlValue(*displayname) : SqlValue(SQL_NULL),
        avatar_url.has_value() ? SqlValue(*avatar_url) : SqlValue(SQL_NULL),
    });
  }

  txn.simple_insert_many_txn("room_memberships",
                             {"event_id",
                              "event_stream_ordering",
                              "user_id",
                              "sender",
                              "room_id",
                              "membership",
                              "display_name",
                              "avatar_url"},
                             member_rows);

  for (const auto& event : events) {
    const auto so = event->internal_metadata().stream_ordering();
    const auto inst = event->internal_metadata().instance_name();
    if (!so.has_value() || !inst.has_value()) {
      throw std::logic_error(
          "Persisted membership event missing stream_ordering or instance_name");
    }

    const std::string& state_key = event->require_state_key();
    if (is_mine_id(state_key) && !inhibit_local_membership_updates &&
        event->internal_metadata().is_outlier() &&
        event->internal_metadata().is_out_of_band_membership()) {
      const std::string membership = event->membership().value_or("");
      if (membership != pcp::api::Membership::INVITE &&
          membership != pcp::api::Membership::KNOCK &&
          membership != pcp::api::Membership::LEAVE) {
        throw std::logic_error("Unexpected out-of-band membership " +
                               membership + " (" + event->event_id() + ")");
      }

      txn.simple_upsert_txn(
          "local_current_membership",
          SqlKeyValues{{"room_id", event->room_id()}, {"user_id", state_key}},
          SqlKeyValues{
              {"event_id", event->event_id()},
              {"event_stream_ordering", *so},
              {"membership", membership},
          });

      SqlKeyValues insert_values{
          {"sender", event->sender()},
          {"membership_event_id", event->event_id()},
          {"membership", membership},
          {"forgotten", std::int64_t{0}},
          {"event_stream_ordering", *so},
          {"event_instance_name", *inst},
      };

      if (membership == pcp::api::Membership::INVITE ||
          membership == pcp::api::Membership::KNOCK) {
        const auto raw_stripped =
            (membership == pcp::api::Membership::INVITE)
                ? event->unsigned_data().invite_room_state()
                : event->unsigned_data().knock_room_state();
        const auto extra =
            _get_sliding_sync_insert_values_from_stripped_state(raw_stripped);
        for (const auto& [col, val] : extra.to_column_values()) {
          insert_values[std::string(col)] = val;
        }
      }

      txn.simple_upsert_txn(
          "sliding_sync_membership_snapshots",
          SqlKeyValues{{"room_id", event->room_id()}, {"user_id", state_key}},
          insert_values);
    }
  }
}

void PersistEventsStore::_handle_event_relations(
    LoggingTransaction& txn, const pcp::events::EventBase& event) {
  const auto relation = pcp::events::relation_from_event(event);
  if (!relation.has_value()) {
    return;
  }

  txn.simple_insert_txn(
      "event_relations",
      SqlKeyValues{
          {"event_id", event.event_id()},
          {"relates_to_id", relation->parent_id},
          {"relation_type", relation->rel_type},
          {"aggregation_key",
           relation->aggregation_key.has_value()
               ? SqlValue(*relation->aggregation_key)
               : SqlValue(SQL_NULL)},
      });

  if (relation->rel_type == pcp::api::RelationTypes::THREAD) {
    const auto so = event.internal_metadata().stream_ordering();
    txn.execute(
        "INSERT INTO threads (room_id, thread_id, latest_event_id,"
        " topological_ordering, stream_ordering)"
        " VALUES (?, ?, ?, ?, ?)"
        " ON CONFLICT (room_id, thread_id)"
        " DO UPDATE SET"
        "   latest_event_id = excluded.latest_event_id,"
        "   topological_ordering = excluded.topological_ordering,"
        "   stream_ordering = excluded.stream_ordering"
        " WHERE"
        "   threads.topological_ordering <= excluded.topological_ordering AND"
        "   threads.stream_ordering < excluded.stream_ordering",
        {
            event.room_id(),
            relation->parent_id,
            event.event_id(),
            event.depth(),
            so.has_value() ? SqlValue(*so) : SqlValue(SQL_NULL),
        });
  }
}

void PersistEventsStore::_handle_redact_relations(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::string& redacted_event_id) {
  const auto row = txn.simple_select_one_txn(
      "event_relations",
      SqlKeyValues{{"event_id", redacted_event_id}},
      {"relates_to_id", "relation_type"},
      /*allow_none=*/true);
  if (!row.has_value() || row->size() < 2) {
    return;
  }

  const std::string redacted_relates_to = sql_as_str((*row)[0]);
  const std::string rel_type = sql_as_str((*row)[1]);

  txn.simple_delete_txn("event_relations",
                        SqlKeyValues{{"event_id", redacted_event_id}});

  store_->invalidate_cache_and_stream_txn(
      txn, "get_relations_for_event", CacheKey{room_id, redacted_relates_to});

  if (rel_type == pcp::api::RelationTypes::REFERENCE) {
    store_->invalidate_cache_and_stream_txn(
        txn, "get_references_for_event", CacheKey{redacted_relates_to});
  }
  if (rel_type == pcp::api::RelationTypes::REPLACE) {
    store_->invalidate_cache_and_stream_txn(
        txn, "get_applicable_edit", CacheKey{redacted_relates_to});
  }
  if (rel_type == pcp::api::RelationTypes::THREAD) {
    store_->invalidate_cache_and_stream_txn(
        txn, "get_thread_summary", CacheKey{redacted_relates_to});
    store_->invalidate_cache_and_stream_txn(
        txn, "get_thread_participated", CacheKey{redacted_relates_to});
    store_->invalidate_cache_and_stream_txn(
        txn, "get_threads", CacheKey{room_id});

    txn.execute(
        "SELECT event_id, topological_ordering, stream_ordering"
        " FROM event_relations"
        " INNER JOIN events USING (event_id)"
        " WHERE relates_to_id = ? AND relation_type = ?"
        " ORDER BY topological_ordering DESC, stream_ordering DESC"
        " LIMIT 1",
        {redacted_relates_to, std::string(pcp::api::RelationTypes::THREAD)});
    const auto latest_row = txn.fetchone();
    if (latest_row.has_value() && latest_row->size() >= 3) {
      txn.simple_upsert_txn(
          "threads",
          SqlKeyValues{{"room_id", room_id}, {"thread_id", redacted_relates_to}},
          SqlKeyValues{
              {"latest_event_id", sql_as_str((*latest_row)[0])},
              {"topological_ordering", sql_as_int((*latest_row)[1])},
              {"stream_ordering", sql_as_int((*latest_row)[2])},
          });
    } else {
      txn.simple_delete_one_txn(
          "threads", SqlKeyValues{{"thread_id", redacted_relates_to}});
    }
  }
}

void PersistEventsStore::_store_room_topic_txn(
    LoggingTransaction& txn, const pcp::events::EventBase& event) {
  const auto& content = event.content();
  if (content.is_object() && content.contains("topic") &&
      content["topic"].is_string()) {
    const auto plain = get_plain_text_topic_from_event_content(content);
    store_event_search_txn(txn, event, "content.topic", plain.value_or(""));
  }
}

void PersistEventsStore::_store_room_name_txn(
    LoggingTransaction& txn, const pcp::events::EventBase& event) {
  const auto& content = event.content();
  if (content.is_object() && content.contains("name") &&
      content["name"].is_string()) {
    store_event_search_txn(
        txn, event, "content.name", content["name"].get<std::string>());
  }
}

void PersistEventsStore::_store_room_message_txn(
    LoggingTransaction& txn, const pcp::events::EventBase& event) {
  const auto& content = event.content();
  if (content.is_object() && content.contains("body") &&
      content["body"].is_string()) {
    store_event_search_txn(
        txn, event, "content.body", content["body"].get<std::string>());
  }
}

void PersistEventsStore::_store_retention_policy_for_room_txn(
    LoggingTransaction& txn, const pcp::events::EventBase& event) {
  if (!event.is_state()) {
    persist_events_logger()->debug("Ignoring non-state m.room.retention event");
    return;
  }

  const auto& content = event.content();
  if (!content.is_object()) {
    return;
  }
  const bool has_min = content.contains("min_lifetime");
  const bool has_max = content.contains("max_lifetime");
  if (!has_min && !has_max) {
    return;
  }

  std::optional<std::int64_t> min_lifetime;
  std::optional<std::int64_t> max_lifetime;
  if (has_min) {
    min_lifetime = strict_json_int(content, "min_lifetime");
    if (!min_lifetime.has_value()) {
      return;
    }
  }
  if (has_max) {
    max_lifetime = strict_json_int(content, "max_lifetime");
    if (!max_lifetime.has_value()) {
      return;
    }
  }

  txn.simple_insert_txn(
      "room_retention",
      SqlKeyValues{
          {"room_id", event.room_id()},
          {"event_id", event.event_id()},
          {"min_lifetime",
           min_lifetime.has_value() ? SqlValue(*min_lifetime) : SqlValue(SQL_NULL)},
          {"max_lifetime",
           max_lifetime.has_value() ? SqlValue(*max_lifetime) : SqlValue(SQL_NULL)},
      });

  store_->invalidate_cache_and_stream_txn(
      txn, "get_retention_policy_for_room", CacheKey{event.room_id()});
}

void PersistEventsStore::store_event_search_txn(
    LoggingTransaction& txn,
    const pcp::events::EventBase& event,
    const std::string& key,
    const std::string& value) {
  std::vector<SearchEntry> entries{
      SearchEntry{
          .key = key,
          .value = value,
          .event_id = event.event_id(),
          .room_id = event.room_id(),
          .stream_ordering = event.internal_metadata().stream_ordering(),
          .origin_server_ts = event.origin_server_ts(),
      },
  };
  if (hooks_.store_search_entries_txn) {
    hooks_.store_search_entries_txn(txn, entries);
  } else {
    default_store_search_entries_txn(txn, entries);
  }
}

void PersistEventsStore::_set_push_actions_for_event_and_users_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
    const std::vector<pcp::events::EventPersistencePair>&
        all_events_and_contexts) {
  std::vector<SqlParams> insert_batch;
  for (const auto& [event, _ctx] : events_and_contexts) {
    if (event != nullptr && event->internal_metadata().is_notifiable()) {
      const auto so = event->internal_metadata().stream_ordering();
      insert_batch.push_back(SqlParams{
          event->room_id(),
          so.has_value() ? SqlValue(*so) : SqlValue(SQL_NULL),
          event->depth(),
          event->event_id(),
      });
    }
  }

  if (!insert_batch.empty()) {
    txn.execute_batch(
        "INSERT INTO event_push_actions ("
        "  room_id, event_id, user_id, actions, stream_ordering,"
        "  topological_ordering, notif, highlight, unread, thread_id"
        ")"
        " SELECT ?, event_id, user_id, actions, ?, ?, notif, highlight, unread, thread_id"
        " FROM event_push_actions_staging"
        " WHERE event_id = ?",
        insert_batch);
  }

  std::vector<SqlParams> delete_batch;
  for (const auto& [event, _ctx] : all_events_and_contexts) {
    if (event != nullptr && event->internal_metadata().is_notifiable()) {
      delete_batch.push_back(SqlParams{event->event_id()});
    }
  }
  if (!delete_batch.empty()) {
    txn.execute_batch(
        "DELETE FROM event_push_actions_staging WHERE event_id = ?",
        delete_batch);
  }
}

void PersistEventsStore::_remove_push_actions_for_event_id_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::string& event_id) {
  txn.execute(
      "DELETE FROM event_push_actions WHERE room_id = ? AND event_id = ?",
      {room_id, event_id});
}

void PersistEventsStore::_store_rejections_txn(LoggingTransaction& txn,
                                               const std::string& event_id,
                                               const std::string& reason) {
  txn.simple_insert_txn(
      "rejections",
      SqlKeyValues{
          {"event_id", event_id},
          {"reason", reason},
          {"last_check", std::to_string(clock_->time_msec())},
      });
}

void PersistEventsStore::_store_event_state_mappings_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts) {
  std::map<std::string, std::optional<std::int64_t>> state_groups;
  std::vector<SqlParams> partial_state_rows;

  for (const auto& [event, context] : events_and_contexts) {
    if (context == nullptr) {
      continue;
    }

    if (!event->room_version().msc4242_state_dags &&
        event->internal_metadata().is_outlier()) {
      if (context->partial_state) {
        throw std::invalid_argument(
            "Outlier event " + event->event_id() +
            " claims to have partial state");
      }
      continue;
    }

    if (context->partial_state) {
      partial_state_rows.push_back(
          SqlParams{event->room_id(), event->event_id()});
    }

    if (context->rejected.has_value()) {
      state_groups.emplace(event->event_id(), context->state_group_before_event);
      continue;
    }

    state_groups.emplace(event->event_id(), context->state_group());
  }

  if (!partial_state_rows.empty()) {
    try {
      txn.simple_insert_many_txn(
          "partial_state_events", {"room_id", "event_id"}, partial_state_rows);
    } catch (const IntegrityError&) {
      persist_events_logger()->info(
          "Cannot persist partial state events: room has been un-partial stated");
      throw pcp::api::PartialStateConflictError();
    }
  }

  if (!state_groups.empty()) {
    std::vector<SqlParams> key_values;
    std::vector<SqlParams> value_values;
    key_values.reserve(state_groups.size());
    value_values.reserve(state_groups.size());
    for (const auto& [eid, sg] : state_groups) {
      key_values.push_back(SqlParams{eid});
      value_values.push_back(
          SqlParams{sg.has_value() ? SqlValue(*sg) : SqlValue(SQL_NULL)});
    }
    txn.simple_upsert_many_txn("event_to_state_groups",
                               {"event_id"},
                               key_values,
                               {"state_group"},
                               value_values);

    if (hooks_.prefill_state_group_for_event) {
      auto prefill_cb = hooks_.prefill_state_group_for_event;
      txn.call_after([prefill_cb, sg_map = std::move(state_groups)]() {
        for (const auto& [eid, sg] : sg_map) {
          prefill_cb(eid, sg);
        }
      });
    }
  }
}

void PersistEventsStore::_update_min_depth_for_room_txn(
    LoggingTransaction& txn, const std::string& room_id, std::int64_t depth) {
  const auto min_depth =
      hooks_.get_min_depth_interaction
          ? hooks_.get_min_depth_interaction(txn, room_id)
          : default_get_min_depth_interaction(txn, room_id);

  if (min_depth.has_value() && depth >= *min_depth) {
    return;
  }

  txn.simple_upsert_txn("room_depth",
                        SqlKeyValues{{"room_id", room_id}},
                        SqlKeyValues{{"min_depth", depth}});
}

void PersistEventsStore::_handle_mult_prev_events(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPtr>& events) {
  if (events.empty()) {
    return;
  }

  std::vector<SqlParams> edge_rows;
  for (const auto& ev : events) {
    for (const auto& prev_id : ev->prev_event_ids()) {
      edge_rows.push_back(SqlParams{ev->event_id(), prev_id});
    }
  }

  if (!edge_rows.empty()) {
    txn.simple_insert_many_txn(
        "event_edges", {"event_id", "prev_event_id"}, edge_rows);
  }

  _update_backward_extremeties(txn, events);
}

void PersistEventsStore::_update_backward_extremeties(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPtr>& events) {
  if (events.empty()) {
    return;
  }

  const std::string& room_id = events.front()->room_id();

  std::unordered_set<std::string> potential_backwards_extremities;
  for (const auto& ev : events) {
    if (ev->internal_metadata().is_outlier()) {
      continue;
    }
    for (const auto& prev_id : ev->prev_event_ids()) {
      potential_backwards_extremities.insert(prev_id);
    }
  }

  if (!potential_backwards_extremities.empty()) {
    const auto existing_non_outliers = txn.simple_select_many_txn(
        "events",
        "event_id",
        string_set_to_params(potential_backwards_extremities),
        SqlKeyValues{{"outlier", false}},
        {"event_id"});

    for (const auto& row : existing_non_outliers) {
      if (!row.empty()) {
        potential_backwards_extremities.erase(sql_as_str(row[0]));
      }
    }

    if (!potential_backwards_extremities.empty()) {
      std::vector<SqlParams> back_ext_keys;
      back_ext_keys.reserve(potential_backwards_extremities.size());
      for (const auto& ev_id : potential_backwards_extremities) {
        back_ext_keys.push_back(SqlParams{room_id, ev_id});
      }
      txn.simple_upsert_many_txn("event_backward_extremities",
                                 {"room_id", "event_id"},
                                 back_ext_keys,
                                 {},
                                 {});

      std::vector<SqlParams> gap_events;
      for (const auto& ev : events) {
        bool has_gap_prev = false;
        for (const auto& prev_id : ev->prev_event_ids()) {
          if (potential_backwards_extremities.contains(prev_id)) {
            has_gap_prev = true;
            break;
          }
        }
        if (has_gap_prev) {
          const auto so = ev->internal_metadata().stream_ordering();
          gap_events.push_back(SqlParams{
              room_id,
              instance_name_,
              so.has_value() ? SqlValue(*so) : SqlValue(SQL_NULL),
          });
        }
      }
      if (!gap_events.empty()) {
        txn.simple_insert_many_txn(
            "timeline_gaps",
            {"room_id", "instance_name", "stream_ordering"},
            gap_events);
      }
    }
  }

  std::vector<SqlParams> to_remove;
  for (const auto& ev : events) {
    if (!ev->internal_metadata().is_outlier() || ev->prev_event_ids().empty()) {
      to_remove.push_back(SqlParams{ev->event_id(), ev->room_id()});
    }
  }

  if (!to_remove.empty()) {
    txn.execute_batch(
        "DELETE FROM event_backward_extremities WHERE event_id = ? AND room_id = ?",
        to_remove);
    txn.execute_batch(
        "DELETE FROM event_failed_pull_attempts WHERE event_id = ? AND room_id = ?",
        to_remove);
  }
}

// ============================================================================
// SQL-реализации по умолчанию для операций смежных хранилищ
// ============================================================================

pcp::types::StateMap<std::string>
PersistEventsStore::default_get_partial_filtered_current_state_ids(
    const std::string& room_id, const pcp::types::StateFilter& state_filter) {
  return db_pool_->run_interaction(
      "get_partial_filtered_current_state_ids",
      [&](LoggingTransaction& txn) -> pcp::types::StateMap<std::string> {
        auto [filter_clause, filter_str_args] =
            state_filter.make_sql_filter_clause();
        if (filter_clause == "1 = 2") {
          return {};
        }

        SqlParams args;
        args.emplace_back(room_id);
        for (const auto& s : filter_str_args) {
          args.emplace_back(s);
        }

        std::string sql =
            "SELECT type, state_key, event_id FROM current_state_events "
            "WHERE room_id = ?";
        if (!filter_clause.empty()) {
          sql += " AND (" + filter_clause + ")";
        }
        txn.execute(sql, args);

        pcp::types::StateMap<std::string> out;
        for (const auto& row : txn.fetchall()) {
          if (row.size() >= 3) {
            out.emplace(
                pcp::types::StateKey{sql_as_str(row[0]), sql_as_str(row[1])},
                sql_as_str(row[2]));
          }
        }
        return out;
      });
}

std::optional<std::pair<std::string, pcp::types::PersistedEventPosition>>
PersistEventsStore::default_get_last_event_pos_in_room(
    const std::string& room_id,
    const std::optional<std::vector<std::string>>& event_types) {
  return db_pool_->run_interaction(
      "get_last_event_pos_in_room",
      [&](LoggingTransaction& txn)
          -> std::optional<
              std::pair<std::string, pcp::types::PersistedEventPosition>> {
        SqlParams args;
        args.emplace_back(room_id);
        std::string type_clause;
        if (event_types.has_value() && !event_types->empty()) {
          auto [clause, type_args] = make_in_list_sql_clause(
              txn.database_engine(), "type", *event_types);
          type_clause = " AND " + clause;
          args.insert(args.end(), type_args.begin(), type_args.end());
        }

        const std::string sql =
            "SELECT event_id, COALESCE(instance_name, 'master'), stream_ordering"
            " FROM events"
            " WHERE room_id = ? AND NOT outlier AND rejection_reason IS NULL" +
            type_clause + " ORDER BY stream_ordering DESC LIMIT 1";
        txn.execute(sql, args);
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 3) {
          return std::nullopt;
        }
        return std::pair<std::string, pcp::types::PersistedEventPosition>{
            sql_as_str((*row)[0]),
            pcp::types::PersistedEventPosition(sql_as_str((*row)[1]),
                                               sql_as_int((*row)[2]))};
      });
}

std::vector<std::string> PersistEventsStore::default_get_users_in_room_txn(
    LoggingTransaction& txn, const std::string& room_id) {
  const auto vals = txn.simple_select_onecol_txn(
      "current_state_events",
      SqlKeyValues{
          {"room_id", room_id},
          {"type", std::string(pcp::api::EventTypes::Member)},
          {"membership", std::string(pcp::api::Membership::JOIN)},
      },
      "state_key");
  std::vector<std::string> users;
  users.reserve(vals.size());
  for (const auto& v : vals) {
    users.push_back(sql_as_str(v));
  }
  return users;
}

std::optional<std::int64_t>
PersistEventsStore::default_get_min_depth_interaction(
    LoggingTransaction& txn, const std::string& room_id) {
  const auto val = txn.simple_select_one_onecol_txn(
      "room_depth",
      SqlKeyValues{{"room_id", room_id}},
      "min_depth",
      /*allow_none=*/true);
  if (!val.has_value() || sql_is_null(*val)) {
    return std::nullopt;
  }
  return sql_as_int(*val);
}

void PersistEventsStore::default_store_search_entries_txn(
    LoggingTransaction& txn, const std::vector<SearchEntry>& entries) {
  if (!enable_search_ || entries.empty()) {
    return;
  }

  if (database_engine_->is_postgres()) {
    std::vector<SqlParams> batch;
    batch.reserve(entries.size());
    for (const auto& e : entries) {
      batch.push_back(SqlParams{
          e.event_id,
          e.room_id,
          e.key,
          clean_value_for_search(e.value),
          e.stream_ordering.has_value() ? SqlValue(*e.stream_ordering)
                                        : SqlValue(SQL_NULL),
          e.origin_server_ts,
      });
    }
    txn.execute_batch(
        "INSERT INTO event_search"
        " (event_id, room_id, key, vector, stream_ordering, origin_server_ts)"
        " VALUES (?, ?, ?, to_tsvector('english', ?), ?, ?)",
        batch);
  } else if (database_engine_->is_sqlite()) {
    std::vector<SqlParams> rows;
    rows.reserve(entries.size());
    for (const auto& e : entries) {
      rows.push_back(SqlParams{
          e.event_id,
          e.room_id,
          e.key,
          clean_value_for_search(e.value),
      });
    }
    txn.simple_insert_many_txn(
        "event_search", {"event_id", "room_id", "key", "value"}, rows);
  } else {
    throw std::runtime_error("Unrecognized database engine");
  }
}

void PersistEventsStore::default_delete_sticky_events_txn(
    LoggingTransaction& txn, const std::unordered_set<std::string>& event_ids) {
  if (event_ids.empty()) {
    return;
  }
  txn.simple_delete_many_txn("sticky_events",
                             "event_id",
                             string_set_to_params(event_ids),
                             SqlKeyValues{});
}

void PersistEventsStore::default_insert_sticky_events_txn(
    LoggingTransaction& txn, const std::vector<pcp::events::EventPtr>& events) {
  std::vector<SqlParams> rows;
  for (const auto& ev : events) {
    if (ev == nullptr || ev->internal_metadata().is_outlier() ||
        ev->internal_metadata().policy_server_spammy() ||
        ev->rejected_reason().has_value()) {
      continue;
    }
    const auto until_ts = ev->locally_sticky_until_ts();
    const auto so = ev->internal_metadata().stream_ordering();
    if (!until_ts.has_value() || !so.has_value()) {
      continue;
    }
    rows.push_back(SqlParams{
        *so,
        instance_name_,
        ev->event_id(),
        ev->room_id(),
        *so,
        ev->sender(),
        *until_ts,
    });
  }
  if (!rows.empty()) {
    txn.execute_batch(
        "INSERT INTO sticky_events"
        " (stream_id, instance_name, event_id, room_id,"
        "  event_stream_ordering, sender, expires_at)"
        " VALUES (?, ?, ?, ?, ?, ?, ?)"
        " ON CONFLICT (event_stream_ordering) DO NOTHING",
        rows);
  }
}

void PersistEventsStore::default_un_soft_fail_sticky_events_txn(
    LoggingTransaction& txn, const std::unordered_set<std::string>& event_ids) {
  for (const auto& eid : event_ids) {
    const auto meta_val = txn.simple_select_one_onecol_txn(
        "event_json",
        SqlKeyValues{{"event_id", eid}},
        "internal_metadata",
        /*allow_none=*/true);
    if (!meta_val.has_value() || sql_is_null(*meta_val)) {
      continue;
    }
    auto meta = db_to_json(*meta_val);
    if (meta.is_object() && meta.contains("soft_failed")) {
      meta.erase("soft_failed");
      txn.simple_update_one_txn(
          "event_json",
          SqlKeyValues{{"event_id", eid}},
          SqlKeyValues{{"internal_metadata", pcp::util::encode_json(meta)}});
      store_->invalidate_get_event_cache_after_txn(txn, eid);
    }
  }
}

void PersistEventsStore::default_mark_backlogged_sticky_events_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::unordered_set<std::string>& destinations) {
  if (destinations.empty()) {
    return;
  }
  txn.execute(
      "SELECT MIN(stream_id) FROM sticky_events WHERE room_id = ? AND expires_at > ?",
      {room_id, clock_->time_msec()});
  const auto row = txn.fetchone();
  if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
    return;
  }
  const std::int64_t min_stream_id = sql_as_int((*row)[0]);

  std::vector<SqlParams> batch;
  batch.reserve(destinations.size());
  for (const auto& dest : destinations) {
    batch.push_back(SqlParams{dest, room_id, min_stream_id});
  }
  const std::string min_fn =
      txn.database_engine().is_postgres() ? "LEAST" : "MIN";
  txn.execute_batch(
      "INSERT INTO destination_rooms_sticky_events_backlog"
      " (destination, room_id, sticky_events_stream_position)"
      " VALUES (?, ?, ?)"
      " ON CONFLICT (destination, room_id) DO UPDATE SET"
      " sticky_events_stream_position = " +
          min_fn +
          "("
          "   destination_rooms_sticky_events_backlog.sticky_events_stream_position,"
          "   EXCLUDED.sticky_events_stream_position"
          " )",
      batch);
}

std::unordered_map<std::string, std::string>
PersistEventsStore::default_do_users_share_a_room_txn(
    LoggingTransaction& txn,
    const std::string& user_id,
    const std::unordered_set<std::string>& other_user_ids) {
  if (other_user_ids.empty()) {
    return {};
  }
  std::vector<std::string> others(other_user_ids.begin(), other_user_ids.end());
  auto [in_clause, in_args] =
      make_in_list_sql_clause(txn.database_engine(), "b.user_id", others);

  SqlParams params;
  params.reserve(3 + in_args.size());
  params.emplace_back(user_id);
  params.emplace_back(std::string(pcp::api::Membership::JOIN));
  params.emplace_back(std::string(pcp::api::Membership::JOIN));
  params.insert(params.end(), in_args.begin(), in_args.end());

  txn.execute(
      "SELECT b.user_id, b.room_id"
      " FROM local_current_membership AS a"
      " INNER JOIN local_current_membership AS b USING (room_id)"
      " WHERE a.user_id = ? AND a.membership = ? AND b.membership = ?"
      "   AND " +
          in_clause,
      params);

  std::unordered_map<std::string, std::string> shared;
  for (const auto& row : txn.fetchall()) {
    if (row.size() >= 2) {
      shared.emplace(sql_as_str(row[0]), sql_as_str(row[1]));
    }
  }
  return shared;
}

}  // namespace pcp::storage::main
