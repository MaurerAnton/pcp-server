#include "pcp/storage/databases/main/stream.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/iterutils.hpp"

#include <algorithm>
#include <set>
#include <stdexcept>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> stream_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.stream");
}

// Заменяет все '*' на '%' для SQL-предикатов LIKE / NOT LIKE.
std::string wildcard_to_sql_like(std::string_view pattern) {
  std::string out(pattern);
  std::replace(out.begin(), out.end(), '*', '%');
  return out;
}

// Объединяет строковые условия указанным разделителем.
std::string join_clauses(const std::vector<std::string>& parts,
                         std::string_view sep) {
  std::string result;
  for (std::size_t i = 0; i < parts.size(); ++i) {
    if (i > 0) {
      result.append(sep);
    }
    result.append(parts[i]);
  }
  return result;
}

// Дописывает элементы из src в конец dst.
void append_params(SqlParams& dst, const SqlParams& src) {
  dst.insert(dst.end(), src.begin(), src.end());
}

// Определяет версию комнаты события по rooms.room_version и event_json.format_version.
std::optional<pcp::api::RoomVersion> resolve_room_version_for_stream_row(
    const std::optional<std::string>& room_version_id,
    std::optional<std::int64_t> format_version,
    const pcp::Json& event_dict,
    const std::string& event_id) {
  const std::int32_t effective_fmt =
      format_version.has_value()
          ? static_cast<std::int32_t>(*format_version)
          : pcp::api::EventFormatVersions::ROOM_V1_V2;

  if (!room_version_id.has_value() || room_version_id->empty()) {
    const std::string ev_type =
        (event_dict.is_object() && event_dict.contains("type") &&
         event_dict["type"].is_string())
            ? event_dict["type"].get<std::string>()
            : std::string();
    if (ev_type != pcp::api::EventTypes::Member) {
      stream_logger()->warningf(
          "Room for event %s is unknown (missing room_version)",
          event_id.c_str());
      return std::nullopt;
    }
    if (effective_fmt == pcp::api::EventFormatVersions::ROOM_V1_V2) {
      return pcp::api::RoomVersions::V1;
    }
    if (effective_fmt == pcp::api::EventFormatVersions::ROOM_V3) {
      return pcp::api::RoomVersions::V3;
    }
    return pcp::api::RoomVersions::V5;
  }

  auto rv = pcp::api::known_room_versions().get(*room_version_id);
  if (!rv.has_value()) {
    rv = pcp::api::RoomVersion::from_str(*room_version_id);
  }
  if (!rv.has_value()) {
    stream_logger()->warningf("Event %s has unknown room version %s",
                              event_id.c_str(),
                              room_version_id->c_str());
  }
  return rv;
}

// Загружает словарь event_id -> MutableEventPtr из event_json и связанных таблиц.
std::unordered_map<std::string, pcp::events::MutableEventPtr>
fetch_events_map_txn(LoggingTransaction& txn,
                     const std::vector<std::string>& event_ids,
                     bool allow_rejected) {
  std::unordered_map<std::string, pcp::events::MutableEventPtr> result;
  if (event_ids.empty()) {
    return result;
  }

  std::vector<std::string> unique_ids;
  unique_ids.reserve(event_ids.size());
  std::unordered_set<std::string> seen;
  for (const auto& id : event_ids) {
    if (seen.insert(id).second) {
      unique_ids.push_back(id);
    }
  }

  for (const auto& batch : pcp::util::batch_iter(unique_ids, 100)) {
    const auto [clause, args] =
        make_in_list_sql_clause(txn.database_engine(), "ej.event_id", batch);
    const std::string sql =
        "SELECT ej.event_id, ej.json, ej.internal_metadata, ej.format_version, "
        "       e.stream_ordering, e.outlier, e.received_ts, e.instance_name, "
        "       r.room_version, rej.reason, red.event_id, se.prev_state "
        "FROM event_json AS ej "
        "LEFT JOIN events AS e ON e.event_id = ej.event_id "
        "LEFT JOIN rooms AS r ON r.room_id = ej.room_id "
        "LEFT JOIN rejections AS rej ON rej.event_id = ej.event_id "
        "LEFT JOIN redactions AS red ON red.redacts = ej.event_id "
        "LEFT JOIN state_events AS se ON se.event_id = ej.event_id "
        "WHERE " +
        clause;
    txn.execute(sql, args);

    for (const auto& row : txn.fetchall()) {
      if (row.size() < 12) {
        continue;
      }
      const std::string ev_id = sql_as_str(row[0]);
      if (result.contains(ev_id)) {
        continue;
      }

      const auto rejected_reason = sql_as_opt_str(row[9]);
      if (rejected_reason.has_value() && !allow_rejected) {
        continue;
      }

      const pcp::Json event_dict = db_to_json(row[1]);
      const pcp::Json meta_dict =
          sql_is_null(row[2]) ? pcp::Json::object() : db_to_json(row[2]);
      const auto format_version = sql_as_opt_int(row[3]);
      const auto stream_ordering = sql_as_opt_int(row[4]);
      const bool outlier = sql_as_bool(row[5], false);
      const auto received_ts = sql_as_opt_int(row[6]);
      const auto instance_name = sql_as_opt_str(row[7]);
      const auto room_version_id = sql_as_opt_str(row[8]);
      const auto redacter_event_id = sql_as_opt_str(row[10]);
      const auto prev_state = sql_as_opt_str(row[11]);

      const auto rv = resolve_room_version_for_stream_row(
          room_version_id, format_version, event_dict, ev_id);
      if (!rv.has_value()) {
        continue;
      }

      auto metadata = pcp::events::EventInternalMetadata::from_dict(meta_dict);
      metadata.set_outlier(outlier);
      if (stream_ordering.has_value() && *stream_ordering != 0) {
        metadata.set_stream_ordering(*stream_ordering);
      }
      if (received_ts.has_value()) {
        metadata.set_received_ts(*received_ts);
      }
      if (instance_name.has_value()) {
        metadata.set_instance_name(*instance_name);
      }
      if (rejected_reason.has_value()) {
        metadata.set_rejected_reason(*rejected_reason);
      }
      if (redacter_event_id.has_value()) {
        metadata.set_redacted_by(*redacter_event_id);
      }

      auto ev = pcp::events::make_event_from_dict(
          event_dict, *rv, std::move(metadata), rejected_reason);

      if (redacter_event_id.has_value() && !ev->is_redacted()) {
        ev = pcp::events::redact_event(*ev);
      }

      if (prev_state.has_value() && !prev_state->empty() &&
          !ev->unsigned_data().replaces_state().has_value()) {
        ev->unsigned_data().set_replaces_state(*prev_state);
      }

      result.emplace(ev_id, std::move(ev));
    }
  }

  return result;
}

}  // namespace

// ============================================================================
// Свободные функции пагинации и фильтрации (stream.py:152-582)
// ============================================================================

std::pair<std::string, SqlParams> make_generic_sql_bound(
    std::string_view bound,
    std::pair<std::string_view, std::string_view> column_names,
    std::pair<std::optional<std::int64_t>, std::int64_t> values,
    const DatabaseEngine& engine) {
  if (bound != ">" && bound != "<" && bound != ">=" && bound != "<=") {
    throw std::invalid_argument(
        "make_generic_sql_bound: invalid comparison operator: " +
        std::string(bound));
  }

  const std::string_view name1 = column_names.first;
  const std::string_view name2 = column_names.second;
  validate_sql_identifier(name2, "column", /*allow_qualified=*/true);

  if (!values.first.has_value()) {
    // Ограничение только по второму столбцу (live stream token).
    std::string sql =
        "(? " + std::string(bound) + " " + std::string(name2) + ")";
    return {std::move(sql), SqlParams{SqlValue(values.second)}};
  }

  validate_sql_identifier(name1, "column", /*allow_qualified=*/true);
  const std::int64_t val1 = *values.first;
  const std::int64_t val2 = values.second;

  if (engine.is_postgres()) {
    // PostgreSQL лучше оптимизирует многостолбцовые индексы для кортежного сравнения
    // `((?, ?) <op> (col1, col2))`, чем для дизъюнкции OR.
    std::string sql = "((?, ?) " + std::string(bound) + " (" +
                      std::string(name1) + ", " + std::string(name2) + "))";
    return {std::move(sql), SqlParams{SqlValue(val1), SqlValue(val2)}};
  }

  // На SQLite разворачиваем кортежное сравнение в эквивалентную форму:
  // `(? <strict_bound> name1 OR (? = name1 AND ? <bound> name2))`.
  // Первое сравнение всегда строгое (`<` или `>`).
  const std::string strict_bound(1, bound[0]);
  std::string sql = "(? " + strict_bound + " " + std::string(name1) +
                    " OR (? = " + std::string(name1) + " AND ? " +
                    std::string(bound) + " " + std::string(name2) + "))";
  return {std::move(sql),
          SqlParams{SqlValue(val1), SqlValue(val1), SqlValue(val2)}};
}

std::pair<std::string, SqlParams> generate_pagination_where_clause(
    pcp::api::Direction direction,
    std::pair<std::string_view, std::string_view> column_names,
    const std::optional<std::pair<std::optional<std::int64_t>, std::int64_t>>&
        from_token,
    const std::optional<std::pair<std::optional<std::int64_t>, std::int64_t>>&
        to_token,
    const DatabaseEngine& engine) {
  std::vector<std::string> clauses;
  SqlParams args;

  if (from_token.has_value()) {
    const std::string_view bound =
        (direction == pcp::api::Direction::BACKWARDS) ? ">=" : "<";
    auto [clause, bound_args] =
        make_generic_sql_bound(bound, column_names, *from_token, engine);
    clauses.push_back(std::move(clause));
    append_params(args, bound_args);
  }

  if (to_token.has_value()) {
    const std::string_view bound =
        (direction == pcp::api::Direction::BACKWARDS) ? "<" : ">=";
    auto [clause, bound_args] =
        make_generic_sql_bound(bound, column_names, *to_token, engine);
    clauses.push_back(std::move(clause));
    append_params(args, bound_args);
  }

  return {join_clauses(clauses, " AND "), std::move(args)};
}

PaginationBounds generate_pagination_bounds(
    pcp::api::Direction direction,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token) {
  PaginationBounds bounds;
  bounds.order =
      (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

  if (from_token.has_value()) {
    if (from_token->topological.has_value()) {
      const auto [topo, stream] = from_token->as_historical_tuple();
      bounds.from_bound = std::make_pair(std::optional<std::int64_t>(topo),
                                         stream);
    } else if (direction == pcp::api::Direction::BACKWARDS) {
      bounds.from_bound = std::make_pair(
          std::optional<std::int64_t>(std::nullopt),
          from_token->get_max_stream_pos());
    } else {
      bounds.from_bound = std::make_pair(
          std::optional<std::int64_t>(std::nullopt), from_token->stream);
    }
  }

  if (to_token.has_value()) {
    if (to_token->topological.has_value()) {
      const auto [topo, stream] = to_token->as_historical_tuple();
      bounds.to_bound = std::make_pair(std::optional<std::int64_t>(topo),
                                       stream);
    } else if (direction == pcp::api::Direction::BACKWARDS) {
      bounds.to_bound = std::make_pair(
          std::optional<std::int64_t>(std::nullopt), to_token->stream);
    } else {
      bounds.to_bound = std::make_pair(
          std::optional<std::int64_t>(std::nullopt),
          to_token->get_max_stream_pos());
    }
  }

  return bounds;
}

pcp::types::RoomStreamToken generate_next_token(
    pcp::api::Direction direction,
    std::optional<std::int64_t> last_topo_ordering,
    std::int64_t last_stream_ordering) {
  if (direction == pcp::api::Direction::BACKWARDS) {
    // Токены обозначают позиции между событиями; при пагинации назад
    // смещаем stream на 1 назад, чтобы указать позицию перед последним событием чанка.
    --last_stream_ordering;
  }
  return pcp::types::RoomStreamToken(last_stream_ordering, last_topo_ordering);
}

bool filter_results(
    const std::optional<pcp::types::RoomStreamToken>& lower_token,
    const std::optional<pcp::types::RoomStreamToken>& upper_token,
    const std::optional<std::string>& instance_name,
    std::int64_t topological_ordering,
    std::int64_t stream_ordering) {
  const std::string_view effective_instance =
      (instance_name.has_value() && !instance_name->empty())
          ? std::string_view(*instance_name)
          : std::string_view("master");

  const std::pair<std::int64_t, std::int64_t> event_historical_tuple{
      topological_ordering, stream_ordering};

  if (lower_token.has_value()) {
    if (lower_token->topological.has_value()) {
      if (event_historical_tuple <= lower_token->as_historical_tuple()) {
        return false;
      }
    } else {
      if (stream_ordering <=
          lower_token->get_stream_pos_for_instance(effective_instance)) {
        return false;
      }
    }
  }

  if (upper_token.has_value()) {
    if (upper_token->topological.has_value()) {
      if (upper_token->as_historical_tuple() < event_historical_tuple) {
        return false;
      }
    } else {
      if (upper_token->get_stream_pos_for_instance(effective_instance) <
          stream_ordering) {
        return false;
      }
    }
  }

  return true;
}

bool filter_results_by_stream(
    const std::optional<pcp::types::RoomStreamToken>& lower_token,
    const std::optional<pcp::types::RoomStreamToken>& upper_token,
    const std::optional<std::string>& instance_name,
    std::int64_t stream_ordering) {
  const std::string_view effective_instance =
      (instance_name.has_value() && !instance_name->empty())
          ? std::string_view(*instance_name)
          : std::string_view("master");

  if (lower_token.has_value()) {
    if (lower_token->topological.has_value()) {
      throw std::invalid_argument(
          "filter_results_by_stream requires live lower_token without "
          "topological component");
    }
    if (stream_ordering <=
        lower_token->get_stream_pos_for_instance(effective_instance)) {
      return false;
    }
  }

  if (upper_token.has_value()) {
    if (upper_token->topological.has_value()) {
      throw std::invalid_argument(
          "filter_results_by_stream requires live upper_token without "
          "topological component");
    }
    if (upper_token->get_stream_pos_for_instance(effective_instance) <
        stream_ordering) {
      return false;
    }
  }

  return true;
}

std::pair<std::string, SqlParams> filter_to_clause(
    const pcp::api::Filter* event_filter) {
  if (event_filter == nullptr) {
    return {"", {}};
  }

  std::vector<std::string> clauses;
  SqlParams args;

  // Фильтрация по типам событий (с поддержкой wildcard '*' -> SQL '%').
  if (event_filter->types().has_value() && !event_filter->types()->empty()) {
    std::vector<std::string> type_clauses;
    type_clauses.reserve(event_filter->types()->size());
    for (const auto& typ : *event_filter->types()) {
      if (typ.find('*') != std::string::npos) {
        type_clauses.emplace_back("event.type LIKE ?");
        args.emplace_back(wildcard_to_sql_like(typ));
      } else {
        type_clauses.emplace_back("event.type = ?");
        args.emplace_back(typ);
      }
    }
    clauses.push_back("(" + join_clauses(type_clauses, " OR ") + ")");
  }

  // Исключение типов событий (с поддержкой wildcard '*').
  for (const auto& typ : event_filter->not_types()) {
    if (typ.find('*') != std::string::npos) {
      clauses.emplace_back("event.type NOT LIKE ?");
      args.emplace_back(wildcard_to_sql_like(typ));
    } else {
      clauses.emplace_back("event.type != ?");
      args.emplace_back(typ);
    }
  }

  if (event_filter->senders().has_value() &&
      !event_filter->senders()->empty()) {
    std::vector<std::string> sender_clauses(event_filter->senders()->size(),
                                            "event.sender = ?");
    clauses.push_back("(" + join_clauses(sender_clauses, " OR ") + ")");
    for (const auto& sender : *event_filter->senders()) {
      args.emplace_back(sender);
    }
  }

  for (const auto& sender : event_filter->not_senders()) {
    clauses.emplace_back("event.sender != ?");
    args.emplace_back(sender);
  }

  if (event_filter->rooms().has_value() && !event_filter->rooms()->empty()) {
    std::vector<std::string> room_clauses(event_filter->rooms()->size(),
                                          "event.room_id = ?");
    clauses.push_back("(" + join_clauses(room_clauses, " OR ") + ")");
    for (const auto& room_id : *event_filter->rooms()) {
      args.emplace_back(room_id);
    }
  }

  for (const auto& room_id : event_filter->not_rooms()) {
    clauses.emplace_back("event.room_id != ?");
    args.emplace_back(room_id);
  }

  // В точности как в stream.py:532: в SQL фильтруется только contains_url == true
  // (для false столбец в старых строках может быть NULL, его дофильтровывает Filter).
  if (event_filter->contains_url().has_value() &&
      *event_filter->contains_url()) {
    clauses.emplace_back("event.contains_url = ?");
    args.emplace_back(true);
  }

  // В SQL применяется только положительный фильтр labels (not_labels применяет Filter).
  if (event_filter->labels().has_value() && !event_filter->labels()->empty()) {
    std::vector<std::string> label_clauses(event_filter->labels()->size(),
                                           "label = ?");
    clauses.push_back("(" + join_clauses(label_clauses, " OR ") + ")");
    for (const auto& label : *event_filter->labels()) {
      args.emplace_back(label);
    }
  }

  // Фильтры по связанным событиям (JOIN event_relations AS relation / events AS related_event).
  if (event_filter->related_by_senders().has_value() &&
      !event_filter->related_by_senders()->empty()) {
    std::vector<std::string> rel_sender_clauses(
        event_filter->related_by_senders()->size(), "related_event.sender = ?");
    clauses.push_back("(" + join_clauses(rel_sender_clauses, " OR ") + ")");
    for (const auto& sender : *event_filter->related_by_senders()) {
      args.emplace_back(sender);
    }
  }

  if (event_filter->related_by_rel_types().has_value() &&
      !event_filter->related_by_rel_types()->empty()) {
    std::vector<std::string> rel_type_clauses(
        event_filter->related_by_rel_types()->size(), "relation_type = ?");
    clauses.push_back("(" + join_clauses(rel_type_clauses, " OR ") + ")");
    for (const auto& rel_type : *event_filter->related_by_rel_types()) {
      args.emplace_back(rel_type);
    }
  }

  if (event_filter->rel_types().has_value() &&
      !event_filter->rel_types()->empty()) {
    std::vector<std::string> ev_rel_clauses(event_filter->rel_types()->size(),
                                            "event_relation.relation_type = ?");
    clauses.push_back("(" + join_clauses(ev_rel_clauses, " OR ") + ")");
    for (const auto& rel_type : *event_filter->rel_types()) {
      args.emplace_back(rel_type);
    }
  }

  if (!event_filter->not_rel_types().empty()) {
    std::vector<std::string> not_rel_clauses(
        event_filter->not_rel_types().size(),
        "event_relation.relation_type != ?");
    clauses.push_back("((" + join_clauses(not_rel_clauses, " AND ") +
                      ") OR event_relation.relation_type IS NULL)");
    for (const auto& rel_type : event_filter->not_rel_types()) {
      args.emplace_back(rel_type);
    }
  }

  return {join_clauses(clauses, " AND "), std::move(args)};
}

// ============================================================================
// StreamWorkerStore — конструкторы и инициализация
// ============================================================================

StreamWorkerStore::StreamWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<util::MultiWriterIdGenerator> stream_id_gen,
    std::shared_ptr<util::BackwardsMultiWriterIdGenerator> backfill_id_gen,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      instance_name_(config.worker.instance_name),
      send_federation_(config.worker.send_federation),
      federation_shard_instances_(config.worker.federation_shard_config.instances),
      need_to_reset_federation_stream_positions_(config.worker.send_federation),
      updates_(updates),
      max_event_pos_cache_("_get_max_event_pos",
                           clock,
                           server_name_,
                           /*max_entries=*/10000),
      instance_id_cache_("get_id_for_instance",
                         clock,
                         server_name_,
                         /*max_entries=*/1000),
      instance_name_cache_("get_name_from_instance_id",
                           clock,
                           server_name_,
                           /*max_entries=*/1000) {
  init_stream_store(db_conn,
                    config.worker.writers.events,
                    std::move(notify_replication),
                    std::move(stream_id_gen),
                    std::move(backfill_id_gen));
}

StreamWorkerStore::StreamWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    bool send_federation,
    std::vector<std::string> federation_instances,
    std::vector<std::string> event_writers,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<util::MultiWriterIdGenerator> stream_id_gen,
    std::shared_ptr<util::BackwardsMultiWriterIdGenerator> backfill_id_gen,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      instance_name_(std::move(instance_name)),
      send_federation_(send_federation),
      federation_shard_instances_(std::move(federation_instances)),
      need_to_reset_federation_stream_positions_(send_federation),
      updates_(updates),
      max_event_pos_cache_("_get_max_event_pos",
                           clock,
                           server_name_,
                           /*max_entries=*/10000),
      instance_id_cache_("get_id_for_instance",
                         clock,
                         server_name_,
                         /*max_entries=*/1000),
      instance_name_cache_("get_name_from_instance_id",
                           clock,
                           server_name_,
                           /*max_entries=*/1000) {
  init_stream_store(nullptr,
                    event_writers,
                    std::move(notify_replication),
                    std::move(stream_id_gen),
                    std::move(backfill_id_gen));
}

void StreamWorkerStore::init_stream_store(
    LoggingDatabaseConnection* db_conn,
    const std::vector<std::string>& event_writers,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<util::MultiWriterIdGenerator> stream_id_gen,
    std::shared_ptr<util::BackwardsMultiWriterIdGenerator> backfill_id_gen) {
  const std::vector<std::string> effective_writers =
      event_writers.empty() ? std::vector<std::string>{"master"} : event_writers;

  auto init_with_conn = [&](LoggingDatabaseConnection& conn) {
    if (stream_id_gen != nullptr) {
      stream_id_gen_ = std::move(stream_id_gen);
    } else {
      util::MultiWriterIdGeneratorOptions fwd_opts;
      fwd_opts.stream_name = "events";
      fwd_opts.server_name = server_name_;
      fwd_opts.instance_name = instance_name_;
      fwd_opts.tables = {
          util::StreamTableSpec{"events", "instance_name", "stream_ordering"},
          util::StreamTableSpec{
              "current_state_delta_stream", "instance_name", "stream_id"},
          util::StreamTableSpec{
              "ex_outlier_stream", "instance_name", "event_stream_ordering"},
      };
      fwd_opts.sequence_name = "events_stream_seq";
      fwd_opts.writers = effective_writers;
      fwd_opts.positive = true;
      fwd_opts.notify_replication = notify_replication;

      stream_id_gen_ = std::make_shared<util::MultiWriterIdGenerator>(
          conn, db_pool_.get(), std::move(fwd_opts));
    }

    if (backfill_id_gen != nullptr) {
      backfill_id_gen_ = std::move(backfill_id_gen);
    } else {
      util::MultiWriterIdGeneratorOptions bwd_opts;
      bwd_opts.stream_name = "backfill";
      bwd_opts.server_name = server_name_;
      bwd_opts.instance_name = instance_name_;
      bwd_opts.tables = {
          util::StreamTableSpec{"events", "instance_name", "stream_ordering"},
          util::StreamTableSpec{
              "ex_outlier_stream", "instance_name", "event_stream_ordering"},
      };
      bwd_opts.sequence_name = "events_backfill_stream_seq";
      bwd_opts.writers = effective_writers;
      bwd_opts.positive = false;
      bwd_opts.notify_replication = notify_replication;

      backfill_id_gen_ =
          std::make_shared<util::BackwardsMultiWriterIdGenerator>(
              conn, db_pool_.get(), std::move(bwd_opts));
    }

    const std::int64_t events_max = get_room_max_stream_ordering();
    const auto [event_cache_prefill, min_event_val] = get_cache_dict(
        conn, "events", "room_id", "stream_ordering", events_max);

    events_stream_cache_ =
        std::make_unique<pcp::util::caches::StreamChangeCache>(
            "EventsRoomStreamChangeCache",
            server_name_,
            min_event_val,
            /*max_size=*/10000,
            event_cache_prefill);

    membership_stream_cache_ =
        std::make_unique<pcp::util::caches::StreamChangeCache>(
            "MembershipStreamChangeCache", server_name_, events_max);

    stream_order_on_start_ = get_room_max_stream_ordering();
    min_stream_order_on_start_ = get_room_min_stream_ordering();
  };

  if (db_conn != nullptr) {
    init_with_conn(*db_conn);
  } else {
    db_pool_->run_with_connection(init_with_conn);
  }

  // Регистрируем локальные кэши для поддержки инвалидации через SQLBaseStore.
  register_cache(
      "_get_max_event_pos",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  max_event_pos_cache_.invalidate(sql_as_str(key[0]));
                } else {
                  max_event_pos_cache_.invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { max_event_pos_cache_.invalidate_all(); },
      });

  register_cache(
      "get_id_for_instance",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  instance_id_cache_.invalidate(sql_as_str(key[0]));
                } else {
                  instance_id_cache_.invalidate_all();
                }
              },
          .invalidate_all = [this]() { instance_id_cache_.invalidate_all(); },
      });

  register_cache(
      "get_name_from_instance_id",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  instance_name_cache_.invalidate(sql_as_int(key[0]));
                } else {
                  instance_name_cache_.invalidate_all();
                }
              },
          .invalidate_all = [this]() { instance_name_cache_.invalidate_all(); },
      });
}

// ============================================================================
// Позиции потоков и репликация (stream.py:626-656)
// ============================================================================

std::int64_t StreamWorkerStore::get_room_max_stream_ordering() const {
  return stream_id_gen_->get_current_token();
}

std::int64_t StreamWorkerStore::get_room_min_stream_ordering() const {
  return backfill_id_gen_->get_current_token();
}

pcp::types::RoomStreamToken StreamWorkerStore::get_room_max_token() const {
  return pcp::types::RoomStreamToken::from_generator(*stream_id_gen_);
}

void StreamWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token) {
  if (stream_name == "events" && stream_id_gen_ != nullptr) {
    stream_id_gen_->advance(instance_name, token);
  } else if (stream_name == "backfill" && backfill_id_gen_ != nullptr) {
    // Токен репликации потока backfill положителен; обратный генератор ожидает
    // отрицательное значение (умножается внутри на return_factor_ == -1).
    backfill_id_gen_->advance(instance_name, -token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

// ============================================================================
// Потоки и пагинация событий комнат (stream.py:657-941)
// ============================================================================

std::unordered_map<std::string, PaginateEventsResult>
StreamWorkerStore::get_room_events_stream_for_rooms(
    const std::vector<std::string>& room_ids,
    const pcp::types::RoomStreamToken& from_key,
    const std::optional<pcp::types::RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit) {
  std::vector<std::string> filtered_rooms;

  if (direction == pcp::api::Direction::FORWARDS) {
    const auto changed =
        events_stream_cache_->get_entities_changed(room_ids, from_key.stream);
    filtered_rooms.assign(changed.begin(), changed.end());
  } else if (direction == pcp::api::Direction::BACKWARDS) {
    if (to_key.has_value()) {
      const auto changed =
          events_stream_cache_->get_entities_changed(room_ids, to_key->stream);
      filtered_rooms.assign(changed.begin(), changed.end());
    } else {
      filtered_rooms = room_ids;
    }
  } else {
    throw std::invalid_argument("Unknown pagination direction");
  }

  if (filtered_rooms.empty()) {
    return {};
  }

  std::unordered_map<std::string, PaginateEventsResult> results;
  results.reserve(filtered_rooms.size());

  // Обрабатываем батчами по 20 комнат (зеркало stream.py:703).
  for (const auto& batch : pcp::util::batch_iter(filtered_rooms, 20)) {
    for (const auto& room_id : batch) {
      results.emplace(
          room_id,
          paginate_room_events_by_stream_ordering(
              room_id, from_key, to_key, direction, limit));
    }
  }

  return results;
}

PaginateEventsResult StreamWorkerStore::get_room_events_stream_for_room(
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_key,
    const std::optional<pcp::types::RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit) {
  return paginate_room_events_by_stream_ordering(
      room_id, from_key, to_key, direction, limit);
}

std::unordered_set<std::string> StreamWorkerStore::get_rooms_that_changed(
    const std::vector<std::string>& room_ids,
    const pcp::types::RoomStreamToken& from_key) const {
  const std::int64_t from_id = from_key.stream;
  std::unordered_set<std::string> changed;
  for (const auto& room_id : room_ids) {
    if (events_stream_cache_->has_entity_changed(room_id, from_id)) {
      changed.insert(room_id);
    }
  }
  return changed;
}

std::unordered_set<std::string>
StreamWorkerStore::get_rooms_that_have_updates_since_sliding_sync_table(
    const std::vector<std::string>& room_ids,
    const pcp::types::RoomStreamToken& from_key) {
  // Если кэш изменений валиден для данного токена, используем его напрямую.
  if (from_key.stream >= events_stream_cache_->get_earliest_known_position()) {
    return events_stream_cache_->get_entities_changed(room_ids,
                                                      from_key.stream);
  }

  if (!have_finished_sliding_sync_background_jobs()) {
    // Таблица sliding_sync_joined_rooms ещё не заполнена — считаем все комнаты обновлёнными.
    return std::unordered_set<std::string>(room_ids.begin(), room_ids.end());
  }

  return db_pool_->run_interaction(
      "get_rooms_that_have_updates_since_sliding_sync_table",
      [this, &room_ids, &from_key](LoggingTransaction& txn) {
        std::unordered_set<std::string> results;
        for (const auto& batch : pcp::util::batch_iter(room_ids, 1000)) {
          auto [clause, args] = make_in_list_sql_clause(
              *database_engine_, "room_id", batch);
          args.emplace_back(from_key.stream);
          const std::string sql =
              "SELECT room_id "
              "FROM sliding_sync_joined_rooms "
              "WHERE " +
              clause + " AND event_stream_ordering > ?";
          txn.execute(sql, args);
          for (const auto& row : txn.fetchall()) {
            if (!row.empty()) {
              results.insert(sql_as_str(row[0]));
            }
          }
        }
        return results;
      });
}

PaginateEventsResult StreamWorkerStore::paginate_room_events_by_stream_ordering(
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_key,
    const std::optional<pcp::types::RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit) {
  if (from_key.topological.has_value()) {
    throw std::invalid_argument(
        "paginate_room_events_by_stream_ordering requires live from_key");
  }
  if (to_key.has_value() && to_key->topological.has_value()) {
    throw std::invalid_argument(
        "paginate_room_events_by_stream_ordering requires live to_key");
  }

  // Ранний выход при пустом диапазоне токенов.
  if (direction == pcp::api::Direction::FORWARDS && to_key.has_value() &&
      to_key->is_before_or_eq(from_key)) {
    return PaginateEventsResult{{}, *to_key, false};
  }
  if (direction == pcp::api::Direction::BACKWARDS && to_key.has_value() &&
      from_key.is_before_or_eq(*to_key)) {
    return PaginateEventsResult{{}, *to_key, false};
  }

  // Быстрая проверка по StreamChangeCache, менялась ли комната после раннего токена.
  bool has_changed = true;
  if (direction == pcp::api::Direction::FORWARDS) {
    has_changed =
        events_stream_cache_->has_entity_changed(room_id, from_key.stream);
  } else if (direction == pcp::api::Direction::BACKWARDS) {
    if (to_key.has_value()) {
      has_changed =
          events_stream_cache_->has_entity_changed(room_id, to_key->stream);
    }
  } else {
    throw std::invalid_argument("Unknown pagination direction");
  }

  if (!has_changed) {
    return PaginateEventsResult{
        {}, to_key.has_value() ? *to_key : from_key, false};
  }

  const std::int64_t safe_limit = std::max<std::int64_t>(0, limit);
  const auto bounds_info = generate_pagination_bounds(
      direction, std::optional<pcp::types::RoomStreamToken>(from_key), to_key);

  const auto [bounds_sql, bounds_args] = generate_pagination_where_clause(
      direction,
      {"", "stream_ordering"},
      bounds_info.from_bound,
      bounds_info.to_bound,
      *database_engine_);

  const auto [rows, limited] = db_pool_->run_interaction(
      "get_room_events_stream_for_room",
      [&](LoggingTransaction& txn)
          -> std::pair<std::vector<EventDictReturn>, bool> {
        const std::int64_t requested_limit = 2 * safe_limit;
        std::string sql =
            "SELECT event_id, instance_name, stream_ordering "
            "FROM events "
            "WHERE room_id = ? AND NOT outlier";
        if (!bounds_sql.empty()) {
          sql += " AND " + bounds_sql;
        }
        sql += " ORDER BY stream_ordering " + bounds_info.order + " LIMIT ?";

        SqlParams params;
        params.reserve(2 + bounds_args.size());
        params.emplace_back(room_id);
        append_params(params, bounds_args);
        params.emplace_back(requested_limit);

        txn.execute(sql, params);
        const auto fetched_rows = txn.fetchall();
        bool is_limited =
            static_cast<std::int64_t>(fetched_rows.size()) >= requested_limit;

        const std::optional<pcp::types::RoomStreamToken> lower_tok =
            (direction == pcp::api::Direction::BACKWARDS)
                ? to_key
                : std::optional<pcp::types::RoomStreamToken>(from_key);
        const std::optional<pcp::types::RoomStreamToken> upper_tok =
            (direction == pcp::api::Direction::BACKWARDS)
                ? std::optional<pcp::types::RoomStreamToken>(from_key)
                : to_key;

        std::vector<EventDictReturn> filtered;
        filtered.reserve(fetched_rows.size());
        for (const auto& r : fetched_rows) {
          if (r.size() < 3) {
            continue;
          }
          const std::string event_id = sql_as_str(r[0]);
          const auto inst_name = sql_as_opt_str(r[1]);
          const std::int64_t stream_ordering = sql_as_int(r[2]);
          if (filter_results_by_stream(
                  lower_tok, upper_tok, inst_name, stream_ordering)) {
            filtered.push_back(EventDictReturn{
                .event_id = event_id,
                .topological_ordering = std::nullopt,
                .stream_ordering = stream_ordering,
            });
          }
        }

        if (static_cast<std::int64_t>(filtered.size()) > safe_limit) {
          is_limited = true;
        }
        if (filtered.size() > static_cast<std::size_t>(safe_limit)) {
          filtered.resize(static_cast<std::size_t>(safe_limit));
        }

        return {std::move(filtered), is_limited};
      });

  std::vector<std::string> event_ids;
  event_ids.reserve(rows.size());
  for (const auto& r : rows) {
    event_ids.push_back(r.event_id);
  }

  auto events = get_events_as_list(event_ids, /*get_prev_content=*/true);

  pcp::types::RoomStreamToken next_key =
      !rows.empty()
          ? generate_next_token(direction, std::nullopt, rows.back().stream_ordering)
          : (to_key.has_value() ? *to_key : from_key);

  return PaginateEventsResult{
      .events = std::move(events),
      .next_token = std::move(next_key),
      .limited = limited,
  };
}

// ============================================================================
// Изменения членства пользователя (stream.py:942-1404)
// ============================================================================

std::vector<CurrentStateDeltaMembership>
StreamWorkerStore::get_current_state_delta_membership_changes_for_user(
    const std::string& user_id,
    const pcp::types::RoomStreamToken& from_key,
    const pcp::types::RoomStreamToken& to_key,
    const std::vector<std::string>& excluded_room_ids) {
  auto span = pcp::logging::start_active_span(
      "get_current_state_delta_membership_changes_for_user");

  if (from_key.topological.has_value() || to_key.topological.has_value()) {
    throw std::invalid_argument(
        "get_current_state_delta_membership_changes_for_user requires live "
        "tokens");
  }

  if (from_key == to_key) {
    return {};
  }

  if (!membership_stream_cache_->has_entity_changed(user_id, from_key.stream)) {
    return {};
  }

  auto membership_changes = db_pool_->run_interaction(
      "get_current_state_delta_membership_changes_for_user",
      [&](LoggingTransaction& txn) {
        const std::int64_t min_from_id = from_key.stream;
        const std::int64_t max_to_id = to_key.get_max_stream_pos();

        constexpr std::string_view kSql = R"SQL(
            SELECT
                s.room_id,
                e.event_id,
                s.instance_name,
                s.stream_id,
                m.membership,
                e.sender,
                s.prev_event_id,
                e_prev.instance_name AS prev_instance_name,
                e_prev.stream_ordering AS prev_stream_ordering,
                m_prev.membership AS prev_membership,
                e_prev.sender AS prev_sender
            FROM current_state_delta_stream AS s
                LEFT JOIN events AS e ON e.event_id = s.event_id
                LEFT JOIN room_memberships AS m ON m.event_id = s.event_id
                LEFT JOIN events AS e_prev ON e_prev.event_id = s.prev_event_id
                LEFT JOIN room_memberships AS m_prev ON m_prev.event_id = s.prev_event_id
            WHERE s.stream_id > ? AND s.stream_id <= ?
                AND s.type = ?
                AND s.state_key = ?
            ORDER BY s.stream_id ASC
        )SQL";

        txn.execute(kSql,
                    {
                        SqlValue(min_from_id),
                        SqlValue(max_to_id),
                        SqlValue(std::string(pcp::api::EventTypes::Member)),
                        SqlValue(user_id),
                    });

        std::vector<CurrentStateDeltaMembership> changes;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 11) {
            continue;
          }
          const std::string room_id = sql_as_str(row[0]);
          const auto event_id = sql_as_opt_str(row[1]);
          const auto inst_name = sql_as_opt_str(row[2]);
          const std::int64_t stream_ordering = sql_as_int(row[3]);
          const auto membership = sql_as_opt_str(row[4]);
          const auto sender = sql_as_opt_str(row[5]);
          const auto prev_event_id = sql_as_opt_str(row[6]);
          const auto prev_inst_name = sql_as_opt_str(row[7]);
          const auto prev_stream_ordering = sql_as_opt_int(row[8]);
          const auto prev_membership = sql_as_opt_str(row[9]);
          const auto prev_sender = sql_as_opt_str(row[10]);

          if (!filter_results_by_stream(from_key, to_key, inst_name,
                                        stream_ordering)) {
            continue;
          }

          // При выходе сервера из комнаты вставляется дополнительная строка с
          // event_id = NULL, ссылающаяся на предыдущий leave — не дублируем выход.
          if (!event_id.has_value() && prev_membership.has_value() &&
              *prev_membership == pcp::api::Membership::LEAVE) {
            continue;
          }

          std::optional<pcp::types::PersistedEventPosition> prev_pos;
          if (prev_stream_ordering.has_value()) {
            prev_pos = pcp::types::PersistedEventPosition(
                (prev_inst_name.has_value() && !prev_inst_name->empty())
                    ? *prev_inst_name
                    : std::string("master"),
                *prev_stream_ordering);
          }

          changes.push_back(CurrentStateDeltaMembership{
              .room_id = room_id,
              .event_id = event_id,
              .event_pos =
                  pcp::types::PersistedEventPosition(
                      (inst_name.has_value() && !inst_name->empty())
                          ? *inst_name
                          : std::string("master"),
                      stream_ordering),
              .membership = membership.has_value()
                                ? *membership
                                : std::string(pcp::api::Membership::LEAVE),
              .sender = sender,
              .prev_event_id = prev_event_id,
              .prev_event_pos = std::move(prev_pos),
              .prev_membership = prev_membership,
              .prev_sender = prev_sender,
          });
        }

        return changes;
      });

  if (excluded_room_ids.empty()) {
    return membership_changes;
  }

  const std::unordered_set<std::string> excluded_set(excluded_room_ids.begin(),
                                                     excluded_room_ids.end());
  std::vector<CurrentStateDeltaMembership> filtered;
  filtered.reserve(membership_changes.size());
  for (auto& change : membership_changes) {
    if (!excluded_set.contains(change.room_id)) {
      filtered.push_back(std::move(change));
    }
  }
  return filtered;
}

std::unordered_map<std::string, RoomsForUserStateReset>
StreamWorkerStore::get_sliding_sync_membership_changes(
    const std::string& user_id,
    const pcp::types::RoomStreamToken& from_key,
    const pcp::types::RoomStreamToken& to_key,
    const std::unordered_set<std::string>& excluded_room_ids) {
  auto span = pcp::logging::start_active_span(
      "get_sliding_sync_membership_changes");

  if (from_key.topological.has_value() || to_key.topological.has_value()) {
    throw std::invalid_argument(
        "get_sliding_sync_membership_changes requires live tokens");
  }

  if (from_key == to_key) {
    return {};
  }

  if (!membership_stream_cache_->has_entity_changed(user_id, from_key.stream)) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_sliding_sync_membership_changes",
      [&](LoggingTransaction& txn) {
        const std::int64_t min_from_id = from_key.stream;
        const std::int64_t max_to_id = to_key.get_max_stream_pos();

        // Объединяем out-of-band (outlier) изменения членства из
        // sliding_sync_membership_snapshots и обычные изменения из
        // current_state_delta_stream (stream.py:1204-1251).
        constexpr std::string_view kSql = R"SQL(
            SELECT
                room_id,
                membership_event_id,
                event_instance_name,
                event_stream_ordering,
                membership,
                sender,
                prev_membership,
                room_version
            FROM
            (
                SELECT
                    s.room_id,
                    s.membership_event_id,
                    s.event_instance_name,
                    s.event_stream_ordering,
                    s.membership,
                    s.sender,
                    NULL AS prev_membership
                FROM sliding_sync_membership_snapshots AS s
                    INNER JOIN events AS e ON e.event_id = s.membership_event_id
                WHERE
                    s.user_id = ?
                    AND e.outlier

                UNION ALL

                SELECT
                    s.room_id,
                    e.event_id AS membership_event_id,
                    s.instance_name AS event_instance_name,
                    s.stream_id AS event_stream_ordering,
                    m.membership,
                    e.sender,
                    m_prev.membership AS prev_membership
                FROM current_state_delta_stream AS s
                    LEFT JOIN events AS e ON e.event_id = s.event_id
                    LEFT JOIN room_memberships AS m ON m.event_id = s.event_id
                    LEFT JOIN room_memberships AS m_prev ON m_prev.event_id = s.prev_event_id
                WHERE
                    s.type = ?
                    AND s.state_key = ?
            ) AS c
            INNER JOIN rooms USING (room_id)
            WHERE event_stream_ordering > ? AND event_stream_ordering <= ?
            ORDER BY event_stream_ordering ASC
        )SQL";

        txn.execute(kSql,
                    {
                        SqlValue(user_id),
                        SqlValue(std::string(pcp::api::EventTypes::Member)),
                        SqlValue(user_id),
                        SqlValue(min_from_id),
                        SqlValue(max_to_id),
                    });

        std::unordered_map<std::string, RoomsForUserStateReset> changes;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 8) {
            continue;
          }
          const std::string room_id = sql_as_str(row[0]);
          const auto membership_event_id = sql_as_opt_str(row[1]);
          const auto event_instance_name = sql_as_opt_str(row[2]);
          const std::int64_t event_stream_ordering = sql_as_int(row[3]);
          const auto membership_opt = sql_as_opt_str(row[4]);
          const auto sender = sql_as_opt_str(row[5]);
          const auto prev_membership = sql_as_opt_str(row[6]);
          const std::string room_version_id = sql_as_str(row[7]);

          if (excluded_room_ids.contains(room_id)) {
            continue;
          }

          if (!filter_results_by_stream(from_key, to_key, event_instance_name,
                                        event_stream_ordering)) {
            continue;
          }

          if (!membership_event_id.has_value() && prev_membership.has_value() &&
              *prev_membership == pcp::api::Membership::LEAVE) {
            continue;
          }

          const std::string effective_membership =
              membership_opt.has_value()
                  ? *membership_opt
                  : std::string(pcp::api::Membership::LEAVE);

          // Пропускаем незначимые изменения (например, смену displayname при join -> join).
          if (prev_membership.has_value() &&
              effective_membership == *prev_membership) {
            continue;
          }

          changes[room_id] = RoomsForUserStateReset{
              .room_id = room_id,
              .sender = sender,
              .membership = effective_membership,
              .event_id = membership_event_id,
              .event_pos =
                  pcp::types::PersistedEventPosition(
                      (event_instance_name.has_value() &&
                       !event_instance_name->empty())
                          ? *event_instance_name
                          : std::string("master"),
                      event_stream_ordering),
              .room_version_id = room_version_id,
          };
        }

        return changes;
      });
}

std::vector<pcp::events::EventPtr>
StreamWorkerStore::get_membership_changes_for_user(
    const std::string& user_id,
    const pcp::types::RoomStreamToken& from_key,
    const pcp::types::RoomStreamToken& to_key,
    const std::vector<std::string>& excluded_rooms) {
  if (from_key == to_key) {
    return {};
  }

  if (!membership_stream_cache_->has_entity_changed(user_id, from_key.stream)) {
    return {};
  }

  const auto rows = db_pool_->run_interaction(
      "get_membership_changes_for_user",
      [&](LoggingTransaction& txn) {
        const std::int64_t min_from_id = from_key.stream;
        const std::int64_t max_to_id = to_key.get_max_stream_pos();

        SqlParams args{
            SqlValue(user_id),
            SqlValue(min_from_id),
            SqlValue(max_to_id),
        };

        std::string ignore_room_clause;
        if (!excluded_rooms.empty()) {
          auto [clause, ignore_args] = make_in_list_sql_clause(
              txn.database_engine(),
              "e.room_id",
              excluded_rooms,
              /*negative=*/true);
          ignore_room_clause = "AND " + clause;
          append_params(args, ignore_args);
        }

        const std::string sql =
            "SELECT m.event_id, instance_name, topological_ordering, "
            "stream_ordering "
            "FROM events AS e, room_memberships AS m "
            "WHERE e.event_id = m.event_id "
            "    AND m.user_id = ? "
            "    AND e.stream_ordering > ? AND e.stream_ordering <= ? " +
            ignore_room_clause + " ORDER BY e.stream_ordering ASC";

        txn.execute(sql, args);

        std::vector<EventDictReturn> out;
        for (const auto& r : txn.fetchall()) {
          if (r.size() < 4) {
            continue;
          }
          const std::string event_id = sql_as_str(r[0]);
          const auto inst_name = sql_as_opt_str(r[1]);
          const std::int64_t topo = sql_as_int(r[2]);
          const std::int64_t stream_ordering = sql_as_int(r[3]);
          if (filter_results(from_key, to_key, inst_name, topo,
                             stream_ordering)) {
            out.push_back(EventDictReturn{
                .event_id = event_id,
                .topological_ordering = std::nullopt,
                .stream_ordering = stream_ordering,
            });
          }
        }
        return out;
      });

  std::vector<std::string> event_ids;
  event_ids.reserve(rows.size());
  for (const auto& r : rows) {
    event_ids.push_back(r.event_id);
  }

  return get_events_as_list(event_ids, /*get_prev_content=*/true);
}

// ============================================================================
// Недавние события, последние позиции и токены (stream.py:1405-2169)
// ============================================================================

std::pair<std::vector<pcp::events::EventPtr>, pcp::types::RoomStreamToken>
StreamWorkerStore::get_recent_events_for_room(
    const std::string& room_id,
    std::int64_t limit,
    const pcp::types::RoomStreamToken& end_token) {
  auto [rows, token] = get_recent_event_ids_for_room(room_id, limit, end_token);

  std::vector<std::string> event_ids;
  event_ids.reserve(rows.size());
  for (const auto& r : rows) {
    event_ids.push_back(r.event_id);
  }

  auto events = get_events_as_list(event_ids, /*get_prev_content=*/true);
  return {std::move(events), std::move(token)};
}

std::pair<std::vector<EventDictReturn>, pcp::types::RoomStreamToken>
StreamWorkerStore::get_recent_event_ids_for_room(
    const std::string& room_id,
    std::int64_t limit,
    const pcp::types::RoomStreamToken& end_token) {
  if (limit <= 0) {
    return {{}, end_token};
  }

  auto res = db_pool_->run_interaction(
      "get_recent_event_ids_for_room",
      [this, &room_id, &end_token, limit](LoggingTransaction& txn) {
        return paginate_room_events_by_topological_ordering_txn(
            txn,
            room_id,
            end_token,
            std::nullopt,
            pcp::api::Direction::BACKWARDS,
            limit,
            nullptr);
      });

  // Возвращаем события в порядке возрастания топологического порядка.
  std::reverse(res.rows.begin(), res.rows.end());
  return {std::move(res.rows), std::move(res.next_token)};
}

std::optional<EventOrderingInfo>
StreamWorkerStore::get_room_event_before_stream_ordering(
    const std::string& room_id,
    std::int64_t stream_ordering) {
  return db_pool_->run_interaction(
      "get_room_event_before_stream_ordering",
      [&room_id, stream_ordering](
          LoggingTransaction& txn) -> std::optional<EventOrderingInfo> {
        constexpr std::string_view kSql = R"SQL(
            SELECT stream_ordering, topological_ordering, event_id
            FROM events
            LEFT JOIN rejections USING (event_id)
            WHERE room_id = ?
                AND stream_ordering <= ?
                AND NOT outlier
                AND rejections.event_id IS NULL
            ORDER BY stream_ordering DESC
            LIMIT 1
        )SQL";
        txn.execute(kSql, {SqlValue(room_id), SqlValue(stream_ordering)});
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 3) {
          return std::nullopt;
        }
        return EventOrderingInfo{
            .stream_ordering = sql_as_int((*row)[0]),
            .topological_ordering = sql_as_int((*row)[1]),
            .event_id = sql_as_str((*row)[2]),
        };
      });
}

std::optional<std::string>
StreamWorkerStore::get_last_event_id_in_room_before_stream_ordering(
    const std::string& room_id,
    const pcp::types::RoomStreamToken& end_token) {
  const auto last_event =
      get_last_event_pos_in_room_before_stream_ordering(room_id, end_token);
  if (last_event.has_value()) {
    return last_event->first;
  }
  return std::nullopt;
}

std::optional<std::pair<std::string, pcp::types::PersistedEventPosition>>
StreamWorkerStore::get_last_event_pos_in_room(
    const std::string& room_id,
    const std::vector<std::string>& event_types) {
  return db_pool_->run_interaction(
      "get_last_event_pos_in_room",
      [&](LoggingTransaction& txn)
          -> std::optional<
              std::pair<std::string, pcp::types::PersistedEventPosition>> {
        std::string event_type_clause;
        SqlParams params{SqlValue(room_id)};
        if (!event_types.empty()) {
          auto [clause, type_args] = make_in_list_sql_clause(
              txn.database_engine(), "type", event_types);
          event_type_clause = "AND " + clause;
          append_params(params, type_args);
        }

        const std::string sql =
            "SELECT event_id, stream_ordering, instance_name "
            "FROM events "
            "LEFT JOIN rejections USING (event_id) "
            "WHERE room_id = ? " +
            event_type_clause +
            "    AND NOT outlier "
            "    AND rejections.event_id IS NULL "
            "ORDER BY stream_ordering DESC "
            "LIMIT 1";

        txn.execute(sql, params);
        const auto row = txn.fetchone();
        if (!row.has_value() || row->size() < 3) {
          return std::nullopt;
        }
        const std::string event_id = sql_as_str((*row)[0]);
        const std::int64_t stream_ordering = sql_as_int((*row)[1]);
        const auto inst_name = sql_as_opt_str((*row)[2]);

        return std::make_pair(
            event_id,
            pcp::types::PersistedEventPosition(
                (inst_name.has_value() && !inst_name->empty())
                    ? *inst_name
                    : std::string("master"),
                stream_ordering));
      });
}

std::optional<std::pair<std::string, pcp::types::PersistedEventPosition>>
StreamWorkerStore::get_last_event_pos_in_room_before_stream_ordering(
    const std::string& room_id,
    const pcp::types::RoomStreamToken& end_token,
    const std::vector<std::string>& event_types) {
  auto span = pcp::logging::start_active_span(
      "get_last_event_pos_in_room_before_stream_ordering");

  return db_pool_->run_interaction(
      "get_last_event_pos_in_room_before_stream_ordering",
      [&](LoggingTransaction& txn)
          -> std::optional<
              std::pair<std::string, pcp::types::PersistedEventPosition>> {
        const std::int64_t min_stream = end_token.stream;
        const std::int64_t max_stream = end_token.get_max_stream_pos();

        std::string event_type_clause;
        SqlParams event_type_args;
        if (!event_types.empty()) {
          auto [clause, type_args] = make_in_list_sql_clause(
              txn.database_engine(), "type", event_types);
          event_type_clause = "AND " + clause;
          event_type_args = std::move(type_args);
        }

        // Первая ветка UNION ALL выбирает события внутри векторных часов токена
        // (min_stream, max_stream], вторая — ближайшее событие <= min_stream.
        const std::string sql =
            "SELECT * FROM ( "
            "    SELECT instance_name, stream_ordering, topological_ordering, "
            "           event_id "
            "    FROM events "
            "    LEFT JOIN rejections USING (event_id) "
            "    WHERE room_id = ? " +
            event_type_clause +
            "        AND ? < stream_ordering AND stream_ordering <= ? "
            "        AND NOT outlier "
            "        AND rejections.event_id IS NULL "
            "    ORDER BY stream_ordering DESC "
            ") AS a "
            "UNION ALL "
            "SELECT * FROM ( "
            "    SELECT instance_name, stream_ordering, topological_ordering, "
            "           event_id "
            "    FROM events "
            "    LEFT JOIN rejections USING (event_id) "
            "    WHERE room_id = ? " +
            event_type_clause +
            "        AND stream_ordering <= ? "
            "        AND NOT outlier "
            "        AND rejections.event_id IS NULL "
            "    ORDER BY stream_ordering DESC "
            "    LIMIT 1 "
            ") AS b "
            "ORDER BY stream_ordering DESC";

        SqlParams params;
        params.reserve(5 + 2 * event_type_args.size());
        params.emplace_back(room_id);
        append_params(params, event_type_args);
        params.emplace_back(min_stream);
        params.emplace_back(max_stream);
        params.emplace_back(room_id);
        append_params(params, event_type_args);
        params.emplace_back(min_stream);

        txn.execute(sql, params);

        for (const auto& r : txn.fetchall()) {
          if (r.size() < 4) {
            continue;
          }
          const auto inst_name = sql_as_opt_str(r[0]);
          const std::int64_t stream_ordering = sql_as_int(r[1]);
          const std::int64_t topo = sql_as_int(r[2]);
          const std::string event_id = sql_as_str(r[3]);

          if (filter_results(std::nullopt, end_token, inst_name, topo,
                             stream_ordering)) {
            return std::make_pair(
                event_id,
                pcp::types::PersistedEventPosition(
                    (inst_name.has_value() && !inst_name->empty())
                        ? *inst_name
                        : std::string("master"),
                    stream_ordering));
          }
        }

        return std::nullopt;
      });
}

std::unordered_map<std::string, std::int64_t>
StreamWorkerStore::bulk_get_last_event_pos_in_room_before_stream_ordering(
    const std::vector<std::string>& room_ids,
    const pcp::types::RoomStreamToken& end_token) {
  const auto uncapped_results = bulk_get_max_event_pos(room_ids);

  std::unordered_map<std::string, std::int64_t> results;
  std::unordered_set<std::string> recheck_rooms;
  const std::int64_t min_token = end_token.stream;

  for (const auto& [room_id, stream_opt] : uncapped_results) {
    if (!stream_opt.has_value()) {
      continue;
    }
    if (*stream_opt <= min_token) {
      results.emplace(room_id, *stream_opt);
    } else {
      recheck_rooms.insert(room_id);
    }
  }

  for (const auto& room_id : recheck_rooms) {
    const auto res =
        get_last_event_pos_in_room_before_stream_ordering(room_id, end_token);
    if (res.has_value()) {
      results[room_id] = res->second.stream;
    }
  }

  return results;
}

std::unordered_map<std::string, std::optional<std::int64_t>>
StreamWorkerStore::bulk_get_max_event_pos(
    const std::vector<std::string>& room_ids) {
  std::unordered_map<std::string, std::optional<std::int64_t>> results;
  if (room_ids.empty()) {
    return results;
  }

  // Сначала проверяем DeferredCache _get_max_event_pos.
  std::vector<std::string> uncached_room_ids;
  std::unordered_set<std::string> seen;
  for (const auto& room_id : room_ids) {
    if (!seen.insert(room_id).second) {
      continue;
    }
    const auto cached = max_event_pos_cache_.get_immediate(room_id);
    if (cached.has_value()) {
      results.emplace(room_id, *cached);
    } else {
      uncached_room_ids.push_back(room_id);
    }
  }

  if (uncached_room_ids.empty()) {
    return results;
  }

  const auto now_token = get_room_max_token();
  const std::int64_t max_pos = now_token.get_max_stream_pos();

  // Затем проверяем StreamChangeCache — если комната там есть, известна последняя позиция.
  std::vector<std::string> missing_room_ids;
  for (const auto& room_id : uncached_room_ids) {
    const auto stream_pos =
        events_stream_cache_->get_max_pos_of_last_change(room_id);
    if (stream_pos.has_value()) {
      results.emplace(room_id, *stream_pos);
      max_event_pos_cache_.prefill(room_id, *stream_pos);
    } else {
      missing_room_ids.push_back(room_id);
    }
  }

  if (missing_room_ids.empty()) {
    return results;
  }

  const bool use_sliding_sync = have_finished_sliding_sync_background_jobs();
  std::unordered_set<std::string> recheck_rooms;

  for (const auto& batch : pcp::util::batch_iter(missing_room_ids, 1000)) {
    std::unordered_map<std::string, std::optional<std::int64_t>> batch_results;

    if (use_sliding_sync) {
      batch_results = db_pool_->run_interaction(
          "bulk_get_max_event_pos_from_sliding_sync_tables_txn",
          [this, &batch](LoggingTransaction& txn) {
            const auto [clause, args] = make_in_list_sql_clause(
                *database_engine_, "room_id", batch);
            const std::string sql =
                "SELECT room_id, event_stream_ordering "
                "FROM sliding_sync_joined_rooms "
                "WHERE " +
                clause + " ORDER BY event_stream_ordering DESC";
            txn.execute(sql, args);

            std::unordered_map<std::string, std::optional<std::int64_t>> out;
            for (const auto& r : txn.fetchall()) {
              if (r.size() >= 2) {
                out.emplace(sql_as_str(r[0]), sql_as_opt_int(r[1]));
              }
            }
            return out;
          });
    } else {
      batch_results = db_pool_->run_interaction(
          "bulk_get_max_event_pos_fallback_txn",
          [this, &batch, max_pos](LoggingTransaction& txn) {
            const auto [clause, args] = make_in_list_sql_clause(
                *database_engine_, "room_id", batch);
            const std::string sql =
                "SELECT room_id, ("
                "    SELECT stream_ordering FROM events AS e "
                "    LEFT JOIN rejections USING (event_id) "
                "    WHERE e.room_id = r.room_id "
                "        AND e.stream_ordering <= ? "
                "        AND NOT outlier "
                "        AND rejection_reason IS NULL "
                "    ORDER BY stream_ordering DESC "
                "    LIMIT 1"
                ") "
                "FROM rooms AS r "
                "WHERE " +
                clause;

            SqlParams params;
            params.reserve(1 + args.size());
            params.emplace_back(max_pos);
            append_params(params, args);

            txn.execute(sql, params);

            std::unordered_map<std::string, std::optional<std::int64_t>> out;
            for (const auto& r : txn.fetchall()) {
              if (r.size() >= 2) {
                out.emplace(sql_as_str(r[0]), sql_as_opt_int(r[1]));
              }
            }
            return out;
          });
    }

    for (const auto& [room_id, pos_opt] : batch_results) {
      if (!pos_opt.has_value()) {
        results[room_id] = std::nullopt;
        max_event_pos_cache_.prefill(room_id, std::nullopt);
      } else if (*pos_opt <= now_token.stream) {
        results[room_id] = *pos_opt;
        max_event_pos_cache_.prefill(room_id, *pos_opt);
      } else {
        recheck_rooms.insert(room_id);
      }
    }
  }

  for (const auto& room_id : recheck_rooms) {
    const auto res =
        get_last_event_pos_in_room_before_stream_ordering(room_id, now_token);
    if (res.has_value()) {
      results[room_id] = res->second.stream;
      max_event_pos_cache_.prefill(room_id, res->second.stream);
    }
  }

  return results;
}

std::unordered_map<std::string, pcp::types::PersistedEventPosition>
StreamWorkerStore::get_first_non_state_event_positions(
    const std::vector<std::string>& room_ids,
    std::int64_t max_stream_ordering) {
  if (room_ids.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_first_non_state_event_positions",
      [&room_ids, max_stream_ordering](LoggingTransaction& txn) {
        std::unordered_map<std::string, pcp::types::PersistedEventPosition>
            positions;
        constexpr std::string_view kSql = R"SQL(
            SELECT instance_name, stream_ordering FROM events
            WHERE room_id = ? AND stream_ordering <= ?
            AND state_key IS NULL
            AND NOT outlier
            ORDER BY stream_ordering
            LIMIT 1
        )SQL";

        for (const auto& room_id : room_ids) {
          txn.execute(kSql, {SqlValue(room_id), SqlValue(max_stream_ordering)});
          const auto row = txn.fetchone();
          if (row.has_value() && row->size() >= 2) {
            const auto inst_name = sql_as_opt_str((*row)[0]);
            const std::int64_t stream_ordering = sql_as_int((*row)[1]);
            positions.emplace(
                room_id,
                pcp::types::PersistedEventPosition(
                    (inst_name.has_value() && !inst_name->empty())
                        ? *inst_name
                        : std::string("master"),
                    stream_ordering));
          }
        }
        return positions;
      });
}

pcp::types::RoomStreamToken
StreamWorkerStore::get_current_room_stream_token_for_room_id(
    const std::string& room_id) {
  const std::int64_t stream_ordering = get_room_max_stream_ordering();
  const std::int64_t topo = db_pool_->run_interaction(
      "_get_max_topological_txn",
      [this, &room_id](LoggingTransaction& txn) {
        return get_max_topological_txn(txn, room_id);
      });
  return pcp::types::RoomStreamToken(stream_ordering, topo);
}

std::optional<std::int64_t> StreamWorkerStore::get_stream_id_for_event_txn(
    LoggingTransaction& txn,
    const std::string& event_id,
    bool allow_none) const {
  const auto val = db_pool_->simple_select_one_onecol_txn(
      txn,
      "events",
      {{"event_id", SqlValue(event_id)}},
      "stream_ordering",
      allow_none);
  if (!val.has_value() || sql_is_null(*val)) {
    return std::nullopt;
  }
  return sql_as_int(*val);
}

pcp::types::PersistedEventPosition StreamWorkerStore::get_position_for_event(
    const std::string& event_id) {
  const auto row = db_pool_->simple_select_one(
      "events",
      {{"event_id", SqlValue(event_id)}},
      {"stream_ordering", "instance_name"},
      /*allow_none=*/false,
      "get_position_for_event");
  if (!row.has_value() || row->size() < 2) {
    throw pcp::api::StoreError(404, "Event not found: " + event_id);
  }
  const std::int64_t stream_ordering = sql_as_int((*row)[0]);
  const auto inst_name = sql_as_opt_str((*row)[1]);
  return pcp::types::PersistedEventPosition(
      (inst_name.has_value() && !inst_name->empty()) ? *inst_name
                                                     : std::string("master"),
      stream_ordering);
}

pcp::types::RoomStreamToken StreamWorkerStore::get_topological_token_for_event(
    const std::string& event_id) {
  const auto row = db_pool_->simple_select_one(
      "events",
      {{"event_id", SqlValue(event_id)}},
      {"stream_ordering", "topological_ordering"},
      /*allow_none=*/false,
      "get_topological_token_for_event");
  if (!row.has_value() || row->size() < 2) {
    throw pcp::api::StoreError(404, "Event not found: " + event_id);
  }
  return pcp::types::RoomStreamToken(sql_as_int((*row)[0]),
                                     sql_as_int((*row)[1]));
}

std::int64_t StreamWorkerStore::get_current_topological_token(
    const std::string& room_id,
    std::int64_t stream_key) {
  const std::string_view min_function =
      database_engine_->is_postgres() ? "LEAST" : "MIN";

  // Если stream_key новее всех событий в комнате, откатываем порог к последнему
  // событию комнаты через CTE fallback (stream.py:1979-1993).
  const std::string sql =
      "WITH fallback(max_stream_ordering) AS ( "
      "    SELECT MAX(stream_ordering) "
      "    FROM events "
      "    WHERE room_id = ? "
      ") "
      "SELECT COALESCE(MIN(topological_ordering), 0) FROM events "
      "WHERE room_id = ? "
      "  AND events.stream_ordering >= " +
      std::string(min_function) +
      "(?, (SELECT max_stream_ordering FROM fallback))";

  const auto rows = db_pool_->execute(
      "get_current_topological_token",
      sql,
      {SqlValue(room_id), SqlValue(room_id), SqlValue(stream_key)});
  if (!rows.empty() && !rows[0].empty() && !sql_is_null(rows[0][0])) {
    return sql_as_int(rows[0][0]);
  }
  return 0;
}

std::int64_t StreamWorkerStore::get_max_topological_txn(
    LoggingTransaction& txn,
    const std::string& room_id) const {
  txn.execute(
      "SELECT MAX(topological_ordering) FROM events WHERE room_id = ?",
      {SqlValue(room_id)});
  const auto rows = txn.fetchall();
  if (!rows.empty() && !rows[0].empty() && !sql_is_null(rows[0][0])) {
    return sql_as_int(rows[0][0]);
  }
  return 0;
}

EventsAround StreamWorkerStore::get_events_around(
    const std::string& room_id,
    const std::string& event_id,
    std::int64_t before_limit,
    std::int64_t after_limit,
    const pcp::api::Filter* event_filter) {
  const auto ids_result = db_pool_->run_interaction(
      "get_events_around",
      [this, &room_id, &event_id, before_limit, after_limit, event_filter](
          LoggingTransaction& txn) {
        return get_events_around_txn(
            txn, room_id, event_id, before_limit, after_limit, event_filter);
      });

  auto events_before =
      get_events_as_list(ids_result.before_event_ids, /*get_prev_content=*/true);
  auto events_after =
      get_events_as_list(ids_result.after_event_ids, /*get_prev_content=*/true);

  return EventsAround{
      .events_before = std::move(events_before),
      .events_after = std::move(events_after),
      .start = ids_result.start_token,
      .end = ids_result.end_token,
  };
}

StreamWorkerStore::EventsAroundIdsResult
StreamWorkerStore::get_events_around_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::string& event_id,
    std::int64_t before_limit,
    std::int64_t after_limit,
    const pcp::api::Filter* event_filter) const {
  const auto row = db_pool_->simple_select_one_txn(
      txn,
      "events",
      {{"event_id", SqlValue(event_id)}, {"room_id", SqlValue(room_id)}},
      {"stream_ordering", "topological_ordering"},
      /*allow_none=*/false);
  if (!row.has_value() || row->size() < 2) {
    throw pcp::api::StoreError(404, "Event not found in room: " + event_id);
  }

  const std::int64_t stream_ordering = sql_as_int((*row)[0]);
  const std::int64_t topological_ordering = sql_as_int((*row)[1]);

  // Пагинация назад включает токен, вперёд — исключает (stream.py:2081-2089).
  const pcp::types::RoomStreamToken before_token(stream_ordering,
                                                 topological_ordering - 1);
  const pcp::types::RoomStreamToken after_token(stream_ordering,
                                                topological_ordering);

  const auto before_res = paginate_room_events_by_topological_ordering_txn(
      txn,
      room_id,
      before_token,
      std::nullopt,
      pcp::api::Direction::BACKWARDS,
      before_limit,
      event_filter);

  const auto after_res = paginate_room_events_by_topological_ordering_txn(
      txn,
      room_id,
      after_token,
      std::nullopt,
      pcp::api::Direction::FORWARDS,
      after_limit,
      event_filter);

  EventsAroundIdsResult out;
  out.before_event_ids.reserve(before_res.rows.size());
  for (const auto& r : before_res.rows) {
    out.before_event_ids.push_back(r.event_id);
  }
  out.start_token = before_res.next_token;

  out.after_event_ids.reserve(after_res.rows.size());
  for (const auto& r : after_res.rows) {
    out.after_event_ids.push_back(r.event_id);
  }
  out.end_token = after_res.next_token;

  return out;
}

NewEventIdsStreamResult StreamWorkerStore::get_all_new_event_ids_stream(
    std::int64_t from_id,
    std::int64_t current_id,
    std::int64_t limit) {
  return db_pool_->run_interaction(
      "get_all_new_event_ids_stream",
      [from_id, current_id, limit](LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT e.stream_ordering, e.event_id, e.received_ts "
            "FROM events AS e "
            "WHERE ? < e.stream_ordering AND e.stream_ordering <= ? "
            "ORDER BY e.stream_ordering ASC "
            "LIMIT ?";

        const std::int64_t safe_limit = std::max<std::int64_t>(0, limit);
        txn.execute(kSql,
                    {SqlValue(from_id), SqlValue(current_id),
                     SqlValue(safe_limit)});
        const auto rows = txn.fetchall();

        std::int64_t upper_bound = current_id;
        if (static_cast<std::int64_t>(rows.size()) == safe_limit &&
            !rows.empty() && !rows.back().empty()) {
          upper_bound = sql_as_int(rows.back()[0]);
        }

        NewEventIdsStreamResult result;
        result.next_id = upper_bound;
        result.event_to_received_ts.reserve(rows.size());
        for (const auto& r : rows) {
          if (r.size() >= 3) {
            result.event_to_received_ts.emplace_back(sql_as_str(r[1]),
                                                     sql_as_opt_int(r[2]));
          }
        }
        return result;
      });
}

// ============================================================================
// Позиции исходящей федерации (stream.py:2170-2260)
// ============================================================================

std::int64_t StreamWorkerStore::get_federation_out_pos(const std::string& typ) {
  if (need_to_reset_federation_stream_positions_.load(
          std::memory_order_acquire)) {
    db_pool_->run_interaction(
        "_reset_federation_positions_txn",
        [this](LoggingTransaction& txn) { reset_federation_positions_txn(txn); });
    need_to_reset_federation_stream_positions_.store(false,
                                                     std::memory_order_release);
  }

  const auto val = db_pool_->simple_select_one_onecol(
      "federation_stream_position",
      {{"type", SqlValue(typ)}, {"instance_name", SqlValue(instance_name_)}},
      "stream_id",
      /*allow_none=*/false,
      "get_federation_out_pos");
  if (!val.has_value() || sql_is_null(*val)) {
    throw pcp::api::StoreError(
        404, "Missing federation_stream_position for type: " + typ);
  }
  return sql_as_int(*val);
}

void StreamWorkerStore::update_federation_out_pos(const std::string& typ,
                                                  std::int64_t stream_id) {
  if (need_to_reset_federation_stream_positions_.load(
          std::memory_order_acquire)) {
    db_pool_->run_interaction(
        "_reset_federation_positions_txn",
        [this](LoggingTransaction& txn) { reset_federation_positions_txn(txn); });
    need_to_reset_federation_stream_positions_.store(false,
                                                     std::memory_order_release);
  }

  db_pool_->simple_update_one(
      "federation_stream_position",
      {{"type", SqlValue(typ)}, {"instance_name", SqlValue(instance_name_)}},
      {{"stream_id", SqlValue(stream_id)}},
      "update_federation_out_pos");
}

void StreamWorkerStore::reset_federation_positions_txn(
    LoggingTransaction& txn) {
  if (!send_federation_) {
    return;
  }

  std::vector<std::string> configured_instances = federation_shard_instances_;
  if (configured_instances.empty()) {
    configured_instances.push_back(instance_name_);
  } else if (std::find(configured_instances.begin(),
                       configured_instances.end(),
                       instance_name_) == configured_instances.end()) {
    return;
  }

  const auto table_vals = db_pool_->simple_select_onecol_txn(
      txn, "federation_stream_position", {}, "instance_name");
  std::set<std::string> instances_in_table;
  for (const auto& v : table_vals) {
    if (!sql_is_null(v)) {
      instances_in_table.insert(sql_as_str(v));
    }
  }
  const std::set<std::string> configured_set(configured_instances.begin(),
                                             configured_instances.end());
  if (instances_in_table == configured_set) {
    return;
  }

  txn.execute(
      "SELECT type, MIN(stream_id) FROM federation_stream_position "
      "GROUP BY type");
  std::unordered_map<std::string, std::int64_t> min_positions;
  for (const auto& row : txn.fetchall()) {
    if (row.size() >= 2 && !sql_is_null(row[1])) {
      min_positions.emplace(sql_as_str(row[0]), sql_as_int(row[1]));
    }
  }

  if (min_positions.size() != 2 || !min_positions.contains("federation") ||
      !min_positions.contains("events")) {
    throw std::runtime_error(
        "Expected federation_stream_position to contain exactly 'federation' "
        "and 'events' types");
  }

  const auto [clause, args] = make_in_list_sql_clause(
      txn.database_engine(), "instance_name", configured_instances);
  txn.execute("DELETE FROM federation_stream_position WHERE NOT (" + clause + ")",
              args);

  for (const auto& [typ, pos] : min_positions) {
    db_pool_->simple_upsert_txn(
        txn,
        "federation_stream_position",
        {{"type", SqlValue(typ)}, {"instance_name", SqlValue(instance_name_)}},
        {{"stream_id", SqlValue(pos)}});
  }
}

bool StreamWorkerStore::has_room_changed_since(const std::string& room_id,
                                               std::int64_t stream_id) const {
  return events_stream_cache_->has_entity_changed(room_id, stream_id);
}

// ============================================================================
// Топологическая пагинация событий комнаты (stream.py:2264-2525)
// ============================================================================

PaginateEventIdsResult
StreamWorkerStore::paginate_room_events_by_topological_ordering_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_token,
    const std::optional<pcp::types::RoomStreamToken>& to_token,
    pcp::api::Direction direction,
    std::int64_t limit,
    const pcp::api::Filter* event_filter) const {
  if (direction == pcp::api::Direction::FORWARDS && to_token.has_value() &&
      to_token->is_before_or_eq(from_token)) {
    return PaginateEventIdsResult{{}, *to_token, false};
  }
  if (direction == pcp::api::Direction::BACKWARDS && to_token.has_value() &&
      from_token.is_before_or_eq(*to_token)) {
    return PaginateEventIdsResult{{}, *to_token, false};
  }

  const std::int64_t safe_limit = std::max<std::int64_t>(0, limit);
  const auto bounds_info = generate_pagination_bounds(
      direction,
      std::optional<pcp::types::RoomStreamToken>(from_token),
      to_token);

  auto [bounds_sql, bounds_args] = generate_pagination_where_clause(
      direction,
      {"event.topological_ordering", "event.stream_ordering"},
      bounds_info.from_bound,
      bounds_info.to_bound,
      *database_engine_);

  auto [filter_clause, filter_args] = filter_to_clause(event_filter);

  SqlParams args;
  args.reserve(2 + bounds_args.size() + filter_args.size());
  args.emplace_back(room_id);
  append_params(args, bounds_args);

  if (!filter_clause.empty()) {
    if (!bounds_sql.empty()) {
      bounds_sql += " AND " + filter_clause;
    } else {
      bounds_sql = filter_clause;
    }
    append_params(args, filter_args);
  }

  const std::int64_t requested_limit = safe_limit * 2;
  args.emplace_back(requested_limit);

  std::string select_keywords = "SELECT";
  std::string join_clause;
  bool needs_distinct = false;

  if (event_filter != nullptr && event_filter->labels().has_value() &&
      !event_filter->labels()->empty()) {
    join_clause +=
        " LEFT JOIN event_labels "
        " USING (event_id, room_id, topological_ordering) ";
    if (event_filter->labels()->size() > 1) {
      needs_distinct = true;
    }
  }

  if (event_filter != nullptr &&
      ((event_filter->related_by_senders().has_value() &&
        !event_filter->related_by_senders()->empty()) ||
       (event_filter->related_by_rel_types().has_value() &&
        !event_filter->related_by_rel_types()->empty()))) {
    needs_distinct = true;
    join_clause +=
        " LEFT JOIN event_relations AS relation "
        " ON (event.event_id = relation.relates_to_id) ";
    if (event_filter->related_by_senders().has_value() &&
        !event_filter->related_by_senders()->empty()) {
      join_clause +=
          " LEFT JOIN events AS related_event "
          " ON (relation.event_id = related_event.event_id) ";
    }
  }

  if (event_filter != nullptr &&
      ((event_filter->rel_types().has_value() &&
        !event_filter->rel_types()->empty()) ||
       !event_filter->not_rel_types().empty())) {
    join_clause +=
        " LEFT JOIN event_relations AS event_relation USING (event_id) ";
  }

  if (needs_distinct) {
    select_keywords += " DISTINCT";
  }

  std::string sql = select_keywords +
                    " event.event_id, event.instance_name, "
                    " event.topological_ordering, event.stream_ordering "
                    "FROM events AS event " +
                    join_clause +
                    "WHERE event.outlier = FALSE AND event.room_id = ?";
  if (!bounds_sql.empty()) {
    sql += " AND " + bounds_sql;
  }
  sql += " ORDER BY event.topological_ordering " + bounds_info.order +
         ", event.stream_ordering " + bounds_info.order + " LIMIT ?";

  txn.execute(sql, args);

  const auto fetched_rows = txn.fetchall();
  bool limited =
      static_cast<std::int64_t>(fetched_rows.size()) >= requested_limit;

  const std::optional<pcp::types::RoomStreamToken> lower_tok =
      (direction == pcp::api::Direction::BACKWARDS)
          ? to_token
          : std::optional<pcp::types::RoomStreamToken>(from_token);
  const std::optional<pcp::types::RoomStreamToken> upper_tok =
      (direction == pcp::api::Direction::BACKWARDS)
          ? std::optional<pcp::types::RoomStreamToken>(from_token)
          : to_token;

  std::vector<EventDictReturn> rows;
  rows.reserve(fetched_rows.size());
  for (const auto& r : fetched_rows) {
    if (r.size() < 4) {
      continue;
    }
    const std::string ev_id = sql_as_str(r[0]);
    const auto inst_name = sql_as_opt_str(r[1]);
    const std::int64_t topo = sql_as_int(r[2]);
    const std::int64_t stream_ordering = sql_as_int(r[3]);
    if (filter_results(lower_tok, upper_tok, inst_name, topo, stream_ordering)) {
      rows.push_back(EventDictReturn{
          .event_id = ev_id,
          .topological_ordering = topo,
          .stream_ordering = stream_ordering,
      });
    }
  }

  if (static_cast<std::int64_t>(rows.size()) > safe_limit) {
    limited = true;
  }
  if (rows.size() > static_cast<std::size_t>(safe_limit)) {
    rows.resize(static_cast<std::size_t>(safe_limit));
  }

  pcp::types::RoomStreamToken next_token =
      !rows.empty()
          ? generate_next_token(direction,
                                rows.back().topological_ordering,
                                rows.back().stream_ordering)
          : (to_token.has_value() ? *to_token : from_token);

  return PaginateEventIdsResult{
      .rows = std::move(rows),
      .next_token = std::move(next_token),
      .limited = limited,
  };
}

PaginateEventsResult StreamWorkerStore::paginate_room_events(
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_key,
    const std::optional<pcp::types::RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit,
    const pcp::api::Filter* event_filter) {
  return paginate_room_events_by_topological_ordering(
      room_id, from_key, to_key, direction, limit, event_filter);
}

PaginateEventsResult
StreamWorkerStore::paginate_room_events_by_topological_ordering(
    const std::string& room_id,
    const pcp::types::RoomStreamToken& from_key,
    const std::optional<pcp::types::RoomStreamToken>& to_key,
    pcp::api::Direction direction,
    std::int64_t limit,
    const pcp::api::Filter* event_filter) {
  auto span = pcp::logging::start_active_span(
      "paginate_room_events_by_topological_ordering");

  if (direction == pcp::api::Direction::FORWARDS && to_key.has_value() &&
      to_key->is_before_or_eq(from_key)) {
    return PaginateEventsResult{{}, *to_key, false};
  }
  if (direction == pcp::api::Direction::BACKWARDS && to_key.has_value() &&
      from_key.is_before_or_eq(*to_key)) {
    return PaginateEventsResult{{}, *to_key, false};
  }

  auto res = db_pool_->run_interaction(
      "paginate_room_events_by_topological_ordering",
      [this, &room_id, &from_key, &to_key, direction, limit, event_filter](
          LoggingTransaction& txn) {
        return paginate_room_events_by_topological_ordering_txn(
            txn, room_id, from_key, to_key, direction, limit, event_filter);
      });

  std::vector<std::string> event_ids;
  event_ids.reserve(res.rows.size());
  for (const auto& r : res.rows) {
    event_ids.push_back(r.event_id);
  }

  auto events = get_events_as_list(event_ids, /*get_prev_content=*/true);

  return PaginateEventsResult{
      .events = std::move(events),
      .next_token = std::move(res.next_token),
      .limited = res.limited,
  };
}

// ============================================================================
// Отображение instance_map и timeline_gaps (stream.py:2526-2632)
// ============================================================================

std::int64_t StreamWorkerStore::get_id_for_instance(
    std::string_view instance_name) const {
  const std::string name_key(instance_name);
  return instance_id_cache_.get_or_compute(name_key, [this, &name_key]() {
    return db_pool_->run_interaction(
        "get_id_for_instance",
        [this, &name_key](LoggingTransaction& txn) -> std::int64_t {
          const auto existing = db_pool_->simple_select_one_onecol_txn(
              txn,
              "instance_map",
              {{"instance_name", SqlValue(name_key)}},
              "instance_id",
              /*allow_none=*/true);
          if (existing.has_value() && !sql_is_null(*existing)) {
            return sql_as_int(*existing);
          }

          // Делаем UPSERT только при отсутствии записи, чтобы не раздувать sequence.
          db_pool_->simple_upsert_txn(txn,
                                      "instance_map",
                                      {{"instance_name", SqlValue(name_key)}},
                                      {});

          const auto inserted = db_pool_->simple_select_one_onecol_txn(
              txn,
              "instance_map",
              {{"instance_name", SqlValue(name_key)}},
              "instance_id",
              /*allow_none=*/false);
          if (!inserted.has_value() || sql_is_null(*inserted)) {
            throw pcp::api::StoreError(
                500, "Failed to resolve instance_id for " + name_key);
          }
          return sql_as_int(*inserted);
        });
  });
}

std::string StreamWorkerStore::get_name_from_instance_id(
    std::int64_t instance_id) const {
  return instance_name_cache_.get_or_compute(instance_id, [this, instance_id]() {
    const auto val = db_pool_->simple_select_one_onecol(
        "instance_map",
        {{"instance_id", SqlValue(instance_id)}},
        "instance_name",
        /*allow_none=*/false,
        "get_name_from_instance_id");
    if (!val.has_value() || sql_is_null(*val)) {
      throw pcp::api::StoreError(
          404,
          "Unknown instance_id in instance_map: " + std::to_string(instance_id));
    }
    return sql_as_str(*val);
  });
}

std::optional<pcp::types::RoomStreamToken> StreamWorkerStore::get_timeline_gaps(
    const std::string& room_id,
    const std::optional<pcp::types::RoomStreamToken>& from_token,
    const pcp::types::RoomStreamToken& to_token) {
  constexpr std::string_view kSql = R"SQL(
      SELECT instance_name, stream_ordering
      FROM timeline_gaps
      WHERE room_id = ? AND ? < stream_ordering AND stream_ordering <= ?
      ORDER BY stream_ordering
  )SQL";

  const std::int64_t from_stream = from_token.has_value() ? from_token->stream : 0;
  const auto rows = db_pool_->execute(
      "get_timeline_gaps",
      kSql,
      {SqlValue(room_id), SqlValue(from_stream),
       SqlValue(to_token.get_max_stream_pos())});

  if (rows.empty()) {
    return std::nullopt;
  }

  std::vector<pcp::types::PersistedEventPosition> positions;
  positions.reserve(rows.size());
  for (const auto& r : rows) {
    if (r.size() < 2) {
      continue;
    }
    const auto inst_name = sql_as_opt_str(r[0]);
    const std::int64_t stream_ordering = sql_as_int(r[1]);
    pcp::types::PersistedEventPosition pos(
        (inst_name.has_value() && !inst_name->empty()) ? *inst_name
                                                       : std::string("master"),
        stream_ordering);
    if (from_token.has_value() && !pos.persisted_after(*from_token)) {
      continue;
    }
    if (pos.persisted_after(to_token)) {
      continue;
    }
    positions.push_back(std::move(pos));
  }

  if (!positions.empty()) {
    // Возвращаем токен, гарантирующий включение события на позиции разрыва.
    return pcp::types::RoomStreamToken(positions.back().stream - 1);
  }

  return std::nullopt;
}

std::unordered_set<std::string>
StreamWorkerStore::get_rooms_that_might_have_updates(
    const std::vector<std::string>& room_ids,
    const pcp::types::RoomStreamToken& from_token) const {
  auto span = pcp::logging::start_active_span(
      "get_rooms_that_might_have_updates");
  return events_stream_cache_->get_entities_changed(room_ids, from_token.stream);
}

// ============================================================================
// Потоковые методы репликации и поиска (events_worker.py & controllers/state.py)
// ============================================================================

std::vector<ForwardEventRow> StreamWorkerStore::get_all_new_forward_event_rows(
    const std::string& instance_name,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  return db_pool_->run_interaction(
      "get_all_new_forward_event_rows",
      [&](LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT e.stream_ordering, e.event_id, e.room_id, e.type, "
            "       se.state_key, redacts, relates_to_id, membership, "
            "       rejections.reason IS NOT NULL, e.outlier "
            "FROM events AS e "
            "LEFT JOIN redactions USING (event_id) "
            "LEFT JOIN state_events AS se USING (event_id) "
            "LEFT JOIN event_relations USING (event_id) "
            "LEFT JOIN room_memberships USING (event_id) "
            "LEFT JOIN rejections USING (event_id) "
            "WHERE ? < stream_ordering AND stream_ordering <= ? "
            "  AND instance_name = ? "
            "ORDER BY stream_ordering ASC "
            "LIMIT ?";

        const std::int64_t safe_limit = std::max<std::int64_t>(0, limit);
        txn.execute(kSql,
                    {SqlValue(last_id), SqlValue(current_id),
                     SqlValue(instance_name), SqlValue(safe_limit)});

        std::vector<ForwardEventRow> out;
        const auto rows = txn.fetchall();
        out.reserve(rows.size());
        for (const auto& r : rows) {
          if (r.size() < 10) {
            continue;
          }
          out.push_back(ForwardEventRow{
              .stream_ordering = sql_as_int(r[0]),
              .event_id = sql_as_str(r[1]),
              .room_id = sql_as_str(r[2]),
              .type = sql_as_str(r[3]),
              .state_key = sql_as_opt_str(r[4]),
              .redacts = sql_as_opt_str(r[5]),
              .relates_to_id = sql_as_opt_str(r[6]),
              .membership = sql_as_opt_str(r[7]),
              .rejected = sql_as_bool(r[8], false),
              .outlier = sql_as_bool(r[9], false),
          });
        }
        return out;
      });
}

std::vector<ForwardEventRow> StreamWorkerStore::get_ex_outlier_stream_rows(
    const std::string& instance_name,
    std::int64_t last_id,
    std::int64_t current_id) {
  return db_pool_->run_interaction(
      "get_ex_outlier_stream_rows",
      [&](LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT out.event_stream_ordering, e.event_id, e.room_id, e.type, "
            "       se.state_key, redacts, relates_to_id, membership, "
            "       rejections.reason IS NOT NULL, e.outlier "
            "FROM events AS e "
            "INNER JOIN ex_outlier_stream AS out USING (event_id) "
            "LEFT JOIN redactions USING (event_id) "
            "LEFT JOIN state_events AS se USING (event_id) "
            "LEFT JOIN event_relations USING (event_id) "
            "LEFT JOIN room_memberships USING (event_id) "
            "LEFT JOIN rejections USING (event_id) "
            "WHERE ? < out.event_stream_ordering "
            "  AND out.event_stream_ordering <= ? "
            "  AND out.instance_name = ? "
            "ORDER BY out.event_stream_ordering ASC";

        txn.execute(kSql,
                    {SqlValue(last_id), SqlValue(current_id),
                     SqlValue(instance_name)});

        std::vector<ForwardEventRow> out;
        const auto rows = txn.fetchall();
        out.reserve(rows.size());
        for (const auto& r : rows) {
          if (r.size() < 10) {
            continue;
          }
          out.push_back(ForwardEventRow{
              .stream_ordering = sql_as_int(r[0]),
              .event_id = sql_as_str(r[1]),
              .room_id = sql_as_str(r[2]),
              .type = sql_as_str(r[3]),
              .state_key = sql_as_opt_str(r[4]),
              .redacts = sql_as_opt_str(r[5]),
              .relates_to_id = sql_as_opt_str(r[6]),
              .membership = sql_as_opt_str(r[7]),
              .rejected = sql_as_bool(r[8], false),
              .outlier = sql_as_bool(r[9], false),
          });
        }
        return out;
      });
}

StreamBackfillEventRowsResult StreamWorkerStore::get_all_new_backfill_event_rows(
    const std::string& instance_name,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  if (last_id == current_id) {
    return StreamBackfillEventRowsResult{{}, current_id, false};
  }

  return db_pool_->run_interaction(
      "get_all_new_backfill_event_rows",
      [&](LoggingTransaction& txn) {
        const std::int64_t safe_limit = std::max<std::int64_t>(0, limit);

        // В таблице events обратный поток хранится с отрицательными stream_ordering,
        // а репликация работает с положительными токенами (events_worker.py:2131-2186).
        constexpr std::string_view kEventsSql =
            "SELECT -e.stream_ordering, e.event_id, e.room_id, e.type, "
            "       se.state_key, redacts, relates_to_id "
            "FROM events AS e "
            "LEFT JOIN redactions USING (event_id) "
            "LEFT JOIN state_events AS se USING (event_id) "
            "LEFT JOIN event_relations USING (event_id) "
            "WHERE ? > stream_ordering AND stream_ordering >= ? "
            "  AND instance_name = ? "
            "ORDER BY stream_ordering ASC "
            "LIMIT ?";

        txn.execute(kEventsSql,
                    {SqlValue(-last_id), SqlValue(-current_id),
                     SqlValue(instance_name), SqlValue(safe_limit)});

        std::vector<BackfillEventRow> updates;
        for (const auto& r : txn.fetchall()) {
          if (r.size() < 7) {
            continue;
          }
          updates.push_back(BackfillEventRow{
              .stream_id = sql_as_int(r[0]),
              .event_id = sql_as_str(r[1]),
              .room_id = sql_as_str(r[2]),
              .type = sql_as_str(r[3]),
              .state_key = sql_as_opt_str(r[4]),
              .redacts = sql_as_opt_str(r[5]),
              .relates_to_id = sql_as_opt_str(r[6]),
          });
        }

        bool limited = false;
        std::int64_t upper_bound = current_id;
        if (static_cast<std::int64_t>(updates.size()) == safe_limit &&
            !updates.empty()) {
          upper_bound = updates.back().stream_id;
          limited = true;
        }

        constexpr std::string_view kExOutlierSql =
            "SELECT -event_stream_ordering, e.event_id, e.room_id, e.type, "
            "       se.state_key, redacts, relates_to_id "
            "FROM events AS e "
            "INNER JOIN ex_outlier_stream AS out USING (event_id) "
            "LEFT JOIN redactions USING (event_id) "
            "LEFT JOIN state_events AS se USING (event_id) "
            "LEFT JOIN event_relations USING (event_id) "
            "WHERE ? > event_stream_ordering "
            "  AND event_stream_ordering >= ? "
            "  AND out.instance_name = ? "
            "ORDER BY event_stream_ordering DESC";

        txn.execute(kExOutlierSql,
                    {SqlValue(-last_id), SqlValue(-upper_bound),
                     SqlValue(instance_name)});

        for (const auto& r : txn.fetchall()) {
          if (r.size() < 7) {
            continue;
          }
          updates.push_back(BackfillEventRow{
              .stream_id = sql_as_int(r[0]),
              .event_id = sql_as_str(r[1]),
              .room_id = sql_as_str(r[2]),
              .type = sql_as_str(r[3]),
              .state_key = sql_as_opt_str(r[4]),
              .redacts = sql_as_opt_str(r[5]),
              .relates_to_id = sql_as_opt_str(r[6]),
          });
        }

        if (static_cast<std::int64_t>(updates.size()) >= safe_limit &&
            !updates.empty()) {
          upper_bound = updates.back().stream_id;
          limited = true;
        }

        return StreamBackfillEventRowsResult{
            .updates = std::move(updates),
            .upper_bound = upper_bound,
            .limited = limited,
        };
      });
}

std::optional<std::string> StreamWorkerStore::get_event_id_for_timestamp(
    const std::string& room_id,
    std::int64_t timestamp,
    pcp::api::Direction direction) {
  const std::string_view comparison_operator =
      (direction == pcp::api::Direction::BACKWARDS) ? "<=" : ">=";
  const std::string_view order =
      (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

  const std::string sql =
      "SELECT event_id FROM events "
      "LEFT JOIN rejections USING (event_id) "
      "WHERE room_id = ? "
      "  AND origin_server_ts " +
      std::string(comparison_operator) +
      " ? "
      "  AND NOT outlier "
      "  AND rejections.event_id IS NULL "
      "ORDER BY origin_server_ts " +
      std::string(order) + ", depth " + std::string(order) +
      ", stream_ordering " + std::string(order) + " LIMIT 1";

  return db_pool_->run_interaction(
      "get_event_id_for_timestamp_txn",
      [&](LoggingTransaction& txn) -> std::optional<std::string> {
        txn.execute(sql, {SqlValue(room_id), SqlValue(timestamp)});
        const auto row = txn.fetchone();
        if (row.has_value() && !row->empty() && !sql_is_null((*row)[0])) {
          return sql_as_str((*row)[0]);
        }
        return std::nullopt;
      });
}

std::unordered_set<std::string>
StreamWorkerStore::get_current_hosts_in_room_or_partial_state_approximation(
    const std::string& room_id) {
  // Порядок запросов критичен (controllers/state.py): сначала читаем серверы
  // partial-state join, затем текущие хосты, чтобы избежать гонки при
  // снятии статуса partial state в параллельном потоке.
  auto hosts = get_partial_state_servers_at_join(room_id);
  const auto current_hosts = get_current_hosts_in_room(room_id);
  hosts.insert(current_hosts.begin(), current_hosts.end());
  return hosts;
}

bool StreamWorkerStore::have_finished_sliding_sync_background_jobs() {
  if (has_finished_sliding_sync_background_jobs_.load(
          std::memory_order_acquire)) {
    return true;
  }

  const std::vector<std::string> update_names{
      std::string(
          SLIDING_SYNC_PREFILL_JOINED_ROOMS_TO_RECALCULATE_TABLE_BG_UPDATE),
      std::string(SLIDING_SYNC_JOINED_ROOMS_BG_UPDATE),
      std::string(SLIDING_SYNC_MEMBERSHIP_SNAPSHOTS_BG_UPDATE),
  };

  bool finished = false;
  if (updates_ != nullptr) {
    finished = updates_->have_completed_background_updates(update_names);
  } else {
    finished = db_pool_->run_interaction(
        "have_finished_sliding_sync_background_jobs",
        [&](LoggingTransaction& txn) -> bool {
          const auto [clause, args] = make_in_list_sql_clause(
              txn.database_engine(), "update_name", update_names);
          txn.execute(
              "SELECT 1 FROM background_updates WHERE " + clause + " LIMIT 1",
              args);
          return !txn.fetchone().has_value();
        });
  }

  if (finished) {
    has_finished_sliding_sync_background_jobs_.store(true,
                                                     std::memory_order_release);
  }
  return finished;
}

// ============================================================================
// Виртуальные хуки межмодульных запросов (SQL-реализации по умолчанию)
// ============================================================================

std::unordered_set<std::string>
StreamWorkerStore::get_partial_state_servers_at_join(
    const std::string& room_id) {
  const auto rows = db_pool_->execute(
      "get_partial_state_servers_at_join",
      "SELECT server_name FROM partial_state_rooms_servers WHERE room_id = ?",
      {SqlValue(room_id)});

  std::unordered_set<std::string> servers;
  servers.reserve(rows.size());
  for (const auto& r : rows) {
    if (!r.empty() && !sql_is_null(r[0])) {
      servers.insert(sql_as_str(r[0]));
    }
  }
  return servers;
}

std::unordered_set<std::string> StreamWorkerStore::get_current_hosts_in_room(
    const std::string& room_id) {
  constexpr std::string_view kSql = R"SQL(
      SELECT DISTINCT c.state_key
      FROM current_state_events AS c
      LEFT JOIN room_memberships AS m USING (event_id)
      WHERE c.room_id = ?
        AND c.type = ?
        AND COALESCE(c.membership, m.membership) = ?
  )SQL";

  const auto rows = db_pool_->execute(
      "get_current_hosts_in_room",
      kSql,
      {
          SqlValue(room_id),
          SqlValue(std::string(pcp::api::EventTypes::Member)),
          SqlValue(std::string(pcp::api::Membership::JOIN)),
      });

  std::unordered_set<std::string> hosts;
  for (const auto& r : rows) {
    if (r.empty() || sql_is_null(r[0])) {
      continue;
    }
    const std::string user_id = sql_as_str(r[0]);
    try {
      hosts.insert(pcp::types::get_domain_from_id(user_id));
    } catch (const std::exception&) {
      // Игнорируем некорректные исторические state_key без двоеточия.
    }
  }
  return hosts;
}

std::vector<pcp::events::EventPtr> StreamWorkerStore::get_events_as_list(
    const std::vector<std::string>& event_ids,
    bool get_prev_content,
    bool allow_rejected) {
  if (event_ids.empty()) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_events_as_list",
      [&](LoggingTransaction& txn) {
        auto event_map = fetch_events_map_txn(txn, event_ids, allow_rejected);

        if (get_prev_content) {
          std::vector<std::string> prev_ids;
          std::unordered_set<std::string> prev_seen;
          for (const auto& [_, ev] : event_map) {
            if (!ev || !ev->is_state()) {
              continue;
            }
            const auto replaces = ev->unsigned_data().replaces_state();
            if (replaces.has_value() && !replaces->empty() &&
                !ev->unsigned_data().prev_content().has_value() &&
                prev_seen.insert(*replaces).second) {
              prev_ids.push_back(*replaces);
            }
          }

          if (!prev_ids.empty()) {
            const auto prev_map =
                fetch_events_map_txn(txn, prev_ids, /*allow_rejected=*/true);
            for (auto& [_, ev] : event_map) {
              if (!ev || !ev->is_state()) {
                continue;
              }
              const auto replaces = ev->unsigned_data().replaces_state();
              if (!replaces.has_value()) {
                continue;
              }
              const auto it = prev_map.find(*replaces);
              if (it != prev_map.end() && it->second) {
                ev->unsigned_data().set_prev_content(std::optional<pcp::Json>(it->second->content()));
                ev->unsigned_data().set_prev_sender(it->second->sender());
              }
            }
          }
        }

        std::vector<pcp::events::EventPtr> out;
        out.reserve(event_ids.size());
        for (const auto& id : event_ids) {
          const auto it = event_map.find(id);
          if (it != event_map.end() && it->second) {
            out.push_back(it->second);
          }
        }
        return out;
      });
}

}  // namespace pcp::storage::main
