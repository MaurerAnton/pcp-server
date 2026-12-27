#include "pcp/storage/databases/main/transactions_cache.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/storage/engines/postgres.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> cache_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.cache");
}

std::shared_ptr<pcp::logging::Logger> txn_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.transactions");
}

// Преобразует строку к нижнему регистру ASCII (для регистронезависимого поиска LIKE).
std::string to_lower_ascii(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (unsigned char ch : input) {
    out.push_back(static_cast<char>(std::tolower(ch)));
  }
  return out;
}

// Извлекает строковое представление элемента ключа кэша для записи в text[].
std::string cache_key_element_to_text(const SqlValue& value) {
  return std::visit(
      [](const auto& v) -> std::string {
        using T = std::decay_t<decltype(v)>;
        if constexpr (std::is_same_v<T, std::monostate>) {
          return "";
        } else if constexpr (std::is_same_v<T, std::string>) {
          return v;
        } else if constexpr (std::is_same_v<T, int64_t>) {
          return std::to_string(v);
        } else if constexpr (std::is_same_v<T, double>) {
          return std::to_string(v);
        } else if constexpr (std::is_same_v<T, bool>) {
          return v ? "true" : "false";
        } else {
          return std::string(reinterpret_cast<const char*>(v.data()), v.size());
        }
      },
      value);
}

// Преобразует вектор строк в CacheKey (вектор SqlValue).
CacheKey strings_to_cache_key(const std::vector<std::string>& items) {
  CacheKey key;
  key.reserve(items.size());
  for (const auto& item : items) {
    key.emplace_back(item);
  }
  return key;
}

// Безопасно извлекает строковое поле из pcp::Json-объекта.
std::optional<std::string> json_opt_string(const pcp::Json& obj,
                                           std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return std::nullopt;
  }
  if (it->is_string()) {
    return it->get<std::string>();
  }
  return std::nullopt;
}

// Безопасно извлекает булево поле из pcp::Json-объекта.
bool json_opt_bool(const pcp::Json& obj,
                   std::string_view key,
                   bool default_val = false) {
  if (!obj.is_object()) {
    return default_val;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return default_val;
  }
  if (it->is_boolean()) {
    return it->get<bool>();
  }
  if (it->is_number_integer()) {
    return it->get<int64_t>() != 0;
  }
  return default_val;
}

// Извлекает массив строк из поля `keys` JSON или текстового литерала PostgreSQL text[].
std::optional<std::vector<std::string>> parse_keys_from_sql_value(
    const SqlValue& value) {
  if (sql_is_null(value)) {
    return std::nullopt;
  }
  const std::string raw = sql_as_str(value);
  auto parsed = parse_pg_text_array(raw);
  std::vector<std::string> out;
  out.reserve(parsed.size());
  for (auto& item : parsed) {
    out.push_back(item.value_or(""));
  }
  return out;
}

}  // namespace

// ============================================================================
// Хелперы Sliding Sync state set и PostgreSQL text[]
// ============================================================================

const std::set<pcp::types::StateKey>& sliding_sync_relevant_state_set() {
  static const std::set<pcp::types::StateKey> kSet = {
      {std::string(pcp::api::EventTypes::Create), ""},
      {std::string(pcp::api::EventTypes::RoomEncryption), ""},
      {std::string(pcp::api::EventTypes::Name), ""},
      {std::string(pcp::api::EventTypes::Tombstone), ""},
  };
  return kSet;
}

bool is_sliding_sync_relevant_state(std::string_view event_type,
                                    std::string_view state_key) noexcept {
  if (!state_key.empty()) {
    return false;
  }
  return event_type == pcp::api::EventTypes::Create ||
         event_type == pcp::api::EventTypes::RoomEncryption ||
         event_type == pcp::api::EventTypes::Name ||
         event_type == pcp::api::EventTypes::Tombstone;
}

std::vector<std::optional<std::string>> parse_pg_text_array(
    std::string_view raw) {
  std::vector<std::optional<std::string>> result;
  if (raw.size() < 2 || raw.front() != '{' || raw.back() != '}') {
    if (!raw.empty()) {
      result.emplace_back(std::string(raw));
    }
    return result;
  }

  std::size_t pos = 1;
  const std::size_t end = raw.size() - 1;
  if (pos == end) {
    return result;
  }

  while (pos < end) {
    if (raw[pos] == '"') {
      // Элемент в двойных кавычках: поддерживаем экранирование \" и \\.
      ++pos;
      std::string elem;
      while (pos < end) {
        const char ch = raw[pos++];
        if (ch == '\\' && pos < end) {
          elem.push_back(raw[pos++]);
        } else if (ch == '"') {
          break;
        } else {
          elem.push_back(ch);
        }
      }
      result.emplace_back(std::move(elem));
      if (pos < end && raw[pos] == ',') {
        ++pos;
      }
    } else {
      const std::size_t start = pos;
      while (pos < end && raw[pos] != ',') {
        ++pos;
      }
      const std::string_view token = raw.substr(start, pos - start);
      if (token == "NULL") {
        result.emplace_back(std::nullopt);
      } else {
        result.emplace_back(std::string(token));
      }
      if (pos < end && raw[pos] == ',') {
        ++pos;
      }
    }
  }
  return result;
}

std::string encode_cache_key_as_pg_text_array(const CacheKey& keys) {
  SqlParams text_params;
  text_params.reserve(keys.size());
  for (const auto& elem : keys) {
    if (sql_is_null(elem)) {
      text_params.emplace_back(SQL_NULL);
    } else {
      text_params.emplace_back(cache_key_element_to_text(elem));
    }
  }
  return engines::format_pg_array_literal(text_params);
}

// ============================================================================
// Разбор строк потоков репликации (EventsStreamRow / BackfillStreamRow / CachesStreamRow)
// ============================================================================

EventsStreamRow EventsStreamRow::from_event(EventsStreamEventRow ev) {
  return EventsStreamRow{std::string(EventsStreamEventRow::TYPE_ID),
                         std::move(ev)};
}

EventsStreamRow EventsStreamRow::from_current_state(
    EventsStreamCurrentStateRow st) {
  return EventsStreamRow{std::string(EventsStreamCurrentStateRow::TYPE_ID),
                         std::move(st)};
}

EventsStreamRow EventsStreamRow::from_all_state(
    EventsStreamAllStateRow all_st) {
  return EventsStreamRow{std::string(EventsStreamAllStateRow::TYPE_ID),
                         std::move(all_st)};
}

std::optional<EventsStreamRow> EventsStreamRow::from_replication_row(
    const ReplicationRow& row) {
  std::string row_type;
  const pcp::Json* payload = nullptr;

  if (row.data.is_object() && row.data.contains("type") &&
      row.data["type"].is_string()) {
    row_type = row.data["type"].get<std::string>();
    if (row.data.contains("data") && row.data["data"].is_object()) {
      payload = &row.data["data"];
    } else {
      payload = &row.data;
    }
  } else if (!row.values.empty()) {
    row_type = sql_as_str(row.values[0]);
  } else {
    return std::nullopt;
  }

  if (row_type == EventsStreamEventRow::TYPE_ID) {
    EventsStreamEventRow ev;
    if (payload != nullptr) {
      ev.event_id = json_opt_string(*payload, "event_id").value_or("");
      ev.room_id = json_opt_string(*payload, "room_id").value_or("");
      ev.type = json_opt_string(*payload, "event_type")
                    .value_or(json_opt_string(*payload, "etype")
                                  .value_or(json_opt_string(*payload, "type")
                                                .value_or("")));
      ev.state_key = json_opt_string(*payload, "state_key");
      ev.redacts = json_opt_string(*payload, "redacts");
      ev.relates_to = json_opt_string(*payload, "relates_to");
      ev.membership = json_opt_string(*payload, "membership");
      ev.rejected = json_opt_bool(*payload, "rejected", false);
      ev.outlier = json_opt_bool(*payload, "outlier", false);
    } else if (row.values.size() >= 4) {
      ev.event_id = sql_as_str(row.values[1]);
      ev.room_id = sql_as_str(row.values[2]);
      ev.type = sql_as_str(row.values[3]);
      if (row.values.size() > 4) {
        ev.state_key = sql_as_opt_str(row.values[4]);
      }
      if (row.values.size() > 5) {
        ev.redacts = sql_as_opt_str(row.values[5]);
      }
      if (row.values.size() > 6) {
        ev.relates_to = sql_as_opt_str(row.values[6]);
      }
      if (row.values.size() > 7) {
        ev.membership = sql_as_opt_str(row.values[7]);
      }
      if (row.values.size() > 8) {
        ev.rejected = sql_as_bool(row.values[8], false);
      }
      if (row.values.size() > 9) {
        ev.outlier = sql_as_bool(row.values[9], false);
      }
    }
    return from_event(std::move(ev));
  }

  if (row_type == EventsStreamCurrentStateRow::TYPE_ID) {
    EventsStreamCurrentStateRow st;
    if (payload != nullptr) {
      st.room_id = json_opt_string(*payload, "room_id").value_or("");
      st.type = json_opt_string(*payload, "event_type")
                    .value_or(json_opt_string(*payload, "etype")
                                  .value_or(json_opt_string(*payload, "type")
                                                .value_or("")));
      st.state_key = json_opt_string(*payload, "state_key").value_or("");
      st.event_id = json_opt_string(*payload, "event_id");
    } else if (row.values.size() >= 4) {
      st.room_id = sql_as_str(row.values[1]);
      st.type = sql_as_str(row.values[2]);
      st.state_key = sql_as_str(row.values[3]);
      if (row.values.size() > 4) {
        st.event_id = sql_as_opt_str(row.values[4]);
      }
    }
    return from_current_state(std::move(st));
  }

  if (row_type == EventsStreamAllStateRow::TYPE_ID) {
    EventsStreamAllStateRow all_st;
    if (payload != nullptr) {
      all_st.room_id = json_opt_string(*payload, "room_id").value_or("");
    } else if (row.values.size() >= 2) {
      all_st.room_id = sql_as_str(row.values[1]);
    }
    return from_all_state(std::move(all_st));
  }

  throw std::runtime_error("Unknown events stream row type " + row_type);
}

std::optional<BackfillStreamRow> BackfillStreamRow::from_replication_row(
    const ReplicationRow& row) {
  BackfillStreamRow out;
  if (row.data.is_object() && row.data.contains("event_id")) {
    out.event_id = json_opt_string(row.data, "event_id").value_or("");
    out.room_id = json_opt_string(row.data, "room_id").value_or("");
    out.type = json_opt_string(row.data, "type").value_or("");
    out.state_key = json_opt_string(row.data, "state_key");
    out.redacts = json_opt_string(row.data, "redacts");
    out.relates_to = json_opt_string(row.data, "relates_to");
    return out;
  }
  if (row.values.size() >= 3) {
    out.event_id = sql_as_str(row.values[0]);
    out.room_id = sql_as_str(row.values[1]);
    out.type = sql_as_str(row.values[2]);
    if (row.values.size() > 3) {
      out.state_key = sql_as_opt_str(row.values[3]);
    }
    if (row.values.size() > 4) {
      out.redacts = sql_as_opt_str(row.values[4]);
    }
    if (row.values.size() > 5) {
      out.relates_to = sql_as_opt_str(row.values[5]);
    }
    return out;
  }
  return std::nullopt;
}

std::optional<CachesStreamRow> CachesStreamRow::from_replication_row(
    const ReplicationRow& row) {
  CachesStreamRow out;
  if (row.data.is_object() && row.data.contains("cache_func")) {
    out.cache_func = json_opt_string(row.data, "cache_func").value_or("");
    if (row.data.contains("keys") && row.data["keys"].is_array()) {
      std::vector<std::string> parsed_keys;
      parsed_keys.reserve(row.data["keys"].size());
      for (const auto& elem : row.data["keys"]) {
        if (elem.is_string()) {
          parsed_keys.push_back(elem.get<std::string>());
        } else if (elem.is_null()) {
          parsed_keys.emplace_back("");
        } else {
          parsed_keys.push_back(elem.dump());
        }
      }
      out.keys = std::move(parsed_keys);
    } else if (row.data.contains("keys") && row.data["keys"].is_null()) {
      out.keys = std::nullopt;
    }
    if (row.data.contains("invalidation_ts") &&
        row.data["invalidation_ts"].is_number_integer()) {
      out.invalidation_ts = row.data["invalidation_ts"].get<std::int64_t>();
    }
    return out;
  }
  if (row.values.size() >= 2) {
    out.cache_func = sql_as_str(row.values[0]);
    out.keys = parse_keys_from_sql_value(row.values[1]);
    if (row.values.size() > 2) {
      out.invalidation_ts = sql_as_int(row.values[2], 0);
    }
    return out;
  }
  return std::nullopt;
}

// ============================================================================
// CacheInvalidationWorkerStore
// ============================================================================

CacheInvalidationWorkerStore::CacheInvalidationWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      instance_name_(config.worker.instance_name),
      notify_replication_(std::move(notify_replication)),
      cache_alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_cache_invalidation_store(
      db_conn, config.worker.run_background_tasks, updates);
}

CacheInvalidationWorkerStore::CacheInvalidationWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    bool run_background_tasks,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      instance_name_(std::move(instance_name)),
      notify_replication_(std::move(notify_replication)),
      cache_alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_cache_invalidation_store(nullptr, run_background_tasks, updates);
}

CacheInvalidationWorkerStore::~CacheInvalidationWorkerStore() {
  if (cache_alive_flag_) {
    cache_alive_flag_->store(false, std::memory_order_release);
  }
  std::shared_ptr<pcp::util::DelayedCall> call;
  {
    std::lock_guard<std::mutex> lock(cleanup_timer_mutex_);
    call = std::move(cleanup_delayed_call_);
  }
  if (call && clock_ != nullptr) {
    clock_->cancel_call_later(call, /*ignore_errs=*/true);
  }
}

void CacheInvalidationWorkerStore::register_background_updates(
    BackgroundUpdater& updates) {
  updates.register_background_index_update(
      "cache_invalidation_index_by_instance",
      "cache_invalidation_stream_by_instance_instance_index",
      "cache_invalidation_stream_by_instance",
      {"instance_name", "stream_id"},
      /*where_clause=*/std::nullopt,
      /*unique=*/false,
      /*psql_only=*/true);
}

void CacheInvalidationWorkerStore::init_cache_invalidation_store(
    LoggingDatabaseConnection* db_conn,
    bool run_background_tasks,
    BackgroundUpdater* updates) {
  if (updates != nullptr) {
    register_background_updates(*updates);
  }

  if (database_engine_->is_postgres()) {
    // Задаём пустой список writers: при перезапуске нам не нужно догонять старые
    // инвалидации, поскольку локальные кэши всё равно пусты (cache.py:114-134).
    util::MultiWriterIdGeneratorOptions opts{
        .stream_name = std::string(CACHES_STREAM_NAME),
        .server_name = server_name_,
        .instance_name = instance_name_,
        .tables = {{"cache_invalidation_stream_by_instance",
                    "instance_name",
                    "stream_id"}},
        .sequence_name = "cache_invalidation_stream_seq",
        .writers = {},
        .positive = true,
        .notify_replication = notify_replication_,
    };
    if (db_conn != nullptr) {
      cache_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
          *db_conn, db_pool_.get(), std::move(opts));
    } else {
      db_pool_->run_with_connection([&](LoggingDatabaseConnection& conn) {
        cache_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
            conn, db_pool_.get(), std::move(opts));
      });
    }
  }

  // Периодическая очистка таблицы инвалидаций используется только на PostgreSQL.
  if (run_background_tasks && database_engine_->is_postgres()) {
    schedule_cache_cleanup(
        std::chrono::duration_cast<std::chrono::seconds>(CATCH_UP_CLEANUP_INTERVAL));
  }
}

void CacheInvalidationWorkerStore::schedule_cache_cleanup(
    std::chrono::seconds delay) {
  if (clock_ == nullptr || !cache_alive_flag_ ||
      !cache_alive_flag_->load(std::memory_order_acquire)) {
    return;
  }

  auto alive = cache_alive_flag_;
  auto call = clock_->call_later(delay, [this, alive]() {
    if (!alive->load(std::memory_order_acquire)) {
      return;
    }
    this->clean_up_cache_invalidation_wrapper();
  });

  std::lock_guard<std::mutex> lock(cleanup_timer_mutex_);
  cleanup_delayed_call_ = std::move(call);
}

UpdatedCachesResult CacheInvalidationWorkerStore::get_all_updated_caches(
    const std::string& instance_name,
    std::int64_t last_id,
    std::int64_t current_id,
    std::int64_t limit) {
  if (last_id == current_id) {
    return UpdatedCachesResult{{}, current_id, false};
  }

  return db_pool_->run_interaction(
      "get_all_updated_caches",
      [&](LoggingTransaction& txn) -> UpdatedCachesResult {
        // Намеренно не ограничиваем сверху по current_id, чтобы доставлять
        // инвалидации как можно быстрее (операция идемпотентна; cache.py:181-199).
        constexpr std::string_view kSql = R"SQL(
            SELECT stream_id, cache_func, keys, invalidation_ts
            FROM cache_invalidation_stream_by_instance
            WHERE stream_id > ? AND instance_name = ?
            ORDER BY stream_id ASC
            LIMIT ?
        )SQL";
        txn.execute(kSql,
                    {SqlValue(last_id), SqlValue(instance_name), SqlValue(limit)});
        const auto rows = txn.fetchall();

        UpdatedCachesResult result;
        result.updates.reserve(rows.size());
        for (const auto& r : rows) {
          if (r.size() < 4) {
            continue;
          }
          CacheInvalidationUpdate upd;
          upd.stream_id = sql_as_int(r[0]);
          upd.row.cache_func = sql_as_str(r[1]);
          upd.row.keys = parse_keys_from_sql_value(r[2]);
          upd.row.invalidation_ts = sql_as_int(r[3], 0);
          result.updates.push_back(std::move(upd));
        }

        result.limited = false;
        result.upto_token = current_id;
        if (static_cast<std::int64_t>(result.updates.size()) >= limit &&
            !result.updates.empty()) {
          result.upto_token = result.updates.back().stream_id;
          result.limited = true;
        }
        return result;
      });
}

void CacheInvalidationWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == EVENTS_STREAM_NAME) {
    std::vector<EventsStreamRow> parsed;
    parsed.reserve(rows.size());
    for (const auto& row : rows) {
      auto maybe = EventsStreamRow::from_replication_row(row);
      if (maybe.has_value()) {
        parsed.push_back(std::move(*maybe));
      }
    }
    process_events_replication_rows(instance_name, token, parsed);
  } else if (stream_name == BACKFILL_STREAM_NAME) {
    std::vector<BackfillStreamRow> parsed;
    parsed.reserve(rows.size());
    for (const auto& row : rows) {
      auto maybe = BackfillStreamRow::from_replication_row(row);
      if (maybe.has_value()) {
        parsed.push_back(std::move(*maybe));
      }
    }
    process_backfill_replication_rows(instance_name, token, parsed);
  } else if (stream_name == CACHES_STREAM_NAME) {
    std::vector<CachesStreamRow> parsed;
    parsed.reserve(rows.size());
    for (const auto& row : rows) {
      auto maybe = CachesStreamRow::from_replication_row(row);
      if (maybe.has_value()) {
        parsed.push_back(std::move(*maybe));
      }
    }
    process_caches_replication_rows(instance_name, token, parsed);
  }

  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void CacheInvalidationWorkerStore::process_events_replication_rows(
    std::string_view /*instance_name*/,
    std::int64_t token,
    const std::vector<EventsStreamRow>& rows) {
  for (const auto& row : rows) {
    process_event_stream_row(token, row);
  }
}

void CacheInvalidationWorkerStore::process_backfill_replication_rows(
    std::string_view /*instance_name*/,
    std::int64_t token,
    const std::vector<BackfillStreamRow>& rows) {
  for (const auto& row : rows) {
    invalidate_caches_for_event(
        -token,
        row.event_id,
        row.room_id,
        row.type,
        row.state_key,
        row.redacts,
        row.relates_to,
        /*backfilled=*/true);
  }
}

void CacheInvalidationWorkerStore::process_caches_replication_rows(
    std::string_view /*instance_name*/,
    std::int64_t token,
    const std::vector<CachesStreamRow>& rows) {
  for (const auto& row : rows) {
    if (row.cache_func == CURRENT_STATE_CACHE_NAME) {
      if (!row.keys.has_value() || row.keys->empty()) {
        throw std::runtime_error(
            "Can't send an 'invalidate all' for current state cache");
      }
      const std::string& room_id = (*row.keys)[0];
      std::unordered_set<std::string> unique_members;
      std::vector<std::string> members_changed;
      for (std::size_t i = 1; i < row.keys->size(); ++i) {
        if (unique_members.insert((*row.keys)[i]).second) {
          members_changed.push_back((*row.keys)[i]);
        }
      }

      invalidate_state_caches(room_id, members_changed);
      if (curr_state_delta_stream_cache_ != nullptr) {
        curr_state_delta_stream_cache_->entity_has_changed(room_id, token);
      }
      if (membership_stream_cache_ != nullptr) {
        for (const auto& user_id : members_changed) {
          membership_stream_cache_->entity_has_changed(user_id, token);
        }
      }
    } else if (row.cache_func == PURGE_HISTORY_CACHE_NAME) {
      if (!row.keys.has_value() || row.keys->empty()) {
        throw std::runtime_error(
            "Can't send an 'invalidate all' for 'purge history' cache");
      }
      invalidate_caches_for_room_events((*row.keys)[0]);
    } else if (row.cache_func == DELETE_ROOM_CACHE_NAME) {
      if (!row.keys.has_value() || row.keys->empty()) {
        throw std::runtime_error(
            "Can't send an 'invalidate all' for 'delete room' cache");
      }
      const std::string& room_id = (*row.keys)[0];
      invalidate_caches_for_room_events(room_id);
      invalidate_caches_for_room(room_id);
      if (curr_state_delta_stream_cache_ != nullptr) {
        curr_state_delta_stream_cache_->entity_has_changed(room_id, token);
      }
      // Намеренно не вызываем membership_stream_cache_->all_entities_changed(token)
      // по тем же причинам производительности, что и в cache.py:259-284.
    } else if (row.cache_func ==
               GET_E2E_CROSS_SIGNING_SIGNATURES_FOR_DEVICE_CACHE_NAME) {
      if (!row.keys.has_value()) {
        attempt_to_invalidate_cache(row.cache_func, std::nullopt);
        continue;
      }
      for (const auto& json_str : *row.keys) {
        try {
          const pcp::Json parsed = pcp::Json::parse(json_str);
          if (!parsed.is_array() || parsed.size() != 2 ||
              !parsed[0].is_string() || !parsed[1].is_string()) {
            cache_logger()->errorf(
                "Failed to deserialise cache key as valid JSON: %s",
                json_str.c_str());
            continue;
          }
          const CacheKey key = {SqlValue(parsed[0].get<std::string>()),
                                SqlValue(parsed[1].get<std::string>())};
          attempt_to_invalidate_cache(row.cache_func, key);
        } catch (const std::exception&) {
          cache_logger()->errorf(
              "Failed to deserialise cache key as valid JSON: %s",
              json_str.c_str());
          continue;
        }
      }
    } else if (row.cache_func == GET_SERVER_KEYS_JSON_CACHE_NAME) {
      if (!row.keys.has_value()) {
        attempt_to_invalidate_cache(row.cache_func, std::nullopt);
        continue;
      }
      for (const auto& json_str : *row.keys) {
        try {
          const pcp::Json parsed = pcp::Json::parse(json_str);
          if (!parsed.is_array() || parsed.size() != 2 ||
              !parsed[0].is_string() || !parsed[1].is_string()) {
            cache_logger()->errorf(
                "Failed to deserialise cache key as valid JSON: %s",
                json_str.c_str());
            continue;
          }
          const CacheKey key = {SqlValue(parsed[0].get<std::string>()),
                                SqlValue(parsed[1].get<std::string>())};
          attempt_to_invalidate_cache(row.cache_func, key);
        } catch (const std::exception&) {
          cache_logger()->errorf(
              "Failed to deserialise cache key as valid JSON: %s",
              json_str.c_str());
          continue;
        }
      }
    } else {
      std::optional<CacheKey> key;
      if (row.keys.has_value()) {
        key = strings_to_cache_key(*row.keys);
      }
      attempt_to_invalidate_cache(row.cache_func, key);
    }
  }
}

void CacheInvalidationWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    std::int64_t token) {
  if (stream_name == CACHES_STREAM_NAME) {
    if (cache_id_gen_) {
      cache_id_gen_->advance(instance_name, token);
    }
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

void CacheInvalidationWorkerStore::process_event_stream_row(
    std::int64_t token,
    const EventsStreamRow& row) {
  if (row.type == EventsStreamEventRow::TYPE_ID) {
    const auto& data = std::get<EventsStreamEventRow>(row.data);
    invalidate_caches_for_event(token,
                                data.event_id,
                                data.room_id,
                                data.type,
                                data.state_key,
                                data.redacts,
                                data.relates_to,
                                /*backfilled=*/false);
  } else if (row.type == EventsStreamCurrentStateRow::TYPE_ID) {
    const auto& data = std::get<EventsStreamCurrentStateRow>(row.data);
    if (curr_state_delta_stream_cache_ != nullptr) {
      curr_state_delta_stream_cache_->entity_has_changed(data.room_id, token);
    }

    if (data.type == pcp::api::EventTypes::Member) {
      attempt_to_invalidate_cache("get_rooms_for_user",
                                  CacheKey{SqlValue(data.state_key)});
      attempt_to_invalidate_cache(
          "get_sliding_sync_rooms_for_user_from_membership_snapshots",
          std::nullopt);
      if (membership_stream_cache_ != nullptr) {
        membership_stream_cache_->entity_has_changed(data.state_key, token);
      }
    } else if (data.type == pcp::api::EventTypes::RoomEncryption) {
      attempt_to_invalidate_cache("get_room_encryption",
                                  CacheKey{SqlValue(data.room_id)});
    } else if (data.type == pcp::api::EventTypes::Create) {
      attempt_to_invalidate_cache("get_room_type",
                                  CacheKey{SqlValue(data.room_id)});
    }

    if (is_sliding_sync_relevant_state(data.type, data.state_key)) {
      attempt_to_invalidate_cache(
          "get_sliding_sync_rooms_for_user_from_membership_snapshots",
          std::nullopt);
    }
  } else if (row.type == EventsStreamAllStateRow::TYPE_ID) {
    const auto& data = std::get<EventsStreamAllStateRow>(row.data);
    if (curr_state_delta_stream_cache_ != nullptr) {
      curr_state_delta_stream_cache_->entity_has_changed(data.room_id, token);
    }
    if (membership_stream_cache_ != nullptr) {
      membership_stream_cache_->all_entities_changed(token);
    }
    attempt_to_invalidate_cache("get_rooms_for_user", std::nullopt);
    attempt_to_invalidate_cache("get_room_type",
                                CacheKey{SqlValue(data.room_id)});
    attempt_to_invalidate_cache("get_room_encryption",
                                CacheKey{SqlValue(data.room_id)});
    attempt_to_invalidate_cache(
        "get_sliding_sync_rooms_for_user_from_membership_snapshots",
        std::nullopt);
  } else {
    throw std::runtime_error("Unknown events stream row type " + row.type);
  }
}

void CacheInvalidationWorkerStore::invalidate_caches_for_event(
    std::int64_t stream_ordering,
    const std::string& event_id,
    const std::string& room_id,
    const std::string& etype,
    const std::optional<std::string>& state_key,
    const std::optional<std::string>& redacts,
    const std::optional<std::string>& relates_to,
    bool backfilled) {
  // Инвалидируем локальный кэш объектов событий (cache.py:423).
  invalidate_local_get_event_cache(event_id);

  const CacheKey room_key = {SqlValue(room_id)};
  const CacheKey room_event_key = {SqlValue(room_id), SqlValue(event_id)};
  const CacheKey event_key = {SqlValue(event_id)};

  attempt_to_invalidate_cache("have_seen_event", room_event_key);
  attempt_to_invalidate_cache("get_latest_event_ids_in_room", room_key);
  attempt_to_invalidate_cache("get_unread_event_push_actions_by_room_for_user",
                              room_key);
  attempt_to_invalidate_cache("get_metadata_for_event", room_event_key);
  attempt_to_invalidate_cache("_get_max_event_pos", room_key);
  attempt_to_invalidate_cache("_get_membership_from_event_id", event_key);

  if (!backfilled && events_stream_cache_ != nullptr) {
    events_stream_cache_->entity_has_changed(room_id, stream_ordering);
  }

  if (redacts.has_value() && !redacts->empty()) {
    invalidate_local_get_event_cache(*redacts);
    const CacheKey redacts_key = {SqlValue(*redacts)};
    attempt_to_invalidate_cache("get_relations_for_event",
                                CacheKey{SqlValue(room_id), SqlValue(*redacts)});
    attempt_to_invalidate_cache("get_applicable_edit", redacts_key);
    attempt_to_invalidate_cache("get_thread_id", redacts_key);
    attempt_to_invalidate_cache("get_thread_id_for_receipts", redacts_key);
  }

  if (etype == pcp::api::EventTypes::Member) {
    if (state_key.has_value()) {
      if (membership_stream_cache_ != nullptr) {
        membership_stream_cache_->entity_has_changed(*state_key, stream_ordering);
      }
      const CacheKey user_key = {SqlValue(*state_key)};
      attempt_to_invalidate_cache("get_invited_rooms_for_local_user", user_key);
      attempt_to_invalidate_cache("get_rooms_for_user", user_key);
      attempt_to_invalidate_cache(
          "_get_rooms_for_local_user_where_membership_is_inner", user_key);
      attempt_to_invalidate_cache(
          "get_sliding_sync_rooms_for_user_from_membership_snapshots", user_key);
      attempt_to_invalidate_cache(
          "did_forget", CacheKey{SqlValue(*state_key), SqlValue(room_id)});
      attempt_to_invalidate_cache("get_forgotten_rooms_for_user", user_key);
    }
  } else if (etype == pcp::api::EventTypes::Create) {
    attempt_to_invalidate_cache("get_room_type", room_key);
  } else if (etype == pcp::api::EventTypes::RoomEncryption) {
    attempt_to_invalidate_cache("get_room_encryption", room_key);
  }

  if (state_key.has_value() &&
      is_sliding_sync_relevant_state(etype, *state_key)) {
    attempt_to_invalidate_cache(
        "get_sliding_sync_rooms_for_user_from_membership_snapshots",
        std::nullopt);
  }

  if (relates_to.has_value() && !relates_to->empty()) {
    const CacheKey relates_key = {SqlValue(*relates_to)};
    attempt_to_invalidate_cache(
        "get_relations_for_event",
        CacheKey{SqlValue(room_id), SqlValue(*relates_to)});
    attempt_to_invalidate_cache("get_references_for_event", relates_key);
    attempt_to_invalidate_cache("get_applicable_edit", relates_key);
    attempt_to_invalidate_cache("get_thread_summary", relates_key);
    attempt_to_invalidate_cache("get_thread_participated", relates_key);
    attempt_to_invalidate_cache("get_threads", room_key);
  }
}

void CacheInvalidationWorkerStore::invalidate_caches_for_room_events_and_stream(
    LoggingTransaction& txn,
    const std::string& room_id) {
  send_invalidation_to_replication_txn(
      txn,
      std::string(PURGE_HISTORY_CACHE_NAME),
      CacheKey{SqlValue(room_id)});
  txn.call_after([this, room_id]() { invalidate_caches_for_room_events(room_id); });
}

void CacheInvalidationWorkerStore::invalidate_caches_for_room_events(
    const std::string& room_id) {
  invalidate_local_get_event_cache_room_id(room_id);

  const CacheKey room_key = {SqlValue(room_id)};
  attempt_to_invalidate_cache("have_seen_event", room_key);
  attempt_to_invalidate_cache("get_latest_event_ids_in_room", room_key);
  attempt_to_invalidate_cache("get_unread_event_push_actions_by_room_for_user",
                              room_key);
  attempt_to_invalidate_cache("get_relations_for_event", room_key);
  attempt_to_invalidate_cache("_get_max_event_pos", room_key);

  attempt_to_invalidate_cache("_get_membership_from_event_id", std::nullopt);
  attempt_to_invalidate_cache("get_applicable_edit", std::nullopt);
  attempt_to_invalidate_cache("get_thread_id", std::nullopt);
  attempt_to_invalidate_cache("get_thread_id_for_receipts", std::nullopt);
  attempt_to_invalidate_cache("get_invited_rooms_for_local_user", std::nullopt);
  attempt_to_invalidate_cache("get_rooms_for_user", std::nullopt);
  attempt_to_invalidate_cache(
      "_get_rooms_for_local_user_where_membership_is_inner", std::nullopt);
  attempt_to_invalidate_cache(
      "get_sliding_sync_rooms_for_user_from_membership_snapshots", std::nullopt);
  attempt_to_invalidate_cache("did_forget", std::nullopt);
  attempt_to_invalidate_cache("get_forgotten_rooms_for_user", std::nullopt);
  attempt_to_invalidate_cache("get_references_for_event", std::nullopt);
  attempt_to_invalidate_cache("get_thread_summary", std::nullopt);
  attempt_to_invalidate_cache("get_thread_participated", std::nullopt);
  attempt_to_invalidate_cache("get_threads", room_key);
  attempt_to_invalidate_cache("get_room_type", room_key);
  attempt_to_invalidate_cache("get_room_encryption", room_key);
  attempt_to_invalidate_cache("_get_state_group_for_event", std::nullopt);
  attempt_to_invalidate_cache("get_event_ordering", std::nullopt);
  attempt_to_invalidate_cache("get_metadata_for_event", room_key);
  attempt_to_invalidate_cache("is_partial_state_event", std::nullopt);
  attempt_to_invalidate_cache("_get_joined_profile_from_event_id", std::nullopt);
}

void CacheInvalidationWorkerStore::invalidate_caches_for_room_and_stream(
    LoggingTransaction& txn,
    const std::string& room_id) {
  send_invalidation_to_replication_txn(
      txn,
      std::string(DELETE_ROOM_CACHE_NAME),
      CacheKey{SqlValue(room_id)});
  txn.call_after([this, room_id]() { invalidate_caches_for_room(room_id); });
}

void CacheInvalidationWorkerStore::invalidate_caches_for_room(
    const std::string& room_id) {
  // При удалении комнаты очищаем также все кэши событий комнаты (cache.py:582).
  invalidate_caches_for_room_events(room_id);

  const CacheKey room_key = {SqlValue(room_id)};
  attempt_to_invalidate_cache("get_account_data_for_room", std::nullopt);
  attempt_to_invalidate_cache("get_account_data_for_room_and_type", std::nullopt);
  attempt_to_invalidate_cache("get_tags_for_room", std::nullopt);
  attempt_to_invalidate_cache("get_aliases_for_room", room_key);
  attempt_to_invalidate_cache("get_latest_event_ids_in_room", room_key);
  attempt_to_invalidate_cache("_get_forward_extremeties_for_room", std::nullopt);
  attempt_to_invalidate_cache("get_unread_event_push_actions_by_room_for_user",
                              room_key);
  attempt_to_invalidate_cache("_get_linearized_receipts_for_room", room_key);
  attempt_to_invalidate_cache("is_room_blocked", room_key);
  attempt_to_invalidate_cache("get_retention_policy_for_room", room_key);
  attempt_to_invalidate_cache("_get_partial_state_servers_at_join", room_key);
  attempt_to_invalidate_cache("is_partial_state_room", room_key);
  attempt_to_invalidate_cache("get_invited_rooms_for_local_user", std::nullopt);
  attempt_to_invalidate_cache("get_current_hosts_in_room_ordered", room_key);
  attempt_to_invalidate_cache(
      "get_sliding_sync_rooms_for_user_from_membership_snapshots", std::nullopt);
  attempt_to_invalidate_cache("did_forget", std::nullopt);
  attempt_to_invalidate_cache("get_forgotten_rooms_for_user", std::nullopt);
  attempt_to_invalidate_cache("_get_membership_from_event_id", std::nullopt);
  attempt_to_invalidate_cache("get_room_version_id", room_key);
  attempt_to_invalidate_cache("get_room_type", room_key);
  attempt_to_invalidate_cache("get_room_encryption", room_key);
  attempt_to_invalidate_cache("get_server_announcement_config_ids_by_room_id",
                              std::nullopt);
  attempt_to_invalidate_cache("_get_max_event_pos", room_key);

  // Очищаем кэши состояния комнаты.
  invalidate_state_caches_all(room_id);
}

void CacheInvalidationWorkerStore::invalidate_cache_and_stream(
    const std::string& cache_name,
    const CacheKey& keys) {
  if (!attempt_to_invalidate_cache(cache_name, keys)) {
    return;
  }
  send_invalidation_to_replication(cache_name, keys);
}

void CacheInvalidationWorkerStore::invalidate_cache_and_stream_txn(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const CacheKey& keys) {
  txn.call_after([this, cache_name, keys]() {
    attempt_to_invalidate_cache(cache_name, keys);
  });
  send_invalidation_to_replication_txn(txn, cache_name, keys);
}

void CacheInvalidationWorkerStore::invalidate_cache_and_stream_bulk_txn(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const std::vector<CacheKey>& key_tuples) {
  if (key_tuples.empty()) {
    return;
  }
  for (const auto& keys : key_tuples) {
    txn.call_after([this, cache_name, keys]() {
      attempt_to_invalidate_cache(cache_name, keys);
    });
  }
  send_invalidation_to_replication_bulk_txn(txn, cache_name, key_tuples);
}

void CacheInvalidationWorkerStore::invalidate_all_cache_and_stream_txn(
    LoggingTransaction& txn,
    const std::string& cache_name) {
  txn.call_after([this, cache_name]() {
    attempt_to_invalidate_cache(cache_name, std::nullopt);
  });
  send_invalidation_to_replication_txn(txn, cache_name, std::nullopt);
}

void CacheInvalidationWorkerStore::invalidate_state_caches_and_stream_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::vector<std::string>& members_changed) {
  txn.call_after([this, room_id, members_changed]() {
    invalidate_state_caches(room_id, members_changed);
  });

  if (!members_changed.empty()) {
    // Разбиваем список участников на пакеты по 50, чтобы не превышать
    // ограничение длины строки протокола репликации (16 КБ; cache.py:710-720).
    for (const auto& chunk : pcp::util::batch_iter(members_changed, 50)) {
      CacheKey keys;
      keys.reserve(1 + chunk.size());
      keys.emplace_back(room_id);
      for (const auto& member : chunk) {
        keys.emplace_back(member);
      }
      send_invalidation_to_replication_txn(
          txn, std::string(CURRENT_STATE_CACHE_NAME), keys);
    }
  } else {
    send_invalidation_to_replication_txn(
        txn,
        std::string(CURRENT_STATE_CACHE_NAME),
        CacheKey{SqlValue(room_id)});
  }
}

void CacheInvalidationWorkerStore::send_invalidation_to_replication(
    const std::string& cache_name,
    const std::optional<CacheKey>& keys) {
  db_pool_->run_interaction(
      "send_invalidation_to_replication",
      [&](LoggingTransaction& txn) {
        send_invalidation_to_replication_txn(txn, cache_name, keys);
      });
}

void CacheInvalidationWorkerStore::send_invalidation_to_replication_txn(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const std::optional<CacheKey>& keys) {
  if (cache_name == CURRENT_STATE_CACHE_NAME && !keys.has_value()) {
    throw std::runtime_error(
        "Can't stream invalidate all with magic current state cache");
  }
  if (cache_name == PURGE_HISTORY_CACHE_NAME && !keys.has_value()) {
    throw std::runtime_error(
        "Can't stream invalidate all with magic purge history cache");
  }
  if (cache_name == DELETE_ROOM_CACHE_NAME && !keys.has_value()) {
    throw std::runtime_error(
        "Can't stream invalidate all with magic delete room cache");
  }

  if (database_engine_->is_postgres()) {
    if (!cache_id_gen_) {
      throw std::logic_error(
          "CacheInvalidationWorkerStore::_cache_id_gen is null on PostgreSQL");
    }

    const std::int64_t stream_id = cache_id_gen_->get_next_txn(txn);
    txn.call_after([this]() { on_new_replication_data(); });

    SqlValue pg_keys = SQL_NULL;
    if (keys.has_value()) {
      pg_keys = SqlValue(encode_cache_key_as_pg_text_array(*keys));
    }

    db_pool_->simple_insert_txn(
        txn,
        "cache_invalidation_stream_by_instance",
        {
            {"stream_id", SqlValue(stream_id)},
            {"instance_name", SqlValue(instance_name_)},
            {"cache_func", SqlValue(cache_name)},
            {"keys", std::move(pg_keys)},
            {"invalidation_ts", SqlValue(clock_->time_msec())},
        });
  }

  if (cache_invalidation_stream_) {
    txn.call_after([this, cache_name, keys]() {
      stream_cache_invalidation(cache_name, keys);
    });
  }
}

void CacheInvalidationWorkerStore::send_invalidation_to_replication_bulk_txn(
    LoggingTransaction& txn,
    const std::string& cache_name,
    const std::vector<CacheKey>& key_tuples) {
  if (key_tuples.empty()) {
    return;
  }

  if (database_engine_->is_postgres()) {
    if (!cache_id_gen_) {
      throw std::logic_error(
          "CacheInvalidationWorkerStore::_cache_id_gen is null on PostgreSQL");
    }

    const auto stream_ids =
        cache_id_gen_->get_next_mult_txn(txn, key_tuples.size());
    const std::int64_t ts = clock_->time_msec();
    txn.call_after([this]() { on_new_replication_data(); });

    std::vector<SqlParams> rows;
    rows.reserve(key_tuples.size());
    for (std::size_t i = 0; i < key_tuples.size(); ++i) {
      rows.push_back({
          SqlValue(stream_ids[i]),
          SqlValue(instance_name_),
          SqlValue(cache_name),
          SqlValue(encode_cache_key_as_pg_text_array(key_tuples[i])),
          SqlValue(ts),
      });
    }

    db_pool_->simple_insert_many_txn(
        txn,
        "cache_invalidation_stream_by_instance",
        {"stream_id", "instance_name", "cache_func", "keys", "invalidation_ts"},
        rows);
  }

  if (cache_invalidation_stream_) {
    txn.call_after([this, cache_name, key_tuples]() {
      for (const auto& keys : key_tuples) {
        stream_cache_invalidation(cache_name, keys);
      }
    });
  }
}

std::int64_t CacheInvalidationWorkerStore::get_cache_stream_token_for_writer(
    std::string_view instance_name) const {
  if (cache_id_gen_) {
    return cache_id_gen_->get_current_token_for_writer(instance_name);
  }
  return 0;
}

void CacheInvalidationWorkerStore::clean_up_cache_invalidation_wrapper() {
  pcp::metrics::run_as_background_process(
      "clean_up_old_cache_invalidations",
      server_name_,
      [this]() {
        if (!cache_alive_flag_ ||
            !cache_alive_flag_->load(std::memory_order_acquire)) {
          return;
        }
        const std::int64_t delete_up_to =
            clock_->time_msec() - RETENTION_PERIOD_OF_CACHE_INVALIDATIONS_MS;
        const bool in_backlog =
            clean_up_batch_of_old_cache_invalidations(delete_up_to);

        const auto next_interval =
            in_backlog
                ? std::chrono::duration_cast<std::chrono::seconds>(
                      CATCH_UP_CLEANUP_INTERVAL)
                : std::chrono::duration_cast<std::chrono::seconds>(
                      REGULAR_CLEANUP_INTERVAL);
        schedule_cache_cleanup(next_interval);
      });
}

bool CacheInvalidationWorkerStore::clean_up_batch_of_old_cache_invalidations(
    std::int64_t delete_up_to_millisec) {
  return db_pool_->run_interaction(
      "clean_up_old_cache_invalidations",
      [delete_up_to_millisec](LoggingTransaction& txn) -> bool {
        // 1. Находим самый ранний stream_id в таблице.
        txn.execute(R"SQL(
            SELECT stream_id FROM cache_invalidation_stream_by_instance
            ORDER BY stream_id ASC
            LIMIT 1
        )SQL");
        const auto first_row = txn.fetchone();
        if (!first_row.has_value() || first_row->empty()) {
          return false;
        }
        const std::int64_t earliest_stream_id = sql_as_int((*first_row)[0]);

        // 2. Определяем верхнюю границу удаляемого пакета.
        txn.execute(
            R"SQL(
                SELECT stream_id FROM cache_invalidation_stream_by_instance
                WHERE stream_id <= ? AND invalidation_ts <= ?
                ORDER BY stream_id DESC
                LIMIT 1
            )SQL",
            {SqlValue(earliest_stream_id + CLEAN_UP_MAX_BATCH_SIZE),
             SqlValue(delete_up_to_millisec)});
        const auto cutoff_row = txn.fetchone();
        if (!cutoff_row.has_value() || cutoff_row->empty()) {
          return false;
        }
        const std::int64_t cutoff_stream_id = sql_as_int((*cutoff_row)[0]);

        // 3. Проверяем, остались ли ещё устаревшие записи после пакета (in_backlog).
        txn.execute(
            R"SQL(
                SELECT invalidation_ts FROM cache_invalidation_stream_by_instance
                WHERE stream_id > ?
                ORDER BY stream_id ASC
                LIMIT 1
            )SQL",
            {SqlValue(cutoff_stream_id)});
        const auto next_row = txn.fetchone();
        bool in_backlog = false;
        if (next_row.has_value() && !next_row->empty() &&
            !sql_is_null((*next_row)[0])) {
          in_backlog = sql_as_int((*next_row)[0]) <= delete_up_to_millisec;
        }

        // 4. Удаляем вычисленный диапазон [earliest_stream_id, cutoff_stream_id].
        txn.execute(
            R"SQL(
                DELETE FROM cache_invalidation_stream_by_instance
                WHERE ? <= stream_id AND stream_id <= ?
            )SQL",
            {SqlValue(earliest_stream_id), SqlValue(cutoff_stream_id)});

        return in_backlog;
      });
}

void CacheInvalidationWorkerStore::invalidate_local_get_event_cache(
    const std::string& event_id) {
  attempt_to_invalidate_cache("_get_event_cache", CacheKey{SqlValue(event_id)});
}

void CacheInvalidationWorkerStore::invalidate_local_get_event_cache_room_id(
    const std::string& room_id) {
  attempt_to_invalidate_cache("_get_event_cache_by_room",
                              CacheKey{SqlValue(room_id)});
}

void CacheInvalidationWorkerStore::on_new_replication_data() {
  if (notify_replication_) {
    notify_replication_();
  }
}

// ============================================================================
// Хелперы DestinationSortOrder
// ============================================================================

std::string_view destination_sort_order_to_string(
    DestinationSortOrder order) noexcept {
  switch (order) {
    case DestinationSortOrder::DESTINATION:
      return "destination";
    case DestinationSortOrder::RETRY_LAST_TS:
      return "retry_last_ts";
    case DestinationSortOrder::RETRY_INTERVAL:
      return "retry_interval";
    case DestinationSortOrder::FAILURE_TS:
      return "failure_ts";
    case DestinationSortOrder::LAST_SUCCESSFUL_STREAM_ORDERING:
      return "last_successful_stream_ordering";
  }
  return "destination";
}

DestinationSortOrder parse_destination_sort_order(std::string_view order_by) {
  if (order_by == "destination") {
    return DestinationSortOrder::DESTINATION;
  }
  if (order_by == "retry_last_ts") {
    return DestinationSortOrder::RETRY_LAST_TS;
  }
  if (order_by == "retry_interval") {
    return DestinationSortOrder::RETRY_INTERVAL;
  }
  if (order_by == "failure_ts") {
    return DestinationSortOrder::FAILURE_TS;
  }
  if (order_by == "last_successful_stream_ordering") {
    return DestinationSortOrder::LAST_SUCCESSFUL_STREAM_ORDERING;
  }
  throw std::invalid_argument(
      "Unknown DestinationSortOrder: " + std::string(order_by));
}

// ============================================================================
// TransactionWorkerStore
// ============================================================================

TransactionWorkerStore::TransactionWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      CacheInvalidationWorkerStore(std::move(database),
                                   db_conn,
                                   clock,
                                   config,
                                   updates,
                                   std::move(notify_replication),
                                   std::move(cache_invalidation_stream)),
      destination_retry_timings_cache_(
          "get_destination_retry_timings",
          clock,
          server_name_,
          /*max_entries=*/10000),
      txn_alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_transaction_store(config.worker.run_background_tasks);
}

TransactionWorkerStore::TransactionWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    bool run_background_tasks,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   clock,
                   server_name,
                   cache_invalidation_stream),
      CacheInvalidationWorkerStore(std::move(database),
                                   clock,
                                   std::move(server_name),
                                   std::move(instance_name),
                                   run_background_tasks,
                                   updates,
                                   std::move(notify_replication),
                                   std::move(cache_invalidation_stream)),
      destination_retry_timings_cache_(
          "get_destination_retry_timings",
          clock,
          server_name_,
          /*max_entries=*/10000),
      txn_alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_transaction_store(run_background_tasks);
}

TransactionWorkerStore::~TransactionWorkerStore() {
  if (txn_alive_flag_) {
    txn_alive_flag_->store(false, std::memory_order_release);
  }
  if (cleanup_transactions_loop_) {
    cleanup_transactions_loop_->stop();
  }
}

void TransactionWorkerStore::init_transaction_store(bool run_background_tasks) {
  register_cache(
      "get_destination_retry_timings",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (!key.empty()) {
                  destination_retry_timings_cache_.invalidate(
                      sql_as_str(key[0]));
                } else {
                  destination_retry_timings_cache_.invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { destination_retry_timings_cache_.invalidate_all(); },
      });

  if (run_background_tasks && clock_ != nullptr) {
    auto alive = txn_alive_flag_;
    cleanup_transactions_loop_ = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          this->cleanup_transactions();
        },
        std::chrono::minutes(30));
  }
}

void TransactionWorkerStore::cleanup_transactions() {
  pcp::metrics::run_as_background_process(
      "cleanup_transactions",
      server_name_,
      [this]() {
        const std::int64_t now = clock_->time_msec();
        const std::int64_t day_ago = now - 24LL * 60LL * 60LL * 1000LL;
        db_pool_->run_interaction(
            "_cleanup_transactions",
            [day_ago](LoggingTransaction& txn) {
              txn.execute("DELETE FROM received_transactions WHERE ts < ?",
                          {SqlValue(day_ago)});
            });
      });
}

std::optional<ReceivedTxnResponse>
TransactionWorkerStore::get_received_txn_response(
    const std::string& transaction_id,
    const std::string& origin) {
  return db_pool_->run_interaction(
      "get_received_txn_response",
      [&](LoggingTransaction& txn) {
        return get_received_txn_response_txn(txn, transaction_id, origin);
      });
}

std::optional<ReceivedTxnResponse>
TransactionWorkerStore::get_received_txn_response_txn(
    LoggingTransaction& txn,
    const std::string& transaction_id,
    const std::string& origin) {
  const auto result = db_pool_->simple_select_one_txn(
      txn,
      "received_transactions",
      {
          {"transaction_id", SqlValue(transaction_id)},
          {"origin", SqlValue(origin)},
      },
      {"response_code", "response_json"},
      /*allow_none=*/true);

  if (result.has_value() && result->size() >= 2 && !sql_is_null((*result)[0])) {
    const int code = static_cast<int>(sql_as_int((*result)[0]));
    if (code != 0) {
      return ReceivedTxnResponse{code, db_to_json((*result)[1])};
    }
  }
  return std::nullopt;
}

void TransactionWorkerStore::set_received_txn_response(
    const std::string& transaction_id,
    const std::string& origin,
    int code,
    const pcp::Json& response_dict) {
  const auto encoded_bytes = pcp::util::encode_canonical_json_bytes(
      response_dict, pcp::util::CanonicalizationOptions::relaxed());

  db_pool_->simple_upsert(
      "received_transactions",
      {
          {"transaction_id", SqlValue(transaction_id)},
          {"origin", SqlValue(origin)},
      },
      /*values=*/{},
      /*insertion_values=*/
      {
          {"response_code", SqlValue(static_cast<std::int64_t>(code))},
          {"response_json", SqlValue(encoded_bytes)},
          {"ts", SqlValue(clock_->time_msec())},
      },
      /*where_clause=*/"",
      "set_received_txn_response");
}

std::optional<DestinationRetryTimings>
TransactionWorkerStore::get_destination_retry_timings(
    const std::string& destination) {
  return destination_retry_timings_cache_.get_or_compute(
      destination, [this, &destination]() {
        return db_pool_->run_interaction(
            "get_destination_retry_timings",
            [&](LoggingTransaction& txn) {
              return get_destination_retry_timings_txn(txn, destination);
            });
      });
}

std::optional<DestinationRetryTimings>
TransactionWorkerStore::get_destination_retry_timings_txn(
    LoggingTransaction& txn,
    const std::string& destination) {
  const auto result = db_pool_->simple_select_one_txn(
      txn,
      "destinations",
      {{"destination", SqlValue(destination)}},
      {"failure_ts", "retry_last_ts", "retry_interval"},
      /*allow_none=*/true);

  // Проверяем наличие строки и ненулевой retry_last_ts (transactions.py:203-210).
  if (result.has_value() && result->size() >= 3 && !sql_is_null((*result)[1])) {
    const std::int64_t retry_last_ts = sql_as_int((*result)[1]);
    if (retry_last_ts != 0) {
      return DestinationRetryTimings{
          .failure_ts = sql_as_int((*result)[0], 0),
          .retry_last_ts = retry_last_ts,
          .retry_interval = sql_as_int((*result)[2], 0),
      };
    }
  }
  return std::nullopt;
}

std::unordered_map<std::string, std::optional<DestinationRetryTimings>>
TransactionWorkerStore::get_destination_retry_timings_batch(
    const std::vector<std::string>& destinations) {
  std::unordered_map<std::string, std::optional<DestinationRetryTimings>> result;
  if (destinations.empty()) {
    return result;
  }

  // Дедуплицируем входные имена серверов перед пакетным поиском в DeferredCache.
  std::vector<std::string> unique_dests;
  unique_dests.reserve(destinations.size());
  std::unordered_set<std::string> seen;
  seen.reserve(destinations.size());
  for (const auto& dest : destinations) {
    if (seen.insert(dest).second) {
      unique_dests.push_back(dest);
    }
  }

  auto lookup = destination_retry_timings_cache_.get_bulk(unique_dests);
  result.clear();
  for (const auto& [k, v] : lookup.cached) {
    result.emplace(k, v);
  }

  if (lookup.pending.has_value()) {
    auto pending_res = lookup.pending->get();
    for (auto& [k, v] : pending_res) {
      result.emplace(k, std::move(v));
    }
  }

  if (!lookup.missing.empty()) {
    auto bulk_entry =
        destination_retry_timings_cache_.start_bulk_input(lookup.missing);
    try {
      SqlParams dest_params;
      dest_params.reserve(lookup.missing.size());
      for (const auto& dest : lookup.missing) {
        dest_params.emplace_back(dest);
      }

      const auto rows = db_pool_->simple_select_many_batch(
          "destinations",
          "destination",
          dest_params,
          {"destination", "failure_ts", "retry_last_ts", "retry_interval"},
          /*keyvalues=*/{},
          "get_destination_retry_timings_batch");

      decltype(destination_retry_timings_cache_)::ResultMap fetched;
      fetched.reserve(lookup.missing.size());
      for (const auto& dest : lookup.missing) {
        fetched.emplace(dest, std::nullopt);
      }

      for (const auto& row : rows) {
        if (row.size() < 4) {
          continue;
        }
        const std::string dest = sql_as_str(row[0]);
        const auto failure_ts = sql_as_opt_int(row[1]);
        const auto retry_last_ts = sql_as_opt_int(row[2]);
        const auto retry_interval = sql_as_opt_int(row[3]);
        if (retry_last_ts.has_value() && *retry_last_ts != 0 &&
            failure_ts.has_value() && *failure_ts != 0 &&
            retry_interval.has_value() && *retry_interval != 0) {
          fetched[dest] = DestinationRetryTimings{
              .failure_ts = *failure_ts,
              .retry_last_ts = *retry_last_ts,
              .retry_interval = *retry_interval,
          };
        }
      }

      bulk_entry->complete_bulk(destination_retry_timings_cache_, fetched);
      for (auto& [k, v] : fetched) {
        result.emplace(k, std::move(v));
      }
    } catch (...) {
      bulk_entry->error_bulk(destination_retry_timings_cache_,
                             lookup.missing,
                             std::current_exception());
      throw;
    }
  }

  return result;
}

void TransactionWorkerStore::set_destination_retry_timings(
    const std::string& destination,
    std::optional<std::int64_t> failure_ts,
    std::int64_t retry_last_ts,
    std::int64_t retry_interval) {
  db_pool_->run_interaction(
      "set_destination_retry_timings",
      [&](LoggingTransaction& txn) {
        set_destination_retry_timings_txn(
            txn, destination, failure_ts, retry_last_ts, retry_interval);
      },
      /*db_autocommit=*/true);
}

void TransactionWorkerStore::set_destination_retry_timings_txn(
    LoggingTransaction& txn,
    const std::string& destination,
    std::optional<std::int64_t> failure_ts,
    std::int64_t retry_last_ts,
    std::int64_t retry_interval) {
  // Обновляем тайминги, если выполняется сброс (0) или backoff вырос/обновился.
  // Выполняется в режиме autocommit как одиночный UPSERT (transactions.py:277-303).
  constexpr std::string_view kSql = R"SQL(
      INSERT INTO destinations (
          destination, failure_ts, retry_last_ts, retry_interval
      )
          VALUES (?, ?, ?, ?)
      ON CONFLICT (destination) DO UPDATE SET
              failure_ts = EXCLUDED.failure_ts,
              retry_last_ts = EXCLUDED.retry_last_ts,
              retry_interval = EXCLUDED.retry_interval
          WHERE
              EXCLUDED.retry_interval = 0
              OR EXCLUDED.retry_last_ts = 0
              OR destinations.retry_interval IS NULL
              OR destinations.retry_interval < EXCLUDED.retry_interval
              OR destinations.retry_last_ts < EXCLUDED.retry_last_ts
  )SQL";

  SqlValue failure_val =
      failure_ts.has_value() ? SqlValue(*failure_ts) : SqlValue(SQL_NULL);
  txn.execute(kSql,
              {SqlValue(destination),
               std::move(failure_val),
               SqlValue(retry_last_ts),
               SqlValue(retry_interval)});

  invalidate_cache_and_stream_txn(
      txn, "get_destination_retry_timings", CacheKey{SqlValue(destination)});
}

void TransactionWorkerStore::store_destination_rooms_entries(
    const std::vector<std::string>& destinations,
    const std::string& room_id,
    std::int64_t stream_ordering) {
  if (destinations.empty()) {
    return;
  }

  std::vector<SqlParams> dest_keys;
  dest_keys.reserve(destinations.size());
  std::vector<SqlParams> room_keys;
  room_keys.reserve(destinations.size());
  std::vector<SqlParams> ordering_values;
  ordering_values.reserve(destinations.size());

  for (const auto& dest : destinations) {
    dest_keys.push_back({SqlValue(dest)});
    room_keys.push_back({SqlValue(dest), SqlValue(room_id)});
    ordering_values.push_back({SqlValue(stream_ordering)});
  }

  db_pool_->simple_upsert_many(
      "destinations",
      {"destination"},
      dest_keys,
      /*value_names=*/{},
      /*value_values=*/{},
      "store_destination_rooms_entries_dests");

  db_pool_->simple_upsert_many(
      "destination_rooms",
      {"destination", "room_id"},
      room_keys,
      {"stream_ordering"},
      ordering_values,
      "store_destination_rooms_entries_rooms");
}

std::optional<std::int64_t>
TransactionWorkerStore::get_destination_last_successful_stream_ordering(
    const std::string& destination) {
  const auto val = db_pool_->simple_select_one_onecol(
      "destinations",
      {{"destination", SqlValue(destination)}},
      "last_successful_stream_ordering",
      /*allow_none=*/true,
      "get_last_successful_stream_ordering");
  if (!val.has_value()) {
    return std::nullopt;
  }
  return sql_as_opt_int(*val);
}

void TransactionWorkerStore::set_destination_last_successful_stream_ordering(
    const std::string& destination,
    std::int64_t last_successful_stream_ordering) {
  db_pool_->simple_upsert(
      "destinations",
      {{"destination", SqlValue(destination)}},
      {{"last_successful_stream_ordering",
        SqlValue(last_successful_stream_ordering)}},
      /*insertion_values=*/{},
      /*where_clause=*/"",
      "set_last_successful_stream_ordering");
}

std::vector<std::string> TransactionWorkerStore::get_catch_up_room_event_ids(
    const std::string& destination,
    std::int64_t last_successful_stream_ordering) {
  return db_pool_->run_interaction(
      "get_catch_up_room_event_ids",
      [&](LoggingTransaction& txn) {
        return get_catch_up_room_event_ids_txn(
            txn, destination, last_successful_stream_ordering);
      });
}

std::vector<std::string>
TransactionWorkerStore::get_catch_up_room_event_ids_txn(
    LoggingTransaction& txn,
    const std::string& destination,
    std::int64_t last_successful_stream_ordering) {
  constexpr std::string_view kSql = R"SQL(
      SELECT event_id FROM destination_rooms
       JOIN events USING (stream_ordering)
      WHERE destination = ?
        AND stream_ordering > ?
      ORDER BY stream_ordering
      LIMIT 50
  )SQL";
  txn.execute(kSql,
              {SqlValue(destination), SqlValue(last_successful_stream_ordering)});
  const auto rows = txn.fetchall();
  std::vector<std::string> event_ids;
  event_ids.reserve(rows.size());
  for (const auto& r : rows) {
    if (!r.empty()) {
      event_ids.push_back(sql_as_str(r[0]));
    }
  }
  return event_ids;
}

std::vector<std::string>
TransactionWorkerStore::get_catch_up_outstanding_destinations(
    const std::optional<std::string>& after_destination) {
  const std::int64_t now_time_ms = clock_->time_msec();
  return db_pool_->run_interaction(
      "get_catch_up_outstanding_destinations",
      [&](LoggingTransaction& txn) {
        return get_catch_up_outstanding_destinations_txn(
            txn, now_time_ms, after_destination);
      });
}

std::vector<std::string>
TransactionWorkerStore::get_catch_up_outstanding_destinations_txn(
    LoggingTransaction& txn,
    std::int64_t now_time_ms,
    const std::optional<std::string>& after_destination) {
  // Трёхкомпонентный CTE UNION (PDU, to-device, sticky events backlog) с
  // исключением серверов, находящихся в backoff (transactions.py:496-558).
  constexpr std::string_view kSql = R"SQL(
      WITH pdu_destinations AS (
          SELECT DISTINCT destination FROM destination_rooms
          LEFT JOIN destinations USING (destination)
          WHERE
              destination > ?
              AND destination_rooms.stream_ordering > COALESCE(destinations.last_successful_stream_ordering, 0)
              AND (
                  destinations.retry_last_ts IS NULL OR
                  destinations.retry_last_ts + destinations.retry_interval < ?
              )
          ORDER BY destination
          LIMIT 25
      ), to_device_destinations AS (
          SELECT DISTINCT destination FROM device_federation_outbox
          LEFT JOIN destinations USING (destination)
          WHERE
              destination > ?
              AND (
                  destinations.retry_last_ts IS NULL OR
                  destinations.retry_last_ts + destinations.retry_interval < ?
              )
          ORDER BY destination
          LIMIT 25
      ), sticky_event_destinations AS (
          SELECT DISTINCT destination
          FROM destination_rooms_sticky_events_backlog
          LEFT JOIN destinations USING (destination)
          WHERE
              destination > ?
              AND (
                  destinations.retry_last_ts IS NULL OR
                  destinations.retry_last_ts + destinations.retry_interval < ?
              )
          ORDER BY destination
          LIMIT 25
      )

      SELECT destination FROM pdu_destinations
      UNION SELECT destination FROM to_device_destinations
      UNION SELECT destination FROM sticky_event_destinations
          ORDER BY destination
          LIMIT 25
  )SQL";

  const std::string after_val = after_destination.value_or("");
  txn.execute(kSql,
              {
                  SqlValue(after_val),
                  SqlValue(now_time_ms),
                  SqlValue(after_val),
                  SqlValue(now_time_ms),
                  SqlValue(after_val),
                  SqlValue(now_time_ms),
              });
  const auto rows = txn.fetchall();
  std::vector<std::string> destinations;
  destinations.reserve(rows.size());
  for (const auto& r : rows) {
    if (!r.empty()) {
      destinations.push_back(sql_as_str(r[0]));
    }
  }
  return destinations;
}

std::vector<std::string> TransactionWorkerStore::get_destinations_needing_retry(
    std::optional<std::int64_t> now_time_ms,
    std::optional<std::int64_t> limit) {
  auto with_timings =
      get_destinations_needing_retry_with_timings(now_time_ms, limit);
  std::vector<std::string> destinations;
  destinations.reserve(with_timings.size());
  for (auto& [dest, _] : with_timings) {
    destinations.push_back(std::move(dest));
  }
  return destinations;
}

std::vector<std::pair<std::string, DestinationRetryTimings>>
TransactionWorkerStore::get_destinations_needing_retry_with_timings(
    std::optional<std::int64_t> now_time_ms,
    std::optional<std::int64_t> limit) {
  const std::int64_t now_ms = now_time_ms.value_or(clock_->time_msec());
  return db_pool_->run_interaction(
      "get_destinations_needing_retry",
      [now_ms, limit](LoggingTransaction& txn) {
        std::string sql = R"SQL(
            SELECT destination, failure_ts, retry_last_ts, retry_interval
            FROM destinations
            WHERE retry_last_ts IS NOT NULL
              AND retry_last_ts > 0
              AND retry_interval IS NOT NULL
              AND retry_interval > 0
              AND retry_last_ts + retry_interval <= ?
            ORDER BY retry_last_ts + retry_interval ASC, destination ASC
        )SQL";
        SqlParams params = {SqlValue(now_ms)};
        if (limit.has_value()) {
          sql += " LIMIT ?";
          params.emplace_back(*limit);
        }
        txn.execute(sql, params);
        const auto rows = txn.fetchall();

        std::vector<std::pair<std::string, DestinationRetryTimings>> out;
        out.reserve(rows.size());
        for (const auto& r : rows) {
          if (r.size() < 4) {
            continue;
          }
          out.emplace_back(
              sql_as_str(r[0]),
              DestinationRetryTimings{
                  .failure_ts = sql_as_int(r[1], 0),
                  .retry_last_ts = sql_as_int(r[2], 0),
                  .retry_interval = sql_as_int(r[3], 0),
              });
        }
        return out;
      });
}

PaginatedDestinationsResult TransactionWorkerStore::get_destinations_paginate(
    std::int64_t start,
    std::int64_t limit,
    const std::optional<std::string>& destination,
    std::string_view order_by,
    pcp::api::Direction direction) {
  const DestinationSortOrder sort_order = parse_destination_sort_order(order_by);
  return get_destinations_paginate(
      start, limit, destination, sort_order, direction);
}

PaginatedDestinationsResult TransactionWorkerStore::get_destinations_paginate(
    std::int64_t start,
    std::int64_t limit,
    const std::optional<std::string>& destination,
    DestinationSortOrder order_by,
    pcp::api::Direction direction) {
  return db_pool_->run_interaction(
      "get_destinations_paginate_txn",
      [&](LoggingTransaction& txn) -> PaginatedDestinationsResult {
        const std::string_view order_by_column =
            destination_sort_order_to_string(order_by);
        const std::string_view order =
            (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

        SqlParams args;
        std::string where_statement;
        if (destination.has_value() && !destination->empty()) {
          args.emplace_back("%" + to_lower_ascii(*destination) + "%");
          where_statement = "WHERE LOWER(destination) LIKE ?";
        }

        const std::string sql_base = "FROM destinations " + where_statement + " ";
        txn.execute("SELECT COUNT(*) AS total_destinations " + sql_base, args);
        const auto count_row = txn.fetchone();
        const std::int64_t count =
            (count_row.has_value() && !count_row->empty())
                ? sql_as_int((*count_row)[0], 0)
                : 0;

        const std::string select_sql =
            "SELECT destination, retry_last_ts, retry_interval, failure_ts, "
            "last_successful_stream_ordering " +
            sql_base + "ORDER BY " + std::string(order_by_column) + " " +
            std::string(order) + ", destination ASC LIMIT ? OFFSET ?";
        SqlParams select_args = args;
        select_args.emplace_back(limit);
        select_args.emplace_back(start);

        txn.execute(select_sql, select_args);
        const auto rows = txn.fetchall();

        PaginatedDestinationsResult res;
        res.total_count = count;
        res.destinations.reserve(rows.size());
        for (const auto& r : rows) {
          if (r.size() < 5) {
            continue;
          }
          res.destinations.push_back(DestinationInfo{
              .destination = sql_as_str(r[0]),
              .retry_last_ts = sql_as_opt_int(r[1]),
              .retry_interval = sql_as_opt_int(r[2]),
              .failure_ts = sql_as_opt_int(r[3]),
              .last_successful_stream_ordering = sql_as_opt_int(r[4]),
          });
        }
        return res;
      });
}

PaginatedDestinationRoomsResult
TransactionWorkerStore::get_destination_rooms_paginate(
    const std::string& destination,
    std::int64_t start,
    std::int64_t limit,
    pcp::api::Direction direction) {
  return db_pool_->run_interaction(
      "get_destination_rooms_paginate_txn",
      [&](LoggingTransaction& txn) -> PaginatedDestinationRoomsResult {
        const std::string_view order =
            (direction == pcp::api::Direction::BACKWARDS) ? "DESC" : "ASC";

        txn.execute(
            R"SQL(
                SELECT COUNT(*) AS total_rooms
                FROM destination_rooms
                WHERE destination = ?
            )SQL",
            {SqlValue(destination)});
        const auto count_row = txn.fetchone();
        const std::int64_t count =
            (count_row.has_value() && !count_row->empty())
                ? sql_as_int((*count_row)[0], 0)
                : 0;

        const auto rows = db_pool_->simple_select_list_paginate_txn(
            txn,
            "destination_rooms",
            "room_id",
            start,
            limit,
            {"room_id", "stream_ordering"},
            /*filters=*/{},
            /*keyvalues=*/{{"destination", SqlValue(destination)}},
            /*exclude_keyvalues=*/{},
            order);

        PaginatedDestinationRoomsResult res;
        res.total_count = count;
        res.rooms.reserve(rows.size());
        for (const auto& r : rows) {
          if (r.size() < 2) {
            continue;
          }
          res.rooms.push_back(DestinationRoomEntry{
              .room_id = sql_as_str(r[0]),
              .stream_ordering = sql_as_int(r[1], 0),
          });
        }
        return res;
      });
}

bool TransactionWorkerStore::is_destination_known(
    const std::string& destination) {
  const auto result = db_pool_->simple_select_one_onecol(
      "destinations",
      {{"destination", SqlValue(destination)}},
      "1",
      /*allow_none=*/true,
      "is_destination_known");
  return result.has_value() && !sql_is_null(*result) &&
         sql_as_int(*result, 0) != 0;
}

// ============================================================================
// TransactionStore
// ============================================================================

TransactionStore::TransactionStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      CacheInvalidationWorkerStore(database,
                                   db_conn,
                                   clock,
                                   config,
                                   updates,
                                   notify_replication,
                                   cache_invalidation_stream),
      TransactionWorkerStore(std::move(database),
                             db_conn,
                             clock,
                             config,
                             updates,
                             std::move(notify_replication),
                             std::move(cache_invalidation_stream)) {}

TransactionStore::TransactionStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::string instance_name,
    bool run_background_tasks,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   clock,
                   server_name,
                   cache_invalidation_stream),
      CacheInvalidationWorkerStore(database,
                                   clock,
                                   server_name,
                                   instance_name,
                                   run_background_tasks,
                                   updates,
                                   notify_replication,
                                   cache_invalidation_stream),
      TransactionWorkerStore(std::move(database),
                             clock,
                             std::move(server_name),
                             std::move(instance_name),
                             run_background_tasks,
                             updates,
                             std::move(notify_replication),
                             std::move(cache_invalidation_stream)) {}

}  // namespace pcp::storage::main
