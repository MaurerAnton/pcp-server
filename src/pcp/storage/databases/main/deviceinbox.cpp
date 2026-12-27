// Реализация хранилищ очередей to-device сообщений, обобщённых сессий и UIAA-сессий.
// Перевод synapse/storage/databases/main/{deviceinbox.py,session.py,ui_auth.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/storage/databases/main/deviceinbox.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <sstream>

namespace pcp::storage::main {

namespace {

std::shared_ptr<pcp::logging::Logger> deviceinbox_logger() {
  return pcp::logging::get_logger("synapse.storage.databases.main.deviceinbox");
}

template <typename T>
SqlValue opt_to_sql(const std::optional<T>& opt) {
  if (!opt.has_value()) {
    return SQL_NULL;
  }
  return SqlValue(*opt);
}

SqlParams strings_to_sql_params(const std::vector<std::string>& items) {
  SqlParams params;
  params.reserve(items.size());
  for (const auto& s : items) {
    params.emplace_back(s);
  }
  return params;
}

std::string json_field_as_string(const pcp::Json& obj, std::string_view key) {
  if (!obj.is_object()) {
    return {};
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || it->is_null()) {
    return {};
  }
  if (it->is_string()) {
    return it->get<std::string>();
  }
  return it->dump();
}

std::optional<std::string> extract_to_device_entity(const ReplicationRow& row) {
  if (row.data.is_object() && row.data.contains("entity") &&
      row.data["entity"].is_string()) {
    return row.data["entity"].get<std::string>();
  }
  if (!row.values.empty() && !sql_is_null(row.values[0])) {
    return sql_as_str(row.values[0]);
  }
  return std::nullopt;
}

}  // namespace

// ============================================================================
// Свободные хелперы сериализации to-device сообщений
// ============================================================================

std::string get_msgid_for_message(const pcp::Json& msg) {
  if (!msg.is_object()) {
    return {};
  }
  const auto content_it = msg.find("content");
  if (content_it == msg.end() || !content_it->is_object()) {
    return {};
  }
  const auto msgid_it =
      content_it->find(std::string(pcp::api::EventContentFields::TO_DEVICE_MSGID));
  if (msgid_it == content_it->end() || msgid_it->is_null()) {
    return {};
  }
  if (msgid_it->is_string()) {
    return msgid_it->get<std::string>();
  }
  return msgid_it->dump();
}

std::pair<std::string, std::string> serialize_to_device_message(
    const std::string& user_id,
    const std::string& device_id,
    const pcp::Json& msg) {
  auto scope = pcp::logging::start_active_span("serialise_to_device_message");
  const std::string msgid = get_msgid_for_message(msg);
  if (pcp::logging::is_tracing_enabled()) {
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::TO_DEVICE_TYPE),
        json_field_as_string(msg, "type"));
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::TO_DEVICE_SENDER),
        json_field_as_string(msg, "sender"));
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::TO_DEVICE_RECIPIENT), user_id);
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::TO_DEVICE_RECIPIENT_DEVICE),
        device_id);
    pcp::logging::set_tag(
        std::string(pcp::logging::SynapseTags::TO_DEVICE_MSGID), msgid);
  }
  std::string message_json = pcp::util::encode_json(msg);
  return {std::move(message_json), msgid};
}

// ============================================================================
// DeviceInboxWorkerStore — конструкторы, деструктор и инициализация
// ============================================================================

DeviceInboxWorkerStore::DeviceInboxWorkerStore(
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
      inbox_updates_(updates),
      inbox_instance_name_(config.worker.instance_name),
      last_device_delete_cache_(
          "last_device_delete_cache",
          server_name_,
          clock,
          /*max_len=*/10000,
          /*expiry_ms=*/30LL * 60LL * 1000LL),
      inbox_alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_device_inbox_worker(db_conn, std::move(notify_replication));
}

DeviceInboxWorkerStore::DeviceInboxWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : DeviceInboxWorkerStore(std::move(database),
                             nullptr,
                             clock,
                             config,
                             updates,
                             std::move(notify_replication),
                             std::move(cache_invalidation_stream)) {}

DeviceInboxWorkerStore::~DeviceInboxWorkerStore() {
  if (inbox_alive_flag_) {
    inbox_alive_flag_->store(false, std::memory_order_release);
  }
  if (cleanup_federation_inbox_loop_) {
    cleanup_federation_inbox_loop_->stop();
  }
}

void DeviceInboxWorkerStore::init_device_inbox_worker(
    LoggingDatabaseConnection* db_conn,
    util::NotifyReplicationCallback notify_replication) {
  const auto& hs_config = config();
  const auto& writers = hs_config.worker.writers.to_device;
  can_write_to_device_ =
      std::find(writers.begin(), writers.end(), inbox_instance_name_) != writers.end();

  auto init_with_conn = [&](LoggingDatabaseConnection& conn) {
    util::MultiWriterIdGeneratorOptions opts{
        .stream_name = "to_device",
        .server_name = server_name_,
        .instance_name = inbox_instance_name_,
        .tables =
            {
                {"device_inbox", "instance_name", "stream_id"},
                {"device_federation_outbox", "instance_name", "stream_id"},
            },
        .sequence_name = "device_inbox_sequence",
        .writers = writers,
        .positive = true,
        .notify_replication = std::move(notify_replication),
    };
    to_device_msg_id_gen_ = std::make_unique<util::MultiWriterIdGenerator>(
        conn, db_pool_.get(), std::move(opts));

    const int64_t max_device_inbox_id =
        to_device_msg_id_gen_->get_current_token();

    {
      auto [prefill, min_id] = get_cache_dict(
          conn,
          "device_inbox",
          "user_id",
          "stream_id",
          max_device_inbox_id,
          1000);
      device_inbox_stream_cache_ =
          std::make_unique<pcp::util::caches::StreamChangeCache>(
              "DeviceInboxStreamChangeCache",
              server_name_,
              min_id,
              10000,
              prefill);
    }

    // Федеративный outbox и локальный device_inbox разделяют один генератор stream_id.
    {
      auto [prefill, min_id] = get_cache_dict(
          conn,
          "device_federation_outbox",
          "destination",
          "stream_id",
          max_device_inbox_id,
          1000);
      device_federation_outbox_stream_cache_ =
          std::make_unique<pcp::util::caches::StreamChangeCache>(
              "DeviceFederationOutboxStreamChangeCache",
              server_name_,
              min_id,
              10000,
              prefill);
    }
  };

  if (db_conn != nullptr) {
    init_with_conn(*db_conn);
  } else {
    db_pool_->run_with_connection(init_with_conn);
  }

  if (hs_config.worker.run_background_tasks) {
    auto alive = inbox_alive_flag_;
    cleanup_federation_inbox_loop_ = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          pcp::metrics::run_as_background_process(
              "_delete_old_federation_inbox_rows", server_name_, [this]() {
                this->delete_old_federation_inbox_rows();
              });
        },
        DEVICE_FEDERATION_INBOX_CLEANUP_INTERVAL_SEC);
  }
}

// ============================================================================
// Репликация и потоковые позиции
// ============================================================================

void DeviceInboxWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == TO_DEVICE_STREAM_NAME) {
    to_device_msg_id_gen_->advance(instance_name, token);
    for (const auto& row : rows) {
      const auto entity = extract_to_device_entity(row);
      if (!entity.has_value() || entity->empty()) {
        continue;
      }
      if ((*entity)[0] == '@') {
        device_inbox_stream_cache_->entity_has_changed(*entity, token);
      } else {
        device_federation_outbox_stream_cache_->entity_has_changed(*entity, token);
      }
    }
  }
  SQLBaseStore::process_replication_rows(stream_name, instance_name, token, rows);
}

void DeviceInboxWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token) {
  if (stream_name == TO_DEVICE_STREAM_NAME) {
    to_device_msg_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

int64_t DeviceInboxWorkerStore::get_to_device_stream_token() const {
  return to_device_msg_id_gen_->get_current_token();
}

// ============================================================================
// Чтение и удаление локальных to-device сообщений
// ============================================================================

std::map<std::pair<std::string, std::string>, std::vector<pcp::Json>>
DeviceInboxWorkerStore::get_messages_for_user_devices(
    const std::vector<std::string>& user_ids,
    int64_t from_stream_id,
    int64_t to_stream_id) {
  auto [messages_map, last_processed_stream_id] =
      get_device_messages(user_ids, from_stream_id, to_stream_id);
  if (last_processed_stream_id != to_stream_id) {
    throw std::logic_error(
        "Expected get_device_messages to process all to-device messages up to to_stream_id");
  }
  return std::move(messages_map);
}

std::pair<std::vector<pcp::Json>, int64_t>
DeviceInboxWorkerStore::get_messages_for_device(
    const std::string& user_id,
    const std::string& device_id,
    int64_t from_stream_id,
    int64_t to_stream_id,
    int64_t limit) {
  if (!device_inbox_stream_cache_->has_entity_changed(user_id, from_stream_id)) {
    return {{}, to_stream_id};
  }

  return db_pool_->run_interaction(
      "get_messages_for_device",
      [&](LoggingTransaction& txn) -> std::pair<std::vector<pcp::Json>, int64_t> {
        static constexpr std::string_view kSql =
            "SELECT stream_id, message_json FROM device_inbox"
            " WHERE user_id = ? AND device_id = ?"
            "   AND ? < stream_id AND stream_id <= ?"
            " ORDER BY stream_id ASC"
            " LIMIT ?";
        txn.execute(kSql, {user_id, device_id, from_stream_id, to_stream_id, limit});

        int64_t last_processed_stream_pos = to_stream_id;
        std::vector<pcp::Json> to_device_messages;
        int64_t rowcount = 0;

        for (const auto& row : txn.fetchall()) {
          ++rowcount;
          last_processed_stream_pos = sql_as_int(row[0]);
          pcp::Json message_dict = db_to_json(row[1]);

          if (pcp::logging::is_tracing_enabled()) {
            auto span = pcp::logging::start_active_span("get_to_device_message");
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_TYPE),
                json_field_as_string(message_dict, "type"));
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_SENDER),
                json_field_as_string(message_dict, "sender"));
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_RECIPIENT),
                user_id);
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_RECIPIENT_DEVICE),
                device_id);
            const std::string msgid = get_msgid_for_message(message_dict);
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_MSGID),
                msgid.empty() ? pcp::Json(nullptr) : pcp::Json(msgid));
          }

          to_device_messages.push_back(std::move(message_dict));
        }

        if (rowcount == limit) {
          return {std::move(to_device_messages), last_processed_stream_pos};
        }
        return {std::move(to_device_messages), to_stream_id};
      });
}

std::pair<std::map<std::pair<std::string, std::string>, std::vector<pcp::Json>>,
          int64_t>
DeviceInboxWorkerStore::get_device_messages(
    const std::vector<std::string>& user_ids,
    int64_t from_stream_id,
    int64_t to_stream_id) {
  if (user_ids.empty()) {
    deviceinbox_logger()->warning("No users provided upon querying for device IDs");
    return {{}, to_stream_id};
  }

  std::set<std::string> user_ids_to_query_set;
  for (const auto& user_id : user_ids) {
    if (device_inbox_stream_cache_->has_entity_changed(user_id, from_stream_id)) {
      user_ids_to_query_set.insert(user_id);
    }
  }

  if (user_ids_to_query_set.empty()) {
    return {{}, to_stream_id};
  }

  const std::vector<std::string> user_ids_to_query(
      user_ids_to_query_set.begin(), user_ids_to_query_set.end());

  return db_pool_->run_interaction(
      "get_device_messages",
      [&](LoggingTransaction& txn)
          -> std::pair<
              std::map<std::pair<std::string, std::string>, std::vector<pcp::Json>>,
              int64_t> {
        const auto user_device_rows = txn.simple_select_many_txn(
            "devices",
            "user_id",
            strings_to_sql_params(user_ids_to_query),
            {{"hidden", false}},
            {"device_id"});

        std::set<std::string> device_ids_set;
        for (const auto& r : user_device_rows) {
          device_ids_set.insert(sql_as_str(r[0]));
        }
        if (device_ids_set.empty()) {
          return {{}, to_stream_id};
        }

        const std::vector<std::string> device_ids_to_query(
            device_ids_set.begin(), device_ids_set.end());

        auto [user_clause, user_args] =
            txn.make_in_list_sql_clause("user_id", user_ids_to_query);
        auto [dev_clause, dev_args] =
            txn.make_in_list_sql_clause("device_id", device_ids_to_query);

        SqlParams params;
        params.reserve(user_args.size() + dev_args.size() + 2);
        params.insert(params.end(), user_args.begin(), user_args.end());
        params.insert(params.end(), dev_args.begin(), dev_args.end());
        params.emplace_back(from_stream_id);
        params.emplace_back(to_stream_id);

        txn.execute(
            "SELECT stream_id, user_id, device_id, message_json FROM device_inbox"
            " WHERE " +
                user_clause + " AND " + dev_clause +
                " AND ? < stream_id AND stream_id <= ?"
                " ORDER BY stream_id ASC",
            params);

        std::map<std::pair<std::string, std::string>, std::vector<pcp::Json>>
            recipient_device_to_messages;

        for (const auto& row : txn.fetchall()) {
          const std::string recipient_user_id = sql_as_str(row[1]);
          const std::string recipient_device_id = sql_as_str(row[2]);
          pcp::Json message_dict = db_to_json(row[3]);

          if (pcp::logging::is_tracing_enabled()) {
            auto span = pcp::logging::start_active_span("get_to_device_message");
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_TYPE),
                json_field_as_string(message_dict, "type"));
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_SENDER),
                json_field_as_string(message_dict, "sender"));
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_RECIPIENT),
                recipient_user_id);
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_RECIPIENT_DEVICE),
                recipient_device_id);
            const std::string msgid = get_msgid_for_message(message_dict);
            pcp::logging::set_tag(
                std::string(pcp::logging::SynapseTags::TO_DEVICE_MSGID),
                msgid.empty() ? pcp::Json(nullptr) : pcp::Json(msgid));
          }

          recipient_device_to_messages[{recipient_user_id, recipient_device_id}]
              .push_back(std::move(message_dict));
        }

        return {std::move(recipient_device_to_messages), to_stream_id};
      });
}

int64_t DeviceInboxWorkerStore::delete_messages_for_device(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    int64_t up_to_stream_id) {
  auto scope = pcp::logging::start_active_span("delete_messages_for_device");

  const std::pair<std::string, std::optional<std::string>> cache_key{
      user_id, device_id};
  const auto last_deleted_stream_id = last_device_delete_cache_.get(cache_key);

  if (pcp::logging::is_tracing_enabled()) {
    pcp::logging::set_tag(
        "last_deleted_stream_id",
        last_deleted_stream_id.has_value()
            ? std::to_string(*last_deleted_stream_id)
            : std::string("None"));
  }

  if (last_deleted_stream_id.has_value() && *last_deleted_stream_id != 0) {
    const bool has_changed = device_inbox_stream_cache_->has_entity_changed(
        user_id, *last_deleted_stream_id);
    if (!has_changed) {
      pcp::logging::log_kv(
          pcp::Json{{"message", "No changes in cache since last check"}});
      return 0;
    }
  }

  std::optional<int64_t> from_stream_id;
  int64_t count = 0;
  while (true) {
    auto [next_from, loop_count] = delete_messages_for_device_between(
        user_id, device_id, from_stream_id, up_to_stream_id, 1000);
    count += loop_count;
    from_stream_id = next_from;
    if (!from_stream_id.has_value()) {
      break;
    }
  }

  pcp::logging::log_kv(pcp::Json{
      {"message", "deleted " + std::to_string(count) + " messages for device"},
      {"count", count},
  });

  const int64_t updated_last = last_device_delete_cache_.get_or(cache_key, 0);
  last_device_delete_cache_.set(cache_key, std::max(updated_last, up_to_stream_id));

  return count;
}

std::pair<std::optional<int64_t>, int64_t>
DeviceInboxWorkerStore::delete_messages_for_device_between(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    std::optional<int64_t> from_stream_id,
    int64_t to_stream_id,
    int64_t limit) {
  auto scope =
      pcp::logging::start_active_span("delete_messages_for_device_between");

  const int64_t effective_from = from_stream_id.value_or(0);

  return db_pool_->run_interaction(
      "delete_messages_for_device_between",
      [&](LoggingTransaction& txn) -> std::pair<std::optional<int64_t>, int64_t> {
        txn.execute(
            "SELECT MAX(stream_id) FROM ("
            "  SELECT stream_id FROM device_inbox"
            "  WHERE user_id = ? AND device_id = ?"
            "    AND ? < stream_id AND stream_id <= ?"
            "  ORDER BY stream_id"
            "  LIMIT ?"
            ") AS d",
            {user_id, opt_to_sql(device_id), effective_from, to_stream_id, limit});

        const auto row = txn.fetchone();
        if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
          return {std::nullopt, 0};
        }

        const int64_t max_stream_id = sql_as_int((*row)[0]);

        txn.execute(
            "DELETE FROM device_inbox"
            " WHERE user_id = ? AND device_id = ?"
            "   AND ? < stream_id AND stream_id <= ?",
            {user_id, opt_to_sql(device_id), effective_from, max_stream_id});

        const int64_t num_deleted = txn.rowcount();
        if (num_deleted < limit) {
          return {std::nullopt, num_deleted};
        }
        return {max_stream_id, num_deleted};
      },
      /*db_autocommit=*/true);
}

// ============================================================================
// Исходящие и входящие федеративные to-device сообщения
// ============================================================================

std::pair<std::vector<pcp::Json>, int64_t>
DeviceInboxWorkerStore::get_new_device_msgs_for_remote(
    const std::string& destination,
    int64_t last_stream_id,
    int64_t current_stream_id,
    int64_t limit) {
  auto scope = pcp::logging::start_active_span("get_new_device_msgs_for_remote");

  if (pcp::logging::is_tracing_enabled()) {
    pcp::logging::set_tag("destination", destination);
    pcp::logging::set_tag("last_stream_id", last_stream_id);
    pcp::logging::set_tag("current_stream_id", current_stream_id);
    pcp::logging::set_tag("limit", limit);
  }

  const bool has_changed =
      device_federation_outbox_stream_cache_->has_entity_changed(
          destination, last_stream_id);
  if (!has_changed || last_stream_id == current_stream_id) {
    pcp::logging::log_kv(pcp::Json{{"message", "No new messages in stream"}});
    return {{}, current_stream_id};
  }

  if (limit <= 0) {
    return {{}, last_stream_id};
  }

  return db_pool_->run_interaction(
      "get_new_device_msgs_for_remote",
      [&](LoggingTransaction& txn) -> std::pair<std::vector<pcp::Json>, int64_t> {
        auto inner_scope = pcp::logging::start_active_span(
            "get_new_messages_for_remote_destination_txn");
        txn.execute(
            "SELECT stream_id, messages_json FROM device_federation_outbox"
            " WHERE destination = ?"
            "   AND ? < stream_id AND stream_id <= ?"
            " ORDER BY stream_id ASC"
            " LIMIT ?",
            {destination, last_stream_id, current_stream_id, limit});

        std::vector<pcp::Json> messages;
        int64_t stream_pos = current_stream_id;

        for (const auto& row : txn.fetchall()) {
          stream_pos = sql_as_int(row[0]);
          messages.push_back(db_to_json(row[1]));
        }

        if (static_cast<int64_t>(messages.size()) < limit) {
          pcp::logging::log_kv(
              pcp::Json{{"message", "Set stream position to current position"}});
          stream_pos = current_stream_id;
        }
        return {std::move(messages), stream_pos};
      });
}

void DeviceInboxWorkerStore::delete_device_msgs_for_remote(
    const std::string& destination, int64_t up_to_stream_id) {
  auto scope = pcp::logging::start_active_span("delete_device_msgs_for_remote");

  db_pool_->run_interaction(
      "delete_device_msgs_for_remote", [&](LoggingTransaction& txn) {
        txn.execute(
            "DELETE FROM device_federation_outbox"
            " WHERE destination = ? AND stream_id <= ?",
            {destination, up_to_stream_id});
      });
}

std::tuple<std::vector<std::pair<int64_t, std::string>>, int64_t, bool>
DeviceInboxWorkerStore::get_all_new_device_messages(
    const std::string& instance_name,
    int64_t last_id,
    int64_t current_id,
    int64_t limit) {
  static_cast<void>(instance_name);
  if (last_id == current_id) {
    return {{}, current_id, false};
  }

  return db_pool_->run_interaction(
      "get_all_new_device_messages",
      [&](LoggingTransaction& txn) {
        const int64_t upto_token = std::min(current_id, last_id + limit);
        std::vector<std::pair<int64_t, std::string>> updates;

        txn.execute(
            "SELECT max(stream_id), user_id"
            " FROM device_inbox"
            " WHERE ? < stream_id AND stream_id <= ?"
            " GROUP BY user_id",
            {last_id, upto_token});
        for (const auto& row : txn.fetchall()) {
          updates.emplace_back(sql_as_int(row[0]), sql_as_str(row[1]));
        }

        txn.execute(
            "SELECT max(stream_id), destination"
            " FROM device_federation_outbox"
            " WHERE ? < stream_id AND stream_id <= ?"
            " GROUP BY destination",
            {last_id, upto_token});
        for (const auto& row : txn.fetchall()) {
          updates.emplace_back(sql_as_int(row[0]), sql_as_str(row[1]));
        }

        std::sort(updates.begin(), updates.end());
        return std::make_tuple(
            std::move(updates), upto_token, upto_token < current_id);
      });
}

int64_t DeviceInboxWorkerStore::add_local_messages_from_client_to_device_inbox(
    const std::map<std::string, std::map<std::string, pcp::Json>>&
        local_messages_by_user_then_device) {
  auto scope = pcp::logging::start_active_span(
      "add_local_messages_from_client_to_device_inbox");

  if (!can_write_to_device_) {
    throw std::runtime_error("Instance is not configured as a to_device writer");
  }

  {
    auto guard = to_device_msg_id_gen_->get_next();
    const int64_t stream_id = guard.id();

    db_pool_->run_interaction(
        "add_local_messages_from_client_to_device_inbox",
        [&](LoggingTransaction& txn) {
          add_messages_to_local_device_inbox_txn(
              txn, stream_id, local_messages_by_user_then_device);
        });

    for (const auto& [user_id, _] : local_messages_by_user_then_device) {
      device_inbox_stream_cache_->entity_has_changed(user_id, stream_id);
    }
  }

  return to_device_msg_id_gen_->get_current_token();
}

int64_t DeviceInboxWorkerStore::add_remote_messages_from_client_to_device_inbox(
    const std::map<std::string, pcp::Json>& remote_messages_by_destination) {
  auto scope = pcp::logging::start_active_span(
      "add_remote_messages_from_client_to_device_inbox");

  if (!can_write_to_device_) {
    throw std::runtime_error("Instance is not configured as a to_device writer");
  }

  {
    auto guard = to_device_msg_id_gen_->get_next();
    const int64_t stream_id = guard.id();
    const int64_t now_ms = clock_->time_msec();

    db_pool_->run_interaction(
        "add_remote_messages_from_client_to_device_inbox",
        [&](LoggingTransaction& txn) {
          if (!remote_messages_by_destination.empty()) {
            std::vector<SqlParams> values;
            values.reserve(remote_messages_by_destination.size());
            for (const auto& [destination, edu] : remote_messages_by_destination) {
              values.push_back({
                  destination,
                  stream_id,
                  now_ms,
                  pcp::util::encode_json(edu),
                  inbox_instance_name_,
              });
            }

            txn.simple_insert_many_txn(
                "device_federation_outbox",
                {
                    "destination",
                    "stream_id",
                    "queued_ts",
                    "messages_json",
                    "instance_name",
                },
                values);
          }

          auto dbg_logger = pcp::logging::issue9533_logger();
          const bool debug_enabled =
              dbg_logger->is_enabled_for(pcp::logging::LogLevel::DEBUG);

          for (const auto& [destination, edu] : remote_messages_by_destination) {
            const std::string edu_msg_id = json_field_as_string(edu, "message_id");
            const std::string edu_type = json_field_as_string(edu, "type");
            const std::string edu_sender = json_field_as_string(edu, "sender");

            if (debug_enabled && edu.is_object() && edu.contains("messages") &&
                edu["messages"].is_object()) {
              std::ostringstream oss;
              oss << "[";
              bool first = true;
              for (auto uit = edu["messages"].begin();
                   uit != edu["messages"].end();
                   ++uit) {
                if (!uit.value().is_object()) {
                  continue;
                }
                for (auto dit = uit.value().begin();
                     dit != uit.value().end();
                     ++dit) {
                  if (!first) {
                    oss << ", ";
                  }
                  first = false;
                  const std::string msgid = json_field_as_string(
                      dit.value(), pcp::api::EventContentFields::TO_DEVICE_MSGID);
                  oss << uit.key() << "/" << dit.key() << " (msgid "
                      << (msgid.empty() ? "None" : msgid) << ")";
                }
              }
              oss << "]";
              dbg_logger->debugf(
                  "Queued outgoing to-device messages with stream_id %lld, EDU message_id %s, type %s for %s: %s",
                  static_cast<long long>(stream_id),
                  edu_msg_id.c_str(),
                  edu_type.c_str(),
                  destination.c_str(),
                  oss.str().c_str());
            }

            if (pcp::logging::is_tracing_enabled() && edu.is_object() &&
                edu.contains("messages") && edu["messages"].is_object()) {
              for (auto uit = edu["messages"].begin();
                   uit != edu["messages"].end();
                   ++uit) {
                if (!uit.value().is_object()) {
                  continue;
                }
                for (auto dit = uit.value().begin();
                     dit != uit.value().end();
                     ++dit) {
                  auto msg_span = pcp::logging::start_active_span(
                      "store_outgoing_to_device_message");
                  pcp::logging::set_tag(
                      std::string(pcp::logging::SynapseTags::TO_DEVICE_SENDER),
                      edu_sender);
                  pcp::logging::set_tag(
                      std::string(pcp::logging::SynapseTags::TO_DEVICE_EDU_ID),
                      edu_msg_id);
                  pcp::logging::set_tag(
                      std::string(pcp::logging::SynapseTags::TO_DEVICE_TYPE),
                      edu_type);
                  pcp::logging::set_tag(
                      std::string(pcp::logging::SynapseTags::TO_DEVICE_RECIPIENT),
                      uit.key());
                  pcp::logging::set_tag(
                      std::string(
                          pcp::logging::SynapseTags::TO_DEVICE_RECIPIENT_DEVICE),
                      dit.key());
                  const std::string msgid = json_field_as_string(
                      dit.value(), pcp::api::EventContentFields::TO_DEVICE_MSGID);
                  pcp::logging::set_tag(
                      std::string(pcp::logging::SynapseTags::TO_DEVICE_MSGID),
                      msgid.empty() ? pcp::Json(nullptr) : pcp::Json(msgid));
                }
              }
            }
          }
        });

    for (const auto& [destination, _] : remote_messages_by_destination) {
      device_federation_outbox_stream_cache_->entity_has_changed(
          destination, stream_id);
    }
  }

  return to_device_msg_id_gen_->get_current_token();
}

int64_t DeviceInboxWorkerStore::add_messages_from_remote_to_device_inbox(
    const std::string& origin,
    const std::string& message_id,
    const std::map<std::string, std::map<std::string, pcp::Json>>&
        local_messages_by_user_then_device) {
  if (!can_write_to_device_) {
    throw std::runtime_error("Instance is not configured as a to_device writer");
  }

  int64_t stream_id = 0;
  {
    auto guard = to_device_msg_id_gen_->get_next();
    stream_id = guard.id();
    const int64_t now_ms = clock_->time_msec();

    db_pool_->run_interaction(
        "add_messages_from_remote_to_device_inbox",
        [&](LoggingTransaction& txn) {
          // Проверяем идемпотентность: не обрабатывали ли мы уже этот (origin, message_id).
          const auto already_inserted = txn.simple_select_list_txn(
              "device_federation_inbox",
              {{"origin", origin}, {"message_id", message_id}},
              {"message_id"});
          if (!already_inserted.empty()) {
            return;
          }

          txn.simple_insert_txn(
              "device_federation_inbox",
              {
                  {"origin", origin},
                  {"message_id", message_id},
                  {"received_ts", now_ms},
              });

          add_messages_to_local_device_inbox_txn(
              txn, stream_id, local_messages_by_user_then_device);
        });

    for (const auto& [user_id, _] : local_messages_by_user_then_device) {
      device_inbox_stream_cache_->entity_has_changed(user_id, stream_id);
    }
  }

  return stream_id;
}

void DeviceInboxWorkerStore::add_messages_to_local_device_inbox_txn(
    LoggingTransaction& txn,
    int64_t stream_id,
    const std::map<std::string, std::map<std::string, pcp::Json>>&
        messages_by_user_then_device) {
  if (!can_write_to_device_) {
    throw std::runtime_error("Instance is not configured as a to_device writer");
  }

  auto dbg_logger = pcp::logging::issue9533_logger();
  const bool debug_enabled =
      dbg_logger->is_enabled_for(pcp::logging::LogLevel::DEBUG);

  // user_id -> device_id -> (serialized_json, msgid)
  std::map<std::string, std::map<std::string, std::pair<std::string, std::string>>>
      local_by_user_then_device;

  for (const auto& [user_id, messages_by_device] : messages_by_user_then_device) {
    if (messages_by_device.empty()) {
      continue;
    }

    std::map<std::string, std::pair<std::string, std::string>>
        messages_json_for_user;

    if (messages_by_device.size() == 1 &&
        messages_by_device.begin()->first == "*") {
      // Wildcard-доставка всем нескрытым устройствам пользователя.
      const auto device_vals = txn.simple_select_onecol_txn(
          "devices", {{"user_id", user_id}, {"hidden", false}}, "device_id");
      if (device_vals.empty()) {
        if (debug_enabled) {
          const std::string msgid =
              get_msgid_for_message(messages_by_device.begin()->second);
          dbg_logger->debugf(
              "Dropping wildcard to-device message for user %s with no devices (msgid %s)",
              user_id.c_str(),
              msgid.c_str());
        }
        continue;
      }

      const auto [message_json, msgid] = serialize_to_device_message(
          user_id, "*", messages_by_device.begin()->second);
      for (const auto& dev_val : device_vals) {
        messages_json_for_user.emplace(
            sql_as_str(dev_val), std::make_pair(message_json, msgid));
      }
    } else {
      std::vector<std::string> requested_devices;
      requested_devices.reserve(messages_by_device.size());
      for (const auto& [dev_id, _] : messages_by_device) {
        requested_devices.push_back(dev_id);
      }

      const auto rows = txn.simple_select_many_txn(
          "devices",
          "device_id",
          strings_to_sql_params(requested_devices),
          {{"user_id", user_id}, {"hidden", false}},
          {"device_id"});

      for (const auto& row : rows) {
        const std::string dev_id = sql_as_str(row[0]);
        const auto& msg = messages_by_device.at(dev_id);
        messages_json_for_user.emplace(
            dev_id, serialize_to_device_message(user_id, dev_id, msg));
      }

      if (debug_enabled) {
        std::ostringstream oss;
        bool any_dropped = false;
        oss << "[";
        for (const auto& [dev_id, msg] : messages_by_device) {
          if (messages_json_for_user.find(dev_id) == messages_json_for_user.end()) {
            if (any_dropped) {
              oss << ", ";
            }
            any_dropped = true;
            oss << user_id << "/" << dev_id << " (msgid "
                << get_msgid_for_message(msg) << ")";
          }
        }
        oss << "]";
        if (any_dropped) {
          dbg_logger->debugf(
              "Dropping to-device messages for unknown devices: %s",
              oss.str().c_str());
        }
      }
    }

    if (!messages_json_for_user.empty()) {
      local_by_user_then_device.emplace(
          user_id, std::move(messages_json_for_user));
    }
  }

  if (local_by_user_then_device.empty()) {
    return;
  }

  std::vector<SqlParams> values;
  for (const auto& [user_id, messages_by_device] : local_by_user_then_device) {
    for (const auto& [device_id, pair] : messages_by_device) {
      values.push_back({user_id, device_id, stream_id, pair.first, inbox_instance_name_});
    }
  }

  txn.simple_insert_many_txn(
      "device_inbox",
      {"user_id", "device_id", "stream_id", "message_json", "instance_name"},
      values);

  if (debug_enabled) {
    std::ostringstream oss;
    oss << "[";
    bool first = true;
    for (const auto& [user_id, messages_by_device] : local_by_user_then_device) {
      for (const auto& [device_id, pair] : messages_by_device) {
        if (!first) {
          oss << ", ";
        }
        first = false;
        oss << user_id << "/" << device_id << " (msgid " << pair.second << ")";
      }
    }
    oss << "]";
    dbg_logger->debugf(
        "Storing to-device messages with stream_id %lld: %s",
        static_cast<long long>(stream_id),
        oss.str().c_str());
  }
}

void DeviceInboxWorkerStore::delete_old_federation_inbox_rows(int64_t batch_size) {
  if (inbox_updates_ != nullptr &&
      !inbox_updates_->has_completed_background_update(
          DEVICE_FEDERATION_INBOX_RECEIVED_INDEX_UPDATE)) {
    return;
  }

  while (true) {
    const bool finished = db_pool_->run_interaction(
        "_delete_old_federation_inbox_rows",
        [&](LoggingTransaction& txn) -> bool {
          const int64_t delete_before_ts =
              clock_->time_msec() - DEVICE_FEDERATION_INBOX_CLEANUP_DELAY_MS;
          static constexpr std::string_view kSql =
              "WITH to_delete AS ("
              "  SELECT origin, message_id"
              "  FROM device_federation_inbox"
              "  WHERE received_ts < ?"
              "  ORDER BY received_ts ASC"
              "  LIMIT ?"
              ")"
              " DELETE FROM device_federation_inbox"
              " WHERE (origin, message_id) IN ("
              "   SELECT origin, message_id FROM to_delete"
              " )";
          txn.execute(kSql, {delete_before_ts, batch_size});
          return txn.rowcount() < batch_size;
        },
        /*db_autocommit=*/true);

    if (finished) {
      return;
    }
    clock_->sleep(1.0);
  }
}

std::set<std::string> DeviceInboxWorkerStore::get_devices_with_messages(
    const std::string& user_id,
    const std::vector<std::string>& device_ids) {
  std::set<std::string> results;
  for (const auto& batch_device_ids : pcp::util::batch_iter(device_ids, 1000)) {
    auto batch_results = db_pool_->run_interaction(
        "get_devices_with_messages",
        [&](LoggingTransaction& txn) {
          auto [clause, args] =
              txn.make_in_list_sql_clause("device_id", batch_device_ids);
          args.emplace_back(user_id);
          txn.execute(
              "SELECT DISTINCT device_id FROM device_inbox"
              " WHERE " +
                  clause + " AND user_id = ?",
              args);
          std::set<std::string> found;
          for (const auto& row : txn.fetchall()) {
            found.insert(sql_as_str(row[0]));
          }
          return found;
        },
        /*db_autocommit=*/true);

    results.insert(batch_results.begin(), batch_results.end());
  }
  return results;
}

// ============================================================================
// DeviceInboxBackgroundUpdateStore
// ============================================================================

DeviceInboxBackgroundUpdateStore::DeviceInboxBackgroundUpdateStore(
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
      DeviceInboxWorkerStore(std::move(database),
                             db_conn,
                             clock,
                             config,
                             updates,
                             std::move(notify_replication),
                             std::move(cache_invalidation_stream)) {
  if (inbox_updates_ != nullptr) {
    register_background_updates(*inbox_updates_);
  }
}

DeviceInboxBackgroundUpdateStore::DeviceInboxBackgroundUpdateStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : DeviceInboxBackgroundUpdateStore(std::move(database),
                                       nullptr,
                                       clock,
                                       config,
                                       updates,
                                       std::move(notify_replication),
                                       std::move(cache_invalidation_stream)) {}

void DeviceInboxBackgroundUpdateStore::register_background_updates(
    BackgroundUpdater& updater) {
  inbox_updates_ = &updater;

  updater.register_background_index_update(
      "device_inbox_stream_index",
      "device_inbox_stream_id_user_id",
      "device_inbox",
      {"stream_id", "user_id"});

  updater.register_background_update_handler(
      std::string(DEVICE_INBOX_STREAM_ID),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->background_drop_index_device_inbox(progress, batch_size);
      });

  updater.register_background_update_handler(
      std::string(REMOVE_DEAD_DEVICES_FROM_INBOX),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->remove_dead_devices_from_device_inbox(progress, batch_size);
      });

  updater.register_background_update_handler(
      std::string(CLEANUP_DEVICE_FEDERATION_OUTBOX),
      [this](const pcp::Json& progress, int64_t batch_size) {
        return this->cleanup_device_federation_outbox(progress, batch_size);
      });

  updater.register_background_index_update(
      std::string(DEVICE_FEDERATION_INBOX_RECEIVED_INDEX_UPDATE),
      "device_federation_inbox_received_ts_index",
      "device_federation_inbox",
      {"received_ts"});
}

int64_t DeviceInboxBackgroundUpdateStore::background_drop_index_device_inbox(
    const pcp::Json& progress, int64_t batch_size) {
  static_cast<void>(progress);
  static_cast<void>(batch_size);

  db_pool_->run_with_connection([](LoggingDatabaseConnection& conn) {
    auto txn = conn.cursor();
    txn->execute("DROP INDEX IF EXISTS device_inbox_stream_id");
    txn->close();
  });

  if (inbox_updates_ != nullptr) {
    inbox_updates_->end_background_update(DEVICE_INBOX_STREAM_ID);
  }
  return 1;
}

int64_t DeviceInboxBackgroundUpdateStore::remove_dead_devices_from_device_inbox(
    const pcp::Json& progress, int64_t batch_size) {
  auto [items_processed, finished] = db_pool_->run_interaction(
      "_remove_devices_from_device_inbox_txn",
      [&](LoggingTransaction& txn) -> std::pair<int64_t, bool> {
        int64_t max_stream_id = 0;
        if (progress.is_object() && progress.contains("max_stream_id") &&
            progress["max_stream_id"].is_number_integer()) {
          max_stream_id = progress["max_stream_id"].get<int64_t>();
        } else {
          txn.execute("SELECT max(stream_id) FROM device_inbox");
          const auto row = txn.fetchone();
          if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
            return {0, true};
          }
          max_stream_id = sql_as_int((*row)[0]);
        }

        const int64_t start =
            (progress.is_object() && progress.contains("stream_id") &&
             progress["stream_id"].is_number_integer())
                ? progress["stream_id"].get<int64_t>()
                : 0;
        const int64_t stop = start + batch_size;

        txn.execute(
            "DELETE FROM device_inbox"
            " WHERE stream_id >= ? AND stream_id < ?"
            "   AND NOT EXISTS ("
            "     SELECT * FROM devices d"
            "     WHERE d.device_id = device_inbox.device_id"
            "       AND d.user_id = device_inbox.user_id"
            "       AND NOT hidden"
            "   )",
            {start, stop});

        if (inbox_updates_ != nullptr) {
          inbox_updates_->background_update_progress_txn(
              txn,
              REMOVE_DEAD_DEVICES_FROM_INBOX,
              pcp::Json{
                  {"stream_id", stop},
                  {"max_stream_id", max_stream_id},
              });
        }

        return {batch_size, stop > max_stream_id};
      });

  if (finished && inbox_updates_ != nullptr) {
    inbox_updates_->end_background_update(REMOVE_DEAD_DEVICES_FROM_INBOX);
  }
  return items_processed;
}

int64_t DeviceInboxBackgroundUpdateStore::cleanup_device_federation_outbox(
    const pcp::Json& progress, int64_t batch_size) {
  const bool finished = db_pool_->run_interaction(
      "_cleanup_device_federation_outbox",
      [&](LoggingTransaction& txn) -> bool {
        int64_t max_stream_id = 0;
        if (progress.is_object() && progress.contains("max_stream_id") &&
            progress["max_stream_id"].is_number_integer()) {
          max_stream_id = progress["max_stream_id"].get<int64_t>();
        } else {
          txn.execute("SELECT max(stream_id) FROM device_federation_outbox");
          const auto row = txn.fetchone();
          if (!row.has_value() || row->empty() || sql_is_null((*row)[0])) {
            return true;
          }
          max_stream_id = sql_as_int((*row)[0]);
        }

        const int64_t start =
            (progress.is_object() && progress.contains("stream_id") &&
             progress["stream_id"].is_number_integer())
                ? progress["stream_id"].get<int64_t>()
                : 0;
        const int64_t stop = start + batch_size;

        txn.execute(
            "SELECT destination FROM device_federation_outbox"
            " WHERE ? < stream_id AND stream_id <= ?",
            {start, stop});

        std::set<std::string> destinations;
        for (const auto& row : txn.fetchall()) {
          destinations.insert(sql_as_str(row[0]));
        }

        std::vector<std::string> to_remove;
        for (const auto& dest : destinations) {
          try {
            static_cast<void>(pcp::util::parse_and_validate_server_name(dest));
          } catch (const std::invalid_argument&) {
            to_remove.push_back(dest);
          }
        }

        if (!to_remove.empty()) {
          txn.simple_delete_many_txn(
              "device_federation_outbox",
              "destination",
              strings_to_sql_params(to_remove),
              {});
        }

        if (inbox_updates_ != nullptr) {
          inbox_updates_->background_update_progress_txn(
              txn,
              CLEANUP_DEVICE_FEDERATION_OUTBOX,
              pcp::Json{
                  {"stream_id", stop},
                  {"max_stream_id", max_stream_id},
              });
        }

        return stop >= max_stream_id;
      });

  if (finished && inbox_updates_ != nullptr) {
    inbox_updates_->end_background_update(CLEANUP_DEVICE_FEDERATION_OUTBOX);
  }
  return batch_size;
}

// ============================================================================
// DeviceInboxStore
// ============================================================================

DeviceInboxStore::DeviceInboxStore(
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
      DeviceInboxBackgroundUpdateStore(std::move(database),
                                       db_conn,
                                       clock,
                                       config,
                                       updates,
                                       std::move(notify_replication),
                                       std::move(cache_invalidation_stream)) {}

DeviceInboxStore::DeviceInboxStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    BackgroundUpdater* updates,
    util::NotifyReplicationCallback notify_replication,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : DeviceInboxStore(std::move(database),
                       nullptr,
                       clock,
                       config,
                       updates,
                       std::move(notify_replication),
                       std::move(cache_invalidation_stream)) {}

// ============================================================================
// SessionStore (synapse/storage/databases/main/session.py)
// ============================================================================

SessionStore::SessionStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      session_alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_session_store();
}

SessionStore::SessionStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SessionStore(std::move(database),
                   nullptr,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

SessionStore::~SessionStore() {
  if (session_alive_flag_) {
    session_alive_flag_->store(false, std::memory_order_release);
  }
  if (delete_expired_sessions_loop_) {
    delete_expired_sessions_loop_->stop();
  }
}

void SessionStore::init_session_store() {
  if (config().worker.run_background_tasks) {
    auto alive = session_alive_flag_;
    delete_expired_sessions_loop_ = clock_->looping_call(
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          this->delete_expired_sessions();
        },
        30.0 * 60.0);
  }
}

std::string SessionStore::create_session(const std::string& session_type,
                                         const pcp::Json& value,
                                         int64_t expiry_ms) {
  const std::string encoded_value = pcp::util::encode_json(value);
  for (int attempts = 0; attempts < 5; ++attempts) {
    const std::string session_id = pcp::util::random_string(24);
    try {
      db_pool_->simple_insert(
          "sessions",
          {
              {"session_id", session_id},
              {"session_type", session_type},
              {"value", encoded_value},
              {"expiry_time_ms", clock_->time_msec() + expiry_ms},
          },
          "create_session");
      return session_id;
    } catch (const IntegrityError&) {
      // Коллизия session_id — повторяем попытку.
    }
  }
  throw pcp::api::StoreError(500, "Couldn't generate a session ID.");
}

pcp::Json SessionStore::get_session(const std::string& session_type,
                                    const std::string& session_id) {
  const int64_t ts = clock_->time_msec();
  return db_pool_->run_interaction("get_session", [&](LoggingTransaction& txn) {
    txn.execute(
        "SELECT value FROM sessions"
        " WHERE session_type = ? AND session_id = ? AND expiry_time_ms > ?",
        {session_type, session_id, ts});
    const auto row = txn.fetchone();
    if (!row.has_value() || row->empty()) {
      throw pcp::api::StoreError(404, "No session");
    }
    return db_to_json((*row)[0]);
  });
}

void SessionStore::delete_expired_sessions() {
  pcp::metrics::run_as_background_process(
      "delete_expired_sessions", server_name_, [this]() {
        const int64_t ts = clock_->time_msec();
        db_pool_->run_interaction(
            "delete_expired_sessions", [ts](LoggingTransaction& txn) {
              txn.execute("DELETE FROM sessions WHERE expiry_time_ms <= ?", {ts});
            });
      });
}

// ============================================================================
// UIAuthWorkerStore (synapse/storage/databases/main/ui_auth.py)
// ============================================================================

UIAuthWorkerStore::UIAuthWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

UIAuthWorkerStore::UIAuthWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {}

UIAuthWorkerStore::UIAuthWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)) {}

UIAuthSessionData UIAuthWorkerStore::create_ui_auth_session(
    const pcp::Json& clientdict,
    const std::string& uri,
    const std::string& method,
    const std::string& description) {
  const std::string clientdict_json = pcp::util::encode_json(clientdict);

  for (int attempts = 0; attempts < 5; ++attempts) {
    const std::string session_id = pcp::util::random_string(24);
    try {
      db_pool_->simple_insert(
          "ui_auth_sessions",
          {
              {"session_id", session_id},
              {"clientdict", clientdict_json},
              {"uri", uri},
              {"method", method},
              {"description", description},
              {"serverdict", std::string("{}")},
              {"creation_time", clock_->time_msec()},
          },
          "create_ui_auth_session");
      return UIAuthSessionData{
          .session_id = session_id,
          .clientdict = clientdict,
          .uri = uri,
          .method = method,
          .description = description,
      };
    } catch (const IntegrityError&) {
      // Коллизия session_id — повторяем попытку.
    }
  }
  throw pcp::api::StoreError(500, "Couldn't generate a session ID.");
}

UIAuthSessionData UIAuthWorkerStore::get_ui_auth_session(
    const std::string& session_id) {
  const auto result = db_pool_->simple_select_one(
      "ui_auth_sessions",
      {{"session_id", session_id}},
      {"clientdict", "uri", "method", "description"},
      /*allow_none=*/false,
      "get_ui_auth_session");

  return UIAuthSessionData{
      .session_id = session_id,
      .clientdict = db_to_json((*result)[0]),
      .uri = sql_as_str((*result)[1]),
      .method = sql_as_str((*result)[2]),
      .description = sql_as_str((*result)[3]),
  };
}

void UIAuthWorkerStore::mark_ui_auth_stage_complete(
    const std::string& session_id,
    const std::string& stage_type,
    const pcp::Json& result) {
  try {
    db_pool_->simple_upsert(
        "ui_auth_sessions_credentials",
        {{"session_id", session_id}, {"stage_type", stage_type}},
        {{"result", pcp::util::encode_json(result)}},
        {},
        "",
        "mark_ui_auth_stage_complete");
  } catch (const IntegrityError&) {
    throw pcp::api::StoreError(400, "Unknown session ID: " + session_id);
  }
}

std::map<std::string, pcp::Json>
UIAuthWorkerStore::get_completed_ui_auth_stages(const std::string& session_id) {
  const auto rows = db_pool_->simple_select_list(
      "ui_auth_sessions_credentials",
      {{"session_id", session_id}},
      {"stage_type", "result"},
      "get_completed_ui_auth_stages");

  std::map<std::string, pcp::Json> results;
  for (const auto& row : rows) {
    results.emplace(sql_as_str(row[0]), db_to_json(row[1]));
  }
  return results;
}

void UIAuthWorkerStore::set_ui_auth_clientdict(const std::string& session_id,
                                               const pcp::Json& clientdict) {
  const std::string clientdict_json = pcp::util::encode_json(clientdict);
  db_pool_->simple_update_one(
      "ui_auth_sessions",
      {{"session_id", session_id}},
      {{"clientdict", clientdict_json}},
      "set_ui_auth_client_dict");
}

void UIAuthWorkerStore::set_ui_auth_session_data(const std::string& session_id,
                                                 const std::string& key,
                                                 const pcp::Json& value) {
  db_pool_->run_interaction(
      "set_ui_auth_session_data", [&](LoggingTransaction& txn) {
        set_ui_auth_session_data_txn(txn, session_id, key, value);
      });
}

void UIAuthWorkerStore::set_ui_auth_session_data_txn(
    LoggingTransaction& txn,
    const std::string& session_id,
    const std::string& key,
    const pcp::Json& value) {
  const auto result = txn.simple_select_one_onecol_txn(
      "ui_auth_sessions", {{"session_id", session_id}}, "serverdict");

  pcp::Json serverdict =
      result.has_value() ? db_to_json(*result) : pcp::Json::object();
  if (!serverdict.is_object()) {
    serverdict = pcp::Json::object();
  }
  serverdict[key] = value;

  txn.simple_update_one_txn(
      "ui_auth_sessions",
      {{"session_id", session_id}},
      {{"serverdict", pcp::util::encode_json(serverdict)}});
}

pcp::Json UIAuthWorkerStore::get_ui_auth_session_data(
    const std::string& session_id,
    const std::string& key,
    const pcp::Json& default_value) {
  const auto result = db_pool_->simple_select_one_onecol(
      "ui_auth_sessions",
      {{"session_id", session_id}},
      "serverdict",
      /*allow_none=*/false,
      "get_ui_auth_session_data");

  const pcp::Json serverdict =
      result.has_value() ? db_to_json(*result) : pcp::Json::object();
  if (serverdict.is_object()) {
    const auto it = serverdict.find(key);
    if (it != serverdict.end()) {
      return *it;
    }
  }
  return default_value;
}

void UIAuthWorkerStore::add_user_agent_ip_to_ui_auth_session(
    const std::string& session_id,
    const std::string& user_agent,
    const std::string& ip) {
  db_pool_->simple_upsert(
      "ui_auth_sessions_ips",
      {{"session_id", session_id}, {"user_agent", user_agent}, {"ip", ip}},
      {},
      {},
      "",
      "add_user_agent_ip_to_ui_auth_session");
}

std::vector<std::pair<std::string, std::string>>
UIAuthWorkerStore::get_user_agents_ips_to_ui_auth_session(
    const std::string& session_id) {
  const auto rows = db_pool_->simple_select_list(
      "ui_auth_sessions_ips",
      {{"session_id", session_id}},
      {"user_agent", "ip"},
      "get_user_agents_ips_to_ui_auth_session");

  std::vector<std::pair<std::string, std::string>> out;
  out.reserve(rows.size());
  for (const auto& row : rows) {
    out.emplace_back(sql_as_str(row[0]), sql_as_str(row[1]));
  }
  return out;
}

void UIAuthWorkerStore::delete_old_ui_auth_sessions(int64_t expiration_time) {
  db_pool_->run_interaction(
      "delete_old_ui_auth_sessions", [&](LoggingTransaction& txn) {
        delete_old_ui_auth_sessions_txn(txn, expiration_time);
      });
}

void UIAuthWorkerStore::delete_old_ui_auth_sessions_txn(
    LoggingTransaction& txn, int64_t expiration_time) {
  txn.execute(
      "SELECT session_id FROM ui_auth_sessions WHERE creation_time <= ?",
      {expiration_time});
  std::vector<std::string> session_ids;
  for (const auto& r : txn.fetchall()) {
    session_ids.push_back(sql_as_str(r[0]));
  }
  if (session_ids.empty()) {
    return;
  }

  const SqlParams session_id_params = strings_to_sql_params(session_ids);

  // Удаляем связанные записи user_agent / IP.
  txn.simple_delete_many_txn(
      "ui_auth_sessions_ips", "session_id", session_id_params, {});

  // Если на этапе регистрации использовался registration token, уменьшаем счётчик pending.
  const auto rows = txn.simple_select_many_txn(
      "ui_auth_sessions_credentials",
      "session_id",
      session_id_params,
      {{"stage_type", std::string(pcp::api::LoginType::REGISTRATION_TOKEN)}},
      {"result"});

  std::map<std::string, int64_t> token_counts;
  for (const auto& r : rows) {
    // При завершённой регистрации result == true; при незавершённой — строка токена.
    const pcp::Json token = db_to_json(r[0]);
    if (token.is_string()) {
      token_counts[token.get<std::string>()] += 1;
    }
  }

  if (!token_counts.empty()) {
    std::vector<std::string> token_keys;
    token_keys.reserve(token_counts.size());
    for (const auto& [tok, _] : token_counts) {
      token_keys.push_back(tok);
    }

    const auto token_rows = txn.simple_select_many_txn(
        "registration_tokens",
        "token",
        strings_to_sql_params(token_keys),
        {},
        {"token", "pending"});

    for (const auto& tr : token_rows) {
      const std::string token = sql_as_str(tr[0]);
      const int64_t pending = sql_as_int(tr[1]);
      const int64_t new_pending = pending - token_counts[token];
      txn.simple_update_one_txn(
          "registration_tokens",
          {{"token", token}},
          {{"pending", new_pending}});
    }
  }

  // Удаляем сохранённые учётные данные этапов и сами сессии UIAA.
  txn.simple_delete_many_txn(
      "ui_auth_sessions_credentials", "session_id", session_id_params, {});
  txn.simple_delete_many_txn(
      "ui_auth_sessions", "session_id", session_id_params, {});
}

// ============================================================================
// UIAuthStore
// ============================================================================

UIAuthStore::UIAuthStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database,
                   db_conn,
                   clock,
                   config,
                   cache_invalidation_stream),
      UIAuthWorkerStore(std::move(database),
                        db_conn,
                        clock,
                        config,
                        std::move(cache_invalidation_stream)) {}

UIAuthStore::UIAuthStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, config, cache_invalidation_stream),
      UIAuthWorkerStore(std::move(database),
                        clock,
                        config,
                        std::move(cache_invalidation_stream)) {}

UIAuthStore::UIAuthStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream)
    : SQLBaseStore(database, clock, server_name, cache_invalidation_stream),
      UIAuthWorkerStore(std::move(database),
                        clock,
                        std::move(server_name),
                        std::move(cache_invalidation_stream)) {}

}  // namespace pcp::storage::main
