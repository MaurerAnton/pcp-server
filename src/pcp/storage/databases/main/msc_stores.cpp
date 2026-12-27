#include "pcp/storage/databases/main/msc_stores.hpp"

#include "pcp/api/room_versions.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cassert>
#include <random>
#include <stdexcept>
#include <unordered_set>

namespace pcp::storage::main {

namespace {

// Проверяет наличие имени инстанса в списке писателей потока.
bool instance_in_writers(std::string_view instance_name,
                         const std::vector<std::string>& writers) {
  return std::find(writers.begin(), writers.end(), instance_name) !=
         writers.end();
}

// Загружает события напрямую из таблиц `event_json`, `events`, `rooms` и `rejections`
// (резервная реализация на случай автономного использования StickyEventsWorkerStore).
std::unordered_map<std::string, pcp::events::EventPtr>
load_events_from_db_fallback(DatabasePool& db_pool,
                             const std::vector<std::string>& event_ids,
                             bool allow_rejected) {
  if (event_ids.empty()) {
    return {};
  }

  return db_pool.run_interaction(
      "sticky_load_events_fallback",
      [&event_ids, allow_rejected](LoggingTransaction& txn)
          -> std::unordered_map<std::string, pcp::events::EventPtr> {
        auto [in_clause, in_args] = make_in_list_sql_clause(
            txn.database_engine(), "ej.event_id", event_ids);

        const std::string sql =
            "SELECT ej.event_id, ej.json, ej.internal_metadata, "
            "    e.stream_ordering, e.outlier, e.received_ts, "
            "    r.room_version, rej.reason "
            "FROM event_json AS ej "
            "INNER JOIN events AS e ON ej.event_id = e.event_id "
            "LEFT JOIN rooms AS r ON ej.room_id = r.room_id "
            "LEFT JOIN rejections AS rej ON ej.event_id = rej.event_id "
            "WHERE " +
            in_clause;

        txn.execute(sql, in_args);

        std::unordered_map<std::string, pcp::events::EventPtr> result;
        for (const auto& row : txn.fetchall()) {
          const std::string event_id = sql_as_str(row[0]);
          const std::optional<std::string> rejected_reason =
              sql_as_opt_str(row[7]);
          if (rejected_reason.has_value() && !allow_rejected) {
            continue;
          }

          const pcp::Json event_dict = db_to_json(row[1]);
          pcp::events::EventInternalMetadata metadata;
          if (!sql_is_null(row[2])) {
            metadata =
                pcp::events::EventInternalMetadata::from_dict(db_to_json(row[2]));
          }
          if (!sql_is_null(row[3])) {
            const int64_t so = sql_as_int(row[3]);
            if (so != 0) {
              metadata.set_stream_ordering(so);
            }
          }
          metadata.set_outlier(sql_as_bool(row[4]));
          if (!sql_is_null(row[5])) {
            metadata.set_received_ts(sql_as_int(row[5]));
          }
          if (rejected_reason.has_value()) {
            metadata.set_rejected_reason(rejected_reason);
          }

          const std::string room_version_id =
              sql_is_null(row[6]) ? "1" : sql_as_str(row[6]);
          const auto room_version = pcp::api::KNOWN_ROOM_VERSIONS.get_or(
              room_version_id, pcp::api::RoomVersions::V1);

          auto ev = pcp::events::EventBase::from_dict(
              event_dict, room_version, std::move(metadata), rejected_reason);
          result.emplace(event_id, std::move(ev));
        }
        return result;
      },
      /*db_autocommit=*/true);
}

// Извлекает три поля (user_id, room_id, event_id) из ReplicationRow потока thread_subscriptions.
std::optional<std::tuple<std::string, std::string, std::string>>
extract_thread_sub_replication_row(const ReplicationRow& row) {
  if (row.values.size() >= 3) {
    return std::tuple<std::string, std::string, std::string>{
        sql_as_str(row.values[0]),
        sql_as_str(row.values[1]),
        sql_as_str(row.values[2]),
    };
  }
  if (row.data.is_object() && row.data.contains("user_id") &&
      row.data.contains("room_id") && row.data.contains("event_id")) {
    return std::tuple<std::string, std::string, std::string>{
        row.data.at("user_id").get<std::string>(),
        row.data.at("room_id").get<std::string>(),
        row.data.at("event_id").get<std::string>(),
    };
  }
  return std::nullopt;
}

}  // namespace

// ============================================================================
// Часть 1: ThreadSubscriptionsWorkerStore (thread_subscriptions.py)
// ============================================================================

ThreadSubscriptionsWorkerStore::ThreadSubscriptionsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  init_store(/*db_conn=*/nullptr, std::move(notify_replication));
}

ThreadSubscriptionsWorkerStore::ThreadSubscriptionsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  init_store(db_conn, std::move(notify_replication));
}

ThreadSubscriptionsWorkerStore::ThreadSubscriptionsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)) {
  init_store(/*db_conn=*/nullptr, std::move(notify_replication));
}

void ThreadSubscriptionsWorkerStore::init_store(
    LoggingDatabaseConnection* db_conn,
    pcp::storage::util::NotifyReplicationCallback notify_replication) {
  std::vector<std::string> writers;
  if (config_ != nullptr) {
    instance_name_ = config_->worker.instance_name;
    writers = config_->worker.writers.thread_subscriptions;
  } else {
    instance_name_ = std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
    writers = {instance_name_};
  }
  can_write_to_thread_subscriptions_ =
      instance_in_writers(instance_name_, writers);

  pcp::storage::util::MultiWriterIdGeneratorOptions gen_opts{
      .stream_name = std::string(THREAD_SUBSCRIPTIONS_STREAM_NAME),
      .server_name = server_name_.empty() ? "localhost" : server_name_,
      .instance_name = instance_name_,
      .tables =
          {
              pcp::storage::util::StreamTableSpec{
                  .table = "thread_subscriptions",
                  .instance_column = "instance_name",
                  .id_column = "stream_id",
              },
          },
      .sequence_name = "thread_subscriptions_sequence",
      .writers = std::move(writers),
      .positive = true,
      .notify_replication = std::move(notify_replication),
  };

  if (db_conn != nullptr) {
    thread_subscriptions_id_gen_ =
        std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
            *db_conn, db_pool_.get(), std::move(gen_opts));
  } else {
    db_pool_->run_with_connection([&](LoggingDatabaseConnection& conn) {
      thread_subscriptions_id_gen_ =
          std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
              conn, db_pool_.get(), std::move(gen_opts));
    });
  }

  // Древовидный кэш `get_subscription_for_thread` (@cached(tree=True))
  // с поддержкой префиксной инвалидации по `(user_id,)`.
  pcp::util::caches::LruCacheOptions<std::vector<std::string>,
                                     std::optional<ThreadSubscription>>
      sub_opts;
  sub_opts.max_size = 10000;
  sub_opts.clock = clock_;
  sub_opts.server_name = server_name_;
  sub_opts.cache_name = "get_subscription_for_thread";
  subscription_for_thread_cache_ = std::make_unique<
      pcp::util::caches::TreeLruCache<std::optional<ThreadSubscription>,
                                      std::string>>(std::move(sub_opts));

  register_cache(
      "get_subscription_for_thread",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.empty()) {
                  subscription_for_thread_cache_->invalidate_all();
                  return;
                }
                std::vector<std::string> prefix;
                prefix.reserve(key.size());
                for (const auto& elem : key) {
                  prefix.push_back(sql_as_str(elem));
                }
                subscription_for_thread_cache_->invalidate(prefix);
              },
          .invalidate_all =
              [this]() { subscription_for_thread_cache_->invalidate_all(); },
      });

  // Кэш `get_subscribers_to_thread` (@cached(max_entries=100)).
  pcp::util::caches::LruCacheOptions<ThreadKey, std::set<std::string>>
      subs_opts;
  subs_opts.max_size = 100;
  subs_opts.clock = clock_;
  subs_opts.server_name = server_name_;
  subs_opts.cache_name = "get_subscribers_to_thread";
  subscribers_to_thread_cache_ = std::make_unique<
      pcp::util::caches::LruCache<ThreadKey, std::set<std::string>>>(
      std::move(subs_opts));

  register_cache(
      "get_subscribers_to_thread",
      CacheInvalidator{
          .invalidate_local =
              [this](const CacheKey& key) {
                if (key.size() == 2) {
                  subscribers_to_thread_cache_->invalidate(
                      ThreadKey{sql_as_str(key[0]), sql_as_str(key[1])});
                } else {
                  subscribers_to_thread_cache_->invalidate_all();
                }
              },
          .invalidate_all =
              [this]() { subscribers_to_thread_cache_->invalidate_all(); },
      });
}

void ThreadSubscriptionsWorkerStore::process_replication_rows(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token,
    const std::vector<ReplicationRow>& rows) {
  if (stream_name == THREAD_SUBSCRIPTIONS_STREAM_NAME) {
    for (const auto& row : rows) {
      auto parsed = extract_thread_sub_replication_row(row);
      if (!parsed.has_value()) {
        continue;
      }
      const auto& [user_id, room_id, event_id] = *parsed;
      subscription_for_thread_cache_->invalidate({user_id, room_id, event_id});
      subscribers_to_thread_cache_->invalidate(ThreadKey{room_id, event_id});
    }
  }
  SQLBaseStore::process_replication_rows(
      stream_name, instance_name, token, rows);
}

void ThreadSubscriptionsWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token) {
  if (stream_name == THREAD_SUBSCRIPTIONS_STREAM_NAME) {
    thread_subscriptions_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

bool ThreadSubscriptionsWorkerStore::
    should_skip_autosubscription_after_unsubscription(
        const pcp::types::EventOrderings& autosub,
        const pcp::types::EventOrderings& unsubscribed_at) {
  // В обычных комнатах topological > 0; для peek-комнат stream может быть < 0.
  assert(unsubscribed_at.topological > 0);
  if (unsubscribed_at.topological <= 0) {
    throw std::logic_error(
        "unsubscribed_at.topological must be strictly positive");
  }

  const bool unsubscribed_at_backfilled = unsubscribed_at.stream < 0;
  if (!unsubscribed_at_backfilled &&
      unsubscribed_at.stream >= autosub.stream && autosub.stream > 0) {
    // Не-backfill события: отписка произошла позже события по stream_ordering.
    return true;
  }

  if (autosub.stream < 0) {
    // Событие-причина было загружено через backfill — сравниваем по topological.
    if (unsubscribed_at.topological >= autosub.topological) {
      return true;
    }
  }

  return false;
}

ThreadSubscriptionResult
ThreadSubscriptionsWorkerStore::subscribe_user_to_thread(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& thread_root_event_id,
    const std::optional<pcp::types::EventOrderings>&
        automatic_event_orderings) {
  if (!can_write_to_thread_subscriptions_) {
    throw std::logic_error(
        "Instance '" + instance_name_ +
        "' is not configured as a writer for thread_subscriptions");
  }

  auto invalidate_subscription_caches = [&](LoggingTransaction& txn) {
    txn.call_after([this, user_id, room_id, thread_root_event_id]() {
      subscription_for_thread_cache_->invalidate(
          {user_id, room_id, thread_root_event_id});
    });
    txn.call_after([this, room_id, thread_root_event_id]() {
      subscribers_to_thread_cache_->invalidate(
          ThreadKey{room_id, thread_root_event_id});
    });
  };

  return db_pool_->run_interaction(
      "subscribe_user_to_thread",
      [&](LoggingTransaction& txn) -> ThreadSubscriptionResult {
        const bool requested_automatic = automatic_event_orderings.has_value();

        auto row = txn.simple_select_one_txn(
            "thread_subscriptions",
            SqlKeyValues{
                {"user_id", SqlValue(user_id)},
                {"event_id", SqlValue(thread_root_event_id)},
                {"room_id", SqlValue(room_id)},
            },
            {
                "subscribed",
                "automatic",
                "unsubscribed_at_stream_ordering",
                "unsubscribed_at_topological_ordering",
            },
            /*allow_none=*/true);

        if (!row.has_value()) {
          // Пользователь ещё не подписывался — вставляем новую запись.
          const int64_t stream_id =
              thread_subscriptions_id_gen_->get_next_txn(txn);
          txn.simple_insert_txn(
              "thread_subscriptions",
              SqlKeyValues{
                  {"user_id", SqlValue(user_id)},
                  {"event_id", SqlValue(thread_root_event_id)},
                  {"room_id", SqlValue(room_id)},
                  {"subscribed", SqlValue(true)},
                  {"stream_id", SqlValue(stream_id)},
                  {"instance_name", SqlValue(instance_name_)},
                  {"automatic", SqlValue(requested_automatic)},
                  {"unsubscribed_at_stream_ordering", SqlValue(SQL_NULL)},
                  {"unsubscribed_at_topological_ordering", SqlValue(SQL_NULL)},
              });
          invalidate_subscription_caches(txn);
          return stream_id;
        }

        const bool subscribed = sql_as_bool((*row)[0]);
        const bool already_automatic = sql_as_bool((*row)[1]);
        const std::optional<int64_t> unsubscribed_at_stream_ordering =
            sql_as_opt_int((*row)[2]);
        const std::optional<int64_t> unsubscribed_at_topological_ordering =
            sql_as_opt_int((*row)[3]);

        if (subscribed && (!already_automatic || requested_automatic)) {
          // Уже есть ручная подписка или запрошена повторная автоматическая — no-op.
          return std::monostate{};
        }

        if (!subscribed && requested_automatic) {
          // Ранее пользователь отписался — проверяем, не устарела ли причина автоподписки.
          if (unsubscribed_at_stream_ordering.has_value() &&
              unsubscribed_at_topological_ordering.has_value() &&
              should_skip_autosubscription_after_unsubscription(
                  *automatic_event_orderings,
                  pcp::types::EventOrderings(
                      *unsubscribed_at_stream_ordering,
                      *unsubscribed_at_topological_ordering))) {
            return AutomaticSubscriptionConflicted{};
          }
        }

        // Обновляем существующую строку новой подпиской.
        const int64_t stream_id =
            thread_subscriptions_id_gen_->get_next_txn(txn);
        txn.simple_update_txn(
            "thread_subscriptions",
            SqlKeyValues{
                {"user_id", SqlValue(user_id)},
                {"event_id", SqlValue(thread_root_event_id)},
                {"room_id", SqlValue(room_id)},
            },
            SqlKeyValues{
                {"subscribed", SqlValue(true)},
                {"stream_id", SqlValue(stream_id)},
                {"instance_name", SqlValue(instance_name_)},
                {"automatic", SqlValue(requested_automatic)},
                {"unsubscribed_at_stream_ordering", SqlValue(SQL_NULL)},
                {"unsubscribed_at_topological_ordering", SqlValue(SQL_NULL)},
            });
        invalidate_subscription_caches(txn);
        return stream_id;
      });
}

std::optional<int64_t>
ThreadSubscriptionsWorkerStore::unsubscribe_user_from_thread(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& thread_root_event_id) {
  if (!can_write_to_thread_subscriptions_) {
    throw std::logic_error(
        "Instance '" + instance_name_ +
        "' is not configured as a writer for thread_subscriptions");
  }

  return db_pool_->run_interaction(
      "unsubscribe_user_from_thread",
      [&](LoggingTransaction& txn) -> std::optional<int64_t> {
        auto already_subscribed = txn.simple_select_one_onecol_txn(
            "thread_subscriptions",
            SqlKeyValues{
                {"user_id", SqlValue(user_id)},
                {"event_id", SqlValue(thread_root_event_id)},
                {"room_id", SqlValue(room_id)},
            },
            "subscribed",
            /*allow_none=*/true);

        if (!already_subscribed.has_value() ||
            sql_is_null(*already_subscribed) ||
            !sql_as_bool(*already_subscribed)) {
          return std::nullopt;
        }

        const int64_t stream_id =
            thread_subscriptions_id_gen_->get_next_txn(txn);

        // Сохраняем максимальные stream_ordering и topological_ordering комнаты
        // на момент отписки, чтобы отклонять более ранние автоподписки.
        constexpr std::string_view max_ord_sql = R"SQL(
            SELECT MAX(stream_ordering) AS mso, MAX(topological_ordering) AS mto
            FROM events
            WHERE room_id = ?
        )SQL";
        txn.execute(max_ord_sql, SqlParams{SqlValue(room_id)});
        auto ord_row = txn.fetchone();
        if (!ord_row.has_value()) {
          throw std::runtime_error(
              "Expected aggregate row for room max orderings");
        }

        const SqlValue max_stream_ordering = (*ord_row)[0];
        const SqlValue max_topological_ordering = (*ord_row)[1];

        txn.simple_update_txn(
            "thread_subscriptions",
            SqlKeyValues{
                {"user_id", SqlValue(user_id)},
                {"event_id", SqlValue(thread_root_event_id)},
                {"room_id", SqlValue(room_id)},
                {"subscribed", SqlValue(true)},
            },
            SqlKeyValues{
                {"subscribed", SqlValue(false)},
                {"stream_id", SqlValue(stream_id)},
                {"instance_name", SqlValue(instance_name_)},
                {"unsubscribed_at_stream_ordering", max_stream_ordering},
                {"unsubscribed_at_topological_ordering",
                 max_topological_ordering},
            });

        txn.call_after([this, user_id, room_id, thread_root_event_id]() {
          subscription_for_thread_cache_->invalidate(
              {user_id, room_id, thread_root_event_id});
        });
        txn.call_after([this, room_id, thread_root_event_id]() {
          subscribers_to_thread_cache_->invalidate(
              ThreadKey{room_id, thread_root_event_id});
        });

        return stream_id;
      });
}

void ThreadSubscriptionsWorkerStore::purge_thread_subscription_settings_for_user(
    const std::string& user_id) {
  db_pool_->run_interaction(
      "purge_thread_subscription_settings_for_user",
      [this, &user_id](LoggingTransaction& txn) {
        txn.simple_delete_txn(
            "thread_subscriptions",
            SqlKeyValues{{"user_id", SqlValue(user_id)}});

        // Инвалидируем поддерево `(user_id,)` локально и в потоке репликации кэшей
        // (кэш `get_subscribers_to_thread` намеренно не очищается — только при деактивации).
        txn.call_after([this, user_id]() {
          subscription_for_thread_cache_->invalidate({user_id});
          stream_cache_invalidation("get_subscription_for_thread",
                                    CacheKey{SqlValue(user_id)});
        });
      });
}

std::optional<ThreadSubscription>
ThreadSubscriptionsWorkerStore::get_subscription_for_thread(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& thread_root_event_id) {
  const std::vector<std::string> cache_key{
      user_id, room_id, thread_root_event_id};
  if (auto cached = subscription_for_thread_cache_->get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  auto row = db_pool_->simple_select_one(
      "thread_subscriptions",
      SqlKeyValues{
          {"user_id", SqlValue(user_id)},
          {"room_id", SqlValue(room_id)},
          {"event_id", SqlValue(thread_root_event_id)},
          {"subscribed", SqlValue(true)},
      },
      {"automatic"},
      /*allow_none=*/true,
      "get_subscription_for_thread");

  std::optional<ThreadSubscription> result;
  if (row.has_value()) {
    result = ThreadSubscription{.automatic = sql_as_bool((*row)[0])};
  }
  subscription_for_thread_cache_->set(cache_key, result);
  return result;
}

std::set<std::string> ThreadSubscriptionsWorkerStore::get_subscribers_to_thread(
    const std::string& room_id,
    const std::string& thread_root_event_id) {
  const ThreadKey cache_key{room_id, thread_root_event_id};
  if (auto cached = subscribers_to_thread_cache_->get(cache_key);
      cached.has_value()) {
    return *cached;
  }

  auto rows = db_pool_->simple_select_onecol(
      "thread_subscriptions",
      SqlKeyValues{
          {"room_id", SqlValue(room_id)},
          {"event_id", SqlValue(thread_root_event_id)},
          {"subscribed", SqlValue(true)},
      },
      "user_id",
      "get_subscribers_to_thread");

  std::set<std::string> subscribers;
  for (const auto& val : rows) {
    subscribers.insert(sql_as_str(val));
  }
  subscribers_to_thread_cache_->set(cache_key, subscribers);
  return subscribers;
}

int64_t ThreadSubscriptionsWorkerStore::get_max_thread_subscriptions_stream_id()
    const {
  return thread_subscriptions_id_gen_->get_current_token();
}

std::vector<ThreadSubscriptionStreamUpdate>
ThreadSubscriptionsWorkerStore::get_updated_thread_subscriptions(
    int64_t from_id,
    int64_t to_id,
    int64_t limit) {
  return db_pool_->run_interaction(
      "get_updated_thread_subscriptions",
      [from_id, to_id, limit](LoggingTransaction& txn)
          -> std::vector<ThreadSubscriptionStreamUpdate> {
        constexpr std::string_view sql = R"SQL(
            SELECT stream_id, user_id, room_id, event_id
            FROM thread_subscriptions
            WHERE ? < stream_id AND stream_id <= ?
            ORDER BY stream_id ASC
            LIMIT ?
        )SQL";
        txn.execute(
            sql, SqlParams{SqlValue(from_id), SqlValue(to_id), SqlValue(limit)});

        std::vector<ThreadSubscriptionStreamUpdate> updates;
        for (const auto& row : txn.fetchall()) {
          updates.push_back(ThreadSubscriptionStreamUpdate{
              .stream_id = sql_as_int(row[0]),
              .user_id = sql_as_str(row[1]),
              .room_id = sql_as_str(row[2]),
              .thread_root_event_id = sql_as_str(row[3]),
          });
        }
        return updates;
      });
}

std::vector<UserThreadSubscriptionUpdate>
ThreadSubscriptionsWorkerStore::get_latest_updated_thread_subscriptions_for_user(
    const std::string& user_id,
    int64_t from_id,
    int64_t to_id,
    int64_t limit) {
  return db_pool_->run_interaction(
      "get_updated_thread_subscriptions_for_user",
      [&user_id, from_id, to_id, limit](LoggingTransaction& txn)
          -> std::vector<UserThreadSubscriptionUpdate> {
        constexpr std::string_view sql = R"SQL(
            WITH the_updates AS (
                SELECT stream_id, room_id, event_id, subscribed, automatic
                FROM thread_subscriptions
                WHERE user_id = ? AND ? < stream_id AND stream_id <= ?
                ORDER BY stream_id DESC
                LIMIT ?
            )
            SELECT stream_id, room_id, event_id, subscribed, automatic
            FROM the_updates
            ORDER BY stream_id ASC
        )SQL";
        txn.execute(sql,
                    SqlParams{
                        SqlValue(user_id),
                        SqlValue(from_id),
                        SqlValue(to_id),
                        SqlValue(limit),
                    });

        std::vector<UserThreadSubscriptionUpdate> updates;
        for (const auto& row : txn.fetchall()) {
          const bool subscribed = sql_as_bool(row[3]);
          updates.push_back(UserThreadSubscriptionUpdate{
              .stream_id = sql_as_int(row[0]),
              .room_id = sql_as_str(row[1]),
              .thread_root_event_id = sql_as_str(row[2]),
              .subscribed = subscribed,
              .automatic =
                  subscribed ? std::optional<bool>(sql_as_bool(row[4]))
                             : std::nullopt,
          });
        }
        return updates;
      });
}

// ============================================================================
// Часть 2: StickyEventsWorkerStore (sticky_events.py)
// ============================================================================

StickyEventsWorkerStore::StickyEventsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_store(/*db_conn=*/nullptr, std::move(notify_replication));
}

StickyEventsWorkerStore::StickyEventsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_store(db_conn, std::move(notify_replication));
}

StickyEventsWorkerStore::StickyEventsWorkerStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    pcp::storage::util::NotifyReplicationCallback notify_replication)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  init_store(/*db_conn=*/nullptr, std::move(notify_replication));
}

StickyEventsWorkerStore::~StickyEventsWorkerStore() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  std::shared_ptr<pcp::util::DelayedCall> initial_call;
  std::shared_ptr<pcp::util::LoopingCall> looping_call;
  {
    std::lock_guard<std::mutex> lock(timer_mutex_);
    initial_call = std::move(cleanup_initial_call_);
    looping_call = std::move(cleanup_looping_call_);
  }
  if (initial_call && clock_ != nullptr) {
    clock_->cancel_call_later(initial_call, /*ignore_errs=*/true);
  }
  if (looping_call) {
    looping_call->stop();
  }
}

void StickyEventsWorkerStore::init_store(
    LoggingDatabaseConnection* db_conn,
    pcp::storage::util::NotifyReplicationCallback notify_replication) {
  std::vector<std::string> writers;
  if (config_ != nullptr) {
    instance_name_ = config_->worker.instance_name;
    writers = config_->worker.writers.events;
  } else {
    instance_name_ = std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
    writers = {instance_name_};
  }
  can_write_to_sticky_events_ = instance_in_writers(instance_name_, writers);

  pcp::storage::util::MultiWriterIdGeneratorOptions gen_opts{
      .stream_name = std::string(STICKY_EVENTS_STREAM_NAME),
      .server_name = server_name_.empty() ? "localhost" : server_name_,
      .instance_name = instance_name_,
      .tables =
          {
              pcp::storage::util::StreamTableSpec{
                  .table = "sticky_events",
                  .instance_column = "instance_name",
                  .id_column = "stream_id",
              },
          },
      .sequence_name = "sticky_events_sequence",
      .writers = std::move(writers),
      .positive = true,
      .notify_replication = std::move(notify_replication),
  };

  if (db_conn != nullptr) {
    sticky_events_id_gen_ =
        std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
            *db_conn, db_pool_.get(), std::move(gen_opts));
  } else {
    db_pool_->run_with_connection([&](LoggingDatabaseConnection& conn) {
      sticky_events_id_gen_ =
          std::make_unique<pcp::storage::util::MultiWriterIdGenerator>(
              conn, db_pool_.get(), std::move(gen_opts));
    });
  }

  // Запускаем фоновую очистку истёкших sticky-событий со случайным начальным
  // сдвигом в пределах [0, 1h), чтобы воркеры-писатели не конфликтовали друг с другом.
  if (can_write_to_sticky_events_ && clock_ != nullptr) {
    std::random_device rd;
    std::mt19937_64 rng(rd());
    std::uniform_real_distribution<double> dist(0.0, 1.0);
    const double initial_delay_sec =
        DELETE_EXPIRED_STICKY_EVENTS_INTERVAL.as_secs() * dist(rng);

    auto alive = alive_flag_;
    std::lock_guard<std::mutex> lock(timer_mutex_);
    cleanup_initial_call_ = clock_->call_later(
        initial_delay_sec,
        [this, alive]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          auto loop = clock_->looping_call(
              [this, alive]() {
                if (!alive->load(std::memory_order_acquire)) {
                  return;
                }
                run_background_cleanup();
              },
              DELETE_EXPIRED_STICKY_EVENTS_INTERVAL.as_secs());
          std::lock_guard<std::mutex> inner_lock(timer_mutex_);
          if (!alive->load(std::memory_order_acquire)) {
            loop->stop();
            return;
          }
          cleanup_looping_call_ = std::move(loop);
        });
  }
}

std::string StickyEventsWorkerStore::soft_failed_sql_expr() const {
  if (database_engine_->is_postgres()) {
    return "COALESCE(((ej.internal_metadata::jsonb)->>'soft_failed')::boolean, "
           "FALSE)";
  }
  return "COALESCE(ej.internal_metadata->>'soft_failed', FALSE)";
}

void StickyEventsWorkerStore::process_replication_position(
    std::string_view stream_name,
    std::string_view instance_name,
    int64_t token) {
  if (stream_name == STICKY_EVENTS_STREAM_NAME) {
    sticky_events_id_gen_->advance(instance_name, token);
  }
  SQLBaseStore::process_replication_position(stream_name, instance_name, token);
}

pcp::types::MultiWriterStreamToken
StickyEventsWorkerStore::get_sticky_events_stream_token() const {
  return pcp::types::MultiWriterStreamToken::from_generator(
      *sticky_events_id_gen_);
}

std::pair<pcp::types::MultiWriterStreamToken,
          std::map<std::string, std::vector<std::string>>>
StickyEventsWorkerStore::get_sticky_events_in_rooms(
    const std::vector<std::string>& room_ids,
    const pcp::types::MultiWriterStreamToken& from_token,
    const pcp::types::MultiWriterStreamToken& to_token,
    int64_t now_ms,
    std::optional<int64_t> limit) {
  if (limit.has_value() && *limit == 0) {
    return {from_token, {}};
  }

  auto sticky_events_rows = db_pool_->run_interaction(
      "get_sticky_events_in_rooms",
      [this, &room_ids, &from_token, &to_token, now_ms, limit](
          LoggingTransaction& txn) {
        return get_sticky_events_in_rooms_txn(
            txn, room_ids, from_token, to_token, now_ms, limit);
      });

  pcp::types::MultiWriterStreamToken new_to_token;
  if (limit.has_value() &&
      static_cast<int64_t>(sticky_events_rows.size()) == *limit &&
      !sticky_events_rows.empty()) {
    // Достигнут лимит: продвигаем токен только до последнего прочитанного stream_id.
    const int64_t last_stream_id = std::get<0>(sticky_events_rows.back());
    new_to_token =
        pcp::storage::util::advance_multiwriter_sharded_token_after_partial_read(
            from_token, to_token, last_stream_id);
  } else {
    // Весь диапазон прочитан; используем copy_and_advance, чтобы не откатить from_token.
    new_to_token = from_token.copy_and_advance(to_token);
  }

  std::map<std::string, std::vector<std::string>> room_id_to_event_ids;
  for (const auto& [stream_id, room_id, event_id] : sticky_events_rows) {
    (void)stream_id;
    room_id_to_event_ids[room_id].push_back(event_id);
  }

  return {std::move(new_to_token), std::move(room_id_to_event_ids)};
}

std::vector<std::tuple<int64_t, std::string, std::string>>
StickyEventsWorkerStore::get_sticky_events_in_rooms_txn(
    LoggingTransaction& txn,
    const std::vector<std::string>& room_ids,
    const pcp::types::MultiWriterStreamToken& from_token,
    const pcp::types::MultiWriterStreamToken& to_token,
    int64_t now_ms,
    std::optional<int64_t> limit) {
  if (room_ids.empty() || to_token.is_before_or_eq(from_token)) {
    return {};
  }

  auto [room_id_in_list_clause, room_id_in_list_values] =
      make_in_list_sql_clause(txn.database_engine(), "se.room_id", room_ids);
  auto [stream_clause, stream_values] =
      pcp::storage::util::make_multiwriter_sharded_token_bounds_sql(
          *database_engine_,
          "se.stream_id",
          "se.instance_name",
          from_token,
          to_token);

  std::string limit_clause;
  if (limit.has_value()) {
    limit_clause = "LIMIT ?";
  }

  const std::string expr_soft_failed = soft_failed_sql_expr();
  const std::string sql =
      "SELECT se.stream_id, se.room_id, event_id "
      "FROM sticky_events se "
      "INNER JOIN event_json ej USING (event_id) "
      "WHERE NOT " +
      expr_soft_failed +
      "    AND ? < expires_at "
      "    AND " +
      stream_clause +
      "    AND " +
      room_id_in_list_clause +
      " ORDER BY se.stream_id ASC " + limit_clause;

  SqlParams params;
  params.reserve(1 + stream_values.size() + room_id_in_list_values.size() +
                 (limit.has_value() ? 1 : 0));
  params.emplace_back(now_ms);
  for (const auto& v : stream_values) {
    params.push_back(v);
  }
  for (const auto& v : room_id_in_list_values) {
    params.push_back(v);
  }
  if (limit.has_value()) {
    params.emplace_back(*limit);
  }

  txn.execute(sql, params);
  std::vector<std::tuple<int64_t, std::string, std::string>> result;
  for (const auto& row : txn.fetchall()) {
    result.emplace_back(
        sql_as_int(row[0]), sql_as_str(row[1]), sql_as_str(row[2]));
  }
  return result;
}

std::set<std::string>
StickyEventsWorkerStore::get_rooms_with_sticky_events_between(
    const std::vector<std::string>& room_ids,
    const pcp::types::MultiWriterStreamToken& from_token,
    const pcp::types::MultiWriterStreamToken& to_token) {
  if (room_ids.empty() || to_token.is_before_or_eq(from_token)) {
    return {};
  }

  return db_pool_->run_interaction(
      "get_rooms_with_sticky_events_between",
      [this, &room_ids, &from_token, &to_token](
          LoggingTransaction& txn) -> std::set<std::string> {
        auto [room_id_in_list_clause, room_id_in_list_values] =
            make_in_list_sql_clause(txn.database_engine(), "room_id", room_ids);
        auto [stream_clause, stream_values] =
            pcp::storage::util::make_multiwriter_sharded_token_bounds_sql(
                *database_engine_,
                "stream_id",
                "instance_name",
                from_token,
                to_token);

        const std::string sql =
            "SELECT DISTINCT room_id "
            "FROM sticky_events "
            "WHERE " +
            stream_clause + " AND " + room_id_in_list_clause;

        SqlParams params;
        params.reserve(stream_values.size() + room_id_in_list_values.size());
        for (const auto& v : stream_values) {
          params.push_back(v);
        }
        for (const auto& v : room_id_in_list_values) {
          params.push_back(v);
        }

        txn.execute(sql, params);
        std::set<std::string> result;
        for (const auto& row : txn.fetchall()) {
          result.insert(sql_as_str(row[0]));
        }
        return result;
      });
}

std::vector<StickyEventUpdate>
StickyEventsWorkerStore::get_updated_sticky_events(int64_t from_id,
                                                   int64_t to_id,
                                                   int64_t limit) {
  return db_pool_->run_interaction(
      "get_updated_sticky_events",
      [this, from_id, to_id, limit](LoggingTransaction& txn) {
        return get_updated_sticky_events_txn(txn, from_id, to_id, limit);
      });
}

std::vector<StickyEventUpdate>
StickyEventsWorkerStore::get_updated_sticky_events_txn(LoggingTransaction& txn,
                                                       int64_t from_id,
                                                       int64_t to_id,
                                                       int64_t limit) {
  const std::string expr_soft_failed = soft_failed_sql_expr();
  const std::string sql =
      "SELECT se.stream_id, se.room_id, se.event_id, " + expr_soft_failed +
      " AS \"soft_failed\" "
      "FROM sticky_events se "
      "INNER JOIN event_json ej USING (event_id) "
      "WHERE ? < stream_id AND stream_id <= ? "
      "LIMIT ?";

  txn.execute(sql, SqlParams{SqlValue(from_id), SqlValue(to_id), SqlValue(limit)});

  std::vector<StickyEventUpdate> updates;
  for (const auto& row : txn.fetchall()) {
    updates.push_back(StickyEventUpdate{
        .stream_id = sql_as_int(row[0]),
        .room_id = sql_as_str(row[1]),
        .event_id = sql_as_str(row[2]),
        .soft_failed = sql_as_bool(row[3]),
    });
  }
  return updates;
}

void StickyEventsWorkerStore::insert_sticky_events_txn(
    LoggingTransaction& txn,
    const std::vector<pcp::events::EventPtr>& events) {
  const int64_t now_ms = clock_->time_msec();
  std::vector<std::pair<pcp::events::EventPtr, int64_t>> sticky_events;
  sticky_events.reserve(events.size());

  for (const auto& ev : events) {
    if (!ev) {
      continue;
    }
    // Нельзя сохранять outlier sticky-события: состояние комнаты для них неизвестно.
    if (ev->internal_metadata().is_outlier()) {
      continue;
    }

    const std::optional<int64_t> expires_at = ev->locally_sticky_until_ts();
    if (!expires_at.has_value() || *expires_at <= now_ms) {
      continue;
    }

    sticky_events.emplace_back(ev, *expires_at);
  }

  if (sticky_events.empty()) {
    return;
  }

  pcp::logging::get_logger("synapse.storage.databases.main.sticky_events")
      ->info("inserting " + std::to_string(sticky_events.size()) +
             " sticky events in room " + sticky_events.front().first->room_id());

  const std::vector<int64_t> stream_ids =
      sticky_events_id_gen_->get_next_mult_txn(txn, sticky_events.size());

  std::vector<SqlParams> values;
  values.reserve(sticky_events.size());
  for (std::size_t i = 0; i < sticky_events.size(); ++i) {
    const auto& [ev, expires_at] = sticky_events[i];
    const auto stream_ordering = ev->internal_metadata().stream_ordering();
    values.push_back(SqlParams{
        SqlValue(instance_name_),
        SqlValue(stream_ids[i]),
        SqlValue(ev->room_id()),
        SqlValue(ev->event_id()),
        stream_ordering.has_value() ? SqlValue(*stream_ordering)
                                    : SqlValue(SQL_NULL),
        SqlValue(ev->sender()),
        SqlValue(expires_at),
    });
  }

  txn.simple_insert_many_txn(
      "sticky_events",
      {
          "instance_name",
          "stream_id",
          "room_id",
          "event_id",
          "event_stream_ordering",
          "sender",
          "expires_at",
      },
      values);
}

void StickyEventsWorkerStore::delete_sticky_events_txn(
    LoggingTransaction& txn,
    const std::vector<std::string>& event_ids) {
  if (event_ids.empty()) {
    return;
  }

  auto [event_id_clause, event_id_args] =
      make_in_list_sql_clause(*database_engine_, "event_id", event_ids);

  // В таблице `sticky_events` нет индекса по `event_id`, поэтому используем
  // индексированный `event_stream_ordering` через подзапрос к таблице `events`.
  const std::string sql =
      "DELETE FROM sticky_events "
      "WHERE event_stream_ordering IN ("
      "    SELECT stream_ordering FROM events "
      "    WHERE " +
      event_id_clause + ")";
  txn.execute(sql, event_id_args);
}

std::unordered_map<std::string, pcp::events::EventPtr>
StickyEventsWorkerStore::get_events_for_sticky(
    const std::vector<std::string>& event_ids,
    bool allow_rejected) {
  if (get_events_cb_) {
    return get_events_cb_(event_ids, allow_rejected);
  }
  return load_events_from_db_fallback(*db_pool_, event_ids, allow_rejected);
}

std::vector<pcp::events::EventPtr>
StickyEventsWorkerStore::get_events_as_list_for_sticky(
    const std::vector<std::string>& event_ids) {
  auto events_map = get_events_for_sticky(event_ids, /*allow_rejected=*/false);
  std::vector<pcp::events::EventPtr> out;
  out.reserve(events_map.size());
  for (const auto& eid : event_ids) {
    if (auto it = events_map.find(eid); it != events_map.end() && it->second) {
      out.push_back(it->second);
    }
  }
  return out;
}

pcp::types::StateMap<std::string>
StickyEventsWorkerStore::get_partial_filtered_current_state_ids_for_sticky(
    const std::string& room_id,
    const pcp::types::StateFilter& state_filter) {
  if (get_current_state_ids_cb_) {
    return get_current_state_ids_cb_(room_id, state_filter);
  }

  return db_pool_->run_interaction(
      "sticky_get_partial_filtered_current_state_ids_fallback",
      [&room_id, &state_filter](
          LoggingTransaction& txn) -> pcp::types::StateMap<std::string> {
        auto [filter_clause, filter_args] =
            state_filter.make_sql_filter_clause();
        std::string sql =
            "SELECT type, state_key, event_id "
            "FROM current_state_events "
            "WHERE room_id = ?";
        SqlParams params;
        params.reserve(1 + filter_args.size());
        params.emplace_back(room_id);
        if (!filter_clause.empty()) {
          sql += " AND (" + filter_clause + ")";
          for (const auto& arg : filter_args) {
            params.emplace_back(arg);
          }
        }

        txn.execute(sql, params);
        pcp::types::StateMap<std::string> state_ids;
        for (const auto& row : txn.fetchall()) {
          state_ids.emplace(
              pcp::types::StateKey{sql_as_str(row[0]), sql_as_str(row[1])},
              sql_as_str(row[2]));
        }
        return state_ids;
      },
      /*db_autocommit=*/true);
}

void StickyEventsWorkerStore::invalidate_get_event_cache_after_txn(
    LoggingTransaction& txn,
    const std::string& event_id) {
  if (invalidate_event_cache_cb_) {
    invalidate_event_cache_cb_(txn, event_id);
    return;
  }
  txn.call_after([this, event_id]() {
    attempt_to_invalidate_cache("_get_event_cache",
                                CacheKey{SqlValue(event_id)});
    stream_cache_invalidation("_get_event_cache", CacheKey{SqlValue(event_id)});
  });
}

std::set<std::string>
StickyEventsWorkerStore::compute_sticky_events_to_un_soft_fail(
    const std::string& room_id,
    const std::vector<pcp::events::EventPersistencePair>& events_and_contexts,
    const StickyDeltaState& state_delta_for_room) {
  if (!can_write_to_sticky_events_) {
    throw std::logic_error(
        "Instance '" + instance_name_ +
        "' is not configured as a writer for sticky_events");
  }

  std::vector<std::string> event_ids_to_check =
      get_soft_failed_sticky_events_to_recheck(room_id, state_delta_for_room);

  // Исключаем события, которые только готовятся к сохранению (включая de-outliering).
  std::unordered_set<std::string> persisting_event_ids;
  std::unordered_map<std::string, pcp::events::EventPtr> persisting_events_by_id;
  persisting_event_ids.reserve(events_and_contexts.size());
  persisting_events_by_id.reserve(events_and_contexts.size());
  for (const auto& [ev, ctx] : events_and_contexts) {
    (void)ctx;
    if (ev) {
      persisting_event_ids.insert(ev->event_id());
      persisting_events_by_id.emplace(ev->event_id(), ev);
    }
  }

  std::vector<std::string> filtered_event_ids;
  filtered_event_ids.reserve(event_ids_to_check.size());
  for (const auto& event_id : event_ids_to_check) {
    if (!persisting_event_ids.contains(event_id)) {
      filtered_event_ids.push_back(event_id);
    }
  }
  if (filtered_event_ids.empty()) {
    return {};
  }

  const auto events_to_check =
      get_events_for_sticky(filtered_event_ids, /*allow_rejected=*/false);
  if (events_to_check.empty()) {
    return {};
  }

  // Вычисляем все ключи состояния (type, state_key), нужные для авторизации.
  std::set<pcp::types::StateKey> needed_state_tuples_for_auth;
  for (const auto& [eid, soft_failed_event] : events_to_check) {
    (void)eid;
    if (!soft_failed_event) {
      continue;
    }
    auto auth_types = pcp::auth_types_for_event(
        soft_failed_event->room_version(), *soft_failed_event);
    needed_state_tuples_for_auth.insert(auth_types.begin(), auth_types.end());
  }

  std::vector<pcp::types::StateFilter::TypeStateKeyPair> filter_pairs;
  filter_pairs.reserve(needed_state_tuples_for_auth.size());
  for (const auto& [etype, skey] : needed_state_tuples_for_auth) {
    filter_pairs.emplace_back(etype, std::optional<std::string>(skey));
  }

  pcp::types::StateMap<std::string> current_auth_state_ids_map =
      get_partial_filtered_current_state_ids_for_sticky(
          room_id, pcp::types::StateFilter::from_types(filter_pairs));

  // Применяем ещё не зафиксированную в БД дельту состояния `state_delta_for_room`.
  for (const auto& deleted_key : state_delta_for_room.to_delete) {
    current_auth_state_ids_map.erase(deleted_key);
  }
  for (const auto& [inserted_key, inserted_event_id] :
       state_delta_for_room.to_insert) {
    if (needed_state_tuples_for_auth.contains(inserted_key)) {
      current_auth_state_ids_map[inserted_key] = inserted_event_id;
    }
  }

  // Загружаем auth-события из persisting_events_by_id или БД.
  std::vector<pcp::events::EventPtr> current_auth_events;
  std::vector<std::string> current_auth_state_event_ids_to_fetch;
  current_auth_events.reserve(current_auth_state_ids_map.size());
  for (const auto& [state_key, event_id] : current_auth_state_ids_map) {
    (void)state_key;
    if (auto it = persisting_events_by_id.find(event_id);
        it != persisting_events_by_id.end()) {
      current_auth_events.push_back(it->second);
    } else {
      current_auth_state_event_ids_to_fetch.push_back(event_id);
    }
  }
  if (!current_auth_state_event_ids_to_fetch.empty()) {
    auto fetched =
        get_events_as_list_for_sticky(current_auth_state_event_ids_to_fetch);
    current_auth_events.insert(current_auth_events.end(),
                               std::make_move_iterator(fetched.begin()),
                               std::make_move_iterator(fetched.end()));
  }

  std::set<std::string> passing_event_ids;
  for (const auto& [eid, soft_failed_event] : events_to_check) {
    (void)eid;
    if (!soft_failed_event) {
      continue;
    }
    try {
      // Правила, не зависящие от состояния, уже были проверены ранее.
      pcp::check_state_dependent_auth_rules(
          *soft_failed_event, current_auth_events);
      passing_event_ids.insert(soft_failed_event->event_id());
    } catch (const pcp::api::AuthError&) {
      // Правила авторизации всё ещё не выполнены — событие остаётся soft-failed.
    }
  }

  if (!passing_event_ids.empty()) {
    pcp::logging::get_logger("synapse.storage.databases.main.sticky_events")
        ->info(std::to_string(passing_event_ids.size()) +
               " soft-failed events now pass current state checks in room " +
               room_id + " : " + pcp::util::shortstr(passing_event_ids));
  }

  return passing_event_ids;
}

std::vector<std::string>
StickyEventsWorkerStore::get_soft_failed_sticky_events_to_recheck(
    const std::string& room_id,
    const StickyDeltaState& state_delta_for_room) {
  if (state_delta_for_room.no_longer_in_room) {
    return {};
  }

  auto is_critical_auth_type = [](std::string_view typ) noexcept {
    return typ == pcp::api::EventTypes::JoinRules ||
           typ == pcp::api::EventTypes::PowerLevels ||
           typ == pcp::api::EventTypes::Member;
  };

  std::set<std::string> critical_auth_types_changed;
  for (const auto& [key, eid] : state_delta_for_room.to_insert) {
    (void)eid;
    if (is_critical_auth_type(key.first)) {
      critical_auth_types_changed.insert(key.first);
    }
  }
  for (const auto& key : state_delta_for_room.to_delete) {
    if (is_critical_auth_type(key.first)) {
      critical_auth_types_changed.insert(key.first);
    }
  }

  if (critical_auth_types_changed.empty()) {
    return {};
  }

  if (critical_auth_types_changed.size() == 1 &&
      *critical_auth_types_changed.begin() == pcp::api::EventTypes::Member) {
    // Изменились только события членства: перепроверяем лишь события затронутых пользователей.
    std::set<std::string> changed_members;
    for (const auto& [key, eid] : state_delta_for_room.to_insert) {
      (void)eid;
      if (key.first == pcp::api::EventTypes::Member) {
        changed_members.insert(key.second);
      }
    }
    for (const auto& key : state_delta_for_room.to_delete) {
      if (key.first == pcp::api::EventTypes::Member) {
        changed_members.insert(key.second);
      }
    }

    return db_pool_->run_interaction(
        "_get_soft_failed_sticky_events_to_recheck_members",
        [this, &room_id, &changed_members](LoggingTransaction& txn) {
          return get_soft_failed_sticky_events_txn(
              txn, room_id, changed_members);
        });
  }

  // Изменились power_levels или join_rules: перепроверяем все soft-failed события комнаты.
  return db_pool_->run_interaction(
      "_get_soft_failed_sticky_events_to_recheck",
      [this, &room_id](LoggingTransaction& txn) {
        return get_soft_failed_sticky_events_txn(txn, room_id, std::nullopt);
      });
}

std::vector<std::string>
StickyEventsWorkerStore::get_soft_failed_sticky_events_txn(
    LoggingTransaction& txn,
    const std::string& room_id,
    const std::optional<std::set<std::string>>& senders) {
  std::string sender_clause;
  SqlParams sender_args;
  if (senders.has_value()) {
    if (senders->empty()) {
      return {};
    }
    std::vector<std::string> sender_vec(senders->begin(), senders->end());
    auto [sender_sql, args] =
        make_in_list_sql_clause(txn.database_engine(), "se.sender", sender_vec);
    sender_clause = "AND " + sender_sql;
    sender_args = std::move(args);
  }

  const std::string expr_soft_failed = soft_failed_sql_expr();
  const std::string sql =
      "SELECT se.event_id "
      "FROM sticky_events se "
      "INNER JOIN event_json ej USING (event_id) "
      "WHERE se.room_id = ? "
      "    AND ? < se.expires_at "
      "    AND " +
      expr_soft_failed + " " + sender_clause;

  SqlParams params;
  params.reserve(2 + sender_args.size());
  params.emplace_back(room_id);
  params.emplace_back(clock_->time_msec());
  for (const auto& arg : sender_args) {
    params.push_back(arg);
  }

  txn.execute(sql, params);
  std::vector<std::string> event_ids;
  for (const auto& row : txn.fetchall()) {
    event_ids.push_back(sql_as_str(row[0]));
  }
  return event_ids;
}

void StickyEventsWorkerStore::un_soft_fail_sticky_events_txn(
    LoggingTransaction& txn,
    const std::set<std::string>& sticky_event_ids) {
  if (sticky_event_ids.empty()) {
    return;
  }

  std::vector<std::string> id_list(
      sticky_event_ids.begin(), sticky_event_ids.end());
  auto [event_id_in_list_clause, event_id_in_list_args] =
      make_in_list_sql_clause(txn.database_engine(), "event_id", id_list);

  if (txn.database_engine().is_postgres()) {
    const std::string sql =
        "UPDATE event_json "
        "SET internal_metadata = ("
        "    jsonb_set(internal_metadata::jsonb, '{soft_failed}', 'false'::jsonb)"
        ")::text "
        "WHERE " +
        event_id_in_list_clause;
    txn.execute(sql, event_id_in_list_args);
  } else {
    const std::string sql =
        "UPDATE event_json "
        "SET internal_metadata = json_set(internal_metadata, '$.soft_failed', json('false')) "
        "WHERE " +
        event_id_in_list_clause;
    txn.execute(sql, event_id_in_list_args);
  }

  for (const auto& event_id : id_list) {
    invalidate_get_event_cache_after_txn(txn, event_id);
  }

  // Переносим события в конец потока `sticky_events`, чтобы клиенты их получили.
  const std::vector<int64_t> new_stream_ids =
      sticky_events_id_gen_->get_next_mult_txn(txn, id_list.size());

  std::vector<SqlParams> key_values;
  std::vector<SqlParams> value_values;
  key_values.reserve(id_list.size());
  value_values.reserve(id_list.size());
  for (std::size_t i = 0; i < id_list.size(); ++i) {
    key_values.push_back(SqlParams{SqlValue(id_list[i])});
    value_values.push_back(
        SqlParams{SqlValue(new_stream_ids[i]), SqlValue(instance_name_)});
  }

  txn.simple_update_many_txn("sticky_events",
                             {"event_id"},
                             key_values,
                             {"stream_id", "instance_name"},
                             value_values);
}

void StickyEventsWorkerStore::delete_expired_sticky_events() {
  const int64_t now_ms = clock_->time_msec();
  db_pool_->run_interaction(
      "_delete_expired_sticky_events",
      [this, now_ms](LoggingTransaction& txn) {
        delete_expired_sticky_events_txn(txn, now_ms);
      });
}

void StickyEventsWorkerStore::delete_expired_sticky_events_txn(
    LoggingTransaction& txn,
    int64_t now_ms) {
  constexpr std::string_view sql =
      "DELETE FROM sticky_events WHERE expires_at < ?";
  txn.execute(sql, SqlParams{SqlValue(now_ms)});
}

void StickyEventsWorkerStore::run_background_cleanup() {
  pcp::metrics::run_as_background_process(
      "delete_expired_sticky_events",
      server_name_,
      [this]() { delete_expired_sticky_events(); });
}

std::optional<BackloggedStickyEventsBatch>
StickyEventsWorkerStore::get_backlogged_sticky_events_for_destination(
    const std::string& destination,
    int64_t limit) {
  const int64_t now_millis = clock_->time_msec();
  const std::string local_like_pattern =
      user_is_local_like_pattern(server_name_);

  struct TryResult {
    pcp::types::RoomID room_id;
    std::optional<StickyEventStreamPosition> max_stream_position;
    std::vector<std::string> event_ids;
  };

  auto try_get_txn = [&](LoggingTransaction& txn) -> std::optional<TryResult> {
    constexpr std::string_view select_backlog_sql = R"SQL(
        SELECT room_id, sticky_events_stream_position
        FROM destination_rooms_sticky_events_backlog
        WHERE destination = ?
        LIMIT 1
    )SQL";
    txn.execute(select_backlog_sql, SqlParams{SqlValue(destination)});
    auto row = txn.fetchone();
    if (!row.has_value()) {
      return std::nullopt;
    }

    const std::string room_id_str = sql_as_str((*row)[0]);
    const int64_t next_to_send_pos = sql_as_int((*row)[1]);

    constexpr std::string_view select_events_sql = R"SQL(
        SELECT event_id, stream_id
        FROM sticky_events
        WHERE room_id = ?
            AND ? <= stream_id
            AND ? < expires_at
            AND sender LIKE ?
        ORDER BY stream_id ASC
        LIMIT ?
    )SQL";
    txn.execute(select_events_sql,
                SqlParams{
                    SqlValue(room_id_str),
                    SqlValue(next_to_send_pos),
                    SqlValue(now_millis),
                    SqlValue(local_like_pattern),
                    SqlValue(limit),
                });

    int64_t max_stream_pos = -1;
    std::vector<std::string> event_ids;
    for (const auto& ev_row : txn.fetchall()) {
      event_ids.push_back(sql_as_str(ev_row[0]));
      max_stream_pos = std::max(max_stream_pos, sql_as_int(ev_row[1]));
    }

    std::optional<StickyEventStreamPosition> max_pos_opt;
    if (max_stream_pos != -1) {
      max_pos_opt = max_stream_pos;
    }
    return TryResult{
        .room_id = pcp::types::RoomID::from_string(room_id_str),
        .max_stream_position = max_pos_opt,
        .event_ids = std::move(event_ids),
    };
  };

  auto clean_backlog_txn = [&](LoggingTransaction& txn) {
    // Анти-джойн: удаляем записи backlog, для которых в комнате больше нет
    // неистёкших локальных sticky-событий на позиции >= backlog.sticky_events_stream_position.
    constexpr std::string_view clean_sql = R"SQL(
        WITH to_clean_up AS (
            SELECT backlog.room_id
            FROM destination_rooms_sticky_events_backlog AS backlog
            LEFT JOIN sticky_events AS se
                ON se.room_id = backlog.room_id
                AND se.sender LIKE ?
                AND ? < se.expires_at
                AND backlog.sticky_events_stream_position <= se.stream_id
            WHERE se.event_id IS NULL
                AND backlog.destination = ?
        )
        DELETE FROM destination_rooms_sticky_events_backlog
        WHERE destination = ? AND room_id IN (SELECT room_id FROM to_clean_up)
    )SQL";
    txn.execute(clean_sql,
                SqlParams{
                    SqlValue(local_like_pattern),
                    SqlValue(now_millis),
                    SqlValue(destination),
                    SqlValue(destination),
                });
  };

  return db_pool_->run_interaction(
      "get_backlogged_sticky_events_for_destination",
      [&](LoggingTransaction& txn)
          -> std::optional<BackloggedStickyEventsBatch> {
        auto first_try = try_get_txn(txn);
        if (!first_try.has_value()) {
          return std::nullopt;
        }

        if (!first_try->event_ids.empty()) {
          assert(first_try->max_stream_position.has_value());
          return BackloggedStickyEventsBatch{
              .room_id = std::move(first_try->room_id),
              .max_stream_position = *first_try->max_stream_position,
              .event_ids = std::move(first_try->event_ids),
          };
        }

        // Комната числится в backlog, но активных событий для отправки нет (например, истекли).
        clean_backlog_txn(txn);

        auto second_try = try_get_txn(txn);
        if (!second_try.has_value() || second_try->event_ids.empty() ||
            !second_try->max_stream_position.has_value()) {
          return std::nullopt;
        }

        return BackloggedStickyEventsBatch{
            .room_id = std::move(second_try->room_id),
            .max_stream_position = *second_try->max_stream_position,
            .event_ids = std::move(second_try->event_ids),
        };
      });
}

void StickyEventsWorkerStore::
    mark_backlogged_sticky_events_for_newly_joined_servers_txn(
        LoggingTransaction& txn,
        const std::string& room_id,
        const std::set<std::string>& destinations) {
  if (destinations.empty()) {
    return;
  }

  const int64_t now_millis = clock_->time_msec();
  const std::string local_like_pattern =
      user_is_local_like_pattern(server_name_);

  constexpr std::string_view select_min_sql = R"SQL(
      SELECT MIN(stream_id)
      FROM sticky_events
      WHERE room_id = ?
          AND ? < expires_at
          AND sender LIKE ?
  )SQL";
  txn.execute(select_min_sql,
              SqlParams{
                  SqlValue(room_id),
                  SqlValue(now_millis),
                  SqlValue(local_like_pattern),
              });
  auto row = txn.fetchone();
  if (!row.has_value() || sql_is_null((*row)[0])) {
    return;
  }

  const int64_t min_sticky_events_stream_id = sql_as_int((*row)[0]);

  constexpr std::string_view upsert_sql = R"SQL(
      INSERT INTO destination_rooms_sticky_events_backlog AS backlog
          (destination, room_id, sticky_events_stream_position)
      VALUES (?, ?, ?)
      ON CONFLICT (destination, room_id)
      DO UPDATE SET sticky_events_stream_position = EXCLUDED.sticky_events_stream_position
      WHERE EXCLUDED.sticky_events_stream_position < backlog.sticky_events_stream_position
  )SQL";

  std::vector<SqlParams> param_sets;
  param_sets.reserve(destinations.size());
  for (const auto& dest : destinations) {
    param_sets.push_back(SqlParams{
        SqlValue(dest),
        SqlValue(room_id),
        SqlValue(min_sticky_events_stream_id),
    });
  }
  txn.execute_batch(upsert_sql, param_sets);
}

void StickyEventsWorkerStore::
    mark_backlogged_sticky_events_after_catchup_transaction(
        const std::string& destination,
        int64_t old_last_successfully_sent_stream_ordering,
        int64_t new_last_successfully_sent_stream_ordering,
        const std::vector<int64_t>& event_stream_orderings_sent_in_transaction) {
  const std::string local_like_pattern =
      user_is_local_like_pattern(server_name_);

  db_pool_->run_interaction(
      "mark_backlogged_sticky_events_after_catchup_transaction",
      [&](LoggingTransaction& txn) {
        auto [not_in_clause, not_in_args] = make_in_list_sql_clause(
            *database_engine_,
            "se.event_stream_ordering",
            event_stream_orderings_sent_in_transaction,
            /*negative=*/true);

        const std::string sql =
            "INSERT INTO destination_rooms_sticky_events_backlog AS backlog "
            "    (destination, room_id, sticky_events_stream_position) "
            "SELECT ?, dr.room_id, MIN(se.stream_id) "
            "FROM destination_rooms AS dr "
            "INNER JOIN sticky_events se USING (room_id) "
            "WHERE dr.destination = ? "
            "    AND ? < dr.stream_ordering "
            "    AND ? < se.event_stream_ordering "
            "    AND se.event_stream_ordering < ? "
            "    AND se.sender LIKE ? "
            "    AND " +
            not_in_clause +
            " GROUP BY dr.room_id "
            "ON CONFLICT (destination, room_id) "
            "DO UPDATE SET sticky_events_stream_position = EXCLUDED.sticky_events_stream_position "
            "WHERE EXCLUDED.sticky_events_stream_position < backlog.sticky_events_stream_position";

        SqlParams params;
        params.reserve(6 + not_in_args.size());
        params.emplace_back(destination);
        params.emplace_back(destination);
        params.emplace_back(old_last_successfully_sent_stream_ordering);
        params.emplace_back(old_last_successfully_sent_stream_ordering);
        params.emplace_back(new_last_successfully_sent_stream_ordering);
        params.emplace_back(local_like_pattern);
        for (const auto& arg : not_in_args) {
          params.push_back(arg);
        }

        txn.execute(sql, params);
      });
}

void StickyEventsWorkerStore::mark_backlogged_sticky_events_sent(
    const std::string& destination,
    const pcp::types::RoomID& room_id,
    StickyEventStreamPosition max_sent_sticky_events_stream_position) {
  // Прибавляем 1, поскольку столбец хранит включительную нижнюю границу оставшихся событий.
  db_pool_->simple_upsert(
      "destination_rooms_sticky_events_backlog",
      SqlKeyValues{
          {"destination", SqlValue(destination)},
          {"room_id", SqlValue(room_id.to_string())},
      },
      SqlKeyValues{
          {"sticky_events_stream_position",
           SqlValue(max_sent_sticky_events_stream_position + 1)},
      },
      /*insertion_values=*/{},
      /*where_clause=*/"",
      "mark_backlogged_sticky_events_sent");
}

// ============================================================================
// Часть 3: DelayedEventsStore (delayed_events.py)
// ============================================================================

DelayID generate_delay_id() {
  return "syd_" + pcp::util::random_string(20);
}

pcp::Json DelayedEventResponse::asdict() const {
  pcp::Json j = pcp::Json{
      {"delay_id", delay_id},
      {"room_id", room_id},
      {"type", type},
      {"delay_ms", delay_ms},
      {"delayed_since_ts", delayed_since_ts},
      {"content", content},
  };
  if (state_key.has_value()) {
    j["state_key"] = *state_key;
  }
  return j;
}

pcp::Json DelayedEventResponseLegacyCompat::asdict() const {
  pcp::Json j = DelayedEventResponse::asdict();
  j["delay"] = delay_ms;
  j["running_since"] = delayed_since_ts;
  return j;
}

DelayedEventsStore::DelayedEventsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  if (updates != nullptr) {
    register_background_updates(*updates);
  }
}

DelayedEventsStore::DelayedEventsStore(
    std::shared_ptr<DatabasePool> database,
    LoggingDatabaseConnection* db_conn,
    pcp::util::Clock& clock,
    const config::HomeServerConfig& config,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   db_conn,
                   clock,
                   config,
                   std::move(cache_invalidation_stream)) {
  if (updates != nullptr) {
    register_background_updates(*updates);
  }
}

DelayedEventsStore::DelayedEventsStore(
    std::shared_ptr<DatabasePool> database,
    pcp::util::Clock& clock,
    std::string server_name,
    std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream,
    BackgroundUpdater* updates)
    : SQLBaseStore(std::move(database),
                   clock,
                   std::move(server_name),
                   std::move(cache_invalidation_stream)) {
  if (updates != nullptr) {
    register_background_updates(*updates);
  }
}

void DelayedEventsStore::register_background_updates(
    BackgroundUpdater& updates) {
  updates.register_background_index_update(
      "delayed_events_idx",
      "delayed_events_idx",
      "delayed_events",
      {"delay_id"},
      /*where_clause=*/std::nullopt,
      /*unique=*/true);
}

SqlValue DelayedEventsStore::encode_content_for_db(
    const pcp::Json& content) const {
  const std::string encoded = pcp::util::encode_json(content);
  if (database_engine_->is_postgres()) {
    // В схеме PostgreSQL столбец `delayed_events.content` имеет тип `bytea NOT NULL`.
    // Передаём байтовый вектор, чтобы libpq привязывал бинарный PgOid::BYTEA.
    return SqlValue(std::vector<uint8_t>(encoded.begin(), encoded.end()));
  }
  return SqlValue(encoded);
}

std::pair<DelayID, Timestamp> DelayedEventsStore::add_delayed_event(
    const std::string& user_localpart,
    const std::optional<std::string>& device_id,
    Timestamp creation_ts,
    const std::string& room_id,
    const std::string& event_type,
    const std::optional<std::string>& state_key,
    std::optional<int64_t> origin_server_ts,
    const pcp::Json& content,
    pcp::util::Duration delay,
    std::optional<int64_t> sticky_duration_ms,
    int64_t limit) {
  if (limit <= 0) {
    throw std::invalid_argument("limit must be greater than 0");
  }

  const DelayID delay_id = generate_delay_id();
  const int64_t delay_ms = delay.as_millis();
  const Timestamp send_ts = creation_ts + delay_ms;
  const SqlValue encoded_content = encode_content_for_db(content);

  const Timestamp next_send_ts = db_pool_->run_interaction(
      "add_delayed_event",
      [&](LoggingTransaction& txn) -> Timestamp {
        auto count_val = txn.simple_select_one_onecol_txn(
            "delayed_events",
            SqlKeyValues{{"user_localpart", SqlValue(user_localpart)}},
            "COUNT(*)",
            /*allow_none=*/false);
        const int64_t num_existing = sql_as_int(*count_val);

        if (num_existing >= limit) {
          // Находим send_ts, при достижении которого очередь пользователя
          // вернётся ниже установленного лимита.
          constexpr std::string_view threshold_sql = R"SQL(
              SELECT MAX(send_ts) FROM (
                  SELECT * FROM delayed_events
                  WHERE user_localpart = ?
                  ORDER BY send_ts ASC
                  LIMIT ?
              ) AS subquery
          )SQL";
          txn.execute(threshold_sql,
                      SqlParams{
                          SqlValue(user_localpart),
                          SqlValue(num_existing - limit + 1),
                      });
          auto row = txn.fetchone();
          if (!row.has_value() || sql_is_null((*row)[0])) {
            throw std::runtime_error(
                "Expected non-null MAX(send_ts) when delayed event limit reached");
          }
          const int64_t retry_after_ms =
              sql_as_int((*row)[0]) - clock_->time_msec();
          pcp::api::LimitExceededError err(
              "add_delayed_event",
              pcp::api::HttpStatus::TOO_MANY_REQUESTS,
              retry_after_ms > 0 ? std::optional<int64_t>(retry_after_ms)
                                 : std::nullopt);
          err.msg = "The maximum number of delayed events has been reached.";
          throw err;
        }

        txn.simple_insert_txn(
            "delayed_events",
            SqlKeyValues{
                {"delay_id", SqlValue(delay_id)},
                {"user_localpart", SqlValue(user_localpart)},
                {"device_id", device_id.has_value() ? SqlValue(*device_id)
                                                    : SqlValue(SQL_NULL)},
                {"delay", SqlValue(delay_ms)},
                {"send_ts", SqlValue(send_ts)},
                {"room_id", SqlValue(room_id)},
                {"event_type", SqlValue(event_type)},
                {"state_key", state_key.has_value() ? SqlValue(*state_key)
                                                    : SqlValue(SQL_NULL)},
                {"origin_server_ts",
                 origin_server_ts.has_value() ? SqlValue(*origin_server_ts)
                                              : SqlValue(SQL_NULL)},
                {"content", encoded_content},
                {"sticky_duration_ms",
                 sticky_duration_ms.has_value() ? SqlValue(*sticky_duration_ms)
                                                : SqlValue(SQL_NULL)},
            });

        auto next_ts = get_next_delayed_event_send_ts_txn(txn);
        if (!next_ts.has_value()) {
          throw std::runtime_error(
              "Expected next_send_ts after inserting delayed event");
        }
        return *next_ts;
      });

  return {delay_id, next_send_ts};
}

Timestamp DelayedEventsStore::restart_delayed_event(
    const std::string& delay_id,
    const std::string& user_localpart,
    Timestamp current_ts) {
  return db_pool_->run_interaction(
      "restart_delayed_event",
      [this, &delay_id, &user_localpart, current_ts](
          LoggingTransaction& txn) -> Timestamp {
        constexpr std::string_view sql = R"SQL(
            UPDATE delayed_events
            SET send_ts = ? + delay
            WHERE delay_id = ? AND user_localpart = ? AND NOT is_processed
        )SQL";
        txn.execute(sql,
                    SqlParams{
                        SqlValue(current_ts),
                        SqlValue(delay_id),
                        SqlValue(user_localpart),
                    });
        if (txn.rowcount() == 0) {
          throw pcp::api::NotFoundError("Delayed event not found");
        }

        auto next_ts = get_next_delayed_event_send_ts_txn(txn);
        if (!next_ts.has_value()) {
          throw std::runtime_error(
              "Expected next_send_ts after restarting delayed event");
        }
        return *next_ts;
      });
}

DelayedEventResponse DelayedEventsStore::get_delayed_event_for_user(
    const std::string& delay_id,
    const std::string& user_localpart) {
  auto row = db_pool_->simple_select_one(
      "delayed_events",
      SqlKeyValues{
          {"delay_id", SqlValue(delay_id)},
          {"user_localpart", SqlValue(user_localpart)},
          {"is_processed", SqlValue(false)},
      },
      {
          "room_id",
          "event_type",
          "state_key",
          "delay",
          "send_ts - delay",
          "content",
      },
      /*allow_none=*/true,
      "get_delayed_event_for_user");

  if (!row.has_value()) {
    throw pcp::api::NotFoundError("Delayed event not found");
  }

  DelayedEventResponse resp;
  resp.delay_id = delay_id;
  resp.room_id = sql_as_str((*row)[0]);
  resp.type = sql_as_str((*row)[1]);
  resp.state_key = sql_as_opt_str((*row)[2]);
  resp.delay_ms = sql_as_int((*row)[3]);
  resp.delayed_since_ts = sql_as_int((*row)[4]);
  resp.content = db_to_json((*row)[5]);
  return resp;
}

std::vector<DelayedEventResponseLegacyCompat>
DelayedEventsStore::get_all_delayed_events_for_user(
    const std::string& user_localpart) {
  constexpr std::string_view sql = R"SQL(
      SELECT
          delay_id,
          room_id,
          event_type,
          state_key,
          delay,
          send_ts - delay,
          content
      FROM delayed_events
      WHERE user_localpart = ? AND NOT is_processed
      ORDER BY send_ts
  )SQL";

  auto rows = db_pool_->execute("get_all_delayed_events_for_user",
                                sql,
                                SqlParams{SqlValue(user_localpart)});

  std::vector<DelayedEventResponseLegacyCompat> result;
  result.reserve(rows.size());
  for (const auto& row : rows) {
    DelayedEventResponseLegacyCompat item;
    item.delay_id = sql_as_str(row[0]);
    item.room_id = sql_as_str(row[1]);
    item.type = sql_as_str(row[2]);
    item.state_key = sql_as_opt_str(row[3]);
    item.delay_ms = sql_as_int(row[4]);
    item.delayed_since_ts = sql_as_int(row[5]);
    item.content = db_to_json(row[6]);
    result.push_back(std::move(item));
  }
  return result;
}

std::pair<std::vector<DelayedEventDetails>, std::optional<Timestamp>>
DelayedEventsStore::process_timeout_delayed_events(Timestamp current_ts,
                                                   bool reprocess_events) {
  return db_pool_->run_interaction(
      "process_timeout_delayed_events",
      [this, current_ts, reprocess_events](LoggingTransaction& txn)
          -> std::pair<std::vector<DelayedEventDetails>,
                       std::optional<Timestamp>> {
        constexpr std::string_view sql_cols =
            "delay_id, user_localpart, room_id, event_type, state_key, "
            "origin_server_ts, send_ts, content, device_id, sticky_duration_ms";
        constexpr std::string_view sql_update =
            "UPDATE delayed_events SET is_processed = TRUE";
        std::string sql_where = "WHERE send_ts <= ?";
        if (!reprocess_events) {
          sql_where += " AND NOT is_processed";
        }
        const SqlParams sql_args{SqlValue(current_ts)};
        constexpr std::string_view sql_order = "ORDER BY send_ts";

        std::vector<SqlRow> rows;
        if (database_engine_->is_postgres()) {
          // В PostgreSQL используем CTE с UPDATE ... RETURNING * для сохранения порядка.
          const std::string sql =
              "WITH events_to_send AS (" + std::string(sql_update) + " " +
              sql_where + " RETURNING *) SELECT " + std::string(sql_cols) +
              " FROM events_to_send " + std::string(sql_order);
          txn.execute(sql, sql_args);
          rows = txn.fetchall();
        } else {
          // SQLite не поддерживает модифицирующие CTE и не гарантирует порядок RETURNING.
          const std::string select_sql =
              "SELECT " + std::string(sql_cols) + " FROM delayed_events " +
              sql_where + " " + std::string(sql_order);
          txn.execute(select_sql, sql_args);
          rows = txn.fetchall();

          const std::string update_sql =
              std::string(sql_update) + " " + sql_where;
          txn.execute(update_sql, sql_args);
          assert(txn.rowcount() == static_cast<int64_t>(rows.size()));
        }

        std::vector<DelayedEventDetails> events;
        events.reserve(rows.size());
        for (const auto& row : rows) {
          DelayedEventDetails details;
          details.room_id = pcp::types::RoomID::from_string(sql_as_str(row[2]));
          details.type = sql_as_str(row[3]);
          details.state_key = sql_as_opt_str(row[4]);
          // Если пользовательский origin_server_ts не задан, используем send_ts.
          details.origin_server_ts = !sql_is_null(row[5]) ? sql_as_int(row[5])
                                                          : sql_as_int(row[6]);
          details.content = db_to_json(row[7]);
          details.device_id = sql_as_opt_str(row[8]);
          details.sticky_duration_ms = sql_as_opt_int(row[9]);
          details.delay_id = sql_as_str(row[0]);
          details.user_localpart = sql_as_str(row[1]);
          events.push_back(std::move(details));
        }

        auto next_send_ts = get_next_delayed_event_send_ts_txn(txn);
        return {std::move(events), next_send_ts};
      });
}

std::pair<DelayedEventDetails, std::optional<Timestamp>>
DelayedEventsStore::process_target_delayed_event(
    const std::string& delay_id,
    const std::string& user_localpart) {
  return db_pool_->run_interaction(
      "process_target_delayed_event",
      [this, &delay_id, &user_localpart](LoggingTransaction& txn)
          -> std::pair<DelayedEventDetails, std::optional<Timestamp>> {
        constexpr std::string_view sql = R"SQL(
            UPDATE delayed_events
            SET is_processed = TRUE
            WHERE delay_id = ? AND user_localpart = ? AND NOT is_processed
            RETURNING
                room_id,
                event_type,
                state_key,
                origin_server_ts,
                content,
                device_id,
                sticky_duration_ms,
                user_localpart
        )SQL";
        txn.execute(sql,
                    SqlParams{SqlValue(delay_id), SqlValue(user_localpart)});
        auto row = txn.fetchone();
        if (!row.has_value()) {
          throw pcp::api::NotFoundError("Delayed event not found");
        }

        DelayedEventDetails event;
        event.room_id = pcp::types::RoomID::from_string(sql_as_str((*row)[0]));
        event.type = sql_as_str((*row)[1]);
        event.state_key = sql_as_opt_str((*row)[2]);
        event.origin_server_ts = sql_as_opt_int((*row)[3]);
        event.content = db_to_json((*row)[4]);
        event.device_id = sql_as_opt_str((*row)[5]);
        event.sticky_duration_ms = sql_as_opt_int((*row)[6]);
        event.delay_id = delay_id;
        event.user_localpart = sql_as_str((*row)[7]);

        return {std::move(event), get_next_delayed_event_send_ts_txn(txn)};
      });
}

std::optional<Timestamp> DelayedEventsStore::cancel_delayed_event(
    const std::string& delay_id,
    const std::string& user_localpart) {
  return db_pool_->run_interaction(
      "cancel_delayed_event",
      [this, &delay_id, &user_localpart](
          LoggingTransaction& txn) -> std::optional<Timestamp> {
        try {
          txn.simple_delete_one_txn(
              "delayed_events",
              SqlKeyValues{
                  {"delay_id", SqlValue(delay_id)},
                  {"user_localpart", SqlValue(user_localpart)},
                  {"is_processed", SqlValue(false)},
              });
        } catch (const pcp::api::StoreError&) {
          if (txn.rowcount() == 0) {
            throw pcp::api::NotFoundError("Delayed event not found");
          }
          throw;
        }
        return get_next_delayed_event_send_ts_txn(txn);
      });
}

std::optional<Timestamp> DelayedEventsStore::cancel_delayed_events_for_user(
    const std::string& user_localpart) {
  return db_pool_->run_interaction(
      "cancel_delayed_events_for_user",
      [this, &user_localpart](
          LoggingTransaction& txn) -> std::optional<Timestamp> {
        txn.simple_delete_txn(
            "delayed_events",
            SqlKeyValues{
                {"user_localpart", SqlValue(user_localpart)},
                {"is_processed", SqlValue(false)},
            });
        return get_next_delayed_event_send_ts_txn(txn);
      });
}

void DelayedEventsStore::delete_processed_delayed_event(
    const DelayID& delay_id) {
  db_pool_->simple_delete_one(
      "delayed_events",
      SqlKeyValues{
          {"delay_id", SqlValue(delay_id)},
          {"is_processed", SqlValue(true)},
      },
      "delete_processed_delayed_event");
}

void DelayedEventsStore::delete_processed_delayed_state_events(
    const std::string& room_id,
    const std::string& event_type,
    const std::string& state_key) {
  db_pool_->simple_delete(
      "delayed_events",
      SqlKeyValues{
          {"room_id", SqlValue(room_id)},
          {"event_type", SqlValue(event_type)},
          {"state_key", SqlValue(state_key)},
          {"is_processed", SqlValue(true)},
      },
      "delete_processed_delayed_state_events");
}

void DelayedEventsStore::unprocess_delayed_events() {
  db_pool_->simple_update("delayed_events",
                          SqlKeyValues{{"is_processed", SqlValue(true)}},
                          SqlKeyValues{{"is_processed", SqlValue(false)}},
                          "unprocess_delayed_events");
}

std::optional<Timestamp> DelayedEventsStore::get_next_delayed_event_send_ts() {
  return db_pool_->run_interaction(
      "get_next_delayed_event_send_ts",
      [this](LoggingTransaction& txn) {
        return get_next_delayed_event_send_ts_txn(txn);
      },
      /*db_autocommit=*/true);
}

std::optional<Timestamp>
DelayedEventsStore::get_next_delayed_event_send_ts_txn(
    LoggingTransaction& txn) {
  auto result = txn.simple_select_one_onecol_txn(
      "delayed_events",
      SqlKeyValues{{"is_processed", SqlValue(false)}},
      "MIN(send_ts)",
      /*allow_none=*/true);
  if (!result.has_value() || sql_is_null(*result)) {
    return std::nullopt;
  }
  return sql_as_int(*result);
}

}  // namespace pcp::storage::main
