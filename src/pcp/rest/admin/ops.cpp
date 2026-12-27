// Реализация административных REST-сервлетов федерации, фоновых обновлений,
// регистрационных токенов, планировщика задач, серверных объявлений/уведомлений,
// статистики, экспериментальных функций и полной регистрации Admin API PCP Server.
//
// Перевод:
// - synapse/rest/admin/federation.py
// - synapse/rest/admin/background_updates.py
// - synapse/rest/admin/registration_tokens.py
// - synapse/rest/admin/scheduled_tasks.py
// - synapse/rest/admin/server_announcements.py
// - synapse/rest/admin/server_notice_servlet.py
// - synapse/rest/admin/statistics.py
// - synapse/rest/admin/experimental_features.py
// - synapse/rest/admin/__init__.py (register_servlets_for_client_rest_resource,
//   register_servlets)
// - synapse/rest/client/transactions.py (HttpTransactionCache)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/rest/admin/ops.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/config/auth.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/notices_announcements.hpp"
#include "pcp/federation/federation_server.hpp"
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/rest/admin/rooms_media.hpp"
#include "pcp/server.hpp"
#include "pcp/server_notices/server_notices.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/databases/databases.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/task_scheduler.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::rest::admin {

namespace {

using pcp::api::Codes;
using pcp::api::Direction;
using pcp::api::EventTypes;
using pcp::api::HttpStatus;
using pcp::api::NotFoundError;
using pcp::api::SynapseError;
using pcp::http::CompiledRoutePattern;
using pcp::http::HttpServer;
using pcp::http::JsonResource;
using pcp::http::PathCaptures;
using pcp::http::ServletCallback;
using pcp::http::ServletResult;
using pcp::http::SynapseRequest;
using pcp::http::assert_params_in_dict;
using pcp::http::parse_boolean;
using pcp::http::parse_enum;
using pcp::http::parse_integer;
using pcp::http::parse_json_object_from_request;
using pcp::http::parse_string;
using pcp::http::parse_strings_from_args;
using pcp::storage::IntegrityError;
using pcp::storage::SqlParams;
using pcp::storage::SqlValue;
using pcp::types::Requester;
using pcp::types::UserID;
using pcp::util::TaskStatus;
using pcp::util::task_status_from_string;
using pcp::util::task_status_to_string;

[[nodiscard]] std::shared_ptr<pcp::logging::Logger> ops_logger() {
  return pcp::logging::get_logger("synapse.rest.admin.ops");
}

// Извлекает именованный захват URL из SynapseRequest (пустая строка при отсутствии).
[[nodiscard]] std::string capture_or_empty(const SynapseRequest& request,
                                           const std::string& key) {
  const auto it = request.path_captures.find(key);
  if (it == request.path_captures.end()) {
    return {};
  }
  return it->second;
}

// Преобразует std::optional<std::int64_t> в JSON-значение (число или null).
[[nodiscard]] pcp::Json opt_i64_to_json(
    const std::optional<std::int64_t>& value) {
  return value.has_value() ? pcp::Json(*value) : pcp::Json(nullptr);
}

// Преобразует std::optional<std::string> в JSON-значение (строка или null).
[[nodiscard]] pcp::Json opt_str_to_json(
    const std::optional<std::string>& value) {
  return value.has_value() ? pcp::Json(*value) : pcp::Json(nullptr);
}

// Проверяет, является ли JSON-значение строгим целым числом (не bool и не float).
[[nodiscard]] bool is_strict_int(const pcp::Json& value) noexcept {
  return !value.is_boolean() &&
         (value.is_number_integer() || value.is_number_unsigned());
}

// Проверяет истинность JSON-значения по семантике Python bool(value).
[[nodiscard]] bool json_truthy(const pcp::Json& value) noexcept {
  if (value.is_null()) {
    return false;
  }
  if (value.is_boolean()) {
    return value.get<bool>();
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>() != 0;
  }
  if (value.is_number_unsigned()) {
    return value.get<std::uint64_t>() != 0;
  }
  if (value.is_number_float()) {
    return value.get<double>() != 0.0;
  }
  if (value.is_string()) {
    return !value.get_ref<const std::string&>().empty();
  }
  if (value.is_array() || value.is_object()) {
    return !value.empty();
  }
  return false;
}

// Проверяет, что все фоновые обновления всех настроенных БД включены
// (перевод all(db.updates.enabled for db in self._data_stores.databases)).
[[nodiscard]] bool all_background_updates_enabled(
    const pcp::storage::DataStores& datastores) {
  for (const auto& [db_name, updater] : datastores.database_updaters) {
    (void)db_name;
    if (updater != nullptr && !updater->is_enabled()) {
      return false;
    }
  }
  return true;
}

// Сериализует настроенную комнату серверных объявлений (перевод _serialize_room).
[[nodiscard]] pcp::Json serialize_announcement_room(
    const pcp::config::ServerAnnouncementRoom& room,
    const std::optional<std::string>& room_id) {
  pcp::Json allowed_user_ids = pcp::Json::array();
  for (const auto& uid : room.allowed_user_ids) {
    allowed_user_ids.push_back(uid);
  }
  pcp::Json excluded_user_ids = pcp::Json::array();
  for (const auto& uid : room.excluded_user_ids) {
    excluded_user_ids.push_back(uid);
  }
  return pcp::Json{
      {"id", room.config_id},
      {"room_id", opt_str_to_json(room_id)},
      {"room_name", room.room_name},
      {"room_topic", opt_str_to_json(room.room_topic)},
      {"room_avatar_url", opt_str_to_json(room.room_avatar_url)},
      {"allowed_user_ids", std::move(allowed_user_ids)},
      {"excluded_user_ids", std::move(excluded_user_ids)},
  };
}

// Все допустимые строковые значения TaskStatus (для фильтрации /scheduled_tasks).
[[nodiscard]] const std::vector<std::string>& allowed_task_status_strings() {
  static const std::vector<std::string> kValues = [] {
    std::vector<std::string> out;
    out.emplace_back(task_status_to_string(TaskStatus::SCHEDULED));
    out.emplace_back(task_status_to_string(TaskStatus::ACTIVE));
    out.emplace_back(task_status_to_string(TaskStatus::COMPLETE));
    out.emplace_back(task_status_to_string(TaskStatus::FAILED));
    out.emplace_back(task_status_to_string(TaskStatus::CANCELLED));
    return out;
  }();
  return kValues;
}

}  // namespace

// ============================================================================
// AdminTransactionCache — кэш идемпотентности HTTP PUT-транзакций
// (перевод synapse/rest/client/transactions.py: HttpTransactionCache)
// ============================================================================

struct AdminTransactionCache {
  static constexpr std::int64_t CLEANUP_PERIOD_MS = 30LL * 60LL * 1000LL;
  static constexpr double CLEANUP_PERIOD_SEC = 30.0 * 60.0;

  using ResponseTuple = std::pair<int, pcp::Json>;
  using ExecuteFn = std::function<ResponseTuple()>;

  struct Entry {
    std::shared_future<ResponseTuple> future;
    std::int64_t timestamp_ms = 0;
  };

  struct State {
    pcp::util::Clock* clock = nullptr;
    std::mutex mutex;
    std::map<std::string, Entry> transactions;
  };

  std::shared_ptr<State> state;
  std::shared_ptr<pcp::util::LoopingCall> cleanup_loop;

  explicit AdminTransactionCache(pcp::HomeServer& hs)
      : state(std::make_shared<State>()) {
    state->clock = &hs.get_clock();

    std::weak_ptr<State> weak_state = state;
    cleanup_loop = hs.get_clock().looping_call(
        [weak_state]() {
          if (auto locked = weak_state.lock()) {
            cleanup_state(*locked);
          }
        },
        CLEANUP_PERIOD_SEC);
  }

  ~AdminTransactionCache() {
    if (cleanup_loop) {
      cleanup_loop->stop();
    }
  }

  AdminTransactionCache(const AdminTransactionCache&) = delete;
  AdminTransactionCache& operator=(const AdminTransactionCache&) = delete;

  [[nodiscard]] static std::string get_transaction_key(
      const SynapseRequest& request, const Requester& requester) {
    const std::string& path = request.path;

    if (requester.is_guest) {
      if (requester.user_id.empty()) {
        throw std::logic_error("Guest requester must have a user ID set");
      }
      return path + "\0guest\0" + requester.user_id;
    }

    if (requester.app_service_id.has_value()) {
      return path + "\0appservice\0" + *requester.app_service_id;
    }

    if (requester.device_id.has_value() && !requester.device_id->empty()) {
      if (requester.user_id.empty()) {
        throw std::logic_error("Requester must have a user");
      }
      return path + "\0user\0" + requester.user_id + "\0" + *requester.device_id;
    }

    if (!requester.access_token_id.has_value()) {
      throw std::logic_error("Requester must have an access_token_id");
    }
    return path + "\0user_admin\0" +
           std::to_string(*requester.access_token_id);
  }

  [[nodiscard]] ResponseTuple fetch_or_execute_request(
      const SynapseRequest& request, const Requester& requester,
      ExecuteFn fn) {
    const std::string txn_key = get_transaction_key(request, requester);

    std::shared_future<ResponseTuple> existing_future;
    std::promise<ResponseTuple> promise;
    bool should_execute = false;

    {
      std::lock_guard<std::mutex> lock(state->mutex);
      const auto it = state->transactions.find(txn_key);
      if (it != state->transactions.end()) {
        existing_future = it->second.future;
      } else {
        std::shared_future<ResponseTuple> shared_fut =
            promise.get_future().share();
        const std::int64_t now_ms =
            state->clock != nullptr ? state->clock->time_msec() : 0;
        state->transactions.emplace(txn_key, Entry{shared_fut, now_ms});
        existing_future = std::move(shared_fut);
        should_execute = true;
      }
    }

    if (!should_execute) {
      return existing_future.get();
    }

    try {
      ResponseTuple result = fn();
      promise.set_value(result);
      return result;
    } catch (...) {
      {
        std::lock_guard<std::mutex> lock(state->mutex);
        state->transactions.erase(txn_key);
      }
      const std::exception_ptr eptr = std::current_exception();
      promise.set_exception(eptr);
      std::rethrow_exception(eptr);
    }
  }

  static void cleanup_state(State& st) {
    const std::int64_t now_ms =
        st.clock != nullptr ? st.clock->time_msec() : 0;
    std::lock_guard<std::mutex> lock(st.mutex);
    for (auto it = st.transactions.begin(); it != st.transactions.end();) {
      if (now_ms > (it->second.timestamp_ms + CLEANUP_PERIOD_MS)) {
        it = st.transactions.erase(it);
      } else {
        ++it;
      }
    }
  }
};

// ============================================================================
// ListDestinationsRestServlet (synapse/rest/admin/federation.py:40)
// ============================================================================

ListDestinationsRestServlet::ListDestinationsRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/federation/destinations$");
}

ServletResult ListDestinationsRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::int64_t start = parse_integer(request, "from", 0).value_or(0);
  const std::int64_t limit = parse_integer(request, "limit", 100).value_or(100);

  const auto destination = parse_string(request, "destination");

  static const std::vector<std::string> kAllowedOrderBy = {
      std::string(pcp::storage::main::destination_sort_order_to_string(
          pcp::storage::main::DestinationSortOrder::DESTINATION)),
      std::string(pcp::storage::main::destination_sort_order_to_string(
          pcp::storage::main::DestinationSortOrder::RETRY_LAST_TS)),
      std::string(pcp::storage::main::destination_sort_order_to_string(
          pcp::storage::main::DestinationSortOrder::RETRY_INTERVAL)),
      std::string(pcp::storage::main::destination_sort_order_to_string(
          pcp::storage::main::DestinationSortOrder::FAILURE_TS)),
      std::string(pcp::storage::main::destination_sort_order_to_string(
          pcp::storage::main::DestinationSortOrder::
              LAST_SUCCESSFUL_STREAM_ORDERING)),
  };

  const std::string order_by =
      parse_string(request, "order_by",
                   std::string(pcp::storage::main::destination_sort_order_to_string(
                       pcp::storage::main::DestinationSortOrder::DESTINATION)),
                   false, kAllowedOrderBy)
          .value_or("destination");

  const Direction direction =
      parse_enum<Direction>(request, "dir",
                            std::optional<Direction>(Direction::FORWARDS))
          .value_or(Direction::FORWARDS);

  const auto result = store_->transactions->get_destinations_paginate(
      start, limit, destination, order_by, direction);

  pcp::Json destinations_json = pcp::Json::array();
  destinations_json.reserve(result.destinations.size());
  for (const auto& r : result.destinations) {
    destinations_json.push_back(pcp::Json{
        {"destination", r.destination},
        {"retry_last_ts", r.retry_last_ts.value_or(0)},
        {"retry_interval", r.retry_interval.value_or(0)},
        {"failure_ts", opt_i64_to_json(r.failure_ts)},
        {"last_successful_stream_ordering",
         opt_i64_to_json(r.last_successful_stream_ordering)},
    });
  }

  pcp::Json response = {
      {"destinations", std::move(destinations_json)},
      {"total", result.total_count},
  };
  if ((start + limit) < result.total_count) {
    response["next_token"] = std::to_string(
        start + static_cast<std::int64_t>(result.destinations.size()));
  }

  return std::make_pair(HttpStatus::OK, std::move(response));
}

// ============================================================================
// DestinationRestServlet (synapse/rest/admin/federation.py:100)
// ============================================================================

DestinationRestServlet::DestinationRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/federation/destinations/(?P<destination>[^/]*)$");
}

ServletResult DestinationRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string destination = capture_or_empty(request, "destination");

  if (!store_->transactions->is_destination_known(destination)) {
    throw NotFoundError("Unknown destination");
  }

  const auto destination_retry_timings =
      store_->transactions->get_destination_retry_timings(destination);

  const auto last_successful_stream_ordering =
      store_->transactions->get_destination_last_successful_stream_ordering(
          destination);

  pcp::Json response = {
      {"destination", destination},
      {"last_successful_stream_ordering",
       opt_i64_to_json(last_successful_stream_ordering)},
  };

  if (destination_retry_timings.has_value()) {
    response["failure_ts"] = destination_retry_timings->failure_ts;
    response["retry_last_ts"] = destination_retry_timings->retry_last_ts;
    response["retry_interval"] = destination_retry_timings->retry_interval;
  } else {
    response["failure_ts"] = nullptr;
    response["retry_last_ts"] = 0;
    response["retry_interval"] = 0;
  }

  return std::make_pair(HttpStatus::OK, std::move(response));
}

// ============================================================================
// DestinationMembershipRestServlet (synapse/rest/admin/federation.py:157)
// ============================================================================

DestinationMembershipRestServlet::DestinationMembershipRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN =
      admin_patterns("/federation/destinations/(?P<destination>[^/]*)/rooms$");
}

ServletResult DestinationMembershipRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string destination = capture_or_empty(request, "destination");

  if (!store_->transactions->is_destination_known(destination)) {
    throw NotFoundError("Unknown destination");
  }

  const std::int64_t start = parse_integer(request, "from", 0).value_or(0);
  const std::int64_t limit = parse_integer(request, "limit", 100).value_or(100);

  const Direction direction =
      parse_enum<Direction>(request, "dir",
                            std::optional<Direction>(Direction::FORWARDS))
          .value_or(Direction::FORWARDS);

  const auto result = store_->transactions->get_destination_rooms_paginate(
      destination, start, limit, direction);

  pcp::Json rooms_json = pcp::Json::array();
  rooms_json.reserve(result.rooms.size());
  for (const auto& entry : result.rooms) {
    rooms_json.push_back(pcp::Json{
        {"room_id", entry.room_id},
        {"stream_ordering", entry.stream_ordering},
    });
  }

  pcp::Json response = {
      {"rooms", std::move(rooms_json)},
      {"total", result.total_count},
  };
  if ((start + limit) < result.total_count) {
    response["next_token"] = std::to_string(
        start + static_cast<std::int64_t>(result.rooms.size()));
  }

  return std::make_pair(HttpStatus::OK, std::move(response));
}

// ============================================================================
// DestinationResetConnectionRestServlet (synapse/rest/admin/federation.py:205)
// ============================================================================

DestinationResetConnectionRestServlet::DestinationResetConnectionRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      authenticator_(hs.get_federation_authenticator()) {
  PATTERN = admin_patterns(
      "/federation/destinations/(?P<destination>[^/]+)/reset_connection$");
}

ServletResult DestinationResetConnectionRestServlet::on_POST(
    SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string destination = capture_or_empty(request, "destination");

  if (!store_->transactions->is_destination_known(destination)) {
    throw NotFoundError("Unknown destination");
  }

  const auto retry_timings =
      store_->transactions->get_destination_retry_timings(destination);
  if (!retry_timings.has_value() || retry_timings->retry_last_ts == 0) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "The retry timing does not need to be reset for this destination.");
  }

  // Сбрасываем тайминги и будим удалённый сервер.
  authenticator_->reset_retry_timings(destination);

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// BackgroundUpdateEnabledRestServlet (synapse/rest/admin/background_updates.py:42)
// ============================================================================

BackgroundUpdateEnabledRestServlet::BackgroundUpdateEnabledRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), datastores_(hs.get_datastores()) {
  PATTERN = admin_patterns("/background_updates/enabled$");
}

ServletResult BackgroundUpdateEnabledRestServlet::on_GET(
    SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const bool enabled = all_background_updates_enabled(*datastores_);
  return std::make_pair(HttpStatus::OK, pcp::Json{{"enabled", enabled}});
}

ServletResult BackgroundUpdateEnabledRestServlet::on_POST(
    SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const pcp::Json body = parse_json_object_from_request(request);

  bool enabled = true;
  if (body.contains("enabled")) {
    const auto& enabled_val = body.at("enabled");
    if (!enabled_val.is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'enabled' parameter must be a boolean");
    }
    enabled = enabled_val.get<bool>();
  }

  for (const auto& [db_name, updater] : datastores_->database_updaters) {
    (void)db_name;
    if (updater == nullptr) {
      continue;
    }
    updater->set_enabled(enabled);

    // При повторном включении гарантируем возобновление фонового процесса.
    if (enabled) {
      updater->start_doing_background_updates();
    }
  }

  return std::make_pair(HttpStatus::OK, pcp::Json{{"enabled", enabled}});
}

// ============================================================================
// BackgroundUpdateRestServlet (synapse/rest/admin/background_updates.py:83)
// ============================================================================

BackgroundUpdateRestServlet::BackgroundUpdateRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), datastores_(hs.get_datastores()) {
  PATTERN = admin_patterns("/background_updates/status$");
}

ServletResult BackgroundUpdateRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const bool enabled = all_background_updates_enabled(*datastores_);

  pcp::Json current_updates = pcp::Json::object();
  for (const auto& [db_name, updater] : datastores_->database_updaters) {
    if (updater == nullptr) {
      continue;
    }
    const auto update = updater->get_current_update();
    if (!update.has_value()) {
      continue;
    }
    current_updates[db_name] = update->to_json();
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"enabled", enabled},
          {"current_updates", std::move(current_updates)},
      });
}

// ============================================================================
// BackgroundUpdateStartJobRestServlet
// (synapse/rest/admin/background_updates.py:116)
// ============================================================================

BackgroundUpdateStartJobRestServlet::BackgroundUpdateStartJobRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/background_updates/start_job$");
}

ServletResult BackgroundUpdateStartJobRestServlet::on_POST(
    SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const pcp::Json body = parse_json_object_from_request(request);
  assert_params_in_dict(body, {"job_name"});

  const auto& job_name_val = body.at("job_name");
  if (!job_name_val.is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid job_name");
  }
  const std::string job_name = job_name_val.get<std::string>();

  std::vector<SqlParams> jobs;
  if (job_name == "populate_stats_process_rooms") {
    jobs.push_back(SqlParams{
        SqlValue(std::string("populate_stats_process_rooms")),
        SqlValue(std::string("{}")),
        SqlValue(std::string("")),
    });
  } else if (job_name == "regenerate_directory") {
    jobs.push_back(SqlParams{
        SqlValue(std::string("populate_user_directory_createtables")),
        SqlValue(std::string("{}")),
        SqlValue(std::string("")),
    });
    jobs.push_back(SqlParams{
        SqlValue(std::string("populate_user_directory_process_rooms")),
        SqlValue(std::string("{}")),
        SqlValue(std::string("populate_user_directory_createtables")),
    });
    jobs.push_back(SqlParams{
        SqlValue(std::string("populate_user_directory_process_users")),
        SqlValue(std::string("{}")),
        SqlValue(std::string("populate_user_directory_process_rooms")),
    });
    jobs.push_back(SqlParams{
        SqlValue(std::string("populate_user_directory_cleanup")),
        SqlValue(std::string("{}")),
        SqlValue(std::string("populate_user_directory_process_users")),
    });
  } else if (job_name == "event_resign") {
    std::optional<std::string> old_key;
    if (body.contains("old_key") && !body.at("old_key").is_null()) {
      if (!body.at("old_key").is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "'old_key' must be a string");
      }
      old_key = body.at("old_key").get<std::string>();
    }

    std::optional<std::int64_t> before_ts;
    if (body.contains("before_ts") && !body.at("before_ts").is_null()) {
      if (!is_strict_int(body.at("before_ts"))) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "'before_ts' must be an integer");
      }
      before_ts = body.at("before_ts").get<std::int64_t>();
    }

    const pcp::Json progress = {
        {"old_key", opt_str_to_json(old_key)},
        {"before_ts", opt_i64_to_json(before_ts)},
    };
    jobs.push_back(SqlParams{
        SqlValue(std::string("event_resign")),
        SqlValue(progress.dump()),
        SqlValue(std::string("")),
    });
  } else {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid job_name");
  }

  try {
    store_->db_pool().simple_insert_many(
        "background_updates", {"update_name", "progress_json", "depends_on"},
        jobs, "admin_api_run_" + job_name);
  } catch (const IntegrityError&) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Job " + job_name + " is already in queue of background updates.");
  }

  if (store_->background_updater() != nullptr) {
    store_->background_updater()->start_doing_background_updates();
  }

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// ListRegistrationTokensRestServlet
// (synapse/rest/admin/registration_tokens.py:43)
// ============================================================================

ListRegistrationTokensRestServlet::ListRegistrationTokensRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/registration_tokens$");
}

ServletResult ListRegistrationTokensRestServlet::on_GET(
    SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const auto valid = parse_boolean(request, "valid");
  const auto token_list = store_->registration->get_registration_tokens(valid);

  pcp::Json tokens_json = pcp::Json::array();
  tokens_json.reserve(token_list.size());
  for (const auto& t : token_list) {
    tokens_json.push_back(t.to_json());
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{{"registration_tokens", std::move(tokens_json)}});
}

// ============================================================================
// NewRegistrationTokenRestServlet
// (synapse/rest/admin/registration_tokens.py:101)
// ============================================================================

NewRegistrationTokenRestServlet::NewRegistrationTokenRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      clock_(hs.get_clock_shared()) {
  PATTERN = admin_patterns("/registration_tokens/new$");
}

ServletResult NewRegistrationTokenRestServlet::on_POST(
    SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  static constexpr std::string_view kAllowedChars =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~-";
  static const std::unordered_set<char> kAllowedCharsSet(
      kAllowedChars.begin(), kAllowedChars.end());

  const pcp::Json body = parse_json_object_from_request(request);

  std::string token;
  if (body.contains("token")) {
    const auto& token_val = body.at("token");
    if (!token_val.is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "token must be a string",
                         Codes::INVALID_PARAM);
    }
    token = token_val.get<std::string>();
    if (token.empty() || token.size() > 64) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "token must not be empty and must not be longer than 64 characters",
          Codes::INVALID_PARAM);
    }
    for (const char ch : token) {
      if (kAllowedCharsSet.find(ch) == kAllowedCharsSet.end()) {
        throw SynapseError(
            HttpStatus::BAD_REQUEST,
            "token must consist only of characters matched by the regex "
            "[A-Za-z0-9-_]",
            Codes::INVALID_PARAM);
      }
    }
  } else {
    // Получаем длину генерируемого токена (по умолчанию 16).
    std::int64_t length = 16;
    if (body.contains("length")) {
      if (!is_strict_int(body.at("length"))) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "length must be an integer", Codes::INVALID_PARAM);
      }
      length = body.at("length").get<std::int64_t>();
    }
    if (length <= 0 || length > 64) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "length must be greater than zero and not greater than 64",
          Codes::INVALID_PARAM);
    }

    token = store_->registration->generate_registration_token(
        static_cast<std::size_t>(length), kAllowedChars);
  }

  std::optional<std::int64_t> uses_allowed;
  if (body.contains("uses_allowed") && !body.at("uses_allowed").is_null()) {
    const auto& ua = body.at("uses_allowed");
    if (!is_strict_int(ua) || ua.get<std::int64_t>() < 0) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "uses_allowed must be a non-negative integer or null",
          Codes::INVALID_PARAM);
    }
    uses_allowed = ua.get<std::int64_t>();
  }

  std::optional<std::int64_t> expiry_time;
  if (body.contains("expiry_time") && !body.at("expiry_time").is_null()) {
    const auto& et = body.at("expiry_time");
    if (!is_strict_int(et)) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "expiry_time must be an integer or null",
                         Codes::INVALID_PARAM);
    }
    const std::int64_t ts = et.get<std::int64_t>();
    if (ts < clock_->time_msec()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "expiry_time must not be in the past",
                         Codes::INVALID_PARAM);
    }
    expiry_time = ts;
  }

  const bool created = store_->registration->create_registration_token(
      token, uses_allowed, expiry_time);
  if (!created) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Token already exists: " + token, Codes::INVALID_PARAM);
  }

  pcp::Json resp = {
      {"token", token},
      {"uses_allowed", opt_i64_to_json(uses_allowed)},
      {"pending", 0},
      {"completed", 0},
      {"expiry_time", opt_i64_to_json(expiry_time)},
  };
  return std::make_pair(HttpStatus::OK, std::move(resp));
}

// ============================================================================
// RegistrationTokenRestServlet
// (synapse/rest/admin/registration_tokens.py:229)
// ============================================================================

RegistrationTokenRestServlet::RegistrationTokenRestServlet(pcp::HomeServer& hs)
    : clock_(hs.get_clock_shared()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/registration_tokens/(?P<token>[^/]*)$");
}

ServletResult RegistrationTokenRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string token = capture_or_empty(request, "token");
  const auto token_info = store_->registration->get_one_registration_token(token);
  if (!token_info.has_value()) {
    throw NotFoundError("No such registration token: " + token);
  }

  return std::make_pair(HttpStatus::OK, token_info->to_json());
}

ServletResult RegistrationTokenRestServlet::on_PUT(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string token = capture_or_empty(request, "token");
  const pcp::Json body = parse_json_object_from_request(request);

  std::map<std::string, std::optional<std::int64_t>> new_attributes;

  if (body.contains("uses_allowed")) {
    const auto& ua = body.at("uses_allowed");
    if (ua.is_null()) {
      new_attributes["uses_allowed"] = std::nullopt;
    } else if (is_strict_int(ua) && ua.get<std::int64_t>() >= 0) {
      new_attributes["uses_allowed"] = ua.get<std::int64_t>();
    } else {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "uses_allowed must be a non-negative integer or null",
          Codes::INVALID_PARAM);
    }
  }

  if (body.contains("expiry_time")) {
    const auto& et = body.at("expiry_time");
    if (et.is_null()) {
      new_attributes["expiry_time"] = std::nullopt;
    } else if (is_strict_int(et)) {
      const std::int64_t ts = et.get<std::int64_t>();
      if (ts < clock_->time_msec()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "expiry_time must not be in the past",
                           Codes::INVALID_PARAM);
      }
      new_attributes["expiry_time"] = ts;
    } else {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "expiry_time must be an integer or null",
                         Codes::INVALID_PARAM);
    }
  }

  std::optional<pcp::storage::main::RegistrationTokenInfo> token_info;
  if (new_attributes.empty()) {
    token_info = store_->registration->get_one_registration_token(token);
  } else {
    token_info =
        store_->registration->update_registration_token(token, new_attributes);
  }

  if (!token_info.has_value()) {
    throw NotFoundError("No such registration token: " + token);
  }

  return std::make_pair(HttpStatus::OK, token_info->to_json());
}

ServletResult RegistrationTokenRestServlet::on_DELETE(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string token = capture_or_empty(request, "token");
  if (store_->registration->delete_registration_token(token)) {
    return std::make_pair(HttpStatus::OK, pcp::Json::object());
  }

  throw NotFoundError("No such registration token: " + token);
}

// ============================================================================
// ScheduledTasksRestServlet (synapse/rest/admin/scheduled_tasks.py:32)
// ============================================================================

ScheduledTasksRestServlet::ScheduledTasksRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/scheduled_tasks$");
}

ServletResult ScheduledTasksRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const auto actions =
      parse_strings_from_args(request.query_params, "action_name");
  const auto resource_id = parse_string(request, "resource_id");
  const auto& allowed_statuses = allowed_task_status_strings();

  std::optional<std::vector<std::string>> status_strings =
      parse_strings_from_args(request.query_params, "status", std::nullopt,
                              false, allowed_statuses);
  // Исторический алиас параметра `status` — `job_status`.
  if (!status_strings.has_value()) {
    status_strings = parse_strings_from_args(
        request.query_params, "job_status", std::nullopt, false,
        allowed_statuses);
  }
  const auto max_timestamp = parse_integer(request, "max_timestamp");

  std::optional<std::vector<TaskStatus>> statuses;
  if (status_strings.has_value() && !status_strings->empty()) {
    std::vector<TaskStatus> parsed_statuses;
    parsed_statuses.reserve(status_strings->size());
    for (const auto& status_str : *status_strings) {
      if (const auto parsed = task_status_from_string(status_str);
          parsed.has_value()) {
        parsed_statuses.push_back(*parsed);
      }
    }
    statuses = std::move(parsed_statuses);
  }

  const auto tasks = store_->task_scheduler->get_scheduled_tasks(
      actions, resource_id, statuses, max_timestamp, std::nullopt);

  pcp::Json json_tasks = pcp::Json::array();
  json_tasks.reserve(tasks.size());
  for (const auto& task : tasks) {
    pcp::Json result_task = {
        {"id", task.id},
        {"action", task.action},
        {"status", std::string(task_status_to_string(task.status))},
        {"timestamp_ms", task.timestamp},
        {"resource_id", opt_str_to_json(task.resource_id)},
        {"result", task.result.has_value() ? *task.result : pcp::Json(nullptr)},
        {"error", opt_str_to_json(task.error)},
    };
    json_tasks.push_back(std::move(result_task));
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{{"scheduled_tasks", std::move(json_tasks)}});
}

// ============================================================================
// ServerAnnouncementsRestServlet
// (synapse/rest/admin/server_announcements.py:59)
// ============================================================================

ServerAnnouncementsRestServlet::ServerAnnouncementsRestServlet(
    pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/server_announcements$");
}

ServletResult ServerAnnouncementsRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const auto& cfg = hs_.config().serverannouncements;

  pcp::Json rooms_json = pcp::Json::array();
  rooms_json.reserve(cfg.rooms.size());
  for (const auto& room : cfg.rooms) {
    const auto room_id =
        store_->announcements->get_server_announcement_room(room.config_id);
    rooms_json.push_back(serialize_announcement_room(room, room_id));
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"management_user_id", cfg.room_management_mxid},
          {"rooms", std::move(rooms_json)},
      });
}

// ============================================================================
// ServerAnnouncementRestServlet
// (synapse/rest/admin/server_announcements.py:94)
// ============================================================================

ServerAnnouncementRestServlet::ServerAnnouncementRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      handler_(hs.get_server_announcements_handler()),
      store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/server_announcements/(?P<config_id>[^/]*)$");
}

ServletResult ServerAnnouncementRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string config_id = capture_or_empty(request, "config_id");
  const auto room = handler_->get_configured_room(config_id);
  if (!room.has_value()) {
    throw NotFoundError("No server announcement room with id '" + config_id +
                        "' in experimental_features.server_announcements.rooms");
  }

  const auto room_id =
      store_->announcements->get_server_announcement_room(config_id);
  return std::make_pair(HttpStatus::OK,
                        serialize_announcement_room(*room, room_id));
}

// ============================================================================
// SendServerAnnouncementRestServlet
// (synapse/rest/admin/server_announcements.py:123)
// ============================================================================

SendServerAnnouncementRestServlet::SendServerAnnouncementRestServlet(
    pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      handler_(hs.get_server_announcements_handler()),
      txns_(std::make_shared<AdminTransactionCache>(hs)) {
  PATTERN = admin_patterns("/server_announcements/(?P<config_id>[^/]*)/send$");
}

SendServerAnnouncementRestServlet::~SendServerAnnouncementRestServlet() = default;

void SendServerAnnouncementRestServlet::register_servlet(
    HttpServer& http_server) {
  const std::vector<CompiledRoutePattern> post_patterns = admin_patterns(
      "/server_announcements/(?P<config_id>[^/]*)/send$");
  const std::vector<CompiledRoutePattern> put_patterns = admin_patterns(
      "/server_announcements/(?P<config_id>[^/]*)/send/(?P<txn_id>[^/]*)$");

  std::shared_ptr<RestServlet> self_shared = weak_from_this().lock();
  RestServlet* self_raw = this;
  const std::string name = servlet_name();

  http_server.register_paths(
      "POST", post_patterns,
      ServletCallback{[self_shared, self_raw](
                          SynapseRequest& req,
                          const PathCaptures&) -> ServletResult {
        RestServlet* target = self_shared ? self_shared.get() : self_raw;
        return target->on_POST(req);
      }},
      name, /*cancellable=*/false);

  http_server.register_paths(
      "PUT", put_patterns,
      ServletCallback{[self_shared, self_raw](
                          SynapseRequest& req,
                          const PathCaptures&) -> ServletResult {
        RestServlet* target = self_shared ? self_shared.get() : self_raw;
        return target->on_PUT(req);
      }},
      name, /*cancellable=*/false);
}

std::pair<int, pcp::Json> SendServerAnnouncementRestServlet::do_send(
    SynapseRequest& request, const Requester& requester,
    const std::string& config_id, const std::optional<std::string>& txn_id) {
  assert_user_is_admin(*auth_, requester);

  const pcp::Json body = parse_json_object_from_request(request);
  assert_params_in_dict(body, {"content"});

  const auto& content = body.at("content");
  if (!content.is_object()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "'content' must be an object",
                       Codes::BAD_JSON);
  }

  std::string event_type(EventTypes::Message);
  if (body.contains("type")) {
    const auto& type_val = body.at("type");
    if (!type_val.is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "'type' must be a string",
                         Codes::BAD_JSON);
    }
    event_type = type_val.get<std::string>();
  }

  // Synapse самостоятельно управляет состоянием комнат объявлений.
  if (body.contains("state_key")) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Cannot send state events to announcement rooms",
                       Codes::INVALID_PARAM);
  }

  if (hs_.config().serverannouncements.rooms.empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Server announcements are not enabled on this server");
  }

  auto [room_id, event_id] =
      handler_->send_announcement(requester, config_id, event_type, content,
                                  txn_id);
  return {HttpStatus::OK, pcp::Json{{"event_id", event_id}, {"room_id", room_id}}};
}

ServletResult SendServerAnnouncementRestServlet::on_POST(
    SynapseRequest& request) {
  const std::string config_id = capture_or_empty(request, "config_id");
  const Requester requester = authenticate_requester(*auth_, request).first;
  return do_send(request, requester, config_id, std::nullopt);
}

ServletResult SendServerAnnouncementRestServlet::on_PUT(
    SynapseRequest& request) {
  const std::string config_id = capture_or_empty(request, "config_id");
  const std::string txn_id = capture_or_empty(request, "txn_id");
  const Requester requester = authenticate_requester(*auth_, request).first;
  pcp::logging::set_tag("txn_id", txn_id);
  return txns_->fetch_or_execute_request(
      request, requester,
      [this, &request, &requester, &config_id, &txn_id]() {
        return do_send(request, requester, config_id, txn_id);
      });
}

// ============================================================================
// SendServerNoticeServlet
// (synapse/rest/admin/server_notice_servlet.py:41)
// ============================================================================

SendServerNoticeServlet::SendServerNoticeServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      server_notices_manager_(hs.get_server_notices_manager()),
      admin_handler_(hs.get_admin_handler()),
      txns_(std::make_shared<AdminTransactionCache>(hs)) {
  PATTERN = admin_patterns("/send_server_notice$");
}

SendServerNoticeServlet::~SendServerNoticeServlet() = default;

void SendServerNoticeServlet::register_servlet(HttpServer& http_server) {
  const std::vector<CompiledRoutePattern> post_patterns =
      admin_patterns("/send_server_notice$");
  const std::vector<CompiledRoutePattern> put_patterns =
      admin_patterns("/send_server_notice/(?P<txn_id>[^/]*)$");

  std::shared_ptr<RestServlet> self_shared = weak_from_this().lock();
  RestServlet* self_raw = this;
  const std::string name = servlet_name();

  http_server.register_paths(
      "POST", post_patterns,
      ServletCallback{[self_shared, self_raw](
                          SynapseRequest& req,
                          const PathCaptures&) -> ServletResult {
        RestServlet* target = self_shared ? self_shared.get() : self_raw;
        return target->on_POST(req);
      }},
      name, /*cancellable=*/false);

  http_server.register_paths(
      "PUT", put_patterns,
      ServletCallback{[self_shared, self_raw](
                          SynapseRequest& req,
                          const PathCaptures&) -> ServletResult {
        RestServlet* target = self_shared ? self_shared.get() : self_raw;
        return target->on_PUT(req);
      }},
      name, /*cancellable=*/false);
}

std::pair<int, pcp::Json> SendServerNoticeServlet::do_send(
    SynapseRequest& request, const Requester& requester,
    const std::optional<std::string>& txn_id) {
  assert_user_is_admin(*auth_, requester);

  const pcp::Json body = parse_json_object_from_request(request);
  assert_params_in_dict(body, {"user_id", "content"});

  if (!server_notices_manager_->is_enabled()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Server notices are not enabled on this server");
  }

  const auto& user_id_val = body.at("user_id");
  if (!user_id_val.is_string()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Expected UserID string to start with '@'",
                       Codes::INVALID_PARAM);
  }

  std::string_view event_type = EventTypes::Message;
  if (body.contains("type")) {
    const auto& type_val = body.at("type");
    if (type_val.is_string()) {
      event_type = type_val.get_ref<const std::string&>();
    } else if (!type_val.is_null()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Event 'type' must be a string", Codes::BAD_JSON);
    }
  }

  std::optional<std::string> state_key;
  if (body.contains("state_key") && !body.at("state_key").is_null()) {
    const auto& sk_val = body.at("state_key");
    if (!sk_val.is_string()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Event 'state_key' must be a string", Codes::BAD_JSON);
    }
    state_key = sk_val.get<std::string>();
  }

  const UserID target_user =
      UserID::from_string(user_id_val.get_ref<const std::string&>());
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Server notices can only be sent to local users");
  }

  if (!admin_handler_->get_user(target_user).has_value()) {
    throw NotFoundError("User not found");
  }

  const auto event = server_notices_manager_->send_notice(
      target_user.to_string(), body.at("content"), event_type, state_key);
  return {HttpStatus::OK, pcp::Json{{"event_id", event->event_id()}}};
}

ServletResult SendServerNoticeServlet::on_POST(SynapseRequest& request) {
  const Requester requester = authenticate_requester(*auth_, request).first;
  return do_send(request, requester, std::nullopt);
}

ServletResult SendServerNoticeServlet::on_PUT(SynapseRequest& request) {
  const std::string txn_id = capture_or_empty(request, "txn_id");
  const Requester requester = authenticate_requester(*auth_, request).first;
  pcp::logging::set_tag("txn_id", txn_id);
  return txns_->fetch_or_execute_request(
      request, requester,
      [this, &request, &requester, &txn_id]() {
        return do_send(request, requester, txn_id);
      });
}

// ============================================================================
// UserMediaStatisticsRestServlet (synapse/rest/admin/statistics.py:40)
// ============================================================================

UserMediaStatisticsRestServlet::UserMediaStatisticsRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/statistics/users/media$");
}

ServletResult UserMediaStatisticsRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  static const std::vector<std::string> kAllowedOrderBy = {
      std::string(pcp::storage::main::user_sort_order_to_string(
          pcp::storage::main::UserSortOrder::MEDIA_LENGTH)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          pcp::storage::main::UserSortOrder::MEDIA_COUNT)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          pcp::storage::main::UserSortOrder::USER_ID)),
      std::string(pcp::storage::main::user_sort_order_to_string(
          pcp::storage::main::UserSortOrder::DISPLAYNAME)),
  };

  const std::string order_by =
      parse_string(request, "order_by",
                   std::string(pcp::storage::main::user_sort_order_to_string(
                       pcp::storage::main::UserSortOrder::USER_ID)),
                   false, kAllowedOrderBy)
          .value_or("user_id");

  const std::int64_t start = parse_integer(request, "from", 0).value_or(0);
  const std::int64_t limit = parse_integer(request, "limit", 100).value_or(100);
  const std::int64_t from_ts = parse_integer(request, "from_ts", 0).value_or(0);
  const auto until_ts = parse_integer(request, "until_ts");

  if (until_ts.has_value() && *until_ts <= from_ts) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Query parameter until_ts must be greater than from_ts.",
        Codes::INVALID_PARAM);
  }

  const auto search_term = parse_string(request, "search_term");
  if (search_term.has_value() && search_term->empty()) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Query parameter search_term cannot be an empty string.",
        Codes::INVALID_PARAM);
  }

  const Direction direction =
      parse_enum<Direction>(request, "dir",
                            std::optional<Direction>(Direction::FORWARDS))
          .value_or(Direction::FORWARDS);

  auto [users_media, total] = store_->stats->get_users_media_usage_paginate(
      start, limit, std::optional<std::int64_t>(from_ts), until_ts, order_by,
      direction, search_term);

  pcp::Json users_json = pcp::Json::array();
  users_json.reserve(users_media.size());
  for (const auto& row : users_media) {
    users_json.push_back(pcp::Json{
        {"user_id", row.user_id},
        {"displayname", opt_str_to_json(row.displayname)},
        {"media_count", row.media_count},
        {"media_length", row.media_length},
    });
  }

  pcp::Json ret = {
      {"users", std::move(users_json)},
      {"total", total},
  };
  if ((start + limit) < total) {
    ret["next_token"] =
        start + static_cast<std::int64_t>(users_media.size());
  }

  return std::make_pair(HttpStatus::OK, std::move(ret));
}

// ============================================================================
// LargestRoomsStatistics (synapse/rest/admin/statistics.py:110)
// ============================================================================

LargestRoomsStatistics::LargestRoomsStatistics(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      storage_controllers_(hs.get_storage_controllers()) {
  PATTERN = admin_patterns("/statistics/database/rooms$");
}

ServletResult LargestRoomsStatistics::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const auto room_sizes =
      storage_controllers_->stats->get_room_db_size_estimate();

  pcp::Json rooms_json = pcp::Json::array();
  rooms_json.reserve(room_sizes.size());
  for (const auto& [room_id, size] : room_sizes) {
    rooms_json.push_back(pcp::Json{
        {"room_id", room_id},
        {"estimated_size", size},
    });
  }

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"rooms", std::move(rooms_json)}});
}

// ============================================================================
// ExperimentalFeaturesRestServlet
// (synapse/rest/admin/experimental_features.py:56)
// ============================================================================

ExperimentalFeaturesRestServlet::ExperimentalFeaturesRestServlet(
    pcp::HomeServer& hs)
    : hs_(hs), auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/experimental_features/(?P<user_id>[^/]*)$");
}

ServletResult ExperimentalFeaturesRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  const UserID target_user = UserID::from_string(user_id);
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "User must be local to check what experimental features are enabled.");
  }

  const auto enabled_features =
      store_->experimental_features->list_enabled_features(user_id);

  pcp::Json user_features = pcp::Json::object();
  for (const auto feature : pcp::storage::main::ALL_EXPERIMENTAL_FEATURES) {
    const std::string feature_key(
        pcp::storage::main::experimental_feature_to_string(feature));
    user_features[feature_key] = enabled_features.contains(feature_key);
  }

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"features", std::move(user_features)}});
}

ServletResult ExperimentalFeaturesRestServlet::on_PUT(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const pcp::Json body = parse_json_object_from_request(request);

  const std::string user_id = capture_or_empty(request, "user_id");
  const UserID target_user = UserID::from_string(user_id);
  if (!hs_.is_mine(target_user)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "User must be local to enable experimental features.");
  }

  if (!body.contains("features") || !json_truthy(body.at("features")) ||
      !body.at("features").is_object()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "You must provide features to set.");
  }

  const auto& features = body.at("features");
  std::map<pcp::storage::main::ExperimentalFeature, bool> validated_features;
  for (const auto& [feature_name, enabled_val] : features.items()) {
    const auto parsed_feature =
        pcp::storage::main::experimental_feature_from_string(feature_name);
    if (!parsed_feature.has_value()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'" + feature_name +
                             "' is not recognised as a valid experimental "
                             "feature.");
    }
    validated_features[*parsed_feature] = json_truthy(enabled_val);
  }

  store_->experimental_features->set_features_for_user(user_id,
                                                        validated_features);

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// Регистрация сервлетов Module 3 (ops)
// ============================================================================

void register_ops_servlets(pcp::HomeServer& hs, HttpServer& http_server) {
  std::make_shared<ListDestinationsRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<DestinationRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<DestinationMembershipRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<DestinationResetConnectionRestServlet>(hs)->register_servlet(
      http_server);

  std::make_shared<BackgroundUpdateEnabledRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<BackgroundUpdateRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<BackgroundUpdateStartJobRestServlet>(hs)->register_servlet(
      http_server);

  std::make_shared<ListRegistrationTokensRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<NewRegistrationTokenRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<RegistrationTokenRestServlet>(hs)->register_servlet(
      http_server);

  std::make_shared<ScheduledTasksRestServlet>(hs)->register_servlet(
      http_server);

  std::make_shared<ServerAnnouncementsRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<ServerAnnouncementRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<SendServerAnnouncementRestServlet>(hs)->register_servlet(
      http_server);

  std::make_shared<SendServerNoticeServlet>(hs)->register_servlet(http_server);

  std::make_shared<UserMediaStatisticsRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<LargestRoomsStatistics>(hs)->register_servlet(http_server);

  std::make_shared<ExperimentalFeaturesRestServlet>(hs)->register_servlet(
      http_server);

  ops_logger()->debugf("Registered %d ops admin servlets", 18);
}

void register_ops_servlets(pcp::HomeServer& hs, JsonResource& http_server) {
  register_ops_servlets(hs, static_cast<HttpServer&>(http_server));
}

namespace ops {

void register_servlets(pcp::HomeServer& hs, HttpServer& http_server) {
  register_ops_servlets(hs, http_server);
}

void register_servlets(pcp::HomeServer& hs, JsonResource& http_server) {
  register_ops_servlets(hs, http_server);
}

}  // namespace ops

// ============================================================================
// Регистрация клиентских/административных сервлетов
// (перевод synapse/rest/admin/__init__.py: register_servlets_for_client_rest_resource)
// ============================================================================

void register_servlets_for_client_rest_resource(pcp::HomeServer& hs,
                                                HttpServer& http_server) {
  const bool auth_delegated = hs.config().mas.enabled;

  std::make_shared<WhoisRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<PurgeHistoryStatusRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<PurgeHistoryRestServlet>(hs)->register_servlet(http_server);

  // Следующие ресурсы могут выполняться только на главном процессе.
  if (!hs.config().worker.worker_app.has_value()) {
    std::make_shared<DeactivateAccountRestServlet>(hs)->register_servlet(
        http_server);
    if (!auth_delegated) {
      std::make_shared<ResetPasswordRestServlet>(hs)->register_servlet(
          http_server);
    }
  }

  std::make_shared<SearchUsersRestServlet>(hs)->register_servlet(http_server);
  if (!auth_delegated) {
    std::make_shared<UserRegisterServlet>(hs)->register_servlet(http_server);
    std::make_shared<AccountValidityRenewServlet>(hs)->register_servlet(
        http_server);
  }

  // Регистрируем медиа-репозиторий, если он загружен на этом процессе;
  // иначе — только read-only сервлет списка медиа комнаты.
  if (hs.config().media.can_load_media_repo) {
    register_servlets_for_media_repo(hs, http_server);
  } else {
    std::make_shared<ListMediaInRoom>(hs)->register_servlet(http_server);
  }
}

void register_servlets_for_client_rest_resource(pcp::HomeServer& hs,
                                                JsonResource& http_server) {
  register_servlets_for_client_rest_resource(
      hs, static_cast<HttpServer&>(http_server));
}

// ============================================================================
// Полная регистрация всех Admin API сервлетов
// (перевод synapse/rest/admin/__init__.py:281-361 register_servlets)
// ============================================================================

void register_admin_servlets(pcp::HomeServer& hs, HttpServer& http_server) {
  std::make_shared<RoomRestServlet>(hs)->register_servlet(http_server);

  // Административные сервлеты ниже могут не работать на воркерах.
  if (hs.config().worker.worker_app.has_value()) {
    std::make_shared<UserRestServletV2Get>(hs)->register_servlet(http_server);
    return;
  }

  const bool auth_delegated = hs.config().mas.enabled;

  register_servlets_for_client_rest_resource(hs, http_server);
  std::make_shared<BlockRoomRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<ListRoomRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomStateRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomRestV2Servlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomMembersRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<DeleteRoomStatusByDeleteIdRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<DeleteRoomStatusByRoomIdRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<JoinRoomAliasServlet>(hs)->register_servlet(http_server);
  std::make_shared<VersionServlet>(hs)->register_servlet(http_server);
  if (!auth_delegated) {
    std::make_shared<UserAdminServlet>(hs)->register_servlet(http_server);
  }
  std::make_shared<UserJoinedRoomsRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<UserMembershipsRestServlet>(hs)->register_servlet(
      http_server);
  if (!auth_delegated) {
    std::make_shared<UserTokenRestServlet>(hs)->register_servlet(http_server);
  }
  std::make_shared<UserRestServletV2>(hs)->register_servlet(http_server);
  std::make_shared<UsersRestServletV2>(hs)->register_servlet(http_server);
  std::make_shared<UsersRestServletV3>(hs)->register_servlet(http_server);
  std::make_shared<UserMediaStatisticsRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<LargestRoomsStatistics>(hs)->register_servlet(http_server);
  std::make_shared<EventReportDetailRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<EventReportsRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<UserReportsRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<UserReportDetailRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<AccountDataRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<PushersRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<MakeRoomAdminRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<ShadowBanRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<ForwardExtremitiesRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<RoomEventContextServlet>(hs)->register_servlet(http_server);
  std::make_shared<RateLimitRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<UsernameAvailableRestServlet>(hs)->register_servlet(
      http_server);
  if (!auth_delegated) {
    std::make_shared<ListRegistrationTokensRestServlet>(hs)->register_servlet(
        http_server);
    std::make_shared<NewRegistrationTokenRestServlet>(hs)->register_servlet(
        http_server);
    std::make_shared<RegistrationTokenRestServlet>(hs)->register_servlet(
        http_server);
  }
  std::make_shared<DestinationMembershipRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<DestinationResetConnectionRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<DestinationRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<ListDestinationsRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<RoomMessagesRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomTimestampToEventRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<UserReplaceMasterCrossSigningKeyRestServlet>(hs)
      ->register_servlet(http_server);
  std::make_shared<UserByExternalId>(hs)->register_servlet(http_server);
  std::make_shared<UserByThreePid>(hs)->register_servlet(http_server);
  std::make_shared<RedactUser>(hs)->register_servlet(http_server);
  std::make_shared<RedactUserStatus>(hs)->register_servlet(http_server);
  std::make_shared<UserInvitesCount>(hs)->register_servlet(http_server);
  std::make_shared<UserJoinedRoomCount>(hs)->register_servlet(http_server);

  std::make_shared<DeviceRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<DevicesRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<DeleteDevicesRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<SendServerNoticeServlet>(hs)->register_servlet(http_server);
  std::make_shared<ServerAnnouncementsRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<ServerAnnouncementRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<SendServerAnnouncementRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<BackgroundUpdateEnabledRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<BackgroundUpdateRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<BackgroundUpdateStartJobRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<ExperimentalFeaturesRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<SuspendAccountRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<ScheduledTasksRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<AdminRoomHierarchy>(hs)->register_servlet(http_server);
  std::make_shared<EventRestServlet>(hs)->register_servlet(http_server);
}

void register_admin_servlets(pcp::HomeServer& hs, JsonResource& http_server) {
  register_admin_servlets(hs, static_cast<HttpServer&>(http_server));
}

void register_servlets(pcp::HomeServer& hs, HttpServer& http_server) {
  register_admin_servlets(hs, http_server);
}

void register_servlets(pcp::HomeServer& hs, JsonResource& http_server) {
  register_admin_servlets(hs, http_server);
}

}  // namespace pcp::rest::admin
