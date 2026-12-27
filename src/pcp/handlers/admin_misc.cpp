#include "pcp/handlers/admin_misc.hpp"

#include "pcp/api/presence.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/matrixfederationclient.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/media_repository.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"
#include "pcp/storage/databases/main/user_directory.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <chrono>
#include <cmath>
#include <future>
#include <random>
#include <stdexcept>
#include <thread>
#include <variant>

namespace pcp::handlers {

namespace {

using pcp::api::AccountDataTypes;
using pcp::api::Codes;
using pcp::api::Direction;
using pcp::api::EduTypes;
using pcp::api::EventContentFields;
using pcp::api::EventTypes;
using pcp::api::FederationDeniedError;
using pcp::api::GuestAccess;
using pcp::api::HistoryVisibility;
using pcp::api::HttpResponseException;
using pcp::api::HttpStatus;
using pcp::api::JoinRules;
using pcp::api::Membership;
using pcp::api::NotFoundError;
using pcp::api::RequestSendFailed;
using pcp::api::SynapseError;
using pcp::events::EventBase;
using pcp::events::EventPtr;
using pcp::storage::LoggingTransaction;
using pcp::storage::SqlParams;
using pcp::storage::SqlValue;
using pcp::storage::sql_as_int;
using pcp::storage::sql_as_opt_int;
using pcp::storage::sql_as_str;
using pcp::storage::main::EventRedactBehaviour;
using pcp::types::DeviceListUpdates;
using pcp::types::MultiWriterStreamToken;
using pcp::types::Requester;
using pcp::types::RoomAlias;
using pcp::types::RoomStreamToken;
using pcp::types::StateFilter;
using pcp::types::StreamKeyType;
using pcp::types::StreamToken;
using pcp::types::UserID;
using pcp::types::create_requester;

// ============================================================================
// Логгеры подсистем (имена строго совпадают с upstream Synapse)
// ============================================================================

std::shared_ptr<pcp::logging::Logger> admin_logger() {
  return pcp::logging::get_logger("synapse.handlers.admin");
}

std::shared_ptr<pcp::logging::Logger> appservice_logger() {
  return pcp::logging::get_logger("synapse.handlers.appservice");
}

std::shared_ptr<pcp::logging::Logger> stats_logger() {
  return pcp::logging::get_logger("synapse.handlers.stats");
}

std::shared_ptr<pcp::logging::Logger> reports_logger() {
  return pcp::logging::get_logger("synapse.handlers.reports");
}

std::shared_ptr<pcp::logging::Logger> announcements_logger() {
  return pcp::logging::get_logger("synapse.handlers.server_announcements");
}

std::shared_ptr<pcp::logging::Logger> worker_lock_logger() {
  return pcp::logging::get_logger("synapse.handlers.worker_lock");
}

std::shared_ptr<pcp::logging::Logger> matrixrtc_logger() {
  return pcp::logging::get_logger("synapse.handlers.matrixrtc_livekit");
}

// ============================================================================
// Вспомогательные функции сериализации и проверки принадлежности домену
// ============================================================================

template <typename T>
pcp::Json opt_to_json(const std::optional<T>& value) {
  if (value.has_value()) {
    return pcp::Json(*value);
  }
  return nullptr;
}

bool default_is_mine_id(std::string_view id, std::string_view server_name) {
  if (server_name.empty()) {
    return false;
  }
  try {
    return pcp::types::get_domain_from_id(id) == server_name;
  } catch (const std::exception&) {
    return false;
  }
}

pcp::api::RatelimitRequester to_ratelimit_requester(const Requester& requester) {
  pcp::api::RatelimitRequester out;
  out.user_id = requester.user_id;
  out.authenticated_entity = requester.authenticated_entity;
  out.app_service_id = requester.app_service_id;
  return out;
}

// ============================================================================
// Адаптеры VisibilityStorage и RatelimitStoreInterface поверх DataStore
// ============================================================================

class AdminVisibilityAdapter final : public pcp::VisibilityStorage {
 public:
  AdminVisibilityAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<pcp::storage::controllers::StorageControllers>
          storage_controllers)
      : store_(std::move(store)),
        storage_controllers_(std::move(storage_controllers)) {}

  const pcp::util::Clock& clock() const override { return store_->clock(); }

  bool msc4354_enabled() const noexcept override {
    if (store_ != nullptr && store_->config_ptr() != nullptr) {
      return store_->config_ptr()->experimental.msc4354_enabled;
    }
    return false;
  }

  pcp::AdminClientConfig get_admin_client_config_for_user(
      std::string_view user_id) const override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    const auto data =
        store_->account_data->get_global_account_data_by_type_for_user(
            std::string(user_id),
            std::string(AccountDataTypes::SYNAPSE_ADMIN_CLIENT_CONFIG));
    return pcp::AdminClientConfig::from_account_data(data);
  }

  bool is_server_admin(std::string_view user_id) const override {
    if (!store_ || !store_->registration) {
      return false;
    }
    return store_->registration->is_server_admin(std::string(user_id));
  }

  std::unordered_set<std::string> ignored_users(
      std::string_view user_id) const override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    const auto s = store_->account_data->ignored_users(std::string(user_id));
    return std::unordered_set<std::string>(s.begin(), s.end());
  }

  std::unordered_set<std::string> ignored_by(
      std::string_view user_id) const override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    const auto s = store_->account_data->ignored_by(std::string(user_id));
    return std::unordered_set<std::string>(s.begin(), s.end());
  }

  std::unordered_map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids) const override {
    if (!store_ || !store_->user_erasure) {
      return {};
    }
    const auto m = store_->user_erasure->are_users_erased(user_ids);
    return std::unordered_map<std::string, bool>(m.begin(), m.end());
  }

  pcp::types::RetentionPolicy get_retention_policy_for_room(
      std::string_view room_id) const override {
    if (!store_ || !store_->room) {
      return {};
    }
    return store_->room->get_retention_policy_for_room(std::string(room_id));
  }

  bool is_partial_state_room(std::string_view room_id) const override {
    if (!store_ || !store_->room) {
      return false;
    }
    return store_->room->is_partial_state_room(std::string(room_id));
  }

  std::unordered_set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      std::string_view room_id) const override {
    if (!storage_controllers_ || !storage_controllers_->state) {
      return {};
    }
    const auto hosts =
        storage_controllers_->state
            ->get_current_hosts_in_room_or_partial_state_approximation(
                std::string(room_id));
    return std::unordered_set<std::string>(hosts.begin(), hosts.end());
  }

  std::unordered_map<std::string, EventPtr> get_events(
      const std::vector<std::string>& event_ids,
      bool get_prev_content) const override {
    if (!store_ || !store_->events_worker) {
      return {};
    }
    return store_->events_worker->get_events(
        event_ids, EventRedactBehaviour::redact, get_prev_content);
  }

  std::unordered_map<std::string, pcp::types::StateMap<EventPtr>>
  get_state_for_events(const std::vector<std::string>& event_ids,
                       const StateFilter& state_filter) const override {
    if (!storage_controllers_ || !storage_controllers_->state) {
      return {};
    }
    return storage_controllers_->state->get_state_for_events(event_ids,
                                                             state_filter);
  }

  std::unordered_map<std::string, pcp::types::StateMap<std::string>>
  get_state_ids_for_events(const std::vector<std::string>& event_ids,
                           const StateFilter& state_filter) const override {
    if (!storage_controllers_ || !storage_controllers_->state) {
      return {};
    }
    return storage_controllers_->state->get_state_ids_for_events(event_ids,
                                                                 state_filter);
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
};

class ReportsRatelimitAdapter final : public pcp::api::RatelimitStoreInterface {
 public:
  explicit ReportsRatelimitAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_id(
      const std::string& as_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    auto svc = store_->appservice->get_app_service_by_id(as_id);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{svc->id, svc->rate_limited};
  }

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_user_id(
      const std::string& user_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    auto svc = store_->appservice->get_app_service_by_user_id(user_id);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{svc->id, svc->rate_limited};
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
    pcp::api::UserRatelimitOverride out;
    if (ov->messages_per_second.has_value()) {
      out.messages_per_second = static_cast<double>(*ov->messages_per_second);
    }
    out.burst_count = ov->burst_count;
    return out;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// Сериализует LocalMedia в JSON в точном соответствии с attr.asdict(LocalMedia).
pcp::Json local_media_to_json(const pcp::storage::main::LocalMedia& media) {
  return pcp::Json{
      {"media_id", media.media_id},
      {"media_type", opt_to_json(media.media_type)},
      {"media_length", opt_to_json(media.media_length)},
      {"upload_name", opt_to_json(media.upload_name)},
      {"created_ts", media.created_ts},
      {"url_cache", opt_to_json(media.url_cache)},
      {"last_access_ts", opt_to_json(media.last_access_ts)},
      {"quarantined_by", opt_to_json(media.quarantined_by)},
      {"safe_from_quarantine", media.safe_from_quarantine},
      {"user_id", opt_to_json(media.user_id)},
      {"authenticated", opt_to_json(media.authenticated)},
      {"sha256", opt_to_json(media.sha256)},
  };
}

// ============================================================================
// Хелперы WorkerLocksHandler (случайный джиттер и обёртка освобождения блокировок)
// ============================================================================

double random_jitter_factor() {
  thread_local std::mt19937_64 rng(std::random_device{}());
  std::uniform_real_distribution<double> dist(0.9, 1.1);
  return dist(rng);
}

// Контрольный блок алиасинга std::shared_ptr<Lock>: при сбросе последней ссылки
// из ScopedLock гарантирует вызов Lock::release() и последующую рассылку
// notify_lock_released + on_new_replication_data.
struct SingleLockReleaseBridge {
  std::shared_ptr<pcp::storage::main::Lock> inner;
  std::function<void()> on_release;

  ~SingleLockReleaseBridge() {
    try {
      if (inner) {
        inner->release();
      }
    } catch (...) {
    }
    try {
      if (on_release) {
        on_release();
      }
    } catch (...) {
    }
  }
};

// Контрольный блок для MultiLockGuard: освобождает все блокировки и уведомляет
// обо всех снятых парах (lock_name, lock_key) после сброса всех ссылок.
struct MultiLockReleaseBridge {
  std::vector<std::shared_ptr<pcp::storage::main::Lock>> inner_locks;
  std::function<void()> on_release;

  ~MultiLockReleaseBridge() {
    for (auto& lk : inner_locks) {
      try {
        if (lk) {
          lk->release();
        }
      } catch (...) {
      }
    }
    try {
      if (on_release) {
        on_release();
      }
    } catch (...) {
    }
  }
};

// ============================================================================
// Ошибки MatrixRTC LiveKit (synapse/handlers/matrixrtc_livekit.py:60-78)
// ============================================================================

SynapseError matrixrtc_forbidden_error() {
  // Намеренно обобщённое сообщение, не раскрывающее, чья проверка членства не прошла.
  return SynapseError(
      HttpStatus::FORBIDDEN,
      "Access to this room is not permitted",
      Codes::FORBIDDEN);
}

SynapseError matrixrtc_bad_gateway_error() {
  return SynapseError(
      HttpStatus::BAD_GATEWAY,
      "Unable to reach the specified homeserver",
      Codes::UNKNOWN);
}

// Извлекает строковое значение из JSON-объекта события состояния (или nullopt).
std::optional<std::string> json_opt_string(const pcp::Json& obj,
                                           std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || !it->is_string()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

}  // namespace

// ============================================================================
// 2. AdminHandler (synapse/handlers/admin.py)
// ============================================================================

AdminHandler::AdminHandler(Dependencies deps)
    : config_(deps.config),
      server_name_(std::move(deps.server_name)),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      clock_(std::move(deps.clock)),
      task_scheduler_(std::move(deps.task_scheduler)),
      visibility_storage_(std::move(deps.visibility_storage)),
      get_devices_by_user_(std::move(deps.get_devices_by_user)),
      create_and_send_nonmember_event_(
          std::move(deps.create_and_send_nonmember_event)),
      paginate_room_events_(std::move(deps.paginate_room_events)),
      is_mine_id_(std::move(deps.is_mine_id)) {
  if (server_name_.empty()) {
    if (config_ != nullptr) {
      server_name_ = config_->server.server_name;
    } else if (store_ != nullptr) {
      server_name_ = store_->server_name();
    }
  }
  if (config_ != nullptr) {
    msc3866_enabled_ = config_->experimental.msc3866.enabled;
  } else if (store_ != nullptr && store_->config_ptr() != nullptr) {
    msc3866_enabled_ = store_->config_ptr()->experimental.msc3866.enabled;
  }

  if (task_scheduler_) {
    task_scheduler_->register_action(
        [this](const pcp::util::ScheduledTask& task) {
          return _redact_all_events(task);
        },
        std::string(REDACT_ALL_EVENTS_ACTION_NAME));
  }
}

bool AdminHandler::is_mine_id(std::string_view id) const {
  if (is_mine_id_) {
    return is_mine_id_(id);
  }
  return default_is_mine_id(id, server_name_);
}

const pcp::VisibilityStorage& AdminHandler::visibility_storage() const {
  if (!visibility_storage_) {
    visibility_storage_ =
        std::make_shared<AdminVisibilityAdapter>(store_, storage_controllers_);
  }
  return *visibility_storage_;
}

std::optional<pcp::util::ScheduledTask> AdminHandler::get_redact_task(
    const std::string& redact_id) {
  if (!task_scheduler_) {
    return std::nullopt;
  }
  auto task = task_scheduler_->get_task(redact_id);
  if (task.has_value() && task->action == REDACT_ALL_EVENTS_ACTION_NAME) {
    return task;
  }
  return std::nullopt;
}

pcp::Json AdminHandler::get_whois(const UserID& user) {
  pcp::Json connections = pcp::Json::array();
  if (store_ && store_->client_ips) {
    const auto sessions = store_->client_ips->get_user_ip_and_agents(user);
    for (const auto& session : sessions) {
      connections.push_back(pcp::Json{
          {"ip", session.ip},
          {"last_seen", session.last_seen},
          {"user_agent", session.user_agent},
      });
    }
  }

  return pcp::Json{
      {"user_id", user.to_string()},
      {"devices",
       pcp::Json{
           {"",
            pcp::Json{
                {"sessions",
                 pcp::Json::array({pcp::Json{{"connections", connections}}})},
            }},
       }},
  };
}

std::optional<pcp::Json> AdminHandler::get_user(const UserID& user) {
  if (!store_ || !store_->registration) {
    return std::nullopt;
  }

  const std::string user_str = user.to_string();
  const auto user_info = store_->registration->get_user_by_id(user_str);
  if (!user_info.has_value()) {
    return std::nullopt;
  }

  pcp::Json user_info_dict = {
      {"name", user_str},
      {"admin", user_info->is_admin},
      {"deactivated", user_info->is_deactivated},
      {"locked", user_info->locked},
      {"shadow_banned", user_info->is_shadow_banned},
      {"creation_ts", user_info->creation_ts},
      {"appservice_id", opt_to_json(user_info->appservice_id)},
      {"consent_server_notice_sent",
       opt_to_json(user_info->consent_server_notice_sent)},
      {"consent_version", opt_to_json(user_info->consent_version)},
      {"consent_ts", opt_to_json(user_info->consent_ts)},
      {"user_type", opt_to_json(user_info->user_type)},
      {"is_guest", user_info->is_guest},
      {"suspended", user_info->suspended},
  };

  if (msc3866_enabled_) {
    // Поле approved включается только при активной поддержке MSC3866.
    user_info_dict["approved"] = user_info->approved;
  }

  // Профиль пользователя.
  pcp::storage::ProfileInfo profile;
  if (store_->profile) {
    profile = store_->profile->get_profileinfo(user);
  }
  user_info_dict["displayname"] = opt_to_json(profile.display_name);
  user_info_dict["avatar_url"] = opt_to_json(profile.avatar_url);

  // Сторонние идентификаторы (3PID).
  pcp::Json threepids_json = pcp::Json::array();
  for (const auto& t : store_->registration->user_get_threepids(user_str)) {
    threepids_json.push_back(pcp::Json{
        {"medium", t.medium},
        {"address", t.address},
        {"validated_at", t.validated_at},
        {"added_at", t.added_at},
    });
  }
  user_info_dict["threepids"] = std::move(threepids_json);

  // Внешние идентификаторы (SSO external_ids).
  pcp::Json external_ids_json = pcp::Json::array();
  for (const auto& [auth_provider, external_id] :
       store_->registration->get_external_ids_by_user(user_str)) {
    external_ids_json.push_back(pcp::Json{
        {"auth_provider", auth_provider},
        {"external_id", external_id},
    });
  }
  user_info_dict["external_ids"] = std::move(external_ids_json);

  // Статус стирания и последняя активность.
  const bool erased =
      store_->user_erasure ? store_->user_erasure->is_user_erased(user_str)
                           : false;
  user_info_dict["erased"] = erased;

  std::optional<std::int64_t> last_seen_ts;
  if (store_->client_ips) {
    last_seen_ts = store_->client_ips->get_last_seen_for_user_id(user_str);
  }
  user_info_dict["last_seen_ts"] = opt_to_json(last_seen_ts);

  return user_info_dict;
}

AdminPaginateEventsResult AdminHandler::paginate_room_events_forwards(
    const std::string& room_id,
    const RoomStreamToken& from_key,
    const RoomStreamToken& to_key,
    std::int64_t limit) {
  if (paginate_room_events_) {
    return paginate_room_events_(room_id, from_key, to_key, limit,
                                 Direction::FORWARDS);
  }

  // Встроенный SQL-фоллбэк топологической пагинации вперёд без подключения main/stream.hpp.
  if (!store_ || !store_->events_worker) {
    return {};
  }

  const std::int64_t from_topo = from_key.topological.value_or(0);
  const std::int64_t from_stream = from_key.stream;
  const std::int64_t to_stream = to_key.stream;
  const std::int64_t safe_limit = std::max<std::int64_t>(0, limit);

  struct RowInfo {
    std::string event_id;
    std::int64_t topological_ordering = 0;
    std::int64_t stream_ordering = 0;
  };

  const auto rows = store_->db_pool().run_interaction(
      "admin_paginate_room_events_forwards",
      [&](LoggingTransaction& txn) {
        constexpr std::string_view kSql = R"SQL(
            SELECT e.event_id, e.topological_ordering, e.stream_ordering
            FROM events AS e
            LEFT JOIN rejections AS r USING (event_id)
            WHERE e.room_id = ?
              AND NOT e.outlier
              AND r.event_id IS NULL
              AND (e.topological_ordering > ?
                   OR (e.topological_ordering = ? AND e.stream_ordering > ?))
              AND e.stream_ordering <= ?
            ORDER BY e.topological_ordering ASC, e.stream_ordering ASC
            LIMIT ?
        )SQL";
        txn.execute(kSql, SqlParams{
                              SqlValue(room_id),
                              SqlValue(from_topo),
                              SqlValue(from_topo),
                              SqlValue(from_stream),
                              SqlValue(to_stream),
                              SqlValue(safe_limit + 1),
                          });
        std::vector<RowInfo> out;
        for (const auto& r : txn.fetchall()) {
          if (r.size() >= 3) {
            out.push_back(RowInfo{
                .event_id = sql_as_str(r[0]),
                .topological_ordering = sql_as_int(r[1]),
                .stream_ordering = sql_as_int(r[2]),
            });
          }
        }
        return out;
      });

  AdminPaginateEventsResult res;
  res.limited = static_cast<std::int64_t>(rows.size()) > safe_limit;
  const std::size_t count =
      res.limited ? static_cast<std::size_t>(safe_limit) : rows.size();

  std::vector<std::string> event_ids;
  event_ids.reserve(count);
  for (std::size_t i = 0; i < count; ++i) {
    event_ids.push_back(rows[i].event_id);
  }

  if (count > 0) {
    res.next_token = RoomStreamToken(rows[count - 1].stream_ordering,
                                     rows[count - 1].topological_ordering);
  } else {
    res.next_token = to_key;
  }

  res.events = store_->events_worker->get_events_as_list(
      event_ids, EventRedactBehaviour::redact, /*get_prev_content=*/true);
  return res;
}

std::vector<pcp::Json> AdminHandler::fetch_devices_for_export(
    const std::string& user_id) {
  if (get_devices_by_user_) {
    return get_devices_by_user_(user_id);
  }
  std::vector<pcp::Json> devices;
  if (!store_ || !store_->devices) {
    return devices;
  }
  const auto dev_map = store_->devices->get_devices_by_user(user_id);
  std::map<std::pair<std::string, std::string>,
           pcp::storage::main::DeviceLastConnectionInfo>
      last_ips;
  if (store_->client_ips) {
    last_ips = store_->client_ips->get_last_client_ip_by_device(user_id);
  }
  devices.reserve(dev_map.size());
  for (const auto& [device_id, rec] : dev_map) {
    pcp::Json entry = {
        {"user_id", rec.user_id},
        {"device_id", rec.device_id},
        {"display_name", opt_to_json(rec.display_name)},
    };
    const auto it = last_ips.find({user_id, device_id});
    if (it != last_ips.end()) {
      entry["last_seen_ip"] = opt_to_json(it->second.ip);
      entry["last_seen_ts"] = opt_to_json(it->second.last_seen);
      entry["last_seen_user_agent"] = opt_to_json(it->second.user_agent);
    }
    devices.push_back(std::move(entry));
  }
  return devices;
}

pcp::Json AdminHandler::export_user_data(const std::string& user_id,
                                         ExfiltrationWriter& writer) {
  auto log = admin_logger();

  // Получаем все комнаты, в которых пользователь состоит или состоял.
  std::vector<std::string> all_memberships;
  all_memberships.reserve(Membership::LIST.size());
  for (const auto m : Membership::LIST) {
    all_memberships.emplace_back(m);
  }

  std::vector<pcp::storage::RoomsForUser> rooms;
  std::set<std::string> rooms_user_has_been_in;
  if (store_ && store_->roommember) {
    rooms = store_->roommember->get_rooms_for_local_user_where_membership_is(
        user_id, all_memberships);
    rooms_user_has_been_in =
        store_->roommember->get_rooms_user_has_been_in(user_id);
  }

  for (std::size_t index = 0; index < rooms.size(); ++index) {
    const auto& room = rooms[index];
    const std::string& room_id = room.room_id;

    log->infof("[%s] Handling room %s, %zu/%zu", user_id.c_str(),
               room_id.c_str(), index + 1, rooms.size());

    if (store_ && store_->roommember &&
        store_->roommember->did_forget(user_id, room_id)) {
      log->infof("[%s] User forgot room %s, ignoring", user_id.c_str(),
                 room_id.c_str());
      continue;
    }

    if (!rooms_user_has_been_in.contains(room_id)) {
      // Если пользователь никогда не входил в комнату, фильтрация событий ничего
      // не вернёт — обрабатываем приглашения и стуки (knock) отдельно.
      if (room.membership == Membership::INVITE && store_ &&
          store_->events_worker) {
        auto invite = store_->events_worker->get_event(
            room.event_id, EventRedactBehaviour::redact,
            /*get_prev_content=*/false, /*allow_rejected=*/false,
            /*allow_none=*/true);
        if (invite) {
          const auto invited_state =
              invite->unsigned_data().invite_room_state().value_or(
                  std::vector<pcp::Json>{});
          writer.write_invite(room_id, invite, invited_state);
        }
      }

      if (room.membership == Membership::KNOCK && store_ &&
          store_->events_worker) {
        auto knock = store_->events_worker->get_event(
            room.event_id, EventRedactBehaviour::redact,
            /*get_prev_content=*/false, /*allow_rejected=*/false,
            /*allow_none=*/true);
        if (knock) {
          const auto knock_state =
              knock->unsigned_data().knock_room_state().value_or(
                  std::vector<pcp::Json>{});
          writer.write_knock(room_id, knock, knock_state);
        }
      }
      continue;
    }

    // Ограничиваем выборку моментом последнего участия пользователя в комнате.
    std::int64_t stream_ordering = room.event_pos.stream;
    if (room.membership == Membership::JOIN && store_) {
      stream_ordering = store_->get_room_max_stream_ordering();
    }

    RoomStreamToken from_key(/*stream=*/0, /*topological=*/0);
    const RoomStreamToken to_key(/*stream=*/stream_ordering);

    // Отслеживаем обработанные события и разрывы (backward extremities),
    // чтобы выгрузить состояние комнаты в точках разрыва.
    std::unordered_set<std::string> written_events;
    std::unordered_map<std::string, std::unordered_set<std::string>>
        event_to_unseen_prevs;
    std::unordered_map<std::string, std::unordered_set<std::string>>
        unseen_to_child_events;

    while (true) {
      auto page = paginate_room_events_forwards(room_id, from_key, to_key, 100);
      if (page.events.empty()) {
        break;
      }

      const auto& last_event = page.events.back();
      const auto last_ordering =
          last_event->internal_metadata().stream_ordering();
      if (!last_ordering.has_value()) {
        throw std::logic_error(
            "Paginated event missing internal_metadata.stream_ordering");
      }
      from_key = RoomStreamToken(*last_ordering, last_event->depth());

      auto filtered_events = pcp::filter_and_transform_events_for_client(
          visibility_storage(), user_id, page.events);

      writer.write_events(room_id, filtered_events);

      for (const auto& filtered_event : filtered_events) {
        if (!filtered_event.event) {
          continue;
        }
        const std::string& ev_id = filtered_event.event->event_id();

        // Определяем prev_event_ids, которые ещё не встречались в выгрузке.
        std::unordered_set<std::string> unseen_events;
        for (const auto& prev_id : filtered_event.event->prev_event_ids()) {
          if (!written_events.contains(prev_id)) {
            unseen_events.insert(prev_id);
          }
        }
        if (!unseen_events.empty()) {
          for (const auto& unseen : unseen_events) {
            unseen_to_child_events[unseen].insert(ev_id);
          }
          event_to_unseen_prevs[ev_id] = std::move(unseen_events);
        }

        // Если текущее событие было чьим-то unseen prev_event, удаляем его из ожидающих.
        if (auto it = unseen_to_child_events.find(ev_id);
            it != unseen_to_child_events.end()) {
          for (const auto& child_id : it->second) {
            if (auto cit = event_to_unseen_prevs.find(child_id);
                cit != event_to_unseen_prevs.end()) {
              cit->second.erase(ev_id);
            }
          }
          unseen_to_child_events.erase(it);
        }

        written_events.insert(ev_id);
      }

      log->infof("Written %zu events in room %s", written_events.size(),
                 room_id.c_str());
    }

    // Экстремумами считаются события, у которых осталось хотя бы одно невыгруженное prev_event.
    if (storage_controllers_ && storage_controllers_->state) {
      for (const auto& [event_id, unseen_prevs] : event_to_unseen_prevs) {
        if (unseen_prevs.empty()) {
          continue;
        }
        auto state =
            storage_controllers_->state->get_state_for_event(event_id);
        writer.write_state(room_id, event_id, state);
      }
    }
  }

  const UserID parsed_user = UserID::from_string(user_id);

  // Профиль пользователя.
  if (auto profile = get_user(parsed_user); profile.has_value()) {
    writer.write_profile(*profile);
    log->infof("[%s] Written profile", user_id.c_str());
  }

  // Устройства пользователя.
  const auto devices = fetch_devices_for_export(user_id);
  writer.write_devices(devices);
  log->infof("[%s] Written %zu devices", user_id.c_str(), devices.size());

  // Подключения / сессии пользователя.
  const auto whois = get_whois(parsed_user);
  std::vector<pcp::Json> connections_vec;
  if (whois.contains("devices") && whois["devices"].contains("") &&
      whois["devices"][""].contains("sessions") &&
      whois["devices"][""]["sessions"].is_array() &&
      !whois["devices"][""]["sessions"].empty() &&
      whois["devices"][""]["sessions"][0].contains("connections")) {
    const auto& conns = whois["devices"][""]["sessions"][0]["connections"];
    if (conns.is_array()) {
      connections_vec.assign(conns.begin(), conns.end());
    }
  }
  writer.write_connections(connections_vec);
  log->infof("[%s] Written %zu connections", user_id.c_str(),
             connections_vec.size());

  // Глобальные и комнатные account_data.
  if (store_ && store_->account_data) {
    const auto global_data =
        store_->account_data->get_global_account_data_for_user(user_id);
    const auto by_room_data =
        store_->account_data->get_room_account_data_for_user(user_id);
    writer.write_account_data("global", global_data);
    for (const auto& [room_id, room_data] : by_room_data) {
      writer.write_account_data(room_id, room_data);
    }
    log->infof("[%s] Written account data for %zu rooms", user_id.c_str(),
               by_room_data.size());
  }

  // Метаданные локальных медиафайлов пользователя (постранично по 100).
  if (store_ && store_->media) {
    constexpr std::int64_t kLimit = 100;
    std::int64_t start = 0;
    while (true) {
      const auto [media_ids, total] =
          store_->media->get_local_media_by_user_paginate(start, kLimit,
                                                          user_id);
      for (const auto& media : media_ids) {
        writer.write_media_id(media.media_id, local_media_to_json(media));
      }

      log->infof("[%s] Written %lld media_ids of %lld", user_id.c_str(),
                 static_cast<long long>(start +
                                        static_cast<std::int64_t>(
                                            media_ids.size())),
                 static_cast<long long>(total));
      if (start + kLimit >= total) {
        break;
      }
      start += kLimit;
    }
  }

  return writer.finished();
}

std::string AdminHandler::start_redact_events(
    const std::string& user_id,
    const std::vector<std::string>& rooms,
    const pcp::Json& requester,
    bool use_admin,
    const std::optional<std::string>& reason,
    std::optional<std::int64_t> before_ts,
    std::optional<std::int64_t> after_ts,
    std::optional<std::int64_t> limit) {
  if (!task_scheduler_) {
    throw SynapseError(HttpStatus::INTERNAL_SERVER_ERROR,
                       "TaskScheduler is not configured");
  }

  const auto active_tasks = task_scheduler_->get_tasks(
      std::vector<std::string>{std::string(REDACT_ALL_EVENTS_ACTION_NAME)},
      user_id,
      std::vector<pcp::util::TaskStatus>{pcp::util::TaskStatus::ACTIVE});

  if (!active_tasks.empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Redact already in progress for user " + user_id);
  }

  const std::int64_t effective_limit =
      (limit.has_value() && *limit != 0) ? *limit : 1000;

  pcp::Json params = {
      {"rooms", rooms},
      {"requester", requester},
      {"user_id", user_id},
      {"use_admin", use_admin},
      {"reason", opt_to_json(reason)},
      {"before_ts", opt_to_json(before_ts)},
      {"after_ts", opt_to_json(after_ts)},
      {"limit", effective_limit},
  };

  const std::string redact_id = task_scheduler_->schedule_task(
      std::string(REDACT_ALL_EVENTS_ACTION_NAME),
      /*resource_id=*/user_id,
      /*timestamp=*/std::nullopt,
      /*params=*/std::move(params));

  admin_logger()->infof("starting redact events with redact_id %s",
                        redact_id.c_str());
  return redact_id;
}

pcp::util::TaskResult AdminHandler::_redact_all_events(
    const pcp::util::ScheduledTask& task) {
  auto log = admin_logger();

  if (!task.params.has_value() || !task.params->is_object()) {
    throw std::invalid_argument("redact_all_events task missing params");
  }
  const auto& params = *task.params;

  if (!params.contains("rooms") || !params["rooms"].is_array() ||
      !params.contains("requester") || !params.contains("user_id") ||
      !params["user_id"].is_string() || !params.contains("limit") ||
      !params["limit"].is_number_integer()) {
    throw std::invalid_argument(
        "redact_all_events task missing required fields");
  }

  const auto rooms = params["rooms"].get<std::vector<std::string>>();
  const Requester admin = Requester::deserialize(params["requester"]);
  const std::string user_id = params["user_id"].get<std::string>();
  const bool use_admin = params.value("use_admin", false);

  // По умолчанию выполняем редакцию от имени самого пользователя, если он локальный
  // и явно не указан флаг use_admin.
  const std::string requester_id =
      (use_admin || !is_mine_id(user_id)) ? admin.user().to_string() : user_id;
  const Requester requester = create_requester(
      requester_id,
      /*access_token_id=*/std::nullopt,
      /*is_guest=*/false,
      /*scope=*/{},
      /*shadow_banned=*/false,
      /*device_id=*/std::nullopt,
      /*app_service_id=*/std::nullopt,
      /*authenticated_entity=*/admin.user().to_string());

  std::optional<std::int64_t> before_ts;
  if (params.contains("before_ts") && params["before_ts"].is_number_integer()) {
    before_ts = params["before_ts"].get<std::int64_t>();
  }
  std::optional<std::int64_t> after_ts;
  if (params.contains("after_ts") && params["after_ts"].is_number_integer()) {
    after_ts = params["after_ts"].get<std::int64_t>();
  }
  std::optional<std::string> reason;
  if (params.contains("reason") && params["reason"].is_string()) {
    reason = params["reason"].get<std::string>();
  }
  const std::int64_t limit = params["limit"].get<std::int64_t>();

  pcp::Json result =
      (task.result.has_value() && task.result->is_object())
          ? *task.result
          : pcp::Json{{"failed_redactions", pcp::Json::object()}};
  if (!result.contains("failed_redactions") ||
      !result["failed_redactions"].is_object()) {
    result["failed_redactions"] = pcp::Json::object();
  }

  const std::vector<std::string> filter_types = {
      std::string(EventTypes::Member),
      std::string(EventTypes::Message),
      std::string(EventTypes::Encrypted),
  };

  for (const auto& room : rooms) {
    if (!store_ || !store_->room || !store_->events_worker) {
      break;
    }
    const auto room_version = store_->room->get_room_version(room);
    const auto event_ids =
        store_->events_worker->get_events_sent_by_user_in_room(
            user_id, room, limit, filter_types, before_ts, after_ts);
    if (event_ids.empty()) {
      continue;
    }

    const auto events = store_->events_worker->get_events_as_list(event_ids);
    for (const auto& event : events) {
      if (!event) {
        continue;
      }

      // Среди событий членства редактируем только события входа (join).
      if (event->type() == EventTypes::Member) {
        const auto& content = event->content();
        if (content.is_object() && !content.empty()) {
          const auto membership = json_opt_string(content, "membership");
          if (!membership.has_value() || *membership != Membership::JOIN) {
            continue;
          }
        }
      }

      // Пропускаем события, для которых уже есть успешная редакция.
      if (store_->relations) {
        const auto relations = store_->relations->get_relations_for_event(
            room, event->event_id(), *event, /*relation_type=*/std::nullopt,
            /*event_type=*/std::string(EventTypes::Redaction));
        if (!relations.events.empty()) {
          continue;
        }
      }

      pcp::Json event_dict = {
          {"type", std::string(EventTypes::Redaction)},
          {"content", reason.has_value() && !reason->empty()
                          ? pcp::Json{{"reason", *reason}}
                          : pcp::Json::object()},
          {"room_id", room},
          {"sender", requester.user_id},
      };
      if (room_version.updated_redaction_rules) {
        event_dict["content"]["redacts"] = event->event_id();
      } else {
        event_dict["redacts"] = event->event_id();
      }

      try {
        std::optional<std::vector<std::string>> prev_state_events;
        if (event->room_version().msc4242_state_dags) {
          prev_state_events = event->try_prev_state_events();
          if (!prev_state_events.has_value()) {
            throw std::logic_error(
                "Parent event of redaction has no `prev_state_events` which "
                "should be impossible as `prev_state_events` is a required "
                "field in MSC4242 rooms");
          }
        }

        if (!create_and_send_nonmember_event_) {
          throw std::runtime_error(
              "EventCreationHandler hook is not configured for AdminHandler");
        }

        // Указываем редактируемое событие в prev_event_ids, чтобы редакция
        // могла пройти даже после кика/бана пользователя.
        (void)create_and_send_nonmember_event_(
            requester, event_dict, /*ratelimit=*/false,
            std::vector<std::string>{event->event_id()}, prev_state_events);
      } catch (const std::exception& ex) {
        log->infof("Redaction of event %s failed due to: %s",
                   event->event_id().c_str(), ex.what());
        result["failed_redactions"][event->event_id()] = ex.what();
        if (task_scheduler_) {
          task_scheduler_->update_task(task.id,
                                       /*timestamp=*/std::nullopt,
                                       /*status=*/std::nullopt,
                                       /*result=*/result);
        }
      }
    }
  }

  return pcp::util::TaskResult{
      .status = pcp::util::TaskStatus::COMPLETE,
      .result = std::move(result),
      .error = std::nullopt,
  };
}

// ============================================================================
// 3. ApplicationServicesHandler (synapse/handlers/appservice.py)
// ============================================================================

pcp::metrics::Counter& appservice_events_processed_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_appservice_events_processed", "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

ApplicationServicesHandler::ApplicationServicesHandler(Dependencies deps)
    : config_(deps.config),
      server_name_(std::move(deps.server_name)),
      store_(std::move(deps.store)),
      clock_(std::move(deps.clock)),
      as_api_(std::move(deps.as_api)),
      scheduler_(std::move(deps.scheduler)),
      event_sources_(std::move(deps.event_sources)),
      get_all_new_event_ids_stream_(
          std::move(deps.get_all_new_event_ids_stream)),
      get_typing_events_as_(std::move(deps.get_typing_events_as)),
      current_presence_for_users_(std::move(deps.current_presence_for_users)),
      bg_runner_(std::move(deps.bg_runner)),
      ephemeral_events_linearizer_(
          "appservice_ephemeral_events", clock_.get(),
          /*max_count=*/1) {
  if (server_name_.empty()) {
    if (config_ != nullptr) {
      server_name_ = config_->server.server_name;
    } else if (store_ != nullptr) {
      server_name_ = store_->server_name();
    }
  }
  const auto* cfg =
      config_ != nullptr
          ? config_
          : (store_ != nullptr ? store_->config_ptr() : nullptr);
  if (cfg != nullptr) {
    should_notify_appservices_ = cfg->worker.should_notify_appservices;
    msc2409_enabled_ = cfg->experimental.msc2409_to_device_messages_enabled;
    msc3202_enabled_ = cfg->experimental.msc3202_transaction_extensions;
    msc3983_enabled_ = cfg->experimental.msc3983_appservice_otk_claims;
    msc3984_enabled_ = cfg->experimental.msc3984_appservice_key_query;
  }
}

ApplicationServicesHandler::~ApplicationServicesHandler() { shutdown(); }

void ApplicationServicesHandler::shutdown() {
  shutting_down_.store(true, std::memory_order_release);
}

bool ApplicationServicesHandler::is_mine_id(std::string_view id) const {
  return default_is_mine_id(id, server_name_);
}

std::vector<pcp::appservice::ApplicationService>
ApplicationServicesHandler::all_runtime_services() const {
  std::vector<pcp::appservice::ApplicationService> out;
  if (!store_ || !store_->appservice) {
    return out;
  }

  const auto& configured = store_->appservice->get_app_services();
  std::lock_guard<std::mutex> lk(services_mutex_);
  out.reserve(configured.size());

  std::unordered_set<std::string> live_ids;
  live_ids.reserve(configured.size());

  for (const auto& cfg_svc : configured) {
    live_ids.insert(cfg_svc.id);
    auto it = runtime_services_.find(cfg_svc.id);
    if (it == runtime_services_.end() || it->second.url != cfg_svc.url ||
        it->second.token != cfg_svc.token ||
        it->second.supports_ephemeral != cfg_svc.supports_ephemeral ||
        it->second.supports_unstable_ephemeral !=
            cfg_svc.supports_unstable_ephemeral ||
        it->second.msc3202_transaction_extensions !=
            cfg_svc.msc3202_transaction_extensions) {
      auto runtime =
          pcp::appservice::ApplicationService::from_config(cfg_svc, clock_.get());
      it = runtime_services_.insert_or_assign(cfg_svc.id, std::move(runtime))
               .first;
    }
    out.push_back(it->second);
  }

  // Удаляем из кэша сервисы, исчезнувшие из хранилища.
  for (auto it = runtime_services_.begin(); it != runtime_services_.end();) {
    if (!live_ids.contains(it->first)) {
      it = runtime_services_.erase(it);
    } else {
      ++it;
    }
  }
  return out;
}

void ApplicationServicesHandler::notify_interested_services(
    const RoomStreamToken& max_room_stream_token) {
  if (shutting_down_.load(std::memory_order_acquire)) {
    return;
  }

  // Используем только минимальный stream_ordering, игнорируя vector clock.
  const std::int64_t current_id = max_room_stream_token.stream;
  const auto services = _get_services_to_notify();
  if (services.empty() || !should_notify_appservices_) {
    return;
  }

  {
    std::lock_guard<std::mutex> lk(notify_mutex_);
    current_max_ = std::max(current_max_, current_id);
    if (is_processing_) {
      return;
    }
    is_processing_ = true;
  }

  auto task = [this, max_room_stream_token]() {
    _notify_interested_services(max_room_stream_token);
  };

  if (bg_runner_) {
    bg_runner_("notify_interested_services", std::move(task));
  } else {
    task();
  }
}

std::pair<std::int64_t,
          std::vector<std::pair<std::string, std::optional<std::int64_t>>>>
ApplicationServicesHandler::fetch_new_event_ids_stream(
    std::int64_t from_id, std::int64_t current_id, std::int64_t limit) {
  if (get_all_new_event_ids_stream_) {
    return get_all_new_event_ids_stream_(from_id, current_id, limit);
  }

  if (!store_) {
    return {current_id, {}};
  }

  // Встроенный SQL-запрос, эквивалентный StreamWorkerStore::get_all_new_event_ids_stream.
  return store_->db_pool().run_interaction(
      "appservice_get_all_new_event_ids_stream",
      [from_id, current_id, limit](LoggingTransaction& txn) {
        constexpr std::string_view kSql =
            "SELECT e.stream_ordering, e.event_id, e.received_ts "
            "FROM events AS e "
            "WHERE ? < e.stream_ordering AND e.stream_ordering <= ? "
            "ORDER BY e.stream_ordering ASC "
            "LIMIT ?";

        const std::int64_t safe_limit = std::max<std::int64_t>(0, limit);
        txn.execute(kSql, SqlParams{SqlValue(from_id), SqlValue(current_id),
                                    SqlValue(safe_limit)});
        const auto rows = txn.fetchall();

        std::int64_t upper_bound = current_id;
        if (static_cast<std::int64_t>(rows.size()) == safe_limit &&
            !rows.empty() && !rows.back().empty()) {
          upper_bound = sql_as_int(rows.back()[0]);
        }

        std::vector<std::pair<std::string, std::optional<std::int64_t>>> out;
        out.reserve(rows.size());
        for (const auto& r : rows) {
          if (r.size() >= 3) {
            out.emplace_back(sql_as_str(r[1]), sql_as_opt_int(r[2]));
          }
        }
        return std::make_pair(upper_bound, std::move(out));
      });
}

void ApplicationServicesHandler::_notify_interested_services(
    const RoomStreamToken& max_room_stream_token) {
  auto log = appservice_logger();
  std::optional<pcp::util::Measure> measure;
  if (clock_) {
    measure.emplace(*clock_, "notify_interested_services", server_name_);
  }

  // На случай прямого вызова _notify_interested_services (например, из тестов).
  {
    std::lock_guard<std::mutex> lk(notify_mutex_);
    current_max_ = std::max(current_max_, max_room_stream_token.stream);
    is_processing_ = true;
  }

  struct ProcessingGuard {
    std::mutex& mtx;
    bool& flag;
    ~ProcessingGuard() {
      std::lock_guard<std::mutex> lk(mtx);
      flag = false;
    }
  } guard{notify_mutex_, is_processing_};

  if (!store_ || !store_->appservice_txns || !store_->events_worker) {
    return;
  }

  std::int64_t upper_bound = -1;
  while (true) {
    std::int64_t target_max = 0;
    {
      std::lock_guard<std::mutex> lk(notify_mutex_);
      target_max = current_max_;
    }
    if (upper_bound >= target_max ||
        shutting_down_.load(std::memory_order_acquire)) {
      break;
    }

    const std::int64_t last_token =
        store_->appservice_txns->get_appservice_last_pos();
    const auto [batch_upper_bound, event_to_ts_vec] =
        fetch_new_event_ids_stream(last_token, target_max, /*limit=*/100);
    upper_bound = batch_upper_bound;

    std::vector<std::string> event_ids;
    std::unordered_map<std::string, std::optional<std::int64_t>>
        event_to_received_ts;
    event_ids.reserve(event_to_ts_vec.size());
    for (const auto& [ev_id, ts] : event_to_ts_vec) {
      event_ids.push_back(ev_id);
      event_to_received_ts.emplace(ev_id, ts);
    }

    const auto events = store_->events_worker->get_events_as_list(
        event_ids, EventRedactBehaviour::redact, /*get_prev_content=*/true);

    // Группируем события по комнатам (порядок внутри комнаты сохраняется).
    std::map<std::string, std::vector<EventPtr>> events_by_room;
    for (const auto& event : events) {
      if (event) {
        events_by_room[event->room_id()].push_back(event);
      }
    }

    auto handle_event = [&](const EventPtr& event) {
      const auto interested_services = _get_services_for_event(event);
      if (interested_services.empty()) {
        return;
      }

      // Перед отправкой события проверяем существование отправителя (и цели
      // для m.room.member), запрашивая AS при необходимости.
      (void)_check_user_exists(event->sender());
      if (event->type() == EventTypes::Member &&
          event->state_key().has_value()) {
        (void)_check_user_exists(*event->state_key());
      }

      bool need_start_scheduler = false;
      {
        std::lock_guard<std::mutex> lk(notify_mutex_);
        if (!started_scheduler_ && scheduler_) {
          started_scheduler_ = true;
          need_start_scheduler = true;
        }
      }
      if (need_start_scheduler) {
        auto start_fn = [this, log]() {
          try {
            scheduler_->start();
          } catch (const std::exception& ex) {
            log->error(std::string("Application Services Failure: ") +
                       ex.what());
          } catch (...) {
            log->error("Application Services Failure");
          }
        };
        if (bg_runner_) {
          bg_runner_("as_scheduler", std::move(start_fn));
        } else {
          start_fn();
        }
      }

      if (scheduler_) {
        for (const auto& service : interested_services) {
          scheduler_->enqueue_for_appservice(service, {event});
        }
      }

      if (clock_) {
        const std::int64_t now = clock_->time_msec();
        const auto it = event_to_received_ts.find(event->event_id());
        if (it != event_to_received_ts.end() && it->second.has_value()) {
          pcp::metrics::event_processing_lag_by_event()
              .labels(pcp::metrics::LabelValues{"appservice_sender", server_name_})
              .observe(static_cast<double>(now - *it->second) / 1000.0);
        }
      }
    };

    // Обрабатываем события по комнатам, изолируя ошибки отдельных комнат.
    for (const auto& [room_id, room_events] : events_by_room) {
      try {
        for (const auto& event : room_events) {
          handle_event(event);
        }
      } catch (const std::exception& ex) {
        log->errorf("Failed handling appservice events for room %s: %s",
                    room_id.c_str(), ex.what());
      }
    }

    store_->appservice_txns->set_appservice_last_pos(upper_bound);

    pcp::metrics::event_processing_positions()
        .labels(pcp::metrics::LabelValues{"appservice_sender", server_name_})
        .set(static_cast<double>(upper_bound));

    appservice_events_processed_counter()
        .labels(pcp::metrics::LabelValues{server_name_})
        .inc(static_cast<double>(events.size()));

    pcp::metrics::event_processing_loop_room_count()
        .labels(pcp::metrics::LabelValues{"appservice_sender", server_name_})
        .inc(static_cast<double>(events_by_room.size()));

    pcp::metrics::event_processing_loop_counter()
        .labels(pcp::metrics::LabelValues{"appservice_sender", server_name_})
        .inc();

    if (!events.empty() && clock_) {
      const std::int64_t now = clock_->time_msec();
      const auto it = event_to_received_ts.find(events.back()->event_id());
      if (it != event_to_received_ts.end() && it->second.has_value()) {
        const std::int64_t ts = *it->second;
        pcp::metrics::event_processing_lag()
            .labels(pcp::metrics::LabelValues{"appservice_sender", server_name_})
            .set(static_cast<double>(now - ts));
        pcp::metrics::event_processing_last_ts()
            .labels(pcp::metrics::LabelValues{"appservice_sender", server_name_})
            .set(static_cast<double>(ts));
      }
    }
  }
}

void ApplicationServicesHandler::notify_interested_services_ephemeral(
    StreamKeyType stream_key,
    const StreamToken::FieldValue& new_token,
    const std::vector<std::string>& users) {
  if (!should_notify_appservices_ ||
      shutting_down_.load(std::memory_order_acquire)) {
    return;
  }

  // Поддерживаются только эфемерные и E2EE-потоки для AS.
  if (stream_key != StreamKeyType::TYPING &&
      stream_key != StreamKeyType::RECEIPT &&
      stream_key != StreamKeyType::PRESENCE &&
      stream_key != StreamKeyType::TO_DEVICE &&
      stream_key != StreamKeyType::DEVICE_LIST) {
    return;
  }

  if (stream_key == StreamKeyType::TO_DEVICE && !msc2409_enabled_) {
    return;
  }
  if (stream_key == StreamKeyType::DEVICE_LIST && !msc3202_enabled_) {
    return;
  }

  if (std::holds_alternative<RoomStreamToken>(new_token)) {
    return;
  }

  // Проверяем, есть ли хотя бы один AS с подходящими флагами поддержки.
  const auto all_services = _get_services_to_notify();
  bool any_service = false;
  for (const auto& service : all_services) {
    const bool wants_ephemeral =
        (stream_key == StreamKeyType::TYPING ||
         stream_key == StreamKeyType::RECEIPT ||
         stream_key == StreamKeyType::PRESENCE ||
         stream_key == StreamKeyType::TO_DEVICE) &&
        (service.supports_ephemeral || service.supports_unstable_ephemeral);
    const bool wants_device_list = (stream_key == StreamKeyType::DEVICE_LIST) &&
                                   service.msc3202_transaction_extensions;
    if (wants_ephemeral || wants_device_list) {
      any_service = true;
      break;
    }
  }
  if (!any_service) {
    return;
  }

  auto task = [this, stream_key, new_token, users]() {
    _notify_interested_services_ephemeral(stream_key, new_token, users);
  };
  if (bg_runner_) {
    bg_runner_("notify_interested_services_ephemeral", std::move(task));
  } else {
    task();
  }
}

void ApplicationServicesHandler::_notify_interested_services_ephemeral(
    StreamKeyType stream_key,
    const StreamToken::FieldValue& new_token,
    const std::vector<std::string>& users) {
  auto log = appservice_logger();
  log->debugf("Checking interested services for %s",
              std::string(pcp::types::stream_key_type_to_string(stream_key))
                  .c_str());

  std::optional<pcp::util::Measure> measure;
  if (clock_) {
    measure.emplace(*clock_, "notify_interested_services_ephemeral",
                    server_name_);
  }

  const auto all_services = _get_services_to_notify();
  std::vector<pcp::appservice::ApplicationService> services;
  for (const auto& service : all_services) {
    const bool wants_ephemeral =
        (stream_key == StreamKeyType::TYPING ||
         stream_key == StreamKeyType::RECEIPT ||
         stream_key == StreamKeyType::PRESENCE ||
         stream_key == StreamKeyType::TO_DEVICE) &&
        (service.supports_ephemeral || service.supports_unstable_ephemeral);
    const bool wants_device_list = (stream_key == StreamKeyType::DEVICE_LIST) &&
                                   service.msc3202_transaction_extensions;
    if (wants_ephemeral || wants_device_list) {
      services.push_back(service);
    }
  }

  for (const auto& service : services) {
    if (stream_key == StreamKeyType::TYPING) {
      // Позиция typing не сохраняется в БД по соображениям производительности.
      const auto* token_int = std::get_if<std::int64_t>(&new_token);
      if (token_int == nullptr) {
        continue;
      }
      const auto events = _handle_typing(service, *token_int);
      if (!events.empty() && scheduler_) {
        scheduler_->enqueue_for_appservice(service, /*events=*/{}, events);
      }
      continue;
    }

    const std::string linearizer_key =
        service.id + ":" +
        std::string(pcp::types::stream_key_type_to_string(stream_key));
    auto guard = ephemeral_events_linearizer_.queue(linearizer_key);

    const auto cfg_service = service.to_config();

    if (stream_key == StreamKeyType::RECEIPT) {
      MultiWriterStreamToken target_token;
      if (const auto* mwt = std::get_if<MultiWriterStreamToken>(&new_token)) {
        // Сохраняем токен AS как целое число, следуя базовой позиции stream.
        target_token = MultiWriterStreamToken(mwt->stream);
      } else if (const auto* iv = std::get_if<std::int64_t>(&new_token)) {
        target_token = MultiWriterStreamToken(*iv);
      } else {
        continue;
      }

      while (true) {
        const auto [events, reached_token] =
            _handle_receipts(service, target_token);
        if (scheduler_ && !events.empty()) {
          scheduler_->enqueue_for_appservice(service, /*events=*/{}, events);
        }

        if (store_ && store_->appservice_txns) {
          store_->appservice_txns->set_appservice_stream_type_pos(
              cfg_service, "read_receipt", reached_token.stream);
        }

        if (reached_token.stream >= target_token.stream) {
          break;
        }
      }
    } else if (stream_key == StreamKeyType::PRESENCE) {
      const auto* token_int = std::get_if<std::int64_t>(&new_token);
      if (token_int == nullptr) {
        continue;
      }
      const auto events = _handle_presence(service, users, *token_int);
      if (scheduler_ && !events.empty()) {
        scheduler_->enqueue_for_appservice(service, /*events=*/{}, events);
      }
      if (store_ && store_->appservice_txns) {
        store_->appservice_txns->set_appservice_stream_type_pos(
            cfg_service, "presence", *token_int);
      }
    } else if (stream_key == StreamKeyType::TO_DEVICE) {
      const auto* token_int = std::get_if<std::int64_t>(&new_token);
      if (token_int == nullptr) {
        continue;
      }
      const auto to_device_messages =
          _get_to_device_messages(service, *token_int, users);
      if (scheduler_ && !to_device_messages.empty()) {
        scheduler_->enqueue_for_appservice(service, /*events=*/{},
                                           /*ephemeral=*/{},
                                           to_device_messages);
      }
      if (store_ && store_->appservice_txns) {
        store_->appservice_txns->set_appservice_stream_type_pos(
            cfg_service, "to_device", *token_int);
      }
    } else if (stream_key == StreamKeyType::DEVICE_LIST) {
      std::int64_t target_key = 0;
      if (const auto* iv = std::get_if<std::int64_t>(&new_token)) {
        target_key = *iv;
      } else if (const auto* mwt =
                     std::get_if<MultiWriterStreamToken>(&new_token)) {
        target_key = mwt->stream;
      } else {
        continue;
      }

      const auto summary = _get_device_list_summary(service, target_key);
      if (scheduler_ && !summary.empty()) {
        scheduler_->enqueue_for_appservice(service, /*events=*/{},
                                           /*ephemeral=*/{},
                                           /*to_device_messages=*/{}, summary);
      }
      if (store_ && store_->appservice_txns) {
        store_->appservice_txns->set_appservice_stream_type_pos(
            cfg_service, "device_list", target_key);
      }
    }
  }
}

std::vector<pcp::Json> ApplicationServicesHandler::_handle_typing(
    const pcp::appservice::ApplicationService& service,
    std::int64_t new_token) {
  const auto cfg_service = service.to_config();
  if (get_typing_events_as_) {
    auto [typing, _] = get_typing_events_as_(new_token - 1, 100, cfg_service);
    return typing;
  }
  if (event_sources_ && event_sources_->sources.typing) {
    auto [typing, _] = event_sources_->sources.typing->get_new_events_as(
        new_token - 1, 100, cfg_service);
    return typing;
  }
  return {};
}

std::pair<std::vector<pcp::Json>, MultiWriterStreamToken>
ApplicationServicesHandler::_handle_receipts(
    const pcp::appservice::ApplicationService& service,
    const MultiWriterStreamToken& new_token) {
  auto log = appservice_logger();
  const auto cfg_service = service.to_config();

  std::int64_t from_key = 0;
  if (store_ && store_->appservice_txns) {
    from_key = store_->appservice_txns->get_type_stream_id_for_appservice(
        cfg_service, "read_receipt");
  }

  if (new_token.stream <= from_key) {
    if (new_token.stream == from_key) {
      log->debugf("Receipt token %s already handled for appservice %s",
                  new_token.debug_string().c_str(), service.id.c_str());
    } else {
      log->warningf(
          "Receipt token %s is behind stored position %lld for appservice %s",
          new_token.debug_string().c_str(), static_cast<long long>(from_key),
          service.id.c_str());
    }
    return {{}, MultiWriterStreamToken(from_key)};
  }

  const MultiWriterStreamToken from_token(from_key);
  if (event_sources_ && event_sources_->sources.receipt) {
    return event_sources_->sources.receipt->get_new_events_as_in_range(
        from_token, new_token, cfg_service);
  }

  // Прямой фоллбэк поверх ReceiptsStore, если EventSources не подключён.
  if (store_ && store_->receipts) {
    const auto all_receipts =
        store_->receipts->get_linearized_receipts_for_all_rooms(
            new_token, from_token, /*limit=*/100, Direction::FORWARDS);
    std::vector<pcp::Json> filtered;
    std::set<std::string> announcement_rooms;
    if (store_->announcements) {
      announcement_rooms =
          store_->announcements->get_server_announcement_room_ids();
    }
    for (const auto& [room_id, edu] : all_receipts.room_edus) {
      if (service.is_interested_in_room(room_id, *store_)) {
        filtered.push_back(edu);
      }
    }
    filtered = pcp::streams::ReceiptEventSource::filter_private_receipts(
        filtered,
        [&service](std::string_view user_id) {
          return service.is_interested_in_user(user_id);
        },
        announcement_rooms);
    return {std::move(filtered), all_receipts.reached_token};
  }

  return {{}, new_token};
}

std::vector<pcp::Json> ApplicationServicesHandler::_handle_presence(
    const pcp::appservice::ApplicationService& service,
    const std::vector<std::string>& users,
    std::optional<std::int64_t> new_token) {
  auto log = appservice_logger();
  std::vector<pcp::Json> events;
  if (!store_) {
    return events;
  }

  std::int64_t from_key = 0;
  if (store_->appservice_txns) {
    from_key = store_->appservice_txns->get_type_stream_id_for_appservice(
        service.to_config(), "presence");
  }
  if (new_token.has_value() && *new_token <= from_key) {
    log->debugf("Rejecting token lower than or equal to stored: %lld",
                static_cast<long long>(*new_token));
    return events;
  }

  const std::int64_t time_now = clock_ ? clock_->time_msec() : 0;

  for (const auto& user_str : users) {
    UserID user;
    try {
      user = UserID::from_string(user_str);
    } catch (const std::exception&) {
      continue;
    }

    if (!service.is_interested_in_presence(user, *store_)) {
      continue;
    }

    std::vector<pcp::api::UserPresenceState> presence_events;
    if (event_sources_ && event_sources_->sources.presence) {
      auto [ev, _] =
          event_sources_->sources.presence->get_new_events(user, from_key);
      presence_events = std::move(ev);
    } else if (current_presence_for_users_) {
      auto states = current_presence_for_users_({user_str});
      if (auto it = states.find(user_str); it != states.end()) {
        presence_events.push_back(it->second);
      }
    } else if (store_->presence) {
      auto states = store_->presence->get_presence_for_users({user_str});
      if (auto it = states.find(user_str); it != states.end()) {
        presence_events.push_back(it->second);
      }
    }

    for (const auto& state : presence_events) {
      events.push_back(pcp::Json{
          {"type", std::string(EduTypes::PRESENCE)},
          {"sender", state.user_id},
          {"content", pcp::api::format_user_presence_state(
                          state, time_now, /*include_user_id=*/false)},
      });
    }
  }

  return events;
}

std::vector<pcp::Json> ApplicationServicesHandler::_get_to_device_messages(
    const pcp::appservice::ApplicationService& service,
    std::int64_t new_token,
    const std::vector<std::string>& users) {
  if (!store_ || !store_->deviceinbox || !store_->appservice_txns) {
    return {};
  }

  const std::int64_t from_key =
      store_->appservice_txns->get_type_stream_id_for_appservice(
          service.to_config(), "to_device");

  std::vector<std::string> interested_users;
  for (const auto& user_id : users) {
    if (service.is_interested_in_user(user_id)) {
      interested_users.push_back(user_id);
    }
  }
  if (interested_users.empty()) {
    return {};
  }

  const auto recipient_device_to_messages =
      store_->deviceinbox->get_messages_for_user_devices(
          interested_users, from_key, new_token);

  // По MSC2409 добавляем поля to_user_id и to_device_id в каждое сообщение.
  std::vector<pcp::Json> message_payload;
  for (const auto& [user_and_device, messages] : recipient_device_to_messages) {
    const auto& [user_id, device_id] = user_and_device;
    for (const auto& message_json : messages) {
      pcp::Json item = message_json.is_object() ? message_json : pcp::Json::object();
      item["to_user_id"] = user_id;
      item["to_device_id"] = device_id;
      message_payload.push_back(std::move(item));
    }
  }
  return message_payload;
}

DeviceListUpdates ApplicationServicesHandler::_get_device_list_summary(
    const pcp::appservice::ApplicationService& appservice,
    std::int64_t new_key) {
  DeviceListUpdates summary;
  if (!store_ || !store_->devices || !store_->appservice_txns) {
    return summary;
  }

  const std::int64_t from_key =
      store_->appservice_txns->get_type_stream_id_for_appservice(
          appservice.to_config(), "device_list");

  const auto users_with_changed_devices =
      store_->devices->get_all_devices_changed(
          MultiWriterStreamToken(from_key), MultiWriterStreamToken(new_key));

  for (const auto& user_id : users_with_changed_devices) {
    if (_is_appservice_interested_in_device_lists_of_user(appservice,
                                                          user_id)) {
      summary.changed.insert(user_id);
    }
  }
  return summary;
}

bool ApplicationServicesHandler::_is_appservice_interested_in_device_lists_of_user(
    const pcp::appservice::ApplicationService& appservice,
    const std::string& user_id) {
  if (appservice.is_interested_in_user(user_id)) {
    return true;
  }
  if (!store_ || !store_->roommember) {
    return false;
  }
  const auto room_ids = store_->roommember->get_rooms_for_user(user_id);
  for (const auto& room_id : room_ids) {
    if (appservice.is_interested_in_room(room_id, *store_)) {
      return true;
    }
  }
  return false;
}

bool ApplicationServicesHandler::query_user_exists(const std::string& user_id) {
  if (!as_api_) {
    return false;
  }
  const auto services = _get_services_for_user(user_id);
  for (const auto& service : services) {
    if (as_api_->query_user(service, user_id)) {
      return true;
    }
  }
  return false;
}

std::optional<pcp::storage::main::RoomAliasMapping>
ApplicationServicesHandler::query_room_alias_exists(
    const RoomAlias& room_alias) {
  if (!as_api_ || !store_ || !store_->directory) {
    return std::nullopt;
  }
  const std::string alias_str = room_alias.to_string();
  const auto services = all_runtime_services();
  for (const auto& service : services) {
    if (!service.is_room_alias_in_namespace(alias_str)) {
      continue;
    }
    if (as_api_->query_alias(service, alias_str)) {
      return store_->directory->get_association_from_room_alias(room_alias);
    }
  }
  return std::nullopt;
}

std::vector<pcp::Json> ApplicationServicesHandler::query_3pe(
    const std::string& kind,
    const std::string& protocol,
    const pcp::http::QueryParams& fields) {
  std::vector<pcp::Json> ret;
  if (!as_api_) {
    return ret;
  }
  const auto services = _get_services_for_3pn(protocol);
  for (const auto& service : services) {
    try {
      auto partial = as_api_->query_3pe(service, kind, protocol, fields);
      ret.insert(ret.end(), std::make_move_iterator(partial.begin()),
                 std::make_move_iterator(partial.end()));
    } catch (const std::exception& ex) {
      appservice_logger()->warningf("3PE query failed for service %s: %s",
                                    service.id.c_str(), ex.what());
    }
  }
  return ret;
}

pcp::Json ApplicationServicesHandler::get_3pe_protocols(
    const std::optional<std::string>& only_protocol) {
  pcp::Json out = pcp::Json::object();
  if (!as_api_) {
    return out;
  }

  const auto services = all_runtime_services();
  std::map<std::string, std::vector<pcp::Json>> protocols;

  for (const auto& s : services) {
    for (const auto& p : s.protocols) {
      if (only_protocol.has_value() && p != *only_protocol) {
        continue;
      }
      auto info = as_api_->get_3pe_protocol(s, p);
      if (info.has_value()) {
        protocols[p].push_back(std::move(*info));
      }
    }
  }

  for (const auto& [protocol, infos] : protocols) {
    if (infos.empty()) {
      continue;
    }
    // Объединяем массивы instances из всех ответов AS, копируя остальные поля из первого.
    pcp::Json combined = infos[0];
    if (!combined.contains("instances") || !combined["instances"].is_array()) {
      combined["instances"] = pcp::Json::array();
    }
    for (std::size_t i = 1; i < infos.size(); ++i) {
      if (infos[i].contains("instances") && infos[i]["instances"].is_array()) {
        for (const auto& inst : infos[i]["instances"]) {
          combined["instances"].push_back(inst);
        }
      }
    }
    out[protocol] = std::move(combined);
  }

  return out;
}

std::pair<pcp::appservice::ClaimedKeysMap,
          std::vector<pcp::appservice::ClaimKeysQueryItem>>
ApplicationServicesHandler::claim_e2e_one_time_keys(
    const std::vector<pcp::appservice::ClaimKeysQueryItem>& query) {
  pcp::appservice::ClaimedKeysMap claimed_keys;
  std::vector<pcp::appservice::ClaimKeysQueryItem> missing;

  if (!store_ || !store_->appservice || !as_api_) {
    return {claimed_keys, query};
  }

  const auto services = all_runtime_services();
  std::unordered_map<std::string, pcp::appservice::ApplicationService>
      services_by_id;
  for (const auto& svc : services) {
    services_by_id.emplace(svc.id, svc);
  }

  // Разделяем запросы по эксклюзивным сервисам приложений.
  std::map<std::string, std::vector<pcp::appservice::ClaimKeysQueryItem>>
      query_by_appservice;

  for (const auto& item : query) {
    const auto& [user_id, device, algorithm, count] = item;
    if (!store_->appservice->get_if_app_services_interested_in_user(user_id)) {
      missing.push_back(item);
      continue;
    }

    for (const auto& service : services) {
      if (service.is_exclusive_user(user_id)) {
        query_by_appservice[service.id].push_back(item);
      }
    }
  }

  for (const auto& [service_id, service_query] : query_by_appservice) {
    const auto it = services_by_id.find(service_id);
    if (it == services_by_id.end()) {
      continue;
    }
    try {
      auto [svc_claimed, svc_missing] =
          as_api_->claim_client_keys(it->second, service_query);
      for (auto& [uid, devices_map] : svc_claimed) {
        claimed_keys[uid] = std::move(devices_map);
      }
      missing.insert(missing.end(),
                     std::make_move_iterator(svc_missing.begin()),
                     std::make_move_iterator(svc_missing.end()));
    } catch (const std::exception& ex) {
      appservice_logger()->warningf(
          "claim_client_keys failed for appservice %s: %s", service_id.c_str(),
          ex.what());
    }
  }

  return {std::move(claimed_keys), std::move(missing)};
}

pcp::appservice::QueriedKeysMap ApplicationServicesHandler::query_keys(
    const std::map<std::string, std::optional<std::vector<std::string>>>&
        query) {
  pcp::appservice::QueriedKeysMap key_queries;
  if (!store_ || !store_->appservice || !as_api_) {
    return key_queries;
  }

  const auto services = all_runtime_services();
  std::unordered_map<std::string, pcp::appservice::ApplicationService>
      services_by_id;
  for (const auto& svc : services) {
    services_by_id.emplace(svc.id, svc);
  }

  std::map<std::string, std::map<std::string, std::vector<std::string>>>
      query_by_appservice;

  for (const auto& [user_id, device_ids] : query) {
    if (!store_->appservice->get_if_app_services_interested_in_user(user_id)) {
      continue;
    }
    for (const auto& service : services) {
      if (service.is_exclusive_user(user_id)) {
        query_by_appservice[service.id][user_id] =
            device_ids.value_or(std::vector<std::string>{});
      }
    }
  }

  for (const auto& [service_id, service_query] : query_by_appservice) {
    const auto it = services_by_id.find(service_id);
    if (it == services_by_id.end()) {
      continue;
    }
    try {
      auto result = as_api_->query_keys(it->second, service_query);
      for (auto& [k, v] : result) {
        key_queries[k] = std::move(v);
      }
    } catch (const std::exception& ex) {
      appservice_logger()->warningf("query_keys failed for appservice %s: %s",
                                    service_id.c_str(), ex.what());
    }
  }

  return key_queries;
}

pcp::appservice::QueriedKeysMap ApplicationServicesHandler::query_keys(
    const std::map<std::string, std::vector<std::string>>& query) {
  std::map<std::string, std::optional<std::vector<std::string>>> adapted;
  for (const auto& [uid, devices] : query) {
    adapted.emplace(uid, devices);
  }
  return query_keys(adapted);
}

std::vector<pcp::appservice::ApplicationService>
ApplicationServicesHandler::_get_services_for_event(const EventPtr& event) {
  std::vector<pcp::appservice::ApplicationService> interested_list;
  if (!event || !store_) {
    return interested_list;
  }
  const auto services = _get_services_to_notify();
  for (const auto& s : services) {
    if (s.is_interested_in_event(event->event_id(), *event, *store_)) {
      interested_list.push_back(s);
    }
  }
  return interested_list;
}

std::vector<pcp::appservice::ApplicationService>
ApplicationServicesHandler::_get_services_to_notify() const {
  std::vector<pcp::appservice::ApplicationService> out;
  for (auto& service : all_runtime_services()) {
    // Сервисы с url == null явно отказались от доставки транзакций.
    if (service.url.has_value()) {
      out.push_back(std::move(service));
    }
  }
  return out;
}

std::vector<pcp::appservice::ApplicationService>
ApplicationServicesHandler::_get_services_for_user(
    const std::string& user_id) const {
  std::vector<pcp::appservice::ApplicationService> out;
  for (auto& s : all_runtime_services()) {
    if (s.is_interested_in_user(user_id)) {
      out.push_back(std::move(s));
    }
  }
  return out;
}

std::vector<pcp::appservice::ApplicationService>
ApplicationServicesHandler::_get_services_for_3pn(
    const std::string& protocol) const {
  std::vector<pcp::appservice::ApplicationService> out;
  for (auto& s : all_runtime_services()) {
    if (s.is_interested_in_protocol(protocol)) {
      out.push_back(std::move(s));
    }
  }
  return out;
}

bool ApplicationServicesHandler::_is_unknown_user(const std::string& user_id) {
  if (!is_mine_id(user_id)) {
    return false;
  }
  if (store_ && store_->registration &&
      store_->registration->get_user_by_id(user_id).has_value()) {
    return false;
  }
  // Пользователь может быть самим sender-аккаунтом сервиса приложений.
  for (const auto& s : all_runtime_services()) {
    if (s.sender.to_string() == user_id) {
      return false;
    }
  }
  return true;
}

bool ApplicationServicesHandler::_check_user_exists(
    const std::string& user_id) {
  if (_is_unknown_user(user_id)) {
    return query_user_exists(user_id);
  }
  return true;
}

// ============================================================================
// 4. StatsHandler (synapse/handlers/stats.py)
// ============================================================================

StatsHandler::StatsHandler(Dependencies deps)
    : config_(deps.config),
      server_name_(std::move(deps.server_name)),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      clock_(std::move(deps.clock)),
      notifier_(std::move(deps.notifier)),
      bg_runner_(std::move(deps.bg_runner)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (server_name_.empty()) {
    if (config_ != nullptr) {
      server_name_ = config_->server.server_name;
    } else if (store_ != nullptr) {
      server_name_ = store_->server_name();
    }
  }

  const auto* cfg =
      config_ != nullptr
          ? config_
          : (store_ != nullptr ? store_->config_ptr() : nullptr);
  stats_enabled_ = deps.stats_enabled.value_or(
      cfg != nullptr ? cfg->stats.stats_enabled : true);
  run_background_tasks_ = deps.run_background_tasks.value_or(
      cfg != nullptr ? cfg->worker.run_background_tasks : true);

  if (stats_enabled_ && run_background_tasks_) {
    auto alive = alive_flag_;
    if (notifier_) {
      notifier_->add_replication_callback([alive, this]() {
        if (alive->load(std::memory_order_acquire)) {
          notify_new_event();
        }
      });
    }
    if (clock_ && deps.schedule_initial_run) {
      clock_->call_later(0.0, [alive, this]() {
        if (alive->load(std::memory_order_acquire)) {
          notify_new_event();
        }
      });
    }
  }
}

StatsHandler::~StatsHandler() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
}

bool StatsHandler::is_mine_id(std::string_view user_id) const {
  return default_is_mine_id(user_id, server_name_);
}

void StatsHandler::notify_new_event() {
  if (!stats_enabled_) {
    return;
  }

  {
    std::lock_guard<std::mutex> lk(process_mutex_);
    if (is_processing_) {
      pending_notification_ = true;
      return;
    }
    is_processing_ = true;
    pending_notification_ = false;
  }

  auto process = [this]() {
    while (true) {
      try {
        _unsafe_process();
      } catch (const std::exception& ex) {
        stats_logger()->errorf("Error processing stats deltas: %s", ex.what());
      }
      std::lock_guard<std::mutex> lk(process_mutex_);
      if (!pending_notification_ ||
          (alive_flag_ && !alive_flag_->load(std::memory_order_acquire))) {
        is_processing_ = false;
        break;
      }
      pending_notification_ = false;
    }
  };

  if (bg_runner_) {
    bg_runner_("stats.notify_new_event", std::move(process));
  } else {
    process();
  }
}

void StatsHandler::_unsafe_process() {
  if (!store_ || !store_->stats || !storage_controllers_ ||
      !storage_controllers_->state) {
    return;
  }

  auto log = stats_logger();

  // При первом запуске считываем сохранённую позицию из БД и проверяем откат потока.
  if (!pos_.has_value()) {
    pos_ = store_->stats->get_stats_positions();
    const std::int64_t room_max_stream_ordering =
        store_->get_room_max_stream_ordering();
    if (*pos_ > room_max_stream_ordering) {
      log->warningf(
          "Event stream ordering appears to have gone backwards (%lld -> %lld): "
          "rewinding stats processor",
          static_cast<long long>(*pos_),
          static_cast<long long>(room_max_stream_ordering));
      pos_ = room_max_stream_ordering;
    }
  }

  // Обрабатываем дельты пакетами до актуального room_max_stream_ordering.
  while (true) {
    const std::int64_t room_max_stream_ordering =
        store_->get_room_max_stream_ordering();
    if (*pos_ == room_max_stream_ordering) {
      break;
    }

    log->debugf("Processing room stats %lld->%lld",
                static_cast<long long>(*pos_),
                static_cast<long long>(room_max_stream_ordering));

    const auto [max_pos, deltas] =
        storage_controllers_->state->get_current_state_deltas(
            *pos_, room_max_stream_ordering);

    StatsDeltaMap room_deltas;
    StatsDeltaMap user_deltas;
    if (!deltas.empty()) {
      log->debugf("Handling %zu state deltas", deltas.size());
      auto [rd, ud] = _handle_deltas(deltas);
      room_deltas = std::move(rd);
      user_deltas = std::move(ud);
    }

    // Всегда вызываем bulk_update_stats_delta для продвижения stats_incremental_position.
    std::map<std::string, StatsDeltaMap> updates;
    updates.emplace("room", std::move(room_deltas));
    updates.emplace("user", std::move(user_deltas));

    const std::int64_t now_ms = clock_ ? clock_->time_msec() : 0;
    store_->stats->bulk_update_stats_delta(now_ms, updates, max_pos);

    log->debugf("Handled room stats to %lld -> %lld",
                static_cast<long long>(*pos_), static_cast<long long>(max_pos));

    pcp::metrics::event_processing_positions()
        .labels(pcp::metrics::LabelValues{"stats", server_name_})
        .set(static_cast<double>(max_pos));

    pos_ = max_pos;
  }
}

std::pair<StatsHandler::StatsDeltaMap, StatsHandler::StatsDeltaMap>
StatsHandler::_handle_deltas(
    const std::vector<pcp::storage::main::StateDelta>& deltas) {
  auto log = stats_logger();

  StatsDeltaMap room_to_stats_deltas;
  StatsDeltaMap user_to_stats_deltas;
  std::map<std::string, pcp::Json> room_to_state_updates;

  for (const auto& delta : deltas) {
    log->debugf("Handling: %s, %s %s, %s", delta.room_id.c_str(),
                delta.event_type.c_str(), delta.state_key.c_str(),
                delta.event_id.has_value() ? delta.event_id->c_str() : "null");

    const auto token =
        store_->stats->get_earliest_token_for_stats("room", delta.room_id);
    if (token.has_value() && *token >= delta.stream_id) {
      log->debugf(
          "Ignoring: %s as earlier than this room's initial ingestion event",
          delta.event_id.has_value() ? delta.event_id->c_str() : "null");
      continue;
    }

    if (!delta.event_id.has_value() && !delta.prev_event_id.has_value()) {
      log->errorf(
          "event ID is None and so is the previous event ID. stream_id: %lld",
          static_cast<long long>(delta.stream_id));
      continue;
    }

    pcp::Json event_content = pcp::Json::object();
    if (delta.event_id.has_value() && store_->events_worker) {
      auto event = store_->events_worker->get_event(
          *delta.event_id, EventRedactBehaviour::redact,
          /*get_prev_content=*/false, /*allow_rejected=*/false,
          /*allow_none=*/true);
      if (event && event->content().is_object()) {
        event_content = event->content();
      }
    }

    auto& room_stats_delta = room_to_stats_deltas[delta.room_id];
    auto& room_state = room_to_state_updates[delta.room_id];
    if (!room_state.is_object()) {
      room_state = pcp::Json::object();
    }

    if (!delta.prev_event_id.has_value()) {
      // Новое событие состояния, не перезаписывающее существующее.
      room_stats_delta["current_state_events"] += 1;
    }

    if (delta.event_type == EventTypes::Member) {
      // Берём nullopt при отсутствии предыдущего события, чтобы не уменьшать
      // счётчик left_members при первом входе пользователя в комнату.
      std::optional<std::string> prev_membership;
      if (delta.prev_event_id.has_value() && store_->events_worker) {
        auto prev_event = store_->events_worker->get_event(
            *delta.prev_event_id, EventRedactBehaviour::redact,
            /*get_prev_content=*/false, /*allow_rejected=*/false,
            /*allow_none=*/true);
        if (prev_event) {
          prev_membership =
              json_opt_string(prev_event->content(), "membership")
                  .value_or(std::string(Membership::LEAVE));
        }
      }

      const std::string membership =
          json_opt_string(event_content, "membership")
              .value_or(std::string(Membership::LEAVE));

      if (!prev_membership.has_value()) {
        log->debug("No previous membership for this user.");
      } else if (membership == *prev_membership) {
        // Без изменений.
      } else if (*prev_membership == Membership::JOIN) {
        room_stats_delta["joined_members"] -= 1;
      } else if (*prev_membership == Membership::INVITE) {
        room_stats_delta["invited_members"] -= 1;
      } else if (*prev_membership == Membership::LEAVE) {
        room_stats_delta["left_members"] -= 1;
      } else if (*prev_membership == Membership::BAN) {
        room_stats_delta["banned_members"] -= 1;
      } else if (*prev_membership == Membership::KNOCK) {
        room_stats_delta["knocked_members"] -= 1;
      } else {
        throw std::invalid_argument("'" + *prev_membership +
                                    "' is not a valid prev_membership");
      }

      if (prev_membership.has_value() && membership == *prev_membership) {
        // Без изменений.
      } else if (membership == Membership::JOIN) {
        room_stats_delta["joined_members"] += 1;
      } else if (membership == Membership::INVITE) {
        room_stats_delta["invited_members"] += 1;
      } else if (membership == Membership::LEAVE) {
        room_stats_delta["left_members"] += 1;
      } else if (membership == Membership::BAN) {
        room_stats_delta["banned_members"] += 1;
      } else if (membership == Membership::KNOCK) {
        room_stats_delta["knocked_members"] += 1;
      } else {
        throw std::invalid_argument("'" + membership +
                                    "' is not a valid membership");
      }

      const std::string& user_id = delta.state_key;
      if (is_mine_id(user_id)) {
        const bool was_joined =
            prev_membership.has_value() && *prev_membership == Membership::JOIN;
        const bool is_joined = (membership == Membership::JOIN);
        if (was_joined != is_joined) {
          const std::int64_t membership_delta = is_joined ? +1 : -1;
          user_to_stats_deltas[user_id]["joined_rooms"] += membership_delta;
          room_stats_delta["local_users_in_room"] += membership_delta;
        }
      }
    } else if (delta.event_type == EventTypes::Create) {
      bool is_federatable = true;
      const auto fed_key = std::string(EventContentFields::FEDERATE);
      if (event_content.contains(fed_key)) {
        is_federatable = event_content[fed_key].is_boolean() &&
                         event_content[fed_key].get<bool>();
      }
      room_state["is_federatable"] = is_federatable;
      if (auto room_type =
              json_opt_string(event_content, EventContentFields::ROOM_TYPE);
          room_type.has_value()) {
        room_state["room_type"] = *room_type;
      }
    } else if (delta.event_type == EventTypes::JoinRules) {
      room_state["join_rules"] =
          event_content.contains("join_rule") ? event_content["join_rule"]
                                              : pcp::Json(nullptr);
    } else if (delta.event_type == EventTypes::RoomHistoryVisibility) {
      room_state["history_visibility"] =
          event_content.contains("history_visibility")
              ? event_content["history_visibility"]
              : pcp::Json(nullptr);
    } else if (delta.event_type == EventTypes::RoomEncryption) {
      const auto alg_key =
          std::string(EventContentFields::ENCRYPTION_ALGORITHM);
      room_state["encryption"] = event_content.contains(alg_key)
                                     ? event_content[alg_key]
                                     : pcp::Json(nullptr);
    } else if (delta.event_type == EventTypes::Name) {
      room_state["name"] = event_content.contains("name")
                               ? event_content["name"]
                               : pcp::Json(nullptr);
    } else if (delta.event_type == EventTypes::Topic) {
      const auto topic =
          pcp::util::get_plain_text_topic_from_event_content(event_content);
      room_state["topic"] = opt_to_json(topic);
    } else if (delta.event_type == EventTypes::RoomAvatar) {
      room_state["avatar"] = event_content.contains("url")
                                 ? event_content["url"]
                                 : pcp::Json(nullptr);
    } else if (delta.event_type == EventTypes::CanonicalAlias) {
      room_state["canonical_alias"] = event_content.contains("alias")
                                          ? event_content["alias"]
                                          : pcp::Json(nullptr);
    } else if (delta.event_type == EventTypes::GuestAccess) {
      const auto ga_key = std::string(EventContentFields::GUEST_ACCESS);
      room_state["guest_access"] = event_content.contains(ga_key)
                                       ? event_content[ga_key]
                                       : pcp::Json(nullptr);
    }
  }

  for (auto& [room_id, state] : room_to_state_updates) {
    if (state.is_object() && !state.empty()) {
      log->debugf("Updating room_stats_state for %s", room_id.c_str());
      store_->stats->update_room_state(room_id, std::move(state));
    }
  }

  return {std::move(room_to_stats_deltas), std::move(user_to_stats_deltas)};
}

// ============================================================================
// 5. ReportsHandler (synapse/handlers/reports.py)
// ============================================================================

ReportsHandler::ReportsHandler(Dependencies deps)
    : config_(deps.config),
      server_name_(std::move(deps.server_name)),
      store_(std::move(deps.store)),
      clock_(std::move(deps.clock)) {
  if (server_name_.empty()) {
    if (config_ != nullptr) {
      server_name_ = config_->server.server_name;
    } else if (store_ != nullptr) {
      server_name_ = store_->server_name();
    }
  }

  pcp::api::RatelimitSettings settings{"rc_reports", 1.0, 5};
  const auto* cfg =
      config_ != nullptr
          ? config_
          : (store_ != nullptr ? store_->config_ptr() : nullptr);
  if (cfg != nullptr) {
    settings = cfg->ratelimiting.rc_reports;
  }

  pcp::api::RatelimitStoreInterface* rl_store = deps.ratelimit_store;
  if (rl_store == nullptr && store_ != nullptr) {
    owned_ratelimit_store_ = std::make_unique<ReportsRatelimitAdapter>(store_);
    rl_store = owned_ratelimit_store_.get();
  }

  if (clock_ == nullptr && store_ == nullptr) {
    throw std::invalid_argument(
        "ReportsHandler requires either a clock or a DataStore");
  }
  pcp::util::Clock& clk = clock_ != nullptr ? *clock_ : store_->clock();
  ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
      rl_store, clk, std::move(settings), deps.ratelimit_callbacks);
}

ReportsHandler::~ReportsHandler() = default;

bool ReportsHandler::is_mine_id(std::string_view user_id) const {
  return default_is_mine_id(user_id, server_name_);
}

void ReportsHandler::report_user(const Requester& requester,
                                 const std::string& target_user_id,
                                 const std::string& reason) {
  if (ratelimiter_) {
    ratelimiter_->ratelimit(to_ratelimit_requester(requester));
  }

  if (reason.size() > 1000) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Reason must not be longer than 1000 characters",
        Codes::BAD_JSON);
  }

  // Не раскрываем клиенту существование или локальность целевого пользователя.
  if (!is_mine_id(target_user_id)) {
    reports_logger()->debugf(
        "Ignoring report for remote user %s from %s", target_user_id.c_str(),
        requester.user().to_string().c_str());
    return;
  }

  if (!store_ || !store_->registration || !store_->room) {
    return;
  }

  const auto user = store_->registration->get_user_by_id(target_user_id);
  if (!user.has_value()) {
    reports_logger()->debugf(
        "Ignoring report for unknown local user %s from %s",
        target_user_id.c_str(), requester.user().to_string().c_str());
    return;
  }

  const std::int64_t now_ms =
      clock_ ? clock_->time_msec() : store_->clock().time_msec();
  (void)store_->room->add_user_report(
      target_user_id, requester.user().to_string(), reason, now_ms);
}

void ReportsHandler::report_room(const Requester& requester,
                                 const std::string& room_id,
                                 const std::string& reason) {
  if (ratelimiter_) {
    ratelimiter_->ratelimit(to_ratelimit_requester(requester));
  }

  if (!store_ || !store_->room) {
    throw NotFoundError("Room does not exist");
  }

  if (!store_->room->get_room(room_id).has_value()) {
    throw NotFoundError("Room does not exist");
  }

  const std::int64_t now_ms =
      clock_ ? clock_->time_msec() : store_->clock().time_msec();
  (void)store_->room->add_room_report(
      room_id, requester.user().to_string(), reason, now_ms);
}

// ============================================================================
// 6. ServerAnnouncementsHandler (synapse/handlers/server_announcements.py)
// ============================================================================

pcp::Json make_synthetic_join_event(const std::string& room_id,
                                    const std::string& user_id,
                                    std::int64_t origin_server_ts) {
  const std::string room_prefix =
      room_id.size() > 1 ? room_id.substr(1, 8) : std::string{};
  const UserID parsed_user = UserID::from_string(user_id);
  const std::string user_prefix = parsed_user.localpart.substr(0, 8);

  std::string hash_input;
  hash_input.reserve(room_id.size() + 1 + user_id.size());
  hash_input.append(room_id);
  hash_input.push_back('\0');
  hash_input.append(user_id);

  const std::string event_id =
      std::string(SYNTHETIC_JOIN_EVENT_ID_PREFIX) + "-" + room_prefix + "-" +
      user_prefix + "-" + pcp::util::sha256_and_url_safe_base64(hash_input);

  return pcp::Json{
      {"room_id", room_id},
      {"type", std::string(EventTypes::Member)},
      {"event_id", event_id},
      {"sender", user_id},
      {"state_key", user_id},
      {"origin_server_ts", origin_server_ts},
      {"content", pcp::Json{{"membership", std::string(Membership::JOIN)}}},
  };
}

ServerAnnouncementsHandler::ServerAnnouncementsHandler(Dependencies deps)
    : config_(deps.config),
      server_name_(std::move(deps.server_name)),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      create_room_(std::move(deps.create_room)),
      update_membership_(std::move(deps.update_membership)),
      create_and_send_nonmember_event_(
          std::move(deps.create_and_send_nonmember_event)) {
  const auto* cfg =
      config_ != nullptr
          ? config_
          : (store_ != nullptr ? store_->config_ptr() : nullptr);
  if (server_name_.empty()) {
    if (cfg != nullptr) {
      server_name_ = cfg->server.server_name;
    } else if (store_ != nullptr) {
      server_name_ = store_->server_name();
    }
  }
  if (cfg != nullptr) {
    announcements_config_ = cfg->serverannouncements;
  }
  creator_ = announcements_config_.room_management_mxid;
  if (creator_.empty() && !server_name_.empty()) {
    creator_ =
        "@" +
        std::string(
            pcp::config::ServerAnnouncementsConfig::kDefaultRoomManagementLocalpart) +
        ":" + server_name_;
  }
  if (!creator_.empty()) {
    requester_ = create_requester(
        creator_,
        /*access_token_id=*/std::nullopt,
        /*is_guest=*/false,
        /*scope=*/{},
        /*shadow_banned=*/false,
        /*device_id=*/std::nullopt,
        /*app_service_id=*/std::nullopt,
        /*authenticated_entity=*/server_name_);
  }
}

void ServerAnnouncementsHandler::validate_configuration() {
  if (!announcements_config_.rooms.empty() && store_ && store_->registration &&
      store_->registration->get_user_by_id(creator_).has_value()) {
    throw pcp::config::ConfigError(
        "The server announcements user " + creator_ +
            " already exists; configure "
            "experimental_features.server_announcements."
            "room_management_localpart with an unused localpart",
        {"experimental_features", "server_announcements",
         "room_management_localpart"});
  }
}

std::optional<pcp::config::ServerAnnouncementRoom>
ServerAnnouncementsHandler::get_configured_room(
    const std::string& config_id) const {
  for (const auto& room : announcements_config_.rooms) {
    if (room.config_id == config_id) {
      return room;
    }
  }
  return std::nullopt;
}

std::pair<std::string, std::string>
ServerAnnouncementsHandler::send_announcement(
    const Requester& admin_requester,
    const std::string& config_id,
    const std::string& event_type,
    const pcp::Json& content,
    const std::optional<std::string>& txn_id) {
  if (!get_configured_room(config_id).has_value()) {
    throw NotFoundError("No server announcement room with id '" + config_id +
                        "' in experimental_features.server_announcements.rooms");
  }

  std::optional<std::string> room_id;
  if (store_ && store_->announcements) {
    room_id = store_->announcements->get_server_announcement_room(config_id);
  }
  if (!room_id.has_value()) {
    throw SynapseError(HttpStatus::INTERNAL_SERVER_ERROR,
                       "The server announcement room '" + config_id +
                           "' was deleted; restart Synapse to recreate it");
  }

  if (event_type == EventTypes::Member) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Cannot send " + std::string(EventTypes::Member) +
                           " events to announcement rooms",
                       Codes::INVALID_PARAM);
  }

  pcp::Json event_dict = {
      {"type", event_type},
      {"room_id", *room_id},
      {"sender", creator_},
      {"content", content},
  };

  if (event_type == EventTypes::Redaction) {
    const auto redacts = json_opt_string(content, "redacts");
    if (!redacts.has_value()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "'redacts' must be given in content as a string",
                         Codes::MISSING_PARAM);
    }
    if (store_ && store_->room) {
      const auto room_version = store_->room->get_room_version(*room_id);
      // В версиях комнат до v11 поле redacts находится на верхнем уровне события.
      if (!room_version.updated_redaction_rules) {
        event_dict["redacts"] = *redacts;
      }
    }
  }

  if (!store_ || !store_->roommember ||
      !store_->roommember->check_local_user_in_room(creator_, *room_id)) {
    throw SynapseError(HttpStatus::FORBIDDEN,
                       creator_ + " is not joined to announcement room " +
                           *room_id +
                           "; purge the room and restart Synapse to recreate it",
                       Codes::FORBIDDEN);
  }

  if (!create_and_send_nonmember_event_) {
    throw SynapseError(HttpStatus::INTERNAL_SERVER_ERROR,
                       "EventCreationHandler hook is not configured");
  }

  const auto [event, _] = create_and_send_nonmember_event_(
      requester_, event_dict, /*ratelimit=*/false, txn_id);

  announcements_logger()->infof(
      "Admin %s sent server announcement %s (type %s) to '%s' (%s)",
      admin_requester.user().to_string().c_str(), event->event_id().c_str(),
      event_type.c_str(), config_id.c_str(), room_id->c_str());

  return {*room_id, event->event_id()};
}

void ServerAnnouncementsHandler::reconcile_rooms() {
  const auto* cfg =
      config_ != nullptr
          ? config_
          : (store_ != nullptr ? store_->config_ptr() : nullptr);
  // Сверка выполняется строго на основном процессе (master).
  if ((cfg != nullptr && cfg->worker.worker_app.has_value()) ||
      announcements_config_.rooms.empty()) {
    return;
  }

  validate_configuration();

  for (const auto& room : announcements_config_.rooms) {
    try {
      _reconcile_room(room);
    } catch (const std::exception& ex) {
      announcements_logger()->errorf(
          "Failed to reconcile server announcement room with announcement id "
          "'%s': %s",
          room.config_id.c_str(), ex.what());
      throw;
    }
  }
}

pcp::Json ServerAnnouncementsHandler::_power_levels(
    const pcp::config::ServerAnnouncementRoom& room,
    const pcp::api::RoomVersion& version) const {
  pcp::Json users = pcp::Json::object();
  for (const auto& uid : room.allowed_user_ids) {
    users[uid] = 50;
  }
  if (!version.msc4289_creator_power_enabled) {
    users[creator_] = 100;
  }

  return pcp::Json{
      {"users", std::move(users)},
      {"users_default", 0},
      {"events_default", 50},
      {"state_default", 100},
      {"events", pcp::Json::object()},
      {"invite", 100},
      {"kick", 100},
      {"ban", 100},
      {"redact", 100},
  };
}

void ServerAnnouncementsHandler::_reconcile_room(
    const pcp::config::ServerAnnouncementRoom& room) {
  auto log = announcements_logger();

  // Проверяем, что все разрешённые отправители существуют и активны.
  if (store_ && store_->registration) {
    for (const auto& user_id : room.allowed_user_ids) {
      const auto user = store_->registration->get_user_by_id(user_id);
      if (!user.has_value() || user->is_deactivated) {
        log->warningf(
            "Announcement sender %s must be an existing, active local user",
            user_id.c_str());
      }
    }
  }

  const pcp::Json join_profile = {
      {"displayname", room.room_name},
      {"avatar_url", opt_to_json(room.room_avatar_url)},
  };

  std::optional<std::string> room_id;
  if (store_ && store_->announcements) {
    room_id =
        store_->announcements->get_server_announcement_room(room.config_id);
  }

  if (!room_id.has_value()) {
    if (!create_room_) {
      throw std::runtime_error(
          "RoomCreationHandler hook is not configured for "
          "ServerAnnouncementsHandler");
    }

    const auto* cfg =
        config_ != nullptr
            ? config_
            : (store_ != nullptr ? store_->config_ptr() : nullptr);
    const pcp::api::RoomVersion version =
        cfg != nullptr ? cfg->server.default_room_version
                       : pcp::api::RoomVersions::V12;

    const pcp::Json create_config = {
        {"name", room.room_name},
        {"visibility", "private"},
        {"preset", "private_chat"},
        {"creation_content", pcp::Json{{"m.federate", false}}},
        {"power_level_content_override", _power_levels(room, version)},
        {"initial_state",
         pcp::Json::array({
             pcp::Json{
                 {"type", std::string(EventTypes::RoomHistoryVisibility)},
                 {"state_key", ""},
                 {"content",
                  pcp::Json{{"history_visibility",
                             std::string(HistoryVisibility::WORLD_READABLE)}}},
             },
             pcp::Json{
                 {"type", std::string(EventTypes::GuestAccess)},
                 {"state_key", ""},
                 {"content",
                  pcp::Json{
                      {"guest_access", std::string(GuestAccess::FORBIDDEN)}}},
             },
         })},
    };

    room_id = create_room_(requester_, create_config, /*ratelimit=*/false,
                           join_profile, /*ignore_forced_encryption=*/true);
    if (store_ && store_->announcements) {
      store_->announcements->store_server_announcement_room(room.config_id,
                                                            *room_id);
    }
    log->infof(
        "Created server announcement room '%s' with matrix room ID '%s'",
        room.config_id.c_str(), room_id->c_str());
  }

  if (!storage_controllers_ || !storage_controllers_->state) {
    throw std::runtime_error(
        "StateStorageController is required for ServerAnnouncementsHandler");
  }

  // Проверяем инварианты m.room.create (существование, запрет федерации, создатель).
  const auto create_event = storage_controllers_->state->get_current_state_event(
      *room_id, std::string(EventTypes::Create), "");
  if (!create_event) {
    throw pcp::config::ConfigError(
        "Announcement room " + room.config_id + " (" + *room_id +
            ") has no create event; purge the room before reconciling it again",
        {"experimental_features", "server_announcements", "rooms"});
  }

  const auto& create_content = create_event->content();
  const bool federate =
      (!create_content.contains("m.federate") ||
       (create_content["m.federate"].is_boolean() &&
        create_content["m.federate"].get<bool>()));
  if (federate) {
    throw pcp::config::ConfigError(
        "Announcement room " + room.config_id + " (" + *room_id +
            ") has \"m.federate\": true in its create event. Please create "
            "another room (with a new id)",
        {"experimental_features", "server_announcements", "rooms",
         room.config_id});
  }

  if (create_event->sender() != creator_) {
    throw pcp::config::ConfigError(
        "Announcement room " + room.config_id + " (" + *room_id +
            ") was created by " + create_event->sender() + ", not " + creator_ +
            ". Restore "
            "experimental_features.server_announcements."
            "room_management_localpart or purge the room to recreate it",
        {"experimental_features", "server_announcements",
         "room_management_localpart"});
  }

  // Сверяем обязательные события состояния комнаты.
  _update_state(*room_id, std::string(EventTypes::PowerLevels),
                _power_levels(room, create_event->room_version()));
  _update_state(*room_id, std::string(EventTypes::JoinRules),
                pcp::Json{{"join_rule", std::string(JoinRules::INVITE)}});
  _update_state(*room_id, std::string(EventTypes::RoomHistoryVisibility),
                pcp::Json{{"history_visibility",
                           std::string(HistoryVisibility::WORLD_READABLE)}});
  _update_state(*room_id, std::string(EventTypes::Name),
                pcp::Json{{"name", room.room_name}});
  _update_state(*room_id, std::string(EventTypes::Topic),
                pcp::Json{{"topic", room.room_topic.value_or("")}});
  _update_state(*room_id, std::string(EventTypes::RoomAvatar),
                room.room_avatar_url.has_value()
                    ? pcp::Json{{"url", *room.room_avatar_url}}
                    : pcp::Json::object());

  // Сверяем членство: поддерживаем профиль системного пользователя, исключаем
  // неразрешённых участников и добавляем/разбаниваем настроенных отправителей.
  const auto members = storage_controllers_->state->get_current_state(
      *room_id,
      StateFilter::from_types({{std::string(EventTypes::Member), std::nullopt}}));

  const std::unordered_set<std::string> allowed(room.allowed_user_ids.begin(),
                                                room.allowed_user_ids.end());

  for (const auto& [state_key_pair, event] : members) {
    const std::string& user_id = state_key_pair.second;
    if (!event) {
      continue;
    }

    if (user_id == creator_) {
      bool profile_differs = false;
      for (const auto& [k, v] : join_profile.items()) {
        const pcp::Json current_val =
            event->content().contains(k) ? event->content()[k]
                                         : pcp::Json(nullptr);
        if (current_val != v) {
          profile_differs = true;
          break;
        }
      }
      if (profile_differs && update_membership_) {
        update_membership_(requester_, requester_.user(), *room_id,
                           std::string(Membership::JOIN), /*ratelimit=*/false,
                           std::optional<pcp::Json>(join_profile));
      }
      continue;
    }

    const auto membership = event->membership();
    if (!allowed.contains(user_id) && membership.has_value() &&
        (*membership == Membership::JOIN || *membership == Membership::INVITE ||
         *membership == Membership::KNOCK)) {
      if (update_membership_) {
        update_membership_(requester_, UserID::from_string(user_id), *room_id,
                           std::string(Membership::LEAVE), /*ratelimit=*/false,
                           std::nullopt);
      }
    }
  }

  for (const auto& user_id : room.allowed_user_ids) {
    const auto it =
        members.find({std::string(EventTypes::Member), user_id});
    const std::optional<std::string> membership =
        (it != members.end() && it->second) ? it->second->membership()
                                            : std::nullopt;
    if (membership.has_value() && *membership == Membership::JOIN) {
      continue;
    }

    if (!update_membership_) {
      continue;
    }

    const UserID target = UserID::from_string(user_id);

    // Если пользователь был забанен, сначала снимаем бан.
    if (membership.has_value() && *membership == Membership::BAN) {
      update_membership_(requester_, target, *room_id, "unban",
                         /*ratelimit=*/false, std::nullopt);
    }

    // Отправляем приглашение, если его ещё нет.
    if (!membership.has_value() || *membership != Membership::INVITE) {
      update_membership_(requester_, target, *room_id,
                         std::string(Membership::INVITE), /*ratelimit=*/false,
                         std::nullopt);
    }

    // Принудительно присоединяем разрешённого отправителя.
    const Requester target_requester = create_requester(
        user_id,
        /*access_token_id=*/std::nullopt,
        /*is_guest=*/false,
        /*scope=*/{},
        /*shadow_banned=*/false,
        /*device_id=*/std::nullopt,
        /*app_service_id=*/std::nullopt,
        /*authenticated_entity=*/server_name_);
    update_membership_(target_requester, target, *room_id,
                       std::string(Membership::JOIN), /*ratelimit=*/false,
                       std::nullopt);
  }
}

void ServerAnnouncementsHandler::_update_state(const std::string& room_id,
                                               const std::string& event_type,
                                               const pcp::Json& content) {
  if (!storage_controllers_ || !storage_controllers_->state) {
    return;
  }
  const auto previous = storage_controllers_->state->get_current_state_event(
      room_id, event_type, "");
  if ((!previous && content.empty()) ||
      (previous && previous->content() == content)) {
    return;
  }
  if (!create_and_send_nonmember_event_) {
    throw std::runtime_error(
        "EventCreationHandler hook is not configured for "
        "ServerAnnouncementsHandler");
  }
  (void)create_and_send_nonmember_event_(
      requester_,
      pcp::Json{
          {"room_id", room_id},
          {"sender", creator_},
          {"type", event_type},
          {"state_key", ""},
          {"content", content},
      },
      /*ratelimit=*/false,
      /*txn_id=*/std::nullopt);
}

// ============================================================================
// 7. WorkerLocksHandler / WaitingLock / WaitingMultiLock
//    (synapse/handlers/worker_lock.py)
// ============================================================================

WaitingLock::WaitingLock(std::shared_ptr<pcp::util::Clock> clock,
                         std::string lock_name,
                         std::string lock_key)
    : clock_(std::move(clock)),
      lock_name_(std::move(lock_name)),
      lock_key_(std::move(lock_key)) {}

void WaitingLock::notify() {
  {
    std::lock_guard<std::mutex> lk(mutex_);
    notified_ = true;
  }
  cv_.notify_all();
}

bool WaitingLock::is_done() const noexcept {
  std::lock_guard<std::mutex> lk(mutex_);
  return done_;
}

void WaitingLock::sleep_or_wait(double sleep_sec) {
  struct TimerState {
    std::mutex* mtx;
    std::condition_variable* cv;
    bool fired = false;
    bool active = true;
  };
  auto timer_state = std::make_shared<TimerState>(TimerState{&mutex_, &cv_});
  std::shared_ptr<pcp::util::DelayedCall> timer;

  if (clock_) {
    timer = clock_->call_later(sleep_sec, [timer_state]() {
      std::lock_guard<std::mutex> lk(*timer_state->mtx);
      if (timer_state->active) {
        timer_state->fired = true;
        timer_state->cv->notify_all();
      }
    });
  }

  {
    std::unique_lock<std::mutex> lk(mutex_);
    if (!notified_ && !done_) {
      if (timer) {
        cv_.wait_for(lk, std::chrono::duration<double>(sleep_sec), [&]() {
          return notified_ || done_ || timer_state->fired;
        });
      } else {
        cv_.wait_for(lk, std::chrono::duration<double>(sleep_sec),
                     [&]() { return notified_ || done_; });
      }
    }
    notified_ = false;
    timer_state->active = false;
  }

  if (timer && clock_) {
    clock_->cancel_call_later(timer, /*ignore_errs=*/true);
  }
}

std::shared_ptr<pcp::storage::main::Lock> WaitingLock::wait_for_lock(
    const std::function<std::shared_ptr<pcp::storage::main::Lock>()>&
        try_acquire) {
  auto outer_span = pcp::logging::start_active_span("WaitingLock.lock");
  const std::int64_t start_time = clock_ ? clock_->time_msec() : 0;
  bool warned = false;
  double sleep_time = 0.1;

  struct DoneGuard {
    std::mutex& mtx;
    bool& done;
    ~DoneGuard() {
      std::lock_guard<std::mutex> lk(mtx);
      done = true;
    }
  } done_guard{mutex_, done_};

  while (true) {
    if (auto lock = try_acquire()) {
      return lock;
    }

    auto wait_span =
        pcp::logging::start_active_span("WaitingLock.waiting_for_lock");
    const double jittered_sleep = sleep_time * random_jitter_factor();
    sleep_or_wait(jittered_sleep);

    sleep_time =
        std::min(sleep_time * 2.0, WORKER_LOCK_MAX_RETRY_INTERVAL.as_secs());

    if (!warned && clock_ != nullptr) {
      const std::int64_t elapsed_ms = clock_->time_msec() - start_time;
      if (elapsed_ms >=
          WORKER_LOCK_EXCESSIVE_WAITING_WARN_DURATION.as_millis()) {
        warned = true;
        worker_lock_logger()->warningf(
            "Been waiting for lock %s (%s) for over %lld ms",
            lock_name_.c_str(), lock_key_.c_str(),
            static_cast<long long>(elapsed_ms));
      }
    }
  }
}

WaitingMultiLock::WaitingMultiLock(
    std::shared_ptr<pcp::util::Clock> clock,
    std::vector<std::pair<std::string, std::string>> lock_name_keys)
    : clock_(std::move(clock)), lock_name_keys_(std::move(lock_name_keys)) {}

void WaitingMultiLock::notify() {
  {
    std::lock_guard<std::mutex> lk(mutex_);
    notified_ = true;
  }
  cv_.notify_all();
}

bool WaitingMultiLock::is_done() const noexcept {
  std::lock_guard<std::mutex> lk(mutex_);
  return done_;
}

void WaitingMultiLock::sleep_or_wait(double sleep_sec) {
  struct TimerState {
    std::mutex* mtx;
    std::condition_variable* cv;
    bool fired = false;
    bool active = true;
  };
  auto timer_state = std::make_shared<TimerState>(TimerState{&mutex_, &cv_});
  std::shared_ptr<pcp::util::DelayedCall> timer;

  if (clock_) {
    timer = clock_->call_later(sleep_sec, [timer_state]() {
      std::lock_guard<std::mutex> lk(*timer_state->mtx);
      if (timer_state->active) {
        timer_state->fired = true;
        timer_state->cv->notify_all();
      }
    });
  }

  {
    std::unique_lock<std::mutex> lk(mutex_);
    if (!notified_ && !done_) {
      if (timer) {
        cv_.wait_for(lk, std::chrono::duration<double>(sleep_sec), [&]() {
          return notified_ || done_ || timer_state->fired;
        });
      } else {
        cv_.wait_for(lk, std::chrono::duration<double>(sleep_sec),
                     [&]() { return notified_ || done_; });
      }
    }
    notified_ = false;
    timer_state->active = false;
  }

  if (timer && clock_) {
    clock_->cancel_call_later(timer, /*ignore_errs=*/true);
  }
}

pcp::storage::main::MultiLockGuard WaitingMultiLock::wait_for_locks(
    const std::function<std::optional<pcp::storage::main::MultiLockGuard>()>&
        try_acquire) {
  auto outer_span = pcp::logging::start_active_span("WaitingMultiLock.lock");
  const std::int64_t start_time = clock_ ? clock_->time_msec() : 0;
  bool warned = false;
  double sleep_time = 0.1;

  struct DoneGuard {
    std::mutex& mtx;
    bool& done;
    ~DoneGuard() {
      std::lock_guard<std::mutex> lk(mtx);
      done = true;
    }
  } done_guard{mutex_, done_};

  while (true) {
    if (auto locks = try_acquire(); locks.has_value()) {
      return std::move(*locks);
    }

    auto wait_span =
        pcp::logging::start_active_span("WaitingMultiLock.waiting_for_lock");
    const double jittered_sleep = sleep_time * random_jitter_factor();
    sleep_or_wait(jittered_sleep);

    sleep_time =
        std::min(sleep_time * 2.0, WORKER_LOCK_MAX_RETRY_INTERVAL.as_secs());

    if (!warned && clock_ != nullptr) {
      const std::int64_t elapsed_ms = clock_->time_msec() - start_time;
      if (elapsed_ms >=
          WORKER_LOCK_EXCESSIVE_WAITING_WARN_DURATION.as_millis()) {
        warned = true;
        worker_lock_logger()->warningf(
            "Been waiting for %zu multi-locks for over %lld ms",
            lock_name_keys_.size(), static_cast<long long>(elapsed_ms));
      }
    }
  }
}

WorkerLocksHandler::WorkerLocksHandler(Dependencies deps)
    : instance_name_(std::move(deps.instance_name)),
      store_(std::move(deps.store)),
      notifier_(std::move(deps.notifier)),
      clock_(std::move(deps.clock)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (instance_name_.empty()) {
    if (deps.config != nullptr) {
      instance_name_ = deps.config->worker.instance_name;
    } else if (store_ != nullptr) {
      instance_name_ = store_->instance_name();
    } else {
      instance_name_ = "master";
    }
  }

  auto alive = alive_flag_;
  if (notifier_) {
    notifier_->add_lock_released_callback(
        [alive, this](const std::string& instance_name,
                      const std::string& lock_name,
                      const std::string& lock_key) {
          if (alive->load(std::memory_order_acquire)) {
            notify_lock_released(instance_name, lock_name, lock_key);
          }
        });
  }

  if (deps.start_cleanup_loop && clock_) {
    cleanup_loop_ = clock_->looping_call(
        [alive, this]() {
          if (alive->load(std::memory_order_acquire)) {
            _cleanup_locks();
          }
        },
        30.0);
  }
}

WorkerLocksHandler::~WorkerLocksHandler() { shutdown(); }

void WorkerLocksHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (cleanup_loop_ && cleanup_loop_->running()) {
    cleanup_loop_->stop();
  }
  cleanup_loop_.reset();

  // Пробуждаем все активные ожидания, чтобы не зависать при завершении работы.
  std::vector<std::shared_ptr<WaitingLock>> locks_to_wake;
  std::vector<std::shared_ptr<WaitingMultiLock>> multi_to_wake;
  {
    std::lock_guard<std::mutex> lk(waiters_mutex_);
    for (auto& [_, vec] : waiting_locks_) {
      for (auto& w : vec) {
        if (auto locked = w.lock()) {
          locks_to_wake.push_back(std::move(locked));
        }
      }
    }
    waiting_locks_.clear();

    for (auto& [_, vec] : waiting_multi_locks_) {
      for (auto& w : vec) {
        if (auto locked = w.lock()) {
          multi_to_wake.push_back(std::move(locked));
        }
      }
    }
    waiting_multi_locks_.clear();
  }

  for (auto& l : locks_to_wake) {
    l->notify();
  }
  for (auto& ml : multi_to_wake) {
    ml->notify();
  }
}

void WorkerLocksHandler::emit_lock_released(const std::string& lock_name,
                                            const std::string& lock_key) {
  if (notifier_) {
    notifier_->notify_lock_released(instance_name_, lock_name, lock_key);
    notifier_->on_new_replication_data();
  } else {
    notify_lock_released(instance_name_, lock_name, lock_key);
  }
}

pcp::storage::main::ScopedLock
WorkerLocksHandler::wrap_with_release_notification(
    std::shared_ptr<pcp::storage::main::Lock> raw_lock,
    std::string lock_name,
    std::string lock_key) {
  if (!raw_lock) {
    return pcp::storage::main::ScopedLock{};
  }
  auto* lock_ptr = raw_lock.get();
  auto alive = alive_flag_;

  auto bridge = std::make_shared<SingleLockReleaseBridge>();
  bridge->on_release = [alive, this, name = std::move(lock_name),
                        key = std::move(lock_key)]() {
    if (alive && alive->load(std::memory_order_acquire)) {
      emit_lock_released(name, key);
    }
  };
  bridge->inner = std::move(raw_lock);
  // Алиасирующий shared_ptr: ScopedLock владеет bridge и вызывает release() на lock_ptr,
  // а при сбросе последней ссылки срабатывает ~SingleLockReleaseBridge -> emit_lock_released.
  std::shared_ptr<pcp::storage::main::Lock> aliased(std::move(bridge),
                                                    lock_ptr);
  return pcp::storage::main::ScopedLock(std::move(aliased));
}

pcp::storage::main::ScopedLock WorkerLocksHandler::acquire_lock(
    const std::string& lock_name, const std::string& lock_key) {
  if (!store_ || !store_->locks) {
    throw std::runtime_error("LockStore is not configured");
  }

  auto try_acquire = [this, &lock_name, &lock_key]() {
    return store_->locks->try_acquire_lock(lock_name, lock_key);
  };

  // Быстрый путь: пытаемся захватить без регистрации ожидателя.
  if (auto lock = try_acquire()) {
    return wrap_with_release_notification(std::move(lock), lock_name, lock_key);
  }

  auto waiter = std::make_shared<WaitingLock>(clock_, lock_name, lock_key);
  {
    std::lock_guard<std::mutex> lk(waiters_mutex_);
    waiting_locks_[{lock_name, lock_key}].push_back(waiter);
  }

  auto lock = waiter->wait_for_lock(try_acquire);
  return wrap_with_release_notification(std::move(lock), lock_name, lock_key);
}

pcp::storage::main::ScopedLock WorkerLocksHandler::acquire_read_write_lock(
    const std::string& lock_name, const std::string& lock_key, bool write) {
  if (!store_ || !store_->locks) {
    throw std::runtime_error("LockStore is not configured");
  }

  auto try_acquire = [this, &lock_name, &lock_key, write]() {
    return store_->locks->try_acquire_read_write_lock(lock_name, lock_key,
                                                      write);
  };

  if (auto lock = try_acquire()) {
    return wrap_with_release_notification(std::move(lock), lock_name, lock_key);
  }

  auto waiter = std::make_shared<WaitingLock>(clock_, lock_name, lock_key);
  {
    std::lock_guard<std::mutex> lk(waiters_mutex_);
    waiting_locks_[{lock_name, lock_key}].push_back(waiter);
  }

  auto lock = waiter->wait_for_lock(try_acquire);
  return wrap_with_release_notification(std::move(lock), lock_name, lock_key);
}

pcp::storage::main::MultiLockGuard
WorkerLocksHandler::acquire_multi_read_write_lock(
    const std::vector<std::pair<std::string, std::string>>& lock_name_keys,
    bool write) {
  if (!store_ || !store_->locks) {
    throw std::runtime_error("LockStore is not configured");
  }
  if (lock_name_keys.empty()) {
    return pcp::storage::main::MultiLockGuard{};
  }

  // Атомарно захватываем набор блокировок в одной транзакции БД, получая
  // чистый вектор std::shared_ptr<Lock>, который затем оборачиваем в
  // MultiLockReleaseBridge для автоматической рассылки notify_lock_released.
  auto try_acquire_wrapped =
      [this, &lock_name_keys,
       write]() -> std::optional<pcp::storage::main::MultiLockGuard> {
    std::vector<std::shared_ptr<pcp::storage::main::Lock>> acquired;
    bool all_acquired = false;
    try {
      all_acquired = store_->db_pool().run_interaction(
          "try_acquire_multi_read_write_lock", [&](LoggingTransaction& txn) {
            acquired = store_->locks->try_acquire_multi_read_write_lock_txn(
                txn, lock_name_keys, write);
            if (acquired.empty()) {
              return false;
            }
            for (const auto& lk : acquired) {
              if (!lk) {
                return false;
              }
            }
            return true;
          });
    } catch (const pcp::storage::IntegrityError&) {
      // Любой конфликт уникальности откатывает всю транзакцию — блокировки не взяты.
      all_acquired = false;
      acquired.clear();
    }
    if (!all_acquired || acquired.empty()) {
      return std::nullopt;
    }

    for (auto& lk : acquired) {
      if (lk) {
        lk->start_renewal();
      }
    }

    std::vector<pcp::storage::main::Lock*> raw_ptrs;
    raw_ptrs.reserve(acquired.size());
    for (const auto& lk : acquired) {
      raw_ptrs.push_back(lk.get());
    }

    auto alive = alive_flag_;
    auto keys_copy = lock_name_keys;
    auto bridge = std::make_shared<MultiLockReleaseBridge>();
    bridge->inner_locks = std::move(acquired);
    bridge->on_release = [alive, this, keys = std::move(keys_copy)]() {
      if (!alive || !alive->load(std::memory_order_acquire)) {
        return;
      }
      for (const auto& [name, key] : keys) {
        emit_lock_released(name, key);
      }
    };

    std::vector<std::shared_ptr<pcp::storage::main::Lock>> aliased_locks;
    aliased_locks.reserve(raw_ptrs.size());
    for (auto* ptr : raw_ptrs) {
      aliased_locks.emplace_back(bridge, ptr);
    }
    return pcp::storage::main::MultiLockGuard(std::move(aliased_locks));
  };

  if (auto guard = try_acquire_wrapped(); guard.has_value()) {
    return std::move(*guard);
  }

  auto waiter = std::make_shared<WaitingMultiLock>(clock_, lock_name_keys);
  {
    std::lock_guard<std::mutex> lk(waiters_mutex_);
    for (const auto& nk : lock_name_keys) {
      waiting_multi_locks_[nk].push_back(waiter);
    }
  }

  return waiter->wait_for_locks(try_acquire_wrapped);
}

void WorkerLocksHandler::notify_lock_released(const std::string& instance_name,
                                              const std::string& lock_name,
                                              const std::string& lock_key) {
  worker_lock_logger()->debugf(
      "Received lock released notification from %s for %s (%s)",
      instance_name.c_str(), lock_name.c_str(), lock_key.c_str());

  const std::pair<std::string, std::string> key{lock_name, lock_key};
  std::vector<std::shared_ptr<WaitingLock>> single_waiters;
  std::vector<std::shared_ptr<WaitingMultiLock>> multi_waiters;

  {
    std::lock_guard<std::mutex> lk(waiters_mutex_);

    if (auto it = waiting_locks_.find(key); it != waiting_locks_.end()) {
      auto& vec = it->second;
      std::vector<std::weak_ptr<WaitingLock>> remaining;
      remaining.reserve(vec.size());
      for (const auto& wp : vec) {
        if (auto sp = wp.lock()) {
          if (!sp->is_done()) {
            single_waiters.push_back(sp);
            remaining.push_back(wp);
          }
        }
      }
      if (remaining.empty()) {
        waiting_locks_.erase(it);
      } else {
        vec = std::move(remaining);
      }
    }

    if (auto it = waiting_multi_locks_.find(key);
        it != waiting_multi_locks_.end()) {
      auto& vec = it->second;
      std::vector<std::weak_ptr<WaitingMultiLock>> remaining;
      remaining.reserve(vec.size());
      for (const auto& wp : vec) {
        if (auto sp = wp.lock()) {
          if (!sp->is_done()) {
            multi_waiters.push_back(sp);
            remaining.push_back(wp);
          }
        }
      }
      if (remaining.empty()) {
        waiting_multi_locks_.erase(it);
      } else {
        vec = std::move(remaining);
      }
    }
  }

  for (auto& w : single_waiters) {
    w->notify();
  }
  for (auto& w : multi_waiters) {
    w->notify();
  }
}

void WorkerLocksHandler::_cleanup_locks() {
  std::lock_guard<std::mutex> lk(waiters_mutex_);

  for (auto it = waiting_locks_.begin(); it != waiting_locks_.end();) {
    auto& vec = it->second;
    std::erase_if(vec, [](const std::weak_ptr<WaitingLock>& wp) {
      auto sp = wp.lock();
      return !sp || sp->is_done();
    });
    if (vec.empty()) {
      it = waiting_locks_.erase(it);
    } else {
      ++it;
    }
  }

  for (auto it = waiting_multi_locks_.begin();
       it != waiting_multi_locks_.end();) {
    auto& vec = it->second;
    std::erase_if(vec, [](const std::weak_ptr<WaitingMultiLock>& wp) {
      auto sp = wp.lock();
      return !sp || sp->is_done();
    });
    if (vec.empty()) {
      it = waiting_multi_locks_.erase(it);
    } else {
      ++it;
    }
  }
}

// ============================================================================
// 8. MatrixRtcLiveKitHandler (synapse/handlers/matrixrtc_livekit.py)
// ============================================================================

SynapseError no_local_sfu_error() {
  return SynapseError(
      HttpStatus::BAD_REQUEST,
      "The request `url` does not match a LiveKit SFU of this server",
      Codes::INVALID_PARAM);
}

MatrixRtcLiveKitHandler::MatrixRtcLiveKitHandler(Dependencies deps)
    : config_(deps.config),
      server_name_(std::move(deps.server_name)),
      store_(std::move(deps.store)),
      federation_client_(std::move(deps.federation_client)),
      is_mine_server_name_(std::move(deps.is_mine_server_name)) {
  if (server_name_.empty()) {
    if (config_ != nullptr) {
      server_name_ = config_->server.server_name;
    } else if (store_ != nullptr) {
      server_name_ = store_->server_name();
    }
  }
}

bool MatrixRtcLiveKitHandler::is_mine_server_name(
    std::string_view server_name) const {
  if (is_mine_server_name_) {
    return is_mine_server_name_(server_name);
  }
  return !server_name_.empty() && server_name == server_name_;
}

std::string MatrixRtcLiveKitHandler::get_token(
    const Requester& requester,
    const std::optional<std::string>& server_name,
    const std::string& url,
    const std::string& room_id,
    const std::string& slot_id,
    const std::string& member_id) {
  auto log = matrixrtc_logger();

  if (!server_name.has_value() || server_name->empty() ||
      is_mine_server_name(*server_name)) {
    throw no_local_sfu_error();
  }

  try {
    (void)pcp::util::parse_and_validate_server_name(*server_name);
  } catch (const std::invalid_argument&) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid `server_name`",
                       Codes::INVALID_PARAM);
  } catch (const std::exception&) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Invalid `server_name`",
                       Codes::INVALID_PARAM);
  }

  const std::string user_id = requester.user().to_string();

  if (!store_ || !store_->roommember ||
      !store_->roommember->check_local_user_in_room(user_id, room_id)) {
    log->infof("%s is not joined to %s", user_id.c_str(), room_id.c_str());
    throw matrixrtc_forbidden_error();
  }

  if (!store_->roommember->is_host_joined(room_id, *server_name)) {
    log->infof("%s is not joined to %s", server_name->c_str(), room_id.c_str());
    throw matrixrtc_forbidden_error();
  }

  const pcp::Json content = {
      {"user_id", user_id},
      {"url", url},
      {"room_id", room_id},
      {"slot_id", slot_id},
      {"member_id", member_id},
  };

  pcp::Json response;
  try {
    response = _request_token(*server_name, content);
  } catch (const HttpResponseException& e) {
    const std::string errcode = e.to_synapse_error().errcode;
    log->infof("%s rejected the token request of %s for %s: %d %s",
               server_name->c_str(), user_id.c_str(), room_id.c_str(), e.code,
               errcode.c_str());
    // По MSC4195 пробрасываются только 403 M_FORBIDDEN и 400 M_INVALID_PARAM;
    // все остальные ошибки удалённого сервера отображаются в 502.
    if (e.code == HttpStatus::FORBIDDEN && errcode == Codes::FORBIDDEN) {
      throw matrixrtc_forbidden_error();
    }
    if (e.code == HttpStatus::BAD_REQUEST && errcode == Codes::INVALID_PARAM) {
      throw SynapseError(
          HttpStatus::BAD_REQUEST,
          "The destination homeserver rejected the specified `url`",
          Codes::INVALID_PARAM);
    }
    throw matrixrtc_bad_gateway_error();
  } catch (const RequestSendFailed& e) {
    log->warningf("Failed to request a token from %s for %s in %s: %s",
                  server_name->c_str(), user_id.c_str(), room_id.c_str(),
                  e.what());
    throw matrixrtc_bad_gateway_error();
  } catch (const FederationDeniedError& e) {
    log->warningf("Failed to request a token from %s for %s in %s: %s",
                  server_name->c_str(), user_id.c_str(), room_id.c_str(),
                  e.what());
    throw matrixrtc_bad_gateway_error();
  }

  const auto jwt = json_opt_string(response, "jwt");
  if (!jwt.has_value()) {
    log->warningf("%s responded without a `jwt`", server_name->c_str());
    throw matrixrtc_bad_gateway_error();
  }

  return *jwt;
}

pcp::Json MatrixRtcLiveKitHandler::_request_token(
    const std::string& destination, const pcp::Json& content) {
  if (!federation_client_) {
    throw matrixrtc_bad_gateway_error();
  }

  const std::string stable_path =
      std::string(pcp::api::FEDERATION_V1_PREFIX) + std::string(GET_TOKEN_PATH);

  try {
    return federation_client_->send_direct_request(
        "POST", destination, stable_path,
        /*args=*/std::nullopt,
        /*json_body=*/std::optional<pcp::Json>(content),
        /*timeout_ms=*/30'000);
  } catch (const HttpResponseException& e) {
    if (!pcp::http::is_unknown_endpoint(e)) {
      throw;
    }
  }

  matrixrtc_logger()->debugf(
      "%s does not recognise the stable get_token endpoint, "
      "retrying on the unstable one",
      destination.c_str());

  pcp::Json unstable_content = content;
  if (unstable_content.is_object() && unstable_content.contains("slot_id") &&
      unstable_content["slot_id"].is_string() &&
      unstable_content["slot_id"].get<std::string>() == M_CALL_ROOM_SLOT_ID) {
    unstable_content["slot_id"] = std::string(M_CALL_ROOM_SLOT_ID_UNSTABLE);
  }

  const std::string unstable_path =
      std::string(FEDERATION_MSC4195_UNSTABLE_PREFIX) +
      std::string(GET_TOKEN_PATH);

  return federation_client_->send_direct_request(
      "POST", destination, unstable_path,
      /*args=*/std::nullopt,
      /*json_body=*/unstable_content,
      /*timeout_ms=*/30'000);
}

}  // namespace pcp::handlers
