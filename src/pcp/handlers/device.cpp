// Реализация обработчиков устройств пользователей, обновлений списков устройств,
// dehydrated devices (MSC3814) и to-device сообщений (локальных и федеративных).
// Перевод synapse/handlers/device.py и synapse/handlers/devicemessage.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/handlers/device.hpp"

#include "pcp/appservice/appservice.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/federation/sender.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cassert>
#include <cctype>
#include <charconv>
#include <chrono>
#include <random>
#include <sstream>
#include <stdexcept>
#include <thread>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> device_logger() {
  return pcp::logging::get_logger("synapse.handlers.device");
}

std::shared_ptr<pcp::logging::Logger> devicemessage_logger() {
  return pcp::logging::get_logger("synapse.handlers.devicemessage");
}

// Подсчитывает число кодовых точек UTF-8 (эквивалент Python len(str) для проверки
// длины отображаемого имени устройства).
std::size_t utf8_codepoint_length(std::string_view text) noexcept {
  std::size_t count = 0;
  for (unsigned char ch : text) {
    if ((ch & 0xC0U) != 0x80U) {
      ++count;
    }
  }
  return count;
}

std::string to_upper_ascii(std::string s) {
  for (char& ch : s) {
    ch = static_cast<char>(std::toupper(static_cast<unsigned char>(ch)));
  }
  return s;
}

std::string join_strings(const std::vector<std::string>& items,
                         std::string_view sep) {
  std::string out;
  for (std::size_t i = 0; i < items.size(); ++i) {
    if (i > 0) {
      out.append(sep);
    }
    out.append(items[i]);
  }
  return out;
}

// Безопасно преобразует строковое или целочисленное поле stream_id/prev_id из JSON в строку.
std::string json_stream_id_to_string(const pcp::Json& value,
                                     std::string_view field_name) {
  if (value.is_string()) {
    return value.get<std::string>();
  }
  if (value.is_number_integer()) {
    return std::to_string(value.get<std::int64_t>());
  }
  if (value.is_number_unsigned()) {
    return std::to_string(value.get<std::uint64_t>());
  }
  throw pcp::api::SynapseError(
      400,
      "Device list update had an invalid '" + std::string(field_name) +
          "' field",
      pcp::api::Codes::INVALID_PARAM);
}

// Преобразует stream_id ответа /user/devices в int64_t и строковое представление.
std::pair<std::int64_t, std::string> parse_remote_stream_id(
    const pcp::Json& value) {
  if (value.is_number_integer()) {
    const std::int64_t v = value.get<std::int64_t>();
    return {v, std::to_string(v)};
  }
  if (value.is_number_unsigned()) {
    const auto v = static_cast<std::int64_t>(value.get<std::uint64_t>());
    return {v, std::to_string(v)};
  }
  if (value.is_string()) {
    const std::string s = value.get<std::string>();
    std::int64_t parsed = 0;
    const auto [ptr, ec] =
        std::from_chars(s.data(), s.data() + s.size(), parsed, 10);
    if (ec == std::errc{} && ptr == s.data() + s.size()) {
      return {parsed, s};
    }
  }
  throw std::invalid_argument("Invalid stream_id in query_user_devices response");
}

// Формирует канонический ключ ограничителя для пары (sender_user_id, optional<device_id>).
std::string make_key_request_ratelimit_key(
    const std::string& sender_user_id,
    const std::optional<std::string>& device_id) {
  std::string key = sender_user_id;
  key.push_back('\0');
  if (device_id.has_value()) {
    key.push_back('1');
    key.append(*device_id);
  } else {
    key.push_back('0');
  }
  return key;
}

// Запись изменения членства пользователя из current_state_delta_stream
// (локальный аналог CurrentStateDeltaMembership без подключения main/stream.hpp).
struct UserDeltaMembershipChange {
  std::string room_id;
  std::string membership;
  std::optional<std::string> prev_membership;
};

// Читает изменения членства пользователя из current_state_delta_stream в
// полуинтервале (from_key, to_key] (точная SQL-логика StreamWorkerStore).
std::vector<UserDeltaMembershipChange> query_user_membership_deltas(
    pcp::storage::main::DataStore& store,
    const std::string& user_id,
    const pcp::types::RoomStreamToken& from_key,
    const pcp::types::RoomStreamToken& to_key) {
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

  return store.db_pool().run_interaction(
      "get_current_state_delta_membership_changes_for_user",
      [&](pcp::storage::LoggingTransaction& txn) {
        const std::int64_t min_from_id = from_key.stream;
        const std::int64_t max_to_id = to_key.get_max_stream_pos();

        constexpr std::string_view kSql = R"SQL(
            SELECT
                s.room_id,
                e.event_id,
                s.instance_name,
                s.stream_id,
                m.membership,
                m_prev.membership AS prev_membership
            FROM current_state_delta_stream AS s
                LEFT JOIN events AS e ON e.event_id = s.event_id
                LEFT JOIN room_memberships AS m ON m.event_id = s.event_id
                LEFT JOIN room_memberships AS m_prev ON m_prev.event_id = s.prev_event_id
            WHERE s.stream_id > ? AND s.stream_id <= ?
                AND s.type = ?
                AND s.state_key = ?
            ORDER BY s.stream_id ASC
        )SQL";

        txn.execute(
            kSql,
            {
                pcp::storage::SqlValue(min_from_id),
                pcp::storage::SqlValue(max_to_id),
                pcp::storage::SqlValue(
                    std::string(pcp::api::EventTypes::Member)),
                pcp::storage::SqlValue(user_id),
            });

        std::vector<UserDeltaMembershipChange> changes;
        for (const auto& row : txn.fetchall()) {
          if (row.size() < 6) {
            continue;
          }
          const std::string room_id = pcp::storage::sql_as_str(row[0]);
          const auto event_id = pcp::storage::sql_as_opt_str(row[1]);
          const auto inst_name = pcp::storage::sql_as_opt_str(row[2]);
          const std::int64_t stream_ordering = pcp::storage::sql_as_int(row[3]);
          const auto membership = pcp::storage::sql_as_opt_str(row[4]);
          const auto prev_membership = pcp::storage::sql_as_opt_str(row[5]);

          if (!pcp::storage::main::filter_results_by_stream(
                  from_key, to_key, inst_name, stream_ordering)) {
            continue;
          }

          if (!event_id.has_value() && prev_membership.has_value() &&
              *prev_membership == pcp::api::Membership::LEAVE) {
            continue;
          }

          changes.push_back(UserDeltaMembershipChange{
              .room_id = room_id,
              .membership = membership.has_value()
                                ? *membership
                                : std::string(pcp::api::Membership::LEAVE),
              .prev_membership = prev_membership,
          });
        }
        return changes;
      });
}

// Вычисляет размер закодированного JSON-словаря с учётом обёртки
// (перевод _len_with_wrapping_object из synapse/util/__init__.py).
std::size_t len_with_wrapping_object(const pcp::Json& payload,
                                     std::size_t wrapping_object_size) {
  const std::size_t encoded_len =
      pcp::util::encode_canonical_json(payload).size();
  // Вычитаем 2 байта фигурных скобок самого словаря, уже учтённых в wrapping_object_size.
  return encoded_len + wrapping_object_size - 2;
}

bool is_joined_invited_or_knocked(const std::optional<std::string>& m) noexcept {
  if (!m.has_value()) {
    return false;
  }
  return *m == pcp::api::Membership::JOIN ||
         *m == pcp::api::Membership::INVITE ||
         *m == pcp::api::Membership::KNOCK;
}

std::string resolve_server_name(const DeviceHandlerDependencies& deps) {
  if (!deps.server_name.empty()) {
    return deps.server_name;
  }
  if (deps.config != nullptr && !deps.config->server.server_name.empty()) {
    return deps.config->server.server_name;
  }
  if (deps.store != nullptr && !deps.store->server_name().empty()) {
    return deps.store->server_name();
  }
  return "localhost";
}

std::string resolve_instance_name(const DeviceHandlerDependencies& deps) {
  if (!deps.instance_name.empty()) {
    return deps.instance_name;
  }
  if (deps.config != nullptr && !deps.config->worker.instance_name.empty()) {
    return deps.config->worker.instance_name;
  }
  return std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
}

std::vector<std::string> resolve_device_list_writers(
    const DeviceHandlerDependencies& deps) {
  if (deps.config != nullptr &&
      !deps.config->worker.writers.device_lists.empty()) {
    return deps.config->worker.writers.device_lists;
  }
  return {std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME)};
}

}  // namespace

// ============================================================================
// Метрики Prometheus (синглтоны Мейерса для защиты от SIOF)
// ============================================================================

pcp::metrics::Gauge& device_list_conversion_lag_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_device_lists_changes_conversion_lag_seconds",
      "Age of the oldest device list change that has yet to be converted to "
      "outbound federation pokes",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Gauge& device_list_conversion_stream_lag_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_device_lists_changes_conversion_stream_lag",
      "Number of stream IDs between the current device lists stream position "
      "and the position converted to outbound federation pokes",
      pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

// ============================================================================
// Свободные вспомогательные функции
// ============================================================================

void check_device_name_length(const std::optional<std::string>& name) {
  if (name.has_value() &&
      utf8_codepoint_length(*name) > MAX_DEVICE_DISPLAY_NAME_LEN) {
    throw pcp::api::SynapseError(
        400,
        "Device display name is too long (max " +
            std::to_string(MAX_DEVICE_DISPLAY_NAME_LEN) + ")",
        pcp::api::Codes::INVALID_PARAM);
  }
}

void update_device_from_client_ips(
    pcp::Json& device,
    const std::map<std::pair<std::string, std::string>,
                   pcp::storage::main::DeviceLastConnectionInfo>& client_ips) {
  std::string user_id;
  std::string device_id;
  if (device.contains("user_id") && device["user_id"].is_string()) {
    user_id = device["user_id"].get<std::string>();
  }
  if (device.contains("device_id") && device["device_id"].is_string()) {
    device_id = device["device_id"].get<std::string>();
  }

  const auto it = client_ips.find({user_id, device_id});
  if (it != client_ips.end()) {
    const auto& ip = it->second;
    device["last_seen_user_agent"] =
        ip.user_agent.has_value() ? pcp::Json(*ip.user_agent) : pcp::Json(nullptr);
    device["last_seen_ts"] =
        ip.last_seen.has_value() ? pcp::Json(*ip.last_seen) : pcp::Json(nullptr);
    device["last_seen_ip"] =
        ip.ip.has_value() ? pcp::Json(*ip.ip) : pcp::Json(nullptr);
  } else {
    device["last_seen_user_agent"] = nullptr;
    device["last_seen_ts"] = nullptr;
    device["last_seen_ip"] = nullptr;
  }
}

std::vector<std::pair<pcp::Json, std::size_t>> split_dict_to_fit_to_size(
    const pcp::Json& original_dict,
    std::size_t soft_max_size,
    std::size_t wrapping_object_size) {
  std::vector<std::pair<pcp::Json, std::size_t>> result;
  if (!original_dict.is_object() || original_dict.empty()) {
    return result;
  }

  const std::size_t full_size =
      len_with_wrapping_object(original_dict, wrapping_object_size);
  if (full_size <= soft_max_size) {
    result.emplace_back(original_dict, full_size);
    return result;
  }

  pcp::Json current_subset = pcp::Json::object();
  std::size_t current_estimated_size = wrapping_object_size;

  for (const auto& [key, payload] : original_dict.items()) {
    current_subset[key] = payload;
    std::size_t current_size =
        len_with_wrapping_object(current_subset, wrapping_object_size);

    if (current_size > soft_max_size && current_subset.size() > 1) {
      current_subset.erase(key);
      result.emplace_back(std::move(current_subset), current_estimated_size);

      current_subset = pcp::Json::object();
      current_subset[key] = payload;
      current_size =
          len_with_wrapping_object(current_subset, wrapping_object_size);
    }

    current_estimated_size = current_size;
  }

  if (!current_subset.empty()) {
    result.emplace_back(std::move(current_subset), current_estimated_size);
  }

  return result;
}

pcp::Json create_new_to_device_edu_content(
    const std::string& sender_user_id,
    const std::string& message_type,
    const pcp::Json& messages_by_user_then_device) {
  const std::string message_id = pcp::util::random_string_insecure_fast(16);
  return pcp::Json{
      {"sender", sender_user_id},
      {"type", message_type},
      {"message_id", message_id},
      {"messages", messages_by_user_then_device},
  };
}

pcp::Json create_new_to_device_edu(
    const std::string& sender_user_id,
    const std::string& message_type,
    const pcp::Json& messages_by_user_then_device) {
  return pcp::Json{
      {"edu_type", std::string(pcp::api::EduTypes::DIRECT_TO_DEVICE)},
      {"content", create_new_to_device_edu_content(
                      sender_user_id, message_type,
                      messages_by_user_then_device)},
  };
}

std::size_t empty_to_device_edu_size() {
  static const std::size_t kEmptySize =
      pcp::util::encode_canonical_json(
          create_new_to_device_edu("", "", pcp::Json::object()))
          .size();
  return kEmptySize;
}

std::vector<pcp::Json> split_device_messages_into_edus(
    const std::string& sender_user_id,
    const std::string& message_type,
    const pcp::Json& messages_by_user_then_device) {
  auto log = devicemessage_logger();
  std::vector<pcp::Json> split_edus_content;

  const std::size_t base_edu_size =
      empty_to_device_edu_size() + sender_user_id.size() + message_type.size();

  auto top_splits = split_dict_to_fit_to_size(messages_by_user_then_device,
                                              pcp::api::SOFT_MAX_EDU_SIZE,
                                              base_edu_size);
  for (const auto& [subset_messages, estimated_size] : top_splits) {
    if (estimated_size <= pcp::api::SOFT_MAX_EDU_SIZE) {
      pcp::Json content = create_new_to_device_edu_content(
          sender_user_id, message_type, subset_messages);
      const std::string msg_id = content["message_id"].get<std::string>();
      split_edus_content.push_back(std::move(content));
      log->debugf(
          "Created EDU with %zu recipients from %s (message_id=%s), (total "
          "EDUs so far: %zu)",
          subset_messages.size(), sender_user_id.c_str(), msg_id.c_str(),
          split_edus_content.size());
    } else {
      // Сообщение одному получателю не помещается в единый EDU — разбиваем по устройствам.
      for (const auto& [recipient, messages_by_device] :
           subset_messages.items()) {
        pcp::Json wrapper = pcp::Json::object();
        wrapper[recipient] = pcp::Json::object();
        const std::size_t subset_base_size =
            pcp::util::encode_canonical_json(
                create_new_to_device_edu(sender_user_id, message_type, wrapper))
                .size();

        auto device_splits = split_dict_to_fit_to_size(
            messages_by_device, pcp::api::SOFT_MAX_EDU_SIZE, subset_base_size);
        for (const auto& [device_subset, unused_size] : device_splits) {
          (void)unused_size;
          pcp::Json recipient_map = pcp::Json::object();
          recipient_map[recipient] = device_subset;
          pcp::Json content = create_new_to_device_edu_content(
              sender_user_id, message_type, recipient_map);
          const std::string msg_id = content["message_id"].get<std::string>();
          split_edus_content.push_back(std::move(content));
          log->debugf(
              "Created EDU with %zu recipients from %s (message_id=%s), (total "
              "EDUs so far: %zu)",
              device_subset.size(), sender_user_id.c_str(), msg_id.c_str(),
              split_edus_content.size());
        }
      }
    }
  }

  return split_edus_content;
}

// ============================================================================
// DeviceListWorkerUpdater
// ============================================================================

DeviceListWorkerUpdater::DeviceListWorkerUpdater(DeviceHandlerDependencies deps)
    : deps_(std::move(deps)),
      store_(deps_.store),
      notifier_(deps_.notifier),
      main_device_list_writer_(resolve_device_list_writers(deps_).front()) {}

std::map<std::string, std::optional<pcp::Json>>
DeviceListWorkerUpdater::multi_user_device_resync(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }

  if (deps_.replication_clients.multi_user_device_resync) {
    return deps_.replication_clients.multi_user_device_resync(
        main_device_list_writer_, user_ids);
  }

  throw std::runtime_error(
      "multi_user_device_resync replication client is not configured on worker");
}

std::vector<std::string>
DeviceListWorkerUpdater::process_cross_signing_key_update(
    const std::string& user_id,
    const std::optional<pcp::Json>& master_key,
    const std::optional<pcp::Json>& self_signing_key) {
  std::vector<std::string> device_ids;

  const auto current_keys_map =
      store_->e2e_keys->get_e2e_cross_signing_keys_bulk({user_id});
  std::map<std::string, pcp::Json> current_keys;
  if (auto it = current_keys_map.find(user_id);
      it != current_keys_map.end() && it->second.has_value()) {
    current_keys = *it->second;
  }

  if (master_key.has_value() && !master_key->is_null() &&
      (!current_keys.contains("master") ||
       current_keys.at("master") != *master_key)) {
    store_->e2e_keys->set_e2e_cross_signing_key(user_id, "master", *master_key);
    const auto [key_id, verify_key] =
        pcp::types::get_verify_key_from_cross_signing_key(*master_key);
    (void)key_id;
    device_ids.push_back(verify_key.version);
  }

  if (self_signing_key.has_value() && !self_signing_key->is_null() &&
      (!current_keys.contains("self_signing") ||
       current_keys.at("self_signing") != *self_signing_key)) {
    store_->e2e_keys->set_e2e_cross_signing_key(user_id, "self_signing",
                                                *self_signing_key);
    const auto [key_id, verify_key] =
        pcp::types::get_verify_key_from_cross_signing_key(*self_signing_key);
    (void)key_id;
    device_ids.push_back(verify_key.version);
  }

  return device_ids;
}

void DeviceListWorkerUpdater::handle_room_un_partial_stated(
    const std::string& room_id) {
  auto log = device_logger();
  const auto pending_updates =
      store_->devices->get_pending_remote_device_list_updates_for_room(room_id);

  for (const auto& [user_id, device_id] : pending_updates) {
    log->infof("Got pending device list update in room %s: %s / %s",
               room_id.c_str(), user_id.c_str(), device_id.c_str());

    const auto position = store_->devices->add_device_change_to_streams(
        user_id, {device_id}, {room_id});
    if (!position.has_value()) {
      continue;
    }

    if (notifier_) {
      notifier_->on_new_event(
          pcp::types::StreamKeyType::DEVICE_LIST,
          pcp::types::MultiWriterStreamToken(*position),
          std::vector<std::string>{}, std::vector<std::string>{room_id});
    }
  }
}

// ============================================================================
// DeviceListUpdater
// ============================================================================

DeviceListUpdater::DeviceListUpdater(DeviceHandlerDependencies deps,
                                     DeviceWriterHandler* device_handler)
    : DeviceListWorkerUpdater(std::move(deps)),
      federation_(deps_.federation_client),
      server_name_(resolve_server_name(deps_)),
      clock_(deps_.clock),
      device_handler_(device_handler),
      remote_edu_linearizer_("remote_device_list", clock_.get()),
      resync_linearizer_("remote_device_resync", clock_.get()),
      seen_updates_(pcp::util::caches::ExpiringCacheOptions<
                    std::string,
                    std::set<std::string>>{
          .cache_name = "device_update_edu",
          .server_name = server_name_,
          .clock = clock_.get(),
          .max_len = 10000,
          .expiry_ms = 30LL * 60LL * 1000LL,
          .reset_expiry_on_get = false,
          .iterable = true,
          .size_callback = nullptr,
      }),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (deps_.start_background_tasks && clock_ != nullptr) {
    std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
    resync_retry_loop_ = clock_->looping_call(
        [this, weak_alive]() {
          auto alive = weak_alive.lock();
          if (!alive || !alive->load(std::memory_order_acquire)) {
            return;
          }
          pcp::metrics::run_as_background_process(
              "_maybe_retry_device_resync", server_name_,
              [this]() { this->_maybe_retry_device_resync(); });
        },
        30.0);
  }
}

DeviceListUpdater::~DeviceListUpdater() {
  shutdown();
}

void DeviceListUpdater::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (resync_retry_loop_) {
    resync_retry_loop_->stop();
    resync_retry_loop_.reset();
  }

  std::vector<std::future<void>> pending;
  {
    std::lock_guard<std::mutex> lock(bg_futures_mutex_);
    pending = std::move(bg_futures_);
    bg_futures_.clear();
  }
  for (auto& fut : pending) {
    if (fut.valid()) {
      try {
        fut.get();
      } catch (...) {
      }
    }
  }
}

void DeviceListUpdater::reap_finished_futures_locked() {
  auto it = std::remove_if(
      bg_futures_.begin(), bg_futures_.end(), [](const std::future<void>& fut) {
        return !fut.valid() ||
               fut.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
      });
  bg_futures_.erase(it, bg_futures_.end());
}

void DeviceListUpdater::schedule_background_resync(const std::string& user_id) {
  if (!alive_flag_ || !alive_flag_->load(std::memory_order_acquire)) {
    return;
  }

  std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
  auto fut = pcp::metrics::run_as_background_process_async(
      "_maybe_retry_device_resync", server_name_,
      [this, weak_alive, user_id]() {
        auto alive = weak_alive.lock();
        if (!alive || !alive->load(std::memory_order_acquire)) {
          return;
        }
        (void)this->multi_user_device_resync({user_id}, false);
      });

  std::lock_guard<std::mutex> lock(bg_futures_mutex_);
  reap_finished_futures_locked();
  bg_futures_.push_back(std::move(fut));
}

void DeviceListUpdater::incoming_device_list_update(const std::string& origin,
                                                    pcp::Json edu_content) {
  auto span = pcp::logging::start_active_span("incoming_device_list_update");
  auto log = device_logger();

  pcp::logging::set_tag("origin", origin);
  pcp::logging::set_tag("edu_content", edu_content.dump());

  if (!edu_content.is_object()) {
    throw pcp::api::SynapseError(
        400, "Device list update content must be a JSON object",
        pcp::api::Codes::BAD_JSON);
  }

  auto extract_required_string = [&](const char* key) -> std::string {
    const auto it = edu_content.find(key);
    if (it == edu_content.end() || !it->is_string()) {
      throw pcp::api::SynapseError(
          400,
          std::string("Device list update missing or invalid '") + key +
              "' field",
          pcp::api::Codes::INVALID_PARAM);
    }
    std::string val = it->get<std::string>();
    edu_content.erase(it);
    return val;
  };

  const std::string user_id = extract_required_string("user_id");
  const std::string device_id = extract_required_string("device_id");

  std::string stream_id;
  if (auto it = edu_content.find("stream_id"); it != edu_content.end()) {
    stream_id = json_stream_id_to_string(*it, "stream_id");
    edu_content.erase(it);
  } else {
    throw pcp::api::SynapseError(
        400, "Device list update missing 'stream_id' field",
        pcp::api::Codes::INVALID_PARAM);
  }

  std::vector<std::string> prev_ids;
  if (auto it = edu_content.find("prev_id"); it != edu_content.end()) {
    if (!it->is_array()) {
      throw pcp::api::SynapseError(
          400, "Device list update had an invalid 'prev_ids' field");
    }
    prev_ids.reserve(it->size());
    for (const auto& elem : *it) {
      prev_ids.push_back(json_stream_id_to_string(elem, "prev_id"));
    }
    edu_content.erase(it);
  }

  std::string user_domain;
  try {
    user_domain = pcp::types::get_domain_from_id(user_id);
  } catch (const std::exception&) {
    user_domain.clear();
  }

  if (user_domain != origin) {
    log->warningf("Got device list update edu for '%s'/'%s' from '%s'",
                  user_id.c_str(), device_id.c_str(), origin.c_str());
    pcp::logging::set_tag("error", true);
    pcp::logging::log_kv(pcp::Json{
        {"message",
         "Got a device list update edu from a user and device which does not "
         "match the origin of the request."},
        {"user_id", user_id},
        {"device_id", device_id},
    });
    return;
  }

  if (!pcp::types::is_compliant_user_id(user_id)) {
    log->warningf(
        "Dropping device list update edu for non-compliant user ID '%s' from "
        "'%s'",
        user_id.c_str(), origin.c_str());
    pcp::logging::set_tag("error", true);
    pcp::logging::log_kv(pcp::Json{
        {"message",
         "Got a device list update edu from a non-compliant user ID, dropping "
         "it."},
        {"user_id", user_id},
        {"device_id", device_id},
    });
    return;
  }

  // Если сервер сейчас присоединяется к комнатам в режиме partial state,
  // сохраняем обновление для последующего воспроизведения после получения полного состояния.
  const auto partial_rooms =
      store_->room->get_partial_state_room_resync_info();
  if (!partial_rooms.empty()) {
    store_->devices->add_remote_device_list_to_pending(user_id, device_id);
    if (notifier_) {
      notifier_->notify_replication();
    }
  }

  const auto room_ids = store_->roommember->get_rooms_for_user(user_id);
  if (room_ids.empty()) {
    pcp::logging::set_tag("error", true);
    pcp::logging::log_kv(pcp::Json{
        {"message",
         "Got an update from a user for which we don't share any rooms"},
        {"other user_id", user_id},
    });
    log->warningf(
        "Got device list update edu for '%s'/'%s', but don't share a room",
        user_id.c_str(), device_id.c_str());
    return;
  }

  log->debugf("Received device list update for '%s'/'%s'", user_id.c_str(),
              device_id.c_str());

  {
    std::lock_guard<std::mutex> lock(pending_updates_mutex_);
    pending_updates_[user_id].push_back(PendingDeviceUpdate{
        .device_id = device_id,
        .stream_id = stream_id,
        .prev_ids = std::move(prev_ids),
        .content = std::move(edu_content),
    });
  }

  _handle_device_updates(user_id);
}

void DeviceListUpdater::_handle_device_updates(const std::string& user_id) {
  auto log = device_logger();
  std::optional<pcp::util::Measure> measure;
  if (clock_) {
    measure.emplace(*clock_, "_incoming_device_list_update", server_name_);
  }

  auto guard = remote_edu_linearizer_.queue(user_id);
  (void)guard;

  std::vector<PendingDeviceUpdate> pending_updates;
  {
    std::lock_guard<std::mutex> lock(pending_updates_mutex_);
    const auto it = pending_updates_.find(user_id);
    if (it == pending_updates_.end() || it->second.empty()) {
      return;
    }
    pending_updates = std::move(it->second);
    pending_updates_.erase(it);
  }

  for (const auto& upd : pending_updates) {
    log->debugf("Handling update '%s'/'%s', ID: '%s', prev: %s",
                user_id.c_str(), upd.device_id.c_str(), upd.stream_id.c_str(),
                pcp::util::shortstr(upd.prev_ids).c_str());
  }

  const bool resync = _need_to_do_resync(user_id, pending_updates);

  if (log->is_enabled_for(pcp::logging::LogLevel::INFO)) {
    std::vector<std::string> device_names;
    device_names.reserve(pending_updates.size());
    for (const auto& upd : pending_updates) {
      device_names.push_back(upd.device_id);
    }
    log->infof(
        "Received device list update for %s, requiring resync: %s. Devices: %s",
        user_id.c_str(), resync ? "true" : "false",
        join_strings(device_names, ", ").c_str());
  }

  if (resync) {
    store_->devices->mark_remote_users_device_caches_as_stale({user_id});
    schedule_background_resync(user_id);
  } else {
    std::vector<std::string> updated_device_ids;
    updated_device_ids.reserve(pending_updates.size());
    for (const auto& upd : pending_updates) {
      store_->devices->update_remote_device_list_cache_entry(
          user_id, upd.device_id, upd.content, upd.stream_id);
      updated_device_ids.push_back(upd.device_id);
    }

    if (device_handler_ != nullptr) {
      device_handler_->notify_device_update(user_id, updated_device_ids);
    }

    {
      std::lock_guard<std::mutex> seen_lock(seen_updates_mutex_);
      auto seen = seen_updates_.get_or(user_id, std::set<std::string>{});
      for (const auto& upd : pending_updates) {
        seen.insert(upd.stream_id);
      }
      seen_updates_.set(user_id, std::move(seen));
    }
  }
}

bool DeviceListUpdater::_need_to_do_resync(
    const std::string& user_id,
    const std::vector<PendingDeviceUpdate>& updates) {
  auto log = device_logger();

  std::set<std::string> seen_updates;
  {
    std::lock_guard<std::mutex> seen_lock(seen_updates_mutex_);
    seen_updates = seen_updates_.get_or(user_id, std::set<std::string>{});
  }

  const auto extremity =
      store_->devices->get_device_list_last_stream_id_for_remote(user_id);

  log->debugf("Current extremity for '%s': '%s'", user_id.c_str(),
              extremity.has_value() ? extremity->c_str() : "None");

  std::set<std::string> stream_id_in_updates;
  for (const auto& upd : updates) {
    if (upd.prev_ids.empty()) {
      return true;
    }

    for (const auto& prev_id : upd.prev_ids) {
      if (extremity.has_value() && prev_id == *extremity) {
        continue;
      }
      if (seen_updates.contains(prev_id)) {
        continue;
      }
      if (stream_id_in_updates.contains(prev_id)) {
        continue;
      }
      return true;
    }

    stream_id_in_updates.insert(upd.stream_id);
  }

  return false;
}

void DeviceListUpdater::_maybe_retry_device_resync() {
  auto span = pcp::logging::start_active_span("_maybe_retry_device_resync");
  auto log = device_logger();

  // Неблокирующий захват: если предыдущая ресинхронизация ещё выполняется, выходим сразу.
  if (!resync_retry_lock_.try_lock()) {
    return;
  }
  std::lock_guard<std::mutex> lock(resync_retry_lock_, std::adopt_lock);

  const auto need_resync =
      store_->devices->get_user_ids_requiring_device_list_resync();
  if (need_resync.empty()) {
    return;
  }

  std::set<std::string> unique_hosts;
  for (const auto& uid : need_resync) {
    try {
      unique_hosts.insert(pcp::types::get_domain_from_id(uid));
    } catch (const std::exception&) {
    }
  }

  std::vector<std::string> host_list(unique_hosts.begin(), unique_hosts.end());
  std::set<std::string> allowed_hosts;
  if (clock_ != nullptr && store_->transactions != nullptr) {
    const auto filtered = pcp::util::filter_destinations_by_retry_limiter(
        host_list, *clock_, *store_->transactions);
    allowed_hosts.insert(filtered.begin(), filtered.end());
  } else {
    allowed_hosts = std::move(unique_hosts);
  }

  for (const auto& user_id : need_resync) {
    std::string domain;
    try {
      domain = pcp::types::get_domain_from_id(user_id);
    } catch (const std::exception&) {
      continue;
    }
    if (!allowed_hosts.contains(domain)) {
      continue;
    }

    try {
      const auto resync_map = multi_user_device_resync({user_id}, false);
      const auto it = resync_map.find(user_id);
      if (it != resync_map.end() && it->second.has_value() &&
          !it->second->is_null() && !it->second->empty()) {
        log->debugf("Successfully resynced the device list for %s",
                    user_id.c_str());
      }
    } catch (const std::exception& e) {
      log->debugf("Could not resync the device list for %s: %s",
                  user_id.c_str(), e.what());
    }
  }
}

std::map<std::string, std::optional<pcp::Json>>
DeviceListUpdater::multi_user_device_resync(
    const std::vector<std::string>& user_ids) {
  return multi_user_device_resync(user_ids, true);
}

std::map<std::string, std::optional<pcp::Json>>
DeviceListUpdater::multi_user_device_resync(
    const std::vector<std::string>& user_ids, bool mark_failed_as_stale) {
  if (user_ids.empty()) {
    return {};
  }

  std::set<std::string> origins;
  for (const auto& user_id : user_ids) {
    origins.insert(pcp::types::UserID::from_string(user_id).domain);
  }

  if (origins.size() != 1) {
    throw pcp::api::InvalidAPICallError("Only one origin permitted, got " +
                                        pcp::util::shortstr(origins));
  }

  std::map<std::string, std::optional<pcp::Json>> result;
  std::set<std::string> failed;

  for (const auto& user_id : user_ids) {
    std::pair<std::optional<pcp::Json>, bool> resync_outcome;
    {
      auto guard = resync_linearizer_.queue(user_id);
      (void)guard;
      resync_outcome = _user_device_resync_returning_failed(user_id);
    }
    result[user_id] = std::move(resync_outcome.first);
    if (resync_outcome.second) {
      failed.insert(user_id);
    }
  }

  if (mark_failed_as_stale && !failed.empty()) {
    std::vector<std::string> failed_vec(failed.begin(), failed.end());
    store_->devices->mark_remote_users_device_caches_as_stale(failed_vec);
  }

  return result;
}

std::pair<std::optional<pcp::Json>, bool>
DeviceListUpdater::_user_device_resync_returning_failed(
    const std::string& user_id) {
  auto log = device_logger();

  if (!store_->devices->get_users_whose_devices_are_cached({user_id}).empty()) {
    const auto cached = store_->devices->get_cached_devices_for_user(user_id);
    pcp::Json cached_json = pcp::Json::object();
    for (const auto& [dev_id, dev_obj] : cached) {
      cached_json[dev_id] = dev_obj;
    }
    return {std::move(cached_json), false};
  }

  log->debugf("Attempting to resync the device list for %s", user_id.c_str());
  pcp::logging::log_kv(pcp::Json{{"message", "Doing resync to update device list."}});

  if (!federation_) {
    log->warningf("FederationClient not configured; cannot resync devices for %s",
                  user_id.c_str());
    return {std::nullopt, true};
  }

  const std::string origin = pcp::types::get_domain_from_id(user_id);
  pcp::Json result;
  try {
    result = federation_->query_user_devices(origin, user_id);
  } catch (const pcp::util::NotRetryingDestination&) {
    return {std::nullopt, true};
  } catch (const pcp::api::RequestSendFailed& e) {
    log->warningf("Failed to handle device list update for %s: %s",
                  user_id.c_str(), e.what());
    return {std::nullopt, true};
  } catch (const pcp::api::HttpResponseException& e) {
    log->warningf("Failed to handle device list update for %s: %s",
                  user_id.c_str(), e.what());
    return {std::nullopt, true};
  } catch (const pcp::api::FederationDeniedError& e) {
    pcp::logging::set_tag("error", true);
    pcp::logging::log_kv(pcp::Json{{"reason", "FederationDeniedError"}});
    log->info(e.what());
    return {std::nullopt, false};
  } catch (const std::exception& e) {
    pcp::logging::set_tag("error", true);
    pcp::logging::log_kv(pcp::Json{
        {"message", "Exception raised by federation request"},
        {"exception", e.what()},
    });
    log->exception("Failed to handle device list update for " + user_id);
    return {std::nullopt, true};
  }

  pcp::logging::log_kv(pcp::Json{{"result", result}});

  if (!result.is_object() || !result.contains("stream_id") ||
      !result.contains("devices") || !result["devices"].is_array()) {
    log->warningf("Malformed query_user_devices response for %s",
                  user_id.c_str());
    return {std::nullopt, true};
  }

  const auto [stream_id_int, stream_id_str] =
      parse_remote_stream_id(result["stream_id"]);

  std::vector<pcp::Json> devices;
  devices.reserve(result["devices"].size());
  for (const auto& dev : result["devices"]) {
    if (dev.is_object() && dev.contains("device_id") &&
        dev["device_id"].is_string()) {
      devices.push_back(dev);
    }
  }

  std::optional<pcp::Json> master_key;
  if (auto it = result.find("master_key");
      it != result.end() && it->is_object()) {
    master_key = *it;
  }

  std::optional<pcp::Json> self_signing_key;
  if (auto it = result.find("self_signing_key");
      it != result.end() && it->is_object()) {
    self_signing_key = *it;
  }

  bool ignore_devices = false;
  if (devices.size() > 1000) {
    log->warningf(
        "Ignoring device list snapshot for %s as it has >1K devs (%zu)",
        user_id.c_str(), devices.size());
    devices.clear();
    ignore_devices = true;
  } else {
    const auto prev_stream_id =
        store_->devices->get_device_list_last_stream_id_for_remote(user_id);
    const auto cached_devices =
        store_->devices->get_cached_devices_for_user(user_id);

    std::map<std::string, pcp::Json> incoming_by_id;
    for (const auto& d : devices) {
      incoming_by_id[d["device_id"].get<std::string>()] = d;
    }

    if (prev_stream_id.has_value() && cached_devices == incoming_by_id) {
      log->infof(
          "Skipping device list resync for %s, as our cache matches already",
          user_id.c_str());
      devices.clear();
      ignore_devices = true;
    }
  }

  for (const auto& device : devices) {
    log->debugf("Handling resync update '%s'/'%s', ID: '%s'", user_id.c_str(),
                device["device_id"].get<std::string>().c_str(),
                stream_id_str.c_str());
  }

  if (!ignore_devices) {
    store_->devices->update_remote_device_list_cache(user_id, devices,
                                                     stream_id_int);
  }

  store_->devices->mark_remote_user_device_cache_as_valid(user_id);

  std::vector<std::string> device_ids;
  device_ids.reserve(devices.size());
  for (const auto& device : devices) {
    device_ids.push_back(device["device_id"].get<std::string>());
  }

  const auto cross_signing_device_ids =
      process_cross_signing_key_update(user_id, master_key, self_signing_key);
  device_ids.insert(device_ids.end(), cross_signing_device_ids.begin(),
                    cross_signing_device_ids.end());

  if (!device_ids.empty() && device_handler_ != nullptr) {
    device_handler_->notify_device_update(user_id, device_ids);
  }

  {
    std::lock_guard<std::mutex> seen_lock(seen_updates_mutex_);
    seen_updates_.set(user_id, std::set<std::string>{stream_id_str});
  }

  return {std::move(result), false};
}

// ============================================================================
// DeviceHandler
// ============================================================================

DeviceHandler::DeviceHandler(DeviceHandlerDependencies deps)
    : deps_(std::move(deps)),
      server_name_(resolve_server_name(deps_)),
      instance_name_(resolve_instance_name(deps_)),
      clock_(deps_.clock),
      store_(deps_.store),
      storage_controllers_(deps_.storage_controllers),
      notifier_(deps_.notifier),
      event_sources_(deps_.event_sources),
      task_scheduler_(deps_.task_scheduler),
      pusher_pool_(deps_.pusher_pool),
      as_api_(deps_.as_api),
      auth_handler_(deps_.auth_handler),
      account_data_handler_(deps_.account_data_handler),
      query_appservices_for_keys_(
          deps_.config != nullptr
              ? deps_.config->experimental.msc3984_appservice_key_query
              : false),
      msc3890_enabled_(deps_.config != nullptr
                           ? deps_.config->experimental.msc3890_enabled
                           : false),
      dont_notify_new_devices_for_(
          deps_.config != nullptr
              ? deps_.config->registration.dont_notify_new_devices_for
              : std::set<std::string>{}),
      device_list_writers_(resolve_device_list_writers(deps_)),
      main_device_list_writer_(device_list_writers_.front()),
      delete_stale_devices_after_(
          deps_.config != nullptr
              ? deps_.config->server.delete_stale_devices_after
              : std::nullopt),
      device_list_updater_(std::make_shared<DeviceListWorkerUpdater>(deps_)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (task_scheduler_) {
    task_scheduler_->register_action(
        [this](const pcp::util::ScheduledTask& task) {
          return this->_delete_device_messages(task);
        },
        std::string(DELETE_DEVICE_MSGS_TASK_NAME));
  }

  if (deps_.federation_registry) {
    deps_.federation_registry->register_instances_for_edu(
        std::string(pcp::api::EduTypes::DEVICE_LIST_UPDATE),
        {main_device_list_writer_});
  }

  const bool run_bg =
      deps_.start_background_tasks &&
      (deps_.config == nullptr || deps_.config->worker.run_background_tasks);
  if (run_bg && delete_stale_devices_after_.has_value() && clock_ != nullptr) {
    std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
    delete_stale_devices_loop_ = clock_->looping_call(
        [this, weak_alive]() {
          auto alive = weak_alive.lock();
          if (!alive || !alive->load(std::memory_order_acquire)) {
            return;
          }
          pcp::metrics::run_as_background_process(
              "delete_stale_devices", server_name_,
              [this]() { this->_delete_stale_devices(); });
        },
        DELETE_STALE_DEVICES_INTERVAL.as_secs());
  }
}

DeviceHandler::~DeviceHandler() {
  shutdown();
}

void DeviceHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (delete_stale_devices_loop_) {
    delete_stale_devices_loop_->stop();
    delete_stale_devices_loop_.reset();
  }
  if (device_list_updater_) {
    device_list_updater_->shutdown();
  }
}

bool DeviceHandler::is_mine_id(std::string_view user_id) const noexcept {
  const auto colon = user_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return user_id.substr(colon + 1) == server_name_;
}

bool DeviceHandler::is_mine(const pcp::types::UserID& user) const noexcept {
  return user.domain == server_name_;
}

std::string DeviceHandler::pick_random_device_list_writer() const {
  if (device_list_writers_.empty()) {
    return std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
  }
  if (device_list_writers_.size() == 1) {
    return device_list_writers_.front();
  }
  thread_local std::mt19937_64 rng(std::random_device{}());
  std::uniform_int_distribution<std::size_t> dist(
      0, device_list_writers_.size() - 1);
  return device_list_writers_[dist(rng)];
}

pcp::Json DeviceHandler::query_appservices_for_device_keys(
    const std::string& user_id) {
  std::map<std::string, std::optional<std::vector<std::string>>> query;
  query.emplace(user_id, std::nullopt);

  if (deps_.appservice_query_keys) {
    return deps_.appservice_query_keys(query);
  }

  pcp::Json merged = pcp::Json::object();
  if (!as_api_ || !store_ || !store_->appservice) {
    return merged;
  }

  for (const auto& service : store_->appservice->get_app_services()) {
    if (!service.is_exclusive_user(user_id)) {
      continue;
    }
    const auto as_service =
        pcp::appservice::ApplicationService::from_config(service, clock_.get());
    const std::map<std::string, std::vector<std::string>> as_query{
        {user_id, {}}};
    const auto res = as_api_->query_keys(as_service, as_query);
    if (auto it = res.find("device_keys"); it != res.end()) {
      for (const auto& [uid, dev_map] : it->second) {
        for (const auto& [dev_id, dev_val] : dev_map) {
          merged["device_keys"][uid][dev_id] = dev_val;
        }
      }
    }
  }

  return merged;
}

void DeviceHandler::_delete_stale_devices() {
  if (!delete_stale_devices_after_.has_value()) {
    return;
  }
  const std::int64_t now_ms = clock_->time_msec();
  const std::int64_t since_ms = now_ms - *delete_stale_devices_after_;
  const auto devices =
      store_->devices->get_local_devices_not_accessed_since(since_ms);

  for (const auto& [user_id, user_devices] : devices) {
    delete_devices(user_id, user_devices);
  }
}

std::string DeviceHandler::check_device_registered(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const std::optional<std::string>& initial_device_display_name,
    const std::optional<std::string>& auth_provider_id,
    const std::optional<std::string>& auth_provider_session_id,
    bool notify) {
  check_device_name_length(initial_device_display_name);

  const bool should_notify =
      notify && !dont_notify_new_devices_for_.contains(user_id);

  if (device_id.has_value()) {
    const bool new_device = store_->devices->store_device(
        user_id, *device_id, initial_device_display_name, auth_provider_id,
        auth_provider_session_id);
    if (new_device && should_notify) {
      notify_device_update(user_id, {*device_id});
    }
    return *device_id;
  }

  for (int attempts = 0; attempts < 5; ++attempts) {
    const std::string new_device_id =
        to_upper_ascii(pcp::util::random_string(10));
    const bool new_device = store_->devices->store_device(
        user_id, new_device_id, initial_device_display_name, auth_provider_id,
        auth_provider_session_id);
    if (new_device) {
      if (should_notify) {
        notify_device_update(user_id, {new_device_id});
      }
      return new_device_id;
    }
  }

  throw pcp::api::StoreError(500, "Couldn't generate a device ID.");
}

void DeviceHandler::delete_all_devices_for_user(
    const std::string& user_id,
    const std::optional<std::string>& except_device_id) {
  auto span = pcp::logging::start_active_span("delete_all_devices_for_user");

  auto device_map = store_->devices->get_devices_by_user(user_id);
  if (except_device_id.has_value()) {
    device_map.erase(*except_device_id);
  }

  std::vector<std::string> user_device_ids;
  user_device_ids.reserve(device_map.size());
  for (const auto& [dev_id, rec] : device_map) {
    (void)rec;
    user_device_ids.push_back(dev_id);
  }

  delete_devices(user_id, user_device_ids);
}

void DeviceHandler::delete_device(const std::string& user_id,
                                  const std::string& device_id) {
  delete_devices(user_id, {device_id});
}

void DeviceHandler::delete_devices(const std::string& user_id,
                                   const std::vector<std::string>& device_ids) {
  auto log = device_logger();
  log->infof("Deleting devices %s for '%s'",
             pcp::util::shortstr(device_ids).c_str(), user_id.c_str());

  const std::int64_t to_device_stream_id =
      event_sources_ ? event_sources_->get_current_token().to_device_key
                     : store_->deviceinbox->get_to_device_stream_token();

  try {
    store_->devices->delete_devices(user_id, device_ids);
  } catch (const pcp::api::StoreError& e) {
    if (e.code == 404) {
      pcp::logging::set_tag("error", true);
      pcp::logging::set_tag("reason", "User doesn't have that device id.");
    } else {
      throw;
    }
  }

  if (msc3890_enabled_) {
    for (const auto& device_id : device_ids) {
      const std::string account_data_type =
          "org.matrix.msc3890.local_notification_settings." + device_id;
      if (account_data_handler_) {
        account_data_handler_->remove_account_data_for_user(user_id,
                                                            account_data_type);
      } else if (store_->account_data) {
        const std::int64_t max_stream_id =
            store_->account_data->remove_account_data_for_user(
                user_id, account_data_type);
        if (notifier_) {
          notifier_->on_new_event(pcp::types::StreamKeyType::ACCOUNT_DATA,
                                  max_stream_id,
                                  std::vector<std::string>{user_id});
        }
      }
    }
  }

  const auto devices_with_messages =
      store_->deviceinbox->get_devices_with_messages(user_id, device_ids);
  for (const auto& device_id : devices_with_messages) {
    if (task_scheduler_) {
      (void)task_scheduler_->schedule_task(
          std::string(DELETE_DEVICE_MSGS_TASK_NAME), device_id, std::nullopt,
          pcp::Json{
              {"user_id", user_id},
              {"device_id", device_id},
              {"up_to_stream_id", to_device_stream_id},
          });
    } else {
      // При отсутствии планировщика задач выполняем пакетную очистку синхронно.
      std::optional<std::int64_t> from_stream_id = std::nullopt;
      while (true) {
        auto [next_from, deleted_count] =
            store_->deviceinbox->delete_messages_for_device_between(
                user_id, device_id, from_stream_id, to_device_stream_id,
                DEVICE_MSGS_DELETE_BATCH_LIMIT);
        (void)deleted_count;
        if (!next_from.has_value()) {
          break;
        }
        from_stream_id = next_from;
      }
    }
  }

  if (auth_handler_) {
    auth_handler_->delete_access_tokens_for_devices(user_id, device_ids);
  } else if (store_->registration) {
    (void)store_->registration->user_delete_access_tokens_for_devices(
        user_id, device_ids);
  }

  // Pushers удаляются после отзыва токенов доступа, чтобы хуки on_logged_out
  // могли при необходимости к ним обратиться.
  if (pusher_pool_) {
    pusher_pool_->remove_pushers_by_devices(user_id, device_ids);
  }

  notify_device_update(user_id, device_ids);
}

bool DeviceHandler::upsert_device(
    const std::string& user_id,
    const std::string& device_id,
    const std::optional<std::string>& display_name) {
  check_device_name_length(display_name);

  const bool created =
      store_->devices->store_device(user_id, device_id, display_name);
  if (!created) {
    store_->devices->update_device(user_id, device_id, display_name);
  }

  notify_device_update(user_id, {device_id});
  return created;
}

void DeviceHandler::update_device(const std::string& user_id,
                                  const std::string& device_id,
                                  const pcp::Json& content) {
  std::optional<std::string> new_display_name;
  if (content.is_object()) {
    const auto it = content.find("display_name");
    if (it != content.end() && !it->is_null()) {
      if (!it->is_string()) {
        throw pcp::api::SynapseError(400, "'display_name' must be a string",
                                     pcp::api::Codes::INVALID_PARAM);
      }
      new_display_name = it->get<std::string>();
    }
  }

  check_device_name_length(new_display_name);

  try {
    store_->devices->update_device(user_id, device_id, new_display_name);
    notify_device_update(user_id, {device_id});
  } catch (const pcp::api::StoreError& e) {
    if (e.code == 404) {
      throw pcp::api::NotFoundError();
    }
    throw;
  }
}

std::vector<pcp::Json> DeviceHandler::get_devices_by_user(
    const std::string& user_id) {
  auto span = pcp::logging::start_active_span("get_devices_by_user");
  pcp::logging::set_tag("user_id", user_id);

  const auto device_map = store_->devices->get_devices_by_user(user_id);
  const auto ips =
      store_->client_ips->get_last_client_ip_by_device(user_id, std::nullopt);

  std::vector<pcp::Json> devices;
  devices.reserve(device_map.size());
  pcp::Json log_map = pcp::Json::object();

  for (const auto& [dev_id, record] : device_map) {
    pcp::Json dev_json = record.to_json();
    update_device_from_client_ips(dev_json, ips);
    log_map[dev_id] = dev_json;
    devices.push_back(std::move(dev_json));
  }

  pcp::logging::log_kv(std::move(log_map));
  return devices;
}

std::optional<std::pair<std::string, pcp::Json>>
DeviceHandler::get_dehydrated_device(const std::string& user_id) {
  return store_->devices->get_dehydrated_device(user_id);
}

std::string DeviceHandler::store_dehydrated_device(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    const pcp::Json& device_data,
    const std::optional<std::string>& initial_device_display_name,
    const pcp::Json& keys_for_device) {
  const std::string resolved_device_id = check_device_registered(
      user_id, device_id, initial_device_display_name, std::nullopt,
      std::nullopt, /*notify=*/false);

  const std::int64_t time_now = clock_->time_msec();
  const auto old_device_id = store_->devices->store_dehydrated_device(
      user_id, resolved_device_id, device_data, time_now, keys_for_device);

  // Анонсируем устройство только после сохранения его ключей.
  notify_device_update(user_id, {resolved_device_id});

  if (old_device_id.has_value()) {
    delete_devices(user_id, {*old_device_id});
  }

  return resolved_device_id;
}

void DeviceHandler::delete_dehydrated_device(const std::string& user_id,
                                             const std::string& device_id) {
  const bool success =
      store_->devices->remove_dehydrated_device(user_id, device_id);
  if (!success) {
    throw pcp::api::NotFoundError();
  }
  delete_devices(user_id, {device_id});
}

pcp::Json DeviceHandler::get_device(const std::string& user_id,
                                    const std::string& device_id) {
  auto span = pcp::logging::start_active_span("get_device");

  const auto device_opt = store_->devices->get_device(user_id, device_id);
  if (!device_opt.has_value()) {
    throw pcp::api::NotFoundError();
  }

  const auto ips =
      store_->client_ips->get_last_client_ip_by_device(user_id, device_id);

  pcp::Json device = device_opt->to_json();
  update_device_from_client_ips(device, ips);

  pcp::logging::set_tag("device", device.dump());
  pcp::logging::set_tag("ips", std::to_string(ips.size()));

  return device;
}

std::set<std::string> DeviceHandler::get_device_changes_in_shared_rooms(
    const std::string& user_id,
    const std::vector<std::string>& room_ids,
    const pcp::types::StreamToken& from_token,
    const std::optional<pcp::types::StreamToken>& now_token) {
  pcp::types::MultiWriterStreamToken now_device_lists_key =
      now_token.has_value() ? now_token->device_list_key
                            : store_->devices->get_device_stream_token();

  auto changed_users = store_->devices->get_device_list_changes_in_rooms(
      room_ids, from_token.device_list_key, now_device_lists_key);

  if (changed_users.has_value()) {
    const auto self_changed = store_->devices->get_users_whose_devices_changed(
        from_token.device_list_key, {user_id}, now_device_lists_key);
    changed_users->insert(self_changed.begin(), self_changed.end());
    return *changed_users;
  }

  // Если from_token слишком стар (nullopt), откатываемся к проверке всех собеседников.
  const auto users_who_share_room =
      store_->roommember->get_users_who_share_room_with_user(user_id);

  std::set<std::string> tracked_users(users_who_share_room.begin(),
                                      users_who_share_room.end());
  tracked_users.insert(user_id);

  std::vector<std::string> tracked_vec(tracked_users.begin(),
                                       tracked_users.end());
  return store_->devices->get_users_whose_devices_changed(
      from_token.device_list_key, tracked_vec, now_device_lists_key);
}

std::set<std::string> DeviceHandler::get_device_changes_in_shared_rooms(
    const std::string& user_id,
    const std::set<std::string>& room_ids,
    const pcp::types::StreamToken& from_token,
    const std::optional<pcp::types::StreamToken>& now_token) {
  std::vector<std::string> room_ids_vec(room_ids.begin(), room_ids.end());
  return get_device_changes_in_shared_rooms(user_id, room_ids_vec, from_token,
                                            now_token);
}

pcp::types::DeviceListUpdates DeviceHandler::get_user_ids_changed(
    const std::string& user_id, const pcp::types::StreamToken& from_token) {
  auto span = pcp::logging::start_active_span("get_user_ids_changed");
  pcp::logging::set_tag("user_id", user_id);
  pcp::logging::set_tag("from_token", from_token.debug_string());

  const pcp::types::StreamToken now_token =
      event_sources_ ? event_sources_->get_current_token()
                     : pcp::types::StreamToken::START();

  const auto joined_room_ids = store_->roommember->get_rooms_for_user(user_id);

  const auto membership_changes = query_user_membership_deltas(
      *store_, user_id, from_token.room_key, now_token.room_key);

  std::set<std::string> newly_joined_rooms;
  std::set<std::string> newly_left_rooms;
  for (const auto& change : membership_changes) {
    if (change.membership == pcp::api::Membership::JOIN) {
      if (!change.prev_membership.has_value() ||
          *change.prev_membership != pcp::api::Membership::JOIN) {
        newly_joined_rooms.insert(change.room_id);
        newly_left_rooms.erase(change.room_id);
      }
    } else if (change.prev_membership.has_value() &&
               *change.prev_membership == pcp::api::Membership::JOIN) {
      newly_joined_rooms.erase(change.room_id);
      newly_left_rooms.insert(change.room_id);
    }
  }

  std::map<std::string, std::vector<pcp::storage::main::StateDelta>>
      room_to_deltas;
  std::set<std::string> memberships_to_fetch;

  const std::vector<std::string> joined_room_vec(joined_room_ids.begin(),
                                                 joined_room_ids.end());
  const auto state_changes =
      store_->state_deltas->get_current_state_deltas_for_rooms(
          joined_room_vec, from_token.room_key, now_token.room_key);

  for (const auto& delta : state_changes) {
    if (delta.event_type != pcp::api::EventTypes::Member) {
      continue;
    }
    room_to_deltas[delta.room_id].push_back(delta);
    if (delta.event_id.has_value()) {
      memberships_to_fetch.insert(*delta.event_id);
    }
    if (delta.prev_event_id.has_value()) {
      memberships_to_fetch.insert(*delta.prev_event_id);
    }
  }

  std::map<std::string, std::optional<pcp::storage::main::EventIdMembership>>
      event_id_to_memberships;
  if (!memberships_to_fetch.empty()) {
    std::vector<std::string> fetch_vec(memberships_to_fetch.begin(),
                                       memberships_to_fetch.end());
    event_id_to_memberships =
        store_->roommember->get_membership_from_event_ids(fetch_vec);
  }

  std::set<std::string> newly_joined_or_invited_or_knocked_users;
  std::set<std::string> newly_left_users;

  for (const auto& [rid, deltas] : room_to_deltas) {
    (void)rid;
    for (const auto& delta : deltas) {
      std::optional<std::string> new_membership;
      std::optional<std::string> prev_membership;

      if (delta.event_id.has_value()) {
        if (auto it = event_id_to_memberships.find(*delta.event_id);
            it != event_id_to_memberships.end() && it->second.has_value()) {
          new_membership = it->second->membership;
        }
      }
      if (delta.prev_event_id.has_value()) {
        if (auto it = event_id_to_memberships.find(*delta.prev_event_id);
            it != event_id_to_memberships.end() && it->second.has_value()) {
          prev_membership = it->second->membership;
        }
      }

      if (is_joined_invited_or_knocked(new_membership)) {
        if (!is_joined_invited_or_knocked(prev_membership) ||
            (new_membership == std::string(pcp::api::Membership::JOIN) &&
             prev_membership != std::string(pcp::api::Membership::JOIN))) {
          newly_joined_or_invited_or_knocked_users.insert(delta.state_key);
          newly_left_users.erase(delta.state_key);
        }
      } else if (is_joined_invited_or_knocked(prev_membership)) {
        newly_joined_or_invited_or_knocked_users.erase(delta.state_key);
        newly_left_users.insert(delta.state_key);
      }
    }
  }

  auto device_list_updates = generate_sync_entry_for_device_list(
      user_id, from_token, now_token, joined_room_ids, newly_joined_rooms,
      newly_joined_or_invited_or_knocked_users, newly_left_rooms,
      newly_left_users);

  pcp::logging::log_kv(pcp::Json{
      {"changed", device_list_updates.changed},
      {"left", device_list_updates.left},
  });

  return device_list_updates;
}

pcp::types::DeviceListUpdates DeviceHandler::generate_sync_entry_for_device_list(
    const std::string& user_id,
    const pcp::types::StreamToken& since_token,
    const pcp::types::StreamToken& now_token,
    const std::set<std::string>& joined_room_ids,
    const std::set<std::string>& newly_joined_rooms,
    const std::set<std::string>& newly_joined_or_invited_or_knocked_users_in,
    const std::set<std::string>& newly_left_rooms,
    const std::set<std::string>& newly_left_users_in) {
  std::set<std::string> newly_joined_or_invited_or_knocked_users =
      newly_joined_or_invited_or_knocked_users_in;
  std::set<std::string> newly_left_users = newly_left_users_in;

  // Шаг 1a: изменения устройств пользователей в общих комнатах.
  std::set<std::string> users_that_have_changed =
      get_device_changes_in_shared_rooms(user_id, joined_room_ids, since_token,
                                         now_token);

  // Шаг 1b: пользователи во вновь присоединённых комнатах.
  for (const auto& room_id : newly_joined_rooms) {
    const auto joined_users = store_->roommember->get_users_in_room(room_id);
    newly_joined_or_invited_or_knocked_users.insert(joined_users.begin(),
                                                    joined_users.end());
  }

  users_that_have_changed.insert(
      newly_joined_or_invited_or_knocked_users.begin(),
      newly_joined_or_invited_or_knocked_users.end());

  const auto user_signatures_changed =
      store_->devices->get_users_whose_signatures_changed(
          user_id, since_token.device_list_key);
  users_that_have_changed.insert(user_signatures_changed.begin(),
                                 user_signatures_changed.end());

  // Шаг 2: пользователи, с которыми больше нет общих комнат.
  for (const auto& room_id : newly_left_rooms) {
    const auto left_users = store_->roommember->get_users_in_room(room_id);
    newly_left_users.insert(left_users.begin(), left_users.end());
  }

  if (!newly_left_users.empty()) {
    const std::vector<std::string> left_users_vec(newly_left_users.begin(),
                                                  newly_left_users.end());
    const auto left_users_rooms =
        store_->roommember->get_rooms_for_users(left_users_vec);
    for (const auto& [left_uid, entries] : left_users_rooms) {
      const bool still_shares_room = std::any_of(
          entries.begin(), entries.end(),
          [&](const std::string& rid) { return joined_room_ids.contains(rid); });
      if (still_shares_room) {
        newly_left_users.erase(left_uid);
      }
    }
  }

  pcp::types::DeviceListUpdates result;
  for (const auto& changed_uid : users_that_have_changed) {
    if (is_mine_id(changed_uid) ||
        pcp::types::is_compliant_user_id(changed_uid)) {
      result.changed.insert(changed_uid);
    }
  }
  for (const auto& left_uid : newly_left_users) {
    if (is_mine_id(left_uid) || pcp::types::is_compliant_user_id(left_uid)) {
      result.left.insert(left_uid);
    }
  }

  return result;
}

pcp::Json DeviceHandler::on_federation_query_user_devices(
    const std::string& user_id) {
  if (!is_mine(pcp::types::UserID::from_string(user_id))) {
    throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
  }

  auto [stream_id, devices] =
      store_->e2e_keys->get_e2e_device_keys_for_federation_query(user_id);
  const auto master_key =
      store_->e2e_keys->get_e2e_cross_signing_key(user_id, "master");
  const auto self_signing_key =
      store_->e2e_keys->get_e2e_cross_signing_key(user_id, "self_signing");

  if (query_appservices_for_keys_) {
    const pcp::Json appservice_results =
        query_appservices_for_device_keys(user_id);
    if (appservice_results.is_object() &&
        appservice_results.contains("device_keys") &&
        appservice_results["device_keys"].is_object() &&
        appservice_results["device_keys"].contains(user_id) &&
        appservice_results["device_keys"][user_id].is_object()) {
      const auto& appservice_devices =
          appservice_results["device_keys"][user_id];

      std::vector<pcp::Json> filtered_devices;
      filtered_devices.reserve(devices.size() + appservice_devices.size());
      for (auto& d : devices) {
        if (d.is_object() && d.contains("device_id") &&
            d["device_id"].is_string() &&
            appservice_devices.contains(d["device_id"].get<std::string>())) {
          continue;
        }
        filtered_devices.push_back(std::move(d));
      }
      for (const auto& [dev_id, dev_keys] : appservice_devices.items()) {
        filtered_devices.push_back(pcp::Json{
            {"device_id", dev_id},
            {"keys", dev_keys},
        });
      }
      devices = std::move(filtered_devices);
    }
  }

  return pcp::Json{
      {"user_id", user_id},
      {"stream_id", stream_id},
      {"devices", devices},
      {"master_key", master_key.has_value() ? *master_key : pcp::Json(nullptr)},
      {"self_signing_key",
       self_signing_key.has_value() ? *self_signing_key : pcp::Json(nullptr)},
  };
}

void DeviceHandler::handle_room_un_partial_stated(const std::string& room_id) {
  if (deps_.replication_clients.handle_room_un_partial_stated) {
    deps_.replication_clients.handle_room_un_partial_stated(
        pick_random_device_list_writer(), room_id);
    return;
  }
  throw std::runtime_error(
      "handle_room_un_partial_stated replication client is not configured");
}

void DeviceHandler::notify_device_update(
    const std::string& user_id, const std::vector<std::string>& device_ids) {
  auto span = pcp::logging::start_active_span("notify_device_update");
  std::optional<pcp::util::Measure> measure;
  if (clock_) {
    measure.emplace(*clock_, "notify_device_update", server_name_);
  }

  if (deps_.replication_clients.notify_device_update) {
    deps_.replication_clients.notify_device_update(
        pick_random_device_list_writer(), user_id, device_ids);
    return;
  }
  throw std::runtime_error(
      "notify_device_update replication client is not configured");
}

void DeviceHandler::notify_user_signature_update(
    const std::string& from_user_id, const std::vector<std::string>& user_ids) {
  if (deps_.replication_clients.notify_user_signature_update) {
    deps_.replication_clients.notify_user_signature_update(
        pick_random_device_list_writer(), from_user_id, user_ids);
    return;
  }
  throw std::runtime_error(
      "notify_user_signature_update replication client is not configured");
}

void DeviceHandler::handle_new_device_update() {
  if (deps_.replication_clients.handle_new_device_update) {
    deps_.replication_clients.handle_new_device_update(main_device_list_writer_);
    return;
  }
  throw std::runtime_error(
      "handle_new_device_update replication client is not configured");
}

std::map<std::string, std::optional<pcp::Json>>
DeviceHandler::resync_remote_device_lists(
    const std::vector<std::string>& user_ids) {
  return device_list_updater_->multi_user_device_resync(user_ids);
}

pcp::util::TaskResult DeviceHandler::_delete_device_messages(
    const pcp::util::ScheduledTask& task) {
  if (!task.params.has_value() || !task.params->is_object()) {
    return pcp::util::TaskResult{
        .status = pcp::util::TaskStatus::FAILED,
        .result = std::nullopt,
        .error = "Missing params for delete_device_messages task",
    };
  }

  const auto& params = *task.params;
  const std::string user_id = params.at("user_id").get<std::string>();
  const std::string device_id = params.at("device_id").get<std::string>();
  const std::int64_t up_to_stream_id =
      params.at("up_to_stream_id").get<std::int64_t>();

  std::optional<std::int64_t> from_stream_id = std::nullopt;
  while (true) {
    auto [next_from, deleted_count] =
        store_->deviceinbox->delete_messages_for_device_between(
            user_id, device_id, from_stream_id, up_to_stream_id,
            DEVICE_MSGS_DELETE_BATCH_LIMIT);
    (void)deleted_count;

    if (!next_from.has_value()) {
      return pcp::util::TaskResult{
          .status = pcp::util::TaskStatus::COMPLETE,
          .result = std::nullopt,
          .error = std::nullopt,
      };
    }

    from_stream_id = next_from;
    if (clock_) {
      clock_->sleep(DEVICE_MSGS_DELETE_SLEEP.as_secs());
    }
  }
}

std::shared_ptr<pcp::replication::http::DeviceListUpdaterInterface>
DeviceHandler::device_list_updater() const {
  return device_list_updater_;
}

// ============================================================================
// DeviceWriterHandler
// ============================================================================

DeviceWriterHandler::DeviceWriterHandler(DeviceHandlerDependencies deps)
    : DeviceHandler(std::move(deps)),
      federation_sender_(deps_.should_send_federation ? deps_.federation_sender
                                                      : nullptr),
      is_main_device_list_writer_(instance_name_ == main_device_list_writer_) {
  if (is_main_device_list_writer_) {
    device_list_writer_updater_ =
        std::make_shared<DeviceListUpdater>(deps_, this);
    device_list_updater_ = device_list_writer_updater_;

    if (deps_.federation_registry) {
      std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
      deps_.federation_registry->register_edu_handler(
          std::string(pcp::api::EduTypes::DEVICE_LIST_UPDATE),
          [this, weak_alive](const std::string& origin,
                             const pcp::Json& content) {
            auto alive = weak_alive.lock();
            if (!alive || !alive->load(std::memory_order_acquire)) {
              return;
            }
            if (device_list_writer_updater_) {
              device_list_writer_updater_->incoming_device_list_update(origin,
                                                                       content);
            }
          });
    }

    if (deps_.start_background_tasks && clock_ != nullptr) {
      std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
      // Проверяем неконвертированные обновления при запуске (аналог call_when_running).
      startup_conversion_call_ = clock_->call_later(
          0.0, [this, weak_alive]() {
            auto alive = weak_alive.lock();
            if (!alive || !alive->load(std::memory_order_acquire)) {
              return;
            }
            this->_handle_new_device_update_async();
          });

      conversion_lag_loop_ = clock_->looping_call(
          [this, weak_alive]() {
            auto alive = weak_alive.lock();
            if (!alive || !alive->load(std::memory_order_acquire)) {
              return;
            }
            this->_report_device_list_conversion_lag();
          },
          DEVICE_LIST_CONVERSION_LAG_GAUGE_METRIC_UPDATE_INTERVAL.as_secs());
    }
  }
}

DeviceWriterHandler::~DeviceWriterHandler() {
  shutdown();
}

void DeviceWriterHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
  if (startup_conversion_call_) {
    if (clock_) {
      clock_->cancel_call_later(startup_conversion_call_,
                                /*ignore_errs=*/true);
    }
    startup_conversion_call_.reset();
  }
  if (conversion_lag_loop_) {
    conversion_lag_loop_->stop();
    conversion_lag_loop_.reset();
  }

  std::optional<std::future<void>> pending_future;
  {
    std::lock_guard<std::mutex> lock(conversion_mutex_);
    pending_future = std::move(conversion_future_);
    conversion_future_.reset();
  }
  if (pending_future.has_value() && pending_future->valid()) {
    try {
      pending_future->get();
    } catch (...) {
    }
  }

  if (device_list_writer_updater_) {
    device_list_writer_updater_->shutdown();
  }

  DeviceHandler::shutdown();
}

void DeviceWriterHandler::notify_device_update(
    const std::string& user_id, const std::vector<std::string>& device_ids) {
  auto span = pcp::logging::start_active_span("notify_device_update");
  std::optional<pcp::util::Measure> measure;
  if (clock_) {
    measure.emplace(*clock_, "notify_device_update", server_name_);
  }
  auto log = device_logger();

  if (device_ids.empty()) {
    return;
  }

  const auto room_ids_set = store_->roommember->get_rooms_for_user(user_id);
  std::vector<std::string> room_ids(room_ids_set.begin(), room_ids_set.end());

  const auto position = store_->devices->add_device_change_to_streams(
      user_id, device_ids, room_ids);
  if (!position.has_value()) {
    return;
  }

  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    for (const auto& device_id : device_ids) {
      log->debugf("Notifying about update '%s'/'%s', ID: %lld", user_id.c_str(),
                  device_id.c_str(), static_cast<long long>(*position));
    }
  }

  // Передаём также сам user_id, чтобы пользователь всегда получал обновления своих устройств.
  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::DEVICE_LIST,
                            pcp::types::MultiWriterStreamToken(*position),
                            std::vector<std::string>{user_id}, room_ids);
  }

  if (is_mine(pcp::types::UserID::from_string(user_id))) {
    handle_new_device_update();
  }
}

void DeviceWriterHandler::notify_user_signature_update(
    const std::string& from_user_id, const std::vector<std::string>& user_ids) {
  const std::int64_t position =
      store_->devices->add_user_signature_change_to_streams(from_user_id,
                                                            user_ids);
  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::DEVICE_LIST,
                            pcp::types::MultiWriterStreamToken(position),
                            std::vector<std::string>{from_user_id});
  }
}

void DeviceWriterHandler::handle_new_device_update() {
  if (!is_main_device_list_writer_) {
    DeviceHandler::handle_new_device_update();
    return;
  }
  _handle_new_device_update_async();
}

void DeviceWriterHandler::_report_device_list_conversion_lag() {
  pcp::metrics::run_as_background_process(
      "_report_device_list_conversion_lag", server_name_, [this]() {
        const auto [oldest_ts, last_converted_pos] =
            store_->devices->get_device_list_conversion_lag();

        std::int64_t device_list_conversion_lag_ms = 0;
        if (oldest_ts.has_value() && clock_ != nullptr) {
          device_list_conversion_lag_ms =
              std::max<std::int64_t>(0, clock_->time_msec() - *oldest_ts);
        }

        device_list_conversion_lag_gauge()
            .labels(pcp::metrics::LabelMap{
                {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
            .set(static_cast<double>(device_list_conversion_lag_ms) / 1000.0);

        const std::int64_t current_pos =
            store_->devices->get_device_stream_token().stream;
        device_list_conversion_stream_lag_gauge()
            .labels(pcp::metrics::LabelMap{
                {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_}})
            .set(static_cast<double>(
                std::max<std::int64_t>(0, current_pos - last_converted_pos)));
      });
}

void DeviceWriterHandler::_handle_new_device_update_async() {
  if (!is_main_device_list_writer_) {
    throw std::logic_error(
        "_handle_new_device_update_async called on non-main device list writer");
  }
  if (!alive_flag_ || !alive_flag_->load(std::memory_order_acquire)) {
    return;
  }

  std::optional<std::future<void>> finished_previous;
  {
    std::lock_guard<std::mutex> lock(conversion_mutex_);
    if (handle_new_device_update_is_processing_) {
      handle_new_device_update_new_data_ = true;
      return;
    }
    handle_new_device_update_is_processing_ = true;
    finished_previous = std::move(conversion_future_);
    conversion_future_.reset();

    if (deps_.start_background_tasks) {
      std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
      conversion_future_ = pcp::metrics::run_as_background_process_async(
          "_handle_new_device_update_async", server_name_,
          [this, weak_alive]() {
            auto alive = weak_alive.lock();
            if (!alive || !alive->load(std::memory_order_acquire)) {
              std::lock_guard<std::mutex> g(conversion_mutex_);
              handle_new_device_update_is_processing_ = false;
              return;
            }
            this->run_handle_new_device_update_loop();
          });
      return;
    }
  }

  // В синхронном режиме (например, в детерминированных тестах) выполняем цикл напрямую.
  if (finished_previous.has_value() && finished_previous->valid()) {
    try {
      finished_previous->get();
    } catch (...) {
    }
  }
  pcp::metrics::run_as_background_process(
      "_handle_new_device_update_async", server_name_,
      [this]() { this->run_handle_new_device_update_loop(); });
}

void DeviceWriterHandler::run_handle_new_device_update_loop() {
  auto log = device_logger();

  std::optional<std::int64_t> current_stream_id;
  std::set<std::string> hosts_already_sent_to;

  struct ProcessingGuard {
    DeviceWriterHandler* self;
    ~ProcessingGuard() {
      std::lock_guard<std::mutex> lock(self->conversion_mutex_);
      self->handle_new_device_update_is_processing_ = false;
    }
  } guard{this};

  auto [stream_id, room_id] =
      store_->devices->get_device_change_last_converted_pos();

  while (alive_flag_ && alive_flag_->load(std::memory_order_acquire)) {
    {
      std::lock_guard<std::mutex> lock(conversion_mutex_);
      handle_new_device_update_new_data_ = false;
    }

    const std::int64_t max_stream_id =
        store_->devices->get_device_stream_token().stream;
    const auto rows =
        store_->devices->get_unconverted_outbound_room_pokes(stream_id, room_id);

    if (rows.empty()) {
      if (max_stream_id > stream_id) {
        stream_id = max_stream_id;
        room_id.clear();
        store_->devices->set_device_change_last_converted_pos(stream_id,
                                                              room_id);
      }

      std::lock_guard<std::mutex> lock(conversion_mutex_);
      if (handle_new_device_update_new_data_) {
        continue;
      }
      return;
    }

    for (const auto& row : rows) {
      std::set<std::string> hosts;

      bool row_user_is_mine = false;
      try {
        row_user_is_mine =
            is_mine(pcp::types::UserID::from_string(row.user_id));
      } catch (const std::exception&) {
        row_user_is_mine = is_mine_id(row.user_id);
      }

      if (row_user_is_mine) {
        if (storage_controllers_ && storage_controllers_->state) {
          hosts = storage_controllers_->state
                      ->get_current_hosts_in_room_or_partial_state_approximation(
                          row.room_id);
        } else {
          hosts = store_->roommember->get_current_hosts_in_room(row.room_id);
        }
        hosts.erase(server_name_);
      }

      if (current_stream_id.has_value() &&
          *current_stream_id == row.stream_id) {
        for (const auto& already : hosts_already_sent_to) {
          hosts.erase(already);
        }
      }

      const std::vector<std::string> hosts_vec(hosts.begin(), hosts.end());
      store_->devices->add_device_list_outbound_pokes(
          row.user_id, row.device_id, row.room_id, hosts_vec,
          row.opentracing_context);

      store_->devices->mark_redundant_device_lists_pokes(
          row.user_id, row.device_id, row.room_id, row.stream_id);

      if (notifier_) {
        notifier_->notify_replication();
      }

      if (!hosts_vec.empty() && federation_sender_) {
        log->infof("Sending device list update notif for '%s' to: %s",
                   row.user_id.c_str(), pcp::util::shortstr(hosts_vec).c_str());
        federation_sender_->send_device_messages(hosts_vec, /*immediate=*/false);
      }

      if (!current_stream_id.has_value() ||
          *current_stream_id != row.stream_id) {
        hosts_already_sent_to.clear();
      }
      hosts_already_sent_to.insert(hosts.begin(), hosts.end());
      current_stream_id = row.stream_id;
    }

    stream_id = rows.back().stream_id;
    room_id = rows.back().room_id;
    store_->devices->set_device_change_last_converted_pos(stream_id, room_id);
  }
}

void DeviceWriterHandler::handle_room_un_partial_stated(
    const std::string& room_id) {
  auto log = device_logger();

  // 1. Воспроизводим отложенные удалённые обновления списков устройств.
  if (device_list_updater_) {
    device_list_updater_->handle_room_un_partial_stated(room_id);
  }

  // 2. Воспроизводим локальные изменения устройств для серверов, неизвестных при partial join.
  const auto [join_event_id_opt, device_lists_stream_id] =
      store_->room
          ->get_join_event_id_and_device_lists_stream_id_for_partial_state(
              room_id);

  std::set<std::pair<std::string, std::string>> local_changes;
  const auto changes = store_->devices->get_device_list_changes_in_room(
      room_id, device_lists_stream_id);
  if (changes.has_value()) {
    for (const auto& [u, d] : *changes) {
      bool u_is_mine = false;
      try {
        u_is_mine = is_mine(pcp::types::UserID::from_string(u));
      } catch (const std::exception&) {
        u_is_mine = is_mine_id(u);
      }
      if (u_is_mine) {
        local_changes.emplace(u, d);
      }
    }
  } else {
    const auto local_users = store_->roommember->get_local_users_in_room(room_id);
    local_changes = store_->devices->get_device_changes_for_users(
        pcp::types::MultiWriterStreamToken(device_lists_stream_id), local_users);
  }

  if (local_changes.empty()) {
    return;
  }

  pcp::types::StateMap<std::string> join_state_ids;
  if (join_event_id_opt.has_value() && storage_controllers_ &&
      storage_controllers_->state) {
    join_state_ids = storage_controllers_->state->get_state_ids_for_event(
        *join_event_id_opt, std::nullopt, /*await_full_state=*/false);
  }

  const auto current_state_ids =
      store_->state->get_partial_current_state_ids(room_id);

  std::set<pcp::types::StateKey> all_keys;
  for (const auto& [k, v] : join_state_ids) {
    (void)v;
    all_keys.insert(k);
  }
  for (const auto& [k, v] : current_state_ids) {
    (void)v;
    all_keys.insert(k);
  }

  std::set<std::string> potentially_changed_hosts;
  for (const auto& key : all_keys) {
    if (key.first != pcp::api::EventTypes::Member) {
      continue;
    }
    const auto prev_it = join_state_ids.find(key);
    const auto curr_it = current_state_ids.find(key);
    const std::optional<std::string> prev =
        prev_it != join_state_ids.end()
            ? std::optional<std::string>(prev_it->second)
            : std::nullopt;
    const std::optional<std::string> current =
        curr_it != current_state_ids.end()
            ? std::optional<std::string>(curr_it->second)
            : std::nullopt;

    if (prev != current) {
      try {
        potentially_changed_hosts.insert(
            pcp::types::get_domain_from_id(key.second));
      } catch (const std::exception&) {
      }
    }
  }

  const auto current_hosts_in_room =
      store_->roommember->get_current_hosts_in_room(room_id);
  potentially_changed_hosts.insert(current_hosts_in_room.begin(),
                                   current_hosts_in_room.end());

  const auto known_hosts_at_join =
      store_->room->get_partial_state_servers_at_join(room_id);
  if (known_hosts_at_join.has_value()) {
    for (const auto& host : *known_hosts_at_join) {
      potentially_changed_hosts.erase(host);
    }
  }

  potentially_changed_hosts.erase(server_name_);

  if (potentially_changed_hosts.empty()) {
    return;
  }

  log->infof("Found %zu changed hosts to send device list updates to",
             potentially_changed_hosts.size());

  const std::vector<std::string> hosts_vec(potentially_changed_hosts.begin(),
                                           potentially_changed_hosts.end());
  for (const auto& [user_id, device_id] : local_changes) {
    store_->devices->add_device_list_outbound_pokes(
        user_id, device_id, room_id, hosts_vec, std::nullopt);
  }

  if (notifier_) {
    notifier_->notify_replication();
  }
  if (federation_sender_) {
    federation_sender_->send_device_messages(hosts_vec, /*immediate=*/false);
  }
}

void DeviceWriterHandler::handle_device_list_update(const std::string& origin,
                                                    pcp::Json edu_content) {
  if (!device_list_writer_updater_) {
    throw std::runtime_error(
        "handle_device_list_update is only supported on the main device list "
        "writer");
  }
  device_list_writer_updater_->incoming_device_list_update(
      origin, std::move(edu_content));
}

void DeviceWriterHandler::resync_remote_device_lists() {
  if (device_list_writer_updater_) {
    device_list_writer_updater_->_maybe_retry_device_resync();
  }
}

// ============================================================================
// DeviceMessageHandler (synapse/handlers/devicemessage.py)
// ============================================================================

class DeviceMessageHandler::StoreRatelimitAdapter final
    : public pcp::api::RatelimitStoreInterface {
 public:
  explicit StoreRatelimitAdapter(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_id(
      const std::string& as_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    const auto svc = store_->appservice->get_app_service_by_id(as_id);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{
        .id = svc->id,
        .rate_limited = svc->rate_limited,
    };
  }

  std::optional<pcp::api::RatelimitAppServiceInfo> get_app_service_by_user_id(
      const std::string& user_id) override {
    if (!store_ || !store_->appservice) {
      return std::nullopt;
    }
    const auto svc = store_->appservice->get_app_service_by_user_id(user_id);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{
        .id = svc->id,
        .rate_limited = svc->rate_limited,
    };
  }

  std::optional<pcp::api::UserRatelimitOverride> get_ratelimit_for_user(
      const std::string& user_id) override {
    if (!store_ || !store_->room) {
      return std::nullopt;
    }
    const auto ov = store_->room->get_ratelimit_for_user(user_id);
    if (!ov.has_value()) {
      return std::nullopt;
    }
    pcp::api::UserRatelimitOverride res;
    if (ov->messages_per_second.has_value()) {
      res.messages_per_second = static_cast<double>(*ov->messages_per_second);
    }
    res.burst_count = ov->burst_count;
    return res;
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

DeviceMessageHandler::DeviceMessageHandler(
    DeviceMessageHandlerDependencies deps)
    : server_name_(
          !deps.server_name.empty()
              ? deps.server_name
              : (deps.config != nullptr && !deps.config->server.server_name.empty()
                     ? deps.config->server.server_name
                     : (deps.store != nullptr && !deps.store->server_name().empty()
                            ? deps.store->server_name()
                            : std::string("localhost")))),
      instance_name_(
          !deps.instance_name.empty()
              ? deps.instance_name
              : (deps.config != nullptr &&
                         !deps.config->worker.instance_name.empty()
                     ? deps.config->worker.instance_name
                     : std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME))),
      clock_(std::move(deps.clock)),
      store_(std::move(deps.store)),
      notifier_(std::move(deps.notifier)),
      device_handler_(std::move(deps.device_handler)),
      event_sources_(std::move(deps.event_sources)),
      federation_sender_(deps.should_send_federation
                             ? std::move(deps.federation_sender)
                             : nullptr),
      ratelimit_store_adapter_(std::make_unique<StoreRatelimitAdapter>(store_)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  const pcp::api::RatelimitSettings rc_cfg =
      deps.config != nullptr
          ? deps.config->ratelimiting.rc_key_requests
          : pcp::api::RatelimitSettings{"rc_key_requests", 20.0, 100};

  if (clock_) {
    ratelimiter_ = std::make_unique<pcp::api::Ratelimiter>(
        ratelimit_store_adapter_.get(), *clock_, rc_cfg,
        deps.ratelimit_callbacks);
  }

  if (deps.federation_registry) {
    const std::vector<std::string> to_device_writers =
        (deps.config != nullptr &&
         !deps.config->worker.writers.to_device.empty())
            ? deps.config->worker.writers.to_device
            : std::vector<std::string>{
                  std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME)};

    const bool is_to_device_writer =
        std::find(to_device_writers.begin(), to_device_writers.end(),
                  instance_name_) != to_device_writers.end();

    if (is_to_device_writer) {
      std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
      deps.federation_registry->register_edu_handler(
          std::string(pcp::api::EduTypes::DIRECT_TO_DEVICE),
          [this, weak_alive](const std::string& origin,
                             const pcp::Json& content) {
            auto alive = weak_alive.lock();
            if (!alive || !alive->load(std::memory_order_acquire)) {
              return;
            }
            this->on_direct_to_device_edu(origin, content);
          });
    } else {
      deps.federation_registry->register_instances_for_edu(
          std::string(pcp::api::EduTypes::DIRECT_TO_DEVICE), to_device_writers);
    }
  }
}

DeviceMessageHandler::~DeviceMessageHandler() {
  shutdown();
}

void DeviceMessageHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }

  std::vector<std::future<void>> pending;
  {
    std::lock_guard<std::mutex> lock(bg_futures_mutex_);
    pending = std::move(bg_futures_);
    bg_futures_.clear();
  }
  for (auto& fut : pending) {
    if (fut.valid()) {
      try {
        fut.get();
      } catch (...) {
      }
    }
  }
}

void DeviceMessageHandler::reap_finished_futures_locked() {
  auto it = std::remove_if(
      bg_futures_.begin(), bg_futures_.end(), [](const std::future<void>& fut) {
        return !fut.valid() ||
               fut.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
      });
  bg_futures_.erase(it, bg_futures_.end());
}

bool DeviceMessageHandler::is_mine(const pcp::types::UserID& user) const noexcept {
  return user.domain == server_name_;
}

void DeviceMessageHandler::on_direct_to_device_edu(const std::string& origin,
                                                   const pcp::Json& content) {
  auto log = devicemessage_logger();

  if (!content.is_object() || !content.contains("sender") ||
      !content["sender"].is_string() || !content.contains("type") ||
      !content["type"].is_string() || !content.contains("message_id") ||
      !content["message_id"].is_string() || !content.contains("messages") ||
      !content["messages"].is_object()) {
    throw pcp::api::SynapseError(400, "Malformed m.direct_to_device EDU",
                                 pcp::api::Codes::BAD_JSON);
  }

  const std::string sender_user_id = content["sender"].get<std::string>();
  std::string sender_domain;
  try {
    sender_domain = pcp::types::get_domain_from_id(sender_user_id);
  } catch (const std::exception&) {
    sender_domain.clear();
  }

  if (origin != sender_domain) {
    log->warningf("Dropping device message from '%s' with spoofed sender '%s'",
                  origin.c_str(), sender_user_id.c_str());
    return;
  }

  if (!pcp::types::is_compliant_user_id(sender_user_id)) {
    log->warningf(
        "Dropping device message from '%s' with non-compliant sender '%s'",
        origin.c_str(), sender_user_id.c_str());
    return;
  }

  const std::string message_type = content["type"].get<std::string>();
  const std::string message_id = content["message_id"].get<std::string>();

  std::map<std::string, std::map<std::string, pcp::Json>> local_messages;

  for (const auto& [user_id, by_device] : content["messages"].items()) {
    if (!is_mine(pcp::types::UserID::from_string(user_id))) {
      log->warningf("To-device message to non-local user %s", user_id.c_str());
      throw pcp::api::SynapseError(400, "Not a user here");
    }

    if (!by_device.is_object() || by_device.empty()) {
      continue;
    }

    // Ограничиваем частоту m.room_key_request по удалённому отправителю.
    if (message_type == pcp::api::ToDeviceEventTypes::RoomKeyRequest &&
        ratelimiter_) {
      const std::string rl_key =
          make_key_request_ratelimit_key(sender_user_id, std::nullopt);
      const auto [allowed, unused_time] =
          ratelimiter_->can_do_action(std::nullopt, rl_key);
      (void)unused_time;
      if (!allowed) {
        log->infof("Dropping room_key_request from %s to %s due to rate limit",
                   sender_user_id.c_str(), user_id.c_str());
        continue;
      }
    }

    std::map<std::string, pcp::Json> messages_by_device;
    for (const auto& [device_id, message_content] : by_device.items()) {
      messages_by_device.emplace(device_id,
                                 pcp::Json{
                                     {"content", message_content},
                                     {"type", message_type},
                                     {"sender", sender_user_id},
                                 });
    }
    local_messages.emplace(user_id, std::move(messages_by_device));

    _check_for_unknown_devices(message_type, sender_user_id, by_device);
  }

  const std::int64_t last_stream_id =
      store_->deviceinbox->add_messages_from_remote_to_device_inbox(
          origin, message_id, local_messages);

  std::vector<std::string> affected_users;
  affected_users.reserve(local_messages.size());
  for (const auto& [uid, dev_map] : local_messages) {
    (void)dev_map;
    affected_users.push_back(uid);
  }

  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::TO_DEVICE, last_stream_id,
                            affected_users);
  }
}

void DeviceMessageHandler::_check_for_unknown_devices(
    const std::string& message_type,
    const std::string& sender_user_id,
    const pcp::Json& by_device) {
  if (message_type != pcp::api::ToDeviceEventTypes::RoomKeyRequest) {
    return;
  }

  auto log = devicemessage_logger();

  std::set<std::string> requesting_device_ids;
  if (by_device.is_object()) {
    for (const auto& [dev_id, message_content] : by_device.items()) {
      (void)dev_id;
      if (message_content.is_object()) {
        if (const auto it = message_content.find("requesting_device_id");
            it != message_content.end() && it->is_string()) {
          requesting_device_ids.insert(it->get<std::string>());
        }
      }
    }
  }

  if (requesting_device_ids.empty()) {
    return;
  }

  const auto room_ids = store_->roommember->get_rooms_for_user(sender_user_id);
  if (room_ids.empty()) {
    log->infof(
        "Received device message from remote device we don't share a room "
        "with: %s %s",
        sender_user_id.c_str(),
        pcp::util::shortstr(requesting_device_ids).c_str());
    return;
  }

  const auto cached_devices =
      store_->devices->get_cached_devices_for_user(sender_user_id);

  std::set<std::string> unknown_devices;
  for (const auto& dev_id : requesting_device_ids) {
    if (!cached_devices.contains(dev_id)) {
      unknown_devices.insert(dev_id);
    }
  }

  if (!unknown_devices.empty()) {
    log->infof(
        "Received device message from remote device not in our cache: %s %s",
        sender_user_id.c_str(), pcp::util::shortstr(unknown_devices).c_str());
    store_->devices->mark_remote_users_device_caches_as_stale({sender_user_id});

    if (device_handler_ && device_handler_->device_list_worker_updater() &&
        alive_flag_ && alive_flag_->load(std::memory_order_acquire)) {
      auto updater = device_handler_->device_list_worker_updater();
      std::weak_ptr<std::atomic<bool>> weak_alive = alive_flag_;
      auto fut = pcp::metrics::run_as_background_process_async(
          "resync_unknown_remote_device", server_name_,
          [updater, weak_alive, sender_user_id]() {
            auto alive = weak_alive.lock();
            if (!alive || !alive->load(std::memory_order_acquire)) {
              return;
            }
            (void)updater->multi_user_device_resync({sender_user_id});
          });
      std::lock_guard<std::mutex> lock(bg_futures_mutex_);
      reap_finished_futures_locked();
      bg_futures_.push_back(std::move(fut));
    }
  }
}

void DeviceMessageHandler::send_device_message(
    const pcp::types::Requester& requester,
    const std::string& message_type,
    const std::map<std::string, std::map<std::string, pcp::Json>>& messages) {
  pcp::Json messages_json = pcp::Json::object();
  for (const auto& [user_id, by_device] : messages) {
    pcp::Json dev_json = pcp::Json::object();
    for (const auto& [device_id, content] : by_device) {
      dev_json[device_id] = content;
    }
    messages_json[user_id] = std::move(dev_json);
  }
  send_device_message(requester, message_type, messages_json);
}

void DeviceMessageHandler::send_device_message(
    const pcp::types::Requester& requester,
    const std::string& message_type,
    const pcp::Json& messages) {
  auto log = devicemessage_logger();

  if (!messages.is_object()) {
    throw pcp::api::SynapseError(400, "'messages' must be a JSON object",
                                 pcp::api::Codes::BAD_JSON);
  }

  const std::string sender_user_id = requester.user().to_string();

  pcp::logging::set_tag(std::string(pcp::logging::SynapseTags::TO_DEVICE_TYPE),
                        message_type);
  pcp::logging::set_tag(
      std::string(pcp::logging::SynapseTags::TO_DEVICE_SENDER), sender_user_id);

  std::map<std::string, std::map<std::string, pcp::Json>> local_messages;
  // destination -> {recipient_user_id -> {device_id -> content}}
  std::map<std::string, pcp::Json> remote_messages;

  for (const auto& [user_id, by_device] : messages.items()) {
    if (!pcp::types::UserID::is_valid(user_id)) {
      log->warningf("Ignoring attempt to send device message to invalid user: '%s'",
                    user_id.c_str());
      continue;
    }

    if (!by_device.is_object()) {
      throw pcp::api::SynapseError(
          400, "Per-user messages entry must be a JSON object",
          pcp::api::Codes::BAD_JSON);
    }

    for (const auto& [device_id, message_content] : by_device.items()) {
      const std::size_t message_len =
          pcp::util::encode_canonical_json(message_content).size();
      if (message_len > pcp::api::MAX_TO_DEVICE_CONTENT_SIZE) {
        throw pcp::api::EventSizeError(
            "To-device message for " + user_id + ":" + device_id +
                " is too large to send (" + std::to_string(message_len) +
                " > " + std::to_string(pcp::api::MAX_TO_DEVICE_CONTENT_SIZE) +
                ")",
            /*unpersistable=*/true);
      }

      pcp::Json msgid_val = nullptr;
      const std::string msgid_key(pcp::api::EventContentFields::TO_DEVICE_MSGID);
      if (message_content.is_object() && message_content.contains(msgid_key)) {
        msgid_val = message_content[msgid_key];
      }
      pcp::logging::log_kv(pcp::Json{
          {"event", "send_to_device_message"},
          {"user_id", user_id},
          {"device_id", device_id},
          {msgid_key, std::move(msgid_val)},
      });
    }

    // Ограничиваем частоту локальных межпользовательских запросов ключей комнат.
    if (message_type == pcp::api::ToDeviceEventTypes::RoomKeyRequest &&
        user_id != sender_user_id && ratelimiter_) {
      pcp::api::RatelimitRequester rl_req{
          .user_id = sender_user_id,
          .authenticated_entity = requester.authenticated_entity,
          .app_service_id = requester.app_service_id,
      };
      const std::string rl_key =
          make_key_request_ratelimit_key(sender_user_id, requester.device_id);
      const auto [allowed, unused_time] =
          ratelimiter_->can_do_action(rl_req, rl_key);
      (void)unused_time;
      if (!allowed) {
        pcp::logging::log_kv(
            pcp::Json{{"message", "dropping key requests to " + user_id}});
        log->infof("Dropping room_key_request from %s to %s due to rate limit",
                   sender_user_id.c_str(), user_id.c_str());
        continue;
      }
    }

    if (is_mine(pcp::types::UserID::from_string(user_id))) {
      std::map<std::string, pcp::Json> messages_by_device;
      for (const auto& [device_id, message_content] : by_device.items()) {
        messages_by_device.emplace(device_id,
                                   pcp::Json{
                                       {"content", message_content},
                                       {"type", message_type},
                                       {"sender", sender_user_id},
                                   });
      }
      if (!messages_by_device.empty()) {
        local_messages.emplace(user_id, std::move(messages_by_device));
      }
    } else {
      const std::string destination = pcp::types::get_domain_from_id(user_id);
      auto& dest_map = remote_messages[destination];
      if (!dest_map.is_object()) {
        dest_map = pcp::Json::object();
      }
      dest_map[user_id] = by_device;
    }
  }

  std::int64_t last_stream_id =
      store_->deviceinbox->add_local_messages_from_client_to_device_inbox(
          local_messages);

  std::vector<std::string> remote_destinations;
  remote_destinations.reserve(remote_messages.size());

  for (const auto& [destination, dest_messages] : remote_messages) {
    remote_destinations.push_back(destination);
    auto split_edus = split_device_messages_into_edus(
        sender_user_id, message_type, dest_messages);
    for (auto& edu : split_edus) {
      const auto text_map = pcp::logging::get_active_span_text_map();
      edu["org.matrix.opentracing_context"] =
          pcp::util::encode_json(pcp::Json(text_map));
      const std::string msg_id = edu["message_id"].get<std::string>();

      std::map<std::string, pcp::Json> single_dest_map;
      single_dest_map.emplace(destination, std::move(edu));
      last_stream_id =
          store_->deviceinbox->add_remote_messages_from_client_to_device_inbox(
              single_dest_map);

      pcp::logging::log_kv(pcp::Json{
          {"destination", destination},
          {"message_id", msg_id},
      });
    }
  }

  std::vector<std::string> local_users;
  local_users.reserve(local_messages.size());
  for (const auto& [uid, dev_map] : local_messages) {
    (void)dev_map;
    local_users.push_back(uid);
  }

  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::TO_DEVICE, last_stream_id,
                            local_users);
  }

  if (federation_sender_ && !remote_destinations.empty()) {
    federation_sender_->send_device_messages(remote_destinations);
  }
}

DehydratedEvents DeviceMessageHandler::get_events_for_dehydrated_device(
    const pcp::types::Requester& requester,
    const std::string& device_id,
    const std::optional<std::string>& since_token,
    std::int64_t limit) {
  auto log = devicemessage_logger();
  const std::string user_id = requester.user().to_string();

  const auto dehydrated_device =
      device_handler_ ? device_handler_->get_dehydrated_device(user_id)
                      : store_->devices->get_dehydrated_device(user_id);
  if (!dehydrated_device.has_value()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::FORBIDDEN,
                                 "No dehydrated device exists",
                                 pcp::api::Codes::FORBIDDEN);
  }

  const std::string& dehydrated_device_id = dehydrated_device->first;
  if (device_id != dehydrated_device_id) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::FORBIDDEN,
        "You may only fetch messages for your dehydrated device",
        pcp::api::Codes::FORBIDDEN);
  }

  std::int64_t since_stream_id = 0;
  if (since_token.has_value() && !since_token->empty()) {
    if (since_token->front() != 'd') {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "from parameter '" + *since_token + "' has an invalid format",
          pcp::api::Codes::INVALID_PARAM);
    }

    const std::string_view digits(since_token->data() + 1,
                                  since_token->size() - 1);
    if (digits.empty()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "from parameter '" + *since_token + "' has an invalid format",
          pcp::api::Codes::INVALID_PARAM);
    }
    const auto [ptr, ec] = std::from_chars(
        digits.data(), digits.data() + digits.size(), since_stream_id, 10);
    if (ec != std::errc{} || ptr != digits.data() + digits.size()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "from parameter '" + *since_token + "' has an invalid format",
          pcp::api::Codes::INVALID_PARAM);
    }
  }

  const std::int64_t to_token =
      event_sources_ ? event_sources_->get_current_token().to_device_key
                     : store_->deviceinbox->get_to_device_stream_token();

  auto [messages, stream_id] = get_new_messages_for_device(
      user_id, device_id, since_stream_id, to_token, limit);

  log->debugf(
      "Returning %zu to-device messages between %lld and %lld (current token: "
      "%lld) for dehydrated device %s, user_id %s",
      messages.size(), static_cast<long long>(since_stream_id),
      static_cast<long long>(stream_id), static_cast<long long>(to_token),
      device_id.c_str(), user_id.c_str());

  return DehydratedEvents{
      .events = std::move(messages),
      .stream_id = "d" + std::to_string(stream_id),
      .limited = (stream_id != to_token),
  };
}

std::pair<std::vector<pcp::Json>, std::int64_t>
DeviceMessageHandler::get_new_messages_for_device(const std::string& user_id,
                                                  const std::string& device_id,
                                                  std::int64_t from_stream_id,
                                                  std::int64_t to_stream_id,
                                                  std::int64_t limit) {
  auto [messages, stream_id] = store_->deviceinbox->get_messages_for_device(
      user_id, device_id, from_stream_id, to_stream_id, limit);

  for (auto& message : messages) {
    if (message.is_object()) {
      if (const auto it = message.find("message_id"); it != message.end()) {
        if (it->is_string() && !it->get_ref<const std::string&>().empty()) {
          pcp::logging::set_tag(
              std::string(pcp::logging::SynapseTags::TO_DEVICE_EDU_ID),
              it->get<std::string>());
        }
        message.erase(it);
      }
    }
  }

  return {std::move(messages), stream_id};
}

std::int64_t DeviceMessageHandler::delete_messages_for_device(
    const std::string& user_id,
    const std::optional<std::string>& device_id,
    std::int64_t up_to_stream_id) {
  return store_->deviceinbox->delete_messages_for_device(user_id, device_id,
                                                         up_to_stream_id);
}

}  // namespace pcp::handlers
