#include "pcp/handlers/profile_account_data.hpp"

#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/media_repository.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/util/system_utils.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <random>
#include <stdexcept>

namespace pcp::handlers {

namespace {

pcp::logging::LoggerPtr push_rules_logger() {
  return pcp::logging::get_logger("synapse.handlers.push_rules");
}

pcp::logging::LoggerPtr account_data_logger() {
  return pcp::logging::get_logger("synapse.handlers.account_data");
}

pcp::logging::LoggerPtr profile_logger() {
  return pcp::logging::get_logger("synapse.handlers.profile");
}

// Удаляет ведущие и замыкающие пробельные символы (аналог str.strip() в Python).
[[nodiscard]] std::string strip_whitespace(std::string_view input) {
  std::size_t start = 0;
  while (start < input.size() &&
         std::isspace(static_cast<unsigned char>(input[start])) != 0) {
    ++start;
  }
  std::size_t end = input.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(input[end - 1])) != 0) {
    --end;
  }
  return std::string(input.substr(start, end - start));
}

// Проверяет, входит ли instance_name в список инстансов-писателей.
[[nodiscard]] bool is_instance_in_writers(
    const std::vector<std::string>& writers,
    std::string_view instance_name) {
  return std::find(writers.begin(), writers.end(), instance_name) !=
         writers.end();
}

// Формирует RatelimitRequester из pcp::types::Requester.
[[nodiscard]] pcp::api::RatelimitRequester to_ratelimit_requester(
    const pcp::types::Requester& requester) {
  return pcp::api::RatelimitRequester{
      .user_id = requester.user_id,
      .authenticated_entity = requester.authenticated_entity.empty()
                                  ? requester.user_id
                                  : requester.authenticated_entity,
      .app_service_id = requester.app_service_id,
  };
}

}  // namespace

// ============================================================================
// Часть 1: PushRulesHandler (перевод synapse/handlers/push_rules.py)
// ============================================================================

void check_actions(const std::vector<pcp::Json>& actions) {
  for (const auto& action : actions) {
    if (action.is_string()) {
      const auto s = action.get<std::string>();
      if (s == "notify" || s == "dont_notify" || s == "coalesce") {
        continue;
      }
      throw InvalidRuleException("Unknown string action: " + s);
    }

    if (action.is_object()) {
      if (!action.contains("set_tweak") || !action["set_tweak"].is_string()) {
        throw InvalidRuleException(
            "Object action must contain string key 'set_tweak'");
      }
      // Разрешены только ключи "set_tweak" и опциональный "value".
      for (const auto& [k, v] : action.items()) {
        (void)v;
        if (k != "set_tweak" && k != "value") {
          throw InvalidRuleException("Unexpected key in tweak action: " + k);
        }
      }
      continue;
    }

    throw InvalidRuleException("Action must be a string or an object");
  }
}

PushRulesHandler::PushRulesHandler(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<pcp::Notifier> notifier)
    : store_(std::move(store)), notifier_(std::move(notifier)) {
  // Вычисляем множество всех базовых push-правил, активных при текущей конфигурации
  // экспериментальных флагов (точное соответствие PushRulesHandler.__init__).
  auto filtered_defaults = pcp::storage::main::filter_push_rules(
      pcp::push::PushRules{}, {}, config.experimental);
  for (const auto& [rule, enabled] : filtered_defaults.rules()) {
    (void)enabled;
    if (rule.is_default) {
      served_default_rule_ids_.insert(rule.rule_id);
    }
  }
}

void PushRulesHandler::set_rule_attr(const std::string& user_id,
                                     const RuleSpec& spec,
                                     const pcp::Json& val) {
  if (!store_ || !store_->push_rules) {
    throw std::runtime_error("PushRulesHandler has no PushRuleStore");
  }

  if (spec.scope != "global") {
    throw pcp::api::SynapseError(
        400, "Only 'global' scope is supported for push rules",
        pcp::api::Codes::INVALID_PARAM);
  }

  const std::string full_id = spec.full_rule_id();
  const bool is_default_rule =
      (!spec.rule_id.empty() && spec.rule_id.front() == '.');

  if (is_default_rule && !served_default_rule_ids_.contains(full_id)) {
    throw pcp::storage::RuleNotFoundException("Rule " + full_id +
                                              " does not exist");
  }

  if (spec.attr == "enabled") {
    bool enabled = false;
    if (val.is_object() && val.contains("enabled") &&
        val["enabled"].is_boolean()) {
      enabled = val["enabled"].get<bool>();
    } else if (val.is_boolean()) {
      // Устаревший формат клиентов, передающих голое булево значение.
      enabled = val.get<bool>();
    } else {
      throw pcp::api::SynapseError(
          400, "Value for 'enabled' must be boolean",
          pcp::api::Codes::BAD_JSON);
    }

    store_->push_rules->set_push_rule_enabled(user_id, full_id, enabled,
                                              is_default_rule);
  } else if (spec.attr == "actions") {
    if (!val.is_object() || !val.contains("actions") ||
        !val["actions"].is_array()) {
      throw pcp::api::SynapseError(
          400, "Value for 'actions' must be a JSON object with list 'actions'",
          pcp::api::Codes::BAD_JSON);
    }

    std::vector<pcp::Json> actions;
    actions.reserve(val["actions"].size());
    for (const auto& item : val["actions"]) {
      actions.push_back(item);
    }

    try {
      check_actions(actions);
    } catch (const InvalidRuleException& e) {
      throw pcp::api::SynapseError(400, e.what(),
                                   pcp::api::Codes::INVALID_PARAM);
    }

    store_->push_rules->set_push_rule_actions(user_id, full_id, actions,
                                              is_default_rule);
  } else {
    throw pcp::api::UnrecognizedRequestError(
        "Unrecognized push rule attribute: " + spec.attr);
  }

  push_rules_logger()->debug("Updated push rule '" + full_id + "' attr '" +
                             spec.attr + "' for " + user_id);
  notify_user(user_id);
}

void PushRulesHandler::notify_user(const std::string& user_id) {
  if (!store_ || !store_->push_rules || !notifier_) {
    return;
  }
  const std::int64_t stream_id =
      store_->push_rules->get_max_push_rules_stream_id();
  notifier_->on_new_event(pcp::types::StreamKeyType::PUSH_RULES, stream_id,
                          {user_id});
}

pcp::Json PushRulesHandler::push_rules_for_user(
    const pcp::types::UserID& user) {
  if (!store_ || !store_->push_rules) {
    return pcp::Json::object();
  }
  auto rules = store_->push_rules->get_push_rules_for_user(user.to_string());
  return pcp::push::format_push_rules_for_user(user, rules);
}

// ============================================================================
// Часть 2: AccountDataHandler (перевод synapse/handlers/account_data.py)
// ============================================================================

AccountDataHandler::AccountDataHandler(AccountDataHandlerDependencies deps)
    : store_(std::move(deps.store)),
      notifier_(std::move(deps.notifier)),
      account_data_writers_([&deps]() -> std::vector<std::string> {
        if (deps.config == nullptr) {
          throw std::invalid_argument(
              "AccountDataHandler requires non-null HomeServerConfig");
        }
        if (deps.clock == nullptr) {
          throw std::invalid_argument(
              "AccountDataHandler requires non-null Clock");
        }
        return deps.config->worker.writers.account_data;
      }()),
      is_account_data_writer_(
          account_data_writers_.empty() ||
          is_instance_in_writers(
              account_data_writers_,
              deps.instance_name.empty() ? deps.config->worker.instance_name
                                         : deps.instance_name)) {
  if (!is_account_data_writer_) {
    pcp::replication::http::ReplicationRuntime runtime =
        deps.replication_runtime.has_value()
            ? std::move(*deps.replication_runtime)
            : pcp::replication::http::ReplicationRuntime::from_config(
                  *deps.config, *deps.clock);
    add_user_account_data_client_ = pcp::replication::http::
        ReplicationAddUserAccountDataRestServlet::make_client(runtime);
    remove_user_account_data_client_ = pcp::replication::http::
        ReplicationRemoveUserAccountDataRestServlet::make_client(runtime);
    add_room_account_data_client_ = pcp::replication::http::
        ReplicationAddRoomAccountDataRestServlet::make_client(runtime);
    remove_room_account_data_client_ = pcp::replication::http::
        ReplicationRemoveRoomAccountDataRestServlet::make_client(runtime);
    add_tag_client_ =
        pcp::replication::http::ReplicationAddTagRestServlet::make_client(
            runtime);
    remove_tag_client_ =
        pcp::replication::http::ReplicationRemoveTagRestServlet::make_client(
            runtime);
  }
}

void AccountDataHandler::register_module_callbacks(
    OnAccountDataUpdatedCallback on_account_data_updated) {
  if (!on_account_data_updated) {
    return;
  }
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  module_callbacks_.push_back(std::move(on_account_data_updated));
}

std::string AccountDataHandler::pick_writer_instance() const {
  if (account_data_writers_.empty()) {
    return std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
  }
  if (account_data_writers_.size() == 1) {
    return account_data_writers_.front();
  }
  thread_local std::mt19937_64 rng(std::random_device{}());
  std::uniform_int_distribution<std::size_t> dist(
      0, account_data_writers_.size() - 1);
  return account_data_writers_[dist(rng)];
}

void AccountDataHandler::notify_modules(
    const std::string& user_id,
    const std::optional<std::string>& room_id,
    const std::string& account_data_type,
    const pcp::Json& content) const {
  std::vector<OnAccountDataUpdatedCallback> callbacks;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    callbacks = module_callbacks_;
  }
  for (const auto& cb : callbacks) {
    try {
      cb(user_id, room_id, account_data_type, content);
    } catch (const std::exception& e) {
      account_data_logger()->error(
          std::string("Exception in on_account_data_updated module callback: ") +
          e.what());
    } catch (...) {
      account_data_logger()->error(
          "Unknown exception in on_account_data_updated module callback");
    }
  }
}

std::int64_t AccountDataHandler::add_account_data_for_user(
    const std::string& user_id,
    const std::string& account_data_type,
    const pcp::Json& content) {
  if (!content.is_object()) {
    throw pcp::api::SynapseError(
        400, "Account data content must be a JSON object",
        pcp::api::Codes::BAD_JSON);
  }

  if (!is_account_data_writer_) {
    const auto response = add_user_account_data_client_(
        user_id, account_data_type, content, pick_writer_instance());
    return response.value("max_stream_id", std::int64_t{0});
  }

  if (!store_ || !store_->account_data) {
    throw std::runtime_error("AccountDataHandler has no AccountDataStore");
  }

  const std::int64_t max_stream_id =
      store_->account_data->add_account_data_for_user(
          user_id, account_data_type, content);

  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::ACCOUNT_DATA,
                            max_stream_id, {user_id});
  }

  notify_modules(user_id, std::nullopt, account_data_type, content);
  return max_stream_id;
}

std::int64_t AccountDataHandler::remove_account_data_for_user(
    const std::string& user_id,
    const std::string& account_data_type) {
  if (!is_account_data_writer_) {
    const auto response = remove_user_account_data_client_(
        user_id, account_data_type, pick_writer_instance());
    return response.value("max_stream_id", std::int64_t{0});
  }

  if (!store_ || !store_->account_data) {
    throw std::runtime_error("AccountDataHandler has no AccountDataStore");
  }

  const std::int64_t max_stream_id =
      store_->account_data->remove_account_data_for_user(user_id,
                                                         account_data_type);

  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::ACCOUNT_DATA,
                            max_stream_id, {user_id});
  }

  notify_modules(user_id, std::nullopt, account_data_type, pcp::Json::object());
  return max_stream_id;
}

std::int64_t AccountDataHandler::add_account_data_to_room(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& account_data_type,
    const pcp::Json& content) {
  if (!content.is_object()) {
    throw pcp::api::SynapseError(
        400, "Account data content must be a JSON object",
        pcp::api::Codes::BAD_JSON);
  }

  if (!is_account_data_writer_) {
    const auto response = add_room_account_data_client_(
        user_id, room_id, account_data_type, content, pick_writer_instance());
    return response.value("max_stream_id", std::int64_t{0});
  }

  if (!store_ || !store_->account_data) {
    throw std::runtime_error("AccountDataHandler has no AccountDataStore");
  }

  const std::int64_t max_stream_id =
      store_->account_data->add_account_data_to_room(
          user_id, room_id, account_data_type, content);

  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::ACCOUNT_DATA,
                            max_stream_id, {user_id});
  }

  notify_modules(user_id, room_id, account_data_type, content);
  return max_stream_id;
}

std::int64_t AccountDataHandler::remove_account_data_for_room(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& account_data_type) {
  if (!is_account_data_writer_) {
    const auto response = remove_room_account_data_client_(
        user_id, room_id, account_data_type, pick_writer_instance());
    return response.value("max_stream_id", std::int64_t{0});
  }

  if (!store_ || !store_->account_data) {
    throw std::runtime_error("AccountDataHandler has no AccountDataStore");
  }

  const std::int64_t max_stream_id =
      store_->account_data->remove_account_data_for_room(user_id, room_id,
                                                         account_data_type);

  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::ACCOUNT_DATA,
                            max_stream_id, {user_id});
  }

  notify_modules(user_id, room_id, account_data_type, pcp::Json::object());
  return max_stream_id;
}

std::int64_t AccountDataHandler::add_tag_to_room(const std::string& user_id,
                                                 const std::string& room_id,
                                                 const std::string& tag,
                                                 const pcp::Json& content) {
  if (!content.is_object()) {
    throw pcp::api::SynapseError(
        400, "Tag content must be a JSON object", pcp::api::Codes::BAD_JSON);
  }

  if (!is_account_data_writer_) {
    const auto response = add_tag_client_(user_id, room_id, tag, content,
                                          pick_writer_instance());
    return response.value("max_stream_id", std::int64_t{0});
  }

  if (!store_ || !store_->tags) {
    throw std::runtime_error("AccountDataHandler has no TagsStore");
  }

  const std::int64_t max_stream_id =
      store_->tags->add_tag_to_room(user_id, room_id, tag, content);

  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::ACCOUNT_DATA,
                            max_stream_id, {user_id});
  }

  return max_stream_id;
}

std::int64_t AccountDataHandler::remove_tag_from_room(
    const std::string& user_id,
    const std::string& room_id,
    const std::string& tag) {
  if (!is_account_data_writer_) {
    const auto response =
        remove_tag_client_(user_id, room_id, tag, pick_writer_instance());
    return response.value("max_stream_id", std::int64_t{0});
  }

  if (!store_ || !store_->tags) {
    throw std::runtime_error("AccountDataHandler has no TagsStore");
  }

  const std::int64_t max_stream_id =
      store_->tags->remove_tag_from_room(user_id, room_id, tag);

  if (notifier_) {
    notifier_->on_new_event(pcp::types::StreamKeyType::ACCOUNT_DATA,
                            max_stream_id, {user_id});
  }

  return max_stream_id;
}

std::shared_ptr<AccountDataEventSource> make_account_data_event_source(
    std::shared_ptr<pcp::storage::main::DataStore> store) {
  return std::make_shared<AccountDataEventSource>(std::move(store));
}

// ============================================================================
// Часть 3: ProfileHandler (перевод synapse/handlers/profile.py)
// ============================================================================

ScopedWorkerLock::~ScopedWorkerLock() noexcept { release(); }

ScopedWorkerLock& ScopedWorkerLock::operator=(
    ScopedWorkerLock&& other) noexcept {
  if (this != &other) {
    release();
    release_fn_ = std::exchange(other.release_fn_, nullptr);
  }
  return *this;
}

void ScopedWorkerLock::release() noexcept {
  if (release_fn_) {
    auto fn = std::exchange(release_fn_, nullptr);
    try {
      fn();
    } catch (const std::exception& e) {
      profile_logger()->warning(
          std::string("Failed releasing worker lock: ") + e.what());
    } catch (...) {
    }
  }
}

ProfileHandler::ProfileHandler(ProfileHandlerDependencies deps)
    : config_([&deps]() -> const pcp::config::HomeServerConfig& {
        if (deps.config == nullptr) {
          throw std::invalid_argument(
              "ProfileHandler requires non-null HomeServerConfig");
        }
        return *deps.config;
      }()),
      clock_([&deps]() -> pcp::util::Clock& {
        if (deps.clock == nullptr) {
          throw std::invalid_argument("ProfileHandler requires non-null Clock");
        }
        return *deps.clock;
      }()),
      store_(std::move(deps.store)),
      notifier_(std::move(deps.notifier)),
      federation_client_(std::move(deps.federation_client)),
      media_repository_(std::move(deps.media_repository)),
      task_scheduler_(std::move(deps.task_scheduler)),
      third_party_rules_(std::move(deps.third_party_rules)),
      on_local_profile_change_fn_(std::move(deps.on_local_profile_change_fn)),
      update_membership_fn_(std::move(deps.update_membership_fn)),
      acquire_worker_lock_fn_(std::move(deps.acquire_worker_lock_fn)),
      server_name_(config_.server.server_name),
      is_events_writer_(
          config_.worker.writers.events.empty() ||
          is_instance_in_writers(
              config_.worker.writers.events,
              deps.instance_name.empty() ? config_.worker.instance_name
                                         : deps.instance_name)),
      events_writer_instance_(
          config_.worker.writers.events.empty()
              ? std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME)
              : config_.worker.writers.events.front()),
      profile_update_ratelimiter_(deps.ratelimit_store,
                                  clock_,
                                  config_.ratelimiting.rc_profile,
                                  deps.ratelimit_module_callbacks),
      avatar_check_cache_(1000,
                          clock_,
                          server_name_,
                          std::string("check_avatar_size_and_mime_type")),
      local_update_join_states_linearizer_(
          std::string(UPDATE_JOIN_STATES_LOCK_NAME)),
      alive_(std::make_shared<std::atomic<bool>>(true)) {
  if (!is_events_writer_) {
    pcp::replication::http::ReplicationRuntime runtime =
        deps.replication_runtime.has_value()
            ? std::move(*deps.replication_runtime)
            : pcp::replication::http::ReplicationRuntime::from_config(config_,
                                                                      clock_);
    set_field_client_ =
        pcp::replication::http::ReplicationProfileSetField::make_client(
            runtime);
    delete_field_client_ =
        pcp::replication::http::ReplicationProfileDeleteField::make_client(
            runtime);
  }

  // Регистрируем обработчик федеративного запроса /query/profile.
  if (deps.federation_registry) {
    auto alive = alive_;
    deps.federation_registry->register_query_handler(
        "profile",
        [this, alive](const std::map<std::string, std::string>& args)
            -> pcp::Json {
          if (!alive->load(std::memory_order_acquire)) {
            throw pcp::api::SynapseError(503, "ProfileHandler is shutting down");
          }
          return on_profile_query(args);
        });
  }

  // Регистрируем возобновляемую фоновую задачу обновления m.room.member.
  if (task_scheduler_) {
    auto alive = alive_;
    task_scheduler_->register_action(
        pcp::util::TaskScheduler::CancellableActionCallback(
            [this, alive](const pcp::util::ScheduledTask& task,
                          pcp::util::CancellationToken cancel_token)
                -> pcp::util::TaskResult {
              if (!alive->load(std::memory_order_acquire)) {
                return pcp::util::TaskResult{
                    .status = pcp::util::TaskStatus::CANCELLED,
                    .result = task.result,
                    .error = std::nullopt,
                };
              }
              return update_join_states_task(task, std::move(cancel_token));
            }),
        std::string(UPDATE_JOIN_STATES_ACTION_NAME));
  }
}

ProfileHandler::~ProfileHandler() { shutdown(); }

void ProfileHandler::shutdown() {
  alive_->store(false, std::memory_order_release);
}

bool ProfileHandler::is_mine(const pcp::types::UserID& user) const noexcept {
  return user.domain == server_name_;
}

bool ProfileHandler::is_msc4426_field(std::string_view field) noexcept {
  for (std::string_view candidate : MSC4426_FIELDS) {
    if (field == candidate) {
      return true;
    }
  }
  return false;
}

std::size_t ProfileHandler::utf8_codepoint_length(
    std::string_view text) noexcept {
  // В Python len(str) считает кодовые точки Unicode, а не байты UTF-8.
  std::size_t count = 0;
  for (unsigned char c : text) {
    if ((c & 0xC0U) != 0x80U) {
      ++count;
    }
  }
  return count;
}

void ProfileHandler::notify_profile_update(const std::string& user_id,
                                           std::int64_t stream_id) {
  if (!notifier_ || !config_.server.include_profile_updates_in_sync) {
    return;
  }

  std::vector<std::string> rooms;
  if (store_ && store_->roommember) {
    auto room_set = store_->roommember->get_rooms_for_user(user_id);
    rooms.assign(room_set.begin(), room_set.end());
  }

  // Будим самого пользователя и все его комнаты, чтобы клиенты получили profile_updates.
  notifier_->on_new_event(pcp::types::StreamKeyType::PROFILE_UPDATES, stream_id,
                          {user_id}, rooms);
}

pcp::Json ProfileHandler::make_remote_profile_query(
    const std::string& destination,
    const pcp::http::QueryParams& args) {
  if (!federation_client_) {
    throw pcp::api::SynapseError(
        502, "Federation client unavailable to query remote profile");
  }

  try {
    return federation_client_->make_query(
        destination, "profile", args, /*retry_on_dns_fail=*/true);
  } catch (const pcp::api::RequestSendFailed& e) {
    profile_logger()->info("Failed to fetch remote profile from " +
                           destination + ": " + e.what());
    throw pcp::api::SynapseError(502, "Failed to fetch profile");
  } catch (const pcp::api::HttpResponseException& e) {
    // В точном соответствии с profile.py: коды 403/404 и >= 500 пробрасываются
    // через to_synapse_error(), а прочие клиентские 4xx преобразуются в 502.
    if (e.code < 500 && e.code != 403 && e.code != 404) {
      profile_logger()->info("Got HTTP " + std::to_string(e.code) +
                             " fetching remote profile from " + destination);
      throw pcp::api::SynapseError(502, "Failed to fetch profile");
    }
    throw e.to_synapse_error();
  }
}

std::map<std::string, pcp::Json> ProfileHandler::get_locally_known_profiles(
    const std::set<std::string>& user_ids,
    const std::optional<std::set<std::string>>& fields) {
  if (!store_ || !store_->profile || user_ids.empty()) {
    return {};
  }
  return store_->profile->get_profile_data_for_users(user_ids, fields);
}

pcp::Json ProfileHandler::get_profile(const pcp::types::UserID& target_user) {
  if (is_mine(target_user)) {
    if (!store_ || !store_->profile) {
      throw pcp::api::SynapseError(404, "Profile was not found",
                                   pcp::api::Codes::NOT_FOUND);
    }

    pcp::Json ret = pcp::Json::object();
    pcp::storage::ProfileInfo profileinfo;
    bool profile_exists = true;

    try {
      // Проверяем существование строки профиля через get_profile_displayname / get_profileinfo.
      if (store_->registration &&
          !store_->registration->get_user_by_id(target_user.to_string())
               .has_value()) {
        profile_exists = false;
      }
      profileinfo = store_->profile->get_profileinfo(target_user);
    } catch (const pcp::api::StoreError& e) {
      if (e.code == 404) {
        throw pcp::api::SynapseError(404, "Profile was not found",
                                     pcp::api::Codes::NOT_FOUND);
      }
      throw;
    }

    if (profileinfo.display_name.has_value()) {
      ret[std::string(pcp::api::ProfileFields::DISPLAYNAME)] =
          *profileinfo.display_name;
    }
    if (profileinfo.avatar_url.has_value()) {
      ret[std::string(pcp::api::ProfileFields::AVATAR_URL)] =
          *profileinfo.avatar_url;
    }

    if (config_.experimental.msc4133_enabled) {
      try {
        pcp::Json custom_fields =
            store_->profile->get_profile_fields(target_user);
        if (custom_fields.is_object()) {
          for (const auto& [k, v] : custom_fields.items()) {
            ret[k] = v;
          }
        }
      } catch (const pcp::api::StoreError& e) {
        if (e.code != 404) {
          throw;
        }
      }
    }

    if (!profile_exists && ret.empty()) {
      throw pcp::api::SynapseError(404, "Profile was not found",
                                   pcp::api::Codes::NOT_FOUND);
    }

    return ret;
  }

  // Удалённый пользователь: выполняем федеративный запрос профиля.
  pcp::Json result = make_remote_profile_query(
      target_user.domain, {{"user_id", {target_user.to_string()}}});

  if (!result.is_object()) {
    throw pcp::api::SynapseError(502, "Invalid profile response from remote");
  }

  // Вырезаем неподдерживаемые поля MSC4426 User Status из федеративного ответа.
  for (std::string_view key : MSC4426_FIELDS) {
    result.erase(std::string(key));
  }

  return result;
}

std::optional<std::string> ProfileHandler::get_displayname(
    const pcp::types::UserID& target_user) {
  if (is_mine(target_user)) {
    if (!store_ || !store_->profile) {
      throw pcp::api::SynapseError(404, "Profile was not found",
                                   pcp::api::Codes::NOT_FOUND);
    }
    try {
      return store_->profile->get_profile_displayname(target_user);
    } catch (const pcp::api::StoreError& e) {
      if (e.code == 404) {
        throw pcp::api::SynapseError(404, "Profile was not found",
                                     pcp::api::Codes::NOT_FOUND);
      }
      throw;
    }
  }

  const pcp::Json result = make_remote_profile_query(
      target_user.domain,
      {{"user_id", {target_user.to_string()}}, {"field", {"displayname"}}});

  if (result.is_object() && result.contains("displayname") &&
      result["displayname"].is_string()) {
    return result["displayname"].get<std::string>();
  }
  return std::nullopt;
}

void ProfileHandler::set_displayname(
    const pcp::types::UserID& target_user,
    const pcp::types::Requester& requester,
    const std::optional<std::string>& new_displayname,
    bool by_admin,
    bool deactivation,
    bool propagate) {
  if (!is_mine(target_user)) {
    throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
  }

  if (!by_admin && target_user != requester.user()) {
    throw pcp::api::AuthError(400, "Cannot set another user's displayname");
  }

  if (!by_admin && !config_.registration.enable_set_displayname) {
    throw pcp::api::SynapseError(
        403, "Changing displayname is disabled on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  std::optional<std::string> displayname_to_set;
  if (new_displayname.has_value()) {
    if (utf8_codepoint_length(*new_displayname) > MAX_DISPLAYNAME_LEN) {
      throw pcp::api::SynapseError(
          400,
          "Displayname is too long (max " +
              std::to_string(MAX_DISPLAYNAME_LEN) + ")");
    }
    if (!new_displayname->empty()) {
      std::string stripped = strip_whitespace(*new_displayname);
      if (!stripped.empty()) {
        displayname_to_set = std::move(stripped);
      }
    }
  }

  pcp::types::Requester effective_requester = requester;
  if (by_admin) {
    effective_requester = pcp::types::create_requester(target_user);
  }

  const pcp::Json json_value = displayname_to_set.has_value()
                                   ? pcp::Json(*displayname_to_set)
                                   : pcp::Json(nullptr);

  dispatch_set_profile_field(
      target_user, effective_requester,
      std::string(pcp::api::ProfileFields::DISPLAYNAME), json_value, by_admin,
      propagate && !config_.experimental.msc4069_profile_inhibit_propagation);

  if (store_ && store_->profile) {
    const auto updated_profile = store_->profile->get_profileinfo(target_user);
    if (on_local_profile_change_fn_) {
      on_local_profile_change_fn_(target_user.to_string(), updated_profile);
    }
    if (third_party_rules_) {
      third_party_rules_->on_profile_update(target_user.to_string(),
                                            updated_profile, by_admin,
                                            deactivation);
    }
  }
}

std::optional<std::string> ProfileHandler::get_avatar_url(
    const pcp::types::UserID& target_user) {
  if (is_mine(target_user)) {
    if (!store_ || !store_->profile) {
      throw pcp::api::SynapseError(404, "Profile was not found",
                                   pcp::api::Codes::NOT_FOUND);
    }
    try {
      return store_->profile->get_profile_avatar_url(target_user);
    } catch (const pcp::api::StoreError& e) {
      if (e.code == 404) {
        throw pcp::api::SynapseError(404, "Profile was not found",
                                     pcp::api::Codes::NOT_FOUND);
      }
      throw;
    }
  }

  const pcp::Json result = make_remote_profile_query(
      target_user.domain,
      {{"user_id", {target_user.to_string()}}, {"field", {"avatar_url"}}});

  if (result.is_object() && result.contains("avatar_url") &&
      result["avatar_url"].is_string()) {
    return result["avatar_url"].get<std::string>();
  }
  return std::nullopt;
}

void ProfileHandler::set_avatar_url(
    const pcp::types::UserID& target_user,
    const pcp::types::Requester& requester,
    const std::optional<std::string>& new_avatar_url,
    bool by_admin,
    bool deactivation,
    bool propagate) {
  if (!is_mine(target_user)) {
    throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
  }

  if (!by_admin && target_user != requester.user()) {
    throw pcp::api::AuthError(400, "Cannot set another user's avatar_url");
  }

  if (!by_admin && !config_.registration.enable_set_avatar_url) {
    throw pcp::api::SynapseError(
        403, "Changing avatar is disabled on this server",
        pcp::api::Codes::FORBIDDEN);
  }

  std::optional<std::string> avatar_to_set;
  if (new_avatar_url.has_value() && !new_avatar_url->empty()) {
    if (utf8_codepoint_length(*new_avatar_url) > MAX_AVATAR_URL_LEN) {
      throw pcp::api::SynapseError(
          400,
          "Avatar URL is too long (max " + std::to_string(MAX_AVATAR_URL_LEN) +
              ")");
    }

    // Проверяем ограничения размера и MIME-типа аватара (если заданы в конфигурации).
    if (!check_avatar_size_and_mime_type(*new_avatar_url)) {
      throw pcp::api::SynapseError(
          403, "This avatar is not allowed", pcp::api::Codes::FORBIDDEN);
    }
    avatar_to_set = *new_avatar_url;
  }

  pcp::types::Requester effective_requester = requester;
  if (by_admin) {
    effective_requester = pcp::types::create_requester(target_user);
  }

  const pcp::Json json_value =
      avatar_to_set.has_value() ? pcp::Json(*avatar_to_set) : pcp::Json(nullptr);

  dispatch_set_profile_field(
      target_user, effective_requester,
      std::string(pcp::api::ProfileFields::AVATAR_URL), json_value, by_admin,
      propagate && !config_.experimental.msc4069_profile_inhibit_propagation);

  if (store_ && store_->profile) {
    const auto updated_profile = store_->profile->get_profileinfo(target_user);
    if (on_local_profile_change_fn_) {
      on_local_profile_change_fn_(target_user.to_string(), updated_profile);
    }
    if (third_party_rules_) {
      third_party_rules_->on_profile_update(target_user.to_string(),
                                            updated_profile, by_admin,
                                            deactivation);
    }
  }
}

void ProfileHandler::delete_profile_upon_deactivation(
    const pcp::types::UserID& target_user) {
  if (!is_mine(target_user)) {
    throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
  }

  if (store_ && store_->profile) {
    store_->profile->delete_profile(target_user);
  }

  const pcp::storage::ProfileInfo empty_profile{};
  if (on_local_profile_change_fn_) {
    on_local_profile_change_fn_(target_user.to_string(), empty_profile);
  }
  if (third_party_rules_) {
    third_party_rules_->on_profile_update(target_user.to_string(),
                                          empty_profile, /*by_admin=*/true,
                                          /*deactivation=*/true);
  }
}

void ProfileHandler::dispatch_set_profile_field(
    const pcp::types::UserID& target_user,
    const pcp::types::Requester& requester,
    const std::string& field_name,
    const pcp::Json& new_value,
    bool by_admin,
    bool propagate) {
  if (is_events_writer_) {
    set_field(target_user, requester, field_name, new_value, by_admin,
              propagate);
    return;
  }

  if (set_field_client_) {
    (void)set_field_client_(target_user.to_string(), requester, field_name,
                            new_value, by_admin, propagate,
                            events_writer_instance_);
  }
}

bool ProfileHandler::check_avatar_size_and_mime_type(
    const std::string& mxc_url) {
  const auto& max_size = config_.server.max_avatar_size;
  const auto& allowed_mimes = config_.server.allowed_avatar_mimetypes;

  // Если ни размер, ни разрешённые MIME-типы не заданы, пропускаем проверку.
  if (!max_size.has_value() && !allowed_mimes.has_value()) {
    return true;
  }

  if (auto cached = avatar_check_cache_.get(mxc_url); cached.has_value()) {
    return *cached;
  }

  std::string media_server;
  std::optional<int> port;
  std::string media_id;
  try {
    std::tie(media_server, port, media_id) =
        pcp::util::parse_and_validate_mxc_uri(mxc_url);
  } catch (const std::exception&) {
    throw pcp::api::SynapseError(400, "Invalid avatar_url: not a valid MXC URI",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  std::string origin = media_server;
  if (port.has_value()) {
    origin += ":" + std::to_string(*port);
  }

  std::optional<std::int64_t> media_length;
  std::optional<std::string> media_type;

  if (origin == server_name_) {
    if (store_ && store_->media) {
      auto local_media = store_->media->get_local_media(media_id);
      if (local_media.has_value()) {
        media_length = local_media->media_length;
        media_type = local_media->media_type;
      }
    }
  } else {
    // Сначала ищем в кэше удалённых медиафайлов в БД, при промахе пробуем MediaRepository.
    if (store_ && store_->media) {
      auto remote_media =
          store_->media->get_cached_remote_media(origin, media_id);
      if (remote_media.has_value()) {
        media_length = remote_media->media_length;
        media_type = remote_media->media_type;
      }
    }
    if (!media_length.has_value() && media_repository_ &&
        config_.media.can_load_media_repo) {
      try {
        auto fetched = media_repository_->get_remote_media_info(
            origin, media_id, /*max_timeout_ms=*/20000, /*ip_address=*/"",
            /*use_federation=*/true, /*allow_authenticated=*/false);
        if (fetched.has_value()) {
          media_length = fetched->media_length;
          media_type = fetched->media_type;
        }
      } catch (const std::exception& e) {
        profile_logger()->warning("Failed fetching remote avatar media " +
                                  mxc_url + ": " + e.what());
      }
    }
  }

  if (!media_length.has_value() || !media_type.has_value()) {
    throw pcp::api::SynapseError(
        403, "Unable to find avatar media to validate size/MIME type",
        pcp::api::Codes::FORBIDDEN);
  }

  bool allowed = true;
  if (max_size.has_value() && *media_length > *max_size) {
    allowed = false;
  }
  if (allowed && allowed_mimes.has_value()) {
    // Выделяем базовый MIME-тип до точки с запятой (например, "image/png; charset=...").
    std::string_view mime_sv(*media_type);
    const std::size_t semi = mime_sv.find(';');
    if (semi != std::string_view::npos) {
      mime_sv = mime_sv.substr(0, semi);
    }
    const std::string normalized_mime = strip_whitespace(mime_sv);
    if (std::find(allowed_mimes->begin(), allowed_mimes->end(),
                  normalized_mime) == allowed_mimes->end()) {
      allowed = false;
    }
  }

  avatar_check_cache_.set(mxc_url, allowed);
  return allowed;
}

pcp::Json ProfileHandler::get_profile_field(
    const pcp::types::UserID& target_user,
    const std::string& field_name) {
  if (field_name == pcp::api::ProfileFields::DISPLAYNAME) {
    auto val = get_displayname(target_user);
    return val.has_value() ? pcp::Json(*val) : pcp::Json(nullptr);
  }
  if (field_name == pcp::api::ProfileFields::AVATAR_URL) {
    auto val = get_avatar_url(target_user);
    return val.has_value() ? pcp::Json(*val) : pcp::Json(nullptr);
  }

  if (!config_.experimental.msc4133_enabled) {
    throw pcp::api::SynapseError(404, "Field not found",
                                 pcp::api::Codes::NOT_FOUND);
  }

  if (is_mine(target_user)) {
    if (!store_ || !store_->profile) {
      throw pcp::api::SynapseError(404, "Profile was not found",
                                   pcp::api::Codes::NOT_FOUND);
    }
    try {
      return store_->profile->get_profile_field(target_user, field_name);
    } catch (const pcp::api::StoreError& e) {
      if (e.code == 404) {
        throw pcp::api::SynapseError(404, "Field not found",
                                     pcp::api::Codes::NOT_FOUND);
      }
      throw;
    }
  }

  // Вырезаемые MSC4426-поля недоступны для удалённых пользователей.
  if (is_msc4426_field(field_name)) {
    throw pcp::api::SynapseError(404, "Field not found",
                                 pcp::api::Codes::NOT_FOUND);
  }

  const pcp::Json result = make_remote_profile_query(
      target_user.domain,
      {{"user_id", {target_user.to_string()}}, {"field", {field_name}}});

  if (result.is_object() && result.contains(field_name)) {
    return result[field_name];
  }

  throw pcp::api::SynapseError(404, "Field not found",
                               pcp::api::Codes::NOT_FOUND);
}

std::optional<std::int64_t> ProfileHandler::set_profile_field(
    const pcp::types::UserID& target_user,
    const std::string& field_name,
    const pcp::Json& new_value) {
  if (!store_ || !store_->profile) {
    throw std::runtime_error("ProfileHandler has no ProfileStore");
  }

  if (store_->registration) {
    auto user_info =
        store_->registration->get_user_by_id(target_user.to_string());
    if (!user_info.has_value()) {
      throw pcp::api::SynapseError(404, "User not found",
                                   pcp::api::Codes::NOT_FOUND);
    }
  }

  return store_->profile->set_profile_field(target_user, field_name, new_value);
}

void ProfileHandler::set_field(const pcp::types::UserID& target_user,
                               const pcp::types::Requester& requester,
                               const std::string& field_name,
                               const pcp::Json& new_value,
                               bool by_admin,
                               bool propagate) {
  if (!is_mine(target_user)) {
    throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
  }

  if (!by_admin && target_user != requester.user()) {
    throw pcp::api::AuthError(400, "Cannot set another user's profile field");
  }

  const bool is_standard_field =
      (field_name == pcp::api::ProfileFields::DISPLAYNAME ||
       field_name == pcp::api::ProfileFields::AVATAR_URL);

  if (!is_standard_field) {
    if (!config_.experimental.msc4133_enabled) {
      throw pcp::api::SynapseError(
          404, "Extended profile fields (MSC4133) are not enabled",
          pcp::api::Codes::UNRECOGNIZED);
    }
    if (field_name.empty() || field_name.size() > MAX_CUSTOM_FIELD_LEN) {
      throw pcp::api::SynapseError(
          400,
          "Profile field name must be between 1 and " +
              std::to_string(MAX_CUSTOM_FIELD_LEN) + " bytes",
          pcp::api::Codes::INVALID_PARAM);
    }
    if (new_value.is_null()) {
      delete_profile_field(target_user, requester, field_name, by_admin);
      return;
    }
  }

  auto stream_id = set_profile_field(target_user, field_name, new_value);
  if (stream_id.has_value()) {
    notify_profile_update(target_user.to_string(), *stream_id);
  }

  if (is_standard_field && propagate) {
    update_join_states(target_user, requester, by_admin);
  }
}

void ProfileHandler::dispatch_delete_profile_field(
    const pcp::types::UserID& target_user,
    const pcp::types::Requester& requester,
    const std::string& field_name,
    bool by_admin) {
  if (is_events_writer_) {
    delete_profile_field(target_user, requester, field_name, by_admin);
    return;
  }

  if (delete_field_client_) {
    (void)delete_field_client_(target_user.to_string(), requester, field_name,
                               by_admin, events_writer_instance_);
  }
}

void ProfileHandler::delete_profile_field(
    const pcp::types::UserID& target_user,
    const pcp::types::Requester& requester,
    const std::string& field_name,
    bool by_admin) {
  if (!is_mine(target_user)) {
    throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
  }

  if (!by_admin && target_user != requester.user()) {
    throw pcp::api::AuthError(400,
                              "Cannot delete another user's profile field");
  }

  if (field_name == pcp::api::ProfileFields::DISPLAYNAME) {
    set_displayname(target_user, requester, std::nullopt, by_admin);
    return;
  }
  if (field_name == pcp::api::ProfileFields::AVATAR_URL) {
    set_avatar_url(target_user, requester, std::nullopt, by_admin);
    return;
  }

  if (!config_.experimental.msc4133_enabled) {
    throw pcp::api::SynapseError(
        404, "Extended profile fields (MSC4133) are not enabled",
        pcp::api::Codes::UNRECOGNIZED);
  }

  if (!store_ || !store_->profile) {
    throw std::runtime_error("ProfileHandler has no ProfileStore");
  }

  if (store_->registration &&
      !store_->registration->get_user_by_id(target_user.to_string())
           .has_value()) {
    throw pcp::api::SynapseError(404, "User not found",
                                 pcp::api::Codes::NOT_FOUND);
  }

  auto stream_id = store_->profile->delete_profile_field(target_user, field_name);
  if (stream_id.has_value()) {
    notify_profile_update(target_user.to_string(), *stream_id);
  }
}

pcp::Json ProfileHandler::on_profile_query(
    const std::map<std::string, std::string>& args) {
  if (!config_.federation.allow_profile_lookup_over_federation) {
    throw pcp::api::SynapseError(
        403, "Profile lookup over federation is disabled on this homeserver",
        pcp::api::Codes::FORBIDDEN);
  }

  auto uid_it = args.find("user_id");
  if (uid_it == args.end() || uid_it->second.empty()) {
    throw pcp::api::SynapseError(400, "Missing 'user_id' query parameter",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  pcp::types::UserID user;
  try {
    user = pcp::types::UserID::from_string(uid_it->second);
  } catch (const std::exception&) {
    throw pcp::api::SynapseError(400, "Invalid user_id",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  if (!is_mine(user)) {
    throw pcp::api::SynapseError(400, "User is not hosted on this homeserver");
  }

  auto field_it = args.find("field");
  if (field_it != args.end() && !field_it->second.empty()) {
    const std::string& field = field_it->second;
    pcp::Json response = pcp::Json::object();

    if (field == pcp::api::ProfileFields::DISPLAYNAME) {
      auto val = get_displayname(user);
      if (val.has_value()) {
        response[field] = *val;
      }
      return response;
    }
    if (field == pcp::api::ProfileFields::AVATAR_URL) {
      auto val = get_avatar_url(user);
      if (val.has_value()) {
        response[field] = *val;
      }
      return response;
    }

    if (config_.experimental.msc4133_enabled) {
      auto val = get_profile_field(user, field);
      if (!val.is_null()) {
        response[field] = std::move(val);
      }
      return response;
    }

    throw pcp::api::SynapseError(400, "Invalid field: " + field,
                                 pcp::api::Codes::INVALID_PARAM);
  }

  return get_profile(user);
}

ScopedWorkerLock ProfileHandler::acquire_update_lock(
    const std::string& user_id) {
  if (acquire_worker_lock_fn_) {
    return acquire_worker_lock_fn_(std::string(UPDATE_JOIN_STATES_LOCK_NAME),
                                   user_id);
  }

  // Если доступен LockStore в БД, захватываем распределённую блокировку с повторами.
  if (store_ && store_->locks) {
    const std::string lock_name(UPDATE_JOIN_STATES_LOCK_NAME);
    for (int attempt = 0; attempt < 50; ++attempt) {
      auto lock = store_->locks->try_acquire_lock(lock_name, user_id);
      if (lock) {
        lock->enter();
        return ScopedWorkerLock([lock = std::move(lock)]() { lock->release(); });
      }
      clock_.sleep(0.1);
    }
  }

  // Запасной внутрипроцессный линеаризатор (для автономного режима / тестов).
  auto guard = std::make_shared<pcp::util::Linearizer::Guard>(
      local_update_join_states_linearizer_.queue(user_id));
  return ScopedWorkerLock([guard = std::move(guard)]() mutable { guard.reset(); });
}

void ProfileHandler::update_join_states(const pcp::types::UserID& target_user,
                                        const pcp::types::Requester& requester,
                                        bool by_admin) {
  const std::string user_id = target_user.to_string();

  if (!by_admin) {
    profile_update_ratelimiter_.ratelimit(to_ratelimit_requester(requester));
  }

  // Для shadow-banned пользователей задерживаем распространение профиля в комнаты
  // на случайное время 1..10 секунд, имитируя успешный ответ без спама комнатам.
  if (requester.shadow_banned) {
    thread_local std::mt19937_64 rng(std::random_device{}());
    std::uniform_real_distribution<double> dist(1.0, 10.0);
    clock_.sleep(dist(rng));
    return;
  }

  pcp::Json params = {
      {"user_id", user_id},
      {"requester_user_id", requester.user_id},
      {"is_guest", requester.is_guest},
      {"shadow_banned", requester.shadow_banned},
      {"by_admin", by_admin},
  };
  if (requester.device_id.has_value()) {
    params["device_id"] = *requester.device_id;
  }
  if (requester.app_service_id.has_value()) {
    params["app_service_id"] = *requester.app_service_id;
  }
  if (requester.access_token_id.has_value()) {
    params["access_token_id"] = *requester.access_token_id;
  }
  if (!requester.authenticated_entity.empty()) {
    params["authenticated_entity"] = requester.authenticated_entity;
  }

  if (task_scheduler_) {
    auto lock = acquire_update_lock(user_id);

    // Отменяем все ранее запланированные или выполняющиеся задачи обновления
    // m.room.member для этого пользователя перед постановкой новой задачи.
    auto existing_tasks = task_scheduler_->get_tasks(
        std::vector<std::string>{std::string(UPDATE_JOIN_STATES_ACTION_NAME)},
        user_id,
        std::vector<pcp::util::TaskStatus>{pcp::util::TaskStatus::ACTIVE,
                                           pcp::util::TaskStatus::SCHEDULED});
    for (const auto& existing : existing_tasks) {
      task_scheduler_->cancel_task(existing.id);
    }

    (void)task_scheduler_->schedule_task(
        std::string(UPDATE_JOIN_STATES_ACTION_NAME), user_id, std::nullopt,
        std::move(params));
    return;
  }

  // Если TaskScheduler не подключён (например, в упрощённых тестах), выполняем
  // обновление комнат напрямую с пустым токеном отмены.
  pcp::util::ScheduledTask inline_task;
  inline_task.id = "inline";
  inline_task.action = std::string(UPDATE_JOIN_STATES_ACTION_NAME);
  inline_task.resource_id = user_id;
  inline_task.params = std::move(params);
  pcp::util::CancellationSource cancel_src;
  (void)update_join_states_task(inline_task, cancel_src.token());
}

pcp::util::TaskResult ProfileHandler::update_join_states_task(
    const pcp::util::ScheduledTask& task,
    pcp::util::CancellationToken cancel_token) {
  if (!task.resource_id.has_value() || !store_ || !store_->roommember ||
      !update_membership_fn_) {
    return pcp::util::TaskResult{
        .status = pcp::util::TaskStatus::COMPLETE,
        .result = task.result,
        .error = std::nullopt,
    };
  }

  const std::string& user_id = *task.resource_id;
  const auto target_user = pcp::types::UserID::from_string(user_id);

  // Восстанавливаем Requester из сериализованных параметров задачи.
  pcp::types::Requester requester = pcp::types::create_requester(target_user);
  if (task.params.has_value() && task.params->is_object()) {
    const auto& p = *task.params;
    pcp::types::UserID req_uid = target_user;
    if (p.contains("requester_user_id") && p["requester_user_id"].is_string()) {
      try {
        req_uid =
            pcp::types::UserID::from_string(p["requester_user_id"].get<std::string>());
      } catch (...) {
      }
    }
    std::optional<std::int64_t> token_id;
    if (p.contains("access_token_id") && p["access_token_id"].is_number_integer()) {
      token_id = p["access_token_id"].get<std::int64_t>();
    }
    const bool is_guest = p.value("is_guest", false);
    const bool shadow_banned = p.value("shadow_banned", false);
    std::optional<std::string> device_id;
    if (p.contains("device_id") && p["device_id"].is_string()) {
      device_id = p["device_id"].get<std::string>();
    }
    std::optional<std::string> app_service_id;
    if (p.contains("app_service_id") && p["app_service_id"].is_string()) {
      app_service_id = p["app_service_id"].get<std::string>();
    }
    std::optional<std::string> auth_entity;
    if (p.contains("authenticated_entity") &&
        p["authenticated_entity"].is_string()) {
      auth_entity = p["authenticated_entity"].get<std::string>();
    }
    requester = pcp::types::create_requester(
        req_uid, token_id, is_guest, {}, shadow_banned, device_id,
        app_service_id, auth_entity);
  }

  // Поддерживаем возобновление после перезапуска с last_room_id через upper_bound.
  std::optional<std::string> last_room_id;
  if (task.result.has_value() && task.result->is_object() &&
      task.result->contains("last_room_id") &&
      (*task.result)["last_room_id"].is_string()) {
    last_room_id = (*task.result)["last_room_id"].get<std::string>();
  }

  const auto room_set = store_->roommember->get_rooms_for_user(user_id);
  std::vector<std::string> room_ids(room_set.begin(), room_set.end());
  // std::set уже отсортирован по возрастанию, так что upper_bound работает за O(log N).
  auto it = room_ids.begin();
  if (last_room_id.has_value()) {
    it = std::upper_bound(room_ids.begin(), room_ids.end(), *last_room_id);
  }

  std::optional<pcp::Json> last_result = task.result;

  for (; it != room_ids.end(); ++it) {
    if (cancel_token.is_cancelled()) {
      throw pcp::util::CancelledError("update_join_states task cancelled");
    }

    const std::string& room_id = *it;
    try {
      update_membership_fn_(requester, target_user, room_id,
                            std::string(pcp::api::Membership::JOIN),
                            /*ratelimit=*/false);
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const std::exception& e) {
      profile_logger()->warning(
          "Failed to update join state for " + user_id + " in room " + room_id +
          ": " + e.what());
    }

    last_result = pcp::Json{{"last_room_id", room_id}};
    if (task_scheduler_ && task.id != "inline") {
      task_scheduler_->update_task(task.id, std::nullopt, std::nullopt,
                                   last_result);
    }
  }

  return pcp::util::TaskResult{
      .status = pcp::util::TaskStatus::COMPLETE,
      .result = std::move(last_result),
      .error = std::nullopt,
  };
}

void ProfileHandler::check_profile_query_allowed(
    const pcp::types::UserID& target_user,
    const std::optional<pcp::types::UserID>& requester) {
  if (!config_.server.limit_profile_requests_to_users_who_share_rooms) {
    if (config_.server.require_auth_for_profile_requests &&
        !requester.has_value()) {
      throw pcp::api::SynapseError(
          403, "Authentication is required to view user profiles",
          pcp::api::Codes::FORBIDDEN);
    }
    return;
  }

  if (!requester.has_value()) {
    throw pcp::api::SynapseError(
        403, "Authentication is required to view user profiles",
        pcp::api::Codes::FORBIDDEN);
  }

  if (target_user == *requester) {
    return;
  }

  if (!store_ || !store_->roommember) {
    throw pcp::api::SynapseError(
        403, "Profile lookups are limited to users sharing a room",
        pcp::api::Codes::FORBIDDEN);
  }

  const std::string target_id = target_user.to_string();
  const auto shared = store_->roommember->do_users_share_a_room_joined_or_invited(
      requester->to_string(), {target_id});
  if (!shared.contains(target_id)) {
    throw pcp::api::SynapseError(
        403, "Profile lookups are limited to users sharing a room",
        pcp::api::Codes::FORBIDDEN);
  }
}

std::set<std::string> ProfileHandler::check_profile_query_allowed_for_users(
    const std::vector<std::string>& target_user_ids,
    const pcp::types::UserID& requester) {
  if (!config_.server.limit_profile_requests_to_users_who_share_rooms) {
    return std::set<std::string>(target_user_ids.begin(), target_user_ids.end());
  }

  const std::string requester_id = requester.to_string();
  std::set<std::string> allowed;
  std::vector<std::string> others;
  others.reserve(target_user_ids.size());

  for (const auto& uid : target_user_ids) {
    if (uid == requester_id) {
      allowed.insert(uid);
    } else {
      others.push_back(uid);
    }
  }

  if (!others.empty() && store_ && store_->roommember) {
    auto shared = store_->roommember->do_users_share_a_room_joined_or_invited(
        requester_id, others);
    allowed.insert(shared.begin(), shared.end());
  }

  return allowed;
}

}  // namespace pcp::handlers
