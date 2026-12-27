#include "pcp/handlers/e2e_keys.hpp"

#include "pcp/appservice/appservice.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/handlers/device.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <array>
#include <stdexcept>
#include <thread>
#include <typeinfo>

namespace pcp::handlers {

namespace {

std::shared_ptr<pcp::logging::Logger> e2e_keys_logger() {
  return pcp::logging::get_logger("synapse.handlers.e2e_keys");
}

std::shared_ptr<pcp::logging::Logger> e2e_room_keys_logger() {
  return pcp::logging::get_logger("synapse.handlers.e2e_room_keys");
}

std::string resolve_server_name(const E2eKeysHandlerDependencies& deps) {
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

std::string resolve_instance_name(const E2eKeysHandlerDependencies& deps) {
  if (!deps.instance_name.empty()) {
    return deps.instance_name;
  }
  if (deps.config != nullptr && !deps.config->worker.instance_name.empty()) {
    return deps.config->worker.instance_name;
  }
  if (deps.store != nullptr && !deps.store->instance_name().empty()) {
    return deps.store->instance_name();
  }
  return std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
}

std::string resolve_main_device_list_writer(
    const E2eKeysHandlerDependencies& deps) {
  if (deps.config != nullptr &&
      !deps.config->worker.writers.device_lists.empty()) {
    return deps.config->worker.writers.device_lists.front();
  }
  return std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
}

// Формирует однозначный строковый ключ для линеаризатора по паре (from_user_id, from_device_id).
std::string make_query_devices_linearizer_key(
    const std::string& from_user_id,
    const std::optional<std::string>& from_device_id) {
  std::string key = from_user_id;
  key.push_back('\0');
  if (from_device_id.has_value()) {
    key.push_back('1');
    key += *from_device_id;
  } else {
    key.push_back('0');
  }
  return key;
}

// Извлекает (key_id, VerifyKey) из JSON-объекта ключа кросс-подписи;
// выбрасывает std::invalid_argument при любом нарушении структуры или формата ключа.
std::pair<std::string, pcp::crypto::VerifyKey>
extract_verify_key_from_cross_signing_key(const pcp::Json& key_info) {
  auto [key_id, key_data] =
      pcp::types::get_verify_key_from_cross_signing_key(key_info);
  try {
    pcp::crypto::VerifyKey verify_key =
        pcp::crypto::decode_verify_key_bytes(key_id, key_data.key_bytes);
    return {std::move(key_id), std::move(verify_key)};
  } catch (const std::invalid_argument&) {
    throw;
  } catch (const std::exception& e) {
    throw std::invalid_argument(e.what());
  }
}

// Преобразует карту ClaimedOneTimeKeysMap в JSON-объект {user_id: {device_id: {key_id: key}}}.
pcp::Json claimed_keys_map_to_json(const ClaimedOneTimeKeysMap& claimed) {
  pcp::Json out = pcp::Json::object();
  for (const auto& [user_id, devices] : claimed) {
    pcp::Json user_obj = pcp::Json::object();
    for (const auto& [device_id, keys] : devices) {
      pcp::Json dev_obj = pcp::Json::object();
      for (const auto& [key_id, key_val] : keys) {
        dev_obj[key_id] = key_val;
      }
      user_obj[device_id] = std::move(dev_obj);
    }
    out[user_id] = std::move(user_obj);
  }
  return out;
}

// Сериализует карту запросов ключей в JSON для тегов OpenTracing.
std::string format_query_map_for_tag(const DeviceKeysQueryMap& query) {
  pcp::Json j = pcp::Json::object();
  for (const auto& [user_id, dev_list] : query) {
    if (dev_list.has_value()) {
      j[user_id] = *dev_list;
    } else {
      j[user_id] = nullptr;
    }
  }
  return j.dump();
}

// Сериализует запрос удалённых ключей {user_id: [device_ids]} в JSON-строку.
std::string format_remote_query_for_tag(
    const std::map<std::string, std::vector<std::string>>& query) {
  pcp::Json j = pcp::Json::object();
  for (const auto& [user_id, dev_list] : query) {
    j[user_id] = dev_list;
  }
  return j.dump();
}

// Выполняет защищённую операцию при наличии mutex либо без блокировки при nullptr.
template <typename Fn>
void with_optional_lock(std::mutex* mtx, Fn&& fn) {
  if (mtx != nullptr) {
    std::lock_guard<std::mutex> lock(*mtx);
    fn();
  } else {
    fn();
  }
}

}  // namespace

// ============================================================================
// Константы и свободные функции проверки/преобразования (e2e_keys.py)
// ============================================================================

const pcp::Json& not_ready_for_retry_failure() {
  static const pcp::Json kFailure = {
      {"status", 503},
      {"message", "Not ready for retry"},
  };
  return kFailure;
}

void check_cross_signing_key(
    const pcp::Json& key,
    const std::string& user_id,
    const std::string& key_type,
    const std::optional<pcp::crypto::VerifyKey>& signing_key) {
  bool valid = false;
  if (key.is_object()) {
    const auto uid_it = key.find("user_id");
    const auto usage_it = key.find("usage");
    const auto keys_it = key.find("keys");
    if (uid_it != key.end() && uid_it->is_string() &&
        uid_it->get<std::string>() == user_id && usage_it != key.end() &&
        usage_it->is_array() && keys_it != key.end() && keys_it->is_object() &&
        keys_it->size() == 1) {
      for (const auto& u : *usage_it) {
        if (u.is_string() && u.get<std::string>() == key_type) {
          valid = true;
          break;
        }
      }
    }
  }

  if (!valid) {
    throw pcp::api::SynapseError(400, "Invalid " + key_type + " key",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  if (signing_key.has_value()) {
    try {
      pcp::crypto::verify_signed_json(key, user_id, *signing_key);
    } catch (const pcp::crypto::SignatureVerifyException&) {
      throw pcp::api::SynapseError(400,
                                   "Invalid signature on " + key_type + " key",
                                   pcp::api::Codes::INVALID_SIGNATURE);
    }
  }
}

void check_device_signature(const std::string& user_id,
                            const pcp::crypto::VerifyKey& verify_key,
                            const pcp::Json& signed_device,
                            const pcp::Json& stored_device) {
  auto log = e2e_keys_logger();

  if (!signed_device.is_object() || !stored_device.is_object()) {
    log->debugf("upload signatures: key does not match %s vs %s",
                signed_device.dump().c_str(), stored_device.dump().c_str());
    throw pcp::api::SynapseError(400, "Key does not match");
  }

  // Проверяем совпадение отправленного объекта с сохранённым за вычетом signatures и unsigned.
  pcp::Json stripped_signed_device = pcp::Json::object();
  for (const auto& [k, v] : signed_device.items()) {
    if (k != "signatures" && k != "unsigned") {
      stripped_signed_device[k] = v;
    }
  }

  pcp::Json stripped_stored_device = pcp::Json::object();
  for (const auto& [k, v] : stored_device.items()) {
    if (k != "signatures" && k != "unsigned") {
      stripped_stored_device[k] = v;
    }
  }

  if (stripped_signed_device != stripped_stored_device) {
    log->debugf("upload signatures: key does not match %s vs %s",
                signed_device.dump().c_str(), stored_device.dump().c_str());
    throw pcp::api::SynapseError(400, "Key does not match");
  }

  try {
    pcp::crypto::verify_signed_json(signed_device, user_id, verify_key);
  } catch (const pcp::crypto::SignatureVerifyException&) {
    log->debug("invalid signature on key");
    throw pcp::api::SynapseError(400, "Invalid signature",
                                 pcp::api::Codes::INVALID_SIGNATURE);
  }
}

void verify_cross_signing_signatures(
    const pcp::Json& key,
    const std::string& user_id,
    const std::string& key_type,
    const std::optional<pcp::crypto::VerifyKey>& signing_key) {
  check_cross_signing_key(key, user_id, key_type, signing_key);
}

void verify_cross_signing_signatures(const std::string& user_id,
                                     const pcp::crypto::VerifyKey& verify_key,
                                     const pcp::Json& signed_device,
                                     const pcp::Json& stored_device) {
  check_device_signature(user_id, verify_key, signed_device, stored_device);
}

pcp::Json exception_to_failure(const std::exception& e) {
  if (const auto* synapse_err = dynamic_cast<const pcp::api::SynapseError*>(&e)) {
    return pcp::Json{
        {"status", synapse_err->code},
        {"errcode", synapse_err->errcode},
        {"message", synapse_err->what()},
    };
  }

  if (const auto* code_msg_err =
          dynamic_cast<const pcp::api::CodeMessageException*>(&e)) {
    return pcp::Json{
        {"status", code_msg_err->code},
        {"message", code_msg_err->what()},
    };
  }

  if (dynamic_cast<const pcp::util::NotRetryingDestination*>(&e) != nullptr) {
    return not_ready_for_retry_failure();
  }

  return pcp::Json{
      {"status", 503},
      {"message", e.what()},
  };
}

bool one_time_keys_match(const std::string& old_key_json,
                         const pcp::Json& new_key) {
  pcp::Json old_key = pcp::util::decode_json(old_key_json);

  // Если хотя бы один из ключей — не JSON-объект (например, строка), требуется точное совпадение.
  if (!old_key.is_object() || !new_key.is_object()) {
    return old_key == new_key;
  }

  // Удаляем секцию signatures, так как повторные попытки загрузки могут иметь разные подписи.
  old_key.erase("signatures");
  pcp::Json new_key_copy = new_key;
  new_key_copy.erase("signatures");

  return old_key == new_key_copy;
}

// ============================================================================
// SigningKeyEduUpdater (synapse/handlers/e2e_keys.py:1801)
// ============================================================================

SigningKeyEduUpdater::SigningKeyEduUpdater(
    E2eKeysHandlerDependencies deps,
    DeviceWriterHandler* device_writer_handler)
    : store_(std::move(deps.store)),
      federation_(std::move(deps.federation_client)),
      clock_(std::move(deps.clock)),
      device_handler_(device_writer_handler),
      remote_edu_linearizer_("remote_signing_key", clock_.get()) {}

void SigningKeyEduUpdater::incoming_signing_key_update(
    const std::string& origin,
    pcp::Json edu_content) {
  auto log = e2e_keys_logger();

  if (!edu_content.is_object()) {
    log->warningf("Dropping malformed signing key update edu from '%s'",
                  origin.c_str());
    return;
  }

  const auto uid_it = edu_content.find("user_id");
  if (uid_it == edu_content.end() || !uid_it->is_string()) {
    log->warningf("Dropping signing key update edu without user_id from '%s'",
                  origin.c_str());
    return;
  }
  const std::string user_id = uid_it->get<std::string>();
  edu_content.erase(uid_it);

  std::optional<pcp::Json> master_key;
  if (const auto mk_it = edu_content.find("master_key");
      mk_it != edu_content.end()) {
    if (!mk_it->is_null()) {
      master_key = *mk_it;
    }
    edu_content.erase(mk_it);
  }

  std::optional<pcp::Json> self_signing_key;
  if (const auto ssk_it = edu_content.find("self_signing_key");
      ssk_it != edu_content.end()) {
    if (!ssk_it->is_null()) {
      self_signing_key = *ssk_it;
    }
    edu_content.erase(ssk_it);
  }

  std::string user_domain;
  try {
    user_domain = pcp::types::get_domain_from_id(user_id);
  } catch (const std::exception&) {
    log->warningf("Got signing key update edu for '%s' from '%s'",
                  user_id.c_str(), origin.c_str());
    return;
  }

  if (user_domain != origin) {
    log->warningf("Got signing key update edu for '%s' from '%s'",
                  user_id.c_str(), origin.c_str());
    return;
  }

  if (!pcp::types::is_compliant_user_id(user_id)) {
    log->warningf(
        "Dropping signing key update edu for non-compliant user ID '%s' from '%s'",
        user_id.c_str(), origin.c_str());
    return;
  }

  if (!store_ || !store_->roommember) {
    return;
  }

  const auto room_ids = store_->roommember->get_rooms_for_user(user_id);
  if (room_ids.empty()) {
    // Нет общих комнат с пользователем — обновление игнорируется.
    return;
  }

  {
    std::lock_guard<std::mutex> lock(pending_updates_mutex_);
    pending_updates_[user_id].push_back(
        PendingKeyUpdate{std::move(master_key), std::move(self_signing_key)});
  }

  _handle_signing_key_updates(user_id);
}

void SigningKeyEduUpdater::_handle_signing_key_updates(
    const std::string& user_id) {
  auto log = e2e_keys_logger();

  auto guard = remote_edu_linearizer_.queue(user_id);
  (void)guard;

  std::vector<PendingKeyUpdate> pending_updates;
  {
    std::lock_guard<std::mutex> lock(pending_updates_mutex_);
    auto it = pending_updates_.find(user_id);
    if (it == pending_updates_.end() || it->second.empty()) {
      // Обновления уже могли быть обработаны пакетом ранее.
      return;
    }
    pending_updates = std::move(it->second);
    pending_updates_.erase(it);
  }

  if (device_handler_ == nullptr) {
    return;
  }

  std::vector<std::string> device_ids;
  log->infof("pending updates: %zu updates for %s", pending_updates.size(),
             user_id.c_str());

  const auto& updater = device_handler_->device_list_worker_updater();
  if (updater) {
    for (const auto& update : pending_updates) {
      auto new_device_ids = updater->process_cross_signing_key_update(
          user_id, update.master_key, update.self_signing_key);
      device_ids.insert(device_ids.end(),
                        std::make_move_iterator(new_device_ids.begin()),
                        std::make_move_iterator(new_device_ids.end()));
    }
  }

  device_handler_->notify_device_update(user_id, device_ids);
}

// ============================================================================
// E2eKeysHandler — конструктор, завершение работы и вспомогательные методы
// ============================================================================

E2eKeysHandler::E2eKeysHandler(E2eKeysHandlerDependencies deps)
    : deps_(std::move(deps)),
      server_name_(resolve_server_name(deps_)),
      instance_name_(resolve_instance_name(deps_)),
      store_(deps_.store),
      federation_(deps_.federation_client),
      device_handler_(deps_.device_handler),
      clock_(deps_.clock),
      task_scheduler_(deps_.task_scheduler),
      as_api_(deps_.as_api),
      query_devices_linearizer_("query_devices", clock_.get(), /*max_count=*/10),
      one_time_key_upload_linearizer_("one_time_key_upload", clock_.get(),
                                      /*max_count=*/1),
      query_appservices_for_otks_(
          deps_.config != nullptr
              ? deps_.config->experimental.msc3983_appservice_otk_claims
              : false),
      query_appservices_for_keys_(
          deps_.config != nullptr
              ? deps_.config->experimental.msc3984_appservice_key_query
              : false),
      limit_key_queries_to_shared_rooms_(
          deps_.config != nullptr
              ? deps_.config->experimental
                    .msc4263_limit_key_queries_to_users_who_share_rooms
              : false),
      allow_device_name_lookup_over_federation_(
          deps_.config != nullptr
              ? deps_.config->federation
                    .allow_device_name_lookup_over_federation
              : false),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  const std::string edu_writer = resolve_main_device_list_writer(deps_);

  // Только первый писатель из списка device_lists обрабатывает EDU обновления
  // ключей кросс-подписи (чтобы достаточно было локального Linearizer в памяти).
  if (deps_.federation_registry) {
    auto* writer_handler =
        dynamic_cast<DeviceWriterHandler*>(device_handler_.get());
    if (instance_name_ == edu_writer && writer_handler != nullptr) {
      signing_key_edu_updater_ =
          std::make_unique<SigningKeyEduUpdater>(deps_, writer_handler);

      auto edu_callback = [this](const std::string& origin,
                                 const pcp::Json& content) {
        if (signing_key_edu_updater_) {
          signing_key_edu_updater_->incoming_signing_key_update(origin,
                                                                content);
        }
      };

      deps_.federation_registry->register_edu_handler(
          std::string(pcp::api::EduTypes::SIGNING_KEY_UPDATE), edu_callback);
      // Также поддерживаем нестабильное имя EDU для совместимости со старыми серверами.
      deps_.federation_registry->register_edu_handler(
          std::string(pcp::api::EduTypes::UNSTABLE_SIGNING_KEY_UPDATE),
          std::move(edu_callback));
    } else {
      deps_.federation_registry->register_instances_for_edu(
          std::string(pcp::api::EduTypes::SIGNING_KEY_UPDATE), {edu_writer});
      deps_.federation_registry->register_instances_for_edu(
          std::string(pcp::api::EduTypes::UNSTABLE_SIGNING_KEY_UPDATE),
          {edu_writer});
    }

    // Регистрируем обработчик федеративного запроса "client_keys".
    // FederationServer::on_query_client_keys передаёт исходный JSON в args["_raw_json"]
    // либо сериализованное поле "device_keys" в args["device_keys"].
    deps_.federation_registry->register_query_handler(
        "client_keys",
        [this](const std::map<std::string, std::string>& args) -> pcp::Json {
          pcp::Json query_body = pcp::Json::object();
          if (const auto raw_it = args.find("_raw_json");
              raw_it != args.end() && !raw_it->second.empty()) {
            query_body = pcp::util::decode_json(raw_it->second);
          } else if (const auto dk_it = args.find("device_keys");
                     dk_it != args.end() && !dk_it->second.empty()) {
            query_body["device_keys"] = pcp::util::decode_json(dk_it->second);
          }
          return this->on_federation_query_client_keys(query_body);
        });
  }

  if (task_scheduler_) {
    task_scheduler_->register_action(
        [this](const pcp::util::ScheduledTask& task) {
          return this->_delete_old_one_time_keys_task(task);
        },
        "delete_old_otks");
  }
}

E2eKeysHandler::~E2eKeysHandler() {
  shutdown();
}

void E2eKeysHandler::shutdown() {
  if (alive_flag_) {
    alive_flag_->store(false, std::memory_order_release);
  }
}

bool E2eKeysHandler::is_mine(const pcp::types::UserID& user) const noexcept {
  return user.domain == server_name_;
}

pcp::storage::main::ScopedLock
E2eKeysHandler::acquire_one_time_key_upload_lock(const std::string& lock_key) {
  const std::string lock_name(ONE_TIME_KEY_UPLOAD);
  if (deps_.acquire_lock) {
    return deps_.acquire_lock(lock_name, lock_key);
  }

  if (!store_ || !store_->locks) {
    return pcp::storage::main::ScopedLock{};
  }

  // Повторно пытаемся захватить распределённую блокировку с короткой паузой,
  // как это делает WorkerLocksHandler::acquire_lock в Synapse.
  while (alive_flag_->load(std::memory_order_acquire)) {
    auto lock = store_->locks->try_acquire_lock(lock_name, lock_key);
    if (lock) {
      return pcp::storage::main::ScopedLock(std::move(lock));
    }
    if (clock_) {
      clock_->sleep(0.05);
    } else {
      std::this_thread::yield();
    }
  }

  throw pcp::api::SynapseError(503, "Server is shutting down");
}

pcp::Json E2eKeysHandler::query_appservices_for_keys(
    const DeviceKeysQueryMap& query) {
  if (deps_.appservice_query_keys) {
    return deps_.appservice_query_keys(query);
  }

  pcp::Json merged = pcp::Json::object();
  if (!as_api_ || !store_ || !store_->appservice) {
    return merged;
  }

  for (const auto& service_cfg : store_->appservice->get_app_services()) {
    std::map<std::string, std::vector<std::string>> as_query;
    for (const auto& [user_id, dev_ids] : query) {
      if (service_cfg.is_exclusive_user(user_id)) {
        as_query.emplace(user_id, dev_ids.value_or(std::vector<std::string>{}));
      }
    }
    if (as_query.empty()) {
      continue;
    }

    const auto as_service =
        pcp::appservice::ApplicationService::from_config(service_cfg,
                                                         clock_.get());
    const auto res = as_api_->query_keys(as_service, as_query);
    if (const auto dk_it = res.find("device_keys"); dk_it != res.end()) {
      for (const auto& [uid, dev_map] : dk_it->second) {
        for (const auto& [dev_id, dev_val] : dev_map) {
          merged["device_keys"][uid][dev_id] = dev_val;
        }
      }
    }
  }

  return merged;
}

std::pair<ClaimedOneTimeKeysMap,
          std::vector<pcp::storage::main::OneTimeKeyClaimQuery>>
E2eKeysHandler::claim_appservices_one_time_keys(
    const std::vector<pcp::storage::main::OneTimeKeyClaimQuery>& not_found) {
  if (deps_.appservice_claim_otks) {
    return deps_.appservice_claim_otks(not_found);
  }

  ClaimedOneTimeKeysMap appservice_results;
  std::vector<pcp::storage::main::OneTimeKeyClaimQuery> remaining = not_found;
  if (remaining.empty() || !as_api_ || !store_ || !store_->appservice) {
    return {std::move(appservice_results), std::move(remaining)};
  }

  for (const auto& service_cfg : store_->appservice->get_app_services()) {
    std::vector<pcp::appservice::ClaimKeysQueryItem> as_query;
    std::vector<pcp::storage::main::OneTimeKeyClaimQuery> next_remaining;

    for (const auto& item : remaining) {
      if (service_cfg.is_exclusive_user(item.user_id)) {
        as_query.emplace_back(item.user_id, item.device_id, item.algorithm,
                              item.count);
      } else {
        next_remaining.push_back(item);
      }
    }

    if (as_query.empty()) {
      continue;
    }

    const auto as_service =
        pcp::appservice::ApplicationService::from_config(service_cfg,
                                                         clock_.get());
    auto [claimed, missing_from_as] =
        as_api_->claim_client_keys(as_service, as_query);

    for (auto& [uid, devices] : claimed) {
      for (auto& [did, keys] : devices) {
        for (auto& [kid, key_val] : keys) {
          appservice_results[uid][did][kid] = std::move(key_val);
        }
      }
    }

    for (const auto& [uid, did, alg, cnt] : missing_from_as) {
      next_remaining.push_back(pcp::storage::main::OneTimeKeyClaimQuery{
          .user_id = uid,
          .device_id = did,
          .algorithm = alg,
          .count = cnt,
      });
    }

    remaining = std::move(next_remaining);
    if (remaining.empty()) {
      break;
    }
  }

  return {std::move(appservice_results), std::move(remaining)};
}

// ============================================================================
// E2eKeysHandler — запросы ключей устройств (Client-Server и Federation)
// ============================================================================

pcp::Json E2eKeysHandler::query_devices(
    const pcp::Json& query_body,
    std::int64_t timeout,
    const std::string& from_user_id,
    const std::optional<std::string>& from_device_id) {
  auto span = pcp::logging::start_active_span("query_devices");
  auto log = e2e_keys_logger();

  auto guard = query_devices_linearizer_.queue(
      make_query_devices_linearizer_key(from_user_id, from_device_id));
  (void)guard;

  // Извлекаем исходный словарь device_keys из тела запроса.
  std::map<std::string, std::vector<std::string>> raw_device_keys_query;
  if (query_body.is_object()) {
    if (const auto dk_it = query_body.find("device_keys");
        dk_it != query_body.end() && dk_it->is_object()) {
      for (const auto& [user_id, devs_json] : dk_it->items()) {
        std::vector<std::string> device_list;
        if (devs_json.is_array()) {
          device_list.reserve(devs_json.size());
          for (const auto& dev : devs_json) {
            if (dev.is_string()) {
              device_list.push_back(dev.get<std::string>());
            }
          }
        }
        raw_device_keys_query.emplace(user_id, std::move(device_list));
      }
    }
  }

  // Фильтруем невалидные user_id и (при включённом MSC4263) пользователей без общих комнат.
  std::map<std::string, std::vector<std::string>> device_keys_query;
  if (!limit_key_queries_to_shared_rooms_) {
    for (auto& [user_id, devs] : raw_device_keys_query) {
      if (pcp::types::UserID::is_valid(user_id)) {
        device_keys_query.emplace(user_id, std::move(devs));
      }
    }
  } else {
    std::vector<std::string> valid_user_ids;
    valid_user_ids.reserve(raw_device_keys_query.size());
    for (const auto& entry : raw_device_keys_query) {
      if (pcp::types::UserID::is_valid(entry.first)) {
        valid_user_ids.push_back(entry.first);
      }
    }
    const std::set<std::string> allowed_user_ids =
        store_->roommember->do_users_share_a_room_joined_or_invited(
            from_user_id, valid_user_ids);
    for (auto& [user_id, devs] : raw_device_keys_query) {
      if (allowed_user_ids.contains(user_id)) {
        device_keys_query.emplace(user_id, std::move(devs));
      }
    }
  }

  // Разделяем запросы на локальных и удалённых пользователей.
  DeviceKeysQueryMap local_query;
  std::map<std::string, std::vector<std::string>> remote_queries;
  std::vector<std::string> all_queried_user_ids;
  all_queried_user_ids.reserve(device_keys_query.size());

  for (const auto& [user_id, device_ids] : device_keys_query) {
    all_queried_user_ids.push_back(user_id);
    if (is_mine(pcp::types::UserID::from_string(user_id))) {
      local_query.emplace(user_id, device_ids);
    } else {
      remote_queries.emplace(user_id, device_ids);
    }
  }

  pcp::logging::set_tag("local_key_query",
                        format_query_map_for_tag(local_query));
  pcp::logging::set_tag("remote_key_query",
                        format_remote_query_for_tag(remote_queries));

  pcp::Json failures = pcp::Json::object();
  pcp::Json results = pcp::Json::object();

  // 1. Загружаем ключи локальных устройств.
  if (!local_query.empty()) {
    const auto local_result = query_local_devices(local_query);
    for (const auto& [user_id, keys_map] : local_result) {
      if (local_query.contains(user_id)) {
        pcp::Json user_obj = pcp::Json::object();
        for (const auto& [dev_id, dev_info] : keys_map) {
          user_obj[dev_id] = dev_info;
        }
        results[user_id] = std::move(user_obj);
      }
    }
  }

  // 2. Загружаем кэшированные ключи кросс-подписи.
  pcp::Json cross_signing_keys =
      get_cross_signing_keys_from_cache(all_queried_user_ids, from_user_id);

  // 3. Пытаемся удовлетворить запросы удалённых устройств из локального кэша.
  std::map<std::string, std::map<std::string, std::vector<std::string>>>
      remote_queries_not_in_cache;

  if (!remote_queries.empty()) {
    std::set<std::string> user_ids;
    std::vector<std::pair<std::string, std::string>> user_and_device_ids;
    for (const auto& [user_id, device_ids] : remote_queries) {
      if (!device_ids.empty()) {
        for (const auto& device_id : device_ids) {
          user_and_device_ids.emplace_back(user_id, device_id);
        }
      } else {
        user_ids.insert(user_id);
      }
    }

    auto [user_ids_not_in_cache, remote_results] =
        store_->devices->get_user_devices_from_cache(user_ids,
                                                     user_and_device_ids);

    // Проверяем, что сервер по-прежнему делит комнату со всеми пользователями из кэша.
    std::vector<std::string> cached_users_vec;
    cached_users_vec.reserve(remote_results.size());
    for (const auto& entry : remote_results) {
      cached_users_vec.push_back(entry.first);
    }

    const std::set<std::string> valid_cached_users =
        store_->roommember->get_users_server_still_shares_room_with(
            cached_users_vec);

    std::vector<std::string> invalid_cached_users;
    for (const auto& uid : cached_users_vec) {
      if (!valid_cached_users.contains(uid)) {
        invalid_cached_users.push_back(uid);
      }
    }

    if (!invalid_cached_users.empty()) {
      for (const auto& invalid_user_id : invalid_cached_users) {
        user_ids_not_in_cache.insert(invalid_user_id);
        remote_results.erase(invalid_user_id);
      }
    }

    for (const auto& [user_id, devices] : remote_results) {
      if (!results.contains(user_id) || !results[user_id].is_object()) {
        results[user_id] = pcp::Json::object();
      }
      auto& user_devices = results[user_id];
      for (const auto& [device_id, device] : devices) {
        if (!device.is_object()) {
          continue;
        }
        const auto keys_it = device.find("keys");
        if (keys_it == device.end() || !keys_it->is_object() ||
            keys_it->empty()) {
          continue;
        }

        pcp::Json result = *keys_it;
        if (!result.contains("unsigned") || !result["unsigned"].is_object()) {
          result["unsigned"] = pcp::Json::object();
        }
        if (const auto dn_it = device.find("device_display_name");
            dn_it != device.end() && dn_it->is_string() &&
            !dn_it->get<std::string>().empty()) {
          result["unsigned"]["device_display_name"] = *dn_it;
        }
        user_devices[device_id] = std::move(result);
      }
    }

    // Проверяем неполный кэш кросс-подписи (есть только master или только self_signing).
    for (const auto& entry : remote_queries) {
      const std::string& user_id = entry.first;
      const bool cached_cross_master =
          cross_signing_keys["master_keys"].contains(user_id);
      const bool cached_cross_selfsigning =
          cross_signing_keys["self_signing_keys"].contains(user_id);
      if (cached_cross_master != cached_cross_selfsigning) {
        user_ids_not_in_cache.insert(user_id);
      }
    }

    // Группируем оставшихся удалённых пользователей по доменам назначения.
    for (const auto& user_id : user_ids_not_in_cache) {
      const std::string domain = pcp::types::get_domain_from_id(user_id);
      remote_queries_not_in_cache[domain][user_id] = remote_queries.at(user_id);
    }
  }

  log->debugf("%zu destinations to query devices for",
              remote_queries_not_in_cache.size());

  // 4. Фильтруем серверы, находящиеся в backoff (с льготным периодом 60 секунд).
  std::vector<std::string> unfiltered_destinations;
  unfiltered_destinations.reserve(remote_queries_not_in_cache.size());
  for (const auto& entry : remote_queries_not_in_cache) {
    unfiltered_destinations.push_back(entry.first);
  }

  std::vector<std::string> filtered_destinations_vec;
  if (!unfiltered_destinations.empty() && clock_ && store_ &&
      store_->transactions) {
    filtered_destinations_vec = pcp::util::filter_destinations_by_retry_limiter(
        unfiltered_destinations, *clock_, *store_->transactions,
        /*retry_due_within_ms=*/60LL * 1000LL);
  } else {
    filtered_destinations_vec = unfiltered_destinations;
  }

  const std::set<std::string> filtered_destinations(
      filtered_destinations_vec.begin(), filtered_destinations_vec.end());

  for (const auto& dest : unfiltered_destinations) {
    if (!filtered_destinations.contains(dest)) {
      failures[dest] = not_ready_for_retry_failure();
    }
  }

  // 5. Параллельно запрашиваем недостающие ключи по федерации (до 10 потоков).
  std::mutex output_mutex;
  pcp::util::concurrently_execute(
      [this, &results, &cross_signing_keys, &failures,
       &remote_queries_not_in_cache, timeout,
       &output_mutex](const std::string& destination) {
        auto queries = remote_queries_not_in_cache.at(destination);
        this->_query_devices_for_destination(
            results, cross_signing_keys, failures, destination,
            std::move(queries), timeout, &output_mutex);
      },
      filtered_destinations_vec,
      /*limit=*/10,
      /*delay_cancellation_flag=*/true);

  pcp::Json response = {
      {"device_keys", std::move(results)},
      {"failures", std::move(failures)},
  };
  if (cross_signing_keys.is_object()) {
    for (const auto& [k, v] : cross_signing_keys.items()) {
      response[k] = v;
    }
  }
  return response;
}

void E2eKeysHandler::_query_devices_for_destination(
    pcp::Json& results,
    pcp::Json& cross_signing_keys,
    pcp::Json& failures,
    const std::string& destination,
    std::map<std::string, std::vector<std::string>> destination_query,
    std::int64_t timeout,
    std::mutex* output_mutex) {
  auto span = pcp::logging::start_active_span("_query_devices_for_destination");
  auto log = e2e_keys_logger();

  std::vector<std::string> user_ids_updated;

  // Сначала ресинхронизируем пользователей, для которых запрошены все устройства
  // (пустой список device_ids) и с которыми наш сервер делит хотя бы одну комнату.
  std::vector<std::string> users_to_resync_devices;
  for (const auto& [user_id, device_list] : destination_query) {
    if (device_list.empty() && store_ && store_->roommember &&
        !store_->roommember->get_rooms_for_user(user_id).empty()) {
      users_to_resync_devices.push_back(user_id);
    }
  }

  log->debugf("%zu users to resync devices for from destination %s",
              users_to_resync_devices.size(), destination.c_str());

  if (!users_to_resync_devices.empty() && device_handler_ &&
      device_handler_->device_list_worker_updater()) {
    try {
      const auto user_resync_results =
          device_handler_->device_list_worker_updater()
              ->multi_user_device_resync(users_to_resync_devices);

      for (const auto& user_id : users_to_resync_devices) {
        const auto res_it = user_resync_results.find(user_id);
        if (res_it == user_resync_results.end() || !res_it->second.has_value()) {
          const std::invalid_argument err("Device resync failed for '" +
                                          user_id + "'");
          with_optional_lock(output_mutex, [&]() {
            failures[destination] = exception_to_failure(err);
          });
          continue;
        }

        const pcp::Json& resync_results = *res_it->second;
        if (resync_results.is_object() && resync_results.contains("devices") &&
            resync_results["devices"].is_array()) {
          // Ответ федерации /user/devices: список объектов устройств + master_key/self_signing_key.
          pcp::Json extracted_devices = pcp::Json::object();
          for (const auto& device : resync_results["devices"]) {
            if (!device.is_object()) {
              continue;
            }
            const auto did_it = device.find("device_id");
            const auto keys_it = device.find("keys");
            if (did_it != device.end() && did_it->is_string() &&
                keys_it != device.end() && !keys_it->is_null()) {
              extracted_devices[did_it->get<std::string>()] = *keys_it;
            }
          }

          std::optional<pcp::Json> master_key;
          if (const auto mk_it = resync_results.find("master_key");
              mk_it != resync_results.end() && mk_it->is_object() &&
              !mk_it->empty()) {
            master_key = *mk_it;
          }

          std::optional<pcp::Json> self_signing_key;
          if (const auto ssk_it = resync_results.find("self_signing_key");
              ssk_it != resync_results.end() && ssk_it->is_object() &&
              !ssk_it->empty()) {
            self_signing_key = *ssk_it;
          }

          with_optional_lock(output_mutex, [&]() {
            if (!results.contains(user_id) || !results[user_id].is_object()) {
              results[user_id] = pcp::Json::object();
            }
            for (const auto& [dev_id, dev_keys] : extracted_devices.items()) {
              results[user_id][dev_id] = dev_keys;
            }
            if (master_key.has_value()) {
              cross_signing_keys["master_keys"][user_id] = *master_key;
            }
            if (self_signing_key.has_value()) {
              cross_signing_keys["self_signing_keys"][user_id] =
                  *self_signing_key;
            }
          });
          user_ids_updated.push_back(user_id);
        } else if (resync_results.is_object()) {
          // Снимок из кэша (если другой параллельный запрос успел обновить кэш):
          // формат {device_id: {"keys": ..., "device_display_name": ...}}.
          pcp::Json extracted_devices = pcp::Json::object();
          for (const auto& [dev_id, device] : resync_results.items()) {
            if (!device.is_object()) {
              continue;
            }
            const auto keys_it = device.find("keys");
            if (keys_it == device.end() || !keys_it->is_object() ||
                keys_it->empty()) {
              continue;
            }
            pcp::Json dev_keys = *keys_it;
            if (!dev_keys.contains("unsigned") ||
                !dev_keys["unsigned"].is_object()) {
              dev_keys["unsigned"] = pcp::Json::object();
            }
            if (const auto dn_it = device.find("device_display_name");
                dn_it != device.end() && dn_it->is_string() &&
                !dn_it->get<std::string>().empty()) {
              dev_keys["unsigned"]["device_display_name"] = *dn_it;
            }
            extracted_devices[dev_id] = std::move(dev_keys);
          }

          // Подгружаем актуальные ключи кросс-подписи из БД.
          std::optional<pcp::Json> master_key;
          std::optional<pcp::Json> self_signing_key;
          if (store_ && store_->e2e_keys) {
            const auto cs_map = store_->e2e_keys->get_e2e_cross_signing_keys_bulk(
                {user_id}, std::nullopt);
            if (const auto cs_it = cs_map.find(user_id);
                cs_it != cs_map.end() && cs_it->second.has_value()) {
              if (const auto mk = cs_it->second->find("master");
                  mk != cs_it->second->end()) {
                master_key = mk->second;
              }
              if (const auto ssk = cs_it->second->find("self_signing");
                  ssk != cs_it->second->end()) {
                self_signing_key = ssk->second;
              }
            }
          }

          with_optional_lock(output_mutex, [&]() {
            if (!results.contains(user_id) || !results[user_id].is_object()) {
              results[user_id] = pcp::Json::object();
            }
            for (const auto& [dev_id, dev_keys] : extracted_devices.items()) {
              results[user_id][dev_id] = dev_keys;
            }
            if (master_key.has_value()) {
              cross_signing_keys["master_keys"][user_id] = *master_key;
            }
            if (self_signing_key.has_value()) {
              cross_signing_keys["self_signing_keys"][user_id] =
                  *self_signing_key;
            }
          });
          user_ids_updated.push_back(user_id);
        }
      }
    } catch (const std::exception& e) {
      with_optional_lock(output_mutex, [&]() {
        failures[destination] = exception_to_failure(e);
      });
    }
  }

  if (destination_query.size() == user_ids_updated.size()) {
    // Все пользователи домена обновлены через resync — дополнительный запрос не нужен.
    return;
  }

  for (const auto& user_id : user_ids_updated) {
    destination_query.erase(user_id);
  }

  if (!federation_) {
    const std::runtime_error err("FederationClient is not configured");
    with_optional_lock(output_mutex, [&]() {
      failures[destination] = exception_to_failure(err);
    });
    return;
  }

  // Пакетно запрашиваем оставшихся пользователей через POST /user/keys/query.
  pcp::Json query_payload = {{"device_keys", pcp::Json::object()}};
  for (const auto& [user_id, dev_list] : destination_query) {
    query_payload["device_keys"][user_id] = dev_list;
  }

  try {
    const pcp::Json remote_result =
        federation_->query_client_keys(destination, query_payload, timeout);

    if (!remote_result.is_object() || !remote_result.contains("device_keys") ||
        !remote_result["device_keys"].is_object()) {
      throw std::runtime_error(
          "Malformed query_client_keys response: missing 'device_keys'");
    }

    with_optional_lock(output_mutex, [&]() {
      for (const auto& [user_id, keys] :
           remote_result["device_keys"].items()) {
        if (destination_query.contains(user_id)) {
          results[user_id] = keys;
        }
      }

      if (const auto mk_it = remote_result.find("master_keys");
          mk_it != remote_result.end() && mk_it->is_object()) {
        for (const auto& [user_id, key] : mk_it->items()) {
          if (destination_query.contains(user_id)) {
            cross_signing_keys["master_keys"][user_id] = key;
          }
        }
      }

      if (const auto ssk_it = remote_result.find("self_signing_keys");
          ssk_it != remote_result.end() && ssk_it->is_object()) {
        for (const auto& [user_id, key] : ssk_it->items()) {
          if (destination_query.contains(user_id)) {
            cross_signing_keys["self_signing_keys"][user_id] = key;
          }
        }
      }
    });
  } catch (const std::exception& e) {
    const pcp::Json failure = exception_to_failure(e);
    with_optional_lock(output_mutex,
                       [&]() { failures[destination] = failure; });
    pcp::logging::set_tag("error", true);
    pcp::logging::set_tag("reason", failure.dump());
  }
}

void E2eKeysHandler::query_remote_devices(
    pcp::Json& results,
    pcp::Json& cross_signing_keys,
    pcp::Json& failures,
    const std::string& destination,
    std::map<std::string, std::vector<std::string>> destination_query,
    std::int64_t timeout) {
  _query_devices_for_destination(results, cross_signing_keys, failures,
                                 destination, std::move(destination_query),
                                 timeout, nullptr);
}

pcp::Json E2eKeysHandler::get_cross_signing_keys_from_cache(
    const std::vector<std::string>& user_ids,
    const std::optional<std::string>& from_user_id) {
  pcp::Json master_keys = pcp::Json::object();
  pcp::Json self_signing_keys = pcp::Json::object();
  pcp::Json user_signing_keys = pcp::Json::object();

  const auto keys =
      store_->e2e_keys->get_e2e_cross_signing_keys_bulk(user_ids, from_user_id);

  for (const auto& [user_id, user_info_opt] : keys) {
    if (!user_info_opt.has_value()) {
      continue;
    }
    const auto& user_info = *user_info_opt;
    if (const auto mk_it = user_info.find("master"); mk_it != user_info.end()) {
      master_keys[user_id] = mk_it->second;
    }
    if (const auto ssk_it = user_info.find("self_signing");
        ssk_it != user_info.end()) {
      self_signing_keys[user_id] = ssk_it->second;
    }
  }

  // Пользователи видят master и self_signing ключи других, но user_signing — только свой.
  if (from_user_id.has_value() && !from_user_id->empty()) {
    if (const auto from_it = keys.find(*from_user_id);
        from_it != keys.end() && from_it->second.has_value()) {
      if (const auto usk_it = from_it->second->find("user_signing");
          usk_it != from_it->second->end()) {
        user_signing_keys[*from_user_id] = usk_it->second;
      }
    }
  }

  return pcp::Json{
      {"master_keys", std::move(master_keys)},
      {"self_signing_keys", std::move(self_signing_keys)},
      {"user_signing_keys", std::move(user_signing_keys)},
  };
}

std::map<std::string, std::map<std::string, pcp::Json>>
E2eKeysHandler::query_local_devices(const DeviceKeysQueryMap& query,
                                    bool include_displaynames) {
  auto span = pcp::logging::start_active_span("query_local_devices");
  auto log = e2e_keys_logger();

  pcp::logging::set_tag("local_query", format_query_map_for_tag(query));

  std::vector<pcp::storage::main::DeviceKeyQuery> local_query;
  std::map<std::string, std::map<std::string, pcp::Json>> result_dict;

  for (const auto& [user_id, device_ids] : query) {
    if (!is_mine(pcp::types::UserID::from_string(user_id))) {
      log->warningf("Request for keys for non-local user %s", user_id.c_str());
      pcp::logging::log_kv(pcp::Json{
          {"message",
           "Requested a local key for a user which was not local to the homeserver"},
          {"user_id", user_id},
      });
      pcp::logging::set_tag("error", true);
      throw pcp::api::SynapseError(400, "Not a user here");
    }

    if (!device_ids.has_value() || device_ids->empty()) {
      local_query.emplace_back(user_id, std::nullopt);
    } else {
      for (const auto& device_id : *device_ids) {
        local_query.emplace_back(user_id, device_id);
      }
    }

    // Каждый запрошенный пользователь обязан присутствовать в результирующем словаре.
    result_dict[user_id] = {};
  }

  auto results = store_->e2e_keys->get_e2e_device_keys_for_cs_api(
      local_query, include_displaynames);

  // Дополняем ключами от сервисов приложений при включённом MSC3984.
  if (query_appservices_for_keys_) {
    const pcp::Json appservice_results = query_appservices_for_keys(query);
    if (appservice_results.is_object()) {
      if (const auto dk_it = appservice_results.find("device_keys");
          dk_it != appservice_results.end() && dk_it->is_object()) {
        for (const auto& [user_id, devices] : dk_it->items()) {
          if (!devices.is_object()) {
            continue;
          }
          auto& user_devices = results[user_id];
          for (const auto& [device_id, device_info] : devices.items()) {
            user_devices[device_id] = device_info;
          }
        }
      }
    }
  }

  pcp::Json log_payload = pcp::Json::object();
  for (const auto& [user_id, device_keys] : results) {
    for (const auto& [device_id, device_info] : device_keys) {
      result_dict[user_id][device_id] = device_info;
      log_payload[user_id][device_id] = device_info;
    }
  }

  pcp::logging::log_kv(std::move(log_payload));
  return result_dict;
}

pcp::Json E2eKeysHandler::on_federation_query_client_keys(
    const pcp::Json& query_body) {
  DeviceKeysQueryMap device_keys_query;
  std::vector<std::string> queried_user_ids;

  if (query_body.is_object()) {
    if (const auto dk_it = query_body.find("device_keys");
        dk_it != query_body.end() && dk_it->is_object()) {
      for (const auto& [user_id, dev_val] : dk_it->items()) {
        if (!is_mine(pcp::types::UserID::from_string(user_id))) {
          throw pcp::api::SynapseError(
              400, "User is not hosted on this homeserver");
        }
        queried_user_ids.push_back(user_id);
        if (dev_val.is_array() && !dev_val.empty()) {
          std::vector<std::string> dev_ids;
          dev_ids.reserve(dev_val.size());
          for (const auto& d : dev_val) {
            if (d.is_string()) {
              dev_ids.push_back(d.get<std::string>());
            }
          }
          device_keys_query.emplace(user_id, std::move(dev_ids));
        } else {
          device_keys_query.emplace(user_id, std::nullopt);
        }
      }
    }
  }

  const auto res = query_local_devices(
      device_keys_query, allow_device_name_lookup_over_federation_);

  pcp::Json device_keys_json = pcp::Json::object();
  for (const auto& [user_id, dev_map] : res) {
    pcp::Json u_obj = pcp::Json::object();
    for (const auto& [dev_id, dev_info] : dev_map) {
      u_obj[dev_id] = dev_info;
    }
    device_keys_json[user_id] = std::move(u_obj);
  }

  // Добавляем кэшированные ключи кросс-подписи (from_user_id = nullopt для федерации).
  pcp::Json cross_signing_keys =
      get_cross_signing_keys_from_cache(queried_user_ids, std::nullopt);

  pcp::Json response = {
      {"device_keys", std::move(device_keys_json)},
  };
  if (cross_signing_keys.is_object()) {
    for (const auto& [k, v] : cross_signing_keys.items()) {
      response[k] = v;
    }
  }
  return response;
}

// ============================================================================
// E2eKeysHandler — получение (claim) одноразовых и fallback ключей
// ============================================================================

std::vector<pcp::Json> E2eKeysHandler::claim_local_one_time_keys(
    const std::vector<pcp::federation::OneTimeKeyClaimItem>& query,
    bool always_include_fallback_keys) {
  // Ограничиваем число запрашиваемых OTK за один раз значением 5 для защиты от злоупотреблений.
  std::vector<pcp::storage::main::OneTimeKeyClaimQuery> local_query;
  local_query.reserve(query.size());
  for (const auto& item : query) {
    local_query.push_back(pcp::storage::main::OneTimeKeyClaimQuery{
        .user_id = item.user_id,
        .device_id = item.device_id,
        .algorithm = item.algorithm,
        .count = std::min<std::int64_t>(item.count, 5),
    });
  }

  auto [otk_results, not_found] =
      store_->e2e_keys->claim_e2e_one_time_keys(local_query);

  // При включённом MSC3983 запрашиваем недостающие OTK у сервисов приложений.
  ClaimedOneTimeKeysMap appservice_results;
  if (query_appservices_for_otks_) {
    auto [as_claimed, remaining_not_found] =
        claim_appservices_one_time_keys(not_found);
    appservice_results = std::move(as_claimed);
    not_found = std::move(remaining_not_found);
  }

  // Вычисляем список (user_id, device_id, algorithm, mark_as_used) для запроса fallback-ключей.
  std::vector<pcp::storage::main::FallbackKeyClaimQuery> fallback_query;
  if (always_include_fallback_keys) {
    for (const auto& item : local_query) {
      const std::string alg_prefix = item.algorithm + ":";
      bool found_otk_in_as = false;
      bool found_fallback_in_as = false;

      if (const auto as_u = appservice_results.find(item.user_id);
          as_u != appservice_results.end()) {
        if (const auto as_d = as_u->second.find(item.device_id);
            as_d != as_u->second.end()) {
          for (const auto& [key_id, key_json] : as_d->second) {
            if (key_id.starts_with(alg_prefix)) {
              found_otk_in_as = true;
              if (key_json.is_object() && key_json.value("fallback", false)) {
                found_fallback_in_as = true;
                break;
              }
            }
          }
        }
      }

      if (!found_fallback_in_as) {
        // Помечаем fallback-ключ использованным только если не найден ни один OTK
        // (ни в БД, ни у сервисов приложений).
        bool found_otk_in_db = false;
        if (const auto db_u = otk_results.find(item.user_id);
            db_u != otk_results.end()) {
          if (const auto db_d = db_u->second.find(item.device_id);
              db_d != db_u->second.end()) {
            for (const auto& key_entry : db_d->second) {
              if (key_entry.first.starts_with(alg_prefix)) {
                found_otk_in_db = true;
                break;
              }
            }
          }
        }

        const bool mark_as_used = !found_otk_in_as && !found_otk_in_db;
        fallback_query.push_back(pcp::storage::main::FallbackKeyClaimQuery{
            .user_id = item.user_id,
            .device_id = item.device_id,
            .algorithm = item.algorithm,
            .mark_as_used = mark_as_used,
        });
      }
    }
  } else {
    fallback_query.reserve(not_found.size());
    for (const auto& item : not_found) {
      fallback_query.push_back(pcp::storage::main::FallbackKeyClaimQuery{
          .user_id = item.user_id,
          .device_id = item.device_id,
          .algorithm = item.algorithm,
          .mark_as_used = true,
      });
    }
  }

  const auto fallback_results =
      store_->e2e_keys->claim_e2e_fallback_keys(fallback_query);

  return {
      claimed_keys_map_to_json(otk_results),
      claimed_keys_map_to_json(appservice_results),
      claimed_keys_map_to_json(fallback_results),
  };
}

pcp::Json E2eKeysHandler::claim_one_time_keys(
    const OneTimeKeyClaimRequestMap& query,
    const pcp::types::UserID& user,
    std::optional<std::int64_t> timeout,
    bool always_include_fallback_keys) {
  auto span = pcp::logging::start_active_span("claim_one_time_keys");
  auto log = e2e_keys_logger();

  std::vector<pcp::federation::OneTimeKeyClaimItem> local_query;
  std::map<std::string, pcp::federation::ClientKeyClaimQuery> remote_queries;

  for (const auto& [user_id, one_time_keys] : query) {
    if (is_mine(pcp::types::UserID::from_string(user_id))) {
      for (const auto& [device_id, algorithms] : one_time_keys) {
        for (const auto& [algorithm, count] : algorithms) {
          local_query.push_back(pcp::federation::OneTimeKeyClaimItem{
              .user_id = user_id,
              .device_id = device_id,
              .algorithm = algorithm,
              .count = count,
          });
        }
      }
    } else {
      const std::string domain = pcp::types::get_domain_from_id(user_id);
      remote_queries[domain][user_id] = one_time_keys;
    }
  }

  pcp::Json local_tag = pcp::Json::array();
  for (const auto& item : local_query) {
    local_tag.push_back(pcp::Json::array(
        {item.user_id, item.device_id, item.algorithm, item.count}));
  }
  pcp::logging::set_tag("local_key_query", local_tag.dump());
  pcp::logging::set_tag("remote_key_query",
                        std::to_string(remote_queries.size()) +
                            " destinations");

  const auto local_results =
      claim_local_one_time_keys(local_query, always_include_fallback_keys);

  pcp::Json json_result = pcp::Json::object();
  for (const auto& result : local_results) {
    if (!result.is_object()) {
      continue;
    }
    for (const auto& [user_id, device_keys] : result.items()) {
      if (!device_keys.is_object()) {
        continue;
      }
      for (const auto& [device_id, keys] : device_keys.items()) {
        if (!keys.is_object()) {
          continue;
        }
        for (const auto& [key_id, key] : keys.items()) {
          json_result[user_id][device_id][key_id] = key;
        }
      }
    }
  }

  pcp::Json failures = pcp::Json::object();
  std::mutex result_mutex;

  if (!remote_queries.empty()) {
    std::vector<std::string> destinations;
    destinations.reserve(remote_queries.size());
    for (const auto& entry : remote_queries) {
      destinations.push_back(entry.first);
    }

    const std::size_t concurrency =
        std::min<std::size_t>(std::max<std::size_t>(1, destinations.size()), 64);

    pcp::util::concurrently_execute(
        [this, &user, &remote_queries, timeout, &json_result, &failures,
         &result_mutex](const std::string& destination) {
          auto child_span =
              pcp::logging::start_active_span("claim_client_keys");
          pcp::logging::set_tag("destination", destination);

          const auto& device_keys = remote_queries.at(destination);
          try {
            if (!federation_) {
              throw std::runtime_error("FederationClient is not configured");
            }
            const pcp::Json remote_result = federation_->claim_client_keys(
                user, destination, device_keys, timeout);

            if (!remote_result.is_object() ||
                !remote_result.contains("one_time_keys") ||
                !remote_result["one_time_keys"].is_object()) {
              throw std::runtime_error(
                  "Malformed claim_client_keys response: missing 'one_time_keys'");
            }

            std::lock_guard<std::mutex> lock(result_mutex);
            for (const auto& [user_id, keys] :
                 remote_result["one_time_keys"].items()) {
              if (device_keys.contains(user_id)) {
                json_result[user_id] = keys;
              }
            }
          } catch (const std::exception& e) {
            const pcp::Json failure = exception_to_failure(e);
            {
              std::lock_guard<std::mutex> lock(result_mutex);
              failures[destination] = failure;
            }
            pcp::logging::set_tag("error", true);
            pcp::logging::set_tag("reason", failure.dump());
          }
        },
        destinations, concurrency);
  }

  std::string claimed_summary;
  for (const auto& [user_id, user_keys] : json_result.items()) {
    if (!user_keys.is_object()) {
      continue;
    }
    for (const auto& [device_id, device_keys] : user_keys.items()) {
      if (!device_keys.is_object()) {
        continue;
      }
      for (const auto& key_entry : device_keys.items()) {
        if (!claimed_summary.empty()) {
          claimed_summary.push_back(',');
        }
        claimed_summary +=
            key_entry.key() + " for " + user_id + ":" + device_id;
      }
    }
  }
  log->infof("Claimed one-time-keys: %s", claimed_summary.c_str());

  pcp::Json response = {
      {"one_time_keys", std::move(json_result)},
      {"failures", std::move(failures)},
  };
  pcp::logging::log_kv(response);
  return response;
}

pcp::Json E2eKeysHandler::claim_one_time_keys(
    const pcp::Json& query,
    const pcp::types::UserID& user,
    std::optional<std::int64_t> timeout,
    bool always_include_fallback_keys) {
  if (!query.is_object()) {
    throw pcp::api::SynapseError(400, "'one_time_keys' must be a JSON object",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  OneTimeKeyClaimRequestMap parsed;
  for (const auto& [user_id, devices_json] : query.items()) {
    if (!devices_json.is_object()) {
      throw pcp::api::SynapseError(400, "Invalid one_time_keys format",
                                   pcp::api::Codes::INVALID_PARAM);
    }
    for (const auto& [device_id, alg_spec] : devices_json.items()) {
      if (alg_spec.is_string()) {
        // Формат Client-Server API v3: {user_id: {device_id: algorithm}}.
        parsed[user_id][device_id][alg_spec.get<std::string>()] = 1;
      } else if (alg_spec.is_object()) {
        // Расширенный формат с числом ключей: {user_id: {device_id: {algorithm: count}}}.
        for (const auto& [alg, count_val] : alg_spec.items()) {
          if (!count_val.is_number_integer()) {
            throw pcp::api::SynapseError(400, "Key count must be an integer",
                                         pcp::api::Codes::INVALID_PARAM);
          }
          parsed[user_id][device_id][alg] = count_val.get<std::int64_t>();
        }
      } else {
        throw pcp::api::SynapseError(400, "Invalid algorithm specification",
                                     pcp::api::Codes::INVALID_PARAM);
      }
    }
  }

  return claim_one_time_keys(parsed, user, timeout,
                             always_include_fallback_keys);
}

// ============================================================================
// E2eKeysHandler — загрузка ключей устройств, OTK и fallback ключей
// ============================================================================

pcp::Json E2eKeysHandler::upload_keys_for_user(const std::string& user_id,
                                               const std::string& device_id,
                                               const pcp::Json& keys) {
  auto span = pcp::logging::start_active_span("upload_keys_for_user");
  pcp::logging::set_tag("user_id", user_id);
  pcp::logging::set_tag("device_id", device_id);

  const std::int64_t time_now = clock_->time_msec();

  if (keys.is_object()) {
    if (const auto dk_it = keys.find("device_keys");
        dk_it != keys.end() && dk_it->is_object() && !dk_it->empty()) {
      pcp::logging::log_kv(pcp::Json{
          {"message", "Updating device_keys for user."},
          {"user_id", user_id},
          {"device_id", device_id},
      });
      upload_device_keys_for_user(user_id, device_id,
                                  pcp::Json{{"device_keys", *dk_it}});
    } else {
      pcp::logging::log_kv(pcp::Json{
          {"message", "Did not update device_keys"},
          {"reason", "not a dict"},
      });
    }

    if (const auto otk_it = keys.find("one_time_keys");
        otk_it != keys.end() && otk_it->is_object() && !otk_it->empty()) {
      pcp::logging::log_kv(pcp::Json{
          {"message", "Updating one_time_keys for device."},
          {"user_id", user_id},
          {"device_id", device_id},
      });
      _upload_one_time_keys_for_user(user_id, device_id, time_now, *otk_it);
    } else {
      pcp::logging::log_kv(pcp::Json{
          {"message", "Did not update one_time_keys"},
          {"reason", "no keys given"},
      });
    }

    if (const auto fb_it = keys.find("fallback_keys");
        fb_it != keys.end() && fb_it->is_object() && !fb_it->empty()) {
      pcp::logging::log_kv(pcp::Json{
          {"message", "Updating fallback_keys for device."},
          {"user_id", user_id},
          {"device_id", device_id},
      });
      store_->e2e_keys->set_e2e_fallback_keys(user_id, device_id, *fb_it);
    } else {
      pcp::logging::log_kv(pcp::Json{
          {"message", "Did not update fallback_keys"},
          {"reason", "no keys given"},
      });
    }
  }

  const auto counts =
      store_->e2e_keys->count_e2e_one_time_keys(user_id, device_id);
  pcp::Json counts_json = pcp::Json::object();
  for (const auto& [alg, cnt] : counts) {
    counts_json[alg] = cnt;
  }

  pcp::logging::set_tag("one_time_key_counts", counts_json.dump());
  return pcp::Json{{"one_time_key_counts", std::move(counts_json)}};
}

void E2eKeysHandler::upload_device_keys_for_user(const std::string& user_id,
                                                 const std::string& device_id,
                                                 const pcp::Json& keys) {
  auto span = pcp::logging::start_active_span("upload_device_keys_for_user");
  pcp::logging::set_tag("user_id", user_id);
  pcp::logging::set_tag("device_id", device_id);
  auto log = e2e_keys_logger();

  if (!keys.is_object() || !keys.contains("device_keys")) {
    throw pcp::api::SynapseError(400, "Missing 'device_keys'",
                                 pcp::api::Codes::MISSING_PARAM);
  }

  const std::int64_t time_now = clock_->time_msec();
  const pcp::Json& device_keys = keys.at("device_keys");

  log->infof("Updating device_keys for device '%s' for user %s at %lld",
             device_id.c_str(), user_id.c_str(),
             static_cast<long long>(time_now));
  pcp::logging::log_kv(pcp::Json{
      {"message", "Updating device_keys for user."},
      {"user_id", user_id},
      {"device_id", device_id},
  });

  const bool changed = store_->e2e_keys->set_e2e_device_keys(
      user_id, device_id, time_now, device_keys);
  if (changed && device_handler_) {
    // Отправляем уведомление device_list только при фактическом изменении ключей.
    device_handler_->notify_device_update(user_id, {device_id});
  }

  // Повторно гарантируем регистрацию устройства в БД на случай гонки с DELETE
  // либо использования устаревшего access_token без привязанного device_id.
  if (device_handler_) {
    (void)device_handler_->check_device_registered(user_id, device_id);
  }
}

void E2eKeysHandler::_upload_one_time_keys_for_user(
    const std::string& user_id,
    const std::string& device_id,
    std::int64_t time_now,
    const pcp::Json& one_time_keys) {
  auto log = e2e_keys_logger();

  if (!one_time_keys.is_object()) {
    throw pcp::api::SynapseError(400, "'one_time_keys' must be a JSON object",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  // Берём локальный Linearizer и распределённую блокировку ONE_TIME_KEY_UPLOAD,
  // чтобы защититься от дублирующих конкурентных запросов от одного клиента.
  const std::string lock_key = user_id + "_" + device_id;
  auto local_guard = one_time_key_upload_linearizer_.queue(lock_key);
  (void)local_guard;
  auto distributed_guard = acquire_one_time_key_upload_lock(lock_key);
  (void)distributed_guard;

  std::vector<std::string> key_names;
  key_names.reserve(one_time_keys.size());
  for (const auto& entry : one_time_keys.items()) {
    key_names.push_back(entry.key());
  }
  log->infof("Adding one_time_keys %s for device '%s' for user '%s' at %lld",
             pcp::util::shortstr(key_names).c_str(), device_id.c_str(),
             user_id.c_str(), static_cast<long long>(time_now));

  struct ParsedOtk {
    std::string algorithm;
    std::string key_id;
    pcp::Json key_obj;
  };
  std::vector<ParsedOtk> key_list;
  key_list.reserve(one_time_keys.size());
  std::vector<std::string> key_ids_only;
  key_ids_only.reserve(one_time_keys.size());

  for (const auto& [full_key_id, key_obj] : one_time_keys.items()) {
    const std::size_t colon = full_key_id.find(':');
    if (colon == std::string::npos ||
        full_key_id.find(':', colon + 1) != std::string::npos) {
      throw pcp::api::SynapseError(
          400, "Invalid one-time key ID: " + full_key_id,
          pcp::api::Codes::INVALID_PARAM);
    }
    std::string algorithm = full_key_id.substr(0, colon);
    std::string key_id = full_key_id.substr(colon + 1);
    key_ids_only.push_back(key_id);
    key_list.push_back(
        ParsedOtk{std::move(algorithm), std::move(key_id), key_obj});
  }

  // Проверяем, какие ключи уже были сохранены ранее.
  const auto existing_key_map =
      store_->e2e_keys->get_e2e_one_time_keys(user_id, device_id, key_ids_only);

  std::vector<pcp::storage::main::OneTimeKeyEntry> new_keys;
  new_keys.reserve(key_list.size());

  for (const auto& item : key_list) {
    const auto ex_it = existing_key_map.find({item.algorithm, item.key_id});
    if (ex_it != existing_key_map.end() && !ex_it->second.empty()) {
      if (!one_time_keys_match(ex_it->second, item.key_obj)) {
        throw pcp::api::SynapseError(
            400,
            "One time key " + item.algorithm + ":" + item.key_id +
                " already exists. Old key: " + ex_it->second +
                "; new key: " + item.key_obj.dump());
      }
    } else {
      new_keys.push_back(pcp::storage::main::OneTimeKeyEntry{
          .algorithm = item.algorithm,
          .key_id = item.key_id,
          .key_json = pcp::util::encode_canonical_json(item.key_obj),
      });
    }
  }

  // Отклоняем загрузку, если итоговое число ключей алгоритма превысит предел 500.
  const auto counts =
      store_->e2e_keys->count_e2e_one_time_keys(user_id, device_id);
  std::map<std::string, std::int64_t> new_counts;
  for (const auto& entry : new_keys) {
    ++new_counts[entry.algorithm];
  }

  for (const auto& [algorithm, new_count] : new_counts) {
    const std::int64_t existing_count =
        counts.contains(algorithm) ? counts.at(algorithm) : 0;
    const std::int64_t total = existing_count + new_count;
    if (total > MAX_ONE_TIME_KEYS_PER_ALGORITHM_PER_DEVICE) {
      throw pcp::api::SynapseError(
          400,
          "Uploading " + std::to_string(new_count) + " more " + algorithm +
              " one-time keys would leave the device holding " +
              std::to_string(total) + ", over the limit of " +
              std::to_string(MAX_ONE_TIME_KEYS_PER_ALGORITHM_PER_DEVICE),
          pcp::api::Codes::TOO_LARGE);
    }
  }

  pcp::Json keys_log = pcp::Json::array();
  for (const auto& entry : new_keys) {
    keys_log.push_back(
        pcp::Json::array({entry.algorithm, entry.key_id, entry.key_json}));
  }
  pcp::logging::log_kv(pcp::Json{
      {"message", "Inserting new one_time_keys."},
      {"keys", std::move(keys_log)},
  });

  store_->e2e_keys->add_e2e_one_time_keys(user_id, device_id, time_now,
                                          new_keys);
}

// ============================================================================
// E2eKeysHandler — ключи и подписи кросс-подписи (cross-signing)
// ============================================================================

pcp::Json E2eKeysHandler::upload_signing_keys_for_user(
    const std::string& user_id,
    const pcp::Json& keys) {
  auto log = e2e_keys_logger();

  if (!keys.is_object()) {
    throw pcp::api::SynapseError(400, "Invalid parameter",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  const bool master_key_in_request = keys.contains("master_key");
  std::optional<pcp::Json> master_key_opt;
  if (master_key_in_request) {
    master_key_opt = keys.at("master_key");
    check_cross_signing_key(*master_key_opt, user_id, "master");
  } else {
    master_key_opt = store_->e2e_keys->get_e2e_cross_signing_key(user_id, "master");
  }

  // Без master-ключа невозможно проверять подписи self_signing и user_signing ключей.
  if (!master_key_opt.has_value() || master_key_opt->is_null() ||
      (master_key_opt->is_object() && master_key_opt->empty())) {
    throw pcp::api::SynapseError(400, "No master key available",
                                 pcp::api::Codes::MISSING_PARAM);
  }
  const pcp::Json& master_key = *master_key_opt;

  pcp::crypto::VerifyKey master_verify_key;
  try {
    auto [master_key_id, verify_key] =
        extract_verify_key_from_cross_signing_key(master_key);
    (void)master_key_id;
    master_verify_key = std::move(verify_key);
  } catch (const std::invalid_argument&) {
    if (master_key_in_request) {
      throw pcp::api::SynapseError(400, "Invalid master key",
                                   pcp::api::Codes::INVALID_PARAM);
    }
    log->errorf("Invalid master key found for user %s", user_id.c_str());
    throw pcp::api::SynapseError(500, "Invalid master key");
  }

  // Проверяем подписи self_signing_key и user_signing_key от master-ключа.
  const bool self_signing_in_request = keys.contains("self_signing_key");
  if (self_signing_in_request) {
    check_cross_signing_key(keys.at("self_signing_key"), user_id,
                            "self_signing", master_verify_key);
  }

  const bool user_signing_in_request = keys.contains("user_signing_key");
  if (user_signing_in_request) {
    check_cross_signing_key(keys.at("user_signing_key"), user_id,
                            "user_signing", master_verify_key);
  }

  // Все проверки пройдены — сохраняем ключи и отправляем уведомления.
  std::vector<std::string> device_ids;
  if (master_key_in_request) {
    store_->e2e_keys->set_e2e_cross_signing_key(user_id, "master", master_key);
    device_ids.push_back(master_verify_key.version);
  }

  if (self_signing_in_request) {
    const pcp::Json& self_signing_key = keys.at("self_signing_key");
    store_->e2e_keys->set_e2e_cross_signing_key(user_id, "self_signing",
                                                self_signing_key);
    try {
      auto [ssk_id, ssk_verify] =
          extract_verify_key_from_cross_signing_key(self_signing_key);
      (void)ssk_id;
      device_ids.push_back(std::move(ssk_verify.version));
    } catch (const std::invalid_argument&) {
      throw pcp::api::SynapseError(400, "Invalid self-signing key",
                                   pcp::api::Codes::INVALID_PARAM);
    }
  }

  if (user_signing_in_request) {
    store_->e2e_keys->set_e2e_cross_signing_key(user_id, "user_signing",
                                                keys.at("user_signing_key"));
    // Обновления user_signing видны только самому пользователю (поток user_signature).
    if (device_handler_) {
      device_handler_->notify_user_signature_update(user_id, {user_id});
    }
  }

  // Обновления master и self_signing рассылаются всем пользователям в общих E2EE-комнатах.
  if (!device_ids.empty() && device_handler_) {
    device_handler_->notify_device_update(user_id, device_ids);
  }

  return pcp::Json::object();
}

pcp::Json E2eKeysHandler::upload_signatures_for_device_keys(
    const std::string& user_id,
    const pcp::Json& signatures) {
  auto log = e2e_keys_logger();

  if (!signatures.is_object()) {
    throw pcp::api::SynapseError(400, "Invalid parameter",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  pcp::Json failures = pcp::Json::object();
  std::vector<SignatureListItem> signature_list;

  // Разделяем подписи собственных ключей и ключей других пользователей.
  pcp::Json self_signatures = pcp::Json::object();
  pcp::Json other_signatures = pcp::Json::object();
  for (const auto& [k, v] : signatures.items()) {
    if (k == user_id) {
      self_signatures = v;
    } else {
      other_signatures[k] = v;
    }
  }

  auto [self_signature_list, self_failures] =
      _process_self_signatures(user_id, self_signatures);
  signature_list.insert(signature_list.end(), self_signature_list.begin(),
                        self_signature_list.end());
  if (self_failures.is_object()) {
    for (const auto& [k, v] : self_failures.items()) {
      failures[k] = v;
    }
  }

  auto [other_signature_list, other_failures] =
      _process_other_signatures(user_id, other_signatures);
  signature_list.insert(signature_list.end(), other_signature_list.begin(),
                        other_signature_list.end());
  if (other_failures.is_object()) {
    for (const auto& [k, v] : other_failures.items()) {
      failures[k] = v;
    }
  }

  log->debugf("upload signature failures: %s", failures.dump().c_str());
  store_->e2e_keys->store_e2e_cross_signing_signatures(user_id, signature_list);

  if (device_handler_) {
    std::vector<std::string> self_device_ids;
    self_device_ids.reserve(self_signature_list.size());
    for (const auto& item : self_signature_list) {
      self_device_ids.push_back(item.target_device_id);
    }
    if (!self_device_ids.empty()) {
      device_handler_->notify_device_update(user_id, self_device_ids);
    }

    std::vector<std::string> signed_users;
    signed_users.reserve(other_signature_list.size());
    for (const auto& item : other_signature_list) {
      signed_users.push_back(item.target_user_id);
    }
    if (!signed_users.empty()) {
      device_handler_->notify_user_signature_update(user_id, signed_users);
    }
  }

  return pcp::Json{{"failures", std::move(failures)}};
}

std::pair<std::vector<SignatureListItem>, pcp::Json>
E2eKeysHandler::_process_self_signatures(const std::string& user_id,
                                         const pcp::Json& signatures) {
  std::vector<SignatureListItem> signature_list;
  pcp::Json failures = pcp::Json::object();

  if (signatures.is_null() || (signatures.is_object() && signatures.empty()) ||
      (signatures.is_array() && signatures.empty())) {
    return {std::move(signature_list), std::move(failures)};
  }

  if (!signatures.is_object()) {
    throw pcp::api::SynapseError(400, "Invalid parameter",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  std::string self_signing_key_id;
  pcp::crypto::VerifyKey self_signing_verify_key;
  pcp::Json master_key;
  pcp::crypto::VerifyKey master_verify_key;
  std::map<std::string, pcp::Json> devices;

  try {
    // Загружаем self_signing ключ пользователя для проверки подписей устройств.
    auto [ssk_raw, ssk_id, ssk_vk] =
        _get_e2e_cross_signing_verify_key(user_id, "self_signing");
    (void)ssk_raw;
    self_signing_key_id = std::move(ssk_id);
    self_signing_verify_key = std::move(ssk_vk);

    // Загружаем master ключ пользователя, чтобы отличить его подпись от подписей устройств.
    auto [mk_raw, mk_id, mk_vk] =
        _get_e2e_cross_signing_verify_key(user_id, "master");
    (void)mk_id;
    master_key = std::move(mk_raw);
    master_verify_key = std::move(mk_vk);

    // Загружаем сохранённые устройства пользователя для сверки и проверки подписей master-ключа.
    const auto all_devices =
        store_->e2e_keys->get_e2e_device_keys_for_cs_api({{user_id, std::nullopt}});
    const auto user_dev_it = all_devices.find(user_id);
    if (user_dev_it == all_devices.end()) {
      throw pcp::api::NotFoundError("No device keys found");
    }
    devices = user_dev_it->second;
  } catch (const pcp::api::SynapseError& e) {
    const pcp::Json failure = exception_to_failure(e);
    pcp::Json user_failures = pcp::Json::object();
    for (const auto& entry : signatures.items()) {
      user_failures[entry.key()] = failure;
    }
    failures[user_id] = std::move(user_failures);
    return {std::move(signature_list), std::move(failures)};
  }

  for (const auto& [device_id, device] : signatures.items()) {
    if (!device.is_object()) {
      throw pcp::api::SynapseError(400, "Invalid parameter",
                                   pcp::api::Codes::INVALID_PARAM);
    }

    try {
      const auto sigs_it = device.find("signatures");
      if (sigs_it == device.end() || !sigs_it->is_object() ||
          !sigs_it->contains(user_id) || !(*sigs_it)[user_id].is_object()) {
        throw pcp::api::SynapseError(400, "Invalid signature",
                                     pcp::api::Codes::INVALID_SIGNATURE);
      }

      if (device_id == master_verify_key.version) {
        // Подпись master-ключа устройствами пользователя.
        auto master_key_sigs = _check_master_key_signature(
            user_id, device_id, device, master_key, devices);
        signature_list.insert(signature_list.end(),
                              std::make_move_iterator(master_key_sigs.begin()),
                              std::make_move_iterator(master_key_sigs.end()));
        continue;
      }

      // Обычное устройство, подписанное ключом self_signing.
      const pcp::Json& user_sigs = (*sigs_it)[user_id];
      const auto sig_val_it = user_sigs.find(self_signing_key_id);
      if (sig_val_it == user_sigs.end() || !sig_val_it->is_string()) {
        throw pcp::api::SynapseError(400, "Invalid signature",
                                     pcp::api::Codes::INVALID_SIGNATURE);
      }

      const auto stored_it = devices.find(device_id);
      if (stored_it == devices.end()) {
        throw pcp::api::NotFoundError("Unknown device");
      }
      const pcp::Json& stored_device = stored_it->second;

      // Если такая подпись уже сохранена для этого устройства, пропускаем повторную проверку.
      if (stored_device.is_object()) {
        if (const auto st_sigs = stored_device.find("signatures");
            st_sigs != stored_device.end() && st_sigs->is_object()) {
          if (const auto st_user_sigs = st_sigs->find(user_id);
              st_user_sigs != st_sigs->end() && st_user_sigs->is_object() &&
              st_user_sigs->contains(self_signing_key_id)) {
            continue;
          }
        }
      }

      check_device_signature(user_id, self_signing_verify_key, device,
                             stored_device);

      signature_list.push_back(SignatureListItem{
          .signing_key_id = self_signing_key_id,
          .target_user_id = user_id,
          .target_device_id = device_id,
          .signature = sig_val_it->get<std::string>(),
      });
    } catch (const pcp::api::SynapseError& e) {
      failures[user_id][device_id] = exception_to_failure(e);
    }
  }

  return {std::move(signature_list), std::move(failures)};
}

std::vector<SignatureListItem> E2eKeysHandler::_check_master_key_signature(
    const std::string& user_id,
    const std::string& master_key_id,
    const pcp::Json& signed_master_key,
    const pcp::Json& stored_master_key,
    const std::map<std::string, pcp::Json>& devices) {
  std::vector<SignatureListItem> master_key_signature_list;

  const auto sigs_it = signed_master_key.find("signatures");
  if (sigs_it == signed_master_key.end() || !sigs_it->is_object() ||
      !sigs_it->contains(user_id) || !(*sigs_it)[user_id].is_object()) {
    throw pcp::api::SynapseError(400, "Invalid signature",
                                 pcp::api::Codes::INVALID_SIGNATURE);
  }

  for (const auto& [signing_key_id, signature_val] :
       (*sigs_it)[user_id].items()) {
    if (!signature_val.is_string()) {
      throw pcp::api::SynapseError(400, "Invalid signature",
                                   pcp::api::Codes::INVALID_SIGNATURE);
    }

    const std::size_t colon = signing_key_id.find(':');
    if (colon == std::string::npos) {
      throw pcp::api::SynapseError(400, "Invalid signature",
                                   pcp::api::Codes::INVALID_SIGNATURE);
    }
    const std::string algorithm = signing_key_id.substr(0, colon);
    const std::string signing_device_id = signing_key_id.substr(colon + 1);

    // Криптографически проверяем подпись для известных алгоритмов (ed25519).
    if (algorithm == "ed25519") {
      const auto dev_it = devices.find(signing_device_id);
      if (dev_it == devices.end() || !dev_it->second.is_object()) {
        throw pcp::api::SynapseError(400, "Invalid signature",
                                     pcp::api::Codes::INVALID_SIGNATURE);
      }

      const auto keys_it = dev_it->second.find("keys");
      if (keys_it == dev_it->second.end() || !keys_it->is_object() ||
          !keys_it->contains(signing_key_id) ||
          !(*keys_it)[signing_key_id].is_string()) {
        throw pcp::api::SynapseError(400, "Invalid signature",
                                     pcp::api::Codes::INVALID_SIGNATURE);
      }

      const std::string pubkey =
          (*keys_it)[signing_key_id].get<std::string>();
      pcp::crypto::VerifyKey verify_key;
      try {
        const auto pubkey_bytes = pcp::util::b64decode_unpadded(pubkey);
        verify_key =
            pcp::crypto::decode_verify_key_bytes(signing_key_id, pubkey_bytes);
      } catch (const std::exception&) {
        throw pcp::api::SynapseError(400, "Invalid signature",
                                     pcp::api::Codes::INVALID_SIGNATURE);
      }

      check_device_signature(user_id, verify_key, signed_master_key,
                             stored_master_key);
    }

    master_key_signature_list.push_back(SignatureListItem{
        .signing_key_id = signing_key_id,
        .target_user_id = user_id,
        .target_device_id = master_key_id,
        .signature = signature_val.get<std::string>(),
    });
  }

  return master_key_signature_list;
}

std::pair<std::vector<SignatureListItem>, pcp::Json>
E2eKeysHandler::_process_other_signatures(const std::string& user_id,
                                          const pcp::Json& signatures) {
  auto log = e2e_keys_logger();
  std::vector<SignatureListItem> signature_list;
  pcp::Json failures = pcp::Json::object();

  if (signatures.is_null() || (signatures.is_object() && signatures.empty())) {
    return {std::move(signature_list), std::move(failures)};
  }

  if (!signatures.is_object()) {
    throw pcp::api::SynapseError(400, "Invalid parameter",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  std::string user_signing_key_id;
  pcp::crypto::VerifyKey user_signing_verify_key;

  try {
    auto [usk_raw, usk_id, usk_vk] =
        _get_e2e_cross_signing_verify_key(user_id, "user_signing");
    (void)usk_raw;
    user_signing_key_id = std::move(usk_id);
    user_signing_verify_key = std::move(usk_vk);
  } catch (const pcp::api::SynapseError& e) {
    const pcp::Json failure = exception_to_failure(e);
    for (const auto& [target_user, devicemap] : signatures.items()) {
      pcp::Json user_failures = pcp::Json::object();
      if (devicemap.is_object()) {
        for (const auto& entry : devicemap.items()) {
          user_failures[entry.key()] = failure;
        }
      }
      failures[target_user] = std::move(user_failures);
    }
    return {std::move(signature_list), std::move(failures)};
  }

  for (const auto& [target_user, devicemap] : signatures.items()) {
    if (!devicemap.is_object()) {
      throw pcp::api::SynapseError(400, "Invalid parameter",
                                   pcp::api::Codes::INVALID_PARAM);
    }
    for (const auto& entry : devicemap.items()) {
      const pcp::Json& device = entry.value();
      if (!device.is_object()) {
        throw pcp::api::SynapseError(400, "Invalid parameter",
                                     pcp::api::Codes::INVALID_PARAM);
      }
    }

    std::optional<std::string> device_id;
    try {
      auto [master_key, master_key_id, master_vk] =
          _get_e2e_cross_signing_verify_key(target_user, "master", user_id);
      (void)master_vk;

      // Проверяем, что подписан именно master-ключ целевого пользователя.
      const std::size_t colon = master_key_id.find(':');
      if (colon == std::string::npos) {
        throw pcp::api::NotFoundError("Unknown device");
      }
      device_id = master_key_id.substr(colon + 1);

      if (!devicemap.contains(*device_id)) {
        log->debugf(
            "upload signature: could not find signature for device %s",
            device_id->c_str());
        // Сбрасываем device_id, чтобы ошибка была отмечена для всех переданных устройств.
        device_id.reset();
        throw pcp::api::NotFoundError("Unknown device");
      }

      const pcp::Json& key = devicemap.at(*device_id);
      std::vector<std::string> other_devices;
      for (const auto& entry : devicemap.items()) {
        if (entry.key() != *device_id) {
          other_devices.push_back(entry.key());
        }
      }
      if (!other_devices.empty()) {
        log->debug("upload signature: too many devices specified");
        const pcp::Json other_failure =
            exception_to_failure(pcp::api::NotFoundError("Unknown device"));
        pcp::Json other_map = pcp::Json::object();
        for (const auto& od : other_devices) {
          other_map[od] = other_failure;
        }
        failures[target_user] = std::move(other_map);
      }

      // Пропускаем, если подпись этим user_signing ключом уже существует.
      if (master_key.is_object()) {
        if (const auto mk_sigs = master_key.find("signatures");
            mk_sigs != master_key.end() && mk_sigs->is_object()) {
          if (const auto mk_user_sigs = mk_sigs->find(user_id);
              mk_user_sigs != mk_sigs->end() && mk_user_sigs->is_object() &&
              mk_user_sigs->contains(user_signing_key_id)) {
            continue;
          }
        }
      }

      check_device_signature(user_id, user_signing_verify_key, key, master_key);

      const auto sigs_it = key.find("signatures");
      if (sigs_it == key.end() || !sigs_it->is_object() ||
          !sigs_it->contains(user_id) || !(*sigs_it)[user_id].is_object() ||
          !(*sigs_it)[user_id].contains(user_signing_key_id) ||
          !(*sigs_it)[user_id][user_signing_key_id].is_string()) {
        throw pcp::api::SynapseError(400, "Invalid signature",
                                     pcp::api::Codes::INVALID_SIGNATURE);
      }

      signature_list.push_back(SignatureListItem{
          .signing_key_id = user_signing_key_id,
          .target_user_id = target_user,
          .target_device_id = *device_id,
          .signature =
              (*sigs_it)[user_id][user_signing_key_id].get<std::string>(),
      });
    } catch (const pcp::api::SynapseError& e) {
      const pcp::Json failure = exception_to_failure(e);
      if (!device_id.has_value()) {
        pcp::Json all_fail = pcp::Json::object();
        for (const auto& entry : devicemap.items()) {
          all_fail[entry.key()] = failure;
        }
        failures[target_user] = std::move(all_fail);
      } else {
        failures[target_user][*device_id] = failure;
      }
    }
  }

  return {std::move(signature_list), std::move(failures)};
}

std::tuple<pcp::Json, std::string, pcp::crypto::VerifyKey>
E2eKeysHandler::_get_e2e_cross_signing_verify_key(
    const std::string& user_id,
    const std::string& key_type,
    const std::optional<std::string>& from_user_id) {
  const pcp::types::UserID user = pcp::types::UserID::from_string(user_id);
  const auto key_opt = store_->e2e_keys->get_e2e_cross_signing_key(
      user_id, key_type, from_user_id);

  if (key_opt.has_value() && key_opt->is_object() && !key_opt->empty()) {
    auto [key_id, verify_key] =
        extract_verify_key_from_cross_signing_key(*key_opt);
    return {*key_opt, std::move(key_id), std::move(verify_key)};
  }

  // По федерации можно запросить только master и self_signing ключи удалённого пользователя.
  if (is_mine(user) || (key_type != "master" && key_type != "self_signing")) {
    throw pcp::api::NotFoundError("No " + key_type + " key found for " +
                                  user_id);
  }

  auto remote_key_opt =
      _retrieve_cross_signing_keys_for_remote_user(user, key_type);
  if (!remote_key_opt.has_value()) {
    throw pcp::api::NotFoundError("No " + key_type + " key found for " +
                                  user_id);
  }

  return std::move(*remote_key_opt);
}

std::optional<std::tuple<pcp::Json, std::string, pcp::crypto::VerifyKey>>
E2eKeysHandler::_retrieve_cross_signing_keys_for_remote_user(
    const pcp::types::UserID& user,
    const std::string& desired_key_type) {
  auto log = e2e_keys_logger();
  const std::string user_str = user.to_string();

  if (!federation_) {
    return std::nullopt;
  }

  pcp::Json remote_result;
  try {
    remote_result = federation_->query_user_devices(user.domain, user_str);
  } catch (const std::exception& e) {
    log->warningf("Unable to query %s for cross-signing keys of user %s: %s %s",
                  user.domain.c_str(), user_str.c_str(), typeid(e).name(),
                  e.what());
    return std::nullopt;
  }

  if (!remote_result.is_object()) {
    return std::nullopt;
  }

  std::optional<std::tuple<pcp::Json, std::string, pcp::crypto::VerifyKey>>
      desired_key_data;
  std::vector<std::string> retrieved_device_ids;

  for (const std::string& key_type :
       {std::string("master"), std::string("self_signing")}) {
    const auto k_it = remote_result.find(key_type + "_key");
    if (k_it == remote_result.end() || !k_it->is_object() || k_it->empty()) {
      continue;
    }
    const pcp::Json& key_content = *k_it;

    const auto uid_it = key_content.find("user_id");
    if (uid_it == key_content.end() || !uid_it->is_string()) {
      log->warningf("Invalid %s key retrieved, missing user_id field: %s",
                    key_type.c_str(), key_content.dump().c_str());
      continue;
    }
    if (uid_it->get<std::string>() != user_str) {
      log->warningf(
          "Found %s key of user %s when querying for keys of user %s",
          key_type.c_str(), uid_it->get<std::string>().c_str(),
          user_str.c_str());
      continue;
    }

    std::string key_id;
    pcp::crypto::VerifyKey verify_key;
    try {
      auto parsed = extract_verify_key_from_cross_signing_key(key_content);
      key_id = std::move(parsed.first);
      verify_key = std::move(parsed.second);
    } catch (const std::invalid_argument& e) {
      log->warningf("Invalid %s key retrieved: %s - %s %s", key_type.c_str(),
                    key_content.dump().c_str(), typeid(e).name(), e.what());
      continue;
    }

    retrieved_device_ids.push_back(verify_key.version);

    if (key_type == desired_key_type) {
      desired_key_data.emplace(key_content, std::move(key_id),
                               std::move(verify_key));
    }

    // Сохраняем ключ в локальную БД для последующих запросов.
    store_->e2e_keys->set_e2e_cross_signing_key(user_str, key_type,
                                                key_content);
  }

  if (!retrieved_device_ids.empty() && device_handler_) {
    device_handler_->notify_device_update(user_str, retrieved_device_ids);
  }

  return desired_key_data;
}

std::pair<bool, bool> E2eKeysHandler::check_cross_signing_setup(
    const std::string& user_id) {
  const auto [exists, ts_replaceable_without_uia_before] =
      store_->e2e_keys->get_master_cross_signing_key_updatable_before(user_id);

  if (!ts_replaceable_without_uia_before.has_value()) {
    return {exists, false};
  }
  return {exists, clock_->time_msec() < *ts_replaceable_without_uia_before};
}

bool E2eKeysHandler::has_different_keys(const std::string& user_id,
                                        const pcp::Json& body) {
  if (!body.is_object()) {
    return false;
  }

  static constexpr std::array<std::pair<std::string_view, std::string_view>, 3>
      kKeyMapping = {{
          {"master_key", "master"},
          {"self_signing_key", "self_signing"},
          {"user_signing_key", "user_signing"},
      }};

  for (const auto& [req_body_key, db_key] : kKeyMapping) {
    const auto it = body.find(std::string(req_body_key));
    if (it != body.end()) {
      const auto existing_key = store_->e2e_keys->get_e2e_cross_signing_key(
          user_id, std::string(db_key));
      const pcp::Json existing_val = existing_key.value_or(pcp::Json(nullptr));
      if (existing_val != *it) {
        return true;
      }
    }
  }
  return false;
}

pcp::util::TaskResult E2eKeysHandler::_delete_old_one_time_keys_task(
    const pcp::util::ScheduledTask& task) {
  auto log = e2e_keys_logger();

  std::string last_user;
  if (task.result.has_value() && task.result->is_object()) {
    if (const auto it = task.result->find("from_user");
        it != task.result->end() && it->is_string()) {
      last_user = it->get<std::string>();
    }
  }

  while (alive_flag_->load(std::memory_order_acquire)) {
    // Обрабатываем пользователей пакетами по 100 записей.
    const auto [users, rowcount] =
        store_->e2e_keys->delete_old_otks_for_next_user_batch(last_user, 100);
    if (users.empty()) {
      return pcp::util::TaskResult{
          .status = pcp::util::TaskStatus::COMPLETE,
          .result = std::nullopt,
          .error = std::nullopt,
      };
    }

    log->debugf("Deleted %lld old one-time-keys for users '%s'..'%s'",
                static_cast<long long>(rowcount), users.front().c_str(),
                users.back().c_str());
    last_user = users.back();

    // Сохраняем прогресс, чтобы при перезапуске продолжить с достигнутого пользователя.
    if (task_scheduler_) {
      (void)task_scheduler_->update_task(
          task.id, std::nullopt, std::nullopt,
          pcp::Json{{"from_user", last_user}}, std::nullopt);
    }

    // Пауза 4 секунды между пакетами для снижения нагрузки на БД.
    if (clock_) {
      clock_->sleep(pcp::util::Duration::from_seconds(4).as_secs());
    }
  }

  return pcp::util::TaskResult{
      .status = pcp::util::TaskStatus::ACTIVE,
      .result = pcp::Json{{"from_user", last_user}},
      .error = std::nullopt,
  };
}

// ============================================================================
// E2eRoomKeysHandler (перевод synapse/handlers/e2e_room_keys.py)
// ============================================================================

E2eRoomKeysHandler::E2eRoomKeysHandler(E2eRoomKeysHandlerDependencies deps)
    : store_(std::move(deps.store)) {}

E2eRoomKeysHandler::E2eRoomKeysHandler(
    std::shared_ptr<pcp::storage::main::DataStore> store)
    : store_(std::move(store)) {}

pcp::Json E2eRoomKeysHandler::get_room_keys(
    const std::string& user_id,
    const std::string& version,
    const std::optional<std::string>& room_id,
    const std::optional<std::string>& session_id) {
  auto span = pcp::logging::start_active_span("get_room_keys");

  // Берём блокировку чтения, чтобы смена версии резервной копии оставалась атомарной.
  auto read_guard = upload_lock_.read(user_id);
  (void)read_guard;

  try {
    (void)store_->e2e_room_keys->get_e2e_room_keys_version_info(user_id,
                                                                version);
  } catch (const pcp::api::StoreError& e) {
    if (e.code == 404) {
      throw pcp::api::NotFoundError("Unknown backup version");
    }
    throw;
  }

  pcp::Json results = store_->e2e_room_keys->get_e2e_room_keys(
      user_id, version, room_id, session_id);
  pcp::logging::log_kv(results);
  return results;
}

pcp::Json E2eRoomKeysHandler::delete_room_keys(
    const std::string& user_id,
    const std::string& version,
    const std::optional<std::string>& room_id,
    const std::optional<std::string>& session_id) {
  auto span = pcp::logging::start_active_span("delete_room_keys");

  // Берём блокировку записи для согласованности с загрузкой ключей.
  auto write_guard = upload_lock_.write(user_id);
  (void)write_guard;

  pcp::storage::main::RoomKeyVersionInfo version_info;
  try {
    version_info = store_->e2e_room_keys->get_e2e_room_keys_version_info(
        user_id, version);
  } catch (const pcp::api::StoreError& e) {
    if (e.code == 404) {
      throw pcp::api::NotFoundError("Unknown backup version");
    }
    throw;
  }

  store_->e2e_room_keys->delete_e2e_room_keys(user_id, version, room_id,
                                              session_id);

  const std::int64_t version_etag = version_info.etag + 1;
  store_->e2e_room_keys->update_e2e_room_keys_version(
      user_id, version, std::nullopt, version_etag);

  const std::int64_t count =
      store_->e2e_room_keys->count_e2e_room_keys(user_id, version);

  return pcp::Json{
      {"etag", std::to_string(version_etag)},
      {"count", count},
  };
}

pcp::Json E2eRoomKeysHandler::upload_room_keys(const std::string& user_id,
                                               const std::string& version,
                                               const pcp::Json& room_keys) {
  auto span = pcp::logging::start_active_span("upload_room_keys");
  auto log = e2e_room_keys_logger();

  if (!room_keys.is_object() || !room_keys.contains("rooms") ||
      !room_keys["rooms"].is_object()) {
    throw pcp::api::SynapseError(400, "Missing or invalid 'rooms' object",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  auto write_guard = upload_lock_.write(user_id);
  (void)write_guard;

  // Проверяем, что загрузка идёт именно в текущую версию резервной копии.
  pcp::storage::main::RoomKeyVersionInfo version_info;
  try {
    version_info =
        store_->e2e_room_keys->get_e2e_room_keys_version_info(user_id);
  } catch (const pcp::api::StoreError& e) {
    if (e.code == 404) {
      throw pcp::api::NotFoundError("Version '" + version + "' not found");
    }
    throw;
  }

  if (version_info.version != version) {
    // Сохраняем актуальный номер текущей версии до проверки существования запрошенной версии.
    const std::string current_version = version_info.version;
    try {
      (void)store_->e2e_room_keys->get_e2e_room_keys_version_info(user_id,
                                                                  version);
    } catch (const pcp::api::StoreError& e) {
      if (e.code == 404) {
        throw pcp::api::NotFoundError("Version '" + version + "' not found");
      }
      throw;
    }
    throw pcp::api::RoomKeysVersionError(current_version);
  }

  // Загружаем уже существующие ключи запрошенных сессий и применяем правила слияния.
  const pcp::Json& rooms_json = room_keys.at("rooms");
  const auto existing_keys = store_->e2e_room_keys->get_e2e_room_keys_multi(
      user_id, version, rooms_json);

  std::vector<pcp::storage::main::RoomKeyEntry> to_insert;
  bool changed = false;

  for (const auto& [room_id, room] : rooms_json.items()) {
    if (!room.is_object() || !room.contains("sessions") ||
        !room["sessions"].is_object()) {
      throw pcp::api::SynapseError(
          400, "Missing or invalid 'sessions' object for room " + room_id,
          pcp::api::Codes::INVALID_PARAM);
    }

    const auto existing_room_it = existing_keys.find(room_id);
    for (const auto& [session_id, room_key_json] : room["sessions"].items()) {
      if (!room_key_json.is_object() ||
          !room_key_json.contains("is_verified") ||
          !room_key_json["is_verified"].is_boolean()) {
        throw pcp::api::SynapseError(
            400,
            "is_verified must be a boolean in keys for session " + session_id +
                " in room " + room_id,
            pcp::api::Codes::INVALID_PARAM);
      }

      const pcp::storage::main::RoomKey new_room_key =
          pcp::storage::main::RoomKey::from_json(room_key_json, room_id,
                                                 session_id);

      pcp::logging::log_kv(pcp::Json{
          {"message", "Trying to upload room key"},
          {"room_id", room_id},
          {"session_id", session_id},
          {"user_id", user_id},
      });

      std::optional<pcp::storage::main::RoomKey> current_room_key;
      if (existing_room_it != existing_keys.end()) {
        if (const auto existing_sess_it = existing_room_it->second.find(session_id);
            existing_sess_it != existing_room_it->second.end()) {
          current_room_key = existing_sess_it->second;
        }
      }

      if (current_room_key.has_value()) {
        if (should_replace_room_key(current_room_key, new_room_key)) {
          pcp::logging::log_kv(pcp::Json{{"message", "Replacing room key."}});
          log->debugf("Replacing room key. room=%s session=%s user=%s",
                      room_id.c_str(), session_id.c_str(), user_id.c_str());
          // Обновления выполняются в БД по одному сразу, в отличие от пакетных вставок.
          store_->e2e_room_keys->update_e2e_room_key(
              user_id, version, room_id, session_id, new_room_key);
          changed = true;
        } else {
          pcp::logging::log_kv(
              pcp::Json{{"message", "Not replacing room_key."}});
          log->debugf("Not replacing room key. room=%s session=%s user=%s",
                      room_id.c_str(), session_id.c_str(), user_id.c_str());
        }
      } else {
        pcp::logging::log_kv(pcp::Json{
            {"message", "Room key not found."},
            {"room_id", room_id},
            {"user_id", user_id},
        });
        pcp::logging::log_kv(pcp::Json{{"message", "Replacing room key."}});
        log->debugf("Inserting new room key. room=%s session=%s user=%s",
                    room_id.c_str(), session_id.c_str(), user_id.c_str());
        to_insert.push_back(pcp::storage::main::RoomKeyEntry{
            .room_id = room_id,
            .session_id = session_id,
            .room_key = new_room_key,
        });
        changed = true;
      }
    }
  }

  if (!to_insert.empty()) {
    store_->e2e_room_keys->add_e2e_room_keys(user_id, version, to_insert);
  }

  std::int64_t version_etag = version_info.etag;
  if (changed) {
    version_etag += 1;
    store_->e2e_room_keys->update_e2e_room_keys_version(
        user_id, version, std::nullopt, version_etag);
  }

  const std::int64_t count =
      store_->e2e_room_keys->count_e2e_room_keys(user_id, version);

  return pcp::Json{
      {"etag", std::to_string(version_etag)},
      {"count", count},
  };
}

bool E2eRoomKeysHandler::should_replace_room_key(
    const std::optional<pcp::storage::main::RoomKey>& current_room_key,
    const pcp::storage::main::RoomKey& room_key) noexcept {
  if (current_room_key.has_value()) {
    if (room_key.is_verified && !current_room_key->is_verified) {
      return true;
    }
    if (room_key.first_message_index < current_room_key->first_message_index) {
      return true;
    }
    if (room_key.forwarded_count < current_room_key->forwarded_count) {
      return true;
    }
    return false;
  }
  return true;
}

bool E2eRoomKeysHandler::should_replace_room_key(
    const std::optional<pcp::Json>& current_room_key,
    const pcp::Json& room_key) {
  const pcp::storage::main::RoomKey parsed_new =
      pcp::storage::main::RoomKey::from_json(room_key);
  std::optional<pcp::storage::main::RoomKey> parsed_current;
  if (current_room_key.has_value() && !current_room_key->is_null()) {
    parsed_current = pcp::storage::main::RoomKey::from_json(*current_room_key);
  }
  return should_replace_room_key(parsed_current, parsed_new);
}

std::string E2eRoomKeysHandler::create_version(const std::string& user_id,
                                               const pcp::Json& version_info) {
  auto span = pcp::logging::start_active_span("create_version");

  // Блокируем все операции пользователя на время переключения текущей версии.
  auto write_guard = upload_lock_.write(user_id);
  (void)write_guard;

  return store_->e2e_room_keys->create_e2e_room_keys_version(user_id,
                                                             version_info);
}

pcp::Json E2eRoomKeysHandler::get_version_info(
    const std::string& user_id,
    const std::optional<std::string>& version) {
  auto read_guard = upload_lock_.read(user_id);
  (void)read_guard;

  pcp::storage::main::RoomKeyVersionInfo res;
  try {
    res = store_->e2e_room_keys->get_e2e_room_keys_version_info(user_id,
                                                                version);
  } catch (const pcp::api::StoreError& e) {
    if (e.code == 404) {
      throw pcp::api::NotFoundError("Unknown backup version");
    }
    throw;
  }

  const std::int64_t count =
      store_->e2e_room_keys->count_e2e_room_keys(user_id, res.version);
  return res.to_cs_api_json(count);
}

void E2eRoomKeysHandler::delete_version(
    const std::string& user_id,
    const std::optional<std::string>& version) {
  auto span = pcp::logging::start_active_span("delete_version");

  auto write_guard = upload_lock_.write(user_id);
  (void)write_guard;

  try {
    store_->e2e_room_keys->delete_e2e_room_keys_version(user_id, version);
  } catch (const pcp::api::StoreError& e) {
    if (e.code == 404) {
      throw pcp::api::NotFoundError("Unknown backup version");
    }
    throw;
  }
}

pcp::Json E2eRoomKeysHandler::update_version(const std::string& user_id,
                                             const std::string& version,
                                             pcp::Json version_info) {
  auto span = pcp::logging::start_active_span("update_version");

  if (!version_info.is_object()) {
    throw pcp::api::SynapseError(400, "Invalid version info",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  if (!version_info.contains("version")) {
    version_info["version"] = version;
  } else if (!version_info["version"].is_string() ||
             version_info["version"].get<std::string>() != version) {
    throw pcp::api::SynapseError(400, "Version in body does not match",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  auto write_guard = upload_lock_.write(user_id);
  (void)write_guard;

  pcp::storage::main::RoomKeyVersionInfo old_info;
  try {
    old_info = store_->e2e_room_keys->get_e2e_room_keys_version_info(user_id,
                                                                     version);
  } catch (const pcp::api::StoreError& e) {
    if (e.code == 404) {
      throw pcp::api::NotFoundError("Unknown backup version");
    }
    throw;
  }

  if (!version_info.contains("algorithm") ||
      !version_info["algorithm"].is_string() ||
      old_info.algorithm != version_info["algorithm"].get<std::string>()) {
    throw pcp::api::SynapseError(400, "Algorithm does not match",
                                 pcp::api::Codes::INVALID_PARAM);
  }

  store_->e2e_room_keys->update_e2e_room_keys_version(user_id, version,
                                                      version_info);
  return pcp::Json::object();
}

}  // namespace pcp::handlers
