// Реализация базовых протокольных единиц федерации (Edu, Transaction),
// проверки подписей/хешей/политики/спама PDU (FederationBase),
// сохранения ответов транзакций (TransactionActions), очереди репликации
// исходящей федерации (FederationRemoteSendQueue) и моста к StreamWorkerStore.
// Перевод synapse/federation/{units.py,federation_base.py,persistence.py,send_queue.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/federation/federation_base.hpp"

#include "pcp/crypto/keyring.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/federation/sender.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/stream.hpp"
#include "pcp/storage/databases/main/transactions_cache.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <algorithm>
#include <array>
#include <cmath>
#include <initializer_list>
#include <limits>
#include <set>
#include <stdexcept>
#include <unordered_set>

namespace pcp::federation {

namespace {

std::shared_ptr<pcp::logging::Logger> base_logger() {
  return pcp::logging::get_logger("synapse.federation.federation_base");
}

std::shared_ptr<pcp::logging::Logger> send_queue_logger() {
  return pcp::logging::get_logger("synapse.federation.send_queue");
}

std::string generate_send_queue_instance_id() {
  static std::atomic<std::uint64_t> counter{1};
  return "federation-send-queue-" +
         std::to_string(counter.fetch_add(1, std::memory_order_relaxed));
}

// Извлекает строгое целое число int64_t из JSON (отклоняет bool и числа с плавающей точкой).
// Если значение является беззнаковым целым > INT64_MAX, выставляет overflow = true.
std::optional<std::int64_t> try_extract_strict_int64(const pcp::Json& value,
                                                     bool* overflow = nullptr) {
  if (overflow) {
    *overflow = false;
  }
  if (!value.is_number_integer()) {
    return std::nullopt;
  }
  if (value.is_number_unsigned()) {
    const auto u = value.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      if (overflow) {
        *overflow = true;
      }
      return std::nullopt;
    }
    return static_cast<std::int64_t>(u);
  }
  return value.get<std::int64_t>();
}

// Собирает множество ключей JSON-объекта (для эвристики отличия редакции от подмены).
std::set<std::string> json_object_keys(const pcp::Json& obj) {
  std::set<std::string> result;
  if (!obj.is_object()) {
    return result;
  }
  for (auto it = obj.begin(); it != obj.end(); ++it) {
    result.insert(it.key());
  }
  return result;
}

}  // namespace

// ============================================================================
// Edu и Transaction (synapse/federation/units.py)
// ============================================================================

pcp::Json Edu::get_dict() const {
  return pcp::Json{
      {"edu_type", edu_type},
      {"content", content},
  };
}

pcp::Json Edu::get_internal_dict() const {
  return pcp::Json{
      {"edu_type", edu_type},
      {"content", content},
      {"origin", origin},
      {"destination", destination},
  };
}

std::string Edu::get_context() const {
  if (content.is_object()) {
    const auto it = content.find("org.matrix.opentracing_context");
    if (it != content.end() && it->is_string()) {
      return it->get<std::string>();
    }
  }
  return "{}";
}

void Edu::strip_context() {
  if (!content.is_object()) {
    content = pcp::Json::object();
  }
  content["org.matrix.opentracing_context"] = "{}";
}

Edu Edu::from_internal_dict(const pcp::Json& data) {
  if (!data.is_object()) {
    throw std::invalid_argument("Edu internal dict must be a JSON object");
  }
  return Edu(
      data.at("edu_type").get<std::string>(),
      data.at("content"),
      data.at("origin").get<std::string>(),
      data.at("destination").get<std::string>());
}

pcp::Json Transaction::get_dict() const {
  pcp::Json result = pcp::Json{
      {"origin", origin},
      {"origin_server_ts", origin_server_ts},
      {"pdus", filter_pdus_for_valid_depth(pdus)},
  };
  if (!edus.empty()) {
    result["edus"] = edus;
  }
  return result;
}

std::vector<pcp::Json> filter_pdus_for_valid_depth(
    const std::vector<pcp::Json>& pdus) {
  std::vector<pcp::Json> filtered_pdus;
  filtered_pdus.reserve(pdus.size());

  for (const auto& pdu : pdus) {
    if (!pdu.is_object()) {
      continue;
    }
    const auto it = pdu.find("depth");
    if (it == pdu.end()) {
      continue;
    }

    // Отбрасываем PDU с глубиной вне допустимого диапазона Canonical JSON.
    bool valid_depth = false;
    if (it->is_number_unsigned()) {
      const auto depth = it->get<std::uint64_t>();
      valid_depth =
          depth <= static_cast<std::uint64_t>(pcp::api::CANONICALJSON_MAX_INT);
    } else if (it->is_number_integer()) {
      const auto depth = it->get<std::int64_t>();
      valid_depth = (pcp::api::CANONICALJSON_MIN_INT <= depth &&
                     depth <= pcp::api::CANONICALJSON_MAX_INT);
    } else if (it->is_number_float()) {
      // В Python сравнение float с int допускается на этом этапе, а строгая
      // проверка `type(depth) is not int` выполняется далее в event_from_pdu_json.
      const double depth = it->get<double>();
      valid_depth =
          std::isfinite(depth) &&
          static_cast<double>(pcp::api::CANONICALJSON_MIN_INT) <= depth &&
          depth <= static_cast<double>(pcp::api::CANONICALJSON_MAX_INT);
    } else if (it->is_boolean()) {
      // В Python bool является подклассом int (0/1), поэтому проходит фильтр глубины
      // и отклоняется далее в event_from_pdu_json как нецелочисленное значение.
      valid_depth = true;
    }

    if (valid_depth) {
      filtered_pdus.push_back(pdu);
    }
  }

  return filtered_pdus;
}

std::vector<pcp::Json> serialize_and_filter_pdus(
    const std::vector<pcp::events::EventPtr>& pdus,
    std::optional<std::int64_t> time_now) {
  std::vector<pcp::Json> serialized;
  serialized.reserve(pdus.size());
  for (const auto& pdu : pdus) {
    if (pdu) {
      serialized.push_back(pdu->get_pdu_json(time_now));
    }
  }
  return filter_pdus_for_valid_depth(serialized);
}

// ============================================================================
// FederationBase и проверка подписей / хешей PDU (federation_base.py)
// ============================================================================

FederationBase::FederationBase(FederationBaseDependencies deps)
    : server_name_(std::move(deps.server_name)),
      is_mine_server_name_(std::move(deps.is_mine_server_name)),
      keyring_(std::move(deps.keyring)),
      store_(std::move(deps.store)),
      clock_(std::move(deps.clock)),
      storage_controllers_(std::move(deps.storage_controllers)),
      spam_checker_(std::move(deps.spam_checker)),
      policy_handler_(std::move(deps.policy_handler)),
      policy_handler_factory_(std::move(deps.policy_handler_factory)),
      pdu_fetcher_(std::move(deps.pdu_fetcher)) {
  if (!is_mine_server_name_) {
    const std::string local_server = server_name_;
    is_mine_server_name_ = [local_server](std::string_view name) {
      return name == local_server;
    };
  }
  if (!clock_) {
    clock_ = std::make_shared<pcp::util::SystemClock>(server_name_);
  }
}

bool FederationBase::is_mine_server_name(std::string_view name) const {
  return is_mine_server_name_ ? is_mine_server_name_(name)
                              : (name == server_name_);
}

std::shared_ptr<FederationRoomPolicyInterface>
FederationBase::lazily_get_policy_handler() {
  std::function<std::shared_ptr<FederationRoomPolicyInterface>()> factory;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    if (policy_handler_) {
      return policy_handler_;
    }
    factory = policy_handler_factory_;
  }

  if (!factory) {
    return nullptr;
  }

  auto created = factory();
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  if (!policy_handler_) {
    policy_handler_ = std::move(created);
  }
  return policy_handler_;
}

void FederationBase::set_policy_handler(
    std::shared_ptr<FederationRoomPolicyInterface> handler) {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  policy_handler_ = std::move(handler);
}

void FederationBase::set_spam_checker(
    std::shared_ptr<FederationSpamCheckerInterface> checker) {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  spam_checker_ = std::move(checker);
}

void FederationBase::set_pdu_fetcher(
    std::shared_ptr<FederationPduFetcherInterface> fetcher) {
  std::lock_guard<std::mutex> lock(callbacks_mutex_);
  pdu_fetcher_ = std::move(fetcher);
}

pcp::events::EventPtr FederationBase::fetch_pdu_for_verification(
    const std::vector<std::string>& destinations,
    const std::string& event_id,
    const pcp::api::RoomVersion& room_version,
    std::int64_t timeout_ms) {
  std::shared_ptr<FederationPduFetcherInterface> fetcher;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    fetcher = pdu_fetcher_;
  }
  if (!fetcher) {
    return nullptr;
  }
  return fetcher->fetch_pdu(destinations, event_id, room_version, timeout_ms);
}

pcp::events::EventPtr FederationBase::check_sigs_and_hash(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventPtr& pdu,
    const RecordFailureCallback& record_failure_callback) {
  auto span = pcp::logging::start_active_span("FederationBase._check_sigs_and_hash");

  if (!pdu) {
    throw std::invalid_argument("pdu must not be null");
  }
  if (!keyring_) {
    throw std::logic_error("FederationBase requires a Keyring instance");
  }

  auto log = base_logger();

  try {
    check_sigs_on_pdu(*keyring_, room_version, pdu);
  } catch (const InvalidEventSignatureError& exc) {
    if (record_failure_callback) {
      record_failure_callback(pdu, exc.what());
    }
    throw;
  }

  if (!pcp::events::check_event_content_hash(*pdu)) {
    // Различаем ожидаемую редакцию события и фактическую подмену содержимого
    // с помощью эвристики совпадения наборов ключей верхнего уровня и content.
    auto redacted_event = pcp::events::prune_event(*pdu);

    const auto redacted_keys_vec = redacted_event->keys();
    const auto pdu_keys_vec = pdu->keys();
    const std::set<std::string> redacted_keys(redacted_keys_vec.begin(),
                                              redacted_keys_vec.end());
    const std::set<std::string> pdu_keys(pdu_keys_vec.begin(),
                                         pdu_keys_vec.end());

    const auto redacted_content_keys = json_object_keys(redacted_event->content());
    const auto pdu_content_keys = json_object_keys(pdu->content());

    if (redacted_keys == pdu_keys && redacted_content_keys == pdu_content_keys) {
      log->debug("Event " + pdu->event_id() +
                 " seems to have been redacted; using our redacted copy");
      pcp::logging::log_kv(pcp::Json{
          {"message",
           "Event seems to have been redacted; using our redacted copy"},
          {"event_id", pdu->event_id()},
      });
    } else {
      log->warning("Event " + pdu->event_id() +
                   " content has been tampered, redacting");
      pcp::logging::log_kv(pcp::Json{
          {"message", "Event content has been tampered, redacting"},
          {"event_id", pdu->event_id()},
      });
      if (record_failure_callback) {
        record_failure_callback(pdu, "Event content has been tampered with");
      }
    }
    return redacted_event;
  }

  auto policy_handler = lazily_get_policy_handler();
  const bool policy_allowed =
      policy_handler ? policy_handler->is_event_allowed(pdu) : true;
  if (!policy_allowed) {
    log->warning("Event not allowed by policy server, soft-failing " +
                 pdu->event_id());
    pdu->internal_metadata().set_soft_failed(true);
    pdu->internal_metadata().set_policy_server_spammy(true);
    // Событие намеренно не редактируется, чтобы администраторы могли его проверить,
    // и не выполняется ранний возврат, чтобы дополнительно отработал spam_checker.
  }

  std::shared_ptr<FederationSpamCheckerInterface> spam_checker;
  {
    std::lock_guard<std::mutex> lock(callbacks_mutex_);
    spam_checker = spam_checker_;
  }

  const std::string spam_check =
      spam_checker ? spam_checker->check_event_for_spam(pdu)
                   : std::string(FederationSpamCheckerInterface::NOT_SPAM);

  if (spam_check != FederationSpamCheckerInterface::NOT_SPAM) {
    log->warning("Event contains spam, soft-failing " + pdu->event_id());
    pcp::logging::log_kv(pcp::Json{
        {"message",
         "Event contains spam, redacting (to save disk space) "
         "as well as soft-failing (to stop using the event in prev_events)"},
        {"event_id", pdu->event_id()},
    });

    // Редактируем событие для экономии места на диске и помечаем soft-failed,
    // чтобы оно не использовалось в качестве prev_events.
    auto redacted_event = pcp::events::prune_event(*pdu);
    if (is_invite_via_3pid(*pdu) && !is_invite_via_3pid(*redacted_event)) {
      // В комнатах v1-v10 редакция удаляет `third_party_invite`, из-за чего
      // приглашение по 3PID теряет освобождение от подписи отправителя.
      // Сохраняем `third_party_invite.signed` (см. _is_exempt_3pid_invite).
      pcp::Json redacted_dict = redacted_event->get_dict();
      if (!redacted_dict.contains("content") ||
          !redacted_dict["content"].is_object()) {
        redacted_dict["content"] = pcp::Json::object();
      }
      redacted_dict["content"]["third_party_invite"] = pcp::Json{
          {"signed", pdu->content().at("third_party_invite").at("signed")},
      };
      redacted_event = pcp::events::make_event_from_dict(
          redacted_dict,
          pdu->room_version(),
          pcp::events::EventInternalMetadata::from_dict(
              pdu->internal_metadata().get_dict()),
          pdu->rejected_reason());
      if (redacted_event->event_id() != pdu->event_id()) {
        throw std::logic_error(
            "Redacted 3PID invite event_id mismatch: expected " +
            pdu->event_id() + ", got " + redacted_event->event_id());
      }
      // get_dict() не включает `outlier`, поэтому переносим его вручную.
      redacted_event->internal_metadata().set_outlier(
          pdu->internal_metadata().is_outlier());
      redacted_event->internal_metadata().set_redacted(true);
    }

    redacted_event->internal_metadata().set_soft_failed(true);
    // Помечаем как спам, чтобы не пересматривать статус soft-fail повторно.
    redacted_event->internal_metadata().set_spam_checker_spammy(true);
    return redacted_event;
  }

  return pdu;
}

pcp::events::EventPtr FederationBase::check_sigs_and_hash_and_fetch_one(
    const pcp::events::EventPtr& pdu,
    const std::string& origin,
    const pcp::api::RoomVersion& room_version,
    const RecordFailureCallback& record_failure_callback) {
  auto span = pcp::logging::start_active_span(
      "FederationBase._check_sigs_and_hash_and_fetch_one");
  if (pdu) {
    pcp::logging::tag_args({
        {"pdu", pdu->event_id()},
        {"origin", origin},
        {"room_version", room_version.to_string()},
    });
  }

  if (!pdu) {
    return nullptr;
  }

  auto log = base_logger();

  try {
    return check_sigs_and_hash(room_version, pdu, record_failure_callback);
  } catch (const InvalidEventSignatureError& e) {
    log->warning("Signature on retrieved event " + pdu->event_id() +
                 " was invalid (" + std::string(e.what()) +
                 "). Checking local store/origin server");
    pcp::logging::log_kv(pcp::Json{
        {"message",
         "Signature on retrieved event was invalid. "
         "Checking local store/origin server"},
        {"event_id", pdu->event_id()},
        {"InvalidEventSignatureError", e.what()},
    });
  }

  // Сначала проверяем наличие валидной копии события в локальной БД.
  pcp::events::EventPtr res;
  if (store_ && store_->events_worker) {
    res = store_->events_worker->get_event(
        pdu->event_id(),
        pcp::events::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/true,
        /*allow_none=*/true);
  }

  // Если события нет в локальной БД, пробуем запросить его у сервера-автора
  // (если он отличается от сервера origin, приславшего невалидную копию).
  const std::string pdu_origin = pcp::types::get_domain_from_id(pdu->sender());
  if (!res && pdu_origin != origin) {
    try {
      res = fetch_pdu_for_verification(
          std::vector<std::string>{pdu_origin},
          pdu->event_id(),
          room_version,
          /*timeout_ms=*/10000);
    } catch (const pcp::api::SynapseError&) {
      // Игнорируем ошибку загрузки, ниже зафиксируем отсутствие валидной копии.
    }
  }

  if (!res) {
    log->warning("Failed to find copy of " + pdu->event_id() +
                 " with valid signature");
  }

  return res;
}

std::vector<pcp::events::EventPtr> FederationBase::check_sigs_and_hash_and_fetch(
    const std::string& origin,
    const std::vector<pcp::events::EventPtr>& pdus,
    const pcp::api::RoomVersion& room_version,
    const RecordFailureCallback& record_failure_callback) {
  auto span = pcp::logging::start_active_span(
      "FederationBase._check_sigs_and_hash_and_fetch");
  pcp::logging::set_tag(
      std::string(pcp::logging::SynapseTags::RESULT_PREFIX) + "pdus.length",
      std::to_string(pdus.size()));

  std::vector<pcp::events::EventPtr> valid_pdus;
  valid_pdus.reserve(pdus.size());

  for (const auto& pdu : pdus) {
    auto valid_pdu = check_sigs_and_hash_and_fetch_one(
        pdu, origin, room_version, record_failure_callback);
    if (valid_pdu) {
      valid_pdus.push_back(std::move(valid_pdu));
    }
  }

  return valid_pdus;
}

std::vector<pcp::events::EventPtr>
FederationBase::check_sigs_and_hash_for_pulled_events_and_fetch(
    const std::string& origin,
    const std::vector<pcp::events::EventPtr>& pdus,
    const pcp::api::RoomVersion& room_version) {
  auto span = pcp::logging::start_active_span(
      "FederationBase._check_sigs_and_hash_for_pulled_events_and_fetch");

  RecordFailureCallback record_failure_callback =
      [this](const pcp::events::EventPtr& event, const std::string& cause) {
        if (event && store_ && store_->federation) {
          store_->federation->record_event_failed_pull_attempt(
              event->room_id(), event->event_id(), cause);
        }
      };

  return check_sigs_and_hash_and_fetch(
      origin, pdus, room_version, record_failure_callback);
}

void check_sigs_on_pdu(pcp::crypto::Keyring& keyring,
                       const pcp::api::RoomVersion& room_version,
                       const pcp::events::EventPtr& pdu) {
  auto span = pcp::logging::start_active_span("_check_sigs_on_pdu");

  if (!pdu) {
    throw std::invalid_argument("pdu must not be null");
  }

  const std::int64_t validity_time =
      room_version.enforce_key_validity ? pdu->origin_server_ts() : 0;
  const pcp::Json event_dict = pdu->get_dict();

  // 1. Проверяем подпись домена отправителя (кроме освобождённых 3PID-приглашений).
  const std::string sender_domain = pcp::types::get_domain_from_id(pdu->sender());
  if (!is_exempt_3pid_invite(*pdu)) {
    try {
      keyring.verify_event_for_server(
          sender_domain, room_version, event_dict, validity_time);
    } catch (const std::exception& e) {
      throw InvalidEventSignatureError(
          "unable to verify signature for sender domain " + sender_domain +
              ": " + e.what(),
          pdu->event_id());
    }
  }

  // 2. Для комнат v1/v2 проверяем также подпись домена из event_id, если он
  // отличается от домена отправителя (обычно при join/leave).
  if (room_version.event_format == pcp::api::EventFormatVersions::ROOM_V1_V2) {
    const std::string event_domain =
        pcp::types::get_domain_from_id(pdu->event_id());
    if (event_domain != sender_domain) {
      try {
        keyring.verify_event_for_server(
            event_domain, room_version, event_dict, validity_time);
      } catch (const std::exception& e) {
        throw InvalidEventSignatureError(
            "unable to verify signature for event domain " + event_domain +
                ": " + e.what(),
            pdu->event_id());
      }
    }
  }

  // 3. Для restricted join проверяем подпись сервера, авторизовавшего вход
  // через поле join_authorised_via_users_server.
  const auto auth_user_key =
      std::string(pcp::api::EventContentFields::AUTHORISING_USER);
  if (room_version.restricted_join_rule &&
      pdu->type() == pcp::api::EventTypes::Member &&
      pdu->membership() == std::string(pcp::api::Membership::JOIN) &&
      pdu->content().is_object() && pdu->content().contains(auth_user_key)) {
    const auto& auth_user_val = pdu->content().at(auth_user_key);
    if (!auth_user_val.is_string()) {
      throw InvalidEventSignatureError(
          "unable to verify signature for authorising serve: "
          "join_authorised_via_users_server is not a string",
          pdu->event_id());
    }
    const std::string authorising_server =
        pcp::types::get_domain_from_id(auth_user_val.get<std::string>());
    try {
      keyring.verify_event_for_server(
          authorising_server, room_version, event_dict, validity_time);
    } catch (const std::exception& e) {
      throw InvalidEventSignatureError(
          "unable to verify signature for authorising serve " +
              authorising_server + ": " + e.what(),
          pdu->event_id());
    }
  }
}

bool is_exempt_3pid_invite(const pcp::events::EventBase& pdu) {
  if (!is_invite_via_3pid(pdu)) {
    return false;
  }

  try {
    if (pcp::events::check_event_content_hash(pdu)) {
      // Неотредактированное приглашение по 3PID освобождено от подписи отправителя.
      return true;
    }
  } catch (const pcp::api::SynapseError&) {
    // Повреждённые хеши не дают освобождения от проверки подписи.
    return false;
  }

  // Хеш содержимого не совпал: событие может быть отредактированным 3PID-приглашением.
  // Оно остаётся освобождённым только если после редакции по правилам версии комнаты
  // всё ещё сохраняется `third_party_invite.signed` (в v1-v10 поле удаляется).
  const auto pruned = pcp::events::prune_event(pdu);
  return pruned != nullptr && is_invite_via_3pid(*pruned);
}

bool is_exempt_3pid_invite(const pcp::events::EventPtr& pdu) {
  return pdu != nullptr && is_exempt_3pid_invite(*pdu);
}

bool is_invite_via_3pid(const pcp::events::EventBase& event) {
  if (event.type() != pcp::api::EventTypes::Member || !event.is_state() ||
      event.membership() != std::string(pcp::api::Membership::INVITE)) {
    return false;
  }

  if (!event.content().is_object()) {
    return false;
  }

  const auto it = event.content().find("third_party_invite");
  if (it == event.content().end() || !it->is_object()) {
    return false;
  }

  const auto signed_it = it->find("signed");
  return signed_it != it->end() && signed_it->is_object();
}

bool is_invite_via_3pid(const pcp::events::EventPtr& event) {
  return event != nullptr && is_invite_via_3pid(*event);
}

std::vector<pcp::events::EventPtr> parse_events_from_pdu_json(
    const std::vector<pcp::Json>& pdus_json,
    const pcp::api::RoomVersion& room_version,
    std::optional<std::int64_t> received_time) {
  auto filtered = filter_pdus_for_valid_depth(pdus_json);
  std::vector<pcp::events::EventPtr> events;
  events.reserve(filtered.size());
  for (auto& pdu_json : filtered) {
    events.push_back(
        event_from_pdu_json(std::move(pdu_json), room_version, received_time));
  }
  return events;
}

pcp::events::EventPtr event_from_pdu_json(
    pcp::Json pdu_json,
    const pcp::api::RoomVersion& room_version,
    std::optional<std::int64_t> received_time) {
  pcp::http::assert_params_in_dict(
      pdu_json, std::initializer_list<std::string_view>{"type", "depth"});

  // Очищаем неразрешённые ключи из unsigned и переводим age в внутреннее age_ts.
  if (pdu_json.contains("unsigned")) {
    strip_unsigned_values(pdu_json);

    pcp::Json& unsigned_obj = pdu_json["unsigned"];
    std::optional<std::int64_t> age;
    if (const auto age_it = unsigned_obj.find("age");
        age_it != unsigned_obj.end()) {
      // В Python isinstance(age, int) допускает строгое целое (и bool -> 0/1);
      // в C++ безопасно извлекаем целое без падения на некорректных типах.
      if (const auto parsed_age = try_extract_strict_int64(*age_it)) {
        age = *parsed_age;
      } else if (age_it->is_boolean()) {
        age = age_it->get<bool>() ? 1 : 0;
      }
      unsigned_obj.erase(age_it);
    }

    unsigned_obj.erase("age_ts");
    if (received_time.has_value() && age.has_value()) {
      unsigned_obj["age_ts"] = *received_time - *age;
    }
  }

  // Строгая проверка поля depth (должно быть целым числом, не bool и не float).
  const pcp::Json& depth_json = pdu_json.at("depth");
  bool depth_overflow = false;
  const auto depth = try_extract_strict_int64(depth_json, &depth_overflow);
  if (!depth.has_value()) {
    if (depth_overflow) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "Depth too large",
          pcp::api::Codes::BAD_JSON);
    }
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Depth " + depth_json.dump() + " not an intger",
        pcp::api::Codes::BAD_JSON);
  }

  if (*depth < 0) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Depth too small",
        pcp::api::Codes::BAD_JSON);
  }
  if (*depth > pcp::api::MAX_DEPTH) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Depth too large",
        pcp::api::Codes::BAD_JSON);
  }

  // Проверка соответствия правилам Canonical JSON, если этого требует версия комнаты.
  if (room_version.strict_canonicaljson) {
    pcp::events::validate_canonicaljson(pdu_json);
  }

  // Для комнат MSC4291 (room_id == !<hash>) auth_events не может содержать create-событие.
  if (room_version.msc4291_room_ids_as_hashes) {
    const auto room_id_it = pdu_json.find("room_id");
    if (room_id_it != pdu_json.end() && room_id_it->is_string()) {
      const auto& room_id = room_id_it->get_ref<const std::string&>();
      if (!room_id.empty()) {
        const std::string create_event_id = "$" + room_id.substr(1);
        const auto auth_it = pdu_json.find("auth_events");
        if (auth_it != pdu_json.end() && auth_it->is_array()) {
          for (const auto& auth_ev : *auth_it) {
            if (auth_ev.is_string() &&
                auth_ev.get_ref<const std::string&>() == create_event_id) {
              throw pcp::api::SynapseError(
                  pcp::api::HttpStatus::BAD_REQUEST,
                  "auth_events must not contain the create event",
                  pcp::api::Codes::BAD_JSON);
            }
          }
        }
      }
    }
  }

  return pcp::events::make_event_from_dict(pdu_json, room_version);
}

void strip_unsigned_values(pcp::Json& pdu_dict) {
  if (!pdu_dict.is_object()) {
    return;
  }
  const auto it = pdu_dict.find("unsigned");
  if (it == pdu_dict.end()) {
    return;
  }

  if (!it->is_object()) {
    pdu_dict["unsigned"] = pcp::Json::object();
    return;
  }

  const bool is_member =
      pdu_dict.contains("type") && pdu_dict["type"].is_string() &&
      pdu_dict["type"].get_ref<const std::string&>() ==
          pcp::api::EventTypes::Member;

  pcp::Json filtered_unsigned = pcp::Json::object();
  for (auto kv = it->begin(); kv != it->end(); ++kv) {
    const std::string& k = kv.key();
    const bool allowed =
        (k == "age") ||
        (is_member && (k == "knock_room_state" || k == "invite_room_state"));
    if (allowed) {
      filtered_unsigned[k] = kv.value();
    }
  }

  pdu_dict["unsigned"] = std::move(filtered_unsigned);
}

// ============================================================================
// TransactionActions (synapse/federation/persistence.py)
// ============================================================================

TransactionActions::TransactionActions(
    std::shared_ptr<pcp::storage::main::DataStore> datastore)
    : store_(std::move(datastore)) {}

std::optional<std::pair<int, pcp::Json>> TransactionActions::have_responded(
    const std::string& origin, const Transaction& transaction) {
  const std::string& transaction_id = transaction.transaction_id;
  if (transaction_id.empty()) {
    throw std::runtime_error(
        "Cannot persist a transaction with no transaction_id");
  }
  if (!store_ || !store_->transactions) {
    return std::nullopt;
  }

  auto res =
      store_->transactions->get_received_txn_response(transaction_id, origin);
  if (!res.has_value()) {
    return std::nullopt;
  }
  return std::make_pair(res->code, std::move(res->response_json));
}

void TransactionActions::set_response(const std::string& origin,
                                      const Transaction& transaction,
                                      int code,
                                      const pcp::Json& response) {
  const std::string& transaction_id = transaction.transaction_id;
  if (transaction_id.empty()) {
    throw std::runtime_error(
        "Cannot persist a transaction with no transaction_id");
  }
  if (!store_ || !store_->transactions) {
    return;
  }

  store_->transactions->set_received_txn_response(
      transaction_id, origin, code, response);
}

// ============================================================================
// FederationRemoteSendQueue и строки репликации (synapse/federation/send_queue.py)
// ============================================================================

std::string_view queue_name_to_string(QueueNames name) noexcept {
  switch (name) {
    case QueueNames::PRESENCE_MAP:
      return "presence_map";
    case QueueNames::KEYED_EDU:
      return "keyed_edu";
    case QueueNames::KEYED_EDU_CHANGED:
      return "keyed_edu_changed";
    case QueueNames::EDUS:
      return "edus";
    case QueueNames::POS_TIME:
      return "pos_time";
    case QueueNames::PRESENCE_DESTINATIONS:
      return "presence_destinations";
  }
  return "unknown";
}

pcp::metrics::LaterGauge& send_queue_size_gauge(QueueNames name) {
  const auto make_gauge = [](QueueNames q) {
    return std::make_unique<pcp::metrics::LaterGauge>(
        std::string("synapse_federation_send_queue_") +
            std::string(queue_name_to_string(q)) + "_size",
        "",
        pcp::metrics::LabelNames{std::string(pcp::metrics::SERVER_NAME_LABEL)});
  };

  switch (name) {
    case QueueNames::PRESENCE_MAP: {
      static auto g = make_gauge(QueueNames::PRESENCE_MAP);
      return *g;
    }
    case QueueNames::KEYED_EDU: {
      static auto g = make_gauge(QueueNames::KEYED_EDU);
      return *g;
    }
    case QueueNames::KEYED_EDU_CHANGED: {
      static auto g = make_gauge(QueueNames::KEYED_EDU_CHANGED);
      return *g;
    }
    case QueueNames::EDUS: {
      static auto g = make_gauge(QueueNames::EDUS);
      return *g;
    }
    case QueueNames::POS_TIME: {
      static auto g = make_gauge(QueueNames::POS_TIME);
      return *g;
    }
    case QueueNames::PRESENCE_DESTINATIONS: {
      static auto g = make_gauge(QueueNames::PRESENCE_DESTINATIONS);
      return *g;
    }
  }
  static auto fallback = make_gauge(QueueNames::EDUS);
  return *fallback;
}

PresenceDestinationsRow PresenceDestinationsRow::from_data(
    const pcp::Json& data) {
  if (!data.is_object()) {
    throw std::invalid_argument("PresenceDestinationsRow data must be object");
  }
  auto state = pcp::api::UserPresenceState::from_dict(data.at("state"));
  std::vector<std::string> dests;
  const auto& dests_json = data.at("dests");
  if (dests_json.is_array()) {
    dests.reserve(dests_json.size());
    for (const auto& d : dests_json) {
      dests.push_back(d.get<std::string>());
    }
  }
  return PresenceDestinationsRow(std::move(state), std::move(dests));
}

pcp::Json PresenceDestinationsRow::to_data() const {
  return pcp::Json{
      {"state", state.as_dict()},
      {"dests", destinations},
  };
}

void PresenceDestinationsRow::add_to_buffer(
    ParsedFederationStreamData& buff) const {
  buff.presence_destinations.emplace_back(state, destinations);
}

KeyedEduRow KeyedEduRow::from_data(const pcp::Json& data) {
  if (!data.is_object()) {
    throw std::invalid_argument("KeyedEduRow data must be object");
  }
  EduKey key;
  const auto& key_json = data.at("key");
  if (!key_json.is_array()) {
    throw std::invalid_argument("KeyedEduRow key must be an array");
  }
  key.reserve(key_json.size());
  for (const auto& elem : key_json) {
    key.push_back(elem.get<std::string>());
  }
  return KeyedEduRow(std::move(key), Edu::from_internal_dict(data.at("edu")));
}

pcp::Json KeyedEduRow::to_data() const {
  return pcp::Json{
      {"key", key},
      {"edu", edu.get_internal_dict()},
  };
}

void KeyedEduRow::add_to_buffer(ParsedFederationStreamData& buff) const {
  buff.keyed_edus[edu.destination][key] = edu;
}

EduRow EduRow::from_data(const pcp::Json& data) {
  return EduRow(Edu::from_internal_dict(data));
}

pcp::Json EduRow::to_data() const { return edu.get_internal_dict(); }

void EduRow::add_to_buffer(ParsedFederationStreamData& buff) const {
  buff.edus[edu.destination].push_back(edu);
}

std::unique_ptr<BaseFederationRow> parse_federation_stream_row(
    std::string_view row_type, const pcp::Json& data) {
  if (row_type == PresenceDestinationsRow::TypeId) {
    return std::make_unique<PresenceDestinationsRow>(
        PresenceDestinationsRow::from_data(data));
  }
  if (row_type == KeyedEduRow::TypeId) {
    return std::make_unique<KeyedEduRow>(KeyedEduRow::from_data(data));
  }
  if (row_type == EduRow::TypeId) {
    return std::make_unique<EduRow>(EduRow::from_data(data));
  }
  return nullptr;
}

FederationRemoteSendQueue::FederationRemoteSendQueue(
    FederationRemoteSendQueueDependencies deps)
    : server_name_(std::move(deps.server_name)),
      homeserver_instance_id_(deps.homeserver_instance_id.empty()
                                  ? generate_send_queue_instance_id()
                                  : std::move(deps.homeserver_instance_id)),
      clock_(std::move(deps.clock)),
      notifier_(std::move(deps.notifier)),
      on_new_replication_data_(std::move(deps.on_new_replication_data)),
      is_mine_id_(std::move(deps.is_mine_id)),
      is_mine_server_name_(std::move(deps.is_mine_server_name)),
      sender_instances_(std::move(deps.sender_instances)),
      alive_flag_(std::make_shared<std::atomic<bool>>(true)) {
  if (!clock_) {
    clock_ = std::make_shared<pcp::util::SystemClock>(server_name_);
  }
  if (!is_mine_server_name_) {
    const std::string local_server = server_name_;
    is_mine_server_name_ = [local_server](std::string_view name) {
      return name == local_server;
    };
  }
  if (!is_mine_id_) {
    const std::string local_server = server_name_;
    is_mine_id_ = [local_server](std::string_view entity_id) {
      const auto colon = entity_id.find(':');
      return colon != std::string_view::npos &&
             entity_id.substr(colon + 1) == local_server;
    };
  }

  // Регистрируем метрики LaterGauge для всех шести внутренних очередей.
  auto register_gauge = [this](QueueNames qname,
                               std::function<std::size_t()> size_fn) {
    auto alive = alive_flag_;
    send_queue_size_gauge(qname).register_hook(
        homeserver_instance_id_,
        [this, alive = std::move(alive), size_fn = std::move(size_fn)]()
            -> pcp::metrics::LaterGauge::HookResult {
          pcp::metrics::LaterGauge::LabeledValues values;
          if (!alive->load(std::memory_order_acquire)) {
            return values;
          }
          std::lock_guard<std::mutex> lock(mutex_);
          values[pcp::metrics::LabelValues{server_name_}] =
              static_cast<double>(size_fn());
          return values;
        });
  };

  register_gauge(QueueNames::PRESENCE_MAP,
                 [this]() { return presence_map_.size(); });
  register_gauge(QueueNames::KEYED_EDU, [this]() { return keyed_edu_.size(); });
  register_gauge(QueueNames::KEYED_EDU_CHANGED,
                 [this]() { return keyed_edu_changed_.size(); });
  register_gauge(QueueNames::EDUS, [this]() { return edus_.size(); });
  register_gauge(QueueNames::POS_TIME, [this]() { return pos_time_.size(); });
  register_gauge(QueueNames::PRESENCE_DESTINATIONS,
                 [this]() { return presence_destinations_.size(); });

  if (deps.enable_clear_queue_loop && clock_) {
    auto alive = alive_flag_;
    clear_queue_loop_ = clock_->looping_call(
        [this, alive = std::move(alive)]() {
          if (!alive->load(std::memory_order_acquire)) {
            return;
          }
          clear_queue();
        },
        pcp::util::Duration::from_seconds(30).as_secs());
  }
}

FederationRemoteSendQueue::~FederationRemoteSendQueue() { shutdown(); }

void FederationRemoteSendQueue::shutdown() {
  if (shutdown_called_.exchange(true, std::memory_order_acq_rel)) {
    return;
  }
  alive_flag_->store(false, std::memory_order_release);

  if (clear_queue_loop_) {
    clear_queue_loop_->stop();
    clear_queue_loop_.reset();
  }

  constexpr std::array<QueueNames, 6> kAllQueues = {
      QueueNames::PRESENCE_MAP,
      QueueNames::KEYED_EDU,
      QueueNames::KEYED_EDU_CHANGED,
      QueueNames::EDUS,
      QueueNames::POS_TIME,
      QueueNames::PRESENCE_DESTINATIONS,
  };
  for (const auto qname : kAllQueues) {
    send_queue_size_gauge(qname).unregister_hooks_for_homeserver_instance_id(
        homeserver_instance_id_);
  }
}

bool FederationRemoteSendQueue::is_mine_id(std::string_view entity_id) const {
  return is_mine_id_ ? is_mine_id_(entity_id) : false;
}

bool FederationRemoteSendQueue::is_mine_server_name(
    std::string_view name) const {
  return is_mine_server_name_ ? is_mine_server_name_(name)
                              : (name == server_name_);
}

std::int64_t FederationRemoteSendQueue::next_pos_locked() {
  const std::int64_t pos = pos_;
  ++pos_;
  pos_time_[clock_->time_msec()] = pos;
  return pos;
}

void FederationRemoteSendQueue::notify_replication_data() {
  if (notifier_) {
    notifier_->on_new_replication_data();
  } else if (on_new_replication_data_) {
    on_new_replication_data_();
  }
}

void FederationRemoteSendQueue::clear_queue() {
  constexpr std::int64_t FIVE_MINUTES_AGO = 5LL * 60LL * 1000LL;
  const std::int64_t now = clock_->time_msec();
  const std::int64_t cutoff = now - FIVE_MINUTES_AGO;

  std::optional<std::int64_t> position_to_delete;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto end_it = pos_time_.lower_bound(cutoff);
    if (end_it == pos_time_.begin()) {
      return;
    }

    std::int64_t max_expired_pos = 0;
    for (auto it = pos_time_.begin(); it != end_it; ++it) {
      max_expired_pos = std::max(max_expired_pos, it->second);
    }
    pos_time_.erase(pos_time_.begin(), end_it);
    // Удаляем все записи с позицией <= max_expired_pos (т.е. < max_expired_pos + 1).
    position_to_delete = max_expired_pos + 1;
  }

  if (position_to_delete.has_value()) {
    clear_queue_before_pos(*position_to_delete);
  }
}

void FederationRemoteSendQueue::clear_queue_before_pos(
    std::int64_t position_to_delete) {
  pcp::util::Measure measure(*clock_, "send_queue._clear", server_name_);

  std::lock_guard<std::mutex> lock(mutex_);

  // Очищаем устаревшие записи присутствия и пересчитываем активных пользователей.
  presence_destinations_.erase(
      presence_destinations_.begin(),
      presence_destinations_.lower_bound(position_to_delete));

  std::unordered_set<std::string> live_user_ids;
  live_user_ids.reserve(presence_destinations_.size());
  for (const auto& [pos, entry] : presence_destinations_) {
    (void)pos;
    live_user_ids.insert(entry.first);
  }

  for (auto it = presence_map_.begin(); it != presence_map_.end();) {
    if (!live_user_ids.contains(it->first)) {
      it = presence_map_.erase(it);
    } else {
      ++it;
    }
  }

  // Очищаем устаревшие keyed EDU.
  keyed_edu_changed_.erase(
      keyed_edu_changed_.begin(),
      keyed_edu_changed_.lower_bound(position_to_delete));

  std::set<std::pair<std::string, EduKey>> live_keys;
  for (const auto& [pos, edu_key] : keyed_edu_changed_) {
    (void)pos;
    live_keys.insert(edu_key);
  }

  for (auto it = keyed_edu_.begin(); it != keyed_edu_.end();) {
    if (!live_keys.contains(it->first)) {
      it = keyed_edu_.erase(it);
    } else {
      ++it;
    }
  }

  // Очищаем устаревшие обычные EDU.
  edus_.erase(edus_.begin(), edus_.lower_bound(position_to_delete));
}

void FederationRemoteSendQueue::notify_new_events(
    const pcp::types::RoomStreamToken& /*max_token*/) {
  throw std::logic_error(
      "FederationRemoteSendQueue::notify_new_events is not implemented");
}

void FederationRemoteSendQueue::notify_new_server_joined(
    const std::string& /*server*/, const std::string& /*room_id*/) {
  throw std::logic_error(
      "FederationRemoteSendQueue::notify_new_server_joined is not implemented");
}

void FederationRemoteSendQueue::build_and_send_edu(
    const std::string& destination,
    const std::string& edu_type,
    pcp::Json content,
    const std::optional<EduKey>& key) {
  if (is_mine_server_name_(destination)) {
    send_queue_logger()->info("Not sending EDU to ourselves");
    return;
  }

  {
    std::lock_guard<std::mutex> lock(mutex_);
    const std::int64_t pos = next_pos_locked();

    Edu edu(edu_type, std::move(content), server_name_, destination);

    if (key.has_value() && !key->empty()) {
      auto map_key = std::make_pair(destination, *key);
      keyed_edu_[map_key] = std::move(edu);
      keyed_edu_changed_[pos] = std::move(map_key);
    } else {
      edus_.emplace(pos, std::move(edu));
    }
  }

  notify_replication_data();
}

void FederationRemoteSendQueue::send_read_receipt(
    const pcp::types::ReadReceipt& /*receipt*/) {
  // Квитанции прочтения реплицируются через собственный поток receipts.
}

void FederationRemoteSendQueue::send_presence_to_destinations(
    const std::vector<pcp::api::UserPresenceState>& states,
    const std::vector<std::string>& destinations) {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& state : states) {
      presence_map_[state.user_id] = state;
    }
    for (const auto& state : states) {
      const std::int64_t pos = next_pos_locked();
      presence_destinations_[pos] = std::make_pair(state.user_id, destinations);
    }
  }

  notify_replication_data();
}

void FederationRemoteSendQueue::send_device_messages(
    const pcp::types::StrCollection& /*destinations*/, bool /*immediate*/) {
  // Сообщения устройств реплицируются через отдельные потоки device_lists / to_device.
}

void FederationRemoteSendQueue::wake_destination(
    const std::string& /*server*/) {
  // На отправителе-заглушке пробуждать нечего.
}

std::int64_t FederationRemoteSendQueue::get_current_token() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return pos_ - 1;
}

void FederationRemoteSendQueue::federation_ack(const std::string& instance_name,
                                               std::int64_t token) {
  std::int64_t token_to_clear = token;
  if (!sender_instances_.empty()) {
    // При нескольких воркерах federation_sender отслеживаем позицию каждого
    // и очищаем очередь только до минимального подтверждённого токена.
    std::lock_guard<std::mutex> lock(mutex_);
    sender_positions_[instance_name] = token;
    bool first = true;
    for (const auto& [inst, pos] : sender_positions_) {
      (void)inst;
      if (first || pos < token_to_clear) {
        token_to_clear = pos;
        first = false;
      }
    }
  }

  clear_queue_before_pos(token_to_clear);
}

pcp::replication::tcp::StreamUpdateResult
FederationRemoteSendQueue::get_replication_rows(
    const std::string& /*instance_name*/,
    std::int64_t from_token,
    std::int64_t to_token,
    std::int64_t /*target_row_count*/) {
  std::vector<std::pair<std::int64_t, std::unique_ptr<BaseFederationRow>>> rows;

  {
    std::lock_guard<std::mutex> lock(mutex_);

    // Обработка перезапуска, при котором счётчик позиций вернулся к 1.
    if (from_token > pos_) {
      from_token = -1;
    }

    // 1. Строки присутствия для конкретных серверов в диапазоне (from_token, to_token].
    {
      const auto begin_it = presence_destinations_.upper_bound(from_token);
      const auto end_it = presence_destinations_.upper_bound(to_token);
      for (auto it = begin_it; it != end_it; ++it) {
        const auto& [user_id, dests] = it->second;
        const auto map_it = presence_map_.find(user_id);
        if (map_it != presence_map_.end()) {
          rows.emplace_back(
              it->first,
              std::make_unique<PresenceDestinationsRow>(map_it->second, dests));
        }
      }
    }

    // 2. Изменённые keyed EDU: намеренно перезаписываем по ключу (destination, key),
    // чтобы использовать последнюю позицию потока для каждого ключа.
    {
      const auto begin_it = keyed_edu_changed_.upper_bound(from_token);
      const auto end_it = keyed_edu_changed_.upper_bound(to_token);
      std::map<std::pair<std::string, EduKey>, std::int64_t> latest_keyed_edus;
      for (auto it = begin_it; it != end_it; ++it) {
        latest_keyed_edus[it->second] = it->first;
      }

      for (const auto& [dest_and_key, pos] : latest_keyed_edus) {
        const auto edu_it = keyed_edu_.find(dest_and_key);
        if (edu_it != keyed_edu_.end()) {
          rows.emplace_back(
              pos,
              std::make_unique<KeyedEduRow>(dest_and_key.second, edu_it->second));
        }
      }
    }

    // 3. Обычные EDU в диапазоне (from_token, to_token].
    {
      const auto begin_it = edus_.upper_bound(from_token);
      const auto end_it = edus_.upper_bound(to_token);
      for (auto it = begin_it; it != end_it; ++it) {
        rows.emplace_back(it->first, std::make_unique<EduRow>(it->second));
      }
    }
  }

  std::stable_sort(
      rows.begin(),
      rows.end(),
      [](const auto& lhs, const auto& rhs) { return lhs.first < rhs.first; });

  pcp::replication::tcp::StreamUpdateResult result;
  result.new_last_token = to_token;
  result.limited = false;
  result.updates.reserve(rows.size());

  for (const auto& [pos, row] : rows) {
    result.updates.emplace_back(
        pos, pcp::Json::array({std::string(row->type_id()), row->to_data()}));
  }

  return result;
}

void process_rows_for_federation(
    FederationSender& transaction_queue,
    const std::vector<pcp::replication::tcp::FederationStreamRow>& rows) {
  ParsedFederationStreamData buff;

  for (const auto& row : rows) {
    auto parsed_row = parse_federation_stream_row(row.type, row.data);
    if (!parsed_row) {
      send_queue_logger()->error("Unrecognized federation row type " + row.type);
      continue;
    }
    parsed_row->add_to_buffer(buff);
  }

  for (const auto& [state, destinations] : buff.presence_destinations) {
    transaction_queue.send_presence_to_destinations(
        std::vector<pcp::api::UserPresenceState>{state}, destinations);
  }

  for (const auto& [destination, edu_map] : buff.keyed_edus) {
    (void)destination;
    for (const auto& [key, edu] : edu_map) {
      transaction_queue.send_edu(edu, key);
    }
  }

  for (const auto& [destination, edu_list] : buff.edus) {
    (void)destination;
    for (const auto& edu : edu_list) {
      transaction_queue.send_edu(edu, std::nullopt);
    }
  }
}

// ============================================================================
// Внутренний мост к StreamWorkerStore (изолирует main/stream.hpp от main/state.hpp)
// ============================================================================

namespace detail {

std::int64_t stream_get_federation_out_pos(pcp::storage::main::DataStore& store,
                                           const std::string& typ) {
  if (!store.stream) {
    return 0;
  }
  return store.stream->get_federation_out_pos(typ);
}

void stream_update_federation_out_pos(pcp::storage::main::DataStore& store,
                                      const std::string& typ,
                                      std::int64_t stream_id) {
  if (!store.stream) {
    return;
  }
  store.stream->update_federation_out_pos(typ, stream_id);
}

StreamNewEventIdsResult stream_get_all_new_event_ids_stream(
    pcp::storage::main::DataStore& store,
    std::int64_t from_id,
    std::int64_t current_id,
    std::int64_t limit) {
  StreamNewEventIdsResult out;
  if (!store.stream) {
    out.next_id = from_id;
    return out;
  }
  auto res =
      store.stream->get_all_new_event_ids_stream(from_id, current_id, limit);
  out.next_id = res.next_id;
  out.event_to_received_ts = std::move(res.event_to_received_ts);
  return out;
}

}  // namespace detail

}  // namespace pcp::federation
