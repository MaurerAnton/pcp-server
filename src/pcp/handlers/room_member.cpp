// Реализация обработчиков членства в комнатах Matrix, воркерной репликации
// членства, автоматического забывания покинутых комнат, дельт состояния и
// серверов политик комнат (перевод synapse/handlers/room_member.py,
// synapse/handlers/room_member_worker.py, synapse/handlers/room_policy.py и
// synapse/handlers/state_deltas.py Matrix Synapse v1.167.1 в C++23).

#include "pcp/handlers/room_member.hpp"
#include "pcp/handlers/profile_account_data.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/crypto/keyring.hpp"
#include "pcp/event_auth.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/event_federation.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/state.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cassert>
#include <chrono>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::handlers {

namespace {

// Логгеры модулей synapse.handlers.room_member, room_policy и state_deltas.
std::shared_ptr<pcp::logging::Logger> member_logger() {
  return pcp::logging::get_logger("synapse.handlers.room_member");
}

std::shared_ptr<pcp::logging::Logger> policy_logger() {
  return pcp::logging::get_logger("synapse.handlers.room_policy");
}

std::shared_ptr<pcp::logging::Logger> state_deltas_logger() {
  return pcp::logging::get_logger("synapse.handlers.state_deltas");
}

// Генерация случайного целого числа в включительном диапазоне [min_val, max_val].
int random_int_inclusive(int min_val, int max_val) {
  thread_local std::mt19937_64 rng{std::random_device{}()};
  std::uniform_int_distribution<int> dist(min_val, max_val);
  return dist(rng);
}

// Преобразование pcp::types::Requester -> pcp::api::AuthRequester.
[[nodiscard]] pcp::api::AuthRequester to_auth_requester(
    const pcp::types::Requester& requester) {
  std::unordered_set<std::string> scopes(requester.scope.begin(),
                                         requester.scope.end());
  return pcp::api::create_auth_requester(
      requester.user_id,
      requester.access_token_id,
      requester.is_guest,
      std::move(scopes),
      requester.shadow_banned,
      requester.device_id,
      requester.app_service_id,
      requester.authenticated_entity);
}

// Преобразование pcp::types::Requester -> pcp::api::RatelimitRequester.
[[nodiscard]] pcp::api::RatelimitRequester to_ratelimit_requester(
    const pcp::types::Requester& requester) {
  return pcp::api::RatelimitRequester{
      .user_id = requester.user_id,
      .authenticated_entity = requester.authenticated_entity,
      .app_service_id = requester.app_service_id,
  };
}

// Преобразует optional<Requester> в optional<RatelimitRequester>.
[[nodiscard]] std::optional<pcp::api::RatelimitRequester>
to_opt_ratelimit_requester(
    const std::optional<pcp::types::Requester>& requester) {
  if (!requester.has_value()) {
    return std::nullopt;
  }
  return to_ratelimit_requester(*requester);
}

// Проверяет, принадлежит ли идентификатор (пользователь/алиас/комната)
// указанному имени сервера (перевод is_mine_id_if_local / is_mine_id).
[[nodiscard]] bool is_id_for_server(std::string_view entity_id,
                                    std::string_view server_name) noexcept {
  if (entity_id.empty()) {
    return false;
  }
  const auto colon = entity_id.find(':');
  if (colon == std::string_view::npos) {
    return false;
  }
  return entity_id.substr(colon + 1) == server_name;
}

// Преобразует значение SpamCheckResult в optional<SpamErrorPair> (std::nullopt = NOT_SPAM).
[[nodiscard]] std::optional<pcp::module_api::SpamErrorPair>
extract_spam_error(const pcp::module_api::SpamCheckResult& result) {
  if (std::holds_alternative<pcp::module_api::NotSpamTag>(result)) {
    return std::nullopt;
  }
  return std::get<pcp::module_api::SpamErrorPair>(result);
}

// Адаптер DataStore -> pcp::api::RatelimitStoreInterface (аналог прямого
// использования hs.get_datastores().main в Ratelimiter в Synapse).
class MemberDataStoreRatelimitAdapter final
    : public pcp::api::RatelimitStoreInterface {
 public:
  explicit MemberDataStoreRatelimitAdapter(
      pcp::storage::main::DataStore& store) noexcept
      : store_(store) {}

  ~MemberDataStoreRatelimitAdapter() override = default;

  [[nodiscard]] std::optional<pcp::api::RatelimitAppServiceInfo>
  get_app_service_by_id(const std::string& as_id) override {
    if (!store_.appservice) {
      return std::nullopt;
    }
    auto svc = store_.appservice->get_app_service_by_id(as_id);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{
        .id = svc->id,
        .rate_limited = svc->rate_limited,
    };
  }

  [[nodiscard]] std::optional<pcp::api::RatelimitAppServiceInfo>
  get_app_service_by_user_id(const std::string& user_id) override {
    if (!store_.appservice) {
      return std::nullopt;
    }
    auto svc = store_.appservice->get_app_service_by_user_id(user_id);
    if (!svc.has_value()) {
      return std::nullopt;
    }
    return pcp::api::RatelimitAppServiceInfo{
        .id = svc->id,
        .rate_limited = svc->rate_limited,
    };
  }

  [[nodiscard]] std::optional<pcp::api::UserRatelimitOverride>
  get_ratelimit_for_user(const std::string& user_id) override {
    if (!store_.room) {
      return std::nullopt;
    }
    auto override_opt = store_.room->get_ratelimit_for_user(user_id);
    if (!override_opt.has_value()) {
      return std::nullopt;
    }
    std::optional<double> mps;
    if (override_opt->messages_per_second.has_value()) {
      mps = static_cast<double>(*override_opt->messages_per_second);
    }
    return pcp::api::UserRatelimitOverride{
        .messages_per_second = mps,
        .burst_count = override_opt->burst_count,
    };
  }

 private:
  pcp::storage::main::DataStore& store_;
};

// Вспомогательная проверка равенства JSON-объектов по каноническому значению
// (используется для сравнения content при дедупликации membership-событий).
[[nodiscard]] bool json_objects_equal(const pcp::Json& a, const pcp::Json& b) {
  return a == b;
}

// Извлекает строку из content по ключу, если ключ присутствует и является строкой.
[[nodiscard]] std::optional<std::string> get_content_string(
    const pcp::Json& content, std::string_view key) {
  if (!content.is_object()) {
    return std::nullopt;
  }
  const auto it = content.find(std::string(key));
  if (it == content.end() || !it->is_string()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

}  // namespace

// ============================================================================
// RoomMemberHandler
// ============================================================================

RoomMemberHandler::RoomMemberHandler(RoomMemberHandlerDeps deps)
    : config_(deps.config),
      owned_clock_(deps.clock
                       ? nullptr
                       : std::make_unique<pcp::util::SystemClock>(
                             deps.hostname.empty() ? std::string("localhost")
                                                   : deps.hostname)),
      clock_(deps.clock ? deps.clock : owned_clock_.get()),
      hostname_(deps.hostname),
      server_name_(deps.hostname),
      instance_name_(deps.instance_name),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      auth_(deps.auth),
      state_handler_(deps.state_handler),
      notifier_(deps.notifier),
      task_scheduler_(deps.task_scheduler),
      request_ratelimiter_(deps.request_ratelimiter),
      spam_checker_callbacks_(deps.spam_checker_callbacks),
      third_party_event_rules_(deps.third_party_event_rules),
      federation_handler_(deps.federation_handler),
      directory_handler_(deps.directory_handler),
      identity_handler_(deps.identity_handler),
      profile_handler_(deps.profile_handler),
      event_creation_handler_(deps.event_creation_handler),
      account_data_handler_(deps.account_data_handler),
      event_auth_handler_(deps.event_auth_handler),
      worker_lock_handler_(deps.worker_lock_handler),
      member_linearizer_("member", clock_),
      member_as_limiter_("member_as_limiter", clock_, 10),
      replication_runtime_(std::move(deps.replication_runtime)),
      copy_push_client_(std::move(deps.copy_push_client)),
      hs_(deps.hs) {
  if (config_ == nullptr) {
    throw std::invalid_argument(
        "RoomMemberHandler requires a valid HomeServerConfig");
  }

  // Типы членства, в content которых добавляются данные глобального профиля пользователя.
  membership_types_to_include_profile_data_in_.insert(
      std::string(pcp::api::Membership::JOIN));
  membership_types_to_include_profile_data_in_.insert(
      std::string(pcp::api::Membership::KNOCK));
  if (config_->server.include_profile_data_on_invite) {
    membership_types_to_include_profile_data_in_.insert(
        std::string(pcp::api::Membership::INVITE));
  }

  server_notices_mxid_ = config_->servernotices.server_notices_mxid;
  enable_lookup_ = config_->registration.enable_3pid_lookup;
  allow_per_room_profiles_ = config_->server.allow_per_room_profiles;
  forgotten_room_retention_period_ =
      config_->server.forgotten_room_retention_period;

  // Определяем писателя потока push_rules для переноса push-правил при апгрейде.
  const auto& push_writers = config_->worker.writers.push_rules;
  if (push_writers.empty()) {
    is_push_writer_ = true;
    push_writer_ = instance_name_;
  } else {
    is_push_writer_ = std::find(push_writers.begin(), push_writers.end(),
                                instance_name_) != push_writers.end();
    push_writer_ = push_writers.front();
  }

  if (replication_runtime_.has_value() && !copy_push_client_) {
    copy_push_client_ =
        pcp::replication::http::ReplicationCopyPusherRestServlet::make_client(
            *replication_runtime_);
  }

  // Создание хранилища для ограничителей частоты (если передан store).
  pcp::api::RatelimitStoreInterface* rl_store = nullptr;
  if (store_) {
    owned_ratelimit_store_ = std::make_unique<MemberDataStoreRatelimitAdapter>(
        *store_);
    rl_store = owned_ratelimit_store_.get();
  }

  if (clock_ != nullptr) {
    join_rate_limiter_local_ = std::make_unique<pcp::api::Ratelimiter>(
        rl_store, *clock_, config_->ratelimiting.rc_joins_local, nullptr);

    join_rate_limiter_remote_ = std::make_unique<pcp::api::Ratelimiter>(
        rl_store, *clock_, config_->ratelimiting.rc_joins_remote, nullptr);

    join_rate_per_room_limiter_ = std::make_unique<pcp::api::Ratelimiter>(
        rl_store, *clock_, config_->ratelimiting.rc_joins_per_room, nullptr);

    invites_per_room_limiter_ = std::make_unique<pcp::api::Ratelimiter>(
        rl_store, *clock_, config_->ratelimiting.rc_invites_per_room,
        deps.ratelimit_callbacks);

    invites_per_recipient_limiter_ = std::make_unique<pcp::api::Ratelimiter>(
        rl_store, *clock_, config_->ratelimiting.rc_invites_per_user,
        deps.ratelimit_callbacks);

    invites_per_issuer_limiter_ = std::make_unique<pcp::api::Ratelimiter>(
        rl_store, *clock_, config_->ratelimiting.rc_invites_per_issuer,
        deps.ratelimit_callbacks);

    third_party_invite_limiter_ = std::make_unique<pcp::api::Ratelimiter>(
        rl_store, *clock_, config_->ratelimiting.rc_third_party_invite, nullptr);
  }

  // Подписываем ограничитель входа за комнату на уведомления о входах с других серверов/воркеров.
  if (notifier_ != nullptr) {
    notifier_->add_new_join_in_room_callback(
        [this](const std::string& event_id, const std::string& room_id) {
          _on_user_joined_room(event_id, room_id);
        });
  }
}

RoomMemberHandler::~RoomMemberHandler() = default;

bool RoomMemberHandler::is_mine_id(std::string_view entity_id) const noexcept {
  return is_id_for_server(entity_id, hostname_);
}

bool RoomMemberHandler::is_mine(const pcp::types::UserID& user) const noexcept {
  return user.domain == hostname_;
}

void RoomMemberHandler::_on_user_joined_room(const std::string& event_id,
                                             const std::string& room_id) {
  (void)event_id;
  if (join_rate_per_room_limiter_) {
    join_rate_per_room_limiter_->record_action(std::nullopt, room_id, 1);
  }
}

void RoomMemberHandler::forget(const pcp::types::UserID& user,
                               const std::string& room_id,
                               bool do_not_schedule_purge) {
  if (!store_ || !store_->roommember) {
    throw pcp::api::SynapseError(500, "DataStore is not initialized");
  }
  const std::string user_id = user.to_string();

  // Out-of-band приглашения и стуки являются outliers и отсутствуют в состоянии комнаты,
  // поэтому членство читается из local_current_membership.
  const auto [membership, _] =
      store_->roommember->get_local_current_membership_for_user_in_room(
          user_id, room_id);

  if (membership.has_value() &&
      *membership != pcp::api::Membership::LEAVE &&
      *membership != pcp::api::Membership::BAN) {
    throw pcp::api::SynapseError(
        400, "User " + user_id + " in room " + room_id);
  }

  store_->roommember->forget(user_id, room_id);

  // Если все локальные пользователи покинули и забыли комнату, планируем её
  // автоматическую очистку после периода хранения забытых комнат.
  if (!do_not_schedule_purge && forgotten_room_retention_period_.has_value() &&
      store_->roommember->is_locally_forgotten_room(room_id)) {
    if (task_scheduler_ != nullptr && clock_ != nullptr) {
      const std::int64_t timestamp =
          clock_->time_msec() + *forgotten_room_retention_period_;
      task_scheduler_->schedule_task(
          std::string(PURGE_ROOM_ACTION_NAME),
          room_id,
          timestamp,
          pcp::Json::object());
    } else {
      member_logger()->warning(
          "Cannot schedule purge_room task for room " + room_id +
          ": task_scheduler or clock is not configured");
    }
  }
}

void RoomMemberHandler::ratelimit_multiple_invites(
    const std::optional<pcp::types::Requester>& requester,
    const std::optional<std::string>& room_id,
    std::int64_t n_invites,
    bool update) {
  if (!invites_per_room_limiter_) {
    return;
  }
  invites_per_room_limiter_->ratelimit(
      to_opt_ratelimit_requester(requester),
      room_id,
      std::nullopt,
      std::nullopt,
      update,
      n_invites);
}

void RoomMemberHandler::ratelimit_invite(
    const std::optional<pcp::types::Requester>& requester,
    const std::optional<std::string>& room_id,
    const std::string& invitee_user_id) {
  const auto rl_requester = to_opt_ratelimit_requester(requester);
  if (room_id.has_value() && !room_id->empty() && invites_per_room_limiter_) {
    invites_per_room_limiter_->ratelimit(rl_requester, room_id);
  }
  if (invites_per_recipient_limiter_) {
    invites_per_recipient_limiter_->ratelimit(rl_requester, invitee_user_id);
  }
  if (requester.has_value() && invites_per_issuer_limiter_) {
    invites_per_issuer_limiter_->ratelimit(rl_requester);
  }
}

std::pair<std::string, std::int64_t>
RoomMemberHandler::_local_membership_update(
    const pcp::types::Requester& requester,
    const pcp::types::UserID& target,
    const std::string& room_id,
    const std::string& membership,
    const std::optional<std::vector<std::string>>& prev_event_ids,
    const std::optional<std::vector<std::string>>& state_event_ids,
    std::optional<std::int64_t> depth,
    const std::optional<std::string>& txn_id,
    bool ratelimit,
    const std::optional<pcp::Json>& content,
    bool require_consent,
    bool outlier,
    std::optional<std::int64_t> origin_server_ts,
    const std::optional<std::vector<std::string>>& prev_state_events,
    const std::optional<std::string>& delay_id) {
  if (!event_creation_handler_ || !store_ || !store_->events_worker) {
    throw pcp::api::SynapseError(
        500, "Required handlers/stores are not configured for membership update");
  }

  auto span = pcp::logging::start_active_span("_local_membership_update");

  const std::string user_id = target.to_string();
  pcp::Json update_content =
      content.has_value() ? *content : pcp::Json::object();
  if (!update_content.is_object()) {
    update_content = pcp::Json::object();
  }

  update_content["membership"] = membership;
  if (requester.is_guest) {
    update_content["kind"] = "guest";
  }

  // Проверка дубликата по transaction_id до создания события.
  if (txn_id.has_value() && !txn_id->empty()) {
    const auto existing_event_id =
        event_creation_handler_->get_event_id_from_transaction(
            requester, *txn_id, room_id);
    if (existing_event_id.has_value()) {
      const auto event_pos =
          pcp::federation::detail::stream_get_position_for_event(
              *store_, *existing_event_id);
      return {*existing_event_id, event_pos.stream};
    }
  }

  // До 5 повторных попыток при PartialStateConflictError (комната могла снять
  // частичное состояние и контекст события должен быть пересчитан).
  constexpr int kMaxRetries = 5;
  pcp::events::EventPtr result_event = nullptr;

  pcp::Json event_dict = {
      {"type", std::string(pcp::api::EventTypes::Member)},
      {"content", update_content},
      {"room_id", room_id},
      {"sender", requester.user_id},
      {"state_key", user_id},
      // Для обратной совместимости (устаревшее поле верхнего уровня события):
      {"membership", membership},
  };
  if (origin_server_ts.has_value()) {
    event_dict["origin_server_ts"] = *origin_server_ts;
  }

  for (int attempt = 0; attempt < kMaxRetries; ++attempt) {
    try {
      auto [event, unpersisted_context] =
          event_creation_handler_->create_event(
              requester,
              event_dict,
              txn_id,
              prev_event_ids,
              std::nullopt,
              state_event_ids,
              depth,
              require_consent,
              outlier,
              prev_state_events,
              delay_id);
      if (!event || !unpersisted_context) {
        throw pcp::api::SynapseError(
            500, "EventCreationHandler returned null event or context");
      }

      const auto context = unpersisted_context->persist(*event);
      if (!context) {
        throw pcp::api::SynapseError(
            500, "UnpersistedEventContext::persist returned null");
      }

      const pcp::types::StateFilter member_filter =
          pcp::types::StateFilter::from_types(
              {{std::string(pcp::api::EventTypes::Member), user_id}});
      const auto prev_state_ids = context->get_prev_state_ids(member_filter);
      const auto prev_it =
          prev_state_ids.find({std::string(pcp::api::EventTypes::Member), user_id});
      const std::optional<std::string> prev_member_event_id =
          prev_it != prev_state_ids.end()
              ? std::optional<std::string>(prev_it->second)
              : std::nullopt;

      std::vector<pcp::events::EventPersistencePair> events_and_context;
      events_and_context.emplace_back(event, context);

      {
        auto persist_span = pcp::logging::start_active_span("handle_new_client_event");
        result_event = event_creation_handler_->handle_new_client_event(
            requester,
            events_and_context,
            std::vector<pcp::types::UserID>{target},
            ratelimit);
      }

      if (event->membership() == pcp::api::Membership::LEAVE) {
        if (prev_member_event_id.has_value()) {
          const auto prev_member_event =
              store_->events_worker->get_event(*prev_member_event_id);
          if (prev_member_event &&
              prev_member_event->membership() == pcp::api::Membership::JOIN) {
            _user_left_room(target, room_id);
          }
        }
      }

      break;
    } catch (const pcp::api::PartialStateConflictError&) {
      if (attempt == kMaxRetries - 1) {
        throw;
      }
    }
  }

  if (!result_event) {
    throw pcp::api::SynapseError(
        500, "Failed to persist membership event after retries");
  }

  const auto stream_ordering = result_event->internal_metadata().stream_ordering();
  if (!stream_ordering.has_value()) {
    throw std::logic_error(
        "Result membership event is missing stream_ordering");
  }
  return {result_event->event_id(), *stream_ordering};
}

void RoomMemberHandler::copy_room_tags_and_direct_to_room(
    const std::string& old_room_id,
    const std::string& new_room_id,
    const std::string& user_id) {
  if (!store_ || !store_->account_data || !store_->tags) {
    return;
  }

  // Перенос отметки m.direct со старой комнаты на новую.
  const auto user_account_data =
      store_->account_data->get_global_account_data_for_user(user_id);
  const auto direct_it =
      user_account_data.find(std::string(pcp::api::AccountDataTypes::DIRECT));
  if (direct_it != user_account_data.end() && direct_it->second.is_object()) {
    pcp::Json direct_rooms = direct_it->second;
    for (auto& [key, room_id_list] : direct_rooms.items()) {
      if (!room_id_list.is_array()) {
        continue;
      }
      bool has_old = false;
      bool has_new = false;
      for (const auto& entry : room_id_list) {
        if (entry.is_string()) {
          const auto& room_str = entry.get_ref<const std::string&>();
          if (room_str == old_room_id) {
            has_old = true;
          } else if (room_str == new_room_id) {
            has_new = true;
          }
        }
      }
      if (has_old && !has_new) {
        room_id_list.push_back(new_room_id);
        if (account_data_handler_ != nullptr) {
          account_data_handler_->add_account_data_for_user(
              user_id,
              std::string(pcp::api::AccountDataTypes::DIRECT),
              direct_rooms);
        } else {
          store_->account_data->add_account_data_for_user(
              user_id,
              std::string(pcp::api::AccountDataTypes::DIRECT),
              direct_rooms);
        }
        break;
      }
    }
  }

  // Перенос тегов комнаты со старой комнаты на новую.
  const auto room_tags = store_->tags->get_tags_for_room(user_id, old_room_id);
  for (const auto& [tag, tag_content] : room_tags) {
    if (account_data_handler_ != nullptr) {
      account_data_handler_->add_tag_to_room(
          user_id, new_room_id, tag, tag_content);
    } else {
      store_->tags->add_tag_to_room(user_id, new_room_id, tag, tag_content);
    }
  }
}

std::pair<std::string, std::int64_t> RoomMemberHandler::update_membership(
    const pcp::types::Requester& requester,
    const pcp::types::UserID& target,
    const std::string& room_id,
    const std::string& action,
    const std::optional<std::string>& txn_id,
    std::vector<std::string> remote_room_hosts,
    const std::optional<pcp::Json>& third_party_signed,
    bool ratelimit,
    const std::optional<pcp::Json>& content,
    bool new_room,
    bool require_consent,
    bool outlier,
    const std::optional<std::vector<std::string>>& prev_event_ids,
    const std::optional<std::vector<std::string>>& state_event_ids,
    std::optional<std::int64_t> depth,
    std::optional<std::int64_t> origin_server_ts,
    const std::optional<std::vector<std::string>>& prev_state_events,
    const std::optional<std::string>& delay_id) {
  const auto rl_requester = to_ratelimit_requester(requester);

  if (ratelimit) {
    if (action == pcp::api::Membership::JOIN) {
      // Ограничиваем только новые входы, чтобы не блокировать обновления профиля
      // уже состоящего в комнате пользователя.
      std::optional<std::string> current_membership;
      if (store_ && store_->roommember) {
        auto [mem, _] =
            store_->roommember->get_local_current_membership_for_user_in_room(
                requester.user_id, room_id);
        current_membership = mem;
      }
      if (!current_membership.has_value() ||
          *current_membership != pcp::api::Membership::JOIN) {
        if (join_rate_limiter_local_) {
          join_rate_limiter_local_->ratelimit(rl_requester);
        }
        if (join_rate_per_room_limiter_) {
          join_rate_per_room_limiter_->ratelimit(
              rl_requester, room_id, std::nullopt, std::nullopt, false);
        }
      }
    } else if (action == pcp::api::Membership::INVITE) {
      ratelimit_invite(requester, room_id, target.to_string());
    }
  }

  if (action == pcp::api::Membership::INVITE && requester.shadow_banned) {
    // Случайная задержка для затруднения автоматизированного перебора теневого бана.
    const int delay_sec = random_int_inclusive(1, 10);
    if (clock_ != nullptr) {
      clock_->sleep(static_cast<double>(delay_sec));
    } else {
      std::this_thread::sleep_for(std::chrono::seconds(delay_sec));
    }
    throw pcp::api::ShadowBanError();
  }

  // Сначала ограничиваем параллелизм запросов от сервисов приложений (до 10 на AS),
  // затем линеаризуем все изменения членства по комнате.
  std::optional<pcp::util::Linearizer::Guard> as_guard;
  if (requester.app_service_id.has_value()) {
    as_guard.emplace(member_as_limiter_.queue(*requester.app_service_id));
  }
  auto room_guard = member_linearizer_.queue(room_id);

  std::shared_ptr<void> worker_lock;
  if (worker_lock_handler_ != nullptr) {
    worker_lock = worker_lock_handler_->acquire_read_write_lock(
        pcp::storage::controllers::NEW_EVENT_DURING_PURGE_LOCK_NAME,
        room_id,
        /*write=*/false);
  } else {
    auto read_guard = fallback_rw_lock_.read(
        std::string(pcp::storage::controllers::NEW_EVENT_DURING_PURGE_LOCK_NAME) +
        ":" + room_id);
    worker_lock = std::make_shared<pcp::util::ReadWriteLock::ReadGuard>(
        std::move(read_guard));
  }

  auto span = pcp::logging::start_active_span("update_membership_locked");
  return update_membership_locked(
      requester,
      target,
      room_id,
      action,
      txn_id,
      std::move(remote_room_hosts),
      third_party_signed,
      ratelimit,
      content,
      new_room,
      require_consent,
      outlier,
      prev_event_ids,
      state_event_ids,
      depth,
      origin_server_ts,
      prev_state_events,
      delay_id);
}

std::pair<std::string, std::int64_t>
RoomMemberHandler::update_membership_locked(
    const pcp::types::Requester& requester,
    const pcp::types::UserID& target,
    const std::string& room_id,
    const std::string& action,
    const std::optional<std::string>& txn_id,
    std::vector<std::string> remote_room_hosts,
    const std::optional<pcp::Json>& third_party_signed,
    bool ratelimit,
    const std::optional<pcp::Json>& content,
    bool new_room,
    bool require_consent,
    bool outlier,
    const std::optional<std::vector<std::string>>& prev_event_ids,
    const std::optional<std::vector<std::string>>& state_event_ids,
    std::optional<std::int64_t> depth,
    std::optional<std::int64_t> origin_server_ts,
    const std::optional<std::vector<std::string>>& prev_state_events,
    const std::optional<std::string>& delay_id) {
  const bool content_specified = content.has_value() && !content->empty();
  pcp::Json event_content =
      (content.has_value() && content->is_object()) ? *content : pcp::Json::object();

  // Разрешаем серверному пользователю server_notices задавать профиль на уровне комнаты.
  const bool is_requester_server_notices_user =
      server_notices_mxid_.has_value() &&
      requester.user_id == *server_notices_mxid_;

  // Запрос может быть инициирован самим сервером (puppeting), тогда проверки
  // статуса приостановки аккаунта обходятся.
  const bool request_by_server =
      requester.authenticated_entity == server_name_;

  if (!request_by_server) {
    bool requester_suspended = false;
    if (store_ && store_->registration) {
      requester_suspended =
          store_->registration->get_user_suspended_status(requester.user_id);
    }
    if (action == pcp::api::Membership::INVITE && requester_suspended) {
      throw pcp::api::SynapseError(
          403,
          "Sending invites while account is suspended is not allowed.",
          pcp::api::Codes::USER_ACCOUNT_SUSPENDED);
    }

    bool target_suspended = requester_suspended;
    if (target.to_string() != requester.user_id) {
      target_suspended =
          (store_ && store_->registration)
              ? store_->registration->get_user_suspended_status(target.to_string())
              : false;
    }

    if (action == pcp::api::Membership::JOIN && target_suspended) {
      throw pcp::api::SynapseError(
          403,
          "Joining rooms while account is suspended is not allowed.",
          pcp::api::Codes::USER_ACCOUNT_SUSPENDED);
    }
    if (action == pcp::api::Membership::KNOCK && target_suspended) {
      throw pcp::api::SynapseError(
          403,
          "Knocking on rooms while account is suspended is not allowed.",
          pcp::api::Codes::USER_ACCOUNT_SUSPENDED);
    }
  }

  // Удаляем профильные данные для пер-комнатных профилей, если они запрещены,
  // либо для shadow-banned пользователей (глобальный профиль добавится ниже).
  if ((!allow_per_room_profiles_ && !is_requester_server_notices_user) ||
      requester.shadow_banned) {
    event_content.erase(std::string(pcp::api::EventContentFields::MEMBERSHIP_DISPLAYNAME));
    event_content.erase(std::string(pcp::api::EventContentFields::MEMBERSHIP_AVATAR_URL));
  }

  // Валидация ограничений длины displayname и avatar_url.
  const auto displayname_opt = get_content_string(
      event_content, pcp::api::EventContentFields::MEMBERSHIP_DISPLAYNAME);
  if (displayname_opt.has_value() &&
      displayname_opt->size() > MAX_DISPLAYNAME_LEN) {
    throw pcp::api::SynapseError(
        400,
        "Displayname is too long (max " + std::to_string(MAX_DISPLAYNAME_LEN) +
            ")",
        pcp::api::Codes::BAD_JSON);
  }

  const auto avatar_url_opt = get_content_string(
      event_content, pcp::api::EventContentFields::MEMBERSHIP_AVATAR_URL);
  if (avatar_url_opt.has_value() &&
      avatar_url_opt->size() > MAX_AVATAR_URL_LEN) {
    throw pcp::api::SynapseError(
        400,
        "Avatar URL is too long (max " + std::to_string(MAX_AVATAR_URL_LEN) +
            ")",
        pcp::api::Codes::BAD_JSON);
  }

  // Проверка допустимости размера и MIME-типа аватара (если передано ненулевое значение).
  const auto avatar_it = event_content.find(
      std::string(pcp::api::EventContentFields::MEMBERSHIP_AVATAR_URL));
  if (avatar_it != event_content.end() && !avatar_it->is_null()) {
    if (avatar_it->is_string() && profile_handler_ != nullptr) {
      if (!profile_handler_->check_avatar_size_and_mime_type(
              avatar_it->get<std::string>())) {
        throw pcp::api::SynapseError(
            403, "This avatar is not allowed", pcp::api::Codes::FORBIDDEN);
      }
    }
  }

  // Поле join_authorised_via_users_server не должно приниматься от клиента.
  event_content.erase(
      std::string(pcp::api::EventContentFields::AUTHORISING_USER));

  std::string effective_membership_state = action;
  if (action == "kick" || action == "unban") {
    effective_membership_state = std::string(pcp::api::Membership::LEAVE);
  }

  if (!pcp::api::Membership::is_valid(effective_membership_state)) {
    throw pcp::api::SynapseError(400, "Invalid membership key");
  }

  // Добавление данных глобального профиля, если они не указаны явно.
  if (membership_types_to_include_profile_data_in_.contains(
          effective_membership_state)) {
    MemberProfileHandlerInterface* profile = profile_handler_;
    auto get_dn = [&]() -> std::optional<std::string> {
      if (profile != nullptr) {
        return profile->get_displayname(target);
      }
      if (store_ && store_->profile) {
        return store_->profile->get_profile_displayname(target);
      }
      return std::nullopt;
    };
    auto get_av = [&]() -> std::optional<std::string> {
      if (profile != nullptr) {
        return profile->get_avatar_url(target);
      }
      if (store_ && store_->profile) {
        return store_->profile->get_profile_avatar_url(target);
      }
      return std::nullopt;
    };
    try {
      if (!event_content.contains(
              std::string(pcp::api::EventContentFields::MEMBERSHIP_DISPLAYNAME))) {
        if (auto dn = get_dn(); dn.has_value()) {
          event_content[std::string(
              pcp::api::EventContentFields::MEMBERSHIP_DISPLAYNAME)] = *dn;
        }
      }
      if (!event_content.contains(std::string(
              pcp::api::EventContentFields::MEMBERSHIP_AVATAR_URL))) {
        if (auto av = get_av(); av.has_value()) {
          event_content[std::string(
              pcp::api::EventContentFields::MEMBERSHIP_AVATAR_URL)] = *av;
        }
      }
    } catch (const std::exception& e) {
      member_logger()->info(
          "Failed to get profile information for " + target.to_string() + ": " +
          e.what());
    }
  }

  // Если вход сопровождается сторонней подписью, обмениваем 3PID-приглашение
  // на обычное приглашение до обработки входа.
  if (third_party_signed.has_value()) {
    if (!federation_handler_) {
      throw pcp::api::SynapseError(
          500, "FederationHandler is not configured for 3PID invite exchange");
    }
    if (!third_party_signed->is_object() ||
        !third_party_signed->contains("sender") ||
        !(*third_party_signed)["sender"].is_string()) {
      throw pcp::api::SynapseError(
          400, "Invalid third_party_signed payload",
          pcp::api::Codes::BAD_JSON);
    }
    federation_handler_->exchange_third_party_invite(
        (*third_party_signed)["sender"].get<std::string>(),
        target.to_string(),
        room_id,
        *third_party_signed);
  }

  // Проверка блокировки комнаты на локальном сервере (кроме leave/ban).
  if (effective_membership_state != pcp::api::Membership::LEAVE &&
      effective_membership_state != pcp::api::Membership::BAN) {
    if (store_ && store_->room && store_->room->is_room_blocked(room_id)) {
      throw pcp::api::SynapseError(
          403, "This room has been blocked on this server");
    }
  }

  // Проверки, специфичные для приглашения (invite).
  if (effective_membership_state == pcp::api::Membership::INVITE) {
    const std::string target_id = target.to_string();

    // Запрещаем приглашать служебные идентификаторы сервера.
    const std::string& room_mgmt_mxid =
        config_->serverannouncements.room_management_mxid;
    if ((server_notices_mxid_.has_value() &&
         target_id == *server_notices_mxid_) ||
        (!room_mgmt_mxid.empty() && target_id == room_mgmt_mxid)) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::FORBIDDEN, "Cannot invite this user");
    }

    std::optional<pcp::module_api::SpamErrorPair> block_invite_result;

    bool is_requester_admin = false;
    if ((server_notices_mxid_.has_value() &&
         requester.user_id == *server_notices_mxid_) ||
        (!room_mgmt_mxid.empty() && requester.user_id == room_mgmt_mxid &&
         request_by_server)) {
      // Разрешаем встроенным служебным идентификаторам сервера управлять приглашениями.
      is_requester_admin = true;
    } else if (auth_ != nullptr) {
      is_requester_admin =
          auth_->is_server_admin(to_auth_requester(requester));
    } else if (store_ && store_->registration) {
      is_requester_admin =
          store_->registration->is_server_admin(requester.user_id);
    }

    if (!is_requester_admin) {
      if (config_->server.block_non_admin_invites) {
        member_logger()->info(
            "Blocking invite: user is not admin and non-admin invites disabled");
        block_invite_result = pcp::module_api::SpamErrorPair{
            pcp::api::ErrorCode::FORBIDDEN, pcp::Json::object()};
      }

      if (spam_checker_callbacks_ != nullptr) {
        const auto spam_check =
            spam_checker_callbacks_->user_may_invite(
                requester.user_id, target_id, room_id);
        if (auto spam_err = extract_spam_error(spam_check);
            spam_err.has_value()) {
          member_logger()->info("Blocking invite due to spam checker");
          block_invite_result = std::move(spam_err);
        }
      }
    }

    if (block_invite_result.has_value()) {
      throw pcp::api::SynapseError(
          403,
          "Invites have been disabled on this server",
          block_invite_result->first,
          block_invite_result->second);
    }

    // Правила, зависящие от приглашаемого пользователя. Администраторы и
    // служебные идентификаторы сервера их обходят.
    if (!is_requester_admin) {
      if (is_mine_id(target_id) && store_ && store_->registration) {
        const auto target_info = store_->registration->get_user_by_id(target_id);
        if (target_info.has_value() && target_info->is_deactivated) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::FORBIDDEN,
              "Cannot invite a deactivated user",
              pcp::api::Codes::FORBIDDEN);
        }
      }

      if (store_ && store_->account_data) {
        const auto invite_config =
            store_->account_data->get_invite_config_for_user(target_id);
        if (invite_config &&
            invite_config->get_invite_rule(requester.user_id) ==
                pcp::push::InviteRule::Block) {
          member_logger()->info(
              "Automatically rejecting invite from " + requester.user_id +
              " due to the invite filtering rules of " + target_id);
          throw pcp::api::SynapseError(
              403,
              "You are not permitted to invite this user.",
              pcp::api::Codes::INVITE_BLOCKED);
        }
      }
    }
  }

  // Если prev_event_ids переданы явно, сразу переходим к локальному обновлению членства.
  if (prev_event_ids.has_value()) {
    return _local_membership_update(
        requester,
        target,
        room_id,
        effective_membership_state,
        prev_event_ids,
        state_event_ids,
        depth,
        txn_id,
        ratelimit,
        event_content,
        require_consent,
        outlier,
        origin_server_ts,
        prev_state_events,
        delay_id);
  }

  if (!store_ || !state_handler_) {
    throw pcp::api::SynapseError(
        500, "DataStore or StateHandler is not configured");
  }

  // Определяем версию комнаты (если известна) для выбора формата extremities.
  bool is_state_dags = false;
  try {
    const auto room_version = store_->room->get_room_version(room_id);
    is_state_dags = room_version.msc4242_state_dags;
  } catch (const pcp::api::NotFoundError&) {
  } catch (const pcp::api::UnsupportedRoomVersionError&) {
  }

  std::vector<std::string> latest_event_ids;
  if (is_state_dags) {
    const auto extremities = store_->federation->get_state_dag_extremities(room_id);
    latest_event_ids.assign(extremities.begin(), extremities.end());
  } else {
    latest_event_ids = store_->federation->get_prev_events_for_room(room_id);
  }

  const bool is_partial_state_room =
      store_->room->is_partial_state_room(room_id);
  const auto partial_state_before_join =
      state_handler_->compute_state_after_events(
          room_id, latest_event_ids, std::nullopt, /*await_full_state=*/false);
  // is_partial_state_room также показывает, является ли partial_state_before_join частичным.

  const bool is_host_in_room = _is_host_in_room(partial_state_before_join);

  // Если пользователь сам выходит из комнаты, в которой есть наш сервер, проверяем,
  // не отклоняет ли он подозрительное out-of-band приглашение, которое нельзя
  // корректно покинуть обычным событием leave.
  if (effective_membership_state == pcp::api::Membership::LEAVE &&
      is_host_in_room && requester.user() == target) {
    const auto oob_invite = _get_out_of_band_invite(target.to_string(), room_id);
    if (oob_invite &&
        !_can_leave_with_room_event(target.to_string(), room_id,
                                    partial_state_before_join, latest_event_ids,
                                    *oob_invite)) {
      member_logger()->info(
          target.to_string() + " rejects out-of-band invite " +
          oob_invite->event_id() + " to " + room_id + " from " +
          oob_invite->sender() + " out of band, as the room state doesn't let them leave");
      return remote_reject_invite(
          oob_invite->event_id(), txn_id, requester, event_content);
    }
  }

  // Если наш сервер не состоит в комнате, состояние комнаты недоступно.
  if (is_host_in_room) {
    const auto old_it = partial_state_before_join.find(
        {std::string(pcp::api::EventTypes::Member), target.to_string()});
    if (old_it != partial_state_before_join.end() && !old_it->second.empty()) {
      const auto old_state = store_->events_worker->get_event(
          old_it->second,
          pcp::events::EventRedactBehaviour::redact,
          /*get_prev_content=*/false,
          /*allow_rejected=*/false,
          /*allow_none=*/true);
      const std::optional<std::string> old_membership =
          old_state ? old_state->membership() : std::nullopt;

      if (action == "unban" &&
          (!old_membership.has_value() ||
           *old_membership != pcp::api::Membership::BAN)) {
        throw pcp::api::SynapseError(
            403,
            "Cannot unban user who was not banned (membership=" +
                (old_membership.has_value() ? *old_membership : std::string("None")) +
                ")",
            pcp::api::Codes::BAD_STATE);
      }
      if (old_membership.has_value() &&
          *old_membership == pcp::api::Membership::BAN &&
          action != pcp::api::Membership::BAN && action != "unban" &&
          action != pcp::api::Membership::LEAVE) {
        throw pcp::api::SynapseError(
            403,
            "Cannot " + action + " user who was banned",
            pcp::api::Codes::BAD_STATE);
      }

      if (old_state) {
        const bool same_content =
            json_objects_equal(event_content, old_state->content());
        const bool same_membership =
            old_membership.has_value() &&
            *old_membership == effective_membership_state;
        const bool same_sender = requester.user_id == old_state->sender();
        if (same_sender && same_membership && same_content) {
          const auto stream_ordering =
              old_state->internal_metadata().stream_ordering();
          if (!stream_ordering.has_value()) {
            throw std::logic_error(
                "Deduplicated membership event missing stream_ordering");
          }
          return {old_state->event_id(), *stream_ordering};
        }
      }

      if (old_membership.has_value() &&
          (*old_membership == pcp::api::Membership::BAN ||
           *old_membership == pcp::api::Membership::LEAVE) &&
          action == "kick") {
        throw pcp::api::AuthError(403, "The target user is not in the room");
      }

      // Не разрешаем отклонять приглашение в комнату серверных уведомлений,
      // но покинуть её после входа пользователь может.
      if (old_membership.has_value() &&
          *old_membership == pcp::api::Membership::INVITE &&
          effective_membership_state == pcp::api::Membership::LEAVE) {
        if (store_->roommember->is_server_notice_room(room_id)) {
          throw pcp::api::SynapseError(
              pcp::api::HttpStatus::FORBIDDEN,
              "You cannot reject this invite",
              pcp::api::Codes::CANNOT_LEAVE_SERVER_NOTICE_ROOM);
        }
      }
    } else if (action == "kick") {
      throw pcp::api::AuthError(403, "The target user is not in the room");
    }
  }

  bool rejecting_local_invite = false;
  std::optional<std::vector<std::string>> effective_prev_state_events =
      prev_state_events;

  if (effective_membership_state == pcp::api::Membership::JOIN) {
    if (requester.is_guest) {
      if (!_can_guest_join(partial_state_before_join)) {
        throw pcp::api::AuthError(403, "Guest access not allowed");
      }
    }

    // Проверяем, является ли инициатор администратором (обход spam-checker).
    bool bypass_spam_checker = false;
    if (server_notices_mxid_.has_value() &&
        requester.user_id == *server_notices_mxid_) {
      bypass_spam_checker = true;
    } else if (auth_ != nullptr) {
      bypass_spam_checker =
          auth_->is_server_admin(to_auth_requester(requester));
    } else if (store_->registration) {
      bypass_spam_checker =
          store_->registration->is_server_admin(requester.user_id);
    }

    auto inviter = _get_inviter(target.to_string(), room_id);
    if (!bypass_spam_checker && !new_room &&
        spam_checker_callbacks_ != nullptr) {
      const auto spam_check = spam_checker_callbacks_->user_may_join_room(
          target.to_string(), room_id, inviter.has_value());
      if (auto spam_err = extract_spam_error(spam_check);
          spam_err.has_value()) {
        throw pcp::api::SynapseError(
            403,
            "Not allowed to join this room",
            spam_err->first,
            spam_err->second);
      }
    }

    // Проверяем, требуется ли удалённый join вместо локального.
    auto [remote_join, resolved_hosts] = _should_perform_remote_join(
        target.to_string(),
        room_id,
        remote_room_hosts,
        event_content,
        is_partial_state_room,
        is_host_in_room,
        partial_state_before_join);

    if (remote_join) {
      if (ratelimit) {
        const auto rl_requester = to_ratelimit_requester(requester);
        if (join_rate_limiter_remote_) {
          join_rate_limiter_remote_->ratelimit(rl_requester);
        }
        if (join_rate_per_room_limiter_) {
          join_rate_per_room_limiter_->ratelimit(
              rl_requester, room_id, std::nullopt, std::nullopt, false);
        }
      }

      inviter = _get_inviter(target.to_string(), room_id);
      if (inviter.has_value() && !is_mine(*inviter)) {
        resolved_hosts.push_back(inviter->domain);
      }

      event_content["membership"] = std::string(pcp::api::Membership::JOIN);

      try {
        auto resolve_profile = [&](const pcp::types::UserID& u,
                                   bool is_avatar) -> std::optional<std::string> {
          if (profile_handler_ != nullptr) {
            return is_avatar ? profile_handler_->get_avatar_url(u)
                             : profile_handler_->get_displayname(u);
          }
          if (store_ && store_->profile) {
            return is_avatar ? store_->profile->get_profile_avatar_url(u)
                             : store_->profile->get_profile_displayname(u);
          }
          return std::nullopt;
        };
        if (!content_specified) {
          const auto dn = resolve_profile(target, false);
          const auto av = resolve_profile(target, true);
          event_content[std::string(
              pcp::api::EventContentFields::MEMBERSHIP_DISPLAYNAME)] =
              dn.has_value() ? pcp::Json(*dn) : pcp::Json(nullptr);
          event_content[std::string(
              pcp::api::EventContentFields::MEMBERSHIP_AVATAR_URL)] =
              av.has_value() ? pcp::Json(*av) : pcp::Json(nullptr);
        }
      } catch (const std::exception& e) {
        member_logger()->info(
            "Failed to get profile information while processing remote join for " +
            target.to_string() + ": " + e.what());
      }

      if (requester.is_guest) {
        event_content["kind"] = "guest";
      }

      return _remote_join(
          requester, resolved_hosts, room_id, target, event_content);
    }
  } else if (effective_membership_state == pcp::api::Membership::LEAVE) {
    if (!is_host_in_room) {
      const auto [current_membership_type, current_membership_event_id] =
          store_->roommember->get_local_current_membership_for_user_in_room(
              target.to_string(), room_id);

      if (!current_membership_type.has_value() ||
          !current_membership_event_id.has_value()) {
        member_logger()->info(
            target.to_string() + " sent a leave request to " + room_id +
            ", but that is not an active room on this server, or there is no pending invite or knock");
        throw pcp::api::SynapseError(404, "Not a known room");
      }

      if (*current_membership_type == pcp::api::Membership::INVITE) {
        const auto invite =
            store_->events_worker->get_event(*current_membership_event_id);
        member_logger()->info(target.to_string() + " rejects invite to " +
                              room_id + " from " + invite->sender());

        if (!is_mine_id(invite->sender())) {
          // Отправляем отклонение на сервер пригласившего (с фолбэком на локальное событие).
          return remote_reject_invite(
              invite->event_id(), txn_id, requester, event_content);
        }

        // Пригласивший был на нашем сервере, но уже вышел: продолжаем обычным путём.
        rejecting_local_invite = true;

        // Из-за агрессивной очистки event_forward_extremities может не остаться
        // forward extremities; подвешиваем leave прямо к событию invite (issue #7139).
        if (latest_event_ids.empty()) {
          latest_event_ids = {invite->event_id()};
          if (invite->room_version().msc4242_state_dags &&
              !effective_prev_state_events.has_value()) {
            effective_prev_state_events =
                std::vector<std::string>{invite->event_id()};
          }
        }
      } else if (*current_membership_type == pcp::api::Membership::KNOCK) {
        const auto knock =
            store_->events_worker->get_event(*current_membership_event_id);
        return remote_rescind_knock(
            knock->event_id(), txn_id, requester, event_content);
      } else if (*current_membership_type == pcp::api::Membership::LEAVE) {
        const auto leave =
            store_->events_worker->get_event(*current_membership_event_id);
        pcp::Json expected_content = event_content;
        expected_content["membership"] =
            std::string(pcp::api::Membership::LEAVE);
        if (leave->sender() == requester.user_id &&
            json_objects_equal(leave->content(), expected_content)) {
          const auto stream_ordering =
              leave->internal_metadata().stream_ordering();
          if (!stream_ordering.has_value()) {
            throw std::logic_error(
                "Deduplicated leave event missing stream_ordering");
          }
          return {leave->event_id(), *stream_ordering};
        }
      }
    }
  } else if (effective_membership_state == pcp::api::Membership::KNOCK) {
    if (!is_host_in_room) {
      event_content["membership"] = std::string(pcp::api::Membership::KNOCK);

      try {
        auto resolve_profile = [&](const pcp::types::UserID& u,
                                   bool is_avatar) -> std::optional<std::string> {
          if (profile_handler_ != nullptr) {
            return is_avatar ? profile_handler_->get_avatar_url(u)
                             : profile_handler_->get_displayname(u);
          }
          if (store_ && store_->profile) {
            return is_avatar ? store_->profile->get_profile_avatar_url(u)
                             : store_->profile->get_profile_displayname(u);
          }
          return std::nullopt;
        };
        if (!event_content.contains(std::string(
                pcp::api::EventContentFields::MEMBERSHIP_DISPLAYNAME))) {
          if (auto dn = resolve_profile(target, false); dn.has_value()) {
            event_content[std::string(
                pcp::api::EventContentFields::MEMBERSHIP_DISPLAYNAME)] = *dn;
          }
        }
        if (!event_content.contains(std::string(
                pcp::api::EventContentFields::MEMBERSHIP_AVATAR_URL))) {
          if (auto av = resolve_profile(target, true); av.has_value()) {
            event_content[std::string(
                pcp::api::EventContentFields::MEMBERSHIP_AVATAR_URL)] = *av;
          }
        }
      } catch (const std::exception& e) {
        member_logger()->info(
            "Failed to get profile information while processing remote knock for " +
            target.to_string() + ": " + e.what());
      }

      return remote_knock(
          requester, remote_room_hosts, room_id, target, event_content);
    }
  }

  // Событие можно построить только в комнате, в которой состоит наш сервер, либо
  // поверх приглашения от нашего пользователя.
  if (!is_host_in_room && !rejecting_local_invite) {
    throw pcp::api::UnstableSpecAuthError(
        403,
        requester.user_id + " not in room " + room_id + ".",
        pcp::api::Codes::NOT_JOINED);
  }

  return _local_membership_update(
      requester,
      target,
      room_id,
      effective_membership_state,
      latest_event_ids,
      state_event_ids,
      depth,
      txn_id,
      ratelimit,
      event_content,
      require_consent,
      outlier,
      origin_server_ts,
      effective_prev_state_events,
      delay_id);
}

pcp::events::EventPtr RoomMemberHandler::_get_out_of_band_invite(
    const std::string& user_id, const std::string& room_id) {
  if (!store_ || !store_->roommember || !store_->events_worker) {
    return nullptr;
  }
  const auto [membership, member_event_id] =
      store_->roommember->get_local_current_membership_for_user_in_room(
          user_id, room_id);
  if (!membership.has_value() ||
      *membership != pcp::api::Membership::INVITE ||
      !member_event_id.has_value()) {
    return nullptr;
  }

  const auto invite = store_->events_worker->get_event(
      *member_event_id,
      pcp::events::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true);
  if (!invite ||
      !invite->internal_metadata().is_out_of_band_membership()) {
    return nullptr;
  }
  return invite;
}

bool RoomMemberHandler::_can_leave_with_room_event(
    const std::string& user_id,
    const std::string& room_id,
    const pcp::types::StateMap<std::string>& state_ids,
    const std::vector<std::string>& prev_event_ids,
    const pcp::events::EventBase& oob_invite) {
  if (!store_ || !store_->events_worker) {
    return false;
  }

  const auto state_it =
      state_ids.find({std::string(pcp::api::EventTypes::Member), user_id});
  if (state_it != state_ids.end() && !state_it->second.empty()) {
    const auto state_member_event = store_->events_worker->get_event(
        state_it->second,
        pcp::events::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        /*allow_none=*/true);
    if (state_member_event && state_member_event->membership().has_value()) {
      const auto& mem = *state_member_event->membership();
      if (mem == pcp::api::Membership::JOIN ||
          mem == pcp::api::Membership::INVITE ||
          mem == pcp::api::Membership::KNOCK) {
        return true;
      }
    }
  }

  // Leave пройдёт авторизацию, только если out-of-band приглашение разрешено
  // состоянием комнаты (тогда EventBuilder добавит его в auth_events).
  if (event_auth_handler_ != nullptr) {
    return event_auth_handler_->is_membership_allowed_by_state(
        oob_invite.event_id(), room_id, prev_event_ids);
  }
  return false;
}

void RoomMemberHandler::check_for_any_membership_in_room(
    const std::string& user_id, const std::string& room_id) {
  if (!store_) {
    throw pcp::api::SynapseError(500, "DataStore is not initialized");
  }

  // Синтетическое членство в комнатах серверных объявлений также считается.
  if (store_->announcements) {
    const auto announcement_rooms =
        store_->announcements->get_server_announcement_room_ids_for_user(user_id);
    if (announcement_rooms.contains(room_id)) {
      return;
    }
  }

  const auto [membership, member_event_id] =
      store_->roommember->get_local_current_membership_for_user_in_room(
          user_id, room_id);
  if (!membership.has_value() && !member_event_id.has_value()) {
    throw pcp::api::AuthError(
        403, "User " + user_id + " has no membership in room " + room_id);
  }
}

std::pair<bool, std::vector<std::string>>
RoomMemberHandler::_should_perform_remote_join(
    const std::string& user_id,
    const std::string& room_id,
    std::vector<std::string> remote_room_hosts,
    pcp::Json& content,
    bool is_partial_state_room,
    bool is_host_in_room,
    const pcp::types::StateMap<std::string>& partial_state_before_join) {
  auto span = pcp::logging::start_active_span("_should_perform_remote_join");

  // Если наш сервер не состоит в комнате, сразу требуется удалённый join.
  if (!is_host_in_room) {
    return {true, std::move(remote_room_hosts)};
  }

  std::optional<std::string> previous_membership;
  const auto prev_it = partial_state_before_join.find(
      {std::string(pcp::api::EventTypes::Member), user_id});
  if (prev_it != partial_state_before_join.end() && !prev_it->second.empty()) {
    if (store_ && store_->events_worker) {
      const auto prev_member_event =
          store_->events_worker->get_event(prev_it->second);
      if (prev_member_event) {
        previous_membership = prev_member_event->membership();
      }
    }
  }

  pcp::logging::set_tag(
      std::string(pcp::logging::SynapseTags::RESULT_PREFIX) +
          "previous_membership",
      previous_membership.has_value() ? pcp::Json(*previous_membership)
                                      : pcp::Json(nullptr));

  // Если комната в частичном состоянии, а пользователь ещё не вошёл, используем
  // удалённый join, чтобы сервер с полным состоянием валидировал вход.
  if (is_partial_state_room &&
      (!previous_membership.has_value() ||
       *previous_membership != pcp::api::Membership::JOIN)) {
    return {true, std::move(remote_room_hosts)};
  }

  // Получаем версию комнаты.
  const auto room_version = store_->room->get_room_version(room_id);

  // Без restricted join rules всегда возможен локальный join.
  if (event_auth_handler_ == nullptr ||
      !event_auth_handler_->has_restricted_join_rules(
          partial_state_before_join, room_version)) {
    return {false, {}};
  }

  // Приглашённому или уже состоящему пользователю join выдаётся локально.
  if (previous_membership.has_value() &&
      (*previous_membership == pcp::api::Membership::JOIN ||
       *previous_membership == pcp::api::Membership::INVITE)) {
    return {false, {}};
  }

  // Все случаи partial state обработаны выше, состояние комнаты полное.
  const auto& state_before_join = partial_state_before_join;

  std::vector<std::string> state_event_ids;
  state_event_ids.reserve(state_before_join.size());
  for (const auto& [_, event_id] : state_before_join) {
    state_event_ids.push_back(event_id);
  }

  const auto event_map =
      store_->events_worker->get_events(state_event_ids);
  pcp::types::StateMap<pcp::events::EventPtr> current_state;
  for (const auto& [state_key, event_id] : state_before_join) {
    const auto it = event_map.find(event_id);
    if (it != event_map.end() && it->second != nullptr) {
      current_state.emplace(state_key, it->second);
    }
  }

  if (current_state.size() < state_before_join.size()) {
    member_logger()->warning(
        "Some events from state_before_join were not found in event_map");
  }

  const auto users_who_can_invite =
      get_users_which_can_issue_invite(current_state);
  std::set<std::string> servers_that_can_issue_invite =
      get_servers_from_users(users_who_can_invite);

  pcp::logging::set_tag(
      std::string(pcp::logging::SynapseTags::RESULT_PREFIX) +
          "servers_that_can_issue_invite",
      pcp::util::shortstr(servers_that_can_issue_invite));

  // Если локальный сервер не может выдавать приглашения, выполняем удалённый join
  // через серверы, пользователи которых имеют достаточные права.
  if (!servers_that_can_issue_invite.contains(hostname_)) {
    return {true,
            std::vector<std::string>(servers_that_can_issue_invite.begin(),
                                     servers_that_can_issue_invite.end())};
  }

  // Проверяем, разрешён ли доступ пользователю через его членство в разрешённой комнате.
  try {
    event_auth_handler_->check_restricted_join_rules(
        state_before_join, room_version, user_id, previous_membership);
  } catch (const pcp::api::SynapseError& e) {
    if (e.errcode == pcp::api::Codes::UNABLE_AUTHORISE_JOIN) {
      servers_that_can_issue_invite.erase(hostname_);
      return {true,
              std::vector<std::string>(servers_that_can_issue_invite.begin(),
                                       servers_that_can_issue_invite.end())};
    }
    throw;
  }

  // Для локального restricted join указываем авторизующего пользователя.
  if (!content.is_object()) {
    content = pcp::Json::object();
  }
  content[std::string(pcp::api::EventContentFields::AUTHORISING_USER)] =
      event_auth_handler_->get_user_which_could_invite(room_id,
                                                       state_before_join);

  return {false, {}};
}

void RoomMemberHandler::transfer_room_state_on_room_upgrade(
    const std::string& old_room_id, const std::string& room_id) {
  member_logger()->info("Transferring room state from " + old_room_id + " to " +
                        room_id);

  if (!store_ || !store_->roommember || !store_->room) {
    return;
  }

  // Копируем пользовательское состояние (теги, m.direct, push-правила) для всех
  // локальных пользователей старой комнаты.
  const auto local_users =
      store_->roommember->get_local_users_in_room(old_room_id);
  copy_user_state_on_room_upgrade(old_room_id, room_id, local_users);

  // Если старая комната была опубликована в каталоге, переносим публикацию на новую.
  const auto old_room = store_->room->get_room(old_room_id);
  if (old_room.has_value() && old_room->first) {
    store_->room->set_room_is_public(old_room_id, false);
    store_->room->set_room_is_public(room_id, true);
  }

  // Переносим псевдонимы комнаты в каталоге на новую комнату.
  if (store_->directory) {
    store_->directory->update_aliases_for_room(old_room_id, room_id);
  }
}

void RoomMemberHandler::copy_user_state_on_room_upgrade(
    const std::string& old_room_id,
    const std::string& new_room_id,
    const std::vector<std::string>& user_ids) {
  member_logger()->debug(
      "Copying over room tags and push rules from " + old_room_id + " to " +
      new_room_id);

  for (const auto& user_id : user_ids) {
    try {
      copy_room_tags_and_direct_to_room(old_room_id, new_room_id, user_id);

      if (is_push_writer_) {
        if (store_ && store_->push_rules) {
          store_->push_rules->copy_push_rules_from_room_to_room_for_user(
              old_room_id, new_room_id, user_id);
        }
      } else {
        if (copy_push_client_) {
          (void)copy_push_client_(user_id, old_room_id, new_room_id, push_writer_);
        } else {
          member_logger()->warning(
              "Cannot copy push rules to " + push_writer_ +
              ": copy_push_client is not configured");
        }
      }
    } catch (const std::exception& e) {
      member_logger()->warning(
          "Error copying tags and/or push rules from rooms " + old_room_id +
          " to " + new_room_id + " for user " + user_id + ". Skipping...: " +
          e.what());
      continue;
    }
  }
}

void RoomMemberHandler::send_membership_event(
    const std::optional<pcp::types::Requester>& requester_in,
    const pcp::events::EventPtr& event,
    const std::shared_ptr<pcp::events::EventContext>& context,
    bool ratelimit) {
  if (!event || !context || !event_creation_handler_ || !store_) {
    throw pcp::api::SynapseError(
        500, "Invalid event, context, or unconfigured dependencies in send_membership_event");
  }

  const auto state_key_opt = event->get_state_key();
  if (!state_key_opt.has_value()) {
    throw pcp::api::SynapseError(
        400, "Membership event must have a state_key");
  }
  const auto target_user = pcp::types::UserID::from_string(*state_key_opt);
  const std::string& room_id = event->room_id();

  pcp::types::Requester requester;
  if (requester_in.has_value()) {
    requester = *requester_in;
    const auto sender = pcp::types::UserID::from_string(event->sender());
    if (sender != requester.user()) {
      throw pcp::api::SynapseError(
          400, "Sender must be same as requester");
    }
    if (!is_mine(sender)) {
      throw pcp::api::SynapseError(
          403, "Sender must be our own: " + sender.to_string());
    }
  } else {
    requester = pcp::types::create_requester(target_user);
  }

  const pcp::types::StateFilter guest_filter =
      pcp::types::StateFilter::from_types(
          {{std::string(pcp::api::EventTypes::GuestAccess), std::string("")}});
  const auto prev_state_ids = context->get_prev_state_ids(guest_filter);

  if (event->membership() == pcp::api::Membership::JOIN) {
    if (requester.is_guest) {
      if (!_can_guest_join(prev_state_ids)) {
        throw pcp::api::AuthError(403, "Guest access not allowed");
      }
    }
  }

  if (event->membership() != pcp::api::Membership::LEAVE &&
      event->membership() != pcp::api::Membership::BAN) {
    if (store_->room && store_->room->is_room_blocked(room_id)) {
      throw pcp::api::SynapseError(
          403, "This room has been blocked on this server");
    }
  }

  std::vector<pcp::events::EventPersistencePair> events_and_context;
  events_and_context.emplace_back(event, context);

  const auto result_event = event_creation_handler_->handle_new_client_event(
      requester,
      events_and_context,
      std::vector<pcp::types::UserID>{target_user},
      ratelimit);

  if (result_event && result_event->membership() == pcp::api::Membership::LEAVE) {
    const std::string event_state_key =
        result_event->get_state_key().value_or(std::string{});
    const pcp::types::StateFilter member_filter =
        pcp::types::StateFilter::from_types(
            {{std::string(pcp::api::EventTypes::Member), event_state_key}});
    const auto prev_members = context->get_prev_state_ids(member_filter);
    const auto it = prev_members.find(
        {std::string(pcp::api::EventTypes::Member), event_state_key});
    if (it != prev_members.end() && !it->second.empty()) {
      if (store_->events_worker) {
        const auto prev_member_event =
            store_->events_worker->get_event(it->second);
        if (prev_member_event &&
            prev_member_event->membership() == pcp::api::Membership::JOIN) {
          _user_left_room(target_user, room_id);
        }
      }
    }
  }
}

bool RoomMemberHandler::_can_guest_join(
    const pcp::types::StateMap<std::string>& partial_current_state_ids) {
  if (!store_ || !store_->events_worker) {
    return false;
  }
  const auto it = partial_current_state_ids.find(
      {std::string(pcp::api::EventTypes::GuestAccess), std::string("")});
  if (it == partial_current_state_ids.end() || it->second.empty()) {
    return false;
  }

  const auto guest_access_event = store_->events_worker->get_event(
      it->second,
      pcp::events::EventRedactBehaviour::redact,
      /*get_prev_content=*/false,
      /*allow_rejected=*/false,
      /*allow_none=*/true);
  if (!guest_access_event) {
    return false;
  }
  const auto value = get_content_string(
      guest_access_event->content(), pcp::api::EventContentFields::GUEST_ACCESS);
  return value.has_value() &&
         *value == pcp::api::GuestAccess::CAN_JOIN;
}

void RoomMemberHandler::kick_guest_users(
    const std::vector<pcp::events::EventPtr>& current_state) {
  for (const auto& member_event : current_state) {
    try {
      if (!member_event || member_event->type() != pcp::api::EventTypes::Member) {
        continue;
      }
      const auto state_key_opt = member_event->get_state_key();
      if (!state_key_opt.has_value() || !is_mine_id(*state_key_opt)) {
        continue;
      }
      const auto membership = member_event->membership();
      if (!membership.has_value() ||
          (*membership != pcp::api::Membership::JOIN &&
           *membership != pcp::api::Membership::INVITE)) {
        continue;
      }
      const auto kind = get_content_string(member_event->content(), "kind");
      if (!kind.has_value() || *kind != "guest") {
        continue;
      }

      // Просим гостя самостоятельно выйти (local leave), не прибегая к кику по
      // уровням прав: так решение остаётся локальным для домашнего сервера гостя.
      const auto target_user = pcp::types::UserID::from_string(*state_key_opt);
      const auto requester = pcp::types::create_requester(
          target_user,
          std::nullopt,
          /*is_guest=*/true,
          {},
          false,
          std::nullopt,
          std::nullopt,
          server_name_);
      (void)update_membership(
          requester,
          target_user,
          member_event->room_id(),
          std::string(pcp::api::Membership::LEAVE),
          std::nullopt,
          {},
          std::nullopt,
          /*ratelimit=*/false,
          std::nullopt,
          /*new_room=*/false,
          /*require_consent=*/false);
    } catch (const std::exception& e) {
      member_logger()->error(std::string("Error kicking guest user: ") +
                             e.what());
    }
  }
}

std::pair<pcp::types::RoomID, std::vector<std::string>>
RoomMemberHandler::lookup_room_alias(
    const pcp::types::RoomAlias& room_alias) {
  std::optional<MemberRoomAliasMapping> mapping;
  if (directory_handler_ != nullptr) {
    mapping = directory_handler_->get_association(room_alias);
  } else if (store_ && store_->directory) {
    auto store_mapping =
        store_->directory->get_association_from_room_alias(room_alias);
    if (store_mapping.has_value()) {
      mapping = MemberRoomAliasMapping{
          .room_id = store_mapping->room_id,
          .servers = store_mapping->servers,
      };
    }
  }

  if (!mapping.has_value()) {
    throw pcp::api::SynapseError(404, "No such room alias");
  }

  std::vector<std::string> servers = mapping->servers;
  // Сервер, владеющий псевдонимом, помещается в начало списка серверов.
  const auto it = std::find(servers.begin(), servers.end(), room_alias.domain);
  if (it != servers.end()) {
    servers.erase(it);
    servers.insert(servers.begin(), room_alias.domain);
  }

  return {pcp::types::RoomID::from_string(mapping->room_id), std::move(servers)};
}

std::optional<pcp::types::UserID> RoomMemberHandler::_get_inviter(
    const std::string& user_id, const std::string& room_id) {
  if (!store_ || !store_->roommember) {
    return std::nullopt;
  }
  const auto invite =
      store_->roommember->get_invite_for_local_user_in_room(user_id, room_id);
  if (invite.has_value()) {
    return pcp::types::UserID::from_string(invite->sender);
  }
  return std::nullopt;
}

std::pair<std::string, std::int64_t> RoomMemberHandler::do_3pid_invite(
    const std::string& room_id,
    const pcp::types::UserID& inviter,
    const std::string& medium,
    const std::string& address,
    const std::string& id_server,
    const pcp::types::Requester& requester,
    const std::optional<std::string>& txn_id,
    const std::string& id_access_token,
    const std::optional<std::vector<std::string>>& prev_event_ids,
    std::optional<std::int64_t> depth) {
  if (config_->server.block_non_admin_invites) {
    bool is_requester_admin = false;
    if (auth_ != nullptr) {
      is_requester_admin =
          auth_->is_server_admin(to_auth_requester(requester));
    } else if (store_ && store_->registration) {
      is_requester_admin =
          store_->registration->is_server_admin(requester.user_id);
    }
    if (!is_requester_admin) {
      throw pcp::api::SynapseError(
          403, "Invites have been disabled on this server",
          pcp::api::Codes::FORBIDDEN);
    }
  }

  if (requester.shadow_banned) {
    const int delay_sec = random_int_inclusive(1, 10);
    if (clock_ != nullptr) {
      clock_->sleep(static_cast<double>(delay_sec));
    } else {
      std::this_thread::sleep_for(std::chrono::seconds(delay_sec));
    }
    throw pcp::api::ShadowBanError();
  }

  // Ограничиваем частоту приглашений ДО отправки запросов на identity server.
  if (third_party_invite_limiter_) {
    third_party_invite_limiter_->ratelimit(to_ratelimit_requester(requester));
  }

  if (third_party_event_rules_ != nullptr) {
    const bool can_invite =
        third_party_event_rules_->check_threepid_can_be_invited(
            medium, address, room_id);
    if (!can_invite) {
      throw pcp::api::SynapseError(
          403,
          "This third-party identifier can not be invited in this room",
          pcp::api::Codes::FORBIDDEN);
    }
  }

  if (!enable_lookup_) {
    throw pcp::api::SynapseError(
        403, "Looking up third-party identifiers is denied from this server");
  }

  std::optional<std::string> invitee;
  if (identity_handler_ != nullptr) {
    invitee =
        identity_handler_->lookup_3pid(id_server, medium, address, id_access_token);
  }

  std::string event_id;
  std::int64_t stream_id = 0;

  if (invitee.has_value() && !invitee->empty()) {
    const auto invitee_user = pcp::types::UserID::from_string(*invitee);
    std::tie(event_id, stream_id) = update_membership(
        requester,
        invitee_user,
        room_id,
        std::string(pcp::api::Membership::INVITE),
        txn_id);
  } else {
    if (spam_checker_callbacks_ != nullptr) {
      const auto spam_check =
          spam_checker_callbacks_->user_may_send_3pid_invite(
              requester.user_id, medium, address, room_id);
      if (auto spam_err = extract_spam_error(spam_check);
          spam_err.has_value()) {
        throw pcp::api::SynapseError(
            403,
            "Cannot send threepid invite",
            spam_err->first,
            spam_err->second);
      }
    }

    auto [event, ev_stream_id] = _make_and_store_3pid_invite(
        requester,
        id_server,
        medium,
        address,
        room_id,
        inviter,
        txn_id,
        id_access_token,
        prev_event_ids,
        depth);
    event_id = event->event_id();
    stream_id = ev_stream_id;
  }

  return {event_id, stream_id};
}

std::pair<pcp::events::EventPtr, std::int64_t>
RoomMemberHandler::_make_and_store_3pid_invite(
    const pcp::types::Requester& requester,
    const std::string& id_server,
    const std::string& medium,
    const std::string& address,
    const std::string& room_id,
    const pcp::types::UserID& user,
    const std::optional<std::string>& txn_id,
    const std::string& id_access_token,
    const std::optional<std::vector<std::string>>& prev_event_ids,
    std::optional<std::int64_t> depth) {
  if (!storage_controllers_ || !storage_controllers_->state) {
    throw pcp::api::SynapseError(500, "StorageControllers::state is not configured");
  }
  if (!identity_handler_) {
    throw pcp::api::SynapseError(500, "IdentityHandler is not configured");
  }
  if (!event_creation_handler_) {
    throw pcp::api::SynapseError(500, "EventCreationHandler is not configured");
  }

  const std::string user_id = user.to_string();
  const pcp::types::StateFilter state_filter =
      pcp::types::StateFilter::from_types({
          {std::string(pcp::api::EventTypes::Member), user_id},
          {std::string(pcp::api::EventTypes::CanonicalAlias), std::string("")},
          {std::string(pcp::api::EventTypes::Name), std::string("")},
          {std::string(pcp::api::EventTypes::Create), std::string("")},
          {std::string(pcp::api::EventTypes::JoinRules), std::string("")},
          {std::string(pcp::api::EventTypes::RoomAvatar), std::string("")},
      });
  const auto room_state =
      storage_controllers_->state->get_current_state(room_id, state_filter);

  auto find_event = [&](std::string_view ev_type,
                        const std::string& state_key) -> pcp::events::EventPtr {
    const auto it =
        room_state.find({std::string(ev_type), state_key});
    return it != room_state.end() ? it->second : nullptr;
  };

  std::string inviter_display_name;
  std::string inviter_avatar_url;
  if (const auto member_event =
          find_event(pcp::api::EventTypes::Member, user_id);
      member_event != nullptr) {
    inviter_display_name =
        get_content_string(member_event->content(),
                           pcp::api::EventContentFields::MEMBERSHIP_DISPLAYNAME)
            .value_or(std::string{});
    inviter_avatar_url =
        get_content_string(member_event->content(),
                           pcp::api::EventContentFields::MEMBERSHIP_AVATAR_URL)
            .value_or(std::string{});
  }
  if (inviter_display_name.empty()) {
    inviter_display_name = user_id;
  }

  std::string canonical_room_alias;
  if (const auto canonical_alias_event =
          find_event(pcp::api::EventTypes::CanonicalAlias, "");
      canonical_alias_event != nullptr) {
    canonical_room_alias =
        get_content_string(canonical_alias_event->content(), "alias")
            .value_or(std::string{});
  }

  std::string room_name;
  if (const auto room_name_event =
          find_event(pcp::api::EventTypes::Name, "");
      room_name_event != nullptr) {
    room_name =
        get_content_string(room_name_event->content(), "name")
            .value_or(std::string{});
  }

  std::optional<std::string> room_type;
  if (const auto create_event =
          find_event(pcp::api::EventTypes::Create, "");
      create_event != nullptr) {
    room_type = get_content_string(create_event->content(),
                                   pcp::api::EventContentFields::ROOM_TYPE);
  }

  std::string room_join_rules;
  if (const auto join_rules_event =
          find_event(pcp::api::EventTypes::JoinRules, "");
      join_rules_event != nullptr) {
    room_join_rules =
        get_content_string(join_rules_event->content(),
                           pcp::api::EventContentFields::JOIN_RULE)
            .value_or(std::string{});
  }

  std::string room_avatar_url;
  if (const auto room_avatar_event =
          find_event(pcp::api::EventTypes::RoomAvatar, "");
      room_avatar_event != nullptr) {
    room_avatar_url =
        get_content_string(room_avatar_event->content(), "url")
            .value_or(std::string{});
  }

  const ThirdPartyInviteInfo invite_info =
      identity_handler_->ask_id_server_for_third_party_invite(
          requester,
          id_server,
          medium,
          address,
          room_id,
          user_id,
          canonical_room_alias,
          room_avatar_url,
          room_join_rules,
          room_name,
          room_type,
          inviter_display_name,
          inviter_avatar_url,
          id_access_token);

  // Значения fallback_public_key для обратной совместимости.
  pcp::Json key_validity_url = nullptr;
  pcp::Json public_key = nullptr;
  if (invite_info.fallback_public_key.is_object()) {
    if (const auto it = invite_info.fallback_public_key.find("key_validity_url");
        it != invite_info.fallback_public_key.end()) {
      key_validity_url = *it;
    }
    if (const auto it = invite_info.fallback_public_key.find("public_key");
        it != invite_info.fallback_public_key.end()) {
      public_key = *it;
    }
  }

  const pcp::Json event_dict = {
      {"type", std::string(pcp::api::EventTypes::ThirdPartyInvite)},
      {"content",
       {
           {"display_name", invite_info.display_name},
           {"public_keys", invite_info.public_keys},
           // Для обратной совместимости:
           {"key_validity_url", key_validity_url},
           {"public_key", public_key},
       }},
      {"room_id", room_id},
      {"sender", user_id},
      {"state_key", invite_info.token},
  };

  return event_creation_handler_->create_and_send_nonmember_event(
      requester,
      event_dict,
      /*ratelimit=*/false,
      txn_id,
      prev_event_ids,
      depth);
}

bool RoomMemberHandler::_is_host_in_room(
    const pcp::types::StateMap<std::string>& partial_current_state_ids) {
  // Если комната только что создана и это самое первое событие членства,
  // наш сервер находится в процессе создания комнаты.
  if (partial_current_state_ids.size() == 1) {
    const auto it = partial_current_state_ids.find(
        {std::string(pcp::api::EventTypes::Create), std::string("")});
    if (it != partial_current_state_ids.end() && !it->second.empty()) {
      return true;
    }
  }

  if (!store_ || !store_->events_worker) {
    return false;
  }

  for (const auto& [state_key, event_id] : partial_current_state_ids) {
    const auto& [event_type, sk] = state_key;
    if (event_type != pcp::api::EventTypes::Member || !is_mine_id(sk)) {
      continue;
    }
    const auto event = store_->events_worker->get_event(
        event_id,
        pcp::events::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        /*allow_none=*/true);
    if (!event) {
      continue;
    }
    if (event->membership() == pcp::api::Membership::JOIN) {
      return true;
    }
  }

  return false;
}

std::set<std::string> RoomMemberHandler::get_joined_hosts_for_accessible_rooms(
    const std::vector<std::string>& room_ids) {
  std::set<std::string> joined_hosts;
  if (room_ids.empty() || !store_ || !store_->roommember) {
    return joined_hosts;
  }

  // Для комнат с частичным состоянием используем приближённые хосты,
  // для остальных — полный список присоединённых хостов из хранилища.
  std::vector<std::string> full_rooms;
  full_rooms.reserve(room_ids.size());
  std::set<std::string> partial_room_ids;
  if (store_->room) {
    const auto partial_flags =
        store_->room->is_partial_state_room_batched(room_ids);
    for (const auto& rid : room_ids) {
      const auto it = partial_flags.find(rid);
      if (it != partial_flags.end() && it->second) {
        partial_room_ids.insert(rid);
      } else {
        full_rooms.push_back(rid);
      }
    }
  } else {
    full_rooms = room_ids;
  }

  auto add_hosts_with_acl = [&](const std::string& rid, const auto& hosts) {
    std::optional<pcp::state::ServerAclEvaluator> acl;
    if (storage_controllers_ && storage_controllers_->state) {
      acl = storage_controllers_->state->get_server_acl_for_room(rid);
    }
    for (const auto& host : hosts) {
      if (!acl.has_value() || acl->server_matches_acl_event(host)) {
        joined_hosts.insert(host);
      }
    }
  };

  if (!full_rooms.empty()) {
    const auto hosts_by_room =
        store_->roommember->get_joined_hosts_for_rooms(full_rooms);
    for (const auto& [rid, hosts] : hosts_by_room) {
      add_hosts_with_acl(rid, hosts);
    }
  }

  for (const auto& partial_room_id : partial_room_ids) {
    if (storage_controllers_ && storage_controllers_->state) {
      const auto hosts =
          storage_controllers_->state
              ->get_current_hosts_in_room_or_partial_state_approximation(
                  partial_room_id);
      add_hosts_with_acl(partial_room_id, hosts);
    } else {
      const auto hosts =
          store_->roommember->get_current_hosts_in_room(partial_room_id);
      add_hosts_with_acl(partial_room_id, hosts);
    }
  }

  return joined_hosts;
}

std::set<std::string> RoomMemberHandler::get_joined_hosts_for_accessible_rooms(
    const pcp::types::UserID& user) {
  if (!store_ || !store_->roommember) {
    return {};
  }
  const auto room_ids = store_->roommember->get_rooms_for_user(user.to_string());
  return get_joined_hosts_for_accessible_rooms(
      std::vector<std::string>(room_ids.begin(), room_ids.end()));
}

// ============================================================================
// RoomMemberMasterHandler
// ============================================================================

RoomMemberMasterHandler::RoomMemberMasterHandler(
    RoomMemberMasterHandlerDeps deps)
    : RoomMemberHandler(std::move(deps.base)),
      distributor_(deps.distributor) {
  if (distributor_ != nullptr &&
      !distributor_->has_signal("user_left_room")) {
    distributor_->declare("user_left_room");
  }
}

std::optional<bool> RoomMemberMasterHandler::_is_remote_room_too_complex(
    const std::string& room_id,
    const std::vector<std::string>& remote_room_hosts) {
  const double max_complexity =
      config_->server.limit_remote_rooms.complexity;
  if (federation_handler_ == nullptr) {
    return std::nullopt;
  }
  const auto complexity =
      federation_handler_->get_room_complexity(remote_room_hosts, room_id);
  if (complexity.has_value() && complexity->is_object() &&
      complexity->contains("v1") && (*complexity)["v1"].is_number()) {
    return (*complexity)["v1"].get<double>() > max_complexity;
  }
  return std::nullopt;
}

bool RoomMemberMasterHandler::_is_local_room_too_complex(
    const std::string& room_id) {
  const double max_complexity =
      config_->server.limit_remote_rooms.complexity;
  if (!store_ || !store_->events_worker) {
    return false;
  }
  const auto complexity = store_->events_worker->get_room_complexity(room_id);
  const auto it = complexity.find("v1");
  if (it == complexity.end()) {
    return false;
  }
  return it->second > max_complexity;
}

std::pair<std::string, std::int64_t> RoomMemberMasterHandler::_remote_join(
    const pcp::types::Requester& requester,
    std::vector<std::string> remote_room_hosts,
    const std::string& room_id,
    const pcp::types::UserID& user,
    pcp::Json content) {
  (void)requester;
  auto span = pcp::logging::start_active_span("_remote_join");

  // Исключаем собственный сервер из remote_room_hosts: do_invite_join его игнорирует,
  // а при пустом списке хотим вернуть 404, а не 500.
  std::vector<std::string> filtered_hosts;
  filtered_hosts.reserve(remote_room_hosts.size());
  for (auto& host : remote_room_hosts) {
    if (host != hostname_) {
      filtered_hosts.push_back(std::move(host));
    }
  }
  remote_room_hosts = std::move(filtered_hosts);

  if (remote_room_hosts.empty()) {
    throw NoKnownServersError(
        "Can't join remote room because no servers "
        "that are in the room have been provided.");
  }

  if (federation_handler_ == nullptr) {
    throw pcp::api::SynapseError(
        500, "FederationHandler is not configured for remote join");
  }

  bool check_complexity = config_->server.limit_remote_rooms.enabled;
  if (check_complexity && config_->server.limit_remote_rooms.admins_can_join) {
    if (store_ && store_->registration) {
      check_complexity =
          !store_->registration->is_server_admin(user.to_string());
    } else if (auth_ != nullptr) {
      check_complexity =
          !auth_->is_server_admin(to_auth_requester(requester));
    }
  }

  std::optional<bool> too_complex;
  if (check_complexity) {
    too_complex = _is_remote_room_too_complex(room_id, remote_room_hosts);
    if (too_complex.has_value() && *too_complex) {
      throw pcp::api::SynapseError(
          400,
          config_->server.limit_remote_rooms.complexity_error,
          pcp::api::Codes::RESOURCE_LIMIT_EXCEEDED);
    }
  }

  // Не выполняем отдельную проверку авторизации, полагаясь на процедуру invite/join.
  auto [event_id, stream_id] = federation_handler_->do_invite_join(
      remote_room_hosts, room_id, user.to_string(), content);

  // Проверяем сложность уже присоединённой комнаты, если ранее её узнать не удалось.
  if (check_complexity) {
    if (too_complex.has_value() && !*too_complex) {
      return {std::move(event_id), stream_id};
    }

    const bool local_too_complex = _is_local_room_too_complex(room_id);
    if (!local_too_complex) {
      return {std::move(event_id), stream_id};
    }

    // Комната слишком сложная — покидаем её.
    const auto leave_requester = pcp::types::create_requester(
        user,
        std::nullopt,
        false,
        {},
        false,
        std::nullopt,
        std::nullopt,
        server_name_);
    (void)update_membership(
        leave_requester, user, room_id, std::string(pcp::api::Membership::LEAVE));
    throw pcp::api::SynapseError(
        400,
        config_->server.limit_remote_rooms.complexity_error,
        pcp::api::Codes::RESOURCE_LIMIT_EXCEEDED);
  }

  return {std::move(event_id), stream_id};
}

std::pair<std::string, std::int64_t>
RoomMemberMasterHandler::remote_reject_invite(
    const std::string& invite_event_id,
    const std::optional<std::string>& txn_id,
    const pcp::types::Requester& requester,
    const pcp::Json& content) {
  auto span = pcp::logging::start_active_span("remote_reject_invite");

  if (!store_ || !store_->events_worker) {
    throw pcp::api::SynapseError(500, "DataStore is not configured");
  }
  const auto invite_event = store_->events_worker->get_event(invite_event_id);
  const std::string& room_id = invite_event->room_id();
  const auto target_user_opt = invite_event->get_state_key();
  if (!target_user_opt.has_value()) {
    throw pcp::api::SynapseError(400, "Invite event missing state_key");
  }
  const std::string& target_user = *target_user_opt;

  // Сначала пробуем отклонить приглашение через пригласивший сервер.
  if (federation_handler_ != nullptr) {
    try {
      const auto inviter_id = pcp::types::UserID::from_string(invite_event->sender());
      auto [event, stream_id] = federation_handler_->do_remotely_reject_invite(
          {inviter_id.domain}, room_id, target_user, content);
      return {event->event_id(), stream_id};
    } catch (const std::exception& e) {
      // При любой ошибке (от DNS до отказа удалённого сервера) генерируем
      // локальное out-of-band событие leave.
      member_logger()->warning(std::string("Failed to reject invite: ") + e.what());
      return _generate_local_out_of_band_leave(
          *invite_event, txn_id, requester, content);
    }
  }

  return _generate_local_out_of_band_leave(
      *invite_event, txn_id, requester, content);
}

std::pair<std::string, std::int64_t>
RoomMemberMasterHandler::remote_rescind_knock(
    const std::string& knock_event_id,
    const std::optional<std::string>& txn_id,
    const pcp::types::Requester& requester,
    const pcp::Json& content) {
  auto span = pcp::logging::start_active_span("remote_rescind_knock");

  if (!store_ || !store_->events_worker) {
    throw pcp::api::SynapseError(500, "DataStore is not configured");
  }
  const auto knock_event = store_->events_worker->get_event(knock_event_id);
  // Отмена стука выполняется локальным out-of-band событием leave.
  return _generate_local_out_of_band_leave(
      *knock_event, txn_id, requester, content);
}

std::pair<std::string, std::int64_t>
RoomMemberMasterHandler::_generate_local_out_of_band_leave(
    const pcp::events::EventBase& previous_membership_event,
    const std::optional<std::string>& txn_id,
    const pcp::types::Requester& requester,
    pcp::Json content) {
  if (!event_creation_handler_) {
    throw pcp::api::SynapseError(
        500, "EventCreationHandler is not configured");
  }

  const std::string& room_id = previous_membership_event.room_id();
  const auto state_key_opt = previous_membership_event.get_state_key();
  if (!state_key_opt.has_value()) {
    throw pcp::api::SynapseError(
        400, "Previous membership event missing state_key");
  }
  const std::string& target_user = *state_key_opt;

  if (!content.is_object()) {
    content = pcp::Json::object();
  }
  content["membership"] = std::string(pcp::api::Membership::LEAVE);

  const pcp::Json event_dict = {
      {"type", std::string(pcp::api::EventTypes::Member)},
      {"room_id", room_id},
      {"sender", target_user},
      {"content", content},
      {"state_key", target_user},
  };

  // prev_events состоит только из предыдущего события членства; auth_events
  // совпадают с auth_events предыдущего события плюс само событие.
  const std::vector<std::string> prev_event_ids = {
      previous_membership_event.event_id()};
  std::optional<std::vector<std::string>> auth_event_ids;
  std::optional<std::vector<std::string>> prev_state_event_ids;
  if (previous_membership_event.room_version().msc4242_state_dags) {
    prev_state_event_ids = {previous_membership_event.event_id()};
  } else {
    auto auths = previous_membership_event.auth_event_ids();
    auths.push_back(previous_membership_event.event_id());
    auth_event_ids = std::move(auths);
  }

  const auto target_uid = pcp::types::UserID::from_string(target_user);
  constexpr int kMaxRetries = 5;
  pcp::events::EventPtr result_event = nullptr;

  for (int attempt = 0; attempt < kMaxRetries; ++attempt) {
    try {
      auto [event, unpersisted_context] =
          event_creation_handler_->create_event(
              requester,
              event_dict,
              txn_id,
              prev_event_ids,
              auth_event_ids,
              std::nullopt,
              std::nullopt,
              /*require_consent=*/true,
              /*outlier=*/true,
              prev_state_event_ids,
              /*delay_id=*/std::nullopt);
      if (!event || !unpersisted_context) {
        throw pcp::api::SynapseError(
            500, "Failed to build out-of-band leave event");
      }
      const auto context = unpersisted_context->persist(*event);
      if (!context) {
        throw pcp::api::SynapseError(
            500, "Failed to persist context for out-of-band leave event");
      }
      event->internal_metadata().set_out_of_band_membership(true);

      std::vector<pcp::events::EventPersistencePair> events_and_context;
      events_and_context.emplace_back(
          event, std::shared_ptr<pcp::events::EventContext>(context));

      result_event = event_creation_handler_->handle_new_client_event(
          requester,
          events_and_context,
          std::vector<pcp::types::UserID>{target_uid});
      break;
    } catch (const pcp::api::PartialStateConflictError&) {
      if (attempt == kMaxRetries - 1) {
        throw;
      }
    }
  }

  if (!result_event) {
    throw pcp::api::SynapseError(
        500, "Failed to persist out-of-band leave event");
  }
  const auto stream_ordering = result_event->internal_metadata().stream_ordering();
  if (!stream_ordering.has_value()) {
    throw std::logic_error("Out-of-band leave event missing stream_ordering");
  }
  return {result_event->event_id(), *stream_ordering};
}

std::pair<std::string, std::int64_t> RoomMemberMasterHandler::remote_knock(
    const pcp::types::Requester& requester,
    std::vector<std::string> remote_room_hosts,
    const std::string& room_id,
    const pcp::types::UserID& user,
    pcp::Json content) {
  (void)requester;
  auto span = pcp::logging::start_active_span("remote_knock");

  std::vector<std::string> filtered_hosts;
  filtered_hosts.reserve(remote_room_hosts.size());
  for (auto& host : remote_room_hosts) {
    if (host != hostname_) {
      filtered_hosts.push_back(std::move(host));
    }
  }
  remote_room_hosts = std::move(filtered_hosts);

  if (remote_room_hosts.empty()) {
    throw NoKnownServersError();
  }
  if (federation_handler_ == nullptr) {
    throw pcp::api::SynapseError(
        500, "FederationHandler is not configured for remote knock");
  }

  return federation_handler_->do_knock(
      remote_room_hosts, room_id, user.to_string(), content);
}

void RoomMemberMasterHandler::_user_left_room(const pcp::types::UserID& target,
                                              const std::string& room_id) {
  if (distributor_ != nullptr) {
    pcp::util::user_left_room(*distributor_, target.to_string(), room_id);
  }
}

// ============================================================================
// RoomMemberWorkerHandler
// ============================================================================

RoomMemberWorkerHandler::RoomMemberWorkerHandler(
    RoomMemberWorkerHandlerDeps deps)
    : RoomMemberHandler(std::move(deps.base)),
      remote_join_client_(std::move(deps.remote_join_client)),
      remote_knock_client_(std::move(deps.remote_knock_client)),
      remote_reject_client_(std::move(deps.remote_reject_client)),
      remote_rescind_client_(std::move(deps.remote_rescind_client)),
      notify_change_client_(std::move(deps.notify_change_client)) {
  // Если клиенты репликации не переданы явно, создаём их из ReplicationRuntime.
  if (replication_runtime_.has_value()) {
    const auto& rt = *replication_runtime_;
    if (!remote_join_client_) {
      remote_join_client_ =
          pcp::replication::http::ReplicationRemoteJoinRestServlet::make_client(
              rt);
    }
    if (!remote_knock_client_) {
      remote_knock_client_ =
          pcp::replication::http::ReplicationRemoteKnockRestServlet::make_client(
              rt);
    }
    if (!remote_reject_client_) {
      remote_reject_client_ = pcp::replication::http::
          ReplicationRemoteRejectInviteRestServlet::make_client(rt);
    }
    if (!remote_rescind_client_) {
      remote_rescind_client_ = pcp::replication::http::
          ReplicationRemoteRescindKnockRestServlet::make_client(rt);
    }
    if (!notify_change_client_) {
      notify_change_client_ = pcp::replication::http::
          ReplicationUserJoinedLeftRoomRestServlet::make_client(rt);
    }
  }
}

std::pair<std::string, std::int64_t> RoomMemberWorkerHandler::_remote_join(
    const pcp::types::Requester& requester,
    std::vector<std::string> remote_room_hosts,
    const std::string& room_id,
    const pcp::types::UserID& user,
    pcp::Json content) {
  auto span = pcp::logging::start_active_span("_remote_join");

  if (remote_room_hosts.empty()) {
    throw NoKnownServersError();
  }
  if (!remote_join_client_) {
    throw pcp::api::SynapseError(
        500, "Replication remote_join client is not configured");
  }

  const pcp::Json ret = remote_join_client_(
      requester, room_id, user.to_string(), remote_room_hosts, content);

  return {ret.at("event_id").get<std::string>(),
          ret.at("stream_id").get<std::int64_t>()};
}

std::pair<std::string, std::int64_t>
RoomMemberWorkerHandler::remote_reject_invite(
    const std::string& invite_event_id,
    const std::optional<std::string>& txn_id,
    const pcp::types::Requester& requester,
    const pcp::Json& content) {
  auto span = pcp::logging::start_active_span("remote_reject_invite");

  if (!remote_reject_client_) {
    throw pcp::api::SynapseError(
        500, "Replication remote_reject_invite client is not configured");
  }

  const pcp::Json ret =
      remote_reject_client_(invite_event_id, txn_id, requester, content);

  return {ret.at("event_id").get<std::string>(),
          ret.at("stream_id").get<std::int64_t>()};
}

std::pair<std::string, std::int64_t>
RoomMemberWorkerHandler::remote_rescind_knock(
    const std::string& knock_event_id,
    const std::optional<std::string>& txn_id,
    const pcp::types::Requester& requester,
    const pcp::Json& content) {
  auto span = pcp::logging::start_active_span("remote_rescind_knock");

  if (!remote_rescind_client_) {
    throw pcp::api::SynapseError(
        500, "Replication remote_rescind_knock client is not configured");
  }

  const pcp::Json ret =
      remote_rescind_client_(knock_event_id, txn_id, requester, content);

  return {ret.at("event_id").get<std::string>(),
          ret.at("stream_id").get<std::int64_t>()};
}

std::pair<std::string, std::int64_t> RoomMemberWorkerHandler::remote_knock(
    const pcp::types::Requester& requester,
    std::vector<std::string> remote_room_hosts,
    const std::string& room_id,
    const pcp::types::UserID& user,
    pcp::Json content) {
  auto span = pcp::logging::start_active_span("remote_knock");

  if (remote_room_hosts.empty()) {
    throw NoKnownServersError();
  }
  if (!remote_knock_client_) {
    throw pcp::api::SynapseError(
        500, "Replication remote_knock client is not configured");
  }

  const pcp::Json ret = remote_knock_client_(
      requester, room_id, user.to_string(), remote_room_hosts, content);

  return {ret.at("event_id").get<std::string>(),
          ret.at("stream_id").get<std::int64_t>()};
}

void RoomMemberWorkerHandler::_user_left_room(const pcp::types::UserID& target,
                                              const std::string& room_id) {
  if (!notify_change_client_) {
    throw pcp::api::SynapseError(
        500, "Replication membership_change client is not configured");
  }
  // Порядок аргументов ReplicationUserJoinedLeftRoomRestServlet:
  // (room_id, user_id, change).
  (void)notify_change_client_(room_id, target.to_string(), "left");
}

// ============================================================================
// StateDeltasHandler
// ============================================================================

StateDeltasHandler::StateDeltasHandler(
    std::shared_ptr<pcp::storage::main::DataStore> store)
    : store_(std::move(store)) {}

MatchChange StateDeltasHandler::_get_key_change(
    const std::optional<std::string>& prev_event_id,
    const std::optional<std::string>& event_id,
    std::string_view key_name,
    std::string_view public_value) {
  pcp::events::EventPtr prev_event = nullptr;
  pcp::events::EventPtr event = nullptr;

  if (store_ && store_->events_worker) {
    if (prev_event_id.has_value() && !prev_event_id->empty()) {
      prev_event = store_->events_worker->get_event(
          *prev_event_id,
          pcp::events::EventRedactBehaviour::redact,
          /*get_prev_content=*/false,
          /*allow_rejected=*/false,
          /*allow_none=*/true);
    }
    if (event_id.has_value() && !event_id->empty()) {
      event = store_->events_worker->get_event(
          *event_id,
          pcp::events::EventRedactBehaviour::redact,
          /*get_prev_content=*/false,
          /*allow_rejected=*/false,
          /*allow_none=*/true);
    }
  }

  if (!event && !prev_event) {
    state_deltas_logger()->debug("Neither event exists: " +
                                 (prev_event_id.has_value()
                                      ? *prev_event_id
                                      : std::string("None")) +
                                 " " +
                                 (event_id.has_value() ? *event_id
                                                       : std::string("None")));
    return MatchChange::no_change;
  }

  std::optional<std::string> prev_value;
  std::optional<std::string> value;

  if (prev_event) {
    prev_value = get_content_string(prev_event->content(), key_name);
  }
  if (event) {
    value = get_content_string(event->content(), key_name);
  }

  state_deltas_logger()->debug(
      "prev_value: " +
      (prev_value.has_value() ? *prev_value : std::string("None")) +
      " -> value: " +
      (value.has_value() ? *value : std::string("None")));

  const bool value_is_public =
      value.has_value() && *value == public_value;
  const bool prev_is_public =
      prev_value.has_value() && *prev_value == public_value;

  if (value_is_public && !prev_is_public) {
    return MatchChange::now_true;
  }
  if (!value_is_public && prev_is_public) {
    return MatchChange::now_false;
  }
  return MatchChange::no_change;
}

// ============================================================================
// RoomForgetterHandler
// ============================================================================

RoomForgetterHandler::RoomForgetterHandler(RoomForgetterHandlerDeps deps)
    : StateDeltasHandler(deps.store),
      config_(deps.config),
      server_name_(deps.server_name),
      storage_controllers_(std::move(deps.storage_controllers)),
      clock_(deps.clock),
      notifier_(deps.notifier),
      room_member_handler_(deps.room_member_handler),
      hs_(deps.hs) {
  if (clock_ == nullptr) {
    clock_ = store_ ? &store_->clock() : nullptr;
  }

  if (config_ != nullptr && config_->worker.run_background_tasks) {
    if (notifier_ != nullptr) {
      notifier_->add_replication_callback([this]() { notify_new_event(); });
    }
    if (clock_ != nullptr) {
      // Запускаем отложенный вызов, чтобы подхватить необработанные дельты
      // после прошлого перезапуска сервера.
      initial_call_ = clock_->call_later(
          0.0, [this]() { notify_new_event(); }, /*cancel_on_shutdown=*/false);
    }
  }
}

RoomForgetterHandler::~RoomForgetterHandler() {
  shutdown();
}

void RoomForgetterHandler::shutdown() {
  if (alive_) {
    alive_->store(false, std::memory_order_release);
  }
  if (initial_call_ && clock_ != nullptr) {
    try {
      if (initial_call_->active()) {
        initial_call_->cancel();
      }
    } catch (const std::exception&) {
    }
    initial_call_.reset();
  }
  std::vector<std::future<void>> to_wait;
  {
    std::lock_guard<std::mutex> lock(worker_mutex_);
    to_wait.swap(bg_futures_);
  }
  for (auto& fut : to_wait) {
    if (fut.valid()) {
      try {
        fut.wait();
      } catch (const std::exception&) {
      }
    }
  }
}

bool RoomForgetterHandler::is_mine_id(std::string_view entity_id) const noexcept {
  return is_id_for_server(entity_id, server_name_);
}

void RoomForgetterHandler::notify_new_event() {
  bool expected = false;
  if (!is_processing_.compare_exchange_strong(
          expected, true, std::memory_order_acq_rel,
          std::memory_order_acquire)) {
    return;
  }

  auto alive_flag = alive_;
  auto worker = std::async(std::launch::async, [this, alive_flag]() {
    try {
      if (!alive_flag->load(std::memory_order_acquire)) {
        is_processing_.store(false, std::memory_order_release);
        return;
      }
      _unsafe_process();
    } catch (const std::exception& e) {
      state_deltas_logger()->error(
          std::string("Error in RoomForgetterHandler._unsafe_process: ") +
          e.what());
    }
    is_processing_.store(false, std::memory_order_release);
  });

  std::lock_guard<std::mutex> lock(worker_mutex_);
  std::erase_if(bg_futures_, [](const std::future<void>& fut) {
    return !fut.valid() ||
           fut.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
  });
  bg_futures_.push_back(std::move(worker));
}

void RoomForgetterHandler::_unsafe_process() {
  if (!store_ || !store_->roommember || !store_->room) {
    return;
  }

  if (!pos_.has_value()) {
    pos_ = store_->roommember->get_room_forgetter_stream_pos();
    const std::int64_t room_max_stream_ordering =
        store_->get_room_max_stream_ordering();
    if (*pos_ > room_max_stream_ordering) {
      // Позиция впереди max stream ordering (например, после очистки истории).
      state_deltas_logger()->warning(
          "Event stream ordering appears to have gone backwards (" +
          std::to_string(*pos_) + " -> " +
          std::to_string(room_max_stream_ordering) +
          "): rewinding room forgetter processor");
      pos_ = room_max_stream_ordering;
    }
  }

  if (config_ == nullptr || !config_->room.forget_on_leave) {
    // Если forget_rooms_on_leave отключено, всё равно продвигаем позицию, чтобы при
    // включении в будущем сервер не удалил все ранее покинутые комнаты.
    if (clock_ != nullptr) {
      clock_->sleep(0.5);
    }
    pos_ = store_->get_room_max_stream_ordering();
    store_->roommember->update_room_forgetter_stream_pos(*pos_);
    return;
  }

  // Обрабатываем дельты в цикле, пока не догоним актуальную позицию потока событий.
  while (alive_ && alive_->load(std::memory_order_acquire)) {
    // Читаем max stream_ordering ДО проверки наличия дельт, чтобы не пропустить
    // обновления, пришедшие между проверкой и чтением.
    const std::int64_t room_max_stream_ordering =
        store_->get_room_max_stream_ordering();
    if (*pos_ == room_max_stream_ordering) {
      break;
    }

    state_deltas_logger()->debug("Processing room forgetting " +
                                 std::to_string(*pos_) + "->" +
                                 std::to_string(room_max_stream_ordering));

    std::pair<std::int64_t, std::vector<pcp::storage::main::StateDelta>>
        deltas_result;
    if (storage_controllers_ && storage_controllers_->state) {
      deltas_result = storage_controllers_->state->get_current_state_deltas(
          *pos_, room_max_stream_ordering);
    } else if (store_->state_deltas) {
      deltas_result = store_->state_deltas->get_partial_current_state_deltas(
          *pos_, room_max_stream_ordering);
    } else {
      break;
    }

    const std::int64_t max_pos = deltas_result.first;
    const auto& deltas = deltas_result.second;

    state_deltas_logger()->debug("Handling " +
                                 std::to_string(deltas.size()) +
                                 " state deltas");
    _handle_deltas(deltas);

    pos_ = max_pos;

    // Публикуем текущую позицию обработки в Prometheus.
    pcp::metrics::event_processing_positions()
        .labels(pcp::metrics::LabelValues{"room_forgetter", server_name_})
        .set(static_cast<double>(max_pos));

    store_->roommember->update_room_forgetter_stream_pos(max_pos);
  }
}

void RoomForgetterHandler::_handle_deltas(
    const std::vector<pcp::storage::main::StateDelta>& deltas) {
  for (const auto& delta : deltas) {
    if (delta.event_type != pcp::api::EventTypes::Member) {
      continue;
    }
    if (!is_mine_id(delta.state_key)) {
      continue;
    }

    const MatchChange change = _get_key_change(
        delta.prev_event_id,
        delta.event_id,
        std::string(pcp::api::EventContentFields::MEMBERSHIP),
        std::string(pcp::api::Membership::JOIN));
    const bool is_leave = (change == MatchChange::now_false);

    if (is_leave) {
      if (room_member_handler_ == nullptr) {
        state_deltas_logger()->error(
            "Cannot forget room " + delta.room_id +
            ": room_member_handler is not configured");
        continue;
      }
      try {
        const auto user = pcp::types::UserID::from_string(delta.state_key);
        room_member_handler_->forget(user, delta.room_id);
      } catch (const pcp::api::SynapseError& e) {
        if (e.code == 400) {
          // Пользователь уже вернулся в комнату — штатная ситуация, игнорируем.
        } else {
          throw;
        }
      }
    }
  }
}

// ============================================================================
// Свободные функции restricted join (room_member.py:2549-2611)
// ============================================================================

std::vector<std::string> get_users_which_can_issue_invite(
    const pcp::types::StateMap<pcp::events::EventPtr>& auth_events) {
  const std::int64_t invite_level =
      pcp::get_named_level(auth_events, "invite", 0);
  const std::int64_t users_default_level =
      pcp::get_named_level(auth_events, "users_default", 0);
  const auto power_level_event = pcp::get_power_level_event(auth_events);

  pcp::Json users = pcp::Json::object();
  if (power_level_event && power_level_event->content().is_object()) {
    const auto it = power_level_event->content().find("users");
    if (it != power_level_event->content().end() && it->is_object()) {
      users = *it;
    }
  }

  const auto create_it = auth_events.find(
      {std::string(pcp::api::EventTypes::Create), std::string("")});
  if (create_it == auth_events.end() || !create_it->second) {
    return {};
  }
  const auto& create_event = create_it->second;

  std::vector<std::string> result;
  for (const auto& [key, event] : auth_events) {
    const auto& [event_type, state_key] = key;
    if (event_type != pcp::api::EventTypes::Member) {
      continue;
    }
    if (!event) {
      continue;
    }
    if (event->membership() != pcp::api::Membership::JOIN) {
      continue;
    }

    if (create_event->room_version().msc4289_creator_power_enabled &&
        pcp::events::is_creator(*create_event, state_key)) {
      result.push_back(state_key);
      continue;
    }

    std::int64_t user_level = users_default_level;
    if (users.is_object() && users.contains(state_key) &&
        users[state_key].is_number_integer()) {
      user_level = users[state_key].get<std::int64_t>();
    }
    if (user_level >= invite_level) {
      result.push_back(state_key);
    }
  }

  return result;
}

std::set<std::string> get_servers_from_users(
    const std::vector<std::string>& users) {
  std::set<std::string> servers;
  for (const auto& user : users) {
    try {
      servers.insert(pcp::types::get_domain_from_id(user));
    } catch (const pcp::api::SynapseError&) {
    } catch (const std::invalid_argument&) {
    }
  }
  return servers;
}

// ============================================================================
// RoomPolicyHandler (перевод synapse/handlers/room_policy.py)
// ============================================================================

RoomPolicyHandler::RoomPolicyHandler(RoomPolicyHandlerDeps deps)
    : hostname_(std::move(deps.hostname)),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      event_auth_handler_(deps.event_auth_handler),
      federation_client_(deps.federation_client),
      keyring_(deps.keyring),
      hs_(deps.hs) {}

bool RoomPolicyHandler::_is_policy_server_state_event(
    const pcp::events::EventBase& event) const noexcept {
  return event.type() == pcp::api::EventTypes::RoomPolicy &&
         event.get_state_key().has_value() &&
         event.get_state_key()->empty();
}

std::optional<PolicyServerInfo> RoomPolicyHandler::_get_policy_server(
    const std::string& room_id) {
  if (!storage_controllers_ || !storage_controllers_->state) {
    return std::nullopt;
  }

  const auto policy_event =
      storage_controllers_->state->get_current_state_event(
          room_id, std::string(pcp::api::EventTypes::RoomPolicy), std::string(""));
  if (!policy_event) {
    return std::nullopt;
  }

  // Извлекаем public_keys.ed25519.
  std::optional<std::string> public_key;
  if (policy_event->content().is_object()) {
    const auto pks_it = policy_event->content().find("public_keys");
    if (pks_it != policy_event->content().end() && pks_it->is_object()) {
      const auto ed_it = pks_it->find("ed25519");
      if (ed_it != pks_it->end() && ed_it->is_string()) {
        public_key = ed_it->get<std::string>();
      }
    }
  }
  if (!public_key.has_value()) {
    return std::nullopt;
  }

  // Извлекаем имя сервера политик (поле via). Если via отсутствует или null —
  // сервер политик не настроен; если не строка — невалиден.
  if (!policy_event->content().is_object()) {
    return std::nullopt;
  }
  const auto via_it = policy_event->content().find("via");
  if (via_it == policy_event->content().end() || via_it->is_null()) {
    return std::nullopt;
  }
  if (!via_it->is_string()) {
    return std::nullopt;
  }
  std::string policy_server = via_it->get<std::string>();
  if (policy_server.empty()) {
    return std::nullopt;
  }

  // Сам Synapse не может выступать сервером политик.
  if (policy_server == hostname_) {
    return std::nullopt;
  }

  try {
    (void)pcp::util::parse_and_validate_server_name(policy_server);
  } catch (const std::invalid_argument&) {
    return std::nullopt;
  }

  bool is_in_room = false;
  if (event_auth_handler_ != nullptr) {
    is_in_room = event_auth_handler_->is_host_in_room(room_id, policy_server);
  } else {
    is_in_room =
        storage_controllers_->state->get_current_hosts_in_room(room_id)
            .contains(policy_server);
  }

  if (!is_in_room) {
    return std::nullopt;
  }

  return PolicyServerInfo{
      .server_name = std::move(policy_server),
      .public_key = std::move(*public_key),
  };
}

bool RoomPolicyHandler::is_event_allowed(const pcp::events::EventBase& event) {
  // События изменения конфигурации сервера политик всегда разрешены.
  if (_is_policy_server_state_event(event)) {
    return true;
  }

  const auto policy_server = _get_policy_server(event.room_id());
  if (!policy_server.has_value()) {
    return true;
  }

  // Проверяем, подписано ли событие ключом из состояния сервера политик.
  const bool valid = _verify_policy_server_signature(
      event, policy_server->server_name, policy_server->public_key);
  if (valid) {
    return true;
  }

  // Если готовой валидной подписи нет — запрашиваем её у сервера политик.
  try {
    ask_policy_server_to_sign_event(event, /*verify=*/true);
  } catch (const std::exception& ex) {
    policy_logger()->warning(
        std::string("Failed to get a signature from the policy server: ") +
        ex.what());
    return false;
  }

  return true;
}

bool RoomPolicyHandler::_verify_policy_server_signature(
    const pcp::events::EventBase& event,
    const std::string& policy_server,
    const std::string& public_key) {
  try {
    const auto verify_json_req =
        pcp::crypto::VerifyJsonRequest::from_event(
            policy_server, event.room_version(), event.get_dict(), 0);

    const auto key_bytes = pcp::util::b64decode_unpadded(public_key);
    const auto verify_key = pcp::crypto::decode_verify_key_bytes(
        POLICY_SERVER_KEY_ID, key_bytes);

    if (keyring_ == nullptr) {
      policy_logger()->warning(
          "Cannot verify policy server signature: Keyring is not configured");
      return false;
    }

    // Используем Keyring::process_json напрямую с публичным ключом из состояния,
    // не обращаясь к внешнему серверу ключей.
    keyring_->process_json(verify_key, verify_json_req);
    return true;
  } catch (const std::exception& ex) {
    policy_logger()->warning(
        std::string(
            "failed to verify event using public key in policy server event: ") +
        ex.what());
  }
  return false;
}

void RoomPolicyHandler::ask_policy_server_to_sign_event(
    const pcp::events::EventBase& event, bool verify) {
  if (_is_policy_server_state_event(event)) {
    // По спецификации сервер политик не подписывает m.room.policy с пустым state_key.
    return;
  }

  const auto policy_server = _get_policy_server(event.room_id());
  if (!policy_server.has_value()) {
    return;
  }

  if (federation_client_ == nullptr) {
    throw pcp::api::SynapseError(
        500, "FederationClient is not configured for policy server signing");
  }

  try {
    const pcp::Json signature =
        federation_client_->ask_policy_server_to_sign_event(
            policy_server->server_name, event, 30000);

    if (signature.is_object()) {
      const auto it = signature.find(policy_server->server_name);
      if (it != signature.end() && it->is_object()) {
        for (const auto& [key_id, sig] : it->items()) {
          if (sig.is_string()) {
            event.signatures().add_signature(
                policy_server->server_name, key_id, sig.get<std::string>());
          }
        }
      }
    }
  } catch (const pcp::api::HttpResponseException& ex) {
    // Переупаковываем HTTP-ошибку в SynapseError для прямого проксирования клиентам.
    throw ex.to_synapse_error();
  }

  if (verify) {
    const bool is_valid = _verify_policy_server_signature(
        event, policy_server->server_name, policy_server->public_key);
    if (!is_valid) {
      throw pcp::api::SynapseError(
          500,
          "policy server " + policy_server->server_name +
              " failed to sign event correctly");
    }
  }
}

}  // namespace pcp::handlers
