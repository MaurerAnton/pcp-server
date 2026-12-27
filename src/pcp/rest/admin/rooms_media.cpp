// Реализация административных REST-сервлетов управления комнатами, событиями,
// жалобами на события, медиафайлами и очисткой истории/кэша медиа PCP Server.
//
// Перевод synapse/rest/admin/{__init__.py (purge_history), rooms.py, events.py,
// event_reports.py, media.py} (Matrix Synapse v1.167.1).

#include "pcp/rest/admin/rooms_media.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/media/media_repository.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/notifier.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/controllers/controllers.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/events_bg_updates.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/media_repository.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/task_scheduler.hpp"
#include "pcp/visibility.hpp"

// Фиксированный порядок подключения обработчиков (аналогично src/pcp/server.cpp)
// для устранения коллизий одноимённых inline constexpr-констант в pcp::handlers.
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/handlers/message.hpp"
#include "pcp/handlers/room.hpp"

#define NEW_EVENT_DURING_PURGE_LOCK_NAME \
  PCP_PAGINATION_NEW_EVENT_DURING_PURGE_LOCK_NAME
#include "pcp/handlers/pagination_events.hpp"
#undef NEW_EVENT_DURING_PURGE_LOCK_NAME

#define MAX_DISPLAYNAME_LEN PCP_ROOM_MEMBER_MAX_DISPLAYNAME_LEN
#define MAX_AVATAR_URL_LEN PCP_ROOM_MEMBER_MAX_AVATAR_URL_LEN
#define PURGE_ROOM_ACTION_NAME PCP_ROOM_MEMBER_PURGE_ROOM_ACTION_NAME
#include "pcp/handlers/room_member.hpp"
#undef MAX_DISPLAYNAME_LEN
#undef MAX_AVATAR_URL_LEN
#undef PURGE_ROOM_ACTION_NAME

#include "pcp/handlers/discovery.hpp"

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cctype>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::rest::admin {

namespace {

using pcp::api::AuthError;
using pcp::api::Codes;
using pcp::api::Direction;
using pcp::api::Filter;
using pcp::api::HttpStatus;
using pcp::api::NotFoundError;
using pcp::api::SynapseError;
using pcp::events::EventRedactBehaviour;
using pcp::events::FilteredEvent;
using pcp::http::CompiledRoutePattern;
using pcp::http::HttpServer;
using pcp::http::JsonResource;
using pcp::http::ServletResult;
using pcp::http::SynapseRequest;
using pcp::http::assert_params_in_dict;
using pcp::http::parse_boolean;
using pcp::http::parse_enum;
using pcp::http::parse_integer;
using pcp::http::parse_integer_required;
using pcp::http::parse_json;
using pcp::http::parse_json_object_from_request;
using pcp::http::parse_string;
using pcp::storage::main::LocalMedia;
using pcp::storage::main::MediaSortOrder;
using pcp::storage::main::RoomSortOrder;
using pcp::storage::main::RoomsForUser;
using pcp::types::JoinRules;
using pcp::types::Membership;
using pcp::types::Requester;
using pcp::types::RoomAlias;
using pcp::types::RoomID;
using pcp::types::ShutdownRoomParams;
using pcp::types::StateFilter;
using pcp::types::UserID;
using pcp::util::ScheduledTask;
using pcp::util::TaskStatus;

[[nodiscard]] std::shared_ptr<pcp::logging::Logger> admin_rooms_logger() {
  return pcp::logging::get_logger("synapse.rest.admin.rooms");
}

// Извлекает именованный захват URL из SynapseRequest (пустая строка при отсутствии).
[[nodiscard]] std::string capture_or_empty(const SynapseRequest& request,
                                           std::string_view key) {
  const auto it = request.path_captures.find(std::string(key));
  if (it == request.path_captures.end()) {
    return {};
  }
  return it->second;
}

// Проверяет, присутствует ли в request.path необязательный дочерний сегмент
// сразу после указанного префикса (для маршрутов с `(/(?P<name>...))?`).
[[nodiscard]] bool has_optional_segment_after(const SynapseRequest& request,
                                              std::string_view prefix) {
  const std::size_t pos = request.path.find(prefix);
  if (pos == std::string::npos) {
    return false;
  }
  const std::size_t after = pos + prefix.size();
  if (after >= request.path.size()) {
    return false;
  }
  return request.path.find('/', after) != std::string::npos;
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

// Проверяет, является ли JSON-значение строгим целым числом (не bool и не float).
[[nodiscard]] bool is_strict_int(const pcp::Json& value) noexcept {
  return !value.is_boolean() &&
         (value.is_number_integer() || value.is_number_unsigned());
}

[[nodiscard]] std::optional<std::string> optional_string_member(
    const pcp::Json& obj, std::string_view key) {
  if (!obj.is_object()) {
    return std::nullopt;
  }
  const auto it = obj.find(std::string(key));
  if (it == obj.end() || !it->is_string()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

[[nodiscard]] pcp::Json opt_str_to_json(
    const std::optional<std::string>& value) {
  return value.has_value() ? pcp::Json(*value) : pcp::Json(nullptr);
}

[[nodiscard]] pcp::Json opt_i64_to_json(
    const std::optional<std::int64_t>& value) {
  return value.has_value() ? pcp::Json(*value) : pcp::Json(nullptr);
}

[[nodiscard]] pcp::Json opt_bool_to_json(const std::optional<bool>& value) {
  return value.has_value() ? pcp::Json(*value) : pcp::Json(nullptr);
}

// Строго разбирает строковый неотрицательный целочисленный ID жалобы (int(report_id) >= 0).
[[nodiscard]] std::int64_t parse_non_negative_report_id(
    std::string_view raw, std::string_view error_message) {
  std::size_t start = 0;
  std::size_t end = raw.size();
  while (start < end &&
         std::isspace(static_cast<unsigned char>(raw[start])) != 0) {
    ++start;
  }
  while (end > start &&
         std::isspace(static_cast<unsigned char>(raw[end - 1])) != 0) {
    --end;
  }
  if (start == end) {
    throw SynapseError(HttpStatus::BAD_REQUEST, error_message,
                       Codes::INVALID_PARAM);
  }
  std::string_view trimmed = raw.substr(start, end - start);
  if (trimmed.front() == '+') {
    trimmed.remove_prefix(1);
    if (trimmed.empty() || trimmed.front() == '-' || trimmed.front() == '+') {
      throw SynapseError(HttpStatus::BAD_REQUEST, error_message,
                         Codes::INVALID_PARAM);
    }
  }
  std::int64_t value = 0;
  const char* const begin_ptr = trimmed.data();
  const char* const end_ptr = trimmed.data() + trimmed.size();
  const auto [ptr, ec] = std::from_chars(begin_ptr, end_ptr, value);
  if (ec != std::errc{} || ptr != end_ptr || value < 0) {
    throw SynapseError(HttpStatus::BAD_REQUEST, error_message,
                       Codes::INVALID_PARAM);
  }
  return value;
}

// Проверяет и извлекает булевы параметры delete-запроса комнаты (block/purge/force_purge).
struct RoomDeleteFlags {
  bool block = false;
  bool purge = true;
  bool force_purge = false;
};

[[nodiscard]] RoomDeleteFlags parse_room_delete_flags(const pcp::Json& content) {
  RoomDeleteFlags flags;

  if (content.contains("block") && !content["block"].is_null()) {
    if (!content["block"].is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Param 'block' must be a boolean, if given",
                         Codes::BAD_JSON);
    }
    flags.block = content["block"].get<bool>();
  }
  if (content.contains("purge") && !content["purge"].is_null()) {
    if (!content["purge"].is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Param 'purge' must be a boolean, if given",
                         Codes::BAD_JSON);
    }
    flags.purge = content["purge"].get<bool>();
  }
  if (content.contains("force_purge") && !content["force_purge"].is_null()) {
    if (!content["force_purge"].is_boolean()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Param 'force_purge' must be a boolean, if given",
                         Codes::BAD_JSON);
    }
    flags.force_purge = content["force_purge"].get<bool>();
  }
  return flags;
}

// Преобразует ScheduledTask удаления комнаты в ответ Admin API.
[[nodiscard]] pcp::Json convert_delete_task_to_response(
    const ScheduledTask& task) {
  return pcp::Json{
      {"delete_id", task.id},
      {"room_id", opt_str_to_json(task.resource_id)},
      {"status", std::string(pcp::util::task_status_to_string(task.status))},
      {"shutdown_room", task.result.has_value() ? *task.result
                                                : pcp::Json(nullptr)},
  };
}

// Строит функцию разрешения псевдонимов комнат для ResolveRoomIdMixin.
[[nodiscard]] pcp::http::ResolveRoomIdMixin::LookupRoomAliasFn
make_room_alias_lookup(pcp::HomeServer& hs) {
  auto directory = hs.get_directory_handler();
  return [directory = std::move(directory)](
             const RoomAlias& alias)
             -> std::pair<RoomID, std::optional<std::vector<std::string>>> {
    const pcp::Json res = directory->get_association(alias);
    const RoomID room_id =
        RoomID::from_string(res.at("room_id").get<std::string>());
    std::optional<std::vector<std::string>> servers_opt;
    if (res.contains("servers") && res["servers"].is_array()) {
      std::vector<std::string> servers;
      for (const auto& srv : res["servers"]) {
        if (srv.is_string()) {
          servers.push_back(srv.get<std::string>());
        }
      }
      servers_opt = std::move(servers);
    }
    return {room_id, std::move(servers_opt)};
  };
}

// Преобразует комнату объявлений в JSON-ответ Admin API.
[[nodiscard]] pcp::Json serialize_announcement_room(
    const pcp::config::ServerAnnouncementRoom& room,
    const std::optional<std::string>& room_id) {
  pcp::Json allowed = pcp::Json::array();
  for (const auto& uid : room.allowed_user_ids) {
    allowed.push_back(uid);
  }
  pcp::Json excluded = pcp::Json::array();
  for (const auto& uid : room.excluded_user_ids) {
    excluded.push_back(uid);
  }
  return pcp::Json{
      {"id", room.config_id},
      {"room_id", opt_str_to_json(room_id)},
      {"room_name", room.room_name},
      {"room_topic", opt_str_to_json(room.room_topic)},
      {"room_avatar_url", opt_str_to_json(room.room_avatar_url)},
      {"allowed_user_ids", std::move(allowed)},
      {"excluded_user_ids", std::move(excluded)},
  };
}

// Преобразует запись LocalMedia в словарь attr.asdict(m) (MediaInfo).
[[nodiscard]] pcp::Json local_media_to_json(const LocalMedia& m) {
  return pcp::Json{
      {"media_id", m.media_id},
      {"media_type", opt_str_to_json(m.media_type)},
      {"media_length", opt_i64_to_json(m.media_length)},
      {"upload_name", opt_str_to_json(m.upload_name)},
      {"created_ts", m.created_ts},
      {"url_cache", opt_str_to_json(m.url_cache)},
      {"last_access_ts", opt_i64_to_json(m.last_access_ts)},
      {"quarantined_by", opt_str_to_json(m.quarantined_by)},
      {"safe_from_quarantine", m.safe_from_quarantine},
      {"user_id", opt_str_to_json(m.user_id)},
      {"authenticated", opt_bool_to_json(m.authenticated)},
      {"sha256", opt_str_to_json(m.sha256)},
  };
}

}  // namespace

// ============================================================================
// PurgeHistoryRestServlet и PurgeHistoryStatusRestServlet
// ============================================================================

PurgeHistoryRestServlet::PurgeHistoryRestServlet(pcp::HomeServer& hs)
    : pagination_handler_(hs.get_pagination_handler()),
      store_(hs.get_datastore()),
      auth_(hs.get_auth()) {
  PATTERN = admin_patterns(
      "/purge_history/(?P<room_id>[^/]*)(/(?P<event_id>[^/]*))?$");
}

ServletResult PurgeHistoryRestServlet::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const pcp::Json body =
      parse_json_object_from_request(request, /*allow_empty_body=*/true);

  bool delete_local_events = false;
  if (body.contains("delete_local_events") &&
      !body["delete_local_events"].is_null()) {
    delete_local_events = json_truthy(body["delete_local_events"]);
  }

  const std::string room_id = capture_or_empty(request, "room_id");

  // Учитываем различие между отсутствием необязательного сегмента event_id
  // и пустой строкой при завершающем слеше.
  std::optional<std::string> event_id;
  if (has_optional_segment_after(request, "/purge_history/")) {
    event_id = capture_or_empty(request, "event_id");
  }

  std::string token;
  const auto log = admin_rooms_logger();

  if (!event_id.has_value()) {
    if (body.contains("purge_up_to_event_id") &&
        !body["purge_up_to_event_id"].is_null()) {
      if (!body["purge_up_to_event_id"].is_string()) {
        throw SynapseError(HttpStatus::BAD_REQUEST,
                           "purge_up_to_event_id must be a string",
                           Codes::BAD_JSON);
      }
      event_id = body["purge_up_to_event_id"].get<std::string>();
    }
  }

  if (event_id.has_value()) {
    const pcp::events::EventPtr event =
        store_->events_worker->get_event(*event_id);
    if (event == nullptr || event->room_id() != room_id) {
      throw SynapseError(HttpStatus::BAD_REQUEST, "Event is for wrong room.");
    }

    const auto stream_ord = event->internal_metadata().stream_ordering();
    if (!stream_ord.has_value()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "Event has no stream_ordering");
    }
    // RoomStreamToken принимает stream первым, topological вторым.
    const pcp::types::RoomStreamToken room_token(*stream_ord, event->depth());
    const pcp::types::InstanceMapResolver* resolver =
        store_->instance_map_resolver();
    token = resolver != nullptr ? room_token.to_string(*resolver)
                                : room_token.to_string();

    log->infof("[purge] purging up to token %s (event_id %s)", token.c_str(),
               event_id->c_str());
  } else if (body.contains("purge_up_to_ts")) {
    const auto& ts_val = body["purge_up_to_ts"];
    if (!is_strict_int(ts_val)) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "purge_up_to_ts must be an int", Codes::BAD_JSON);
    }
    const std::int64_t ts = ts_val.get<std::int64_t>();
    const std::int64_t stream_ordering =
        store_->metrics->find_first_stream_ordering_after_ts(ts);

    // Эквивалент StreamWorkerStore::get_room_event_before_stream_ordering
    // без подключения заголовка main/stream.hpp рядом с controllers.hpp.
    struct EventBeforeOrdering {
      std::int64_t stream_ordering = 0;
      std::int64_t topological_ordering = 0;
      std::string event_id;
    };
    const auto r = store_->db_pool().run_interaction(
        "get_room_event_before_stream_ordering",
        [&room_id, stream_ordering](
            pcp::storage::LoggingTransaction& txn)
            -> std::optional<EventBeforeOrdering> {
          static constexpr std::string_view kSql = R"SQL(
              SELECT stream_ordering, topological_ordering, event_id
              FROM events
              LEFT JOIN rejections USING (event_id)
              WHERE room_id = ?
                  AND stream_ordering <= ?
                  AND NOT outlier
                  AND rejections.event_id IS NULL
              ORDER BY stream_ordering DESC
              LIMIT 1
          )SQL";
          txn.execute(kSql,
                      {pcp::storage::SqlValue(room_id),
                       pcp::storage::SqlValue(stream_ordering)});
          const auto row = txn.fetchone();
          if (!row.has_value() || row->size() < 3) {
            return std::nullopt;
          }
          return EventBeforeOrdering{
              .stream_ordering =
                  pcp::storage::sql_as_int((*row)[0]),
              .topological_ordering =
                  pcp::storage::sql_as_int((*row)[1]),
              .event_id = pcp::storage::sql_as_str((*row)[2]),
          };
        });
    if (!r.has_value()) {
      log->warningf(
          "[purge] purging events not possible: No event found (received_ts "
          "%lld => stream_ordering %lld)",
          static_cast<long long>(ts),
          static_cast<long long>(stream_ordering));
      throw SynapseError(HttpStatus::NOT_FOUND,
                         "there is no event to be purged", Codes::NOT_FOUND);
    }
    token = "t" + std::to_string(r->topological_ordering) + "-" +
            std::to_string(r->stream_ordering);
    log->infof(
        "[purge] purging up to token %s (received_ts %lld => stream_ordering "
        "%lld)",
        token.c_str(), static_cast<long long>(ts),
        static_cast<long long>(stream_ordering));
  } else {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "must specify purge_up_to_event_id or purge_up_to_ts", Codes::BAD_JSON);
  }

  const std::string purge_id = pagination_handler_->start_purge_history(
      room_id, token, /*delete_local_events=*/delete_local_events);

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"purge_id", purge_id}});
}

PurgeHistoryStatusRestServlet::PurgeHistoryStatusRestServlet(
    pcp::HomeServer& hs)
    : pagination_handler_(hs.get_pagination_handler()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/purge_history_status/(?P<purge_id>[^/]*)$");
}

ServletResult PurgeHistoryStatusRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string purge_id = capture_or_empty(request, "purge_id");
  const auto purge_task = pagination_handler_->get_delete_task(purge_id);
  if (!purge_task.has_value() ||
      purge_task->action !=
          std::string(pcp::handlers::PURGE_HISTORY_ACTION_NAME)) {
    throw NotFoundError("purge id '" + purge_id + "' not found");
  }

  const std::string status =
      (purge_task->status == TaskStatus::COMPLETE ||
       purge_task->status == TaskStatus::FAILED)
          ? std::string(pcp::util::task_status_to_string(purge_task->status))
          : std::string("active");

  pcp::Json result = {{"status", status}};
  if (purge_task->error.has_value() && !purge_task->error->empty()) {
    result["error"] = *purge_task->error;
  }
  return std::make_pair(HttpStatus::OK, std::move(result));
}

// ============================================================================
// AdminRoomHierarchy
// ============================================================================

AdminRoomHierarchy::AdminRoomHierarchy(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      room_summary_handler_(hs.get_room_summary_handler()),
      store_(hs.get_datastore()),
      storage_controllers_(hs.get_storage_controllers()) {
  PATTERN = admin_patterns("/rooms/(?P<room_id>[^/]*)/hierarchy$");
}

ServletResult AdminRoomHierarchy::on_GET(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);

  const std::string room_id = capture_or_empty(request, "room_id");
  const auto max_depth = parse_integer(request, "max_depth");
  const auto limit = parse_integer(request, "limit");
  const auto from_token = parse_string(request, "from");

  pcp::Json room_entry_summary = room_summary_handler_->get_room_hierarchy(
      requester, room_id,
      /*suggested_only=*/false,
      /*omit_remote_room_hierarchy=*/true,
      /*admin_skip_room_visibility_check=*/true, max_depth, limit, from_token);

  return std::make_pair(HttpStatus::OK, std::move(room_entry_summary));
}

// ============================================================================
// RoomRestV2Servlet
// ============================================================================

RoomRestV2Servlet::RoomRestV2Servlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      pagination_handler_(hs.get_pagination_handler()),
      module_api_callbacks_(hs.get_module_api_callbacks()) {
  PATTERN = admin_patterns("/rooms/(?P<room_id>[^/]*)$", "v2");
}

ServletResult RoomRestV2Servlet::on_DELETE(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string room_id = capture_or_empty(request, "room_id");

  const pcp::Json content = parse_json_object_from_request(request);
  const RoomDeleteFlags flags = parse_room_delete_flags(content);

  if (!RoomID::is_valid(room_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       room_id + " is not a legal room ID");
  }

  // Проверяем право на закрытие комнаты до запуска фоновой задачи.
  if (module_api_callbacks_ != nullptr &&
      !module_api_callbacks_->third_party_event_rules.check_can_shutdown_room(
          requester.user_id, room_id)) {
    throw SynapseError(403, "Shutdown of this room is forbidden",
                       Codes::FORBIDDEN);
  }

  ShutdownRoomParams params;
  params.new_room_user_id = optional_string_member(content, "new_room_user_id");
  params.new_room_name = optional_string_member(content, "room_name");
  params.message = optional_string_member(content, "message");
  params.requester_user_id = requester.user_id;
  params.block = flags.block;
  params.purge = flags.purge;
  params.force_purge = flags.force_purge;

  const std::string delete_id =
      pagination_handler_->start_shutdown_and_purge_room(room_id, params);

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"delete_id", delete_id}});
}

// ============================================================================
// DeleteRoomStatusByRoomIdRestServlet & DeleteRoomStatusByDeleteIdRestServlet
// ============================================================================

DeleteRoomStatusByRoomIdRestServlet::DeleteRoomStatusByRoomIdRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), pagination_handler_(hs.get_pagination_handler()) {
  PATTERN = admin_patterns("/rooms/(?P<room_id>[^/]*)/delete_status$", "v2");
}

ServletResult DeleteRoomStatusByRoomIdRestServlet::on_GET(
    SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string room_id = capture_or_empty(request, "room_id");
  if (!RoomID::is_valid(room_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       room_id + " is not a legal room ID");
  }

  const auto delete_tasks =
      pagination_handler_->get_delete_tasks_by_room(room_id);
  if (delete_tasks.empty()) {
    throw NotFoundError("No delete task for room_id '" + room_id + "' found");
  }

  pcp::Json results = pcp::Json::array();
  for (const auto& task : delete_tasks) {
    results.push_back(convert_delete_task_to_response(task));
  }
  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"results", std::move(results)}});
}

DeleteRoomStatusByDeleteIdRestServlet::DeleteRoomStatusByDeleteIdRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()), pagination_handler_(hs.get_pagination_handler()) {
  PATTERN = admin_patterns("/rooms/delete_status/(?P<delete_id>[^/]*)$", "v2");
}

ServletResult DeleteRoomStatusByDeleteIdRestServlet::on_GET(
    SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string delete_id = capture_or_empty(request, "delete_id");
  const auto delete_task = pagination_handler_->get_delete_task(delete_id);
  if (!delete_task.has_value() ||
      (delete_task->action !=
           std::string(pcp::handlers::PURGE_ROOM_ACTION_NAME) &&
       delete_task->action !=
           std::string(pcp::handlers::SHUTDOWN_AND_PURGE_ROOM_ACTION_NAME))) {
    throw NotFoundError("delete id '" + delete_id + "' not found");
  }

  return std::make_pair(HttpStatus::OK,
                        convert_delete_task_to_response(*delete_task));
}

// ============================================================================
// ListRoomRestServlet
// ============================================================================

ListRoomRestServlet::ListRoomRestServlet(pcp::HomeServer& hs)
    : store_(hs.get_datastore()),
      auth_(hs.get_auth()),
      admin_handler_(hs.get_admin_handler()) {
  PATTERN = admin_patterns("/rooms$");
}

ServletResult ListRoomRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::int64_t start = parse_integer(request, "from", 0).value_or(0);
  const std::int64_t limit = parse_integer(request, "limit", 100).value_or(100);

  const std::vector<std::pair<std::string, RoomSortOrder>> room_sort_orders = {
      {"alphabetical", RoomSortOrder::ALPHABETICAL},
      {"size", RoomSortOrder::SIZE},
      {"name", RoomSortOrder::NAME},
      {"canonical_alias", RoomSortOrder::CANONICAL_ALIAS},
      {"joined_members", RoomSortOrder::JOINED_MEMBERS},
      {"joined_local_members", RoomSortOrder::JOINED_LOCAL_MEMBERS},
      {"version", RoomSortOrder::VERSION},
      {"creator", RoomSortOrder::CREATOR},
      {"encryption", RoomSortOrder::ENCRYPTION},
      {"federatable", RoomSortOrder::FEDERATABLE},
      {"public", RoomSortOrder::PUBLIC},
      {"join_rules", RoomSortOrder::JOIN_RULES},
      {"guest_access", RoomSortOrder::GUEST_ACCESS},
      {"history_visibility", RoomSortOrder::HISTORY_VISIBILITY},
      {"state_events", RoomSortOrder::STATE_EVENTS},
  };
  std::vector<std::string> allowed_order_by;
  allowed_order_by.reserve(room_sort_orders.size());
  for (const auto& [str, _] : room_sort_orders) {
    allowed_order_by.push_back(str);
  }

  const std::string order_by =
      parse_string(request, "order_by", std::string("name"), false,
                   allowed_order_by)
          .value_or("name");

  const auto search_term =
      parse_string(request, "search_term", std::nullopt, false, std::nullopt,
                   "utf-8");
  if (search_term.has_value() && search_term->empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "search_term cannot be an empty string",
                       Codes::INVALID_PARAM);
  }

  const auto public_rooms = parse_boolean(request, "public_rooms");
  const auto empty_rooms = parse_boolean(request, "empty_rooms");
  const Direction direction =
      parse_enum<Direction>(request, "dir",
                            std::optional<Direction>(Direction::FORWARDS))
          .value_or(Direction::FORWARDS);
  const bool reverse_order = (direction == Direction::BACKWARDS);

  auto [rooms, total_rooms] = store_->room->get_rooms_paginate(
      start, limit, order_by, reverse_order, search_term, public_rooms,
      empty_rooms);

  pcp::Json response = {
      {"offset", start},
      {"rooms", std::move(rooms)},
      {"total_rooms", total_rooms},
  };

  if ((start + limit) < total_rooms) {
    response["next_batch"] = start + limit;
  }
  if (start > 0) {
    response["prev_batch"] = (start > limit) ? (start - limit) : 0;
  }

  return std::make_pair(HttpStatus::OK, std::move(response));
}

// ============================================================================
// RoomRestServlet
// ============================================================================

RoomRestServlet::RoomRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      room_shutdown_handler_(hs.get_room_shutdown_handler()),
      pagination_handler_(hs.get_pagination_handler()),
      storage_controllers_(hs.get_storage_controllers()),
      clock_(hs.get_clock_shared()) {
  PATTERN = admin_patterns("/rooms/(?P<room_id>[^/]*)$");
}

ServletResult RoomRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string room_id = capture_or_empty(request, "room_id");
  const auto ret = store_->room->get_room_with_stats(room_id);
  if (!ret.has_value()) {
    throw NotFoundError("Room not found");
  }

  const auto members = store_->roommember->get_users_in_room(room_id);
  pcp::Json result = ret->to_json();
  result["joined_local_devices"] =
      store_->devices->count_devices_by_users(members);
  result["forgotten"] = store_->roommember->is_locally_forgotten_room(room_id);

  const pcp::events::EventPtr tombstone_event =
      storage_controllers_->state->get_current_state_event(
          room_id, std::string(pcp::api::EventTypes::Tombstone), "");
  result["tombstoned"] = (tombstone_event != nullptr);
  if (tombstone_event != nullptr && tombstone_event->content().is_object() &&
      tombstone_event->content().contains("replacement_room")) {
    result["replacement_room"] = tombstone_event->content()["replacement_room"];
  } else {
    result["replacement_room"] = nullptr;
  }

  return std::make_pair(HttpStatus::OK, std::move(result));
}

ServletResult RoomRestServlet::on_DELETE(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string room_id = capture_or_empty(request, "room_id");

  const pcp::Json content = parse_json_object_from_request(request);
  const RoomDeleteFlags flags = parse_room_delete_flags(content);

  ShutdownRoomParams params;
  params.new_room_user_id = optional_string_member(content, "new_room_user_id");
  params.new_room_name = optional_string_member(content, "room_name");
  params.message = optional_string_member(content, "message");
  params.requester_user_id = requester.user_id;
  params.block = flags.block;
  params.purge = flags.purge;
  params.force_purge = flags.force_purge;

  const pcp::types::ShutdownRoomResponse ret =
      room_shutdown_handler_->shutdown_room(room_id, params);

  if (flags.purge) {
    try {
      pagination_handler_->purge_room(room_id, /*force=*/flags.force_purge);
    } catch (const NotFoundError&) {
      if (!flags.block) {
        throw;
      }
      // Неизвестную комнату можно заблокировать — сбой очистки здесь допустим.
    }
  }

  return std::make_pair(HttpStatus::OK, ret.to_json());
}

// ============================================================================
// RoomMembersRestServlet
// ============================================================================

RoomMembersRestServlet::RoomMembersRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/rooms/(?P<room_id>[^/]*)/members$");
}

ServletResult RoomMembersRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string room_id = capture_or_empty(request, "room_id");
  if (!store_->room->get_room(room_id).has_value()) {
    throw NotFoundError("Room not found");
  }

  const auto members = store_->roommember->get_users_in_room(room_id);
  pcp::Json response = {
      {"members", members},
      {"total", static_cast<std::int64_t>(members.size())},
  };
  return std::make_pair(HttpStatus::OK, std::move(response));
}

// ============================================================================
// RoomStateRestServlet
// ============================================================================

RoomStateRestServlet::RoomStateRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      storage_controllers_(hs.get_storage_controllers()),
      clock_(hs.get_clock_shared()),
      event_serializer_(hs.get_event_client_serializer()) {
  PATTERN = admin_patterns("/rooms/(?P<room_id>[^/]*)/state$");
}

ServletResult RoomStateRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string room_id = capture_or_empty(request, "room_id");
  if (!store_->room->get_room(room_id).has_value()) {
    throw NotFoundError("Room not found");
  }

  std::optional<StateFilter> state_filter;
  const auto type = parse_string(request, "type");
  if (type.has_value() && !type->empty()) {
    state_filter = StateFilter::from_types(
        {{*type, std::optional<std::string>(std::nullopt)}});
  }

  const pcp::types::StateMap<std::string> event_ids =
      storage_controllers_->state->get_current_state_ids(room_id, state_filter);

  std::vector<std::string> id_vec;
  id_vec.reserve(event_ids.size());
  for (const auto& [_, ev_id] : event_ids) {
    id_vec.push_back(ev_id);
  }

  const auto events_map = store_->events_worker->get_events(id_vec);
  std::vector<FilteredEvent> filtered;
  filtered.reserve(events_map.size());
  for (const auto& ev_id : id_vec) {
    const auto it = events_map.find(ev_id);
    if (it != events_map.end() && it->second != nullptr) {
      filtered.push_back(FilteredEvent::state(it->second));
    }
  }

  const std::int64_t now = clock_->time_msec();
  const pcp::Json room_state =
      event_serializer_->serialize_events(filtered, now);

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"state", room_state}});
}

// ============================================================================
// JoinRoomAliasServlet
// ============================================================================

JoinRoomAliasServlet::JoinRoomAliasServlet(pcp::HomeServer& hs)
    : ResolveRoomIdMixin(make_room_alias_lookup(hs)),
      hs_(hs),
      auth_(hs.get_auth()),
      admin_handler_(hs.get_admin_handler()),
      store_(hs.get_datastore()),
      storage_controllers_(hs.get_storage_controllers()),
      room_member_handler_(hs.get_room_member_handler()) {
  PATTERN = admin_patterns("/join/(?P<room_identifier>[^/]*)$");
}

ServletResult JoinRoomAliasServlet::on_POST(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string room_identifier =
      capture_or_empty(request, "room_identifier");

  const pcp::Json content = parse_json_object_from_request(request);
  assert_params_in_dict(content, {"user_id"});
  const UserID target_user =
      UserID::from_string(content["user_id"].get<std::string>());

  if (!hs_.is_mine(target_user)) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "This endpoint can only be used with local users");
  }

  if (!admin_handler_->get_user(target_user).has_value()) {
    throw NotFoundError("User not found");
  }

  std::optional<std::vector<std::string>> remote_room_hosts;
  const auto server_names = request.get_args("server_name");
  if (!server_names.empty()) {
    remote_room_hosts = server_names;
  }

  auto [room_id, resolved_hosts] =
      resolve_room_id(room_identifier, remote_room_hosts);

  const Requester fake_requester = pcp::types::create_requester(
      target_user, std::nullopt, false, {}, false, std::nullopt, std::nullopt,
      requester.authenticated_entity);

  // Отправляем invite, если комната не является публичной.
  const pcp::events::EventPtr join_rules_event =
      storage_controllers_->state->get_current_state_event(
          room_id, std::string(pcp::api::EventTypes::JoinRules), "");
  if (join_rules_event != nullptr) {
    bool is_public = false;
    const auto& jc = join_rules_event->content();
    if (jc.is_object() && jc.contains("join_rule") && jc["join_rule"].is_string()) {
      is_public =
          (jc["join_rule"].get_ref<const std::string&>() == JoinRules::PUBLIC);
    }
    if (!is_public) {
      (void)room_member_handler_->update_membership(
          requester, fake_requester.user(), room_id, "invite",
          /*txn_id=*/std::nullopt,
          resolved_hosts.value_or(std::vector<std::string>{}),
          /*third_party_signed=*/std::nullopt, /*ratelimit=*/false);
    }
  }

  (void)room_member_handler_->update_membership(
      fake_requester, fake_requester.user(), room_id, "join",
      /*txn_id=*/std::nullopt,
      resolved_hosts.value_or(std::vector<std::string>{}),
      /*third_party_signed=*/std::nullopt, /*ratelimit=*/false);

  return std::make_pair(HttpStatus::OK, pcp::Json{{"room_id", room_id}});
}

// ============================================================================
// MakeRoomAdminRestServlet
// ============================================================================

MakeRoomAdminRestServlet::MakeRoomAdminRestServlet(pcp::HomeServer& hs)
    : ResolveRoomIdMixin(make_room_alias_lookup(hs)),
      hs_(hs),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      storage_controllers_(hs.get_storage_controllers()),
      event_creation_handler_(hs.get_event_creation_handler()),
      room_member_handler_(hs.get_room_member_handler()) {
  PATTERN = admin_patterns("/rooms/(?P<room_identifier>[^/]*)/make_room_admin$");
}

ServletResult MakeRoomAdminRestServlet::on_POST(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string room_identifier =
      capture_or_empty(request, "room_identifier");
  const pcp::Json content =
      parse_json_object_from_request(request, /*allow_empty_body=*/true);

  auto [room_id, _] = resolve_room_id(room_identifier);

  const std::string user_to_add =
      optional_string_member(content, "user_id").value_or(requester.user_id);

  const StateFilter filter = StateFilter::from_types({
      {std::string(pcp::api::EventTypes::Create), std::string("")},
      {std::string(pcp::api::EventTypes::PowerLevels), std::string("")},
      {std::string(pcp::api::EventTypes::JoinRules), std::string("")},
      {std::string(pcp::api::EventTypes::Member), user_to_add},
  });

  const pcp::types::StateMap<pcp::events::EventPtr> filtered_room_state =
      storage_controllers_->state->get_current_state(room_id, filter);
  if (filtered_room_state.empty()) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Server not in room");
  }

  const auto create_it = filtered_room_state.find(
      {std::string(pcp::api::EventTypes::Create), std::string("")});
  if (create_it == filtered_room_state.end() || create_it->second == nullptr) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Server not in room");
  }
  const pcp::events::EventPtr& create_event = create_it->second;

  const auto pl_it = filtered_room_state.find(
      {std::string(pcp::api::EventTypes::PowerLevels), std::string("")});
  const pcp::events::EventPtr power_levels =
      (pl_it != filtered_room_state.end()) ? pl_it->second : nullptr;

  pcp::Json pl_content = pcp::Json::object();
  std::string admin_user_id;

  if (power_levels != nullptr) {
    const auto& pl_c = power_levels->content();
    pcp::Json user_power = pcp::Json::object();
    if (pl_c.is_object() && pl_c.contains("users") && pl_c["users"].is_object()) {
      user_power = pl_c["users"];
    }

    // Сортируем локальных администраторов по уровню прав по возрастанию,
    // как в upstream Synapse (`admin_users.sort(key=lambda u: user_power[u])`).
    std::vector<std::pair<std::string, double>> sorted_admins;
    for (const auto& [uid, level] : user_power.items()) {
      if (!hs_.is_mine_id(uid)) {
        continue;
      }
      double val = 0.0;
      if (level.is_number_integer()) {
        val = static_cast<double>(level.get<std::int64_t>());
      } else if (level.is_number_unsigned()) {
        val = static_cast<double>(level.get<std::uint64_t>());
      } else if (level.is_number_float()) {
        val = level.get<double>();
      }
      sorted_admins.emplace_back(uid, val);
    }
    std::stable_sort(sorted_admins.begin(), sorted_admins.end(),
                     [](const auto& lhs, const auto& rhs) {
                       return lhs.second < rhs.second;
                     });

    std::vector<std::string> admin_users;
    admin_users.reserve(sorted_admins.size() + 2);
    for (const auto& [uid, _] : sorted_admins) {
      admin_users.push_back(uid);
    }

    if (create_event->room_version().msc4289_creator_power_enabled) {
      std::vector<std::string> creators;
      const auto& cc = create_event->content();
      if (cc.is_object() && cc.contains("additional_creators") &&
          cc["additional_creators"].is_array()) {
        for (const auto& item : cc["additional_creators"]) {
          if (item.is_string()) {
            creators.push_back(item.get<std::string>());
          }
        }
      }
      creators.push_back(create_event->sender());
      for (const auto& creator : creators) {
        if (hs_.is_mine_id(creator)) {
          // Создатели добавляются в конец после сортировки.
          admin_users.push_back(creator);
        }
      }
    }

    if (admin_users.empty()) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "No local admin user in room");
    }

    bool found_joined_admin = false;
    for (auto it = admin_users.rbegin(); it != admin_users.rend(); ++it) {
      const auto [current_membership_type, _] =
          store_->roommember->get_local_current_membership_for_user_in_room(
              *it, room_id);
      if (current_membership_type.has_value() &&
          *current_membership_type == "join") {
        admin_user_id = *it;
        found_joined_admin = true;
        break;
      }
    }

    if (!found_joined_admin) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "No local admin user in room");
    }

    pl_content = power_levels->content();
  } else {
    // Без m.room.power_levels правами обладает создатель комнаты.
    pl_content = pcp::Json::object();
    admin_user_id = create_event->sender();
    if (!hs_.is_mine_id(admin_user_id)) {
      throw SynapseError(HttpStatus::BAD_REQUEST,
                         "No local admin user in room");
    }
  }

  pcp::Json new_pl_content =
      pl_content.is_object() ? pl_content : pcp::Json::object();
  pcp::Json new_users = pcp::Json::object();
  if (new_pl_content.contains("users") && new_pl_content["users"].is_object()) {
    new_users = new_pl_content["users"];
  }
  const pcp::Json admin_level =
      new_users.contains(admin_user_id) ? new_users[admin_user_id]
                                        : pcp::Json(100);
  new_users[user_to_add] = admin_level;
  new_pl_content["users"] = std::move(new_users);

  const Requester fake_requester = pcp::types::create_requester(
      admin_user_id, std::nullopt, false, {}, false, std::nullopt, std::nullopt,
      requester.authenticated_entity);

  try {
    const pcp::Json event_dict = {
        {"content", std::move(new_pl_content)},
        {"sender", admin_user_id},
        {"type", std::string(pcp::api::EventTypes::PowerLevels)},
        {"state_key", ""},
        {"room_id", room_id},
    };
    (void)event_creation_handler_->create_and_send_nonmember_event(
        fake_requester, event_dict);
  } catch (const AuthError&) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "No local admin user in room with power to update power levels.");
  }

  // Если пользователь ещё не в комнате (и не приглашён) и комната не публичная,
  // приглашаем его.
  bool is_joined = false;
  const auto mem_it = filtered_room_state.find(
      {std::string(pcp::api::EventTypes::Member), user_to_add});
  if (mem_it != filtered_room_state.end() && mem_it->second != nullptr) {
    const auto& mc = mem_it->second->content();
    if (mc.is_object() && mc.contains("membership") && mc["membership"].is_string()) {
      const auto& mem = mc["membership"].get_ref<const std::string&>();
      is_joined =
          (mem == Membership::JOIN || mem == Membership::INVITE);
    }
  }
  if (is_joined) {
    return std::make_pair(HttpStatus::OK, pcp::Json::object());
  }

  bool is_public = false;
  const auto jr_it = filtered_room_state.find(
      {std::string(pcp::api::EventTypes::JoinRules), std::string("")});
  if (jr_it != filtered_room_state.end() && jr_it->second != nullptr) {
    const auto& jc = jr_it->second->content();
    if (jc.is_object() && jc.contains("join_rule") && jc["join_rule"].is_string()) {
      is_public =
          (jc["join_rule"].get_ref<const std::string&>() == JoinRules::PUBLIC);
    }
  }
  if (is_public) {
    return std::make_pair(HttpStatus::OK, pcp::Json::object());
  }

  (void)room_member_handler_->update_membership(
      fake_requester, UserID::from_string(user_to_add), room_id,
      std::string(Membership::INVITE));

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// ForwardExtremitiesRestServlet
// ============================================================================

ForwardExtremitiesRestServlet::ForwardExtremitiesRestServlet(pcp::HomeServer& hs)
    : ResolveRoomIdMixin(make_room_alias_lookup(hs)),
      hs_(hs),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()) {
  PATTERN =
      admin_patterns("/rooms/(?P<room_identifier>[^/]*)/forward_extremities$");
}

ServletResult ForwardExtremitiesRestServlet::on_DELETE(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string room_identifier =
      capture_or_empty(request, "room_identifier");
  auto [room_id, _] = resolve_room_id(room_identifier);

  const std::int64_t deleted_count =
      store_->forward_extremities->delete_forward_extremities_for_room(room_id);
  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"deleted", deleted_count}});
}

ServletResult ForwardExtremitiesRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string room_identifier =
      capture_or_empty(request, "room_identifier");
  auto [room_id, _] = resolve_room_id(room_identifier);

  const auto extremities =
      store_->forward_extremities->get_forward_extremities_for_room(room_id);
  pcp::Json results = pcp::Json::array();
  for (const auto& ex : extremities) {
    results.push_back(pcp::Json{
        {"event_id", ex.event_id},
        {"state_group", ex.state_group},
        {"depth", ex.depth},
        {"received_ts", opt_i64_to_json(ex.received_ts)},
    });
  }

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"count", static_cast<std::int64_t>(extremities.size())},
          {"results", std::move(results)},
      });
}

// ============================================================================
// RoomEventContextServlet
// ============================================================================

RoomEventContextServlet::RoomEventContextServlet(pcp::HomeServer& hs)
    : hs_(hs),
      clock_(hs.get_clock_shared()),
      room_context_handler_(hs.get_room_context_handler()),
      event_serializer_(hs.get_event_client_serializer()),
      auth_(hs.get_auth()) {
  PATTERN =
      admin_patterns("/rooms/(?P<room_id>[^/]*)/context/(?P<event_id>[^/]*)$");
}

ServletResult RoomEventContextServlet::on_GET(SynapseRequest& request) {
  const Requester requester =
      assert_requester_is_admin(*auth_, request);
  // Повторно гарантируем allow_guest=false (assert_requester_is_admin уже не пускает гостей).

  const std::string room_id = capture_or_empty(request, "room_id");
  const std::string event_id = capture_or_empty(request, "event_id");

  const std::int64_t limit = parse_integer(request, "limit", 10).value_or(10);

  const auto filter_json =
      parse_json(request, "filter", std::nullopt, false, "utf-8");
  std::optional<Filter> event_filter;
  if (filter_json.has_value() && !filter_json->is_null()) {
    event_filter.emplace(*filter_json);
  }

  const auto event_context = room_context_handler_->get_event_context(
      requester, room_id, event_id, limit,
      event_filter.has_value() ? &*event_filter : nullptr,
      /*use_admin_priviledge=*/true);
  if (!event_context.has_value()) {
    throw SynapseError(HttpStatus::NOT_FOUND, "Event not found.",
                       Codes::NOT_FOUND);
  }

  const std::int64_t time_now = clock_->time_msec();

  auto to_filtered_event = [](const pcp::FilteredEvent& fe) -> FilteredEvent {
    return FilteredEvent{fe.event, fe.membership};
  };

  std::vector<FilteredEvent> events_before;
  events_before.reserve(event_context->events_before.size());
  for (const auto& fe : event_context->events_before) {
    events_before.push_back(to_filtered_event(fe));
  }
  std::vector<FilteredEvent> events_after;
  events_after.reserve(event_context->events_after.size());
  for (const auto& fe : event_context->events_after) {
    events_after.push_back(to_filtered_event(fe));
  }
  std::vector<FilteredEvent> state_events;
  state_events.reserve(event_context->state.size());
  for (const auto& ev : event_context->state) {
    if (ev != nullptr) {
      state_events.push_back(FilteredEvent::state(ev));
    }
  }

  const pcp::events::BundledAggregationsMap* aggs =
      &event_context->aggregations;

  pcp::Json results = {
      {"events_before",
       event_serializer_->serialize_events(events_before, time_now, std::nullopt,
                                           aggs)},
      {"event",
       event_serializer_->serialize_event(to_filtered_event(event_context->event),
                                          time_now, std::nullopt, aggs)},
      {"events_after",
       event_serializer_->serialize_events(events_after, time_now, std::nullopt,
                                           aggs)},
      {"state",
       event_serializer_->serialize_events(state_events, time_now)},
      {"start", event_context->start},
      {"end", event_context->end},
  };

  return std::make_pair(HttpStatus::OK, std::move(results));
}

// ============================================================================
// BlockRoomRestServlet
// ============================================================================

BlockRoomRestServlet::BlockRoomRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/rooms/(?P<room_id>[^/]*)/block$");
}

ServletResult BlockRoomRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string room_id = capture_or_empty(request, "room_id");
  if (!RoomID::is_valid(room_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       room_id + " is not a legal room ID");
  }

  const auto blocked_by = store_->room->room_is_blocked_by(room_id);
  if (blocked_by.has_value()) {
    return std::make_pair(
        HttpStatus::OK,
        pcp::Json{{"block", true}, {"user_id", *blocked_by}});
  }
  return std::make_pair(HttpStatus::OK, pcp::Json{{"block", false}});
}

ServletResult BlockRoomRestServlet::on_PUT(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string room_id = capture_or_empty(request, "room_id");

  const pcp::Json content = parse_json_object_from_request(request);

  if (!RoomID::is_valid(room_id)) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       room_id + " is not a legal room ID");
  }

  assert_params_in_dict(content, {"block"});
  const auto& block_val = content["block"];
  if (!block_val.is_boolean()) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "Param 'block' must be a boolean.", Codes::BAD_JSON);
  }
  const bool block = block_val.get<bool>();

  if (block) {
    store_->room->block_room(room_id, requester.user_id);
  } else {
    store_->room->unblock_room(room_id);
  }

  return std::make_pair(HttpStatus::OK, pcp::Json{{"block", block}});
}

// ============================================================================
// RoomMessagesRestServlet
// ============================================================================

RoomMessagesRestServlet::RoomMessagesRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      clock_(hs.get_clock_shared()),
      pagination_handler_(hs.get_pagination_handler()),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      event_serializer_(hs.get_event_client_serializer()) {
  PATTERN = admin_patterns("/rooms/(?P<room_id>[^/]*)/messages$");
}

ServletResult RoomMessagesRestServlet::on_GET(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string room_id = capture_or_empty(request, "room_id");

  const pcp::streams::PaginationConfig pagination_config =
      pcp::streams::PaginationConfig::from_request(*store_, request,
                                                   /*default_limit=*/10);

  const auto filter_json =
      parse_json(request, "filter", std::nullopt, false, "utf-8");
  std::optional<Filter> event_filter;
  if (filter_json.has_value() && !filter_json->is_null()) {
    event_filter.emplace(*filter_json);
  }

  bool as_client_event = !request.has_arg("raw");
  if (event_filter.has_value()) {
    const auto& fj = event_filter->filter_json();
    if (fj.is_object() && fj.contains("event_format") &&
        fj["event_format"].is_string() &&
        fj["event_format"].get_ref<const std::string&>() == "federation") {
      as_client_event = false;
    }
  }

  const pcp::events::SerializeEventConfig serialize_options =
      event_serializer_->create_config(as_client_event,
                                       pcp::events::EventFormat::ClientV1,
                                       requester);

  const pcp::handlers::GetMessagesResult get_messages_result =
      pagination_handler_->get_messages(
          requester, room_id, pagination_config, as_client_event,
          event_filter.has_value() ? &*event_filter : nullptr,
          /*use_admin_priviledge=*/true);

  // Перевод encode_messages_response из synapse/rest/client/room.py.
  const std::int64_t time_now = clock_->time_msec();
  const pcp::events::BundledAggregationsMap* aggs =
      &get_messages_result.bundled_aggregations;

  const pcp::types::InstanceMapResolver* resolver =
      store_->instance_map_resolver();

  pcp::Json result = {
      {"chunk",
       event_serializer_->serialize_events(get_messages_result.messages_chunk,
                                           time_now, serialize_options, aggs)},
      {"start", resolver != nullptr
                    ? get_messages_result.start_token.to_string(*resolver)
                    : get_messages_result.start_token.to_string()},
  };

  if (get_messages_result.end_token.has_value()) {
    result["end"] =
        resolver != nullptr
            ? get_messages_result.end_token->to_string(*resolver)
            : get_messages_result.end_token->to_string();
  }

  if (get_messages_result.state.has_value()) {
    std::vector<FilteredEvent> state_filtered;
    state_filtered.reserve(get_messages_result.state->size());
    for (const auto& ev : *get_messages_result.state) {
      if (ev != nullptr) {
        state_filtered.push_back(FilteredEvent::state(ev));
      }
    }
    result["state"] = event_serializer_->serialize_events(
        state_filtered, time_now, serialize_options);
  }

  return std::make_pair(HttpStatus::OK, std::move(result));
}

// ============================================================================
// RoomTimestampToEventRestServlet
// ============================================================================

RoomTimestampToEventRestServlet::RoomTimestampToEventRestServlet(
    pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      timestamp_lookup_handler_(hs.get_timestamp_lookup_handler()) {
  PATTERN = admin_patterns("/rooms/(?P<room_id>[^/]*)/timestamp_to_event$");
}

ServletResult RoomTimestampToEventRestServlet::on_GET(
    SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string room_id = capture_or_empty(request, "room_id");

  const std::int64_t timestamp = parse_integer_required(request, "ts");
  const Direction direction =
      parse_enum<Direction>(request, "dir",
                            std::optional<Direction>(Direction::FORWARDS))
          .value_or(Direction::FORWARDS);

  auto [event_id, origin_server_ts] =
      timestamp_lookup_handler_->get_event_for_timestamp(
          requester, room_id, timestamp, direction);

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"event_id", std::move(event_id)},
          {"origin_server_ts", origin_server_ts},
      });
}

// ============================================================================
// EventRestServlet
// ============================================================================

EventRestServlet::EventRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      clock_(hs.get_clock_shared()),
      event_serializer_(hs.get_event_client_serializer()) {
  PATTERN = admin_patterns("/fetch_event/(?P<event_id>[^/]*)$");
}

ServletResult EventRestServlet::on_GET(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string event_id = capture_or_empty(request, "event_id");

  const pcp::events::EventPtr event = store_->events_worker->get_event(
      event_id, EventRedactBehaviour::as_is, /*get_prev_content=*/false,
      /*allow_rejected=*/false, /*allow_none=*/true);
  if (event == nullptr) {
    throw NotFoundError("Event not found");
  }

  const pcp::events::SerializeEventConfig config =
      event_serializer_->create_config(
          /*as_client_event=*/false, pcp::events::EventFormat::Raw, requester,
          /*event_field_allowlist=*/std::nullopt,
          /*include_stripped_room_state=*/true,
          /*include_admin_metadata=*/true);

  pcp::Json res = {
      {"event",
       event_serializer_->serialize_event(FilteredEvent::admin_override(event),
                                          clock_->time_msec(), config)},
  };
  return std::make_pair(HttpStatus::OK, std::move(res));
}

// ============================================================================
// EventReportsRestServlet
// ============================================================================

EventReportsRestServlet::EventReportsRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/event_reports$");
}

ServletResult EventReportsRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::int64_t start = parse_integer(request, "from", 0).value_or(0);
  const std::int64_t limit = parse_integer(request, "limit", 100).value_or(100);
  const Direction direction =
      parse_enum<Direction>(request, "dir",
                            std::optional<Direction>(Direction::BACKWARDS))
          .value_or(Direction::BACKWARDS);
  const auto user_id = parse_string(request, "user_id");
  const auto room_id = parse_string(request, "room_id");
  const auto event_sender_user_id =
      parse_string(request, "event_sender_user_id");

  if (start < 0) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "The start parameter must be a positive integer.",
                       Codes::INVALID_PARAM);
  }
  if (limit < 0) {
    throw SynapseError(HttpStatus::BAD_REQUEST,
                       "The limit parameter must be a positive integer.",
                       Codes::INVALID_PARAM);
  }

  auto [event_reports, total] = store_->room->get_event_reports_paginate(
      start, limit, direction, user_id, room_id, event_sender_user_id);

  pcp::Json ret = {
      {"event_reports", std::move(event_reports)},
      {"total", total},
  };
  if ((start + limit) < total) {
    ret["next_token"] = start + static_cast<std::int64_t>(
                                    ret["event_reports"].size());
  }

  return std::make_pair(HttpStatus::OK, std::move(ret));
}

// ============================================================================
// EventReportDetailRestServlet
// ============================================================================

EventReportDetailRestServlet::EventReportDetailRestServlet(pcp::HomeServer& hs)
    : auth_(hs.get_auth()), store_(hs.get_datastore()) {
  PATTERN = admin_patterns("/event_reports/(?P<report_id>[^/]*)$");
}

ServletResult EventReportDetailRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  static constexpr std::string_view kErrMsg =
      "The report_id parameter must be a string representing a positive "
      "integer.";
  const std::int64_t resolved_report_id = parse_non_negative_report_id(
      capture_or_empty(request, "report_id"), kErrMsg);

  const auto ret = store_->room->get_event_report(resolved_report_id);
  if (!ret.has_value() || !json_truthy(*ret)) {
    throw NotFoundError("Event report not found");
  }

  return std::make_pair(HttpStatus::OK, *ret);
}

ServletResult EventReportDetailRestServlet::on_DELETE(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  static constexpr std::string_view kErrMsg =
      "The report_id parameter must be a string representing a positive "
      "integer.";
  const std::int64_t resolved_report_id = parse_non_negative_report_id(
      capture_or_empty(request, "report_id"), kErrMsg);

  if (store_->room->delete_event_report(resolved_report_id)) {
    return std::make_pair(HttpStatus::OK, pcp::Json::object());
  }
  throw NotFoundError("Event report not found");
}

// ============================================================================
// QueryMediaById
// ============================================================================

QueryMediaById::QueryMediaById(pcp::HomeServer& hs)
    : hs_(hs),
      store_(hs.get_datastore()),
      auth_(hs.get_auth()),
      media_repository_(hs.get_media_repository()) {
  PATTERN = admin_patterns("/media/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$");
}

ServletResult QueryMediaById::on_GET(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string server_name = capture_or_empty(request, "server_name");
  const std::string media_id = capture_or_empty(request, "media_id");

  pcp::Json resp;
  if (!hs_.is_mine_server_name(server_name)) {
    const auto remote_media_info =
        media_repository_->get_cached_remote_media_info(server_name, media_id);
    if (!remote_media_info.has_value()) {
      throw NotFoundError("Unknown media");
    }
    resp = pcp::Json{
        {"media_origin", remote_media_info->media_origin},
        {"user_id", nullptr},
        {"media_id", remote_media_info->media_id},
        {"media_type", remote_media_info->media_type},
        {"media_length", remote_media_info->media_length},
        {"upload_name", opt_str_to_json(remote_media_info->upload_name)},
        {"created_ts", remote_media_info->created_ts},
        {"filesystem_id", remote_media_info->filesystem_id},
        {"url_cache", nullptr},
        {"last_access_ts", remote_media_info->last_access_ts},
        {"quarantined_by",
         opt_str_to_json(remote_media_info->quarantined_by)},
        {"authenticated", opt_bool_to_json(remote_media_info->authenticated)},
        {"safe_from_quarantine", nullptr},
        {"sha256", opt_str_to_json(remote_media_info->sha256)},
    };
  } else {
    const auto local_media_info = store_->media->get_local_media(media_id);
    if (!local_media_info.has_value()) {
      throw NotFoundError("Unknown media");
    }
    resp = pcp::Json{
        {"media_origin", nullptr},
        {"user_id", opt_str_to_json(local_media_info->user_id)},
        {"media_id", local_media_info->media_id},
        {"media_type", opt_str_to_json(local_media_info->media_type)},
        {"media_length", opt_i64_to_json(local_media_info->media_length)},
        {"upload_name", opt_str_to_json(local_media_info->upload_name)},
        {"created_ts", local_media_info->created_ts},
        {"filesystem_id", nullptr},
        {"url_cache", opt_str_to_json(local_media_info->url_cache)},
        {"last_access_ts", opt_i64_to_json(local_media_info->last_access_ts)},
        {"quarantined_by", opt_str_to_json(local_media_info->quarantined_by)},
        {"authenticated", opt_bool_to_json(local_media_info->authenticated)},
        {"safe_from_quarantine", local_media_info->safe_from_quarantine},
        {"sha256", opt_str_to_json(local_media_info->sha256)},
    };
  }

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"media_info", std::move(resp)}});
}

// ============================================================================
// QuarantineMediaInRoom
// ============================================================================

QuarantineMediaInRoom::QuarantineMediaInRoom(pcp::HomeServer& hs)
    : store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/room/(?P<room_id>[^/]*)/media/quarantine$");
  const auto legacy = admin_patterns("/quarantine_media/(?P<room_id>[^/]*)$");
  PATTERN.insert(PATTERN.end(), legacy.begin(), legacy.end());
}

ServletResult QuarantineMediaInRoom::on_POST(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string room_id = capture_or_empty(request, "room_id");

  admin_rooms_logger()->infof("Quarantining room: %s", room_id.c_str());

  const std::int64_t num_quarantined =
      store_->room->quarantine_media_ids_in_room(room_id, requester.user_id);

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"num_quarantined", num_quarantined}});
}

// ============================================================================
// QuarantineMediaByUser
// ============================================================================

QuarantineMediaByUser::QuarantineMediaByUser(pcp::HomeServer& hs)
    : store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/user/(?P<user_id>[^/]*)/media/quarantine$");
}

ServletResult QuarantineMediaByUser::on_POST(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string user_id = capture_or_empty(request, "user_id");

  admin_rooms_logger()->infof("Quarantining media by user: %s",
                              user_id.c_str());

  const std::int64_t num_quarantined =
      store_->room->quarantine_media_ids_by_user(user_id, requester.user_id);

  return std::make_pair(HttpStatus::OK,
                        pcp::Json{{"num_quarantined", num_quarantined}});
}

// ============================================================================
// QuarantineMediaByID
// ============================================================================

QuarantineMediaByID::QuarantineMediaByID(pcp::HomeServer& hs)
    : store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns(
      "/media/quarantine/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$");
}

ServletResult QuarantineMediaByID::on_POST(SynapseRequest& request) {
  const Requester requester = assert_requester_is_admin(*auth_, request);
  const std::string server_name = capture_or_empty(request, "server_name");
  const std::string media_id = capture_or_empty(request, "media_id");

  admin_rooms_logger()->infof("Quarantining media by ID: %s/%s",
                              server_name.c_str(), media_id.c_str());

  (void)store_->room->quarantine_media_by_id(
      server_name, media_id, std::optional<std::string>(requester.user_id));

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// UnquarantineMediaByID
// ============================================================================

UnquarantineMediaByID::UnquarantineMediaByID(pcp::HomeServer& hs)
    : store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns(
      "/media/unquarantine/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$");
}

ServletResult UnquarantineMediaByID::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string server_name = capture_or_empty(request, "server_name");
  const std::string media_id = capture_or_empty(request, "media_id");

  admin_rooms_logger()->infof("Remove from quarantine media by ID: %s/%s",
                              server_name.c_str(), media_id.c_str());

  (void)store_->room->quarantine_media_by_id(server_name, media_id,
                                             std::nullopt);

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// ListQuarantineChanges
// ============================================================================

ListQuarantineChanges::ListQuarantineChanges(pcp::HomeServer& hs)
    : hs_(hs), store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/media/quarantine_changes$");
}

ServletResult ListQuarantineChanges::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::int64_t from_id =
      parse_integer(request, "from", 0).value_or(0);
  static constexpr std::int64_t kLimit = 100;

  const std::int64_t max_id =
      store_->room->get_max_allocated_quarantined_media_stream_id();
  if (from_id > max_id) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "The `from` token is considered invalid because it includes stream "
        "positions greater than the furthest persisted position across all of "
        "the workers.This indicates either a Synapse programming error (as we "
        "should never hand out invalid future tokens) or a fabricated `from` "
        "token. If you've modified the token, you can try paginating from the "
        "beginning again.",
        Codes::INVALID_PARAM);
  }

  const pcp::types::StreamToken from_token =
      pcp::types::StreamToken::START().copy_and_replace(
          pcp::types::StreamKeyType::QUARANTINED_MEDIA,
          pcp::types::MultiWriterStreamToken(from_id));

  if (!hs_.get_notifier()->wait_for_stream_token(from_token)) {
    throw SynapseError(
        HttpStatus::INTERNAL_SERVER_ERROR,
        "Timed out while waiting for the worker serving this request to catch "
        "up to the given `from` stream position. Assuming this is a valid "
        "`from` token, this indicates an issue with Synapse or the worker "
        "deployment lagging behind the replication stream. Please try the "
        "request again later.",
        Codes::UNKNOWN);
  }

  const std::int64_t to_id =
      store_->room->get_current_quarantined_media_stream_id();
  const auto changes =
      store_->room->get_quarantined_media_changes(from_id, to_id, kLimit);

  pcp::Json serialized_changes = pcp::Json::array();
  for (const auto& c : changes) {
    serialized_changes.push_back(pcp::Json{
        {"origin", c.origin.has_value() ? pcp::Json(*c.origin)
                                        : pcp::Json(hs_.get_hostname())},
        {"media_id", c.media_id},
        {"quarantined", c.quarantined},
    });
  }

  const std::int64_t next_batch =
      !changes.empty() ? changes.back().stream_id : to_id;

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"next_batch", next_batch},
          {"changes", std::move(serialized_changes)},
      });
}

// ============================================================================
// ProtectMediaByID & UnprotectMediaByID
// ============================================================================

ProtectMediaByID::ProtectMediaByID(pcp::HomeServer& hs)
    : store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/media/protect/(?P<media_id>[^/]*)$");
}

ServletResult ProtectMediaByID::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string media_id = capture_or_empty(request, "media_id");
  admin_rooms_logger()->infof("Protecting local media by ID: %s",
                              media_id.c_str());

  store_->media->mark_local_media_as_safe(media_id, /*safe=*/true);

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

UnprotectMediaByID::UnprotectMediaByID(pcp::HomeServer& hs)
    : store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/media/unprotect/(?P<media_id>[^/]*)$");
}

ServletResult UnprotectMediaByID::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string media_id = capture_or_empty(request, "media_id");
  admin_rooms_logger()->infof("Unprotecting local media by ID: %s",
                              media_id.c_str());

  store_->media->mark_local_media_as_safe(media_id, /*safe=*/false);

  return std::make_pair(HttpStatus::OK, pcp::Json::object());
}

// ============================================================================
// ListMediaInRoom
// ============================================================================

ListMediaInRoom::ListMediaInRoom(pcp::HomeServer& hs)
    : store_(hs.get_datastore()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/room/(?P<room_id>[^/]*)/media$");
}

ServletResult ListMediaInRoom::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string room_id = capture_or_empty(request, "room_id");
  auto [local_mxcs, remote_mxcs] =
      store_->room->get_media_mxcs_in_room(room_id);

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"local", std::move(local_mxcs)},
          {"remote", std::move(remote_mxcs)},
      });
}

// ============================================================================
// PurgeMediaCacheRestServlet
// ============================================================================

PurgeMediaCacheRestServlet::PurgeMediaCacheRestServlet(pcp::HomeServer& hs)
    : media_repository_(hs.get_media_repository()), auth_(hs.get_auth()) {
  PATTERN = admin_patterns("/purge_media_cache$");
}

ServletResult PurgeMediaCacheRestServlet::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::int64_t before_ts =
      parse_integer_required(request, "before_ts");
  admin_rooms_logger()->infof("before_ts: %lld",
                              static_cast<long long>(before_ts));

  if (before_ts < 0) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Query parameter before_ts must be a positive integer.",
        Codes::INVALID_PARAM);
  }
  if (before_ts < 30000000000LL) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Query parameter before_ts you provided is from the year 1970. "
        "Double check that you are providing a timestamp in milliseconds.",
        Codes::INVALID_PARAM);
  }

  pcp::Json ret = media_repository_->delete_old_remote_media(before_ts);
  return std::make_pair(HttpStatus::OK, std::move(ret));
}

// ============================================================================
// DeleteMediaByID
// ============================================================================

DeleteMediaByID::DeleteMediaByID(pcp::HomeServer& hs)
    : hs_(hs),
      store_(hs.get_datastore()),
      auth_(hs.get_auth()),
      media_repository_(hs.get_media_repository()) {
  PATTERN = admin_patterns("/media/(?P<server_name>[^/]*)/(?P<media_id>[^/]*)$");
}

ServletResult DeleteMediaByID::on_DELETE(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string server_name = capture_or_empty(request, "server_name");
  const std::string media_id = capture_or_empty(request, "media_id");

  if (!hs_.is_mine_server_name(server_name)) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only delete local media");
  }

  if (!store_->media->get_local_media(media_id).has_value()) {
    throw NotFoundError("Unknown media");
  }

  admin_rooms_logger()->infof("Deleting local media by ID: %s",
                              media_id.c_str());

  auto [deleted_media, total] =
      media_repository_->delete_local_media_ids({media_id});
  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"deleted_media", std::move(deleted_media)},
          {"total", static_cast<std::int64_t>(total)},
      });
}

// ============================================================================
// DeleteMediaByDateSize
// ============================================================================

DeleteMediaByDateSize::DeleteMediaByDateSize(pcp::HomeServer& hs)
    : hs_(hs),
      store_(hs.get_datastore()),
      auth_(hs.get_auth()),
      media_repository_(hs.get_media_repository()) {
  PATTERN = admin_patterns("/media/delete$");
  const auto legacy = admin_patterns("/media/(?P<server_name>[^/]*)/delete$");
  PATTERN.insert(PATTERN.end(), legacy.begin(), legacy.end());
}

ServletResult DeleteMediaByDateSize::on_POST(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::int64_t before_ts =
      parse_integer_required(request, "before_ts");
  const std::int64_t size_gt =
      parse_integer(request, "size_gt", 0).value_or(0);
  const bool keep_profiles =
      parse_boolean(request, "keep_profiles", true).value_or(true);

  if (before_ts < 30000000000LL) {
    throw SynapseError(
        HttpStatus::BAD_REQUEST,
        "Query parameter before_ts you provided is from the year 1970. "
        "Double check that you are providing a timestamp in milliseconds.",
        Codes::INVALID_PARAM);
  }

  const auto server_it = request.path_captures.find("server_name");
  if (server_it != request.path_captures.end() &&
      hs_.get_hostname() != server_it->second) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only delete local media");
  }

  admin_rooms_logger()->infof(
      "Deleting local media by timestamp: %lld, size larger than: %lld, keep "
      "profile media: %d",
      static_cast<long long>(before_ts), static_cast<long long>(size_gt),
      keep_profiles ? 1 : 0);

  auto [deleted_media, total] = media_repository_->delete_old_local_media(
      before_ts, size_gt, keep_profiles);
  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"deleted_media", std::move(deleted_media)},
          {"total", static_cast<std::int64_t>(total)},
      });
}

// ============================================================================
// UserMediaRestServlet
// ============================================================================

UserMediaRestServlet::UserMediaRestServlet(pcp::HomeServer& hs)
    : hs_(hs),
      auth_(hs.get_auth()),
      store_(hs.get_datastore()),
      media_repository_(hs.get_media_repository()) {
  PATTERN = admin_patterns("/users/(?P<user_id>[^/]*)/media$");
}

ServletResult UserMediaRestServlet::on_GET(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine(UserID::from_string(user_id))) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only look up local users");
  }

  if (!store_->registration->get_user_by_id(user_id).has_value()) {
    throw NotFoundError("Unknown user");
  }

  const std::int64_t start = parse_integer(request, "from", 0).value_or(0);
  const std::int64_t limit = parse_integer(request, "limit", 100).value_or(100);

  const std::vector<std::pair<std::string, MediaSortOrder>> allowed_orders = {
      {"media_id", MediaSortOrder::MEDIA_ID},
      {"upload_name", MediaSortOrder::UPLOAD_NAME},
      {"created_ts", MediaSortOrder::CREATED_TS},
      {"last_access_ts", MediaSortOrder::LAST_ACCESS_TS},
      {"media_length", MediaSortOrder::MEDIA_LENGTH},
      {"media_type", MediaSortOrder::MEDIA_TYPE},
      {"quarantined_by", MediaSortOrder::QUARANTINED_BY},
      {"safe_from_quarantine", MediaSortOrder::SAFE_FROM_QUARANTINE},
  };
  std::vector<std::string> allowed_order_values;
  allowed_order_values.reserve(allowed_orders.size());
  for (const auto& [name, _] : allowed_orders) {
    allowed_order_values.push_back(name);
  }

  std::string order_by;
  Direction direction;
  if (!request.has_arg("order_by") && !request.has_arg("dir")) {
    // Обратная совместимость: по умолчанию сначала самые новые медиафайлы.
    order_by = "created_ts";
    direction = Direction::BACKWARDS;
  } else {
    order_by = parse_string(request, "order_by", std::string("created_ts"),
                            false, allowed_order_values)
                   .value_or("created_ts");
    direction = parse_enum<Direction>(
                    request, "dir", std::optional<Direction>(Direction::FORWARDS))
                    .value_or(Direction::FORWARDS);
  }

  auto [media, total] = store_->media->get_local_media_by_user_paginate(
      start, limit, user_id, order_by, direction);

  pcp::Json json_media = pcp::Json::array();
  for (const auto& m : media) {
    json_media.push_back(local_media_to_json(m));
  }

  pcp::Json ret = {
      {"media", std::move(json_media)},
      {"total", total},
  };
  if ((start + limit) < total) {
    ret["next_token"] =
        start + static_cast<std::int64_t>(ret["media"].size());
  }

  return std::make_pair(HttpStatus::OK, std::move(ret));
}

ServletResult UserMediaRestServlet::on_DELETE(SynapseRequest& request) {
  (void)assert_requester_is_admin(*auth_, request);

  const std::string user_id = capture_or_empty(request, "user_id");
  if (!hs_.is_mine(UserID::from_string(user_id))) {
    throw SynapseError(HttpStatus::BAD_REQUEST, "Can only look up local users");
  }

  if (!store_->registration->get_user_by_id(user_id).has_value()) {
    throw NotFoundError("Unknown user");
  }

  const std::int64_t start = parse_integer(request, "from", 0).value_or(0);
  const std::int64_t limit = parse_integer(request, "limit", 100).value_or(100);

  const std::vector<std::pair<std::string, MediaSortOrder>> allowed_orders = {
      {"media_id", MediaSortOrder::MEDIA_ID},
      {"upload_name", MediaSortOrder::UPLOAD_NAME},
      {"created_ts", MediaSortOrder::CREATED_TS},
      {"last_access_ts", MediaSortOrder::LAST_ACCESS_TS},
      {"media_length", MediaSortOrder::MEDIA_LENGTH},
      {"media_type", MediaSortOrder::MEDIA_TYPE},
      {"quarantined_by", MediaSortOrder::QUARANTINED_BY},
      {"safe_from_quarantine", MediaSortOrder::SAFE_FROM_QUARANTINE},
  };
  std::vector<std::string> allowed_order_values;
  allowed_order_values.reserve(allowed_orders.size());
  for (const auto& [name, _] : allowed_orders) {
    allowed_order_values.push_back(name);
  }

  std::string order_by;
  Direction direction;
  if (!request.has_arg("order_by") && !request.has_arg("dir")) {
    order_by = "created_ts";
    direction = Direction::BACKWARDS;
  } else {
    order_by = parse_string(request, "order_by", std::string("created_ts"),
                            false, allowed_order_values)
                   .value_or("created_ts");
    direction = parse_enum<Direction>(
                    request, "dir", std::optional<Direction>(Direction::FORWARDS))
                    .value_or(Direction::FORWARDS);
  }

  auto [media, _] = store_->media->get_local_media_by_user_paginate(
      start, limit, user_id, order_by, direction);

  std::vector<std::string> media_ids;
  media_ids.reserve(media.size());
  for (const auto& m : media) {
    media_ids.push_back(m.media_id);
  }

  auto [deleted_media, total] =
      media_repository_->delete_local_media_ids(media_ids);

  return std::make_pair(
      HttpStatus::OK,
      pcp::Json{
          {"deleted_media", std::move(deleted_media)},
          {"total", static_cast<std::int64_t>(total)},
      });
}

// ============================================================================
// Регистрация сервлетов подсистемы rooms/events/reports/media
// ============================================================================

void register_servlets_for_media_repo(pcp::HomeServer& hs,
                                      HttpServer& http_server) {
  std::make_shared<PurgeMediaCacheRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<QuarantineMediaInRoom>(hs)->register_servlet(http_server);
  std::make_shared<QuarantineMediaByID>(hs)->register_servlet(http_server);
  std::make_shared<UnquarantineMediaByID>(hs)->register_servlet(http_server);
  std::make_shared<QuarantineMediaByUser>(hs)->register_servlet(http_server);
  std::make_shared<ListQuarantineChanges>(hs)->register_servlet(http_server);
  std::make_shared<ProtectMediaByID>(hs)->register_servlet(http_server);
  std::make_shared<UnprotectMediaByID>(hs)->register_servlet(http_server);
  std::make_shared<ListMediaInRoom>(hs)->register_servlet(http_server);
  // DeleteMediaByDateSize обязан быть зарегистрирован раньше DeleteMediaByID,
  // так как их URL-маршруты пересекаются.
  std::make_shared<DeleteMediaByDateSize>(hs)->register_servlet(http_server);
  std::make_shared<DeleteMediaByID>(hs)->register_servlet(http_server);
  std::make_shared<UserMediaRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<QueryMediaById>(hs)->register_servlet(http_server);
}

void register_servlets_for_media_repo(pcp::HomeServer& hs,
                                      JsonResource& http_server) {
  register_servlets_for_media_repo(hs, static_cast<HttpServer&>(http_server));
}

void register_rooms_media_servlets(pcp::HomeServer& hs,
                                   HttpServer& http_server) {
  std::make_shared<AdminRoomHierarchy>(hs)->register_servlet(http_server);
  std::make_shared<RoomRestV2Servlet>(hs)->register_servlet(http_server);
  std::make_shared<DeleteRoomStatusByRoomIdRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<DeleteRoomStatusByDeleteIdRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<ListRoomRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomMembersRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomStateRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<JoinRoomAliasServlet>(hs)->register_servlet(http_server);
  std::make_shared<MakeRoomAdminRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<ForwardExtremitiesRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<RoomEventContextServlet>(hs)->register_servlet(http_server);
  std::make_shared<BlockRoomRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomMessagesRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<RoomTimestampToEventRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<PurgeHistoryRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<PurgeHistoryStatusRestServlet>(hs)->register_servlet(
      http_server);
  std::make_shared<EventRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<EventReportsRestServlet>(hs)->register_servlet(http_server);
  std::make_shared<EventReportDetailRestServlet>(hs)->register_servlet(
      http_server);

  if (hs.config().media.can_load_media_repo) {
    register_servlets_for_media_repo(hs, http_server);
  } else {
    std::make_shared<ListMediaInRoom>(hs)->register_servlet(http_server);
  }
}

void register_rooms_media_servlets(pcp::HomeServer& hs,
                                   JsonResource& http_server) {
  register_rooms_media_servlets(hs, static_cast<HttpServer&>(http_server));
}

namespace rooms_media {

void register_servlets(pcp::HomeServer& hs, HttpServer& http_server) {
  register_rooms_media_servlets(hs, http_server);
}

void register_servlets(pcp::HomeServer& hs, JsonResource& http_server) {
  register_rooms_media_servlets(hs, http_server);
}

}  // namespace rooms_media

}  // namespace pcp::rest::admin
