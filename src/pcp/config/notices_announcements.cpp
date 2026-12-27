#include "pcp/config/notices_announcements.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/stringutils.hpp"

#include <sys/stat.h>

#include <cerrno>
#include <fstream>
#include <set>
#include <system_error>
#include <unordered_set>

namespace pcp::config {

namespace {

// Добавляет сегмент к пути конфигурации для диагностики ConfigError.
std::vector<std::string> append_config_path(const std::vector<std::string>& base,
                                            std::string_view segment) {
  std::vector<std::string> out = base;
  out.emplace_back(segment);
  return out;
}

// Удаляет пробельные ASCII-символы по краям строки (аналог str.strip() для проверки пустоты).
std::string_view trim_ascii_whitespace(std::string_view s) noexcept {
  while (!s.empty() &&
         (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' ||
          s.front() == '\n' || s.front() == '\v' || s.front() == '\f')) {
    s.remove_prefix(1);
  }
  while (!s.empty() &&
         (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' ||
          s.back() == '\n' || s.back() == '\v' || s.back() == '\f')) {
    s.remove_suffix(1);
  }
  return s;
}

// Проверяет, что строка соответствует шаблону ^[A-Za-z0-9._-]+$ (из _CONFIG_ID_PATTERN).
bool is_valid_announcement_config_id(std::string_view id) noexcept {
  if (id.empty()) {
    return false;
  }
  for (const char ch : id) {
    const bool ok =
        (ch >= 'A' && ch <= 'Z') ||
        (ch >= 'a' && ch <= 'z') ||
        (ch >= '0' && ch <= '9') ||
        ch == '.' || ch == '_' || ch == '-';
    if (!ok) {
      return false;
    }
  }
  return true;
}

// Извлекает имя сервера из RootConfig или напрямую из YAML-словаря конфигурации.
std::string resolve_server_name(const Config& self, const YAML::Node& config) {
  if (self.root() != nullptr && !self.root()->server_name.empty()) {
    return self.root()->server_name;
  }
  if (yaml_has_key(config, "server_name") && !yaml_is_null(config["server_name"])) {
    return yaml_get_string(config, "server_name", "");
  }
  return {};
}

// Проверяет доступность двоичного файла аватара на чтение (аналог open(path, "rb").read(1)).
void verify_avatar_file_readable(const std::string& path,
                                 const std::vector<std::string>& config_path) {
  struct stat st {};
  if (::stat(path.c_str(), &st) != 0) {
    const int err = errno;
    throw ConfigError(
        "Error accessing file '" + path + "'",
        config_path,
        std::error_code(err, std::generic_category()).message());
  }
  if (S_ISDIR(st.st_mode)) {
    throw ConfigError(
        "Error accessing file '" + path + "'",
        config_path,
        std::error_code(EISDIR, std::generic_category()).message());
  }

  std::ifstream avatar_file(path, std::ios::in | std::ios::binary);
  if (!avatar_file.is_open()) {
    const int err = errno;
    throw ConfigError(
        "Error accessing file '" + path + "'",
        config_path,
        err != 0 ? std::error_code(err, std::generic_category()).message()
                 : std::string("failed to open file"));
  }

  char byte = 0;
  avatar_file.read(&byte, 1);
  if (avatar_file.bad()) {
    throw ConfigError(
        "Error accessing file '" + path + "'",
        config_path,
        std::string("I/O error while reading file"));
  }
}

}  // namespace

// ============================================================================
// ServerNoticesConfig (synapse/config/server_notices.py)
// ============================================================================

ServerNoticesConfig::ServerNoticesConfig(RootConfig* root_config)
    : Config(root_config) {
  reset();
}

void ServerNoticesConfig::reset() {
  server_notices_mxid.reset();
  server_notices_mxid_display_name.reset();
  server_notices_mxid_avatar_url.reset();
  server_notices_room_name.reset();
  server_notices_room_avatar_url.reset();
  server_notices_room_topic.reset();
  server_notices_auto_join = false;
}

void ServerNoticesConfig::read_config(const YAML::Node& config,
                                      const std::string& /*config_dir_path*/) {
  reset();

  if (!yaml_has_key(config, "server_notices")) {
    return;
  }
  const YAML::Node c = config["server_notices"];
  if (yaml_is_null(c)) {
    return;
  }
  if (!c.IsMap()) {
    throw ConfigError(
        "Config option 'server_notices' must be a mapping", {"server_notices"});
  }

  const std::vector<std::string> notices_path = {"server_notices"};

  if (!yaml_has_key(c, "system_mxid_localpart") ||
      yaml_is_null(c["system_mxid_localpart"])) {
    throw ConfigError(
        "Missing required config option 'system_mxid_localpart'",
        {"server_notices", "system_mxid_localpart"});
  }
  const YAML::Node localpart_node = c["system_mxid_localpart"];
  if (!localpart_node.IsScalar() || yaml_is_bool(localpart_node)) {
    throw ConfigError(
        "Config option 'system_mxid_localpart' must be a string",
        {"server_notices", "system_mxid_localpart"});
  }

  const std::string mxid_localpart = localpart_node.Scalar();
  const std::string server_name = resolve_server_name(*this, config);

  server_notices_mxid =
      pcp::types::UserID(mxid_localpart, server_name).to_string();
  server_notices_mxid_display_name =
      yaml_get_optional_string(c, "system_mxid_display_name", notices_path);
  server_notices_mxid_avatar_url =
      yaml_get_optional_string(c, "system_mxid_avatar_url", notices_path);

  if (yaml_has_key(c, "room_name")) {
    if (yaml_is_null(c["room_name"])) {
      server_notices_room_name.reset();
    } else {
      server_notices_room_name =
          yaml_get_string(c, "room_name", kDefaultRoomName, notices_path);
    }
  } else {
    server_notices_room_name = std::string(kDefaultRoomName);
  }

  server_notices_room_avatar_url =
      yaml_get_optional_string(c, "room_avatar_url", notices_path);
  server_notices_room_topic =
      yaml_get_optional_string(c, "room_topic", notices_path);
  server_notices_auto_join = yaml_get_bool(c, "auto_join", false, notices_path);
}

// ============================================================================
// ServerAnnouncementsConfig (synapse/config/server_announcements.py)
// ============================================================================

ServerAnnouncementsConfig::ServerAnnouncementsConfig(RootConfig* root_config)
    : Config(root_config) {
  reset();
}

void ServerAnnouncementsConfig::reset() {
  rooms.clear();
  room_management_mxid.clear();
  media_instance_name = std::string(kMainProcessInstanceName);
}

const ServerAnnouncementRoom* ServerAnnouncementsConfig::find_room(
    std::string_view config_id) const noexcept {
  for (const auto& room : rooms) {
    if (room.config_id == config_id) {
      return &room;
    }
  }
  return nullptr;
}

void ServerAnnouncementsConfig::read_config(const YAML::Node& config,
                                            const std::string& /*config_dir_path*/) {
  reset();

  const YAML::Node experimental = [&]() -> YAML::Node {
    if (yaml_has_key(config, "experimental_features") &&
        !yaml_is_null(config["experimental_features"])) {
      const YAML::Node exp_node = config["experimental_features"];
      if (!exp_node.IsMap()) {
        throw ConfigError(
            "Config option 'experimental_features' must be a mapping",
            {"experimental_features"});
      }
      return exp_node;
    }
    return YAML::Node(YAML::NodeType::Map);
  }();

  const YAML::Node announcements = [&]() -> YAML::Node {
    if (yaml_has_key(experimental, "server_announcements")) {
      const YAML::Node ann_node = experimental["server_announcements"];
      if (!ann_node.IsMap()) {
        throw ConfigError(
            "Must be a mapping; configure rooms under "
            "experimental_features.server_announcements.rooms",
            {"experimental_features", "server_announcements"});
      }
      return ann_node;
    }
    return YAML::Node(YAML::NodeType::Map);
  }();

  const YAML::Node rooms_node = [&]() -> YAML::Node {
    if (yaml_has_key(announcements, "rooms")) {
      const YAML::Node node = announcements["rooms"];
      if (!node.IsSequence()) {
        throw ConfigError(
            "Must be a list",
            {"experimental_features", "server_announcements", "rooms"});
      }
      return node;
    }
    return YAML::Node(YAML::NodeType::Sequence);
  }();

  const std::string server_name = resolve_server_name(*this, config);

  const bool has_custom_localpart =
      yaml_has_key(announcements, "room_management_localpart");
  const YAML::Node localpart_node =
      has_custom_localpart ? announcements["room_management_localpart"] : YAML::Node();

  std::string room_management_localpart(kDefaultRoomManagementLocalpart);
  bool localpart_is_string = true;
  if (has_custom_localpart) {
    if (yaml_is_string(localpart_node)) {
      room_management_localpart = localpart_node.Scalar();
    } else {
      localpart_is_string = false;
      room_management_localpart =
          localpart_node.IsScalar() ? localpart_node.Scalar() : std::string();
    }
  }

  room_management_mxid =
      pcp::types::UserID(room_management_localpart, server_name).to_string();

  const std::optional<std::string> media_bg_instance =
      yaml_get_optional_string(config, "media_instance_running_background_jobs");
  media_instance_name =
      (media_bg_instance.has_value() && !media_bg_instance->empty())
          ? *media_bg_instance
          : std::string(kMainProcessInstanceName);

  const bool has_rooms = rooms_node.size() > 0;
  if (has_rooms) {
    if (!localpart_is_string || room_management_localpart.empty() ||
        pcp::types::contains_invalid_mxid_characters(room_management_localpart)) {
      throw ConfigError(
          "Must be a valid Matrix user ID localpart, without an '@' prefix "
          "or server name",
          {"experimental_features",
           "server_announcements",
           "room_management_localpart"});
    }
    if (room_management_mxid.size() > pcp::api::MAX_USERID_LENGTH) {
      throw ConfigError(
          "The management user ID exceeds the " +
              std::to_string(pcp::api::MAX_USERID_LENGTH) +
              "-byte limit; choose a shorter localpart",
          {"experimental_features",
           "server_announcements",
           "room_management_localpart"});
    }
  }

  if (!has_rooms) {
    return;
  }

  // Вычисляем, может ли текущий процесс загружать медиа (для проверки room_avatar_path).
  std::optional<std::string> worker_app_opt = yaml_get_optional_string(config, "worker_app");
  if (worker_app_opt.has_value() && *worker_app_opt == "synapse.app.homeserver") {
    worker_app_opt.reset();
  }
  std::optional<std::string> worker_name_opt;
  if (yaml_has_key(config, "worker_name")) {
    worker_name_opt = yaml_get_optional_string(config, "worker_name");
  } else {
    worker_name_opt = worker_app_opt;
  }
  const std::string instance_name =
      (worker_name_opt.has_value() && !worker_name_opt->empty())
          ? *worker_name_opt
          : std::string(kMainProcessInstanceName);

  bool enable_media_repo_not_false = true;
  if (yaml_has_key(config, "enable_media_repo") &&
      yaml_is_bool(config["enable_media_repo"])) {
    enable_media_repo_not_false = yaml_get_bool(config, "enable_media_repo", true);
  }
  const bool is_media_instance =
      (instance_name == media_instance_name) &&
      (enable_media_repo_not_false ||
       (worker_app_opt.has_value() &&
        *worker_app_opt == "synapse.app.media_repository"));

  // Разбираем и валидируем каждую комнату объявлений.
  std::set<std::string> room_unique_identifiers;
  rooms.reserve(rooms_node.size());

  for (std::size_t room_index = 0; room_index < rooms_node.size(); ++room_index) {
    const YAML::Node room = rooms_node[room_index];
    const std::vector<std::string> config_path = {
        "experimental_features",
        "server_announcements",
        "rooms",
        "<item " + std::to_string(room_index) + ">",
    };

    if (!room.IsMap()) {
      throw ConfigError("Must be a mapping", config_path);
    }

    // Логический уникальный идентификатор комнаты (не Matrix room_id).
    const auto id_path = append_config_path(config_path, "id");
    if (!yaml_has_key(room, "id") || !yaml_is_string(room["id"]) ||
        room["id"].Scalar().empty()) {
      throw ConfigError("Must be a nonempty string", id_path);
    }
    const std::string room_unique_identifier = room["id"].Scalar();
    if (!is_valid_announcement_config_id(room_unique_identifier)) {
      throw ConfigError(
          "Must only contain ASCII letters, digits, '.', '_' and '-': '" +
              room_unique_identifier + "'",
          id_path);
    }
    if (!room_unique_identifiers.insert(room_unique_identifier).second) {
      throw ConfigError(
          "Duplicate server announcement id: '" + room_unique_identifier + "'",
          id_path);
    }

    // Обязательное непустое имя комнаты.
    const auto name_path = append_config_path(config_path, "room_name");
    if (!yaml_has_key(room, "room_name") || !yaml_is_string(room["room_name"]) ||
        trim_ascii_whitespace(room["room_name"].Scalar()).empty()) {
      throw ConfigError("Must be a nonempty string", name_path);
    }
    const std::string room_name = room["room_name"].Scalar();

    // Опциональная тема комнаты.
    std::optional<std::string> room_topic;
    if (yaml_has_key(room, "room_topic") && !yaml_is_null(room["room_topic"])) {
      const YAML::Node topic_node = room["room_topic"];
      if (!yaml_is_string(topic_node)) {
        throw ConfigError("Must be a string", append_config_path(config_path, "room_topic"));
      }
      room_topic = topic_node.Scalar();
    }

    // Опциональный аватар: room_avatar_url и room_avatar_path взаимоисключающие.
    const bool has_avatar_url =
        yaml_has_key(room, "room_avatar_url") && !yaml_is_null(room["room_avatar_url"]);
    const bool has_avatar_path =
        yaml_has_key(room, "room_avatar_path") && !yaml_is_null(room["room_avatar_path"]);

    if (has_avatar_url && has_avatar_path) {
      throw ConfigError(
          "Cannot specify both room_avatar_url and room_avatar_path", config_path);
    }

    std::optional<std::string> room_avatar_url;
    if (has_avatar_url) {
      const auto avatar_url_path = append_config_path(config_path, "room_avatar_url");
      const YAML::Node url_node = room["room_avatar_url"];
      if (!yaml_is_string(url_node)) {
        throw ConfigError("Must be a valid MXC URI", avatar_url_path);
      }
      const std::string candidate_url = url_node.Scalar();
      try {
        (void)pcp::util::parse_and_validate_mxc_uri(candidate_url);
      } catch (const std::exception& e) {
        throw ConfigError("Must be a valid MXC URI", avatar_url_path, e);
      }
      room_avatar_url = candidate_url;
    }

    std::optional<std::string> room_avatar_path;
    if (has_avatar_path) {
      const auto avatar_file_path = append_config_path(config_path, "room_avatar_path");
      const YAML::Node path_node = room["room_avatar_path"];
      if (!yaml_is_string(path_node) ||
          trim_ascii_whitespace(path_node.Scalar()).empty()) {
        throw ConfigError("Must be a nonempty string", avatar_file_path);
      }
      const std::string resolved_path = abspath(path_node.Scalar());
      if (is_media_instance) {
        verify_avatar_file_readable(resolved_path, avatar_file_path);
      }
      room_avatar_path = resolved_path;
    }

    // Список локальных пользователей, которым разрешено отправлять объявления.
    std::vector<std::string> allowed_user_ids;
    std::unordered_set<std::string> allowed_user_set;
    if (yaml_has_key(room, "allowed_user_ids")) {
      const YAML::Node allowed_node = room["allowed_user_ids"];
      if (!allowed_node.IsSequence()) {
        throw ConfigError(
            "Must be a list", append_config_path(config_path, "allowed_user_ids"));
      }
      allowed_user_ids.reserve(allowed_node.size());
      for (std::size_t idx = 0; idx < allowed_node.size(); ++idx) {
        std::vector<std::string> user_config_path = config_path;
        user_config_path.emplace_back("allowed_user_ids");
        user_config_path.push_back("<item " + std::to_string(idx) + ">");

        const YAML::Node elem = allowed_node[idx];
        if (!yaml_is_string(elem) || !pcp::types::UserID::is_valid_strict(elem.Scalar())) {
          throw ConfigError("Must be a valid Matrix user ID", user_config_path);
        }
        const std::string& uid = elem.Scalar();
        if (pcp::types::UserID::from_string(uid).domain != server_name) {
          throw ConfigError(
              "Must be a local user: server announcement rooms are not federated",
              user_config_path);
        }
        if (uid == room_management_mxid) {
          throw ConfigError(
              "The internal server announcements creator has no "
              "account; announcements from it go through the admin API. "
              "It cannot be included in allowed_user_ids",
              user_config_path);
        }
        allowed_user_ids.push_back(uid);
        allowed_user_set.insert(uid);
      }
    }

    // Список локальных пользователей, исключённых из автоматического получения объявлений.
    std::vector<std::string> excluded_user_ids;
    if (yaml_has_key(room, "excluded_user_ids")) {
      const YAML::Node excluded_node = room["excluded_user_ids"];
      if (!excluded_node.IsSequence()) {
        throw ConfigError(
            "Must be a list", append_config_path(config_path, "excluded_user_ids"));
      }
      excluded_user_ids.reserve(excluded_node.size());
      for (std::size_t idx = 0; idx < excluded_node.size(); ++idx) {
        std::vector<std::string> user_config_path = config_path;
        user_config_path.emplace_back("excluded_user_ids");
        user_config_path.push_back("<item " + std::to_string(idx) + ">");

        const YAML::Node elem = excluded_node[idx];
        if (!yaml_is_string(elem) || !pcp::types::UserID::is_valid_strict(elem.Scalar())) {
          throw ConfigError("Must be a valid Matrix user ID", user_config_path);
        }
        const std::string& uid = elem.Scalar();
        if (pcp::types::UserID::from_string(uid).domain != server_name) {
          throw ConfigError(
              "Must be a local user: server announcement rooms are not federated",
              user_config_path);
        }
        if (allowed_user_set.contains(uid)) {
          throw ConfigError(
              "Users in allowed_user_ids are joined to the room and "
              "always receive its events, so they cannot also be in "
              "excluded_user_ids",
              user_config_path);
        }
        excluded_user_ids.push_back(uid);
      }
    }

    rooms.push_back(ServerAnnouncementRoom{
        room_unique_identifier,
        room_name,
        std::move(room_topic),
        std::move(room_avatar_url),
        std::move(room_avatar_path),
        std::move(allowed_user_ids),
        std::move(excluded_user_ids),
    });
  }
}

}  // namespace pcp::config
