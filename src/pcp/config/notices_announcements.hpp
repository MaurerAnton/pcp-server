#pragma once

// Конфигурация системных уведомлений сервера и экспериментальных комнат объявлений
// (перевод synapse/config/server_notices.py и synapse/config/server_announcements.py
// Matrix Synapse v1.167.1).

#include "pcp/config/base.hpp"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::config {

// ============================================================================
// ServerNoticesConfig (synapse/config/server_notices.py)
// ============================================================================

// Конфигурация системной комнаты уведомлений сервера (Server Notices).
class ServerNoticesConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "servernotices";
  static constexpr std::string_view kDefaultRoomName = "Server Notices";

  explicit ServerNoticesConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Возвращает true, если секция server_notices настроена и активна.
  [[nodiscard]] bool is_enabled() const noexcept {
    return server_notices_mxid.has_value();
  }

  std::optional<std::string> server_notices_mxid;
  std::optional<std::string> server_notices_mxid_display_name;
  std::optional<std::string> server_notices_mxid_avatar_url;
  std::optional<std::string> server_notices_room_name;
  std::optional<std::string> server_notices_room_avatar_url;
  std::optional<std::string> server_notices_room_topic;
  bool server_notices_auto_join = false;
};

// ============================================================================
// ServerAnnouncementRoom / AnnouncementConfig и ServerAnnouncementsConfig
// (synapse/config/server_announcements.py)
// ============================================================================

// Конфигурация одной комнаты серверных объявлений (перевод ServerAnnouncementRoom).
struct ServerAnnouncementRoom {
  std::string config_id;
  std::string room_name;
  std::optional<std::string> room_topic;
  std::optional<std::string> room_avatar_url;
  std::optional<std::string> room_avatar_path;
  std::vector<std::string> allowed_user_ids;
  std::vector<std::string> excluded_user_ids;

  [[nodiscard]] bool operator==(const ServerAnnouncementRoom&) const = default;
};

// Псевдоним для конфигурации отдельной комнаты объявлений.
using AnnouncementConfig = ServerAnnouncementRoom;

// Конфигурация экспериментальной функции experimental_features.server_announcements.
class ServerAnnouncementsConfig final : public Config {
 public:
  static constexpr std::string_view kSection = "serverannouncements";
  static constexpr std::string_view kDefaultRoomManagementLocalpart =
      "_server_announcements";
  static constexpr std::string_view kMainProcessInstanceName = "master";

  explicit ServerAnnouncementsConfig(RootConfig* root_config = nullptr);

  [[nodiscard]] std::string_view section() const noexcept override { return kSection; }

  void read_config(const YAML::Node& config,
                   const std::string& config_dir_path) override;

  void reset() override;

  // Ищет конфигурацию комнаты объявлений по логическому идентификатору config_id.
  [[nodiscard]] const ServerAnnouncementRoom* find_room(
      std::string_view config_id) const noexcept;

  std::vector<ServerAnnouncementRoom> rooms;
  std::string room_management_mxid;
  std::string media_instance_name = std::string(kMainProcessInstanceName);
};

}  // namespace pcp::config
