#pragma once

// Одноразовый административный процесс PCP Server (AdminCmdServer),
// файловый экспорт данных пользователя (FileExfiltrationWriter) и команда
// `export-data`.
// Полный перевод synapse/app/admin_cmd.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/app/app_base.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/handlers/admin_misc.hpp"
#include "pcp/server.hpp"
#include "pcp/util/clock.hpp"

#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

namespace pcp::app {

// ============================================================================
// AdminCmdServer (перевод synapse/app/admin_cmd.py:AdminCmdServer)
// ============================================================================

class AdminCmdServer final : public pcp::HomeServer {
 public:
  explicit AdminCmdServer(std::shared_ptr<config::HomeServerConfig> config,
                          std::shared_ptr<util::Clock> clock = nullptr);

  explicit AdminCmdServer(std::unique_ptr<config::HomeServerConfig> config,
                          std::shared_ptr<util::Clock> clock = nullptr);

  ~AdminCmdServer() = default;

  AdminCmdServer(const AdminCmdServer&) = delete;
  AdminCmdServer& operator=(const AdminCmdServer&) = delete;

  // Административная команда не открывает сетевые слушатели.
  void start_listening() noexcept {}
};

// ============================================================================
// FileExfiltrationWriter — запись экспортируемых данных пользователя в каталог
// (перевод synapse/app/admin_cmd.py:FileExfiltrationWriter)
// ============================================================================

class FileExfiltrationWriter final : public pcp::handlers::ExfiltrationWriter {
 public:
  // Если directory не задан, создаёт новый временный каталог с префиксом
  // `synapse-exfiltrate__<user_id>__`. Выбрасывает std::runtime_error, если
  // целевой каталог не пуст.
  explicit FileExfiltrationWriter(
      std::string user_id,
      std::optional<std::string> directory = std::nullopt);

  ~FileExfiltrationWriter() override = default;

  void write_events(
      const std::string& room_id,
      const std::vector<pcp::FilteredEvent>& events) override;

  void write_state(
      const std::string& room_id,
      const std::string& event_id,
      const pcp::types::StateMap<pcp::events::EventPtr>& state) override;

  void write_invite(const std::string& room_id,
                    const pcp::events::EventPtr& event,
                    const std::vector<pcp::Json>& state) override;

  void write_knock(const std::string& room_id,
                   const pcp::events::EventPtr& event,
                   const std::vector<pcp::Json>& state) override;

  void write_profile(const pcp::Json& profile) override;

  void write_devices(const std::vector<pcp::Json>& devices) override;

  void write_connections(const std::vector<pcp::Json>& connections) override;

  void write_account_data(
      const std::string& file_name,
      const std::map<std::string, pcp::Json>& account_data) override;

  void write_media_id(const std::string& media_id,
                      const pcp::Json& media_metadata) override;

  [[nodiscard]] pcp::Json finished() override;

  [[nodiscard]] const std::string& user_id() const noexcept { return user_id_; }
  [[nodiscard]] const std::string& base_directory() const noexcept {
    return base_directory_;
  }

 private:
  std::string user_id_;
  std::string base_directory_;
};

// ============================================================================
// Аргументы CLI и компонуемые функции жизненного цикла admin_cmd
// ============================================================================

struct AdminCmdArgs {
  std::string command;
  std::string user_id;
  std::optional<std::string> output_directory;
};

// Разбирает CLI-аргументы admin_cmd на аргументы конфигурации и AdminCmdArgs.
// Выбрасывает config::ConfigError при некорректных флагах или неизвестной команде.
[[nodiscard]] std::pair<std::vector<std::string>, AdminCmdArgs>
parse_admin_cmd_cli(const std::vector<std::string>& argv_options);

// Загружает HomeServerConfig и разбирает подкоманду admin_cmd.
// При ConfigError печатает сообщение в err и завершает процесс с кодом 1.
[[nodiscard]] std::pair<std::unique_ptr<config::HomeServerConfig>, AdminCmdArgs>
load_admin_cmd_config(const std::vector<std::string>& argv_options,
                      std::ostream& err = std::cerr);

// Выполняет команду `export-data`: экспортирует все данные пользователя через
// AdminHandler::export_user_data() и печатает путь каталога в out.
std::string export_data_command(HomeServer& hs,
                                const AdminCmdArgs& args,
                                std::ostream& out = std::cout);

// Создаёт экземпляр AdminCmdServer с отключёнными фоновыми задачами, пушерами
// и отправкой федерации (перевод create_homeserver из admin_cmd.py).
[[nodiscard]] std::unique_ptr<AdminCmdServer> create_admin_cmd_homeserver(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock = nullptr);

// Настраивает логирование (use_worker_options=true) и вызывает hs.setup().
void setup(AdminCmdServer& hs);

// Выполняет инициализацию и запускает запрошенную административную команду.
void start(AdminCmdServer& hs,
           const AdminCmdArgs& args,
           std::ostream& out = std::cout);

// Главная точка входа процесса admin_cmd.
int admin_cmd_main(const std::vector<std::string>& argv,
                   std::ostream& out = std::cout,
                   std::ostream& err = std::cerr);

int admin_cmd_main(int argc,
                   char* const* argv,
                   std::ostream& out = std::cout,
                   std::ostream& err = std::cerr);

// Пространство имён с точными именами функций из synapse/app/admin_cmd.py.
namespace admin_cmd {

[[nodiscard]] inline std::pair<std::unique_ptr<config::HomeServerConfig>,
                               AdminCmdArgs>
load_config(const std::vector<std::string>& argv_options,
            std::ostream& err = std::cerr) {
  return load_admin_cmd_config(argv_options, err);
}

[[nodiscard]] inline std::unique_ptr<AdminCmdServer> create_homeserver(
    std::shared_ptr<config::HomeServerConfig> config,
    std::shared_ptr<util::Clock> clock = nullptr) {
  return create_admin_cmd_homeserver(std::move(config), std::move(clock));
}

inline void setup(AdminCmdServer& hs) { pcp::app::setup(hs); }

inline void start(AdminCmdServer& hs,
                  const AdminCmdArgs& args,
                  std::ostream& out = std::cout) {
  pcp::app::start(hs, args, out);
}

inline int main(const std::vector<std::string>& argv,
                std::ostream& out = std::cout,
                std::ostream& err = std::cerr) {
  return admin_cmd_main(argv, out, err);
}

inline int main(int argc,
                char* const* argv,
                std::ostream& out = std::cout,
                std::ostream& err = std::cerr) {
  return admin_cmd_main(argc, argv, out, err);
}

}  // namespace admin_cmd

}  // namespace pcp::app
