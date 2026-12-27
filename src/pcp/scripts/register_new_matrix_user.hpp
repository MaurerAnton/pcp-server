#pragma once

// Регистрация нового пользователя на работающем домашнем сервере через
// Admin API /_synapse/admin/v1/register с HMAC-SHA1 подписью
// (перевод synapse/_scripts/register_new_matrix_user.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <functional>
#include <iostream>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

namespace pcp::scripts {

inline constexpr std::string_view CONFLICTING_SHARED_SECRET_OPTS_ERROR =
    "Conflicting options 'registration_shared_secret' and "
    "'registration_shared_secret_path'\n"
    "are both defined in config file.\n";

inline constexpr std::string_view NO_SHARED_SECRET_OPTS_ERROR =
    "No 'registration_shared_secret' or 'registration_shared_secret_path' "
    "defined in config.\n";

inline constexpr std::string_view EMPTY_SHARED_SECRET_PATH_OPTS_ERROR =
    "The secret given via `registration_shared_secret_path` must not be empty.\n";

inline constexpr std::string_view DEFAULT_SERVER_URL =
    "http://localhost:8008";

// Тип функции вывода строки (аналог _print).
using PrintFn = std::function<void(const std::string&)>;
// Тип функции выхода с кодом (аналог exit).
using ExitFn = std::function<void(int)>;

// Вычисляет HMAC-SHA1 подпись регистрационного запроса.
[[nodiscard]] std::string compute_registration_mac(
    const std::string& nonce,
    const std::string& user,
    const std::string& password,
    const std::string& shared_secret,
    bool admin,
    const std::optional<std::string>& user_type);

// HTTP-интерфейс для request_registration (позволяет подменять в тестах).
struct RegistrationHttpClient {
  std::function<pcp::Json(const std::string& url)> get_json;
  std::function<pcp::Json(const std::string& url, const pcp::Json& body)>
      post_json;
};

// Выполняет регистрацию (перевод request_registration).
void request_registration(
    const std::string& user,
    const std::string& password,
    const std::string& server_location,
    const std::string& shared_secret,
    bool admin,
    const std::optional<std::string>& user_type,
    const PrintFn& print_fn,
    const ExitFn& exit_fn,
    bool exists_ok,
    const RegistrationHttpClient& http_client);

// Выполняет регистрацию с реальным SimpleHttpClient.
void request_registration(
    const std::string& user,
    const std::string& password,
    const std::string& server_location,
    const std::string& shared_secret,
    bool admin = false,
    const std::optional<std::string>& user_type = std::nullopt,
    const PrintFn& print_fn = nullptr,
    const ExitFn& exit_fn = nullptr,
    bool exists_ok = false);

// Читает и поверхностно объединяет YAML-файлы конфигурации (перевод _read_config_files).
[[nodiscard]] pcp::Json read_config_files_shallow(
    const std::vector<std::string>& config_files,
    std::ostream& err = std::cerr);

// Читает файл в строку или завершает процесс с ошибкой (перевод _read_file).
[[nodiscard]] std::string read_file_or_exit(const std::string& file_path,
                                            const std::string& config_path,
                                            std::ostream& err = std::cerr);

// Ищет подходящий HTTP-клиентский слушатель в конфигурации (перевод _find_client_listener).
[[nodiscard]] std::optional<std::string> find_client_listener(
    const pcp::Json& config);

// Разобранные аргументы CLI.
struct RegisterNewUserArgs {
  std::optional<std::string> user;
  bool exists_ok = false;
  std::optional<std::string> password;
  std::optional<std::string> password_file;
  std::optional<std::string> user_type;
  std::optional<bool> admin;
  std::vector<std::string> config_files;
  std::optional<std::string> shared_secret;
  std::optional<std::string> server_url;
};

[[nodiscard]] RegisterNewUserArgs parse_register_new_user_args(
    const std::vector<std::string>& argv_options);

[[nodiscard]] int register_new_matrix_user_main(
    const std::vector<std::string>& argv_options,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

[[nodiscard]] int register_new_matrix_user_main(
    int argc, char* const* argv,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
