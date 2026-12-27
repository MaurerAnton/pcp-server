#pragma once

// Утилита просмотра недавно зарегистрированных пользователей PCP Server.
// Перевод synapse/_scripts/review_recent_signups.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/config/base.hpp"
#include "pcp/config/database.hpp"
#include "pcp/config/server.hpp"
#include "pcp/storage/database.hpp"

#include <cstdint>
#include <iostream>
#include <optional>
#include <ostream>
#include <string>
#include <vector>

namespace pcp::scripts {

// ============================================================================
// Конфигурация ReviewConfig (только секции server и database)
// ============================================================================

// Облегчённый RootConfig, извлекающий исключительно ServerConfig и DatabaseConfig
// (точное соответствие class ReviewConfig(RootConfig) в review_recent_signups.py).
class ReviewConfig final : public pcp::config::RootConfig {
 public:
  ReviewConfig();
  ~ReviewConfig() override = default;

  pcp::config::ServerConfig server;
  pcp::config::DatabaseConfig database;
};

// ============================================================================
// Сведения о недавно зарегистрированном пользователе (UserInfo)
// ============================================================================

struct RecentSignupUserInfo {
  std::string user_id;
  // Метка времени создания аккаунта (в секундах с начала эпохи Unix).
  std::int64_t creation_ts = 0;
  std::vector<std::string> emails;
  std::vector<std::string> private_rooms;
  std::vector<std::string> public_rooms;
  std::vector<std::string> ips;

  [[nodiscard]] bool operator==(const RecentSignupUserInfo&) const = default;
};

// Псевдоним, совпадающий с именем класса в synapse/_scripts/review_recent_signups.py.
using UserInfo = RecentSignupUserInfo;

// ============================================================================
// Параметры CLI review_recent_signups
// ============================================================================

struct ReviewRecentSignupsOptions {
  // Список путей к файлам/каталогам конфигурации (-c / --config-path, обязателен).
  std::vector<std::string> config_paths;
  // Глубина окна просмотра регистраций в формате parse_duration (-s / --since, по умолчанию "7d").
  std::string since = "7d";
  // Исключить пользователей, имеющих подтверждённый адрес электронной почты (-e / --exclude-emails).
  bool exclude_emails = false;
  // Выводить только Matrix ID пользователей без контекста (-u / --only-users).
  bool only_users = false;
  // Исключить пользователей, созданных appservice (-a / --exclude-app-service).
  bool exclude_app_service = false;
  // Флаг вывода справки (-h / --help).
  bool show_help = false;

  [[nodiscard]] bool operator==(const ReviewRecentSignupsOptions&) const = default;
};

// ============================================================================
// Выборка пользователей, форматирование отчёта и точки входа CLI
// ============================================================================

// Выбирает недавно зарегистрированных активных пользователей (creation_ts >= since_ms / 1000)
// вместе с их email-адресами, публичными/приватными комнатами и IP-адресами.
[[nodiscard]] std::vector<UserInfo> get_recent_users(
    pcp::storage::LoggingTransaction& txn,
    std::int64_t since_ms,
    bool exclude_app_service);

// Форматирует временную метку creation_ts (секунды Unix) в строку вида "YYYY-MM-DD HH:MM:SS".
// При use_utc == false использует локальную временную зону (как datetime.fromtimestamp).
[[nodiscard]] std::string format_signup_timestamp(std::int64_t creation_ts,
                                                  bool use_utc = false);

// Выводит отчёт по списку пользователей в поток out с учётом фильтрации по email и контекста.
void write_recent_signups_report(
    const std::vector<UserInfo>& user_infos,
    bool exclude_users_with_email,
    bool include_context,
    std::ostream& out,
    bool use_utc = false);

// Формирует текст справки по аргументам командной строки.
[[nodiscard]] std::string review_recent_signups_usage();

// Разбирает аргументы командной строки (без argv[0]).
// Выбрасывает std::invalid_argument при ошибках разбора.
[[nodiscard]] ReviewRecentSignupsOptions parse_review_recent_signups_args(
    const std::vector<std::string>& args);

// Выполняет сценарий review_recent_signups с разобранными параметрами.
// now_ms_override позволяет зафиксировать «текущее» время (мс Unix) для тестов.
[[nodiscard]] int run_review_recent_signups(
    const ReviewRecentSignupsOptions& options,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr,
    std::optional<std::int64_t> now_ms_override = std::nullopt,
    bool use_utc = false);

// Точка входа CLI (вектор аргументов без argv[0]).
[[nodiscard]] int review_recent_signups_main(
    const std::vector<std::string>& args,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

// Перегрузка точки входа CLI для прямого вызова из main(int argc, char** argv).
[[nodiscard]] int review_recent_signups_main(
    int argc,
    char* const* argv,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
