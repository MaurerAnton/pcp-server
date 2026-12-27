#include "pcp/scripts/review_recent_signups.hpp"

// Реализация утилиты просмотра недавно зарегистрированных пользователей PCP Server
// (перевод synapse/_scripts/review_recent_signups.py Matrix Synapse v1.167.1).

#include "pcp/storage/types.hpp"

#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <sstream>
#include <stdexcept>
#include <string_view>

namespace pcp::scripts {

namespace {

// Объединяет вектор строк через указанный разделитель.
[[nodiscard]] std::string join_strings(const std::vector<std::string>& items,
                                       std::string_view sep,
                                       std::size_t max_count = 0) {
  std::ostringstream oss;
  const std::size_t limit =
      (max_count == 0 || max_count > items.size()) ? items.size() : max_count;
  for (std::size_t i = 0; i < limit; ++i) {
    if (i > 0) {
      oss << sep;
    }
    oss << items[i];
  }
  return oss.str();
}

// Преобразует список SqlValue одной колонки в вектор строк (пропуская SQL NULL).
[[nodiscard]] std::vector<std::string> sql_values_to_strings(
    const std::vector<pcp::storage::SqlValue>& values) {
  std::vector<std::string> out;
  out.reserve(values.size());
  for (const auto& val : values) {
    if (!pcp::storage::sql_is_null(val)) {
      out.push_back(pcp::storage::sql_as_str(val));
    }
  }
  return out;
}

}  // namespace

// ============================================================================
// ReviewConfig
// ============================================================================

ReviewConfig::ReviewConfig() : server(this), database(this) {
  register_section(&server);
  register_section(&database);
}

// ============================================================================
// get_recent_users и форматирование отчёта
// ============================================================================

std::vector<UserInfo> get_recent_users(
    pcp::storage::LoggingTransaction& txn,
    std::int64_t since_ms,
    bool exclude_app_service) {
  std::string sql =
      "SELECT name, creation_ts FROM users "
      "WHERE ? <= creation_ts AND deactivated = 0";

  if (exclude_app_service) {
    sql += " AND appservice_id IS NULL";
  }

  // Точное воспроизведение (since_ms / 1000,) с сохранением дробной части при некратности 1000.
  const pcp::storage::SqlValue since_param =
      (since_ms % 1000 == 0)
          ? pcp::storage::SqlValue{since_ms / 1000}
          : pcp::storage::SqlValue{static_cast<double>(since_ms) / 1000.0};

  txn.execute(sql, pcp::storage::SqlParams{since_param});
  const auto user_rows = txn.fetchall();

  std::vector<UserInfo> user_infos;
  user_infos.reserve(user_rows.size());
  for (const auto& row : user_rows) {
    if (row.size() < 2) {
      continue;
    }
    UserInfo info;
    info.user_id = pcp::storage::sql_as_str(row[0]);
    info.creation_ts = pcp::storage::sql_as_int(row[1]);
    user_infos.push_back(std::move(info));
  }

  for (auto& user_info : user_infos) {
    // Email-адреса пользователя из таблицы user_threepids.
    const auto email_vals = pcp::storage::DatabasePool::simple_select_onecol_txn(
        txn,
        "user_threepids",
        pcp::storage::SqlKeyValues{
            {"user_id", pcp::storage::SqlValue{user_info.user_id}},
            {"medium", pcp::storage::SqlValue{std::string("email")}},
        },
        "address");
    user_info.emails = sql_values_to_strings(email_vals);

    // Текущие комнаты, в которых пользователь имеет членство 'join'.
    constexpr std::string_view kRoomsSql =
        "SELECT room_id, canonical_alias, name, join_rules "
        "FROM local_current_membership "
        "INNER JOIN room_stats_state USING (room_id) "
        "WHERE user_id = ? AND membership = 'join'";

    txn.execute(
        kRoomsSql,
        pcp::storage::SqlParams{pcp::storage::SqlValue{user_info.user_id}});
    for (const auto& row : txn.fetchall()) {
      if (row.size() < 4) {
        continue;
      }
      const std::string room_id = pcp::storage::sql_as_str(row[0]);
      const std::string canonical_alias = pcp::storage::sql_as_str(row[1]);
      const std::string name = pcp::storage::sql_as_str(row[2]);
      const std::string join_rules = pcp::storage::sql_as_str(row[3]);

      std::string display_room = room_id;
      if (!canonical_alias.empty()) {
        display_room = canonical_alias;
      } else if (!name.empty()) {
        display_room = name;
      }

      if (join_rules == "public") {
        user_info.public_rooms.push_back(std::move(display_room));
      } else {
        user_info.private_rooms.push_back(std::move(display_room));
      }
    }

    // IP-адреса пользователя из таблицы user_ips.
    const auto ip_vals = pcp::storage::DatabasePool::simple_select_onecol_txn(
        txn,
        "user_ips",
        pcp::storage::SqlKeyValues{
            {"user_id", pcp::storage::SqlValue{user_info.user_id}},
        },
        "ip");
    user_info.ips = sql_values_to_strings(ip_vals);
  }

  return user_infos;
}

std::string format_signup_timestamp(std::int64_t creation_ts, bool use_utc) {
  const std::time_t raw_time = static_cast<std::time_t>(creation_ts);
  std::tm tm_buf{};
  const std::tm* converted =
      use_utc ? ::gmtime_r(&raw_time, &tm_buf) : ::localtime_r(&raw_time, &tm_buf);
  if (converted == nullptr) {
    return std::to_string(creation_ts);
  }

  char buf[32];
  const std::size_t n =
      std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &tm_buf);
  return (n > 0) ? std::string(buf, n) : std::to_string(creation_ts);
}

void write_recent_signups_report(
    const std::vector<UserInfo>& user_infos,
    bool exclude_users_with_email,
    bool include_context,
    std::ostream& out,
    bool use_utc) {
  for (const auto& user_info : user_infos) {
    if (exclude_users_with_email && !user_info.emails.empty()) {
      continue;
    }

    if (include_context) {
      std::string print_public_rooms;
      if (!user_info.public_rooms.empty()) {
        print_public_rooms =
            "(" + join_strings(user_info.public_rooms, ", ", 3);
        if (user_info.public_rooms.size() > 3) {
          print_public_rooms += ", ...";
        }
        print_public_rooms += ")";
      }

      const std::string emails_str =
          user_info.emails.empty() ? std::string("None")
                                   : join_strings(user_info.emails, ", ");

      out << "# Created: "
          << format_signup_timestamp(user_info.creation_ts, use_utc) << '\n';
      out << "# Email: " << emails_str << '\n';
      out << "# IPs: " << join_strings(user_info.ips, ", ") << '\n';
      out << "# Number joined public rooms: " << user_info.public_rooms.size()
          << ' ' << print_public_rooms << '\n';
      out << "# Number joined private rooms: "
          << user_info.private_rooms.size() << '\n';
      out << "#\n";
    }

    out << user_info.user_id << '\n';

    if (include_context) {
      out << '\n';
    }
  }
}

// ============================================================================
// Парсинг аргументов и CLI main
// ============================================================================

std::string review_recent_signups_usage() {
  return "usage: review_recent_signups [-h] -c CONFIG_FILE [-s duration] "
         "[-e] [-u] [-a]\n"
         "\n"
         "options:\n"
         "  -h, --help                 show this help message and exit\n"
         "  -c CONFIG_FILE, --config-path CONFIG_FILE\n"
         "                             The config files for Synapse.\n"
         "  -s duration, --since duration\n"
         "                             Specify how far back to review user "
         "registrations for, defaults to 7d (i.e. 7 days).\n"
         "  -e, --exclude-emails       Exclude users that have validated "
         "email addresses.\n"
         "  -u, --only-users           Only print user IDs that match.\n"
         "  -a, --exclude-app-service  Exclude appservice users.\n";
}

ReviewRecentSignupsOptions parse_review_recent_signups_args(
    const std::vector<std::string>& args) {
  ReviewRecentSignupsOptions opts;

  for (std::size_t i = 0; i < args.size(); ++i) {
    const std::string& arg = args[i];
    if (arg == "-h" || arg == "--help") {
      opts.show_help = true;
      return opts;
    }
    if (arg == "-c" || arg == "--config-path") {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument(
            "argument -c/--config-path: expected one argument");
      }
      opts.config_paths.push_back(args[++i]);
      continue;
    }
    constexpr std::string_view kConfigPathPrefix = "--config-path=";
    if (arg.starts_with(kConfigPathPrefix)) {
      opts.config_paths.push_back(arg.substr(kConfigPathPrefix.size()));
      continue;
    }
    if (arg == "-s" || arg == "--since") {
      if (i + 1 >= args.size()) {
        throw std::invalid_argument(
            "argument -s/--since: expected one argument");
      }
      opts.since = args[++i];
      continue;
    }
    constexpr std::string_view kSincePrefix = "--since=";
    if (arg.starts_with(kSincePrefix)) {
      opts.since = arg.substr(kSincePrefix.size());
      continue;
    }
    if (arg == "-e" || arg == "--exclude-emails") {
      opts.exclude_emails = true;
      continue;
    }
    if (arg == "-u" || arg == "--only-users") {
      opts.only_users = true;
      continue;
    }
    if (arg == "-a" || arg == "--exclude-app-service") {
      opts.exclude_app_service = true;
      continue;
    }
    // Поддержка объединённых коротких флагов вида -eu, -eua (как в Python argparse).
    if (arg.size() > 2 && arg[0] == '-' && arg[1] != '-') {
      bool all_short_flags = true;
      for (std::size_t k = 1; k < arg.size(); ++k) {
        const char flag = arg[k];
        if (flag == 'e') {
          opts.exclude_emails = true;
        } else if (flag == 'u') {
          opts.only_users = true;
        } else if (flag == 'a') {
          opts.exclude_app_service = true;
        } else if (flag == 'h') {
          opts.show_help = true;
          return opts;
        } else {
          all_short_flags = false;
          break;
        }
      }
      if (all_short_flags) {
        continue;
      }
    }
    throw std::invalid_argument("unrecognized argument: " + arg);
  }

  if (opts.config_paths.empty()) {
    throw std::invalid_argument(
        "the following arguments are required: -c/--config-path");
  }

  return opts;
}

int run_review_recent_signups(
    const ReviewRecentSignupsOptions& options,
    std::ostream& out,
    std::ostream& err,
    std::optional<std::int64_t> now_ms_override,
    bool use_utc) {
  if (options.show_help) {
    out << review_recent_signups_usage();
    return 0;
  }

  try {
    ReviewConfig config;
    const auto config_files =
        pcp::config::find_config_files(options.config_paths);
    const YAML::Node config_dict = pcp::config::read_config_files(config_files);
    config.parse_config_dict(config_dict, "", "");

    const std::string& server_name = config.server.server_name;
    if (server_name.empty()) {
      throw pcp::config::ConfigError("Must be a string", {"server_name"});
    }

    const std::int64_t now_ms =
        now_ms_override.has_value()
            ? *now_ms_override
            : std::chrono::duration_cast<std::chrono::milliseconds>(
                  std::chrono::system_clock::now().time_since_epoch())
                  .count();
    const std::int64_t duration_ms =
        pcp::config::Config::parse_duration(options.since);
    const std::int64_t since_ms = now_ms - duration_ms;

    // Выбираем конфигурацию подключения, обслуживающую хранилище "main".
    const pcp::config::DatabaseConnectionConfig* main_db_config = nullptr;
    for (const auto& db_cfg : config.database.databases) {
      if (std::ranges::find(db_cfg.databases, std::string("main")) !=
          db_cfg.databases.end()) {
        main_db_config = &db_cfg;
        break;
      }
    }
    if (main_db_config == nullptr) {
      throw pcp::config::ConfigError(
          "No 'main' database configured", {"database"});
    }

    auto engine = pcp::storage::create_engine(*main_db_config);
    auto db_conn = pcp::storage::make_conn(
        *main_db_config,
        *engine,
        "review_recent_signups",
        server_name);

    std::vector<UserInfo> user_infos;
    {
      auto txn = db_conn->logging_cursor("review_recent_signups");
      user_infos =
          get_recent_users(*txn, since_ms, options.exclude_app_service);
      txn->close();
    }
    db_conn->close();

    write_recent_signups_report(
        user_infos,
        options.exclude_emails,
        /*include_context=*/!options.only_users,
        out,
        use_utc);

    return 0;
  } catch (const pcp::config::ConfigError& e) {
    err << e.format() << '\n';
    return 1;
  } catch (const std::exception& e) {
    err << "Error reviewing recent signups: " << e.what() << '\n';
    return 1;
  }
}

int review_recent_signups_main(
    const std::vector<std::string>& args,
    std::ostream& out,
    std::ostream& err) {
  ReviewRecentSignupsOptions opts;
  try {
    opts = parse_review_recent_signups_args(args);
  } catch (const std::exception& e) {
    err << "error: " << e.what() << '\n' << review_recent_signups_usage();
    return 2;
  }
  return run_review_recent_signups(opts, out, err);
}

int review_recent_signups_main(
    int argc,
    char* const* argv,
    std::ostream& out,
    std::ostream& err) {
  std::vector<std::string> args;
  if (argc > 1 && argv != nullptr) {
    args.reserve(static_cast<std::size_t>(argc - 1));
    for (int i = 1; i < argc; ++i) {
      args.emplace_back(argv[i] != nullptr ? argv[i] : "");
    }
  }
  return review_recent_signups_main(args, out, err);
}

}  // namespace pcp::scripts
