#include "pcp/app/phone_stats_home.hpp"

#include "pcp/config/homeserver.hpp"
#include "pcp/http/client.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/metrics/system_metrics.hpp"
#include "pcp/server.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/registration.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/stats_mau_metrics.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/util/clock.hpp"

#include <sys/resource.h>

#include <cmath>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::app {

namespace {

std::shared_ptr<pcp::logging::Logger> phone_stats_logger() {
  return pcp::logging::get_logger("synapse.app.homeserver");
}

// Хранилище последнего снимка rusage для процесса (аналог _stats_process).
struct GlobalProcessStats {
  std::mutex mutex;
  std::vector<ProcessUsageSample> samples;
};

GlobalProcessStats& global_process_stats() {
  static GlobalProcessStats state;
  return state;
}

// Карта instance_id -> время старта (в секундах Unix) для вычисления uptime_seconds.
struct StartTimeRegistry {
  std::mutex mutex;
  std::unordered_map<std::string, std::int64_t> start_times;
};

StartTimeRegistry& start_time_registry() {
  static StartTimeRegistry reg;
  return reg;
}

// Синхронное выполнение сбора и отправки статистики (перевод _phone_stats_home).
void collect_and_report_stats(HomeServer& hs,
                              pcp::Json& stats,
                              std::vector<ProcessUsageSample>* stats_process) {
  auto log = phone_stats_logger();
  log->info("Gathering stats for reporting");

  const std::int64_t now = static_cast<std::int64_t>(hs.get_clock().time());
  const auto recorded_start = get_homeserver_start_time(hs);
  const std::int64_t start_ts = recorded_start.value_or(now);
  std::int64_t uptime = now - start_ts;
  if (uptime < 0) {
    uptime = 0;
  }

  // Статистика производительности (вычисляется в самом начале функции,
  // как в upstream Synapse для стабильности измерений CPU).
  const ProcessUsageSample new_sample = capture_process_usage(now);
  ProcessUsageSample old_sample = new_sample;
  if (stats_process != nullptr) {
    if (stats_process->empty()) {
      stats_process->push_back(new_sample);
    } else {
      old_sample = (*stats_process)[0];
      (*stats_process)[0] = new_sample;
    }
  } else {
    auto& global_state = global_process_stats();
    std::lock_guard<std::mutex> lock(global_state.mutex);
    if (global_state.samples.empty()) {
      global_state.samples.push_back(new_sample);
    } else {
      old_sample = global_state.samples[0];
      global_state.samples[0] = new_sample;
    }
  }

  // Максимальный RSS (как ru_maxrss из getrusage).
  stats["memory_rss"] = new_sample.max_rss;

  // Средняя загрузка CPU в процентах от одного ядра.
  const double used_cpu_time =
      (new_sample.user_time_sec + new_sample.system_time_sec) -
      (old_sample.user_time_sec + old_sample.system_time_sec);
  if (used_cpu_time == 0.0 ||
      new_sample.timestamp_sec == old_sample.timestamp_sec) {
    stats["cpu_average"] = 0;
  } else {
    const double wall_delta =
        static_cast<double>(new_sample.timestamp_sec - old_sample.timestamp_sec);
    stats["cpu_average"] =
        static_cast<std::int64_t>(std::floor((used_cpu_time / wall_delta) * 100.0));
  }

  // Общая статистика домашнего сервера.
  const auto& cfg = hs.get_config();
  auto store = hs.get_datastore();
  auto usage_mgr = hs.get_common_usage_metrics_manager();
  const auto common_metrics = usage_mgr ? usage_mgr->get_metrics()
                                        : pcp::metrics::CommonUsageMetrics{};

  stats["homeserver"] = cfg.server.server_name;
  if (cfg.server.server_context.has_value()) {
    stats["server_context"] = *cfg.server.server_context;
  } else {
    stats["server_context"] = nullptr;
  }
  stats["timestamp"] = now;
  stats["uptime_seconds"] = uptime;
  stats["python_version"] = pcp::metrics::get_compiler_version();

  if (store && store->registration) {
    stats["total_users"] = store->registration->count_all_users();
    stats["total_nonbridged_users"] =
        store->registration->count_nonbridged_users();

    const auto daily_user_type_results =
        store->registration->count_daily_user_type();
    for (const auto& [name, count] : daily_user_type_results) {
      stats["daily_user_type_" + name] = count;
    }
  } else {
    stats["total_users"] = 0;
    stats["total_nonbridged_users"] = 0;
  }

  stats["total_room_count"] =
      (store && store->room) ? store->room->get_room_count() : 0;

  stats["daily_active_users"] = common_metrics.daily_active_users;

  if (store && store->metrics) {
    stats["monthly_active_users"] = store->metrics->count_monthly_users();
    stats["daily_active_e2ee_rooms"] =
        store->metrics->count_daily_active_e2ee_rooms();
    stats["daily_e2ee_messages"] = store->metrics->count_daily_e2ee_messages();
    stats["daily_sent_e2ee_messages"] =
        store->metrics->count_daily_sent_e2ee_messages();
    stats["daily_active_rooms"] = store->metrics->count_daily_active_rooms();
    stats["daily_messages"] = store->metrics->count_daily_messages();
    stats["daily_sent_messages"] = store->metrics->count_daily_sent_messages();

    const auto r30v2_results = store->metrics->count_r30v2_users();
    for (const auto& [name, count] : r30v2_results) {
      stats["r30v2_users_" + name] = count;
    }
  } else {
    stats["monthly_active_users"] = 0;
    stats["daily_active_e2ee_rooms"] = 0;
    stats["daily_e2ee_messages"] = 0;
    stats["daily_sent_e2ee_messages"] = 0;
    stats["daily_active_rooms"] = 0;
    stats["daily_messages"] = 0;
    stats["daily_sent_messages"] = 0;
  }

  stats["cache_factor"] = cfg.caches.global_factor;
  stats["event_cache_size"] = cfg.caches.event_cache_size;

  // Информация о движке и версии основной базы данных.
  if (store) {
    stats["database_engine"] =
        std::string(store->database_engine().module_name());
    stats["database_server_version"] = store->database_engine().server_version();
  } else {
    stats["database_engine"] = "";
    stats["database_server_version"] = "";
  }

  // Конфигурация уровня логирования.
  auto synapse_logger = pcp::logging::get_logger("synapse");
  const auto log_level = synapse_logger->effective_level();
  stats["log_level"] = std::string(pcp::logging::level_name(log_level));

  log->info("Reporting stats to " + cfg.metrics.report_stats_endpoint + ": " +
            stats.dump());
  try {
    auto http_client = hs.get_proxied_http_client();
    if (http_client) {
      (void)http_client->put_json(cfg.metrics.report_stats_endpoint, stats);
    }
  } catch (const std::exception& e) {
    log->warning(std::string("Error reporting stats: ") + e.what());
  }
}

}  // namespace

ProcessUsageSample capture_process_usage(std::int64_t timestamp_sec) {
  ProcessUsageSample sample;
  sample.timestamp_sec = timestamp_sec;

  struct rusage usage {};
  if (::getrusage(RUSAGE_SELF, &usage) == 0) {
    sample.user_time_sec = static_cast<double>(usage.ru_utime.tv_sec) +
                           static_cast<double>(usage.ru_utime.tv_usec) / 1e6;
    sample.system_time_sec = static_cast<double>(usage.ru_stime.tv_sec) +
                             static_cast<double>(usage.ru_stime.tv_usec) / 1e6;
    sample.max_rss = static_cast<std::int64_t>(usage.ru_maxrss);
  }
  return sample;
}

pcp::metrics::Gauge& current_mau_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_admin_mau_current",
      "Current MAU",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Gauge& current_mau_by_service_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_admin_mau_current_mau_by_service",
      "Current MAU by service",
      {"app_service", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Gauge& max_mau_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_admin_mau_max",
      "MAU Limit",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Gauge& registered_reserved_users_mau_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_admin_mau_registered_reserved_users",
      "Registered users with reserved threepids",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Gauge& user_count_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_non_deactivated_user_count",
      "Total non-deactivated user count within the Synapse database, split by "
      "appservice",
      {"app_service", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

void set_homeserver_start_time(const HomeServer& hs,
                               std::int64_t start_ts_sec) {
  auto& reg = start_time_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  reg.start_times[hs.get_instance_id()] = start_ts_sec;
}

std::optional<std::int64_t> get_homeserver_start_time(const HomeServer& hs) {
  auto& reg = start_time_registry();
  std::lock_guard<std::mutex> lock(reg.mutex);
  const auto it = reg.start_times.find(hs.get_instance_id());
  if (it == reg.start_times.end()) {
    return std::nullopt;
  }
  return it->second;
}

void phone_stats_home(HomeServer& hs,
                      pcp::Json& stats,
                      std::vector<ProcessUsageSample>* stats_process) {
  if (!stats.is_object()) {
    stats = pcp::Json::object();
  }
  // Выполняем сбор и отправку в фоне через run_as_background_process.
  // Для синхронных вызовов с локальной ссылкой `stats` гарантируем корректную
  // запись напрямую, если передан внешний контейнер статистики.
  if (stats_process != nullptr) {
    collect_and_report_stats(hs, stats, stats_process);
    return;
  }
  hs.run_as_background_process("phone_stats_home", [&hs, &stats]() {
    collect_and_report_stats(hs, stats, nullptr);
  });
}

void start_phone_stats_home(HomeServer& hs) {
  const std::string server_name = hs.get_hostname();
  const std::string server_label(pcp::metrics::SERVER_NAME_LABEL);
  auto& clock = hs.get_clock();
  const auto& cfg = hs.get_config();

  set_homeserver_start_time(hs, static_cast<std::int64_t>(clock.time()));

  // Хранилище состояния фоновых таймеров и словаря статистики, привязанное к
  // жизненному циклу HomeServer через shutdown-обработчик.
  struct PhoneHomeRuntimeState {
    pcp::Json stats = pcp::Json::object();
    std::vector<std::shared_ptr<util::LoopingCall>> looping_calls;
    std::vector<std::shared_ptr<util::DelayedCall>> delayed_calls;
  };
  auto runtime_state = std::make_shared<PhoneHomeRuntimeState>();

  auto performance_stats_init = [&hs]() {
    auto& global_state = global_process_stats();
    std::lock_guard<std::mutex> lock(global_state.mutex);
    global_state.samples.clear();
    global_state.samples.push_back(capture_process_usage(
        static_cast<std::int64_t>(hs.get_clock().time())));
  };

  // Обновление user_daily_visits пакетами каждые 5 минут.
  runtime_state->looping_calls.push_back(clock.looping_call(
      [&hs]() {
        if (auto store = hs.get_datastore(); store && store->metrics) {
          store->metrics->generate_user_daily_visits();
        }
      },
      std::chrono::minutes(5)));

  // Очистка устаревших записей MAU каждый час и один раз на старте.
  runtime_state->looping_calls.push_back(clock.looping_call(
      [&hs]() {
        if (auto store = hs.get_datastore(); store && store->mau) {
          store->mau->reap_monthly_active_users();
        }
      },
      std::chrono::hours(1)));
  if (auto store = hs.get_datastore(); store && store->mau) {
    store->mau->reap_monthly_active_users();
  }

  // Сбор и публикация Prometheus-метрик MAU.
  auto generate_monthly_active_users = [&hs, server_name, server_label]() {
    hs.run_as_background_process(
        "generate_monthly_active_users",
        [&hs, server_name, server_label]() {
          std::int64_t current_mau_count = 0;
          std::map<std::string, std::int64_t> current_mau_count_by_service;
          std::vector<std::string> reserved_users;

          const auto& hs_cfg = hs.get_config();
          auto store = hs.get_datastore();
          if (store && store->mau &&
              (hs_cfg.server.limit_usage_by_mau ||
               hs_cfg.server.mau_stats_only)) {
            current_mau_count = store->mau->get_monthly_active_count();
            current_mau_count_by_service =
                store->mau->get_monthly_active_count_by_service();
            reserved_users = store->mau->get_registered_reserved_users();
          }

          current_mau_gauge()
              .labels(pcp::metrics::LabelMap{{server_label, server_name}})
              .set(static_cast<double>(current_mau_count));

          for (const auto& [app_service, count] :
               current_mau_count_by_service) {
            current_mau_by_service_gauge()
                .labels(pcp::metrics::LabelMap{
                    {"app_service", app_service},
                    {server_label, server_name},
                })
                .set(static_cast<double>(count));
          }

          registered_reserved_users_mau_gauge()
              .labels(pcp::metrics::LabelMap{{server_label, server_name}})
              .set(static_cast<double>(reserved_users.size()));

          max_mau_gauge()
              .labels(pcp::metrics::LabelMap{{server_label, server_name}})
              .set(static_cast<double>(hs_cfg.server.max_mau_value));
        });
  };

  if (cfg.server.limit_usage_by_mau || cfg.server.mau_stats_only) {
    generate_monthly_active_users();
    runtime_state->looping_calls.push_back(
        clock.looping_call(generate_monthly_active_users, COUNT_USERS_INTERVAL));
  }

  // Сбор числа не деактивированных пользователей по appservice.
  auto generate_non_deactivated_user_count =
      [&hs, server_name, server_label]() {
        hs.run_as_background_process(
            "generate_total_users", [&hs, server_name, server_label]() {
              auto store = hs.get_datastore();
              if (!store || !store->registration) {
                return;
              }
              const auto result =
                  store->registration->get_user_count_by_service();

              // Очищаем устаревшие метки при исчезновении appservice.
              user_count_gauge().clear();
              for (const auto& [app_service, count] : result) {
                user_count_gauge()
                    .labels(pcp::metrics::LabelMap{
                        {"app_service", app_service},
                        {server_label, server_name},
                    })
                    .set(static_cast<double>(count));
              }
            });
      };

  if (cfg.metrics.enable_metrics) {
    generate_non_deactivated_user_count();
    runtime_state->looping_calls.push_back(clock.looping_call(
        generate_non_deactivated_user_count, std::chrono::minutes(5)));
  }

  if (cfg.metrics.report_stats.value_or(false)) {
    phone_stats_logger()->info("Scheduling stats reporting for 3 hour intervals");

    runtime_state->looping_calls.push_back(clock.looping_call(
        [&hs, runtime_state]() {
          phone_stats_home(hs, runtime_state->stats);
        },
        PHONE_HOME_INTERVAL));

    // Откладываем первичную инициализацию rusage на нулевой тик (учёт daemonize).
    runtime_state->delayed_calls.push_back(
        clock.call_later(0.0, performance_stats_init));

    // Первую отправку статистики выполняем через 5 минут после запуска.
    runtime_state->delayed_calls.push_back(clock.call_later(
        INITIAL_DELAY_BEFORE_FIRST_PHONE_HOME, [&hs, runtime_state]() {
          phone_stats_home(hs, runtime_state->stats);
        }));
  }

  // Освобождаем все таймеры и запись времени старта при остановке сервера.
  const std::string instance_id = hs.get_instance_id();
  hs.register_sync_shutdown_handler([runtime_state, instance_id]() {
    for (auto& lc : runtime_state->looping_calls) {
      if (lc) {
        lc->stop();
      }
    }
    runtime_state->looping_calls.clear();
    for (auto& dc : runtime_state->delayed_calls) {
      if (dc && dc->active()) {
        try {
          dc->cancel();
        } catch (...) {
        }
      }
    }
    runtime_state->delayed_calls.clear();

    auto& reg = start_time_registry();
    std::lock_guard<std::mutex> lock(reg.mutex);
    reg.start_times.erase(instance_id);
  });
}

}  // namespace pcp::app
