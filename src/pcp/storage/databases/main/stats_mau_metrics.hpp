#pragma once

// Хранилища статистики комнат и пользователей, ежемесячно активных пользователей (MAU),
// метрик сервера (Prometheus / phone-home / R30v2 / daily visits) и планировщика задач.
// Перевод synapse/storage/databases/main/{stats.py,monthly_active_users.py,metrics.py,task_scheduler.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/task_scheduler.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::storage::main {

// ============================================================================
// Часть 1: StatsStore (перевод synapse/storage/databases/main/stats.py)
// ============================================================================

// Абсолютные поля статистики по типу субъекта ("room" / "user").
[[nodiscard]] const std::map<std::string, std::vector<std::string>>&
absolute_stats_fields();

// Сопоставление типа субъекта ("room" / "user") с (префикс таблицы, столбец ID).
[[nodiscard]] const std::map<std::string, std::pair<std::string, std::string>>&
stats_type_to_table();

// Сопоставление типа субъекта с исходной таблицей ("rooms"/"room_id", "users"/"name").
[[nodiscard]] const std::map<std::string, std::pair<std::string, std::string>>&
stats_type_to_origin_table();

// Порядок сортировки пользователей (get_users_paginate и get_users_media_usage_paginate).
enum class UserSortOrder {
  MEDIA_LENGTH,
  MEDIA_COUNT,
  USER_ID,
  NAME,
  DISPLAYNAME,
  GUEST,
  ADMIN,
  DEACTIVATED,
  USER_TYPE,
  AVATAR_URL,
  SHADOW_BANNED,
  CREATION_TS,
  LAST_SEEN_TS,
  LOCKED,
};

[[nodiscard]] std::string_view user_sort_order_to_string(
    UserSortOrder order) noexcept;
[[nodiscard]] std::optional<UserSortOrder> user_sort_order_from_string(
    std::string_view value) noexcept;

// Элемент результата get_users_media_usage_paginate.
struct UserMediaUsage {
  std::string user_id;
  std::optional<std::string> displayname;
  int64_t media_count = 0;
  int64_t media_length = 0;

  [[nodiscard]] bool operator==(const UserMediaUsage&) const = default;
};

class StatsStore : public virtual SQLBaseStore {
 public:
  using EventsMapProvider =
      std::function<std::map<std::string, pcp::events::EventPtr>(
          const std::vector<std::string>& event_ids)>;

  StatsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<BackgroundUpdater> updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~StatsStore() override = default;

  void register_background_updates(BackgroundUpdater& updates);

  void set_events_map_provider(EventsMapProvider provider) {
    events_map_provider_ = std::move(provider);
  }

  [[nodiscard]] bool stats_enabled() const noexcept { return stats_enabled_; }
  [[nodiscard]] std::mutex& stats_delta_processing_lock() noexcept {
    return stats_delta_processing_lock_;
  }

  // Фоновые обновления первичного расчёта статистики пользователей и комнат.
  int64_t populate_stats_process_users(const pcp::Json& progress,
                                       int64_t batch_size);
  int64_t populate_stats_process_rooms(const pcp::Json& progress,
                                       int64_t batch_size);

  // Возвращает текущую потоковую позицию инкрементального обработчика статистики.
  [[nodiscard]] int64_t get_stats_positions();

  // Обновляет таблицу room_stats_state с очисткой невалидных строковых значений (NUL).
  void update_room_state(const std::string& room_id, pcp::Json fields);

  // Возвращает completed_delta_stream_id для субъекта статистики (с кэшированием).
  [[nodiscard]] std::optional<int64_t> get_earliest_token_for_stats(
      const std::string& stats_type,
      const std::string& id);

  // Пакетно применяет дельты статистики и обновляет stats_incremental_position.
  void bulk_update_stats_delta(
      int64_t ts,
      const std::map<std::string,
                     std::map<std::string, std::map<std::string, int64_t>>>&
          updates,
      int64_t stream_id);

  // Применяет дельты и/или абсолютные переопределения статистики субъекта.
  void update_stats_delta(
      int64_t ts,
      const std::string& stats_type,
      const std::string& stats_id,
      const std::map<std::string, int64_t>& fields,
      int64_t complete_with_stream_id,
      const std::optional<std::map<std::string, int64_t>>&
          absolute_field_overrides = std::nullopt);

  void update_stats_delta_txn(
      LoggingTransaction& txn,
      int64_t ts,
      const std::string& stats_type,
      const std::string& stats_id,
      const std::map<std::string, int64_t>& fields,
      int64_t complete_with_stream_id,
      const std::optional<std::map<std::string, int64_t>>&
          absolute_field_overrides = std::nullopt);

  // UPSERT с установкой абсолютных столбцов и аддитивным обновлением относительных.
  void upsert_with_additive_relatives_txn(
      LoggingTransaction& txn,
      std::string_view table,
      const SqlKeyValues& keyvalues,
      const SqlKeyValues& absolutes,
      const std::map<std::string, int64_t>& additive_relatives);

  // Вычисляет и сохраняет начальную статистику комнаты / пользователя.
  void calculate_and_set_initial_state_for_room(const std::string& room_id);
  void calculate_and_set_initial_state_for_user(const std::string& user_id);

  // Пагинированный отчёт об использовании локального медиахранилища пользователями.
  [[nodiscard]] std::pair<std::vector<UserMediaUsage>, int64_t>
  get_users_media_usage_paginate(
      int64_t start,
      int64_t limit,
      std::optional<int64_t> from_ts = std::nullopt,
      std::optional<int64_t> until_ts = std::nullopt,
      UserSortOrder order_by = UserSortOrder::USER_ID,
      pcp::api::Direction direction = pcp::api::Direction::FORWARDS,
      const std::optional<std::string>& search_term = std::nullopt);

  [[nodiscard]] std::pair<std::vector<UserMediaUsage>, int64_t>
  get_users_media_usage_paginate(
      int64_t start,
      int64_t limit,
      std::optional<int64_t> from_ts,
      std::optional<int64_t> until_ts,
      std::string_view order_by,
      pcp::api::Direction direction = pcp::api::Direction::FORWARDS,
      const std::optional<std::string>& search_term = std::nullopt);

 protected:
  [[nodiscard]] virtual int64_t get_room_max_stream_ordering_for_stats(
      LoggingTransaction& txn);
  [[nodiscard]] virtual int64_t get_max_stream_id_in_current_state_deltas_txn(
      LoggingTransaction& txn);
  [[nodiscard]] virtual std::vector<std::string> get_users_in_room_for_stats_txn(
      LoggingTransaction& txn,
      const std::string& room_id);
  [[nodiscard]] virtual std::map<std::string, pcp::events::EventPtr>
  fetch_events_map_for_stats(const std::vector<std::string>& event_ids);

  void end_bg_update(std::string_view update_name);
  void update_bg_progress(std::string_view update_name,
                          const pcp::Json& progress);

  std::shared_ptr<BackgroundUpdater> updates_;
  bool stats_enabled_ = true;
  std::mutex stats_delta_processing_lock_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::pair<std::string, std::string>,
                                  std::optional<int64_t>>>
      earliest_token_cache_;
  EventsMapProvider events_map_provider_;
};

// ============================================================================
// Часть 2: MonthlyActiveUsersWorkerStore & MonthlyActiveUsersStore
// (перевод synapse/storage/databases/main/monthly_active_users.py)
// ============================================================================

// Гранулярность обновления timestamp в monthly_active_users (1 час).
inline constexpr int64_t MAU_LAST_SEEN_GRANULARITY = 60LL * 60LL * 1000LL;

class MonthlyActiveUsersWorkerStore : public virtual SQLBaseStore {
 public:
  static constexpr int64_t LAST_SEEN_GRANULARITY = MAU_LAST_SEEN_GRANULARITY;

  MonthlyActiveUsersWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      LoggingDatabaseConnection* db_conn = nullptr,
      bool initialise_reserved_users_on_start = true,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~MonthlyActiveUsersWorkerStore() override = default;

  // Возвращает текущее число ежемесячно активных пользователей (исключая AS-пользователей).
  [[nodiscard]] int64_t get_monthly_active_count();

  // Возвращает число MAU в разбивке по appservice_id (или "native").
  [[nodiscard]] std::map<std::string, int64_t>
  get_monthly_active_count_by_service();

  // Возвращает список пар (appservice_id/"native", user_id) в опциональном окне времени.
  [[nodiscard]] std::vector<std::pair<std::string, std::string>>
  get_monthly_active_users_by_service(
      std::optional<int64_t> start_timestamp = std::nullopt,
      std::optional<int64_t> end_timestamp = std::nullopt);

  // Возвращает зарегистрированных пользователей из mau_limits_reserved_threepids.
  [[nodiscard]] std::vector<std::string> get_registered_reserved_users();

  // Возвращает timestamp последней активности пользователя в MAU (или nullopt).
  [[nodiscard]] std::optional<int64_t> user_last_seen_monthly_active(
      const std::string& user_id);

  // Очищает записи старше 30 дней и при включённом лимите удаляет лишних не-резервных.
  void reap_monthly_active_users();

  // Инициализирует зарезервированных пользователей в monthly_active_users на старте.
  void initialise_reserved_users(LoggingTransaction& txn,
                                 const std::vector<pcp::Json>& threepids);

  // Добавляет или обновляет пользователя в monthly_active_users (пропуская support-пользователей).
  void upsert_monthly_active_user(const std::string& user_id);

  void upsert_monthly_active_user_txn(LoggingTransaction& txn,
                                      const std::string& user_id);

  // Проверяет лимиты MAU, гостей/триал/гранулярность и при необходимости записывает пользователя.
  void populate_monthly_active_users(const std::string& user_id);

  [[nodiscard]] bool update_on_this_worker() const noexcept {
    return update_on_this_worker_;
  }

 protected:
  // Виртуальные хелперы чтения users/user_threepids (работают автономно и переопределяются в DataStore).
  [[nodiscard]] virtual std::optional<std::string> get_user_id_by_threepid_txn(
      LoggingTransaction& txn,
      const std::string& medium,
      const std::string& address);
  [[nodiscard]] virtual std::optional<std::string> get_user_id_by_threepid(
      const std::string& medium,
      const std::string& address);
  [[nodiscard]] virtual bool is_support_user_txn(LoggingTransaction& txn,
                                                 const std::string& user_id);
  [[nodiscard]] virtual bool is_support_user(const std::string& user_id);
  [[nodiscard]] virtual bool is_guest_user(const std::string& user_id);
  [[nodiscard]] virtual bool is_trial_user(const std::string& user_id);

  void invalidate_mau_count_caches();
  void invalidate_user_last_seen_cache(const std::optional<std::string>& user_id);

  bool update_on_this_worker_ = true;
  bool limit_usage_by_mau_ = false;
  int64_t max_mau_value_ = 0;
  bool mau_stats_only_ = false;

  mutable std::mutex mau_cache_mutex_;
  std::optional<int64_t> cached_mau_count_;
  std::optional<std::map<std::string, int64_t>> cached_mau_count_by_service_;
  std::unique_ptr<
      pcp::util::caches::LruCache<std::string, std::optional<int64_t>>>
      user_last_seen_mau_cache_;
};

class MonthlyActiveUsersStore : public MonthlyActiveUsersWorkerStore {
 public:
  MonthlyActiveUsersStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      LoggingDatabaseConnection* db_conn = nullptr,
      bool initialise_reserved_users_on_start = true,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~MonthlyActiveUsersStore() override = default;
};

// ============================================================================
// Часть 3: MetricsStore / ServerMetricsStore
// (перевод synapse/storage/databases/main/metrics.py)
// ============================================================================

// Глобальные Prometheus-коллекторы экстремумов комнат (без SIOF).
[[nodiscard]] pcp::metrics::GaugeBucketCollector&
forward_extremities_collector();
[[nodiscard]] pcp::metrics::GaugeBucketCollector&
excess_state_events_collector();

class MetricsStore : public virtual SQLBaseStore {
 public:
  MetricsStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      LoggingDatabaseConnection* db_conn = nullptr,
      bool start_background_loops = true,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~MetricsStore() override;

  void shutdown();

  // Собирает гистограммы forward extremities и excess extremity events.
  void read_forward_extremities();

  // Суточные счётчики сообщений и активных комнат (E2EE и обычных).
  [[nodiscard]] int64_t count_daily_e2ee_messages();
  [[nodiscard]] int64_t count_daily_sent_e2ee_messages();
  [[nodiscard]] int64_t count_daily_active_e2ee_rooms();
  [[nodiscard]] int64_t count_daily_messages();
  [[nodiscard]] int64_t count_daily_sent_messages();
  [[nodiscard]] int64_t count_daily_active_rooms();

  // Суточные и 30-дневные счётчики активных пользователей по user_ips.
  [[nodiscard]] int64_t count_daily_users();
  [[nodiscard]] int64_t count_monthly_users();
  [[nodiscard]] int64_t count_users_txn(LoggingTransaction& txn,
                                        int64_t time_from);

  // Метрика R30v2 удержания пользователей по платформам ("ios", "android", "web", "electron", "all").
  [[nodiscard]] std::map<std::string, int64_t> count_r30v2_users();

  // Возвращает начало текущих UTC-суток в миллисекундах Unix.
  [[nodiscard]] int64_t get_start_of_day() const noexcept;

  // Наполняет таблицу user_daily_visits из user_ips для когортного анализа.
  void generate_user_daily_visits();

  // Бинарный поиск минимального stream_ordering в events с received_ts >= ts.
  [[nodiscard]] static int64_t find_first_stream_ordering_after_ts_txn(
      LoggingTransaction& txn,
      int64_t ts);
  [[nodiscard]] int64_t find_first_stream_ordering_after_ts(int64_t ts);

  // Обновляет кэшированное значение stream_ordering_day_ago по текущему времени.
  void refresh_stream_ordering_day_ago();

  [[nodiscard]] std::optional<int64_t> stream_ordering_day_ago() const noexcept {
    return stream_ordering_day_ago_;
  }
  void set_stream_ordering_day_ago(std::optional<int64_t> ordering) noexcept {
    stream_ordering_day_ago_ = ordering;
  }

  [[nodiscard]] int64_t last_user_visit_update() const;
  void set_last_user_visit_update(int64_t ts_ms);

 private:
  [[nodiscard]] int64_t resolve_stream_ordering_day_ago(LoggingTransaction& txn);

  std::optional<int64_t> stream_ordering_day_ago_;
  mutable std::mutex visit_mutex_;
  int64_t last_user_visit_update_ = 0;

  std::shared_ptr<std::atomic<bool>> alive_;
  std::shared_ptr<pcp::util::LoopingCall> extremities_loop_;
};

// Псевдоним для совместимости с именем класса в upstream synapse/storage/databases/main/metrics.py.
using ServerMetricsStore = MetricsStore;

// ============================================================================
// Часть 4: TaskSchedulerWorkerStore & TaskSchedulerStore
// (перевод synapse/storage/databases/main/task_scheduler.py)
// ============================================================================

class TaskSchedulerWorkerStore : public virtual SQLBaseStore,
                                 public pcp::util::TaskStore {
 public:
  TaskSchedulerWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~TaskSchedulerWorkerStore() override = default;

  [[nodiscard]] static pcp::util::ScheduledTask convert_row_to_task(
      const SqlRow& row);

  [[nodiscard]] std::vector<pcp::util::ScheduledTask> get_scheduled_tasks(
      const std::optional<std::vector<std::string>>& actions = std::nullopt,
      const std::optional<std::string>& resource_id = std::nullopt,
      const std::optional<std::vector<pcp::util::TaskStatus>>& statuses =
          std::nullopt,
      std::optional<int64_t> max_timestamp = std::nullopt,
      std::optional<std::size_t> limit = std::nullopt) override;

  void insert_scheduled_task(const pcp::util::ScheduledTask& task) override;

  bool update_scheduled_task(
      const std::string& id,
      int64_t timestamp,
      std::optional<pcp::util::TaskStatus> status = std::nullopt,
      std::optional<pcp::Json> result = std::nullopt,
      std::optional<std::string> error = std::nullopt) override;

  [[nodiscard]] std::optional<pcp::util::ScheduledTask> get_scheduled_task(
      const std::string& id) override;

  void delete_scheduled_task(const std::string& id) override;
};

class TaskSchedulerStore : public TaskSchedulerWorkerStore {
 public:
  TaskSchedulerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream =
          nullptr);

  ~TaskSchedulerStore() override = default;
};

}  // namespace pcp::storage::main
