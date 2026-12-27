#pragma once

// Хранилища правил push-уведомлений (push_rules) и устройств доставки (pushers).
// Перевод synapse/storage/databases/main/push_rule.py и
// synapse/storage/databases/main/pusher.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/push_email.hpp"
#include "pcp/push/base_rules.hpp"
#include "pcp/push/pushers.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/caches/stream_change_cache.hpp"
#include "pcp/util/clock.hpp"

#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::storage::main {

// Имена потоков репликации для pushers и push_rules.
inline constexpr std::string_view PUSHERS_STREAM_NAME = "pushers";
inline constexpr std::string_view PUSH_RULES_STREAM_NAME = "push_rules";

// Реэкспорт структур pushers и push_rules из pcp::push.
using pcp::push::Action;
using pcp::push::Condition;
using pcp::push::FilteredPushRules;
using pcp::push::PusherConfig;
using pcp::push::PushRule;
using pcp::push::PushRules;
using pcp::push::ThrottleParams;

// ============================================================================
// Структуры потока репликации pushers (synapse/storage/databases/main/pusher.py)
// ============================================================================

// Строка потока репликации pushers (get_all_updated_pushers_rows).
struct PusherUpdateRow {
  std::int64_t stream_id = 0;
  std::string user_id;
  std::string app_id;
  std::string pushkey;
  bool deleted = false;

  [[nodiscard]] bool operator==(const PusherUpdateRow&) const = default;
};

// Пакет обновлений потока репликации pushers.
struct PusherUpdatesBatch {
  std::vector<PusherUpdateRow> updates;
  std::int64_t upper_bound = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(const PusherUpdatesBatch&) const = default;
};

// ============================================================================
// PusherWorkerStore, PusherBackgroundUpdatesStore и PusherStore
// (перевод synapse/storage/databases/main/pusher.py)
// ============================================================================

class PusherWorkerStore : public virtual SQLBaseStore {
 public:
  PusherWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PusherWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PusherWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~PusherWorkerStore() override = default;

  // Регистрирует фоновые обновления очистки pushers (deactivated / stale / deleted email).
  void register_pusher_worker_background_updates(BackgroundUpdater& updates);

  // Возвращает текущий токен потока репликации pushers.
  [[nodiscard]] std::int64_t get_pushers_stream_token() const;

  // Доступ к генератору потоковых ID pushers.
  [[nodiscard]] util::MultiWriterIdGenerator& get_pushers_stream_id_gen() noexcept {
    return *pushers_id_gen_;
  }
  [[nodiscard]] const util::MultiWriterIdGenerator& get_pushers_stream_id_gen()
      const noexcept {
    return *pushers_id_gen_;
  }

  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    std::int64_t token) override;

  // Выборка pushers по app_id + pushkey, по user_id или по произвольным условиям столбцов.
  [[nodiscard]] std::vector<PusherConfig> get_pushers_by_app_id_and_pushkey(
      std::string_view app_id, std::string_view pushkey);

  [[nodiscard]] std::vector<PusherConfig> get_pushers_by_user_id(
      std::string_view user_id);

  [[nodiscard]] std::vector<PusherConfig> get_pushers_by(
      const SqlKeyValues& keyvalues);

  // Выборка всех включённых pushers (`COALESCE(enabled, TRUE)`).
  [[nodiscard]] std::vector<PusherConfig> get_enabled_pushers();

  // Выборка обновлений потока репликации pushers в диапазоне (last_id, current_id].
  [[nodiscard]] PusherUpdatesBatch get_all_updated_pushers_rows(
      std::string_view instance_name,
      std::int64_t last_id,
      std::int64_t current_id,
      std::int64_t limit);

  // Кэшированная проверка наличия хотя бы одного pusher у пользователя (max_entries=15000).
  [[nodiscard]] bool get_if_user_has_pusher(std::string_view user_id);

  // Пакетная кэшированная проверка наличия pusher для списка пользователей (@cachedList).
  [[nodiscard]] std::map<std::string, bool> bulk_get_if_user_has_pusher(
      const std::vector<std::string>& user_ids);

  // Обновляет last_stream_ordering одного pusher (simple_update_one).
  void update_pusher_last_stream_ordering(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id,
      std::int64_t last_stream_ordering);

  // Обновляет last_stream_ordering и last_success; возвращает false, если pusher удалён.
  [[nodiscard]] bool update_pusher_last_stream_ordering_and_success(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id,
      std::int64_t last_stream_ordering,
      std::int64_t last_success);

  // Обновляет failing_since (или сбрасывает в NULL при std::nullopt).
  void update_pusher_failing_since(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id,
      std::optional<std::int64_t> failing_since);

  // Возвращает параметры троттлинга email-уведомлений по комнатам для pusher_id.
  [[nodiscard]] std::map<std::string, ThrottleParams>
  get_throttle_params_by_room(std::int64_t pusher_id);

  // Сохраняет (upsert) параметры троттлинга для пары (pusher_id, room_id).
  void set_throttle_params(std::int64_t pusher_id,
                           std::string_view room_id,
                           const ThrottleParams& params);

  // Обработчики фоновых обновлений очистки pushers.
  [[nodiscard]] std::int64_t remove_deactivated_pushers(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t remove_stale_pushers(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] std::int64_t remove_deleted_email_pushers(
      const pcp::Json& progress, std::int64_t batch_size);

  [[nodiscard]] const std::string& pusher_instance_name() const noexcept {
    return pusher_instance_name_;
  }

 protected:
  // Декодирует строки таблицы pushers в PusherConfig, пропуская битый JSON data.
  [[nodiscard]] static std::vector<PusherConfig> decode_pushers_rows(
      const std::vector<SqlRow>& rows);

  // Инвалидирует локальный кэш get_if_user_has_pusher и отправляет уведомление в поток.
  void invalidate_user_has_pusher_cache_and_stream_txn(
      LoggingTransaction& txn, const std::string& user_id);

  std::string pusher_instance_name_ = "master";
  BackgroundUpdater* pusher_updates_ = nullptr;
  std::unique_ptr<util::MultiWriterIdGenerator> pushers_id_gen_;
  std::unique_ptr<pcp::util::caches::DeferredCache<std::string, bool>>
      user_has_pusher_cache_;

 private:
  void init_pusher_worker_store(
      LoggingDatabaseConnection* db_conn,
      util::NotifyReplicationCallback notify_replication);
};

class PusherBackgroundUpdatesStore : public virtual SQLBaseStore {
 public:
  PusherBackgroundUpdatesStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  PusherBackgroundUpdatesStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  PusherBackgroundUpdatesStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~PusherBackgroundUpdatesStore() override = default;

  // Регистрирует фоновое обновление set_device_id_for_pushers.
  void register_pusher_background_updates(BackgroundUpdater& updates);

  [[nodiscard]] std::int64_t set_device_id_for_pushers(
      const pcp::Json& progress, std::int64_t batch_size);

 protected:
  BackgroundUpdater* pusher_bg_updates_ = nullptr;
};

class PusherStore : public virtual PusherWorkerStore,
                    public virtual PusherBackgroundUpdatesStore {
 public:
  PusherStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PusherStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PusherStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      BackgroundUpdater* updates = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~PusherStore() override = default;

  // Добавляет или обновляет pusher в таблице pushers с выделением нового stream_id.
  void add_pusher(
      std::string_view user_id,
      std::string_view kind,
      std::string_view app_id,
      std::string_view app_display_name,
      std::string_view device_display_name,
      std::string_view pushkey,
      std::int64_t pushkey_ts,
      const std::optional<std::string>& lang,
      const std::optional<pcp::Json>& data,
      std::int64_t last_stream_ordering,
      std::string_view profile_tag = "",
      bool enabled = true,
      const std::optional<std::string>& device_id = std::nullopt,
      std::optional<std::int64_t> access_token_id = std::nullopt);

  // Удобная перегрузка добавления pusher из структуры PusherConfig.
  void add_pusher(const PusherConfig& config);

  // Удаляет pusher по (app_id, pushkey, user_id) и записывает маркер в deleted_pushers.
  void delete_pusher_by_app_id_pushkey_user_id(
      std::string_view app_id,
      std::string_view pushkey,
      std::string_view user_id);

  // Удаляет все pushers учётной записи и фиксирует их в deleted_pushers.
  void delete_all_pushers_for_user(std::string_view user_id);
};

// ============================================================================
// Хелперы и структуры push_rules (synapse/storage/databases/main/push_rule.py)
// ============================================================================

// Сырая строка push-правила из таблицы push_rules.
struct RawPushRuleRow {
  std::string rule_id;
  std::int32_t priority_class = 0;
  std::string conditions;
  std::string actions;

  [[nodiscard]] bool operator==(const RawPushRuleRow&) const = default;
};

// Строка потока репликации push_rules (get_all_push_rule_updates).
struct PushRuleUpdateRow {
  std::int64_t stream_id = 0;
  std::string user_id;

  [[nodiscard]] bool operator==(const PushRuleUpdateRow&) const = default;
};

// Пакет обновлений потока репликации push_rules.
struct PushRuleUpdatesBatch {
  std::vector<PushRuleUpdateRow> updates;
  std::int64_t upper_bound = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(const PushRuleUpdatesBatch&) const = default;
};

// Преобразует сырые строки БД и enabled_map в FilteredPushRules (перевод _load_rules).
[[nodiscard]] FilteredPushRules load_rules(
    const std::vector<RawPushRuleRow>& rawrules,
    const std::map<std::string, bool>& enabled_map,
    const config::ExperimentalConfig& experimental_config);

// Применяет enabled_map и экспериментальные флаги к PushRules (перевод filter_push_rules).
[[nodiscard]] FilteredPushRules filter_push_rules(
    PushRules push_rules,
    std::map<std::string, bool> enabled_map,
    const config::ExperimentalConfig& experimental_config);

// Вычисляет размер тела push-правила в байтах UTF-8 для проверки лимитов
// (перевод _push_rule_size_for_limits).
[[nodiscard]] std::size_t push_rule_size_for_limits(
    std::string_view conditions_json, std::string_view actions_json) noexcept;

// ============================================================================
// PushRulesWorkerStore и PushRuleStore (synapse/storage/databases/main/push_rule.py)
// ============================================================================

class PushRulesWorkerStore : public virtual SQLBaseStore {
 public:
  PushRulesWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PushRulesWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PushRulesWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      std::vector<std::string> writers = {"master"},
      config::PushRulesLimitsConfig push_rules_limits = {},
      config::ExperimentalConfig experimental_config = config::ExperimentalConfig(),
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~PushRulesWorkerStore() override = default;

  // Возвращает текущую позицию потока push_rules.
  [[nodiscard]] std::int64_t get_max_push_rules_stream_id() const;

  // Доступ к генератору потоковых ID push_rules.
  [[nodiscard]] util::MultiWriterIdGenerator& get_push_rules_stream_id_gen() noexcept {
    return *push_rules_stream_id_gen_;
  }
  [[nodiscard]] const util::MultiWriterIdGenerator& get_push_rules_stream_id_gen()
      const noexcept {
    return *push_rules_stream_id_gen_;
  }

  // Доступ к StreamChangeCache потока push_rules.
  [[nodiscard]] pcp::util::caches::StreamChangeCache& push_rules_stream_cache() noexcept {
    return *push_rules_stream_cache_;
  }
  [[nodiscard]] const pcp::util::caches::StreamChangeCache& push_rules_stream_cache()
      const noexcept {
    return *push_rules_stream_cache_;
  }

  void process_replication_rows(std::string_view stream_name,
                                std::string_view instance_name,
                                std::int64_t token,
                                const std::vector<ReplicationRow>& rows) override;

  void process_replication_position(std::string_view stream_name,
                                    std::string_view instance_name,
                                    std::int64_t token) override;

  // Возвращает кэшированные отфильтрованные push-правила пользователя (max_entries=5000).
  [[nodiscard]] FilteredPushRules get_push_rules_for_user(
      std::string_view user_id);

  // Возвращает карту rule_id -> enabled для пользователя из push_rules_enable.
  [[nodiscard]] std::map<std::string, bool> get_push_rules_enabled_for_user(
      std::string_view user_id);

  // Проверяет, менялись ли push-правила пользователя после last_id.
  [[nodiscard]] bool have_push_rules_changed_for_user(
      std::string_view user_id, std::int64_t last_id);

  // Пакетная загрузка FilteredPushRules с общим кэшем get_push_rules_for_user (@cachedList).
  [[nodiscard]] std::map<std::string, FilteredPushRules> bulk_get_push_rules(
      const std::vector<std::string>& user_ids);

  // Пакетная загрузка push_rules_enable для списка пользователей (batch_size=1000).
  [[nodiscard]] std::map<std::string, std::map<std::string, bool>>
  bulk_get_push_rules_enabled(const std::vector<std::string>& user_ids);

  // Выборка обновлений потока репликации push_rules в диапазоне (last_id, current_id].
  [[nodiscard]] PushRuleUpdatesBatch get_all_push_rule_updates(
      std::string_view instance_name,
      std::int64_t last_id,
      std::int64_t current_id,
      std::int64_t limit);

  // Добавляет или обновляет пользовательское push-правило (с проверкой лимитов,
  // относительного позиционирования before/after и генерацией события потока).
  void add_push_rule(
      std::string_view user_id,
      std::string_view rule_id,
      std::int32_t priority_class,
      const std::vector<pcp::Json>& conditions,
      const std::vector<pcp::Json>& actions,
      const std::optional<std::string>& before = std::nullopt,
      const std::optional<std::string>& after = std::nullopt);

  // Типизированная перегрузка add_push_rule для Condition и Action.
  void add_push_rule(
      std::string_view user_id,
      std::string_view rule_id,
      std::int32_t priority_class,
      const std::vector<Condition>& conditions,
      const std::vector<Action>& actions,
      const std::optional<std::string>& before = std::nullopt,
      const std::optional<std::string>& after = std::nullopt);

  // Удаляет push-правило из push_rules_enable и push_rules и пишет DELETE в поток.
  void delete_push_rule(std::string_view user_id, std::string_view rule_id);

  // Включает или выключает push-правило; выбрасывает RuleNotFoundException,
  // если пользовательское правило не найдено.
  void set_push_rule_enabled(std::string_view user_id,
                             std::string_view rule_id,
                             bool enabled,
                             bool is_default_rule);

  // Обновляет действия push-правила (создаёт dummy-запись для базового правила
  // или проверяет лимит размера и обновляет пользовательское правило).
  void set_push_rule_actions(std::string_view user_id,
                             std::string_view rule_id,
                             const std::vector<pcp::Json>& actions,
                             bool is_default_rule);

  // Типизированная перегрузка set_push_rule_actions для Action.
  void set_push_rule_actions(std::string_view user_id,
                             std::string_view rule_id,
                             const std::vector<Action>& actions,
                             bool is_default_rule);

  // Копирует одно комнатное push-правило в новую комнату (заменяя room_id).
  void copy_push_rule_from_room_to_room(std::string_view new_room_id,
                                        std::string_view user_id,
                                        const PushRule& rule);

  // Копирует все включённые правила пользователя, относящиеся к old_room_id, в new_room_id.
  void copy_push_rules_from_room_to_room_for_user(std::string_view old_room_id,
                                                  std::string_view new_room_id,
                                                  std::string_view user_id);

  [[nodiscard]] bool is_push_writer() const noexcept { return is_push_writer_; }
  [[nodiscard]] const std::string& push_rules_instance_name() const noexcept {
    return push_rules_instance_name_;
  }
  void set_stream_id_gen(util::AbstractStreamIdGenerator* gen) noexcept {
    stream_id_gen_ = gen;
  }

 protected:
  // Возвращает текущий токен потока событий (для event_stream_ordering в push_rules_stream).
  [[nodiscard]] virtual std::int64_t get_current_event_stream_token() const;

  void add_push_rule_relative_txn(
      LoggingTransaction& txn,
      std::int64_t stream_id,
      std::int64_t event_stream_ordering,
      const std::string& user_id,
      const std::string& rule_id,
      std::int32_t priority_class,
      const std::string& conditions_json,
      const std::string& actions_json,
      const std::optional<std::string>& before,
      const std::optional<std::string>& after);

  void add_push_rule_highest_priority_txn(
      LoggingTransaction& txn,
      std::int64_t stream_id,
      std::int64_t event_stream_ordering,
      const std::string& user_id,
      const std::string& rule_id,
      std::int32_t priority_class,
      const std::string& conditions_json,
      const std::string& actions_json);

  void upsert_push_rule_txn(
      LoggingTransaction& txn,
      std::int64_t stream_id,
      std::int64_t event_stream_ordering,
      const std::string& user_id,
      const std::string& rule_id,
      std::int32_t priority_class,
      std::int64_t priority,
      const std::string& conditions_json,
      const std::string& actions_json,
      bool update_stream = true);

  void set_push_rule_enabled_txn(
      LoggingTransaction& txn,
      std::int64_t stream_id,
      std::int64_t event_stream_ordering,
      const std::string& user_id,
      const std::string& rule_id,
      bool enabled,
      bool is_default_rule);

  void insert_push_rules_update_txn(
      LoggingTransaction& txn,
      std::int64_t stream_id,
      std::int64_t event_stream_ordering,
      const std::string& user_id,
      const std::string& rule_id,
      std::string_view op,
      const SqlKeyValues& extra_data = {});

  std::string push_rules_instance_name_ = "master";
  bool is_push_writer_ = true;
  config::PushRulesLimitsConfig push_rules_limits_;
  config::ExperimentalConfig experimental_config_;
  util::AbstractStreamIdGenerator* stream_id_gen_ = nullptr;

  std::unique_ptr<util::MultiWriterIdGenerator> push_rules_stream_id_gen_;
  std::unique_ptr<pcp::util::caches::StreamChangeCache> push_rules_stream_cache_;
  std::unique_ptr<util::IdGenerator> push_rule_id_gen_;
  std::unique_ptr<util::IdGenerator> push_rules_enable_id_gen_;
  std::unique_ptr<pcp::util::caches::DeferredCache<std::string, FilteredPushRules>>
      push_rules_for_user_cache_;

 private:
  void init_push_rules_worker_store(
      LoggingDatabaseConnection* db_conn,
      std::vector<std::string> writers,
      util::NotifyReplicationCallback notify_replication);
};

// Конкретный класс хранилища push-правил (для композиции в DataStore).
class PushRuleStore : public virtual PushRulesWorkerStore {
 public:
  PushRuleStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PushRuleStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  PushRuleStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      std::string server_name = "",
      std::string instance_name = "master",
      std::vector<std::string> writers = {"master"},
      config::PushRulesLimitsConfig push_rules_limits = {},
      config::ExperimentalConfig experimental_config = config::ExperimentalConfig(),
      util::AbstractStreamIdGenerator* stream_id_gen = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr,
      util::NotifyReplicationCallback notify_replication = {});

  ~PushRuleStore() override = default;
};

}  // namespace pcp::storage::main
