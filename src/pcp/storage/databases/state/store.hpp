#pragma once

// Хранилище групп состояния (state_groups / state_groups_state / state_group_edges):
// skip-chain дельта-цепочки, дедупликация, фоновые обновления и безопасное удаление.
// Перевод synapse/storage/databases/state/bg_updates.py,
// synapse/storage/databases/state/deletion.py и
// synapse/storage/databases/state/store.py Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/state/state_handler.hpp"
#include "pcp/storage/background_updates.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/database.hpp"
#include "pcp/storage/types.hpp"
#include "pcp/storage/util/sequence.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/iterutils.hpp"
#include "pcp/util/stringutils.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::storage::state {

// ============================================================================
// Константы, метрики и вспомогательные структуры skip-chain
// ============================================================================

// Максимальное число переходов по рёбрам дельт состояния (MAX_STATE_DELTA_HOPS).
inline constexpr std::int64_t MAX_STATE_DELTA_HOPS = 100;

// Размеры уровней skip-chain (32 * 32 * 32 = 32768 позиций до полной копии).
// От любой позиции до корня 0 требуется не более 31 * 3 = 93 переходов.
inline constexpr std::array<std::int64_t, 3> SKIP_CHAIN_LEVELS = {32, 32, 32};

// Полная длина skip-chain (произведение всех уровней SKIP_CHAIN_LEVELS).
inline constexpr std::int64_t SKIP_CHAIN_LENGTH = 32LL * 32LL * 32LL;

// Возвращает целевую позицию в skip-chain для заданной chain_pos (0 < chain_pos < SKIP_CHAIN_LENGTH).
// Перевод _skip_target из synapse/storage/databases/state/store.py.
[[nodiscard]] std::int64_t skip_target(std::int64_t chain_pos) noexcept;

// Счётчик Prometheus полных копий групп состояния (synapse_state_group_full_copies).
[[nodiscard]] pcp::metrics::Counter& state_group_full_copies_counter();

// Результат get_state_group_delta (перевод _GetStateGroupDelta).
// Если группа не имеет родителя или её дельта содержит tombstone (event_id IS NULL),
// оба поля равны std::nullopt.
struct StateGroupDelta {
  std::optional<std::int64_t> prev_group;
  std::optional<pcp::types::StateMap<std::string>> delta_ids;

  [[nodiscard]] std::size_t size() const noexcept {
    return delta_ids.has_value() ? delta_ids->size() : 0;
  }

  [[nodiscard]] std::pair<std::optional<std::int64_t>,
                          std::optional<pcp::types::StateMap<std::string>>>
  as_pair() const {
    return {prev_group, delta_ids};
  }

  [[nodiscard]] bool operator==(const StateGroupDelta&) const = default;
};

// Новая группа состояния для пакетной вставки в state_groups / state_group_edges / state_groups_state
// (перевод _NewStateGroup из synapse/storage/databases/state/store.py).
// Значение std::nullopt в rows соответствует tombstone (event_id IS NULL).
struct NewStateGroup {
  std::int64_t state_group = 0;
  std::string event_id;
  std::optional<std::int64_t> prev_group;
  std::map<pcp::types::StateKey, std::optional<std::string>> rows;
  std::optional<std::int64_t> chain_pos;
  std::optional<std::int64_t> same_state_as;
};

// Выбранная базовая группа и позиция на skip-chain для новой дельта-группы (_DeltaBase).
struct DeltaBase {
  std::int64_t group = 0;
  std::int64_t chain_pos = 0;
};

// ============================================================================
// StateGroupBackgroundUpdateStore и StateBackgroundUpdateStore
// (перевод synapse/storage/databases/state/bg_updates.py)
// ============================================================================

class StateGroupBackgroundUpdateStore : public pcp::storage::SQLBaseStore {
 public:
  using SQLBaseStore::SQLBaseStore;
  ~StateGroupBackgroundUpdateStore() override = default;

  // Подсчитывает длину цепочки дельт (число переходов) от state_group до корня.
  [[nodiscard]] std::int64_t _count_state_group_hops_txn(
      LoggingTransaction& txn, std::int64_t state_group);

  // Извлекает актуальное состояние для набора групп состояния с применением state_filter
  // и учётом tombstone-строк (event_id IS NULL).
  [[nodiscard]] std::map<std::int64_t, pcp::types::StateMap<std::string>>
  _get_state_groups_from_groups_txn(
      LoggingTransaction& txn,
      const std::vector<std::int64_t>& groups,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt);
};

class StateBackgroundUpdateStore : public StateGroupBackgroundUpdateStore {
 public:
  static constexpr std::string_view STATE_GROUP_DEDUPLICATION_UPDATE_NAME =
      "state_group_state_deduplication";
  static constexpr std::string_view STATE_GROUP_INDEX_UPDATE_NAME =
      "state_group_state_type_index";
  static constexpr std::string_view STATE_GROUPS_ROOM_INDEX_UPDATE_NAME =
      "state_groups_room_id_idx";
  static constexpr std::string_view STATE_GROUP_EDGES_UNIQUE_INDEX_UPDATE_NAME =
      "state_group_edges_unique_idx";

  StateBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  StateBackgroundUpdateStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~StateBackgroundUpdateStore() override = default;

  // Регистрирует фоновые обновления дедупликации и индексов БД состояния.
  void register_background_updates(BackgroundUpdater& updater);

  // Постепенно перекодирует полные state_groups в дельты (масштаб пакета 100).
  [[nodiscard]] std::int64_t _background_deduplicate_state(
      const pcp::Json& progress, std::int64_t batch_size);

  // Создаёт индекс state_groups_state_type_idx (CONCURRENTLY на PostgreSQL)
  // и удаляет устаревший индекс state_groups_state_id.
  [[nodiscard]] std::int64_t _background_index_state(
      const pcp::Json& progress, std::int64_t batch_size);

 protected:
  BackgroundUpdater* background_updater_ = nullptr;
};

// ============================================================================
// StateGroupDeletionStore (StateDeletionDataStore в synapse/storage/databases/state/deletion.py)
// ============================================================================

class StateGroupDeletionStore : public pcp::storage::SQLBaseStore,
                                public pcp::state::StateDeletionStore {
 public:
  // Задержка перед фактическим удалением неиспользуемой state group (10 минут).
  static constexpr std::int64_t DELAY_BEFORE_DELETION_MS = 10LL * 60 * 1000;

  // Возраст устаревшей записи в state_groups_persisting (7 суток).
  static constexpr pcp::util::Duration STALE_PERSISTING_DURATION =
      pcp::util::Duration::from_days(7);

  // RAII-охранник защиты ссылок на state groups на время сохранения пакета событий
  // (перевод @asynccontextmanager persisting_state_group_references).
  // Вызовите mark_succeeded() перед разрушением при успешном сохранении; иначе
  // деструктор выполнит _finish_persisting_txn(..., error=true) и сдвинет срок удаления.
  class PersistingStateGroupGuard {
   public:
    PersistingStateGroupGuard() noexcept = default;
    PersistingStateGroupGuard(StateGroupDeletionStore* store,
                              std::set<std::int64_t> state_groups) noexcept;
    ~PersistingStateGroupGuard() noexcept;

    PersistingStateGroupGuard(const PersistingStateGroupGuard&) = delete;
    PersistingStateGroupGuard& operator=(const PersistingStateGroupGuard&) = delete;
    PersistingStateGroupGuard(PersistingStateGroupGuard&& other) noexcept;
    PersistingStateGroupGuard& operator=(PersistingStateGroupGuard&& other) noexcept;

    // Помечает сохранение успешным и немедленно освобождает state_groups_persisting
    // и удаляет их из state_groups_pending_deletion.
    void commit();

    // Помечает сохранение завершившимся с ошибкой и освобождает state_groups_persisting,
    // сдвигая sequence_number в state_groups_pending_deletion.
    void finish_with_error() noexcept;

    [[nodiscard]] bool active() const noexcept { return active_; }

   private:
    StateGroupDeletionStore* store_ = nullptr;
    std::set<std::int64_t> state_groups_;
    bool active_ = false;
  };

  StateGroupDeletionStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  StateGroupDeletionStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~StateGroupDeletionStore() override = default;

  // Очищает устаревшие записи state_groups_persisting текущего инстанса (или > 7 дней).
  void _clear_existing_persisting(LoggingTransaction& txn);

  // Проверяет, что указанные state groups не удалены, и продлевает таймер их удаления.
  // Возвращает множество отсутствующих (уже удалённых) state groups.
  [[nodiscard]] std::set<std::int64_t> check_state_groups_and_bump_deletion(
      const std::set<std::int64_t>& state_groups) override;

  [[nodiscard]] std::set<std::int64_t> _check_state_groups_and_bump_deletion_txn(
      LoggingTransaction& txn,
      const std::set<std::int64_t>& state_groups,
      bool lock = true);

  // Обновляет sequence_number и insertion_ts записей в state_groups_pending_deletion.
  void _bump_deletion_txn(LoggingTransaction& txn,
                          const std::set<std::int64_t>& state_groups);

  // Возвращает подмножество state_groups, существующих в state_groups, с опциональной
  // блокировкой FOR KEY SHARE на PostgreSQL.
  [[nodiscard]] std::set<std::int64_t> _get_existing_groups_with_lock(
      LoggingTransaction& txn,
      const std::set<std::int64_t>& state_groups,
      bool lock = true);

  // Регистрирует state groups из пакета сохраняемых событий в state_groups_persisting
  // и возвращает RAII-охранник.
  [[nodiscard]] PersistingStateGroupGuard persisting_state_group_references(
      const std::vector<std::pair<pcp::events::EventPtr, pcp::state::EventContext>>&
          event_and_contexts);

  [[nodiscard]] PersistingStateGroupGuard persisting_state_group_references(
      std::set<std::int64_t> referenced_state_groups);

  void _mark_state_groups_as_persisting_txn(
      LoggingTransaction& txn, const std::set<std::int64_t>& state_groups);

  void _finish_persisting_txn(LoggingTransaction& txn,
                              const std::set<std::int64_t>& state_groups,
                              bool error);

  // Помечает state groups как ожидающие удаления (ON CONFLICT DO NOTHING).
  void mark_state_groups_as_pending_deletion(
      const std::set<std::int64_t>& state_groups);
  void _mark_state_groups_as_pending_deletion_txn(
      LoggingTransaction& txn, const std::set<std::int64_t>& state_groups);

  // Удаляет state groups из state_groups_pending_deletion (они вновь используются).
  void mark_state_groups_as_used(const std::set<std::int64_t>& state_groups);

  // Возвращает карту state_group -> sequence_number для групп, ожидающих удаления.
  [[nodiscard]] std::map<std::int64_t, std::int64_t> get_pending_deletions(
      const std::set<std::int64_t>& state_groups);

  // Проверяет в транзакции удаления, какие группы из state_groups_to_sequence_numbers
  // действительно готовы к безопасному удалению (с учётом persisting, sequence_number,
  // DELAY_BEFORE_DELETION_MS и рекурсивной защиты предков в state_group_edges).
  [[nodiscard]] std::set<std::int64_t>
  get_state_groups_ready_for_potential_deletion_txn(
      LoggingTransaction& txn,
      const std::map<std::int64_t, std::int64_t>&
          state_groups_to_sequence_numbers);

  // Возвращает следующий пакет (room_id, state_group -> sequence_number), готовый
  // к попытке удаления, либо std::nullopt если подходящих групп нет.
  [[nodiscard]] std::optional<
      std::pair<std::string, std::map<std::int64_t, std::int64_t>>>
  get_next_state_group_collection_to_delete();

  [[nodiscard]] std::optional<
      std::pair<std::string, std::map<std::int64_t, std::int64_t>>>
  _get_next_state_group_collection_to_delete_txn(LoggingTransaction& txn);

 private:
  void run_startup_cleanup(LoggingDatabaseConnection* db_conn);

  std::string instance_name_;
};

// Псевдоним в стиле upstream Synapse (`StateDeletionDataStore`).
using StateDeletionDataStore = StateGroupDeletionStore;

// ============================================================================
// StateGroupWorkerStore и StateGroupStore (StateGroupDataStore в state/store.py)
// ============================================================================

class StateGroupWorkerStore : public StateBackgroundUpdateStore {
 public:
  using StateDictionaryCache =
      pcp::util::caches::DictionaryCache<std::int64_t,
                                         pcp::types::StateKey,
                                         std::string>;

  StateGroupWorkerStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  StateGroupWorkerStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      BackgroundUpdater* background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~StateGroupWorkerStore() override = default;

  // Возвращает (prev_group, delta_ids) для state_group (LRU-кэш 10000).
  // При наличии skip-группы разрешает prev.same_state_as; при tombstone возвращает {nullopt, nullopt}.
  [[nodiscard]] StateGroupDelta get_state_group_delta(std::int64_t state_group);

  // Загружает состояние для списка state groups из БД пакетами по 100.
  [[nodiscard]] std::map<std::int64_t, pcp::types::StateMap<std::string>>
  _get_state_groups_from_groups(const std::vector<std::int64_t>& groups,
                                const pcp::types::StateFilter& state_filter);

  // Проверяет наличие запрошенного подмножества состояния одной группы в DictionaryCache.
  [[nodiscard]] std::pair<pcp::types::StateMap<std::string>, bool>
  _get_state_for_group_using_cache(StateDictionaryCache& cache,
                                   std::int64_t group,
                                   const pcp::types::StateFilter& state_filter);

  // Возвращает карту состояния для набора групп с раздельным кэшированием
  // member и non-member событий и расширением фильтра (return_expanded) при промахе.
  [[nodiscard]] std::map<std::int64_t, pcp::types::StateMap<std::string>>
  _get_state_for_groups(
      const std::vector<std::int64_t>& groups,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt);

  [[nodiscard]] std::map<std::int64_t, pcp::types::StateMap<std::string>>
  _get_state_for_groups(
      const std::set<std::int64_t>& groups,
      const std::optional<pcp::types::StateFilter>& state_filter = std::nullopt);

  // Выполняет поиск набора групп в одном из DictionaryCache; возвращает (найденное, неполные группы).
  [[nodiscard]] std::pair<std::map<std::int64_t, pcp::types::StateMap<std::string>>,
                          std::set<std::int64_t>>
  _get_state_for_groups_using_cache(const std::vector<std::int64_t>& groups,
                                    StateDictionaryCache& cache,
                                    const pcp::types::StateFilter& state_filter);

  // Помещает результаты выборки из БД в оба DictionaryCache с проверкой sequence.
  void _insert_into_cache(
      const std::map<std::int64_t, pcp::types::StateMap<std::string>>&
          group_to_state_dict,
      const pcp::types::StateFilter& state_filter,
      std::uint64_t cache_seq_num_members,
      std::uint64_t cache_seq_num_non_members);

  // Возвращает отображение state_group -> prev_state_group по таблице state_group_edges.
  [[nodiscard]] std::map<std::int64_t, std::int64_t> get_previous_state_groups(
      const std::set<std::int64_t>& state_groups);
  [[nodiscard]] std::map<std::int64_t, std::int64_t> get_previous_state_groups(
      const std::vector<std::int64_t>& state_groups);

  // Возвращает отображение state_group -> prev_state_group для всех дочерних групп,
  // ссылающихся на указанные prev_state_group.
  [[nodiscard]] std::map<std::int64_t, std::int64_t> get_next_state_groups(
      const std::set<std::int64_t>& state_groups);
  [[nodiscard]] std::map<std::int64_t, std::int64_t> get_next_state_groups(
      const std::vector<std::int64_t>& state_groups);

  // Утилиты управления кэшами.
  void invalidate_state_group_delta(std::int64_t state_group);

  [[nodiscard]] StateDictionaryCache& state_group_cache() noexcept {
    return state_group_cache_;
  }
  [[nodiscard]] StateDictionaryCache& state_group_members_cache() noexcept {
    return state_group_members_cache_;
  }

 protected:
  void register_state_group_caches();

  StateDictionaryCache state_group_cache_;
  StateDictionaryCache state_group_members_cache_;
  pcp::util::caches::LruCache<std::int64_t, StateGroupDelta>
      state_group_delta_cache_;
};

class StateGroupStore : public StateGroupWorkerStore {
 public:
  StateGroupStore(
      std::shared_ptr<DatabasePool> database,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<StateGroupDeletionStore> state_deletion_store,
      BackgroundUpdater* background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  StateGroupStore(
      std::shared_ptr<DatabasePool> database,
      LoggingDatabaseConnection* db_conn,
      pcp::util::Clock& clock,
      const config::HomeServerConfig& config,
      std::shared_ptr<StateGroupDeletionStore> state_deletion_store,
      BackgroundUpdater* background_updater = nullptr,
      std::shared_ptr<CacheInvalidationStream> cache_invalidation_stream = nullptr);

  ~StateGroupStore() override = default;

  // --- Низкоуровневые операции skip-chain в транзакции ---

  void _insert_state_groups_txn(LoggingTransaction& txn,
                                const std::string& room_id,
                                const std::vector<NewStateGroup>& groups);

  [[nodiscard]] std::optional<DeltaBase> _choose_delta_base_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::string& event_id,
      std::int64_t prev_group);

  [[nodiscard]] std::optional<DeltaBase> _choose_delta_base_on_line_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::string& event_id,
      std::int64_t prev_group);

  [[nodiscard]] DeltaBase _insert_skip_group_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::string& event_id,
      std::int64_t prev_group,
      std::int64_t base,
      const std::vector<std::int64_t>& walked_groups,
      std::int64_t chain_pos);

  // Рекурсивно проходит назад по рёбрам state_group_edges до целевой chain_pos (или первого
  // узла с заданной chain_pos при target == nullopt), с ограничением MAX_STATE_DELTA_HOPS.
  // Возвращает {walked_groups, base_group, base_chain_pos} или nullopt при превышении лимита.
  [[nodiscard]] std::optional<
      std::tuple<std::vector<std::int64_t>, std::int64_t, std::optional<std::int64_t>>>
  _walk_prev_groups_txn(LoggingTransaction& txn,
                        std::int64_t state_group,
                        std::optional<std::int64_t> target);

  // Сворачивает строки state_groups_state пройденных групп в единую дельту (ближайшие побеждают),
  // сохраняя tombstone-записи (nullopt).
  [[nodiscard]] std::map<pcp::types::StateKey, std::optional<std::string>>
  _fold_rows_txn(LoggingTransaction& txn,
                 const std::vector<std::int64_t>& walked_groups);

  // --- Высокоуровневое сохранение и удаление групп состояния ---

  // Генерирует и сохраняет группы состояния для линейного пакета событий в комнате.
  [[nodiscard]] std::vector<
      std::pair<pcp::events::EventPtr, pcp::state::UnpersistedEventContext>>
  store_state_deltas_for_batched(
      std::vector<
          std::pair<pcp::events::EventPtr, pcp::state::UnpersistedEventContext>>
          events_and_context,
      const std::string& room_id,
      std::int64_t prev_group);

  // Сохраняет новую группу состояния (как дельту на skip-chain или полную копию)
  // и возвращает присвоенный числовой state_group ID.
  [[nodiscard]] std::int64_t store_state_group(
      const std::string& event_id,
      const std::string& room_id,
      std::optional<std::int64_t> prev_group,
      const std::optional<pcp::types::StateMap<std::string>>& delta_ids,
      const std::optional<pcp::types::StateMap<std::string>>& current_state_ids);

  // Удаляет неиспользуемые группы состояния комнаты, предварительно материализуя
  // оставшиеся дочерние группы в полные копии. Возвращает true, если удаление выполнено.
  [[nodiscard]] bool purge_unreferenced_state_groups(
      const std::string& room_id,
      const std::map<std::int64_t, std::int64_t>&
          state_groups_to_sequence_numbers);

  [[nodiscard]] std::pair<bool, std::int64_t>
  _purge_unreferenced_state_groups_txn(
      LoggingTransaction& txn,
      const std::string& room_id,
      const std::map<std::int64_t, std::int64_t>&
          state_groups_to_sequence_numbers);

  // Полностью удаляет все группы состояния указанной комнаты (при purge_room).
  void purge_room_state(const std::string& room_id);
  void _purge_room_state_txn(LoggingTransaction& txn, const std::string& room_id);

  [[nodiscard]] const std::shared_ptr<StateGroupDeletionStore>&
  state_deletion_store() const noexcept {
    return state_deletion_store_;
  }

 private:
  void init_state_group_store(LoggingDatabaseConnection* db_conn);

  std::shared_ptr<StateGroupDeletionStore> state_deletion_store_;
  std::unique_ptr<pcp::storage::util::SequenceGenerator> state_group_seq_gen_;
};

// Псевдоним в стиле upstream Synapse (`StateGroupDataStore`).
using StateGroupDataStore = StateGroupStore;

}  // namespace pcp::storage::state
