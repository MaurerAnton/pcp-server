#pragma once

// Построитель локальных событий, валидатор новых событий, контекст снимка состояния
// при сохранении событий и запись кэша событий (перевод synapse/events/builder.py,
// synapse/events/validator.py, synapse/events/snapshot.py и EventCacheEntry из
// synapse/storage/databases/main/events_worker.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"

#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::config {
class ApplicationService;
class HomeServerConfig;
}  // namespace pcp::config

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::events {

class EventBuilder;
class EventContext;
class UnpersistedEventContextBase;
class UnpersistedEventContext;

// ============================================================================
// Абстрактные интерфейсы зависимостей EventBuilder (нулевая циклическая зависимость)
// ============================================================================

// Интерфейс обработчика состояния комнаты (StateHandler) для EventBuilder.
class EventBuilderStateHandlerInterface {
 public:
  virtual ~EventBuilderStateHandlerInterface() = default;

  // Вычисляет карту состояния комнаты после указанных событий с применением state_filter.
  virtual types::StateMap<std::string> compute_state_after_events(
      const std::string& room_id,
      const std::vector<std::string>& event_ids,
      const types::StateFilter& state_filter,
      bool await_full_state = false) = 0;
};

// Интерфейс обработчика авторизации событий (EventAuthHandler) для EventBuilder.
class EventBuilderAuthHandlerInterface {
 public:
  virtual ~EventBuilderAuthHandlerInterface() = default;

  // Вычисляет список auth_events для строящегося события на основе текущего состояния.
  virtual std::vector<std::string> compute_auth_events(
      const EventBuilder& builder,
      const types::StateMap<std::string>& current_state_ids) = 0;

  // Проверяет, разрешено ли out-of-band событие членства состоянием комнаты в prev_event_ids.
  virtual bool is_membership_allowed_by_state(
      const std::string& member_event_id,
      const std::string& room_id,
      const std::vector<std::string>& prev_event_ids) = 0;
};

// Интерфейс хранилища (DataStore) для EventBuilder.
class EventBuilderStoreInterface {
 public:
  virtual ~EventBuilderStoreInterface() = default;

  // Возвращает (membership, member_event_id) для локального пользователя в комнате.
  virtual std::pair<std::optional<std::string>, std::optional<std::string>>
  get_local_current_membership_for_user_in_room(
      const std::string& user_id, const std::string& room_id) = 0;

  // Возвращает пары [event_id, {alg: hash}] для формата событий v1/v2.
  virtual std::vector<EventHashReference> add_event_hashes(
      const std::vector<std::string>& event_ids) = 0;

  // Возвращает (max_stream_ordering, max_depth) среди указанных prev_event_ids.
  virtual std::pair<std::int64_t, std::int64_t> get_max_depth_of(
      const std::vector<std::string>& event_ids) = 0;
};

// Вычисляет множество пар (type, state_key), необходимых для авторизации события
// (перевод synapse/event_auth.py::auth_types_for_event).
[[nodiscard]] std::set<types::StateKey> auth_types_for_event(
    const api::RoomVersion& room_version, const EventBuilder& event);
[[nodiscard]] std::set<types::StateKey> auth_types_for_event(
    const api::RoomVersion& room_version, const EventBase& event);

// ============================================================================
// EventBuilder, EventBuilderFactory и create_local_event_from_event_dict
// (перевод synapse/events/builder.py)
// ============================================================================

// Форматонезависимый построитель локального события Matrix до хеширования и подписи.
class EventBuilder {
 public:
  EventBuilder(
      EventBuilderStateHandlerInterface* state,
      EventBuilderAuthHandlerInterface* event_auth_handler,
      EventBuilderStoreInterface* store,
      pcp::util::Clock* clock,
      std::string hostname,
      pcp::crypto::SigningKey signing_key,
      api::RoomVersion room_version,
      std::optional<std::string> room_id,
      std::string type,
      std::string sender,
      pcp::Json content = pcp::Json::object(),
      pcp::Json unsigned_data = pcp::Json::object(),
      std::optional<api::StickyEventField> sticky = std::nullopt,
      std::optional<std::string> state_key = std::nullopt,
      std::optional<std::string> redacts = std::nullopt,
      std::optional<std::int64_t> origin_server_ts = std::nullopt,
      EventInternalMetadata internal_metadata = {});

  // Возвращает state_key или выбрасывает std::out_of_range("state_key") для не-state событий.
  [[nodiscard]] const std::string& state_key() const;
  [[nodiscard]] const std::optional<std::string>& try_state_key() const noexcept {
    return state_key_;
  }

  [[nodiscard]] bool is_state() const noexcept { return state_key_.has_value(); }

  // Проверяет, принадлежит ли доменная часть user_id / room_alias текущему серверу.
  [[nodiscard]] bool is_mine_id(std::string_view user_id) const noexcept;

  [[nodiscard]] const std::optional<std::string>& redacts() const noexcept {
    return redacts_;
  }
  [[nodiscard]] const std::optional<std::int64_t>& origin_server_ts() const noexcept {
    return origin_server_ts_;
  }
  [[nodiscard]] const std::string& hostname() const noexcept { return hostname_; }

  // Преобразует построитель в полностью хешированное и подписанное событие EventBase.
  [[nodiscard]] MutableEventPtr build(
      std::vector<std::string> prev_event_ids,
      std::optional<std::vector<std::string>> auth_event_ids = std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt,
      std::optional<std::vector<std::string>> prev_state_events = std::nullopt);

  api::RoomVersion room_version;
  // В MSC4291 событие m.room.create не имеет room_id (room_id выводится из хеша event_id).
  std::optional<std::string> room_id;
  std::string type;
  std::string sender;
  pcp::Json content = pcp::Json::object();
  pcp::Json unsigned_data = pcp::Json::object();
  std::optional<api::StickyEventField> sticky;
  EventInternalMetadata internal_metadata;

 private:
  EventBuilderStateHandlerInterface* state_ = nullptr;
  EventBuilderAuthHandlerInterface* event_auth_handler_ = nullptr;
  EventBuilderStoreInterface* store_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  std::string hostname_;
  pcp::crypto::SigningKey signing_key_;

  std::optional<std::string> state_key_;
  std::optional<std::string> redacts_;
  std::optional<std::int64_t> origin_server_ts_;
};

// Фабрика EventBuilder с привязкой к компонентам домашнего сервера.
class EventBuilderFactory {
 public:
  EventBuilderFactory(
      pcp::util::Clock* clock,
      std::string hostname,
      pcp::crypto::SigningKey signing_key,
      EventBuilderStoreInterface* store,
      EventBuilderStateHandlerInterface* state,
      EventBuilderAuthHandlerInterface* event_auth_handler);

  // Создаёт EventBuilder для указанной версии комнаты и базовых полей key_values.
  [[nodiscard]] EventBuilder for_room_version(
      const api::RoomVersion& room_version, const pcp::Json& key_values) const;

  [[nodiscard]] pcp::util::Clock* clock() const noexcept { return clock_; }
  [[nodiscard]] const std::string& hostname() const noexcept { return hostname_; }
  [[nodiscard]] const pcp::crypto::SigningKey& signing_key() const noexcept {
    return signing_key_;
  }

 private:
  pcp::util::Clock* clock_ = nullptr;
  std::string hostname_;
  pcp::crypto::SigningKey signing_key_;
  EventBuilderStoreInterface* store_ = nullptr;
  EventBuilderStateHandlerInterface* state_ = nullptr;
  EventBuilderAuthHandlerInterface* event_auth_handler_ = nullptr;
};

// Принимает сформированный словарь события, заполняет origin_server_ts, unsigned.age_ts,
// event_id (для v1/v2), вычисляет content hash, разбирает EventBase и подписывает его.
[[nodiscard]] MutableEventPtr create_local_event_from_event_dict(
    pcp::util::Clock& clock,
    const std::string& hostname,
    const pcp::crypto::SigningKey& signing_key,
    const api::RoomVersion& room_version,
    pcp::Json event_dict,
    const pcp::Json& internal_metadata_dict = pcp::Json::object());

// ============================================================================
// EventValidator и JSON-схемы валидации (перевод synapse/events/validator.py)
// ============================================================================

// Возвращает эталонную JSON Schema для content событий m.room.power_levels.
[[nodiscard]] const pcp::Json& power_levels_schema();

// Возвращает эталонную JSON Schema для content["m.mentions"].
[[nodiscard]] const pcp::Json& mentions_schema();

// Валидатор локально создаваемых событий и EventBuilder.
class EventValidator {
 public:
  // Полная проверка нового локально созданного события (строже, чем для федеративных событий).
  // Выбрасывает pcp::api::SynapseError при любом нарушении.
  void validate_new(
      const EventBase& event, const config::HomeServerConfig& config) const;

  // Базовая проверка прото-события / построителя (room_id, sender, type, state_key, content).
  void validate_builder(const EventBase& event) const;
  void validate_builder(const EventBuilder& builder) const;

 private:
  void validate_retention(const EventBase& event) const;
  void validate_builder_common(
      const api::RoomVersion& room_version,
      const std::optional<std::string>& room_id,
      const std::string& sender,
      const std::string& type,
      const std::optional<std::string>& state_key,
      const pcp::Json& content) const;
  static void ensure_strings(
      const pcp::Json& content, const std::vector<std::string_view>& keys);
  static void ensure_state_event(std::string_view event_type, bool is_state);
};

// ============================================================================
// EventContext, UnpersistedEventContextBase, UnpersistedEventContext
// (перевод synapse/events/snapshot.py)
// ============================================================================

using StateGroupDeltaKey = std::pair<std::int64_t, std::int64_t>;
using StateGroupDeltasMap = std::map<StateGroupDeltaKey, types::StateMap<std::string>>;
using EventPersistencePair = std::pair<EventPtr, std::shared_ptr<EventContext>>;

// Интерфейс хранилища групп состояния (StateGroupDataStore / StateStorageController).
class EventContextStateStoreInterface {
 public:
  virtual ~EventContextStateStoreInterface() = default;

  // Возвращает карту состояния для указанной группы состояния с применением фильтра.
  virtual types::StateMap<std::string> get_state_ids_for_group(
      std::int64_t state_group,
      const std::optional<types::StateFilter>& state_filter = std::nullopt) = 0;

  // Сохраняет новую группу состояния в БД и возвращает её числовой ID.
  virtual std::int64_t store_state_group(
      const std::string& event_id,
      const std::string& room_id,
      std::optional<std::int64_t> prev_group,
      const std::optional<types::StateMap<std::string>>& delta_ids,
      const std::optional<types::StateMap<std::string>>& current_state_ids) = 0;

  // Пакетно сохраняет дельты состояния для линейной цепочки несохранённых контекстов.
  virtual std::vector<std::pair<EventPtr, std::shared_ptr<UnpersistedEventContext>>>
  store_state_deltas_for_batched(
      const std::vector<std::pair<EventPtr, std::shared_ptr<UnpersistedEventContextBase>>>&
          events_and_context,
      const std::string& room_id,
      std::int64_t last_known_state_group) = 0;
};

// Интерфейс основного хранилища (DataStore) для десериализации EventContext.
class EventContextMainStoreInterface {
 public:
  virtual ~EventContextMainStoreInterface() = default;

  virtual std::shared_ptr<config::ApplicationService> get_app_service_by_id(
      const std::string& app_service_id) = 0;
};

// Набор контроллеров хранилища (аналог StorageControllers в snapshot.py).
struct EventContextStorage {
  EventContextMainStoreInterface* main = nullptr;
  EventContextStateStoreInterface* state = nullptr;
};

// Базовый абстрактный класс для EventContext и UnpersistedEventContext.
class UnpersistedEventContextBase {
 public:
  explicit UnpersistedEventContextBase(EventContextStorage storage_controller = {})
      : storage_(storage_controller) {}
  virtual ~UnpersistedEventContextBase() = default;

  // Преобразует контекст в сохранённый EventContext, пригодный для записи события в БД.
  [[nodiscard]] virtual std::shared_ptr<EventContext> persist(const EventBase& event) = 0;

  // Возвращает состояние комнаты непосредственно перед данным событием.
  [[nodiscard]] virtual types::StateMap<std::string> get_prev_state_ids(
      const std::optional<types::StateFilter>& state_filter = std::nullopt) const = 0;

  [[nodiscard]] const EventContextStorage& storage() const noexcept { return storage_; }

  // Сервис приложений, от имени которого отправлено событие (если применимо).
  std::shared_ptr<config::ApplicationService> app_service;

 protected:
  EventContextStorage storage_;
};

// Контекст состояния, связанный с сохраняемым событием (перевод EventContext).
class EventContext final : public UnpersistedEventContextBase,
                           public std::enable_shared_from_this<EventContext> {
 public:
  EventContext(
      EventContextStorage storage,
      StateGroupDeltasMap state_group_deltas = {},
      std::optional<std::string> rejected = std::nullopt,
      std::optional<std::int64_t> state_group = std::nullopt,
      std::optional<std::int64_t> state_group_before_event = std::nullopt,
      std::optional<types::StateMap<std::string>> state_delta_due_to_event = std::nullopt,
      std::shared_ptr<config::ApplicationService> app_service_in = nullptr,
      bool partial_state = false);

  // Создаёт EventContext с вычисленными группами состояния и дельтами.
  [[nodiscard]] static std::shared_ptr<EventContext> with_state(
      EventContextStorage storage,
      std::optional<std::int64_t> state_group,
      std::optional<std::int64_t> state_group_before_event,
      std::optional<types::StateMap<std::string>> state_delta_due_to_event,
      bool partial_state,
      StateGroupDeltasMap state_group_deltas);

  // Создаёт EventContext для outlier-события (без состояния комнаты).
  [[nodiscard]] static std::shared_ptr<EventContext> for_outlier(
      EventContextStorage storage);

  [[nodiscard]] std::shared_ptr<EventContext> persist(const EventBase& event) override;

  // Сериализует контекст в JSON-словарь для передачи между воркерами/репликацией.
  [[nodiscard]] pcp::Json serialize(const EventBase& event) const;

  // Восстанавливает EventContext из JSON-словаря, созданного serialize().
  [[nodiscard]] static std::shared_ptr<EventContext> deserialize(
      EventContextStorage storage, const pcp::Json& input);

  // Возвращает ID группы состояния события (после его применения).
  // Выбрасывает std::runtime_error для отклонённого (rejected) события.
  [[nodiscard]] std::optional<std::int64_t> state_group() const;

  [[nodiscard]] const std::optional<types::StateMap<std::string>>&
  state_delta_due_to_event() const noexcept {
    return state_delta_due_to_event_;
  }

  // Возвращает карту состояния комнаты, включающую данное событие (состояние в state_group).
  // Выбрасывает std::runtime_error для rejected и std::logic_error для outlier без дельты.
  [[nodiscard]] types::StateMap<std::string> get_current_state_ids(
      const std::optional<types::StateFilter>& state_filter = std::nullopt) const;

  // Возвращает карту состояния комнаты до данного события ({} для outlier).
  [[nodiscard]] types::StateMap<std::string> get_prev_state_ids(
      const std::optional<types::StateFilter>& state_filter = std::nullopt) const override;

  StateGroupDeltasMap state_group_deltas;
  std::optional<std::string> rejected;
  std::optional<std::int64_t> state_group_before_event;
  bool partial_state = false;

 private:
  std::optional<std::int64_t> state_group_;
  std::optional<types::StateMap<std::string>> state_delta_due_to_event_;
};

// Контекст состояния до сохранения новых групп состояния в БД
// (перевод UnpersistedEventContext из synapse/events/snapshot.py).
class UnpersistedEventContext final : public UnpersistedEventContextBase {
 public:
  UnpersistedEventContext(
      EventContextStorage storage,
      std::optional<std::int64_t> state_group_before_event,
      std::optional<std::int64_t> state_group_after_event,
      std::optional<types::StateMap<std::string>> state_delta_due_to_event,
      std::optional<std::int64_t> prev_group_for_state_group_before_event,
      std::optional<types::StateMap<std::string>> delta_ids_to_state_group_before_event,
      bool partial_state,
      std::optional<types::StateMap<std::string>> state_map_before_event = std::nullopt);

  // Пакетно сохраняет линейную цепочку (a <- b <- c) несохранённых контекстов.
  [[nodiscard]] static std::vector<EventPersistencePair>
  batch_persist_unpersisted_contexts(
      const std::vector<std::pair<EventPtr, std::shared_ptr<UnpersistedEventContextBase>>>&
          events_and_context,
      const std::string& room_id,
      std::int64_t last_known_state_group,
      EventContextStateStoreInterface& datastore);

  [[nodiscard]] types::StateMap<std::string> get_prev_state_ids(
      const std::optional<types::StateFilter>& state_filter = std::nullopt) const override;

  [[nodiscard]] std::shared_ptr<EventContext> persist(const EventBase& event) override;

  // Собирает карту дельт между связанными группами состояния данного контекста.
  [[nodiscard]] StateGroupDeltasMap build_state_group_deltas() const;

  std::optional<std::int64_t> state_group_before_event;
  std::optional<std::int64_t> state_group_after_event;
  std::optional<types::StateMap<std::string>> state_delta_due_to_event;
  std::optional<std::int64_t> prev_group_for_state_group_before_event;
  std::optional<types::StateMap<std::string>> delta_ids_to_state_group_before_event;
  bool partial_state = false;
  std::optional<types::StateMap<std::string>> state_map_before_event;
};

// Вспомогательные кодеки карт состояния для JSON-сериализации EventContext.
[[nodiscard]] pcp::Json encode_state_dict(
    const std::optional<types::StateMap<std::string>>& state_dict);
[[nodiscard]] std::optional<types::StateMap<std::string>> decode_state_dict(
    const pcp::Json& input);
[[nodiscard]] pcp::Json encode_state_group_delta(
    const StateGroupDeltasMap& state_group_delta);
[[nodiscard]] StateGroupDeltasMap decode_state_group_delta(const pcp::Json& input);

// ============================================================================
// EventCacheEntry и EventRedactBehaviour
// (перевод synapse/storage/databases/main/events_worker.py)
// ============================================================================

// Политика обработки отредактированных событий при чтении из хранилища.
enum class EventRedactBehaviour : std::uint8_t {
  as_is,
  redact,
  block,
};

// Запись LRU-кэша событий: хранит исходное событие и опционально его отредактированную копию.
struct EventCacheEntry {
  EventPtr event;
  EventPtr redacted_event;

  EventCacheEntry() = default;
  EventCacheEntry(EventPtr event_in, EventPtr redacted_event_in = nullptr)
      : event(std::move(event_in)), redacted_event(std::move(redacted_event_in)) {}

  [[nodiscard]] bool has_redacted() const noexcept { return redacted_event != nullptr; }

  // Возвращает redacted_event при redacted == true и наличии отредактированной копии, иначе event.
  [[nodiscard]] const EventPtr& get_event(bool redacted = false) const noexcept {
    return (redacted && redacted_event != nullptr) ? redacted_event : event;
  }

  [[nodiscard]] bool operator==(const EventCacheEntry& other) const noexcept {
    return event == other.event && redacted_event == other.redacted_event;
  }
};

}  // namespace pcp::events
