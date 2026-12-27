#pragma once

// Утилиты событий Matrix, правила редакции для всех версий комнат (V1..V12 + MSC)
// и клиентская сериализация событий (перевод synapse/events/utils.py,
// rust/src/events/utils.rs, rust/src/events/serialize.rs и get_bundled_aggregations
// из synapse/handlers/relations.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/event.hpp"
#include "pcp/types/types.hpp"

#include <concepts>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::config {
class HomeServerConfig;
}  // namespace pcp::config

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::events {

// ============================================================================
// Редакция (pruning) и клонирование событий (rust/src/events/utils.rs, utils.py)
// ============================================================================

// Примечание: базовые перегрузки prune_event(const EventBase&),
// redact_event(const EventBase&), redact_event_dict(const pcp::Json&, const RoomVersion&),
// clone_event(const EventBase&), calculate_event_id(...) и
// compute_event_reference_hash(...) объявлены в pcp/events/event.hpp.

// Возвращает отредактированную (pruned) копию события по указателю EventPtr.
// Выбрасывает std::invalid_argument при передаче nullptr.
[[nodiscard]] MutableEventPtr prune_event(const EventPtr& event);

// Возвращает независимую глубокую копию события по указателю EventPtr.
// Выбрасывает std::invalid_argument при передаче nullptr.
[[nodiscard]] MutableEventPtr clone_event(const EventPtr& event);

// Возвращает отредактированный (pruned) JSON-словарь события согласно правилам
// версии комнаты Matrix (V1..V12, MSC1767v10, MSC3389v10, MSC3757v10/11, HydraV11,
// MSC4242v12, включая MSC2176 / MSC3389 / MSC3820 / MSC4291 / MSC4242).
// Выбрасывает std::invalid_argument при отсутствии полей type/content или неверном типе.
[[nodiscard]] pcp::Json prune_event_dict(
    const api::RoomVersion& room_version, const pcp::Json& event_dict);

// Перегрузка prune_event_dict с порядком аргументов (event_dict, room_version),
// совместимым с rust/src/events/utils.rs::redact.
template <typename JsonT>
  requires std::same_as<std::remove_cvref_t<JsonT>, pcp::Json>
[[nodiscard]] inline pcp::Json prune_event_dict(
    const JsonT& event_dict, const api::RoomVersion& room_version) {
  return prune_event_dict(room_version, event_dict);
}

// Прямой аналог rust/src/events/utils.rs::redact(event, room_version).
[[nodiscard]] pcp::Json redact(
    const pcp::Json& event_dict, const api::RoomVersion& room_version);

// ============================================================================
// Форматы и конфигурация клиентской сериализации (rust/src/events/serialize.rs)
// ============================================================================

// Формат преобразования события из федеративного PDU в клиентский JSON.
enum class EventFormat : std::uint8_t {
  // Возвращает словарь события без изменений (федеративный формат).
  Raw,
  // Устаревший клиентский формат (в стиле /events).
  ClientV1,
  // Клиентский формат /sync.
  ClientV2,
  // Как ClientV2, но дополнительно удаляет поле room_id.
  ClientV2WithoutRoomId,
};

[[nodiscard]] std::string_view event_format_to_string(EventFormat format) noexcept;
[[nodiscard]] std::optional<EventFormat> event_format_from_string(
    std::string_view value) noexcept;

// Конфигурация сериализации события для клиентов (SerializeEventConfig).
struct SerializeEventConfig {
  // Применять ли преобразование клиентского формата (v1/v2/raw).
  // При false возвращается федеративный формат PDU без удаления ключей.
  bool as_client_event = true;

  // Вариант клиентского формата (используется только при as_client_event == true).
  EventFormat event_format = EventFormat::ClientV1;

  // Инициатор запроса; управляет включением полей отправителя (transaction_id, delay_id).
  std::optional<types::Requester> requester = std::nullopt;

  // Если задан непустой список, в результат попадают только указанные пути полей
  // (поддерживаются составные пути через точку, например "content.body").
  std::optional<std::vector<std::string>> event_field_allowlist = std::nullopt;

  // Включать ли invite_room_state / knock_room_state в unsigned.
  bool include_stripped_room_state = false;

  // Включать ли административные метаданные в unsigned
  // (io.element.synapse.soft_failed, io.element.synapse.policy_server_spammy).
  bool include_admin_metadata = false;

  // Включена ли экспериментальная поддержка MSC4354 (sticky events).
  bool msc4354_enabled = false;

  [[nodiscard]] bool operator==(const SerializeEventConfig& other) const = default;
};

// Фильтр этапа сериализации событий (SerializeEventFilter).
struct SerializeEventFilter {
  // Сериализовать только неистёкшие закреплённые (sticky) события.
  bool sticky_only = false;

  [[nodiscard]] bool operator==(const SerializeEventFilter& other) const = default;
};

// Событие с пользовательской аннотацией членства (MSC4115) для клиентской сериализации
// (перевод FilteredEvent из synapse/events/utils.py).
struct FilteredEvent {
  EventPtr event;
  std::optional<std::string> membership;

  FilteredEvent() = default;
  FilteredEvent(EventPtr event_in, std::optional<std::string> membership_in = std::nullopt)
      : event(std::move(event_in)), membership(std::move(membership_in)) {}

  // Оборачивает state-событие без аннотации членства.
  // Выбрасывает std::invalid_argument, если событие равно nullptr или не является state-событием.
  [[nodiscard]] static FilteredEvent state(EventPtr event);

  // Оборачивает событие, прошедшее мимо фильтрации видимости благодаря правам администратора.
  [[nodiscard]] static FilteredEvent admin_override(EventPtr event);
};

// ============================================================================
// Преобразования клиентских форматов и фильтрация полей (serialize.rs)
// ============================================================================

// Применяет преобразование EventFormat к JSON-объекту события на месте.
void apply_event_format(EventFormat format, pcp::Json& event_dict);

// Возвращает словарь события без изменений (федеративный формат).
[[nodiscard]] pcp::Json format_event_raw(pcp::Json event_dict);

// Применяет устаревший клиентский формат v1 (копирует sender -> user_id и ключи из unsigned).
// Требует наличия объекта unsigned (иначе выбрасывает std::out_of_range / std::invalid_argument).
[[nodiscard]] pcp::Json format_event_for_client_v1(pcp::Json event_dict);

// Применяет клиентский формат v2 (/sync): удаляет auth_events, prev_events, hashes,
// signatures, depth, origin и prev_state.
[[nodiscard]] pcp::Json format_event_for_client_v2(pcp::Json event_dict);

// Применяет клиентский формат v2 и дополнительно удаляет room_id.
[[nodiscard]] pcp::Json format_event_for_client_v2_without_room_id(pcp::Json event_dict);

// Разбивает путь поля с точками и экранированием (`\.`, `\\`) на сегменты ключей.
[[nodiscard]] std::vector<std::string> split_field(std::string_view field);

// Возвращает новый JSON-объект, содержащий только указанные (в том числе вложенные) пути полей.
[[nodiscard]] pcp::Json only_fields(
    const pcp::Json& dictionary, const std::vector<std::string>& fields);

// ============================================================================
// Синхронное ядро клиентской сериализации (rust/src/events/serialize.rs)
// ============================================================================

using BundledAggregationsMap = std::unordered_map<std::string, BundledAggregations>;
using RedactionMap = std::unordered_map<std::string, EventPtr>;
using UnsignedAdditionsMap = std::unordered_map<std::string, pcp::Json>;

// Сериализует одиночное событие для клиента, подставляя редакцию (redacted_because),
// дополнения модулей в unsigned, фильтрацию полей и вложенные агрегации (m.relations).
// Возвращает std::nullopt, если событие отброшено фильтром SerializeEventFilter.
[[nodiscard]] std::optional<pcp::Json> serialize_event(
    const EventBase& event,
    std::int64_t time_now_ms,
    const SerializeEventConfig& config = {},
    std::optional<std::string_view> membership = std::nullopt,
    const BundledAggregationsMap* bundle_aggregations = nullptr,
    const RedactionMap* redaction_map = nullptr,
    const UnsignedAdditionsMap* unsigned_additions = nullptr,
    const SerializeEventFilter* filter = nullptr);

// Пакетная синхронная сериализация списка FilteredEvent.
// Сохраняет позиционное соответствие с входным вектором (отброшенные события -> std::nullopt).
[[nodiscard]] std::vector<std::optional<pcp::Json>> serialize_events(
    const std::vector<FilteredEvent>& events,
    std::int64_t time_now_ms,
    const SerializeEventConfig& config = {},
    const BundledAggregationsMap* bundle_aggregations = nullptr,
    const RedactionMap* redaction_map = nullptr,
    const UnsignedAdditionsMap* unsigned_additions = nullptr,
    const SerializeEventFilter* filter = nullptr);

// Сериализует синтетическое событие, существующее только в виде JSON-словаря,
// применяя формат события и список разрешённых полей из config.
[[nodiscard]] pcp::Json serialize_synthetic_event(
    const pcp::Json& event, const SerializeEventConfig& config);

// ============================================================================
// EventClientSerializer (перевод synapse/events/utils.py)
// ============================================================================

// Колбэк модульного API, добавляющий дополнительные поля в unsigned клиентского события.
using AddExtraFieldsToUnsignedClientEventCallback =
    std::function<pcp::Json(const EventBase&)>;

// Абстрактный интерфейс хранилища событий для дозагрузки событий редакции.
class EventSerializerStoreInterface {
 public:
  virtual ~EventSerializerStoreInterface() = default;

  // Возвращает карту event_id -> EventPtr для запрошенных идентификаторов событий.
  virtual RedactionMap get_events(const std::vector<std::string>& event_ids) = 0;
};

// Абстрактный интерфейс проверки прав администратора сервера.
class EventSerializerAuthInterface {
 public:
  virtual ~EventSerializerAuthInterface() = default;

  [[nodiscard]] virtual bool is_server_admin(const types::Requester& requester) const = 0;
};

// Элемент входного списка для EventClientSerializer::serialize_events
// (поддерживает как FilteredEvent, так и готовые JSON-словари для legacy /events).
using SerializableEventItem = std::variant<FilteredEvent, pcp::Json>;

// Сериализатор событий для отправки клиентам (перевод EventClientSerializer).
class EventClientSerializer {
 public:
  EventClientSerializer(
      EventSerializerStoreInterface* store,
      EventSerializerAuthInterface* auth,
      bool msc4354_enabled = false,
      pcp::util::Clock* clock = nullptr);

  EventClientSerializer(
      EventSerializerStoreInterface* store,
      EventSerializerAuthInterface* auth,
      const config::HomeServerConfig& config,
      pcp::util::Clock* clock = nullptr);

  // Создаёт SerializeEventConfig, автоматически определяя include_admin_metadata
  // по правам requester, если параметр не задан явно.
  [[nodiscard]] SerializeEventConfig create_config(
      bool as_client_event = true,
      EventFormat event_format = EventFormat::ClientV1,
      std::optional<types::Requester> requester = std::nullopt,
      std::optional<std::vector<std::string>> event_field_allowlist = std::nullopt,
      bool include_stripped_room_state = false,
      std::optional<bool> include_admin_metadata = std::nullopt) const;

  // Сериализует одиночное FilteredEvent.
  [[nodiscard]] pcp::Json serialize_event(
      const FilteredEvent& event,
      std::int64_t time_now,
      const std::optional<SerializeEventConfig>& config = std::nullopt,
      const BundledAggregationsMap* bundle_aggregations = nullptr,
      const RedactionMap* redaction_map = nullptr) const;

  // Пропускает готовый JSON-словарь без изменений (обратная совместимость legacy /events).
  [[nodiscard]] pcp::Json serialize_event(
      const pcp::Json& raw_event,
      std::int64_t time_now,
      const std::optional<SerializeEventConfig>& config = std::nullopt,
      const BundledAggregationsMap* bundle_aggregations = nullptr,
      const RedactionMap* redaction_map = nullptr) const;

  // Сериализует набор смешанных элементов (FilteredEvent и legacy Json),
  // исключая события, отброшенные фильтром.
  [[nodiscard]] std::vector<pcp::Json> serialize_events(
      const std::vector<SerializableEventItem>& events,
      std::int64_t time_now,
      const std::optional<SerializeEventConfig>& config = std::nullopt,
      const BundledAggregationsMap* bundle_aggregations = nullptr,
      const SerializeEventFilter* filter = nullptr) const;

  // Сериализует набор FilteredEvent, исключая события, отброшенные фильтром.
  [[nodiscard]] std::vector<pcp::Json> serialize_events(
      const std::vector<FilteredEvent>& events,
      std::int64_t time_now,
      const std::optional<SerializeEventConfig>& config = std::nullopt,
      const BundledAggregationsMap* bundle_aggregations = nullptr,
      const SerializeEventFilter* filter = nullptr) const;

  // Сериализует синтетическое событие.
  [[nodiscard]] pcp::Json serialize_synthetic_event(
      const pcp::Json& event, const SerializeEventConfig& config) const;

  // Регистрирует колбэк модуля для добавления полей в unsigned сериализуемых событий.
  void register_add_extra_fields_to_unsigned_client_event_callback(
      AddExtraFieldsToUnsignedClientEventCallback callback);

  [[nodiscard]] pcp::util::Clock* clock() const noexcept { return clock_; }
  [[nodiscard]] bool msc4354_enabled() const noexcept { return msc4354_enabled_; }

 private:
  [[nodiscard]] std::pair<RedactionMap, UnsignedAdditionsMap> prepare_serialization(
      const std::vector<FilteredEvent>& events,
      const BundledAggregationsMap* bundle_aggregations,
      const RedactionMap* redaction_map = nullptr) const;

  EventSerializerStoreInterface* store_ = nullptr;
  EventSerializerAuthInterface* auth_ = nullptr;
  bool msc4354_enabled_ = false;
  pcp::util::Clock* clock_ = nullptr;
  std::vector<AddExtraFieldsToUnsignedClientEventCallback>
      add_extra_fields_to_unsigned_callbacks_;
};

// ============================================================================
// Сбор вложенных агрегаций (перевод RelationsHandler.get_bundled_aggregations)
// ============================================================================

// Абстрактный интерфейс источника данных для вычисления bundled aggregations.
class BundledAggregationsStoreInterface {
 public:
  virtual ~BundledAggregationsStoreInterface() = default;

  // Возвращает множество игнорируемых пользователем MXID.
  virtual std::unordered_set<std::string> ignored_users(const std::string& user_id) = 0;

  // Возвращает сводки тредов для указанных событий (с учётом игнорируемых пользователей).
  virtual std::unordered_map<std::string, ThreadAggregation> get_threads_for_events(
      const std::unordered_map<std::string, EventPtr>& events_by_id,
      const std::unordered_map<std::string, std::string>& relations_by_id,
      const std::string& user_id,
      const std::unordered_set<std::string>& ignored_users) = 0;

  // Возвращает список m.reference-связей для указанных идентификаторов событий.
  virtual std::unordered_map<std::string, std::vector<EventPtr>>
  get_references_for_events(
      const std::vector<std::string>& event_ids,
      const std::unordered_set<std::string>& ignored_users) = 0;

  // Возвращает последнее применимое редактирование (m.replace) для каждого event_id
  // (nullptr или отсутствие ключа означает отсутствие применимого редактирования).
  virtual std::unordered_map<std::string, EventPtr> get_applicable_edits(
      const std::vector<std::string>& event_ids) = 0;
};

// Вычисляет bundled aggregations (threads, references, edits) для списка FilteredEvent
// от имени user_id (перевод synapse/handlers/relations.py::get_bundled_aggregations).
[[nodiscard]] BundledAggregationsMap get_bundled_aggregations(
    BundledAggregationsStoreInterface& store,
    const std::vector<FilteredEvent>& filtered_events,
    const std::string& user_id);

// ============================================================================
// Вспомогательные функции работы с содержимым событий (synapse/events/utils.py)
// ============================================================================

// Копирует содержимое события m.room.power_levels, преобразуя строковые целые
// числа (например, "100") в целочисленные значения JSON (int64_t).
// Выбрасывает std::invalid_argument при неверном типе объекта или значения уровня прав.
[[nodiscard]] pcp::Json copy_and_fixup_power_levels_contents(
    const pcp::Json& old_power_levels);

// Псевдоним для copy_and_fixup_power_levels_contents.
[[nodiscard]] pcp::Json copy_power_levels_contents(
    const pcp::Json& old_power_levels);

// Проверяет, что JSON-значение соответствует правилам Matrix Canonical JSON:
// запрещает числа с плавающей точкой (включая NaN/Inf) и целые вне [-2^53+1, 2^53-1].
// При нарушении выбрасывает pcp::api::SynapseError(400, ..., Codes::BAD_JSON).
void validate_canonicaljson(const pcp::Json& value);

// Пытается вставить или обновить поле key в unsigned-контейнере события, откатывая
// изменение, если канонический JSON PDU превышает MAX_PDU_SIZE (65536 байт).
// Возвращает true, если изменение принято.
[[nodiscard]] bool maybe_upsert_event_field(
    const EventBase& event,
    const Unsigned& container,
    std::string_view key,
    pcp::Json value);

// Формирует усечённое событие состояния (stripped state event) для invite/knock:
// оставляет только поля type, state_key, content и sender.
[[nodiscard]] pcp::Json strip_event(const EventBase& event);

}  // namespace pcp::events
