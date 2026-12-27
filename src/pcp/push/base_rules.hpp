#pragma once

// Базовые правила push-уведомлений, модель условий/действий, приоритеты классов,
// форматирование для Client-Server API и типы контекста email-уведомлений
// (перевод rust/src/push/base_rules.rs, rust/src/push/mod.rs,
// synapse/push/rulekinds.py, synapse/push/push_types.py и
// synapse/push/clientformat.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/config/experimental_modules.hpp"
#include "pcp/types/types.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <ostream>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::push {

// ============================================================================
// Классы приоритетов push-правил (перевод synapse/push/rulekinds.py)
// ============================================================================

// Целочисленные идентификаторы видов (kind) push-правил, хранящиеся в БД.
// Важно: порядок выполнения правил (Override -> Content -> PostContent ->
// Room -> Sender -> Underride) НЕ совпадает с простым убыванием числового кода,
// поскольку MSC4306 добавил PostContent с кодом 6.
enum class RuleKind : std::int32_t {
  Underride = 1,
  Sender = 2,
  Room = 3,
  Content = 4,
  Override = 5,
  // MSC4306: правила подписок на ветки (выполняются сразу после content).
  PostContent = 6,
};

// Порядок вычисления классов правил (совпадает с PushRules::iter в rust/src/push/mod.rs).
inline constexpr std::array<RuleKind, 6> RULE_KIND_EVALUATION_ORDER = {
    RuleKind::Override,
    RuleKind::Content,
    RuleKind::PostContent,
    RuleKind::Room,
    RuleKind::Sender,
    RuleKind::Underride,
};

// Преобразования RuleKind <-> строковое имя <-> числовой priority_class.
[[nodiscard]] std::string_view rule_kind_to_string(RuleKind kind) noexcept;
[[nodiscard]] std::optional<RuleKind> rule_kind_from_string(
    std::string_view name) noexcept;
[[nodiscard]] std::optional<RuleKind> rule_kind_from_priority_class(
    std::int32_t priority_class) noexcept;
[[nodiscard]] constexpr std::int32_t priority_class_for_kind(
    RuleKind kind) noexcept {
  return static_cast<std::int32_t>(kind);
}

// Словари соответствия kind <-> priority_class (PRIORITY_CLASS_MAP / PRIORITY_CLASS_INVERSE_MAP).
[[nodiscard]] const std::map<std::string, std::int32_t>& priority_class_map();
[[nodiscard]] const std::map<std::int32_t, std::string>& priority_class_inverse_map();

// ============================================================================
// Простые JSON-значения push-движка (перевод SimpleJsonValue / JsonValue из mod.rs)
// ============================================================================

// Простое значение JSON: строка, 64-битное целое, булево значение или null.
// Числа с плавающей точкой, объекты и массивы не являются простыми значениями.
class SimpleJsonValue {
 public:
  using Storage = std::variant<std::string, std::int64_t, bool, std::nullptr_t>;

  SimpleJsonValue() noexcept : value_(nullptr) {}
  SimpleJsonValue(std::nullptr_t) noexcept : value_(nullptr) {}
  explicit SimpleJsonValue(bool v) noexcept : value_(v) {}
  explicit SimpleJsonValue(std::int64_t v) noexcept : value_(v) {}
  explicit SimpleJsonValue(int v) noexcept : value_(static_cast<std::int64_t>(v)) {}
  SimpleJsonValue(std::string v) : value_(std::move(v)) {}
  SimpleJsonValue(std::string_view v) : value_(std::string(v)) {}
  SimpleJsonValue(const char* v)
      : value_(v != nullptr ? Storage(std::string(v)) : Storage(nullptr)) {}

  [[nodiscard]] static SimpleJsonValue from_string(std::string v) {
    return SimpleJsonValue(std::move(v));
  }
  [[nodiscard]] static SimpleJsonValue from_int(std::int64_t v) noexcept {
    return SimpleJsonValue(v);
  }
  [[nodiscard]] static SimpleJsonValue from_bool(bool v) noexcept {
    return SimpleJsonValue(v);
  }
  [[nodiscard]] static SimpleJsonValue null() noexcept {
    return SimpleJsonValue(nullptr);
  }

  [[nodiscard]] bool is_string() const noexcept {
    return std::holds_alternative<std::string>(value_);
  }
  [[nodiscard]] bool is_int() const noexcept {
    return std::holds_alternative<std::int64_t>(value_);
  }
  [[nodiscard]] bool is_bool() const noexcept {
    return std::holds_alternative<bool>(value_);
  }
  [[nodiscard]] bool is_null() const noexcept {
    return std::holds_alternative<std::nullptr_t>(value_);
  }

  [[nodiscard]] const std::string* as_string() const noexcept {
    return std::get_if<std::string>(&value_);
  }
  [[nodiscard]] std::optional<std::int64_t> as_int() const noexcept {
    if (const auto* p = std::get_if<std::int64_t>(&value_)) {
      return *p;
    }
    return std::nullopt;
  }
  [[nodiscard]] std::optional<bool> as_bool() const noexcept {
    if (const auto* p = std::get_if<bool>(&value_)) {
      return *p;
    }
    return std::nullopt;
  }

  [[nodiscard]] const Storage& storage() const noexcept { return value_; }

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static std::optional<SimpleJsonValue> try_from_json(
      const pcp::Json& j);
  [[nodiscard]] static SimpleJsonValue from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const SimpleJsonValue& other) const = default;

 private:
  Storage value_;
};

void to_json(pcp::Json& j, const SimpleJsonValue& v);
void from_json(const pcp::Json& j, SimpleJsonValue& v);

// Значение развёрнутого (flattened) события: либо SimpleJsonValue, либо массив SimpleJsonValue.
class JsonValue {
 public:
  using Storage = std::variant<SimpleJsonValue, std::vector<SimpleJsonValue>>;

  JsonValue() noexcept : value_(SimpleJsonValue::null()) {}
  JsonValue(SimpleJsonValue v) : value_(std::move(v)) {}
  JsonValue(std::vector<SimpleJsonValue> arr) : value_(std::move(arr)) {}

  [[nodiscard]] static JsonValue from_simple(SimpleJsonValue v) {
    return JsonValue(std::move(v));
  }
  [[nodiscard]] static JsonValue from_array(std::vector<SimpleJsonValue> arr) {
    return JsonValue(std::move(arr));
  }
  [[nodiscard]] static JsonValue from_string(std::string s) {
    return JsonValue(SimpleJsonValue::from_string(std::move(s)));
  }
  [[nodiscard]] static JsonValue from_int(std::int64_t v) noexcept {
    return JsonValue(SimpleJsonValue::from_int(v));
  }
  [[nodiscard]] static JsonValue from_bool(bool v) noexcept {
    return JsonValue(SimpleJsonValue::from_bool(v));
  }
  [[nodiscard]] static JsonValue null() noexcept {
    return JsonValue(SimpleJsonValue::null());
  }

  [[nodiscard]] bool is_value() const noexcept {
    return std::holds_alternative<SimpleJsonValue>(value_);
  }
  [[nodiscard]] bool is_array() const noexcept {
    return std::holds_alternative<std::vector<SimpleJsonValue>>(value_);
  }

  [[nodiscard]] const SimpleJsonValue* as_value() const noexcept {
    return std::get_if<SimpleJsonValue>(&value_);
  }
  [[nodiscard]] const std::vector<SimpleJsonValue>* as_array() const noexcept {
    return std::get_if<std::vector<SimpleJsonValue>>(&value_);
  }

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static std::optional<JsonValue> try_from_json(const pcp::Json& j);
  [[nodiscard]] static JsonValue from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const JsonValue& other) const = default;

 private:
  Storage value_;
};

void to_json(pcp::Json& j, const JsonValue& v);
void from_json(const pcp::Json& j, JsonValue& v);

// ============================================================================
// Действия push-правил: SetTweak, TweakValue, Action (rust/src/push/mod.rs)
// ============================================================================

using TweakValue = pcp::Json;

// Тело действия `set_tweak`, сохраняющее дополнительные клиентские поля при сериализации.
struct SetTweak {
  std::string set_tweak;
  std::optional<TweakValue> value;
  // Произвольные дополнительные поля объекта, добавленные клиентом (serde flatten).
  std::map<std::string, pcp::Json> other_keys;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static SetTweak from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const SetTweak& other) const = default;
};

void to_json(pcp::Json& j, const SetTweak& tweak);
void from_json(const pcp::Json& j, SetTweak& tweak);

enum class ActionKind : std::uint8_t {
  Notify,
  SetTweak,
  // Устаревшие действия-заглушки, эквивалентные отсутствию действия.
  DontNotify,
  Coalesce,
  // Нераспознанное пользовательское действие.
  Unknown,
};

// Действие, выполняемое при срабатывании push-правила.
class Action {
 public:
  Action() noexcept : kind_(ActionKind::DontNotify) {}

  [[nodiscard]] static Action notify() noexcept {
    return Action(ActionKind::Notify);
  }
  [[nodiscard]] static Action dont_notify() noexcept {
    return Action(ActionKind::DontNotify);
  }
  [[nodiscard]] static Action coalesce() noexcept {
    return Action(ActionKind::Coalesce);
  }
  [[nodiscard]] static Action make_set_tweak(SetTweak tweak) {
    Action a(ActionKind::SetTweak);
    a.tweak_ = std::move(tweak);
    return a;
  }
  [[nodiscard]] static Action make_set_tweak(
      std::string tweak_name,
      std::optional<TweakValue> tweak_value = std::nullopt,
      std::map<std::string, pcp::Json> other_keys = {}) {
    return make_set_tweak(SetTweak{
        std::move(tweak_name), std::move(tweak_value), std::move(other_keys)});
  }
  [[nodiscard]] static Action unknown(pcp::Json raw_value) {
    Action a(ActionKind::Unknown);
    a.unknown_value_ = std::move(raw_value);
    return a;
  }

  [[nodiscard]] ActionKind kind() const noexcept { return kind_; }
  [[nodiscard]] bool is_notify() const noexcept { return kind_ == ActionKind::Notify; }
  [[nodiscard]] bool is_dont_notify() const noexcept {
    return kind_ == ActionKind::DontNotify;
  }
  [[nodiscard]] bool is_coalesce() const noexcept {
    return kind_ == ActionKind::Coalesce;
  }
  [[nodiscard]] bool is_set_tweak() const noexcept {
    return kind_ == ActionKind::SetTweak;
  }
  [[nodiscard]] bool is_unknown() const noexcept { return kind_ == ActionKind::Unknown; }

  [[nodiscard]] const SetTweak* as_set_tweak() const noexcept {
    return kind_ == ActionKind::SetTweak && tweak_.has_value() ? &(*tweak_) : nullptr;
  }
  [[nodiscard]] const pcp::Json* as_unknown() const noexcept {
    return kind_ == ActionKind::Unknown ? &unknown_value_ : nullptr;
  }

  [[nodiscard]] pcp::Json to_json() const;
  // Десериализует действие из JSON; для неизвестной строковой команды бросает std::invalid_argument.
  [[nodiscard]] static Action from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const Action& other) const = default;

 private:
  explicit Action(ActionKind kind) noexcept : kind_(kind) {}

  ActionKind kind_ = ActionKind::DontNotify;
  std::optional<SetTweak> tweak_;
  pcp::Json unknown_value_ = nullptr;
};

void to_json(pcp::Json& j, const Action& action);
void from_json(const pcp::Json& j, Action& action);

// Предопределённые базовые действия (HIGHLIGHT_ACTION, HIGHLIGHT_FALSE_ACTION,
// SOUND_ACTION, RING_ACTION из rust/src/push/base_rules.rs).
[[nodiscard]] const Action& highlight_action();
[[nodiscard]] const Action& highlight_false_action();
[[nodiscard]] const Action& sound_action();
[[nodiscard]] const Action& ring_action();

// ============================================================================
// Условия push-правил (перевод Condition / KnownCondition из rust/src/push/mod.rs)
// ============================================================================

enum class EventMatchPatternType : std::uint8_t {
  UserId,
  UserLocalpart,
};

[[nodiscard]] std::string_view event_match_pattern_type_to_string(
    EventMatchPatternType pattern_type) noexcept;

struct EventMatchCondition {
  std::string key;
  std::string pattern;

  [[nodiscard]] bool operator==(const EventMatchCondition&) const = default;
};

// Внутреннее условие event_match с подстановкой user_id / user_localpart.
// Не может быть десериализовано из пользовательского JSON (только базовые правила).
struct EventMatchTypeCondition {
  std::string key;
  EventMatchPatternType pattern_type = EventMatchPatternType::UserId;

  [[nodiscard]] bool operator==(const EventMatchTypeCondition&) const = default;
};

struct EventPropertyIsCondition {
  std::string key;
  SimpleJsonValue value;

  [[nodiscard]] bool operator==(const EventPropertyIsCondition&) const = default;
};

// Внутреннее условие event_property_contains с подстановкой user_id / user_localpart.
// Не может быть десериализовано из пользовательского JSON.
struct EventPropertyIsTypeCondition {
  std::string key;
  EventMatchPatternType value_type = EventMatchPatternType::UserId;

  [[nodiscard]] bool operator==(const EventPropertyIsTypeCondition&) const = default;
};

// Условие im.nheko.msc3664.related_event_match (MSC3664).
struct RelatedEventMatchCondition {
  std::optional<std::string> key;
  std::optional<std::string> pattern;
  std::string rel_type;
  std::optional<bool> include_fallbacks;

  [[nodiscard]] bool operator==(const RelatedEventMatchCondition&) const = default;
};

// Внутреннее условие MSC3664 с подстановкой user_id / user_localpart.
struct RelatedEventMatchTypeCondition {
  std::string key;
  EventMatchPatternType pattern_type = EventMatchPatternType::UserId;
  std::string rel_type;
  std::optional<bool> include_fallbacks;

  [[nodiscard]] bool operator==(const RelatedEventMatchTypeCondition&) const = default;
};

struct EventPropertyContainsCondition {
  std::string key;
  SimpleJsonValue value;

  [[nodiscard]] bool operator==(const EventPropertyContainsCondition&) const = default;
};

struct ContainsDisplayNameCondition {
  [[nodiscard]] bool operator==(const ContainsDisplayNameCondition&) const = default;
};

struct RoomMemberCountCondition {
  std::optional<std::string> is;

  [[nodiscard]] bool operator==(const RoomMemberCountCondition&) const = default;
};

struct SenderNotificationPermissionCondition {
  std::string key;

  [[nodiscard]] bool operator==(
      const SenderNotificationPermissionCondition&) const = default;
};

// Условие org.matrix.msc3931.room_version_supports (MSC3931).
struct RoomVersionSupportsCondition {
  std::string feature;

  [[nodiscard]] bool operator==(const RoomVersionSupportsCondition&) const = default;
};

// Условие io.element.msc4306.thread_subscription (MSC4306).
struct Msc4306ThreadSubscriptionCondition {
  bool subscribed = false;

  [[nodiscard]] bool operator==(
      const Msc4306ThreadSubscriptionCondition&) const = default;
};

// Все известные движку варианты условий (1:1 с KnownCondition в rust/src/push/mod.rs).
using KnownCondition = std::variant<
    EventMatchCondition,
    EventMatchTypeCondition,
    EventPropertyIsCondition,
    RelatedEventMatchCondition,
    RelatedEventMatchTypeCondition,
    EventPropertyContainsCondition,
    EventPropertyIsTypeCondition,
    ContainsDisplayNameCondition,
    RoomMemberCountCondition,
    SenderNotificationPermissionCondition,
    RoomVersionSupportsCondition,
    Msc4306ThreadSubscriptionCondition>;

// Условие push-правила: распознанное KnownCondition либо Unknown (игнорируемое при проверке).
class Condition {
 public:
  using Storage = std::variant<KnownCondition, pcp::Json>;

  Condition() : storage_(pcp::Json::object()) {}
  Condition(KnownCondition known) : storage_(std::move(known)) {}

  [[nodiscard]] static Condition known(KnownCondition cond) {
    return Condition(std::move(cond));
  }
  [[nodiscard]] static Condition unknown(pcp::Json raw) {
    Condition c;
    c.storage_ = std::move(raw);
    return c;
  }

  // Удобные фабрики для каждого известного условия.
  [[nodiscard]] static Condition event_match(std::string key, std::string pattern) {
    return known(EventMatchCondition{std::move(key), std::move(pattern)});
  }
  [[nodiscard]] static Condition event_match_type(
      std::string key, EventMatchPatternType pattern_type) {
    return known(EventMatchTypeCondition{std::move(key), pattern_type});
  }
  [[nodiscard]] static Condition event_property_is(
      std::string key, SimpleJsonValue value) {
    return known(EventPropertyIsCondition{std::move(key), std::move(value)});
  }
  [[nodiscard]] static Condition related_event_match(
      std::string rel_type,
      std::optional<std::string> key = std::nullopt,
      std::optional<std::string> pattern = std::nullopt,
      std::optional<bool> include_fallbacks = std::nullopt) {
    return known(RelatedEventMatchCondition{
        std::move(key), std::move(pattern), std::move(rel_type), include_fallbacks});
  }
  [[nodiscard]] static Condition related_event_match_type(
      std::string key,
      EventMatchPatternType pattern_type,
      std::string rel_type,
      std::optional<bool> include_fallbacks = std::nullopt) {
    return known(RelatedEventMatchTypeCondition{
        std::move(key), pattern_type, std::move(rel_type), include_fallbacks});
  }
  [[nodiscard]] static Condition event_property_contains(
      std::string key, SimpleJsonValue value) {
    return known(EventPropertyContainsCondition{std::move(key), std::move(value)});
  }
  [[nodiscard]] static Condition exact_event_property_contains_type(
      std::string key, EventMatchPatternType value_type) {
    return known(EventPropertyIsTypeCondition{std::move(key), value_type});
  }
  [[nodiscard]] static Condition contains_display_name() {
    return known(ContainsDisplayNameCondition{});
  }
  [[nodiscard]] static Condition room_member_count(
      std::optional<std::string> is = std::nullopt) {
    return known(RoomMemberCountCondition{std::move(is)});
  }
  [[nodiscard]] static Condition sender_notification_permission(std::string key) {
    return known(SenderNotificationPermissionCondition{std::move(key)});
  }
  [[nodiscard]] static Condition room_version_supports(std::string feature) {
    return known(RoomVersionSupportsCondition{std::move(feature)});
  }
  [[nodiscard]] static Condition msc4306_thread_subscription(bool subscribed) {
    return known(Msc4306ThreadSubscriptionCondition{subscribed});
  }

  [[nodiscard]] bool is_known() const noexcept {
    return std::holds_alternative<KnownCondition>(storage_);
  }
  [[nodiscard]] bool is_unknown() const noexcept {
    return std::holds_alternative<pcp::Json>(storage_);
  }

  [[nodiscard]] const KnownCondition* as_known() const noexcept {
    return std::get_if<KnownCondition>(&storage_);
  }
  [[nodiscard]] const pcp::Json* as_unknown() const noexcept {
    return std::get_if<pcp::Json>(&storage_);
  }

  // Возвращает true, если условие является MSC3931 room_version_supports.
  [[nodiscard]] bool is_room_version_supports() const noexcept {
    if (const auto* k = as_known()) {
      return std::holds_alternative<RoomVersionSupportsCondition>(*k);
    }
    return false;
  }

  [[nodiscard]] pcp::Json to_json() const;
  // Десериализует условие из JSON с полным сохранением семантики skip_deserializing
  // из rust/src/push/mod.rs (неизвестные или невалидные условия становятся Unknown).
  [[nodiscard]] static Condition from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const Condition& other) const = default;

 private:
  Storage storage_;
};

void to_json(pcp::Json& j, const Condition& cond);
void from_json(const pcp::Json& j, Condition& cond);

// ============================================================================
// PushRule, базовые наборы правил, PushRules и FilteredPushRules
// ============================================================================

// Одно push-правило пользователя (аналог PushRule из rust/src/push/mod.rs).
struct PushRule {
  // Уникальный идентификатор правила (в пространстве имён, например "global/override/.m.rule.master").
  std::string rule_id;
  // Класс приоритета (см. PRIORITY_CLASS_MAP / RuleKind).
  std::int32_t priority_class = priority_class_for_kind(RuleKind::Underride);
  // Условия, которые должны выполниться одновременно для срабатывания правила.
  std::vector<Condition> conditions;
  // Действия, применяемые при выполнении всех условий.
  std::vector<Action> actions;
  // true, если правило является встроенным базовым правилом сервера.
  bool is_default = false;
  // Включено ли правило по умолчанию (при отсутствии явной записи в enabled_map).
  bool default_enabled = true;

  // Создаёт пользовательское правило из JSON-строк условий и действий, хранящихся в БД.
  // Выбрасывает std::invalid_argument при ошибке разбора JSON или некорректных действиях.
  [[nodiscard]] static PushRule from_db(
      std::string rule_id,
      std::int32_t priority_class,
      std::string_view conditions_json,
      std::string_view actions_json);

  [[nodiscard]] std::string repr() const;
  [[nodiscard]] bool operator==(const PushRule& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const PushRule& rule);

// Все 42 встроенных базовых правила Matrix Synapse v1.167.1 (rust/src/push/base_rules.rs).
[[nodiscard]] const std::vector<PushRule>& base_prepend_override_rules();
[[nodiscard]] const std::vector<PushRule>& base_append_override_rules();
[[nodiscard]] const std::vector<PushRule>& base_append_content_rules();
[[nodiscard]] const std::vector<PushRule>& base_append_postcontent_rules();
[[nodiscard]] const std::vector<PushRule>& base_append_underride_rules();
[[nodiscard]] const std::unordered_map<std::string, const PushRule*>&
base_rules_by_id();

// Набор push-правил пользователя с подмешиванием базовых правил в каноническом порядке.
class PushRules {
 public:
  PushRules() = default;
  explicit PushRules(std::vector<PushRule> rules);

  // Возвращает копию всех правил (включая базовые и переопределённые) в порядке вычисления.
  [[nodiscard]] std::vector<PushRule> rules() const;

  // Обходит все правила в порядке вычисления без лишних копирований.
  // Возврат false из callback останавливает обход досрочно.
  void for_each_rule(const std::function<bool(const PushRule&)>& callback) const;

  [[nodiscard]] bool operator==(const PushRules& other) const = default;

 private:
  std::map<std::string, PushRule> overridden_base_rules_;
  std::vector<PushRule> override_rules_;
  std::vector<PushRule> content_;
  std::vector<PushRule> room_;
  std::vector<PushRule> sender_;
  std::vector<PushRule> underride_;
};

// Флаги экспериментальных MSC, влияющих на фильтрацию базовых push-правил.
struct FilteredPushRulesFlags {
  bool msc1767_enabled = false;
  bool msc3381_polls_enabled = false;
  bool msc3664_enabled = false;
  bool msc4028_push_encrypted_events = false;
  bool msc4075_enabled = false;
  bool msc4210_enabled = false;
  bool msc4306_enabled = false;

  [[nodiscard]] static FilteredPushRulesFlags from_experimental_config(
      const pcp::config::ExperimentalConfig& experimental) noexcept;

  [[nodiscard]] bool operator==(const FilteredPushRulesFlags&) const = default;
};

// Обёртка над PushRules, применяющая enabled_map и фильтрацию отключённых
// экспериментальных правил (перевод FilteredPushRules из rust/src/push/mod.rs).
class FilteredPushRules {
 public:
  FilteredPushRules() = default;

  FilteredPushRules(
      PushRules push_rules,
      std::map<std::string, bool> enabled_map,
      bool msc1767_enabled,
      bool msc3381_polls_enabled,
      bool msc3664_enabled,
      bool msc4028_push_encrypted_events,
      bool msc4075_enabled,
      bool msc4210_enabled,
      bool msc4306_enabled);

  FilteredPushRules(
      PushRules push_rules,
      std::map<std::string, bool> enabled_map,
      const FilteredPushRulesFlags& flags);

  FilteredPushRules(
      PushRules push_rules,
      std::map<std::string, bool> enabled_map,
      const pcp::config::ExperimentalConfig& experimental);

  // Возвращает список пар (PushRule, enabled) в порядке вычисления.
  [[nodiscard]] std::vector<std::pair<PushRule, bool>> rules() const;

  // Обходит отфильтрованные правила в порядке вычисления без копирования PushRule.
  // Возврат false из callback останавливает обход досрочно.
  void for_each_rule(
      const std::function<bool(const PushRule&, bool)>& callback) const;

  [[nodiscard]] const PushRules& push_rules() const noexcept { return push_rules_; }
  [[nodiscard]] const std::map<std::string, bool>& enabled_map() const noexcept {
    return enabled_map_;
  }
  [[nodiscard]] const FilteredPushRulesFlags& flags() const noexcept { return flags_; }

  [[nodiscard]] bool operator==(const FilteredPushRules& other) const = default;

 private:
  [[nodiscard]] bool is_rule_included(const PushRule& rule) const noexcept;

  PushRules push_rules_;
  std::map<std::string, bool> enabled_map_;
  FilteredPushRulesFlags flags_;
};

// ============================================================================
// Форматирование правил для Client-Server API (synapse/push/clientformat.py)
// ============================================================================

// Преобразует FilteredPushRules в вложенную JSON-структуру Client-Server API:
// {"global": {"override": [...], "content": [...], "postcontent": [...],
//             "room": [...], "sender": [...], "underride": [...]}}.
[[nodiscard]] pcp::Json format_push_rules_for_user(
    const pcp::types::UserID& user,
    const FilteredPushRules& ruleslist);

// ============================================================================
// Типы данных шаблонов email-уведомлений (перевод synapse/push/push_types.py)
// ============================================================================

// Сведения о событии, инициировавшем отправку email-уведомления.
struct EmailReason {
  std::string room_id;
  std::int64_t now = 0;
  std::optional<std::string> room_name;
  std::int64_t received_at = 0;
  std::int64_t delay_before_mail_ms = 0;
  std::int64_t last_sent_ts = 0;
  std::int64_t throttle_ms = 0;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static EmailReason from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const EmailReason&) const = default;
};

void to_json(pcp::Json& j, const EmailReason& reason);
void from_json(const pcp::Json& j, EmailReason& reason);

// Описание отдельного сообщения внутри email-уведомления.
struct MessageVars {
  std::string event_type;
  bool is_historical = false;
  std::string id;
  std::int64_t ts = 0;
  std::string sender_name;
  std::optional<std::string> sender_avatar_url;
  std::int64_t sender_hash = 0;
  std::optional<std::string> msgtype;
  bool has_msgtype = false;
  std::optional<std::string> body_text_html;
  std::optional<std::string> body_text_plain;
  std::optional<std::string> image_url;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static MessageVars from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const MessageVars&) const = default;
};

void to_json(pcp::Json& j, const MessageVars& vars);
void from_json(const pcp::Json& j, MessageVars& vars);

// Контекст одного уведомления (событие + контекстные сообщения до него).
struct NotifVars {
  std::string link;
  std::optional<std::int64_t> ts;
  std::vector<MessageVars> messages;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static NotifVars from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const NotifVars&) const = default;
};

void to_json(pcp::Json& j, const NotifVars& vars);
void from_json(const pcp::Json& j, NotifVars& vars);

// Представление комнаты с накопленными уведомлениями или приглашением в письме.
struct RoomVars {
  std::optional<std::string> title;
  std::int64_t hash = 0;
  bool invite = false;
  std::vector<NotifVars> notifs;
  std::string link;
  std::optional<std::string> avatar_url;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RoomVars from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const RoomVars&) const = default;
};

void to_json(pcp::Json& j, const RoomVars& vars);
void from_json(const pcp::Json& j, RoomVars& vars);

// Обобщённый набор переменных контекста, передаваемый в HTML/text шаблоны писем.
struct TemplateVars {
  std::optional<std::string> app_name;
  std::optional<std::string> server_name;
  std::optional<std::string> link;
  std::optional<std::string> user_display_name;
  std::optional<std::string> unsubscribe_link;
  std::optional<std::string> summary_text;
  std::optional<std::vector<RoomVars>> rooms;
  std::optional<EmailReason> reason;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static TemplateVars from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const TemplateVars&) const = default;
};

void to_json(pcp::Json& j, const TemplateVars& vars);
void from_json(const pcp::Json& j, TemplateVars& vars);

}  // namespace pcp::push
