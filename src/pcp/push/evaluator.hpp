#pragma once

// Вычислитель правил push-уведомлений, массовый вычислитель по событиям,
// glob-сопоставление на границах слов, подсчёт значков (badge count) и
// вычисление человекочитаемых имён комнат
// (перевод rust/src/push/evaluator.rs, rust/src/push/utils.rs,
// synapse/push/bulk_push_rule_evaluator.py, synapse/push/push_tools.py,
// synapse/push/presentable_names.py и synapse/storage/invite_rule.py
// Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/push/base_rules.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/stringutils.hpp"

#include <array>
#include <cstdint>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::push {

// ============================================================================
// Утилиты push-движка и glob-сопоставление (перевод rust/src/push/utils.rs)
// ============================================================================

using GlobMatchType = pcp::util::GlobMatchType;

// Извлекает localpart из Matrix-идентификатора (например, "@test:foo" -> "test").
// Выбрасывает std::invalid_argument при отсутствии ':' или пустой части до ':'.
[[nodiscard]] std::string get_localpart_from_id(std::string_view id);

// Преобразует glob-шаблон в строку регулярного выражения в точном формате rust/src/push/utils.rs
// (`\A...\z` для Whole и `(?:^|\b|\W)...(?:\b|\W|$)` для Word) со свёрткой подстановок.
[[nodiscard]] std::string glob_to_regex_string(
    std::string_view glob, GlobMatchType match_type = GlobMatchType::Whole);

// Компилирует glob-шаблон в регистронезависимый ECMAScript std::regex.
[[nodiscard]] std::regex glob_to_regex(
    std::string_view glob, GlobMatchType match_type = GlobMatchType::Whole);

// Юникод-совместимый линейный сопоставитель glob-шаблонов без экспоненциального отката
// (перевод Matcher / get_glob_matcher из rust/src/push/utils.rs).
class GlobMatcher {
 public:
  GlobMatcher(std::string_view glob,
              GlobMatchType match_type = GlobMatchType::Whole);

  // Проверяет совпадение glob-шаблона со строкой haystack (регистронезависимо, UTF-8).
  [[nodiscard]] bool is_match(std::string_view haystack) const;

 private:
  enum class Mode : std::uint8_t {
    WholeLiteral,
    WordLiteral,
    Pattern,
  };

  enum class StepKind : std::uint8_t {
    Char,
    AnyNonNewline,
    AnyNonNewlineStar,
  };

  struct Step {
    StepKind kind = StepKind::Char;
    char32_t ch = 0;
  };

  [[nodiscard]] bool match_pattern_whole(
      const std::vector<char32_t>& haystack_cps) const;
  [[nodiscard]] bool match_pattern_word(
      const std::vector<char32_t>& haystack_cps) const;
  [[nodiscard]] bool match_literal_word(
      const std::vector<char32_t>& haystack_cps) const;

  Mode mode_ = Mode::WholeLiteral;
  GlobMatchType match_type_ = GlobMatchType::Whole;
  std::string lowered_literal_;
  std::vector<char32_t> literal_cps_;
  std::vector<Step> steps_;
};

// Псевдоним с именем из rust/src/push/utils.rs.
using Matcher = GlobMatcher;

// Фабрика сопоставителя glob-шаблонов (аналог get_glob_matcher).
[[nodiscard]] GlobMatcher get_glob_matcher(
    std::string_view glob, GlobMatchType match_type = GlobMatchType::Whole);

// ============================================================================
// Константы и вычислитель PushRuleEvaluator (перевод rust/src/push/evaluator.rs)
// ============================================================================

// Известные флаги возможностей версий комнат по MSC3931.
[[nodiscard]] const std::vector<std::string>& known_room_version_push_flags();

// Список безопасных rule_id, не отключаемых правилом MSC3932 в комнатах с extensible events.
[[nodiscard]] const std::vector<std::string>& safe_extensible_events_rule_ids();

// Карта развёрнутых (flattened) ключей события.
using FlattenedEventMap = std::map<std::string, JsonValue>;

// Карта развёрнутых связанных событий по типу связи (rel_type -> flattened_keys).
using RelatedEventsFlattenedMap = std::map<std::string, FlattenedEventMap>;

// Вычислитель push-правил для одного события (перевод PushRuleEvaluator из evaluator.rs).
class PushRuleEvaluator {
 public:
  PushRuleEvaluator(
      FlattenedEventMap flattened_keys,
      bool has_mentions,
      std::uint64_t room_member_count,
      std::optional<std::int64_t> sender_power_level,
      std::map<std::string, std::int64_t> notification_power_levels,
      RelatedEventsFlattenedMap related_events_flattened,
      bool related_event_match_enabled,
      std::vector<std::string> room_version_feature_flags,
      bool msc3931_enabled,
      bool msc4210_enabled,
      bool msc4306_enabled);

  // Удобная фабрика непосредственно из объекта события EventBase.
  [[nodiscard]] static PushRuleEvaluator from_event(
      const pcp::events::EventBase& event,
      std::uint64_t room_member_count,
      std::optional<std::int64_t> sender_power_level,
      std::map<std::string, std::int64_t> notification_power_levels = {},
      RelatedEventsFlattenedMap related_events_flattened = {},
      bool related_event_match_enabled = false,
      bool msc3931_enabled = false,
      bool msc4210_enabled = false,
      bool msc4306_enabled = false);

  // Выполняет все правила из push_rules для указанного пользователя и его display_name.
  // Возвращает действия первого сработавшего правила с отфильтрованными
  // `dont_notify` и `coalesce` (или пустой вектор, если ни одно правило не подошло).
  [[nodiscard]] std::vector<Action> run(
      const FilteredPushRules& push_rules,
      std::optional<std::string_view> user_id = std::nullopt,
      std::optional<std::string_view> display_name = std::nullopt,
      std::optional<bool> msc4306_thread_subscription_state = std::nullopt) const;

  // Псевдоним для run() для совместимости с вызовами actions_for_event.
  [[nodiscard]] std::vector<Action> actions_for_event(
      const FilteredPushRules& push_rules,
      std::optional<std::string_view> user_id = std::nullopt,
      std::optional<std::string_view> display_name = std::nullopt,
      std::optional<bool> msc4306_thread_subscription_state = std::nullopt) const {
    return run(push_rules, user_id, display_name, msc4306_thread_subscription_state);
  }

  // Безопасная проверка одного условия (при ошибке логирует предупреждение и возвращает false).
  [[nodiscard]] bool matches(
      const Condition& condition,
      std::optional<std::string_view> user_id = std::nullopt,
      std::optional<std::string_view> display_name = std::nullopt,
      std::optional<bool> msc4306_thread_subscription_state = std::nullopt) const;

  // Проверка одного условия с выбросом исключения при некорректных параметрах (например, bad 'is').
  [[nodiscard]] bool match_condition(
      const Condition& condition,
      std::optional<std::string_view> user_id = std::nullopt,
      std::optional<std::string_view> display_name = std::nullopt,
      std::optional<bool> msc4306_thread_subscription_state = std::nullopt) const;

  [[nodiscard]] const FlattenedEventMap& flattened_keys() const noexcept {
    return flattened_keys_;
  }
  [[nodiscard]] const std::string& body() const noexcept { return body_; }
  [[nodiscard]] bool has_mentions() const noexcept { return has_mentions_; }
  [[nodiscard]] std::uint64_t room_member_count() const noexcept {
    return room_member_count_;
  }

 private:
  [[nodiscard]] bool match_event_match(
      const FlattenedEventMap& flattened_event,
      std::string_view key,
      std::string_view pattern) const;

  [[nodiscard]] bool match_event_property_is(
      const EventPropertyIsCondition& event_property_is) const;

  [[nodiscard]] bool match_related_event_match(
      std::string_view rel_type,
      std::optional<bool> include_fallbacks,
      std::optional<std::string_view> key,
      std::optional<std::string_view> pattern) const;

  [[nodiscard]] bool match_event_property_contains(
      std::string_view key,
      const SimpleJsonValue& value) const;

  [[nodiscard]] bool match_member_count(std::string_view is_clause) const;

  FlattenedEventMap flattened_keys_;
  std::string body_;
  bool has_mentions_ = false;
  std::uint64_t room_member_count_ = 0;
  std::map<std::string, std::int64_t> notification_power_levels_;
  std::optional<std::int64_t> sender_power_level_;
  RelatedEventsFlattenedMap related_events_flattened_;
  bool related_event_match_enabled_ = false;
  std::vector<std::string> room_version_feature_flags_;
  bool msc3931_enabled_ = false;
  bool msc4210_enabled_ = false;
  bool msc4306_enabled_ = false;
};

// Свободная вспомогательная функция оценки действий push для события.
[[nodiscard]] std::vector<Action> actions_for_event(
    const pcp::events::EventBase& event,
    const FilteredPushRules& push_rules,
    std::uint64_t room_member_count,
    std::optional<std::int64_t> sender_power_level,
    const std::map<std::string, std::int64_t>& notification_power_levels = {},
    std::optional<std::string_view> user_id = std::nullopt,
    std::optional<std::string_view> display_name = std::nullopt,
    const RelatedEventsFlattenedMap& related_events_flattened = {},
    bool related_event_match_enabled = false,
    bool msc3931_enabled = false,
    bool msc4210_enabled = false,
    bool msc4306_enabled = false,
    std::optional<bool> msc4306_thread_subscription_state = std::nullopt);

// ============================================================================
// Правила фильтрации приглашений (перевод synapse/storage/invite_rule.py)
// ============================================================================

enum class InviteRule : std::uint8_t {
  Allow,
  Block,
  Ignore,
};

class InviteRulesConfig {
 public:
  virtual ~InviteRulesConfig() = default;
  [[nodiscard]] virtual InviteRule get_invite_rule(
      std::string_view inviter_user_id) const = 0;
};

class AllowAllInviteRulesConfig final : public InviteRulesConfig {
 public:
  [[nodiscard]] InviteRule get_invite_rule(
      std::string_view /*inviter_user_id*/) const override {
    return InviteRule::Allow;
  }
};

// Конфигурация фильтрации приглашений по MSC4155 (glob-списки пользователей и серверов).
class MSC4155InviteRulesConfig final : public InviteRulesConfig {
 public:
  explicit MSC4155InviteRulesConfig(const pcp::Json& account_data);
  [[nodiscard]] InviteRule get_invite_rule(
      std::string_view inviter_user_id) const override;

 private:
  std::vector<GlobMatcher> allowed_users_;
  std::vector<GlobMatcher> ignored_users_;
  std::vector<GlobMatcher> blocked_users_;
  std::vector<GlobMatcher> allowed_servers_;
  std::vector<GlobMatcher> ignored_servers_;
  std::vector<GlobMatcher> blocked_servers_;
};

// Конфигурация блокировки приглашений по MSC4380.
class MSC4380InviteRulesConfig final : public InviteRulesConfig {
 public:
  explicit MSC4380InviteRulesConfig(InviteRule default_rule = InviteRule::Allow) noexcept
      : default_invite_rule_(default_rule) {}

  [[nodiscard]] static MSC4380InviteRulesConfig from_account_data(
      const pcp::Json& data);

  [[nodiscard]] InviteRule get_invite_rule(
      std::string_view /*inviter_user_id*/) const override {
    return default_invite_rule_;
  }

 private:
  InviteRule default_invite_rule_ = InviteRule::Allow;
};

// ============================================================================
// Хелперы сворачивания словарей, подсчёта непрочитанных и уровней прав
// (перевод synapse/push/bulk_push_rule_evaluator.py)
// ============================================================================

// Типы событий состояния, отмечаемые как непрочитанные (MSC2654).
inline constexpr std::array<std::string_view, 4> STATE_EVENT_TYPES_TO_MARK_UNREAD = {
    pcp::api::EventTypes::Topic,
    pcp::api::EventTypes::Name,
    pcp::api::EventTypes::RoomAvatar,
    pcp::api::EventTypes::Tombstone,
};

// Ключи состояния m.room.create и m.room.power_levels (synapse.state.CREATE_KEY / POWER_KEY).
[[nodiscard]] const pcp::types::StateKey& create_state_key();
[[nodiscard]] const pcp::types::StateKey& power_levels_state_key();

// Проверяет, является ли JSON-значение простым (bool, string, строгое целое или null).
[[nodiscard]] bool is_simple_value(const pcp::Json& value) noexcept;

// Сворачивает вложенный JSON-словарь в плоскую карту ключей с экранированием `\` и `.`.
[[nodiscard]] FlattenedEventMap flatten_dict(const pcp::Json& dict);

// Сворачивает событие EventBase в плоскую карту ключей (с обработкой MSC1767 markup).
[[nodiscard]] FlattenedEventMap flatten_event(const pcp::events::EventBase& event);

// Определяет, должно ли событие увеличивать счётчик непрочитанных сообщений (MSC2654).
[[nodiscard]] bool should_count_as_unread(
    const pcp::events::EventBase& event, bool context_rejected);

// Возвращает множество (event_type, state_key), необходимых для авторизации события
// (перевод synapse.event_auth.auth_types_for_event).
[[nodiscard]] std::set<pcp::types::StateKey> auth_types_for_event(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event);

// Вычисляет уровень прав пользователя с учётом MSC4289 creator power и implicit_room_creator
// (перевод synapse.event_auth.get_user_power_level).
[[nodiscard]] std::int64_t get_user_power_level(
    std::string_view user_id,
    const pcp::types::StateMap<pcp::events::EventPtr>& auth_events);

// ============================================================================
// BulkPushRuleEvaluator (перевод synapse/push/bulk_push_rule_evaluator.py)
// ============================================================================

// Счётчики Prometheus из bulk_push_rule_evaluator.py.
[[nodiscard]] pcp::metrics::Counter& push_rules_invalidation_counter();
[[nodiscard]] pcp::metrics::Counter& push_rules_state_size_counter();

// Профиль участника комнаты (аналог synapse.storage.roommember.ProfileInfo).
struct ProfileInfo {
  std::optional<std::string> avatar_url;
  std::optional<std::string> display_name;

  [[nodiscard]] bool operator==(const ProfileInfo&) const = default;
};

// Контекст события при сохранении (автономный интерфейс для EventContext).
class PushEventContext {
 public:
  virtual ~PushEventContext() = default;

  [[nodiscard]] virtual std::optional<std::string> rejected() const = 0;

  [[nodiscard]] virtual pcp::types::StateMap<std::string> get_prev_state_ids(
      const pcp::types::StateFilter& state_filter) const = 0;
};

// Пара (событие, контекст) для пакетной оценки push-правил (EventPersistencePair).
struct PushEventPersistencePair {
  pcp::events::EventPtr event;
  std::shared_ptr<PushEventContext> context;
};

// Абстрактный интерфейс хранилища и обработчиков для BulkPushRuleEvaluator
// (устраняет прямую зависимость pcp::push от DataStore / EventAuthHandler).
class BulkPushRuleStore {
 public:
  virtual ~BulkPushRuleStore() = default;

  [[nodiscard]] virtual bool is_mine_id(std::string_view user_id) const = 0;

  [[nodiscard]] virtual bool check_local_user_in_room(
      std::string_view user_id, std::string_view room_id) = 0;

  [[nodiscard]] virtual std::vector<std::string> get_local_users_in_room(
      std::string_view room_id) = 0;

  [[nodiscard]] virtual bool get_if_app_services_interested_in_user(
      std::string_view user_id) = 0;

  [[nodiscard]] virtual std::shared_ptr<const InviteRulesConfig>
  get_invite_config_for_user(std::string_view user_id) = 0;

  [[nodiscard]] virtual std::map<std::string, FilteredPushRules>
  bulk_get_push_rules(const std::vector<std::string>& user_ids) = 0;

  [[nodiscard]] virtual pcp::events::EventPtr get_event(
      std::string_view event_id, bool allow_none = false) = 0;

  [[nodiscard]] virtual std::map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids) = 0;

  [[nodiscard]] virtual pcp::events::EventPtr get_create_event_for_room(
      std::string_view room_id) = 0;

  [[nodiscard]] virtual std::vector<std::string> compute_auth_events(
      const pcp::events::EventBase& event,
      const pcp::types::StateMap<std::string>& prev_state_ids,
      bool for_verification = false) = 0;

  [[nodiscard]] virtual std::uint64_t get_number_joined_users_in_room(
      std::string_view room_id) = 0;

  [[nodiscard]] virtual std::map<std::string, ProfileInfo>
  get_subset_users_in_room_with_profiles(
      std::string_view room_id, const std::vector<std::string>& user_ids) = 0;

  [[nodiscard]] virtual std::string get_thread_id(std::string_view event_id) = 0;

  [[nodiscard]] virtual std::unordered_set<std::string> get_subscribers_to_thread(
      std::string_view room_id, std::string_view thread_id) = 0;

  [[nodiscard]] virtual std::unordered_set<std::string>
  filter_event_for_clients_with_state(
      const std::vector<std::string>& user_ids,
      const pcp::events::EventBase& event,
      const PushEventContext& context) = 0;

  virtual void add_push_actions_to_staging(
      std::string_view event_id,
      const std::map<std::string, std::vector<pcp::Json>>& actions_by_user,
      bool count_as_unread,
      std::string_view thread_id) = 0;
};

// Конфигурационные параметры BulkPushRuleEvaluator.
struct BulkPushRuleEvaluatorConfig {
  std::string server_name;
  bool enable_push = true;
  bool msc2654_enabled = false;
  bool msc3664_enabled = false;
  bool msc1767_enabled = false;
  bool msc4210_enabled = true;
  bool msc4306_enabled = false;
  std::unordered_set<std::string> rooms_to_exclude_from_sync;

  [[nodiscard]] static BulkPushRuleEvaluatorConfig from_homeserver_config(
      const pcp::config::HomeServerConfig& config);
};

// Массовый вычислитель push-правил для всех пользователей комнаты одновременно.
class BulkPushRuleEvaluator {
 public:
  BulkPushRuleEvaluator(
      BulkPushRuleEvaluatorConfig config,
      std::shared_ptr<BulkPushRuleStore> store,
      pcp::util::Clock& clock);

  BulkPushRuleEvaluator(
      const pcp::config::HomeServerConfig& config,
      std::shared_ptr<BulkPushRuleStore> store,
      pcp::util::Clock& clock);

  ~BulkPushRuleEvaluator();

  BulkPushRuleEvaluator(const BulkPushRuleEvaluator&) = delete;
  BulkPushRuleEvaluator& operator=(const BulkPushRuleEvaluator&) = delete;

  // Оценивает push-правила для пакета событий и записывает действия в staging-таблицу.
  void action_for_events_by_user(
      const std::vector<PushEventPersistencePair>& events_and_context);

  // Оценивает push-правила для одного события в рамках пакета event_id_to_event.
  void action_for_event_by_user(
      const pcp::events::EventBase& event,
      const PushEventContext& context,
      const std::map<std::string, pcp::events::EventPtr>& event_id_to_event);

  // Возвращает push-правила для всех локальных пользователей, которым может потребоваться уведомление.
  [[nodiscard]] std::map<std::string, FilteredPushRules> get_rules_for_event(
      const pcp::events::EventBase& event);

  // Возвращает content события m.room.power_levels и уровень прав отправителя (или nullopt для outlier).
  [[nodiscard]] std::pair<pcp::Json, std::optional<std::int64_t>>
  get_power_levels_and_sender_level(
      const pcp::events::EventBase& event,
      const PushEventContext& context,
      const std::map<std::string, pcp::events::EventPtr>& event_id_to_event);

  // Извлекает и сворачивает связанные события (MSC3664, включая псевдосвязь m.in_reply_to и fallback).
  [[nodiscard]] RelatedEventsFlattenedMap related_events(
      const pcp::events::EventBase& event);

  [[nodiscard]] bool should_calculate_push_rules() const noexcept {
    return config_.enable_push;
  }

 private:
  BulkPushRuleEvaluatorConfig config_;
  std::shared_ptr<BulkPushRuleStore> store_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::util::caches::CacheMetric> room_push_rule_cache_metrics_;
};

// ============================================================================
// Presentable names и push tools
// (перевод synapse/push/presentable_names.py и synapse/push/push_tools.py)
// ============================================================================

inline constexpr std::string_view ALL_ALONE = "Empty Room";

// Абстрактный интерфейс хранилища для get_badge_count, get_context_for_event и calculate_room_name.
class PushToolsStore {
 public:
  virtual ~PushToolsStore() = default;

  [[nodiscard]] virtual pcp::events::EventPtr get_event(
      std::string_view event_id, bool allow_none = false) = 0;

  [[nodiscard]] virtual std::map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids) = 0;

  [[nodiscard]] virtual std::vector<std::string>
  get_invited_rooms_for_local_user(std::string_view user_id) = 0;

  [[nodiscard]] virtual std::unordered_set<std::string> get_rooms_for_user(
      std::string_view user_id) = 0;

  [[nodiscard]] virtual std::map<std::string, std::int64_t>
  get_unread_counts_by_room_for_user(std::string_view user_id) = 0;

  [[nodiscard]] virtual pcp::types::StateMap<std::string>
  get_state_ids_for_event(std::string_view event_id) = 0;
};

// Проверяет, похожа ли строка на псевдоним комнаты Matrix (`^#.*:.+$`).
[[nodiscard]] bool looks_like_an_alias(std::string_view alias) noexcept;

// Возвращает displayname из события m.room.member или его state_key (MXID).
[[nodiscard]] std::string name_from_member_event(
    const pcp::events::EventBase& member_event);

// Формирует человекочитаемое описание списка участников ("nobody", "A", "A and B", "A and N others").
[[nodiscard]] std::string descriptor_from_member_events(
    const std::vector<pcp::events::EventPtr>& member_events);

// Вычисляет человекочитаемое название комнаты согласно рекомендациям спецификации Matrix
// (перевод calculate_room_name из synapse/push/presentable_names.py).
[[nodiscard]] std::optional<std::string> calculate_room_name(
    PushToolsStore& store,
    const pcp::types::StateMap<std::string>& room_state_ids,
    std::string_view user_id,
    bool fallback_to_members = true,
    bool fallback_to_single_member = true);

// Вычисляет общий счётчик значка уведомлений (badge count) для пользователя
// (перевод get_badge_count из synapse/push/push_tools.py).
[[nodiscard]] std::int64_t get_badge_count(
    PushToolsStore& store,
    std::string_view user_id,
    bool group_by_room);

// Вычисляет контекст события (имя комнаты и отображаемое имя отправителя) для push-шлюза
// (перевод get_context_for_event из synapse/push/push_tools.py).
[[nodiscard]] std::map<std::string, std::string> get_context_for_event(
    PushToolsStore& store,
    const pcp::events::EventBase& ev,
    std::string_view user_id);

}  // namespace pcp::push
