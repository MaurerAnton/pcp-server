#pragma once

// Фильтрация видимости событий для клиентов и удалённых серверов Matrix:
// history_visibility (world_readable / shared / invited / joined),
// стирание пользователей (erasure), игнорируемые пользователи, политика хранения
// (retention), soft-failed события (включая настройки администратора),
// MSC4354 sticky events, MSC4115 аннотация членства и серверные ACL
// (перевод synapse/visibility.py, rust/src/events/filter.rs, rust/src/acl/mod.rs,
// synapse/events/utils.py::FilteredEvent и synapse/storage/admin_client_config.py
// Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/events/event.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"

#include <array>
#include <atomic>
#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp {

// Реэкспорт функции видимости события для сервера из pcp::api (rust/src/events/filter.rs).
using pcp::api::event_visible_to_server;

// ============================================================================
// Константы приоритета видимости истории и членства (synapse/visibility.py)
// ============================================================================

// Порядок уровней history_visibility от наименее ограничивающего к наиболее ограничивающему.
inline constexpr std::array<std::string_view, 4> VISIBILITY_PRIORITY = {
    pcp::api::HistoryVisibility::WORLD_READABLE,
    pcp::api::HistoryVisibility::SHARED,
    pcp::api::HistoryVisibility::INVITED,
    pcp::api::HistoryVisibility::JOINED,
};

// Порядок состояний членства от наиболее вовлечённого к наименее вовлечённому.
inline constexpr std::array<std::string_view, 5> MEMBERSHIP_PRIORITY = {
    pcp::api::Membership::JOIN,
    pcp::api::Membership::INVITE,
    pcp::api::Membership::KNOCK,
    pcp::api::Membership::LEAVE,
    pcp::api::Membership::BAN,
};

// Ключ состояния m.room.history_visibility ("m.room.history_visibility", "").
[[nodiscard]] const pcp::types::StateKey& history_visibility_state_key();

// ============================================================================
// Вспомогательные типы результатов фильтрации и клиентских настроек
// ============================================================================

// Настройки клиентского Admin API для пользователя
// (перевод AdminClientConfig из synapse/storage/admin_client_config.py).
struct AdminClientConfig {
  // Возвращать soft-failed события в клиентских API (/sync и т.д.).
  bool return_soft_failed_events = false;
  // Возвращать события, отклонённые сервером политик (policy_server_spammy).
  bool return_policy_server_spammy_events = false;

  // Разбирает конфигурацию из account_data io.element.synapse.admin_client_config.
  // Если return_policy_server_spammy_events не задан, наследует return_soft_failed_events.
  [[nodiscard]] static AdminClientConfig from_account_data(
      const std::optional<pcp::Json>& account_data);

  [[nodiscard]] bool operator==(const AdminClientConfig&) const = default;
};

// Отфильтрованное событие с аннотацией членства пользователя (MSC4115)
// (перевод FilteredEvent из synapse/events/utils.py).
struct FilteredEvent {
  // Событие, подлежащее передаче клиенту (оригинал или отредактированная копия).
  pcp::events::EventPtr event;
  // Членство запрашивающего пользователя после события, либо std::nullopt для
  // state-эндпоинтов, admin override и outlier-событий из always_include_ids.
  std::optional<std::string> membership;

  // Оборачивает state-событие без аннотации членства (требует event->is_state()).
  [[nodiscard]] static FilteredEvent state(pcp::events::EventPtr event);

  // Оборачивает событие, прошедшее мимо фильтра видимости по правам администратора.
  [[nodiscard]] static FilteredEvent admin_override(pcp::events::EventPtr event);

  [[nodiscard]] bool operator==(const FilteredEvent&) const = default;
};

// Результат проверки видимости события на основе членства пользователя
// (перевод _CheckMembershipReturn из synapse/visibility.py).
struct CheckMembershipResult {
  // Разрешено ли пользователю видеть событие.
  bool allowed = false;
  // Состоял ли пользователь в комнате (membership == join) в момент события.
  bool joined = false;

  [[nodiscard]] bool operator==(const CheckMembershipResult&) const = default;
};

// Результат клиентского предфильтра (dummy / ignored / aliases / retention)
// (перевод _CheckFilter из synapse/visibility.py).
enum class CheckFilterResult : std::uint8_t {
  MaybeAllowed,
  Denied,
};

// Результат быстрой проверки по history_visibility без запроса членств
// (перевод _CheckVisibility из synapse/visibility.py).
enum class CheckVisibilityResult : std::uint8_t {
  Allowed,
  MaybeDenied,
};

// ============================================================================
// Серверные ACL комнаты (перевод rust/src/acl/mod.rs и state.py)
// ============================================================================

// Вычислитель правил m.room.server_acl с быстрым сопоставлением по exact/suffix и glob-regex.
class ServerAclEvaluator {
 public:
  ServerAclEvaluator() = default;
  ServerAclEvaluator(
      bool allow_ip_literals,
      const std::vector<std::string>& allow,
      const std::vector<std::string>& deny);

  // Проверяет, разрешён ли сервер с именем server_name (без части :port) данным ACL.
  // Порядок проверки (спецификация Matrix):
  // 1) при allow_ip_literals == false отклоняются IPv6 ('[...') и IPv4-литералы;
  // 2) совпадение с deny-списком -> false;
  // 3) совпадение с allow-списком -> true;
  // 4) иначе -> false.
  [[nodiscard]] bool server_matches_acl_event(std::string_view server_name) const;

  [[nodiscard]] bool allow_ip_literals() const noexcept { return allow_ip_literals_; }

 private:
  struct AclList {
    // Содержит ли список шаблон "*", совпадающий с любым сервером.
    bool all = false;
    // Точные ASCII-имена серверов без '*' и '?' в нижнем регистре.
    std::unordered_set<std::string> exact;
    // Суффиксы шаблонов вида "*suffix" (ASCII без '*'/'?') в нижнем регистре.
    std::vector<std::string> suffix;
    // Скомпилированные регистронезависимые регулярные выражения для сложных glob-шаблонов.
    std::vector<std::regex> globs;

    static AclList build(const std::vector<std::string>& entries);
    [[nodiscard]] bool matches(std::string_view server_name) const;
  };

  bool allow_ip_literals_ = true;
  AclList allow_;
  AclList deny_;
};

// Создаёт ServerAclEvaluator из события состояния m.room.server_acl, игнорируя
// поля некорректных типов (перевод server_acl_evaluator_from_event из state.py).
[[nodiscard]] ServerAclEvaluator server_acl_evaluator_from_event(
    const pcp::events::EventBase& acl_event);

// Проверяет, проходит ли сервер (может содержать :port, хост извлекается автоматически)
// проверку ACL; при отказе выбрасывает pcp::api::AuthError(403, "Server is banned from room").
void check_server_matches_acl(
    const ServerAclEvaluator& evaluator,
    std::string_view server_name);

// Фильтрует события по m.room.server_acl: оставляет события, чей домен отправителя
// (без порта) разрешён указанным ServerAclEvaluator (при redact == true — редактирует отклонённые).
[[nodiscard]] std::vector<pcp::events::EventPtr> filter_events_by_server_acl(
    const std::vector<pcp::events::EventPtr>& events,
    const ServerAclEvaluator& evaluator,
    bool redact = false);

// ============================================================================
// Абстрактные интерфейсы хранилища и контекста для слоя видимости
// ============================================================================

// Контекст события для выборки состояния до события
// (аналог UnpersistedEventContextBase / EventContext из synapse/events/snapshot.py).
class VisibilityEventContext {
 public:
  virtual ~VisibilityEventContext() = default;

  // Возвращает state_ids комнаты непосредственно перед событием с учётом state_filter.
  [[nodiscard]] virtual pcp::types::StateMap<std::string> get_prev_state_ids(
      const pcp::types::StateFilter& state_filter = pcp::types::StateFilter::all()) const = 0;
};

// Простая реализация VisibilityEventContext в памяти.
class InMemoryVisibilityEventContext final : public VisibilityEventContext {
 public:
  InMemoryVisibilityEventContext() = default;
  explicit InMemoryVisibilityEventContext(pcp::types::StateMap<std::string> prev_state_ids);

  void set_state_id(pcp::types::StateKey key, std::string event_id);

  [[nodiscard]] pcp::types::StateMap<std::string> get_prev_state_ids(
      const pcp::types::StateFilter& state_filter = pcp::types::StateFilter::all())
      const override;

 private:
  pcp::types::StateMap<std::string> prev_state_ids_;
};

// Абстрактный фасад хранилища (main + state), используемый функциями visibility.py.
class VisibilityStorage {
 public:
  virtual ~VisibilityStorage() = default;

  // Часы сервера (используются для retention policy и MSC4354 sticky events).
  [[nodiscard]] virtual const pcp::util::Clock& clock() const = 0;

  // Включены ли экспериментальные закреплённые события MSC4354.
  [[nodiscard]] virtual bool msc4354_enabled() const noexcept { return false; }

  // Конфигурация клиентского Admin API для пользователя.
  [[nodiscard]] virtual AdminClientConfig get_admin_client_config_for_user(
      std::string_view user_id) const = 0;

  // Является ли пользователь администратором homeserver.
  [[nodiscard]] virtual bool is_server_admin(std::string_view user_id) const = 0;

  // Множество пользователей, игнорируемых данным пользователем.
  [[nodiscard]] virtual std::unordered_set<std::string> ignored_users(
      std::string_view user_id) const = 0;

  // Множество пользователей, которые игнорируют данного отправителя (обратный индекс).
  [[nodiscard]] virtual std::unordered_set<std::string> ignored_by(
      std::string_view user_id) const = 0;

  // Возвращает карту user_id -> erased для запрошенного списка пользователей.
  [[nodiscard]] virtual std::unordered_map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids) const = 0;

  // Возвращает политику хранения сообщений (m.room.retention) для комнаты.
  [[nodiscard]] virtual pcp::types::RetentionPolicy get_retention_policy_for_room(
      std::string_view room_id) const = 0;

  // Проверяет, находится ли комната в состоянии частичной синхронизации (partial state).
  [[nodiscard]] virtual bool is_partial_state_room(std::string_view room_id) const = 0;

  // Возвращает множество серверов, присутствующих в комнате (или приближение для partial state).
  [[nodiscard]] virtual std::unordered_set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      std::string_view room_id) const = 0;

  // Возвращает события по списку идентификаторов (get_prev_content указывает необходимость prev_content).
  [[nodiscard]] virtual std::unordered_map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids,
      bool get_prev_content = false) const = 0;

  // Возвращает состояние после каждого события из event_ids в виде (type, state_key) -> event.
  [[nodiscard]] virtual std::unordered_map<
      std::string,
      pcp::types::StateMap<pcp::events::EventPtr>>
  get_state_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const = 0;

  // Возвращает состояние после каждого события из event_ids в виде (type, state_key) -> event_id.
  [[nodiscard]] virtual std::unordered_map<
      std::string,
      pcp::types::StateMap<std::string>>
  get_state_ids_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const = 0;

  // Опционально возвращает ServerAclEvaluator комнаты (если задано m.room.server_acl).
  [[nodiscard]] virtual std::optional<ServerAclEvaluator> get_server_acl_for_room(
      std::string_view /*room_id*/) const {
    return std::nullopt;
  }
};

// Потокобезопасная реализация VisibilityStorage в памяти для тестов и автономного использования.
class InMemoryVisibilityStore final : public VisibilityStorage {
 public:
  explicit InMemoryVisibilityStore(bool msc4354_enabled = false);
  explicit InMemoryVisibilityStore(
      const pcp::util::Clock& external_clock,
      bool msc4354_enabled = false);

  void set_msc4354_enabled(bool enabled) noexcept;
  void add_event(pcp::events::EventPtr event);
  void set_state_for_event(
      std::string event_id,
      pcp::types::StateMap<std::string> state_ids);
  void set_admin_client_config(std::string user_id, AdminClientConfig config);
  void set_server_admin(std::string user_id, bool is_admin);
  void set_ignored_users(std::string user_id, std::unordered_set<std::string> ignored);
  void set_user_erased(std::string user_id, bool erased);
  void set_retention_policy(std::string room_id, pcp::types::RetentionPolicy policy);
  void set_partial_state_room(std::string room_id, bool is_partial);
  void set_current_hosts_in_room(
      std::string room_id,
      std::unordered_set<std::string> hosts);
  void set_server_acl_for_room(std::string room_id, ServerAclEvaluator evaluator);

  [[nodiscard]] const pcp::util::Clock& clock() const override;
  [[nodiscard]] bool msc4354_enabled() const noexcept override;
  [[nodiscard]] AdminClientConfig get_admin_client_config_for_user(
      std::string_view user_id) const override;
  [[nodiscard]] bool is_server_admin(std::string_view user_id) const override;
  [[nodiscard]] std::unordered_set<std::string> ignored_users(
      std::string_view user_id) const override;
  [[nodiscard]] std::unordered_set<std::string> ignored_by(
      std::string_view user_id) const override;
  [[nodiscard]] std::unordered_map<std::string, bool> are_users_erased(
      const std::vector<std::string>& user_ids) const override;
  [[nodiscard]] pcp::types::RetentionPolicy get_retention_policy_for_room(
      std::string_view room_id) const override;
  [[nodiscard]] bool is_partial_state_room(std::string_view room_id) const override;
  [[nodiscard]] std::unordered_set<std::string>
  get_current_hosts_in_room_or_partial_state_approximation(
      std::string_view room_id) const override;
  [[nodiscard]] std::unordered_map<std::string, pcp::events::EventPtr> get_events(
      const std::vector<std::string>& event_ids,
      bool get_prev_content = false) const override;
  [[nodiscard]] std::unordered_map<
      std::string,
      pcp::types::StateMap<pcp::events::EventPtr>>
  get_state_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override;
  [[nodiscard]] std::unordered_map<
      std::string,
      pcp::types::StateMap<std::string>>
  get_state_ids_for_events(
      const std::vector<std::string>& event_ids,
      const pcp::types::StateFilter& state_filter) const override;
  [[nodiscard]] std::optional<ServerAclEvaluator> get_server_acl_for_room(
      std::string_view room_id) const override;

 private:
  mutable std::mutex mutex_;
  std::unique_ptr<pcp::util::TestClock> owned_clock_;
  const pcp::util::Clock* clock_ = nullptr;
  std::atomic<bool> msc4354_enabled_{false};
  std::unordered_map<std::string, pcp::events::EventPtr> events_;
  std::unordered_map<std::string, pcp::types::StateMap<std::string>> event_state_ids_;
  std::unordered_map<std::string, AdminClientConfig> admin_configs_;
  std::unordered_set<std::string> server_admins_;
  std::unordered_map<std::string, std::unordered_set<std::string>> ignored_users_;
  std::unordered_map<std::string, bool> erased_users_;
  std::unordered_map<std::string, pcp::types::RetentionPolicy> retention_policies_;
  std::unordered_set<std::string> partial_state_rooms_;
  std::unordered_map<std::string, std::unordered_set<std::string>> room_hosts_;
  std::unordered_map<std::string, ServerAclEvaluator> room_acls_;
};

// Параметры серверной фильтрации событий в filter_events_for_server.
struct FilterEventsForServerOptions {
  // true -> включать отредактированную (pruned) версию скрытых событий; false -> исключать.
  bool redact = false;
  // true -> фильтровать события от стёртых пользователей (erased senders).
  bool filter_out_erased_senders = false;
  // true -> фильтровать удалённые события в комнатах с частичным состоянием (partial state).
  bool filter_out_remote_partial_state_events = false;
  // true -> дополнительно проверять m.room.server_acl комнаты для target_server_name.
  bool filter_by_server_acl = false;
};

// ============================================================================
// Основные функции фильтрации видимости (synapse/visibility.py)
// ============================================================================

// Фильтрует и при необходимости редактирует (для стёртых отправителей) события для клиента,
// возвращая их обёрнутыми в FilteredEvent с аннотацией членства пользователя (MSC4115).
// Полный перевод filter_and_transform_events_for_client из synapse/visibility.py.
[[nodiscard]] std::vector<FilteredEvent> filter_and_transform_events_for_client(
    const VisibilityStorage& storage,
    std::string_view user_id,
    const std::vector<pcp::events::EventPtr>& events,
    bool is_peeking = false,
    const std::unordered_set<std::string>& always_include_ids = {},
    bool filter_send_to_client = true);

// Удобная обёртка над filter_and_transform_events_for_client, возвращающая
// непосредственно отфильтрованный список событий (без обёртки FilteredEvent).
[[nodiscard]] std::vector<pcp::events::EventPtr> filter_events_for_client(
    const VisibilityStorage& storage,
    std::string_view user_id,
    const std::vector<pcp::events::EventPtr>& events,
    bool is_peeking = false,
    const std::unordered_set<std::string>& always_include_ids = {},
    bool filter_send_to_client = true);

// Определяет подмножество пользователей из user_ids, которым видимо событие event
// на момент его создания в контексте context (не проверяет стирание отправителя).
// Полный перевод filter_event_for_clients_with_state из synapse/visibility.py.
[[nodiscard]] std::set<std::string> filter_event_for_clients_with_state(
    const VisibilityStorage& storage,
    const std::vector<std::string>& user_ids,
    const pcp::events::EventPtr& event,
    const VisibilityEventContext& context,
    bool is_peeking = false,
    bool filter_send_to_client = true);

// Фильтрует последовательность событий для отправки удалённому серверу target_server_name
// с учётом пребывания сервера в комнате, history_visibility, членства пользователей сервера,
// MSC4354 sticky events, стёртых отправителей, partial-state комнат и (опционально) server ACL.
// Полный перевод filter_events_for_server из synapse/visibility.py.
[[nodiscard]] std::vector<pcp::events::EventPtr> filter_events_for_server(
    const VisibilityStorage& storage,
    const pcp::util::Clock& clock,
    std::string_view target_server_name,
    std::string_view local_server_name,
    const std::vector<pcp::events::EventPtr>& events,
    const FilterEventsForServerOptions& options);

// Перегрузка с явными булевыми флагами, соответствующая сигнатуре synapse/visibility.py.
[[nodiscard]] std::vector<pcp::events::EventPtr> filter_events_for_server(
    const VisibilityStorage& storage,
    const pcp::util::Clock& clock,
    std::string_view target_server_name,
    std::string_view local_server_name,
    const std::vector<pcp::events::EventPtr>& events,
    bool redact,
    bool filter_out_erased_senders,
    bool filter_out_remote_partial_state_events,
    bool filter_by_server_acl = false);

// ============================================================================
// Детальные правила проверки видимости (_check_* из synapse/visibility.py)
// ============================================================================

// Извлекает действующее значение history_visibility из карты состояния комнаты.
// При отсутствии события или неизвестном значении возвращает HistoryVisibility::SHARED.
[[nodiscard]] std::string get_effective_room_visibility_from_state(
    const pcp::types::StateMap<pcp::events::EventPtr>& state);

// Применяет клиентский предфильтр для события (Dummy, ignored non-state sender,
// m.room.aliases, retention max_lifetime для не-state событий).
[[nodiscard]] CheckFilterResult check_filter_send_to_client(
    const pcp::events::EventBase& event,
    const pcp::util::Clock& clock,
    const pcp::types::RetentionPolicy& retention_policy,
    bool sender_ignored);

// Проверяет, разрешено ли событие на основе мягкой history_visibility (WORLD_READABLE или
// SHARED при !is_peeking), включая граничные события m.room.history_visibility (минимум
// ограничительности между prev_content и новым значением).
[[nodiscard]] CheckVisibilityResult check_history_visibility(
    const pcp::events::EventBase& event,
    std::string_view visibility,
    bool is_peeking);

// Проверяет видимость события для пользователя на основе его членства и history_visibility,
// включая особые правила для собственного события m.room.member и prev_content.
[[nodiscard]] CheckMembershipResult check_membership(
    std::string_view user_id,
    const pcp::events::EventBase& event,
    std::string_view visibility,
    const pcp::types::StateMap<pcp::events::EventPtr>& state,
    bool is_peeking);

// Сводная проверка видимости события для пользователя по состоянию комнаты (аналог _check_visibility):
// объединяет get_effective_room_visibility_from_state, check_history_visibility и check_membership.
[[nodiscard]] CheckMembershipResult check_visibility(
    std::string_view user_id,
    const pcp::events::EventBase& event,
    const pcp::types::StateMap<pcp::events::EventPtr>& state,
    bool is_peeking = false);

// Полная проверка права клиента видеть конкретное событие с учётом предфильтра,
// always_include_ids, outlier-исключения (out-of-band membership), MSC4354 sticky events,
// history_visibility, членства и редактирования (prune_event) для стёртых отправителей.
// Возвращает nullptr (запрет), отредактированную копию или исходное событие.
[[nodiscard]] pcp::events::EventPtr check_client_allowed_to_see_event(
    std::string_view user_id,
    const pcp::events::EventPtr& event,
    const pcp::util::Clock& clock,
    bool msc4354_enabled,
    bool filter_send_to_client,
    bool is_peeking,
    const std::unordered_set<std::string>& always_include_ids,
    bool sender_ignored,
    const pcp::types::RetentionPolicy& retention_policy,
    const pcp::types::StateMap<pcp::events::EventPtr>* state,
    bool sender_erased);

}  // namespace pcp
