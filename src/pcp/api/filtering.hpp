#pragma once

// Фильтрация событий, комнат, присутствия и данных аккаунта Matrix
// (перевод synapse/api/filtering.py и rust/src/events/filter.rs
// из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"

#include <cstdint>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::api {

// ============================================================================
// JSON-схемы фильтров Matrix (synapse/api/filtering.py)
// ============================================================================

[[nodiscard]] const pcp::Json& filter_schema();
[[nodiscard]] const pcp::Json& room_filter_schema();
[[nodiscard]] const pcp::Json& room_event_filter_schema();
[[nodiscard]] const pcp::Json& user_id_array_schema();
[[nodiscard]] const pcp::Json& room_id_array_schema();
[[nodiscard]] const pcp::Json& user_filter_schema();

// Валидаторы форматов matrix_room_id и matrix_user_id (аналог FormatChecker).
[[nodiscard]] bool matrix_room_id_validator(std::string_view room_id) noexcept;
[[nodiscard]] bool matrix_room_id_validator(const pcp::Json& value) noexcept;
[[nodiscard]] bool matrix_user_id_validator(std::string_view user_id) noexcept;
[[nodiscard]] bool matrix_user_id_validator(const pcp::Json& value) noexcept;

// Сопоставление значения с шаблоном типа события (поддерживает суффикс '*').
[[nodiscard]] bool matches_wildcard(
    const std::optional<std::string>& actual_value,
    std::string_view filter_value) noexcept;
[[nodiscard]] bool matches_wildcard(
    std::string_view actual_value,
    std::string_view filter_value) noexcept;
inline bool matrix_room_id_validator(const char* room_id) noexcept {
  return room_id != nullptr ? matrix_room_id_validator(std::string_view(room_id)) : false;
}
inline bool matrix_user_id_validator(const char* user_id) noexcept {
  return user_id != nullptr ? matrix_user_id_validator(std::string_view(user_id)) : false;
}
inline bool matches_wildcard(const char* actual_value, const char* filter_value) noexcept {
  return actual_value != nullptr && filter_value != nullptr &&
         matches_wildcard(std::string_view(actual_value), std::string_view(filter_value));
}
inline bool matrix_room_id_validator(const std::string& room_id) noexcept {
  return matrix_room_id_validator(std::string_view(room_id));
}
inline bool matrix_user_id_validator(const std::string& user_id) noexcept {
  return matrix_user_id_validator(std::string_view(user_id));
}
inline bool matches_wildcard(const std::string& actual_value, std::string_view filter_value) noexcept {
  return matches_wildcard(std::string_view(actual_value), filter_value);
}
inline bool matches_wildcard(const std::string& actual_value, const std::string& filter_value) noexcept {
  return matches_wildcard(std::string_view(actual_value), std::string_view(filter_value));
}

// Валидация JSON-описаний фильтров Matrix согласно Draft-04 схемам Synapse.
// Выбрасывает SynapseError(400, ...) при любом нарушении схемы.
void validate_event_filter_json(
    const pcp::Json& filter_json, std::string_view path = "");
void validate_room_event_filter_json(
    const pcp::Json& filter_json, std::string_view path = "");
void validate_room_filter_json(
    const pcp::Json& filter_json, std::string_view path = "");
void check_valid_filter(const pcp::Json& user_filter_json);

// ============================================================================
// Типизированные конфигурации фильтров Matrix
// ============================================================================

// Базовый фильтр событий (FILTER_SCHEMA: presence, account_data).
struct EventFilter {
  std::optional<std::int64_t> limit;
  std::optional<std::vector<std::string>> senders;
  std::vector<std::string> not_senders;
  std::optional<std::vector<std::string>> types;
  std::vector<std::string> not_types;
  // MSC3874: фильтрация по типам связей (relations).
  std::optional<std::vector<std::string>> rel_types;
  std::vector<std::string> not_rel_types;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static EventFilter from_json(const pcp::Json& j);

  bool operator==(const EventFilter&) const = default;
};

// Фильтр событий комнаты (ROOM_EVENT_FILTER_SCHEMA: timeline, state, ephemeral, account_data).
struct RoomEventFilter {
  std::optional<std::int64_t> limit;
  std::optional<std::vector<std::string>> senders;
  std::vector<std::string> not_senders;
  std::optional<std::vector<std::string>> types;
  std::vector<std::string> not_types;
  std::optional<std::vector<std::string>> rooms;
  std::vector<std::string> not_rooms;
  std::optional<bool> contains_url;
  bool lazy_load_members = false;
  bool include_redundant_members = false;
  bool unread_thread_notifications = false;
  // MSC2326: метки событий.
  std::optional<std::vector<std::string>> labels;
  std::vector<std::string> not_labels;
  // MSC3440: фильтрация по связанным событиям.
  std::optional<std::vector<std::string>> related_by_senders;
  std::optional<std::vector<std::string>> related_by_rel_types;
  // MSC3874: фильтрация по rel_type самого события.
  std::optional<std::vector<std::string>> rel_types;
  std::vector<std::string> not_rel_types;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RoomEventFilter from_json(
      const pcp::Json& j,
      bool msc3773_enabled = false,
      bool msc3874_enabled = false);

  bool operator==(const RoomEventFilter&) const = default;
};

// Фильтр комнат (ROOM_FILTER_SCHEMA).
struct RoomFilter {
  std::optional<std::vector<std::string>> rooms;
  std::vector<std::string> not_rooms;
  bool include_leave = false;
  std::optional<RoomEventFilter> ephemeral;
  std::optional<RoomEventFilter> state;
  std::optional<RoomEventFilter> timeline;
  std::optional<RoomEventFilter> account_data;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RoomFilter from_json(
      const pcp::Json& j,
      bool msc3773_enabled = false,
      bool msc3874_enabled = false);

  bool operator==(const RoomFilter&) const = default;
};

// Конфигурация фильтрации состояния комнаты (StateFilter + lazy_load_members).
struct StateFilterConfig {
  // Отображение event_type -> множество state_key; std::nullopt означает «все state_key».
  std::map<std::string, std::optional<std::set<std::string>>> types;
  // Включать ли типы событий, не перечисленные в types.
  bool include_others = false;
  // Ленивая загрузка участников комнаты (lazy_load_members).
  bool lazy_load_members = false;
  // Включать ли избыточные события m.room.member при ленивой загрузке.
  bool include_redundant_members = false;

  // Канонизирует карту types согласно инвариантам StateFilter из synapse/types/state.py.
  void canonicalize();

  [[nodiscard]] static StateFilterConfig all(
      bool lazy_load_members = false, bool include_redundant_members = false);
  [[nodiscard]] static StateFilterConfig none(
      bool lazy_load_members = false, bool include_redundant_members = false);
  [[nodiscard]] static StateFilterConfig from_types(
      const std::vector<std::pair<std::string, std::optional<std::string>>>&
          type_list,
      bool lazy_load_members = false,
      bool include_redundant_members = false);

  [[nodiscard]] bool is_full() const noexcept;
  [[nodiscard]] bool matches_state_key(
      std::string_view event_type, std::string_view state_key) const;

  bool operator==(const StateFilterConfig&) const = default;
};

// ============================================================================
// Информация о связях и представлении события для фильтрации
// ============================================================================

// Извлечённая связь события (аналог _EventRelation / relation_from_event).
struct EventRelation {
  std::string parent_id;
  std::string rel_type;
  std::optional<std::string> aggregation_key;

  bool operator==(const EventRelation&) const = default;
};

// Извлекает m.relates_to из объекта content события.
[[nodiscard]] std::optional<EventRelation> extract_event_relation(
    const pcp::Json& content);

// Легковесное представление события комнаты/аккаунта для фильтрации без зависимости от pcp/types.
struct FilterableEvent {
  std::optional<std::string> event_id;
  std::optional<std::string> type;
  std::optional<std::string> sender;
  std::optional<std::string> room_id;
  std::optional<std::string> state_key;
  pcp::Json content = pcp::Json::object();
  std::optional<std::string> rel_type;
  bool is_room_event = true;

  [[nodiscard]] static FilterableEvent from_json(
      const pcp::Json& event_json, bool is_room_event = true);
  [[nodiscard]] pcp::Json to_json() const;

  bool operator==(const FilterableEvent&) const = default;
};

// Флаги конфигурации сервера, влияющие на разбор фильтров.
struct FilteringOptions {
  bool msc3773_enabled = false;
  bool msc3874_enabled = false;
  bool include_profile_updates_in_sync = false;
};

// Абстрактный интерфейс хранилища для исключения циклической зависимости от storage/.
class FilteringStoreInterface {
 public:
  virtual ~FilteringStoreInterface() = default;

  // Возвращает сохранённый JSON-фильтр пользователя по его идентификатору.
  virtual pcp::Json get_user_filter(
      const std::string& user_id, const std::string& filter_id) = 0;

  // Сохраняет новый JSON-фильтр пользователя и возвращает его числовой ID.
  virtual std::int64_t add_user_filter(
      const std::string& user_id, const pcp::Json& user_filter) = 0;

  // Возвращает множество event_id из переданного списка, имеющих связи,
  // удовлетворяющие related_by_senders и related_by_rel_types.
  virtual std::unordered_set<std::string> events_have_relations(
      const std::vector<std::string>& event_ids,
      const std::optional<std::vector<std::string>>& related_by_senders,
      const std::optional<std::vector<std::string>>& related_by_rel_types) = 0;
};

// ============================================================================
// Filter — одиночный фильтр событий/комнат (synapse.api.filtering.Filter)
// ============================================================================

class Filter {
 public:
  explicit Filter(
      pcp::Json filter_json = pcp::Json::object(),
      FilteringStoreInterface* store = nullptr,
      FilteringOptions options = {});

  [[nodiscard]] const pcp::Json& filter_json() const noexcept {
    return filter_json_;
  }
  [[nodiscard]] std::int64_t limit() const noexcept { return limit_; }
  [[nodiscard]] bool lazy_load_members() const noexcept {
    return lazy_load_members_;
  }
  [[nodiscard]] bool include_redundant_members() const noexcept {
    return include_redundant_members_;
  }
  [[nodiscard]] bool unread_thread_notifications() const noexcept {
    return unread_thread_notifications_;
  }

  [[nodiscard]] const std::optional<std::vector<std::string>>& types()
      const noexcept {
    return types_;
  }
  [[nodiscard]] const std::vector<std::string>& not_types() const noexcept {
    return not_types_;
  }
  [[nodiscard]] const std::optional<std::vector<std::string>>& rooms()
      const noexcept {
    return rooms_;
  }
  [[nodiscard]] const std::vector<std::string>& not_rooms() const noexcept {
    return not_rooms_;
  }
  [[nodiscard]] const std::optional<std::vector<std::string>>& senders()
      const noexcept {
    return senders_;
  }
  [[nodiscard]] const std::vector<std::string>& not_senders() const noexcept {
    return not_senders_;
  }
  [[nodiscard]] const std::optional<bool>& contains_url() const noexcept {
    return contains_url_;
  }
  [[nodiscard]] const std::optional<std::vector<std::string>>& labels()
      const noexcept {
    return labels_;
  }
  [[nodiscard]] const std::vector<std::string>& not_labels() const noexcept {
    return not_labels_;
  }
  [[nodiscard]] const std::optional<std::vector<std::string>>&
  related_by_senders() const noexcept {
    return related_by_senders_;
  }
  [[nodiscard]] const std::optional<std::vector<std::string>>&
  related_by_rel_types() const noexcept {
    return related_by_rel_types_;
  }
  [[nodiscard]] const std::optional<std::vector<std::string>>& rel_types()
      const noexcept {
    return rel_types_;
  }
  [[nodiscard]] const std::vector<std::string>& not_rel_types() const noexcept {
    return not_rel_types_;
  }

  [[nodiscard]] bool filters_all_types() const noexcept;
  [[nodiscard]] bool filters_all_senders() const noexcept;
  [[nodiscard]] bool filters_all_rooms() const noexcept;

  // Проверяет, удовлетворяет ли одно событие условиям фильтра (без проверки relations в БД).
  [[nodiscard]] bool check_event_matches(const UserPresenceState& event) const;
  [[nodiscard]] bool check_event_matches(const FilterableEvent& event) const;
  [[nodiscard]] bool check_event_matches(
      const pcp::Json& event_json, bool is_room_event = false) const;

  // Фильтрует коллекцию событий (включая проверку related_by_senders / related_by_rel_types).
  [[nodiscard]] std::vector<UserPresenceState> filter_events(
      const std::vector<UserPresenceState>& events) const;
  [[nodiscard]] std::vector<FilterableEvent> filter_events(
      const std::vector<FilterableEvent>& events) const;
  [[nodiscard]] std::vector<pcp::Json> filter_events(
      const std::vector<pcp::Json>& events, bool is_room_event = false) const;

  // Псевдонимы filter(...) для прямого соответствия Synapse Filter.filter().
  [[nodiscard]] std::vector<UserPresenceState> filter(
      const std::vector<UserPresenceState>& events) const {
    return filter_events(events);
  }
  [[nodiscard]] std::vector<FilterableEvent> filter(
      const std::vector<FilterableEvent>& events) const {
    return filter_events(events);
  }
  [[nodiscard]] std::vector<pcp::Json> filter(
      const std::vector<pcp::Json>& events, bool is_room_event = false) const {
    return filter_events(events, is_room_event);
  }

  // Применяет фильтр комнат (rooms / not_rooms) к набору room_id.
  [[nodiscard]] std::unordered_set<std::string> filter_rooms(
      const std::vector<std::string>& room_ids) const;
  [[nodiscard]] std::unordered_set<std::string> filter_rooms(
      const std::unordered_set<std::string>& room_ids) const;

  // Возвращает копию фильтра с добавленными room_ids в поле rooms.
  [[nodiscard]] Filter with_room_ids(
      const std::vector<std::string>& room_ids) const;

 private:
  [[nodiscard]] bool check_event_core(
      const std::optional<std::string>& room_id,
      const std::optional<std::string>& sender,
      const std::optional<std::string>& ev_type,
      const pcp::Json& content,
      const std::optional<std::string>& rel_type) const;

  [[nodiscard]] bool needs_relation_check() const noexcept;

  FilteringStoreInterface* store_ = nullptr;
  FilteringOptions options_{};
  pcp::Json filter_json_ = pcp::Json::object();

  std::int64_t limit_ = 10;
  bool lazy_load_members_ = false;
  bool include_redundant_members_ = false;
  bool unread_thread_notifications_ = false;

  std::optional<std::vector<std::string>> types_;
  std::vector<std::string> not_types_;

  std::optional<std::vector<std::string>> rooms_;
  std::vector<std::string> not_rooms_;

  std::optional<std::vector<std::string>> senders_;
  std::vector<std::string> not_senders_;

  std::optional<bool> contains_url_;

  std::optional<std::vector<std::string>> labels_;
  std::vector<std::string> not_labels_;

  std::optional<std::vector<std::string>> related_by_senders_;
  std::optional<std::vector<std::string>> related_by_rel_types_;

  std::optional<std::vector<std::string>> rel_types_;
  std::vector<std::string> not_rel_types_;
};

// ============================================================================
// FilterCollection — полный составной фильтр /sync (synapse.api.filtering.FilterCollection)
// ============================================================================

class FilterCollection {
 public:
  explicit FilterCollection(
      pcp::Json filter_json = pcp::Json::object(),
      FilteringStoreInterface* store = nullptr,
      FilteringOptions options = {});

  [[nodiscard]] const pcp::Json& get_filter_json() const noexcept {
    return filter_json_;
  }

  [[nodiscard]] std::int64_t timeline_limit() const noexcept {
    return room_timeline_filter_.limit();
  }
  [[nodiscard]] std::int64_t presence_limit() const noexcept {
    return presence_filter_.limit();
  }
  [[nodiscard]] std::int64_t ephemeral_limit() const noexcept {
    return room_ephemeral_filter_.limit();
  }

  [[nodiscard]] bool lazy_load_members() const noexcept {
    return room_state_filter_.lazy_load_members();
  }
  [[nodiscard]] bool include_redundant_members() const noexcept {
    return room_state_filter_.include_redundant_members();
  }
  [[nodiscard]] bool unread_thread_notifications() const noexcept {
    return room_timeline_filter_.unread_thread_notifications();
  }

  [[nodiscard]] bool include_leave() const noexcept { return include_leave_; }
  [[nodiscard]] const std::vector<std::string>& event_fields() const noexcept {
    return event_fields_;
  }
  [[nodiscard]] const std::string& event_format() const noexcept {
    return event_format_;
  }
  [[nodiscard]] const std::unordered_set<std::string>& profile_fields()
      const noexcept {
    return profile_fields_;
  }

  [[nodiscard]] const Filter& room_filter() const noexcept {
    return room_filter_;
  }
  [[nodiscard]] const Filter& room_timeline_filter() const noexcept {
    return room_timeline_filter_;
  }
  [[nodiscard]] const Filter& room_state_filter() const noexcept {
    return room_state_filter_;
  }
  [[nodiscard]] const Filter& room_ephemeral_filter() const noexcept {
    return room_ephemeral_filter_;
  }
  [[nodiscard]] const Filter& room_account_data_filter() const noexcept {
    return room_account_data_filter_;
  }
  [[nodiscard]] const Filter& presence_filter() const noexcept {
    return presence_filter_;
  }
  [[nodiscard]] const Filter& global_account_data_filter() const noexcept {
    return global_account_data_filter_;
  }

  // Строит конфигурацию StateFilterConfig на основе фильтра состояния комнаты.
  [[nodiscard]] StateFilterConfig state_filter_config() const;

  [[nodiscard]] std::vector<UserPresenceState> filter_presence(
      const std::vector<UserPresenceState>& presence_states) const;
  [[nodiscard]] std::vector<pcp::Json> filter_global_account_data(
      const std::vector<pcp::Json>& events) const;

  [[nodiscard]] std::vector<FilterableEvent> filter_room_state(
      const std::vector<FilterableEvent>& events) const;
  [[nodiscard]] std::vector<pcp::Json> filter_room_state(
      const std::vector<pcp::Json>& events) const;

  [[nodiscard]] std::vector<FilterableEvent> filter_room_timeline(
      const std::vector<FilterableEvent>& events) const;
  [[nodiscard]] std::vector<pcp::Json> filter_room_timeline(
      const std::vector<pcp::Json>& events) const;

  [[nodiscard]] std::vector<pcp::Json> filter_room_ephemeral(
      const std::vector<pcp::Json>& events) const;
  [[nodiscard]] std::vector<pcp::Json> filter_room_account_data(
      const std::vector<pcp::Json>& events) const;

  [[nodiscard]] std::unordered_set<std::string> filter_rooms(
      const std::vector<std::string>& room_ids) const;
  [[nodiscard]] std::unordered_set<std::string> filter_rooms(
      const std::unordered_set<std::string>& room_ids) const;

  [[nodiscard]] bool blocks_all_rooms() const noexcept;
  [[nodiscard]] bool blocks_all_presence() const noexcept;
  [[nodiscard]] bool blocks_all_global_account_data() const noexcept;
  [[nodiscard]] bool blocks_all_room_ephemeral() const noexcept;
  [[nodiscard]] bool blocks_all_room_account_data() const noexcept;
  [[nodiscard]] bool blocks_all_room_timeline() const noexcept;

  // Проецирует JSON события согласно event_fields (если список пуст — возвращает копию).
  [[nodiscard]] pcp::Json apply_event_fields(const pcp::Json& event_json) const;

  [[nodiscard]] std::string to_string() const;

 private:
  pcp::Json filter_json_ = pcp::Json::object();
  Filter room_filter_;
  Filter room_timeline_filter_;
  Filter room_state_filter_;
  Filter room_ephemeral_filter_;
  Filter room_account_data_filter_;
  Filter presence_filter_;
  Filter global_account_data_filter_;

  bool include_leave_ = false;
  std::vector<std::string> event_fields_;
  std::string event_format_ = "client";
  std::unordered_set<std::string> profile_fields_;
};

// ============================================================================
// Filtering — сервис управления фильтрами пользователей (synapse.api.filtering.Filtering)
// ============================================================================

class Filtering {
 public:
  explicit Filtering(
      FilteringStoreInterface* store = nullptr, FilteringOptions options = {});

  [[nodiscard]] const FilterCollection& default_filter_collection()
      const noexcept {
    return default_filter_collection_;
  }

  [[nodiscard]] FilterCollection get_user_filter(
      const std::string& user_id, const std::string& filter_id) const;
  [[nodiscard]] FilterCollection get_user_filter(
      const std::string& user_id, std::int64_t filter_id) const;

  std::int64_t add_user_filter(
      const std::string& user_id, const pcp::Json& user_filter) const;

  static void check_valid_filter(const pcp::Json& user_filter_json);

 private:
  FilteringStoreInterface* store_ = nullptr;
  FilteringOptions options_{};
  FilterCollection default_filter_collection_;
};

// ============================================================================
// Видимость события для удалённого сервера (перевод rust/src/events/filter.rs)
// ============================================================================

// Определяет, имеет ли целевой сервер (предполагается, что он сейчас в комнате)
// право видеть событие E с учётом стёртых отправителей, частичного состояния,
// sticky-событий, history_visibility и членств пользователей целевого сервера.
// Выбрасывает std::invalid_argument, если state_key в memberships не является
// корректным UserID или принадлежит другому домену.
[[nodiscard]] bool event_visible_to_server(
    std::string_view sender,
    std::string_view target_server_name,
    std::string_view history_visibility,
    bool sticky,
    const std::unordered_map<std::string, bool>& erased_senders,
    bool partial_state_invisible,
    const std::vector<std::pair<std::string, std::string>>& memberships);

}  // namespace pcp::api
