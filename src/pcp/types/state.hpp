#pragma once

// Фильтр состояния комнаты для запросов к БД и кэшам (перевод
// synapse/types/state.py из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/types/types.hpp"

#include <compare>
#include <cstddef>
#include <functional>
#include <initializer_list>
#include <map>
#include <optional>
#include <ostream>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::types {

// Фильтр, используемый при выборке состояния комнаты (StateFilter из synapse/types/state.py).
//
// Инвариант канонизации (поддерживается в конструкторе):
// - если include_others == true, из types удаляются все записи с wildcard (std::nullopt);
// - если include_others == false, из types удаляются все записи с пустым множеством ключей.
class StateFilter {
 public:
  // Множество конкретных state_key для типа события, либо std::nullopt для wildcard (все ключи).
  // Пустое множество при include_others == true означает явное исключение данного типа.
  using StateKeySet = std::optional<std::set<std::string>>;
  using TypesMap = std::map<std::string, StateKeySet>;
  using TypeStateKeyPair = std::pair<std::string, std::optional<std::string>>;

  StateFilter() = default;
  explicit StateFilter(TypesMap types, bool include_others = false);

  // Предопределённые синглтоны-фильтры.
  // all() — выбирает всё состояние комнаты.
  [[nodiscard]] static const StateFilter& all() noexcept;
  // all_non_member() — выбирает всё состояние, кроме событий m.room.member.
  [[nodiscard]] static const StateFilter& all_non_member() noexcept;
  // none() — пустой фильтр, ничего не выбирает.
  [[nodiscard]] static const StateFilter& none() noexcept;

  // Создаёт фильтр, выбирающий только указанные пары (event_type, state_key | nullopt).
  // state_key == std::nullopt означает wildcard (все state_key данного типа).
  [[nodiscard]] static StateFilter from_types(
      const std::vector<TypeStateKeyPair>& types);
  [[nodiscard]] static StateFilter from_types(
      std::initializer_list<TypeStateKeyPair> types);

  // Создаёт фильтр, выбирающий все не-member события + m.room.member для указанных пользователей.
  [[nodiscard]] static StateFilter from_lazy_load_member_list(
      const StrCollection& members);
  [[nodiscard]] static StateFilter from_lazy_load_member_list(
      const std::set<std::string>& members);
  [[nodiscard]] static StateFilter from_lazy_load_member_list(
      std::span<const std::string> members);

  // Создаёт канонизированный неизменяемый StateFilter из произвольного отображения.
  [[nodiscard]] static StateFilter freeze(
      TypesMap types, bool include_others = false);

  // Аксессоры (поддерживают как имена из Synapse, так и синонимы).
  [[nodiscard]] const TypesMap& types() const noexcept { return types_; }
  [[nodiscard]] const TypesMap& types_to_filter() const noexcept { return types_; }
  [[nodiscard]] bool include_others() const noexcept { return include_others_; }
  [[nodiscard]] bool include_other_types() const noexcept { return include_others_; }

  // Обратное преобразование к from_types(): возвращает список пар (type, state_key | nullopt).
  [[nodiscard]] std::vector<TypeStateKeyPair> to_types() const;

  // Возвращает надмножество фильтра, расширяя не-member wildcard до всех не-member событий
  // для эффективного заполнения кэшей состояния (DictionaryCache).
  [[nodiscard]] StateFilter return_expanded() const;

  // Формирует параметризованное SQL-условие WHERE и список строковых аргументов.
  // Возвращает {"", {}} для полного фильтра и {"1 = 2", {}} для пустого.
  [[nodiscard]] std::pair<std::string, std::vector<std::string>>
  make_sql_filter_clause() const;

  // Возвращает верхнюю границу числа записей, которые может вернуть фильтр,
  // или std::nullopt при наличии wildcard-условий.
  [[nodiscard]] std::optional<std::size_t> max_entries_returned() const;
  [[nodiscard]] std::optional<std::size_t> max_entries() const {
    return max_entries_returned();
  }

  // Возвращает копию state_dict, отфильтрованную данным StateFilter.
  template <typename T>
  [[nodiscard]] MutableStateMap<T> filter_state(const StateMap<T>& state_dict) const {
    if (is_full()) {
      return MutableStateMap<T>(state_dict.begin(), state_dict.end());
    }

    MutableStateMap<T> filtered;
    for (const auto& [k, v] : state_dict) {
      const auto& [typ, state_key] = k;
      const auto it = types_.find(typ);
      if (it != types_.end()) {
        const auto& state_keys = it->second;
        if (!state_keys.has_value() || state_keys->contains(state_key)) {
          filtered.emplace(k, v);
        }
      } else if (include_others_) {
        filtered.emplace(k, v);
      }
    }
    return filtered;
  }

  // Возвращает true, если фильтр выбирает абсолютно всё состояние.
  [[nodiscard]] bool is_full() const noexcept;

  // Возвращает true, если фильтр содержит wildcard (include_others или тип с nullopt).
  [[nodiscard]] bool has_wildcards() const noexcept;

  // Возвращает список конкретных пар (type, state_key) (без wildcard).
  [[nodiscard]] std::vector<StateKey> concrete_types() const;

  // Возвращает список типов событий, для которых задан wildcard по state_key.
  [[nodiscard]] std::vector<std::string> wildcard_types() const;

  // Разбивает фильтр на два: (member_filter, non_member_filter) для раздельных кэшей.
  [[nodiscard]] std::pair<StateFilter, StateFilter> get_member_split() const;

  // Вычисляет наименьшую аппроксимацию разности множеств (self - other).
  [[nodiscard]] StateFilter approx_difference(const StateFilter& other) const;

  // Проверяет, требуется ли дожидаться полного состояния (full state) для комнаты
  // с частичным состоянием. is_mine_id(user_id) возвращает true для локальных пользователей.
  [[nodiscard]] bool must_await_full_state(
      const std::function<bool(std::string_view)>& is_mine_id) const;

  // Проверяет, проходит ли ключ (type, state_key) через данный фильтр (аналог __contains__).
  [[nodiscard]] bool contains(const StateKey& key) const noexcept;
  [[nodiscard]] bool contains(
      std::string_view event_type, std::string_view state_key) const;

  // Возвращает true, если фильтр может сопоставить хотя бы одно событие (аналог __bool__).
  [[nodiscard]] explicit operator bool() const noexcept {
    return include_others_ || !types_.empty();
  }
  [[nodiscard]] bool empty() const noexcept { return !static_cast<bool>(*this); }

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static StateFilter from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const StateFilter& other) const = default;
  [[nodiscard]] std::strong_ordering operator<=>(
      const StateFilter& other) const = default;

 private:
  struct FourParts {
    bool is_all = false;
    std::set<std::string> excluded_types;
    std::set<std::string> wildcard_types;
    std::set<StateKey> concrete_keys;
  };

  [[nodiscard]] FourParts decompose_into_four_parts() const;
  [[nodiscard]] static StateFilter recompose_from_four_parts(
      bool all_part,
      const std::set<std::string>& minus_wildcards,
      const std::set<std::string>& plus_wildcards,
      const std::set<StateKey>& plus_state_keys);

  TypesMap types_;
  bool include_others_ = false;
};

std::ostream& operator<<(std::ostream& os, const StateFilter& filter);
void to_json(pcp::Json& j, const StateFilter& filter);
void from_json(const pcp::Json& j, StateFilter& filter);

}  // namespace pcp::types

namespace std {

template <>
struct hash<pcp::types::StateFilter> {
  std::size_t operator()(const pcp::types::StateFilter& filter) const noexcept;
};

}  // namespace std
