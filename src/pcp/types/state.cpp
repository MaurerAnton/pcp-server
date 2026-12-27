#include "pcp/types/state.hpp"

#include "pcp/api/errors.hpp"

namespace pcp::types {

StateFilter::StateFilter(TypesMap types, bool include_others)
    : include_others_(include_others) {
  if (include_others_) {
    // Канонизация: при include_others == true удаляем wildcard-записи (nullopt).
    for (auto& [k, v] : types) {
      if (v.has_value()) {
        types_.emplace(k, std::move(v));
      }
    }
  } else {
    // Канонизация: при include_others == false удаляем записи с пустым множеством ключей.
    for (auto& [k, v] : types) {
      if (!v.has_value() || !v->empty()) {
        types_.emplace(k, std::move(v));
      }
    }
  }
}

const StateFilter& StateFilter::all() noexcept {
  static const StateFilter kAll(TypesMap{}, true);
  return kAll;
}

const StateFilter& StateFilter::all_non_member() noexcept {
  static const StateFilter kAllNonMember(
      TypesMap{{std::string(pcp::api::EventTypes::Member), std::set<std::string>{}}},
      true);
  return kAllNonMember;
}

const StateFilter& StateFilter::none() noexcept {
  static const StateFilter kNone(TypesMap{}, false);
  return kNone;
}

StateFilter StateFilter::from_types(const std::vector<TypeStateKeyPair>& types) {
  TypesMap type_dict;
  for (const auto& [typ, state_key] : types) {
    const auto it = type_dict.find(typ);
    if (it != type_dict.end() && !it->second.has_value()) {
      // Уже задан wildcard для этого типа.
      continue;
    }

    if (!state_key.has_value()) {
      type_dict[typ] = std::nullopt;
      continue;
    }

    if (it == type_dict.end()) {
      type_dict.emplace(typ, std::set<std::string>{*state_key});
    } else {
      it->second->insert(*state_key);
    }
  }

  return StateFilter(std::move(type_dict), false);
}

StateFilter StateFilter::from_types(
    std::initializer_list<TypeStateKeyPair> types) {
  return from_types(std::vector<TypeStateKeyPair>(types.begin(), types.end()));
}

StateFilter StateFilter::from_lazy_load_member_list(const StrCollection& members) {
  return StateFilter(
      TypesMap{{std::string(pcp::api::EventTypes::Member),
                std::set<std::string>(members.begin(), members.end())}},
      true);
}

StateFilter StateFilter::from_lazy_load_member_list(
    const std::set<std::string>& members) {
  return StateFilter(
      TypesMap{{std::string(pcp::api::EventTypes::Member), members}}, true);
}

StateFilter StateFilter::from_lazy_load_member_list(
    std::span<const std::string> members) {
  return StateFilter(
      TypesMap{{std::string(pcp::api::EventTypes::Member),
                std::set<std::string>(members.begin(), members.end())}},
      true);
}

StateFilter StateFilter::freeze(TypesMap types, bool include_others) {
  return StateFilter(std::move(types), include_others);
}

std::vector<StateFilter::TypeStateKeyPair> StateFilter::to_types() const {
  std::vector<TypeStateKeyPair> result;
  for (const auto& [event_type, state_keys] : types_) {
    if (!state_keys.has_value()) {
      result.emplace_back(event_type, std::nullopt);
    } else {
      for (const auto& state_key : *state_keys) {
        result.emplace_back(event_type, state_key);
      }
    }
  }
  return result;
}

StateFilter StateFilter::return_expanded() const {
  if (is_full()) {
    return *this;
  }

  if (!has_wildcards()) {
    return *this;
  }

  const std::string member_type(pcp::api::EventTypes::Member);
  const auto member_it = types_.find(member_type);
  const bool get_all_members = (member_it != types_.end())
                                   ? !member_it->second.has_value()
                                   : include_others_;

  bool has_non_member_wildcard = include_others_;
  if (!has_non_member_wildcard) {
    for (const auto& [t, state_keys] : types_) {
      if (t != member_type && !state_keys.has_value()) {
        has_non_member_wildcard = true;
        break;
      }
    }
  }

  if (!has_non_member_wildcard) {
    return *this;
  }

  if (get_all_members) {
    return StateFilter::all();
  }
  if (member_it != types_.end()) {
    return StateFilter(TypesMap{{member_type, member_it->second}}, true);
  }
  return StateFilter::all_non_member();
}

std::pair<std::string, std::vector<std::string>>
StateFilter::make_sql_filter_clause() const {
  if (is_full()) {
    return {"", {}};
  }

  if (!include_others_ && types_.empty()) {
    return {"1 = 2", {}};
  }

  std::vector<std::string> clauses;
  std::vector<std::string> where_args;

  for (const auto& [etype, state_keys] : types_) {
    if (!state_keys.has_value()) {
      clauses.emplace_back("(type = ?)");
      where_args.push_back(etype);
      continue;
    }

    for (const auto& state_key : *state_keys) {
      clauses.emplace_back("(type = ? AND state_key = ?)");
      where_args.push_back(etype);
      where_args.push_back(state_key);
    }
  }

  std::string where_clause;
  for (std::size_t i = 0; i < clauses.size(); ++i) {
    if (i > 0) {
      where_clause += " OR ";
    }
    where_clause += clauses[i];
  }

  if (include_others_) {
    if (!where_clause.empty()) {
      where_clause += " OR ";
    }
    where_clause += "type NOT IN (";
    bool first = true;
    for (const auto& [etype, state_keys] : types_) {
      (void)state_keys;
      if (!first) {
        where_clause.push_back(',');
      }
      first = false;
      where_clause.push_back('?');
      where_args.push_back(etype);
    }
    where_clause.push_back(')');
  }

  return {std::move(where_clause), std::move(where_args)};
}

std::optional<std::size_t> StateFilter::max_entries_returned() const {
  if (has_wildcards()) {
    return std::nullopt;
  }
  return concrete_types().size();
}

bool StateFilter::is_full() const noexcept {
  return include_others_ && types_.empty();
}

bool StateFilter::has_wildcards() const noexcept {
  if (include_others_) {
    return true;
  }
  for (const auto& [t, state_keys] : types_) {
    (void)t;
    if (!state_keys.has_value()) {
      return true;
    }
  }
  return false;
}

std::vector<StateKey> StateFilter::concrete_types() const {
  std::vector<StateKey> result;
  for (const auto& [t, state_keys] : types_) {
    if (state_keys.has_value()) {
      for (const auto& s : *state_keys) {
        result.emplace_back(t, s);
      }
    }
  }
  return result;
}

std::vector<std::string> StateFilter::wildcard_types() const {
  std::vector<std::string> result;
  for (const auto& [t, state_keys] : types_) {
    if (!state_keys.has_value()) {
      result.push_back(t);
    }
  }
  return result;
}

std::pair<StateFilter, StateFilter> StateFilter::get_member_split() const {
  const std::string member_type(pcp::api::EventTypes::Member);
  StateFilter member_filter;

  const auto member_it = types_.find(member_type);
  if (member_it != types_.end()) {
    if (!member_it->second.has_value()) {
      member_filter = StateFilter::all();
    } else {
      member_filter = StateFilter(TypesMap{{member_type, member_it->second}}, false);
    }
  } else if (include_others_) {
    member_filter = StateFilter::all();
  } else {
    member_filter = StateFilter::none();
  }

  TypesMap non_member_types;
  for (const auto& [k, v] : types_) {
    if (k != member_type) {
      non_member_types.emplace(k, v);
    }
  }
  StateFilter non_member_filter(std::move(non_member_types), include_others_);

  return {std::move(member_filter), std::move(non_member_filter)};
}

StateFilter::FourParts StateFilter::decompose_into_four_parts() const {
  FourParts parts;
  parts.is_all = include_others_;
  if (include_others_) {
    for (const auto& [t, s] : types_) {
      (void)s;
      parts.excluded_types.insert(t);
    }
  }
  for (const auto& [t, s] : types_) {
    if (!s.has_value()) {
      parts.wildcard_types.insert(t);
    } else {
      for (const auto& sk : *s) {
        parts.concrete_keys.emplace(t, sk);
      }
    }
  }
  return parts;
}

StateFilter StateFilter::recompose_from_four_parts(
    bool all_part,
    const std::set<std::string>& minus_wildcards,
    const std::set<std::string>& plus_wildcards,
    const std::set<StateKey>& plus_state_keys) {
  TypesMap new_types;

  // Если начинаем со всего состояния, исключённые типы задаются пустым множеством.
  if (all_part) {
    for (const auto& state_type : minus_wildcards) {
      new_types[state_type] = std::set<std::string>{};
    }
  }

  // Добавляем типы-wildcard (перекрывают исключения из minus_wildcards).
  for (const auto& state_type : plus_wildcards) {
    new_types[state_type] = std::nullopt;
  }

  // Добавляем конкретные пары (state_type, state_key).
  for (const auto& [state_type, state_key] : plus_state_keys) {
    const auto it = new_types.find(state_type);
    if (it != new_types.end()) {
      if (it->second.has_value()) {
        it->second->insert(state_key);
      }
    } else if (!all_part) {
      // Не добавляем, если тип уже целиком включён через include_others,
      // иначе это сузит область действия фильтра.
      new_types.emplace(state_type, std::set<std::string>{state_key});
    }
  }

  return StateFilter::freeze(std::move(new_types), all_part);
}

StateFilter StateFilter::approx_difference(const StateFilter& other) const {
  const FourParts self_parts = decompose_into_four_parts();
  const FourParts other_parts = other.decompose_into_four_parts();

  bool new_all = self_parts.is_all;

  // new_excludes = self_excludes | other_wildcards
  std::set<std::string> new_excludes = self_parts.excluded_types;
  new_excludes.insert(
      other_parts.wildcard_types.begin(), other_parts.wildcard_types.end());

  // new_wildcards = self_wildcards - other_wildcards
  std::set<std::string> new_wildcards;
  for (const auto& w : self_parts.wildcard_types) {
    if (!other_parts.wildcard_types.contains(w)) {
      new_wildcards.insert(w);
    }
  }

  // new_concrete_keys = {k in self_concrete_keys | k.first not in other_wildcards} - other_concrete_keys
  std::set<StateKey> new_concrete_keys;
  for (const auto& k : self_parts.concrete_keys) {
    if (!other_parts.wildcard_types.contains(k.first) &&
        !other_parts.concrete_keys.contains(k)) {
      new_concrete_keys.insert(k);
    }
  }

  if (other_parts.is_all) {
    if (self_parts.is_all) {
      // Добавляем в wildcards все типы, исключённые в other, но не исключённые в self.
      for (const auto& t : other_parts.excluded_types) {
        if (!self_parts.excluded_types.contains(t)) {
          new_wildcards.insert(t);
        }
      }
    }

    new_all = false;
    new_excludes.clear();

    // Оставляем только типы, входящие в other_excludes.
    std::set<std::string> filtered_wildcards;
    for (const auto& w : new_wildcards) {
      if (other_parts.excluded_types.contains(w)) {
        filtered_wildcards.insert(w);
      }
    }
    new_wildcards = std::move(filtered_wildcards);

    std::set<StateKey> filtered_concrete;
    for (const auto& k : new_concrete_keys) {
      if (other_parts.excluded_types.contains(k.first)) {
        filtered_concrete.insert(k);
      }
    }
    new_concrete_keys = std::move(filtered_concrete);
  }

  return recompose_from_four_parts(
      new_all, new_excludes, new_wildcards, new_concrete_keys);
}

bool StateFilter::must_await_full_state(
    const std::function<bool(std::string_view)>& is_mine_id) const {
  const std::string member_type(pcp::api::EventTypes::Member);
  const auto it = types_.find(member_type);
  if (it == types_.end()) {
    return include_others_;
  }

  const auto& member_state_keys = it->second;
  if (!member_state_keys.has_value()) {
    return true;
  }

  for (const auto& state_key : *member_state_keys) {
    if (!is_mine_id(state_key)) {
      return true;
    }
  }

  return false;
}

bool StateFilter::contains(const StateKey& key) const noexcept {
  const auto it = types_.find(key.first);
  if (it != types_.end()) {
    return !it->second.has_value() || it->second->contains(key.second);
  }
  return include_others_;
}

bool StateFilter::contains(
    std::string_view event_type, std::string_view state_key) const {
  const auto it = types_.find(std::string(event_type));
  if (it != types_.end()) {
    if (!it->second.has_value() || it->second->contains(std::string(state_key))) {
      return true;
    }
    return false;
  }
  return include_others_;
}

pcp::Json StateFilter::to_json() const {
  pcp::Json types_obj = pcp::Json::object();
  for (const auto& [event_type, state_keys] : types_) {
    if (!state_keys.has_value()) {
      types_obj[event_type] = nullptr;
    } else {
      types_obj[event_type] =
          std::vector<std::string>(state_keys->begin(), state_keys->end());
    }
  }
  return pcp::Json{
      {"types", std::move(types_obj)},
      {"include_others", include_others_},
  };
}

StateFilter StateFilter::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "StateFilter must be a JSON object",
        pcp::api::Codes::INVALID_PARAM);
  }
  bool include_others = false;
  if (auto it = j.find("include_others"); it != j.end() && !it->is_null()) {
    if (!it->is_boolean()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "StateFilter 'include_others' must be boolean",
          pcp::api::Codes::INVALID_PARAM);
    }
    include_others = it->get<bool>();
  }

  TypesMap types;
  if (auto it = j.find("types"); it != j.end() && !it->is_null()) {
    if (!it->is_object()) {
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_REQUEST,
          "StateFilter 'types' must be an object",
          pcp::api::Codes::INVALID_PARAM);
    }
    for (auto entry = it->begin(); entry != it->end(); ++entry) {
      if (entry.value().is_null()) {
        types.emplace(entry.key(), std::nullopt);
      } else if (entry.value().is_array()) {
        std::set<std::string> keys;
        for (const auto& sk : entry.value()) {
          keys.insert(sk.get<std::string>());
        }
        types.emplace(entry.key(), std::move(keys));
      } else {
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_REQUEST,
            "StateFilter type entry must be null or list of strings",
            pcp::api::Codes::INVALID_PARAM);
      }
    }
  }

  return StateFilter(std::move(types), include_others);
}

std::ostream& operator<<(std::ostream& os, const StateFilter& filter) {
  return os << "StateFilter(" << filter.to_json().dump() << ")";
}

void to_json(pcp::Json& j, const StateFilter& filter) {
  j = filter.to_json();
}

void from_json(const pcp::Json& j, StateFilter& filter) {
  filter = StateFilter::from_json(j);
}

}  // namespace pcp::types

namespace std {

std::size_t hash<pcp::types::StateFilter>::operator()(
    const pcp::types::StateFilter& filter) const noexcept {
  auto combine = [](std::size_t& seed, std::size_t v) noexcept {
    seed ^= v + 0x9e3779b97f4a7c15ULL + (seed << 6) + (seed >> 2);
  };
  std::size_t h = std::hash<bool>{}(filter.include_others());
  for (const auto& [typ, keys] : filter.types()) {
    combine(h, std::hash<std::string>{}(typ));
    combine(h, std::hash<bool>{}(keys.has_value()));
    if (keys.has_value()) {
      for (const auto& sk : *keys) {
        combine(h, std::hash<std::string>{}(sk));
      }
    }
  }
  return h;
}

}  // namespace std
