#include "pcp/visibility.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/stringutils.hpp"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp {

namespace {

std::shared_ptr<pcp::logging::Logger> visibility_logger() {
  static auto log = pcp::logging::get_logger("synapse.visibility");
  return log;
}

std::shared_ptr<pcp::logging::Logger> filtered_event_logger() {
  static auto log = pcp::logging::get_logger("synapse.visibility.filtered_event_debug");
  return log;
}

std::string ascii_to_lower(std::string_view input) {
  std::string out;
  out.reserve(input.size());
  for (const unsigned char ch : input) {
    if (ch >= 'A' && ch <= 'Z') {
      out.push_back(static_cast<char>(ch - 'A' + 'a'));
    } else {
      out.push_back(static_cast<char>(ch));
    }
  }
  return out;
}

// Проверяет, что строка состоит из ASCII-байтов и не содержит подстановок '*' и '?'.
bool is_plain_ascii_acl_literal(std::string_view s) noexcept {
  for (const unsigned char ch : s) {
    if (ch > 0x7Fu || ch == '*' || ch == '?') {
      return false;
    }
  }
  return true;
}

// Строгая проверка IPv4-литерала a.b.c.d (соответствует Rust std::net::Ipv4Addr::from_str:
// ровно 4 десятичных октета 0..255 без ведущих нулей, пробелов и знаков).
bool is_strict_ipv4_literal(std::string_view s) noexcept {
  if (s.empty() || s.size() > 15) {
    return false;
  }
  std::size_t pos = 0;
  for (int octet = 0; octet < 4; ++octet) {
    if (octet > 0) {
      if (pos >= s.size() || s[pos] != '.') {
        return false;
      }
      ++pos;
    }
    if (pos >= s.size() || s[pos] < '0' || s[pos] > '9') {
      return false;
    }
    const std::size_t start = pos;
    int value = 0;
    while (pos < s.size() && s[pos] >= '0' && s[pos] <= '9') {
      value = value * 10 + (s[pos] - '0');
      if (value > 255) {
        return false;
      }
      ++pos;
    }
    const std::size_t digits = pos - start;
    // Запрещаем ведущие нули в многозначных октетах (как в Rust Ipv4Addr::from_str).
    if (digits > 1 && s[start] == '0') {
      return false;
    }
  }
  return pos == s.size();
}

// Возвращает индекс значения в VISIBILITY_PRIORITY или VISIBILITY_PRIORITY.size(), если не найдено.
std::size_t visibility_priority_index(std::string_view value) noexcept {
  for (std::size_t i = 0; i < VISIBILITY_PRIORITY.size(); ++i) {
    if (VISIBILITY_PRIORITY[i] == value) {
      return i;
    }
  }
  return VISIBILITY_PRIORITY.size();
}

bool is_known_visibility(std::string_view value) noexcept {
  return visibility_priority_index(value) < VISIBILITY_PRIORITY.size();
}

// Возвращает индекс значения в MEMBERSHIP_PRIORITY или MEMBERSHIP_PRIORITY.size(), если не найдено.
std::size_t membership_priority_index(std::string_view value) noexcept {
  for (std::size_t i = 0; i < MEMBERSHIP_PRIORITY.size(); ++i) {
    if (MEMBERSHIP_PRIORITY[i] == value) {
      return i;
    }
  }
  return MEMBERSHIP_PRIORITY.size();
}

bool is_known_membership(std::string_view value) noexcept {
  return membership_priority_index(value) < MEMBERSHIP_PRIORITY.size();
}

// Форматирует список event_id для отладочного логирования фильтрации.
std::string format_event_ids(const std::vector<pcp::events::EventPtr>& events) {
  std::ostringstream oss;
  oss << '[';
  bool first = true;
  for (const auto& ev : events) {
    if (ev == nullptr) {
      continue;
    }
    if (!first) {
      oss << ", ";
    }
    first = false;
    oss << '\'' << ev->event_id() << '\'';
  }
  oss << ']';
  return oss.str();
}

// Извлекает хост без части :port для проверки ServerAclEvaluator.
std::string extract_acl_host(std::string_view server_name) {
  try {
    return pcp::util::parse_server_name(server_name).first;
  } catch (const std::exception&) {
    return std::string(server_name);
  }
}

// Вспомогательная выборка StateMap<EventPtr> из VisibilityEventContext (перевод _get_state_map).
pcp::types::StateMap<pcp::events::EventPtr> get_state_map_from_context(
    const VisibilityStorage& storage,
    const pcp::events::EventPtr& event,
    const VisibilityEventContext& context,
    const pcp::types::StateFilter& state_filter) {
  const pcp::types::StateMap<std::string> state_map =
      context.get_prev_state_ids(state_filter);

  std::vector<std::string> event_ids;
  event_ids.reserve(state_map.size());
  for (const auto& entry : state_map) {
    event_ids.push_back(entry.second);
  }

  const auto event_map =
      event_ids.empty()
          ? std::unordered_map<std::string, pcp::events::EventPtr>{}
          : storage.get_events(event_ids, false);

  pcp::types::StateMap<pcp::events::EventPtr> updated_state_map;
  for (const auto& [state_key, event_id] : state_map) {
    if (const auto it = event_map.find(event_id);
        it != event_map.end() && it->second != nullptr) {
      updated_state_map.emplace(state_key, it->second);
    }
  }

  // Если проверяемое событие само является state-событием, включаем его в карту состояния,
  // поскольку оно могло ещё не быть сохранено в БД.
  if (event != nullptr && event->is_state()) {
    updated_state_map[pcp::types::StateKey{event->type(), event->require_state_key()}] = event;
  }

  return updated_state_map;
}

// Извлекает карту event_id -> history_visibility для последовательности событий
// (перевод _event_to_history_vis из synapse/visibility.py).
std::unordered_map<std::string, std::string> event_to_history_vis_map(
    const VisibilityStorage& storage,
    const std::vector<pcp::events::EventPtr>& events) {
  std::vector<std::string> non_outlier_ids;
  non_outlier_ids.reserve(events.size());
  std::unordered_set<std::string> seen_non_outliers;
  for (const auto& ev : events) {
    if (ev != nullptr && !ev->internal_metadata().is_outlier()) {
      if (seen_non_outliers.insert(ev->event_id()).second) {
        non_outlier_ids.push_back(ev->event_id());
      }
    }
  }

  const auto hist_filter = pcp::types::StateFilter::from_types({
      {std::string(pcp::api::EventTypes::RoomHistoryVisibility), std::string("")},
  });

  const auto event_to_state_ids =
      non_outlier_ids.empty()
          ? std::unordered_map<std::string, pcp::types::StateMap<std::string>>{}
          : storage.get_state_ids_for_events(non_outlier_ids, hist_filter);

  std::vector<std::string> visibility_ids;
  std::unordered_set<std::string> seen_vis_ids;
  const auto& hist_key = history_visibility_state_key();
  for (const auto& entry : event_to_state_ids) {
    const auto& state_ids = entry.second;
    if (const auto it = state_ids.find(hist_key);
        it != state_ids.end() && !it->second.empty()) {
      if (seen_vis_ids.insert(it->second).second) {
        visibility_ids.push_back(it->second);
      }
    }
  }

  const auto vis_events =
      visibility_ids.empty()
          ? std::unordered_map<std::string, pcp::events::EventPtr>{}
          : storage.get_events(visibility_ids, false);

  std::unordered_map<std::string, std::string> result;
  result.reserve(events.size());

  for (const auto& ev : events) {
    if (ev == nullptr) {
      continue;
    }
    std::string vis(pcp::api::HistoryVisibility::SHARED);

    std::optional<std::string> visibility_id;
    if (const auto st_it = event_to_state_ids.find(ev->event_id());
        st_it != event_to_state_ids.end()) {
      if (const auto k_it = st_it->second.find(hist_key);
          k_it != st_it->second.end() && !k_it->second.empty()) {
        visibility_id = k_it->second;
      }
    }

    if (visibility_id.has_value()) {
      if (const auto ve_it = vis_events.find(*visibility_id);
          ve_it != vis_events.end() && ve_it->second != nullptr &&
          ve_it->second->content().is_object()) {
        if (const auto hv_it = ve_it->second->content().find("history_visibility");
            hv_it != ve_it->second->content().end()) {
          if (!hv_it->is_string()) {
            throw std::invalid_argument(
                "history_visibility field in event " + *visibility_id + " is not a string");
          }
          vis = hv_it->get<std::string>();
        }
      }
    }

    result[ev->event_id()] = std::move(vis);
  }

  return result;
}

// Извлекает для каждого события карту членств пользователей, принадлежащих server_name
// (перевод _event_to_memberships из synapse/visibility.py).
std::unordered_map<std::string, pcp::types::StateMap<std::pair<std::string, std::string>>>
event_to_memberships_map(
    const VisibilityStorage& storage,
    const std::vector<pcp::events::EventPtr>& events,
    std::string_view server_name) {
  if (events.empty()) {
    return {};
  }

  std::vector<std::string> event_ids;
  event_ids.reserve(events.size());
  std::unordered_set<std::string> seen_ids;
  for (const auto& ev : events) {
    if (ev != nullptr && seen_ids.insert(ev->event_id()).second) {
      event_ids.push_back(ev->event_id());
    }
  }
  if (event_ids.empty()) {
    return {};
  }

  const auto member_filter = pcp::types::StateFilter::from_types({
      {std::string(pcp::api::EventTypes::Member), std::nullopt},
  });

  const auto event_to_state_ids =
      storage.get_state_ids_for_events(event_ids, member_filter);

  // Сначала дедуплицируем inner_event_id -> state_key и отбираем только домен server_name.
  std::unordered_map<std::string, pcp::types::StateKey> event_id_to_state_key;
  for (const auto& entry : event_to_state_ids) {
    for (const auto& [key, inner_eid] : entry.second) {
      event_id_to_state_key.emplace(inner_eid, key);
    }
  }

  const auto include_state_key = [server_name](std::string_view state_key) noexcept -> bool {
    const std::size_t idx = state_key.find(':');
    if (idx == std::string_view::npos) {
      return false;
    }
    return state_key.substr(idx + 1) == server_name;
  };

  std::vector<std::string> target_member_event_ids;
  for (const auto& [inner_eid, key] : event_id_to_state_key) {
    if (include_state_key(key.second)) {
      target_member_event_ids.push_back(inner_eid);
    }
  }

  const auto event_map =
      target_member_event_ids.empty()
          ? std::unordered_map<std::string, pcp::events::EventPtr>{}
          : storage.get_events(target_member_event_ids, false);

  std::unordered_map<std::string, pcp::types::StateMap<std::pair<std::string, std::string>>>
      result;
  result.reserve(event_to_state_ids.size());

  for (const auto& [e_id, key_to_eid] : event_to_state_ids) {
    pcp::types::StateMap<std::pair<std::string, std::string>> server_memberships;
    for (const auto& [key, inner_eid] : key_to_eid) {
      const auto ev_it = event_map.find(inner_eid);
      if (ev_it == event_map.end() || ev_it->second == nullptr || !ev_it->second->is_state()) {
        continue;
      }
      const auto& member_ev = ev_it->second;
      server_memberships.emplace(
          key,
          std::make_pair(
              member_ev->require_state_key(),
              member_ev->membership().value_or(std::string{})));
    }
    result.emplace(e_id, std::move(server_memberships));
  }

  return result;
}

}  // namespace

// ============================================================================
// Ключи, AdminClientConfig, FilteredEvent
// ============================================================================

const pcp::types::StateKey& history_visibility_state_key() {
  static const pcp::types::StateKey kHistoryVisKey{
      std::string(pcp::api::EventTypes::RoomHistoryVisibility), ""};
  return kHistoryVisKey;
}

AdminClientConfig AdminClientConfig::from_account_data(
    const std::optional<pcp::Json>& account_data) {
  AdminClientConfig cfg;
  if (!account_data.has_value() || !account_data->is_object()) {
    return cfg;
  }

  if (const auto it = account_data->find("return_soft_failed_events");
      it != account_data->end() && it->is_boolean()) {
    cfg.return_soft_failed_events = it->get<bool>();
  }

  if (const auto it = account_data->find("return_policy_server_spammy_events");
      it != account_data->end() && it->is_boolean()) {
    cfg.return_policy_server_spammy_events = it->get<bool>();
  } else {
    cfg.return_policy_server_spammy_events = cfg.return_soft_failed_events;
  }

  return cfg;
}

FilteredEvent FilteredEvent::state(pcp::events::EventPtr event) {
  if (event == nullptr || !event->is_state()) {
    throw std::invalid_argument(
        "FilteredEvent::state() called with non-state event " +
        (event != nullptr ? event->event_id() : std::string("<null>")));
  }
  return FilteredEvent{std::move(event), std::nullopt};
}

FilteredEvent FilteredEvent::admin_override(pcp::events::EventPtr event) {
  return FilteredEvent{std::move(event), std::nullopt};
}

// ============================================================================
// ServerAclEvaluator (перевод rust/src/acl/mod.rs и state.py)
// ============================================================================

ServerAclEvaluator::AclList ServerAclEvaluator::AclList::build(
    const std::vector<std::string>& entries) {
  AclList list;
  for (const auto& entry : entries) {
    if (entry == "*") {
      // "*" совпадает со всеми серверами.
      list.all = true;
    } else if (is_plain_ascii_acl_literal(entry)) {
      // Обычное доменное имя без wildcards — быстрый поиск в хеш-множестве.
      list.exact.insert(ascii_to_lower(entry));
    } else if (entry.size() > 1 && entry[0] == '*' &&
               is_plain_ascii_acl_literal(std::string_view(entry).substr(1))) {
      // Шаблон "*domain" — проверка суффикса (ведущая '*' может совпадать и с пустой строкой).
      list.suffix.push_back(ascii_to_lower(std::string_view(entry).substr(1)));
    } else {
      // Все остальные glob-шаблоны компилируются в регистронезависимые регулярные выражения.
      list.globs.push_back(
          pcp::util::glob_to_regex(entry, pcp::util::GlobMatchType::Whole, true));
    }
  }
  return list;
}

bool ServerAclEvaluator::AclList::matches(std::string_view server_name) const {
  if (all) {
    return true;
  }

  const std::string lowercased = ascii_to_lower(server_name);
  if (exact.contains(lowercased)) {
    return true;
  }

  for (const auto& sfx : suffix) {
    if (lowercased.ends_with(sfx)) {
      return true;
    }
  }

  for (const auto& glob : globs) {
    if (std::regex_match(server_name.begin(), server_name.end(), glob)) {
      return true;
    }
  }

  return false;
}

ServerAclEvaluator::ServerAclEvaluator(
    bool allow_ip_literals,
    const std::vector<std::string>& allow,
    const std::vector<std::string>& deny)
    : allow_ip_literals_(allow_ip_literals),
      allow_(AclList::build(allow)),
      deny_(AclList::build(deny)) {}

bool ServerAclEvaluator::server_matches_acl_event(std::string_view server_name) const {
  // 1. Проверка запрета IP-литералов (IPv6 начинается с '[', IPv4 — строгий dotted-quad).
  if (!allow_ip_literals_) {
    if (!server_name.empty() && server_name.front() == '[') {
      return false;
    }
    if (is_strict_ipv4_literal(server_name)) {
      return false;
    }
  }

  // 2. Проверка списка запрета (deny имеет приоритет над allow).
  if (deny_.matches(server_name)) {
    return false;
  }

  // 3. Проверка списка разрешения (allow).
  if (allow_.matches(server_name)) {
    return true;
  }

  // 4. Всё остальное отклоняется по умолчанию.
  return false;
}

ServerAclEvaluator server_acl_evaluator_from_event(const pcp::events::EventBase& acl_event) {
  auto log = visibility_logger();
  const pcp::Json& content = acl_event.content();

  bool allow_ip_literals = true;
  std::vector<std::string> deny;
  std::vector<std::string> allow;

  if (content.is_object()) {
    if (const auto ip_it = content.find("allow_ip_literals"); ip_it != content.end()) {
      if (ip_it->is_boolean()) {
        allow_ip_literals = ip_it->get<bool>();
      } else {
        log->warning("Ignoring non-bool allow_ip_literals flag");
      }
    }

    if (const auto deny_it = content.find("deny"); deny_it != content.end()) {
      if (deny_it->is_array()) {
        deny.reserve(deny_it->size());
        for (const auto& entry : *deny_it) {
          if (entry.is_string()) {
            deny.push_back(entry.get<std::string>());
          }
        }
      } else {
        log->warning("Ignoring non-list deny ACL " + deny_it->dump());
      }
    }

    if (const auto allow_it = content.find("allow"); allow_it != content.end()) {
      if (allow_it->is_array()) {
        allow.reserve(allow_it->size());
        for (const auto& entry : *allow_it) {
          if (entry.is_string()) {
            allow.push_back(entry.get<std::string>());
          }
        }
      } else {
        log->warning("Ignoring non-list allow ACL " + allow_it->dump());
      }
    }
  }

  return ServerAclEvaluator(allow_ip_literals, allow, deny);
}

void check_server_matches_acl(
    const ServerAclEvaluator& evaluator,
    std::string_view server_name) {
  const std::string host = extract_acl_host(server_name);
  if (!evaluator.server_matches_acl_event(host)) {
    throw pcp::api::AuthError(
        pcp::api::HttpStatus::FORBIDDEN, "Server is banned from room");
  }
}

std::vector<pcp::events::EventPtr> filter_events_by_server_acl(
    const std::vector<pcp::events::EventPtr>& events,
    const ServerAclEvaluator& evaluator,
    bool redact) {
  std::vector<pcp::events::EventPtr> result;
  result.reserve(events.size());

  for (const auto& ev : events) {
    if (ev == nullptr) {
      continue;
    }
    bool allowed = false;
    try {
      const std::string sender_domain = pcp::types::get_domain_from_id(ev->sender());
      const std::string sender_host = extract_acl_host(sender_domain);
      allowed = evaluator.server_matches_acl_event(sender_host);
    } catch (const std::exception&) {
      allowed = false;
    }

    if (allowed) {
      result.push_back(ev);
    } else if (redact) {
      result.push_back(pcp::events::prune_event(*ev));
    }
  }

  return result;
}

// ============================================================================
// InMemoryVisibilityEventContext и InMemoryVisibilityStore
// ============================================================================

InMemoryVisibilityEventContext::InMemoryVisibilityEventContext(
    pcp::types::StateMap<std::string> prev_state_ids)
    : prev_state_ids_(std::move(prev_state_ids)) {}

void InMemoryVisibilityEventContext::set_state_id(
    pcp::types::StateKey key, std::string event_id) {
  prev_state_ids_[std::move(key)] = std::move(event_id);
}

pcp::types::StateMap<std::string> InMemoryVisibilityEventContext::get_prev_state_ids(
    const pcp::types::StateFilter& state_filter) const {
  return state_filter.filter_state(prev_state_ids_);
}

InMemoryVisibilityStore::InMemoryVisibilityStore(bool msc4354_enabled)
    : owned_clock_(std::make_unique<pcp::util::TestClock>()),
      clock_(owned_clock_.get()),
      msc4354_enabled_(msc4354_enabled) {}

InMemoryVisibilityStore::InMemoryVisibilityStore(
    const pcp::util::Clock& external_clock,
    bool msc4354_enabled)
    : clock_(&external_clock),
      msc4354_enabled_(msc4354_enabled) {}

void InMemoryVisibilityStore::set_msc4354_enabled(bool enabled) noexcept {
  msc4354_enabled_.store(enabled, std::memory_order_release);
}

void InMemoryVisibilityStore::add_event(pcp::events::EventPtr event) {
  if (event == nullptr) {
    return;
  }
  std::lock_guard lock(mutex_);
  events_[event->event_id()] = std::move(event);
}

void InMemoryVisibilityStore::set_state_for_event(
    std::string event_id,
    pcp::types::StateMap<std::string> state_ids) {
  std::lock_guard lock(mutex_);
  event_state_ids_[std::move(event_id)] = std::move(state_ids);
}

void InMemoryVisibilityStore::set_admin_client_config(
    std::string user_id, AdminClientConfig config) {
  std::lock_guard lock(mutex_);
  admin_configs_[std::move(user_id)] = config;
}

void InMemoryVisibilityStore::set_server_admin(std::string user_id, bool is_admin) {
  std::lock_guard lock(mutex_);
  if (is_admin) {
    server_admins_.insert(std::move(user_id));
  } else {
    server_admins_.erase(user_id);
  }
}

void InMemoryVisibilityStore::set_ignored_users(
    std::string user_id, std::unordered_set<std::string> ignored) {
  std::lock_guard lock(mutex_);
  ignored_users_[std::move(user_id)] = std::move(ignored);
}

void InMemoryVisibilityStore::set_user_erased(std::string user_id, bool erased) {
  std::lock_guard lock(mutex_);
  erased_users_[std::move(user_id)] = erased;
}

void InMemoryVisibilityStore::set_retention_policy(
    std::string room_id, pcp::types::RetentionPolicy policy) {
  std::lock_guard lock(mutex_);
  retention_policies_[std::move(room_id)] = policy;
}

void InMemoryVisibilityStore::set_partial_state_room(
    std::string room_id, bool is_partial) {
  std::lock_guard lock(mutex_);
  if (is_partial) {
    partial_state_rooms_.insert(std::move(room_id));
  } else {
    partial_state_rooms_.erase(room_id);
  }
}

void InMemoryVisibilityStore::set_current_hosts_in_room(
    std::string room_id, std::unordered_set<std::string> hosts) {
  std::lock_guard lock(mutex_);
  room_hosts_[std::move(room_id)] = std::move(hosts);
}

void InMemoryVisibilityStore::set_server_acl_for_room(
    std::string room_id, ServerAclEvaluator evaluator) {
  std::lock_guard lock(mutex_);
  room_acls_[std::move(room_id)] = std::move(evaluator);
}

const pcp::util::Clock& InMemoryVisibilityStore::clock() const {
  return *clock_;
}

bool InMemoryVisibilityStore::msc4354_enabled() const noexcept {
  return msc4354_enabled_.load(std::memory_order_acquire);
}

AdminClientConfig InMemoryVisibilityStore::get_admin_client_config_for_user(
    std::string_view user_id) const {
  std::lock_guard lock(mutex_);
  if (const auto it = admin_configs_.find(std::string(user_id));
      it != admin_configs_.end()) {
    return it->second;
  }
  return AdminClientConfig{};
}

bool InMemoryVisibilityStore::is_server_admin(std::string_view user_id) const {
  std::lock_guard lock(mutex_);
  return server_admins_.contains(std::string(user_id));
}

std::unordered_set<std::string> InMemoryVisibilityStore::ignored_users(
    std::string_view user_id) const {
  std::lock_guard lock(mutex_);
  if (const auto it = ignored_users_.find(std::string(user_id));
      it != ignored_users_.end()) {
    return it->second;
  }
  return {};
}

std::unordered_set<std::string> InMemoryVisibilityStore::ignored_by(
    std::string_view user_id) const {
  std::lock_guard lock(mutex_);
  std::unordered_set<std::string> result;
  const std::string target(user_id);
  for (const auto& [ignorer, ignored_set] : ignored_users_) {
    if (ignored_set.contains(target)) {
      result.insert(ignorer);
    }
  }
  return result;
}

std::unordered_map<std::string, bool> InMemoryVisibilityStore::are_users_erased(
    const std::vector<std::string>& user_ids) const {
  std::lock_guard lock(mutex_);
  std::unordered_map<std::string, bool> result;
  result.reserve(user_ids.size());
  for (const auto& uid : user_ids) {
    const auto it = erased_users_.find(uid);
    result[uid] = (it != erased_users_.end()) && it->second;
  }
  return result;
}

pcp::types::RetentionPolicy InMemoryVisibilityStore::get_retention_policy_for_room(
    std::string_view room_id) const {
  std::lock_guard lock(mutex_);
  if (const auto it = retention_policies_.find(std::string(room_id));
      it != retention_policies_.end()) {
    return it->second;
  }
  return pcp::types::RetentionPolicy{};
}

bool InMemoryVisibilityStore::is_partial_state_room(std::string_view room_id) const {
  std::lock_guard lock(mutex_);
  return partial_state_rooms_.contains(std::string(room_id));
}

std::unordered_set<std::string>
InMemoryVisibilityStore::get_current_hosts_in_room_or_partial_state_approximation(
    std::string_view room_id) const {
  std::lock_guard lock(mutex_);
  if (const auto it = room_hosts_.find(std::string(room_id));
      it != room_hosts_.end()) {
    return it->second;
  }
  return {};
}

std::unordered_map<std::string, pcp::events::EventPtr>
InMemoryVisibilityStore::get_events(
    const std::vector<std::string>& event_ids,
    bool /*get_prev_content*/) const {
  std::lock_guard lock(mutex_);
  std::unordered_map<std::string, pcp::events::EventPtr> result;
  result.reserve(event_ids.size());
  for (const auto& id : event_ids) {
    if (const auto it = events_.find(id);
        it != events_.end() && it->second != nullptr) {
      result[id] = it->second;
    }
  }
  return result;
}

std::unordered_map<std::string, pcp::types::StateMap<pcp::events::EventPtr>>
InMemoryVisibilityStore::get_state_for_events(
    const std::vector<std::string>& event_ids,
    const pcp::types::StateFilter& state_filter) const {
  std::lock_guard lock(mutex_);
  std::unordered_map<std::string, pcp::types::StateMap<pcp::events::EventPtr>> result;
  for (const auto& ev_id : event_ids) {
    const auto st_it = event_state_ids_.find(ev_id);
    if (st_it == event_state_ids_.end()) {
      continue;
    }
    const auto filtered_ids = state_filter.filter_state(st_it->second);
    pcp::types::StateMap<pcp::events::EventPtr> state_events;
    for (const auto& [state_key, target_ev_id] : filtered_ids) {
      if (const auto ev_it = events_.find(target_ev_id);
          ev_it != events_.end() && ev_it->second != nullptr) {
        state_events.emplace(state_key, ev_it->second);
      }
    }
    result.emplace(ev_id, std::move(state_events));
  }
  return result;
}

std::unordered_map<std::string, pcp::types::StateMap<std::string>>
InMemoryVisibilityStore::get_state_ids_for_events(
    const std::vector<std::string>& event_ids,
    const pcp::types::StateFilter& state_filter) const {
  std::lock_guard lock(mutex_);
  std::unordered_map<std::string, pcp::types::StateMap<std::string>> result;
  for (const auto& ev_id : event_ids) {
    const auto st_it = event_state_ids_.find(ev_id);
    if (st_it == event_state_ids_.end()) {
      continue;
    }
    result.emplace(ev_id, state_filter.filter_state(st_it->second));
  }
  return result;
}

std::optional<ServerAclEvaluator> InMemoryVisibilityStore::get_server_acl_for_room(
    std::string_view room_id) const {
  std::lock_guard lock(mutex_);
  if (const auto it = room_acls_.find(std::string(room_id));
      it != room_acls_.end()) {
    return it->second;
  }
  return std::nullopt;
}

// ============================================================================
// Правила проверки видимости (_check_* и get_effective_room_visibility_from_state)
// ============================================================================

std::string get_effective_room_visibility_from_state(
    const pcp::types::StateMap<pcp::events::EventPtr>& state) {
  const auto it = state.find(history_visibility_state_key());
  if (it == state.end() || it->second == nullptr || !it->second->content().is_object()) {
    return std::string(pcp::api::HistoryVisibility::SHARED);
  }

  const auto hv_it = it->second->content().find("history_visibility");
  if (hv_it == it->second->content().end() || !hv_it->is_string()) {
    return std::string(pcp::api::HistoryVisibility::SHARED);
  }

  const std::string& visibility = hv_it->get_ref<const std::string&>();
  if (!is_known_visibility(visibility)) {
    return std::string(pcp::api::HistoryVisibility::SHARED);
  }
  return visibility;
}

CheckFilterResult check_filter_send_to_client(
    const pcp::events::EventBase& event,
    const pcp::util::Clock& clock,
    const pcp::types::RetentionPolicy& retention_policy,
    bool sender_ignored) {
  if (event.type() == pcp::api::EventTypes::Dummy) {
    return CheckFilterResult::Denied;
  }

  if (!event.is_state() && sender_ignored) {
    return CheckFilterResult::Denied;
  }

  // Временно скрываем устаревшие m.room.aliases до внедрения MSC2261.
  if (event.type() == pcp::api::EventTypes::Aliases) {
    return CheckFilterResult::Denied;
  }

  // По MSC1763 политика хранения (retention) применяется только к не-state событиям.
  if (!event.is_state()) {
    if (retention_policy.max_lifetime.has_value()) {
      const std::int64_t oldest_allowed_ts =
          clock.time_msec() - *retention_policy.max_lifetime;
      if (event.origin_server_ts() < oldest_allowed_ts) {
        return CheckFilterResult::Denied;
      }
    }
  }

  return CheckFilterResult::MaybeAllowed;
}

CheckVisibilityResult check_history_visibility(
    const pcp::events::EventBase& event,
    std::string_view visibility,
    bool is_peeking) {
  std::string_view effective_visibility =
      is_known_visibility(visibility) ? visibility : pcp::api::HistoryVisibility::SHARED;

  // На границе смены m.room.history_visibility выбираем наименее ограничивающий
  // уровень между предыдущим (prev_content) и новым значением.
  if (event.type() == pcp::api::EventTypes::RoomHistoryVisibility) {
    std::string_view prev_visibility = pcp::api::HistoryVisibility::SHARED;
    const auto prev_content = event.unsigned_data().prev_content();
    if (prev_content.has_value() && prev_content->is_object()) {
      if (const auto hv_it = prev_content->find("history_visibility");
          hv_it != prev_content->end() && hv_it->is_string()) {
        const std::string_view candidate = hv_it->get_ref<const std::string&>();
        if (is_known_visibility(candidate)) {
          prev_visibility = candidate;
        }
      }
    }

    const std::size_t new_priority = visibility_priority_index(effective_visibility);
    const std::size_t old_priority = visibility_priority_index(prev_visibility);
    if (old_priority < new_priority) {
      effective_visibility = prev_visibility;
    }
  }

  if (effective_visibility == pcp::api::HistoryVisibility::SHARED && !is_peeking) {
    return CheckVisibilityResult::Allowed;
  }
  if (effective_visibility == pcp::api::HistoryVisibility::WORLD_READABLE) {
    return CheckVisibilityResult::Allowed;
  }

  return CheckVisibilityResult::MaybeDenied;
}

CheckMembershipResult check_membership(
    std::string_view user_id,
    const pcp::events::EventBase& event,
    std::string_view visibility,
    const pcp::types::StateMap<pcp::events::EventPtr>& state,
    bool is_peeking) {
  std::optional<std::string> membership;

  // Если это собственное событие членства пользователя, выбираем «наиболее вовлечённое»
  // состояние между prev_content и новым content.
  if (event.type() == pcp::api::EventTypes::Member &&
      event.state_key().has_value() &&
      *event.state_key() == user_id) {
    std::string current_membership(pcp::api::Membership::LEAVE);
    if (const auto m_opt = event.membership();
        m_opt.has_value() && is_known_membership(*m_opt)) {
      current_membership = *m_opt;
    }

    std::string prev_membership(pcp::api::Membership::LEAVE);
    const auto prev_content = event.unsigned_data().prev_content();
    if (prev_content.has_value() && prev_content->is_object()) {
      if (const auto pm_it = prev_content->find("membership");
          pm_it != prev_content->end() && pm_it->is_string()) {
        const std::string& candidate = pm_it->get_ref<const std::string&>();
        if (is_known_membership(candidate)) {
          prev_membership = candidate;
        }
      }
    }

    // Всегда позволяем пользователю видеть собственное событие leave после join/invite,
    // чтобы клиент корректно скрывал комнату при выходе или отклонении приглашения.
    if (current_membership == pcp::api::Membership::LEAVE &&
        (prev_membership == pcp::api::Membership::JOIN ||
         prev_membership == pcp::api::Membership::INVITE)) {
      return CheckMembershipResult{true, false};
    }

    const std::size_t new_priority = membership_priority_index(current_membership);
    const std::size_t old_priority = membership_priority_index(prev_membership);
    if (old_priority < new_priority) {
      membership = std::move(prev_membership);
    } else {
      membership = std::move(current_membership);
    }
  }

  // Иначе берём членство пользователя из состояния комнаты на момент события.
  if (!membership.has_value()) {
    const pcp::types::StateKey member_key{
        std::string(pcp::api::EventTypes::Member), std::string(user_id)};
    if (const auto it = state.find(member_key);
        it != state.end() && it->second != nullptr) {
      membership = it->second->membership();
    }
  }

  // Если пользователь состоял в комнате в момент события — он всегда его видит.
  if (membership.has_value() && *membership == pcp::api::Membership::JOIN) {
    return CheckMembershipResult{true, true};
  }

  // Иначе решение зависит от history_visibility комнаты.
  if (visibility == pcp::api::HistoryVisibility::JOINED) {
    return CheckMembershipResult{false, false};
  }

  if (visibility == pcp::api::HistoryVisibility::INVITED) {
    const bool was_invited =
        membership.has_value() && *membership == pcp::api::Membership::INVITE;
    return CheckMembershipResult{was_invited, false};
  }

  if (visibility == pcp::api::HistoryVisibility::SHARED && is_peeking) {
    // При history_visibility == shared подглядывающие (peeking) пользователи не видят
    // историю, если не были участниками в момент события.
    return CheckMembershipResult{false, false};
  }

  // Либо shared (и пользователь не подглядывает), либо world_readable.
  return CheckMembershipResult{true, false};
}

CheckMembershipResult check_visibility(
    std::string_view user_id,
    const pcp::events::EventBase& event,
    const pcp::types::StateMap<pcp::events::EventPtr>& state,
    bool is_peeking) {
  const std::string visibility = get_effective_room_visibility_from_state(state);
  const CheckMembershipResult membership_result =
      check_membership(user_id, event, visibility, state, is_peeking);
  if (membership_result.allowed) {
    return membership_result;
  }
  if (check_history_visibility(event, visibility, is_peeking) ==
      CheckVisibilityResult::Allowed) {
    return CheckMembershipResult{true, membership_result.joined};
  }
  return membership_result;
}

pcp::events::EventPtr check_client_allowed_to_see_event(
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
    bool sender_erased) {
  if (event == nullptr) {
    return nullptr;
  }

  auto debug_log = filtered_event_logger();
  auto log = visibility_logger();

  if (filter_send_to_client) {
    if (check_filter_send_to_client(*event, clock, retention_policy, sender_ignored) ==
        CheckFilterResult::Denied) {
      if (debug_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
        debug_log->debug(
            "_check_client_allowed_to_see_event(event=" + event->event_id() +
            "): Filtered out event because `_check_filter_send_to_client` returned "
            "`_CheckFilter.DENIED`");
      }
      return nullptr;
    }
  }

  if (always_include_ids.contains(event->event_id())) {
    return event;
  }

  // Outlier-события не имеют сохранённого состояния комнаты: делаем исключение только
  // для out-of-band membership событий самого пользователя (например, входящих invite).
  if (event->internal_metadata().is_outlier()) {
    if (event->type() == pcp::api::EventTypes::Member &&
        event->state_key().has_value() &&
        *event->state_key() == user_id) {
      if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
        log->debug(
            "_check_client_allowed_to_see_event(event=" + event->event_id() +
            "): Returning out-of-band-membership event " + event->repr());
      }
      return event;
    }

    if (debug_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      debug_log->debug(
          "_check_client_allowed_to_see_event(event=" + event->event_id() +
          "): Filtered out event because it's an outlier");
    }
    return nullptr;
  }

  if (state == nullptr) {
    throw std::runtime_error("Missing state for non-outlier event");
  }

  // MSC4354: неистекшие закреплённые (sticky) события освобождаются от проверки членства
  // в history_visibility для не-peeking пользователей (ведут себя как shared).
  if (msc4354_enabled && !is_peeking) {
    const auto sticky_until_ts = event->locally_sticky_until_ts();
    if (sticky_until_ts.has_value() && clock.time_msec() < *sticky_until_ts) {
      return event;
    }
  }

  const std::string visibility = get_effective_room_visibility_from_state(*state);

  // Быстрый путь без проверки членства возможен только если отправитель не стёрт
  // (иначе нам нужно знать membership_result.joined для решения о редактировании).
  if (!sender_erased &&
      check_history_visibility(*event, visibility, is_peeking) ==
          CheckVisibilityResult::Allowed) {
    return event;
  }

  const CheckMembershipResult membership_result =
      check_membership(user_id, *event, visibility, *state, is_peeking);
  if (!membership_result.allowed) {
    if (debug_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      debug_log->debug(
          "_check_client_allowed_to_see_event(event=" + event->event_id() +
          "): Filtered out event because the user can't see the event because of their "
          "membership, membership_result.allowed=" +
          std::string(membership_result.allowed ? "True" : "False") +
          " membership_result.joined=" +
          std::string(membership_result.joined ? "True" : "False"));
    }
    return nullptr;
  }

  // Если отправитель запросил стирание данных (erased) и пользователь не состоял в комнате
  // в момент отправки события, возвращаем только отредактированную (pruned) версию.
  if (sender_erased && !membership_result.joined) {
    if (debug_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      debug_log->debug(
          "_check_client_allowed_to_see_event(event=" + event->event_id() +
          "): Returning pruned event because `sender_erased` and the user was not joined "
          "at the time");
    }
    return pcp::events::prune_event(*event);
  }

  return event;
}

// ============================================================================
// Клиентская фильтрация (filter_and_transform_events_for_client / filter_events_for_client)
// ============================================================================

std::vector<FilteredEvent> filter_and_transform_events_for_client(
    const VisibilityStorage& storage,
    std::string_view user_id,
    const std::vector<pcp::events::EventPtr>& events_input,
    bool is_peeking,
    const std::unordered_set<std::string>& always_include_ids,
    bool filter_send_to_client) {
  auto trace_scope =
      pcp::logging::is_tracing_enabled()
          ? pcp::logging::start_active_span("filter_and_transform_events_for_client")
          : pcp::logging::Scope{};

  std::vector<pcp::events::EventPtr> events_before_filtering;
  events_before_filtering.reserve(events_input.size());
  for (const auto& ev : events_input) {
    if (ev != nullptr) {
      events_before_filtering.push_back(ev);
    }
  }

  // По умолчанию исключаем все soft-failed события.
  std::vector<pcp::events::EventPtr> events;
  events.reserve(events_before_filtering.size());
  for (const auto& ev : events_before_filtering) {
    if (ev->internal_metadata().is_soft_failed()) {
      continue;
    }
    events.push_back(ev);
  }

  // Для администраторов учитываем настройки AdminClientConfig (возврат soft-failed
  // или policy_server_spammy событий).
  const AdminClientConfig client_config =
      storage.get_admin_client_config_for_user(user_id);
  if (filter_send_to_client && storage.is_server_admin(user_id)) {
    if (client_config.return_soft_failed_events) {
      events = events_before_filtering;
    } else if (client_config.return_policy_server_spammy_events) {
      events.clear();
      events.reserve(events_before_filtering.size());
      for (const auto& ev : events_before_filtering) {
        if (!ev->internal_metadata().is_soft_failed() ||
            ev->internal_metadata().policy_server_spammy()) {
          events.push_back(ev);
        }
      }
    }
  }

  if (events_before_filtering.size() != events.size()) {
    if (auto debug_log = filtered_event_logger();
        debug_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      debug_log->debug(
          "filter_events_for_client: Filtered out soft-failed events: Before=" +
          format_event_ids(events_before_filtering) +
          ", After=" + format_event_ids(events));
    }
  }

  bool found_call_invite = false;
  for (const auto& ev : events) {
    if (ev->type() == pcp::api::EventTypes::CallInvite && !ev->is_state()) {
      found_call_invite = true;
      break;
    }
  }

  std::vector<pcp::types::StateFilter::TypeStateKeyPair> state_types = {
      {std::string(pcp::api::EventTypes::RoomHistoryVisibility), std::string("")},
      {std::string(pcp::api::EventTypes::Member), std::string(user_id)},
  };
  if (found_call_invite) {
    // Для фильтрации m.call.invite в публичных комнатах запрашиваем m.room.join_rules.
    state_types.emplace_back(
        std::string(pcp::api::EventTypes::JoinRules), std::string(""));
  }

  std::vector<std::string> non_outlier_ids;
  non_outlier_ids.reserve(events.size());
  std::unordered_set<std::string> seen_non_outliers;
  for (const auto& ev : events) {
    if (!ev->internal_metadata().is_outlier() &&
        seen_non_outliers.insert(ev->event_id()).second) {
      non_outlier_ids.push_back(ev->event_id());
    }
  }

  const auto event_id_to_state =
      non_outlier_ids.empty()
          ? std::unordered_map<std::string, pcp::types::StateMap<pcp::events::EventPtr>>{}
          : storage.get_state_for_events(
                non_outlier_ids, pcp::types::StateFilter::from_types(state_types));

  const std::unordered_set<std::string> ignore_list = storage.ignored_users(user_id);

  std::vector<std::string> unique_senders;
  unique_senders.reserve(events.size());
  std::unordered_set<std::string> seen_senders;
  for (const auto& ev : events) {
    if (seen_senders.insert(ev->sender()).second) {
      unique_senders.push_back(ev->sender());
    }
  }
  const std::unordered_map<std::string, bool> erased_senders =
      unique_senders.empty()
          ? std::unordered_map<std::string, bool>{}
          : storage.are_users_erased(unique_senders);

  std::unordered_map<std::string, pcp::types::RetentionPolicy> retention_policies;
  if (filter_send_to_client) {
    std::unordered_set<std::string> unique_rooms;
    for (const auto& ev : events) {
      unique_rooms.insert(ev->room_id());
    }
    for (const auto& room_id : unique_rooms) {
      retention_policies.emplace(room_id, storage.get_retention_policy_for_room(room_id));
    }
  }

  const pcp::types::RetentionPolicy empty_retention_policy{};
  const pcp::util::Clock& clk = storage.clock();
  const bool msc4354 = storage.msc4354_enabled();
  const pcp::types::StateKey join_rules_key{
      std::string(pcp::api::EventTypes::JoinRules), ""};
  const pcp::types::StateKey user_member_key{
      std::string(pcp::api::EventTypes::Member), std::string(user_id)};
  auto log = visibility_logger();

  std::vector<FilteredEvent> result;
  result.reserve(events.size());

  for (const auto& ev : events) {
    const pcp::types::StateMap<pcp::events::EventPtr>* state_after_event = nullptr;
    if (const auto st_it = event_id_to_state.find(ev->event_id());
        st_it != event_id_to_state.end()) {
      state_after_event = &st_it->second;
    }

    const pcp::types::RetentionPolicy* retention_ptr = &empty_retention_policy;
    if (filter_send_to_client) {
      if (const auto r_it = retention_policies.find(ev->room_id());
          r_it != retention_policies.end()) {
        retention_ptr = &r_it->second;
      }
    }

    const auto erased_it = erased_senders.find(ev->sender());
    const bool sender_erased = (erased_it != erased_senders.end()) && erased_it->second;

    pcp::events::EventPtr filtered = check_client_allowed_to_see_event(
        user_id,
        ev,
        clk,
        msc4354,
        filter_send_to_client,
        is_peeking,
        always_include_ids,
        ignore_list.contains(ev->sender()),
        *retention_ptr,
        state_after_event,
        sender_erased);

    if (filtered == nullptr) {
      continue;
    }

    // Отфильтровываем не-state приглашения на звонок m.call.invite в публичных комнатах.
    if (ev->type() == pcp::api::EventTypes::CallInvite && !ev->is_state()) {
      if (state_after_event != nullptr) {
        if (const auto jr_it = state_after_event->find(join_rules_key);
            jr_it != state_after_event->end() && jr_it->second != nullptr &&
            jr_it->second->content().is_object()) {
          if (const auto rule_it = jr_it->second->content().find("join_rule");
              rule_it != jr_it->second->content().end() && rule_it->is_string() &&
              rule_it->get_ref<const std::string&>() == pcp::api::JoinRules::PUBLIC) {
            continue;
          }
        }
      }
    }

    // Аннотируем событие членством пользователя после события (MSC4115).
    pcp::events::EventPtr user_membership_event;
    if (ev->type() == pcp::api::EventTypes::Member &&
        ev->state_key().has_value() &&
        *ev->state_key() == user_id) {
      user_membership_event = ev;
    } else if (state_after_event != nullptr) {
      if (const auto m_it = state_after_event->find(user_member_key);
          m_it != state_after_event->end()) {
        user_membership_event = m_it->second;
      }
    } else {
      // Кэшированный outlier, пропущенный через always_include_ids: отдаём без аннотации membership.
      log->info(
          "filter_and_transform_events_for_client: no state for always-included "
          "outlier event " +
          ev->event_id() + " in room " + ev->room_id() +
          "; returning it without a membership annotation");
      result.push_back(FilteredEvent{std::move(filtered), std::nullopt});
      continue;
    }

    std::string user_membership(pcp::api::Membership::LEAVE);
    if (user_membership_event != nullptr) {
      if (const auto m_opt = user_membership_event->membership(); m_opt.has_value()) {
        user_membership = *m_opt;
      }
    }

    result.push_back(FilteredEvent{std::move(filtered), std::move(user_membership)});
  }

  return result;
}

std::vector<pcp::events::EventPtr> filter_events_for_client(
    const VisibilityStorage& storage,
    std::string_view user_id,
    const std::vector<pcp::events::EventPtr>& events,
    bool is_peeking,
    const std::unordered_set<std::string>& always_include_ids,
    bool filter_send_to_client) {
  auto filtered = filter_and_transform_events_for_client(
      storage, user_id, events, is_peeking, always_include_ids, filter_send_to_client);
  std::vector<pcp::events::EventPtr> unwrapped;
  unwrapped.reserve(filtered.size());
  for (auto& item : filtered) {
    unwrapped.push_back(std::move(item.event));
  }
  return unwrapped;
}

std::set<std::string> filter_event_for_clients_with_state(
    const VisibilityStorage& storage,
    const std::vector<std::string>& user_ids,
    const pcp::events::EventPtr& event,
    const VisibilityEventContext& context,
    bool is_peeking,
    bool filter_send_to_client) {
  if (event == nullptr || event->internal_metadata().is_soft_failed() || user_ids.empty()) {
    return {};
  }

  std::set<std::string> allowed_user_ids(user_ids.begin(), user_ids.end());

  if (filter_send_to_client) {
    const std::unordered_set<std::string> ignored_by = storage.ignored_by(event->sender());
    const pcp::types::RetentionPolicy retention_policy =
        storage.get_retention_policy_for_room(event->room_id());

    for (const auto& uid : user_ids) {
      if (check_filter_send_to_client(
              *event, storage.clock(), retention_policy, ignored_by.contains(uid)) ==
          CheckFilterResult::Denied) {
        allowed_user_ids.erase(uid);
      }
    }
  }

  if (event->internal_metadata().is_outlier()) {
    if (event->type() == pcp::api::EventTypes::Member &&
        event->state_key().has_value() &&
        allowed_user_ids.contains(*event->state_key())) {
      if (auto log = visibility_logger();
          log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
        log->debug("Returning out-of-band-membership event " + event->repr());
      }
      return {*event->state_key()};
    }
    return {};
  }

  // Сначала проверяем только history_visibility для быстрого пути shared / world_readable.
  const auto vis_filter = pcp::types::StateFilter::from_types({
      {std::string(pcp::api::EventTypes::RoomHistoryVisibility), std::string("")},
  });
  const auto visibility_state_map =
      get_state_map_from_context(storage, event, context, vis_filter);

  const std::string visibility =
      get_effective_room_visibility_from_state(visibility_state_map);
  if (check_history_visibility(*event, visibility, is_peeking) ==
      CheckVisibilityResult::Allowed) {
    return allowed_user_ids;
  }

  // Видимость ограничительная — догружаем события членства для оставшихся пользователей.
  std::vector<pcp::types::StateFilter::TypeStateKeyPair> filter_list;
  filter_list.reserve(allowed_user_ids.size() + 1);
  for (const auto& uid : allowed_user_ids) {
    filter_list.emplace_back(std::string(pcp::api::EventTypes::Member), uid);
  }
  filter_list.emplace_back(
      std::string(pcp::api::EventTypes::RoomHistoryVisibility), std::string(""));

  const auto state_filter = pcp::types::StateFilter::from_types(filter_list);
  const auto state_map = get_state_map_from_context(storage, event, context, state_filter);

  std::set<std::string> visible_users;
  for (const auto& uid : allowed_user_ids) {
    if (check_membership(uid, *event, visibility, state_map, is_peeking).allowed) {
      visible_users.insert(uid);
    }
  }
  return visible_users;
}

// ============================================================================
// Серверная фильтрация (filter_events_for_server)
// ============================================================================

std::vector<pcp::events::EventPtr> filter_events_for_server(
    const VisibilityStorage& storage,
    const pcp::util::Clock& clock,
    std::string_view target_server_name,
    std::string_view local_server_name,
    const std::vector<pcp::events::EventPtr>& events_input,
    const FilterEventsForServerOptions& options) {
  std::vector<pcp::events::EventPtr> events;
  events.reserve(events_input.size());
  for (const auto& ev : events_input) {
    if (ev != nullptr) {
      events.push_back(ev);
    }
  }

  std::unordered_map<std::string, bool> erased_senders;
  if (options.filter_out_erased_senders && !events.empty()) {
    std::vector<std::string> unique_senders;
    unique_senders.reserve(events.size());
    std::unordered_set<std::string> seen_senders;
    for (const auto& ev : events) {
      if (seen_senders.insert(ev->sender()).second) {
        unique_senders.push_back(ev->sender());
      }
    }
    erased_senders = storage.are_users_erased(unique_senders);
  }

  // Проверяем partial-state комнаты ДО выборки членств, чтобы избежать гонки при
  // завершении полной синхронизации состояния комнаты.
  std::unordered_set<std::string> partial_state_invisible_event_ids;
  if (options.filter_out_remote_partial_state_events) {
    for (const auto& ev : events) {
      const std::string sender_domain = pcp::types::get_domain_from_id(ev->sender());
      if (sender_domain != local_server_name &&
          storage.is_partial_state_room(ev->room_id())) {
        partial_state_invisible_event_ids.insert(ev->event_id());
      }
    }
  }

  std::unordered_set<std::string> unique_rooms;
  for (const auto& ev : events) {
    unique_rooms.insert(ev->room_id());
  }

  // Определяем комнаты, в которых целевой сервер больше не состоит.
  std::unordered_set<std::string> rooms_target_server_not_in;
  const std::string target_server_str(target_server_name);
  for (const auto& room_id : unique_rooms) {
    const auto hosts =
        storage.get_current_hosts_in_room_or_partial_state_approximation(room_id);
    if (!hosts.contains(target_server_str)) {
      rooms_target_server_not_in.insert(room_id);
    }
  }

  // Опциональная фильтрация по серверным ACL комнат (m.room.server_acl).
  std::unordered_set<std::string> rooms_target_server_acl_denied;
  if (options.filter_by_server_acl) {
    const std::string target_host = extract_acl_host(target_server_name);
    for (const auto& room_id : unique_rooms) {
      const auto acl = storage.get_server_acl_for_room(room_id);
      if (acl.has_value() && !acl->server_matches_acl_event(target_host)) {
        rooms_target_server_acl_denied.insert(room_id);
      }
    }
  }

  const auto event_to_history_vis = event_to_history_vis_map(storage, events);

  // Запрашиваем членства целевого сервера только для событий с ограничивающей видимостью.
  std::vector<pcp::events::EventPtr> restricted_vis_events;
  for (const auto& ev : events) {
    const auto vis_it = event_to_history_vis.find(ev->event_id());
    const std::string_view vis =
        (vis_it != event_to_history_vis.end())
            ? std::string_view(vis_it->second)
            : pcp::api::HistoryVisibility::SHARED;
    if (vis != pcp::api::HistoryVisibility::SHARED &&
        vis != pcp::api::HistoryVisibility::WORLD_READABLE) {
      restricted_vis_events.push_back(ev);
    }
  }

  const auto event_to_memberships =
      event_to_memberships_map(storage, restricted_vis_events, target_server_name);

  const std::int64_t now_ms = clock.time_msec();
  const bool msc4354 = storage.msc4354_enabled();

  std::vector<pcp::events::EventPtr> to_return;
  to_return.reserve(events.size());

  for (const auto& ev : events) {
    const auto sticky_until_ts = ev->locally_sticky_until_ts();
    const bool is_sticky =
        msc4354 && sticky_until_ts.has_value() && now_ms < *sticky_until_ts;

    std::vector<std::pair<std::string, std::string>> memberships;
    if (const auto mem_it = event_to_memberships.find(ev->event_id());
        mem_it != event_to_memberships.end()) {
      memberships.reserve(mem_it->second.size());
      for (const auto& entry : mem_it->second) {
        memberships.push_back(entry.second);
      }
    }

    const auto vis_it = event_to_history_vis.find(ev->event_id());
    const std::string_view history_vis =
        (vis_it != event_to_history_vis.end())
            ? std::string_view(vis_it->second)
            : pcp::api::HistoryVisibility::SHARED;

    const bool acl_ok =
        !options.filter_by_server_acl ||
        !rooms_target_server_acl_denied.contains(ev->room_id());
    const bool host_ok =
        ev->internal_metadata().is_outlier() ||
        !rooms_target_server_not_in.contains(ev->room_id());

    if (acl_ok && host_ok &&
        pcp::api::event_visible_to_server(
            ev->sender(),
            target_server_name,
            history_vis,
            is_sticky,
            erased_senders,
            partial_state_invisible_event_ids.contains(ev->event_id()),
            memberships)) {
      to_return.push_back(ev);
    } else if (options.redact) {
      to_return.push_back(pcp::events::prune_event(*ev));
    }
  }

  return to_return;
}

std::vector<pcp::events::EventPtr> filter_events_for_server(
    const VisibilityStorage& storage,
    const pcp::util::Clock& clock,
    std::string_view target_server_name,
    std::string_view local_server_name,
    const std::vector<pcp::events::EventPtr>& events,
    bool redact,
    bool filter_out_erased_senders,
    bool filter_out_remote_partial_state_events,
    bool filter_by_server_acl) {
  FilterEventsForServerOptions options;
  options.redact = redact;
  options.filter_out_erased_senders = filter_out_erased_senders;
  options.filter_out_remote_partial_state_events = filter_out_remote_partial_state_events;
  options.filter_by_server_acl = filter_by_server_acl;
  return filter_events_for_server(
      storage, clock, target_server_name, local_server_name, events, options);
}

}  // namespace pcp
