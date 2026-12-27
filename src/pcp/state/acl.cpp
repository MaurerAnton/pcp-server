#include "pcp/state/acl.hpp"

#include "pcp/events/event.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/util/stringutils.hpp"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace pcp::state {

namespace {

std::shared_ptr<pcp::logging::Logger> acl_logger() {
  return pcp::logging::get_logger("synapse.state.acl");
}

// Проверяет, что строка состоит исключительно из ASCII-байтов и не содержит wildcards '*' и '?'.
// Точный эквивалент функции `is_plain_ascii` в rust/src/acl/mod.rs.
[[nodiscard]] bool is_plain_ascii(std::string_view s) noexcept {
  for (const char ch : s) {
    const auto byte = static_cast<std::uint8_t>(ch);
    if ((byte & 0x80u) != 0 || ch == '*' || ch == '?') {
      return false;
    }
  }
  return true;
}

// Приводит ASCII-буквы A-Z к нижнему регистру, оставляя остальные байты без изменений.
// Соответствует Rust `str::to_ascii_lowercase()`.
[[nodiscard]] std::string to_ascii_lowercase(std::string_view s) {
  std::string out(s);
  for (char& ch : out) {
    if (ch >= 'A' && ch <= 'Z') {
      ch = static_cast<char>(ch - 'A' + 'a');
    }
  }
  return out;
}

}  // namespace

bool is_ipv4_literal(std::string_view server_name) noexcept {
  // Реализует строгий разбор IPv4-адреса, идентичный Rust std::net::Ipv4Addr::from_str:
  // ровно 4 десятичных октета [0..255], разделённых точками, без ведущих нулей (кроме "0").
  if (server_name.empty()) {
    return false;
  }

  std::size_t pos = 0;
  for (int octet_idx = 0; octet_idx < 4; ++octet_idx) {
    if (octet_idx > 0) {
      if (pos >= server_name.size() || server_name[pos] != '.') {
        return false;
      }
      ++pos;
    }

    if (pos >= server_name.size()) {
      return false;
    }

    const std::size_t start = pos;
    int value = 0;
    while (pos < server_name.size() &&
           server_name[pos] >= '0' && server_name[pos] <= '9') {
      const std::size_t digits = pos - start + 1;
      if (digits > 3) {
        return false;
      }
      value = value * 10 + (server_name[pos] - '0');
      ++pos;
    }

    const std::size_t digit_count = pos - start;
    if (digit_count == 0) {
      return false;
    }
    // Ведущие нули (например, "01" или "00") запрещены в строгом IPv4-формате.
    if (digit_count > 1 && server_name[start] == '0') {
      return false;
    }
    if (value > 255) {
      return false;
    }
  }

  return pos == server_name.size();
}

bool is_ipv6_literal(std::string_view server_name) noexcept {
  // Согласно спецификации Matrix и rust/src/acl/mod.rs, IPv6-литералы в server_name
  // всегда заключены в квадратные скобки и начинаются с '['.
  return !server_name.empty() && server_name.front() == '[';
}

bool is_ip_literal(std::string_view server_name) noexcept {
  return is_ipv6_literal(server_name) || is_ipv4_literal(server_name);
}

ServerAclEvaluator::AclList ServerAclEvaluator::AclList::build(
    const std::vector<std::string>& entries) {
  AclList list;
  for (const auto& entry : entries) {
    const std::string_view sv(entry);
    if (sv == "*") {
      // "*" совпадает с любым именем сервера.
      list.all = true;
    } else if (is_plain_ascii(sv)) {
      // Обычные доменные имена встречаются чаще всего — достаточно O(1)-поиска в хеш-таблице.
      list.exact.insert(to_ascii_lowercase(sv));
    } else if (sv.starts_with('*') && is_plain_ascii(sv.substr(1))) {
      // Суффиксные шаблоны вида "*.example.org" проверяются через ends_with,
      // так как ведущий '*' допускает пустое совпадение.
      list.suffix.push_back(to_ascii_lowercase(sv.substr(1)));
    } else {
      // Все остальные шаблоны (включая '?' и произвольные '*' или не-ASCII) требуют regex.
      list.globs.push_back(
          pcp::util::glob_to_regex(sv, pcp::util::GlobMatchType::Whole, true));
    }
  }
  return list;
}

bool ServerAclEvaluator::AclList::matches(std::string_view server_name) const {
  if (all) {
    return true;
  }

  const std::string lowercased = to_ascii_lowercase(server_name);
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
  // 1. Проверяем запрет IP-литералов (IPv6 и IPv4).
  if (!allow_ip_literals_) {
    if (is_ipv6_literal(server_name)) {
      return false;
    }
    if (is_ipv4_literal(server_name)) {
      return false;
    }
  }

  // 2. Список deny имеет наивысший приоритет (deny-wins).
  if (deny_.matches(server_name)) {
    return false;
  }

  // 3. Проверяем список allow.
  if (allow_.matches(server_name)) {
    return true;
  }

  // 4. Всё, не попавшее в allow, отклоняется.
  return false;
}

bool ServerAclEvaluator::matches_deny(std::string_view server_name) const {
  return deny_.matches(server_name);
}

bool ServerAclEvaluator::matches_allow(std::string_view server_name) const {
  return allow_.matches(server_name);
}

ServerAclEvaluator server_acl_evaluator_from_content(const pcp::Json& content) {
  bool allow_ip_literals = true;
  std::vector<std::string> deny;
  std::vector<std::string> allow;

  if (!content.is_object()) {
    return ServerAclEvaluator(allow_ip_literals, allow, deny);
  }

  // 1. Разбор флага allow_ip_literals (по умолчанию true; не-bool игнорируется).
  if (const auto it = content.find("allow_ip_literals"); it != content.end()) {
    if (it->is_boolean()) {
      allow_ip_literals = it->get<bool>();
    } else {
      acl_logger()->warning("Ignoring non-bool allow_ip_literals flag");
    }
  }

  // 2. Разбор списка deny (игнорируем не-массив и не-строковые элементы).
  if (const auto it = content.find("deny"); it != content.end()) {
    if (it->is_array()) {
      deny.reserve(it->size());
      for (const auto& item : *it) {
        if (item.is_string()) {
          deny.push_back(item.get<std::string>());
        }
      }
    } else {
      acl_logger()->warning("Ignoring non-list deny ACL " + it->dump());
    }
  }

  // 3. Разбор списка allow (игнорируем не-массив и не-строковые элементы).
  if (const auto it = content.find("allow"); it != content.end()) {
    if (it->is_array()) {
      allow.reserve(it->size());
      for (const auto& item : *it) {
        if (item.is_string()) {
          allow.push_back(item.get<std::string>());
        }
      }
    } else {
      acl_logger()->warning("Ignoring non-list allow ACL " + it->dump());
    }
  }

  return ServerAclEvaluator(allow_ip_literals, allow, deny);
}

ServerAclEvaluator server_acl_evaluator_from_event(
    const pcp::events::EventBase& acl_event) {
  return server_acl_evaluator_from_content(acl_event.content());
}

bool server_matches_acl_event(
    std::string_view server_name, const pcp::events::EventBase& acl_event) {
  return server_acl_evaluator_from_event(acl_event).server_matches_acl_event(server_name);
}

bool server_matches_acl_content(
    std::string_view server_name, const pcp::Json& acl_content) {
  return server_acl_evaluator_from_content(acl_content).server_matches_acl_event(
      server_name);
}

}  // namespace pcp::state
