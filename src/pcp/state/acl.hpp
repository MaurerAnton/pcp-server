#pragma once

// Оценка правил списков контроля доступа серверов Matrix (m.room.server_acl).
// Перевод rust/src/acl/mod.rs и server_acl_evaluator_from_event из
// synapse/storage/controllers/state.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <cstddef>
#include <regex>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace pcp::events {
class EventBase;
}  // namespace pcp::events

namespace pcp::state {

// ============================================================================
// Проверка IP-литералов (соответствует rust/src/acl/mod.rs)
// ============================================================================

// Строго проверяет, является ли строка IPv4-литералом в десятичной нотации a.b.c.d
// без порта, пробелов и ведущих нулей (точное соответствие std::net::Ipv4Addr::from_str).
[[nodiscard]] bool is_ipv4_literal(std::string_view server_name) noexcept;

// Проверяет, является ли имя сервера IPv6-литералом по правилам Matrix Server ACL
// (в спецификации Matrix и rust/src/acl/mod.rs IPv6-литералы начинаются с '[').
[[nodiscard]] bool is_ipv6_literal(std::string_view server_name) noexcept;

// Проверяет, является ли имя сервера IP-литералом (IPv4 или IPv6 в квадратных скобках).
[[nodiscard]] bool is_ip_literal(std::string_view server_name) noexcept;

// ============================================================================
// ServerAclEvaluator — оптимизированный вычислитель правил m.room.server_acl
// (точный перевод rust/src/acl/mod.rs)
// ============================================================================

class ServerAclEvaluator {
 public:
  ServerAclEvaluator() = default;

  // Создаёт вычислитель ACL с предварительной оптимизацией и компиляцией glob-шаблонов.
  ServerAclEvaluator(bool allow_ip_literals,
                     const std::vector<std::string>& allow,
                     const std::vector<std::string>& deny);

  ServerAclEvaluator(const ServerAclEvaluator&) = default;
  ServerAclEvaluator& operator=(const ServerAclEvaluator&) = default;
  ServerAclEvaluator(ServerAclEvaluator&&) noexcept = default;
  ServerAclEvaluator& operator=(ServerAclEvaluator&&) noexcept = default;
  ~ServerAclEvaluator() = default;

  // Проверяет, разрешён ли сервер server_name согласно правилам ACL:
  // 1. Если allow_ip_literals == false и server_name — IPv4/IPv6-литерал -> false.
  // 2. Если server_name совпадает с deny-списком (приоритет запрета) -> false.
  // 3. Если server_name совпадает с allow-списком -> true.
  // 4. Иначе (по умолчанию запрет) -> false.
  [[nodiscard]] bool server_matches_acl_event(std::string_view server_name) const;

  // Возвращает флаг разрешения IP-литералов.
  [[nodiscard]] bool allow_ip_literals() const noexcept { return allow_ip_literals_; }

  // Проверяет совпадение имени сервера со списком запретов (deny).
  [[nodiscard]] bool matches_deny(std::string_view server_name) const;

  // Проверяет совпадение имени сервера со списком разрешений (allow).
  [[nodiscard]] bool matches_allow(std::string_view server_name) const;

 private:
  struct AclList {
    // Устанавливается в true при наличии шаблона "*", сопоставляющего любой сервер.
    bool all = false;
    // Приведённые к нижнему регистру точные ASCII-имена без символов '*' и '?'.
    std::unordered_set<std::string> exact;
    // Приведённые к нижнему регистру суффиксы шаблонов вида "*suffix" (например, ".example.org").
    std::vector<std::string> suffix;
    // Скомпилированные регулярные выражения для остальных glob-шаблонов.
    std::vector<std::regex> globs;

    [[nodiscard]] static AclList build(const std::vector<std::string>& entries);
    [[nodiscard]] bool matches(std::string_view server_name) const;
  };

  bool allow_ip_literals_ = true;
  AclList allow_;
  AclList deny_;
};

// ============================================================================
// Фабрики и вспомогательные функции из события m.room.server_acl
// (перевод server_acl_evaluator_from_event из synapse/storage/controllers/state.py)
// ============================================================================

// Создаёт ServerAclEvaluator из JSON-содержимого события m.room.server_acl,
// безопасно игнорируя некорректные типы полей (не-bool, не-массивы, не-строки).
[[nodiscard]] ServerAclEvaluator server_acl_evaluator_from_content(
    const pcp::Json& content);

// Создаёт ServerAclEvaluator из события состояния m.room.server_acl.
[[nodiscard]] ServerAclEvaluator server_acl_evaluator_from_event(
    const pcp::events::EventBase& acl_event);

// Проверяет соответствие server_name правилам события m.room.server_acl.
[[nodiscard]] bool server_matches_acl_event(
    std::string_view server_name, const pcp::events::EventBase& acl_event);

// Проверяет соответствие server_name правилам JSON-содержимого события m.room.server_acl.
[[nodiscard]] bool server_matches_acl_content(
    std::string_view server_name, const pcp::Json& acl_content);

}  // namespace pcp::state
