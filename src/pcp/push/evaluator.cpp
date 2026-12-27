#include "pcp/push/evaluator.hpp"

#include "pcp/logging/logger.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/util/threepids.hpp"

#include <algorithm>
#include <charconv>
#include <cmath>
#include <limits>
#include <stdexcept>
#include <type_traits>

namespace pcp::push {

namespace {

std::shared_ptr<pcp::logging::Logger> evaluator_logger() {
  return pcp::logging::get_logger("synapse.push.bulk_push_rule_evaluator");
}

std::shared_ptr<pcp::logging::Logger> rust_push_logger() {
  return pcp::logging::get_logger("synapse.synapse_rust.push");
}

// Декодирует UTF-8 строку в вектор кодовых точек Unicode (невалидные байты -> U+FFFD).
std::vector<char32_t> decode_utf8_codepoints(std::string_view input) {
  std::vector<char32_t> out;
  out.reserve(input.size());
  const std::size_t n = input.size();
  std::size_t i = 0;
  while (i < n) {
    const auto b0 = static_cast<std::uint8_t>(input[i]);
    if (b0 < 0x80u) {
      out.push_back(static_cast<char32_t>(b0));
      ++i;
    } else if ((b0 & 0xE0u) == 0xC0u && i + 1 < n) {
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      if ((b1 & 0xC0u) == 0x80u) {
        const char32_t cp =
            (static_cast<char32_t>(b0 & 0x1Fu) << 6U) | (b1 & 0x3Fu);
        out.push_back(cp >= 0x80u ? cp : U'\uFFFD');
        i += 2;
      } else {
        out.push_back(U'\uFFFD');
        ++i;
      }
    } else if ((b0 & 0xF0u) == 0xE0u && i + 2 < n) {
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(input[i + 2]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u) {
        const char32_t cp = (static_cast<char32_t>(b0 & 0x0Fu) << 12U) |
                            (static_cast<char32_t>(b1 & 0x3Fu) << 6U) |
                            (b2 & 0x3Fu);
        out.push_back((cp >= 0x800u && !(cp >= 0xD800u && cp <= 0xDFFFu))
                          ? cp
                          : U'\uFFFD');
        i += 3;
      } else {
        out.push_back(U'\uFFFD');
        ++i;
      }
    } else if ((b0 & 0xF8u) == 0xF0u && i + 3 < n) {
      const auto b1 = static_cast<std::uint8_t>(input[i + 1]);
      const auto b2 = static_cast<std::uint8_t>(input[i + 2]);
      const auto b3 = static_cast<std::uint8_t>(input[i + 3]);
      if ((b1 & 0xC0u) == 0x80u && (b2 & 0xC0u) == 0x80u &&
          (b3 & 0xC0u) == 0x80u) {
        const char32_t cp = (static_cast<char32_t>(b0 & 0x07u) << 18U) |
                            (static_cast<char32_t>(b1 & 0x3Fu) << 12U) |
                            (static_cast<char32_t>(b2 & 0x3Fu) << 6U) |
                            (b3 & 0x3Fu);
        out.push_back((cp >= 0x10000u && cp <= 0x10FFFFu) ? cp : U'\uFFFD');
        i += 4;
      } else {
        out.push_back(U'\uFFFD');
        ++i;
      }
    } else {
      out.push_back(U'\uFFFD');
      ++i;
    }
  }
  return out;
}

// Классификатор «словесного» символа Unicode (\w в крейте Rust regex:
// буквы, цифры, знаки объединения, соединительная пунктуация '_' и др.).
bool is_unicode_word_char(char32_t cp) noexcept {
  if (cp < 0x80u) {
    return (cp >= U'a' && cp <= U'z') || (cp >= U'A' && cp <= U'Z') ||
           (cp >= U'0' && cp <= U'9') || cp == U'_';
  }
  // Latin-1 Supplement (буквы без × и ÷).
  if ((cp >= 0x00C0u && cp <= 0x00D6u) || (cp >= 0x00D8u && cp <= 0x00F6u) ||
      (cp >= 0x00F8u && cp <= 0x00FFu)) {
    return true;
  }
  // Latin Extended-A/B, IPA, Spacing Modifier, Combining Diacritical Marks.
  if (cp >= 0x0100u && cp <= 0x036Fu) {
    return true;
  }
  // Греческий, кириллица, армянский, иврит, арабский, деванагари и основные письменности.
  if ((cp >= 0x0370u && cp <= 0x052Fu) || (cp >= 0x0531u && cp <= 0x0587u) ||
      (cp >= 0x0591u && cp <= 0x05F4u) || (cp >= 0x0610u && cp <= 0x06FFu) ||
      (cp >= 0x0900u && cp <= 0x137Fu) || (cp >= 0x1D00u && cp <= 0x1FFFu)) {
    return true;
  }
  // Zero-width non-joiner / joiner (Join_Control в Perl/Rust \w).
  if (cp == 0x200Cu || cp == 0x200Du) {
    return true;
  }
  // Соединительная пунктуация Pc (undertie и полноширинное подчёркивание).
  if (cp == 0x203Fu || cp == 0x2040u || cp == 0x2054u || cp == 0xFE33u ||
      cp == 0xFE34u || (cp >= 0xFE4Du && cp <= 0xFE4Fu) || cp == 0xFF3Fu) {
    return true;
  }
  // Хирагана, катакана, CJK, хангыль, полноширинные буквы/цифры.
  if ((cp >= 0x3041u && cp <= 0x30FFu) || (cp >= 0x3400u && cp <= 0x4DBFu) ||
      (cp >= 0x4E00u && cp <= 0x9FFFu) || (cp >= 0xAC00u && cp <= 0xD7AFu) ||
      (cp >= 0xFF10u && cp <= 0xFF19u) || (cp >= 0xFF21u && cp <= 0xFF3Au) ||
      (cp >= 0xFF41u && cp <= 0xFF5Au) || (cp >= 0x20000u && cp <= 0x2FA1Fu)) {
    return true;
  }
  return false;
}

// Проверяет условие границы слова (?:^|\b|\W) / (?:\b|\W|$) в позиции pos в haystack.
bool is_word_boundary_position(
    const std::vector<char32_t>& haystack_cps, std::size_t pos) noexcept {
  const std::size_t n = haystack_cps.size();
  if (pos == 0 || pos >= n) {
    return true;
  }
  return !is_unicode_word_char(haystack_cps[pos - 1]) ||
         !is_unicode_word_char(haystack_cps[pos]);
}

// Экранирует метасимволы регулярного выражения (эквивалент regex::escape в Rust).
void append_regex_escaped(std::string_view text, std::string& out) {
  for (const char ch : text) {
    switch (ch) {
      case '\\':
      case '.':
      case '+':
      case '*':
      case '?':
      case '(':
      case ')':
      case '|':
      case '[':
      case ']':
      case '{':
      case '}':
      case '^':
      case '$':
      case '#':
      case '&':
      case '-':
      case '~':
        out.push_back('\\');
        out.push_back(ch);
        break;
      default:
        out.push_back(ch);
        break;
    }
  }
}

// Экранирует метасимволы для ECMAScript std::regex (без экранирования обычных символов #, &, ~).
void append_ecmascript_escaped(std::string_view text, std::string& out) {
  for (const char ch : text) {
    switch (ch) {
      case '\\':
      case '.':
      case '+':
      case '*':
      case '?':
      case '(':
      case ')':
      case '|':
      case '[':
      case ']':
      case '{':
      case '}':
      case '^':
      case '$':
        out.push_back('\\');
        out.push_back(ch);
        break;
      default:
        out.push_back(ch);
        break;
    }
  }
}

// Преобразует glob в упрощённую внутреннюю часть regex (свёртка ?*? -> .{2,}).
std::string build_glob_regex_body(std::string_view glob, bool for_ecmascript) {
  std::string joined;
  joined.reserve(glob.size() * 2);

  std::size_t i = 0;
  const std::size_t n = glob.size();
  while (i < n) {
    const std::size_t lit_start = i;
    while (i < n && glob[i] != '?' && glob[i] != '*') {
      ++i;
    }
    if (i > lit_start) {
      if (for_ecmascript) {
        append_ecmascript_escaped(glob.substr(lit_start, i - lit_start), joined);
      } else {
        append_regex_escaped(glob.substr(lit_start, i - lit_start), joined);
      }
    }

    std::size_t question_marks = 0;
    bool has_star = false;
    while (i < n && (glob[i] == '?' || glob[i] == '*')) {
      if (glob[i] == '?') {
        ++question_marks;
      } else {
        has_star = true;
      }
      ++i;
    }
    if (has_star) {
      joined.append(".{");
      joined.append(std::to_string(question_marks));
      joined.append(",}");
    } else if (question_marks > 0) {
      joined.append(".{");
      joined.append(std::to_string(question_marks));
      joined.push_back('}');
    }
  }

  return joined;
}

// Экранирует `\` и `.` в ключе при сворачивании словаря (bulk_push_rule_evaluator.py).
std::string escape_flattened_key_segment(std::string_view key) {
  std::string out;
  out.reserve(key.size());
  for (const char ch : key) {
    if (ch == '\\') {
      out.append("\\\\");
    } else if (ch == '.') {
      out.append("\\.");
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

void flatten_dict_recursive(
    const pcp::Json& dict,
    const std::string& prefix,
    FlattenedEventMap& result) {
  if (!dict.is_object()) {
    return;
  }
  for (auto it = dict.begin(); it != dict.end(); ++it) {
    const std::string escaped = escape_flattened_key_segment(it.key());
    const std::string full_key = prefix.empty() ? escaped : (prefix + "." + escaped);
    const pcp::Json& value = it.value();

    if (is_simple_value(value)) {
      if (auto simple = SimpleJsonValue::try_from_json(value)) {
        result.insert_or_assign(full_key, JsonValue::from_simple(std::move(*simple)));
      }
    } else if (value.is_array()) {
      std::vector<SimpleJsonValue> filtered;
      filtered.reserve(value.size());
      for (const auto& elem : value) {
        if (is_simple_value(elem)) {
          if (auto simple = SimpleJsonValue::try_from_json(elem)) {
            filtered.push_back(std::move(*simple));
          }
        }
      }
      result.insert_or_assign(full_key, JsonValue::from_array(std::move(filtered)));
    } else if (value.is_object()) {
      flatten_dict_recursive(value, full_key, result);
    }
  }
}

// Пытается привести уровень прав в старых версиях комнат к int64 (аналог int(level) в Python).
std::optional<std::int64_t> coerce_legacy_power_level(const pcp::Json& level) {
  if (level.is_boolean()) {
    return level.get<bool>() ? 1 : 0;
  }
  if (level.is_number_integer()) {
    if (level.is_number_unsigned()) {
      const auto u = level.get<std::uint64_t>();
      if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
        return std::nullopt;
      }
      return static_cast<std::int64_t>(u);
    }
    return level.get<std::int64_t>();
  }
  if (level.is_number_float()) {
    const double d = level.get<double>();
    if (!std::isfinite(d)) {
      return std::nullopt;
    }
    return static_cast<std::int64_t>(std::trunc(d));
  }
  if (level.is_string()) {
    std::string_view sv = level.get_ref<const std::string&>();
    while (!sv.empty() && (sv.front() == ' ' || sv.front() == '\t' ||
                           sv.front() == '\r' || sv.front() == '\n')) {
      sv.remove_prefix(1);
    }
    while (!sv.empty() && (sv.back() == ' ' || sv.back() == '\t' ||
                           sv.back() == '\r' || sv.back() == '\n')) {
      sv.remove_suffix(1);
    }
    if (sv.empty()) {
      return std::nullopt;
    }
    if (sv.front() == '+') {
      sv.remove_prefix(1);
    }
    std::int64_t parsed = 0;
    const auto res = std::from_chars(sv.data(), sv.data() + sv.size(), parsed);
    if (res.ec == std::errc{} && res.ptr == sv.data() + sv.size()) {
      return parsed;
    }
    return std::nullopt;
  }
  return std::nullopt;
}

// Преобразует StateMap<string> в двухуровневый словарь {type -> {state_key -> event_id}}.
std::map<std::string, std::map<std::string, std::string>> state_as_two_level_dict(
    const pcp::types::StateMap<std::string>& state) {
  std::map<std::string, std::map<std::string, std::string>> ret;
  for (const auto& [k, v] : state) {
    ret[k.first][k.second] = v;
  }
  return ret;
}

}  // namespace

// ============================================================================
// Утилиты push-движка и GlobMatcher (rust/src/push/utils.rs)
// ============================================================================

std::string get_localpart_from_id(std::string_view id) {
  const std::size_t colon = id.find(':');
  if (colon == std::string_view::npos) {
    throw std::invalid_argument("ID does not contain colon: " + std::string(id));
  }
  const std::string_view localpart = id.substr(0, colon);
  if (localpart.empty()) {
    throw std::invalid_argument("Invalid ID " + std::string(id));
  }
  // Отбрасываем первый символ-сигил (например, '@').
  return std::string(localpart.substr(1));
}

std::string glob_to_regex_string(std::string_view glob, GlobMatchType match_type) {
  const std::string joined = build_glob_regex_body(glob, /*for_ecmascript=*/false);
  if (match_type == GlobMatchType::Whole) {
    return "\\A" + joined + "\\z";
  }
  return "(?:^|\\b|\\W)" + joined + "(?:\\b|\\W|$)";
}

std::regex glob_to_regex(std::string_view glob, GlobMatchType match_type) {
  const std::string joined = build_glob_regex_body(glob, /*for_ecmascript=*/true);
  const std::string pattern = (match_type == GlobMatchType::Whole)
                                  ? ("^" + joined + "$")
                                  : ("(?:^|\\b|\\W)" + joined + "(?:\\b|\\W|$)");
  return std::regex(pattern, std::regex::ECMAScript | std::regex::icase);
}

GlobMatcher::GlobMatcher(std::string_view glob, GlobMatchType match_type)
    : match_type_(match_type) {
  const std::string lowered = pcp::util::unicode_lowercase_utf8(glob);
  const bool has_wildcards =
      lowered.find('*') != std::string::npos || lowered.find('?') != std::string::npos;

  if (!has_wildcards) {
    lowered_literal_ = lowered;
    if (match_type == GlobMatchType::Whole) {
      mode_ = Mode::WholeLiteral;
    } else {
      mode_ = Mode::WordLiteral;
      literal_cps_ = decode_utf8_codepoints(lowered_literal_);
    }
    return;
  }

  mode_ = Mode::Pattern;
  const std::vector<char32_t> pat_cps = decode_utf8_codepoints(lowered);
  std::size_t i = 0;
  const std::size_t n = pat_cps.size();
  while (i < n) {
    if (pat_cps[i] != U'*' && pat_cps[i] != U'?') {
      steps_.push_back(Step{StepKind::Char, pat_cps[i]});
      ++i;
      continue;
    }
    // Сворачиваем серию подстановок (? и *) в ровно question_marks одиночных
    // шагов + максимум один шаг Star (исключает экспоненциальный откат).
    std::size_t question_marks = 0;
    bool has_star = false;
    while (i < n && (pat_cps[i] == U'*' || pat_cps[i] == U'?')) {
      if (pat_cps[i] == U'?') {
        ++question_marks;
      } else {
        has_star = true;
      }
      ++i;
    }
    for (std::size_t q = 0; q < question_marks; ++q) {
      steps_.push_back(Step{StepKind::AnyNonNewline, 0});
    }
    if (has_star) {
      steps_.push_back(Step{StepKind::AnyNonNewlineStar, 0});
    }
  }
}

bool GlobMatcher::is_match(std::string_view haystack) const {
  const std::string lowered_haystack = pcp::util::unicode_lowercase_utf8(haystack);

  if (mode_ == Mode::WholeLiteral) {
    return lowered_haystack == lowered_literal_;
  }

  if (mode_ == Mode::WordLiteral) {
    // Быстрая проверка подстроки (как в rust/src/push/utils.rs: Matcher::Word).
    if (lowered_haystack.find(lowered_literal_) == std::string::npos) {
      return false;
    }
    const std::vector<char32_t> haystack_cps = decode_utf8_codepoints(lowered_haystack);
    return match_literal_word(haystack_cps);
  }

  const std::vector<char32_t> haystack_cps = decode_utf8_codepoints(lowered_haystack);
  if (match_type_ == GlobMatchType::Whole) {
    return match_pattern_whole(haystack_cps);
  }
  return match_pattern_word(haystack_cps);
}

bool GlobMatcher::match_literal_word(
    const std::vector<char32_t>& haystack_cps) const {
  const std::size_t n = haystack_cps.size();
  const std::size_t m = literal_cps_.size();
  if (m > n) {
    return false;
  }
  for (std::size_t pos = 0; pos + m <= n; ++pos) {
    if (!is_word_boundary_position(haystack_cps, pos)) {
      continue;
    }
    bool equal = true;
    for (std::size_t j = 0; j < m; ++j) {
      if (haystack_cps[pos + j] != literal_cps_[j]) {
        equal = false;
        break;
      }
    }
    if (equal && is_word_boundary_position(haystack_cps, pos + m)) {
      return true;
    }
  }
  return false;
}

bool GlobMatcher::match_pattern_whole(
    const std::vector<char32_t>& haystack_cps) const {
  const std::size_t m = steps_.size();
  std::vector<std::uint8_t> cur(m + 1, 0);
  std::vector<std::uint8_t> next(m + 1, 0);

  auto close_eps = [&](std::vector<std::uint8_t>& states) {
    for (std::size_t j = 0; j < m; ++j) {
      if (states[j] && steps_[j].kind == StepKind::AnyNonNewlineStar) {
        states[j + 1] = 1;
      }
    }
  };

  cur[0] = 1;
  close_eps(cur);

  for (const char32_t ch : haystack_cps) {
    std::fill(next.begin(), next.end(), 0);
    bool any = false;
    for (std::size_t j = 0; j < m; ++j) {
      if (!cur[j]) {
        continue;
      }
      const Step& step = steps_[j];
      if (step.kind == StepKind::Char) {
        if (ch == step.ch) {
          next[j + 1] = 1;
          any = true;
        }
      } else if (step.kind == StepKind::AnyNonNewline) {
        if (ch != U'\n') {
          next[j + 1] = 1;
          any = true;
        }
      } else {
        // AnyNonNewlineStar: остаёмся в состоянии j при любом символе кроме '\n'.
        if (ch != U'\n') {
          next[j] = 1;
          any = true;
        }
      }
    }
    if (!any) {
      return false;
    }
    close_eps(next);
    cur.swap(next);
  }

  return cur[m] != 0;
}

bool GlobMatcher::match_pattern_word(
    const std::vector<char32_t>& haystack_cps) const {
  const std::size_t n = haystack_cps.size();
  const std::size_t m = steps_.size();
  std::vector<std::uint8_t> cur(m + 1, 0);
  std::vector<std::uint8_t> next(m + 1, 0);

  auto close_eps = [&](std::vector<std::uint8_t>& states) {
    for (std::size_t j = 0; j < m; ++j) {
      if (states[j] && steps_[j].kind == StepKind::AnyNonNewlineStar) {
        states[j + 1] = 1;
      }
    }
  };

  for (std::size_t pos = 0; pos <= n; ++pos) {
    if (is_word_boundary_position(haystack_cps, pos)) {
      cur[0] = 1;
    }
    close_eps(cur);
    if (cur[m] && is_word_boundary_position(haystack_cps, pos)) {
      return true;
    }
    if (pos == n) {
      break;
    }

    const char32_t ch = haystack_cps[pos];
    std::fill(next.begin(), next.end(), 0);
    for (std::size_t j = 0; j < m; ++j) {
      if (!cur[j]) {
        continue;
      }
      const Step& step = steps_[j];
      if (step.kind == StepKind::Char) {
        if (ch == step.ch) {
          next[j + 1] = 1;
        }
      } else if (step.kind == StepKind::AnyNonNewline) {
        if (ch != U'\n') {
          next[j + 1] = 1;
        }
      } else {
        if (ch != U'\n') {
          next[j] = 1;
        }
      }
    }
    cur.swap(next);
  }

  return false;
}

GlobMatcher get_glob_matcher(std::string_view glob, GlobMatchType match_type) {
  return GlobMatcher(glob, match_type);
}

// ============================================================================
// PushRuleEvaluator (перевод rust/src/push/evaluator.rs)
// ============================================================================

const std::vector<std::string>& known_room_version_push_flags() {
  static const std::vector<std::string> kFlags = {
      std::string(pcp::api::PushRuleRoomFlag::EXTENSIBLE_EVENTS),
  };
  return kFlags;
}

const std::vector<std::string>& safe_extensible_events_rule_ids() {
  static const std::vector<std::string> kSafeRuleIds = {
      "global/override/.m.rule.master",
      "global/override/.m.rule.roomnotif",
      "global/content/.m.rule.contains_user_name",
  };
  return kSafeRuleIds;
}

PushRuleEvaluator::PushRuleEvaluator(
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
    bool msc4306_enabled)
    : flattened_keys_(std::move(flattened_keys)),
      has_mentions_(has_mentions),
      room_member_count_(room_member_count),
      notification_power_levels_(std::move(notification_power_levels)),
      sender_power_level_(sender_power_level),
      related_events_flattened_(std::move(related_events_flattened)),
      related_event_match_enabled_(related_event_match_enabled),
      room_version_feature_flags_(std::move(room_version_feature_flags)),
      msc3931_enabled_(msc3931_enabled),
      msc4210_enabled_(msc4210_enabled),
      msc4306_enabled_(msc4306_enabled) {
  if (const auto it = flattened_keys_.find("content.body");
      it != flattened_keys_.end()) {
    if (const auto* val = it->second.as_value()) {
      if (const auto* str = val->as_string()) {
        body_ = *str;
      }
    }
  }
}

PushRuleEvaluator PushRuleEvaluator::from_event(
    const pcp::events::EventBase& event,
    std::uint64_t room_member_count,
    std::optional<std::int64_t> sender_power_level,
    std::map<std::string, std::int64_t> notification_power_levels,
    RelatedEventsFlattenedMap related_events_flattened,
    bool related_event_match_enabled,
    bool msc3931_enabled,
    bool msc4210_enabled,
    bool msc4306_enabled) {
  const bool has_mentions =
      event.content().is_object() &&
      event.content().contains(std::string(pcp::api::EventContentFields::MENTIONS));

  std::vector<std::string> flags;
  flags.reserve(event.room_version().msc3931_push_features.size());
  for (const auto f : event.room_version().msc3931_push_features) {
    flags.emplace_back(f);
  }

  return PushRuleEvaluator(
      flatten_event(event),
      has_mentions,
      room_member_count,
      sender_power_level,
      std::move(notification_power_levels),
      std::move(related_events_flattened),
      related_event_match_enabled,
      std::move(flags),
      msc3931_enabled,
      msc4210_enabled,
      msc4306_enabled);
}

std::vector<Action> PushRuleEvaluator::run(
    const FilteredPushRules& push_rules,
    std::optional<std::string_view> user_id,
    std::optional<std::string_view> display_name,
    std::optional<bool> msc4306_thread_subscription_state) const {
  const std::string_view extev_flag = pcp::api::PushRuleRoomFlag::EXTENSIBLE_EVENTS;
  const bool supports_extensible_events =
      std::find(room_version_feature_flags_.begin(),
                room_version_feature_flags_.end(),
                extev_flag) != room_version_feature_flags_.end();
  const auto& safe_rule_ids = safe_extensible_events_rule_ids();

  std::vector<Action> matched_actions;
  bool found = false;

  push_rules.for_each_rule([&](const PushRule& push_rule, bool enabled) -> bool {
    if (!enabled) {
      return true;
    }

    const std::string& rule_id = push_rule.rule_id;

    // Для обратной совместимости устаревшие правила упоминаний отключаются,
    // если событие содержит поле `m.mentions` или включён флаг MSC4210.
    if ((has_mentions_ || msc4210_enabled_) &&
        (rule_id == "global/override/.m.rule.contains_display_name" ||
         rule_id == "global/content/.m.rule.contains_user_name" ||
         rule_id == "global/override/.m.rule.roomnotif")) {
      return true;
    }

    const bool safe_from_rver_condition =
        std::find(safe_rule_ids.begin(), safe_rule_ids.end(), rule_id) !=
        safe_rule_ids.end();
    bool has_rver_condition = false;

    for (const auto& condition : push_rule.conditions) {
      has_rver_condition = has_rver_condition || condition.is_room_version_supports();
      try {
        if (!match_condition(
                condition, user_id, display_name, msc4306_thread_subscription_state)) {
          return true;
        }
      } catch (const std::exception& err) {
        rust_push_logger()->warningf("Condition match failed %s", err.what());
        return true;
      }
    }

    // MSC3932: в версиях комнат с поддержкой расширяемых событий отключаем правила,
    // не содержащие ни одного условия MSC3931 room_version_supports (кроме безопасного списка).
    if (!has_rver_condition && !safe_from_rver_condition &&
        supports_extensible_events) {
      return true;
    }

    matched_actions.reserve(push_rule.actions.size());
    for (const auto& action : push_rule.actions) {
      // Отфильтровываем `dont_notify` и `coalesce`, так как они не выполняют действий.
      if (!action.is_dont_notify() && !action.is_coalesce()) {
        matched_actions.push_back(action);
      }
    }
    found = true;
    return false;
  });

  return found ? matched_actions : std::vector<Action>{};
}

bool PushRuleEvaluator::matches(
    const Condition& condition,
    std::optional<std::string_view> user_id,
    std::optional<std::string_view> display_name,
    std::optional<bool> msc4306_thread_subscription_state) const {
  try {
    return match_condition(
        condition, user_id, display_name, msc4306_thread_subscription_state);
  } catch (const std::exception& err) {
    rust_push_logger()->warningf("Condition match failed %s", err.what());
    return false;
  }
}

bool PushRuleEvaluator::match_condition(
    const Condition& condition,
    std::optional<std::string_view> user_id,
    std::optional<std::string_view> display_name,
    std::optional<bool> msc4306_thread_subscription_state) const {
  const KnownCondition* known = condition.as_known();
  if (known == nullptr) {
    return false;
  }

  return std::visit(
      [&](const auto& c) -> bool {
        using T = std::decay_t<decltype(c)>;

        if constexpr (std::is_same_v<T, EventMatchCondition>) {
          return match_event_match(flattened_keys_, c.key, c.pattern);
        } else if constexpr (std::is_same_v<T, EventMatchTypeCondition>) {
          if (!user_id.has_value()) {
            return false;
          }
          if (c.pattern_type == EventMatchPatternType::UserId) {
            return match_event_match(flattened_keys_, c.key, *user_id);
          }
          const std::string localpart = get_localpart_from_id(*user_id);
          return match_event_match(flattened_keys_, c.key, localpart);
        } else if constexpr (std::is_same_v<T, EventPropertyIsCondition>) {
          return match_event_property_is(c);
        } else if constexpr (std::is_same_v<T, RelatedEventMatchCondition>) {
          std::optional<std::string_view> key_view;
          if (c.key.has_value()) key_view = *c.key;
          std::optional<std::string_view> pat_view;
          if (c.pattern.has_value()) pat_view = *c.pattern;
          return match_related_event_match(
              c.rel_type, c.include_fallbacks, key_view, pat_view);
        } else if constexpr (std::is_same_v<T, RelatedEventMatchTypeCondition>) {
          if (!user_id.has_value()) {
            return false;
          }
          if (c.pattern_type == EventMatchPatternType::UserId) {
            return match_related_event_match(
                c.rel_type, c.include_fallbacks, c.key, *user_id);
          }
          const std::string localpart = get_localpart_from_id(*user_id);
          return match_related_event_match(
              c.rel_type, c.include_fallbacks, c.key, localpart);
        } else if constexpr (std::is_same_v<T, EventPropertyContainsCondition>) {
          return match_event_property_contains(c.key, c.value);
        } else if constexpr (std::is_same_v<T, EventPropertyIsTypeCondition>) {
          if (!user_id.has_value()) {
            return false;
          }
          std::string value_str;
          if (c.value_type == EventMatchPatternType::UserId) {
            value_str = std::string(*user_id);
          } else {
            value_str = get_localpart_from_id(*user_id);
          }
          return match_event_property_contains(
              c.key, SimpleJsonValue::from_string(std::move(value_str)));
        } else if constexpr (std::is_same_v<T, ContainsDisplayNameCondition>) {
          if (!display_name.has_value() || display_name->empty()) {
            return false;
          }
          return get_glob_matcher(*display_name, GlobMatchType::Word)
              .is_match(body_);
        } else if constexpr (std::is_same_v<T, RoomMemberCountCondition>) {
          if (!c.is.has_value()) {
            return false;
          }
          return match_member_count(*c.is);
        } else if constexpr (std::is_same_v<T, SenderNotificationPermissionCondition>) {
          if (!sender_power_level_.has_value()) {
            return false;
          }
          const auto it = notification_power_levels_.find(c.key);
          const std::int64_t required_level =
              (it != notification_power_levels_.end()) ? it->second : 50;
          return *sender_power_level_ >= required_level;
        } else if constexpr (std::is_same_v<T, RoomVersionSupportsCondition>) {
          if (!msc3931_enabled_) {
            return false;
          }
          const auto& known_flags = known_room_version_push_flags();
          const bool is_known_flag =
              std::find(known_flags.begin(), known_flags.end(), c.feature) !=
              known_flags.end();
          const bool supported_by_room =
              std::find(room_version_feature_flags_.begin(),
                        room_version_feature_flags_.end(),
                        c.feature) != room_version_feature_flags_.end();
          return is_known_flag && supported_by_room;
        } else {
          static_assert(std::is_same_v<T, Msc4306ThreadSubscriptionCondition>);
          if (!msc4306_enabled_) {
            return false;
          }
          return msc4306_thread_subscription_state.has_value() &&
                 *msc4306_thread_subscription_state == c.subscribed;
        }
      },
      *known);
}

bool PushRuleEvaluator::match_event_match(
    const FlattenedEventMap& flattened_event,
    std::string_view key,
    std::string_view pattern) const {
  const auto it = flattened_event.find(std::string(key));
  if (it == flattened_event.end()) {
    return false;
  }
  const auto* simple = it->second.as_value();
  if (simple == nullptr) {
    return false;
  }
  const auto* haystack = simple->as_string();
  if (haystack == nullptr) {
    return false;
  }

  // Для content.body сопоставляем по границам слов, для остальных полей — целиком.
  const GlobMatchType match_type =
      (key == "content.body") ? GlobMatchType::Word : GlobMatchType::Whole;

  return get_glob_matcher(pattern, match_type).is_match(*haystack);
}

bool PushRuleEvaluator::match_event_property_is(
    const EventPropertyIsCondition& event_property_is) const {
  const auto it = flattened_keys_.find(event_property_is.key);
  if (it == flattened_keys_.end()) {
    return false;
  }
  const auto* haystack = it->second.as_value();
  if (haystack == nullptr) {
    return false;
  }
  return *haystack == event_property_is.value;
}

bool PushRuleEvaluator::match_related_event_match(
    std::string_view rel_type,
    std::optional<bool> include_fallbacks,
    std::optional<std::string_view> key,
    std::optional<std::string_view> pattern) const {
  if (!related_event_match_enabled_) {
    return false;
  }
  const auto it = related_events_flattened_.find(std::string(rel_type));
  if (it == related_events_flattened_.end()) {
    return false;
  }
  const FlattenedEventMap& related_event = it->second;

  if (!include_fallbacks.value_or(false) &&
      related_event.contains("im.vector.is_falling_back")) {
    return false;
  }

  if (!key.has_value()) {
    return true;
  }
  if (!pattern.has_value()) {
    return false;
  }
  return match_event_match(related_event, *key, *pattern);
}

bool PushRuleEvaluator::match_event_property_contains(
    std::string_view key, const SimpleJsonValue& value) const {
  const auto it = flattened_keys_.find(std::string(key));
  if (it == flattened_keys_.end()) {
    return false;
  }
  const auto* haystack = it->second.as_array();
  if (haystack == nullptr) {
    return false;
  }
  return std::find(haystack->begin(), haystack->end(), value) != haystack->end();
}

bool PushRuleEvaluator::match_member_count(std::string_view is_clause) const {
  // Точный разбор выражения `^([=<>]*)([0-9]+)$` из rust/src/push/evaluator.rs.
  std::size_t pos = 0;
  const std::size_t n = is_clause.size();
  while (pos < n &&
         (is_clause[pos] == '=' || is_clause[pos] == '<' || is_clause[pos] == '>')) {
    ++pos;
  }
  const std::string_view ineq = is_clause.substr(0, pos);
  const std::string_view digits = is_clause.substr(pos);
  if (digits.empty()) {
    throw std::invalid_argument("bad 'is' clause");
  }
  for (const char ch : digits) {
    if (ch < '0' || ch > '9') {
      throw std::invalid_argument("bad 'is' clause");
    }
  }

  std::uint64_t rhs = 0;
  const auto res = std::from_chars(digits.data(), digits.data() + digits.size(), rhs);
  if (res.ec != std::errc{} || res.ptr != digits.data() + digits.size()) {
    throw std::invalid_argument("invalid integer in 'is' clause");
  }

  if (ineq.empty() || ineq == "==") return room_member_count_ == rhs;
  if (ineq == "<") return room_member_count_ < rhs;
  if (ineq == ">") return room_member_count_ > rhs;
  if (ineq == ">=") return room_member_count_ >= rhs;
  if (ineq == "<=") return room_member_count_ <= rhs;
  return false;
}

std::vector<Action> actions_for_event(
    const pcp::events::EventBase& event,
    const FilteredPushRules& push_rules,
    std::uint64_t room_member_count,
    std::optional<std::int64_t> sender_power_level,
    const std::map<std::string, std::int64_t>& notification_power_levels,
    std::optional<std::string_view> user_id,
    std::optional<std::string_view> display_name,
    const RelatedEventsFlattenedMap& related_events_flattened,
    bool related_event_match_enabled,
    bool msc3931_enabled,
    bool msc4210_enabled,
    bool msc4306_enabled,
    std::optional<bool> msc4306_thread_subscription_state) {
  PushRuleEvaluator evaluator = PushRuleEvaluator::from_event(
      event,
      room_member_count,
      sender_power_level,
      notification_power_levels,
      related_events_flattened,
      related_event_match_enabled,
      msc3931_enabled,
      msc4210_enabled,
      msc4306_enabled);
  return evaluator.run(
      push_rules, user_id, display_name, msc4306_thread_subscription_state);
}

// ============================================================================
// Правила фильтрации приглашений (synapse/storage/invite_rule.py)
// ============================================================================

MSC4155InviteRulesConfig::MSC4155InviteRulesConfig(const pcp::Json& account_data) {
  auto process_field = [](const pcp::Json& obj,
                          std::string_view field_name,
                          std::vector<GlobMatcher>& ruleset) {
    const auto it = obj.find(std::string(field_name));
    if (it == obj.end() || !it->is_array()) {
      return;
    }
    for (const auto& entry : *it) {
      if (!entry.is_string()) {
        continue;
      }
      const auto& value = entry.get_ref<const std::string&>();
      if (value.empty()) {
        continue;
      }
      if (value.size() > 255) {
        evaluator_logger()->debugf(
            "Ignoring invite config glob pattern that is >255 bytes: %s",
            value.c_str());
        continue;
      }
      try {
        ruleset.emplace_back(value, GlobMatchType::Whole);
      } catch (const std::exception& e) {
        evaluator_logger()->debugf(
            "Could not process '%s' field of invite rule config, ignoring: %s",
            value.c_str(),
            e.what());
      }
    }
  };

  if (account_data.is_object()) {
    process_field(account_data, "allowed_users", allowed_users_);
    process_field(account_data, "ignored_users", ignored_users_);
    process_field(account_data, "blocked_users", blocked_users_);
    process_field(account_data, "allowed_servers", allowed_servers_);
    process_field(account_data, "ignored_servers", ignored_servers_);
    process_field(account_data, "blocked_servers", blocked_servers_);
  }
}

InviteRule MSC4155InviteRulesConfig::get_invite_rule(
    std::string_view inviter_user_id) const {
  const pcp::types::UserID user = pcp::types::UserID::from_string(inviter_user_id);

  // Порядок строгий: сначала правила пользователей, затем правила серверов;
  // внутри каждой группы: Allow -> Ignore -> Block.
  const std::array<std::pair<const std::vector<GlobMatcher>*, InviteRule>, 3>
      user_groups = {{
          {&allowed_users_, InviteRule::Allow},
          {&ignored_users_, InviteRule::Ignore},
          {&blocked_users_, InviteRule::Block},
      }};
  for (const auto& [patterns, rule] : user_groups) {
    for (const auto& matcher : *patterns) {
      if (matcher.is_match(inviter_user_id)) {
        return rule;
      }
    }
  }

  const std::array<std::pair<const std::vector<GlobMatcher>*, InviteRule>, 3>
      server_groups = {{
          {&allowed_servers_, InviteRule::Allow},
          {&ignored_servers_, InviteRule::Ignore},
          {&blocked_servers_, InviteRule::Block},
      }};
  for (const auto& [patterns, rule] : server_groups) {
    for (const auto& matcher : *patterns) {
      if (matcher.is_match(user.domain)) {
        return rule;
      }
    }
  }

  return InviteRule::Allow;
}

MSC4380InviteRulesConfig MSC4380InviteRulesConfig::from_account_data(
    const pcp::Json& data) {
  InviteRule rule = InviteRule::Allow;
  if (data.is_object()) {
    const auto it = data.find("default_action");
    if (it != data.end() && it->is_string() &&
        it->get_ref<const std::string&>() == "block") {
      rule = InviteRule::Block;
    }
  }
  return MSC4380InviteRulesConfig(rule);
}

// ============================================================================
// Хелперы сворачивания словарей, непрочитанных и уровней прав
// ============================================================================

const pcp::types::StateKey& create_state_key() {
  static const pcp::types::StateKey kKey{
      std::string(pcp::api::EventTypes::Create), ""};
  return kKey;
}

const pcp::types::StateKey& power_levels_state_key() {
  static const pcp::types::StateKey kKey{
      std::string(pcp::api::EventTypes::PowerLevels), ""};
  return kKey;
}

bool is_simple_value(const pcp::Json& value) noexcept {
  return value.is_boolean() || value.is_string() || value.is_number_integer() ||
         value.is_null();
}

FlattenedEventMap flatten_dict(const pcp::Json& dict) {
  FlattenedEventMap result;
  flatten_dict_recursive(dict, "", result);
  return result;
}

FlattenedEventMap flatten_event(const pcp::events::EventBase& event) {
  FlattenedEventMap result = flatten_dict(event.get_dict());

  // MSC1767 / MSC3932: в комнатах с расширяемыми событиями подменяем content.body
  // текстовым представлением из m.markup (или org.matrix.msc1767.markup).
  if (event.room_version().has_push_feature(
          pcp::api::PushRuleRoomFlag::EXTENSIBLE_EVENTS)) {
    const pcp::Json& content = event.content();
    const pcp::Json* markup = nullptr;
    if (content.is_object()) {
      const bool unstable_v10 =
          event.room_version().identifier.starts_with("org.matrix.msc1767.");
      const std::string markup_key =
          unstable_v10 ? "org.matrix.msc1767.markup" : "m.markup";
      if (const auto it = content.find(markup_key); it != content.end()) {
        markup = &(*it);
      }
    }
    if (markup != nullptr && markup->is_array()) {
      std::string text;
      for (const auto& rep : *markup) {
        if (!rep.is_object()) {
          // Невалидная разметка — прекращаем разбор.
          break;
        }
        std::string mimetype = "text/plain";
        if (const auto mt_it = rep.find("mimetype"); mt_it != rep.end()) {
          if (mt_it->is_string()) {
            mimetype = mt_it->get<std::string>();
          } else {
            mimetype.clear();
          }
        }
        if (mimetype == "text/plain") {
          if (const auto body_it = rep.find("body");
              body_it != rep.end() && body_it->is_string()) {
            text = pcp::util::unicode_lowercase_utf8(
                body_it->get_ref<const std::string&>());
            break;
          }
        }
      }
      result.insert_or_assign("content.body", JsonValue::from_string(std::move(text)));
    }
  }

  return result;
}

bool should_count_as_unread(
    const pcp::events::EventBase& event, bool context_rejected) {
  if (context_rejected || event.internal_metadata().is_soft_failed()) {
    return false;
  }

  // Исключаем уведомления m.notice.
  if (!event.is_state() && event.type() == pcp::api::EventTypes::Message &&
      event.content().is_object()) {
    const auto it = event.content().find("msgtype");
    if (it != event.content().end() && it->is_string() &&
        it->get_ref<const std::string&>() == "m.notice") {
      return false;
    }
  }

  // Исключаем редактирования (m.replace).
  const auto relates_to = pcp::events::relation_from_event(event);
  if (relates_to.has_value() &&
      relates_to->rel_type == pcp::api::RelationTypes::REPLACE) {
    return false;
  }

  // События с непустой строкой content.body считаются непрочитанными.
  if (event.content().is_object()) {
    const auto body_it = event.content().find("body");
    if (body_it != event.content().end() && body_it->is_string() &&
        !body_it->get_ref<const std::string&>().empty()) {
      return true;
    }
  }

  // Отдельные события состояния отмечаются как непрочитанные.
  if (event.is_state()) {
    for (const auto st_type : STATE_EVENT_TYPES_TO_MARK_UNREAD) {
      if (event.type() == st_type) {
        return true;
      }
    }
  }

  // Зашифрованные не-state события отмечаются как непрочитанные.
  if (!event.is_state() && event.type() == pcp::api::EventTypes::Encrypted) {
    return true;
  }

  return false;
}

std::set<pcp::types::StateKey> auth_types_for_event(
    const pcp::api::RoomVersion& room_version,
    const pcp::events::EventBase& event) {
  if (event.type() == pcp::api::EventTypes::Create) {
    return {};
  }

  std::set<pcp::types::StateKey> auth_types = {
      power_levels_state_key(),
      {std::string(pcp::api::EventTypes::Member), event.sender()},
      create_state_key(),
  };

  if (event.type() == pcp::api::EventTypes::Member) {
    const auto membership = event.membership();
    if (membership.has_value()) {
      if (*membership == pcp::api::Membership::JOIN ||
          *membership == pcp::api::Membership::INVITE ||
          *membership == pcp::api::Membership::KNOCK) {
        auth_types.emplace(std::string(pcp::api::EventTypes::JoinRules), "");
      }

      if (event.state_key().has_value()) {
        auth_types.emplace(
            std::string(pcp::api::EventTypes::Member), *event.state_key());
      }

      if (*membership == pcp::api::Membership::INVITE &&
          event.content().is_object()) {
        const auto tpi_it = event.content().find("third_party_invite");
        if (tpi_it != event.content().end() && tpi_it->is_object()) {
          const auto signed_it = tpi_it->find("signed");
          if (signed_it != tpi_it->end() && signed_it->is_object()) {
            const auto tok_it = signed_it->find("token");
            if (tok_it != signed_it->end() && tok_it->is_string()) {
              auth_types.emplace(
                  std::string(pcp::api::EventTypes::ThirdPartyInvite),
                  tok_it->get<std::string>());
            }
          }
        }
      }

      if (room_version.restricted_join_rule &&
          *membership == pcp::api::Membership::JOIN &&
          event.content().is_object()) {
        const auto auth_user_it = event.content().find(
            std::string(pcp::api::EventContentFields::AUTHORISING_USER));
        if (auth_user_it != event.content().end() && auth_user_it->is_string()) {
          auth_types.emplace(
              std::string(pcp::api::EventTypes::Member),
              auth_user_it->get<std::string>());
        }
      }
    }
  }

  return auth_types;
}

std::int64_t get_user_power_level(
    std::string_view user_id,
    const pcp::types::StateMap<pcp::events::EventPtr>& auth_events) {
  const auto create_it = auth_events.find(create_state_key());
  if (create_it == auth_events.end() || !create_it->second) {
    throw std::logic_error(
        "A create event in the auth events chain is required to calculate user "
        "power level correctly, but was not found. This indicates a bug");
  }
  const pcp::events::EventBase& create_event = *create_it->second;

  // MSC4289 (комнаты v12 / Hydra): создатели комнаты всегда имеют бесконечный уровень прав.
  if (create_event.room_version().msc4289_creator_power_enabled) {
    if (pcp::events::is_creator(create_event, user_id)) {
      return pcp::api::CREATOR_POWER_LEVEL;
    }
  }

  const auto pl_it = auth_events.find(power_levels_state_key());
  if (pl_it != auth_events.end() && pl_it->second) {
    const pcp::Json& content = pl_it->second->content();
    const pcp::Json* level_val = nullptr;

    if (content.is_object()) {
      if (const auto users_it = content.find("users");
          users_it != content.end() && users_it->is_object()) {
        if (const auto u_it = users_it->find(std::string(user_id));
            u_it != users_it->end() && !u_it->is_null()) {
          level_val = &(*u_it);
        }
      }
      if (level_val == nullptr) {
        if (const auto def_it = content.find("users_default");
            def_it != content.end() && !def_it->is_null()) {
          level_val = &(*def_it);
        }
      }
    }

    if (level_val == nullptr) {
      return 0;
    }
    if (const auto coerced = coerce_legacy_power_level(*level_val)) {
      return *coerced;
    }
    return 0;
  }

  // При отсутствии m.room.power_levels создатель получает 100, остальные — 0.
  std::string creator;
  if (create_event.room_version().implicit_room_creator) {
    creator = create_event.sender();
  } else if (create_event.content().is_object()) {
    const auto c_it = create_event.content().find(
        std::string(pcp::api::EventContentFields::ROOM_CREATOR));
    if (c_it != create_event.content().end() && c_it->is_string()) {
      creator = c_it->get<std::string>();
    }
  }
  return (creator == user_id) ? 100 : 0;
}

// ============================================================================
// BulkPushRuleEvaluator
// ============================================================================

pcp::metrics::Counter& push_rules_invalidation_counter() {
  static pcp::metrics::Counter counter(
      "synapse_push_bulk_push_rule_evaluator_push_rules_invalidation_counter",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& push_rules_state_size_counter() {
  static pcp::metrics::Counter counter(
      "synapse_push_bulk_push_rule_evaluator_push_rules_state_size_counter",
      "",
      {std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

BulkPushRuleEvaluatorConfig BulkPushRuleEvaluatorConfig::from_homeserver_config(
    const pcp::config::HomeServerConfig& config) {
  BulkPushRuleEvaluatorConfig out;
  out.server_name = config.server.server_name;
  out.enable_push = config.push.enable_push;
  out.msc2654_enabled = config.experimental.msc2654_enabled;
  out.msc3664_enabled = config.experimental.msc3664_enabled;
  out.msc1767_enabled = config.experimental.msc1767_enabled;
  out.msc4210_enabled = config.experimental.msc4210_enabled;
  out.msc4306_enabled = config.experimental.msc4306_enabled;
  out.rooms_to_exclude_from_sync.insert(
      config.server.rooms_to_exclude_from_sync.begin(),
      config.server.rooms_to_exclude_from_sync.end());
  return out;
}

BulkPushRuleEvaluator::BulkPushRuleEvaluator(
    BulkPushRuleEvaluatorConfig config,
    std::shared_ptr<BulkPushRuleStore> store,
    pcp::util::Clock& clock)
    : config_(std::move(config)), store_(std::move(store)), clock_(&clock) {
  if (!config_.server_name.empty()) {
    room_push_rule_cache_metrics_ = pcp::util::caches::register_cache(
        "cache",
        "room_push_rule_cache",
        config_.server_name,
        []() -> std::size_t { return 0; });
  }
}

BulkPushRuleEvaluator::BulkPushRuleEvaluator(
    const pcp::config::HomeServerConfig& config,
    std::shared_ptr<BulkPushRuleStore> store,
    pcp::util::Clock& clock)
    : BulkPushRuleEvaluator(
          BulkPushRuleEvaluatorConfig::from_homeserver_config(config),
          std::move(store),
          clock) {}

BulkPushRuleEvaluator::~BulkPushRuleEvaluator() {
  if (room_push_rule_cache_metrics_) {
    room_push_rule_cache_metrics_->detach();
  }
}

std::map<std::string, FilteredPushRules>
BulkPushRuleEvaluator::get_rules_for_event(const pcp::events::EventBase& event) {
  std::vector<std::string> local_users;

  // Для событий m.room.member вычисляем правила только для целевого пользователя,
  // чтобы не загружать правила всех участников больших комнат при join/leave.
  if (event.type() == pcp::api::EventTypes::Member) {
    if (event.state_key().has_value() && event.sender() != *event.state_key() &&
        store_->is_mine_id(*event.state_key())) {
      if (store_->check_local_user_in_room(*event.state_key(), event.room_id())) {
        local_users.push_back(*event.state_key());
      }
    }
  } else {
    local_users = store_->get_local_users_in_room(event.room_id());
  }

  // Исключаем отправителя (пользователь не получает уведомлений о собственных действиях)
  // и пользователей сервисов приложений.
  std::vector<std::string> filtered_users;
  filtered_users.reserve(local_users.size());
  for (auto& u : local_users) {
    if (u != event.sender() &&
        !store_->get_if_app_services_interested_in_user(u)) {
      filtered_users.push_back(std::move(u));
    }
  }

  // Для входящего приглашения проверяем политику приглашений (MSC4155 / MSC4380)
  // и добавляем приглашённого локального пользователя, чтобы он получил уведомление.
  if (event.is_state() && event.type() == pcp::api::EventTypes::Member &&
      event.membership() == pcp::api::Membership::INVITE &&
      event.state_key().has_value()) {
    const std::string& invited = *event.state_key();
    auto invite_config = store_->get_invite_config_for_user(invited);
    if (invite_config &&
        invite_config->get_invite_rule(event.sender()) != InviteRule::Allow) {
      return {};
    }
    if (store_->is_mine_id(invited) &&
        std::find(filtered_users.begin(), filtered_users.end(), invited) ==
            filtered_users.end()) {
      filtered_users.push_back(invited);
    }
  }

  if (filtered_users.empty()) {
    return {};
  }

  auto rules_by_user = store_->bulk_get_push_rules(filtered_users);

  auto log = evaluator_logger();
  if (log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
    log->debug("Users in room: " + pcp::util::shortstr(filtered_users));
    std::vector<std::string> user_keys;
    user_keys.reserve(rules_by_user.size());
    for (const auto& entry : rules_by_user) {
      user_keys.push_back(entry.first);
    }
    log->debug(
        "Returning push rules for " + event.room_id() + " " +
        pcp::util::shortstr(user_keys));
  }

  return rules_by_user;
}

std::pair<pcp::Json, std::optional<std::int64_t>>
BulkPushRuleEvaluator::get_power_levels_and_sender_level(
    const pcp::events::EventBase& event,
    const PushEventContext& context,
    const std::map<std::string, pcp::events::EventPtr>& event_id_to_event) {
  // Для outlier-событий уровни прав комнаты недоступны.
  if (event.internal_metadata().is_outlier()) {
    return {pcp::Json::object(), std::nullopt};
  }

  const auto needed_types = auth_types_for_event(event.room_version(), event);
  std::vector<pcp::types::StateFilter::TypeStateKeyPair> filter_pairs;
  filter_pairs.reserve(needed_types.size());
  for (const auto& [ev_type, sk] : needed_types) {
    filter_pairs.emplace_back(ev_type, sk);
  }
  const auto prev_state_ids =
      context.get_prev_state_ids(pcp::types::StateFilter::from_types(filter_pairs));

  const auto pl_id_it = prev_state_ids.find(power_levels_state_key());
  const auto create_id_it = prev_state_ids.find(create_state_key());

  pcp::types::StateMap<pcp::events::EventPtr> auth_events;

  // Быстрый путь: если есть событие m.room.power_levels, достаточно загрузить его.
  if (pl_id_it != prev_state_ids.end()) {
    const std::string& pl_event_id = pl_id_it->second;
    const auto batch_it = event_id_to_event.find(pl_event_id);
    if (batch_it != event_id_to_event.end() && batch_it->second) {
      auth_events[power_levels_state_key()] = batch_it->second;
    } else {
      auth_events[power_levels_state_key()] = store_->get_event(pl_event_id, false);
    }
  } else {
    const auto auth_event_ids =
        store_->compute_auth_events(event, prev_state_ids, false);
    auto auth_events_dict = store_->get_events(auth_event_ids);
    for (const auto& auth_event_id : auth_event_ids) {
      const auto batch_it = event_id_to_event.find(auth_event_id);
      if (batch_it != event_id_to_event.end() && batch_it->second) {
        auth_events_dict[auth_event_id] = batch_it->second;
      }
    }
    for (const auto& entry : auth_events_dict) {
      const auto& ev = entry.second;
      if (ev && ev->state_key().has_value()) {
        auth_events[{ev->type(), *ev->state_key()}] = ev;
      }
    }
    if (!auth_events.contains(create_state_key()) ||
        !auth_events[create_state_key()]) {
      if (event.type() == pcp::api::EventTypes::Create &&
          event.state_key().has_value() && event.state_key()->empty()) {
        auth_events[create_state_key()] = event.deep_copy();
      } else {
        auth_events[create_state_key()] =
            store_->get_create_event_for_room(event.room_id());
      }
    }
  }

  // Для самого m.room.create используем его собственные права; иначе загружаем create-событие.
  if (event.type() == pcp::api::EventTypes::Create &&
      event.state_key().has_value() && event.state_key()->empty()) {
    auth_events[create_state_key()] = event.deep_copy();
  } else {
    if (create_id_it == prev_state_ids.end()) {
      // Фолбэк на запрос к хранилищу, если create_event_id отсутствовал в prev_state_ids.
      if (!auth_events.contains(create_state_key()) ||
          !auth_events[create_state_key()]) {
        auth_events[create_state_key()] =
            store_->get_create_event_for_room(event.room_id());
      }
    } else {
      const std::string& create_event_id = create_id_it->second;
      const auto batch_it = event_id_to_event.find(create_event_id);
      if (batch_it != event_id_to_event.end() && batch_it->second) {
        auth_events[create_state_key()] = batch_it->second;
      } else {
        auth_events[create_state_key()] = store_->get_event(create_event_id, false);
      }
    }
  }

  const std::int64_t sender_level = get_user_power_level(event.sender(), auth_events);

  const auto pl_ev_it = auth_events.find(power_levels_state_key());
  pcp::Json pl_content =
      (pl_ev_it != auth_events.end() && pl_ev_it->second)
          ? pl_ev_it->second->content()
          : pcp::Json::object();

  return {std::move(pl_content), sender_level};
}

RelatedEventsFlattenedMap BulkPushRuleEvaluator::related_events(
    const pcp::events::EventBase& event) {
  RelatedEventsFlattenedMap related;
  if (!config_.msc3664_enabled || !event.content().is_object()) {
    return related;
  }

  const auto rel_it = event.content().find("m.relates_to");
  if (rel_it == event.content().end() || !rel_it->is_object()) {
    return related;
  }
  const pcp::Json& relates_to = *rel_it;

  std::optional<std::string> relation_type;
  if (const auto rt_it = relates_to.find("rel_type");
      rt_it != relates_to.end() && rt_it->is_string()) {
    relation_type = rt_it->get<std::string>();
  }

  if (const auto eid_it = relates_to.find("event_id");
      eid_it != relates_to.end() && eid_it->is_string() &&
      relation_type.has_value()) {
    auto rel_ev = store_->get_event(eid_it->get_ref<const std::string&>(), true);
    if (rel_ev) {
      related[*relation_type] = flatten_event(*rel_ev);
    }
  }

  // Преобразуем ответы (m.in_reply_to) в псевдосвязь.
  if (const auto reply_it = relates_to.find("m.in_reply_to");
      reply_it != relates_to.end() && reply_it->is_object()) {
    if (const auto reid_it = reply_it->find("event_id");
        reid_it != reply_it->end() && reid_it->is_string()) {
      auto reply_ev =
          store_->get_event(reid_it->get_ref<const std::string&>(), true);
      if (reply_ev) {
        FlattenedEventMap flat = flatten_event(*reply_ev);
        const bool is_falling_back =
            relation_type.has_value() && *relation_type == "m.thread" &&
            relates_to.contains("is_falling_back") &&
            relates_to["is_falling_back"].is_boolean() &&
            relates_to["is_falling_back"].get<bool>();
        if (is_falling_back) {
          flat["im.vector.is_falling_back"] = JsonValue::from_string("");
        }
        related["m.in_reply_to"] = std::move(flat);
      }
    }
  }

  return related;
}

void BulkPushRuleEvaluator::action_for_events_by_user(
    const std::vector<PushEventPersistencePair>& events_and_context) {
  if (!config_.enable_push) {
    return;
  }

  std::map<std::string, pcp::events::EventPtr> event_id_to_event;
  for (const auto& pair : events_and_context) {
    if (pair.event) {
      event_id_to_event[pair.event->event_id()] = pair.event;
    }
  }

  for (const auto& pair : events_and_context) {
    if (pair.event && pair.context) {
      action_for_event_by_user(*pair.event, *pair.context, event_id_to_event);
    }
  }
}

void BulkPushRuleEvaluator::action_for_event_by_user(
    const pcp::events::EventBase& event,
    const PushEventContext& context,
    const std::map<std::string, pcp::events::EventPtr>& event_id_to_event) {
  pcp::util::Measure measure(
      *clock_, "action_for_event_by_user", config_.server_name);

  if (!event.internal_metadata().is_notifiable() ||
      config_.rooms_to_exclude_from_sync.contains(event.room_id())) {
    return;
  }

  bool count_as_unread = false;
  if (config_.msc2654_enabled) {
    count_as_unread = should_count_as_unread(event, context.rejected().has_value());
  }

  const auto rules_by_user = get_rules_for_event(event);
  if (rules_by_user.empty()) {
    return;
  }

  std::vector<std::string> rule_user_ids;
  rule_user_ids.reserve(rules_by_user.size());
  for (const auto& entry : rules_by_user) {
    rule_user_ids.push_back(entry.first);
  }

  const std::uint64_t room_member_count =
      store_->get_number_joined_users_in_room(event.room_id());
  const auto [power_levels, sender_power_level] =
      get_power_levels_and_sender_level(event, context, event_id_to_event);
  const auto rel_events = related_events(event);
  const auto profiles = store_->get_subset_users_in_room_with_profiles(
      event.room_id(), rule_user_ids);

  // Определяем thread_id события (MAIN_TIMELINE, если событие вне треда).
  std::string thread_id = std::string(pcp::api::MAIN_TIMELINE);
  const auto relation = pcp::events::relation_from_event(event);
  if (relation.has_value()) {
    if (relation->rel_type == pcp::api::RelationTypes::THREAD) {
      thread_id = relation->parent_id;
    } else {
      thread_id = store_->get_thread_id(relation->parent_id);
    }
  }

  // Извлекаем и при необходимости приводим к int64 уровни прав `notifications`.
  std::map<std::string, std::int64_t> notification_levels;
  if (power_levels.is_object()) {
    if (const auto notif_it = power_levels.find("notifications");
        notif_it != power_levels.end() && notif_it->is_object()) {
      for (auto it = notif_it->begin(); it != notif_it->end(); ++it) {
        const pcp::Json& val = it.value();
        if (val.is_number_integer() && !val.is_boolean()) {
          if (const auto coerced = coerce_legacy_power_level(val)) {
            notification_levels[it.key()] = *coerced;
          }
        } else if (!event.room_version().enforce_int_power_levels) {
          if (const auto coerced = coerce_legacy_power_level(val)) {
            notification_levels[it.key()] = *coerced;
          }
        }
      }
    }
  }

  const bool has_mentions =
      event.content().is_object() &&
      event.content().contains(std::string(pcp::api::EventContentFields::MENTIONS));

  std::vector<std::string> room_push_features;
  room_push_features.reserve(event.room_version().msc3931_push_features.size());
  for (const auto f : event.room_version().msc3931_push_features) {
    room_push_features.emplace_back(f);
  }

  PushRuleEvaluator evaluator(
      flatten_event(event),
      has_mentions,
      room_member_count,
      sender_power_level,
      std::move(notification_levels),
      rel_events,
      config_.msc3664_enabled,
      std::move(room_push_features),
      config_.msc1767_enabled,
      config_.msc4210_enabled,
      config_.msc4306_enabled);

  std::optional<std::unordered_set<std::string>> msc4306_thread_subscribers;
  if (config_.msc4306_enabled && thread_id != pcp::api::MAIN_TIMELINE) {
    msc4306_thread_subscribers =
        store_->get_subscribers_to_thread(event.room_id(), thread_id);
  }

  std::map<std::string, std::vector<pcp::Json>> actions_by_user;

  for (const auto& [uid, rules] : rules_by_user) {
    std::optional<std::string> display_name;
    if (const auto prof_it = profiles.find(uid); prof_it != profiles.end()) {
      display_name = prof_it->second.display_name;
    }

    if (!display_name.has_value() || display_name->empty()) {
      // Пользователь ещё может не быть участником комнаты при push-обработке его m.room.member.
      if (event.type() == pcp::api::EventTypes::Member &&
          event.state_key().has_value() && *event.state_key() == uid &&
          event.content().is_object()) {
        const auto dn_it = event.content().find("displayname");
        if (dn_it != event.content().end() && dn_it->is_string()) {
          display_name = dn_it->get<std::string>();
        } else {
          display_name.reset();
        }
      }
    }

    if (count_as_unread) {
      actions_by_user[uid] = {};
    }

    std::optional<bool> thread_sub_state;
    if (msc4306_thread_subscribers.has_value()) {
      thread_sub_state = msc4306_thread_subscribers->contains(uid);
    }

    std::optional<std::string_view> dn_view;
    if (display_name.has_value()) {
      dn_view = *display_name;
    }

    const auto actions = evaluator.run(rules, uid, dn_view, thread_sub_state);
    const bool has_notify = std::any_of(
        actions.begin(), actions.end(), [](const Action& a) { return a.is_notify(); });
    if (has_notify) {
      std::vector<pcp::Json> json_actions;
      json_actions.reserve(actions.size());
      for (const auto& act : actions) {
        json_actions.push_back(act.to_json());
      }
      actions_by_user[uid] = std::move(json_actions);
    }
  }

  if (actions_by_user.empty()) {
    return;
  }

  // Фильтруем пользователей по видимости истории комнаты уже после расчёта правил.
  std::vector<std::string> candidate_users;
  candidate_users.reserve(actions_by_user.size());
  for (const auto& entry : actions_by_user) {
    candidate_users.push_back(entry.first);
  }
  const auto uids_with_visibility =
      store_->filter_event_for_clients_with_state(candidate_users, event, context);

  for (auto it = actions_by_user.begin(); it != actions_by_user.end();) {
    if (!uids_with_visibility.contains(it->first)) {
      it = actions_by_user.erase(it);
    } else {
      ++it;
    }
  }

  store_->add_push_actions_to_staging(
      event.event_id(), actions_by_user, count_as_unread, thread_id);
}

// ============================================================================
// Presentable names и push tools
// ============================================================================

bool looks_like_an_alias(std::string_view alias) noexcept {
  // Соответствует ALIAS_RE = re.compile(r"^#.*:.+$") (без '\n', как '.' в Python).
  if (alias.size() < 3 || alias.front() != '#') {
    return false;
  }
  if (alias.find('\n') != std::string_view::npos) {
    return false;
  }
  const std::size_t colon = alias.find(':', 1);
  return colon != std::string_view::npos && colon + 1 < alias.size();
}

std::string name_from_member_event(const pcp::events::EventBase& member_event) {
  if (member_event.content().is_object()) {
    const auto it = member_event.content().find("displayname");
    if (it != member_event.content().end() && it->is_string() &&
        !it->get_ref<const std::string&>().empty()) {
      return it->get<std::string>();
    }
  }
  return member_event.state_key().value_or("");
}

std::string descriptor_from_member_events(
    const std::vector<pcp::events::EventPtr>& member_events) {
  if (member_events.empty()) {
    return "nobody";
  }
  if (member_events.size() == 1) {
    return name_from_member_event(*member_events[0]);
  }
  if (member_events.size() == 2) {
    return name_from_member_event(*member_events[0]) + " and " +
           name_from_member_event(*member_events[1]);
  }
  return name_from_member_event(*member_events[0]) + " and " +
         std::to_string(member_events.size() - 1) + " others";
}

std::optional<std::string> calculate_room_name(
    PushToolsStore& store,
    const pcp::types::StateMap<std::string>& room_state_ids,
    std::string_view user_id,
    bool fallback_to_members,
    bool fallback_to_single_member) {
  // 1. Явное название комнаты (m.room.name).
  const pcp::types::StateKey name_key{std::string(pcp::api::EventTypes::Name), ""};
  if (const auto it = room_state_ids.find(name_key); it != room_state_ids.end()) {
    auto m_room_name = store.get_event(it->second, true);
    if (m_room_name && m_room_name->content().is_object()) {
      const auto n_it = m_room_name->content().find("name");
      if (n_it != m_room_name->content().end() && n_it->is_string() &&
          !n_it->get_ref<const std::string&>().empty()) {
        return n_it->get<std::string>();
      }
    }
  }

  // 2. Канонический псевдоним комнаты (m.room.canonical_alias).
  const pcp::types::StateKey alias_key{
      std::string(pcp::api::EventTypes::CanonicalAlias), ""};
  if (const auto it = room_state_ids.find(alias_key); it != room_state_ids.end()) {
    auto canon_alias = store.get_event(it->second, true);
    if (canon_alias && canon_alias->content().is_object()) {
      const auto a_it = canon_alias->content().find("alias");
      if (a_it != canon_alias->content().end() && a_it->is_string()) {
        const auto& alias_str = a_it->get_ref<const std::string&>();
        if (!alias_str.empty() && looks_like_an_alias(alias_str)) {
          return alias_str;
        }
      }
    }
  }

  if (!fallback_to_members) {
    return std::nullopt;
  }

  // 3. Особая обработка входящего приглашения.
  pcp::events::EventPtr my_member_event;
  const pcp::types::StateKey my_member_key{
      std::string(pcp::api::EventTypes::Member), std::string(user_id)};
  if (const auto it = room_state_ids.find(my_member_key);
      it != room_state_ids.end()) {
    my_member_event = store.get_event(it->second, true);
  }

  if (my_member_event &&
      my_member_event->membership() == pcp::api::Membership::INVITE) {
    const pcp::types::StateKey inviter_key{
        std::string(pcp::api::EventTypes::Member), my_member_event->sender()};
    if (const auto it = room_state_ids.find(inviter_key);
        it != room_state_ids.end()) {
      auto inviter_member_event = store.get_event(it->second, true);
      if (inviter_member_event) {
        if (fallback_to_single_member) {
          return "Invite from " + name_from_member_event(*inviter_member_event);
        }
        return std::nullopt;
      }
    } else {
      return std::string("Room Invite");
    }
  }

  // 4. Формирование имени на основе участников комнаты (join + invite).
  const auto room_state_bytype_ids = state_as_two_level_dict(room_state_ids);

  std::vector<pcp::events::EventPtr> all_members;
  std::vector<pcp::events::EventPtr> other_members;
  const std::string member_type_str(pcp::api::EventTypes::Member);
  if (const auto mem_it = room_state_bytype_ids.find(member_type_str);
      mem_it != room_state_bytype_ids.end()) {
    std::vector<std::string> member_event_ids;
    member_event_ids.reserve(mem_it->second.size());
    for (const auto& entry : mem_it->second) {
      member_event_ids.push_back(entry.second);
    }
    const auto member_events = store.get_events(member_event_ids);
    for (const auto& entry : member_events) {
      const auto& ev = entry.second;
      if (!ev) {
        continue;
      }
      const auto m = ev->membership();
      if (m == pcp::api::Membership::JOIN || m == pcp::api::Membership::INVITE) {
        all_members.push_back(ev);
      }
    }
    // Сортируем от самых старых к новым для детерминированного порядка имён.
    std::stable_sort(
        all_members.begin(),
        all_members.end(),
        [](const pcp::events::EventPtr& a, const pcp::events::EventPtr& b) {
          return a->origin_server_ts() < b->origin_server_ts();
        });
    for (const auto& m : all_members) {
      if (!m->state_key().has_value() || *m->state_key() != user_id) {
        other_members.push_back(m);
      }
    }
  }

  if (other_members.empty()) {
    if (all_members.size() == 1) {
      if (all_members[0]->sender() == user_id) {
        const std::string tpi_type_str(pcp::api::EventTypes::ThirdPartyInvite);
        const auto tpi_it = room_state_bytype_ids.find(tpi_type_str);
        if (tpi_it != room_state_bytype_ids.end() && !tpi_it->second.empty()) {
          return std::string("Inviting email address");
        }
        return std::string(ALL_ALONE);
      }
      return name_from_member_event(*all_members[0]);
    }
    return std::string(ALL_ALONE);
  }

  if (other_members.size() == 1 && !fallback_to_single_member) {
    return std::nullopt;
  }

  return descriptor_from_member_events(other_members);
}

std::int64_t get_badge_count(
    PushToolsStore& store, std::string_view user_id, bool group_by_room) {
  const auto invites = store.get_invited_rooms_for_local_user(user_id);
  const auto joins = store.get_rooms_for_user(user_id);

  std::int64_t badge = static_cast<std::int64_t>(invites.size());

  const auto room_to_count = store.get_unread_counts_by_room_for_user(user_id);
  for (const auto& [room_id, notify_count] : room_to_count) {
    if (!joins.contains(room_id)) {
      continue;
    }
    if (notify_count == 0) {
      continue;
    }
    if (group_by_room) {
      badge += 1;
    } else {
      badge += notify_count;
    }
  }

  return badge;
}

std::map<std::string, std::string> get_context_for_event(
    PushToolsStore& store,
    const pcp::events::EventBase& ev,
    std::string_view user_id) {
  std::map<std::string, std::string> ctx;

  if (ev.internal_metadata().is_outlier()) {
    // Для outlier нет полного состояния комнаты, обрабатываем только out-of-band invite/knock.
    if (ev.type() != pcp::api::EventTypes::Member) {
      return ctx;
    }

    if (ev.content().is_object()) {
      const auto dn_it = ev.content().find("displayname");
      if (dn_it != ev.content().end() && dn_it->is_string() &&
          !dn_it->get_ref<const std::string&>().empty() &&
          ev.state_key().has_value() && *ev.state_key() == ev.sender()) {
        ctx["sender_display_name"] = dn_it->get<std::string>();
      }
    }

    std::vector<pcp::Json> room_state;
    const auto membership = ev.membership();
    if (membership == pcp::api::Membership::INVITE) {
      if (auto invite_state = ev.unsigned_data().invite_room_state()) {
        room_state = std::move(*invite_state);
      }
    } else if (membership == pcp::api::Membership::KNOCK) {
      if (auto knock_state = ev.unsigned_data().knock_room_state()) {
        room_state = std::move(*knock_state);
      }
    }

    for (const auto& state_dict : room_state) {
      if (!state_dict.is_object() || !state_dict.contains("type") ||
          !state_dict["type"].is_string() || !state_dict.contains("content") ||
          !state_dict["content"].is_object()) {
        continue;
      }
      const auto& ev_type = state_dict["type"].get_ref<const std::string&>();
      std::optional<std::string> sk;
      if (const auto sk_it = state_dict.find("state_key");
          sk_it != state_dict.end() && sk_it->is_string()) {
        sk = sk_it->get<std::string>();
      }
      const pcp::Json& content = state_dict["content"];

      if (ev_type == pcp::api::EventTypes::Member && sk.has_value() &&
          *sk == ev.sender()) {
        const auto dn_it = content.find("displayname");
        if (dn_it != content.end() && dn_it->is_string() &&
            !dn_it->get_ref<const std::string&>().empty()) {
          ctx["sender_display_name"] = dn_it->get<std::string>();
        }
      } else if (ev_type == pcp::api::EventTypes::Name && sk.has_value() &&
                 sk->empty()) {
        const auto n_it = content.find("name");
        if (n_it != content.end() && n_it->is_string() &&
            !n_it->get_ref<const std::string&>().empty()) {
          ctx["name"] = n_it->get<std::string>();
        }
      }
    }

    return ctx;
  }

  const auto room_state_ids = store.get_state_ids_for_event(ev.event_id());

  const auto name = calculate_room_name(
      store, room_state_ids, user_id, /*fallback_to_members=*/true,
      /*fallback_to_single_member=*/false);
  if (name.has_value() && !name->empty()) {
    ctx["name"] = *name;
  }

  const pcp::types::StateKey sender_key{
      std::string(pcp::api::EventTypes::Member), ev.sender()};
  if (const auto it = room_state_ids.find(sender_key);
      it != room_state_ids.end()) {
    auto sender_state_event = store.get_event(it->second, false);
    if (sender_state_event) {
      ctx["sender_display_name"] = name_from_member_event(*sender_state_event);
    }
  }

  return ctx;
}

}  // namespace pcp::push
