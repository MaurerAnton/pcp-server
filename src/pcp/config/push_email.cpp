#include "pcp/config/push_email.hpp"

#include "pcp/logging/logger.hpp"

#include <charconv>
#include <limits>
#include <sstream>

namespace pcp::config {

namespace {

// Проверяет истинность JSON-значения по правилам Python bool(val).
bool json_is_truthy(const pcp::Json& value) noexcept {
  if (value.is_null()) {
    return false;
  }
  if (value.is_boolean()) {
    return value.get<bool>();
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>() != 0;
  }
  if (value.is_number_unsigned()) {
    return value.get<std::uint64_t>() != 0;
  }
  if (value.is_number_float()) {
    return value.get<double>() != 0.0;
  }
  if (value.is_string()) {
    return !value.get_ref<const std::string&>().empty();
  }
  if (value.is_array() || value.is_object()) {
    return !value.empty();
  }
  return false;
}

// Удаляет ведущие и завершающие пробельные ASCII-символы.
std::string_view trim_ascii_ws(std::string_view s) noexcept {
  while (!s.empty() &&
         (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
    s.remove_prefix(1);
  }
  while (!s.empty() &&
         (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
    s.remove_suffix(1);
  }
  return s;
}

// Проверяет, что символ является пробельным ASCII.
bool is_ascii_ws(char ch) noexcept {
  return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

// Удаляет RFC 2822 комментарии (...) вне кавычек и схлопывает лишние пробелы в имени.
// Возвращает false при несбалансированных кавычках или скобках комментария.
bool strip_rfc2822_comments_and_unquote(std::string_view input,
                                        std::string& text_out,
                                        std::string& comments_out,
                                        bool unquote_strings) {
  text_out.clear();
  comments_out.clear();

  bool in_quotes = false;
  int comment_depth = 0;

  for (std::size_t i = 0; i < input.size(); ++i) {
    const char ch = input[i];
    if (in_quotes) {
      if (ch == '\\' && i + 1 < input.size()) {
        const char next = input[++i];
        if (!unquote_strings) {
          text_out.push_back('\\');
        }
        text_out.push_back(next);
        continue;
      }
      if (ch == '"') {
        in_quotes = false;
        if (!unquote_strings) {
          text_out.push_back(ch);
        }
        continue;
      }
      text_out.push_back(ch);
      continue;
    }

    if (comment_depth > 0) {
      if (ch == '\\' && i + 1 < input.size()) {
        comments_out.push_back(input[++i]);
        continue;
      }
      if (ch == '(') {
        ++comment_depth;
        comments_out.push_back(ch);
      } else if (ch == ')') {
        --comment_depth;
        if (comment_depth > 0) {
          comments_out.push_back(ch);
        }
      } else {
        comments_out.push_back(ch);
      }
      continue;
    }

    if (ch == '"') {
      in_quotes = true;
      if (!unquote_strings) {
        text_out.push_back(ch);
      }
    } else if (ch == '(') {
      ++comment_depth;
      if (!comments_out.empty() && comments_out.back() != ' ') {
        comments_out.push_back(' ');
      }
    } else if (ch == ')') {
      // Непарная закрывающая скобка комментария.
      return false;
    } else {
      text_out.push_back(ch);
    }
  }

  return !in_quotes && comment_depth == 0;
}

// Проверяет, что извлечённый addr-spec внутри <...> не содержит неэкранированных пробелов
// или управляющих символов и имеет сбалансированные кавычки.
bool is_valid_route_addr_spec(std::string_view addr) noexcept {
  if (addr.empty()) {
    return false;
  }
  bool in_quotes = false;
  for (std::size_t i = 0; i < addr.size(); ++i) {
    const char ch = addr[i];
    const auto byte = static_cast<unsigned char>(ch);
    if (byte < 0x20U || byte == 0x7FU) {
      return false;
    }
    if (in_quotes) {
      if (ch == '\\' && i + 1 < addr.size()) {
        ++i;
        continue;
      }
      if (ch == '"') {
        in_quotes = false;
      }
      continue;
    }
    if (ch == '"') {
      in_quotes = true;
    } else if (is_ascii_ws(ch) || ch == '<' || ch == '>') {
      return false;
    }
  }
  return !in_quotes;
}

// Строго разбирает YAML-узел как знаковое 64-битное целое (аналог Pydantic StrictInt).
std::int64_t parse_strict_int_node(const YAML::Node& node,
                                   std::string_view field_name,
                                   const std::vector<std::string>& config_path) {
  if (!yaml_is_int(node)) {
    throw ConfigError(
        "Could not validate configuration: '" + std::string(field_name) +
            "' must be a strict integer",
        config_path);
  }
  const std::string& scalar = node.Scalar();
  std::int64_t value = 0;
  std::string_view s(scalar);
  if (!s.empty() && s.front() == '+') {
    s.remove_prefix(1);
  }
  int base = 10;
  bool negative = false;
  if (!s.empty() && s.front() == '-') {
    negative = true;
    s.remove_prefix(1);
  }
  if (s.size() > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    base = 16;
    s.remove_prefix(2);
  } else if (s.size() > 2 && s[0] == '0' && (s[1] == 'o' || s[1] == 'O')) {
    base = 8;
    s.remove_prefix(2);
  }

  if (base == 10) {
    const std::string_view full =
        (!scalar.empty() && scalar.front() == '+')
            ? std::string_view(scalar).substr(1)
            : std::string_view(scalar);
    const auto res = std::from_chars(full.data(), full.data() + full.size(), value, 10);
    if (res.ec != std::errc{} || res.ptr != full.data() + full.size()) {
      throw ConfigError(
          "Could not validate configuration: '" + std::string(field_name) +
              "' integer out of range",
          config_path);
    }
    return value;
  }

  std::uint64_t mag = 0;
  const auto res = std::from_chars(s.data(), s.data() + s.size(), mag, base);
  if (res.ec != std::errc{} || res.ptr != s.data() + s.size()) {
    throw ConfigError(
        "Could not validate configuration: '" + std::string(field_name) +
            "' integer out of range",
        config_path);
  }
  if (negative) {
    constexpr std::uint64_t kMaxNeg =
        static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) + 1ULL;
    if (mag > kMaxNeg) {
      throw ConfigError(
          "Could not validate configuration: '" + std::string(field_name) +
              "' integer out of range",
          config_path);
    }
    return (mag == kMaxNeg)
               ? std::numeric_limits<std::int64_t>::min()
               : -static_cast<std::int64_t>(mag);
  }
  if (mag > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
    throw ConfigError(
        "Could not validate configuration: '" + std::string(field_name) +
            "' integer out of range",
        config_path);
  }
  return static_cast<std::int64_t>(mag);
}

// Форматирует шаблон с одним плейсхолдером "%s".
std::string format_single_percent_s(std::string_view tmpl, std::string_view arg) {
  std::string out(tmpl);
  if (const std::size_t pos = out.find("%s"); pos != std::string::npos) {
    out.replace(pos, 2, arg);
  }
  return out;
}

// Извлекает custom_template_directory из секции templates (synapse/config/server.py).
std::optional<std::string> extract_custom_template_directory(const YAML::Node& config) {
  if (!yaml_has_key(config, "templates")) {
    return std::nullopt;
  }
  const YAML::Node templates_node = config["templates"];
  if (yaml_is_null(templates_node)) {
    return std::nullopt;
  }
  if (!templates_node.IsMap()) {
    throw ConfigError("The 'templates' section must be a dictionary");
  }
  if (!yaml_has_key(templates_node, "custom_template_directory")) {
    return std::nullopt;
  }
  const YAML::Node dir_node = templates_node["custom_template_directory"];
  if (yaml_is_null(dir_node)) {
    return std::nullopt;
  }
  if (!yaml_is_string(dir_node)) {
    throw ConfigError("'custom_template_directory' must be a string");
  }
  return dir_node.Scalar();
}

// Проверяет, включено ли продление учётной записи по email (account_validity.renew_at).
bool is_account_validity_renew_by_email_enabled(const YAML::Node& config) {
  if (!yaml_has_key(config, "account_validity")) {
    return false;
  }
  const YAML::Node av_node = config["account_validity"];
  if (!av_node.IsDefined() || yaml_is_null(av_node) || !av_node.IsMap()) {
    return false;
  }
  return yaml_has_key(av_node, "renew_at");
}

// Возвращает дочерний YAML-узел отображения либо пустое отображение при отсутствии/null.
// Если значение задано и не является отображением, выбрасывает ConfigError.
YAML::Node get_optional_map_section(const YAML::Node& parent,
                                    std::string_view key,
                                    const std::vector<std::string>& parent_path = {}) {
  if (!yaml_has_key(parent, key)) {
    return YAML::Node(YAML::NodeType::Map);
  }
  const YAML::Node child = parent[std::string(key)];
  if (yaml_is_null(child)) {
    return YAML::Node(YAML::NodeType::Map);
  }
  if (!child.IsMap()) {
    std::vector<std::string> full_path = parent_path;
    full_path.emplace_back(key);
    throw ConfigError(
        "Config option '" + std::string(key) + "' must be a mapping",
        std::move(full_path));
  }
  return child;
}

// Формирует список пользовательских каталогов шаблонов (custom_template_directory, template_dir).
std::optional<std::vector<std::string>> build_template_dirs(
    const std::optional<std::string>& custom_template_directory,
    const std::optional<std::string>& legacy_template_dir) {
  std::vector<std::string> dirs;
  if (custom_template_directory.has_value() && !custom_template_directory->empty()) {
    dirs.push_back(*custom_template_directory);
  }
  if (legacy_template_dir.has_value() && !legacy_template_dir->empty()) {
    dirs.push_back(*legacy_template_dir);
  }
  if (dirs.empty()) {
    return std::nullopt;
  }
  return dirs;
}

}  // namespace

// ============================================================================
// parse_email_addr (аналог email.utils.parseaddr)
// ============================================================================

std::pair<std::string, std::string> parse_email_addr(std::string_view input) {
  const std::string_view trimmed = trim_ascii_ws(input);
  if (trimmed.empty()) {
    return {"", ""};
  }

  // Выделяем первый адрес до первой запятой вне кавычек и комментариев, одновременно
  // отслеживая позиции угловых скобок '<' и '>'.
  bool in_quotes = false;
  int comment_depth = 0;
  std::size_t end_pos = trimmed.size();
  std::size_t lt_pos = std::string_view::npos;
  std::size_t gt_pos = std::string_view::npos;

  for (std::size_t i = 0; i < trimmed.size(); ++i) {
    const char ch = trimmed[i];
    if (in_quotes) {
      if (ch == '\\' && i + 1 < trimmed.size()) {
        ++i;
      } else if (ch == '"') {
        in_quotes = false;
      }
      continue;
    }
    if (comment_depth > 0) {
      if (ch == '\\' && i + 1 < trimmed.size()) {
        ++i;
      } else if (ch == '(') {
        ++comment_depth;
      } else if (ch == ')') {
        --comment_depth;
      }
      continue;
    }

    if (ch == '"') {
      in_quotes = true;
    } else if (ch == '(') {
      ++comment_depth;
    } else if (ch == ')') {
      return {"", ""};
    } else if (ch == ',' && lt_pos == std::string_view::npos) {
      end_pos = i;
      break;
    } else if (ch == '<' && lt_pos == std::string_view::npos) {
      lt_pos = i;
    } else if (ch == '>' && lt_pos != std::string_view::npos) {
      gt_pos = i;
      end_pos = i + 1;
      break;
    }
  }

  if (in_quotes || comment_depth != 0) {
    return {"", ""};
  }

  // Случай 1: адрес в угловых скобках — Display Name <addr-spec>.
  if (lt_pos != std::string_view::npos) {
    if (gt_pos == std::string_view::npos || gt_pos <= lt_pos) {
      return {"", ""};
    }

    const std::string_view name_raw = trimmed.substr(0, lt_pos);
    const std::string_view route_raw = trimmed.substr(lt_pos + 1, gt_pos - lt_pos - 1);

    std::string realname_buf;
    std::string name_comments;
    if (!strip_rfc2822_comments_and_unquote(name_raw, realname_buf, name_comments, true)) {
      return {"", ""};
    }
    const std::string realname(trim_ascii_ws(realname_buf));

    std::string route_stripped;
    std::string route_comments;
    if (!strip_rfc2822_comments_and_unquote(
            route_raw, route_stripped, route_comments, false)) {
      return {"", ""};
    }

    std::string_view addr_view = trim_ascii_ws(route_stripped);
    // Поддержка устаревшего RFC 2822 source-route вида <@relay1,@relay2:user@example.com>.
    if (!addr_view.empty() && addr_view.front() == '@') {
      const std::size_t colon = addr_view.find(':');
      if (colon == std::string_view::npos) {
        return {realname, ""};
      }
      addr_view = trim_ascii_ws(addr_view.substr(colon + 1));
    }

    if (addr_view.empty()) {
      return {realname, ""};
    }
    if (!is_valid_route_addr_spec(addr_view)) {
      return {"", ""};
    }
    return {realname, std::string(addr_view)};
  }

  // Случай 2: простой адрес без угловых скобок (опционально с комментарием-именем).
  const std::string_view single = trimmed.substr(0, end_pos);
  std::string addr_buf;
  std::string comments_buf;
  if (!strip_rfc2822_comments_and_unquote(single, addr_buf, comments_buf, false)) {
    return {"", ""};
  }
  const std::string_view addr_view = trim_ascii_ws(addr_buf);
  if (addr_view.empty()) {
    return {"", ""};
  }

  // В email.utils.parseaddr первый токен без пробелов воспринимается как addr-spec.
  std::string cleaned_addr;
  cleaned_addr.reserve(addr_view.size());
  bool addr_in_quotes = false;
  for (std::size_t i = 0; i < addr_view.size(); ++i) {
    const char ch = addr_view[i];
    if (addr_in_quotes) {
      if (ch == '\\' && i + 1 < addr_view.size()) {
        cleaned_addr.push_back(ch);
        cleaned_addr.push_back(addr_view[++i]);
      } else {
        if (ch == '"') {
          addr_in_quotes = false;
        }
        cleaned_addr.push_back(ch);
      }
      continue;
    }
    if (ch == '"') {
      addr_in_quotes = true;
      cleaned_addr.push_back(ch);
    } else if (is_ascii_ws(ch)) {
      break;
    } else {
      cleaned_addr.push_back(ch);
    }
  }
  if (addr_in_quotes || cleaned_addr.empty()) {
    return {"", ""};
  }
  return {std::string(trim_ascii_ws(comments_buf)), std::move(cleaned_addr)};
}

// ============================================================================
// PushConfig (synapse/config/push.py)
// ============================================================================

PushConfig::PushConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void PushConfig::reset() {
  push_include_content = true;
  enable_push = true;
  push_group_unread_count_by_room = true;
  push_jitter_delay_ms.reset();
}

void PushConfig::read_config(const YAML::Node& config,
                             const std::string& /*config_dir_path*/) {
  reset();

  const YAML::Node push_config = get_optional_map_section(config, "push");

  const std::vector<std::string> push_path = {"push"};
  push_include_content = yaml_get_bool(push_config, "include_content", true, push_path);
  enable_push = yaml_get_bool(push_config, "enabled", true, push_path);
  push_group_unread_count_by_room =
      yaml_get_bool(push_config, "group_unread_count_by_room", true, push_path);

  auto log = pcp::logging::get_logger("pcp.config.push");

  // Исторически опция redact_content ошибочно читалась из секции email.
  // В секции push только предупреждаем, но не применяем её значение.
  if (yaml_has_key(push_config, "redact_content") &&
      !yaml_is_null(push_config["redact_content"])) {
    log->warning(
        "The push.redact_content content option has never worked. "
        "Please set push.include_content if you want this behaviour");
  }

  // Проверяем устаревшую опцию email.redact_content и применяем её с предупреждением.
  if (yaml_has_key(config, "email") && !yaml_is_null(config["email"]) &&
      config["email"].IsMap()) {
    const YAML::Node email_push_config = config["email"];
    if (yaml_has_key(email_push_config, "redact_content") &&
        !yaml_is_null(email_push_config["redact_content"])) {
      log->warning(
          "The 'email.redact_content' option is deprecated: "
          "please set push.include_content instead");
      const bool redact_content =
          json_is_truthy(yaml_to_json(email_push_config["redact_content"]));
      push_include_content = !redact_content;
    }
  }

  // Случайная задержка исходящих push-уведомлений (если задано непустое/ненулевое значение).
  push_jitter_delay_ms.reset();
  if (yaml_has_key(push_config, "jitter_delay") &&
      !yaml_is_null(push_config["jitter_delay"])) {
    const YAML::Node jitter_node = push_config["jitter_delay"];
    if (json_is_truthy(yaml_to_json(jitter_node))) {
      push_jitter_delay_ms = parse_duration(jitter_node);
    }
  }
}

// ============================================================================
// PushRulesLimitsConfig, PushRulesConfigModel, PushRulesConfig
// (synapse/config/push_rules.py)
// ============================================================================

PushRulesLimitsConfig PushRulesLimitsConfig::parse(
    const YAML::Node& node,
    const std::vector<std::string>& config_path) {
  if (!node.IsDefined() || !node.IsMap()) {
    throw ConfigError(
        "Could not validate configuration: 'limits' must be a mapping",
        config_path);
  }

  PushRulesLimitsConfig result;

  if (yaml_has_key(node, "rule_count")) {
    const std::int64_t val =
        parse_strict_int_node(node["rule_count"], "limits.rule_count", config_path);
    if (val < 0) {
      throw ConfigError(
          "Could not validate configuration: 'limits.rule_count' must be >= 0",
          config_path);
    }
    result.rule_count = val;
  }

  if (yaml_has_key(node, "rule_id_length")) {
    const std::int64_t val = parse_strict_int_node(
        node["rule_id_length"], "limits.rule_id_length", config_path);
    if (val < 1) {
      throw ConfigError(
          "Could not validate configuration: 'limits.rule_id_length' must be >= 1",
          config_path);
    }
    result.rule_id_length = val;
  }

  if (yaml_has_key(node, "rule_size")) {
    const YAML::Node size_node = node["rule_size"];
    if (yaml_is_float(size_node) || yaml_is_null(size_node) || yaml_is_bool(size_node)) {
      throw ConfigError(
          "Could not validate configuration: 'limits.rule_size' must be an integer or byte size string",
          config_path);
    }
    ConfigByteSize parsed_size;
    try {
      parsed_size = ConfigByteSize::parse(size_node, config_path);
    } catch (const ConfigError& e) {
      throw ConfigError(
          "Could not validate configuration: " + e.msg,
          config_path,
          e);
    }
    if (parsed_size.bytes < 1) {
      throw ConfigError(
          "Could not validate configuration: 'limits.rule_size' must be >= 1",
          config_path);
    }
    result.rule_size = parsed_size.bytes;
  }

  return result;
}

PushRulesConfigModel PushRulesConfigModel::parse(
    const YAML::Node& node,
    const std::vector<std::string>& config_path) {
  if (!node.IsDefined() || !node.IsMap()) {
    throw ConfigError(
        "Could not validate configuration: expected a mapping",
        config_path);
  }

  PushRulesConfigModel model;
  if (yaml_has_key(node, "limits")) {
    model.limits = PushRulesLimitsConfig::parse(node["limits"], config_path);
  }
  return model;
}

PushRulesConfig::PushRulesConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void PushRulesConfig::reset() {
  limits = PushRulesLimitsConfig{};
}

void PushRulesConfig::read_config(const YAML::Node& config,
                                  const std::string& /*config_dir_path*/) {
  reset();

  if (!yaml_has_key(config, "push_rules")) {
    return;
  }

  const YAML::Node raw_config = config["push_rules"];
  const PushRulesConfigModel parsed =
      PushRulesConfigModel::parse(raw_config, {"push_rules"});
  limits = parsed.limits;
}

// ============================================================================
// EmailConfig (synapse/config/emailconfig.py)
// ============================================================================

const std::map<std::string, std::string>& EmailConfig::default_subjects() {
  static const std::map<std::string, std::string> kDefaults = {
      {"message_from_person_in_room",
       "[%(app)s] You have a message on %(app)s from %(person)s in the %(room)s room..."},
      {"message_from_person",
       "[%(app)s] You have a message on %(app)s from %(person)s..."},
      {"messages_from_person",
       "[%(app)s] You have messages on %(app)s from %(person)s..."},
      {"messages_in_room",
       "[%(app)s] You have messages on %(app)s in the %(room)s room..."},
      {"messages_in_room_and_others",
       "[%(app)s] You have messages on %(app)s in the %(room)s room and others..."},
      {"messages_from_person_and_others",
       "[%(app)s] You have messages on %(app)s from %(person)s and others..."},
      {"invite_from_person",
       "[%(app)s] %(person)s has invited you to chat on %(app)s..."},
      {"invite_from_person_to_room",
       "[%(app)s] %(person)s has invited you to join the %(room)s room on %(app)s..."},
      {"invite_from_person_to_space",
       "[%(app)s] %(person)s has invited you to join the %(space)s space on %(app)s..."},
      {"password_reset", "[%(server_name)s] Password reset"},
      {"email_validation", "[%(server_name)s] Validate your email"},
      {"email_already_in_use", "[%(server_name)s] Email already in use"},
  };
  return kDefaults;
}

EmailConfig::EmailConfig(RootConfig* root_config) : Config(root_config) {
  reset();
}

void EmailConfig::reset() {
  email_enable_notifs = false;
  force_tls = false;
  email_smtp_host = "localhost";
  email_smtp_port = kDefaultSmtpPort;
  email_smtp_user.reset();
  email_smtp_pass.reset();
  require_transport_security = false;
  enable_smtp_tls = true;
  email_tlsname.reset();
  email_app_name = "Matrix";
  email_notif_from.reset();
  email_template_dir.reset();
  can_verify_email = false;
  email_validation_token_lifetime = kDefaultValidationTokenLifetimeMs;

  email_password_reset_template_html.reset();
  email_password_reset_template_text.reset();
  email_registration_template_html.reset();
  email_registration_template_text.reset();
  email_already_in_use_template_html.reset();
  email_already_in_use_template_text.reset();
  email_add_threepid_template_html.reset();
  email_add_threepid_template_text.reset();
  email_password_reset_template_confirmation_html.reset();
  email_password_reset_template_failure_html.reset();
  email_registration_template_failure_html.reset();
  email_add_threepid_template_failure_html.reset();

  email_password_reset_template_success_html_content.reset();
  email_registration_template_success_html_content.reset();
  email_add_threepid_template_success_html_content.reset();

  email_notif_template_html.reset();
  email_notif_template_text.reset();
  email_notif_for_new_users = true;
  email_riot_base_url.reset();
  notif_delay_before_mail_ms = kDefaultNotifDelayBeforeMailMs;

  account_validity_template_html.reset();
  account_validity_template_text.reset();

  email_subjects = EmailSubjectConfig::defaults();
  invite_client_location.reset();
}

void EmailConfig::read_config(const YAML::Node& config,
                              const std::string& /*config_dir_path*/) {
  reset();

  const YAML::Node email_config = get_optional_map_section(config, "email");

  const std::vector<std::string> email_path = {"email"};

  force_tls = yaml_get_bool(email_config, "force_tls", false, email_path);
  email_smtp_host = yaml_get_string(email_config, "smtp_host", "localhost", email_path);

  const std::int64_t default_port = force_tls ? kDefaultSmtpTlsPort : kDefaultSmtpPort;
  const std::int64_t parsed_port =
      yaml_get_int(email_config, "smtp_port", default_port, email_path);
  if (parsed_port < std::numeric_limits<int>::min() ||
      parsed_port > std::numeric_limits<int>::max()) {
    throw ConfigError("Config option 'smtp_port' is out of range", {"email", "smtp_port"});
  }
  email_smtp_port = static_cast<int>(parsed_port);

  email_smtp_user = yaml_get_optional_string(email_config, "smtp_user", email_path);
  email_smtp_pass = yaml_get_optional_string(email_config, "smtp_pass", email_path);
  require_transport_security =
      yaml_get_bool(email_config, "require_transport_security", false, email_path);
  enable_smtp_tls = yaml_get_bool(email_config, "enable_tls", true, email_path);

  if (force_tls && !enable_smtp_tls) {
    throw ConfigError("email.force_tls requires email.enable_tls to be true");
  }
  if (require_transport_security && !enable_smtp_tls) {
    throw ConfigError(
        "email.require_transport_security requires email.enable_tls to be true");
  }

  email_tlsname = yaml_get_optional_string(email_config, "tlsname", email_path);

  if (yaml_has_key(email_config, "app_name")) {
    email_app_name = yaml_get_string(email_config, "app_name", "Matrix", email_path);
  } else {
    email_app_name = "Matrix";
  }

  // Разбираем и проверяем адрес отправителя notif_from через RFC 2822 парсер.
  if (yaml_has_key(email_config, "notif_from") &&
      !yaml_is_null(email_config["notif_from"])) {
    const YAML::Node notif_from_node = email_config["notif_from"];
    if (!yaml_is_string(notif_from_node)) {
      throw ConfigError(
          "Config option 'notif_from' must be a string", {"email", "notif_from"});
    }
    email_notif_from = notif_from_node.Scalar();
    const auto parsed = parse_email_addr(*email_notif_from);
    if (parsed.second.empty()) {
      throw ConfigError("Invalid notif_from address", {"email", "notif_from"});
    }
  }

  // Устаревшая настройка email.template_dir.
  std::optional<std::string> template_dir;
  if (yaml_has_key(email_config, "template_dir") &&
      !yaml_is_null(email_config["template_dir"])) {
    auto log = pcp::logging::get_logger("pcp.config.emailconfig");
    log->warning(std::string(LEGACY_TEMPLATE_DIR_WARNING));

    const YAML::Node td_node = email_config["template_dir"];
    if (!yaml_is_string(td_node)) {
      throw ConfigError("Config option email.template_dir must be type str");
    }
    // Сохраняем абсолютный путь (как os.path.abspath в emailconfig.py).
    template_dir = abspath(td_node.Scalar());
    email_template_dir = template_dir;
  }

  email_enable_notifs = yaml_get_bool(email_config, "enable_notifs", false, email_path);

  // Удалённая опция trust_identity_server_for_password_resets.
  if (yaml_has_key(config, "trust_identity_server_for_password_resets") &&
      json_is_truthy(yaml_to_json(config["trust_identity_server_for_password_resets"]))) {
    throw ConfigError(
        "The config option \"trust_identity_server_for_password_resets\" "
        "is no longer supported. Please remove it from the config file.");
  }

  // При наличии любых параметров в блоке email считаем, что верификация email возможна.
  can_verify_email = email_config.IsMap() && email_config.size() > 0;

  email_validation_token_lifetime = yaml_get_duration(
      email_config,
      "validation_token_lifetime",
      parse_duration("1h"),
      email_path);

  const std::optional<std::string> custom_template_directory =
      extract_custom_template_directory(config);
  const std::optional<std::vector<std::string>> template_dirs =
      build_template_dirs(custom_template_directory, template_dir);

  if (can_verify_email) {
    std::vector<std::string> missing;
    if (!email_notif_from.has_value() || email_notif_from->empty()) {
      missing.emplace_back("email.notif_from");
    }
    if (!missing.empty()) {
      std::ostringstream joined;
      for (std::size_t i = 0; i < missing.size(); ++i) {
        if (i > 0) {
          joined << ", ";
        }
        joined << missing[i];
      }
      throw ConfigError(
          format_single_percent_s(MISSING_PASSWORD_RESET_CONFIG_ERROR, joined.str()));
    }

    const std::string password_reset_template_html = yaml_get_string(
        email_config, "password_reset_template_html", "password_reset.html", email_path);
    const std::string password_reset_template_text = yaml_get_string(
        email_config, "password_reset_template_text", "password_reset.txt", email_path);
    const std::string registration_template_html = yaml_get_string(
        email_config, "registration_template_html", "registration.html", email_path);
    const std::string registration_template_text = yaml_get_string(
        email_config, "registration_template_text", "registration.txt", email_path);
    const std::string already_in_use_template_html = yaml_get_string(
        email_config, "already_in_use_template_html", "already_in_use.html", email_path);
    // В upstream Synapse v1.167.1 (emailconfig.py:190) по исторической причине читается
    // ключ already_in_use_template_html с fallback "already_in_use.txt"; при явном задании
    // already_in_use_template_text отдаём ему приоритет, иначе сохраняем поведение upstream.
    const std::string already_in_use_template_text =
        (yaml_has_key(email_config, "already_in_use_template_text") &&
         !yaml_is_null(email_config["already_in_use_template_text"]))
            ? yaml_get_string(
                  email_config,
                  "already_in_use_template_text",
                  "already_in_use.txt",
                  email_path)
            : yaml_get_string(
                  email_config,
                  "already_in_use_template_html",
                  "already_in_use.txt",
                  email_path);
    const std::string add_threepid_template_html = yaml_get_string(
        email_config, "add_threepid_template_html", "add_threepid.html", email_path);
    const std::string add_threepid_template_text = yaml_get_string(
        email_config, "add_threepid_template_text", "add_threepid.txt", email_path);

    const std::string password_reset_template_failure_html = yaml_get_string(
        email_config,
        "password_reset_template_failure_html",
        "password_reset_failure.html",
        email_path);
    const std::string registration_template_failure_html = yaml_get_string(
        email_config,
        "registration_template_failure_html",
        "registration_failure.html",
        email_path);
    const std::string add_threepid_template_failure_html = yaml_get_string(
        email_config,
        "add_threepid_template_failure_html",
        "add_threepid_failure.html",
        email_path);

    const std::string password_reset_template_success_html = yaml_get_string(
        email_config,
        "password_reset_template_success_html",
        "password_reset_success.html",
        email_path);
    const std::string registration_template_success_html = yaml_get_string(
        email_config,
        "registration_template_success_html",
        "registration_success.html",
        email_path);
    const std::string add_threepid_template_success_html = yaml_get_string(
        email_config,
        "add_threepid_template_success_html",
        "add_threepid_success.html",
        email_path);

    std::vector<LoadedTemplate> templates = read_templates(
        {
            password_reset_template_html,
            password_reset_template_text,
            registration_template_html,
            registration_template_text,
            already_in_use_template_html,
            already_in_use_template_text,
            add_threepid_template_html,
            add_threepid_template_text,
            "password_reset_confirmation.html",
            password_reset_template_failure_html,
            registration_template_failure_html,
            add_threepid_template_failure_html,
            password_reset_template_success_html,
            registration_template_success_html,
            add_threepid_template_success_html,
        },
        template_dirs);

    email_password_reset_template_html = std::move(templates[0]);
    email_password_reset_template_text = std::move(templates[1]);
    email_registration_template_html = std::move(templates[2]);
    email_registration_template_text = std::move(templates[3]);
    email_already_in_use_template_html = std::move(templates[4]);
    email_already_in_use_template_text = std::move(templates[5]);
    email_add_threepid_template_html = std::move(templates[6]);
    email_add_threepid_template_text = std::move(templates[7]);
    email_password_reset_template_confirmation_html = std::move(templates[8]);
    email_password_reset_template_failure_html = std::move(templates[9]);
    email_registration_template_failure_html = std::move(templates[10]);
    email_add_threepid_template_failure_html = std::move(templates[11]);

    // Шаблоны страниц успеха не содержат плейсхолдеров — рендерим один раз при загрузке.
    email_password_reset_template_success_html_content = templates[12].render();
    email_registration_template_success_html_content = templates[13].render();
    email_add_threepid_template_success_html_content = templates[14].render();
  }

  if (email_enable_notifs) {
    std::vector<std::string> missing;
    if (!email_notif_from.has_value() || email_notif_from->empty()) {
      missing.emplace_back("email.notif_from");
    }
    if (!missing.empty()) {
      std::ostringstream joined;
      for (std::size_t i = 0; i < missing.size(); ++i) {
        if (i > 0) {
          joined << ", ";
        }
        joined << missing[i];
      }
      throw ConfigError(
          "email.enable_notifs is True but required keys are missing: " + joined.str());
    }

    const std::string notif_template_html =
        yaml_get_string(email_config, "notif_template_html", "notif_mail.html", email_path);
    const std::string notif_template_text =
        yaml_get_string(email_config, "notif_template_text", "notif_mail.txt", email_path);

    std::vector<LoadedTemplate> notif_templates =
        read_templates({notif_template_html, notif_template_text}, template_dirs);
    email_notif_template_html = std::move(notif_templates[0]);
    email_notif_template_text = std::move(notif_templates[1]);

    email_notif_for_new_users =
        yaml_get_bool(email_config, "notif_for_new_users", true, email_path);

    if (yaml_has_key(email_config, "client_base_url")) {
      email_riot_base_url =
          yaml_get_optional_string(email_config, "client_base_url", email_path);
    } else {
      email_riot_base_url =
          yaml_get_optional_string(email_config, "riot_base_url", email_path);
    }

    notif_delay_before_mail_ms = yaml_get_duration(
        email_config, "notif_delay_before_mail", parse_duration("10m"), email_path);
  }

  if (is_account_validity_renew_by_email_enabled(config)) {
    const std::string expiry_template_html = yaml_get_string(
        email_config, "expiry_template_html", "notice_expiry.html", email_path);
    const std::string expiry_template_text = yaml_get_string(
        email_config, "expiry_template_text", "notice_expiry.txt", email_path);

    std::vector<LoadedTemplate> expiry_templates =
        read_templates({expiry_template_html, expiry_template_text}, template_dirs);
    account_validity_template_html = std::move(expiry_templates[0]);
    account_validity_template_text = std::move(expiry_templates[1]);
  }

  // Темы писем с fallback на DEFAULT_SUBJECTS.
  const YAML::Node subjects_config =
      get_optional_map_section(email_config, "subjects", email_path);

  const auto& defs = default_subjects();
  const std::vector<std::string> subj_path = {"email", "subjects"};
  auto read_subject = [&](const std::string& key) -> std::string {
    return yaml_get_string(subjects_config, key, defs.at(key), subj_path);
  };

  email_subjects = EmailSubjectConfig{
      read_subject("message_from_person_in_room"),
      read_subject("message_from_person"),
      read_subject("messages_from_person"),
      read_subject("messages_in_room"),
      read_subject("messages_in_room_and_others"),
      read_subject("messages_from_person_and_others"),
      read_subject("invite_from_person"),
      read_subject("invite_from_person_to_room"),
      read_subject("invite_from_person_to_space"),
      read_subject("password_reset"),
      read_subject("email_validation"),
      read_subject("email_already_in_use"),
  };

  // URL клиентского приложения для приглашений: http(s)://... или std::nullopt.
  invite_client_location.reset();
  if (yaml_has_key(email_config, "invite_client_location") &&
      !yaml_is_null(email_config["invite_client_location"])) {
    const YAML::Node loc_node = email_config["invite_client_location"];
    if (json_is_truthy(yaml_to_json(loc_node))) {
      if (!yaml_is_string(loc_node)) {
        throw ConfigError(
            "Config option email.invite_client_location must be type str");
      }
      const std::string& loc = loc_node.Scalar();
      if (!loc.starts_with("http://") && !loc.starts_with("https://")) {
        throw ConfigError(
            "Config option email.invite_client_location must be a http or https URL",
            {"email", "invite_client_location"});
      }
      invite_client_location = loc;
    }
  }
}

}  // namespace pcp::config
