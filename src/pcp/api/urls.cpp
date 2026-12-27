#include "pcp/api/urls.hpp"

#include <limits>
#include <stdexcept>
#include <utility>

#include <openssl/evp.h>
#include <openssl/hmac.h>

namespace pcp::api {

namespace {

constexpr char kUpperHex[] = "0123456789ABCDEF";
constexpr char kLowerHex[] = "0123456789abcdef";

bool is_unreserved_uri_char(unsigned char ch) noexcept {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
         (ch >= '0' && ch <= '9') || ch == '-' || ch == '.' || ch == '_' ||
         ch == '~';
}

bool is_ascii_alpha(unsigned char ch) noexcept {
  return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
}

bool is_ascii_digit(unsigned char ch) noexcept {
  return ch >= '0' && ch <= '9';
}

char to_ascii_lower(char ch) noexcept {
  if (ch >= 'A' && ch <= 'Z') {
    return static_cast<char>(ch - 'A' + 'a');
  }
  return ch;
}

bool is_python_ident_char(unsigned char ch, bool first) noexcept {
  if (is_ascii_alpha(ch) || ch == '_') {
    return true;
  }
  return !first && is_ascii_digit(ch);
}

struct ParsedUri {
  std::optional<std::string> scheme;
  std::optional<std::string> authority;
  std::string path;
  std::optional<std::string> query;
  std::optional<std::string> fragment;
};

ParsedUri parse_uri_reference(std::string_view input) {
  ParsedUri out;
  std::string_view rest = input;

  if (const auto hash_pos = rest.find('#'); hash_pos != std::string_view::npos) {
    out.fragment = std::string(rest.substr(hash_pos + 1));
    rest = rest.substr(0, hash_pos);
  }

  if (const auto query_pos = rest.find('?'); query_pos != std::string_view::npos) {
    out.query = std::string(rest.substr(query_pos + 1));
    rest = rest.substr(0, query_pos);
  }

  // RFC 3986 Section 3.1: scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )
  if (!rest.empty() && is_ascii_alpha(static_cast<unsigned char>(rest[0]))) {
    std::size_t i = 1;
    while (i < rest.size()) {
      const auto ch = static_cast<unsigned char>(rest[i]);
      if (is_ascii_alpha(ch) || is_ascii_digit(ch) || ch == '+' || ch == '-' ||
          ch == '.') {
        ++i;
      } else {
        break;
      }
    }
    if (i < rest.size() && rest[i] == ':') {
      std::string scheme;
      scheme.reserve(i);
      for (std::size_t j = 0; j < i; ++j) {
        scheme.push_back(to_ascii_lower(rest[j]));
      }
      out.scheme = std::move(scheme);
      rest = rest.substr(i + 1);
    }
  }

  if (rest.starts_with("//")) {
    rest = rest.substr(2);
    if (const auto slash_pos = rest.find('/');
        slash_pos != std::string_view::npos) {
      out.authority = std::string(rest.substr(0, slash_pos));
      out.path = std::string(rest.substr(slash_pos));
    } else {
      out.authority = std::string(rest);
      out.path.clear();
    }
  } else {
    out.path = std::string(rest);
  }

  return out;
}

// RFC 3986 Section 5.2.3: объединение базового и относительного путей.
std::string merge_uri_paths(const ParsedUri& base, std::string_view rel_path) {
  if (base.authority.has_value() && base.path.empty()) {
    std::string merged;
    merged.reserve(1 + rel_path.size());
    merged.push_back('/');
    merged.append(rel_path);
    return merged;
  }
  const auto last_slash = base.path.rfind('/');
  if (last_slash == std::string::npos) {
    return std::string(rel_path);
  }
  std::string merged;
  merged.reserve(last_slash + 1 + rel_path.size());
  merged.append(base.path, 0, last_slash + 1);
  merged.append(rel_path);
  return merged;
}

// RFC 3986 Section 5.2.4: удаление сегментов `.` и `..`.
std::string remove_dot_segments(std::string_view path) {
  std::string in(path);
  std::string out;
  out.reserve(path.size());

  auto pop_last_segment = [&out]() {
    const auto pos = out.rfind('/');
    if (pos == std::string::npos) {
      out.clear();
    } else {
      out.erase(pos);
    }
  };

  while (!in.empty()) {
    if (in.starts_with("../")) {
      in.erase(0, 3);
    } else if (in.starts_with("./")) {
      in.erase(0, 2);
    } else if (in.starts_with("/./")) {
      in.erase(0, 2);
    } else if (in == "/.") {
      in = "/";
    } else if (in.starts_with("/../")) {
      in.erase(0, 3);
      pop_last_segment();
    } else if (in == "/..") {
      in = "/";
      pop_last_segment();
    } else if (in == "." || in == "..") {
      in.clear();
    } else {
      const std::size_t search_from = (in[0] == '/') ? 1 : 0;
      const std::size_t next_slash = in.find('/', search_from);
      if (next_slash == std::string::npos) {
        out.append(in);
        in.clear();
      } else {
        out.append(in, 0, next_slash);
        in.erase(0, next_slash);
      }
    }
  }
  return out;
}

std::string recompose_uri(const ParsedUri& uri) {
  std::string result;
  if (uri.scheme.has_value()) {
    result.append(*uri.scheme);
    result.push_back(':');
  }
  if (uri.authority.has_value()) {
    result.append("//");
    result.append(*uri.authority);
  }
  result.append(uri.path);
  if (uri.query.has_value()) {
    result.push_back('?');
    result.append(*uri.query);
  }
  if (uri.fragment.has_value()) {
    result.push_back('#');
    result.append(*uri.fragment);
  }
  return result;
}

std::string join_versions_regex(const std::vector<std::string_view>& versions) {
  if (versions.empty()) {
    throw std::runtime_error("Must have at least one version for a URL");
  }
  if (versions.size() == 1) {
    return std::string(versions[0]);
  }
  std::string joined = "(";
  for (std::size_t i = 0; i < versions.size(); ++i) {
    if (i > 0) {
      joined.push_back('|');
    }
    joined.append(versions[i]);
  }
  joined.push_back(')');
  return joined;
}

std::string hmac_sha256_hex(std::string_view key, std::string_view msg) {
  if (key.size() > static_cast<std::size_t>(std::numeric_limits<int>::max())) {
    throw std::length_error("HMAC key exceeds maximum supported length");
  }

  const void* key_ptr = key.empty() ? static_cast<const void*>("") : key.data();
  const auto* msg_ptr = msg.empty()
                            ? reinterpret_cast<const unsigned char*>("")
                            : reinterpret_cast<const unsigned char*>(msg.data());

  unsigned char digest[EVP_MAX_MD_SIZE];
  unsigned int digest_len = 0;
  if (HMAC(EVP_sha256(), key_ptr, static_cast<int>(key.size()), msg_ptr,
           msg.size(), digest, &digest_len) == nullptr) {
    throw std::runtime_error("Failed to compute HMAC-SHA256 digest");
  }

  std::string hex;
  hex.reserve(static_cast<std::size_t>(digest_len) * 2);
  for (unsigned int i = 0; i < digest_len; ++i) {
    const unsigned char byte = digest[i];
    hex.push_back(kLowerHex[(byte >> 4) & 0x0F]);
    hex.push_back(kLowerHex[byte & 0x0F]);
  }
  return hex;
}

}  // namespace

std::string url_quote(std::string_view input, std::string_view safe) {
  std::string out;
  out.reserve(input.size());
  for (const char raw : input) {
    const auto ch = static_cast<unsigned char>(raw);
    if (is_unreserved_uri_char(ch) || safe.find(raw) != std::string_view::npos) {
      out.push_back(raw);
    } else {
      out.push_back('%');
      out.push_back(kUpperHex[(ch >> 4) & 0x0F]);
      out.push_back(kUpperHex[ch & 0x0F]);
    }
  }
  return out;
}

std::string url_quote_plus(std::string_view input, std::string_view safe) {
  const bool space_is_safe = safe.find(' ') != std::string_view::npos;
  std::string out;
  out.reserve(input.size());
  for (const char raw : input) {
    if (raw == ' ' && !space_is_safe) {
      out.push_back('+');
      continue;
    }
    const auto ch = static_cast<unsigned char>(raw);
    if (is_unreserved_uri_char(ch) || safe.find(raw) != std::string_view::npos) {
      out.push_back(raw);
    } else {
      out.push_back('%');
      out.push_back(kUpperHex[(ch >> 4) & 0x0F]);
      out.push_back(kUpperHex[ch & 0x0F]);
    }
  }
  return out;
}

std::string url_encode_query(
    const std::vector<std::pair<std::string, std::string>>& params) {
  std::string out;
  for (std::size_t i = 0; i < params.size(); ++i) {
    if (i > 0) {
      out.push_back('&');
    }
    out.append(url_quote_plus(params[i].first, ""));
    out.push_back('=');
    out.append(url_quote_plus(params[i].second, ""));
  }
  return out;
}

std::string url_join(std::string_view base, std::string_view url) {
  if (url.empty()) {
    return std::string(base);
  }
  if (base.empty()) {
    return std::string(url);
  }

  const ParsedUri b = parse_uri_reference(base);
  const ParsedUri r = parse_uri_reference(url);
  ParsedUri t;

  if (r.scheme.has_value()) {
    t.scheme = r.scheme;
    t.authority = r.authority;
    t.path = remove_dot_segments(r.path);
    t.query = r.query;
  } else {
    if (r.authority.has_value()) {
      t.authority = r.authority;
      t.path = remove_dot_segments(r.path);
      t.query = r.query;
    } else {
      if (r.path.empty()) {
        t.path = b.path;
        if (r.query.has_value()) {
          t.query = r.query;
        } else {
          t.query = b.query;
        }
      } else {
        if (r.path[0] == '/') {
          t.path = remove_dot_segments(r.path);
        } else {
          t.path = remove_dot_segments(merge_uri_paths(b, r.path));
        }
        t.query = r.query;
      }
      t.authority = b.authority;
    }
    t.scheme = b.scheme;
  }
  t.fragment = r.fragment;

  return recompose_uri(t);
}

std::string strip_python_named_groups(std::string_view pattern) {
  std::string out;
  out.reserve(pattern.size());

  bool escaped = false;
  bool in_char_class = false;
  std::size_t char_class_start = 0;

  for (std::size_t i = 0; i < pattern.size(); ++i) {
    const char ch = pattern[i];
    if (escaped) {
      out.push_back(ch);
      escaped = false;
      continue;
    }
    if (ch == '\\') {
      out.push_back(ch);
      escaped = true;
      continue;
    }
    if (in_char_class) {
      out.push_back(ch);
      // Символ `]` сразу после `[` или `[^` считается литералом внутри класса.
      const bool is_literal_bracket =
          (i == char_class_start + 1) ||
          (i == char_class_start + 2 && pattern[char_class_start + 1] == '^');
      if (ch == ']' && !is_literal_bracket) {
        in_char_class = false;
      }
      continue;
    }
    if (ch == '[') {
      out.push_back(ch);
      in_char_class = true;
      char_class_start = i;
      continue;
    }
    if (ch == '(' && i + 4 < pattern.size() && pattern[i + 1] == '?' &&
        pattern[i + 2] == 'P' && pattern[i + 3] == '<') {
      const auto close_pos = pattern.find('>', i + 4);
      if (close_pos != std::string_view::npos && close_pos > i + 4) {
        bool valid_name = true;
        for (std::size_t k = i + 4; k < close_pos; ++k) {
          if (!is_python_ident_char(static_cast<unsigned char>(pattern[k]),
                                    k == i + 4)) {
            valid_name = false;
            break;
          }
        }
        if (valid_name) {
          out.push_back('(');
          i = close_pos;
          continue;
        }
      }
    }
    out.push_back(ch);
  }
  return out;
}

ConsentURIBuilder::ConsentURIBuilder(std::string public_baseurl,
                                     std::optional<std::string> form_secret)
    : public_baseurl_(std::move(public_baseurl)) {
  if (!form_secret.has_value()) {
    throw std::runtime_error("form_secret not set in config");
  }
  hmac_secret_ = std::move(*form_secret);
}

std::string ConsentURIBuilder::build_user_consent_uri(
    std::string_view user_id) const {
  // В upstream Synapse выполняется user_id.encode("ascii"): не-ASCII отклоняется.
  for (const char raw : user_id) {
    if (static_cast<unsigned char>(raw) >= 0x80) {
      throw std::invalid_argument("user_id must contain only ASCII characters");
    }
  }

  const std::string mac = hmac_sha256_hex(hmac_secret_, user_id);
  const std::string query = url_encode_query({
      {"u", std::string(user_id)},
      {"h", mac},
  });

  std::string consent_uri;
  consent_uri.reserve(public_baseurl_.size() + 16 + query.size());
  consent_uri.append(public_baseurl_);
  consent_uri.append("_matrix/consent?");
  consent_uri.append(query);
  return consent_uri;
}

LoginSSORedirectURIBuilder::LoginSSORedirectURIBuilder(
    std::string public_baseurl)
    : public_baseurl_(std::move(public_baseurl)) {}

std::string LoginSSORedirectURIBuilder::build_login_sso_redirect_uri(
    std::optional<std::string_view> idp_id,
    std::string_view client_redirect_url) const {
  std::string redirect_path;
  redirect_path.reserve(CLIENT_API_PREFIX.size() + 22);
  redirect_path.append(CLIENT_API_PREFIX);
  redirect_path.append("/v3/login/sso/redirect");

  const std::string base_url = url_join(public_baseurl_, redirect_path);
  const std::string serialized_query = url_encode_query({
      {"redirectUrl", std::string(client_redirect_url)},
  });

  if (idp_id.has_value() && !idp_id->empty()) {
    // Кодируем idp_id как одиночный сегмент пути (safe = "", включая '/').
    const std::string encoded_idp_id = url_quote(*idp_id, "");
    // Завершающий '/' гарантирует сохранение последнего сегмента `redirect`.
    return url_join(base_url + "/", encoded_idp_id + "?" + serialized_query);
  }

  return base_url + "?" + serialized_query;
}

std::string client_pattern_string(
    std::string_view path_regex,
    const std::vector<std::string_view>& releases,
    bool unstable,
    bool v1) {
  std::vector<std::string_view> versions;
  versions.reserve(releases.size() + 2);
  if (v1) {
    versions.push_back("api/v1");
  }
  for (const auto release : releases) {
    versions.push_back(release);
  }
  if (unstable) {
    versions.push_back("unstable");
  }

  const std::string versions_str = join_versions_regex(versions);
  std::string pattern;
  pattern.reserve(1 + CLIENT_API_PREFIX.size() + 1 + versions_str.size() +
                  path_regex.size());
  pattern.push_back('^');
  pattern.append(CLIENT_API_PREFIX);
  pattern.push_back('/');
  pattern.append(versions_str);
  pattern.append(path_regex);
  return pattern;
}

std::vector<std::regex> client_patterns(
    std::string_view path_regex,
    const std::vector<std::string_view>& releases,
    bool unstable,
    bool v1) {
  const std::string raw =
      client_pattern_string(path_regex, releases, unstable, v1);
  return {std::regex(strip_python_named_groups(raw))};
}

std::string admin_pattern_string(std::string_view path_regex,
                                 std::string_view version) {
  std::string pattern;
  pattern.reserve(1 + ADMIN_PREFIX.size() + 1 + version.size() +
                  path_regex.size());
  pattern.push_back('^');
  pattern.append(ADMIN_PREFIX);
  if (!version.empty()) {
    pattern.push_back('/');
    pattern.append(version);
  }
  pattern.append(path_regex);
  return pattern;
}

std::vector<std::regex> admin_patterns(std::string_view path_regex,
                                       std::string_view version) {
  const std::string raw = admin_pattern_string(path_regex, version);
  return {std::regex(strip_python_named_groups(raw))};
}

std::string synapse_client_pattern_string(std::string_view path_regex,
                                          std::string_view version) {
  std::string pattern;
  pattern.reserve(1 + SYNAPSE_CLIENT_API_PREFIX.size() + 1 + version.size() +
                  path_regex.size());
  pattern.push_back('^');
  pattern.append(SYNAPSE_CLIENT_API_PREFIX);
  if (!version.empty()) {
    pattern.push_back('/');
    pattern.append(version);
  }
  pattern.append(path_regex);
  return pattern;
}

std::vector<std::regex> synapse_client_patterns(std::string_view path_regex,
                                                std::string_view version) {
  const std::string raw = synapse_client_pattern_string(path_regex, version);
  return {std::regex(strip_python_named_groups(raw))};
}

std::string federation_pattern_string(std::string_view path_regex,
                                      std::string_view prefix) {
  std::string pattern;
  pattern.reserve(1 + prefix.size() + path_regex.size() + 1);
  pattern.push_back('^');
  pattern.append(prefix);
  pattern.append(path_regex);
  pattern.push_back('$');
  return pattern;
}

std::vector<std::regex> federation_patterns(std::string_view path_regex,
                                            std::string_view prefix) {
  const std::string raw = federation_pattern_string(path_regex, prefix);
  return {std::regex(strip_python_named_groups(raw))};
}

std::string media_pattern_string(
    std::string_view path_regex,
    const std::vector<std::string_view>& versions) {
  const std::string versions_str = join_versions_regex(versions);
  std::string pattern;
  pattern.reserve(1 + MEDIA_PREFIX.size() + 1 + versions_str.size() +
                  path_regex.size());
  pattern.push_back('^');
  pattern.append(MEDIA_PREFIX);
  pattern.push_back('/');
  pattern.append(versions_str);
  pattern.append(path_regex);
  return pattern;
}

std::vector<std::regex> media_patterns(
    std::string_view path_regex,
    const std::vector<std::string_view>& versions) {
  const std::string raw = media_pattern_string(path_regex, versions);
  return {std::regex(strip_python_named_groups(raw))};
}

std::string key_pattern_string(std::string_view path_regex,
                               std::string_view version) {
  std::string pattern;
  pattern.reserve(1 + SERVER_KEY_PREFIX.size() + 1 + version.size() +
                  path_regex.size());
  pattern.push_back('^');
  pattern.append(SERVER_KEY_PREFIX);
  if (!version.empty()) {
    pattern.push_back('/');
    pattern.append(version);
  }
  pattern.append(path_regex);
  return pattern;
}

std::vector<std::regex> key_patterns(std::string_view path_regex,
                                     std::string_view version) {
  const std::string raw = key_pattern_string(path_regex, version);
  return {std::regex(strip_python_named_groups(raw))};
}

}  // namespace pcp::api
