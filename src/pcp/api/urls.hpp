#pragma once

// Константы префиксов URL Matrix / Synapse, построители URI согласия и SSO,
// а также генераторы регулярных выражений маршрутов (перевод synapse/api/urls.py
// и вспомогательных шаблонов маршрутизации Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include <optional>
#include <regex>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::api {

// Префиксы URL из synapse/api/urls.py.
inline constexpr std::string_view SYNAPSE_CLIENT_API_PREFIX = "/_synapse/client";
inline constexpr std::string_view CLIENT_API_PREFIX = "/_matrix/client";
inline constexpr std::string_view FEDERATION_PREFIX = "/_matrix/federation";
inline constexpr std::string_view FEDERATION_V1_PREFIX = "/_matrix/federation/v1";
inline constexpr std::string_view FEDERATION_V2_PREFIX = "/_matrix/federation/v2";
inline constexpr std::string_view FEDERATION_UNSTABLE_PREFIX =
    "/_matrix/federation/unstable";
inline constexpr std::string_view STATIC_PREFIX = "/_matrix/static";
inline constexpr std::string_view SERVER_KEY_PREFIX = "/_matrix/key";
inline constexpr std::string_view MEDIA_R0_PREFIX = "/_matrix/media/r0";
inline constexpr std::string_view MEDIA_V3_PREFIX = "/_matrix/media/v3";
inline constexpr std::string_view LEGACY_MEDIA_PREFIX = "/_matrix/media/v1";

// Дополнительные стандартные префиксы API Matrix и Synapse.
inline constexpr std::string_view MEDIA_PREFIX = "/_matrix/media";
inline constexpr std::string_view KEY_PREFIX = SERVER_KEY_PREFIX;
inline constexpr std::string_view KEY_V2_PREFIX = "/_matrix/key/v2";
inline constexpr std::string_view ADMIN_PREFIX = "/_synapse/admin";
inline constexpr std::string_view ADMIN_V1_PREFIX = "/_synapse/admin/v1";
inline constexpr std::string_view ADMIN_V2_PREFIX = "/_synapse/admin/v2";
inline constexpr std::string_view METRICS_PREFIX = "/_synapse/metrics";
inline constexpr std::string_view CONSENT_PREFIX = "/_matrix/consent";
inline constexpr std::string_view APP_SERVICE_PREFIX = "/_matrix/app/v1";
inline constexpr std::string_view WELL_KNOWN_PREFIX = "/.well-known/matrix";

// Percent-кодирование URL по RFC 3986 (аналог urllib.parse.quote).
// Символы A-Z, a-z, 0-9, '-', '.', '_', '~' и символы из `safe` не кодируются.
[[nodiscard]] std::string url_quote(std::string_view input,
                                    std::string_view safe = "/");

// Percent-кодирование для query-строки (аналог urllib.parse.quote_plus):
// пробел кодируется как '+', если он не указан в `safe`.
[[nodiscard]] std::string url_quote_plus(std::string_view input,
                                         std::string_view safe = "");

// Сериализует упорядоченный список пар (ключ, значение) в application/x-www-form-urlencoded
// (аналог urllib.parse.urlencode).
[[nodiscard]] std::string url_encode_query(
    const std::vector<std::pair<std::string, std::string>>& params);

// Разрешает относительную ссылку `url` относительно базового URI `base`
// в соответствии с RFC 3986 Section 5.2 (аналог urllib.parse.urljoin).
[[nodiscard]] std::string url_join(std::string_view base, std::string_view url);

// Преобразует именованные группы захвата Python `(?P<name>...)` в обычные
// группы ECMAScript `(...)` для совместимости с std::regex.
[[nodiscard]] std::string strip_python_named_groups(std::string_view pattern);

// Построитель URI страницы согласия с политикой конфиденциальности
// (перевод ConsentURIBuilder из synapse/api/urls.py).
class ConsentURIBuilder {
 public:
  // Выбрасывает std::runtime_error("form_secret not set in config"),
  // если form_secret не задан (std::nullopt).
  ConsentURIBuilder(std::string public_baseurl,
                    std::optional<std::string> form_secret);

  // Формирует подписанный HMAC-SHA256 URI вида
  // `<public_baseurl>_matrix/consent?u=<user_id>&h=<hex_hmac>`.
  // Выбрасывает std::invalid_argument, если user_id содержит не-ASCII байты.
  [[nodiscard]] std::string build_user_consent_uri(
      std::string_view user_id) const;

  [[nodiscard]] const std::string& public_baseurl() const noexcept {
    return public_baseurl_;
  }

 private:
  std::string hmac_secret_;
  std::string public_baseurl_;
};

// Построитель URI перенаправления для входа через SSO
// (перевод LoginSSORedirectURIBuilder из synapse/api/urls.py).
class LoginSSORedirectURIBuilder {
 public:
  explicit LoginSSORedirectURIBuilder(std::string public_baseurl);

  // Строит `/_matrix/client/v3/login/sso/redirect/{idpId}?redirectUrl=...`,
  // если idp_id задан и непуст; иначе `/_matrix/client/v3/login/sso/redirect?redirectUrl=...`.
  [[nodiscard]] std::string build_login_sso_redirect_uri(
      std::optional<std::string_view> idp_id,
      std::string_view client_redirect_url) const;

  [[nodiscard]] const std::string& public_baseurl() const noexcept {
    return public_baseurl_;
  }

 private:
  std::string public_baseurl_;
};

// Формирует строку регулярного выражения маршрута Client-Server API
// (перевод client_patterns из synapse/rest/client/_base.py).
// `path_regex` не должен начинаться с '^'.
[[nodiscard]] std::string client_pattern_string(
    std::string_view path_regex,
    const std::vector<std::string_view>& releases = {"r0", "v3"},
    bool unstable = true,
    bool v1 = false);

// Возвращает скомпилированный список std::regex для маршрута Client-Server API.
[[nodiscard]] std::vector<std::regex> client_patterns(
    std::string_view path_regex,
    const std::vector<std::string_view>& releases = {"r0", "v3"},
    bool unstable = true,
    bool v1 = false);

// Формирует строку регулярного выражения маршрута Synapse Admin API
// (перевод admin_patterns из synapse/rest/admin/_base.py).
[[nodiscard]] std::string admin_pattern_string(
    std::string_view path_regex, std::string_view version = "v1");

// Возвращает скомпилированный список std::regex для маршрута Synapse Admin API.
[[nodiscard]] std::vector<std::regex> admin_patterns(
    std::string_view path_regex, std::string_view version = "v1");

// Формирует строку регулярного выражения маршрута `/_synapse/client`.
// Если version пуста, префикс не дополняется сегментом версии.
[[nodiscard]] std::string synapse_client_pattern_string(
    std::string_view path_regex, std::string_view version = "v1");

// Возвращает скомпилированный список std::regex для маршрута `/_synapse/client`.
[[nodiscard]] std::vector<std::regex> synapse_client_patterns(
    std::string_view path_regex, std::string_view version = "v1");

// Формирует строку регулярного выражения маршрута Federation API:
// `^<prefix><path_regex>$` (перевод BaseFederationServlet.register).
[[nodiscard]] std::string federation_pattern_string(
    std::string_view path_regex,
    std::string_view prefix = FEDERATION_V1_PREFIX);

// Возвращает скомпилированный список std::regex для маршрута Federation API.
[[nodiscard]] std::vector<std::regex> federation_patterns(
    std::string_view path_regex,
    std::string_view prefix = FEDERATION_V1_PREFIX);

// Формирует строку регулярного выражения маршрута Media API (`/_matrix/media/...`).
[[nodiscard]] std::string media_pattern_string(
    std::string_view path_regex,
    const std::vector<std::string_view>& versions = {"r0", "v3"});

// Возвращает скомпилированный список std::regex для маршрута Media API.
[[nodiscard]] std::vector<std::regex> media_patterns(
    std::string_view path_regex,
    const std::vector<std::string_view>& versions = {"r0", "v3"});

// Формирует строку регулярного выражения маршрута Server Key API (`/_matrix/key/...`).
[[nodiscard]] std::string key_pattern_string(
    std::string_view path_regex, std::string_view version = "v2");

// Возвращает скомпилированный список std::regex для маршрута Server Key API.
[[nodiscard]] std::vector<std::regex> key_patterns(
    std::string_view path_regex, std::string_view version = "v2");

}  // namespace pcp::api
