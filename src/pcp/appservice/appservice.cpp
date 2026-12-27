// Реализация подсистемы сервисов приложений (Application Services) PCP Server.
// Перевод synapse/appservice/{__init__.py,api.py,scheduler.py}
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/appservice/appservice.hpp"

#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/background_process_metrics.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/directory.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/databases/main/roommember.hpp"

#include <algorithm>
#include <cassert>
#include <exception>
#include <sstream>
#include <stdexcept>

namespace pcp::appservice {

namespace {

std::shared_ptr<pcp::logging::Logger> api_logger() {
  return pcp::logging::get_logger("synapse.appservice.api");
}

std::shared_ptr<pcp::logging::Logger> scheduler_logger() {
  return pcp::logging::get_logger("synapse.appservice.scheduler");
}

// Удаляет все завершающие символы '/' из строки (аналог str.rstrip("/")).
std::string rstrip_slashes(std::string_view value) {
  while (!value.empty() && value.back() == '/') {
    value.remove_suffix(1);
  }
  return std::string(value);
}

// Преобразует pcp::Json в строковый ключ/значение, безопасное для логирования.
std::string format_set_for_error(const std::set<std::string>& items) {
  std::ostringstream oss;
  oss << "{";
  bool first = true;
  for (const auto& item : items) {
    if (!first) {
      oss << ", ";
    }
    first = false;
    oss << "'" << item << "'";
  }
  oss << "}";
  return oss.str();
}

}  // namespace

// ============================================================================
// Scopes и Namespace
// ============================================================================

bool Scopes::is_known(std::string_view scope) noexcept {
  return pcp::config::AppServiceScopes::is_known(scope);
}

Namespace::Namespace(bool exclusive_in, std::string pattern)
    : exclusive(exclusive_in),
      regex_str(std::move(pattern)),
      regex(regex_str) {}

// ============================================================================
// Метрики Prometheus (synapse/appservice/api.py)
// ============================================================================

pcp::metrics::Counter& sent_transactions_counter() {
  static pcp::metrics::Counter counter(
      "synapse_appservice_api_sent_transactions",
      "Number of /transactions/ requests sent",
      pcp::metrics::LabelNames{"service",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& failed_transactions_counter() {
  static pcp::metrics::Counter counter(
      "synapse_appservice_api_failed_transactions",
      "Number of /transactions/ requests that failed to send",
      pcp::metrics::LabelNames{"service",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& sent_events_counter() {
  static pcp::metrics::Counter counter(
      "synapse_appservice_api_sent_events",
      "Number of events sent to the AS",
      pcp::metrics::LabelNames{"service",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& sent_ephemeral_counter() {
  static pcp::metrics::Counter counter(
      "synapse_appservice_api_sent_ephemeral",
      "Number of ephemeral events sent to the AS",
      pcp::metrics::LabelNames{"service",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& sent_todevice_counter() {
  static pcp::metrics::Counter counter(
      "synapse_appservice_api_sent_todevice",
      "Number of todevice messages sent to the AS",
      pcp::metrics::LabelNames{"service",
                               std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// ============================================================================
// Валидация 3PE-ответов (synapse/appservice/api.py)
// ============================================================================

bool is_valid_3pe_metadata(const pcp::Json& info) noexcept {
  if (!info.is_object()) {
    return false;
  }
  const auto it = info.find("instances");
  if (it == info.end()) {
    return false;
  }
  return it->is_array();
}

bool is_valid_3pe_result(const pcp::Json& result,
                         std::string_view field) noexcept {
  if (!result.is_object()) {
    return false;
  }

  const std::string field_key(field);
  for (const std::string& key : {field_key, std::string("protocol")}) {
    const auto it = result.find(key);
    if (it == result.end() || !it->is_string()) {
      return false;
    }
  }

  const auto fields_it = result.find("fields");
  if (fields_it == result.end() || !fields_it->is_object()) {
    return false;
  }

  return true;
}

// ============================================================================
// ApplicationService (synapse/appservice/__init__.py)
// ============================================================================

const std::vector<ProxyPrefix>& ApplicationService::allowed_proxy_prefixes() {
  return pcp::config::ApplicationService::allowed_proxy_prefixes();
}

std::pair<std::optional<ProxyPrefix>, std::optional<std::string>>
ApplicationService::parse_proxy_config(
    const std::optional<std::string>& raw_proxy_prefix,
    const std::optional<std::string>& raw_proxy_url) {
  if (raw_proxy_prefix.has_value() != raw_proxy_url.has_value()) {
    throw std::out_of_range(
        "proxy_url and proxy_prefix must always be set together");
  }
  if (!raw_proxy_prefix.has_value() || !raw_proxy_url.has_value()) {
    return {std::nullopt, std::nullopt};
  }
  if (raw_proxy_prefix->empty() || raw_proxy_url->empty()) {
    throw std::invalid_argument(
        "proxy_prefix and proxy_url must be non-empty strings");
  }

  const std::string path = rstrip_slashes(*raw_proxy_prefix);
  const std::string clean_url = rstrip_slashes(*raw_proxy_url);

  for (const auto& allowed : allowed_proxy_prefixes()) {
    if (allowed.path_prefix == path) {
      return {allowed, clean_url};
    }
  }

  throw std::invalid_argument(
      "cannot claim reserved proxy prefix '" + *raw_proxy_prefix + "'");
}

ApplicationService::ApplicationService() {
  for (std::string_view ns : NS_LIST) {
    namespaces.emplace(std::string(ns), std::vector<Namespace>{});
  }
  init_caches(nullptr);
}

ApplicationService::ApplicationService(InitParams params)
    : ApplicationService(std::move(params.token),
                         std::move(params.id),
                         std::move(params.sender),
                         std::move(params.url),
                         std::move(params.namespaces),
                         std::move(params.hs_token),
                         std::move(params.protocols),
                         params.rate_limited,
                         std::move(params.ip_range_whitelist),
                         params.supports_ephemeral,
                         params.supports_unstable_ephemeral,
                         params.msc3202_transaction_extensions,
                         params.msc4190_device_management,
                         std::move(params.scopes),
                         std::move(params.proxy_prefix),
                         std::move(params.proxy_url),
                         params.clock) {}

ApplicationService::ApplicationService(
    std::string token_in,
    std::string id_in,
    pcp::types::UserID sender_in,
    std::optional<std::string> url_in,
    std::optional<pcp::Json> namespaces_in,
    std::optional<std::string> hs_token_in,
    std::vector<std::string> protocols_in,
    bool rate_limited_in,
    std::optional<pcp::config::IpSet> ip_range_whitelist_in,
    bool supports_ephemeral_in,
    bool supports_unstable_ephemeral_in,
    bool msc3202_transaction_extensions_in,
    bool msc4190_device_management_in,
    std::set<std::string> scopes_in,
    std::optional<std::string> proxy_prefix_in,
    std::optional<std::string> proxy_url_in,
    pcp::util::Clock* clock_in)
    : token(std::move(token_in)),
      hs_token(std::move(hs_token_in)),
      sender(std::move(sender_in)),
      server_name(sender.domain),
      id(std::move(id_in)),
      ip_range_whitelist(std::move(ip_range_whitelist_in)),
      supports_unstable_ephemeral(supports_unstable_ephemeral_in),
      supports_ephemeral(supports_ephemeral_in),
      msc3202_transaction_extensions(msc3202_transaction_extensions_in),
      msc4190_device_management(msc4190_device_management_in),
      scopes(std::move(scopes_in)),
      rate_limited(rate_limited_in) {
  if (url_in.has_value()) {
    url = rstrip_slashes(*url_in);
  }

  auto [parsed_prefix, parsed_proxy_url] =
      parse_proxy_config(proxy_prefix_in, proxy_url_in);
  proxy_prefix = std::move(parsed_prefix);
  proxy_url = std::move(parsed_proxy_url);

  namespaces = check_namespaces(namespaces_in);

  if (id.find('|') != std::string::npos) {
    throw std::invalid_argument(
        "application service ID cannot contain '|' character");
  }

  for (auto& proto : protocols_in) {
    protocols.insert(std::move(proto));
  }

  std::set<std::string> unknown_scopes;
  for (const auto& s : scopes) {
    if (!Scopes::is_known(s)) {
      unknown_scopes.insert(s);
    }
  }
  if (!unknown_scopes.empty()) {
    throw std::invalid_argument(
        "Unknown application service scope(s): " +
        format_set_for_error(unknown_scopes));
  }

  init_caches(clock_in);
}

ApplicationService ApplicationService::from_config(
    const pcp::config::ApplicationService& config_as,
    pcp::util::Clock* clock) {
  ApplicationService out;
  out.token = config_as.token;
  out.url = config_as.url;
  out.proxy_prefix = config_as.proxy_prefix;
  out.proxy_url = config_as.proxy_url;
  out.hs_token = config_as.hs_token;
  out.sender = config_as.sender;
  out.server_name = config_as.server_name.empty() ? config_as.sender.domain
                                                  : config_as.server_name;
  out.id = config_as.id;
  out.ip_range_whitelist = config_as.ip_range_whitelist;
  out.supports_unstable_ephemeral = config_as.supports_unstable_ephemeral;
  out.supports_ephemeral = config_as.supports_ephemeral;
  out.msc3202_transaction_extensions = config_as.msc3202_transaction_extensions;
  out.msc4190_device_management = config_as.msc4190_device_management;
  out.protocols = config_as.protocols;
  out.scopes = config_as.scopes;
  out.rate_limited = config_as.rate_limited;

  out.namespaces.clear();
  for (std::string_view ns_key : NS_LIST) {
    const std::string key(ns_key);
    auto& dst = out.namespaces[key];
    const auto it = config_as.namespaces.find(key);
    if (it != config_as.namespaces.end()) {
      dst.reserve(it->second.size());
      for (const auto& cfg_ns : it->second) {
        dst.emplace_back(cfg_ns.exclusive, cfg_ns.regex_str);
      }
    }
  }

  out.init_caches(clock);
  return out;
}

pcp::config::ApplicationService ApplicationService::to_config() const {
  pcp::config::ApplicationService cfg;
  cfg.token = token;
  cfg.url = url;
  cfg.proxy_prefix = proxy_prefix;
  cfg.proxy_url = proxy_url;
  cfg.hs_token = hs_token;
  cfg.sender = sender;
  cfg.server_name = server_name.empty() ? sender.domain : server_name;
  cfg.id = id;
  cfg.ip_range_whitelist = ip_range_whitelist;
  cfg.supports_unstable_ephemeral = supports_unstable_ephemeral;
  cfg.supports_ephemeral = supports_ephemeral;
  cfg.msc3202_transaction_extensions = msc3202_transaction_extensions;
  cfg.msc4190_device_management = msc4190_device_management;
  cfg.protocols = protocols;
  cfg.scopes = scopes;
  cfg.rate_limited = rate_limited;

  for (std::string_view ns_key : NS_LIST) {
    const std::string key(ns_key);
    auto& dst = cfg.namespaces[key];
    const auto it = namespaces.find(key);
    if (it != namespaces.end()) {
      dst.reserve(it->second.size());
      for (const auto& entry : it->second) {
        pcp::config::AppServiceNamespace cfg_ns;
        cfg_ns.exclusive = entry.exclusive;
        cfg_ns.regex_str = entry.regex_str;
        cfg_ns.regex = entry.regex;
        dst.push_back(std::move(cfg_ns));
      }
    }
  }

  return cfg;
}

void ApplicationService::init_caches(pcp::util::Clock* clock_in) {
  auto state = std::make_shared<InterestCaches>();
  if (clock_in != nullptr) {
    state->clock = clock_in;
  } else {
    // Как и в upstream (__init__.py:168), создаём локальные часы, если
    // внешний экземпляр Clock не передан.
    state->owned_clock = std::make_shared<pcp::util::SystemClock>(
        server_name.empty() ? "localhost" : server_name,
        /*start_immediately=*/false);
    state->clock = state->owned_clock.get();
  }

  constexpr std::size_t kDefaultCacheSize = 10000;
  const std::string cache_server =
      server_name.empty() ? std::string("localhost") : server_name;
  const std::string prefix = id.empty() ? "as" : ("as_" + id);

  state->matches_user_in_member_list_cache =
      std::make_unique<pcp::util::caches::LruCache<std::string, bool>>(
          kDefaultCacheSize, *state->clock, cache_server,
          prefix + "._matches_user_in_member_list");
  state->is_interested_in_room_cache =
      std::make_unique<pcp::util::caches::LruCache<std::string, bool>>(
          kDefaultCacheSize, *state->clock, cache_server,
          prefix + ".is_interested_in_room");
  state->is_interested_in_event_cache =
      std::make_unique<pcp::util::caches::LruCache<std::string, bool>>(
          kDefaultCacheSize, *state->clock, cache_server,
          prefix + ".is_interested_in_event");
  state->is_interested_in_presence_cache =
      std::make_unique<pcp::util::caches::LruCache<std::string, bool>>(
          kDefaultCacheSize, *state->clock, cache_server,
          prefix + ".is_interested_in_presence");

  caches_ = std::move(state);
}

std::map<std::string, std::vector<Namespace>>
ApplicationService::check_namespaces(
    const std::optional<pcp::Json>& raw_namespaces) {
  std::map<std::string, std::vector<Namespace>> result;
  for (std::string_view ns_view : NS_LIST) {
    const std::string ns(ns_view);
    result[ns] = {};

    if (!raw_namespaces.has_value() || raw_namespaces->is_null()) {
      continue;
    }
    if (!raw_namespaces->is_object()) {
      throw std::invalid_argument("Expected object for namespaces");
    }

    const auto it = raw_namespaces->find(ns);
    if (it == raw_namespaces->end()) {
      continue;
    }
    if (!it->is_array()) {
      throw std::invalid_argument("Bad namespace value for '" + ns + "'");
    }

    for (const auto& regex_obj : *it) {
      if (!regex_obj.is_object()) {
        throw std::invalid_argument("Expected dict regex for ns '" + ns + "'");
      }

      const auto excl_it = regex_obj.find("exclusive");
      if (excl_it == regex_obj.end() || !excl_it->is_boolean()) {
        throw std::invalid_argument(
            "Expected bool for 'exclusive' in ns '" + ns + "'");
      }

      const auto regex_it = regex_obj.find("regex");
      if (regex_it == regex_obj.end() || !regex_it->is_string()) {
        throw std::invalid_argument(
            "Expected string for 'regex' in ns '" + ns + "'");
      }

      result[ns].emplace_back(excl_it->get<bool>(),
                              regex_it->get<std::string>());
    }
  }
  return result;
}

const Namespace* ApplicationService::matches_regex(
    std::string_view namespace_key, std::string_view test_string) const {
  const auto it = namespaces.find(std::string(namespace_key));
  if (it == namespaces.end()) {
    return nullptr;
  }
  const char* begin = test_string.data();
  const char* end = begin + test_string.size();
  for (const auto& ns : it->second) {
    // match_continuous соответствует семантике Python re.Pattern.match():
    // совпадение проверяется с начала строки без требования поглощения всей строки.
    if (std::regex_search(begin, end, ns.regex,
                          std::regex_constants::match_continuous)) {
      return &ns;
    }
  }
  return nullptr;
}

bool ApplicationService::is_exclusive(std::string_view namespace_key,
                                      std::string_view test_string) const {
  const Namespace* matched = matches_regex(namespace_key, test_string);
  return matched != nullptr && matched->exclusive;
}

bool ApplicationService::matches_user_in_member_list(
    const std::string& room_id,
    pcp::storage::main::DataStore& store,
    const pcp::util::caches::InvalidationCallback& on_invalidate) const {
  if (caches_ && caches_->matches_user_in_member_list_cache) {
    if (auto cached = caches_->matches_user_in_member_list_cache->get(
            room_id, on_invalidate);
        cached.has_value()) {
      return *cached;
    }
  }

  // Сервис приложений может интересоваться только локальными пользователями
  // текущего сервера; игнорируем удалённых пользователей.
  bool interested = false;
  if (store.roommember) {
    const auto local_user_ids = store.roommember->get_local_users_in_room(room_id);
    for (const auto& user_id : local_user_ids) {
      if (is_interested_in_user(user_id)) {
        interested = true;
        break;
      }
    }
  }

  if (caches_ && caches_->matches_user_in_member_list_cache) {
    caches_->matches_user_in_member_list_cache->set(room_id, interested,
                                                   on_invalidate);
  }
  return interested;
}

bool ApplicationService::is_interested_in_user(std::string_view user_id) const {
  return user_id == sender.to_string() || is_user_in_namespace(user_id);
}

bool ApplicationService::is_interested_in_room(
    const std::string& room_id,
    pcp::storage::main::DataStore& store,
    const pcp::util::caches::InvalidationCallback& on_invalidate) const {
  if (caches_ && caches_->is_interested_in_room_cache) {
    if (auto cached =
            caches_->is_interested_in_room_cache->get(room_id, on_invalidate);
        cached.has_value()) {
      return *cached;
    }
  }

  bool interested = false;
  if (is_room_id_in_namespace(room_id)) {
    interested = true;
  } else {
    if (store.directory) {
      const auto aliases = store.directory->get_aliases_for_room(room_id);
      for (const auto& alias : aliases) {
        if (is_room_alias_in_namespace(alias)) {
          interested = true;
          break;
        }
      }
    }

    if (!interested) {
      pcp::util::caches::InvalidationCallback child_invalidate;
      if (caches_ && caches_->is_interested_in_room_cache) {
        std::weak_ptr<InterestCaches> weak_caches = caches_;
        child_invalidate = pcp::util::caches::InvalidationCallback(
            [weak_caches, room_id]() {
              if (auto locked = weak_caches.lock()) {
                if (locked->is_interested_in_room_cache) {
                  locked->is_interested_in_room_cache->invalidate(room_id);
                }
              }
            });
      }
      interested =
          matches_user_in_member_list(room_id, store, child_invalidate);
    }
  }

  if (caches_ && caches_->is_interested_in_room_cache) {
    caches_->is_interested_in_room_cache->set(room_id, interested,
                                              on_invalidate);
  }
  return interested;
}

bool ApplicationService::is_interested_in_event(
    const std::string& event_id,
    const pcp::events::EventBase& event,
    pcp::storage::main::DataStore& store,
    const pcp::util::caches::InvalidationCallback& on_invalidate) const {
  if (caches_ && caches_->is_interested_in_event_cache) {
    if (auto cached =
            caches_->is_interested_in_event_cache->get(event_id, on_invalidate);
        cached.has_value()) {
      return *cached;
    }
  }

  bool interested = false;
  if (is_interested_in_user(event.sender())) {
    interested = true;
  } else if (event.type() == pcp::api::EventTypes::Member &&
             event.state_key().has_value() &&
             is_interested_in_user(*event.state_key())) {
    interested = true;
  } else {
    pcp::util::caches::InvalidationCallback child_invalidate;
    if (caches_ && caches_->is_interested_in_event_cache) {
      std::weak_ptr<InterestCaches> weak_caches = caches_;
      child_invalidate = pcp::util::caches::InvalidationCallback(
          [weak_caches, event_id]() {
            if (auto locked = weak_caches.lock()) {
              if (locked->is_interested_in_event_cache) {
                locked->is_interested_in_event_cache->invalidate(event_id);
              }
            }
          });
    }
    interested =
        is_interested_in_room(event.room_id(), store, child_invalidate);
  }

  if (caches_ && caches_->is_interested_in_event_cache) {
    caches_->is_interested_in_event_cache->set(event_id, interested,
                                               on_invalidate);
  }
  return interested;
}

bool ApplicationService::is_interested_in_presence(
    const pcp::types::UserID& user_id,
    pcp::storage::main::DataStore& store,
    const pcp::util::caches::InvalidationCallback& on_invalidate) const {
  const std::string user_id_str = user_id.to_string();

  if (caches_ && caches_->is_interested_in_presence_cache) {
    if (auto cached = caches_->is_interested_in_presence_cache->get(
            user_id_str, on_invalidate);
        cached.has_value()) {
      return *cached;
    }
  }

  bool interested = false;
  if (is_interested_in_user(user_id_str)) {
    interested = true;
  } else if (store.roommember) {
    std::function<void()> invalidate_presence;
    if (caches_ && caches_->is_interested_in_presence_cache) {
      std::weak_ptr<InterestCaches> weak_caches = caches_;
      invalidate_presence = [weak_caches, user_id_str]() {
        if (auto locked = weak_caches.lock()) {
          if (locked->is_interested_in_presence_cache) {
            locked->is_interested_in_presence_cache->invalidate(user_id_str);
          }
        }
      };
    }

    const auto room_ids =
        store.roommember->get_rooms_for_user(user_id_str, invalidate_presence);
    const pcp::util::caches::InvalidationCallback room_invalidate(
        invalidate_presence);
    for (const auto& room_id : room_ids) {
      if (is_interested_in_room(room_id, store, room_invalidate)) {
        interested = true;
        break;
      }
    }
  }

  if (caches_ && caches_->is_interested_in_presence_cache) {
    caches_->is_interested_in_presence_cache->set(user_id_str, interested,
                                                  on_invalidate);
  }
  return interested;
}

bool ApplicationService::is_user_in_namespace(std::string_view user_id) const {
  return matches_regex(NS_USERS, user_id) != nullptr;
}

bool ApplicationService::is_room_alias_in_namespace(
    std::string_view alias) const {
  return matches_regex(NS_ALIASES, alias) != nullptr;
}

bool ApplicationService::is_room_id_in_namespace(
    std::string_view room_id) const {
  return matches_regex(NS_ROOMS, room_id) != nullptr;
}

bool ApplicationService::is_exclusive_user(std::string_view user_id) const {
  return is_exclusive(NS_USERS, user_id) || user_id == sender.to_string();
}

bool ApplicationService::is_exclusive_alias(std::string_view alias) const {
  return is_exclusive(NS_ALIASES, alias);
}

bool ApplicationService::is_exclusive_room(std::string_view room_id) const {
  return is_exclusive(NS_ROOMS, room_id);
}

bool ApplicationService::is_interested_in_protocol(
    std::string_view protocol) const {
  return protocols.contains(std::string(protocol));
}

bool ApplicationService::has_scope(std::string_view scope) const {
  return scopes.contains(std::string(scope));
}

std::vector<std::regex> ApplicationService::get_exclusive_user_regexes() const {
  std::vector<std::regex> result;
  const auto it = namespaces.find(std::string(NS_USERS));
  if (it == namespaces.end()) {
    return result;
  }
  for (const auto& ns : it->second) {
    if (ns.exclusive) {
      result.push_back(ns.regex);
    }
  }
  return result;
}

std::vector<std::string> ApplicationService::get_exclusive_user_regex_strings()
    const {
  std::vector<std::string> result;
  const auto it = namespaces.find(std::string(NS_USERS));
  if (it == namespaces.end()) {
    return result;
  }
  for (const auto& ns : it->second) {
    if (ns.exclusive) {
      result.push_back(ns.regex_str);
    }
  }
  return result;
}

std::string ApplicationService::to_string() const {
  // Маскируем token и hs_token, чтобы секреты не попадали в логи.
  pcp::Json repr = pcp::Json::object();
  repr["id"] = id;
  repr["token"] = "<redacted>";
  repr["hs_token"] = "<redacted>";
  repr["sender"] = sender.to_string();
  repr["server_name"] = server_name;
  repr["url"] = url.has_value() ? pcp::Json(*url) : pcp::Json(nullptr);
  repr["proxy_url"] =
      proxy_url.has_value() ? pcp::Json(*proxy_url) : pcp::Json(nullptr);
  if (proxy_prefix.has_value()) {
    repr["proxy_prefix"] = {
        {"path_prefix", proxy_prefix->path_prefix},
        {"allow_guests", proxy_prefix->allow_guests},
    };
  } else {
    repr["proxy_prefix"] = nullptr;
  }
  repr["rate_limited"] = rate_limited;
  repr["supports_ephemeral"] = supports_ephemeral;
  repr["supports_unstable_ephemeral"] = supports_unstable_ephemeral;
  repr["msc3202_transaction_extensions"] = msc3202_transaction_extensions;
  repr["msc4190_device_management"] = msc4190_device_management;
  repr["protocols"] = protocols;
  repr["scopes"] = scopes;
  return "ApplicationService: " + repr.dump();
}

void ApplicationService::invalidate_room_interest_cache(
    const std::string& room_id) const {
  if (!caches_) {
    return;
  }
  if (caches_->matches_user_in_member_list_cache) {
    caches_->matches_user_in_member_list_cache->invalidate(room_id);
  }
  if (caches_->is_interested_in_room_cache) {
    caches_->is_interested_in_room_cache->invalidate(room_id);
  }
}

void ApplicationService::invalidate_presence_interest_cache(
    const std::string& user_id) const {
  if (!caches_) {
    return;
  }
  if (caches_->is_interested_in_presence_cache) {
    caches_->is_interested_in_presence_cache->invalidate(user_id);
  }
}

void ApplicationService::invalidate_all_interest_caches() const {
  if (!caches_) {
    return;
  }
  if (caches_->matches_user_in_member_list_cache) {
    caches_->matches_user_in_member_list_cache->invalidate_all();
  }
  if (caches_->is_interested_in_room_cache) {
    caches_->is_interested_in_room_cache->invalidate_all();
  }
  if (caches_->is_interested_in_event_cache) {
    caches_->is_interested_in_event_cache->invalidate_all();
  }
  if (caches_->is_interested_in_presence_cache) {
    caches_->is_interested_in_presence_cache->invalidate_all();
  }
}

// ============================================================================
// AppServiceTransaction (synapse/appservice/__init__.py)
// ============================================================================

AppServiceTransaction::AppServiceTransaction(
    ApplicationService service_in,
    std::int64_t id_in,
    std::vector<pcp::events::EventPtr> events_in,
    std::vector<pcp::Json> ephemeral_in,
    std::vector<pcp::Json> to_device_messages_in,
    TransactionOneTimeKeysCount one_time_keys_count_in,
    TransactionUnusedFallbackKeys unused_fallback_keys_in,
    pcp::types::DeviceListUpdates device_list_summary_in)
    : service(std::move(service_in)),
      id(id_in),
      events(std::move(events_in)),
      ephemeral(std::move(ephemeral_in)),
      to_device_messages(std::move(to_device_messages_in)),
      one_time_keys_count(std::move(one_time_keys_count_in)),
      unused_fallback_keys(std::move(unused_fallback_keys_in)),
      device_list_summary(std::move(device_list_summary_in)) {}

AppServiceTransaction AppServiceTransaction::from_storage_transaction(
    const pcp::storage::main::AppServiceTransaction& storage_txn,
    pcp::util::Clock* clock) {
  return AppServiceTransaction(
      ApplicationService::from_config(storage_txn.service, clock),
      storage_txn.id,
      storage_txn.events,
      storage_txn.ephemeral,
      storage_txn.to_device_messages,
      storage_txn.one_time_keys_count,
      storage_txn.unused_fallback_keys,
      storage_txn.device_list_summary);
}

pcp::storage::main::AppServiceTransaction
AppServiceTransaction::to_storage_transaction() const {
  pcp::storage::main::AppServiceTransaction out;
  out.service = service.to_config();
  out.id = id;
  out.events = events;
  out.ephemeral = ephemeral;
  out.to_device_messages = to_device_messages;
  out.one_time_keys_count = one_time_keys_count;
  out.unused_fallback_keys = unused_fallback_keys;
  out.device_list_summary = device_list_summary;
  return out;
}

bool AppServiceTransaction::send(ApplicationServiceApi& as_api) const {
  return as_api.push_bulk(service,
                          events,
                          ephemeral,
                          to_device_messages,
                          one_time_keys_count,
                          unused_fallback_keys,
                          device_list_summary,
                          id);
}

void AppServiceTransaction::complete(
    pcp::storage::main::DataStore& store) const {
  if (!store.appservice_txns) {
    throw std::logic_error("DataStore::appservice_txns is not initialized");
  }
  store.appservice_txns->complete_appservice_txn(id, service.to_config());
}

void AppServiceTransaction::complete(
    pcp::storage::main::ApplicationServiceTransactionWorkerStore& store) const {
  store.complete_appservice_txn(id, service.to_config());
}

// ============================================================================
// ApplicationServiceApi (synapse/appservice/api.py)
// ============================================================================

ApplicationServiceApi::ApplicationServiceApi(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::events::EventClientSerializer> event_serializer,
    std::optional<pcp::util::IpSet> ip_allowlist,
    std::optional<pcp::util::IpSet> ip_blocklist,
    bool use_proxy,
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory,
    bool follow_redirects,
    pcp::http::BlocklistingDnsResolver::LookupFunc custom_dns_lookup)
    : SimpleHttpClient(config,
                       clock,
                       std::move(ip_allowlist),
                       std::move(ip_blocklist),
                       use_proxy,
                       std::move(tls_factory),
                       follow_redirects,
                       std::move(custom_dns_lookup)),
      appservice_config_(config.appservice),
      event_serializer_(std::move(event_serializer)),
      protocol_meta_cache_(clock,
                           "as_protocol_meta",
                           config.server.server_name,
                           pcp::util::Duration::from_hours(1)) {}

pcp::http::RawHeaders ApplicationServiceApi::get_headers(
    const ApplicationService& service) const {
  if (!service.hs_token.has_value()) {
    throw std::invalid_argument(
        "ApplicationService hs_token must be set before making HTTP requests");
  }

  pcp::http::RawHeaders headers;
  headers["Authorization"] = {"Bearer " + *service.hs_token};

  // Внедряем заголовки OpenTracing без фильтрации по белому списку федерации.
  pcp::logging::RawHeaderDict ot_headers;
  pcp::logging::inject_header_dict(ot_headers, std::nullopt,
                                   /*check_destination=*/false);
  for (auto& [k, v] : ot_headers) {
    headers[k] = std::move(v);
  }
  return headers;
}

bool ApplicationServiceApi::query_user(const ApplicationService& service,
                                       const std::string& user_id) {
  if (!service.url.has_value()) {
    return false;
  }
  if (!service.hs_token.has_value()) {
    throw std::invalid_argument("ApplicationService hs_token is required");
  }

  try {
    std::optional<pcp::http::QueryParams> args;
    if (appservice_config_.use_appservice_legacy_authorization) {
      args = pcp::http::QueryParams{{"access_token", {*service.hs_token}}};
    }

    const std::string uri = *service.url + std::string(APP_SERVICE_PREFIX) +
                            "/users/" + pcp::api::url_quote(user_id);
    const pcp::Json response = get_json(uri, args, get_headers(service));
    if (!response.is_null()) {
      return true;
    }
  } catch (const pcp::api::CodeMessageException& e) {
    if (e.code == pcp::api::HttpStatus::NOT_FOUND) {
      return false;
    }
    api_logger()->warningf("query_user to %s received %d",
                           service.url->c_str(), e.code);
  } catch (const std::exception& ex) {
    api_logger()->warningf("query_user to %s threw exception %s",
                           service.url->c_str(), ex.what());
  }
  return false;
}

bool ApplicationServiceApi::query_alias(const ApplicationService& service,
                                        const std::string& alias) {
  if (!service.url.has_value()) {
    return false;
  }
  if (!service.hs_token.has_value()) {
    throw std::invalid_argument("ApplicationService hs_token is required");
  }

  try {
    std::optional<pcp::http::QueryParams> args;
    if (appservice_config_.use_appservice_legacy_authorization) {
      args = pcp::http::QueryParams{{"access_token", {*service.hs_token}}};
    }

    const std::string uri = *service.url + std::string(APP_SERVICE_PREFIX) +
                            "/rooms/" + pcp::api::url_quote(alias);
    const pcp::Json response = get_json(uri, args, get_headers(service));
    if (!response.is_null()) {
      return true;
    }
  } catch (const pcp::api::CodeMessageException& e) {
    api_logger()->warningf("query_alias to %s received %d",
                           service.url->c_str(), e.code);
    if (e.code == pcp::api::HttpStatus::NOT_FOUND) {
      return false;
    }
  } catch (const std::exception& ex) {
    api_logger()->warningf("query_alias to %s threw exception %s",
                           service.url->c_str(), ex.what());
  }
  return false;
}

std::vector<pcp::Json> ApplicationServiceApi::query_3pe(
    const ApplicationService& service,
    const std::string& kind,
    const std::string& protocol,
    const pcp::http::QueryParams& fields) {
  std::string_view required_field;
  if (kind == pcp::api::ThirdPartyEntityKind::USER) {
    required_field = "userid";
  } else if (kind == pcp::api::ThirdPartyEntityKind::LOCATION) {
    required_field = "alias";
  } else {
    throw std::invalid_argument(
        "Unrecognised 'kind' argument '" + kind + "' to query_3pe()");
  }

  if (!service.url.has_value()) {
    return {};
  }
  if (!service.hs_token.has_value()) {
    throw std::invalid_argument("ApplicationService hs_token is required");
  }

  try {
    pcp::http::QueryParams args = fields;
    if (appservice_config_.use_appservice_legacy_authorization) {
      args["access_token"] = {*service.hs_token};
    }

    const std::string uri = *service.url + std::string(APP_SERVICE_PREFIX) +
                            "/thirdparty/" + kind + "/" +
                            pcp::api::url_quote(protocol);
    const pcp::Json response = get_json(uri, args, get_headers(service));
    if (!response.is_array()) {
      api_logger()->warningf("query_3pe to %s returned an invalid response %s",
                             service.url->c_str(), response.dump().c_str());
      return {};
    }

    std::vector<pcp::Json> ret;
    ret.reserve(response.size());
    for (const auto& entry : response) {
      if (is_valid_3pe_result(entry, required_field)) {
        ret.push_back(entry);
      } else {
        api_logger()->warningf("query_3pe to %s returned an invalid result %s",
                               service.url->c_str(), entry.dump().c_str());
      }
    }
    return ret;
  } catch (const std::exception& ex) {
    api_logger()->warningf("query_3pe to %s threw exception %s",
                           service.url->c_str(), ex.what());
    return {};
  }
}

std::optional<pcp::Json> ApplicationServiceApi::get_3pe_protocol(
    const ApplicationService& service, const std::string& protocol) {
  if (!service.url.has_value()) {
    return pcp::Json::object();
  }

  const auto cache_key = std::make_pair(service.id, protocol);
  return protocol_meta_cache_.wrap(
      cache_key, [this, &service, &protocol]() -> std::optional<pcp::Json> {
        if (!service.hs_token.has_value()) {
          throw std::invalid_argument("ApplicationService hs_token is required");
        }
        try {
          std::optional<pcp::http::QueryParams> args;
          if (appservice_config_.use_appservice_legacy_authorization) {
            args = pcp::http::QueryParams{{"access_token", {*service.hs_token}}};
          }

          const std::string uri = *service.url +
                                  std::string(APP_SERVICE_PREFIX) +
                                  "/thirdparty/protocol/" +
                                  pcp::api::url_quote(protocol);
          pcp::Json info = get_json(uri, args, get_headers(service));
          if (!is_valid_3pe_metadata(info)) {
            api_logger()->warningf(
                "query_3pe_protocol to %s did not return a valid result",
                service.url->c_str());
            return std::nullopt;
          }

          auto& instances = info["instances"];
          for (auto& instance : instances) {
            if (!instance.is_object()) {
              continue;
            }
            const auto net_it = instance.find("network_id");
            if (net_it != instance.end() && net_it->is_string()) {
              instance["instance_id"] =
                  pcp::types::ThirdPartyInstanceID(
                      service.id, net_it->get<std::string>())
                      .to_string();
            }
          }
          return info;
        } catch (const std::exception& ex) {
          api_logger()->warningf("query_3pe_protocol to %s threw exception %s",
                                 service.url->c_str(), ex.what());
          return std::nullopt;
        }
      });
}

void ApplicationServiceApi::ping(const ApplicationService& service,
                                 const std::optional<std::string>& txn_id) {
  if (!service.url.has_value()) {
    throw std::logic_error("ping called without URL being set");
  }
  if (!service.hs_token.has_value()) {
    throw std::invalid_argument("ApplicationService hs_token is required");
  }

  pcp::Json payload = pcp::Json::object();
  if (txn_id.has_value()) {
    payload["transaction_id"] = *txn_id;
  } else {
    payload["transaction_id"] = nullptr;
  }

  const std::string uri =
      *service.url + std::string(APP_SERVICE_PREFIX) + "/ping";
  (void)post_json_get_json(uri, payload, get_headers(service));
}

bool ApplicationServiceApi::push_bulk(
    const ApplicationService& service,
    const std::vector<pcp::events::EventPtr>& events,
    const std::vector<pcp::Json>& ephemeral,
    const std::vector<pcp::Json>& to_device_messages,
    const TransactionOneTimeKeysCount& one_time_keys_count,
    const TransactionUnusedFallbackKeys& unused_fallback_keys,
    const pcp::types::DeviceListUpdates& device_list_summary,
    std::optional<std::int64_t> txn_id) {
  if (!service.url.has_value()) {
    return true;
  }
  if (!service.hs_token.has_value()) {
    throw std::invalid_argument("ApplicationService hs_token is required");
  }

  const std::vector<pcp::Json> serialized_events =
      serialize_events(service, events);

  std::int64_t effective_txn_id = 0;
  if (!txn_id.has_value()) {
    api_logger()->warningf("push_bulk: Missing txn ID sending events to %s",
                           service.url->c_str());
  } else {
    effective_txn_id = *txn_id;
  }

  // Никогда не отправляем эфемерные события сервисам без поддержки ephemeral.
  pcp::Json body = {{"events", serialized_events}};
  if (service.supports_ephemeral) {
    body["ephemeral"] = ephemeral;
  }
  if (service.supports_unstable_ephemeral) {
    body["de.sorunome.msc2409.ephemeral"] = ephemeral;
  }
  if (service.supports_ephemeral || service.supports_unstable_ephemeral) {
    // MSC2409 / MSC4203: нестабильный префикс доставки to-device сообщений.
    body["de.sorunome.msc2409.to_device"] = to_device_messages;
  }

  // MSC3202: расширения транзакций (OTK counts, fallback keys, device lists).
  if (service.msc3202_transaction_extensions) {
    if (!one_time_keys_count.empty()) {
      pcp::Json otk_json = one_time_keys_count;
      body["org.matrix.msc3202.device_one_time_key_counts"] = otk_json;
      body["org.matrix.msc3202.device_one_time_keys_count"] =
          std::move(otk_json);
    }
    if (!unused_fallback_keys.empty()) {
      body["org.matrix.msc3202.device_unused_fallback_key_types"] =
          unused_fallback_keys;
    }
    if (device_list_summary) {
      pcp::Json changed = pcp::Json::array();
      for (const auto& u : device_list_summary.changed) {
        changed.push_back(u);
      }
      pcp::Json left = pcp::Json::array();
      for (const auto& u : device_list_summary.left) {
        left.push_back(u);
      }
      body["org.matrix.msc3202.device_lists"] = {
          {"changed", std::move(changed)},
          {"left", std::move(left)},
      };
    }
  }

  const pcp::metrics::LabelMap labels = {
      {"service", service.id},
      {std::string(pcp::metrics::SERVER_NAME_LABEL), server_name_},
  };

  try {
    std::optional<pcp::http::QueryParams> args;
    if (appservice_config_.use_appservice_legacy_authorization) {
      args = pcp::http::QueryParams{{"access_token", {*service.hs_token}}};
    }

    const std::string uri =
        *service.url + std::string(APP_SERVICE_PREFIX) + "/transactions/" +
        pcp::api::url_quote(std::to_string(effective_txn_id));
    (void)put_json(uri, body, args, get_headers(service));

    if (api_logger()->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      std::ostringstream ev_ids;
      ev_ids << "[";
      bool first = true;
      for (const auto& ev : events) {
        if (!ev) {
          continue;
        }
        if (!first) {
          ev_ids << ", ";
        }
        first = false;
        ev_ids << "'" << ev->event_id() << "'";
      }
      ev_ids << "]";
      api_logger()->debugf("push_bulk to %s succeeded! events=%s",
                           service.url->c_str(), ev_ids.str().c_str());
    }

    sent_transactions_counter().labels(labels).inc();
    sent_events_counter().labels(labels).inc(
        static_cast<double>(serialized_events.size()));
    sent_ephemeral_counter().labels(labels).inc(
        static_cast<double>(ephemeral.size()));
    sent_todevice_counter().labels(labels).inc(
        static_cast<double>(to_device_messages.size()));
    return true;
  } catch (const pcp::api::CodeMessageException& e) {
    api_logger()->warningf("push_bulk to %s received code=%d msg=%s",
                           service.url->c_str(), e.code, e.msg.c_str());
  } catch (const std::exception& ex) {
    api_logger()->warningf("push_bulk to %s threw exception %s",
                           service.url->c_str(), ex.what());
  }

  failed_transactions_counter().labels(labels).inc();
  return false;
}

std::pair<ClaimedKeysMap, std::vector<ClaimKeysQueryItem>>
ApplicationServiceApi::claim_client_keys(
    const ApplicationService& service,
    const std::vector<ClaimKeysQueryItem>& query) {
  if (!service.url.has_value()) {
    return {{}, query};
  }
  if (!service.hs_token.has_value()) {
    throw std::invalid_argument("ApplicationService hs_token is required");
  }

  // Формируем тело запроса: {user_id: {device_id: [algorithm, ...]}}.
  pcp::Json body = pcp::Json::object();
  for (const auto& [user_id, device, algorithm, count] : query) {
    auto& user_obj = body[user_id];
    if (!user_obj.is_object()) {
      user_obj = pcp::Json::object();
    }
    auto& dev_arr = user_obj[device];
    if (!dev_arr.is_array()) {
      dev_arr = pcp::Json::array();
    }
    for (std::int64_t i = 0; i < count; ++i) {
      dev_arr.push_back(algorithm);
    }
  }

  const std::string uri =
      *service.url + "/_matrix/app/unstable/org.matrix.msc3983/keys/claim";
  pcp::Json response;
  try {
    response = post_json_get_json(uri, body, get_headers(service));
  } catch (const pcp::api::HttpResponseException& e) {
    if (pcp::http::is_unknown_endpoint(e)) {
      return {{}, query};
    }
    api_logger()->warningf("claim_keys to %s received %d", uri.c_str(), e.code);
    return {{}, query};
  } catch (const std::exception& ex) {
    api_logger()->warningf("claim_keys to %s threw exception %s", uri.c_str(),
                           ex.what());
    return {{}, query};
  }

  ClaimedKeysMap claimed;
  if (response.is_object()) {
    for (const auto& [user_id, devices_json] : response.items()) {
      if (!devices_json.is_object()) {
        continue;
      }
      for (const auto& [device_id, keys_json] : devices_json.items()) {
        if (!keys_json.is_object()) {
          continue;
        }
        for (const auto& [key_id, key_data] : keys_json.items()) {
          claimed[user_id][device_id][key_id] = key_data;
        }
      }
    }
  }

  // Проверяем, полностью ли сервис приложений удовлетворил запрос по каждому алгоритму.
  std::vector<ClaimKeysQueryItem> missing;
  for (const auto& [user_id, device, algorithm, requested_count] : query) {
    const std::string prefix = algorithm + ":";
    std::int64_t response_count = 0;
    const auto user_it = claimed.find(user_id);
    if (user_it != claimed.end()) {
      const auto dev_it = user_it->second.find(device);
      if (dev_it != user_it->second.end()) {
        for (const auto& [key_id, _] : dev_it->second) {
          if (key_id.starts_with(prefix)) {
            ++response_count;
          }
        }
      }
    }

    const std::int64_t remaining = requested_count - response_count;
    if (remaining > 0) {
      missing.emplace_back(user_id, device, algorithm, remaining);
    }
  }

  return {std::move(claimed), std::move(missing)};
}

QueriedKeysMap ApplicationServiceApi::query_keys(
    const ApplicationService& service,
    const std::map<std::string, std::vector<std::string>>& query) {
  if (!service.url.has_value()) {
    return {};
  }
  if (!service.hs_token.has_value()) {
    throw std::invalid_argument("ApplicationService hs_token is required");
  }

  const std::string uri =
      *service.url + "/_matrix/app/unstable/org.matrix.msc3984/keys/query";
  pcp::Json response;
  try {
    response = post_json_get_json(uri, pcp::Json(query), get_headers(service));
  } catch (const pcp::api::HttpResponseException& e) {
    if (pcp::http::is_unknown_endpoint(e)) {
      return {};
    }
    api_logger()->warningf("query_keys to %s received %d", uri.c_str(), e.code);
    return {};
  } catch (const std::exception& ex) {
    api_logger()->warningf("query_keys to %s threw exception %s", uri.c_str(),
                           ex.what());
    return {};
  }

  QueriedKeysMap result;
  if (response.is_object()) {
    for (const auto& [section_key, section_val] : response.items()) {
      if (!section_val.is_object()) {
        continue;
      }
      for (const auto& [user_id, user_val] : section_val.items()) {
        if (!user_val.is_object()) {
          continue;
        }
        for (const auto& [dev_or_key, payload] : user_val.items()) {
          result[section_key][user_id][dev_or_key] = payload;
        }
      }
    }
  }
  return result;
}

std::vector<pcp::Json> ApplicationServiceApi::serialize_events(
    const ApplicationService& /*service*/,
    const std::vector<pcp::events::EventPtr>& events) const {
  const std::int64_t time_now = clock_->time_msec();

  std::vector<pcp::events::FilteredEvent> filtered;
  filtered.reserve(events.size());
  for (const auto& ev : events) {
    if (ev) {
      filtered.emplace_back(ev, std::nullopt);
    }
  }

  if (event_serializer_) {
    const auto cfg = event_serializer_->create_config(
        /*as_client_event=*/true,
        pcp::events::EventFormat::ClientV1,
        /*requester=*/std::nullopt,
        /*event_field_allowlist=*/std::nullopt,
        /*include_stripped_room_state=*/true,
        /*include_admin_metadata=*/true);
    return event_serializer_->serialize_events(filtered, time_now, cfg);
  }

  // Резервный путь сериализации при отсутствии внешнего EventClientSerializer.
  pcp::events::SerializeEventConfig cfg;
  cfg.as_client_event = true;
  cfg.event_format = pcp::events::EventFormat::ClientV1;
  cfg.include_stripped_room_state = true;
  cfg.include_admin_metadata = true;

  const auto serialized_opt =
      pcp::events::serialize_events(filtered, time_now, cfg);
  std::vector<pcp::Json> out;
  out.reserve(serialized_opt.size());
  for (const auto& item : serialized_opt) {
    if (item.has_value()) {
      out.push_back(*item);
    }
  }
  return out;
}

// ============================================================================
// Recoverer (перевод _Recoverer из synapse/appservice/scheduler.py)
// ============================================================================

Recoverer::Recoverer(std::string server_name,
                     pcp::util::Clock& clock,
                     std::shared_ptr<pcp::storage::main::DataStore> store,
                     std::shared_ptr<ApplicationServiceApi> as_api,
                     ApplicationService service,
                     RecoveredCallback callback,
                     BackgroundTaskRunner bg_runner)
    : server_name_(std::move(server_name)),
      clock_(&clock),
      store_(std::move(store)),
      as_api_(std::move(as_api)),
      service_(std::move(service)),
      callback_(std::move(callback)),
      bg_runner_(std::move(bg_runner)) {}

Recoverer::~Recoverer() {
  cancel();
}

int Recoverer::backoff_counter() const noexcept {
  std::lock_guard<std::mutex> lock(mutex_);
  return backoff_counter_;
}

void Recoverer::cancel() {
  cancelled_.store(true, std::memory_order_release);
  std::shared_ptr<pcp::util::DelayedCall> call;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    call = std::move(scheduled_recovery_);
  }
  if (call && clock_) {
    clock_->cancel_call_later(call, /*ignore_errs=*/true);
  }
}

void Recoverer::recover() {
  if (cancelled_.load(std::memory_order_acquire)) {
    return;
  }

  int counter = 1;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    counter = backoff_counter_;
  }

  const auto delay =
      pcp::util::Duration::from_seconds(std::int64_t{1} << counter);
  scheduler_logger()->infof("Scheduling retries on %s in %fs",
                            service_.id.c_str(), delay.as_secs());

  std::weak_ptr<Recoverer> weak_self = weak_from_this();
  auto trigger = [weak_self]() {
    auto self = weak_self.lock();
    if (!self || self->cancelled_.load(std::memory_order_acquire)) {
      return;
    }
    if (self->bg_runner_) {
      self->bg_runner_("as-recoverer", [self]() { self->retry(); });
    } else {
      pcp::metrics::run_as_background_process(
          "as-recoverer", self->server_name_, [self]() { self->retry(); });
    }
  };

  auto call = clock_->call_later(delay.as_secs(), std::move(trigger));
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (cancelled_.load(std::memory_order_acquire)) {
      if (call) {
        clock_->cancel_call_later(call, /*ignore_errs=*/true);
      }
      return;
    }
    scheduled_recovery_ = std::move(call);
  }
}

void Recoverer::backoff() {
  // Верхняя граница backoff — около 8.5 минут (2^9 = 512 секунд).
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (backoff_counter_ < 9) {
      ++backoff_counter_;
    }
  }
  recover();
}

void Recoverer::force_retry() {
  if (cancelled_.load(std::memory_order_acquire)) {
    return;
  }

  // Отменяем текущий таймер backoff и запускаем немедленную попытку в фоне.
  std::shared_ptr<pcp::util::DelayedCall> existing;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    existing = std::move(scheduled_recovery_);
  }
  if (existing && clock_) {
    clock_->cancel_call_later(existing, /*ignore_errs=*/true);
  }

  std::shared_ptr<Recoverer> self = shared_from_this();
  if (bg_runner_) {
    bg_runner_("retry", [self]() { self->retry(); });
  } else {
    pcp::metrics::run_as_background_process(
        "retry", server_name_, [self]() { self->retry(); });
  }
}

void Recoverer::retry() {
  if (cancelled_.load(std::memory_order_acquire)) {
    return;
  }

  scheduler_logger()->infof("Starting retries on %s", service_.id.c_str());
  const pcp::config::ApplicationService cfg_service = service_.to_config();

  try {
    while (!cancelled_.load(std::memory_order_acquire)) {
      if (!store_ || !store_->appservice_txns) {
        break;
      }

      const auto raw_txn =
          store_->appservice_txns->get_oldest_unsent_txn(cfg_service);
      if (!raw_txn.has_value()) {
        // Неотправленных транзакций не осталось — восстановление завершено.
        if (callback_) {
          callback_(shared_from_this());
        }
        return;
      }

      const AppServiceTransaction txn =
          AppServiceTransaction::from_storage_transaction(*raw_txn, clock_);
      scheduler_logger()->infof("Retrying transaction %lld for AS ID %s",
                                static_cast<long long>(txn.id),
                                txn.service.id.c_str());

      if (!as_api_ || !txn.send(*as_api_)) {
        break;
      }

      txn.complete(*store_);

      // Сбрасываем счётчик backoff и переходим к следующей транзакции.
      {
        std::lock_guard<std::mutex> lock(mutex_);
        backoff_counter_ = 1;
      }
    }
  } catch (const std::exception& ex) {
    scheduler_logger()->errorf("Unexpected error running retries: %s",
                               ex.what());
  } catch (...) {
    scheduler_logger()->error("Unexpected unknown error running retries");
  }

  if (!cancelled_.load(std::memory_order_acquire)) {
    backoff();
  }
}

// ============================================================================
// TransactionController (перевод _TransactionController)
// ============================================================================

TransactionController::TransactionController(
    std::string server_name,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<ApplicationServiceApi> as_api,
    BackgroundTaskRunner bg_runner)
    : server_name_(std::move(server_name)),
      clock_(&clock),
      store_(std::move(store)),
      as_api_(std::move(as_api)),
      bg_runner_(std::move(bg_runner)) {
  recoverer_factory_ = [runner = bg_runner_](
                           const std::string& srv_name,
                           pcp::util::Clock& clk,
                           std::shared_ptr<pcp::storage::main::DataStore> st,
                           std::shared_ptr<ApplicationServiceApi> api,
                           const ApplicationService& svc,
                           Recoverer::RecoveredCallback cb) {
    return std::make_shared<Recoverer>(srv_name, clk, std::move(st),
                                       std::move(api), svc, std::move(cb),
                                       runner);
  };
}

TransactionController::~TransactionController() {
  shutdown();
}

void TransactionController::set_recoverer_factory(RecovererFactory factory) {
  std::lock_guard<std::mutex> lock(mutex_);
  recoverer_factory_ = std::move(factory);
}

bool TransactionController::has_recoverer(const std::string& service_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return recoverers_.contains(service_id);
}

std::size_t TransactionController::active_recoverer_count() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return recoverers_.size();
}

void TransactionController::shutdown() {
  std::unordered_map<std::string, std::shared_ptr<Recoverer>> to_cancel;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    to_cancel.swap(recoverers_);
  }
  for (auto& [_, rec] : to_cancel) {
    if (rec) {
      rec->cancel();
    }
  }
}

void TransactionController::send(
    const ApplicationService& service,
    const std::vector<pcp::events::EventPtr>& events,
    const std::vector<pcp::Json>& ephemeral,
    const std::vector<pcp::Json>& to_device_messages,
    const TransactionOneTimeKeysCount& one_time_keys_count,
    const TransactionUnusedFallbackKeys& unused_fallback_keys,
    const pcp::types::DeviceListUpdates& device_list_summary) {
  try {
    const bool service_is_up = is_service_up(service);
    // В режиме восстановления не создаём пустых транзакций (эфемерные события отбрасываются).
    if (!service_is_up && events.empty()) {
      return;
    }

    if (!store_ || !store_->appservice_txns) {
      throw std::logic_error("DataStore::appservice_txns is not initialized");
    }

    const pcp::config::ApplicationService cfg_service = service.to_config();
    const auto raw_txn = store_->appservice_txns->create_appservice_txn(
        cfg_service,
        events,
        ephemeral,
        to_device_messages,
        one_time_keys_count,
        unused_fallback_keys,
        device_list_summary);

    const AppServiceTransaction txn =
        AppServiceTransaction::from_storage_transaction(raw_txn, clock_);

    if (service_is_up) {
      const bool sent = (as_api_ != nullptr) && txn.send(*as_api_);
      if (sent) {
        txn.complete(*store_);
      } else {
        on_txn_fail(service);
      }
    }
  } catch (const std::exception& ex) {
    scheduler_logger()->errorf("Error creating appservice transaction: %s",
                               ex.what());
    on_txn_fail(service);
  } catch (...) {
    scheduler_logger()->error("Unknown error creating appservice transaction");
    on_txn_fail(service);
  }
}

void TransactionController::on_recovered(
    const std::shared_ptr<Recoverer>& recoverer) {
  if (!recoverer) {
    return;
  }

  scheduler_logger()->infof(
      "Successfully recovered application service AS ID %s",
      recoverer->service().id.c_str());

  std::size_t remaining = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    recoverers_.erase(recoverer->service().id);
    remaining = recoverers_.size();
  }
  scheduler_logger()->infof("Remaining active recoverers: %zu", remaining);

  if (store_ && store_->appservice_txns) {
    store_->appservice_txns->set_appservice_state(
        recoverer->service().to_config(), ApplicationServiceState::UP);
  }
}

void TransactionController::on_txn_fail(const ApplicationService& service) {
  auto fail_task = [this, service]() {
    try {
      if (store_ && store_->appservice_txns) {
        store_->appservice_txns->set_appservice_state(
            service.to_config(), ApplicationServiceState::DOWN);
      }
      start_recoverer(service);
    } catch (const std::exception& ex) {
      scheduler_logger()->errorf("Error starting AS recoverer: %s", ex.what());
    } catch (...) {
      scheduler_logger()->error("Unknown error starting AS recoverer");
    }
  };

  if (bg_runner_) {
    bg_runner_("as-txn-fail", std::move(fail_task));
  } else {
    pcp::logging::run_in_background(std::move(fail_task));
  }
}

void TransactionController::start_recoverer(const ApplicationService& service) {
  std::shared_ptr<Recoverer> recoverer;
  std::size_t active_count = 0;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (recoverers_.contains(service.id)) {
      scheduler_logger()->warningf("AS ID %s already has a recoverer",
                                   service.id.c_str());
      return;
    }

    scheduler_logger()->infof("Starting recoverer for AS ID %s",
                              service.id.c_str());
    recoverer = recoverer_factory_(
        server_name_,
        *clock_,
        store_,
        as_api_,
        service,
        [this](std::shared_ptr<Recoverer> rec) { on_recovered(rec); });
    recoverers_[service.id] = recoverer;
    active_count = recoverers_.size();
  }

  if (recoverer) {
    recoverer->recover();
  }
  scheduler_logger()->infof("Now %zu active recoverers", active_count);
}

void TransactionController::force_retry(const ApplicationService& service) {
  std::shared_ptr<Recoverer> recoverer;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    const auto it = recoverers_.find(service.id);
    if (it == recoverers_.end()) {
      scheduler_logger()->infof("%s is not in recovery, not forcing retry",
                                service.id.c_str());
      return;
    }
    recoverer = it->second;
  }
  if (recoverer) {
    recoverer->force_retry();
  }
}

bool TransactionController::is_service_up(
    const ApplicationService& service) const {
  if (!store_ || !store_->appservice_txns) {
    return true;
  }
  const auto state =
      store_->appservice_txns->get_appservice_state(service.to_config());
  return !state.has_value() || *state == ApplicationServiceState::UP;
}

// ============================================================================
// ServiceQueuer (перевод _ServiceQueuer из synapse/appservice/scheduler.py)
// ============================================================================

ServiceQueuer::ServiceQueuer(
    TransactionController& txn_ctrl,
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    BackgroundTaskRunner bg_runner)
    : txn_ctrl_(&txn_ctrl),
      msc3202_transaction_extensions_enabled_(
          config.experimental.msc3202_transaction_extensions),
      server_name_(config.server.server_name),
      clock_(&clock),
      store_(std::move(store)),
      bg_runner_(std::move(bg_runner)) {}

ServiceQueuer::~ServiceQueuer() {
  shutdown();
}

void ServiceQueuer::shutdown() {
  shutting_down_.store(true, std::memory_order_release);
  std::vector<std::future<void>> pending;
  {
    std::lock_guard<std::mutex> lock(futures_mutex_);
    pending.swap(background_futures_);
  }
  for (auto& fut : pending) {
    if (fut.valid()) {
      try {
        fut.wait();
      } catch (...) {
      }
    }
  }
}

bool ServiceQueuer::is_request_in_flight(const std::string& service_id) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return requests_in_flight_.contains(service_id);
}

void ServiceQueuer::enqueue(
    const ApplicationService& service,
    const std::vector<pcp::events::EventPtr>& events,
    const std::vector<pcp::Json>& ephemeral,
    const std::vector<pcp::Json>& to_device_messages,
    const std::optional<pcp::types::DeviceListUpdates>& device_list_summary) {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!events.empty()) {
      auto& dst = queued_events_[service.id];
      dst.insert(dst.end(), events.begin(), events.end());
    }
    if (!ephemeral.empty()) {
      auto& dst = queued_ephemeral_[service.id];
      dst.insert(dst.end(), ephemeral.begin(), ephemeral.end());
    }
    if (!to_device_messages.empty()) {
      auto& dst = queued_to_device_messages_[service.id];
      dst.insert(dst.end(), to_device_messages.begin(),
                 to_device_messages.end());
    }
    if (device_list_summary.has_value() && *device_list_summary) {
      queued_device_list_summaries_[service.id].push_back(*device_list_summary);
    }
  }

  start_background_request(service);
}

void ServiceQueuer::start_background_request(
    const ApplicationService& service) {
  if (shutting_down_.load(std::memory_order_acquire)) {
    return;
  }

  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (requests_in_flight_.contains(service.id)) {
      return;
    }
    // Резервируем слот до запуска фонового потока, чтобы исключить гонку
    // с параллельными вызовами enqueue().
    requests_in_flight_.insert(service.id);
  }

  auto task = [this, service]() { send_request(service); };
  if (bg_runner_) {
    bg_runner_("as-sender", std::move(task));
  } else {
    auto fut = pcp::metrics::run_as_background_process_async(
        "as-sender", server_name_, std::move(task));
    std::lock_guard<std::mutex> flock(futures_mutex_);
    // Периодически очищаем уже завершённые future, чтобы вектор не рос бесконечно.
    std::erase_if(background_futures_, [](const std::future<void>& f) {
      return !f.valid() ||
             f.wait_for(std::chrono::seconds(0)) == std::future_status::ready;
    });
    background_futures_.push_back(std::move(fut));
  }
}

void ServiceQueuer::send_request(const ApplicationService& service) {
  // RAII-охранник гарантирует снятие флага requests_in_flight_ даже при исключении.
  struct InFlightGuard {
    std::mutex& mtx;
    std::unordered_set<std::string>& set;
    std::string id;
    bool active = true;
    ~InFlightGuard() {
      if (active) {
        std::lock_guard<std::mutex> lock(mtx);
        set.erase(id);
      }
    }
  } guard{mutex_, requests_in_flight_, service.id, true};

  while (true) {
    std::vector<pcp::events::EventPtr> events;
    std::vector<pcp::Json> ephemeral;
    std::vector<pcp::Json> to_device_messages_to_send;
    pcp::types::DeviceListUpdates device_list_summary;

    {
      std::lock_guard<std::mutex> lock(mutex_);

      if (auto it = queued_events_.find(service.id);
          it != queued_events_.end() && !it->second.empty()) {
        const std::size_t n =
            std::min(it->second.size(), MAX_PERSISTENT_EVENTS_PER_TRANSACTION);
        events.assign(std::make_move_iterator(it->second.begin()),
                      std::make_move_iterator(it->second.begin() +
                                              static_cast<std::ptrdiff_t>(n)));
        it->second.erase(
            it->second.begin(),
            it->second.begin() + static_cast<std::ptrdiff_t>(n));
        if (it->second.empty()) {
          queued_events_.erase(it);
        }
      }

      if (auto it = queued_ephemeral_.find(service.id);
          it != queued_ephemeral_.end() && !it->second.empty()) {
        const std::size_t n =
            std::min(it->second.size(), MAX_EPHEMERAL_EVENTS_PER_TRANSACTION);
        ephemeral.assign(
            std::make_move_iterator(it->second.begin()),
            std::make_move_iterator(it->second.begin() +
                                    static_cast<std::ptrdiff_t>(n)));
        it->second.erase(
            it->second.begin(),
            it->second.begin() + static_cast<std::ptrdiff_t>(n));
        if (it->second.empty()) {
          queued_ephemeral_.erase(it);
        }
      }

      if (auto it = queued_to_device_messages_.find(service.id);
          it != queued_to_device_messages_.end() && !it->second.empty()) {
        const std::size_t n = std::min(it->second.size(),
                                       MAX_TO_DEVICE_MESSAGES_PER_TRANSACTION);
        to_device_messages_to_send.assign(
            std::make_move_iterator(it->second.begin()),
            std::make_move_iterator(it->second.begin() +
                                    static_cast<std::ptrdiff_t>(n)));
        it->second.erase(
            it->second.begin(),
            it->second.begin() + static_cast<std::ptrdiff_t>(n));
        if (it->second.empty()) {
          queued_to_device_messages_.erase(it);
        }
      }

      // Объединяем накопленные сводки device_list для данного сервиса в единую
      // актуальную сводку (очищаем только запись service.id, не затрагивая другие AS).
      if (auto it = queued_device_list_summaries_.find(service.id);
          it != queued_device_list_summaries_.end()) {
        for (const auto& summary : it->second) {
          for (const auto& u : summary.changed) {
            device_list_summary.left.erase(u);
            device_list_summary.changed.insert(u);
          }
          for (const auto& u : summary.left) {
            device_list_summary.changed.erase(u);
            device_list_summary.left.insert(u);
          }
        }
        queued_device_list_summaries_.erase(it);
      }

      if (events.empty() && ephemeral.empty() &&
          to_device_messages_to_send.empty() && !device_list_summary) {
        // Атомарно освобождаем слот под тем же мьютексом, исключая потерю задач.
        requests_in_flight_.erase(service.id);
        guard.active = false;
        return;
      }
    }

    TransactionOneTimeKeysCount one_time_keys_count;
    TransactionUnusedFallbackKeys unused_fallback_keys;

    if (msc3202_transaction_extensions_enabled_ &&
        service.msc3202_transaction_extensions) {
      auto [otk, fbk] = compute_msc3202_otk_counts_and_fallback_keys(
          service, events, ephemeral, to_device_messages_to_send);
      one_time_keys_count = std::move(otk);
      unused_fallback_keys = std::move(fbk);
    }

    try {
      txn_ctrl_->send(service,
                      events,
                      ephemeral,
                      to_device_messages_to_send,
                      one_time_keys_count,
                      unused_fallback_keys,
                      device_list_summary);
    } catch (const std::exception& ex) {
      scheduler_logger()->errorf("AS request failed: %s", ex.what());
    } catch (...) {
      scheduler_logger()->error("AS request failed with unknown exception");
    }
  }
}

std::pair<TransactionOneTimeKeysCount, TransactionUnusedFallbackKeys>
ServiceQueuer::compute_msc3202_otk_counts_and_fallback_keys(
    const ApplicationService& service,
    const std::vector<pcp::events::EventPtr>& events,
    const std::vector<pcp::Json>& ephemerals,
    const std::vector<pcp::Json>& to_device_messages) const {
  if (!store_) {
    return {{}, {}};
  }

  std::set<std::string> users;
  // Отправитель сервиса приложений всегда включается в выборку.
  users.insert(service.sender.to_string());

  std::set<std::string> rooms_of_interesting_users;
  for (const auto& ev : events) {
    if (ev) {
      rooms_of_interesting_users.insert(ev->room_id());
    }
  }
  for (const auto& edu : ephemerals) {
    if (edu.is_object()) {
      const auto it = edu.find("room_id");
      if (it != edu.end() && it->is_string()) {
        rooms_of_interesting_users.insert(it->get<std::string>());
      }
    }
  }

  if (store_->appservice) {
    const pcp::config::ApplicationService cfg_service = service.to_config();
    for (const auto& room_id : rooms_of_interesting_users) {
      const auto as_users =
          store_->appservice->get_app_service_users_in_room(room_id,
                                                            cfg_service);
      users.insert(as_users.begin(), as_users.end());
    }
  }

  for (const auto& msg : to_device_messages) {
    if (msg.is_object()) {
      const auto it = msg.find("to_user_id");
      if (it != msg.end() && it->is_string()) {
        users.insert(it->get<std::string>());
      }
    }
  }

  std::vector<std::string> user_list(users.begin(), users.end());
  if (!store_->e2e_keys) {
    return {{}, {}};
  }

  auto otk_counts =
      store_->e2e_keys->count_bulk_e2e_one_time_keys_for_as(user_list);
  auto unused_fbks =
      store_->e2e_keys->get_e2e_bulk_unused_fallback_key_types(user_list);
  return {std::move(otk_counts), std::move(unused_fbks)};
}

// ============================================================================
// ApplicationServiceScheduler (перевод synapse/appservice/scheduler.py)
// ============================================================================

ApplicationServiceScheduler::ApplicationServiceScheduler(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::storage::main::DataStore> store,
    std::shared_ptr<ApplicationServiceApi> as_api,
    BackgroundTaskRunner bg_runner)
    : clock_(&clock),
      store_(std::move(store)),
      txn_ctrl_(config.server.server_name,
                clock,
                store_,
                std::move(as_api),
                bg_runner),
      queuer_(txn_ctrl_, config, clock, store_, std::move(bg_runner)) {}

ApplicationServiceScheduler::~ApplicationServiceScheduler() {
  shutdown();
}

void ApplicationServiceScheduler::start() {
  scheduler_logger()->info("Starting appservice scheduler");
  if (!store_ || !store_->appservice_txns) {
    return;
  }

  const auto down_services = store_->appservice_txns->get_appservices_by_state(
      ApplicationServiceState::DOWN);
  for (const auto& cfg_service : down_services) {
    txn_ctrl_.start_recoverer(
        ApplicationService::from_config(cfg_service, clock_));
  }
}

void ApplicationServiceScheduler::enqueue_for_appservice(
    const ApplicationService& appservice,
    const std::vector<pcp::events::EventPtr>& events,
    const std::vector<pcp::Json>& ephemeral,
    const std::vector<pcp::Json>& to_device_messages,
    const std::optional<pcp::types::DeviceListUpdates>& device_list_summary) {
  const bool has_device_list =
      device_list_summary.has_value() && static_cast<bool>(*device_list_summary);
  if (events.empty() && ephemeral.empty() && to_device_messages.empty() &&
      !has_device_list) {
    return;
  }

  queuer_.enqueue(appservice,
                  events,
                  ephemeral,
                  to_device_messages,
                  device_list_summary);
}

void ApplicationServiceScheduler::force_retry(
    const ApplicationService& appservice) {
  txn_ctrl_.force_retry(appservice);
}

void ApplicationServiceScheduler::shutdown() {
  queuer_.shutdown();
  txn_ctrl_.shutdown();
}

}  // namespace pcp::appservice
