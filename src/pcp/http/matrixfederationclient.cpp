#include "pcp/http/matrixfederationclient.hpp"

#include "pcp/api/urls.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"
#include "pcp/version.hpp"

#include <algorithm>
#include <arpa/inet.h>
#include <arpa/nameser.h>
#include <array>
#include <cctype>
#include <cerrno>
#include <charconv>
#include <cmath>
#include <condition_variable>
#include <cstring>
#include <future>
#include <limits>
#include <netdb.h>
#include <queue>
#include <random>
#include <resolv.h>
#include <sys/socket.h>
#include <thread>
#include <type_traits>

namespace pcp::http {

namespace {

std::shared_ptr<pcp::logging::Logger> srv_logger() {
  return pcp::logging::get_logger("synapse.http.federation.srv_resolver");
}

std::shared_ptr<pcp::logging::Logger> well_known_logger() {
  return pcp::logging::get_logger("synapse.http.federation.well_known_resolver");
}

std::shared_ptr<pcp::logging::Logger> fed_agent_logger() {
  return pcp::logging::get_logger("synapse.http.federation.matrix_federation_agent");
}

std::shared_ptr<pcp::logging::Logger> fed_client_logger() {
  return pcp::logging::get_logger("synapse.http.matrixfederationclient");
}

std::string trim_ascii_str(std::string_view sv) {
  std::size_t start = 0;
  while (start < sv.size() &&
         (sv[start] == ' ' || sv[start] == '\t' || sv[start] == '\r' || sv[start] == '\n')) {
    ++start;
  }
  std::size_t end = sv.size();
  while (end > start &&
         (sv[end - 1] == ' ' || sv[end - 1] == '\t' || sv[end - 1] == '\r' || sv[end - 1] == '\n')) {
    --end;
  }
  return std::string(sv.substr(start, end - start));
}

std::string to_lower_ascii_str(std::string_view sv) {
  std::string out;
  out.reserve(sv.size());
  for (unsigned char c : sv) {
    out.push_back(static_cast<char>(std::tolower(c)));
  }
  return out;
}

double random_uniform(double lo, double hi) {
  thread_local std::mt19937_64 rng{std::random_device{}()};
  std::uniform_real_distribution<double> dist(lo, hi);
  return dist(rng);
}

// 1..5 ASCII-цифр, значение <= 65535 (rust/src/federation_client/server_name.rs).
std::optional<std::uint16_t> parse_strict_port(std::string_view port_sv) noexcept {
  if (port_sv.empty() || port_sv.size() > 5) {
    return std::nullopt;
  }
  std::uint32_t value = 0;
  for (unsigned char c : port_sv) {
    if (c < '0' || c > '9') {
      return std::nullopt;
    }
    value = value * 10U + static_cast<std::uint32_t>(c - '0');
  }
  if (value > 65535U) {
    return std::nullopt;
  }
  return static_cast<std::uint16_t>(value);
}

// Строгий dotted-quad IPv4 без ведущих нулей (как std::net::Ipv4Addr::from_str в Rust).
std::optional<pcp::util::IpAddress> parse_strict_ipv4(std::string_view sv) noexcept {
  std::array<std::uint8_t, 4> octets{};
  std::size_t pos = 0;
  for (std::size_t idx = 0; idx < 4; ++idx) {
    const std::size_t dot = sv.find('.', pos);
    if (idx < 3 && dot == std::string_view::npos) {
      return std::nullopt;
    }
    if (idx == 3 && dot != std::string_view::npos) {
      return std::nullopt;
    }
    const std::string_view part =
        (dot == std::string_view::npos) ? sv.substr(pos) : sv.substr(pos, dot - pos);
    if (part.empty() || part.size() > 3) {
      return std::nullopt;
    }
    if (part.size() > 1 && part.front() == '0') {
      return std::nullopt;
    }
    std::uint32_t val = 0;
    for (unsigned char c : part) {
      if (c < '0' || c > '9') {
        return std::nullopt;
      }
      val = val * 10U + static_cast<std::uint32_t>(c - '0');
    }
    if (val > 255U) {
      return std::nullopt;
    }
    octets[idx] = static_cast<std::uint8_t>(val);
    pos = (dot == std::string_view::npos) ? sv.size() : (dot + 1);
  }
  return pcp::util::IpAddress::from_ipv4_bytes(octets);
}

// Строгий IPv6 без zone id (%) и без ведущих нулей во встроенном IPv4 (как Rust Ipv6Addr::from_str).
std::optional<pcp::util::IpAddress> parse_strict_ipv6(std::string_view sv) noexcept {
  if (sv.empty() || sv.size() > 64 || sv.find('%') != std::string_view::npos) {
    return std::nullopt;
  }
  // Если присутствует встроенный IPv4 (содержит '.'), проверяем его строго.
  if (const std::size_t dot_pos = sv.find('.'); dot_pos != std::string_view::npos) {
    const std::size_t last_colon = sv.rfind(':', dot_pos);
    if (last_colon == std::string_view::npos) {
      return std::nullopt;
    }
    const std::string_view embedded_v4 = sv.substr(last_colon + 1);
    if (!parse_strict_ipv4(embedded_v4).has_value()) {
      return std::nullopt;
    }
  }
  char buf[65];
  std::memcpy(buf, sv.data(), sv.size());
  buf[sv.size()] = '\0';
  ::in6_addr addr6{};
  if (::inet_pton(AF_INET6, buf, &addr6) != 1) {
    return std::nullopt;
  }
  std::array<std::uint8_t, 16> bytes{};
  std::memcpy(bytes.data(), addr6.s6_addr, 16);
  return pcp::util::IpAddress::from_ipv6_bytes(bytes, 0);
}

// VALID_HOST_REGEX из Synapse / server_name.rs: непустые метки [A-Za-z0-9-], разделённые '.'.
bool is_valid_dns_hostname(std::string_view host) noexcept {
  if (host.empty()) {
    return false;
  }
  std::size_t pos = 0;
  while (pos <= host.size()) {
    const std::size_t dot = host.find('.', pos);
    const std::size_t len = (dot == std::string_view::npos) ? (host.size() - pos) : (dot - pos);
    if (len == 0) {
      return false;
    }
    for (std::size_t i = 0; i < len; ++i) {
      const unsigned char c = static_cast<unsigned char>(host[pos + i]);
      const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                      (c >= '0' && c <= '9') || c == '-';
      if (!ok) {
        return false;
      }
    }
    if (dot == std::string_view::npos) {
      break;
    }
    pos = dot + 1;
  }
  return true;
}

// Безопасное декодирование доменного имени из бинарного DNS-пакета RFC 1035
// с поддержкой сжатия указателей (0xC0) и защитой от циклов.
bool decode_dns_name(std::span<const std::uint8_t> packet,
                     std::size_t& offset,
                     std::string& out_name) {
  out_name.clear();
  std::size_t cur = offset;
  bool jumped = false;
  std::size_t end_after_first_jump = offset;
  int hops = 0;
  constexpr int kMaxHops = 128;

  while (true) {
    if (cur >= packet.size() || ++hops > kMaxHops) {
      return false;
    }
    const std::uint8_t len = packet[cur];
    if (len == 0) {
      if (!jumped) {
        offset = cur + 1;
      } else {
        offset = end_after_first_jump;
      }
      if (out_name.empty()) {
        out_name = ".";
      }
      return true;
    }
    if ((len & 0xC0U) == 0xC0U) {
      if (cur + 1 >= packet.size()) {
        return false;
      }
      const std::size_t ptr =
          (static_cast<std::size_t>(len & 0x3FU) << 8U) | static_cast<std::size_t>(packet[cur + 1]);
      if (ptr >= packet.size()) {
        return false;
      }
      if (!jumped) {
        end_after_first_jump = cur + 2;
        jumped = true;
      }
      cur = ptr;
      continue;
    }
    if ((len & 0xC0U) != 0) {
      // Неизвестный тип метки DNS.
      return false;
    }
    ++cur;
    if (cur + len > packet.size()) {
      return false;
    }
    if (!out_name.empty()) {
      out_name.push_back('.');
    }
    out_name.append(reinterpret_cast<const char*>(packet.data() + cur), len);
    cur += len;
  }
}

std::uint16_t read_be16(std::span<const std::uint8_t> buf, std::size_t pos) noexcept {
  return static_cast<std::uint16_t>((static_cast<std::uint16_t>(buf[pos]) << 8U) |
                                    static_cast<std::uint16_t>(buf[pos + 1]));
}

std::uint32_t read_be32(std::span<const std::uint8_t> buf, std::size_t pos) noexcept {
  return (static_cast<std::uint32_t>(buf[pos]) << 24U) |
         (static_cast<std::uint32_t>(buf[pos + 1]) << 16U) |
         (static_cast<std::uint32_t>(buf[pos + 2]) << 8U) |
         static_cast<std::uint32_t>(buf[pos + 3]);
}

// Алгоритм Хиннанта: количество дней с 1970-01-01 (чистая UTC-арифметика без TZ/локалей).
std::int64_t days_from_civil(int year, unsigned month, unsigned day) noexcept {
  year -= (month <= 2U) ? 1 : 0;
  const int era = (year >= 0 ? year : year - 399) / 400;
  const unsigned yoe = static_cast<unsigned>(year - era * 400);
  const unsigned m_adj = (month > 2U) ? (month - 3U) : (month + 9U);
  const unsigned doy = (153U * m_adj + 2U) / 5U + day - 1U;
  const unsigned doe = yoe * 365U + yoe / 4U - yoe / 100U + doy;
  return static_cast<std::int64_t>(era) * 146097LL + static_cast<std::int64_t>(doe) - 719468LL;
}

int parse_month_abbr(std::string_view m) noexcept {
  static constexpr std::array<std::string_view, 12> kMonths = {
      "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"};
  if (m.size() != 3) {
    return -1;
  }
  const std::array<char, 3> lower = {
      static_cast<char>(std::tolower(static_cast<unsigned char>(m[0]))),
      static_cast<char>(std::tolower(static_cast<unsigned char>(m[1]))),
      static_cast<char>(std::tolower(static_cast<unsigned char>(m[2]))),
  };
  const std::string_view lower_sv(lower.data(), lower.size());
  for (int i = 0; i < 12; ++i) {
    if (lower_sv == kMonths[static_cast<std::size_t>(i)]) {
      return i + 1;
    }
  }
  return -1;
}

bool parse_uint_range(std::string_view sv, int min_v, int max_v, int& out) noexcept {
  if (sv.empty()) {
    return false;
  }
  int val = 0;
  auto [p, ec] = std::from_chars(sv.data(), sv.data() + sv.size(), val);
  if (ec != std::errc{} || p != sv.data() + sv.size() || val < min_v || val > max_v) {
    return false;
  }
  out = val;
  return true;
}

bool parse_hms(std::string_view sv, int& h, int& m, int& s) noexcept {
  if (sv.size() != 8 || sv[2] != ':' || sv[5] != ':') {
    return false;
  }
  return parse_uint_range(sv.substr(0, 2), 0, 23, h) &&
         parse_uint_range(sv.substr(3, 2), 0, 59, m) &&
         parse_uint_range(sv.substr(6, 2), 0, 60, s);
}

std::vector<std::string_view> split_ws(std::string_view sv) {
  std::vector<std::string_view> parts;
  std::size_t i = 0;
  while (i < sv.size()) {
    while (i < sv.size() && (sv[i] == ' ' || sv[i] == '\t')) {
      ++i;
    }
    if (i >= sv.size()) {
      break;
    }
    const std::size_t start = i;
    while (i < sv.size() && sv[i] != ' ' && sv[i] != '\t') {
      ++i;
    }
    parts.push_back(sv.substr(start, i - start));
  }
  return parts;
}

std::atomic<std::uint64_t> g_next_federation_txn_id{1};

// Извлекает HTTP-код из pcp::api::CodeMessageException (для RetryDestinationLimiter).
// Важно: RequestSendFailed НЕ наследует CodeMessageException, поэтому 5xx/429, обёрнутые
// в RequestSendFailed, корректно активируют экспоненциальный backoff.
std::optional<int> extract_http_status_code_from_exception(std::exception_ptr eptr) {
  if (!eptr) {
    return std::nullopt;
  }
  try {
    std::rethrow_exception(eptr);
  } catch (const pcp::api::CodeMessageException& e) {
    return e.code;
  } catch (...) {
    return std::nullopt;
  }
}

}  // namespace

// ============================================================================
// Метрики Prometheus
// ============================================================================

pcp::metrics::Counter& outgoing_federation_requests_counter() {
  static pcp::metrics::Counter counter(
      "synapse_http_matrixfederationclient_requests",
      "",
      {"method", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

pcp::metrics::Counter& incoming_federation_responses_counter() {
  static pcp::metrics::Counter counter(
      "synapse_http_matrixfederationclient_responses",
      "",
      {"method", "code", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// ============================================================================
// ServerName (rust/src/federation_client/server_name.rs)
// ============================================================================

ServerNameError::ServerNameError(std::string invalid_name)
    : std::invalid_argument("Invalid server name '" + invalid_name + "'"),
      invalid_name_(std::move(invalid_name)) {}

ServerName::ServerName(std::string name,
                       std::size_t host_len,
                       std::optional<pcp::util::IpAddress> ip,
                       std::optional<std::uint16_t> port)
    : name_(std::move(name)), host_len_(host_len), ip_(std::move(ip)), port_(port) {}

ServerName ServerName::parse(std::string_view name) {
  auto parsed = try_parse(name);
  if (!parsed.has_value()) {
    throw ServerNameError(std::string(name));
  }
  return std::move(*parsed);
}

std::optional<ServerName> ServerName::try_parse(std::string_view name) noexcept {
  if (name.empty()) {
    return std::nullopt;
  }

  std::string_view host_str = name;
  std::optional<std::uint16_t> port;

  const std::size_t colon = name.rfind(':');
  if (colon != std::string_view::npos && name.back() != ']') {
    host_str = name.substr(0, colon);
    port = parse_strict_port(name.substr(colon + 1));
    if (!port.has_value()) {
      return std::nullopt;
    }
  }

  std::optional<pcp::util::IpAddress> ip;
  if (!host_str.empty() && host_str.front() == '[') {
    if (host_str.back() != ']') {
      return std::nullopt;
    }
    const std::string_view inner = host_str.substr(1, host_str.size() - 2);
    ip = parse_strict_ipv6(inner);
    if (!ip.has_value()) {
      return std::nullopt;
    }
  } else if (auto v4 = parse_strict_ipv4(host_str); v4.has_value()) {
    ip = *v4;
  } else if (is_valid_dns_hostname(host_str)) {
    ip = std::nullopt;
  } else {
    return std::nullopt;
  }

  try {
    return ServerName(std::string(name), host_str.size(), ip, port);
  } catch (...) {
    return std::nullopt;
  }
}

std::string ServerName::host_unbracketed() const {
  return pcp::crypto::strip_ipv6_brackets(host_str());
}

std::pair<std::string, std::optional<std::uint16_t>>
parse_destination_strict(std::string_view destination) {
  const ServerName sn = ServerName::parse(destination);
  return {std::string(sn.host_str()), sn.port()};
}

// ============================================================================
// Политика IP и DNS-резолвер (ip_policy.rs + dns/mod.rs + dns/addr.rs)
// ============================================================================

CidrError::CidrError(std::string bad_cidr)
    : std::invalid_argument("invalid CIDR range: " + bad_cidr),
      bad_cidr_(std::move(bad_cidr)) {}

pcp::util::IpSet parse_strict_cidr_ip_set(std::span<const std::string_view> cidrs) {
  pcp::util::IpSet set;
  for (std::string_view cidr : cidrs) {
    const std::size_t slash = cidr.find('/');
    if (slash == std::string_view::npos || cidr.find('/', slash + 1) != std::string_view::npos) {
      throw CidrError(std::string(cidr));
    }
    const std::string_view ip_sv = cidr.substr(0, slash);
    const std::string_view prefix_sv = cidr.substr(slash + 1);

    std::optional<pcp::util::IpAddress> ip = parse_strict_ipv4(ip_sv);
    int max_prefix = 32;
    if (!ip.has_value()) {
      ip = parse_strict_ipv6(ip_sv);
      max_prefix = 128;
    }
    if (!ip.has_value()) {
      throw CidrError(std::string(cidr));
    }

    int prefix_len = -1;
    if (!parse_uint_range(prefix_sv, 0, max_prefix, prefix_len)) {
      throw CidrError(std::string(cidr));
    }

    set.add(pcp::util::IpNetwork(*ip, static_cast<std::uint8_t>(prefix_len)));
  }
  return set;
}

pcp::util::IpSet parse_strict_cidr_ip_set(const std::vector<std::string>& cidrs) {
  std::vector<std::string_view> views;
  views.reserve(cidrs.size());
  for (const auto& s : cidrs) {
    views.emplace_back(s);
  }
  return parse_strict_cidr_ip_set(views);
}

bool IpPolicy::blocks(const pcp::util::IpAddress& ip) const noexcept {
  // Без смешивания версий IPv4/IPv6 (как netaddr и rust/src/federation_client/ip_policy.rs).
  return blocklist.contains(ip, /*check_ipv4_mapped=*/false) &&
         !allowlist.contains(ip, /*check_ipv4_mapped=*/false);
}

std::string SocketEndpoint::to_string() const {
  if (ip.is_ipv6()) {
    return "[" + ip.to_string() + "]:" + std::to_string(port);
  }
  return ip.to_string() + ":" + std::to_string(port);
}

struct GaiLookup::Pool {
  std::size_t size = 0;
  std::mutex mutex;
  std::condition_variable cv;
  std::queue<std::function<void()>> jobs;
  bool stopping = false;
  std::vector<std::thread> workers;

  explicit Pool(std::size_t num_threads) : size(num_threads) {
    workers.reserve(num_threads);
    for (std::size_t i = 0; i < num_threads; ++i) {
      workers.emplace_back([this]() { worker_loop(); });
    }
  }

  ~Pool() {
    {
      std::lock_guard<std::mutex> lock(mutex);
      stopping = true;
    }
    cv.notify_all();
    for (auto& t : workers) {
      if (t.joinable()) {
        t.join();
      }
    }
  }

  void worker_loop() {
    while (true) {
      std::function<void()> job;
      {
        std::unique_lock<std::mutex> lock(mutex);
        cv.wait(lock, [this]() { return stopping || !jobs.empty(); });
        if (stopping && jobs.empty()) {
          return;
        }
        job = std::move(jobs.front());
        jobs.pop();
      }
      if (job) {
        try {
          job();
        } catch (...) {
          // Изолируем исключения в рамках одного задания.
        }
      }
    }
  }
};

namespace {

struct GlobalGaiPoolHolder {
  std::mutex mutex;
  std::shared_ptr<GaiLookup::Pool> pool;
};

GlobalGaiPoolHolder& global_gai_pool() {
  static GlobalGaiPoolHolder holder;
  return holder;
}

}  // namespace

GaiLookup::GaiLookup(std::size_t threads) {
  if (threads == 0) {
    throw std::invalid_argument("a gai_resolver pool needs at least one thread");
  }
  auto& holder = global_gai_pool();
  std::lock_guard<std::mutex> lock(holder.mutex);
  if (!holder.pool) {
    holder.pool = std::make_shared<Pool>(threads);
  } else if (holder.pool->size != threads) {
    fed_agent_logger()->warningf(
        "gai_resolver pool already has %zu threads; ignoring %zu",
        holder.pool->size,
        threads);
  }
  pool_ = holder.pool;
}

std::size_t GaiLookup::pool_size() const noexcept {
  return pool_ ? pool_->size : 0;
}

std::vector<SocketEndpoint> GaiLookup::lookup(const std::string& host, std::uint16_t port) {
  auto promise = std::make_shared<std::promise<std::vector<SocketEndpoint>>>();
  auto future = promise->get_future();

  {
    std::lock_guard<std::mutex> lock(pool_->mutex);
    if (pool_->stopping) {
      throw DnsLookupError("gai_resolver threads are gone");
    }
    pool_->jobs.push([host, port, promise]() {
      try {
        const auto resolved = BlocklistingDnsResolver::system_lookup(host, port);
        std::vector<SocketEndpoint> out;
        out.reserve(resolved.size());
        for (const auto& r : resolved) {
          out.push_back(SocketEndpoint{r.address, r.port});
        }
        promise->set_value(std::move(out));
      } catch (...) {
        promise->set_exception(std::current_exception());
      }
    });
  }
  pool_->cv.notify_one();
  return future.get();
}

LookupFailure::LookupFailure(LookupFailureKind kind,
                             std::string message,
                             std::vector<pcp::util::IpAddress> blocked_ips)
    : DnsLookupError(std::move(message)),
      kind_(kind),
      blocked_ips_(std::move(blocked_ips)) {}

DnsPolicyResolver::DnsPolicyResolver(std::shared_ptr<AddrLookup> addr_lookup,
                                     IpPolicy policy)
    : addr_lookup_(std::move(addr_lookup)), policy_(std::move(policy)) {
  if (!addr_lookup_) {
    throw std::invalid_argument("DnsPolicyResolver requires a non-null AddrLookup");
  }
}

std::vector<SocketEndpoint> DnsPolicyResolver::addresses(
    const std::string& host,
    std::uint16_t port) const {
  std::vector<SocketEndpoint> addrs;
  try {
    addrs = addr_lookup_->lookup(host, port);
  } catch (const LookupFailure&) {
    throw;
  } catch (const std::exception& e) {
    throw LookupFailure(
        LookupFailureKind::Failed, std::string("lookup failed: ") + e.what());
  }

  std::vector<pcp::util::IpAddress> blocked;
  for (const auto& ep : addrs) {
    if (policy_.blocks(ep.ip)) {
      blocked.push_back(ep.ip);
    }
  }
  if (!blocked.empty()) {
    throw LookupFailure(
        LookupFailureKind::Blocked, "an address is blocked", std::move(blocked));
  }
  if (addrs.empty()) {
    throw LookupFailure(LookupFailureKind::NoAddresses, "no addresses");
  }
  return addrs;
}

// ============================================================================
// Server и SrvResolver (<resolv.h> res_nquery + RFC 2782)
// ============================================================================

std::string Server::to_string() const {
  return "Server(host=" + host + ", port=" + std::to_string(port) +
         ", priority=" + std::to_string(priority) +
         ", weight=" + std::to_string(weight) +
         ", expires=" + std::to_string(expires) + ")";
}

std::vector<Server> sort_server_list(std::vector<Server> server_list) {
  std::map<std::uint16_t, std::vector<Server>> priority_map;
  for (auto& s : server_list) {
    priority_map[s.priority].push_back(std::move(s));
  }

  thread_local std::mt19937_64 rng{std::random_device{}()};
  std::vector<Server> results;
  results.reserve(server_list.size());

  for (auto& [priority, servers] : priority_map) {
    (void)priority;
    std::uint64_t total_weight = 0;
    for (const auto& s : servers) {
      total_weight += s.weight;
    }

    // Алгоритм RFC 2782 без ошибки на единицу (synapse/http/federation/srv_resolver.py:80-101).
    while (!servers.empty() && total_weight > 0) {
      std::uniform_int_distribution<std::uint64_t> dist(1, total_weight);
      std::int64_t target_weight = static_cast<std::int64_t>(dist(rng));

      std::size_t chosen_idx = servers.size() - 1;
      for (std::size_t i = 0; i < servers.size(); ++i) {
        target_weight -= static_cast<std::int64_t>(servers[i].weight);
        if (target_weight <= 0) {
          chosen_idx = i;
          break;
        }
      }

      total_weight -= servers[chosen_idx].weight;
      results.push_back(std::move(servers[chosen_idx]));
      servers.erase(servers.begin() + static_cast<std::ptrdiff_t>(chosen_idx));
    }

    if (!servers.empty()) {
      std::shuffle(servers.begin(), servers.end(), rng);
      for (auto& s : servers) {
        results.push_back(std::move(s));
      }
    }
  }

  return results;
}

SrvQueryResponse parse_dns_srv_response(std::span<const std::uint8_t> packet) {
  SrvQueryResponse response;
  if (packet.size() < 12) {
    response.status = SrvQueryStatus::DomainError;
    response.error_message = "DNS response packet shorter than 12-byte header";
    return response;
  }

  const std::uint16_t flags = read_be16(packet, 2);
  const std::uint8_t rcode = static_cast<std::uint8_t>(flags & 0x000FU);
  const std::uint16_t qdcount = read_be16(packet, 4);
  const std::uint16_t ancount = read_be16(packet, 6);

  if (rcode == 3) {  // NXDOMAIN
    response.status = SrvQueryStatus::NameError;
    return response;
  }
  if (rcode == 4) {  // NOTIMP
    response.status = SrvQueryStatus::NotImplemented;
    return response;
  }
  if (rcode != 0) {
    response.status = SrvQueryStatus::DomainError;
    response.error_message = "DNS query failed with RCODE " + std::to_string(rcode);
    return response;
  }

  std::size_t offset = 12;
  std::string scratch_name;

  // Пропускаем секцию вопросов (QDCOUNT).
  for (std::uint16_t q = 0; q < qdcount; ++q) {
    if (!decode_dns_name(packet, offset, scratch_name) || offset + 4 > packet.size()) {
      response.status = SrvQueryStatus::DomainError;
      response.error_message = "Malformed DNS question section";
      return response;
    }
    offset += 4;  // QTYPE + QCLASS
  }

  // Читаем секцию ответов (ANCOUNT).
  for (std::uint16_t a = 0; a < ancount; ++a) {
    if (!decode_dns_name(packet, offset, scratch_name) || offset + 10 > packet.size()) {
      response.status = SrvQueryStatus::DomainError;
      response.error_message = "Malformed DNS answer record header";
      return response;
    }
    const std::uint16_t rtype = read_be16(packet, offset);
    const std::uint16_t rclass = read_be16(packet, offset + 2);
    const std::uint32_t ttl = read_be32(packet, offset + 4);
    const std::uint16_t rdlength = read_be16(packet, offset + 8);
    offset += 10;

    if (offset + rdlength > packet.size()) {
      response.status = SrvQueryStatus::DomainError;
      response.error_message = "Truncated DNS answer RDATA";
      return response;
    }

    const std::size_t rdata_start = offset;
    if (rtype == static_cast<std::uint16_t>(ns_t_srv) &&
        rclass == static_cast<std::uint16_t>(ns_c_in) && rdlength >= 6) {
      SrvRecord rec;
      rec.priority = read_be16(packet, rdata_start);
      rec.weight = read_be16(packet, rdata_start + 2);
      rec.port = read_be16(packet, rdata_start + 4);
      rec.ttl = ttl;

      std::size_t target_offset = rdata_start + 6;
      if (decode_dns_name(packet, target_offset, rec.target)) {
        response.records.push_back(std::move(rec));
      }
    }

    offset = rdata_start + rdlength;
  }

  response.status = SrvQueryStatus::Ok;
  return response;
}

SrvQueryResponse SrvResolver::system_query_srv(const std::string& service_name) {
  SrvQueryResponse response;

  // Переносимая между Linux glibc и macOS потокобезопасная структура res_state.
  std::remove_pointer_t<res_state> res_ctx{};
  if (res_ninit(&res_ctx) != 0) {
    response.status = SrvQueryStatus::DomainError;
    response.error_message = "res_ninit() failed";
    return response;
  }
  struct ResStateGuard {
    std::remove_pointer_t<res_state>* ctx;
    ~ResStateGuard() noexcept { res_nclose(ctx); }
  } guard{&res_ctx};

  std::vector<std::uint8_t> answer(4096);
  int len = res_nquery(
      &res_ctx,
      service_name.c_str(),
      ns_c_in,
      ns_t_srv,
      answer.data(),
      static_cast<int>(answer.size()));

  if (len > static_cast<int>(answer.size())) {
    answer.resize(static_cast<std::size_t>(len));
    len = res_nquery(
        &res_ctx,
        service_name.c_str(),
        ns_c_in,
        ns_t_srv,
        answer.data(),
        static_cast<int>(answer.size()));
  }

  if (len < 0) {
    const int err = res_ctx.res_h_errno;
    if (err == HOST_NOT_FOUND || err == NO_DATA) {
      response.status = SrvQueryStatus::NameError;
      return response;
    }
    response.status = SrvQueryStatus::DomainError;
    response.error_message =
        "res_nquery(" + service_name + ") failed with h_errno=" + std::to_string(err);
    return response;
  }

  return parse_dns_srv_response(
      std::span<const std::uint8_t>(answer.data(), static_cast<std::size_t>(len)));
}

SrvResolver::SrvResolver(SrvQueryFunc query_func, TimeFunc get_time)
    : query_func_(query_func ? std::move(query_func) : SrvQueryFunc(&SrvResolver::system_query_srv)),
      get_time_(get_time ? std::move(get_time) : TimeFunc([]() -> double {
                  const auto now = std::chrono::system_clock::now().time_since_epoch();
                  return std::chrono::duration<double>(now).count();
                })) {}

SrvResolver::SrvResolver(pcp::util::Clock& clock, SrvQueryFunc query_func)
    : SrvResolver(std::move(query_func), [&clock]() -> double { return clock.time(); }) {}

void SrvResolver::clear_cache() {
  std::lock_guard<std::mutex> lock(cache_mutex_);
  cache_.clear();
}

std::vector<Server> SrvResolver::resolve_service(const std::string& service_name) {
  const std::int64_t now = static_cast<std::int64_t>(get_time_());

  {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    if (const auto it = cache_.find(service_name); it != cache_.end() && !it->second.empty()) {
      const bool all_valid = std::all_of(
          it->second.begin(), it->second.end(), [now](const Server& s) { return s.expires > now; });
      if (all_valid) {
        return sort_server_list(it->second);
      }
    }
  }

  const SrvQueryResponse reply = query_func_(service_name);

  if (reply.status == SrvQueryStatus::NameError ||
      reply.status == SrvQueryStatus::NotImplemented) {
    return {};
  }

  if (reply.status == SrvQueryStatus::DomainError) {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    if (const auto it = cache_.find(service_name); it != cache_.end() && !it->second.empty()) {
      srv_logger()->warningf(
          "Failed to resolve %s, falling back to cache. %s",
          service_name.c_str(),
          reply.error_message.c_str());
      return it->second;
    }
    throw SrvDomainError(
        reply.error_message.empty()
            ? ("DNS SRV DomainError for " + service_name)
            : reply.error_message);
  }

  // RFC 2782: единственная запись с target "." означает, что служба явно недоступна.
  if (reply.records.size() == 1 &&
      (reply.records[0].target == "." || reply.records[0].target.empty())) {
    throw SrvServiceUnavailableError("Service '" + service_name + "' unavailable");
  }

  std::vector<Server> servers;
  servers.reserve(reply.records.size());
  for (const auto& rec : reply.records) {
    if (rec.target.empty() || rec.target == ".") {
      continue;
    }
    servers.push_back(Server{
        .host = rec.target,
        .port = rec.port,
        .priority = rec.priority,
        .weight = rec.weight,
        .expires = now + static_cast<std::int64_t>(rec.ttl),
    });
  }

  {
    std::lock_guard<std::mutex> lock(cache_mutex_);
    cache_[service_name] = servers;
  }

  return sort_server_list(std::move(servers));
}

// ============================================================================
// WellKnownResolver (synapse/http/federation/well_known_resolver.py)
// ============================================================================

std::map<std::string, std::optional<std::string>> parse_cache_control(const Headers& headers) {
  std::map<std::string, std::optional<std::string>> out;
  const auto cc_headers = headers.get_raw_headers("Cache-Control");
  if (!cc_headers.has_value()) {
    return out;
  }
  for (const auto& hdr : *cc_headers) {
    std::size_t pos = 0;
    while (pos <= hdr.size()) {
      const std::size_t comma = hdr.find(',', pos);
      const std::size_t len = (comma == std::string::npos) ? (hdr.size() - pos) : (comma - pos);
      const std::string_view directive = std::string_view(hdr).substr(pos, len);
      const std::size_t eq = directive.find('=');
      if (eq == std::string_view::npos) {
        std::string key = to_lower_ascii_str(trim_ascii_str(directive));
        if (!key.empty()) {
          out[std::move(key)] = std::nullopt;
        }
      } else {
        std::string key = to_lower_ascii_str(trim_ascii_str(directive.substr(0, eq)));
        std::string val = trim_ascii_str(directive.substr(eq + 1));
        if (val.size() >= 2 && val.front() == '"' && val.back() == '"') {
          val = val.substr(1, val.size() - 2);
        }
        if (!key.empty()) {
          out[std::move(key)] = std::move(val);
        }
      }
      if (comma == std::string::npos) {
        break;
      }
      pos = comma + 1;
    }
  }
  return out;
}

std::optional<double> parse_http_date(std::string_view value) {
  const std::string trimmed = trim_ascii_str(value);
  if (trimmed.empty()) {
    return std::nullopt;
  }
  const auto tokens = split_ws(trimmed);
  int day = 0;
  int month = 0;
  int year = 0;
  int hour = 0;
  int minute = 0;
  int second = 0;

  // 1. IMF-fixdate (RFC 7231 / RFC 9110): "Sun, 06 Nov 1994 08:49:37 GMT"
  if (tokens.size() == 6 && tokens[0].ends_with(',')) {
    month = parse_month_abbr(tokens[2]);
    if (month < 1 ||
        !parse_uint_range(tokens[1], 1, 31, day) ||
        !parse_uint_range(tokens[3], 1970, 9999, year) ||
        !parse_hms(tokens[4], hour, minute, second)) {
      return std::nullopt;
    }
  }
  // 2. RFC 850: "Sunday, 06-Nov-94 08:49:37 GMT"
  else if (tokens.size() == 4 && tokens[0].ends_with(',')) {
    const std::string_view date_part = tokens[1];
    const std::size_t d1 = date_part.find('-');
    const std::size_t d2 = (d1 == std::string_view::npos) ? std::string_view::npos
                                                          : date_part.find('-', d1 + 1);
    if (d1 == std::string_view::npos || d2 == std::string_view::npos) {
      return std::nullopt;
    }
    month = parse_month_abbr(date_part.substr(d1 + 1, d2 - d1 - 1));
    int yy = 0;
    if (month < 1 ||
        !parse_uint_range(date_part.substr(0, d1), 1, 31, day) ||
        !parse_uint_range(date_part.substr(d2 + 1), 0, 99, yy) ||
        !parse_hms(tokens[2], hour, minute, second)) {
      return std::nullopt;
    }
    year = (yy >= 70) ? (1900 + yy) : (2000 + yy);
  }
  // 3. ANSI C asctime: "Sun Nov  6 08:49:37 1994"
  else if (tokens.size() == 5) {
    month = parse_month_abbr(tokens[1]);
    if (month < 1 ||
        !parse_uint_range(tokens[2], 1, 31, day) ||
        !parse_hms(tokens[3], hour, minute, second) ||
        !parse_uint_range(tokens[4], 1970, 9999, year)) {
      return std::nullopt;
    }
  } else {
    return std::nullopt;
  }

  const std::int64_t days =
      days_from_civil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
  const std::int64_t secs =
      days * 86400LL + static_cast<std::int64_t>(hour) * 3600LL +
      static_cast<std::int64_t>(minute) * 60LL + static_cast<std::int64_t>(second);
  return static_cast<double>(secs);
}

std::optional<double> cache_period_from_headers(const Headers& headers, double time_now) {
  const auto cc = parse_cache_control(headers);

  if (cc.contains("no-store")) {
    return 0.0;
  }

  if (const auto it = cc.find("max-age"); it != cc.end() && it->second.has_value()) {
    std::int64_t max_age = 0;
    const std::string& val = *it->second;
    auto [p, ec] = std::from_chars(val.data(), val.data() + val.size(), max_age);
    if (ec == std::errc{} && p == val.data() + val.size()) {
      return static_cast<double>(max_age);
    }
  }

  if (const auto expires_list = headers.get_raw_headers("Expires");
      expires_list.has_value() && !expires_list->empty()) {
    const auto parsed = parse_http_date(expires_list->back());
    if (parsed.has_value()) {
      return *parsed - time_now;
    }
    // RFC 7234: невалидный формат даты Expires (в частности "0") трактуется как уже истёкший.
    return 0.0;
  }

  return std::nullopt;
}

WellKnownResolver::WellKnownResolver(
    std::string server_name,
    pcp::util::Clock& clock,
    std::shared_ptr<HttpAgent> agent,
    std::string user_agent)
    : server_name_(std::move(server_name)),
      clock_(&clock),
      well_known_agent_(std::make_shared<RedirectAgent>(std::move(agent))),
      user_agent_(std::move(user_agent)),
      well_known_cache_("well-known", server_name_, clock),
      had_valid_well_known_cache_("had-valid-well-known", server_name_, clock) {}

void WellKnownResolver::clear_cache() {
  well_known_cache_.clear();
  had_valid_well_known_cache_.clear();
}

WellKnownLookupResult WellKnownResolver::get_well_known(std::string_view server_name_sv) {
  const std::string server_name(server_name_sv);

  std::optional<std::string> prev_result;
  if (const auto cached = well_known_cache_.try_get_with_expiry(server_name);
      cached.has_value()) {
    prev_result = cached->value;
    const double now = clock_->time();
    if (now < cached->expiry_time - WELL_KNOWN_GRACE_PERIOD_FACTOR * cached->ttl) {
      return WellKnownLookupResult{prev_result};
    }
  }

  std::optional<std::string> result;
  double cache_period = 0.0;

  try {
    pcp::util::Measure measure(*clock_, "get_well_known", server_name_);
    auto [delegated, period] = fetch_well_known(server_name);
    result = std::move(delegated);
    cache_period = period;
  } catch (const FetchFailure& e) {
    if (prev_result.has_value() && !prev_result->empty() && e.temporary) {
      return WellKnownLookupResult{prev_result};
    }

    result = std::nullopt;
    if (had_valid_well_known_cache_.get_or(server_name, false)) {
      cache_period = WELL_KNOWN_DOWN_CACHE_PERIOD;
    } else {
      cache_period = WELL_KNOWN_INVALID_CACHE_PERIOD;
    }

    cache_period *= random_uniform(
        1.0 - WELL_KNOWN_DEFAULT_CACHE_PERIOD_JITTER,
        1.0 + WELL_KNOWN_DEFAULT_CACHE_PERIOD_JITTER);
  }

  if (cache_period > 0.0) {
    well_known_cache_.set(server_name, result, cache_period);
  }

  return WellKnownLookupResult{result};
}

std::pair<std::string, double> WellKnownResolver::fetch_well_known(
    const std::string& server_name) {
  const bool had_valid = had_valid_well_known_cache_.get_or(server_name, false);

  const HttpClientResponse response = make_well_known_request(server_name, had_valid);

  std::string delegated;
  try {
    if (response.code != 200) {
      throw std::runtime_error("Non-200 response " + std::to_string(response.code));
    }

    const pcp::Json parsed_body = pcp::util::decode_json(response.body);
    well_known_logger()->infof(
        "Response from .well-known: %s", parsed_body.dump().c_str());

    if (!parsed_body.is_object() || !parsed_body.contains("m.server") ||
        !parsed_body["m.server"].is_string()) {
      throw std::runtime_error("Missing or non-string m.server key in .well-known");
    }
    delegated = parsed_body["m.server"].get<std::string>();
    if (!pcp::util::is_ascii(delegated)) {
      throw std::runtime_error("Non-ASCII m.server value in .well-known");
    }
  } catch (const pcp::util::CancelledError&) {
    throw;
  } catch (const std::exception& e) {
    well_known_logger()->infof(
        "Error parsing well-known for %s: %s", server_name.c_str(), e.what());
    throw FetchFailure(/*temporary=*/false, e.what());
  }

  std::optional<double> header_period =
      cache_period_from_headers(response.headers, clock_->time());
  double cache_period = 0.0;
  if (!header_period.has_value()) {
    cache_period = WELL_KNOWN_DEFAULT_CACHE_PERIOD *
                   random_uniform(1.0 - WELL_KNOWN_DEFAULT_CACHE_PERIOD_JITTER,
                                  1.0 + WELL_KNOWN_DEFAULT_CACHE_PERIOD_JITTER);
  } else {
    cache_period = std::min(*header_period, WELL_KNOWN_MAX_CACHE_PERIOD);
    cache_period = std::max(cache_period, WELL_KNOWN_MIN_CACHE_PERIOD);
  }

  had_valid_well_known_cache_.set(
      server_name,
      !delegated.empty(),
      cache_period + WELL_KNOWN_REMEMBER_DOMAIN_HAD_VALID);

  return {std::move(delegated), cache_period};
}

HttpClientResponse WellKnownResolver::make_well_known_request(
    const std::string& server_name,
    bool retry) {
  const std::string uri = "https://" + server_name + "/.well-known/matrix/server";

  Headers headers;
  headers.set_raw_headers("User-Agent", {user_agent_});

  HttpRequestOptions opts;
  opts.max_response_size = WELL_KNOWN_MAX_SIZE;
  opts.timeout_sec = DEFAULT_HTTP_REQUEST_TIMEOUT_SEC;

  int attempt = 0;
  while (true) {
    ++attempt;
    well_known_logger()->infof("Fetching %s", uri.c_str());

    try {
      HttpClientResponse response =
          well_known_agent_->request("GET", uri, headers, std::nullopt, opts);

      if (response.body.size() >= WELL_KNOWN_MAX_SIZE) {
        throw BodyExceededMaxSize();
      }
      if (response.code >= 500 && response.code < 600) {
        throw std::runtime_error("Non-200 response " + std::to_string(response.code));
      }
      return response;
    } catch (const pcp::util::CancelledError&) {
      throw;
    } catch (const BodyExceededMaxSize&) {
      well_known_logger()->warningf(
          "Requested .well-known file for %s is too large > %zu bytes",
          server_name.c_str(),
          WELL_KNOWN_MAX_SIZE);
      throw FetchFailure(/*temporary=*/true, "Well-known file exceeded max size");
    } catch (const std::exception& e) {
      if (!retry || attempt >= WELL_KNOWN_RETRY_ATTEMPTS) {
        well_known_logger()->infof("Error fetching %s: %s", uri.c_str(), e.what());
        throw FetchFailure(/*temporary=*/true, e.what());
      }
      well_known_logger()->infof("Error fetching %s: %s. Retrying", uri.c_str(), e.what());
    }

    clock_->sleep(0.5);
  }
}

// ============================================================================
// MatrixFederationAgent (synapse/http/federation/matrix_federation_agent.py)
// ============================================================================

MatrixFederationAgent::MatrixFederationAgent(Options options)
    : server_name_(std::move(options.server_name)),
      clock_(options.clock),
      tls_factory_(std::move(options.tls_client_options_factory)),
      user_agent_(std::move(options.user_agent)),
      proxy_config_(std::move(options.proxy_config)),
      connect_timeout_sec_(options.connect_timeout_sec) {
  if (clock_ == nullptr) {
    throw std::invalid_argument("MatrixFederationAgent requires a non-null Clock");
  }

  proxy_resolver_ = std::make_shared<BlocklistingDnsResolver>(
      std::nullopt, std::nullopt, options.custom_dns_lookup);
  blocklisting_resolver_ = std::make_shared<BlocklistingDnsResolver>(
      options.ip_allowlist, options.ip_blocklist, std::move(options.custom_dns_lookup));

  pool_ = std::make_shared<HttpConnectionPool>(5, DEFAULT_CONNECTION_POOL_IDLE_TIMEOUT_SEC);
  pool_->retry_automatically = false;

  if (proxy_config_.has_value() && proxy_config_->https_proxy.has_value() &&
      !proxy_config_->https_proxy->empty()) {
    https_proxy_ = parse_proxy(*proxy_config_->https_proxy);
    if (https_proxy_->scheme == "https" && !tls_factory_) {
      throw std::runtime_error(
          "No TLS options for a https connection via proxy " + *proxy_config_->https_proxy);
    }
  }

  if (options.srv_resolver) {
    srv_resolver_ = std::move(options.srv_resolver);
  } else {
    srv_resolver_ = std::make_shared<SrvResolver>(*clock_);
  }

  if (options.well_known_resolver) {
    well_known_resolver_ = std::move(options.well_known_resolver);
  } else {
    ProxyAgent::Options wk_proxy_opts;
    wk_proxy_opts.resolver = blocklisting_resolver_;
    wk_proxy_opts.proxy_resolver = proxy_resolver_;
    wk_proxy_opts.context_factory = tls_factory_;
    wk_proxy_opts.pool = pool_;
    wk_proxy_opts.proxy_config = proxy_config_;
    wk_proxy_opts.connect_timeout_sec = connect_timeout_sec_;

    std::shared_ptr<HttpAgent> wk_agent = std::make_shared<ProxyAgent>(std::move(wk_proxy_opts));
    wk_agent = std::make_shared<BlocklistingAgentWrapper>(
        std::move(wk_agent), options.ip_blocklist, options.ip_allowlist);

    well_known_resolver_ = std::make_shared<WellKnownResolver>(
        server_name_, *clock_, std::move(wk_agent), user_agent_);
  }
}

std::vector<Server> MatrixFederationAgent::resolve_srv_or_default(
    const std::string& host,
    std::optional<std::uint16_t> explicit_port,
    bool& used_srv) {
  used_srv = false;

  // Шаг 1 / 2 / 3a / 3b: явный порт или IP-литерал пропускают SRV-поиск.
  if (explicit_port.has_value() || pcp::crypto::is_ip_address(host)) {
    return {Server{host, explicit_port.value_or(8448), 0, 0, 0}};
  }

  // Шаг 3c / 4a: современный SRV-запрос _matrix-fed._tcp.<host>.
  fed_agent_logger()->debugf("Looking up SRV record for %s", host.c_str());
  auto server_list = srv_resolver_->resolve_service("_matrix-fed._tcp." + host);
  if (!server_list.empty()) {
    used_srv = true;
    return server_list;
  }

  // Шаг 4b: устаревший SRV-запрос _matrix._tcp.<host>.
  fed_agent_logger()->debugf("Looking up deprecated SRV record for %s", host.c_str());
  server_list = srv_resolver_->resolve_service("_matrix._tcp." + host);
  if (!server_list.empty()) {
    used_srv = true;
    return server_list;
  }

  // Шаг 5: fallback на host:8448.
  fed_agent_logger()->debugf("No SRV records for %s", host.c_str());
  return {Server{host, 8448, 0, 0, 0}};
}

FederationDiscoveryResult MatrixFederationAgent::resolve_destination(
    std::string_view server_name_sv) {
  const ServerName original = ServerName::parse(server_name_sv);

  FederationDiscoveryResult result;
  result.host_header = original.as_str();
  result.tls_verify_host = original.host_unbracketed();

  // Шаг 1: IP-литерал (IPv4 или IPv6) -> без .well-known и SRV.
  if (original.is_ip_literal()) {
    result.targets = {
        Server{original.host_unbracketed(), original.port().value_or(8448), 0, 0, 0}};
    return result;
  }

  // Шаг 2: явно указанный порт -> без .well-known и SRV.
  if (original.port().has_value()) {
    result.targets = {Server{original.host_unbracketed(), *original.port(), 0, 0, 0}};
    return result;
  }

  // Шаг 3: делегирование через /.well-known/matrix/server.
  if (well_known_resolver_) {
    const auto wk = well_known_resolver_->get_well_known(original.host_unbracketed());
    if (wk.delegated_server.has_value() && !wk.delegated_server->empty()) {
      if (const auto delegated = ServerName::try_parse(*wk.delegated_server);
          delegated.has_value()) {
        result.used_well_known = true;
        result.host_header = delegated->as_str();
        result.tls_verify_host = delegated->host_unbracketed();
        result.targets = resolve_srv_or_default(
            delegated->host_unbracketed(), delegated->port(), result.used_srv);
        return result;
      }
    }
  }

  // Шаги 4 и 5: SRV (_matrix-fed._tcp -> _matrix._tcp) или fallback на host:8448.
  result.targets =
      resolve_srv_or_default(original.host_unbracketed(), std::nullopt, result.used_srv);
  return result;
}

std::unique_ptr<TransportConnection> MatrixFederationAgent::connect_to_targets(
    const std::vector<Server>& targets,
    const std::string& tls_verify_host,
    double connect_timeout_sec,
    std::chrono::steady_clock::time_point deadline) {
  std::exception_ptr first_exception;

  for (const auto& server : targets) {
    const bool skip_proxy =
        proxy_config_.has_value() && should_bypass_proxy(server.host, *proxy_config_);

    try {
      std::unique_ptr<TransportConnection> conn;
      if (https_proxy_.has_value() && !skip_proxy) {
        fed_agent_logger()->debugf(
            "Connecting to %s:%u via proxy %s:%u",
            server.host.c_str(),
            static_cast<unsigned>(server.port),
            https_proxy_->host.c_str(),
            static_cast<unsigned>(https_proxy_->port));
        conn = transport::connect_tcp_host(
            https_proxy_->host, https_proxy_->port, *proxy_resolver_, connect_timeout_sec);
        if (https_proxy_->scheme == "https") {
          auto proxy_tls = tls_factory_->creator_for_netloc(
              https_proxy_->host, https_proxy_->port);
          conn->upgrade_to_tls(proxy_tls, deadline);
        }
        transport::perform_http_connect_tunnel(
            *conn,
            server.host,
            server.port,
            https_proxy_->credentials.get(),
            deadline);
      } else {
        fed_agent_logger()->debugf(
            "Connecting to %s:%u", server.host.c_str(), static_cast<unsigned>(server.port));
        conn = transport::connect_tcp_host(
            server.host, server.port, *blocklisting_resolver_, connect_timeout_sec);
      }

      if (tls_factory_) {
        auto tls_creator = tls_factory_->get_options(tls_verify_host);
        conn->upgrade_to_tls(tls_creator, deadline);
      }
      return conn;
    } catch (const std::exception& e) {
      fed_agent_logger()->infof(
          "Failed to connect to %s:%u: %s",
          server.host.c_str(),
          static_cast<unsigned>(server.port),
          e.what());
      if (!first_exception) {
        first_exception = std::current_exception();
      }
    }
  }

  if (first_exception) {
    std::rethrow_exception(first_exception);
  }
  throw ConnectionFailedError("Failed to resolve server '" + tls_verify_host + "'");
}

HttpClientResponse MatrixFederationAgent::request(
    std::string_view method,
    std::string_view uri_raw,
    const Headers& headers_in,
    const std::optional<std::string>& body,
    const HttpRequestOptions& options) {
  const ParsedUri parsed_uri = parse_uri(uri_raw);
  if (parsed_uri.host.empty()) {
    throw std::invalid_argument("MatrixFederationAgent: URI missing hostname");
  }

  FederationDiscoveryResult discovery;
  std::string effective_uri(uri_raw);
  ConnectionPoolKey pool_key;

  if (parsed_uri.scheme == "matrix-federation") {
    discovery = resolve_destination(parsed_uri.netloc);
    if (discovery.used_well_known) {
      ParsedUri rewritten = parsed_uri;
      rewritten.netloc = discovery.host_header;
      effective_uri = rewritten.to_string();
    }
    const auto eff_parsed = parse_uri(effective_uri);
    pool_key = ConnectionPoolKey{
        "matrix-federation", discovery.host_header, eff_parsed.effective_port()};
  } else if (parsed_uri.scheme == "https" || parsed_uri.scheme == "http") {
    discovery.host_header = parsed_uri.netloc;
    discovery.tls_verify_host = parsed_uri.host;
    discovery.targets = {Server{parsed_uri.host, parsed_uri.effective_port(), 0, 0, 0}};
    pool_key = ConnectionPoolKey{
        parsed_uri.scheme, parsed_uri.host, parsed_uri.effective_port()};
  } else {
    throw SchemeNotSupported("Unsupported federation scheme: " + parsed_uri.scheme);
  }

  Headers req_headers = headers_in.copy();
  if (!req_headers.has_header("Host")) {
    req_headers.add_raw_header("Host", discovery.host_header);
  }
  if (!req_headers.has_header("User-Agent")) {
    req_headers.add_raw_header("User-Agent", user_agent_);
  }

  const double conn_timeout = options.connect_timeout_sec.value_or(connect_timeout_sec_);
  const auto deadline = std::chrono::steady_clock::now() +
                        std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                            std::chrono::duration<double>(std::max(0.05, options.timeout_sec)));

  std::unique_ptr<TransportConnection> conn;
  if (options.use_connection_pool && pool_) {
    conn = pool_->acquire(pool_key);
  }
  if (!conn) {
    // Для plain http:// не оборачиваем соединение в TLS.
    if (parsed_uri.scheme == "http") {
      conn = transport::connect_tcp_host(
          discovery.targets.front().host,
          discovery.targets.front().port,
          *blocklisting_resolver_,
          conn_timeout);
    } else {
      conn = connect_to_targets(
          discovery.targets, discovery.tls_verify_host, conn_timeout, deadline);
    }
  }

  auto [response, reusable] = transport::execute_http11_exchange(
      *conn,
      method,
      parsed_uri.origin_form(),
      effective_uri,
      discovery.host_header,
      req_headers,
      body,
      options,
      deadline);
  if (reusable && options.use_connection_pool && pool_) {
    pool_->release(pool_key, std::move(conn));
  }
  return response;
}

// ============================================================================
// check_content_type_is, MatrixFederationRequest, JsonParser, LegacyJsonSendParser
// ============================================================================

void check_content_type_is(const Headers& headers,
                           std::string_view expected_content_type) {
  const auto ct_headers = headers.get_raw_headers("Content-Type");
  if (!ct_headers.has_value() || ct_headers->empty()) {
    throw pcp::api::RequestSendFailed(
        "RuntimeError",
        "No Content-Type header received from remote server",
        /*can_retry=*/false);
  }

  const std::string& raw_ct = ct_headers->front();
  const std::size_t semi = raw_ct.find(';');
  const std::string essence =
      trim_ascii_str(semi == std::string::npos ? std::string_view(raw_ct)
                                               : std::string_view(raw_ct).substr(0, semi));
  if (essence != expected_content_type) {
    throw pcp::api::RequestSendFailed(
        "RuntimeError",
        "Remote server sent Content-Type header of '" + raw_ct + "', not '" +
            std::string(expected_content_type) + "'",
        /*can_retry=*/false);
  }
}

MatrixFederationRequest MatrixFederationRequest::create(
    std::string method_in,
    std::string path_in,
    std::string destination_in,
    std::optional<pcp::Json> json_in,
    std::function<pcp::Json()> json_callback_in,
    std::optional<QueryParams> query_in,
    bool generate_uri,
    std::string explicit_uri) {
  MatrixFederationRequest req;
  req.method = std::move(method_in);
  req.path = std::move(path_in);
  req.destination = std::move(destination_in);
  req.json = std::move(json_in);
  req.json_callback = std::move(json_callback_in);
  req.query = std::move(query_in);

  const std::uint64_t id =
      g_next_federation_txn_id.fetch_add(1, std::memory_order_relaxed);
  req.txn_id = req.method + "-O-" + std::to_string(id);

  if (generate_uri) {
    req.uri = "matrix-federation://" + req.destination + req.path;
    if (req.query.has_value() && !req.query->empty()) {
      const std::string qs = encode_query_args(*req.query);
      if (!qs.empty()) {
        req.uri.push_back('?');
        req.uri += qs;
      }
    }
  } else {
    req.uri = std::move(explicit_uri);
  }

  return req;
}

MatrixFederationRequest MatrixFederationRequest::with_path(std::string new_path) const {
  return create(method, std::move(new_path), destination, json, json_callback, query, true);
}

MatrixFederationRequest MatrixFederationRequest::with_uri(std::string new_uri) const {
  return create(
      method, path, destination, json, json_callback, query, false, std::move(new_uri));
}

std::optional<pcp::Json> MatrixFederationRequest::get_json() const {
  if (json_callback) {
    return json_callback();
  }
  return json;
}

void JsonParser::write(std::string_view data) {
  buffer_.append(data.data(), data.size());
}

pcp::Json JsonParser::finish() {
  pcp::Json result = pcp::util::decode_json(buffer_);
  if (!result.is_object()) {
    throw std::invalid_argument(
        std::string("Received incorrect JSON value: ") + result.type_name());
  }
  return result;
}

void LegacyJsonSendParser::write(std::string_view data) {
  buffer_.append(data.data(), data.size());
}

std::pair<int, pcp::Json> LegacyJsonSendParser::finish() {
  pcp::Json result = pcp::util::decode_json(buffer_);
  if (!result.is_array() || result.size() != 2 || !result[0].is_number_integer() ||
      result[0].is_boolean() || !result[1].is_object()) {
    throw std::invalid_argument(
        std::string("Received incorrect JSON value: ") + result.type_name());
  }
  return {result[0].get<int>(), result[1]};
}

// ============================================================================
// MatrixFederationHttpClient (synapse/http/matrixfederationclient.py)
// ============================================================================

MatrixFederationHttpClient::MatrixFederationHttpClient(Options options)
    : config_(options.config),
      server_name_(options.config != nullptr ? options.config->server.server_name : ""),
      request_signer_(server_name_, options.signing_key),
      clock_(options.clock),
      store_(options.store),
      version_string_(pcp::get_version_string()),
      on_notify_remote_server_up_(std::move(options.on_notify_remote_server_up)),
      on_replication_remote_server_up_(std::move(options.on_replication_remote_server_up)),
      background_runner_(std::move(options.background_runner)),
      sleeper_(options.clock),
      remote_download_linearizer_("remote_download_linearizer", options.clock, 6) {
  if (config_ == nullptr) {
    throw std::invalid_argument("MatrixFederationHttpClient requires a non-null HomeServerConfig");
  }
  if (clock_ == nullptr) {
    throw std::invalid_argument("MatrixFederationHttpClient requires a non-null Clock");
  }
  if (store_ == nullptr) {
    throw std::invalid_argument("MatrixFederationHttpClient requires a non-null RetryTimingsStore");
  }

  default_timeout_seconds_ =
      static_cast<double>(config_->federation.client_timeout_ms) / 1000.0;
  max_long_retry_delay_seconds_ =
      static_cast<double>(config_->federation.max_long_retry_delay_ms) / 1000.0;
  max_short_retry_delay_seconds_ =
      static_cast<double>(config_->federation.max_short_retry_delay_ms) / 1000.0;
  max_long_retries_ = config_->federation.max_long_retries;
  max_short_retries_ = config_->federation.max_short_retries;

  retry_config_.destination_min_retry_interval_ms =
      config_->federation.destination_min_retry_interval_ms;
  retry_config_.destination_retry_multiplier =
      config_->federation.destination_retry_multiplier;
  retry_config_.destination_max_retry_interval_ms =
      config_->federation.destination_max_retry_interval_ms;

  const std::string user_agent = BaseHttpClient::build_user_agent(*config_);

  std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory =
      std::move(options.tls_client_options_factory);
  if (!tls_factory) {
    tls_factory = std::make_shared<pcp::crypto::FederationPolicyForHTTPS>(*config_);
  }

  std::shared_ptr<HttpAgent> federation_agent;
  if (options.custom_agent) {
    federation_agent = std::move(options.custom_agent);
  } else if (config_->worker.outbound_federation_restricted_to.contains(
                 config_->worker.instance_name)) {
    MatrixFederationAgent::Options agent_opts;
    agent_opts.server_name = server_name_;
    agent_opts.clock = clock_;
    agent_opts.tls_client_options_factory = tls_factory;
    agent_opts.user_agent = user_agent;
    agent_opts.ip_allowlist = config_->server.federation_ip_range_allowlist;
    agent_opts.ip_blocklist = config_->server.federation_ip_range_blocklist;
    agent_opts.proxy_config = config_->server.proxy_config;
    agent_opts.srv_resolver = std::move(options.custom_srv_resolver);
    agent_opts.well_known_resolver = std::move(options.custom_well_known_resolver);
    agent_opts.custom_dns_lookup = options.custom_dns_lookup;
    federation_agent = std::make_shared<MatrixFederationAgent>(std::move(agent_opts));
  } else {
    if (!config_->worker.worker_replication_secret.has_value() ||
        config_->worker.worker_replication_secret->empty()) {
      throw std::invalid_argument(
          "`worker_replication_secret` must be set when using "
          "`outbound_federation_restricted_to` (used to authenticate requests across workers)");
    }
    ProxyAgent::Options proxy_opts;
    proxy_opts.context_factory = tls_factory;
    proxy_opts.federation_proxy_locations =
        config_->worker.outbound_federation_restricted_to.locations;
    proxy_opts.federation_proxy_credentials =
        std::make_shared<BearerProxyCredentials>(*config_->worker.worker_replication_secret);
    federation_agent = std::make_shared<ProxyAgent>(std::move(proxy_opts));
  }

  // Оборачиваем агент в BlocklistingAgentWrapper для защиты от IP-литералов в server_name.
  agent_ = std::make_shared<BlocklistingAgentWrapper>(
      std::move(federation_agent),
      config_->server.federation_ip_range_blocklist,
      config_->server.federation_ip_range_allowlist);

  simple_http_client_ = std::make_unique<SimpleHttpClient>(
      *config_,
      *clock_,
      config_->server.federation_ip_range_allowlist,
      config_->server.federation_ip_range_blocklist,
      /*use_proxy=*/true,
      std::move(tls_factory),
      /*follow_redirects=*/true,
      std::move(options.custom_dns_lookup));
}

MatrixFederationHttpClient::MatrixFederationHttpClient(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    pcp::util::RetryTimingsStore& store,
    const pcp::crypto::SigningKey& signing_key,
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_client_options_factory)
    : MatrixFederationHttpClient(Options{
          .config = &config,
          .clock = &clock,
          .store = &store,
          .signing_key = signing_key,
          .tls_client_options_factory = std::move(tls_client_options_factory),
          .on_notify_remote_server_up = {},
          .on_replication_remote_server_up = {},
          .background_runner = {},
          .custom_agent = nullptr,
          .custom_srv_resolver = nullptr,
          .custom_well_known_resolver = nullptr,
          .custom_dns_lookup = {},
      }) {}

void MatrixFederationHttpClient::shutdown() {
  is_shutdown_.store(true, std::memory_order_release);
  sleeper_.wake_all();
}

void MatrixFederationHttpClient::wake_destination(const std::string& destination) {
  sleeper_.wake(destination);
}

std::vector<std::string> MatrixFederationHttpClient::build_auth_headers(
    const std::optional<std::string>& destination,
    std::string_view method,
    std::string_view url_bytes,
    const std::optional<pcp::Json>& content,
    const std::optional<std::string>& destination_is) const {
  std::vector<std::uint8_t> canonical_bytes;
  pcp::crypto::SigningInput input;
  input.method = method;
  input.uri = url_bytes;
  if (destination.has_value()) {
    input.destination = std::string_view(*destination);
  }
  if (destination_is.has_value()) {
    input.destination_is = std::string_view(*destination_is);
  }
  if (content.has_value()) {
    canonical_bytes = pcp::util::encode_canonical_json_bytes(*content);
    input.content = std::span<const std::uint8_t>(canonical_bytes);
  }
  return {request_signer_.authorization(input)};
}

void MatrixFederationHttpClient::log_completed_request(
    const MatrixFederationRequest& request,
    const HttpClientResponse& response,
    std::int64_t start_ms,
    std::size_t length) const {
  const double time_taken_secs =
      clock_->time() - static_cast<double>(start_ms) / 1000.0;
  fed_client_logger()->infof(
      "{%s} [%s] Completed request: %d %s in %.2f secs, got %zu bytes - %s %s",
      request.txn_id.c_str(),
      request.destination.c_str(),
      response.code,
      response.phrase.c_str(),
      time_taken_secs,
      length,
      request.method.c_str(),
      request.uri.c_str());
}

void MatrixFederationHttpClient::log_parse_error(
    const MatrixFederationRequest& request,
    std::string_view kind,
    std::size_t max_size) const {
  if (kind == "max_size") {
    fed_client_logger()->warningf(
        "{%s} [%s] JSON response exceeded max size %zu - %s %s",
        request.txn_id.c_str(),
        request.destination.c_str(),
        max_size,
        request.method.c_str(),
        request.uri.c_str());
  } else if (kind == "timeout") {
    fed_client_logger()->warningf(
        "{%s} [%s] Timed out reading response - %s %s",
        request.txn_id.c_str(),
        request.destination.c_str(),
        request.method.c_str(),
        request.uri.c_str());
  } else if (kind == "response_failed") {
    fed_client_logger()->warningf(
        "{%s} [%s] Failed to read response - %s %s",
        request.txn_id.c_str(),
        request.destination.c_str(),
        request.method.c_str(),
        request.uri.c_str());
  } else {
    fed_client_logger()->warningf(
        "{%s} [%s] Failed to parse response - %s %s",
        request.txn_id.c_str(),
        request.destination.c_str(),
        request.method.c_str(),
        request.uri.c_str());
  }
}

HttpClientResponse MatrixFederationHttpClient::send_request_with_optional_trailing_slash(
    const MatrixFederationRequest& request,
    bool try_trailing_slash_on_400,
    const SendRequestParams& params) {
  try {
    return send_request(request, params);
  } catch (const pcp::api::HttpResponseException& e) {
    if (!try_trailing_slash_on_400) {
      throw;
    }
    if (e.code != 400 || e.to_synapse_error().errcode != pcp::api::Codes::UNRECOGNIZED) {
      throw;
    }
    fed_client_logger()->info("Retrying request with trailing slash");
    const auto with_slash = request.with_path(request.path + "/");
    return send_request(with_slash, params);
  }
}

HttpClientResponse MatrixFederationHttpClient::send_request(
    const MatrixFederationRequest& request,
    const SendRequestParams& params) {
  // 1. Строгая валидация имени удалённого сервера.
  try {
    (void)parse_destination_strict(request.destination);
  } catch (const std::exception&) {
    fed_client_logger()->errorf("Invalid destination: %s.", request.destination.c_str());
    throw pcp::api::FederationDeniedError(request.destination);
  }

  const double sec_timeout = params.timeout_ms.has_value()
                                 ? (static_cast<double>(*params.timeout_ms) / 1000.0)
                                 : default_timeout_seconds_;

  // 2. Проверка federation_domain_whitelist.
  if (!config_->federation.is_domain_allowed_according_to_federation_whitelist(
          request.destination)) {
    throw pcp::api::FederationDeniedError(request.destination);
  }

  // 3. Проверка и захват RetryLimiter (выбрасывает NotRetryingDestination при активном backoff).
  pcp::util::RetryLimiterOptions limiter_opts;
  limiter_opts.destination = request.destination;
  limiter_opts.our_server_name = server_name_;
  limiter_opts.clock = clock_;
  limiter_opts.store = store_;
  limiter_opts.config = retry_config_;
  limiter_opts.ignore_backoff = params.ignore_backoff;
  limiter_opts.backoff_on_404 = params.backoff_on_404;
  limiter_opts.backoff_on_all_error_codes = params.backoff_on_all_error_codes;
  limiter_opts.on_notify_remote_server_up = on_notify_remote_server_up_;
  limiter_opts.on_replication_remote_server_up = on_replication_remote_server_up_;
  limiter_opts.background_runner = background_runner_;
  limiter_opts.exception_code_extractor = &extract_http_status_code_from_exception;

  auto limiter = pcp::util::get_retry_limiter(limiter_opts);

  // 4. OpenTracing-спан и внедрение заголовков трассировки.
  auto span_scope = pcp::logging::start_active_span(
      "outgoing-federation-request",
      std::nullopt,
      {},
      {
          {std::string(pcp::logging::tags::SPAN_KIND),
           std::string(pcp::logging::tags::SPAN_KIND_RPC_CLIENT)},
          {std::string(pcp::logging::tags::PEER_ADDRESS), request.destination},
          {std::string(pcp::logging::tags::HTTP_METHOD), request.method},
          {std::string(pcp::logging::tags::HTTP_URL), request.path},
      },
      std::nullopt,
      false,
      true);

  Headers headers;
  {
    pcp::logging::RawHeaderDict trace_headers;
    pcp::logging::inject_header_dict(trace_headers, request.destination);
    for (const auto& [k, vals] : trace_headers) {
      headers.set_raw_headers(k, vals);
    }
  }
  headers.set_raw_headers("User-Agent", {version_string_});

  // Путь и query для подписи X-Matrix (без схемы и netloc).
  std::string url_to_sign = request.path;
  if (request.query.has_value() && !request.query->empty()) {
    const std::string qs = encode_query_args(*request.query);
    if (!qs.empty()) {
      url_to_sign.push_back('?');
      url_to_sign += qs;
    }
  }

  return limiter.execute([&]() -> HttpClientResponse {
    std::int64_t retries_left =
        params.long_retries ? max_long_retries_ : max_short_retries_;

    while (!is_shutdown_.load(std::memory_order_acquire)) {
      try {
        const std::optional<pcp::Json> json_val = request.get_json();
        std::optional<std::string> body_str;
        std::vector<std::uint8_t> canonical_bytes;

        // В точности как `if json:` в matrixfederationclient.py:716:
        // None и пустой dict/list не отправляются в теле.
        const bool has_non_empty_json =
            json_val.has_value() && !json_val->is_null() &&
            !((json_val->is_object() || json_val->is_array()) && json_val->empty());

        if (has_non_empty_json) {
          headers.set_raw_headers("Content-Type", {"application/json"});
          std::string encoded = pcp::util::encode_canonical_json(*json_val);
          canonical_bytes.assign(encoded.begin(), encoded.end());
          body_str = std::move(encoded);
        } else {
          headers.remove_header("Content-Type");
        }

        // Формируем подпись X-Matrix (pcp::crypto::sign_federation_request).
        pcp::crypto::SigningInput sign_input;
        sign_input.method = request.method;
        sign_input.uri = url_to_sign;
        sign_input.destination = request.destination;
        if (!canonical_bytes.empty()) {
          sign_input.content = std::span<const std::uint8_t>(canonical_bytes);
        }
        const std::string auth_header = pcp::crypto::sign_federation_request(
            server_name_, request_signer_.signing_key(), sign_input);
        headers.set_raw_headers("Authorization", {auth_header});

        fed_client_logger()->debugf(
            "{%s} [%s] Sending request: %s %s; timeout %fs",
            request.txn_id.c_str(),
            request.destination.c_str(),
            request.method.c_str(),
            request.uri.c_str(),
            sec_timeout);

        outgoing_federation_requests_counter()
            .labels(pcp::metrics::LabelValues{request.method, server_name_})
            .inc();

        HttpRequestOptions req_opts;
        req_opts.timeout_sec = sec_timeout;
        req_opts.max_response_size = params.max_response_size;

        HttpClientResponse response;
        try {
          pcp::util::Measure measure(*clock_, "outbound_request", server_name_);
          response = agent_->request(request.method, request.uri, headers, body_str, req_opts);
        } catch (const DnsLookupError& e) {
          throw pcp::api::RequestSendFailed(e, /*can_retry=*/params.retry_on_dns_fail);
        } catch (const BodyExceededMaxSize& e) {
          throw pcp::api::RequestSendFailed(e, /*can_retry=*/false);
        } catch (const pcp::api::SynapseError& e) {
          // Например, 403 IP address blocked от BlocklistingAgentWrapper.
          throw pcp::api::RequestSendFailed(e, /*can_retry=*/true);
        } catch (const std::exception& e) {
          throw pcp::api::RequestSendFailed(e, /*can_retry=*/true);
        }

        incoming_federation_responses_counter()
            .labels(pcp::metrics::LabelValues{
                request.method, std::to_string(response.code), server_name_})
            .inc();
        pcp::logging::set_tag(std::string(pcp::logging::tags::HTTP_STATUS_CODE), response.code);

        if (response.is_2xx()) {
          fed_client_logger()->debugf(
              "{%s} [%s] Got response headers: %d %s",
              request.txn_id.c_str(),
              request.destination.c_str(),
              response.code,
              response.phrase.c_str());
          return response;
        }

        if ((response.code == 307 || response.code == 308) &&
            params.follow_redirects && response.headers.has_header("Location")) {
          const std::string location = *response.headers.get_first_header("Location");
          const std::string new_uri = pcp::api::url_join(request.uri, location);

          SendRequestParams redirect_params = params;
          // Не рекурсируем дальнейшие редиректы (matrixfederationclient.py:819).
          redirect_params.follow_redirects = false;
          return send_request(request.with_uri(new_uri), redirect_params);
        }

        fed_client_logger()->infof(
            "{%s} [%s] Got response headers: %d %s",
            request.txn_id.c_str(),
            request.destination.c_str(),
            response.code,
            response.phrase.c_str());

        pcp::api::HttpResponseException exc(response.code, response.phrase, response.body);

        // Повторяем при 5xx или 429; остальные коды (4xx) пробрасываем напрямую.
        if ((response.code >= 500 && response.code < 600) || response.code == 429) {
          throw pcp::api::RequestSendFailed(
              std::make_exception_ptr(exc),
              /*can_retry=*/true,
              "HttpResponseException",
              exc.what());
        }
        throw exc;
      } catch (const pcp::api::RequestSendFailed& e) {
        fed_client_logger()->infof(
            "{%s} [%s] Request failed: %s %s: %s",
            request.txn_id.c_str(),
            request.destination.c_str(),
            request.method.c_str(),
            request.uri.c_str(),
            e.what());

        if (!e.can_retry) {
          throw;
        }

        // Повторяем только если остались попытки И не задан явный timeout_ms
        // (matrixfederationclient.py:879: `if retries_left and not timeout:`).
        if (retries_left > 0 && !params.timeout_ms.has_value()) {
          double delay_seconds = 0.0;
          if (params.long_retries) {
            const double exp_val = static_cast<double>(max_long_retries_ + 1 - retries_left);
            delay_seconds = std::pow(4.0, exp_val);
            delay_seconds = std::min(delay_seconds, max_long_retry_delay_seconds_);
            delay_seconds *= random_uniform(0.8, 1.4);
          } else {
            const double exp_val = static_cast<double>(max_short_retries_ - retries_left);
            delay_seconds = 0.5 * std::pow(2.0, exp_val);
            delay_seconds = std::min(delay_seconds, max_short_retry_delay_seconds_);
            delay_seconds *= random_uniform(0.8, 1.4);
          }

          fed_client_logger()->debugf(
              "{%s} [%s] Waiting %fs before re-sending...",
              request.txn_id.c_str(),
              request.destination.c_str(),
              delay_seconds);

          if (is_shutdown_.load(std::memory_order_acquire)) {
            throw;
          }

          sleeper_.sleep(
              request.destination,
              static_cast<std::int64_t>(delay_seconds * 1000.0));
          --retries_left;
        } else {
          throw;
        }
      } catch (const std::exception& e) {
        fed_client_logger()->warningf(
            "{%s} [%s] Request failed: %s %s: %s",
            request.txn_id.c_str(),
            request.destination.c_str(),
            request.method.c_str(),
            request.uri.c_str(),
            e.what());
        throw;
      }
    }

    throw pcp::api::RequestSendFailed(
        "RuntimeError", "Federation client is shutting down", /*can_retry=*/false);
  });
}

pcp::Json MatrixFederationHttpClient::put_json(
    const std::string& destination,
    const std::string& path,
    const std::optional<QueryParams>& args,
    const std::optional<pcp::Json>& data,
    std::function<pcp::Json()> json_data_callback,
    bool long_retries,
    std::optional<std::int64_t> timeout_ms,
    bool ignore_backoff,
    bool backoff_on_404,
    bool try_trailing_slash_on_400,
    bool backoff_on_all_error_codes) {
  JsonParser parser;
  return put_json_with_parser(
      destination,
      path,
      parser,
      args,
      data,
      std::move(json_data_callback),
      long_retries,
      timeout_ms,
      ignore_backoff,
      backoff_on_404,
      try_trailing_slash_on_400,
      backoff_on_all_error_codes);
}

pcp::Json MatrixFederationHttpClient::post_json(
    const std::string& destination,
    const std::string& path,
    const std::optional<pcp::Json>& data,
    bool long_retries,
    std::optional<std::int64_t> timeout_ms,
    bool ignore_backoff,
    const std::optional<QueryParams>& args) {
  const auto req = MatrixFederationRequest::create(
      "POST", path, destination, data, {}, args);
  const std::int64_t start_ms = clock_->time_msec();

  JsonParser parser;
  SendRequestParams params;
  params.long_retries = long_retries;
  params.timeout_ms = timeout_ms;
  params.ignore_backoff = ignore_backoff;
  params.max_response_size = parser.max_response_size();

  const HttpClientResponse response = send_request(req, params);
  const double sec_timeout =
      timeout_ms.has_value() ? (static_cast<double>(*timeout_ms) / 1000.0)
                             : default_timeout_seconds_;
  return handle_response(sec_timeout, req, response, start_ms, parser);
}

pcp::Json MatrixFederationHttpClient::get_json(
    const std::string& destination,
    const std::string& path,
    const std::optional<QueryParams>& args,
    bool retry_on_dns_fail,
    std::optional<std::int64_t> timeout_ms,
    bool ignore_backoff,
    bool try_trailing_slash_on_400) {
  auto [json_dict, headers] = get_json_with_headers(
      destination,
      path,
      args,
      retry_on_dns_fail,
      timeout_ms,
      ignore_backoff,
      try_trailing_slash_on_400);
  (void)headers;
  return std::move(json_dict);
}

std::pair<pcp::Json, RawHeaders> MatrixFederationHttpClient::get_json_with_headers(
    const std::string& destination,
    const std::string& path,
    const std::optional<QueryParams>& args,
    bool retry_on_dns_fail,
    std::optional<std::int64_t> timeout_ms,
    bool ignore_backoff,
    bool try_trailing_slash_on_400) {
  JsonParser parser;
  return get_json_with_headers_and_parser(
      destination,
      path,
      parser,
      args,
      retry_on_dns_fail,
      timeout_ms,
      ignore_backoff,
      try_trailing_slash_on_400);
}

pcp::Json MatrixFederationHttpClient::delete_json(
    const std::string& destination,
    const std::string& path,
    bool long_retries,
    std::optional<std::int64_t> timeout_ms,
    bool ignore_backoff,
    const std::optional<QueryParams>& args) {
  const auto req = MatrixFederationRequest::create(
      "DELETE", path, destination, std::nullopt, {}, args);
  const std::int64_t start_ms = clock_->time_msec();

  JsonParser parser;
  SendRequestParams params;
  params.long_retries = long_retries;
  params.timeout_ms = timeout_ms;
  params.ignore_backoff = ignore_backoff;
  params.max_response_size = parser.max_response_size();

  const HttpClientResponse response = send_request(req, params);
  const double sec_timeout =
      timeout_ms.has_value() ? (static_cast<double>(*timeout_ms) / 1000.0)
                             : default_timeout_seconds_;
  return handle_response(sec_timeout, req, response, start_ms, parser);
}

pcp::Json MatrixFederationHttpClient::send_direct_request(
    std::string_view method,
    const std::string& destination,
    const std::string& path,
    const std::optional<QueryParams>& args,
    const std::optional<pcp::Json>& json_body,
    std::optional<std::int64_t> timeout_ms) {
  const auto req = MatrixFederationRequest::create(
      std::string(method), path, destination, json_body, {}, args);
  const std::int64_t start_ms = clock_->time_msec();

  JsonParser parser;
  SendRequestParams params;
  params.ignore_backoff = true;
  params.timeout_ms = timeout_ms;
  params.max_response_size = parser.max_response_size();

  HttpClientResponse response;
  try {
    response = send_request(req, params);
  } catch (const pcp::api::RequestSendFailed& e) {
    // Разворачиваем вложенный HttpResponseException (5xx/429), как в matrixfederationclient.py:1527.
    if (e.inner_exception) {
      try {
        std::rethrow_exception(e.inner_exception);
      } catch (const pcp::api::HttpResponseException& http_exc) {
        throw http_exc;
      } catch (...) {
      }
    }
    throw;
  }

  const double sec_timeout =
      timeout_ms.has_value() ? (static_cast<double>(*timeout_ms) / 1000.0)
                             : default_timeout_seconds_;
  return handle_response(sec_timeout, req, response, start_ms, parser);
}

FederationGetFileResult MatrixFederationHttpClient::get_file(
    const std::string& destination,
    const std::string& path,
    std::ostream& output_stream,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address,
    std::size_t max_size,
    const std::optional<QueryParams>& args,
    bool retry_on_dns_fail,
    bool ignore_backoff,
    bool follow_redirects) {
  const auto req = MatrixFederationRequest::create(
      "GET", path, destination, std::nullopt, {}, args);

  // Проверяем минимальный остаток 1 MiB перед началом загрузки.
  const auto [send_req, ignored_time] = download_ratelimiter.can_do_action(
      std::nullopt,
      ip_address,
      std::nullopt,
      std::nullopt,
      /*update=*/false,
      REMOTE_MEDIA_MIN_RATELIMIT_BALANCE);
  (void)ignored_time;

  if (!send_req) {
    const std::string msg = "Requested file size exceeds ratelimits";
    fed_client_logger()->warningf(
        "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::TOO_MANY_REQUESTS, msg, pcp::api::Codes::LIMIT_EXCEEDED);
  }

  SendRequestParams params;
  params.retry_on_dns_fail = retry_on_dns_fail;
  params.ignore_backoff = ignore_backoff;
  params.follow_redirects = follow_redirects;
  params.max_response_size = max_size + 1;

  HttpClientResponse response;
  try {
    response = send_request(req, params);
  } catch (const pcp::api::RequestSendFailed& e) {
    if (e.inner_exception) {
      try {
        std::rethrow_exception(e.inner_exception);
      } catch (const BodyExceededMaxSize&) {
        const std::string msg =
            "Requested file is too large > " + std::to_string(max_size) + " bytes";
        fed_client_logger()->warningf(
            "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_GATEWAY, msg, pcp::api::Codes::TOO_LARGE);
      } catch (...) {
      }
    }
    throw;
  }

  RawHeaders headers = response.raw_headers();
  std::size_t expected_size = max_size;

  if (response.length.has_value()) {
    if (*response.length < 0 || static_cast<std::size_t>(*response.length) > max_size) {
      const std::string msg =
          "Requested file is too large > " + std::to_string(max_size) + " bytes";
      fed_client_logger()->warningf(
          "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_GATEWAY, msg, pcp::api::Codes::TOO_LARGE);
    }
    expected_size = static_cast<std::size_t>(*response.length);

    const auto [read_body, ignored_t2] = download_ratelimiter.can_do_action(
        std::nullopt,
        ip_address,
        std::nullopt,
        std::nullopt,
        /*update=*/true,
        static_cast<std::int64_t>(expected_size));
    (void)ignored_t2;
    if (!read_body) {
      const std::string msg = "Requested file size exceeds ratelimits";
      fed_client_logger()->warningf(
          "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::TOO_MANY_REQUESTS, msg, pcp::api::Codes::LIMIT_EXCEEDED);
    }
  }

  std::size_t length = 0;
  try {
    auto guard = remote_download_linearizer_.queue(ip_address);
    // +1 байт запаса, т.к. read_body_with_max_size срабатывает при >= max_size.
    length = read_body_with_max_size(response, output_stream, expected_size + 1);
  } catch (const BodyExceededMaxSize&) {
    const std::string msg =
        "Requested file is too large > " + std::to_string(expected_size) + " bytes";
    fed_client_logger()->warningf(
        "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY, msg, pcp::api::Codes::TOO_LARGE);
  } catch (const pcp::util::TimeoutError& e) {
    log_parse_error(req, "timeout");
    throw pcp::api::RequestSendFailed(e, /*can_retry=*/true);
  } catch (const ResponseFailedError& e) {
    log_parse_error(req, "response_failed");
    throw pcp::api::RequestSendFailed(e, /*can_retry=*/true);
  }

  fed_client_logger()->infof(
      "{%s} [%s] Completed: %d %s [%zu bytes] %s %s",
      req.txn_id.c_str(),
      req.destination.c_str(),
      response.code,
      response.phrase.c_str(),
      length,
      req.method.c_str(),
      req.uri.c_str());

  if (!response.length.has_value()) {
    download_ratelimiter.record_action(
        std::nullopt, ip_address, static_cast<std::int64_t>(length));
  }

  return FederationGetFileResult{length, std::move(headers)};
}

FederationMultipartFileResult MatrixFederationHttpClient::federation_get_file(
    const std::string& destination,
    const std::string& path,
    std::ostream& output_stream,
    pcp::api::Ratelimiter& download_ratelimiter,
    const std::string& ip_address,
    std::size_t max_size,
    const std::optional<QueryParams>& args,
    bool retry_on_dns_fail,
    bool ignore_backoff) {
  const auto req = MatrixFederationRequest::create(
      "GET", path, destination, std::nullopt, {}, args);

  // Проверяем минимальный остаток 1 MiB перед началом загрузки.
  const auto [send_req, ignored_time] = download_ratelimiter.can_do_action(
      std::nullopt,
      ip_address,
      std::nullopt,
      std::nullopt,
      /*update=*/false,
      REMOTE_MEDIA_MIN_RATELIMIT_BALANCE);
  (void)ignored_time;

  if (!send_req) {
    const std::string msg = "Requested file size exceeds ratelimits";
    fed_client_logger()->warningf(
        "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::TOO_MANY_REQUESTS, msg, pcp::api::Codes::LIMIT_EXCEEDED);
  }

  SendRequestParams params;
  params.retry_on_dns_fail = retry_on_dns_fail;
  params.ignore_backoff = ignore_backoff;
  params.max_response_size = max_size + 1;

  HttpClientResponse response;
  try {
    response = send_request(req, params);
  } catch (const pcp::api::RequestSendFailed& e) {
    if (e.inner_exception) {
      try {
        std::rethrow_exception(e.inner_exception);
      } catch (const BodyExceededMaxSize&) {
        const std::string msg =
            "Requested file is too large > " + std::to_string(max_size) + " bytes";
        fed_client_logger()->warningf(
            "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
        throw pcp::api::SynapseError(
            pcp::api::HttpStatus::BAD_GATEWAY, msg, pcp::api::Codes::TOO_LARGE);
      } catch (...) {
      }
    }
    throw;
  }

  RawHeaders headers = response.raw_headers();
  std::size_t expected_size = max_size;

  if (response.length.has_value()) {
    if (*response.length < 0 || static_cast<std::size_t>(*response.length) > max_size) {
      const std::string msg =
          "Requested file is too large > " + std::to_string(max_size) + " bytes";
      fed_client_logger()->warningf(
          "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::BAD_GATEWAY, msg, pcp::api::Codes::TOO_LARGE);
    }
    expected_size = static_cast<std::size_t>(*response.length);

    const auto [read_body, ignored_t2] = download_ratelimiter.can_do_action(
        std::nullopt,
        ip_address,
        std::nullopt,
        std::nullopt,
        /*update=*/true,
        static_cast<std::int64_t>(expected_size));
    (void)ignored_t2;
    if (!read_body) {
      const std::string msg = "Requested file size exceeds ratelimits";
      fed_client_logger()->warningf(
          "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
      throw pcp::api::SynapseError(
          pcp::api::HttpStatus::TOO_MANY_REQUESTS, msg, pcp::api::Codes::LIMIT_EXCEEDED);
    }
  }

  // Извлекаем boundary из заголовка Content-Type: multipart/mixed; boundary=...
  std::string boundary;
  const auto ct_opt = response.headers.get_first_header("Content-Type");
  if (ct_opt.has_value()) {
    const std::size_t bpos = ct_opt->find("boundary=");
    if (bpos != std::string::npos) {
      boundary = ct_opt->substr(bpos + 9);
      if (const std::size_t semi = boundary.find(';'); semi != std::string::npos) {
        boundary = boundary.substr(0, semi);
      }
      boundary = trim_ascii_str(boundary);
    }
  }
  if (boundary.empty()) {
    const std::string msg =
        "Remote response is malformed: expected Content-Type of multipart/mixed with a boundary "
        "present.";
    fed_client_logger()->warningf(
        "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_GATEWAY, msg);
  }

  MultipartResponse multipart_response;
  try {
    auto guard = remote_download_linearizer_.queue(ip_address);
    multipart_response =
        read_multipart_response(response, output_stream, boundary, expected_size + 1);
  } catch (const BodyExceededMaxSize&) {
    const std::string msg =
        "Requested file is too large > " + std::to_string(expected_size) + " bytes";
    fed_client_logger()->warningf(
        "{%s} [%s] %s", req.txn_id.c_str(), req.destination.c_str(), msg.c_str());
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY, msg, pcp::api::Codes::TOO_LARGE);
  } catch (const pcp::util::TimeoutError& e) {
    log_parse_error(req, "timeout");
    throw pcp::api::RequestSendFailed(e, /*can_retry=*/true);
  } catch (const ResponseFailedError& e) {
    log_parse_error(req, "response_failed");
    throw pcp::api::RequestSendFailed(e, /*can_retry=*/true);
  }

  std::size_t length = 0;
  if (!multipart_response.url.has_value() || multipart_response.url->empty()) {
    if (!multipart_response.length.has_value()) {
      throw std::logic_error("MultipartResponse missing file length");
    }
    length = *multipart_response.length;
    if (multipart_response.content_type.has_value()) {
      headers["Content-Type"] = {*multipart_response.content_type};
    }
    if (multipart_response.disposition.has_value()) {
      headers["Content-Disposition"] = {*multipart_response.disposition};
    }
  } else {
    fed_client_logger()->infof(
        "{%s} [%s] File download redirected, now downloading from: %s",
        req.txn_id.c_str(),
        req.destination.c_str(),
        multipart_response.url->c_str());
    const GetFileResult redirected =
        simple_http_client_->get_file(*multipart_response.url, output_stream, max_size);
    length = redirected.length;
    headers = redirected.headers;
  }

  fed_client_logger()->infof(
      "{%s} [%s] Completed: %d %s [%zu bytes] %s %s",
      req.txn_id.c_str(),
      req.destination.c_str(),
      response.code,
      response.phrase.c_str(),
      length,
      req.method.c_str(),
      req.uri.c_str());

  if (!response.length.has_value()) {
    download_ratelimiter.record_action(
        std::nullopt, ip_address, static_cast<std::int64_t>(length));
  }

  return FederationMultipartFileResult{
      length, std::move(headers), std::move(multipart_response.json)};
}

}  // namespace pcp::http
