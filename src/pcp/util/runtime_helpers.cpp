#include "pcp/util/runtime_helpers.hpp"

#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdio>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <sstream>

namespace pcp::util {

// ============================================================================
// Часть 1: IpAddress, IpNetwork, IpSet и GaiResolver
// ============================================================================

namespace {

std::uint32_t read_be32(const std::uint8_t* p) noexcept {
  return (static_cast<std::uint32_t>(p[0]) << 24) |
         (static_cast<std::uint32_t>(p[1]) << 16) |
         (static_cast<std::uint32_t>(p[2]) << 8) |
         static_cast<std::uint32_t>(p[3]);
}

void write_be32(std::uint8_t* p, std::uint32_t v) noexcept {
  p[0] = static_cast<std::uint8_t>((v >> 24) & 0xFFU);
  p[1] = static_cast<std::uint8_t>((v >> 16) & 0xFFU);
  p[2] = static_cast<std::uint8_t>((v >> 8) & 0xFFU);
  p[3] = static_cast<std::uint8_t>(v & 0xFFU);
}

std::string trim_ascii(std::string_view s) {
  std::size_t start = 0;
  while (start < s.size() &&
         std::isspace(static_cast<unsigned char>(s[start]))) {
    ++start;
  }
  std::size_t end = s.size();
  while (end > start &&
         std::isspace(static_cast<unsigned char>(s[end - 1]))) {
    --end;
  }
  return std::string(s.substr(start, end - start));
}

}  // namespace

std::optional<IpAddress> IpAddress::parse(std::string_view text) noexcept {
  if (text.empty()) {
    return std::nullopt;
  }

  // Снимаем квадратные скобки для IPv6-литералов вроде "[::1]".
  if (text.size() >= 2 && text.front() == '[' && text.back() == ']') {
    text = text.substr(1, text.size() - 2);
  }
  if (text.empty() || text.find('\0') != std::string_view::npos) {
    return std::nullopt;
  }

  // Разбираем возможный суффикс зоны IPv6 (например, "fe80::1%eth0").
  std::uint32_t scope_id = 0;
  std::string_view addr_part = text;
  const std::size_t pct = text.find('%');
  if (pct != std::string_view::npos) {
    addr_part = text.substr(0, pct);
    const std::string_view zone = text.substr(pct + 1);
    if (zone.empty()) {
      return std::nullopt;
    }
    std::uint32_t num_scope = 0;
    const auto [ptr, ec] =
        std::from_chars(zone.data(), zone.data() + zone.size(), num_scope);
    if (ec == std::errc{} && ptr == zone.data() + zone.size()) {
      scope_id = num_scope;
    } else if (zone.size() < IF_NAMESIZE) {
      char zone_buf[IF_NAMESIZE];
      std::memcpy(zone_buf, zone.data(), zone.size());
      zone_buf[zone.size()] = '\0';
      scope_id = ::if_nametoindex(zone_buf);
    } else {
      return std::nullopt;
    }
  }

  if (addr_part.empty() || addr_part.size() >= INET6_ADDRSTRLEN) {
    return std::nullopt;
  }
  char addr_buf[INET6_ADDRSTRLEN];
  std::memcpy(addr_buf, addr_part.data(), addr_part.size());
  addr_buf[addr_part.size()] = '\0';

  if (pct == std::string_view::npos) {
    ::in_addr v4{};
    if (::inet_pton(AF_INET, addr_buf, &v4) == 1) {
      IpAddress out;
      out.version_ = IpVersion::V4;
      std::memcpy(out.bytes_.data(), &v4.s_addr, 4);
      return out;
    }
  }

  ::in6_addr v6{};
  if (::inet_pton(AF_INET6, addr_buf, &v6) == 1) {
    IpAddress out;
    out.version_ = IpVersion::V6;
    std::memcpy(out.bytes_.data(), &v6.s6_addr, 16);
    out.scope_id_ = scope_id;
    return out;
  }

  return std::nullopt;
}

IpAddress IpAddress::from_string(std::string_view text) {
  auto parsed = parse(text);
  if (!parsed.has_value()) {
    throw std::invalid_argument("Invalid IP address: " + std::string(text));
  }
  return *parsed;
}

IpAddress IpAddress::from_ipv4(std::uint32_t host_order_addr) noexcept {
  IpAddress out;
  out.version_ = IpVersion::V4;
  write_be32(out.bytes_.data(), host_order_addr);
  return out;
}

IpAddress IpAddress::from_ipv4_bytes(std::array<std::uint8_t, 4> bytes) noexcept {
  IpAddress out;
  out.version_ = IpVersion::V4;
  std::memcpy(out.bytes_.data(), bytes.data(), 4);
  return out;
}

IpAddress IpAddress::from_ipv6_bytes(std::array<std::uint8_t, 16> bytes,
                                     std::uint32_t scope_id) noexcept {
  IpAddress out;
  out.version_ = IpVersion::V6;
  out.bytes_ = bytes;
  out.scope_id_ = scope_id;
  return out;
}

std::optional<IpAddress> IpAddress::from_sockaddr(const ::sockaddr* sa) noexcept {
  if (sa == nullptr) {
    return std::nullopt;
  }
  if (sa->sa_family == AF_INET) {
    const auto* sin = reinterpret_cast<const ::sockaddr_in*>(sa);
    IpAddress out;
    out.version_ = IpVersion::V4;
    std::memcpy(out.bytes_.data(), &sin->sin_addr.s_addr, 4);
    return out;
  }
  if (sa->sa_family == AF_INET6) {
    const auto* sin6 = reinterpret_cast<const ::sockaddr_in6*>(sa);
    IpAddress out;
    out.version_ = IpVersion::V6;
    std::memcpy(out.bytes_.data(), &sin6->sin6_addr.s6_addr, 16);
    out.scope_id_ = sin6->sin6_scope_id;
    return out;
  }
  return std::nullopt;
}

std::uint32_t IpAddress::ipv4_uint32() const noexcept {
  if (version_ != IpVersion::V4) {
    return 0;
  }
  return read_be32(bytes_.data());
}

bool IpAddress::is_ipv4_mapped() const noexcept {
  if (version_ != IpVersion::V6) {
    return false;
  }
  for (std::size_t i = 0; i < 10; ++i) {
    if (bytes_[i] != 0) {
      return false;
    }
  }
  return bytes_[10] == 0xFFU && bytes_[11] == 0xFFU;
}

std::optional<IpAddress> IpAddress::unmap_ipv4() const noexcept {
  if (!is_ipv4_mapped()) {
    return std::nullopt;
  }
  return from_ipv4_bytes({bytes_[12], bytes_[13], bytes_[14], bytes_[15]});
}

bool IpAddress::is_loopback() const noexcept {
  if (version_ == IpVersion::V4) {
    return bytes_[0] == 127;
  }
  for (std::size_t i = 0; i < 15; ++i) {
    if (bytes_[i] != 0) {
      return false;
    }
  }
  return bytes_[15] == 1;
}

bool IpAddress::is_unspecified() const noexcept {
  const std::size_t n = version_ == IpVersion::V4 ? 4 : 16;
  for (std::size_t i = 0; i < n; ++i) {
    if (bytes_[i] != 0) {
      return false;
    }
  }
  return true;
}

bool IpAddress::is_link_local() const noexcept {
  if (version_ == IpVersion::V4) {
    return bytes_[0] == 169 && bytes_[1] == 254;
  }
  return bytes_[0] == 0xFEU && (bytes_[1] & 0xC0U) == 0x80U;
}

bool IpAddress::is_multicast() const noexcept {
  if (version_ == IpVersion::V4) {
    return (bytes_[0] & 0xF0U) == 0xE0U;
  }
  return bytes_[0] == 0xFFU;
}

bool IpAddress::is_private() const noexcept {
  if (version_ == IpVersion::V4) {
    return bytes_[0] == 10 ||
           (bytes_[0] == 172 && bytes_[1] >= 16 && bytes_[1] <= 31) ||
           (bytes_[0] == 192 && bytes_[1] == 168) ||
           (bytes_[0] == 100 && (bytes_[1] & 0xC0U) == 64);
  }
  // fc00::/7 (Unique Local Address)
  return (bytes_[0] & 0xFEU) == 0xFCU;
}

bool IpAddress::is_global() const noexcept {
  if (is_ipv4_mapped()) {
    auto v4 = unmap_ipv4();
    return v4.has_value() && v4->is_global();
  }
  return !is_loopback() && !is_private() && !is_link_local() &&
         !is_multicast() && !is_unspecified();
}

std::string IpAddress::to_string() const {
  char buf[INET6_ADDRSTRLEN] = {};
  if (version_ == IpVersion::V4) {
    ::in_addr v4{};
    std::memcpy(&v4.s_addr, bytes_.data(), 4);
    if (::inet_ntop(AF_INET, &v4, buf, sizeof(buf)) != nullptr) {
      return std::string(buf);
    }
    return "0.0.0.0";
  }
  ::in6_addr v6{};
  std::memcpy(&v6.s6_addr, bytes_.data(), 16);
  if (::inet_ntop(AF_INET6, &v6, buf, sizeof(buf)) != nullptr) {
    return std::string(buf);
  }
  return "::";
}

bool IpAddress::operator==(const IpAddress& other) const noexcept {
  if (version_ != other.version_) {
    return false;
  }
  const std::size_t n = version_ == IpVersion::V4 ? 4 : 16;
  return std::memcmp(bytes_.data(), other.bytes_.data(), n) == 0;
}

std::strong_ordering IpAddress::operator<=>(const IpAddress& other) const noexcept {
  if (version_ != other.version_) {
    return static_cast<std::uint8_t>(version_) <=>
           static_cast<std::uint8_t>(other.version_);
  }
  const std::size_t n = version_ == IpVersion::V4 ? 4 : 16;
  const int cmp = std::memcmp(bytes_.data(), other.bytes_.data(), n);
  if (cmp < 0) {
    return std::strong_ordering::less;
  }
  if (cmp > 0) {
    return std::strong_ordering::greater;
  }
  return std::strong_ordering::equal;
}

// ============================================================================
// IpNetwork и IpSet
// ============================================================================

IpNetwork::IpNetwork(const IpAddress& address, std::uint8_t prefix_length)
    : prefix_length_(prefix_length) {
  const std::uint8_t max_bits = address.is_ipv4() ? 32 : 128;
  if (prefix_length > max_bits) {
    throw std::invalid_argument("CIDR prefix length out of range");
  }

  auto bytes = address.raw_bytes();
  const std::size_t total_bytes = address.is_ipv4() ? 4 : 16;
  const std::size_t full_bytes = prefix_length / 8;
  const std::size_t rem_bits = prefix_length % 8;

  if (full_bytes < total_bytes) {
    if (rem_bits > 0) {
      const std::uint8_t mask =
          static_cast<std::uint8_t>(0xFFU << (8U - rem_bits));
      bytes[full_bytes] &= mask;
      for (std::size_t i = full_bytes + 1; i < total_bytes; ++i) {
        bytes[i] = 0;
      }
    } else {
      for (std::size_t i = full_bytes; i < total_bytes; ++i) {
        bytes[i] = 0;
      }
    }
  }

  if (address.is_ipv4()) {
    network_ = IpAddress::from_ipv4_bytes({bytes[0], bytes[1], bytes[2], bytes[3]});
  } else {
    network_ = IpAddress::from_ipv6_bytes(bytes, 0);
  }
}

std::optional<IpNetwork> IpNetwork::parse(std::string_view cidr) noexcept {
  const std::size_t slash = cidr.find('/');
  if (slash == std::string_view::npos) {
    auto addr = IpAddress::parse(cidr);
    if (!addr.has_value()) {
      return std::nullopt;
    }
    return IpNetwork(*addr, addr->is_ipv4() ? 32 : 128);
  }

  const std::string_view addr_part = cidr.substr(0, slash);
  const std::string_view prefix_part = cidr.substr(slash + 1);
  if (prefix_part.empty()) {
    return std::nullopt;
  }

  auto addr = IpAddress::parse(addr_part);
  if (!addr.has_value()) {
    return std::nullopt;
  }

  unsigned int prefix = 0;
  const auto [ptr, ec] = std::from_chars(
      prefix_part.data(), prefix_part.data() + prefix_part.size(), prefix);
  if (ec != std::errc{} || ptr != prefix_part.data() + prefix_part.size()) {
    return std::nullopt;
  }

  const unsigned int max_bits = addr->is_ipv4() ? 32U : 128U;
  if (prefix > max_bits) {
    return std::nullopt;
  }
  return IpNetwork(*addr, static_cast<std::uint8_t>(prefix));
}

IpNetwork IpNetwork::from_string(std::string_view cidr) {
  auto net = parse(cidr);
  if (!net.has_value()) {
    throw std::invalid_argument("Invalid CIDR network: " + std::string(cidr));
  }
  return *net;
}

bool IpNetwork::contains(const IpAddress& addr,
                         bool match_ipv4_mapped) const noexcept {
  if (addr.version() != network_.version()) {
    if (match_ipv4_mapped && network_.is_ipv4() && addr.is_ipv4_mapped()) {
      auto unmapped = addr.unmap_ipv4();
      return unmapped.has_value() && contains(*unmapped, false);
    }
    return false;
  }

  const auto& net_bytes = network_.raw_bytes();
  const auto& addr_bytes = addr.raw_bytes();
  const std::size_t full_bytes = prefix_length_ / 8;
  const std::size_t rem_bits = prefix_length_ % 8;

  if (full_bytes > 0 &&
      std::memcmp(net_bytes.data(), addr_bytes.data(), full_bytes) != 0) {
    return false;
  }
  if (rem_bits > 0) {
    const std::uint8_t mask =
        static_cast<std::uint8_t>(0xFFU << (8U - rem_bits));
    if ((net_bytes[full_bytes] & mask) != (addr_bytes[full_bytes] & mask)) {
      return false;
    }
  }
  return true;
}

bool IpNetwork::overlaps(const IpNetwork& other) const noexcept {
  if (version() != other.version()) {
    return false;
  }
  return contains(other.network_address()) || other.contains(network_address());
}

std::string IpNetwork::to_string() const {
  return network_.to_string() + "/" + std::to_string(prefix_length_);
}

IpSet::IpSet(std::vector<IpNetwork> networks) : networks_(std::move(networks)) {}

IpSet IpSet::from_cidrs(const std::vector<std::string>& cidrs) {
  IpSet set;
  for (const auto& c : cidrs) {
    set.add(c);
  }
  return set;
}

IpSet IpSet::default_private_networks() {
  static const std::vector<std::string> kDefaults = {
      "0.0.0.0/8",
      "10.0.0.0/8",
      "100.64.0.0/10",
      "127.0.0.0/8",
      "169.254.0.0/16",
      "172.16.0.0/12",
      "192.0.0.0/24",
      "192.0.2.0/24",
      "192.88.99.0/24",
      "192.168.0.0/16",
      "198.18.0.0/15",
      "198.51.100.0/24",
      "203.0.113.0/24",
      "224.0.0.0/4",
      "240.0.0.0/4",
      "::/128",
      "::1/128",
      "::ffff:0:0/96",
      "100::/64",
      "2001:db8::/32",
      "fc00::/7",
      "fe80::/10",
      "fec0::/10",
      "ff00::/8",
  };
  return from_cidrs(kDefaults);
}

void IpSet::add(const IpNetwork& network) {
  if (std::find(networks_.begin(), networks_.end(), network) == networks_.end()) {
    networks_.push_back(network);
  }
}

void IpSet::add(std::string_view cidr) { add(IpNetwork::from_string(cidr)); }

void IpSet::remove(const IpNetwork& network) {
  networks_.erase(std::remove(networks_.begin(), networks_.end(), network),
                  networks_.end());
}

bool IpSet::contains(const IpAddress& addr,
                     bool check_ipv4_mapped) const noexcept {
  for (const auto& net : networks_) {
    if (net.contains(addr, check_ipv4_mapped)) {
      return true;
    }
  }
  return false;
}

bool IpSet::contains(std::string_view ip_str,
                     bool check_ipv4_mapped) const noexcept {
  auto parsed = IpAddress::parse(ip_str);
  return parsed.has_value() && contains(*parsed, check_ipv4_mapped);
}

bool is_ip_allowed(const IpAddress& addr,
                   const IpSet& blacklist,
                   const IpSet& whitelist) noexcept {
  if (whitelist.contains(addr, true)) {
    return true;
  }
  return !blacklist.contains(addr, true);
}

// ============================================================================
// GaiResolver (synapse/util/gai_resolver.py)
// ============================================================================

[[noreturn]] void HostResolution::cancel() {
  throw std::logic_error("NotImplementedError: HostResolution::cancel is not supported");
}

GaiResolver::GaiResolver(GetAddrInfoFunc custom_getaddrinfo)
    : getaddrinfo_(custom_getaddrinfo ? std::move(custom_getaddrinfo)
                                      : &GaiResolver::system_getaddrinfo) {}

std::vector<ResolvedAddress> GaiResolver::system_getaddrinfo(
    const std::string& host_name,
    std::uint16_t port_number,
    int address_family,
    int socket_type) {
  ::addrinfo hints{};
  hints.ai_family = address_family;
  hints.ai_socktype = socket_type;

  const std::string port_str =
      port_number == 0 ? std::string() : std::to_string(port_number);
  ::addrinfo* res = nullptr;
  const int rc = ::getaddrinfo(host_name.c_str(),
                               port_str.empty() ? nullptr : port_str.c_str(),
                               &hints,
                               &res);
  if (rc != 0 || res == nullptr) {
    // Поведение gai_resolver.py: при gaierror возвращаем пустой список.
    return {};
  }

  struct AddrInfoGuard {
    ::addrinfo* ptr;
    ~AddrInfoGuard() { ::freeaddrinfo(ptr); }
  } guard{res};

  std::vector<ResolvedAddress> results;
  for (::addrinfo* cur = res; cur != nullptr; cur = cur->ai_next) {
    if (cur->ai_addr == nullptr) {
      continue;
    }
    const TransportSemantics sem = cur->ai_socktype == SOCK_DGRAM
                                       ? TransportSemantics::UDP
                                       : TransportSemantics::TCP;
    if (cur->ai_family == AF_INET) {
      const auto* sin = reinterpret_cast<const ::sockaddr_in*>(cur->ai_addr);
      auto ip = IpAddress::from_sockaddr(cur->ai_addr);
      if (ip.has_value()) {
        results.push_back(ResolvedAddress{
            AddressType::IPv4,
            sem,
            *ip,
            ntohs(sin->sin_port),
            0,
            0,
        });
      }
    } else if (cur->ai_family == AF_INET6) {
      const auto* sin6 = reinterpret_cast<const ::sockaddr_in6*>(cur->ai_addr);
      auto ip = IpAddress::from_sockaddr(cur->ai_addr);
      if (ip.has_value()) {
        results.push_back(ResolvedAddress{
            AddressType::IPv6,
            sem,
            *ip,
            ntohs(sin6->sin6_port),
            sin6->sin6_flowinfo,
            sin6->sin6_scope_id,
        });
      }
    }
  }
  return results;
}

std::vector<ResolvedAddress> GaiResolver::resolve_sync(
    const std::string& host_name,
    std::uint16_t port_number,
    const std::optional<std::vector<AddressType>>& address_types,
    TransportSemantics transport) const {
  int family = AF_UNSPEC;
  if (address_types.has_value() && !address_types->empty()) {
    bool want_v4 = false;
    bool want_v6 = false;
    for (AddressType t : *address_types) {
      if (t == AddressType::IPv4) {
        want_v4 = true;
      } else if (t == AddressType::IPv6) {
        want_v6 = true;
      }
    }
    if (want_v4 && !want_v6) {
      family = AF_INET;
    } else if (want_v6 && !want_v4) {
      family = AF_INET6;
    } else {
      family = AF_UNSPEC;
    }
  }

  const int sock_type =
      transport == TransportSemantics::UDP ? SOCK_DGRAM : SOCK_STREAM;

  try {
    return getaddrinfo_(host_name, port_number, family, sock_type);
  } catch (...) {
    return {};
  }
}

std::future<HostResolution> GaiResolver::resolve_host_name(
    ResolutionReceiver& receiver,
    const std::string& host_name,
    std::uint16_t port_number,
    const std::optional<std::vector<AddressType>>& address_types,
    TransportSemantics transport) const {
  HostResolution resolution(host_name);
  receiver.resolution_began(resolution);

  auto gai_fn = getaddrinfo_;
  return std::async(
      std::launch::async,
      [&receiver, host_name, port_number, address_types, transport,
       gai_fn = std::move(gai_fn), resolution = std::move(resolution)]() mutable {
        GaiResolver local_resolver(gai_fn);
        const auto addresses = local_resolver.resolve_sync(
            host_name, port_number, address_types, transport);
        for (const auto& addr : addresses) {
          receiver.address_resolved(addr);
        }
        receiver.resolution_complete();
        return resolution;
      });
}

// ============================================================================
// Часть 2: BackgroundFileConsumer / FileConsumer (synapse/util/file_consumer.py)
// ============================================================================

BackgroundFileConsumer::BackgroundFileConsumer(
    std::shared_ptr<std::ostream> stream,
    std::function<void()> close_callback,
    ThreadDispatcher call_from_thread)
    : stream_(std::move(stream)),
      close_callback_(std::move(close_callback)),
      call_from_thread_(std::move(call_from_thread)) {
  if (!stream_) {
    throw std::invalid_argument("BackgroundFileConsumer stream cannot be null");
  }
}

BackgroundFileConsumer::BackgroundFileConsumer(
    const std::filesystem::path& file_path,
    ThreadDispatcher call_from_thread)
    : call_from_thread_(std::move(call_from_thread)) {
  auto ofs = std::make_shared<std::ofstream>(
      file_path, std::ios::binary | std::ios::trunc);
  if (!ofs->is_open()) {
    throw std::runtime_error("Failed to open file for writing: " +
                             file_path.string());
  }
  stream_ = ofs;
  close_callback_ = [ofs]() {
    if (ofs->is_open()) {
      ofs->flush();
      ofs->close();
    }
  };
}

BackgroundFileConsumer::~BackgroundFileConsumer() {
  if (started_.load(std::memory_order_acquire) &&
      !finished_.load(std::memory_order_acquire)) {
    unregister_producer();
  }
  if (writer_thread_.joinable()) {
    writer_thread_.join();
  }
}

void BackgroundFileConsumer::dispatch_to_caller(std::function<void()> fn) {
  if (!fn) {
    return;
  }
  if (call_from_thread_) {
    call_from_thread_(std::move(fn));
  } else {
    fn();
  }
}

void BackgroundFileConsumer::register_producer(std::shared_ptr<Producer> producer,
                                               bool streaming) {
  if (!producer) {
    throw std::invalid_argument("Producer cannot be null");
  }
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (producer_ != nullptr || started_.load(std::memory_order_acquire)) {
      throw std::logic_error("registerProducer called twice");
    }
    producer_ = producer;
    streaming_ = streaming;
    started_.store(true, std::memory_order_release);
  }

  writer_thread_ = std::thread([this]() { writer_loop(); });

  if (!streaming) {
    producer->resume_producing();
  }
}

void BackgroundFileConsumer::unregister_producer() {
  {
    std::lock_guard<std::mutex> lock(mutex_);
    producer_.reset();
    if (!finished_.load(std::memory_order_acquire)) {
      bytes_queue_.push_back(std::nullopt);
    }
  }
  cv_.notify_all();
}

void BackgroundFileConsumer::write(std::vector<std::uint8_t> data) {
  std::shared_ptr<Producer> to_pause;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (write_exception_) {
      std::rethrow_exception(write_exception_);
    }
    if (finished_.load(std::memory_order_acquire)) {
      throw std::runtime_error("consumer has closed");
    }

    bytes_queue_.push_back(std::move(data));
    if (streaming_ && bytes_queue_.size() >= PAUSE_ON_QUEUE_SIZE &&
        !paused_producer_ && producer_) {
      paused_producer_ = true;
      to_pause = producer_;
    }
  }
  cv_.notify_one();

  if (to_pause) {
    to_pause->pause_producing();
  }
}

void BackgroundFileConsumer::write(std::string_view data) {
  std::vector<std::uint8_t> bytes(
      reinterpret_cast<const std::uint8_t*>(data.data()),
      reinterpret_cast<const std::uint8_t*>(data.data()) + data.size());
  write(std::move(bytes));
}

void BackgroundFileConsumer::resume_paused_producer() {
  std::shared_ptr<Producer> prod;
  {
    std::lock_guard<std::mutex> lock(mutex_);
    if (paused_producer_ && producer_) {
      paused_producer_ = false;
      prod = producer_;
    }
  }
  if (prod) {
    prod->resume_producing();
  }
}

void BackgroundFileConsumer::writer_loop() {
  try {
    while (true) {
      std::optional<std::vector<std::uint8_t>> chunk;
      bool should_resume_push = false;
      std::shared_ptr<Producer> pull_producer;

      {
        std::unique_lock<std::mutex> lock(mutex_);
        if (producer_ && paused_producer_ &&
            bytes_queue_.size() <= RESUME_ON_QUEUE_SIZE) {
          should_resume_push = true;
        }

        if (!producer_ && bytes_queue_.empty()) {
          break;
        }

        if (bytes_queue_.empty()) {
          cv_.wait(lock, [&] { return !bytes_queue_.empty() || !producer_; });
          if (!producer_ && bytes_queue_.empty()) {
            break;
          }
        }

        chunk = std::move(bytes_queue_.front());
        bytes_queue_.pop_front();

        if (!streaming_ && producer_) {
          pull_producer = producer_;
        }
      }

      if (should_resume_push) {
        dispatch_to_caller([this]() { resume_paused_producer(); });
      }

      if (chunk.has_value() && !chunk->empty()) {
        stream_->write(reinterpret_cast<const char*>(chunk->data()),
                       static_cast<std::streamsize>(chunk->size()));
        if (!(*stream_)) {
          throw std::ios_base::failure("BackgroundFileConsumer failed writing to stream");
        }
        bytes_written_.fetch_add(chunk->size(), std::memory_order_relaxed);
      }

      if (pull_producer) {
        dispatch_to_caller([pull_producer]() { pull_producer->resume_producing(); });
      }
    }
  } catch (...) {
    std::lock_guard<std::mutex> lock(mutex_);
    write_exception_ = std::current_exception();
  }

  try {
    if (stream_) {
      stream_->flush();
    }
    if (close_callback_) {
      close_callback_();
    }
  } catch (...) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!write_exception_) {
      write_exception_ = std::current_exception();
    }
  }

  finished_.store(true, std::memory_order_release);
}

void BackgroundFileConsumer::wait() {
  if (writer_thread_.joinable()) {
    writer_thread_.join();
  }
  std::lock_guard<std::mutex> lock(mutex_);
  if (write_exception_) {
    std::rethrow_exception(write_exception_);
  }
}

// ============================================================================
// Часть 3: TemplateRenderer (synapse/util/templates.py + Jinja2/Mustache)
// ============================================================================

std::string html_escape(std::string_view input) {
  std::string out;
  out.reserve(input.size() + 16);
  for (char c : input) {
    switch (c) {
      case '&':
        out.append("&amp;");
        break;
      case '<':
        out.append("&lt;");
        break;
      case '>':
        out.append("&gt;");
        break;
      case '"':
        out.append("&quot;");
        break;
      case '\'':
        out.append("&#39;");
        break;
      default:
        out.push_back(c);
        break;
    }
  }
  return out;
}

std::string url_encode(std::string_view input) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  std::string out;
  out.reserve(input.size() * 3);
  for (unsigned char c : input) {
    if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
        (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~') {
      out.push_back(static_cast<char>(c));
    } else if (c == ' ') {
      out.push_back('+');
    } else {
      out.push_back('%');
      out.push_back(kHex[(c >> 4) & 0x0FU]);
      out.push_back(kHex[c & 0x0FU]);
    }
  }
  return out;
}

std::string format_ts_filter(std::int64_t timestamp_ms, const std::string& fmt) {
  const std::time_t secs = static_cast<std::time_t>(timestamp_ms / 1000);
  std::tm local_tm{};
  ::localtime_r(&secs, &local_tm);
  char buf[256];
  const std::size_t n = std::strftime(buf, sizeof(buf), fmt.c_str(), &local_tm);
  return std::string(buf, n);
}

std::string localpart_from_email_filter(std::string_view address) {
  const std::size_t at = address.rfind('@');
  if (at == std::string_view::npos) {
    return std::string(address);
  }
  return std::string(address.substr(0, at));
}

std::string mxc_to_http_filter(const std::optional<std::string>& public_baseurl,
                               std::string_view mxc_uri,
                               int width,
                               int height,
                               std::string_view resize_method) {
  if (!public_baseurl.has_value() || public_baseurl->empty()) {
    throw std::runtime_error(
        "public_baseurl must be set in the homeserver config to convert MXC URLs to HTTP URLs.");
  }
  if (!mxc_uri.starts_with("mxc://")) {
    return "";
  }

  std::string_view server_and_media_id = mxc_uri.substr(6);
  std::string fragment;
  const std::size_t hash = server_and_media_id.find('#');
  if (hash != std::string_view::npos) {
    fragment = std::string(server_and_media_id.substr(hash));
    server_and_media_id = server_and_media_id.substr(0, hash);
  }

  std::ostringstream oss;
  oss << *public_baseurl << "_matrix/media/v1/thumbnail/" << server_and_media_id
      << "?width=" << width << "&height=" << height
      << "&method=" << url_encode(resize_method) << fragment;
  return oss.str();
}

bool default_select_autoescape(
    const std::optional<std::string>& template_name) noexcept {
  if (!template_name.has_value()) {
    return false;
  }
  std::string lower;
  lower.reserve(template_name->size());
  for (char c : *template_name) {
    lower.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
  }
  return lower.ends_with(".html") || lower.ends_with(".htm") ||
         lower.ends_with(".xml");
}

namespace {

constexpr int MAX_TEMPLATE_DEPTH = 32;

std::string template_value_to_string(const TemplateValue& tv) {
  if (!tv.is_defined || tv.value.is_null()) {
    return "";
  }
  if (tv.value.is_string()) {
    return tv.value.get<std::string>();
  }
  if (tv.value.is_boolean()) {
    return tv.value.get<bool>() ? "True" : "False";
  }
  if (tv.value.is_number_integer()) {
    return std::to_string(tv.value.get<std::int64_t>());
  }
  if (tv.value.is_number_unsigned()) {
    return std::to_string(tv.value.get<std::uint64_t>());
  }
  if (tv.value.is_number_float()) {
    std::ostringstream oss;
    oss << tv.value.get<double>();
    return oss.str();
  }
  return tv.value.dump();
}

bool template_value_truthy(const TemplateValue& tv) {
  if (!tv.is_defined || tv.value.is_null()) {
    return false;
  }
  if (tv.value.is_boolean()) {
    return tv.value.get<bool>();
  }
  if (tv.value.is_number_integer()) {
    return tv.value.get<std::int64_t>() != 0;
  }
  if (tv.value.is_number_unsigned()) {
    return tv.value.get<std::uint64_t>() != 0;
  }
  if (tv.value.is_number_float()) {
    return tv.value.get<double>() != 0.0;
  }
  if (tv.value.is_string()) {
    return !tv.value.get<std::string>().empty();
  }
  if (tv.value.is_array() || tv.value.is_object()) {
    return !tv.value.empty();
  }
  return false;
}

double template_value_to_double(const TemplateValue& tv) {
  if (!tv.is_defined || tv.value.is_null()) {
    return 0.0;
  }
  if (tv.value.is_number()) {
    return tv.value.get<double>();
  }
  if (tv.value.is_boolean()) {
    return tv.value.get<bool>() ? 1.0 : 0.0;
  }
  if (tv.value.is_string()) {
    return std::stod(tv.value.get<std::string>());
  }
  return 0.0;
}

std::int64_t template_value_to_int(const TemplateValue& tv) {
  if (!tv.is_defined || tv.value.is_null()) {
    return 0;
  }
  if (tv.value.is_number_integer()) {
    return tv.value.get<std::int64_t>();
  }
  if (tv.value.is_number_unsigned()) {
    return static_cast<std::int64_t>(tv.value.get<std::uint64_t>());
  }
  if (tv.value.is_number_float()) {
    return static_cast<std::int64_t>(tv.value.get<double>());
  }
  if (tv.value.is_boolean()) {
    return tv.value.get<bool>() ? 1 : 0;
  }
  if (tv.value.is_string()) {
    return std::stoll(tv.value.get<std::string>());
  }
  return 0;
}

// Лексемы шаблона Jinja2/Mustache.
enum class TplTokenKind {
  Text,
  Var,
  Tag,
  MustacheSectionOpen,
  MustacheInvertedOpen,
  MustacheSectionClose,
};

struct TplToken {
  TplTokenKind kind = TplTokenKind::Text;
  std::string content;
};

void rtrim_in_place(std::string& s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
    s.pop_back();
  }
}

void ltrim_in_place(std::string& s) {
  std::size_t i = 0;
  while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) {
    ++i;
  }
  if (i > 0) {
    s.erase(0, i);
  }
}

std::vector<TplToken> tokenize_template(std::string_view src) {
  std::vector<TplToken> tokens;
  std::size_t pos = 0;
  bool trim_next_leading = false;

  auto push_text = [&](std::string text) {
    if (trim_next_leading) {
      ltrim_in_place(text);
      trim_next_leading = false;
    }
    if (!text.empty()) {
      tokens.push_back(TplToken{TplTokenKind::Text, std::move(text)});
    }
  };

  auto apply_left_trim = [&]() {
    if (!tokens.empty() && tokens.back().kind == TplTokenKind::Text) {
      rtrim_in_place(tokens.back().content);
      if (tokens.back().content.empty()) {
        tokens.pop_back();
      }
    }
  };

  while (pos < src.size()) {
    std::size_t next_open = src.find('{', pos);
    while (next_open != std::string_view::npos && next_open + 1 < src.size()) {
      const char ch = src[next_open + 1];
      if (ch == '{' || ch == '%' || ch == '#') {
        break;
      }
      next_open = src.find('{', next_open + 1);
    }

    if (next_open == std::string_view::npos || next_open + 1 >= src.size()) {
      push_text(std::string(src.substr(pos)));
      break;
    }

    if (next_open > pos) {
      push_text(std::string(src.substr(pos, next_open - pos)));
    }

    const char opener = src[next_open + 1];
    std::string_view closer = opener == '{' ? "}}" : (opener == '%' ? "%}" : "#}");
    const std::size_t close_pos = src.find(closer, next_open + 2);
    if (close_pos == std::string_view::npos) {
      throw TemplateError("Unclosed template tag");
    }

    std::string_view inner =
        src.substr(next_open + 2, close_pos - (next_open + 2));
    bool trim_left = false;
    bool trim_right = false;
    if (!inner.empty() && inner.front() == '-') {
      trim_left = true;
      inner.remove_prefix(1);
    }
    if (!inner.empty() && inner.back() == '-') {
      trim_right = true;
      inner.remove_suffix(1);
    }

    if (trim_left) {
      apply_left_trim();
    }
    trim_next_leading = trim_right;

    std::string body = trim_ascii(inner);
    pos = close_pos + 2;

    if (opener == '#') {
      continue;
    }

    if (opener == '{') {
      if (!body.empty() && body[0] == '#') {
        tokens.push_back(TplToken{TplTokenKind::MustacheSectionOpen,
                                  trim_ascii(std::string_view(body).substr(1))});
      } else if (!body.empty() && body[0] == '^') {
        tokens.push_back(TplToken{TplTokenKind::MustacheInvertedOpen,
                                  trim_ascii(std::string_view(body).substr(1))});
      } else if (!body.empty() && body[0] == '/') {
        tokens.push_back(TplToken{TplTokenKind::MustacheSectionClose,
                                  trim_ascii(std::string_view(body).substr(1))});
      } else {
        tokens.push_back(TplToken{TplTokenKind::Var, std::move(body)});
      }
      continue;
    }

    // Обработка {% raw %} ... {% endraw %}.
    if (body == "raw") {
      std::size_t end_tag_start = std::string_view::npos;
      std::size_t end_tag_end = std::string_view::npos;
      std::size_t scan = pos;
      while (scan < src.size()) {
        const std::size_t p = src.find("{%", scan);
        if (p == std::string_view::npos) {
          break;
        }
        const std::size_t q = src.find("%}", p + 2);
        if (q == std::string_view::npos) {
          break;
        }
        std::string_view tag_inner = src.substr(p + 2, q - (p + 2));
        bool tl = false;
        bool tr = false;
        if (!tag_inner.empty() && tag_inner.front() == '-') {
          tl = true;
          tag_inner.remove_prefix(1);
        }
        if (!tag_inner.empty() && tag_inner.back() == '-') {
          tr = true;
          tag_inner.remove_suffix(1);
        }
        if (trim_ascii(tag_inner) == "endraw") {
          end_tag_start = p;
          end_tag_end = q + 2;
          std::string raw_text(src.substr(pos, end_tag_start - pos));
          if (tl) {
            rtrim_in_place(raw_text);
          }
          push_text(std::move(raw_text));
          trim_next_leading = tr;
          pos = end_tag_end;
          break;
        }
        scan = q + 2;
      }
      if (end_tag_start == std::string_view::npos) {
        throw TemplateError("Unclosed {% raw %} block");
      }
      continue;
    }

    tokens.push_back(TplToken{TplTokenKind::Tag, std::move(body)});
  }

  return tokens;
}

// Абстрактное синтаксическое дерево шаблона.
struct TplNode {
  enum class Kind {
    Text,
    Output,
    If,
    For,
    Set,
    Include,
    Extends,
    Block,
    MustacheSection,
  };

  Kind kind = Kind::Text;
  std::string text;
  // Для If: ветви (условие, тело) + else_body.
  std::vector<std::pair<std::string, std::vector<TplNode>>> if_branches;
  std::vector<TplNode> else_body;
  // Для For: имена переменных цикла, выражение итерации, тело, else_body.
  std::vector<std::string> for_vars;
  std::string for_iterable_expr;
  std::vector<TplNode> body;
  // Для Set: имя переменной и выражение значения.
  std::string set_var;
  std::string set_expr;
  // Для Block / Extends / Include / MustacheSection.
  std::string name;
  bool inverted = false;
};

struct ParseCursor {
  const std::vector<TplToken>& tokens;
  std::size_t index = 0;

  bool eof() const noexcept { return index >= tokens.size(); }
  const TplToken& peek() const { return tokens[index]; }
  const TplToken& next() { return tokens[index++]; }
};

std::vector<TplNode> parse_nodes(ParseCursor& cur,
                                 const std::vector<std::string>& stop_tags,
                                 const std::optional<std::string>& stop_mustache = std::nullopt);

bool starts_with_keyword(std::string_view s, std::string_view kw) {
  if (!s.starts_with(kw)) {
    return false;
  }
  if (s.size() == kw.size()) {
    return true;
  }
  const unsigned char next = static_cast<unsigned char>(s[kw.size()]);
  return std::isspace(next) != 0 || next == '(' || next == '"' || next == '\'';
}

std::vector<TplNode> parse_nodes(ParseCursor& cur,
                                 const std::vector<std::string>& stop_tags,
                                 const std::optional<std::string>& stop_mustache) {
  std::vector<TplNode> nodes;

  while (!cur.eof()) {
    const TplToken& tok = cur.peek();
    if (tok.kind == TplTokenKind::Text) {
      TplNode n;
      n.kind = TplNode::Kind::Text;
      n.text = tok.content;
      nodes.push_back(std::move(n));
      cur.next();
      continue;
    }
    if (tok.kind == TplTokenKind::Var) {
      TplNode n;
      n.kind = TplNode::Kind::Output;
      n.text = tok.content;
      nodes.push_back(std::move(n));
      cur.next();
      continue;
    }
    if (tok.kind == TplTokenKind::MustacheSectionClose) {
      if (stop_mustache.has_value() && tok.content == *stop_mustache) {
        return nodes;
      }
      throw TemplateError("Unexpected Mustache closing tag {{/" + tok.content + "}}");
    }
    if (tok.kind == TplTokenKind::MustacheSectionOpen ||
        tok.kind == TplTokenKind::MustacheInvertedOpen) {
      TplNode n;
      n.kind = TplNode::Kind::MustacheSection;
      n.name = tok.content;
      n.inverted = (tok.kind == TplTokenKind::MustacheInvertedOpen);
      cur.next();
      n.body = parse_nodes(cur, {}, n.name);
      if (cur.eof() || cur.peek().kind != TplTokenKind::MustacheSectionClose ||
          cur.peek().content != n.name) {
        throw TemplateError("Unclosed Mustache section " + n.name);
      }
      cur.next();
      nodes.push_back(std::move(n));
      continue;
    }

    // Тег {% ... %}.
    const std::string& tag = tok.content;
    for (const auto& stop : stop_tags) {
      if (starts_with_keyword(tag, stop)) {
        return nodes;
      }
    }

    if (starts_with_keyword(tag, "if")) {
      TplNode n;
      n.kind = TplNode::Kind::If;
      std::string cond = trim_ascii(std::string_view(tag).substr(2));
      cur.next();
      auto branch_body = parse_nodes(cur, {"elif", "else", "endif"});
      n.if_branches.emplace_back(std::move(cond), std::move(branch_body));

      while (!cur.eof() && cur.peek().kind == TplTokenKind::Tag &&
             starts_with_keyword(cur.peek().content, "elif")) {
        std::string elif_cond =
            trim_ascii(std::string_view(cur.peek().content).substr(4));
        cur.next();
        auto elif_body = parse_nodes(cur, {"elif", "else", "endif"});
        n.if_branches.emplace_back(std::move(elif_cond), std::move(elif_body));
      }

      if (!cur.eof() && cur.peek().kind == TplTokenKind::Tag &&
          starts_with_keyword(cur.peek().content, "else")) {
        cur.next();
        n.else_body = parse_nodes(cur, {"endif"});
      }

      if (cur.eof() || cur.peek().kind != TplTokenKind::Tag ||
          !starts_with_keyword(cur.peek().content, "endif")) {
        throw TemplateError("Unclosed {% if %} block");
      }
      cur.next();
      nodes.push_back(std::move(n));
      continue;
    }

    if (starts_with_keyword(tag, "for")) {
      std::string rest = trim_ascii(std::string_view(tag).substr(3));
      const std::size_t in_pos = rest.find(" in ");
      if (in_pos == std::string::npos) {
        throw TemplateError("Invalid {% for %} syntax: " + tag);
      }
      TplNode n;
      n.kind = TplNode::Kind::For;
      const std::string vars_part = trim_ascii(std::string_view(rest).substr(0, in_pos));
      std::size_t vp = 0;
      while (vp < vars_part.size()) {
        std::size_t comma = vars_part.find(',', vp);
        if (comma == std::string::npos) {
          n.for_vars.push_back(trim_ascii(std::string_view(vars_part).substr(vp)));
          break;
        }
        n.for_vars.push_back(
            trim_ascii(std::string_view(vars_part).substr(vp, comma - vp)));
        vp = comma + 1;
      }
      n.for_iterable_expr = trim_ascii(std::string_view(rest).substr(in_pos + 4));
      cur.next();
      n.body = parse_nodes(cur, {"else", "endfor"});
      if (!cur.eof() && cur.peek().kind == TplTokenKind::Tag &&
          starts_with_keyword(cur.peek().content, "else")) {
        cur.next();
        n.else_body = parse_nodes(cur, {"endfor"});
      }
      if (cur.eof() || cur.peek().kind != TplTokenKind::Tag ||
          !starts_with_keyword(cur.peek().content, "endfor")) {
        throw TemplateError("Unclosed {% for %} block");
      }
      cur.next();
      nodes.push_back(std::move(n));
      continue;
    }

    if (starts_with_keyword(tag, "set")) {
      std::string rest = trim_ascii(std::string_view(tag).substr(3));
      const std::size_t eq = rest.find('=');
      if (eq == std::string::npos) {
        throw TemplateError("Invalid {% set %} syntax: " + tag);
      }
      TplNode n;
      n.kind = TplNode::Kind::Set;
      n.set_var = trim_ascii(std::string_view(rest).substr(0, eq));
      n.set_expr = trim_ascii(std::string_view(rest).substr(eq + 1));
      cur.next();
      nodes.push_back(std::move(n));
      continue;
    }

    if (starts_with_keyword(tag, "include")) {
      TplNode n;
      n.kind = TplNode::Kind::Include;
      n.text = trim_ascii(std::string_view(tag).substr(7));
      cur.next();
      nodes.push_back(std::move(n));
      continue;
    }

    if (starts_with_keyword(tag, "extends")) {
      TplNode n;
      n.kind = TplNode::Kind::Extends;
      n.text = trim_ascii(std::string_view(tag).substr(7));
      cur.next();
      nodes.push_back(std::move(n));
      continue;
    }

    if (starts_with_keyword(tag, "block")) {
      TplNode n;
      n.kind = TplNode::Kind::Block;
      n.name = trim_ascii(std::string_view(tag).substr(5));
      cur.next();
      n.body = parse_nodes(cur, {"endblock"});
      if (cur.eof() || cur.peek().kind != TplTokenKind::Tag ||
          !starts_with_keyword(cur.peek().content, "endblock")) {
        throw TemplateError("Unclosed {% block " + n.name + " %}");
      }
      cur.next();
      nodes.push_back(std::move(n));
      continue;
    }

    throw TemplateError("Unknown or unexpected template tag: {% " + tag + " %}");
  }

  return nodes;
}

// Стек областей видимости переменных шаблона.
class EvalScope {
 public:
  EvalScope(const std::unordered_map<std::string, pcp::Json>& globals,
            const pcp::Json& context) {
    frames_.push_back(pcp::Json::object());
    for (const auto& kv : globals) {
      frames_.back()[kv.first] = kv.second;
    }
    if (context.is_object()) {
      frames_.push_back(context);
    } else {
      frames_.push_back(pcp::Json::object());
    }
  }

  void push_frame() { frames_.push_back(pcp::Json::object()); }
  void pop_frame() {
    if (frames_.size() > 1) {
      frames_.pop_back();
    }
  }

  void set_local(const std::string& name, pcp::Json val) {
    frames_.back()[name] = std::move(val);
  }

  TemplateValue lookup(const std::string& name) const {
    for (auto it = frames_.rbegin(); it != frames_.rend(); ++it) {
      auto fit = it->find(name);
      if (fit != it->end()) {
        return TemplateValue::from_json(*fit, false);
      }
    }
    return TemplateValue::undefined();
  }

 private:
  std::vector<pcp::Json> frames_;
};

// Рекурсивный вычислитель выражений Jinja2.
class ExprEvaluator {
 public:
  ExprEvaluator(std::string_view expr,
                const EvalScope& scope,
                const std::unordered_map<std::string, TemplateRenderer::FilterFunc>& filters,
                std::function<TemplateValue()> super_fn = {})
      : src_(expr),
        scope_(scope),
        filters_(filters),
        super_fn_(std::move(super_fn)) {}

  TemplateValue evaluate() {
    TemplateValue val = parse_ternary();
    skip_ws();
    if (pos_ != src_.size()) {
      throw TemplateError("Unexpected trailing token in expression: " +
                          std::string(src_.substr(pos_)));
    }
    return val;
  }

 private:
  void skip_ws() {
    while (pos_ < src_.size() &&
           std::isspace(static_cast<unsigned char>(src_[pos_]))) {
      ++pos_;
    }
  }

  bool match_str(std::string_view s) {
    skip_ws();
    if (src_.substr(pos_).starts_with(s)) {
      pos_ += s.size();
      return true;
    }
    return false;
  }

  bool peek_word(std::string_view word) {
    skip_ws();
    if (!src_.substr(pos_).starts_with(word)) {
      return false;
    }
    const std::size_t after = pos_ + word.size();
    if (after < src_.size()) {
      const unsigned char c = static_cast<unsigned char>(src_[after]);
      if (std::isalnum(c) || c == '_') {
        return false;
      }
    }
    return true;
  }

  bool match_word(std::string_view word) {
    if (peek_word(word)) {
      pos_ += word.size();
      return true;
    }
    return false;
  }

  std::string parse_identifier() {
    skip_ws();
    const std::size_t start = pos_;
    while (pos_ < src_.size()) {
      const unsigned char c = static_cast<unsigned char>(src_[pos_]);
      if ((pos_ == start && (std::isalpha(c) || c == '_')) ||
          (pos_ > start && (std::isalnum(c) || c == '_'))) {
        ++pos_;
      } else {
        break;
      }
    }
    if (pos_ == start) {
      throw TemplateError("Expected identifier in template expression: " +
                          std::string(src_));
    }
    return std::string(src_.substr(start, pos_ - start));
  }

  TemplateValue parse_ternary() {
    TemplateValue val = parse_or();
    if (match_word("if")) {
      TemplateValue cond = parse_or();
      TemplateValue else_val = TemplateValue::from_json("", false);
      if (match_word("else")) {
        else_val = parse_ternary();
      }
      return template_value_truthy(cond) ? val : else_val;
    }
    return val;
  }

  TemplateValue parse_or() {
    TemplateValue left = parse_and();
    while (match_word("or")) {
      TemplateValue right = parse_and();
      if (!template_value_truthy(left)) {
        left = std::move(right);
      }
    }
    return left;
  }

  TemplateValue parse_and() {
    TemplateValue left = parse_not();
    while (match_word("and")) {
      TemplateValue right = parse_not();
      if (template_value_truthy(left)) {
        left = std::move(right);
      }
    }
    return left;
  }

  TemplateValue parse_not() {
    if (match_word("not")) {
      TemplateValue inner = parse_not();
      return TemplateValue::from_json(!template_value_truthy(inner));
    }
    return parse_comparison();
  }

  TemplateValue parse_comparison() {
    TemplateValue left = parse_concat();
    while (true) {
      skip_ws();
      if (match_str("==")) {
        TemplateValue right = parse_concat();
        left = TemplateValue::from_json(left.value == right.value);
      } else if (match_str("!=")) {
        TemplateValue right = parse_concat();
        left = TemplateValue::from_json(left.value != right.value);
      } else if (match_str("<=")) {
        TemplateValue right = parse_concat();
        left = TemplateValue::from_json(compare_values(left, right) <= 0);
      } else if (match_str(">=")) {
        TemplateValue right = parse_concat();
        left = TemplateValue::from_json(compare_values(left, right) >= 0);
      } else if (pos_ < src_.size() && src_[pos_] == '<') {
        ++pos_;
        TemplateValue right = parse_concat();
        left = TemplateValue::from_json(compare_values(left, right) < 0);
      } else if (pos_ < src_.size() && src_[pos_] == '>') {
        ++pos_;
        TemplateValue right = parse_concat();
        left = TemplateValue::from_json(compare_values(left, right) > 0);
      } else if (match_word("in")) {
        TemplateValue right = parse_concat();
        left = TemplateValue::from_json(value_in_container(left, right));
      } else if (peek_word("not")) {
        const std::size_t saved = pos_;
        match_word("not");
        if (match_word("in")) {
          TemplateValue right = parse_concat();
          left = TemplateValue::from_json(!value_in_container(left, right));
        } else {
          pos_ = saved;
          break;
        }
      } else if (match_word("is")) {
        const bool negated = match_word("not");
        const std::string test = parse_identifier();
        bool result = false;
        if (test == "defined") {
          result = left.is_defined;
        } else if (test == "undefined") {
          result = !left.is_defined;
        } else if (test == "none" || test == "null") {
          result = !left.is_defined || left.value.is_null();
        } else if (test == "true") {
          result = left.is_defined && left.value.is_boolean() && left.value.get<bool>();
        } else if (test == "false") {
          result = left.is_defined && left.value.is_boolean() && !left.value.get<bool>();
        } else if (test == "string") {
          result = left.is_defined && left.value.is_string();
        } else if (test == "number") {
          result = left.is_defined && left.value.is_number();
        } else if (test == "sequence" || test == "iterable") {
          result = left.is_defined && (left.value.is_array() || left.value.is_string() ||
                                       left.value.is_object());
        } else if (test == "mapping") {
          result = left.is_defined && left.value.is_object();
        } else {
          throw TemplateError("Unknown template test: is " + test);
        }
        left = TemplateValue::from_json(negated ? !result : result);
      } else {
        break;
      }
    }
    return left;
  }

  static int compare_values(const TemplateValue& a, const TemplateValue& b) {
    if (a.value.is_number() && b.value.is_number()) {
      const double da = a.value.get<double>();
      const double db = b.value.get<double>();
      return (da < db) ? -1 : ((da > db) ? 1 : 0);
    }
    const std::string sa = template_value_to_string(a);
    const std::string sb = template_value_to_string(b);
    return sa.compare(sb);
  }

  static bool value_in_container(const TemplateValue& needle,
                                 const TemplateValue& haystack) {
    if (!haystack.is_defined) {
      return false;
    }
    if (haystack.value.is_string()) {
      return haystack.value.get<std::string>().find(
                 template_value_to_string(needle)) != std::string::npos;
    }
    if (haystack.value.is_array()) {
      for (const auto& elem : haystack.value) {
        if (elem == needle.value) {
          return true;
        }
      }
      return false;
    }
    if (haystack.value.is_object()) {
      return haystack.value.contains(template_value_to_string(needle));
    }
    return false;
  }

  TemplateValue parse_concat() {
    TemplateValue left = parse_additive();
    while (match_str("~")) {
      TemplateValue right = parse_additive();
      left = TemplateValue::from_json(
          template_value_to_string(left) + template_value_to_string(right),
          left.is_safe && right.is_safe);
    }
    return left;
  }

  TemplateValue parse_additive() {
    TemplateValue left = parse_multiplicative();
    while (true) {
      skip_ws();
      if (pos_ < src_.size() && src_[pos_] == '+') {
        ++pos_;
        TemplateValue right = parse_multiplicative();
        if (left.value.is_string() || right.value.is_string()) {
          left = TemplateValue::from_json(
              template_value_to_string(left) + template_value_to_string(right),
              left.is_safe && right.is_safe);
        } else if (left.value.is_number_integer() &&
                   right.value.is_number_integer()) {
          left = TemplateValue::from_json(left.value.get<std::int64_t>() +
                                          right.value.get<std::int64_t>());
        } else {
          left = TemplateValue::from_json(template_value_to_double(left) +
                                          template_value_to_double(right));
        }
      } else if (pos_ < src_.size() && src_[pos_] == '-') {
        ++pos_;
        TemplateValue right = parse_multiplicative();
        if (left.value.is_number_integer() && right.value.is_number_integer()) {
          left = TemplateValue::from_json(left.value.get<std::int64_t>() -
                                          right.value.get<std::int64_t>());
        } else {
          left = TemplateValue::from_json(template_value_to_double(left) -
                                          template_value_to_double(right));
        }
      } else {
        break;
      }
    }
    return left;
  }

  TemplateValue parse_multiplicative() {
    TemplateValue left = parse_filter();
    while (true) {
      skip_ws();
      if (pos_ < src_.size() && src_[pos_] == '*') {
        ++pos_;
        TemplateValue right = parse_filter();
        if (left.value.is_number_integer() && right.value.is_number_integer()) {
          left = TemplateValue::from_json(left.value.get<std::int64_t>() *
                                          right.value.get<std::int64_t>());
        } else {
          left = TemplateValue::from_json(template_value_to_double(left) *
                                          template_value_to_double(right));
        }
      } else if (pos_ < src_.size() && src_[pos_] == '/') {
        ++pos_;
        TemplateValue right = parse_filter();
        const double denom = template_value_to_double(right);
        if (denom == 0.0) {
          throw TemplateError("Division by zero in template expression");
        }
        left = TemplateValue::from_json(template_value_to_double(left) / denom);
      } else {
        break;
      }
    }
    return left;
  }

  TemplateValue parse_filter() {
    TemplateValue val = parse_unary();
    while (match_str("|")) {
      const std::string filter_name = parse_identifier();
      std::vector<TemplateValue> pos_args;
      std::map<std::string, TemplateValue> kw_args;

      if (match_str("(")) {
        skip_ws();
        if (!match_str(")")) {
          while (true) {
            skip_ws();
            // Проверяем, является ли аргумент именованным (ident = expr).
            const std::size_t saved = pos_;
            bool is_kw = false;
            std::string kw_name;
            if (pos_ < src_.size() &&
                (std::isalpha(static_cast<unsigned char>(src_[pos_])) ||
                 src_[pos_] == '_')) {
              kw_name = parse_identifier();
              skip_ws();
              if (pos_ < src_.size() && src_[pos_] == '=' &&
                  (pos_ + 1 >= src_.size() || src_[pos_ + 1] != '=')) {
                ++pos_;
                is_kw = true;
              } else {
                pos_ = saved;
              }
            }

            TemplateValue arg_val = parse_ternary();
            if (is_kw) {
              kw_args[kw_name] = std::move(arg_val);
            } else {
              pos_args.push_back(std::move(arg_val));
            }

            if (match_str(",")) {
              skip_ws();
              if (match_str(")")) {
                break;
              }
              continue;
            }
            if (!match_str(")")) {
              throw TemplateError("Expected ')' in filter call: " + filter_name);
            }
            break;
          }
        }
      }

      auto fit = filters_.find(filter_name);
      if (fit == filters_.end()) {
        throw TemplateError("Unknown template filter: " + filter_name);
      }
      val = fit->second(val, pos_args, kw_args);
    }
    return val;
  }

  TemplateValue parse_unary() {
    skip_ws();
    if (pos_ < src_.size() && src_[pos_] == '-') {
      ++pos_;
      TemplateValue v = parse_unary();
      if (v.value.is_number_integer()) {
        return TemplateValue::from_json(-v.value.get<std::int64_t>());
      }
      return TemplateValue::from_json(-template_value_to_double(v));
    }
    return parse_postfix();
  }

  TemplateValue parse_postfix() {
    TemplateValue val = parse_primary();
    while (true) {
      skip_ws();
      if (match_str(".")) {
        const std::string attr = parse_identifier();
        skip_ws();
        // Поддержка вызовов базовых методов вроде obj.items(), str.lower(), str.upper().
        if (match_str("(")) {
          std::vector<TemplateValue> args;
          if (!match_str(")")) {
            while (true) {
              args.push_back(parse_ternary());
              if (match_str(",")) {
                if (match_str(")")) {
                  break;
                }
                continue;
              }
              if (!match_str(")")) {
                throw TemplateError("Expected ')' in method call ." + attr);
              }
              break;
            }
          }
          val = invoke_builtin_method(val, attr, args);
        } else {
          if (val.is_defined && val.value.is_object() && val.value.contains(attr)) {
            val = TemplateValue::from_json(val.value.at(attr));
          } else {
            val = TemplateValue::undefined();
          }
        }
      } else if (match_str("[")) {
        TemplateValue key = parse_ternary();
        if (!match_str("]")) {
          throw TemplateError("Expected ']' in subscript expression");
        }
        if (val.is_defined && val.value.is_object()) {
          const std::string k = template_value_to_string(key);
          if (val.value.contains(k)) {
            val = TemplateValue::from_json(val.value.at(k));
          } else {
            val = TemplateValue::undefined();
          }
        } else if (val.is_defined && val.value.is_array()) {
          std::int64_t idx = template_value_to_int(key);
          const std::int64_t sz = static_cast<std::int64_t>(val.value.size());
          if (idx < 0) {
            idx += sz;
          }
          if (idx >= 0 && idx < sz) {
            val = TemplateValue::from_json(
                val.value.at(static_cast<std::size_t>(idx)));
          } else {
            val = TemplateValue::undefined();
          }
        } else {
          val = TemplateValue::undefined();
        }
      } else {
        break;
      }
    }
    return val;
  }

  static TemplateValue invoke_builtin_method(
      const TemplateValue& obj,
      const std::string& method,
      const std::vector<TemplateValue>& args) {
    if (obj.is_defined && obj.value.is_object()) {
      if (method == "get") {
        if (args.empty()) {
          return TemplateValue::undefined();
        }
        const std::string k = template_value_to_string(args[0]);
        if (obj.value.contains(k)) {
          return TemplateValue::from_json(obj.value.at(k));
        }
        return args.size() >= 2 ? args[1] : TemplateValue::from_json(nullptr);
      }
      if (method == "keys") {
        pcp::Json arr = pcp::Json::array();
        for (auto it = obj.value.begin(); it != obj.value.end(); ++it) {
          arr.push_back(it.key());
        }
        return TemplateValue::from_json(std::move(arr));
      }
      if (method == "values") {
        pcp::Json arr = pcp::Json::array();
        for (auto it = obj.value.begin(); it != obj.value.end(); ++it) {
          arr.push_back(it.value());
        }
        return TemplateValue::from_json(std::move(arr));
      }
      if (method == "items") {
        pcp::Json arr = pcp::Json::array();
        for (auto it = obj.value.begin(); it != obj.value.end(); ++it) {
          arr.push_back(pcp::Json::array({it.key(), it.value()}));
        }
        return TemplateValue::from_json(std::move(arr));
      }
    }
    if (obj.is_defined && obj.value.is_string()) {
      std::string s = obj.value.get<std::string>();
      if (method == "lower") {
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
          return static_cast<char>(std::tolower(c));
        });
        return TemplateValue::from_json(std::move(s));
      }
      if (method == "upper") {
        std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
          return static_cast<char>(std::toupper(c));
        });
        return TemplateValue::from_json(std::move(s));
      }
      if (method == "strip") {
        return TemplateValue::from_json(trim_ascii(s));
      }
    }
    return TemplateValue::undefined();
  }

  TemplateValue parse_primary() {
    skip_ws();
    if (pos_ >= src_.size()) {
      throw TemplateError("Unexpected end of template expression");
    }

    const char ch = src_[pos_];
    if (ch == '\'' || ch == '"') {
      return TemplateValue::from_json(parse_string_literal());
    }
    if (ch == '(') {
      ++pos_;
      TemplateValue inner = parse_ternary();
      if (!match_str(")")) {
        throw TemplateError("Expected ')' in template expression");
      }
      return inner;
    }
    if (ch == '[') {
      ++pos_;
      pcp::Json arr = pcp::Json::array();
      if (!match_str("]")) {
        while (true) {
          arr.push_back(parse_ternary().value);
          if (match_str(",")) {
            if (match_str("]")) {
              break;
            }
            continue;
          }
          if (!match_str("]")) {
            throw TemplateError("Expected ']' in list literal");
          }
          break;
        }
      }
      return TemplateValue::from_json(std::move(arr));
    }
    if (std::isdigit(static_cast<unsigned char>(ch))) {
      return parse_number_literal();
    }

    const std::string ident = parse_identifier();
    if (ident == "true" || ident == "True") {
      return TemplateValue::from_json(true);
    }
    if (ident == "false" || ident == "False") {
      return TemplateValue::from_json(false);
    }
    if (ident == "none" || ident == "None" || ident == "null") {
      return TemplateValue::from_json(nullptr);
    }
    if (ident == "super" && match_str("(")) {
      if (!match_str(")")) {
        throw TemplateError("super() takes no arguments");
      }
      if (super_fn_) {
        return super_fn_();
      }
      return TemplateValue::from_json("", true);
    }

    return scope_.lookup(ident);
  }

  std::string parse_string_literal() {
    const char quote = src_[pos_++];
    std::string out;
    while (pos_ < src_.size()) {
      const char c = src_[pos_++];
      if (c == quote) {
        return out;
      }
      if (c == '\\' && pos_ < src_.size()) {
        const char esc = src_[pos_++];
        switch (esc) {
          case 'n':
            out.push_back('\n');
            break;
          case 'r':
            out.push_back('\r');
            break;
          case 't':
            out.push_back('\t');
            break;
          case '\\':
            out.push_back('\\');
            break;
          case '\'':
            out.push_back('\'');
            break;
          case '"':
            out.push_back('"');
            break;
          default:
            out.push_back(esc);
            break;
        }
      } else {
        out.push_back(c);
      }
    }
    throw TemplateError("Unterminated string literal in template expression");
  }

  TemplateValue parse_number_literal() {
    const std::size_t start = pos_;
    bool is_float = false;
    while (pos_ < src_.size() &&
           std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
      ++pos_;
    }
    if (pos_ + 1 < src_.size() && src_[pos_] == '.' &&
        std::isdigit(static_cast<unsigned char>(src_[pos_ + 1]))) {
      is_float = true;
      ++pos_;
      while (pos_ < src_.size() &&
             std::isdigit(static_cast<unsigned char>(src_[pos_]))) {
        ++pos_;
      }
    }
    const std::string num_str(src_.substr(start, pos_ - start));
    if (is_float) {
      return TemplateValue::from_json(std::stod(num_str));
    }
    return TemplateValue::from_json(static_cast<std::int64_t>(std::stoll(num_str)));
  }

  std::string_view src_;
  std::size_t pos_ = 0;
  const EvalScope& scope_;
  const std::unordered_map<std::string, TemplateRenderer::FilterFunc>& filters_;
  std::function<TemplateValue()> super_fn_;
};

void render_ast(
    const TemplateRenderer& renderer,
    const std::vector<TplNode>& nodes,
    EvalScope& scope,
    const std::unordered_map<std::string, TemplateRenderer::FilterFunc>& filters,
    const std::unordered_map<std::string, std::vector<TplNode>>& block_overrides,
    bool autoescape,
    int depth,
    std::string& out,
    const std::function<TemplateValue()>& super_fn = {}) {
  if (depth > MAX_TEMPLATE_DEPTH) {
    throw TemplateError("Template recursion depth exceeded");
  }

  for (const auto& node : nodes) {
    switch (node.kind) {
      case TplNode::Kind::Text: {
        out.append(node.text);
        break;
      }
      case TplNode::Kind::Output: {
        ExprEvaluator eval(node.text, scope, filters, super_fn);
        TemplateValue val = eval.evaluate();
        std::string rendered = template_value_to_string(val);
        if (autoescape && !val.is_safe) {
          rendered = html_escape(rendered);
        }
        out.append(rendered);
        break;
      }
      case TplNode::Kind::If: {
        bool matched = false;
        for (const auto& branch : node.if_branches) {
          ExprEvaluator eval(branch.first, scope, filters, super_fn);
          if (template_value_truthy(eval.evaluate())) {
            render_ast(renderer, branch.second, scope, filters, block_overrides,
                       autoescape, depth + 1, out, super_fn);
            matched = true;
            break;
          }
        }
        if (!matched && !node.else_body.empty()) {
          render_ast(renderer, node.else_body, scope, filters, block_overrides,
                     autoescape, depth + 1, out, super_fn);
        }
        break;
      }
      case TplNode::Kind::For: {
        ExprEvaluator eval(node.for_iterable_expr, scope, filters, super_fn);
        TemplateValue iter_val = eval.evaluate();

        std::vector<pcp::Json> items;
        if (iter_val.is_defined && iter_val.value.is_array()) {
          for (const auto& el : iter_val.value) {
            items.push_back(el);
          }
        } else if (iter_val.is_defined && iter_val.value.is_object()) {
          for (auto it = iter_val.value.begin(); it != iter_val.value.end(); ++it) {
            if (node.for_vars.size() >= 2) {
              items.push_back(pcp::Json::array({it.key(), it.value()}));
            } else {
              items.push_back(it.key());
            }
          }
        }

        if (items.empty()) {
          if (!node.else_body.empty()) {
            render_ast(renderer, node.else_body, scope, filters, block_overrides,
                       autoescape, depth + 1, out, super_fn);
          }
          break;
        }

        const std::size_t total = items.size();
        for (std::size_t i = 0; i < total; ++i) {
          scope.push_frame();
          if (node.for_vars.size() == 1) {
            scope.set_local(node.for_vars[0], items[i]);
          } else if (items[i].is_array()) {
            for (std::size_t v = 0; v < node.for_vars.size(); ++v) {
              if (v < items[i].size()) {
                scope.set_local(node.for_vars[v], items[i][v]);
              } else {
                scope.set_local(node.for_vars[v], nullptr);
              }
            }
          }
          scope.set_local("loop", pcp::Json{
                                      {"index", static_cast<std::int64_t>(i + 1)},
                                      {"index0", static_cast<std::int64_t>(i)},
                                      {"first", i == 0},
                                      {"last", i + 1 == total},
                                      {"length", static_cast<std::int64_t>(total)},
                                  });
          render_ast(renderer, node.body, scope, filters, block_overrides,
                     autoescape, depth + 1, out, super_fn);
          scope.pop_frame();
        }
        break;
      }
      case TplNode::Kind::Set: {
        ExprEvaluator eval(node.set_expr, scope, filters, super_fn);
        scope.set_local(node.set_var, eval.evaluate().value);
        break;
      }
      case TplNode::Kind::Include: {
        ExprEvaluator eval(node.text, scope, filters, super_fn);
        const std::string inc_name = template_value_to_string(eval.evaluate());
        const std::string inc_src = renderer.load_template_source(inc_name);
        const auto inc_tokens = tokenize_template(inc_src);
        ParseCursor inc_cur{inc_tokens, 0};
        const auto inc_ast = parse_nodes(inc_cur, {});
        const bool inc_escape = renderer.should_autoescape(inc_name);
        render_ast(renderer, inc_ast, scope, filters, {}, inc_escape, depth + 1, out);
        break;
      }
      case TplNode::Kind::Extends: {
        // Обрабатывается на уровне корня в render_string.
        break;
      }
      case TplNode::Kind::Block: {
        auto bit = block_overrides.find(node.name);
        if (bit != block_overrides.end()) {
          auto parent_super = [&]() -> TemplateValue {
            std::string super_buf;
            render_ast(renderer, node.body, scope, filters, {}, autoescape,
                       depth + 1, super_buf, super_fn);
            return TemplateValue::from_json(std::move(super_buf), true);
          };
          render_ast(renderer, bit->second, scope, filters, block_overrides,
                     autoescape, depth + 1, out, parent_super);
        } else {
          render_ast(renderer, node.body, scope, filters, block_overrides,
                     autoescape, depth + 1, out, super_fn);
        }
        break;
      }
      case TplNode::Kind::MustacheSection: {
        ExprEvaluator eval(node.name, scope, filters, super_fn);
        TemplateValue val = eval.evaluate();
        const bool truthy = template_value_truthy(val);
        if (node.inverted) {
          if (!truthy) {
            render_ast(renderer, node.body, scope, filters, block_overrides,
                       autoescape, depth + 1, out, super_fn);
          }
        } else if (truthy) {
          if (val.value.is_array()) {
            for (const auto& elem : val.value) {
              scope.push_frame();
              if (elem.is_object()) {
                for (auto it = elem.begin(); it != elem.end(); ++it) {
                  scope.set_local(it.key(), it.value());
                }
              }
              scope.set_local(".", elem);
              render_ast(renderer, node.body, scope, filters, block_overrides,
                         autoescape, depth + 1, out, super_fn);
              scope.pop_frame();
            }
          } else if (val.value.is_object()) {
            scope.push_frame();
            for (auto it = val.value.begin(); it != val.value.end(); ++it) {
              scope.set_local(it.key(), it.value());
            }
            render_ast(renderer, node.body, scope, filters, block_overrides,
                       autoescape, depth + 1, out, super_fn);
            scope.pop_frame();
          } else {
            render_ast(renderer, node.body, scope, filters, block_overrides,
                       autoescape, depth + 1, out, super_fn);
          }
        }
        break;
      }
    }
  }
}

}  // namespace

TemplateRenderer::TemplateRenderer(
    std::vector<std::filesystem::path> search_directories,
    TemplateConfig config,
    AutoescapePredicate autoescape)
    : search_directories_(std::move(search_directories)),
      config_(std::move(config)),
      autoescape_(autoescape ? std::move(autoescape)
                             : AutoescapePredicate(&default_select_autoescape)) {
  globals_["server_name"] = config_.server_name;
  register_builtin_filters();
}

TemplateRenderer TemplateRenderer::build_env(
    const std::vector<std::string>& template_search_directories,
    const TemplateConfig& config,
    std::optional<bool> autoescape_override) {
  AutoescapePredicate pred;
  if (autoescape_override.has_value()) {
    const bool enabled = *autoescape_override;
    pred = [enabled](const std::optional<std::string>&) { return enabled; };
  }
  return build_env(template_search_directories, config, std::move(pred));
}

TemplateRenderer TemplateRenderer::build_env(
    const std::vector<std::string>& template_search_directories,
    const TemplateConfig& config,
    AutoescapePredicate autoescape) {
  std::vector<std::filesystem::path> paths;
  paths.reserve(template_search_directories.size());
  for (const auto& dir : template_search_directories) {
    paths.emplace_back(dir);
  }
  return TemplateRenderer(std::move(paths), config, std::move(autoescape));
}

void TemplateRenderer::register_builtin_filters() {
  // Фильтры Synapse из synapse/util/templates.py.
  filters_["format_ts"] =
      [](const TemplateValue& input,
         const std::vector<TemplateValue>& pos,
         const std::map<std::string, TemplateValue>& kw) -> TemplateValue {
    std::string fmt = "%Y-%m-%d %H:%M:%S";
    if (!pos.empty()) {
      fmt = template_value_to_string(pos[0]);
    } else if (auto it = kw.find("format"); it != kw.end()) {
      fmt = template_value_to_string(it->second);
    }
    return TemplateValue::from_json(
        format_ts_filter(template_value_to_int(input), fmt));
  };

  auto public_baseurl = config_.public_baseurl;
  filters_["mxc_to_http"] =
      [public_baseurl](
          const TemplateValue& input,
          const std::vector<TemplateValue>& pos,
          const std::map<std::string, TemplateValue>& kw) -> TemplateValue {
    int width = 0;
    int height = 0;
    std::string resize_method = "crop";
    if (pos.size() >= 1) {
      width = static_cast<int>(template_value_to_int(pos[0]));
    } else if (auto it = kw.find("width"); it != kw.end()) {
      width = static_cast<int>(template_value_to_int(it->second));
    }
    if (pos.size() >= 2) {
      height = static_cast<int>(template_value_to_int(pos[1]));
    } else if (auto it = kw.find("height"); it != kw.end()) {
      height = static_cast<int>(template_value_to_int(it->second));
    }
    if (pos.size() >= 3) {
      resize_method = template_value_to_string(pos[2]);
    } else if (auto it = kw.find("resize_method"); it != kw.end()) {
      resize_method = template_value_to_string(it->second);
    }
    return TemplateValue::from_json(mxc_to_http_filter(
        public_baseurl, template_value_to_string(input), width, height, resize_method));
  };

  filters_["localpart_from_email"] =
      [](const TemplateValue& input,
         const std::vector<TemplateValue>&,
         const std::map<std::string, TemplateValue>&) -> TemplateValue {
    return TemplateValue::from_json(
        localpart_from_email_filter(template_value_to_string(input)));
  };

  // Стандартные фильтры Jinja2, активно используемые в шаблонах Synapse.
  filters_["safe"] = [](const TemplateValue& input,
                        const std::vector<TemplateValue>&,
                        const std::map<std::string, TemplateValue>&) {
    TemplateValue out = input;
    out.is_safe = true;
    return out;
  };

  auto escape_fn = [](const TemplateValue& input,
                      const std::vector<TemplateValue>&,
                      const std::map<std::string, TemplateValue>&) {
    return TemplateValue::from_json(
        html_escape(template_value_to_string(input)), true);
  };
  filters_["escape"] = escape_fn;
  filters_["e"] = escape_fn;

  filters_["upper"] = [](const TemplateValue& input,
                         const std::vector<TemplateValue>&,
                         const std::map<std::string, TemplateValue>&) {
    std::string s = template_value_to_string(input);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
      return static_cast<char>(std::toupper(c));
    });
    return TemplateValue::from_json(std::move(s));
  };

  filters_["lower"] = [](const TemplateValue& input,
                         const std::vector<TemplateValue>&,
                         const std::map<std::string, TemplateValue>&) {
    std::string s = template_value_to_string(input);
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
      return static_cast<char>(std::tolower(c));
    });
    return TemplateValue::from_json(std::move(s));
  };

  filters_["trim"] = [](const TemplateValue& input,
                        const std::vector<TemplateValue>&,
                        const std::map<std::string, TemplateValue>&) {
    return TemplateValue::from_json(trim_ascii(template_value_to_string(input)));
  };

  filters_["length"] = [](const TemplateValue& input,
                          const std::vector<TemplateValue>&,
                          const std::map<std::string, TemplateValue>&) {
    if (!input.is_defined || input.value.is_null()) {
      return TemplateValue::from_json(static_cast<std::int64_t>(0));
    }
    if (input.value.is_string()) {
      return TemplateValue::from_json(
          static_cast<std::int64_t>(input.value.get<std::string>().size()));
    }
    if (input.value.is_array() || input.value.is_object()) {
      return TemplateValue::from_json(static_cast<std::int64_t>(input.value.size()));
    }
    return TemplateValue::from_json(static_cast<std::int64_t>(0));
  };

  auto default_fn = [](const TemplateValue& input,
                       const std::vector<TemplateValue>& pos,
                       const std::map<std::string, TemplateValue>& kw) {
    bool use_bool = false;
    if (pos.size() >= 2) {
      use_bool = template_value_truthy(pos[1]);
    } else if (auto it = kw.find("boolean"); it != kw.end()) {
      use_bool = template_value_truthy(it->second);
    }
    const bool use_fallback =
        !input.is_defined || (use_bool && !template_value_truthy(input));
    if (use_fallback) {
      if (!pos.empty()) {
        return pos[0];
      }
      if (auto it = kw.find("default_value"); it != kw.end()) {
        return it->second;
      }
      return TemplateValue::from_json("");
    }
    return input;
  };
  filters_["default"] = default_fn;
  filters_["d"] = default_fn;

  filters_["urlencode"] = [](const TemplateValue& input,
                             const std::vector<TemplateValue>&,
                             const std::map<std::string, TemplateValue>&) {
    return TemplateValue::from_json(url_encode(template_value_to_string(input)));
  };

  filters_["tojson"] = [](const TemplateValue& input,
                          const std::vector<TemplateValue>&,
                          const std::map<std::string, TemplateValue>&) {
    return TemplateValue::from_json(encode_json(input.value), true);
  };

  filters_["join"] = [](const TemplateValue& input,
                        const std::vector<TemplateValue>& pos,
                        const std::map<std::string, TemplateValue>& kw) {
    std::string sep;
    if (!pos.empty()) {
      sep = template_value_to_string(pos[0]);
    } else if (auto it = kw.find("d"); it != kw.end()) {
      sep = template_value_to_string(it->second);
    }
    std::string res;
    if (input.is_defined && input.value.is_array()) {
      for (std::size_t i = 0; i < input.value.size(); ++i) {
        if (i > 0) {
          res.append(sep);
        }
        res.append(template_value_to_string(TemplateValue::from_json(input.value[i])));
      }
    }
    return TemplateValue::from_json(std::move(res));
  };

  filters_["replace"] = [](const TemplateValue& input,
                           const std::vector<TemplateValue>& pos,
                           const std::map<std::string, TemplateValue>&) {
    std::string s = template_value_to_string(input);
    if (pos.size() < 2) {
      return TemplateValue::from_json(std::move(s));
    }
    const std::string from = template_value_to_string(pos[0]);
    const std::string to = template_value_to_string(pos[1]);
    if (from.empty()) {
      return TemplateValue::from_json(std::move(s));
    }
    std::size_t p = 0;
    while ((p = s.find(from, p)) != std::string::npos) {
      s.replace(p, from.size(), to);
      p += to.size();
    }
    return TemplateValue::from_json(std::move(s));
  };

  filters_["int"] = [](const TemplateValue& input,
                       const std::vector<TemplateValue>&,
                       const std::map<std::string, TemplateValue>&) {
    return TemplateValue::from_json(template_value_to_int(input));
  };

  filters_["string"] = [](const TemplateValue& input,
                          const std::vector<TemplateValue>&,
                          const std::map<std::string, TemplateValue>&) {
    return TemplateValue::from_json(template_value_to_string(input));
  };
}

void TemplateRenderer::add_template(std::string name, std::string source) {
  memory_templates_[std::move(name)] = std::move(source);
}

void TemplateRenderer::add_global(std::string name, pcp::Json value) {
  globals_[std::move(name)] = std::move(value);
}

void TemplateRenderer::add_filter(std::string name, FilterFunc filter) {
  filters_[std::move(name)] = std::move(filter);
}

bool TemplateRenderer::should_autoescape(
    const std::optional<std::string>& template_name) const {
  return autoescape_ ? autoescape_(template_name) : false;
}

std::string TemplateRenderer::load_template_source(
    const std::string& template_name) const {
  auto mit = memory_templates_.find(template_name);
  if (mit != memory_templates_.end()) {
    return mit->second;
  }

  // Защита от выхода за пределы каталогов поиска (path traversal).
  std::filesystem::path rel(template_name);
  if (rel.is_absolute()) {
    throw TemplateError("Absolute template paths are not allowed: " + template_name);
  }
  for (const auto& part : rel) {
    if (part == "..") {
      throw TemplateError("Invalid template path containing '..': " + template_name);
    }
  }

  for (const auto& dir : search_directories_) {
    const auto candidate = dir / rel;
    std::error_code ec;
    if (std::filesystem::is_regular_file(candidate, ec)) {
      std::ifstream ifs(candidate, std::ios::binary);
      if (ifs) {
        std::ostringstream oss;
        oss << ifs.rdbuf();
        return oss.str();
      }
    }
  }

  throw TemplateError("Template not found: " + template_name);
}

std::string TemplateRenderer::render_template(const std::string& template_name,
                                              const pcp::Json& context) const {
  const std::string source = load_template_source(template_name);
  return render_string(source, context, template_name);
}

std::string TemplateRenderer::render_string(
    std::string_view template_source,
    const pcp::Json& context,
    const std::optional<std::string>& template_name) const {
  const auto tokens = tokenize_template(template_source);
  ParseCursor cur{tokens, 0};
  const auto ast = parse_nodes(cur, {});

  EvalScope scope(globals_, context);
  const bool autoescape = should_autoescape(template_name);

  // Поддержка наследования шаблонов ({% extends "..." %} + {% block ... %}).
  std::optional<std::string> parent_expr;
  std::unordered_map<std::string, std::vector<TplNode>> overrides;
  for (const auto& node : ast) {
    if (node.kind == TplNode::Kind::Extends && !parent_expr.has_value()) {
      parent_expr = node.text;
    } else if (node.kind == TplNode::Kind::Block) {
      overrides[node.name] = node.body;
    }
  }

  if (parent_expr.has_value()) {
    ExprEvaluator eval(*parent_expr, scope, filters_);
    std::string parent_name = template_value_to_string(eval.evaluate());

    int chain_depth = 0;
    while (true) {
      if (++chain_depth > MAX_TEMPLATE_DEPTH) {
        throw TemplateError("Template inheritance cycle detected");
      }
      const std::string parent_src = load_template_source(parent_name);
      const auto p_tokens = tokenize_template(parent_src);
      ParseCursor p_cur{p_tokens, 0};
      const auto p_ast = parse_nodes(p_cur, {});

      std::optional<std::string> next_parent_expr;
      for (const auto& node : p_ast) {
        if (node.kind == TplNode::Kind::Extends && !next_parent_expr.has_value()) {
          next_parent_expr = node.text;
        } else if (node.kind == TplNode::Kind::Block) {
          overrides.try_emplace(node.name, node.body);
        }
      }

      if (!next_parent_expr.has_value()) {
        std::string out;
        render_ast(*this, p_ast, scope, filters_, overrides, autoescape, 0, out);
        return out;
      }

      ExprEvaluator next_eval(*next_parent_expr, scope, filters_);
      parent_name = template_value_to_string(next_eval.evaluate());
    }
  }

  std::string out;
  render_ast(*this, ast, scope, filters_, {}, autoescape, 0, out);
  return out;
}

// ============================================================================
// Часть 4: EventUtil и модели событий (synapse/util/events.py)
// ============================================================================

namespace {

std::string require_strict_string(const pcp::Json& obj,
                                  const char* field,
                                  const char* model_name) {
  if (!obj.is_object() || !obj.contains(field) || !obj.at(field).is_string()) {
    throw EventValidationError(std::string(model_name) + ": field '" + field +
                               "' must be a string");
  }
  return obj.at(field).get<std::string>();
}

}  // namespace

std::string generate_fake_event_id() { return "$" + random_string(43); }

MTextRepresentation MTextRepresentation::validate(const pcp::Json& j) {
  if (!j.is_object()) {
    throw EventValidationError("MTextRepresentation must be a JSON object");
  }
  MTextRepresentation rep;
  rep.body = require_strict_string(j, "body", "MTextRepresentation");
  if (j.contains("mimetype") && !j.at("mimetype").is_null()) {
    if (!j.at("mimetype").is_string()) {
      throw EventValidationError("MTextRepresentation: mimetype must be a string");
    }
    rep.mimetype = j.at("mimetype").get<std::string>();
  }
  return rep;
}

pcp::Json MTextRepresentation::to_json() const {
  pcp::Json obj = {{"body", body}};
  if (mimetype.has_value()) {
    obj["mimetype"] = *mimetype;
  }
  return obj;
}

MTopic MTopic::validate(const pcp::Json& j) {
  if (!j.is_object()) {
    throw EventValidationError("MTopic must be a JSON object");
  }
  MTopic out;
  if (j.contains("m.text") && !j.at("m.text").is_null()) {
    const auto& raw = j.at("m.text");
    if (!raw.is_array()) {
      throw EventValidationError("m.text must be a list or a tuple");
    }
    std::vector<MTextRepresentation> reps;
    for (const auto& elem : raw) {
      try {
        reps.push_back(MTextRepresentation::validate(elem));
      } catch (const EventValidationError&) {
        // Игнорируем некорректные представления согласно спецификации Matrix.
        continue;
      }
    }
    out.m_text = std::move(reps);
  }
  return out;
}

pcp::Json MTopic::to_json() const {
  pcp::Json obj = pcp::Json::object();
  if (m_text.has_value()) {
    pcp::Json arr = pcp::Json::array();
    for (const auto& r : *m_text) {
      arr.push_back(r.to_json());
    }
    obj["m.text"] = std::move(arr);
  }
  return obj;
}

TopicContent TopicContent::validate(const pcp::Json& j) {
  if (!j.is_object()) {
    throw EventValidationError("TopicContent must be a JSON object");
  }
  TopicContent tc;
  tc.topic = require_strict_string(j, "topic", "TopicContent");
  if (j.contains("m.topic") && !j.at("m.topic").is_null()) {
    try {
      tc.m_topic = MTopic::validate(j.at("m.topic"));
    } catch (const EventValidationError&) {
      // Игнорируем невалидный m.topic, откатываясь на plain-text поле topic.
      tc.m_topic = std::nullopt;
    }
  }
  return tc;
}

pcp::Json TopicContent::to_json() const {
  pcp::Json obj = {{"topic", topic}};
  if (m_topic.has_value()) {
    obj["m.topic"] = m_topic->to_json();
  }
  return obj;
}

ThirdPartyInviteSigned ThirdPartyInviteSigned::validate(const pcp::Json& j) {
  if (!j.is_object()) {
    throw EventValidationError("ThirdPartyInviteSigned must be a JSON object");
  }
  ThirdPartyInviteSigned out;
  out.mxid = require_strict_string(j, "mxid", "ThirdPartyInviteSigned");
  out.token = require_strict_string(j, "token", "ThirdPartyInviteSigned");

  if (!j.contains("signatures") || !j.at("signatures").is_object()) {
    throw EventValidationError("ThirdPartyInviteSigned: signatures must be an object");
  }
  for (auto sit = j.at("signatures").begin(); sit != j.at("signatures").end(); ++sit) {
    if (!sit.value().is_object()) {
      throw EventValidationError(
          "ThirdPartyInviteSigned: signatures entry must be an object");
    }
    std::map<std::string, std::string> inner;
    for (auto kit = sit.value().begin(); kit != sit.value().end(); ++kit) {
      if (!kit.value().is_string()) {
        throw EventValidationError(
            "ThirdPartyInviteSigned: signature value must be a string");
      }
      inner[kit.key()] = kit.value().get<std::string>();
    }
    out.signatures[sit.key()] = std::move(inner);
  }
  return out;
}

pcp::Json ThirdPartyInviteSigned::to_json() const {
  pcp::Json sigs = pcp::Json::object();
  for (const auto& server_entry : signatures) {
    pcp::Json inner = pcp::Json::object();
    for (const auto& key_entry : server_entry.second) {
      inner[key_entry.first] = key_entry.second;
    }
    sigs[server_entry.first] = std::move(inner);
  }
  return pcp::Json{
      {"mxid", mxid},
      {"token", token},
      {"signatures", std::move(sigs)},
  };
}

ThirdPartyInvite ThirdPartyInvite::validate(const pcp::Json& j) {
  if (!j.is_object() || !j.contains("signed")) {
    throw EventValidationError("ThirdPartyInvite: missing 'signed' object");
  }
  return ThirdPartyInvite{ThirdPartyInviteSigned::validate(j.at("signed"))};
}

pcp::Json ThirdPartyInvite::to_json() const {
  return pcp::Json{{"signed", signed_data.to_json()}};
}

ThirdPartyInviteMemberContent ThirdPartyInviteMemberContent::validate(
    const pcp::Json& j) {
  if (!j.is_object()) {
    throw EventValidationError("ThirdPartyInviteMemberContent must be an object");
  }
  ThirdPartyInviteMemberContent out;
  out.membership =
      require_strict_string(j, "membership", "ThirdPartyInviteMemberContent");
  if (out.membership != "invite") {
    throw EventValidationError(
        "ThirdPartyInviteMemberContent: membership must be 'invite'");
  }
  if (!j.contains("third_party_invite")) {
    throw EventValidationError(
        "ThirdPartyInviteMemberContent: missing 'third_party_invite'");
  }
  out.third_party_invite = ThirdPartyInvite::validate(j.at("third_party_invite"));
  return out;
}

pcp::Json ThirdPartyInviteMemberContent::to_json() const {
  return pcp::Json{
      {"membership", membership},
      {"third_party_invite", third_party_invite.to_json()},
  };
}

ExchangeThirdPartyInviteEvent ExchangeThirdPartyInviteEvent::validate(
    const pcp::Json& j) {
  if (!j.is_object()) {
    throw EventValidationError("ExchangeThirdPartyInviteEvent must be an object");
  }
  ExchangeThirdPartyInviteEvent out;
  out.room_id = require_strict_string(j, "room_id", "ExchangeThirdPartyInviteEvent");
  out.type = require_strict_string(j, "type", "ExchangeThirdPartyInviteEvent");
  if (out.type != "m.room.member") {
    throw EventValidationError(
        "ExchangeThirdPartyInviteEvent: type must be 'm.room.member'");
  }
  out.sender = require_strict_string(j, "sender", "ExchangeThirdPartyInviteEvent");
  out.state_key =
      require_strict_string(j, "state_key", "ExchangeThirdPartyInviteEvent");
  if (!j.contains("content")) {
    throw EventValidationError("ExchangeThirdPartyInviteEvent: missing 'content'");
  }
  out.content = ThirdPartyInviteMemberContent::validate(j.at("content"));
  return out;
}

pcp::Json ExchangeThirdPartyInviteEvent::to_json() const {
  return pcp::Json{
      {"room_id", room_id},
      {"type", type},
      {"sender", sender},
      {"state_key", state_key},
      {"content", content.to_json()},
  };
}

std::optional<std::string> get_plain_text_topic_from_event_content(
    const pcp::Json& content) {
  TopicContent tc;
  try {
    tc = TopicContent::validate(content);
  } catch (const EventValidationError&) {
    return std::nullopt;
  }

  if (tc.m_topic.has_value() && tc.m_topic->m_text.has_value()) {
    for (const auto& rep : *tc.m_topic->m_text) {
      if (!rep.mimetype.has_value() || rep.mimetype->empty() ||
          *rep.mimetype == "text/plain") {
        return rep.body;
      }
    }
  }
  return tc.topic;
}

std::string EventUtil::generate_fake_event_id() {
  return pcp::util::generate_fake_event_id();
}

std::optional<std::string> EventUtil::get_plain_text_topic_from_event_content(
    const pcp::Json& content) {
  return pcp::util::get_plain_text_topic_from_event_content(content);
}

TopicContent EventUtil::parse_topic_content(const pcp::Json& content) {
  return TopicContent::validate(content);
}

ExchangeThirdPartyInviteEvent EventUtil::parse_exchange_third_party_invite_event(
    const pcp::Json& event_json) {
  return ExchangeThirdPartyInviteEvent::validate(event_json);
}

// ============================================================================
// Часть 5: ModuleLoader и ConfigError (synapse/util/module_loader.py)
// ============================================================================

std::string ConfigError::build_what(const std::string& msg,
                                    const std::vector<std::string>& path,
                                    const std::string& cause_message) {
  std::ostringstream oss;
  oss << "Error in configuration";
  if (!path.empty()) {
    oss << " at '";
    for (std::size_t i = 0; i < path.size(); ++i) {
      if (i > 0) {
        oss << '.';
      }
      oss << path[i];
    }
    oss << '\'';
  }
  oss << ": " << msg;
  if (!cause_message.empty()) {
    oss << " (" << cause_message << ')';
  }
  return oss.str();
}

ConfigError::ConfigError(std::string msg,
                         std::vector<std::string> path,
                         std::string cause_message)
    : std::runtime_error(build_what(msg, path, cause_message)),
      msg_(std::move(msg)),
      path_(std::move(path)),
      cause_message_(std::move(cause_message)) {}

std::string ConfigError::format() const {
  return build_what(msg_, path_, cause_message_);
}

ConfigError wrap_config_error(const std::string& msg,
                              const std::vector<std::string>& prefix,
                              const ConfigError& e) {
  std::vector<std::string> full_path = prefix;
  full_path.insert(full_path.end(), e.path().begin(), e.path().end());
  std::string cause = e.msg();
  if (!e.cause_message().empty()) {
    cause += ": " + e.cause_message();
  }
  return ConfigError(msg, std::move(full_path), std::move(cause));
}

ModuleRegistry& ModuleRegistry::instance() {
  static ModuleRegistry reg;
  return reg;
}

void ModuleRegistry::register_module(std::string full_name,
                                     ModuleProvider provider) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (provider.name.empty()) {
    provider.name = full_name;
  }
  modules_[std::move(full_name)] = std::move(provider);
}

void ModuleRegistry::unregister_module(const std::string& full_name) {
  std::lock_guard<std::mutex> lock(mutex_);
  modules_.erase(full_name);
}

std::optional<ModuleProvider> ModuleRegistry::find_module(
    const std::string& full_name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  auto it = modules_.find(full_name);
  if (it == modules_.end()) {
    return std::nullopt;
  }
  return it->second;
}

bool ModuleRegistry::has_module(const std::string& full_name) const {
  std::lock_guard<std::mutex> lock(mutex_);
  return modules_.find(full_name) != modules_.end();
}

void ModuleRegistry::clear() {
  std::lock_guard<std::mutex> lock(mutex_);
  modules_.clear();
}

DynamicLibraryHandle::DynamicLibraryHandle(const std::string& path) : path_(path) {
  handle_ = ::dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
  if (handle_ == nullptr) {
    const char* err = ::dlerror();
    throw std::runtime_error("Unable to load module at " + path + ": " +
                             (err ? err : "unknown dlopen error"));
  }
}

DynamicLibraryHandle::~DynamicLibraryHandle() noexcept { close(); }

DynamicLibraryHandle::DynamicLibraryHandle(DynamicLibraryHandle&& other) noexcept
    : handle_(other.handle_), path_(std::move(other.path_)) {
  other.handle_ = nullptr;
}

DynamicLibraryHandle& DynamicLibraryHandle::operator=(
    DynamicLibraryHandle&& other) noexcept {
  if (this != &other) {
    close();
    handle_ = other.handle_;
    path_ = std::move(other.path_);
    other.handle_ = nullptr;
  }
  return *this;
}

void* DynamicLibraryHandle::raw_symbol(const std::string& symbol_name) const {
  if (handle_ == nullptr) {
    throw std::runtime_error("DynamicLibraryHandle is not open");
  }
  ::dlerror();
  void* sym = ::dlsym(handle_, symbol_name.c_str());
  const char* err = ::dlerror();
  if (err != nullptr) {
    throw std::runtime_error("Symbol '" + symbol_name + "' not found in " +
                             path_ + ": " + err);
  }
  return sym;
}

void DynamicLibraryHandle::close() noexcept {
  if (handle_ != nullptr) {
    ::dlclose(handle_);
    handle_ = nullptr;
  }
}

DynamicLibraryHandle load_shared_module(const std::string& location) {
  return DynamicLibraryHandle(location);
}

LoadedModule load_module(const pcp::Json& provider_cfg,
                         const std::vector<std::string>& config_path,
                         const ModuleRegistry& registry) {
  std::vector<std::string> module_path = config_path;
  module_path.push_back("module");

  if (!provider_cfg.is_object() || !provider_cfg.contains("module") ||
      !provider_cfg.at("module").is_string()) {
    throw ConfigError("expected a string", std::move(module_path));
  }

  const std::string modulename = provider_cfg.at("module").get<std::string>();
  auto provider_opt = registry.find_module(modulename);
  if (!provider_opt.has_value()) {
    throw ConfigError("Unable to find module '" + modulename + "'",
                      std::move(module_path));
  }

  pcp::Json module_config = pcp::Json::object();
  if (provider_cfg.contains("config") && !provider_cfg.at("config").is_null()) {
    module_config = provider_cfg.at("config");
  }

  pcp::Json parsed_config = module_config;
  if (provider_opt->parse_config) {
    std::vector<std::string> cfg_prefix = config_path;
    cfg_prefix.push_back("config");
    try {
      parsed_config = provider_opt->parse_config(module_config);
    } catch (const ConfigError& e) {
      throw wrap_config_error(
          "Failed to parse config for module '" + modulename + "'",
          cfg_prefix,
          e);
    } catch (const std::exception& e) {
      throw ConfigError(
          "Failed to parse config for module '" + modulename + "'",
          cfg_prefix,
          e.what());
    }
  }

  return LoadedModule{std::move(*provider_opt), std::move(parsed_config)};
}

// ============================================================================
// Часть 6: Measure и DynamicCollectorRegistry (synapse/util/metrics.py)
// ============================================================================

pcp::metrics::Counter& block_counter() {
  static pcp::metrics::Counter metric(
      "synapse_util_metrics_block_count",
      "The number of times this block has been called.",
      {"block_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& block_timer() {
  static pcp::metrics::Counter metric(
      "synapse_util_metrics_block_time_seconds",
      "The cumulative time spent executing this block across all calls, in seconds.",
      {"block_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& block_ru_utime() {
  static pcp::metrics::Counter metric(
      "synapse_util_metrics_block_ru_utime_seconds",
      "Resource usage: user CPU time in seconds used in this block",
      {"block_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& block_ru_stime() {
  static pcp::metrics::Counter metric(
      "synapse_util_metrics_block_ru_stime_seconds",
      "Resource usage: system CPU time in seconds used in this block",
      {"block_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& block_db_txn_count() {
  static pcp::metrics::Counter metric(
      "synapse_util_metrics_block_db_txn_count",
      "Number of database transactions completed in this block",
      {"block_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& block_db_txn_duration() {
  static pcp::metrics::Counter metric(
      "synapse_util_metrics_block_db_txn_duration_seconds",
      "Seconds spent waiting for database txns, excluding scheduling time, in this block",
      {"block_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::Counter& block_db_sched_duration() {
  static pcp::metrics::Counter metric(
      "synapse_util_metrics_block_db_sched_duration_seconds",
      "Seconds spent waiting for a db connection, in this block",
      {"block_name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return metric;
}

pcp::metrics::InFlightGauge& block_in_flight() {
  static pcp::metrics::InFlightGauge metric(
      "synapse_util_metrics_block_in_flight",
      "Tracks the number of blocks currently active",
      {"block_name", std::string(pcp::metrics::SERVER_NAME_LABEL)},
      {"real_time_max", "real_time_sum"});
  return metric;
}

struct Measure::State {
  Clock* clock = nullptr;
  std::string name;
  std::string server_name;
  std::shared_ptr<pcp::logging::LoggingContext> logging_context;
  std::optional<double> start;
  pcp::metrics::InFlightGauge::RegistrationHandle in_flight_handle = 0;
  bool entered = false;
  bool exited = false;
};

Measure::Measure(Clock& clock,
                 std::string name,
                 std::string server_name,
                 bool auto_enter)
    : state_(std::make_shared<State>()) {
  state_->clock = &clock;
  state_->name = std::move(name);
  state_->server_name = std::move(server_name);

  auto curr_context = pcp::logging::current_context();
  std::shared_ptr<pcp::logging::LoggingContext> parent_context;
  if (!curr_context || curr_context->is_sentinel()) {
    pcp::logging::get_logger("synapse.util.metrics")
        ->warning("Starting metrics collection '" + state_->name +
                  "' from sentinel context: metrics will be lost");
    parent_context = nullptr;
  } else {
    parent_context = curr_context;
  }

  state_->logging_context = pcp::logging::LoggingContext::create(
      curr_context ? curr_context->to_string()
                   : std::string(pcp::logging::SENTINEL_NAME),
      state_->server_name,
      parent_context);

  if (auto_enter) {
    enter();
  }
}

Measure::~Measure() noexcept {
  if (state_ && state_->entered && !state_->exited) {
    try {
      exit();
    } catch (...) {
    }
  }
}

Measure::Measure(Measure&& other) noexcept = default;

Measure& Measure::operator=(Measure&& other) noexcept {
  if (this != &other) {
    if (state_ && state_->entered && !state_->exited) {
      try {
        exit();
      } catch (...) {
      }
    }
    state_ = std::move(other.state_);
  }
  return *this;
}

void Measure::enter() {
  if (!state_) {
    throw std::logic_error("Cannot enter a moved-from Measure");
  }
  if (state_->start.has_value()) {
    throw std::logic_error("Measure() objects cannot be re-used");
  }

  state_->start = state_->clock->time();
  state_->entered = true;
  state_->logging_context->enter();

  std::weak_ptr<State> weak_st = state_;
  state_->in_flight_handle = block_in_flight().register_entry(
      {state_->name, state_->server_name},
      [weak_st](pcp::metrics::InFlightMetricsEntry& entry) {
        auto st = weak_st.lock();
        if (!st || !st->start.has_value()) {
          return;
        }
        const double duration = std::max(0.0, st->clock->time() - *st->start);
        entry.set("real_time_max", std::max(entry.get("real_time_max"), duration));
        entry.add("real_time_sum", duration);
      });

  pcp::logging::get_logger("synapse.util.metrics")
      ->debug("Entering block " + state_->name);
}

void Measure::exit() {
  if (!state_ || !state_->start.has_value()) {
    throw std::logic_error("Measure() block exited without being entered");
  }
  if (state_->exited) {
    return;
  }
  state_->exited = true;

  auto logger = pcp::logging::get_logger("synapse.util.metrics");
  logger->debug("Exiting block " + state_->name);

  const double duration = state_->clock->time() - *state_->start;
  const auto usage = get_resource_usage();

  if (state_->in_flight_handle != 0) {
    block_in_flight().unregister_entry(
        {state_->name, state_->server_name}, state_->in_flight_handle);
    state_->in_flight_handle = 0;
  }

  state_->logging_context->exit();

  try {
    const pcp::metrics::LabelMap labels{
        {"block_name", state_->name},
        {std::string(pcp::metrics::SERVER_NAME_LABEL), state_->server_name},
    };
    block_counter().labels(labels).inc();
    block_timer().labels(labels).inc(duration);
    block_ru_utime().labels(labels).inc(usage.ru_utime);
    block_ru_stime().labels(labels).inc(usage.ru_stime);
    block_db_txn_count().labels(labels).inc(static_cast<double>(usage.db_txn_count));
    block_db_txn_duration().labels(labels).inc(usage.db_txn_duration_sec);
    block_db_sched_duration().labels(labels).inc(usage.db_sched_duration_sec);
  } catch (const std::invalid_argument& exc) {
    logger->warning("Failed to save metrics! Usage: " + usage.repr() +
                    " Error: " + exc.what());
  }
}

pcp::logging::ContextResourceUsage Measure::get_resource_usage() const {
  if (!state_ || !state_->logging_context) {
    return {};
  }
  return state_->logging_context->get_resource_usage();
}

const std::string& Measure::name() const noexcept {
  static const std::string kEmpty;
  return state_ ? state_->name : kEmpty;
}

const std::string& Measure::server_name() const noexcept {
  static const std::string kEmpty;
  return state_ ? state_->server_name : kEmpty;
}

bool Measure::is_active() const noexcept {
  return state_ && state_->entered && !state_->exited;
}

// ============================================================================
// DynamicCollectorRegistry
// ============================================================================

void DynamicCollectorRegistry::register_hook(const std::string& server_name,
                                             const std::string& metric_name,
                                             std::function<void()> hook) {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  auto& server_hooks = server_name_to_pre_update_hooks_[server_name];
  if (server_hooks.find(metric_name) != server_hooks.end()) {
    pcp::logging::get_logger("synapse.util.metrics")
        ->error("Metric named " + metric_name +
                " already registered for server " + server_name);
  }
  server_hooks[metric_name] = std::move(hook);
}

void DynamicCollectorRegistry::unregister_hooks_for_homeserver(
    const std::string& server_name) {
  std::lock_guard<std::mutex> lock(hooks_mutex_);
  server_name_to_pre_update_hooks_.erase(server_name);
}

std::vector<pcp::metrics::MetricFamily> DynamicCollectorRegistry::collect() {
  std::vector<std::function<void()>> hooks;
  {
    std::lock_guard<std::mutex> lock(hooks_mutex_);
    for (const auto& server_entry : server_name_to_pre_update_hooks_) {
      for (const auto& metric_entry : server_entry.second) {
        if (metric_entry.second) {
          hooks.push_back(metric_entry.second);
        }
      }
    }
  }
  for (const auto& hook : hooks) {
    hook();
  }
  return registry_.collect();
}

}  // namespace pcp::util
