#pragma once

// HTTP-клиент федерации Matrix, разбор имён серверов, политика IP/DNS,
// DNS SRV-резолвер (<resolv.h>), .well-known-резолвер с кэшированием и
// MatrixFederationAgent (полная спецификация обнаружения Matrix Server-Server API шаги 1..5).
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - rust/src/federation_client/server_name.rs
// - rust/src/federation_client/ip_policy.rs
// - rust/src/federation_client/dns/mod.rs + dns/addr.rs
// - synapse/http/federation/srv_resolver.py
// - synapse/http/federation/well_known_resolver.py
// - synapse/http/federation/matrix_federation_agent.py
// - synapse/http/matrixfederationclient.py

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/server.hpp"
#include "pcp/crypto/context_factory.hpp"
#include "pcp/crypto/event_signing.hpp"
#include "pcp/http/client.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/caches/specialized_caches.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/retryutils.hpp"
#include "pcp/util/runtime_helpers.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::http {

// ============================================================================
// Константы .well-known кэширования и повторных попыток
// (synapse/http/federation/well_known_resolver.py)
// ============================================================================

// Период кэширования .well-known по умолчанию (24 часа, в секундах).
inline constexpr double WELL_KNOWN_DEFAULT_CACHE_PERIOD = 24.0 * 3600.0;

// Коэффициент случайного джиттера TTL (±10%).
inline constexpr double WELL_KNOWN_DEFAULT_CACHE_PERIOD_JITTER = 0.1;

// Период кэширования отсутствующего/невалидного .well-known (1 час).
inline constexpr double WELL_KNOWN_INVALID_CACHE_PERIOD = 1.0 * 3600.0;

// Период кэширования сбоя .well-known для домена, у которого недавно была валидная запись (2 мин).
inline constexpr double WELL_KNOWN_DOWN_CACHE_PERIOD = 2.0 * 60.0;

// Сколько помнить, что у домена была валидная .well-known запись после её истечения (2 часа).
inline constexpr double WELL_KNOWN_REMEMBER_DOMAIN_HAD_VALID = 2.0 * 3600.0;

// Верхняя граница периода кэширования .well-known (48 часов).
inline constexpr double WELL_KNOWN_MAX_CACHE_PERIOD = 48.0 * 3600.0;

// Нижняя граница периода кэширования .well-known (5 минут).
inline constexpr double WELL_KNOWN_MIN_CACHE_PERIOD = 5.0 * 60.0;

// Максимально допустимый размер файла /.well-known/matrix/server (50 KiB).
inline constexpr std::size_t WELL_KNOWN_MAX_SIZE = 50 * 1024;

// Доля TTL до истечения, за которую начинается упреждающее обновление (20%).
inline constexpr double WELL_KNOWN_GRACE_PERIOD_FACTOR = 0.2;

// Количество повторных попыток загрузки .well-known для домена с недавней валидной записью.
inline constexpr int WELL_KNOWN_RETRY_ATTEMPTS = 3;

// Максимальный размер JSON-ответа федерации по умолчанию (100 MiB).
inline constexpr std::size_t FEDERATION_MAX_RESPONSE_SIZE = 100 * 1024 * 1024;

// Минимальный остаток квоты ratelimiter перед началом загрузки удалённого медиафайла (1 MiB).
inline constexpr std::int64_t REMOTE_MEDIA_MIN_RATELIMIT_BALANCE = 1024 * 1024;

// ============================================================================
// Метрики Prometheus (synapse/http/matrixfederationclient.py)
// ============================================================================

pcp::metrics::Counter& outgoing_federation_requests_counter();
pcp::metrics::Counter& incoming_federation_responses_counter();

// ============================================================================
// ServerName — строгий разбор имени сервера Matrix
// (перевод rust/src/federation_client/server_name.rs)
// ============================================================================

// Исключение некорректного имени сервера федерации (ServerNameError).
class ServerNameError : public std::invalid_argument {
 public:
  explicit ServerNameError(std::string invalid_name);

  [[nodiscard]] const std::string& invalid_name() const noexcept { return invalid_name_; }

 private:
  std::string invalid_name_;
};

// Проверенное имя сервера Matrix с сохранением исходного написания.
// Поддерживает доменные имена, строгое IPv4 (dotted-quad без ведущих нулей),
// IPv6 в квадратных скобках [::1] и опциональный порт (1..5 ASCII цифр, <= 65535).
class ServerName {
 public:
  // Разбирает и валидирует server_name; выбрасывает ServerNameError при нарушении.
  [[nodiscard]] static ServerName parse(std::string_view name);

  // Невыбрасывающий вариант parse().
  [[nodiscard]] static std::optional<ServerName> try_parse(std::string_view name) noexcept;

  // Исходная строка server_name без изменений (используется в Host и X-Matrix).
  [[nodiscard]] const std::string& as_str() const noexcept { return name_; }

  // Хост в исходном написании (для IPv6 сохраняет квадратные скобки "[...]").
  [[nodiscard]] std::string_view host_str() const noexcept {
    return std::string_view(name_).substr(0, host_len_);
  }

  // Хост без квадратных скобок (для подключения/SNI/DNS).
  [[nodiscard]] std::string host_unbracketed() const;

  // Явно указанный порт, либо std::nullopt.
  [[nodiscard]] std::optional<std::uint16_t> port() const noexcept { return port_; }

  // Разобранный IP-адрес, если хост является IPv4/IPv6-литералом.
  [[nodiscard]] const std::optional<pcp::util::IpAddress>& ip() const noexcept { return ip_; }

  [[nodiscard]] bool is_ip_literal() const noexcept { return ip_.has_value(); }

  [[nodiscard]] bool operator==(const ServerName& other) const noexcept = default;

 private:
  ServerName(std::string name,
             std::size_t host_len,
             std::optional<pcp::util::IpAddress> ip,
             std::optional<std::uint16_t> port);

  std::string name_;
  std::size_t host_len_ = 0;
  std::optional<pcp::util::IpAddress> ip_;
  std::optional<std::uint16_t> port_;
};

// Строгая проверка destination согласно _parse_destination_strict (matrixfederationclient.py:114).
// Выбрасывает std::invalid_argument при невалидном имени или порте.
[[nodiscard]] std::pair<std::string, std::optional<std::uint16_t>>
parse_destination_strict(std::string_view destination);

// ============================================================================
// Политика IP и DNS-резолвер федерации
// (перевод rust/src/federation_client/ip_policy.rs, dns/mod.rs, dns/addr.rs)
// ============================================================================

// Исключение некорректной CIDR-записи (CidrError из ip_policy.rs).
class CidrError : public std::invalid_argument {
 public:
  explicit CidrError(std::string bad_cidr);
  [[nodiscard]] const std::string& bad_cidr() const noexcept { return bad_cidr_; }

 private:
  std::string bad_cidr_;
};

// Строгий разбор CIDR-диапазонов (требует явный "/prefix", отклоняет невалидные префиксы).
[[nodiscard]] pcp::util::IpSet parse_strict_cidr_ip_set(
    std::span<const std::string_view> cidrs);
[[nodiscard]] pcp::util::IpSet parse_strict_cidr_ip_set(
    const std::vector<std::string>& cidrs);

// Политика фильтрации IP-адресов федерации: адрес отклоняется, если он входит в blocklist
// и не входит в allowlist (без смешивания версий IPv4/IPv6, как в ip_policy.rs / netaddr).
struct IpPolicy {
  pcp::util::IpSet blocklist;
  pcp::util::IpSet allowlist;

  [[nodiscard]] bool blocks(const pcp::util::IpAddress& ip) const noexcept;
};

// Конечная точка сокета (IPv4/IPv6 + порт).
struct SocketEndpoint {
  pcp::util::IpAddress ip;
  std::uint16_t port = 0;

  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] bool operator==(const SocketEndpoint&) const noexcept = default;
};

// Интерфейс разрешения доменного имени в список адресов (AddrLookup из dns/mod.rs).
class AddrLookup {
 public:
  virtual ~AddrLookup() = default;
  [[nodiscard]] virtual std::vector<SocketEndpoint> lookup(
      const std::string& host,
      std::uint16_t port) = 0;
};

// Реализация AddrLookup поверх разделяемого пула потоков getaddrinfo
// (перевод GaiLookup из rust/src/federation_client/dns/addr.rs).
class GaiLookup final : public AddrLookup {
 public:
  // Первый вызов задаёт размер общепроцессного пула потоков (по умолчанию 20).
  explicit GaiLookup(std::size_t threads = 20);

  [[nodiscard]] std::vector<SocketEndpoint> lookup(
      const std::string& host,
      std::uint16_t port) override;

  [[nodiscard]] std::size_t pool_size() const noexcept;

  struct Pool;

 private:
  std::shared_ptr<Pool> pool_;
};

// Причина отказа DNS-разрешения с политикой IP (LookupFailure из dns/mod.rs).
enum class LookupFailureKind : std::uint8_t {
  Failed,
  NoAddresses,
  Blocked,
};

class LookupFailure : public DnsLookupError {
 public:
  LookupFailure(LookupFailureKind kind,
                std::string message,
                std::vector<pcp::util::IpAddress> blocked_ips = {});

  [[nodiscard]] LookupFailureKind kind() const noexcept { return kind_; }
  [[nodiscard]] const std::vector<pcp::util::IpAddress>& blocked_ips() const noexcept {
    return blocked_ips_;
  }

 private:
  LookupFailureKind kind_;
  std::vector<pcp::util::IpAddress> blocked_ips_;
};

// DNS-резолвер, применяющий IpPolicy ко всем возвращённым адресам:
// наличие хотя бы одного заблокированного IP отклоняет весь ответ (dns/mod.rs::Resolver).
class DnsPolicyResolver {
 public:
  DnsPolicyResolver(std::shared_ptr<AddrLookup> addr_lookup, IpPolicy policy);

  [[nodiscard]] std::vector<SocketEndpoint> addresses(
      const std::string& host,
      std::uint16_t port) const;

  [[nodiscard]] const IpPolicy& policy() const noexcept { return policy_; }

 private:
  std::shared_ptr<AddrLookup> addr_lookup_;
  IpPolicy policy_;
};

// ============================================================================
// DNS SRV-резолвер (<resolv.h> res_nquery + RFC 2782 взвешенный выбор + кэш)
// (перевод synapse/http/federation/srv_resolver.py)
// ============================================================================

// Запись отдельного сервера-кандидата из DNS SRV (или прямого адреса).
struct Server {
  std::string host;
  std::uint16_t port = 0;
  std::uint16_t priority = 0;
  std::uint16_t weight = 0;
  // Метка времени истечения записи в кэше (в секундах эпохи Unix).
  std::int64_t expires = 0;

  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] bool operator==(const Server&) const = default;
};

// Сортирует список SRV-записей по возрастанию priority и выполняет взвешенную
// случайную перестановку внутри каждой группы priority по RFC 2782
// (перевод _sort_server_list из synapse/http/federation/srv_resolver.py).
[[nodiscard]] std::vector<Server> sort_server_list(std::vector<Server> server_list);

// Статус низкоуровневого DNS SRV-запроса.
enum class SrvQueryStatus : std::uint8_t {
  Ok,
  NameError,       // NXDOMAIN / NO_DATA -> пустой список (fallback)
  NotImplemented,  // NOTIMP (например, .onion) -> пустой список (fallback)
  DomainError,     // SERVFAIL / таймаут / сетевой сбой -> fallback на кэш или исключение
};

// Одна разобранная ресурсная запись DNS SRV (TYPE 33, RFC 2782).
struct SrvRecord {
  std::string target;
  std::uint16_t port = 0;
  std::uint16_t priority = 0;
  std::uint16_t weight = 0;
  std::uint32_t ttl = 0;

  [[nodiscard]] bool operator==(const SrvRecord&) const = default;
};

// Результат выполнения DNS SRV-запроса.
struct SrvQueryResponse {
  SrvQueryStatus status = SrvQueryStatus::Ok;
  std::vector<SrvRecord> records;
  std::string error_message;
};

// Исключение временного/доменного сбоя DNS SRV (аналог twisted.names.error.DomainError).
class SrvDomainError : public DnsLookupError {
 public:
  explicit SrvDomainError(const std::string& msg) : DnsLookupError(msg) {}
};

// Исключение явной недоступности службы (единственная SRV-запись с target "." по RFC 2782).
class SrvServiceUnavailableError : public ConnectionFailedError {
 public:
  explicit SrvServiceUnavailableError(const std::string& msg)
      : ConnectionFailedError(msg) {}
};

// Разбирает бинарный DNS-ответ (RFC 1035 / RFC 2782) и извлекает все SRV-записи (TYPE 33).
[[nodiscard]] SrvQueryResponse parse_dns_srv_response(
    std::span<const std::uint8_t> packet);

// Кэширующий DNS SRV-резолвер поверх <resolv.h> res_nquery (перевод SrvResolver).
class SrvResolver {
 public:
  using SrvQueryFunc = std::function<SrvQueryResponse(const std::string& service_name)>;
  using TimeFunc = std::function<double()>;

  explicit SrvResolver(SrvQueryFunc query_func = {}, TimeFunc get_time = {});
  SrvResolver(pcp::util::Clock& clock, SrvQueryFunc query_func = {});

  // Выполняет поиск SRV-записей для service_name (например, "_matrix-fed._tcp.matrix.org").
  // Возвращает отсортированный по priority/weight список Server либо пустой вектор при NXDOMAIN/NOTIMP.
  [[nodiscard]] std::vector<Server> resolve_service(const std::string& service_name);

  // Очищает внутренний кэш SRV-записей.
  void clear_cache();

  // Системный DNS SRV-запрос через <resolv.h> res_nquery (C_IN / T_SRV).
  [[nodiscard]] static SrvQueryResponse system_query_srv(const std::string& service_name);

 private:
  SrvQueryFunc query_func_;
  TimeFunc get_time_;
  mutable std::mutex cache_mutex_;
  std::unordered_map<std::string, std::vector<Server>> cache_;
};

// ============================================================================
// WellKnownResolver (/.well-known/matrix/server с кэшированием и TTL clamping)
// (перевод synapse/http/federation/well_known_resolver.py)
// ============================================================================

// Результат разрешения /.well-known/matrix/server (WellKnownLookupResult).
struct WellKnownLookupResult {
  std::optional<std::string> delegated_server;

  [[nodiscard]] bool operator==(const WellKnownLookupResult&) const = default;
};

// Разбирает заголовки Cache-Control в карту директив (ключи в нижнем регистре).
[[nodiscard]] std::map<std::string, std::optional<std::string>>
parse_cache_control(const Headers& headers);

// Разбирает HTTP-дату (IMF-fixdate / RFC 850 / asctime) в секунды эпохи Unix.
[[nodiscard]] std::optional<double> parse_http_date(std::string_view value);

// Вычисляет период кэширования (в секундах) из заголовков Cache-Control / Expires.
[[nodiscard]] std::optional<double> cache_period_from_headers(
    const Headers& headers,
    double time_now);

// Резолвер делегирования серверов Matrix через HTTPS GET /.well-known/matrix/server.
class WellKnownResolver {
 public:
  WellKnownResolver(
      std::string server_name,
      pcp::util::Clock& clock,
      std::shared_ptr<HttpAgent> agent,
      std::string user_agent);

  // Запрашивает и разбирает .well-known для server_name с учётом кэша, grace period,
  // временных/постоянных ошибок, ограничения 50 KiB и повторных попыток.
  [[nodiscard]] WellKnownLookupResult get_well_known(std::string_view server_name);

  // Очищает кэши well-known и had-valid-well-known.
  void clear_cache();

  [[nodiscard]] const std::string& server_name() const noexcept { return server_name_; }
  [[nodiscard]] const std::string& user_agent() const noexcept { return user_agent_; }

 private:
  struct FetchFailure : public std::runtime_error {
    bool temporary = false;
    FetchFailure(bool temp, std::string msg)
        : std::runtime_error(std::move(msg)), temporary(temp) {}
  };

  std::pair<std::string, double> fetch_well_known(const std::string& server_name);
  HttpClientResponse make_well_known_request(const std::string& server_name, bool retry);

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<HttpAgent> well_known_agent_;
  std::string user_agent_;
  pcp::util::caches::TtlCache<std::string, std::optional<std::string>> well_known_cache_;
  pcp::util::caches::TtlCache<std::string, bool> had_valid_well_known_cache_;
};

// ============================================================================
// MatrixFederationAgent — полное обнаружение серверов по спецификации Matrix (шаги 1..5)
// (перевод synapse/http/federation/matrix_federation_agent.py)
// ============================================================================

// Результат всех 5 шагов обнаружения сервера федерации Matrix.
struct FederationDiscoveryResult {
  // Итоговое значение netloc для заголовка Host (делегированное или исходное).
  std::string host_header;
  // Имя хоста (или IP-литерал) для SNI и проверки сертификата TLS (до SRV-разрешения).
  std::string tls_verify_host;
  // Упорядоченный список целей (host, port) для попыток TCP/TLS-подключения.
  std::vector<Server> targets;
  // Признаки того, какие этапы спецификации сработали.
  bool used_well_known = false;
  bool used_srv = false;
};

// Агент отправки федеративных HTTP-запросов по схеме matrix-federation:// (и https://).
// Реализует все 5 шагов Matrix Server-Server Discovery:
//   1. IP-литерал -> (ip, port или 8448), без .well-known и SRV.
//   2. Явный порт -> (host, port), без .well-known и SRV.
//   3. /.well-known/matrix/server -> переписывание Host и TLS-хоста, затем шаги 3a/3b/3c.
//   4. SRV _matrix-fed._tcp.<host>, fallback на устаревший _matrix._tcp.<host>.
//   5. Fallback на (host, 8448).
class MatrixFederationAgent : public HttpAgent {
 public:
  struct Options {
    std::string server_name;
    pcp::util::Clock* clock = nullptr;
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_client_options_factory;
    std::string user_agent;
    std::optional<pcp::util::IpSet> ip_allowlist;
    pcp::util::IpSet ip_blocklist;
    std::optional<pcp::config::ProxyConfig> proxy_config;
    std::shared_ptr<SrvResolver> srv_resolver;
    std::shared_ptr<WellKnownResolver> well_known_resolver;
    BlocklistingDnsResolver::LookupFunc custom_dns_lookup;
    double connect_timeout_sec = DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC;
  };

  explicit MatrixFederationAgent(Options options);
  ~MatrixFederationAgent() override = default;

  // Выполняет все 5 шагов Matrix Server Discovery для заданного server_name.
  [[nodiscard]] FederationDiscoveryResult resolve_destination(
      std::string_view server_name);

  // Отправляет запрос по схеме matrix-federation:// (или https://).
  [[nodiscard]] HttpClientResponse request(
      std::string_view method,
      std::string_view uri,
      const Headers& headers = Headers{},
      const std::optional<std::string>& body = std::nullopt,
      const HttpRequestOptions& options = HttpRequestOptions{}) override;

  [[nodiscard]] const std::shared_ptr<SrvResolver>& srv_resolver() const noexcept {
    return srv_resolver_;
  }
  [[nodiscard]] const std::shared_ptr<WellKnownResolver>& well_known_resolver()
      const noexcept {
    return well_known_resolver_;
  }
  [[nodiscard]] const std::shared_ptr<HttpConnectionPool>& pool() const noexcept {
    return pool_;
  }

 private:
  std::vector<Server> resolve_srv_or_default(const std::string& host,
                                             std::optional<std::uint16_t> explicit_port,
                                             bool& used_srv);

  std::unique_ptr<TransportConnection> connect_to_targets(
      const std::vector<Server>& targets,
      const std::string& tls_verify_host,
      double connect_timeout_sec,
      std::chrono::steady_clock::time_point deadline);

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory_;
  std::string user_agent_;
  std::shared_ptr<BlocklistingDnsResolver> blocklisting_resolver_;
  std::shared_ptr<BlocklistingDnsResolver> proxy_resolver_;
  std::optional<pcp::config::ProxyConfig> proxy_config_;
  std::optional<ParsedProxy> https_proxy_;
  std::shared_ptr<HttpConnectionPool> pool_;
  std::shared_ptr<SrvResolver> srv_resolver_;
  std::shared_ptr<WellKnownResolver> well_known_resolver_;
  double connect_timeout_sec_ = DEFAULT_HTTP_ENDPOINT_TIMEOUT_SEC;
};

// ============================================================================
// MatrixFederationRequest, парсеры ответов и MatrixFederationHttpClient
// (перевод synapse/http/matrixfederationclient.py)
// ============================================================================

// Проверяет, что заголовок Content-Type ответа совпадает с expected_content_type
// (без учёта параметров после ';'). При несоответствии бросает RequestSendFailed(can_retry=false).
void check_content_type_is(const Headers& headers,
                           std::string_view expected_content_type);

// Описание исходящего федеративного запроса с уникальным txn_id ("<METHOD>-O-<N>").
struct MatrixFederationRequest {
  std::string method;
  std::string path;
  std::string destination;
  std::optional<pcp::Json> json;
  std::function<pcp::Json()> json_callback;
  std::optional<QueryParams> query;
  std::string txn_id;
  std::string uri;

  // Создаёт запрос, генерирует уникальный txn_id и (при generate_uri == true)
  // собирает URI схемы matrix-federation://<destination><path>[?<query>].
  [[nodiscard]] static MatrixFederationRequest create(
      std::string method,
      std::string path,
      std::string destination,
      std::optional<pcp::Json> json = std::nullopt,
      std::function<pcp::Json()> json_callback = {},
      std::optional<QueryParams> query = std::nullopt,
      bool generate_uri = true,
      std::string explicit_uri = "");

  // Возвращает копию запроса с изменённым path (и пересобранным uri / новым txn_id).
  [[nodiscard]] MatrixFederationRequest with_path(std::string new_path) const;

  // Возвращает копию запроса с явно заданным uri (для 307/308 redirect).
  [[nodiscard]] MatrixFederationRequest with_uri(std::string new_uri) const;

  // Возвращает тело JSON (вызывая json_callback, если он задан).
  [[nodiscard]] std::optional<pcp::Json> get_json() const;
};

// Абстрактный потоковый парсер тела федеративного ответа (ByteParser[T]).
template <typename T>
class ByteParser {
 public:
  virtual ~ByteParser() = default;

  // Ожидаемый MIME-тип ответа (например, "application/json").
  [[nodiscard]] virtual std::string_view content_type() const noexcept = 0;

  // Максимально допустимый размер ответа в байтах (по умолчанию 100 MiB).
  [[nodiscard]] virtual std::size_t max_response_size() const noexcept {
    return FEDERATION_MAX_RESPONSE_SIZE;
  }

  // Принимает очередную порцию байтов тела ответа.
  virtual void write(std::string_view data) = 0;

  // Завершает разбор и возвращает итоговое значение T (либо выбрасывает std::runtime_error /
  // std::invalid_argument при невалидных данных).
  [[nodiscard]] virtual T finish() = 0;
};

// Парсер JSON-объекта ответа федерации (JsonParser из matrixfederationclient.py).
class JsonParser : public ByteParser<pcp::Json> {
 public:
  [[nodiscard]] std::string_view content_type() const noexcept override {
    return "application/json";
  }

  void write(std::string_view data) override;
  [[nodiscard]] pcp::Json finish() override;

 private:
  std::string buffer_;
};

// Парсер устаревшего ответа /send_join и /send_leave формата [int, JsonObject]
// (LegacyJsonSendParser из matrixfederationclient.py).
class LegacyJsonSendParser : public ByteParser<std::pair<int, pcp::Json>> {
 public:
  [[nodiscard]] std::string_view content_type() const noexcept override {
    return "application/json";
  }

  void write(std::string_view data) override;
  [[nodiscard]] std::pair<int, pcp::Json> finish() override;

 private:
  std::string buffer_;
};

// Результат загрузки файла методом MatrixFederationHttpClient::get_file.
struct FederationGetFileResult {
  std::size_t length = 0;
  RawHeaders headers;
};

// Результат загрузки файла методом MatrixFederationHttpClient::federation_get_file (MSC3916).
struct FederationMultipartFileResult {
  std::size_t length = 0;
  RawHeaders headers;
  std::string json_bytes;
};

// HTTP-клиент федерации Matrix с подписью X-Matrix, экспоненциальным backoff
// через RetryLimiter, короткой/длинной стратегией повторов, AwakenableSleeper,
// поддержкой проксирования через выделенные воркеры и загрузкой медиа (MSC3916).
class MatrixFederationHttpClient {
 public:
  struct Options {
    const pcp::config::HomeServerConfig* config = nullptr;
    pcp::util::Clock* clock = nullptr;
    pcp::util::RetryTimingsStore* store = nullptr;
    pcp::crypto::SigningKey signing_key;
    std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_client_options_factory;
    pcp::util::RemoteServerUpCallback on_notify_remote_server_up;
    pcp::util::RemoteServerUpCallback on_replication_remote_server_up;
    pcp::util::BackgroundRunner background_runner;
    // Необязательные переопределения для модульного тестирования и кастомных конфигураций.
    std::shared_ptr<HttpAgent> custom_agent;
    std::shared_ptr<SrvResolver> custom_srv_resolver;
    std::shared_ptr<WellKnownResolver> custom_well_known_resolver;
    BlocklistingDnsResolver::LookupFunc custom_dns_lookup;
  };

  explicit MatrixFederationHttpClient(Options options);

  MatrixFederationHttpClient(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      pcp::util::RetryTimingsStore& store,
      const pcp::crypto::SigningKey& signing_key,
      std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_client_options_factory = nullptr);

  ~MatrixFederationHttpClient() = default;

  MatrixFederationHttpClient(const MatrixFederationHttpClient&) = delete;
  MatrixFederationHttpClient& operator=(const MatrixFederationHttpClient&) = delete;

  // Сигнализирует остановку клиента: немедленно прерывает ожидания повторов.
  void shutdown();

  // Будит спящие повторные попытки для удалённого сервера, когда он снова стал доступен.
  void wake_destination(const std::string& destination);

  // Формирует список значений заголовка Authorization ("X-Matrix ...") для федеративного
  // запроса или запроса к identity-серверу (destination_is).
  [[nodiscard]] std::vector<std::string> build_auth_headers(
      const std::optional<std::string>& destination,
      std::string_view method,
      std::string_view url_bytes,
      const std::optional<pcp::Json>& content = std::nullopt,
      const std::optional<std::string>& destination_is = std::nullopt) const;

  // --- PUT JSON ---

  [[nodiscard]] pcp::Json put_json(
      const std::string& destination,
      const std::string& path,
      const std::optional<QueryParams>& args = std::nullopt,
      const std::optional<pcp::Json>& data = std::nullopt,
      std::function<pcp::Json()> json_data_callback = {},
      bool long_retries = false,
      std::optional<std::int64_t> timeout_ms = std::nullopt,
      bool ignore_backoff = false,
      bool backoff_on_404 = false,
      bool try_trailing_slash_on_400 = false,
      bool backoff_on_all_error_codes = false);

  template <typename T>
  [[nodiscard]] T put_json_with_parser(
      const std::string& destination,
      const std::string& path,
      ByteParser<T>& parser,
      const std::optional<QueryParams>& args = std::nullopt,
      const std::optional<pcp::Json>& data = std::nullopt,
      std::function<pcp::Json()> json_data_callback = {},
      bool long_retries = false,
      std::optional<std::int64_t> timeout_ms = std::nullopt,
      bool ignore_backoff = false,
      bool backoff_on_404 = false,
      bool try_trailing_slash_on_400 = false,
      bool backoff_on_all_error_codes = false);

  // --- POST JSON ---

  [[nodiscard]] pcp::Json post_json(
      const std::string& destination,
      const std::string& path,
      const std::optional<pcp::Json>& data = std::nullopt,
      bool long_retries = false,
      std::optional<std::int64_t> timeout_ms = std::nullopt,
      bool ignore_backoff = false,
      const std::optional<QueryParams>& args = std::nullopt);

  // --- GET JSON ---

  [[nodiscard]] pcp::Json get_json(
      const std::string& destination,
      const std::string& path,
      const std::optional<QueryParams>& args = std::nullopt,
      bool retry_on_dns_fail = true,
      std::optional<std::int64_t> timeout_ms = std::nullopt,
      bool ignore_backoff = false,
      bool try_trailing_slash_on_400 = false);

  template <typename T>
  [[nodiscard]] T get_json_with_parser(
      const std::string& destination,
      const std::string& path,
      ByteParser<T>& parser,
      const std::optional<QueryParams>& args = std::nullopt,
      bool retry_on_dns_fail = true,
      std::optional<std::int64_t> timeout_ms = std::nullopt,
      bool ignore_backoff = false,
      bool try_trailing_slash_on_400 = false);

  [[nodiscard]] std::pair<pcp::Json, RawHeaders> get_json_with_headers(
      const std::string& destination,
      const std::string& path,
      const std::optional<QueryParams>& args = std::nullopt,
      bool retry_on_dns_fail = true,
      std::optional<std::int64_t> timeout_ms = std::nullopt,
      bool ignore_backoff = false,
      bool try_trailing_slash_on_400 = false);

  template <typename T>
  [[nodiscard]] std::pair<T, RawHeaders> get_json_with_headers_and_parser(
      const std::string& destination,
      const std::string& path,
      ByteParser<T>& parser,
      const std::optional<QueryParams>& args = std::nullopt,
      bool retry_on_dns_fail = true,
      std::optional<std::int64_t> timeout_ms = std::nullopt,
      bool ignore_backoff = false,
      bool try_trailing_slash_on_400 = false);

  // --- DELETE JSON ---

  [[nodiscard]] pcp::Json delete_json(
      const std::string& destination,
      const std::string& path,
      bool long_retries = false,
      std::optional<std::int64_t> timeout_ms = std::nullopt,
      bool ignore_backoff = false,
      const std::optional<QueryParams>& args = std::nullopt);

  // --- Прямой разовый запрос (для MSC4512 / appservice_proxy) ---

  [[nodiscard]] pcp::Json send_direct_request(
      std::string_view method,
      const std::string& destination,
      const std::string& path,
      const std::optional<QueryParams>& args = std::nullopt,
      const std::optional<pcp::Json>& json_body = std::nullopt,
      std::optional<std::int64_t> timeout_ms = std::nullopt);

  // --- Загрузка удалённых файлов и медиа (обычная и MSC3916 multipart/mixed) ---

  [[nodiscard]] FederationGetFileResult get_file(
      const std::string& destination,
      const std::string& path,
      std::ostream& output_stream,
      pcp::api::Ratelimiter& download_ratelimiter,
      const std::string& ip_address,
      std::size_t max_size,
      const std::optional<QueryParams>& args = std::nullopt,
      bool retry_on_dns_fail = true,
      bool ignore_backoff = false,
      bool follow_redirects = false);

  [[nodiscard]] FederationMultipartFileResult federation_get_file(
      const std::string& destination,
      const std::string& path,
      std::ostream& output_stream,
      pcp::api::Ratelimiter& download_ratelimiter,
      const std::string& ip_address,
      std::size_t max_size,
      const std::optional<QueryParams>& args = std::nullopt,
      bool retry_on_dns_fail = true,
      bool ignore_backoff = false);

  // Геттеры и диагностика.
  [[nodiscard]] const std::shared_ptr<HttpAgent>& agent() const noexcept { return agent_; }
  [[nodiscard]] const std::string& server_name() const noexcept { return server_name_; }
  [[nodiscard]] double default_timeout_seconds() const noexcept {
    return default_timeout_seconds_;
  }
  [[nodiscard]] bool is_shutdown() const noexcept {
    return is_shutdown_.load(std::memory_order_acquire);
  }

 private:
  struct SendRequestParams {
    bool retry_on_dns_fail = true;
    std::optional<std::int64_t> timeout_ms;
    bool long_retries = false;
    bool ignore_backoff = false;
    bool backoff_on_404 = false;
    bool backoff_on_all_error_codes = false;
    bool follow_redirects = false;
    std::optional<std::size_t> max_response_size;
  };

  HttpClientResponse send_request_with_optional_trailing_slash(
      const MatrixFederationRequest& request,
      bool try_trailing_slash_on_400,
      const SendRequestParams& params);

  HttpClientResponse send_request(
      const MatrixFederationRequest& request,
      const SendRequestParams& params);

  template <typename T>
  T handle_response(
      double timeout_sec,
      const MatrixFederationRequest& request,
      const HttpClientResponse& response,
      std::int64_t start_ms,
      ByteParser<T>& parser);

  void log_completed_request(
      const MatrixFederationRequest& request,
      const HttpClientResponse& response,
      std::int64_t start_ms,
      std::size_t length) const;

  void log_parse_error(
      const MatrixFederationRequest& request,
      std::string_view kind,
      std::size_t max_size = 0) const;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string server_name_;
  pcp::crypto::RequestSigner request_signer_;
  pcp::util::Clock* clock_ = nullptr;
  pcp::util::RetryTimingsStore* store_ = nullptr;
  std::string version_string_;

  std::shared_ptr<HttpAgent> agent_;
  std::unique_ptr<SimpleHttpClient> simple_http_client_;

  double default_timeout_seconds_ = 60.0;
  double max_long_retry_delay_seconds_ = 60.0;
  double max_short_retry_delay_seconds_ = 2.0;
  std::int64_t max_long_retries_ = 10;
  std::int64_t max_short_retries_ = 3;

  pcp::util::RetryConfig retry_config_{};
  pcp::util::RemoteServerUpCallback on_notify_remote_server_up_;
  pcp::util::RemoteServerUpCallback on_replication_remote_server_up_;
  pcp::util::BackgroundRunner background_runner_;

  pcp::util::AwakenableSleeper sleeper_;
  pcp::util::Linearizer remote_download_linearizer_;
  std::atomic<bool> is_shutdown_{false};
};

// ============================================================================
// Шаблонные реализации MatrixFederationHttpClient (handle_response / *_with_parser)
// ============================================================================

template <typename T>
T MatrixFederationHttpClient::handle_response(
    double /*timeout_sec*/,
    const MatrixFederationRequest& request,
    const HttpClientResponse& response,
    std::int64_t start_ms,
    ByteParser<T>& parser) {
  const std::size_t max_response_size = parser.max_response_size();
  bool finished = false;
  std::size_t length = 0;

  try {
    check_content_type_is(response.headers, parser.content_type());
    length = read_body_with_max_size(
        response,
        [&parser](std::string_view chunk) { parser.write(chunk); },
        max_response_size);
    finished = true;
    T value = parser.finish();
    log_completed_request(request, response, start_ms, length);
    return value;
  } catch (const BodyExceededMaxSize& e) {
    if (!finished) {
      try {
        (void)parser.finish();
      } catch (...) {
      }
    }
    log_parse_error(request, "max_size", max_response_size);
    throw pcp::api::RequestSendFailed(e, /*can_retry=*/false);
  } catch (const pcp::api::RequestSendFailed&) {
    if (!finished) {
      try {
        (void)parser.finish();
      } catch (...) {
      }
    }
    throw;
  } catch (const pcp::util::TimeoutError& e) {
    if (!finished) {
      try {
        (void)parser.finish();
      } catch (...) {
      }
    }
    log_parse_error(request, "timeout");
    throw pcp::api::RequestSendFailed(e, /*can_retry=*/true);
  } catch (const ResponseFailedError& e) {
    if (!finished) {
      try {
        (void)parser.finish();
      } catch (...) {
      }
    }
    log_parse_error(request, "response_failed");
    throw pcp::api::RequestSendFailed(e, /*can_retry=*/true);
  } catch (const std::exception& e) {
    if (!finished) {
      try {
        (void)parser.finish();
      } catch (...) {
      }
    }
    log_parse_error(request, "parse");
    throw pcp::api::RequestSendFailed(e, /*can_retry=*/false);
  }
}

template <typename T>
T MatrixFederationHttpClient::put_json_with_parser(
    const std::string& destination,
    const std::string& path,
    ByteParser<T>& parser,
    const std::optional<QueryParams>& args,
    const std::optional<pcp::Json>& data,
    std::function<pcp::Json()> json_data_callback,
    bool long_retries,
    std::optional<std::int64_t> timeout_ms,
    bool ignore_backoff,
    bool backoff_on_404,
    bool try_trailing_slash_on_400,
    bool backoff_on_all_error_codes) {
  const auto req = MatrixFederationRequest::create(
      "PUT", path, destination, data, std::move(json_data_callback), args);
  const std::int64_t start_ms = clock_->time_msec();

  SendRequestParams params;
  params.backoff_on_404 = backoff_on_404;
  params.ignore_backoff = ignore_backoff;
  params.long_retries = long_retries;
  params.timeout_ms = timeout_ms;
  params.backoff_on_all_error_codes = backoff_on_all_error_codes;
  params.max_response_size = parser.max_response_size();

  const HttpClientResponse response =
      send_request_with_optional_trailing_slash(req, try_trailing_slash_on_400, params);

  const double sec_timeout =
      timeout_ms.has_value() ? (static_cast<double>(*timeout_ms) / 1000.0)
                             : default_timeout_seconds_;
  return handle_response(sec_timeout, req, response, start_ms, parser);
}

template <typename T>
std::pair<T, RawHeaders> MatrixFederationHttpClient::get_json_with_headers_and_parser(
    const std::string& destination,
    const std::string& path,
    ByteParser<T>& parser,
    const std::optional<QueryParams>& args,
    bool retry_on_dns_fail,
    std::optional<std::int64_t> timeout_ms,
    bool ignore_backoff,
    bool try_trailing_slash_on_400) {
  const auto req = MatrixFederationRequest::create(
      "GET", path, destination, std::nullopt, {}, args);
  const std::int64_t start_ms = clock_->time_msec();

  SendRequestParams params;
  params.backoff_on_404 = false;
  params.ignore_backoff = ignore_backoff;
  params.retry_on_dns_fail = retry_on_dns_fail;
  params.timeout_ms = timeout_ms;
  params.max_response_size = parser.max_response_size();

  const HttpClientResponse response =
      send_request_with_optional_trailing_slash(req, try_trailing_slash_on_400, params);
  RawHeaders headers = response.raw_headers();

  const double sec_timeout =
      timeout_ms.has_value() ? (static_cast<double>(*timeout_ms) / 1000.0)
                             : default_timeout_seconds_;
  T parsed = handle_response(sec_timeout, req, response, start_ms, parser);
  return {std::move(parsed), std::move(headers)};
}

template <typename T>
T MatrixFederationHttpClient::get_json_with_parser(
    const std::string& destination,
    const std::string& path,
    ByteParser<T>& parser,
    const std::optional<QueryParams>& args,
    bool retry_on_dns_fail,
    std::optional<std::int64_t> timeout_ms,
    bool ignore_backoff,
    bool try_trailing_slash_on_400) {
  auto [parsed, headers] = get_json_with_headers_and_parser(
      destination,
      path,
      parser,
      args,
      retry_on_dns_fail,
      timeout_ms,
      ignore_backoff,
      try_trailing_slash_on_400);
  (void)headers;
  return std::move(parsed);
}

}  // namespace pcp::http
