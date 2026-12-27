#pragma once

// Вспомогательные компоненты времени выполнения Matrix Synapse:
// - GaiResolver + IpAddress / IpNetwork / IpSet (synapse/util/gai_resolver.py)
// - BackgroundFileConsumer / FileConsumer (synapse/util/file_consumer.py)
// - TemplateRenderer / TemplateEnvironment (synapse/util/templates.py)
// - EventUtil и строгие модели валидации событий (synapse/util/events.py)
// - ModuleLoader / ConfigError (synapse/util/module_loader.py)
// - Measure / measure_func / DynamicCollectorRegistry (synapse/util/metrics.py)

#include "pcp/pch.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/clock.hpp"

#include <array>
#include <compare>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <optional>
#include <ostream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

struct sockaddr;

namespace pcp::util {

// ============================================================================
// Часть 1: IpAddress, IpNetwork, IpSet и GaiResolver
// (перевод synapse/util/gai_resolver.py + IPv4/IPv6 CIDR сопоставление)
// ============================================================================

enum class IpVersion : std::uint8_t {
  V4 = 4,
  V6 = 6,
};

// Неизменяемое представление IPv4 или IPv6 адреса с поддержкой IPv4-mapped IPv6.
class IpAddress {
 public:
  IpAddress() noexcept = default;

  static std::optional<IpAddress> parse(std::string_view text) noexcept;
  static IpAddress from_string(std::string_view text);
  static IpAddress from_ipv4(std::uint32_t host_order_addr) noexcept;
  static IpAddress from_ipv4_bytes(std::array<std::uint8_t, 4> bytes) noexcept;
  static IpAddress from_ipv6_bytes(std::array<std::uint8_t, 16> bytes,
                                   std::uint32_t scope_id = 0) noexcept;
  static std::optional<IpAddress> from_sockaddr(const ::sockaddr* sa) noexcept;

  IpVersion version() const noexcept { return version_; }
  bool is_ipv4() const noexcept { return version_ == IpVersion::V4; }
  bool is_ipv6() const noexcept { return version_ == IpVersion::V6; }

  const std::array<std::uint8_t, 16>& raw_bytes() const noexcept { return bytes_; }
  std::uint32_t ipv4_uint32() const noexcept;
  std::uint32_t scope_id() const noexcept { return scope_id_; }

  // Проверяет, является ли IPv6-адрес отображённым IPv4 (::ffff:0:0/96), и извлекает IPv4.
  bool is_ipv4_mapped() const noexcept;
  std::optional<IpAddress> unmap_ipv4() const noexcept;

  bool is_loopback() const noexcept;
  bool is_private() const noexcept;
  bool is_link_local() const noexcept;
  bool is_multicast() const noexcept;
  bool is_unspecified() const noexcept;
  bool is_global() const noexcept;

  std::string to_string() const;

  bool operator==(const IpAddress& other) const noexcept;
  std::strong_ordering operator<=>(const IpAddress& other) const noexcept;

 private:
  IpVersion version_ = IpVersion::V4;
  std::array<std::uint8_t, 16> bytes_{};
  std::uint32_t scope_id_ = 0;
};

// Подсеть IPv4/IPv6 в нотации CIDR (например, "10.0.0.0/8", "::1/128", "192.168.1.5").
class IpNetwork {
 public:
  IpNetwork() noexcept = default;
  IpNetwork(const IpAddress& address, std::uint8_t prefix_length);

  static std::optional<IpNetwork> parse(std::string_view cidr) noexcept;
  static IpNetwork from_string(std::string_view cidr);

  IpVersion version() const noexcept { return network_.version(); }
  const IpAddress& network_address() const noexcept { return network_; }
  std::uint8_t prefix_length() const noexcept { return prefix_length_; }

  // Проверяет принадлежность адреса подсети (при match_ipv4_mapped также проверяет unmap_ipv4).
  bool contains(const IpAddress& addr,
                bool match_ipv4_mapped = false) const noexcept;
  bool overlaps(const IpNetwork& other) const noexcept;

  std::string to_string() const;

  bool operator==(const IpNetwork& other) const noexcept = default;
  std::strong_ordering operator<=>(const IpNetwork& other) const noexcept = default;

 private:
  IpAddress network_;
  std::uint8_t prefix_length_ = 0;
};

// Набор IP-подсетей (аналог netaddr.IPSet для чёрных/белых списков федерации и URL preview).
class IpSet {
 public:
  IpSet() = default;
  explicit IpSet(std::vector<IpNetwork> networks);

  static IpSet from_cidrs(const std::vector<std::string>& cidrs);

  // Стандартный набор приватных/зарезервированных подсетей Synapse (ip_range_blacklist).
  static IpSet default_private_networks();

  void add(const IpNetwork& network);
  void add(std::string_view cidr);
  void remove(const IpNetwork& network);
  void clear() noexcept { networks_.clear(); }

  bool contains(const IpAddress& addr,
                bool check_ipv4_mapped = true) const noexcept;
  bool contains(std::string_view ip_str,
                bool check_ipv4_mapped = true) const noexcept;

  std::size_t size() const noexcept { return networks_.size(); }
  bool empty() const noexcept { return networks_.empty(); }
  const std::vector<IpNetwork>& networks() const noexcept { return networks_; }

 private:
  std::vector<IpNetwork> networks_;
};

// Проверяет, разрешён ли IP-адрес с учётом blacklist и whitelist (whitelist имеет приоритет).
bool is_ip_allowed(const IpAddress& addr,
                   const IpSet& blacklist,
                   const IpSet& whitelist = {}) noexcept;

enum class AddressType : std::uint8_t {
  IPv4,
  IPv6,
};

enum class TransportSemantics : std::uint8_t {
  TCP,
  UDP,
};

// Результат разрешения имени хоста (аналог IPv4Address / IPv6Address в Twisted).
struct ResolvedAddress {
  AddressType type = AddressType::IPv4;
  TransportSemantics transport = TransportSemantics::TCP;
  IpAddress address;
  std::uint16_t port = 0;
  std::uint32_t flowinfo = 0;
  std::uint32_t scope_id = 0;

  bool operator==(const ResolvedAddress& other) const noexcept = default;
};

// Описатель выполняемого разрешения имени (аналог HostResolution из gai_resolver.py).
class HostResolution {
 public:
  explicit HostResolution(std::string host_name) : name(std::move(host_name)) {}

  // В соответствии с gai_resolver.py отмена getaddrinfo не поддерживается.
  [[noreturn]] void cancel();

  std::string name;
};

// Приёмник событий разрешения имени (аналог IResolutionReceiver в Twisted).
class ResolutionReceiver {
 public:
  virtual ~ResolutionReceiver() = default;
  virtual void resolution_began(const HostResolution& resolution) = 0;
  virtual void address_resolved(const ResolvedAddress& address) = 0;
  virtual void resolution_complete() = 0;
};

// DNS-резолвер поверх POSIX getaddrinfo в фоновом потоке (перевод GAIResolver).
class GaiResolver {
 public:
  using GetAddrInfoFunc = std::function<std::vector<ResolvedAddress>(
      const std::string& host_name,
      std::uint16_t port_number,
      int address_family,
      int socket_type)>;

  explicit GaiResolver(GetAddrInfoFunc custom_getaddrinfo = {});

  // Синхронное разрешение имени хоста через getaddrinfo (при gaierror возвращает пустой вектор).
  std::vector<ResolvedAddress> resolve_sync(
      const std::string& host_name,
      std::uint16_t port_number = 0,
      const std::optional<std::vector<AddressType>>& address_types = std::nullopt,
      TransportSemantics transport = TransportSemantics::TCP) const;

  // Асинхронное разрешение имени с доставкой адресов в ResolutionReceiver (аналог resolveHostName).
  std::future<HostResolution> resolve_host_name(
      ResolutionReceiver& receiver,
      const std::string& host_name,
      std::uint16_t port_number = 0,
      const std::optional<std::vector<AddressType>>& address_types = std::nullopt,
      TransportSemantics transport = TransportSemantics::TCP) const;

  // Системная обёртка над ::getaddrinfo.
  static std::vector<ResolvedAddress> system_getaddrinfo(
      const std::string& host_name,
      std::uint16_t port_number,
      int address_family,
      int socket_type);

 private:
  GetAddrInfoFunc getaddrinfo_;
};

// ============================================================================
// Часть 2: BackgroundFileConsumer / FileConsumer
// (перевод synapse/util/file_consumer.py)
// ============================================================================

// Интерфейс производителя данных (объединяет IPushProducer и IPullProducer из Twisted).
class Producer {
 public:
  virtual ~Producer() = default;
  virtual void resume_producing() = 0;
  virtual void stop_producing() = 0;
  virtual void pause_producing() {}
};

// Потокобезопасный потребитель, асинхронно записывающий фрагменты байтов в файл
// в фоновом потоке с поддержкой backpressure для push- и pull-производителей.
class BackgroundFileConsumer {
 public:
  // Пороги backpressure для push-производителей (из synapse/util/file_consumer.py).
  static constexpr std::size_t PAUSE_ON_QUEUE_SIZE = 5;
  static constexpr std::size_t RESUME_ON_QUEUE_SIZE = 2;

  using ThreadDispatcher = std::function<void(std::function<void()>)>;

  explicit BackgroundFileConsumer(
      std::shared_ptr<std::ostream> stream,
      std::function<void()> close_callback = {},
      ThreadDispatcher call_from_thread = {});

  explicit BackgroundFileConsumer(
      const std::filesystem::path& file_path,
      ThreadDispatcher call_from_thread = {});

  ~BackgroundFileConsumer();

  BackgroundFileConsumer(const BackgroundFileConsumer&) = delete;
  BackgroundFileConsumer& operator=(const BackgroundFileConsumer&) = delete;

  // Регистрирует производителя (streaming == true для push, false для pull) и запускает поток записи.
  void register_producer(std::shared_ptr<Producer> producer, bool streaming);

  // Отменяет регистрацию производителя и подаёт сигнал завершения потоку записи.
  void unregister_producer();

  // Ставит фрагмент данных в очередь на запись (при переполнении приостанавливает push-производителя).
  void write(std::vector<std::uint8_t> data);
  void write(std::string_view data);

  // Блокируется до полного завершения записи и закрытия файла; перебрасывает ошибку записи, если была.
  void wait();

  bool streaming() const noexcept { return streaming_; }
  std::size_t bytes_written() const noexcept {
    return bytes_written_.load(std::memory_order_acquire);
  }
  bool is_finished() const noexcept {
    return finished_.load(std::memory_order_acquire);
  }

 private:
  void writer_loop();
  void resume_paused_producer();
  void dispatch_to_caller(std::function<void()> fn);

  std::shared_ptr<std::ostream> stream_;
  std::function<void()> close_callback_;
  ThreadDispatcher call_from_thread_;

  mutable std::mutex mutex_;
  std::condition_variable cv_;
  std::shared_ptr<Producer> producer_;
  bool streaming_ = false;
  bool paused_producer_ = false;
  std::deque<std::optional<std::vector<std::uint8_t>>> bytes_queue_;
  std::exception_ptr write_exception_;

  std::atomic<bool> started_{false};
  std::atomic<bool> finished_{false};
  std::atomic<std::size_t> bytes_written_{0};
  std::thread writer_thread_;
};

using FileConsumer = BackgroundFileConsumer;

// ============================================================================
// Часть 3: TemplateRenderer (перевод synapse/util/templates.py + Jinja2/Mustache движок)
// ============================================================================

// Значение внутри шаблона с признаком безопасного HTML (| safe) и определённости.
struct TemplateValue {
  pcp::Json value = nullptr;
  bool is_safe = false;
  bool is_defined = true;

  static TemplateValue undefined() {
    TemplateValue v;
    v.value = nullptr;
    v.is_safe = false;
    v.is_defined = false;
    return v;
  }

  static TemplateValue from_json(pcp::Json j, bool safe = false) {
    TemplateValue v;
    v.value = std::move(j);
    v.is_safe = safe;
    v.is_defined = true;
    return v;
  }
};

// Конфигурация среды шаблонизации Synapse (заменяет прямую зависимость от HomeServerConfig).
struct TemplateConfig {
  std::string server_name;
  std::optional<std::string> public_baseurl;
};

// Исключение синтаксической или runtime-ошибки рендеринга шаблона.
class TemplateError : public std::runtime_error {
 public:
  using std::runtime_error::runtime_error;
};

// Экранирует HTML-спецсимволы (&, <, >, ", ').
std::string html_escape(std::string_view input);

// URL-кодирует строку (RFC 3986, для query-параметров).
std::string url_encode(std::string_view input);

// Встроенные фильтры Synapse (synapse/util/templates.py):
std::string format_ts_filter(std::int64_t timestamp_ms, const std::string& fmt);
std::string localpart_from_email_filter(std::string_view address);
std::string mxc_to_http_filter(const std::optional<std::string>& public_baseurl,
                               std::string_view mxc_uri,
                               int width,
                               int height,
                               std::string_view resize_method = "crop");

// Правило автоэкранирования по умолчанию (файлы .html, .htm, .xml).
bool default_select_autoescape(const std::optional<std::string>& template_name) noexcept;

// Полнофункциональный движок шаблонов Jinja2/Mustache для HTML-страниц,
// писем, форм согласия и страниц SSO Synapse.
class TemplateRenderer {
 public:
  using AutoescapePredicate =
      std::function<bool(const std::optional<std::string>&)>;
  using FilterFunc = std::function<TemplateValue(
      const TemplateValue& input,
      const std::vector<TemplateValue>& positional_args,
      const std::map<std::string, TemplateValue>& keyword_args)>;

  explicit TemplateRenderer(
      std::vector<std::filesystem::path> search_directories = {},
      TemplateConfig config = {},
      AutoescapePredicate autoescape = {});

  // Фабрика, соответствующая build_jinja_env(template_search_directories, config, autoescape).
  static TemplateRenderer build_env(
      const std::vector<std::string>& template_search_directories,
      const TemplateConfig& config,
      std::optional<bool> autoescape_override = std::nullopt);

  static TemplateRenderer build_env(
      const std::vector<std::string>& template_search_directories,
      const TemplateConfig& config,
      AutoescapePredicate autoescape);

  // Регистрирует шаблон в памяти (удобно для встроенных шаблонов и тестов).
  void add_template(std::string name, std::string source);

  // Добавляет глобальную переменную, доступную во всех шаблонах.
  void add_global(std::string name, pcp::Json value);

  // Регистрирует пользовательский фильтр.
  void add_filter(std::string name, FilterFunc filter);

  // Загружает исходный текст шаблона по имени (из памяти или из каталогов поиска).
  std::string load_template_source(const std::string& template_name) const;

  // Рендерит шаблон по имени файла/ключа с заданным JSON-контекстом.
  std::string render_template(const std::string& template_name,
                              const pcp::Json& context = pcp::Json::object()) const;

  // Рендерит произвольную строку шаблона с заданным JSON-контекстом.
  std::string render_string(
      std::string_view template_source,
      const pcp::Json& context = pcp::Json::object(),
      const std::optional<std::string>& template_name = std::nullopt) const;

  bool should_autoescape(const std::optional<std::string>& template_name) const;

 private:
  void register_builtin_filters();

  std::vector<std::filesystem::path> search_directories_;
  TemplateConfig config_;
  AutoescapePredicate autoescape_;
  std::unordered_map<std::string, std::string> memory_templates_;
  std::unordered_map<std::string, pcp::Json> globals_;
  std::unordered_map<std::string, FilterFunc> filters_;
};

// ============================================================================
// Часть 4: EventUtil и модели событий Matrix (перевод synapse/util/events.py)
// ============================================================================

// Исключение валидации структуры содержимого события Matrix.
class EventValidationError : public std::invalid_argument {
 public:
  using std::invalid_argument::invalid_argument;
};

// Генерирует случайный фиктивный event_id вида "$" + 43 ASCII-буквы (для shadow-banned пользователей).
std::string generate_fake_event_id();

// Текстовое представление в конкретном MIME-типе (Matrix TextualRepresentation).
struct MTextRepresentation {
  std::string body;
  std::optional<std::string> mimetype;

  static MTextRepresentation validate(const pcp::Json& j);
  pcp::Json to_json() const;
  bool operator==(const MTextRepresentation& other) const = default;
};

// Блок m.topic внутри содержимого события m.room.topic (Matrix v1.15).
struct MTopic {
  std::optional<std::vector<MTextRepresentation>> m_text;

  // Отклоняет не-массив m.text; невалидные элементы внутри массива игнорируются.
  static MTopic validate(const pcp::Json& j);
  pcp::Json to_json() const;
  bool operator==(const MTopic& other) const = default;
};

// Содержимое события m.room.topic (topic + опциональный m.topic).
struct TopicContent {
  std::string topic;
  std::optional<MTopic> m_topic;

  // Невалидный m.topic игнорируется ради fallback на plain-text поле topic.
  static TopicContent validate(const pcp::Json& j);
  pcp::Json to_json() const;
  bool operator==(const TopicContent& other) const = default;
};

// Подписанный объект third_party_invite.signed в m.room.member.
struct ThirdPartyInviteSigned {
  std::string mxid;
  std::string token;
  std::map<std::string, std::map<std::string, std::string>> signatures;

  static ThirdPartyInviteSigned validate(const pcp::Json& j);
  pcp::Json to_json() const;
  bool operator==(const ThirdPartyInviteSigned& other) const = default;
};

// Объект m.room.member -> content -> third_party_invite.
struct ThirdPartyInvite {
  ThirdPartyInviteSigned signed_data;

  static ThirdPartyInvite validate(const pcp::Json& j);
  pcp::Json to_json() const;
  bool operator==(const ThirdPartyInvite& other) const = default;
};

// Содержимое события m.room.member для приглашения по third_party_invite.
struct ThirdPartyInviteMemberContent {
  std::string membership;
  ThirdPartyInvite third_party_invite;

  static ThirdPartyInviteMemberContent validate(const pcp::Json& j);
  pcp::Json to_json() const;
  bool operator==(const ThirdPartyInviteMemberContent& other) const = default;
};

// Тело события запроса PUT /_matrix/federation/v1/exchange_third_party_invite.
struct ExchangeThirdPartyInviteEvent {
  std::string room_id;
  std::string type;
  std::string sender;
  std::string state_key;
  ThirdPartyInviteMemberContent content;

  static ExchangeThirdPartyInviteEvent validate(const pcp::Json& j);
  pcp::Json to_json() const;
  bool operator==(const ExchangeThirdPartyInviteEvent& other) const = default;
};

// Извлекает plain-text тему комнаты из content события m.room.topic:
// сначала ищет text/plain (или без mimetype) в m.topic.m.text, иначе возвращает topic.
std::optional<std::string> get_plain_text_topic_from_event_content(
    const pcp::Json& content);

// Статический фасад утилит работы с событиями (EventUtil).
class EventUtil {
 public:
  static std::string generate_fake_event_id();
  static std::optional<std::string> get_plain_text_topic_from_event_content(
      const pcp::Json& content);
  static TopicContent parse_topic_content(const pcp::Json& content);
  static ExchangeThirdPartyInviteEvent parse_exchange_third_party_invite_event(
      const pcp::Json& event_json);
};

// ============================================================================
// Часть 5: ModuleLoader и ConfigError (перевод synapse/util/module_loader.py)
// ============================================================================

// Ошибка разбора конфигурации с иерархическим путём и цепочкой причин (ConfigError).
class ConfigError : public std::runtime_error {
 public:
  ConfigError(std::string msg,
              std::vector<std::string> path = {},
              std::string cause_message = "");

  const std::string& msg() const noexcept { return msg_; }
  const std::vector<std::string>& path() const noexcept { return path_; }
  const std::string& cause_message() const noexcept { return cause_message_; }

  std::string format() const;

 private:
  static std::string build_what(const std::string& msg,
                                const std::vector<std::string>& path,
                                const std::string& cause_message);

  std::string msg_;
  std::vector<std::string> path_;
  std::string cause_message_;
};

// Оборачивает относительную ConfigError с новым префиксом пути конфигурации.
ConfigError wrap_config_error(const std::string& msg,
                              const std::vector<std::string>& prefix,
                              const ConfigError& e);

// Описатель подключаемого модуля Synapse (класс + парсер конфигурации + фабрика).
struct ModuleProvider {
  std::string name;
  std::function<pcp::Json(const pcp::Json&)> parse_config;
  std::function<std::shared_ptr<void>(const pcp::Json&)> factory;
};

// Результат загрузки модуля: провайдер + разобранный объект конфигурации.
struct LoadedModule {
  ModuleProvider provider;
  pcp::Json parsed_config = pcp::Json::object();
};

// Реестр зарегистрированных модулей расширения C++ (замена динамического importlib).
class ModuleRegistry {
 public:
  static ModuleRegistry& instance();

  void register_module(std::string full_name, ModuleProvider provider);
  void unregister_module(const std::string& full_name);
  std::optional<ModuleProvider> find_module(const std::string& full_name) const;
  bool has_module(const std::string& full_name) const;
  void clear();

 private:
  mutable std::mutex mutex_;
  std::unordered_map<std::string, ModuleProvider> modules_;
};

// RAII-обёртка над POSIX dlopen/dlsym/dlclose для загрузки разделяемых библиотек (.so).
class DynamicLibraryHandle {
 public:
  DynamicLibraryHandle() noexcept = default;
  explicit DynamicLibraryHandle(const std::string& path);
  ~DynamicLibraryHandle() noexcept;

  DynamicLibraryHandle(const DynamicLibraryHandle&) = delete;
  DynamicLibraryHandle& operator=(const DynamicLibraryHandle&) = delete;
  DynamicLibraryHandle(DynamicLibraryHandle&& other) noexcept;
  DynamicLibraryHandle& operator=(DynamicLibraryHandle&& other) noexcept;

  void* raw_symbol(const std::string& symbol_name) const;
  bool is_open() const noexcept { return handle_ != nullptr; }
  const std::string& path() const noexcept { return path_; }

 private:
  void close() noexcept;

  void* handle_ = nullptr;
  std::string path_;
};

// Загружает разделяемую библиотеку модуля по пути к файлу (аналог load_python_module).
DynamicLibraryHandle load_shared_module(const std::string& location);

// Загружает модуль Synapse и валидирует/разбирает его конфигурацию (перевод load_module).
LoadedModule load_module(const pcp::Json& provider_cfg,
                         const std::vector<std::string>& config_path,
                         const ModuleRegistry& registry = ModuleRegistry::instance());

// ============================================================================
// Часть 6: Measure, measure_func и DynamicCollectorRegistry
// (перевод synapse/util/metrics.py)
// ============================================================================

// Глобальные метрики Prometheus блоков кода (synapse/util/metrics.py).
pcp::metrics::Counter& block_counter();
pcp::metrics::Counter& block_timer();
pcp::metrics::Counter& block_ru_utime();
pcp::metrics::Counter& block_ru_stime();
pcp::metrics::Counter& block_db_txn_count();
pcp::metrics::Counter& block_db_txn_duration();
pcp::metrics::Counter& block_db_sched_duration();
pcp::metrics::InFlightGauge& block_in_flight();

// RAII-измеритель длительности, CPU и БД-ресурсов блока кода (перевод Measure).
class Measure {
 public:
  Measure(Clock& clock,
          std::string name,
          std::string server_name,
          bool auto_enter = true);
  ~Measure() noexcept;

  Measure(const Measure&) = delete;
  Measure& operator=(const Measure&) = delete;
  Measure(Measure&& other) noexcept;
  Measure& operator=(Measure&& other) noexcept;

  // Явный вход в блок измерения (бросает std::logic_error при повторном входе).
  void enter();

  // Явный выход из блока с фиксацией метрик (бросает std::logic_error, если не был выполнен enter).
  void exit();

  // Возвращает ресурсы, потреблённые внутри этого блока Measure.
  pcp::logging::ContextResourceUsage get_resource_usage() const;

  const std::string& name() const noexcept;
  const std::string& server_name() const noexcept;
  bool is_active() const noexcept;

 private:
  struct State;
  std::shared_ptr<State> state_;
};

// Выполняет функцию fn внутри блока Measure и возвращает её результат.
template <typename Func, typename... Args>
decltype(auto) measure_func(Clock& clock,
                            std::string name,
                            std::string server_name,
                            Func&& fn,
                            Args&&... args) {
  Measure m(clock, std::move(name), std::move(server_name), true);
  return std::invoke(std::forward<Func>(fn), std::forward<Args>(args)...);
}

// Возвращает обёрнутую функцию, каждый вызов которой измеряется с помощью Measure.
template <typename Func>
auto make_measured_func(Clock& clock,
                        std::string name,
                        std::string server_name,
                        Func&& fn) {
  return [&clock,
          block_name = std::move(name),
          srv = std::move(server_name),
          func = std::forward<Func>(fn)](auto&&... args) mutable -> decltype(auto) {
    Measure m(clock, block_name, srv, true);
    return std::invoke(func, std::forward<decltype(args)>(args)...);
  };
}

// Пользовательский реестр-коллектор Prometheus, вызывающий зарегистрированные
// хуки предварительного обновления перед сбором метрик (перевод DynamicCollectorRegistry).
class DynamicCollectorRegistry : public pcp::metrics::Collector {
 public:
  DynamicCollectorRegistry() = default;

  // Регистрирует хук обновления метрики, вызываемый перед каждым collect().
  void register_hook(const std::string& server_name,
                     const std::string& metric_name,
                     std::function<void()> hook);

  // Удаляет все хуки, относящиеся к указанному серверу.
  void unregister_hooks_for_homeserver(const std::string& server_name);

  // Вызывает все pre-update хуки и собирает семейства метрик из внутреннего реестра.
  std::vector<pcp::metrics::MetricFamily> collect() override;

  pcp::metrics::MetricsRegistry& registry() noexcept { return registry_; }
  const pcp::metrics::MetricsRegistry& registry() const noexcept { return registry_; }

 private:
  mutable std::mutex hooks_mutex_;
  std::unordered_map<std::string,
                     std::unordered_map<std::string, std::function<void()>>>
      server_name_to_pre_update_hooks_;
  pcp::metrics::MetricsRegistry registry_;
};

}  // namespace pcp::util
