#pragma once

// Подсистема сервисов приложений (Application Services) PCP Server:
// - модель ApplicationService с сопоставлением пространств имён (users/aliases/rooms),
//   кэшированными проверками заинтересованности и транзакциями AppServiceTransaction;
// - клиент HS -> AS ApplicationServiceApi (транзакции /transactions/{txnId},
//   запросы пользователей/алиасов/3PE, ping, эфемерные события, MSC2409/MSC3202,
//   MSC3983 claim_client_keys, MSC3984 query_keys);
// - надёжный планировщик ApplicationServiceScheduler с ServiceQueuer,
//   TransactionController и экспоненциальным восстановлением Recoverer.
//
// Полный перевод на C++23 модулей Matrix Synapse v1.167.1:
// - synapse/appservice/__init__.py
// - synapse/appservice/api.py
// - synapse/appservice/scheduler.py

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/experimental_modules.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/http/client.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/caches/lrucache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <array>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <future>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <regex>
#include <set>
#include <string>
#include <string_view>
#include <tuple>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::storage::main {
class DataStore;
class ApplicationServiceTransactionWorkerStore;
}  // namespace pcp::storage::main

namespace pcp::appservice {

// ============================================================================
// Общие типы, константы и перечисления (synapse/appservice/__init__.py)
// ============================================================================

// Тип поля `device_one_time_keys_count` в транзакции сервиса приложений:
// user_id -> {device_id -> {algorithm -> count}}.
using TransactionOneTimeKeysCount =
    pcp::storage::main::TransactionOneTimeKeysCount;

// Тип поля `device_unused_fallback_key_types` в транзакции сервиса приложений:
// user_id -> {device_id -> [algorithm]}.
using TransactionUnusedFallbackKeys =
    pcp::storage::main::TransactionUnusedFallbackKeys;

// Состояние связности сервиса приложений (DOWN / UP).
using ApplicationServiceState = pcp::storage::main::ApplicationServiceState;

// Префикс API-путей, проксируемых на сервис приложений по MSC4512.
using ProxyPrefix = pcp::config::ProxyPrefix;

// Все известные scope-привилегии, назначаемые сервисам приложений (Scopes).
struct Scopes {
  static constexpr std::string_view QUERY_ROOM_MEMBERSHIP =
      pcp::config::AppServiceScopes::QUERY_ROOM_MEMBERSHIP;

  static constexpr std::array<std::string_view, 1> ALL = {
      QUERY_ROOM_MEMBERSHIP,
  };

  [[nodiscard]] static bool is_known(std::string_view scope) noexcept;
};

// Элемент пространства имён сервиса приложений (exclusive + скомпилированный regex).
struct Namespace {
  bool exclusive = false;
  std::string regex_str;
  std::regex regex;

  Namespace() = default;
  Namespace(bool exclusive_in, std::string pattern);
};

// ============================================================================
// Константы и метрики Prometheus (synapse/appservice/api.py и scheduler.py)
// ============================================================================

inline constexpr std::int64_t HOUR_IN_MS = 60LL * 60LL * 1000LL;
inline constexpr std::string_view APP_SERVICE_PREFIX = "/_matrix/app/v1";

// Максимальное число событий, эфемерных событий и to-device сообщений в одной транзакции.
inline constexpr std::size_t MAX_PERSISTENT_EVENTS_PER_TRANSACTION = 100;
inline constexpr std::size_t MAX_EPHEMERAL_EVENTS_PER_TRANSACTION = 100;
inline constexpr std::size_t MAX_TO_DEVICE_MESSAGES_PER_TRANSACTION = 100;

// Метрики Prometheus (синглтоны Мейерса для защиты от SIOF).
[[nodiscard]] pcp::metrics::Counter& sent_transactions_counter();
[[nodiscard]] pcp::metrics::Counter& failed_transactions_counter();
[[nodiscard]] pcp::metrics::Counter& sent_events_counter();
[[nodiscard]] pcp::metrics::Counter& sent_ephemeral_counter();
[[nodiscard]] pcp::metrics::Counter& sent_todevice_counter();

// ============================================================================
// Валидация 3PE-ответов (synapse/appservice/api.py)
// ============================================================================

[[nodiscard]] bool is_valid_3pe_metadata(const pcp::Json& info) noexcept;
[[nodiscard]] bool is_valid_3pe_result(const pcp::Json& result,
                                       std::string_view field) noexcept;

// ============================================================================
// ApplicationService (перевод synapse/appservice/__init__.py)
// ============================================================================

class ApplicationServiceApi;

// Описание сервиса приложений с сопоставлением пространств имён и кэшированием
// проверок заинтересованности в пользователях, комнатах, событиях и presence.
class ApplicationService {
 public:
  static constexpr std::string_view NS_USERS = "users";
  static constexpr std::string_view NS_ALIASES = "aliases";
  static constexpr std::string_view NS_ROOMS = "rooms";
  // Порядок элементов важен: используется для отображения в числовые индексы БД.
  static constexpr std::array<std::string_view, 3> NS_LIST = {
      NS_USERS, NS_ALIASES, NS_ROOMS};

  static constexpr std::string_view LIVEKIT_PROXY_PREFIX = "rtc/livekit";

  [[nodiscard]] static const std::vector<ProxyPrefix>& allowed_proxy_prefixes();

  // Валидирует пару (proxy_prefix, proxy_url), обрезая завершающий '/'.
  // Выбрасывает std::out_of_range, если задано только одно из полей, и
  // std::invalid_argument, если строки пустые или префикс не разрешён.
  [[nodiscard]] static std::pair<std::optional<ProxyPrefix>,
                                 std::optional<std::string>>
  parse_proxy_config(const std::optional<std::string>& proxy_prefix,
                     const std::optional<std::string>& proxy_url);

  // Параметры создания ApplicationService (удобно для именованной инициализации).
  struct InitParams {
    std::string token;
    std::string id;
    pcp::types::UserID sender;
    std::optional<std::string> url = std::nullopt;
    std::optional<pcp::Json> namespaces = std::nullopt;
    std::optional<std::string> hs_token = std::nullopt;
    std::vector<std::string> protocols;
    bool rate_limited = true;
    std::optional<pcp::config::IpSet> ip_range_whitelist = std::nullopt;
    bool supports_ephemeral = false;
    bool supports_unstable_ephemeral = false;
    bool msc3202_transaction_extensions = false;
    bool msc4190_device_management = false;
    std::set<std::string> scopes;
    std::optional<std::string> proxy_prefix = std::nullopt;
    std::optional<std::string> proxy_url = std::nullopt;
    pcp::util::Clock* clock = nullptr;
  };

  ApplicationService();
  explicit ApplicationService(InitParams params);

  ApplicationService(
      std::string token_in,
      std::string id_in,
      pcp::types::UserID sender_in,
      std::optional<std::string> url_in = std::nullopt,
      std::optional<pcp::Json> namespaces_in = std::nullopt,
      std::optional<std::string> hs_token_in = std::nullopt,
      std::vector<std::string> protocols_in = {},
      bool rate_limited_in = true,
      std::optional<pcp::config::IpSet> ip_range_whitelist_in = std::nullopt,
      bool supports_ephemeral_in = false,
      bool supports_unstable_ephemeral_in = false,
      bool msc3202_transaction_extensions_in = false,
      bool msc4190_device_management_in = false,
      std::set<std::string> scopes_in = {},
      std::optional<std::string> proxy_prefix_in = std::nullopt,
      std::optional<std::string> proxy_url_in = std::nullopt,
      pcp::util::Clock* clock_in = nullptr);

  // Преобразование из/в конфигурационную модель pcp::config::ApplicationService.
  [[nodiscard]] static ApplicationService from_config(
      const pcp::config::ApplicationService& config_as,
      pcp::util::Clock* clock = nullptr);

  [[nodiscard]] pcp::config::ApplicationService to_config() const;

  // --- Проверки заинтересованности и пространств имён ---

  // Проверяет, интересуется ли AS пользователем (sender или пространство имён users).
  [[nodiscard]] bool is_interested_in_user(std::string_view user_id) const;

  // Проверяет, интересуется ли AS комнатой по room_id, её алиасам или участникам
  // (с LRU-кэшированием и поддержкой колбэка инвалидации).
  [[nodiscard]] bool is_interested_in_room(
      const std::string& room_id,
      pcp::storage::main::DataStore& store,
      const pcp::util::caches::InvalidationCallback& on_invalidate = {}) const;

  // Проверяет, интересуется ли AS событием (по sender, state_key членства или комнате).
  [[nodiscard]] bool is_interested_in_event(
      const std::string& event_id,
      const pcp::events::EventBase& event,
      pcp::storage::main::DataStore& store,
      const pcp::util::caches::InvalidationCallback& on_invalidate = {}) const;

  // Проверяет, интересуется ли AS обновлениями присутствия пользователя.
  [[nodiscard]] bool is_interested_in_presence(
      const pcp::types::UserID& user_id,
      pcp::storage::main::DataStore& store,
      const pcp::util::caches::InvalidationCallback& on_invalidate = {}) const;

  // Проверяет, есть ли в списке локальных участников комнаты пользователь,
  // интересующий данный сервис приложений (кэшировано по room_id).
  [[nodiscard]] bool matches_user_in_member_list(
      const std::string& room_id,
      pcp::storage::main::DataStore& store,
      const pcp::util::caches::InvalidationCallback& on_invalidate = {}) const;

  [[nodiscard]] bool is_user_in_namespace(std::string_view user_id) const;
  [[nodiscard]] bool is_room_alias_in_namespace(std::string_view alias) const;
  [[nodiscard]] bool is_room_id_in_namespace(std::string_view room_id) const;

  [[nodiscard]] bool is_exclusive_user(std::string_view user_id) const;
  [[nodiscard]] bool is_exclusive_alias(std::string_view alias) const;
  [[nodiscard]] bool is_exclusive_room(std::string_view room_id) const;

  [[nodiscard]] bool is_interested_in_protocol(std::string_view protocol) const;
  [[nodiscard]] bool has_scope(std::string_view scope) const;

  [[nodiscard]] std::vector<std::regex> get_exclusive_user_regexes() const;
  [[nodiscard]] std::vector<std::string> get_exclusive_user_regex_strings() const;

  [[nodiscard]] bool is_rate_limited() const noexcept { return rate_limited; }

  // Строковое представление с маскированием token и hs_token ("<redacted>").
  [[nodiscard]] std::string to_string() const;

  // Ручная инвалидация кэшей заинтересованности (при изменении членства/алиасов).
  void invalidate_room_interest_cache(const std::string& room_id) const;
  void invalidate_presence_interest_cache(const std::string& user_id) const;
  void invalidate_all_interest_caches() const;

  // --- Публичные поля (1:1 с upstream ApplicationService) ---
  std::string token;
  std::optional<std::string> url;
  std::optional<ProxyPrefix> proxy_prefix;
  std::optional<std::string> proxy_url;
  std::optional<std::string> hs_token;
  pcp::types::UserID sender;
  std::string server_name;
  std::map<std::string, std::vector<Namespace>> namespaces;
  std::string id;
  std::optional<pcp::config::IpSet> ip_range_whitelist;
  bool supports_unstable_ephemeral = false;
  bool supports_ephemeral = false;
  bool msc3202_transaction_extensions = false;
  bool msc4190_device_management = false;
  std::set<std::string> protocols;
  std::set<std::string> scopes;
  bool rate_limited = true;

 private:
  struct InterestCaches {
    std::shared_ptr<pcp::util::Clock> owned_clock;
    pcp::util::Clock* clock = nullptr;
    std::unique_ptr<pcp::util::caches::LruCache<std::string, bool>>
        matches_user_in_member_list_cache;
    std::unique_ptr<pcp::util::caches::LruCache<std::string, bool>>
        is_interested_in_room_cache;
    std::unique_ptr<pcp::util::caches::LruCache<std::string, bool>>
        is_interested_in_event_cache;
    std::unique_ptr<pcp::util::caches::LruCache<std::string, bool>>
        is_interested_in_presence_cache;
  };

  static std::map<std::string, std::vector<Namespace>> check_namespaces(
      const std::optional<pcp::Json>& raw_namespaces);
  void init_caches(pcp::util::Clock* clock_in);

  [[nodiscard]] const Namespace* matches_regex(
      std::string_view namespace_key, std::string_view test_string) const;
  [[nodiscard]] bool is_exclusive(std::string_view namespace_key,
                                  std::string_view test_string) const;

  std::shared_ptr<InterestCaches> caches_;
};

// ============================================================================
// AppServiceTransaction (перевод synapse/appservice/__init__.py)
// ============================================================================

// Представляет транзакцию доставки данных сервису приложений.
class AppServiceTransaction {
 public:
  AppServiceTransaction() = default;
  AppServiceTransaction(
      ApplicationService service_in,
      std::int64_t id_in,
      std::vector<pcp::events::EventPtr> events_in,
      std::vector<pcp::Json> ephemeral_in = {},
      std::vector<pcp::Json> to_device_messages_in = {},
      TransactionOneTimeKeysCount one_time_keys_count_in = {},
      TransactionUnusedFallbackKeys unused_fallback_keys_in = {},
      pcp::types::DeviceListUpdates device_list_summary_in = {});

  [[nodiscard]] static AppServiceTransaction from_storage_transaction(
      const pcp::storage::main::AppServiceTransaction& storage_txn,
      pcp::util::Clock* clock = nullptr);

  [[nodiscard]] pcp::storage::main::AppServiceTransaction
  to_storage_transaction() const;

  // Отправляет транзакцию через указанный ApplicationServiceApi.
  [[nodiscard]] bool send(ApplicationServiceApi& as_api) const;

  // Отмечает транзакцию успешно завершённой и удаляет её содержимое из БД.
  void complete(pcp::storage::main::DataStore& store) const;
  void complete(
      pcp::storage::main::ApplicationServiceTransactionWorkerStore& store) const;

  ApplicationService service;
  std::int64_t id = 0;
  std::vector<pcp::events::EventPtr> events;
  std::vector<pcp::Json> ephemeral;
  std::vector<pcp::Json> to_device_messages;
  TransactionOneTimeKeysCount one_time_keys_count;
  TransactionUnusedFallbackKeys unused_fallback_keys;
  pcp::types::DeviceListUpdates device_list_summary;
};

// ============================================================================
// ApplicationServiceApi (перевод synapse/appservice/api.py)
// ============================================================================

// Запрос на получение OTK от сервиса приложений (MSC3983):
// (user_id, device_id, algorithm, count).
using ClaimKeysQueryItem = std::tuple<std::string, std::string, std::string, std::int64_t>;

// Карта полученных ключей MSC3983: user_id -> {device_id -> {key_id -> json}}.
using ClaimedKeysMap =
    std::map<std::string, std::map<std::string, std::map<std::string, pcp::Json>>>;

// Результат MSC3984 query_keys:
// ключ верхнего уровня ("device_keys"/"master_keys"/...) -> user_id -> device_id -> json.
using QueriedKeysMap =
    std::map<std::string, std::map<std::string, std::map<std::string, pcp::Json>>>;

// Управляет исходящим взаимодействием HS -> AS (запросы и push транзакций).
class ApplicationServiceApi : public pcp::http::SimpleHttpClient {
 public:
  ApplicationServiceApi(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::events::EventClientSerializer> event_serializer,
      std::optional<pcp::util::IpSet> ip_allowlist = std::nullopt,
      std::optional<pcp::util::IpSet> ip_blocklist = std::nullopt,
      bool use_proxy = true,
      std::shared_ptr<pcp::crypto::ClientTLSOptionsFactory> tls_factory = nullptr,
      bool follow_redirects = true,
      pcp::http::BlocklistingDnsResolver::LookupFunc custom_dns_lookup = {});

  ~ApplicationServiceApi() override = default;

  // Запрашивает существование/регистрацию пользователя у AS (`GET /users/{userId}`).
  [[nodiscard]] virtual bool query_user(const ApplicationService& service,
                                        const std::string& user_id);

  // Запрашивает существование/создание псевдонима комнаты у AS (`GET /rooms/{alias}`).
  [[nodiscard]] virtual bool query_alias(const ApplicationService& service,
                                         const std::string& alias);

  // Запрашивает сторонние сущности 3PE (`GET /thirdparty/{kind}/{protocol}`).
  [[nodiscard]] virtual std::vector<pcp::Json> query_3pe(
      const ApplicationService& service,
      const std::string& kind,
      const std::string& protocol,
      const pcp::http::QueryParams& fields);

  // Запрашивает метаданные протокола 3PE (`GET /thirdparty/protocol/{protocol}`),
  // кэшируя ответ на 1 час в ResponseCache.
  [[nodiscard]] virtual std::optional<pcp::Json> get_3pe_protocol(
      const ApplicationService& service,
      const std::string& protocol);

  // Отправляет ping-запрос сервису приложений (`POST /ping`).
  virtual void ping(const ApplicationService& service,
                    const std::optional<std::string>& txn_id);

  // Отправляет пакет событий, эфемерных событий, to-device сообщений и
  // расширений MSC3202 (`PUT /transactions/{txnId}`).
  [[nodiscard]] virtual bool push_bulk(
      const ApplicationService& service,
      const std::vector<pcp::events::EventPtr>& events,
      const std::vector<pcp::Json>& ephemeral,
      const std::vector<pcp::Json>& to_device_messages,
      const TransactionOneTimeKeysCount& one_time_keys_count,
      const TransactionUnusedFallbackKeys& unused_fallback_keys,
      const pcp::types::DeviceListUpdates& device_list_summary,
      std::optional<std::int64_t> txn_id = std::nullopt);

  // Запрашивает (claim) одноразовые ключи у AS по MSC3983.
  // Возвращает пару (полученные ключи, невыполненный остаток запроса).
  [[nodiscard]] virtual std::pair<ClaimedKeysMap, std::vector<ClaimKeysQueryItem>>
  claim_client_keys(const ApplicationService& service,
                    const std::vector<ClaimKeysQueryItem>& query);

  // Запрашивает ключи устройств/кросс-подписи у AS по MSC3984.
  [[nodiscard]] virtual QueriedKeysMap query_keys(
      const ApplicationService& service,
      const std::map<std::string, std::vector<std::string>>& query);

  [[nodiscard]] const pcp::config::AppServiceConfig& appservice_config()
      const noexcept {
    return appservice_config_;
  }

  [[nodiscard]] pcp::util::caches::ResponseCache<
      std::pair<std::string, std::string>,
      std::optional<pcp::Json>>&
  protocol_meta_cache() noexcept {
    return protocol_meta_cache_;
  }

 protected:
  // Формирует HTTP-заголовки с Authorization: Bearer <hs_token> и OpenTracing.
  [[nodiscard]] pcp::http::RawHeaders get_headers(
      const ApplicationService& service) const;

  // Сериализует события для отправки сервису приложений (включая stripped state и admin metadata).
  [[nodiscard]] std::vector<pcp::Json> serialize_events(
      const ApplicationService& service,
      const std::vector<pcp::events::EventPtr>& events) const;

 private:
  pcp::config::AppServiceConfig appservice_config_;
  std::shared_ptr<pcp::events::EventClientSerializer> event_serializer_;
  pcp::util::caches::ResponseCache<std::pair<std::string, std::string>,
                                   std::optional<pcp::Json>>
      protocol_meta_cache_;
};

// ============================================================================
// Планировщик транзакций сервисов приложений (synapse/appservice/scheduler.py)
// ============================================================================

// Тип запуска фоновой задачи (позволяет подменять асинхронный запуск синхронным в тестах).
using BackgroundTaskRunner =
    std::function<void(const std::string& desc, std::function<void()> task)>;

class Recoverer;
class TransactionController;
class ServiceQueuer;

// Управляет повторными попытками и экспоненциальным backoff (2^1..2^9 с) для
// недоступного (DOWN) сервиса приложений (перевод _Recoverer).
class Recoverer : public std::enable_shared_from_this<Recoverer> {
 public:
  using RecoveredCallback = std::function<void(std::shared_ptr<Recoverer>)>;

  Recoverer(std::string server_name,
            pcp::util::Clock& clock,
            std::shared_ptr<pcp::storage::main::DataStore> store,
            std::shared_ptr<ApplicationServiceApi> as_api,
            ApplicationService service,
            RecoveredCallback callback,
            BackgroundTaskRunner bg_runner = {});

  virtual ~Recoverer();

  Recoverer(const Recoverer&) = delete;
  Recoverer& operator=(const Recoverer&) = delete;

  // Планирует очередную попытку восстановления через 2^backoff_counter секунд.
  virtual void recover();

  // Отменяет запланированный таймер и немедленно запускает повторную попытку в фоне.
  virtual void force_retry();

  // Последовательно переотправляет все неотправленные транзакции из БД, пока
  // очередь не опустеет (вызывает callback) либо не произойдёт ошибка (делает backoff).
  virtual void retry();

  // Останавливает запланированные повторные попытки при завершении работы.
  void cancel();

  [[nodiscard]] const ApplicationService& service() const noexcept {
    return service_;
  }
  [[nodiscard]] int backoff_counter() const noexcept;
  [[nodiscard]] bool is_cancelled() const noexcept {
    return cancelled_.load(std::memory_order_acquire);
  }

 protected:
  void backoff();

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<ApplicationServiceApi> as_api_;
  ApplicationService service_;
  RecoveredCallback callback_;
  BackgroundTaskRunner bg_runner_;

  mutable std::mutex mutex_;
  int backoff_counter_ = 1;
  std::shared_ptr<pcp::util::DelayedCall> scheduled_recovery_;
  std::atomic<bool> cancelled_{false};
};

using _Recoverer = Recoverer;

// Менеджер жизненного цикла транзакций сервисов приложений (перевод _TransactionController).
class TransactionController {
 public:
  using RecovererFactory = std::function<std::shared_ptr<Recoverer>(
      const std::string& server_name,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<ApplicationServiceApi> as_api,
      const ApplicationService& service,
      Recoverer::RecoveredCallback callback)>;

  TransactionController(std::string server_name,
                        pcp::util::Clock& clock,
                        std::shared_ptr<pcp::storage::main::DataStore> store,
                        std::shared_ptr<ApplicationServiceApi> as_api,
                        BackgroundTaskRunner bg_runner = {});

  ~TransactionController();

  TransactionController(const TransactionController&) = delete;
  TransactionController& operator=(const TransactionController&) = delete;

  // Создаёт транзакцию в БД и (если AS в состоянии UP) отправляет её через as_api.
  // При сбое переводит AS в состояние DOWN и запускает Recoverer.
  void send(
      const ApplicationService& service,
      const std::vector<pcp::events::EventPtr>& events,
      const std::vector<pcp::Json>& ephemeral = {},
      const std::vector<pcp::Json>& to_device_messages = {},
      const TransactionOneTimeKeysCount& one_time_keys_count = {},
      const TransactionUnusedFallbackKeys& unused_fallback_keys = {},
      const pcp::types::DeviceListUpdates& device_list_summary = {});

  // Колбэк успешного восстановления сервиса: снимает Recoverer и ставит состояние UP.
  void on_recovered(const std::shared_ptr<Recoverer>& recoverer);

  // Запускает Recoverer для указанного сервиса, если он ещё не активен.
  void start_recoverer(const ApplicationService& service);

  // Принудительно запускает немедленную переотправку, если сервис находится в восстановлении.
  void force_retry(const ApplicationService& service);

  // Позволяет переопределить фабрику Recoverer в модульных тестах (аналог RECOVERER_CLASS).
  void set_recoverer_factory(RecovererFactory factory);

  [[nodiscard]] bool has_recoverer(const std::string& service_id) const;
  [[nodiscard]] std::size_t active_recoverer_count() const;

  // Отменяет все активные Recoverer при остановке сервера.
  void shutdown();

 private:
  void on_txn_fail(const ApplicationService& service);
  [[nodiscard]] bool is_service_up(const ApplicationService& service) const;

  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<ApplicationServiceApi> as_api_;
  BackgroundTaskRunner bg_runner_;

  mutable std::mutex mutex_;
  std::unordered_map<std::string, std::shared_ptr<Recoverer>> recoverers_;
  RecovererFactory recoverer_factory_;
};

using _TransactionController = TransactionController;

// Очередь событий, ожидающих отправки сервисам приложений (перевод _ServiceQueuer).
// Гарантирует не более одной активной транзакции одновременно на каждый сервис.
class ServiceQueuer {
 public:
  ServiceQueuer(TransactionController& txn_ctrl,
                const pcp::config::HomeServerConfig& config,
                pcp::util::Clock& clock,
                std::shared_ptr<pcp::storage::main::DataStore> store,
                BackgroundTaskRunner bg_runner = {});

  ~ServiceQueuer();

  ServiceQueuer(const ServiceQueuer&) = delete;
  ServiceQueuer& operator=(const ServiceQueuer&) = delete;

  // Добавляет данные в per-service очереди и при необходимости запускает фоновую отправку.
  void enqueue(
      const ApplicationService& service,
      const std::vector<pcp::events::EventPtr>& events,
      const std::vector<pcp::Json>& ephemeral,
      const std::vector<pcp::Json>& to_device_messages,
      const std::optional<pcp::types::DeviceListUpdates>& device_list_summary);

  // Запускает фонового отправителя для сервиса, если он ещё не активен.
  void start_background_request(const ApplicationService& service);

  // Вычисляет счётчики OTK и списки неиспользованных fallback-ключей по MSC3202
  // для всех релевантных пользователей транзакции.
  [[nodiscard]] std::pair<TransactionOneTimeKeysCount,
                          TransactionUnusedFallbackKeys>
  compute_msc3202_otk_counts_and_fallback_keys(
      const ApplicationService& service,
      const std::vector<pcp::events::EventPtr>& events,
      const std::vector<pcp::Json>& ephemerals,
      const std::vector<pcp::Json>& to_device_messages) const;

  // Останавливает приём новых задач и дожидается завершения активных фоновых отправок.
  void shutdown();

  [[nodiscard]] bool is_request_in_flight(const std::string& service_id) const;

 private:
  void send_request(const ApplicationService& service);

  TransactionController* txn_ctrl_ = nullptr;
  bool msc3202_transaction_extensions_enabled_ = false;
  std::string server_name_;
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  BackgroundTaskRunner bg_runner_;

  mutable std::mutex mutex_;
  std::unordered_map<std::string, std::vector<pcp::events::EventPtr>>
      queued_events_;
  std::unordered_map<std::string, std::vector<pcp::Json>> queued_ephemeral_;
  std::unordered_map<std::string, std::vector<pcp::Json>>
      queued_to_device_messages_;
  std::unordered_map<std::string, std::vector<pcp::types::DeviceListUpdates>>
      queued_device_list_summaries_;
  std::unordered_set<std::string> requests_in_flight_;

  std::mutex futures_mutex_;
  std::vector<std::future<void>> background_futures_;
  std::atomic<bool> shutting_down_{false};
};

using _ServiceQueuer = ServiceQueuer;

// Публичный фасад планировщика сервисов приложений (перевод ApplicationServiceScheduler).
class ApplicationServiceScheduler {
 public:
  ApplicationServiceScheduler(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::shared_ptr<ApplicationServiceApi> as_api,
      BackgroundTaskRunner bg_runner = {});

  ~ApplicationServiceScheduler();

  ApplicationServiceScheduler(const ApplicationServiceScheduler&) = delete;
  ApplicationServiceScheduler& operator=(const ApplicationServiceScheduler&) =
      delete;

  // Запускает планировщик и поднимает Recoverer для всех AS в состоянии DOWN.
  void start();

  // Ставит события, эфемерные события, to-device и обновления списков устройств
  // в очередь доставки указанному сервису приложений.
  void enqueue_for_appservice(
      const ApplicationService& appservice,
      const std::vector<pcp::events::EventPtr>& events = {},
      const std::vector<pcp::Json>& ephemeral = {},
      const std::vector<pcp::Json>& to_device_messages = {},
      const std::optional<pcp::types::DeviceListUpdates>& device_list_summary =
          std::nullopt);

  // Принудительно инициирует немедленную повторную отправку для AS в режиме восстановления.
  void force_retry(const ApplicationService& appservice);

  // Корректно останавливает все очереди и активные Recoverer.
  void shutdown();

  [[nodiscard]] TransactionController& txn_ctrl() noexcept { return txn_ctrl_; }
  [[nodiscard]] const TransactionController& txn_ctrl() const noexcept {
    return txn_ctrl_;
  }
  [[nodiscard]] ServiceQueuer& queuer() noexcept { return queuer_; }
  [[nodiscard]] const ServiceQueuer& queuer() const noexcept { return queuer_; }

 private:
  pcp::util::Clock* clock_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  TransactionController txn_ctrl_;
  ServiceQueuer queuer_;
};

}  // namespace pcp::appservice
