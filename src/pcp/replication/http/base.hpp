#pragma once

// Базовая инфраструктура HTTP-репликации между главным процессом и воркерами
// PCP Server: ReplicationEndpoint, проверка Bearer-секрета, ResponseCache с
// дедупликацией по txn_id, распространение и ожидание позиций потоков
// (_INT_STREAM_POS), OpenTracing и Prometheus-метрики.
//
// Полный перевод synapse/replication/http/_base.py и константы
// REPLICATION_PREFIX из synapse/replication/http/__init__.py
// (Matrix Synapse v1.167.1) в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/api/urls.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/config/workers.hpp"
#include "pcp/http/client.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/servlet.hpp"
#include "pcp/http/site.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace pcp::replication::http {

// ============================================================================
// Константы протокола HTTP-репликации (synapse/replication/http/__init__.py, _base.py)
// ============================================================================

// Базовый префикс всех внутренних HTTP-эндпоинтов репликации воркеров.
inline constexpr std::string_view REPLICATION_PREFIX = "/_synapse/replication";

// Внутренний JSON-ключ для передачи текущих позиций потоков репликации в
// теле запроса и ответа (synapse/replication/http/_base.py:_STREAM_POSITION_KEY).
inline constexpr std::string_view STREAM_POSITION_KEY = "_INT_STREAM_POS";

// Специальная схема URI, перехватываемая pcp::http::ReplicationAgent.
inline constexpr std::string_view REPLICATION_URI_SCHEME = "synapse-replication";

// Время жизни кэша ответов репликации (30 минут, как Duration(minutes=30) в _base.py).
inline constexpr std::int64_t REPLICATION_RESPONSE_CACHE_TIMEOUT_MINUTES = 30;

// Длина случайного идентификатора транзакции txn_id для кэшируемых RPC-вызовов.
inline constexpr std::size_t REPLICATION_TXN_ID_LENGTH = 10;

// ============================================================================
// Метрики Prometheus HTTP-репликации (без SIOF, синглтоны Мейерса)
// ============================================================================

// `synapse_pending_outgoing_replication_requests{name, server_name}`
[[nodiscard]] pcp::metrics::Gauge& pending_outgoing_replication_requests_gauge();

// `synapse_outgoing_replication_requests{name, code, server_name}`
[[nodiscard]] pcp::metrics::Counter& outgoing_replication_requests_counter();

// ============================================================================
// Абстрактные интерфейсы потоков репликации (развязка с replication/tcp)
// ============================================================================

// Пакет обновлений потока, возвращаемый ReplicationStream::get_updates_since
// (соответствует StreamUpdateResult = (updates, upto_token, limited)).
struct StreamUpdatesResult {
  // Список пар [token, row], сериализуемых в JSON.
  std::vector<pcp::Json> updates;
  // Новая верхняя позиция потока после выборки.
  std::int64_t upto_token = 0;
  // true, если остались непрочитанные строки и клиент должен запросить следующую порцию.
  bool limited = false;

  [[nodiscard]] bool operator==(const StreamUpdatesResult&) const = default;
};

// Абстрактный интерфейс потока репликации (перевод подмножества
// synapse.replication.tcp.streams._base.Stream, используемого HTTP-репликацией).
class ReplicationStream {
 public:
  virtual ~ReplicationStream() = default;

  // Уникальное имя потока репликации (например, "events", "typing", "presence").
  [[nodiscard]] virtual std::string name() const = 0;

  // Минимальный текущий локальный токен потока на текущем инстансе-писателе.
  [[nodiscard]] virtual std::int64_t minimal_local_current_token() const = 0;

  // Возвращает обновления потока в диапазоне (from_token, upto_token]
  // для инстанса instance_name (используется эндпоинтом get_repl_stream_updates).
  [[nodiscard]] virtual StreamUpdatesResult get_updates_since(
      const std::string& instance_name,
      std::int64_t from_token,
      std::int64_t upto_token);
};

// Удобная реализация ReplicationStream на базе колбэков (для DI и тестов).
class CallbackReplicationStream final : public ReplicationStream {
 public:
  using CurrentTokenFn = std::function<std::int64_t()>;
  using GetUpdatesFn = std::function<StreamUpdatesResult(
      const std::string& instance_name,
      std::int64_t from_token,
      std::int64_t upto_token)>;

  CallbackReplicationStream(std::string stream_name,
                            CurrentTokenFn current_token_fn,
                            GetUpdatesFn get_updates_fn = {});

  [[nodiscard]] std::string name() const override { return name_; }
  [[nodiscard]] std::int64_t minimal_local_current_token() const override;
  [[nodiscard]] StreamUpdatesResult get_updates_since(
      const std::string& instance_name,
      std::int64_t from_token,
      std::int64_t upto_token) override;

 private:
  std::string name_;
  CurrentTokenFn current_token_fn_;
  GetUpdatesFn get_updates_fn_;
};

// Интерфейс обработчика команд репликации (get_streams_to_replicate).
class ReplicationCommandHandlerInterface {
 public:
  virtual ~ReplicationCommandHandlerInterface() = default;

  [[nodiscard]] virtual std::vector<std::shared_ptr<ReplicationStream>>
  get_streams_to_replicate() const = 0;
};

// Интерфейс приёмника данных репликации (wait_for_stream_position).
class ReplicationDataHandlerInterface {
 public:
  virtual ~ReplicationDataHandlerInterface() = default;

  virtual void wait_for_stream_position(const std::string& instance_name,
                                        const std::string& stream_name,
                                        std::int64_t position) = 0;
};

// ============================================================================
// Среда выполнения HTTP-репликации (лёгкий DI-фасад HomeServer)
// ============================================================================

struct ReplicationRuntime {
  // Имя домашнего сервера (hs.hostname / config.server.server_name).
  std::string server_name;

  // Имя текущего процесса/инстанса (hs.get_instance_name() / config.worker.instance_name).
  std::string instance_name;

  // Необязательный указатель на конфигурацию домашнего сервера.
  const pcp::config::HomeServerConfig* config = nullptr;

  // Часы для ResponseCache, Measure и backoff sleep при повторных попытках.
  pcp::util::Clock* clock = nullptr;

  // Исходящий HTTP-клиент репликации (обычно pcp::http::ReplicationClient).
  std::shared_ptr<pcp::http::BaseHttpClient> replication_client;

  // Явная карта расположения воркеров (если пуста, используется config->worker.instance_map).
  std::map<std::string, pcp::config::InstanceLocationConfig> instance_map;

  // Явный Bearer-секрет репликации (если nullopt, используется config->worker.worker_replication_secret).
  std::optional<std::string> replication_secret;

  // Поставщики списка потоков, записываемых текущим инстансом (ленивое разрешение).
  std::shared_ptr<ReplicationCommandHandlerInterface> command_handler;
  std::function<std::vector<std::shared_ptr<ReplicationStream>>()> streams_provider;

  // Механизм ожидания догоняющей позиции потока репликации от удалённого воркера.
  std::shared_ptr<ReplicationDataHandlerInterface> replication_data_handler;
  std::function<void(const std::string& instance_name,
                     const std::string& stream_name,
                     std::int64_t position)>
      wait_for_stream_position_fn;

  // Карта всех потоков репликации по имени (для ReplicationGetStreamUpdates).
  std::map<std::string, std::shared_ptr<ReplicationStream>> streams_by_name;
  std::function<std::map<std::string, std::shared_ptr<ReplicationStream>>()>
      streams_map_provider;

  // Создаёт ReplicationRuntime на основе HomeServerConfig и Clock
  // (при отсутствии replication_client автоматически создаёт pcp::http::ReplicationClient).
  [[nodiscard]] static ReplicationRuntime from_config(
      const pcp::config::HomeServerConfig& config,
      pcp::util::Clock& clock,
      std::shared_ptr<pcp::http::BaseHttpClient> replication_client = nullptr);

  // Возвращает эффективное имя сервера (server_name или config->server.server_name или "localhost").
  [[nodiscard]] std::string effective_server_name() const;

  // Возвращает эффективное имя текущего инстанса ("master" по умолчанию).
  [[nodiscard]] std::string effective_instance_name() const;

  // Возвращает непустой секрет Bearer-аутентификации либо std::nullopt.
  [[nodiscard]] std::optional<std::string> effective_replication_secret() const;

  // Возвращает эффективную карту instance_map (явную либо из config->worker).
  [[nodiscard]] const std::map<std::string, pcp::config::InstanceLocationConfig>&
  effective_instance_map() const;

  // Возвращает эффективный список потоков, записываемых этим процессом.
  [[nodiscard]] std::vector<std::shared_ptr<ReplicationStream>>
  resolve_streams_to_replicate() const;

  // Возвращает эффективную карту потоков по имени (для get_repl_stream_updates).
  [[nodiscard]] std::map<std::string, std::shared_ptr<ReplicationStream>>
  resolve_streams_by_name() const;

  // Ожидает достижения позиции `position` потока `stream_name` инстанса `target_instance_name`.
  void wait_for_stream_position(const std::string& target_instance_name,
                                const std::string& stream_name,
                                std::int64_t position) const;
};

// ============================================================================
// Спецификация и базовый класс ReplicationEndpoint (synapse/replication/http/_base.py)
// ============================================================================

// Статическое описание параметров эндпоинта репликации (доступно для make_client
// без инстанцирования серверного сервлета).
struct ReplicationEndpointSpec {
  std::string name;
  std::vector<std::string> path_args;
  std::string method = "POST";
  bool cache = true;
  bool retry_on_timeout = true;
  bool retry_on_connect_error = true;
  int retry_on_connect_error_attempts = 5;  // = 63s (2^6 - 1)
  bool wait_for_streams = true;

  // Проверяет инварианты спецификации (запрет `instance_name` в path_args,
  // допустимость HTTP-метода POST/PUT/GET и непустое имя эндпоинта).
  void validate() const;

  // Формирует регулярное выражение маршрута:
  // `^/_synapse/replication/<name>/(?P<arg1>[^/]+)/...(?P<txn_id>[^/]+)$`.
  [[nodiscard]] std::string build_route_pattern() const;

  // Формирует целевой URI вида
  // `synapse-replication://<instance_name>/_synapse/replication/<name>/<quoted_args>[/<txn_id>]`.
  [[nodiscard]] std::string build_request_uri(
      std::string_view instance_name,
      const std::map<std::string, std::string>& path_arg_values,
      std::optional<std::string_view> txn_id = std::nullopt) const;
};

// Пара (HTTP-статус, JSON-объект ответа) серверного обработчика репликации.
using ReplicationResponse = std::pair<int, pcp::Json>;

// Вызываемая обёртка RPC-клиента репликации, поддерживающая как явную передачу
// целевого `instance_name`, так и вызов без него (по умолчанию "master", как
// `instance_name: str = MAIN_PROCESS_INSTANCE_NAME` в synapse/replication/http/_base.py).
template <typename... Args>
class ReplicationClientCallable final {
 public:
  using Invoker = std::function<pcp::Json(Args..., const std::string&)>;

  ReplicationClientCallable() = default;
  ReplicationClientCallable(std::nullptr_t) noexcept {}

  template <typename F>
    requires(!std::same_as<std::remove_cvref_t<F>, ReplicationClientCallable> &&
             std::is_copy_constructible_v<std::decay_t<F>> &&
             std::is_invocable_r_v<pcp::Json, std::decay_t<F>&, Args...,
                                   const std::string&>)
  ReplicationClientCallable(F&& fn) : invoker_(std::forward<F>(fn)) {}

  // Вызов с явным именем целевого процесса/воркера из instance_map.
  pcp::Json operator()(Args... args, const std::string& instance_name) const {
    return invoker_(std::forward<Args>(args)..., instance_name);
  }

  // Вызов без указания инстанса: отправляется главному процессу ("master").
  pcp::Json operator()(Args... args) const {
    return invoker_(std::forward<Args>(args)...,
                    std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME));
  }

  [[nodiscard]] explicit operator bool() const noexcept {
    return static_cast<bool>(invoker_);
  }

  [[nodiscard]] bool operator==(std::nullptr_t) const noexcept {
    return !invoker_;
  }

 private:
  Invoker invoker_;
};

// Обобщённый RPC-клиент репликации (возвращается ReplicationEndpoint::make_raw_client).
using RawReplicationClientFn = ReplicationClientCallable<
    const std::map<std::string, std::string>&,
    pcp::Json>;

// Вспомогательная проверка заголовка `Authorization: Bearer <secret>` с
// постоянным по времени сравнением (CRYPTO_memcmp).
// Выбрасывает std::runtime_error с точными сообщениями upstream Synapse при ошибке.
void verify_replication_auth_header(const pcp::http::SynapseRequest& request,
                                    std::string_view expected_secret);

// Преобразует JSON-словарь параметров GET-запроса в QueryParams.
[[nodiscard]] pcp::http::QueryParams json_payload_to_query_params(
    const pcp::Json& payload);

// Базовый класс всех HTTP-эндпоинтов репликации воркеров
// (перевод ReplicationEndpoint из synapse/replication/http/_base.py).
class ReplicationEndpoint
    : public std::enable_shared_from_this<ReplicationEndpoint> {
 public:
  ReplicationEndpoint(ReplicationEndpointSpec spec, ReplicationRuntime runtime);
  virtual ~ReplicationEndpoint() = default;

  ReplicationEndpoint(const ReplicationEndpoint&) = delete;
  ReplicationEndpoint& operator=(const ReplicationEndpoint&) = delete;

  // Имя класса сервлета для регистрации на HttpServer, метрик и трассировки.
  [[nodiscard]] virtual std::string servlet_classname() const = 0;

  // Признак поддержки отмены для `_handle_request` (аналог @cancellable).
  // Несовместим с `spec_.cache == true` (проверяется в register_servlet).
  [[nodiscard]] virtual bool is_handle_request_cancellable() const noexcept {
    return false;
  }

  // Регистрирует маршрут данного эндпоинта на HTTP-сервере
  // (аналог ReplicationEndpoint.register в _base.py; `register` — ключевое слово C++).
  void register_servlet(pcp::http::HttpServer& http_server);

  // Точка входа входящего HTTP-запроса: аутентификация Bearer-секретом,
  // разбор JSON-тела, ожидание входящих `_INT_STREAM_POS`, кэширование по `txn_id`,
  // вызов `handle_request` и добавление локальных позиций потоков в ответ.
  [[nodiscard]] ReplicationResponse check_auth_and_handle(
      pcp::http::SynapseRequest& request,
      const pcp::http::PathCaptures& path_captures);

  // Выполняет исходящий HTTP-запрос репликации согласно спецификации `spec`
  // (трассировка, Prometheus-метрики, проверка self/instance_map, внедрение
  // `_INT_STREAM_POS`, Bearer-заголовок, ретраи по таймауту и сетевым ошибкам
  // с экспоненциальным backoff, преобразование HttpResponseException ->
  // unsafe_to_verbatim_synapse_error, 502 при прочих сбоях и ожидание
  // возвращённых позиций потоков).
  [[nodiscard]] static pcp::Json send_replication_request(
      const ReplicationRuntime& runtime,
      const ReplicationEndpointSpec& spec,
      const std::map<std::string, std::string>& path_arg_values,
      pcp::Json data,
      const std::string& instance_name =
          std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME));

  // Создаёт обобщённый RPC-клиент для заданной спецификации эндпоинта.
  [[nodiscard]] static RawReplicationClientFn make_raw_client(
      ReplicationRuntime runtime, ReplicationEndpointSpec spec);

  // --- Инспекция параметров эндпоинта ---
  [[nodiscard]] const ReplicationEndpointSpec& spec() const noexcept {
    return spec_;
  }
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }
  [[nodiscard]] const std::optional<std::string>& replication_secret()
      const noexcept {
    return replication_secret_;
  }
  [[nodiscard]] pcp::util::Clock& clock() const noexcept { return *clock_; }
  [[nodiscard]] const ReplicationRuntime& runtime() const noexcept {
    return runtime_;
  }
  [[nodiscard]] bool has_response_cache() const noexcept {
    return response_cache_ != nullptr;
  }

 protected:
  // Проверяет заголовок Authorization входящего запроса на совпадение с секретом.
  void check_auth(const pcp::http::SynapseRequest& request) const;

  // Переопределяется конкретными эндпоинтами для обработки проверенного запроса.
  // В `path_args` передаются все захваченные параметры из `spec.path_args`
  // (параметр `txn_id` при `cache == true` уже извлечён базовым классом).
  [[nodiscard]] virtual ReplicationResponse handle_request(
      pcp::http::SynapseRequest& request,
      const pcp::Json& content,
      const pcp::http::PathCaptures& path_args) = 0;

  // Удобный хелпер извлечения обязательного параметра пути (бросает SynapseError(400) при отсутствии).
  [[nodiscard]] static const std::string& require_path_arg(
      const pcp::http::PathCaptures& path_args, std::string_view key);

  ReplicationEndpointSpec spec_;
  ReplicationRuntime runtime_;
  std::string server_name_;
  std::string instance_name_;
  std::optional<std::string> replication_secret_;
  std::unique_ptr<pcp::util::SystemClock> owned_clock_;
  pcp::util::Clock* clock_ = nullptr;
  std::vector<std::shared_ptr<ReplicationStream>> streams_;
  std::unique_ptr<
      pcp::util::caches::ResponseCache<std::string, ReplicationResponse>>
      response_cache_;
};

}  // namespace pcp::replication::http
