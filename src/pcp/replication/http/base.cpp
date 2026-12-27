#include "pcp/replication/http/base.hpp"

#include "pcp/util/canonical_json.hpp"
#include "pcp/util/stringutils.hpp"

#include <openssl/crypto.h>

#include <algorithm>
#include <chrono>
#include <stdexcept>
#include <thread>

namespace pcp::replication::http {

namespace {

std::shared_ptr<pcp::logging::Logger> repl_http_logger() {
  return pcp::logging::get_logger("synapse.replication.http._base");
}

// Разбивает строку строго по символу пробела ' ' с сохранением пустых сегментов
// (точное соответствие Python `bytes.split(b" ")`).
std::vector<std::string_view> split_on_single_space(std::string_view input) {
  std::vector<std::string_view> parts;
  std::size_t start = 0;
  while (true) {
    const std::size_t pos = input.find(' ', start);
    if (pos == std::string_view::npos) {
      parts.push_back(input.substr(start));
      break;
    }
    parts.push_back(input.substr(start, pos - start));
    start = pos + 1;
  }
  return parts;
}

// Выполняет POST/PUT с JSON-телом через BaseHttpClient, сохраняя совместимость
// с неканоническими JSON-значениями (например, дробным полем `order` в тегах
// комнат или старыми событиями v1-v5).
pcp::Json send_json_body_request(
    pcp::http::BaseHttpClient& client,
    std::string_view method,
    std::string_view uri,
    const pcp::Json& body,
    const pcp::http::RawHeaders& headers) {
  // На каноническом JSON делегируем напрямую в post_json_get_json / put_json,
  // чтобы сохранить все переопределения и логирование BaseHttpClient.
  if (pcp::util::is_valid_canonical_json(body)) {
    if (method == "POST") {
      return client.post_json_get_json(uri, body, headers);
    }
    if (method == "PUT") {
      return client.put_json(uri, body, std::nullopt, headers);
    }
  }

  // Запасной путь для JSON с числами с плавающей точкой или целыми вне 53-битного диапазона:
  // сериализуем строгим компактным JSON-кодировщиком (без NaN/Infinity) и
  // выполняем запрос напрямую через BaseHttpClient::request.
  const std::string json_str = pcp::util::encode_json(body);

  pcp::http::Headers actual_headers;
  actual_headers.set_raw_headers("Content-Type", {"application/json"});
  actual_headers.set_raw_headers("User-Agent", {client.user_agent()});
  actual_headers.set_raw_headers("Accept", {"application/json"});
  actual_headers.update(headers);

  const pcp::http::HttpClientResponse response =
      client.request(method, uri, json_str, actual_headers);
  if (response.is_2xx()) {
    return pcp::util::decode_json(response.body);
  }
  throw pcp::api::HttpResponseException(response.code, response.phrase,
                                        response.body);
}

// Форматирует JSON-скаляр в строковое представление для query-параметров GET.
std::string json_scalar_to_query_string(const pcp::Json& val) {
  if (val.is_string()) {
    return val.get<std::string>();
  }
  if (val.is_boolean()) {
    return val.get<bool>() ? "true" : "false";
  }
  if (val.is_number_integer()) {
    return std::to_string(val.get<std::int64_t>());
  }
  if (val.is_number_unsigned()) {
    return std::to_string(val.get<std::uint64_t>());
  }
  return val.dump();
}

}  // namespace

// ============================================================================
// Метрики Prometheus HTTP-репликации
// ============================================================================

pcp::metrics::Gauge& pending_outgoing_replication_requests_gauge() {
  static pcp::metrics::Gauge gauge(
      "synapse_pending_outgoing_replication_requests",
      "Number of active outgoing replication requests, by replication method name",
      {"name", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return gauge;
}

pcp::metrics::Counter& outgoing_replication_requests_counter() {
  static pcp::metrics::Counter counter(
      "synapse_outgoing_replication_requests",
      "Number of outgoing replication requests, by replication method name and result",
      {"name", "code", std::string(pcp::metrics::SERVER_NAME_LABEL)});
  return counter;
}

// ============================================================================
// ReplicationStream и CallbackReplicationStream
// ============================================================================

StreamUpdatesResult ReplicationStream::get_updates_since(
    const std::string& /*instance_name*/,
    std::int64_t /*from_token*/,
    std::int64_t upto_token) {
  return StreamUpdatesResult{{}, upto_token, false};
}

CallbackReplicationStream::CallbackReplicationStream(
    std::string stream_name,
    CurrentTokenFn current_token_fn,
    GetUpdatesFn get_updates_fn)
    : name_(std::move(stream_name)),
      current_token_fn_(std::move(current_token_fn)),
      get_updates_fn_(std::move(get_updates_fn)) {}

std::int64_t CallbackReplicationStream::minimal_local_current_token() const {
  return current_token_fn_ ? current_token_fn_() : 0;
}

StreamUpdatesResult CallbackReplicationStream::get_updates_since(
    const std::string& instance_name,
    std::int64_t from_token,
    std::int64_t upto_token) {
  if (get_updates_fn_) {
    return get_updates_fn_(instance_name, from_token, upto_token);
  }
  return ReplicationStream::get_updates_since(instance_name, from_token,
                                              upto_token);
}

// ============================================================================
// ReplicationRuntime
// ============================================================================

ReplicationRuntime ReplicationRuntime::from_config(
    const pcp::config::HomeServerConfig& config,
    pcp::util::Clock& clock,
    std::shared_ptr<pcp::http::BaseHttpClient> replication_client) {
  ReplicationRuntime rt;
  rt.server_name = config.server.server_name;
  rt.instance_name = config.worker.instance_name;
  rt.config = &config;
  rt.clock = &clock;
  rt.instance_map = config.worker.instance_map;
  if (config.worker.worker_replication_secret.has_value() &&
      !config.worker.worker_replication_secret->empty()) {
    rt.replication_secret = config.worker.worker_replication_secret;
  }
  if (replication_client) {
    rt.replication_client = std::move(replication_client);
  } else {
    rt.replication_client =
        std::make_shared<pcp::http::ReplicationClient>(config, clock);
  }
  return rt;
}

std::string ReplicationRuntime::effective_server_name() const {
  if (!server_name.empty()) {
    return server_name;
  }
  if (config != nullptr && !config->server.server_name.empty()) {
    return config->server.server_name;
  }
  return "localhost";
}

std::string ReplicationRuntime::effective_instance_name() const {
  if (!instance_name.empty()) {
    return instance_name;
  }
  if (config != nullptr && !config->worker.instance_name.empty()) {
    return config->worker.instance_name;
  }
  return std::string(pcp::config::MAIN_PROCESS_INSTANCE_NAME);
}

std::optional<std::string> ReplicationRuntime::effective_replication_secret()
    const {
  if (replication_secret.has_value() && !replication_secret->empty()) {
    return replication_secret;
  }
  if (config != nullptr &&
      config->worker.worker_replication_secret.has_value() &&
      !config->worker.worker_replication_secret->empty()) {
    return config->worker.worker_replication_secret;
  }
  return std::nullopt;
}

const std::map<std::string, pcp::config::InstanceLocationConfig>&
ReplicationRuntime::effective_instance_map() const {
  if (!instance_map.empty()) {
    return instance_map;
  }
  if (config != nullptr) {
    return config->worker.instance_map;
  }
  static const std::map<std::string, pcp::config::InstanceLocationConfig> kEmpty;
  return kEmpty;
}

std::vector<std::shared_ptr<ReplicationStream>>
ReplicationRuntime::resolve_streams_to_replicate() const {
  if (streams_provider) {
    return streams_provider();
  }
  if (command_handler) {
    return command_handler->get_streams_to_replicate();
  }
  return {};
}

std::map<std::string, std::shared_ptr<ReplicationStream>>
ReplicationRuntime::resolve_streams_by_name() const {
  if (streams_map_provider) {
    return streams_map_provider();
  }
  if (!streams_by_name.empty()) {
    return streams_by_name;
  }
  std::map<std::string, std::shared_ptr<ReplicationStream>> derived;
  for (const auto& stream : resolve_streams_to_replicate()) {
    if (stream) {
      derived[stream->name()] = stream;
    }
  }
  return derived;
}

void ReplicationRuntime::wait_for_stream_position(
    const std::string& target_instance_name,
    const std::string& stream_name,
    std::int64_t position) const {
  if (wait_for_stream_position_fn) {
    wait_for_stream_position_fn(target_instance_name, stream_name, position);
    return;
  }
  if (replication_data_handler) {
    replication_data_handler->wait_for_stream_position(target_instance_name,
                                                       stream_name, position);
  }
}

// ============================================================================
// ReplicationEndpointSpec
// ============================================================================

void ReplicationEndpointSpec::validate() const {
  if (name.empty()) {
    throw std::invalid_argument("ReplicationEndpoint NAME must not be empty");
  }
  for (const auto& arg : path_args) {
    if (arg == "instance_name") {
      throw std::invalid_argument(
          "`instance_name` is a reserved parameter name");
    }
    if (arg.empty()) {
      throw std::invalid_argument(
          "ReplicationEndpoint PATH_ARGS must not contain empty names");
    }
  }
  if (method != "PUT" && method != "POST" && method != "GET") {
    throw std::invalid_argument("Unsupported HTTP method '" + method +
                                "' on replication endpoint '" + name +
                                "'; expected PUT, POST, or GET");
  }
}

std::string ReplicationEndpointSpec::build_route_pattern() const {
  std::vector<std::string> url_args = path_args;
  if (cache) {
    url_args.emplace_back("txn_id");
  }

  std::string args;
  for (std::size_t i = 0; i < url_args.size(); ++i) {
    if (i > 0) {
      args.push_back('/');
    }
    args += "(?P<";
    args += url_args[i];
    args += ">[^/]+)";
  }

  std::string pattern = "^";
  pattern += REPLICATION_PREFIX;
  pattern.push_back('/');
  pattern += name;
  pattern.push_back('/');
  pattern += args;
  pattern.push_back('$');
  return pattern;
}

std::string ReplicationEndpointSpec::build_request_uri(
    std::string_view target_instance_name,
    const std::map<std::string, std::string>& path_arg_values,
    std::optional<std::string_view> txn_id) const {
  std::vector<std::string> url_args;
  url_args.reserve(path_args.size() + (cache ? 1 : 0));

  for (const auto& arg_name : path_args) {
    const auto it = path_arg_values.find(arg_name);
    if (it == path_arg_values.end()) {
      throw std::invalid_argument("Missing path argument '" + arg_name +
                                  "' for replication endpoint '" + name + "'");
    }
    url_args.push_back(pcp::api::url_quote(it->second, /*safe=*/""));
  }

  if (cache) {
    if (txn_id.has_value()) {
      url_args.push_back(pcp::api::url_quote(*txn_id, /*safe=*/""));
    } else {
      url_args.push_back(pcp::util::random_string(REPLICATION_TXN_ID_LENGTH));
    }
  }

  std::string joined;
  for (std::size_t i = 0; i < url_args.size(); ++i) {
    if (i > 0) {
      joined.push_back('/');
    }
    joined += url_args[i];
  }

  std::string uri(REPLICATION_URI_SCHEME);
  uri += "://";
  uri += target_instance_name;
  uri += REPLICATION_PREFIX;
  uri.push_back('/');
  uri += name;
  uri.push_back('/');
  uri += joined;
  return uri;
}

// ============================================================================
// Вспомогательные функции проверки аутентификации и query-параметров
// ============================================================================

void verify_replication_auth_header(const pcp::http::SynapseRequest& request,
                                    std::string_view expected_secret) {
  const std::vector<std::string> auth_headers =
      request.get_raw_headers("Authorization");

  if (auth_headers.empty()) {
    throw std::runtime_error("Missing Authorization header.");
  }
  if (auth_headers.size() > 1) {
    throw std::runtime_error("Too many Authorization headers.");
  }

  const auto parts = split_on_single_space(auth_headers.front());
  if (parts.size() == 2 && parts[0] == "Bearer") {
    const std::string_view received_secret = parts[1];
    if (pcp::util::is_ascii(received_secret) &&
        received_secret.size() == expected_secret.size() &&
        CRYPTO_memcmp(received_secret.data(), expected_secret.data(),
                      expected_secret.size()) == 0) {
      return;
    }
  }

  throw std::runtime_error("Invalid Authorization header.");
}

pcp::http::QueryParams json_payload_to_query_params(const pcp::Json& payload) {
  pcp::http::QueryParams params;
  if (!payload.is_object()) {
    return params;
  }

  for (auto it = payload.begin(); it != payload.end(); ++it) {
    const std::string& key = it.key();
    const pcp::Json& value = it.value();
    if (value.is_null()) {
      continue;
    }
    if (value.is_array()) {
      auto& vec = params[key];
      for (const auto& elem : value) {
        if (!elem.is_null()) {
          vec.push_back(json_scalar_to_query_string(elem));
        }
      }
    } else {
      params[key].push_back(json_scalar_to_query_string(value));
    }
  }

  return params;
}

// ============================================================================
// ReplicationEndpoint
// ============================================================================

ReplicationEndpoint::ReplicationEndpoint(ReplicationEndpointSpec spec,
                                         ReplicationRuntime runtime)
    : spec_(std::move(spec)), runtime_(std::move(runtime)) {
  spec_.validate();

  server_name_ = runtime_.effective_server_name();
  instance_name_ = runtime_.effective_instance_name();
  replication_secret_ = runtime_.effective_replication_secret();

  if (runtime_.clock != nullptr) {
    clock_ = runtime_.clock;
  } else {
    owned_clock_ =
        std::make_unique<pcp::util::SystemClock>(server_name_, /*start=*/true);
    clock_ = owned_clock_.get();
  }

  if (spec_.cache) {
    response_cache_ = std::make_unique<
        pcp::util::caches::ResponseCache<std::string, ReplicationResponse>>(
        *clock_,
        "repl." + spec_.name,
        server_name_,
        pcp::util::Duration::from_minutes(
            REPLICATION_RESPONSE_CACHE_TIMEOUT_MINUTES));
  }

  streams_ = runtime_.resolve_streams_to_replicate();
}

void ReplicationEndpoint::check_auth(
    const pcp::http::SynapseRequest& request) const {
  if (!replication_secret_.has_value() || replication_secret_->empty()) {
    return;
  }
  verify_replication_auth_header(request, *replication_secret_);
}

const std::string& ReplicationEndpoint::require_path_arg(
    const pcp::http::PathCaptures& path_args, std::string_view key) {
  const auto it = path_args.find(std::string(key));
  if (it == path_args.end()) {
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_REQUEST,
        "Missing path parameter: " + std::string(key),
        pcp::api::Codes::MISSING_PARAM);
  }
  return it->second;
}

void ReplicationEndpoint::register_servlet(pcp::http::HttpServer& http_server) {
  if (spec_.cache && is_handle_request_cancellable()) {
    throw std::logic_error(
        servlet_classname() +
        " has been marked as cancellable, but CACHE is set. "
        "The cancellable flag would have no effect.");
  }

  const std::string pattern_str = spec_.build_route_pattern();
  std::vector<pcp::http::CompiledRoutePattern> patterns;
  patterns.emplace_back(pattern_str);

  // Если эндпоинт управляется std::shared_ptr, захватываем сильную ссылку,
  // гарантируя корректное время жизни в таблице маршрутов HttpServer.
  std::shared_ptr<ReplicationEndpoint> self_owned;
  try {
    self_owned = shared_from_this();
  } catch (const std::bad_weak_ptr&) {
    self_owned.reset();
  }

  pcp::http::ServletCallback callback;
  if (self_owned) {
    callback = [self = std::move(self_owned)](
                   pcp::http::SynapseRequest& request,
                   const pcp::http::PathCaptures& captures)
        -> pcp::http::ServletResult {
      return self->check_auth_and_handle(request, captures);
    };
  } else {
    callback = [raw_self = this](pcp::http::SynapseRequest& request,
                                 const pcp::http::PathCaptures& captures)
        -> pcp::http::ServletResult {
      return raw_self->check_auth_and_handle(request, captures);
    };
  }

  http_server.register_paths(spec_.method, patterns, std::move(callback),
                             servlet_classname(), /*cancellable=*/false);
}

ReplicationResponse ReplicationEndpoint::check_auth_and_handle(
    pcp::http::SynapseRequest& request,
    const pcp::http::PathCaptures& path_captures) {
  // Проверяем заголовок Authorization до любой обработки тела запроса.
  if (replication_secret_.has_value() && !replication_secret_->empty()) {
    check_auth(request);
  }

  pcp::Json content = pcp::Json::object();
  if (spec_.method != "GET") {
    content = pcp::http::parse_json_object_from_request(request);
  }

  // Дожидаемся догоняющих позиций потоков, записанных вызывающим воркером.
  if (const auto pos_it = content.find(std::string(STREAM_POSITION_KEY));
      pos_it != content.end() && pos_it->is_object()) {
    const auto& pos_obj = *pos_it;
    if (const auto streams_it = pos_obj.find("streams");
        streams_it != pos_obj.end() && streams_it->is_object() &&
        !streams_it->empty()) {
      const std::string remote_instance =
          pos_obj.at("instance_name").get<std::string>();
      for (auto it = streams_it->begin(); it != streams_it->end(); ++it) {
        runtime_.wait_for_stream_position(remote_instance, it.key(),
                                          it.value().get<std::int64_t>());
      }
    }
  }

  pcp::http::PathCaptures handler_path_args = path_captures;
  ReplicationResponse result;

  if (spec_.cache) {
    const auto txn_it = handler_path_args.find("txn_id");
    if (txn_it == handler_path_args.end()) {
      throw std::runtime_error("Missing txn_id in cached replication request");
    }
    const std::string txn_id = txn_it->second;
    handler_path_args.erase(txn_it);

    // В режиме кэширования @cancellable не выставляется (ResponseCache не
    // поддерживает прерывание расчёта репликации). Копия результата по значению
    // гарантирует, что добавление _INT_STREAM_POS не мутирует запись в кэше.
    result = response_cache_->wrap(txn_id, [&]() -> ReplicationResponse {
      return this->handle_request(request, content, handler_path_args);
    });
  } else {
    // Т.к. HttpServer.register_paths получил обёртку check_auth_and_handle,
    // устанавливаем флаг отменяемости непосредственно на запросе.
    request.is_render_cancellable = is_handle_request_cancellable();
    result = handle_request(request, content, handler_path_args);
  }

  auto& [code, response] = result;
  if (!response.is_object()) {
    throw std::runtime_error(
        "Replication endpoint handler must return a JSON object");
  }

  if (response.contains(std::string(STREAM_POSITION_KEY))) {
    throw std::runtime_error("data to send contains '" +
                             std::string(STREAM_POSITION_KEY) + "' key");
  }

  if (spec_.wait_for_streams) {
    std::vector<std::shared_ptr<ReplicationStream>> active_streams =
        runtime_.resolve_streams_to_replicate();
    if (active_streams.empty()) {
      active_streams = streams_;
    }

    pcp::Json local_stream_positions = pcp::Json::object();
    for (const auto& stream : active_streams) {
      if (stream) {
        local_stream_positions[stream->name()] =
            stream->minimal_local_current_token();
      }
    }
    response[std::string(STREAM_POSITION_KEY)] =
        std::move(local_stream_positions);
  }

  return result;
}

pcp::Json ReplicationEndpoint::send_replication_request(
    const ReplicationRuntime& runtime,
    const ReplicationEndpointSpec& spec,
    const std::map<std::string, std::string>& path_arg_values,
    pcp::Json data,
    const std::string& instance_name) {
  spec.validate();

  auto trace_scope = pcp::logging::start_active_span(
      "outgoing_replication_request");

  const std::string server_name = runtime.effective_server_name();
  const std::string local_instance_name = runtime.effective_instance_name();
  const auto& instance_map = runtime.effective_instance_map();
  const auto replication_secret = runtime.effective_replication_secret();
  const auto streams = runtime.resolve_streams_to_replicate();

  auto& outgoing_gauge = pending_outgoing_replication_requests_gauge().labels(
      pcp::metrics::LabelValues{spec.name, server_name});
  auto in_progress_guard = outgoing_gauge.track_inprogress();

  if (instance_name == local_instance_name) {
    throw std::runtime_error("Trying to send HTTP request to self");
  }
  if (instance_map.find(instance_name) == instance_map.end()) {
    throw std::runtime_error("Instance '" + instance_name +
                             "' not in 'instance_map' config");
  }

  if (!runtime.replication_client) {
    throw std::runtime_error(
        "ReplicationRuntime has no configured replication_client");
  }

  if (!data.is_object()) {
    throw std::invalid_argument(
        "Serialized replication payload must be a JSON object");
  }

  // Для POST/PUT при WAIT_FOR_STREAMS прикрепляем текущие позиции локальных
  // потоков репликации, чтобы целевой инстанс дождался их применения.
  if (spec.method != "GET" && spec.wait_for_streams) {
    if (data.contains(std::string(STREAM_POSITION_KEY))) {
      throw std::runtime_error("data to send contains '" +
                               std::string(STREAM_POSITION_KEY) + "' key");
    }

    pcp::Json stream_positions = pcp::Json::object();
    for (const auto& stream : streams) {
      if (stream) {
        stream_positions[stream->name()] =
            stream->minimal_local_current_token();
      }
    }

    data[std::string(STREAM_POSITION_KEY)] = pcp::Json{
        {"streams", std::move(stream_positions)},
        {"instance_name", local_instance_name},
    };
  }

  const std::string uri =
      spec.build_request_uri(instance_name, path_arg_values);

  pcp::http::RawHeaders headers;
  if (replication_secret.has_value() && !replication_secret->empty()) {
    headers["Authorization"] = {"Bearer " + *replication_secret};
  }

  // Внедряем контекст распределённой трассировки без проверки белого списка
  // внешних доменов (внутренний трафик между воркерами).
  pcp::logging::RawHeaderDict trace_headers;
  pcp::logging::inject_header_dict(trace_headers, std::nullopt,
                                   /*check_destination=*/false);
  for (auto& [k, v] : trace_headers) {
    headers[k] = std::move(v);
  }

  auto sleep_seconds = [&](double seconds) {
    if (runtime.clock != nullptr) {
      runtime.clock->sleep(seconds);
    } else {
      std::this_thread::sleep_for(std::chrono::duration<double>(seconds));
    }
  };

  auto perform_once = [&]() -> pcp::Json {
    if (spec.method == "POST" || spec.method == "PUT") {
      return send_json_body_request(*runtime.replication_client, spec.method,
                                    uri, data, headers);
    }
    if (spec.method == "GET") {
      const pcp::http::QueryParams query_args =
          json_payload_to_query_params(data);
      return runtime.replication_client->get_json(uri, query_args, headers);
    }
    throw std::runtime_error("Unknown METHOD on " + spec.name +
                             " replication endpoint");
  };

  auto log = repl_http_logger();
  pcp::Json result;

  try {
    int attempts = 0;
    while (true) {
      try {
        result = perform_once();
        break;
      } catch (const pcp::http::RequestTimedOutError&) {
        if (!spec.retry_on_timeout) {
          throw;
        }
        log->warningf("%s request timed out; retrying", spec.name.c_str());
        sleep_seconds(1.0);
      } catch (const pcp::http::ConnectionFailedError& e) {
        if (!spec.retry_on_connect_error) {
          throw;
        }
        if (attempts > spec.retry_on_connect_error_attempts) {
          throw;
        }
        const int clamped_exp = std::clamp(attempts, 0, 30);
        const int delay_sec = 1 << clamped_exp;
        log->warningf("%s request connection failed; retrying in %ds: %s",
                      spec.name.c_str(), delay_sec, e.what());
        sleep_seconds(static_cast<double>(delay_sec));
        ++attempts;
      }
    }
  } catch (const pcp::api::HttpResponseException& e) {
    outgoing_replication_requests_counter()
        .labels(pcp::metrics::LabelValues{
            spec.name, std::to_string(e.code), server_name})
        .inc();
    // Ответ поступил от доверенного внутреннего воркера — пробрасываем ошибку
    // дословно (включая 429 rate limit, 409 PartialStateConflictError и т.д.).
    throw e.unsafe_to_verbatim_synapse_error();
  } catch (const std::exception&) {
    outgoing_replication_requests_counter()
        .labels(pcp::metrics::LabelValues{spec.name, "ERR", server_name})
        .inc();
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Failed to talk to " + instance_name + " process");
  } catch (...) {
    outgoing_replication_requests_counter()
        .labels(pcp::metrics::LabelValues{spec.name, "ERR", server_name})
        .inc();
    throw pcp::api::SynapseError(
        pcp::api::HttpStatus::BAD_GATEWAY,
        "Failed to talk to " + instance_name + " process");
  }

  outgoing_replication_requests_counter()
      .labels(pcp::metrics::LabelValues{spec.name, "200", server_name})
      .inc();

  // Извлекаем и ожидаем позиции потоков, в которые мог писать удалённый воркер.
  if (result.is_object()) {
    const auto pos_it = result.find(std::string(STREAM_POSITION_KEY));
    if (pos_it != result.end()) {
      pcp::Json stream_positions = std::move(*pos_it);
      result.erase(pos_it);
      if (stream_positions.is_object()) {
        for (auto it = stream_positions.begin(); it != stream_positions.end();
             ++it) {
          runtime.wait_for_stream_position(instance_name, it.key(),
                                           it.value().get<std::int64_t>());
        }
      }
    }
  }

  return result;
}

RawReplicationClientFn ReplicationEndpoint::make_raw_client(
    ReplicationRuntime runtime, ReplicationEndpointSpec spec) {
  spec.validate();
  return [rt = std::move(runtime), ep_spec = std::move(spec)](
             const std::map<std::string, std::string>& path_arg_values,
             pcp::Json payload,
             const std::string& instance_name) -> pcp::Json {
    return ReplicationEndpoint::send_replication_request(
        rt, ep_spec, path_arg_values, std::move(payload), instance_name);
  };
}

}  // namespace pcp::replication::http
