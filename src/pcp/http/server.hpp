#pragma once

// HTTP-ресурсы, маршрутизатор JsonResource, CORS/CORP/clickjacking-заголовки,
// функции формирования ответов и ClientRestResource PCP Server.
// Перевод synapse/http/server.py, synapse/http/additional_resource.py и
// synapse/rest/__init__.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/http/site.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <regex>
#include <shared_mutex>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::http {

// ============================================================================
// Константы и шаблоны ошибок (synapse/http/server.py)
// ============================================================================

inline constexpr std::string_view HTML_ERROR_TEMPLATE =
    "<!DOCTYPE html>\n"
    "<html lang=en>\n"
    "  <head>\n"
    "    <meta charset=\"utf-8\">\n"
    "    <title>Error {code}</title>\n"
    "  </head>\n"
    "  <body>\n"
    "     <p>{msg}</p>\n"
    "  </body>\n"
    "</html>\n";

// Условный код состояния HTTP (как 499 в nginx) для отменённых при разрыве соединения запросов.
inline constexpr int HTTP_STATUS_REQUEST_CANCELLED =
    pcp::api::HttpStatus::REQUEST_CANCELLED;

// ============================================================================
// Скомпилированный шаблон маршрута с поддержкой Python (?P<name>...) групп
// ============================================================================

struct CompiledRoutePattern {
  std::string pattern_str;
  std::string ecmascript_pattern;
  std::regex regex;
  // Соответствие: 1-based индекс группы захвата в std::smatch -> имя группы.
  std::vector<std::pair<std::size_t, std::string>> named_groups;

  CompiledRoutePattern() = default;
  CompiledRoutePattern(std::string pattern);
  CompiledRoutePattern(std::string_view pattern);
  CompiledRoutePattern(const char* pattern);
  CompiledRoutePattern(std::regex compiled_regex,
                       std::string pattern_label = "");

  // Сопоставляет начало `path` (семантика Python re.match) и заполняет
  // percent-декодированные именованные и позиционные группы захвата.
  [[nodiscard]] bool match(const std::string& path,
                           std::map<std::string, std::string>& named_out,
                           std::vector<std::string>& positional_out) const;
};

// ============================================================================
// Типы обратных вызовов сервлетов и интерфейс HttpServer
// ============================================================================

// Словарь именованных параметров, извлечённых из пути URL.
using PathCaptures = std::map<std::string, std::string>;

// Результат обработчика сервлета: пара (HTTP-код, JSON-объект) либо std::nullopt,
// если ответ уже был записан в SynapseRequest напрямую.
using ServletResult = std::optional<std::pair<int, pcp::Json>>;

// Обратный вызов с явным словарём захватов пути (как callback(request, **kwargs)).
using ServletCallback =
    std::function<ServletResult(SynapseRequest&, const PathCaptures&)>;

// Упрощённый обратный вызов, читающий захваты из request.path_captures.
using SimpleServletCallback = std::function<ServletResult(SynapseRequest&)>;

// Внутренний подкласс UnrecognizedRequestError(405), сигнализирующий, что базовый
// метод RestServlet не переопределён и JsonResource может проверить следующий обработчик.
class ServletMethodNotHandledError : public pcp::api::UnrecognizedRequestError {
 public:
  explicit ServletMethodNotHandledError(
      std::string_view msg = "Unrecognized request");
};

// Интерфейс регистрации HTTP-маршрутов (перевод Protocol HttpServer из server.py).
class HttpServer {
 public:
  virtual ~HttpServer() = default;

  virtual void register_paths(
      std::string_view method,
      const std::vector<CompiledRoutePattern>& path_patterns,
      ServletCallback callback,
      std::string servlet_classname,
      bool cancellable = false) = 0;

  // Удобные перегрузки для строк, std::regex и SimpleServletCallback.
  void register_paths(std::string_view method,
                      const std::vector<std::string>& path_patterns,
                      ServletCallback callback,
                      std::string servlet_classname,
                      bool cancellable = false);

  void register_paths(std::string_view method,
                      const std::vector<std::regex>& path_patterns,
                      ServletCallback callback,
                      std::string servlet_classname,
                      bool cancellable = false);

  void register_paths(std::string_view method,
                      const std::vector<CompiledRoutePattern>& path_patterns,
                      SimpleServletCallback callback,
                      std::string servlet_classname,
                      bool cancellable = false);

  void register_paths(std::string_view method,
                      const std::vector<std::string>& path_patterns,
                      SimpleServletCallback callback,
                      std::string servlet_classname,
                      bool cancellable = false);

  void register_paths(std::string_view method,
                      const std::vector<std::regex>& path_patterns,
                      SimpleServletCallback callback,
                      std::string servlet_classname,
                      bool cancellable = false);
};

// ============================================================================
// Функции формирования HTTP-ответов и защитных заголовков (server.py)
// ============================================================================

// Экранирует HTML-символы &, <, >, ", ' (аналог Python html.escape).
[[nodiscard]] std::string html_escape(std::string_view input);

// Устанавливает заголовки CORS (включая специальные заголовки для MSC4108 rendezvous).
void set_cors_headers(SynapseRequest& request);
void set_cors_headers(SynapseResponse& response,
                      std::string_view request_path = "");

// Устанавливает заголовок Cross-Origin-Resource-Policy: cross-origin.
void set_corp_headers(SynapseRequest& request);
void set_corp_headers(SynapseResponse& response);

// Устанавливает X-Frame-Options: DENY и Content-Security-Policy: frame-ancestors 'none';.
void set_clickjacking_protection_headers(SynapseRequest& request);
void set_clickjacking_protection_headers(SynapseResponse& response);

// Безопасно завершает запись ответа в SynapseRequest.
void finish_request(SynapseRequest& request);

// Отправляет JSON-ответ (canonical_json по умолчанию true, Cache-Control по умолчанию no-store).
void respond_with_json(SynapseRequest& request,
                       int code,
                       const pcp::Json& json_object,
                       bool send_cors = false,
                       bool canonical_json = true);

// Отправляет готовые JSON-байты.
void respond_with_json_bytes(SynapseRequest& request,
                             int code,
                             std::span<const std::uint8_t> json_bytes,
                             bool send_cors = false);
void respond_with_json_bytes(SynapseRequest& request,
                             int code,
                             std::string_view json_bytes,
                             bool send_cors = false);

// Отправляет HTML-ответ в UTF-8 с заголовками защиты от clickjacking.
void respond_with_html(SynapseRequest& request,
                       int code,
                       std::string_view html_str);

void respond_with_html_bytes(SynapseRequest& request,
                             int code,
                             std::span<const std::uint8_t> html_bytes);

// Отправляет HTTP-перенаправление (по умолчанию 302 Found).
void respond_with_redirect(SynapseRequest& request,
                           std::string_view url,
                           int status_code = pcp::api::HttpStatus::FOUND,
                           bool cors = false);

// Преобразует перехваченное исключение (SynapseError / RequestCancelledError / прочее)
// в JSON-ответ об ошибке с переносом заголовков исключения (Retry-After, WWW-Authenticate).
void return_json_error(
    const std::exception_ptr& error,
    SynapseRequest& request,
    const pcp::config::HomeServerConfig* config = nullptr);

// Преобразует перехваченное исключение (RedirectException / CodeMessageException / прочее)
// в HTML-страницу ошибки по шаблону.
void return_html_error(const std::exception_ptr& error,
                       SynapseRequest& request,
                       std::string_view error_template = HTML_ERROR_TEMPLATE);

// ============================================================================
// Базовые и специализированные HTTP-ресурсы (server.py, additional_resource.py)
// ============================================================================

// Базовый ресурс с обёрткой обработки, OpenTracing, обработкой паузы LimitExceededError
// и диспетчеризацией по HTTP-методам (перевод _AsyncResource из server.py).
class AsyncResource : public HttpResource {
 public:
  explicit AsyncResource(pcp::util::Clock* clock = nullptr,
                         bool extract_context = false);

  [[nodiscard]] std::string resource_name() const override {
    return "AsyncResource";
  }

  SynapseResponse render(SynapseRequest& request) override;

 protected:
  // Переопределяется в подклассах для собственной маршрутизации (например, JsonResource).
  // По умолчанию трактует HEAD как GET и вызывает async_render_<METHOD>.
  virtual ServletResult async_render(SynapseRequest& request);

  virtual ServletResult async_render_GET(SynapseRequest& request);
  virtual ServletResult async_render_POST(SynapseRequest& request);
  virtual ServletResult async_render_PUT(SynapseRequest& request);
  virtual ServletResult async_render_DELETE(SynapseRequest& request);
  virtual ServletResult async_render_OPTIONS(SynapseRequest& request);

  virtual void send_response(SynapseRequest& request,
                             int code,
                             const pcp::Json& response_object) = 0;

  virtual void send_error_response(const std::exception_ptr& error,
                                   SynapseRequest& request) = 0;

  pcp::util::Clock* clock_ = nullptr;
  bool extract_context_ = false;
};

// Ресурс, форматирующий ответы и ошибки как JSON (перевод DirectServeJsonResource).
class DirectServeJsonResource : public AsyncResource {
 public:
  explicit DirectServeJsonResource(bool canonical_json = false,
                                   bool extract_context = false,
                                   pcp::util::Clock* clock = nullptr);

  [[nodiscard]] std::string resource_name() const override {
    return "DirectServeJsonResource";
  }

  [[nodiscard]] bool canonical_json() const noexcept { return canonical_json_; }

 protected:
  void send_response(SynapseRequest& request,
                     int code,
                     const pcp::Json& response_object) override;

  void send_error_response(const std::exception_ptr& error,
                           SynapseRequest& request) override;

  bool canonical_json_ = false;
};

// Главный JSON-маршрутизатор с таблицей regex-шаблонов, CORS, OPTIONS preflight,
// обработкой SynapseError, заголовков rate-limit и метрик (перевод JsonResource).
class JsonResource : public DirectServeJsonResource, public HttpServer {
 public:
  explicit JsonResource(
      pcp::util::Clock* clock = nullptr,
      const pcp::config::HomeServerConfig* config = nullptr,
      bool canonical_json = true,
      bool extract_context = false);

  // Шаблонная перегрузка для интеграции с HomeServer (если у hs есть get_clock() и config()).
  template <typename HomeServerT>
    requires requires(HomeServerT& hs) {
      { hs.get_clock() };
      { hs.config() };
    }
  explicit JsonResource(HomeServerT& hs,
                        bool canonical_json = true,
                        bool extract_context = false)
      : JsonResource(&hs.get_clock(), &hs.config(), canonical_json,
                     extract_context) {}

  [[nodiscard]] bool is_leaf() const noexcept override { return true; }

  [[nodiscard]] std::string resource_name() const override {
    return "JsonResource";
  }

  using HttpServer::register_paths;

  void register_paths(std::string_view method,
                      const std::vector<CompiledRoutePattern>& path_patterns,
                      ServletCallback callback,
                      std::string servlet_classname,
                      bool cancellable = false) override;

  // Возвращает количество зарегистрированных уникальных regex-маршрутов.
  [[nodiscard]] std::size_t route_count() const;

  // Управляет автоматической обработкой CORS preflight OPTIONS-запросов.
  void set_handle_options_preflight(bool enabled) noexcept {
    handle_options_preflight_ = enabled;
  }

 protected:
  struct PathEntry {
    ServletCallback callback;
    std::string servlet_classname;
    bool cancellable = false;
  };

  struct RouteGroup {
    CompiledRoutePattern pattern;
    // Метод HTTP -> список обработчиков (последний имеет приоритет; при
    // ServletMethodNotHandledError выполняется откат к предыдущему).
    std::map<std::string, std::vector<PathEntry>> methods;
  };

  ServletResult async_render(SynapseRequest& request) override;

  void send_error_response(const std::exception_ptr& error,
                           SynapseRequest& request) override;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  bool handle_options_preflight_ = true;
  mutable std::shared_mutex routes_mutex_;
  std::vector<RouteGroup> routes_;
};

// Ресурс, отдающий HTML-ответы и HTML-страницы ошибок (перевод DirectServeHtmlResource).
class DirectServeHtmlResource : public AsyncResource {
 public:
  explicit DirectServeHtmlResource(
      bool extract_context = false,
      pcp::util::Clock* clock = nullptr,
      std::string error_template = std::string(HTML_ERROR_TEMPLATE));

  [[nodiscard]] std::string resource_name() const override {
    return "DirectServeHtmlResource";
  }

 protected:
  void send_response(SynapseRequest& request,
                     int code,
                     const pcp::Json& response_object) override;

  void send_error_response(const std::exception_ptr& error,
                           SynapseRequest& request) override;

  std::string error_template_;
};

// Ресурс раздачи статических файлов без листинга каталогов и с защитой от clickjacking
// (перевод StaticResource из server.py).
class StaticResource : public HttpResource {
 public:
  explicit StaticResource(std::filesystem::path root_directory);

  [[nodiscard]] bool is_leaf() const noexcept override { return true; }

  [[nodiscard]] std::string resource_name() const override {
    return "StaticResource";
  }

  SynapseResponse render(SynapseRequest& request) override;

  [[nodiscard]] const std::filesystem::path& root_directory() const noexcept {
    return root_directory_;
  }

 private:
  std::filesystem::path root_directory_;
};

// Ресурс-заглушка для нераспознанных URL: возвращает JSON 404 M_UNRECOGNIZED
// (перевод UnrecognizedRequestResource и _LeafUnrecognisedRequestResource).
class UnrecognizedRequestResource : public HttpResource {
 public:
  [[nodiscard]] std::string resource_name() const override {
    return "UnrecognizedRequestResource";
  }

  SynapseResponse render(SynapseRequest& request) override;

  [[nodiscard]] std::shared_ptr<HttpResource> get_child(
      std::string_view segment, SynapseRequest& request) override;
};

// Перенаправляет корневой путь `/` на указанный URL (перевод RootRedirect).
class RootRedirect : public HttpResource {
 public:
  explicit RootRedirect(std::string target_url);

  [[nodiscard]] std::string resource_name() const override {
    return "RootRedirect";
  }

  SynapseResponse render(SynapseRequest& request) override;

  [[nodiscard]] std::shared_ptr<HttpResource> get_child(
      std::string_view segment, SynapseRequest& request) override;

  [[nodiscard]] const std::string& target_url() const noexcept {
    return target_url_;
  }

 protected:
  std::string target_url_;
};

// Отвечает 204 + CORS на OPTIONS-запросы для себя и всех дочерних ресурсов
// (перевод OptionsResource).
class OptionsResource : public HttpResource {
 public:
  [[nodiscard]] std::string resource_name() const override {
    return "OptionsResource";
  }

  SynapseResponse render(SynapseRequest& request) override;

  [[nodiscard]] std::shared_ptr<HttpResource> get_child_with_default(
      std::string_view segment, SynapseRequest& request) override;
};

// Объединяет OptionsResource и RootRedirect (перевод RootOptionsRedirectResource).
class RootOptionsRedirectResource : public OptionsResource {
 public:
  explicit RootOptionsRedirectResource(std::string target_url);

  [[nodiscard]] std::string resource_name() const override {
    return "RootOptionsRedirectResource";
  }

  SynapseResponse render(SynapseRequest& request) override;

  [[nodiscard]] std::shared_ptr<HttpResource> get_child(
      std::string_view segment, SynapseRequest& request) override;

 private:
  std::string target_url_;
};

// Обёртка для пользовательских additional_resources из конфигурации слушателя
// (перевод AdditionalResource из synapse/http/additional_resource.py).
class AdditionalResource : public DirectServeJsonResource {
 public:
  AdditionalResource(SimpleServletCallback handler,
                     pcp::util::Clock* clock = nullptr);

  [[nodiscard]] bool is_leaf() const noexcept override { return true; }

  [[nodiscard]] std::string resource_name() const override {
    return "AdditionalResource";
  }

 protected:
  ServletResult async_render(SynapseRequest& request) override;

 private:
  SimpleServletCallback handler_;
};

// ============================================================================
// ClientRestResource (перевод synapse/rest/__init__.py)
// ============================================================================

// Запись функции регистрации группы клиентских сервлетов.
struct ClientServletRegistration {
  std::string name;
  std::function<void(HttpServer&)> register_fn;
  // true, если сервлет регистрируется только в основном процессе (не в воркерах).
  bool main_process_only = false;
};

// Матричный REST-ресурс Client-Server API (монтируется на /_matrix/client,
// поддерживает группы сервлетов "client" и "media" и фильтрацию для worker-процессов).
class ClientRestResource : public JsonResource {
 public:
  explicit ClientRestResource(
      pcp::util::Clock* clock = nullptr,
      const pcp::config::HomeServerConfig* config = nullptr,
      std::optional<std::vector<std::string>> servlet_groups = std::nullopt);

  [[nodiscard]] std::string resource_name() const override {
    return "ClientRestResource";
  }

  // Регистрирует набор функций регистрации в именованной группе ("client", "media" и др.).
  void define_servlet_group(std::string group_name,
                            std::vector<ClientServletRegistration> registrars);

  // Регистрирует указанные группы сервлетов на целевом HttpServer с учётом worker_app.
  void register_servlet_groups(
      HttpServer& target_server,
      const std::optional<std::vector<std::string>>& servlet_groups =
          std::nullopt) const;

  // Имена клиентских сервлетов, доступных только в главном процессе (synapse/rest/__init__.py:188).
  [[nodiscard]] static bool is_main_process_only_servlet(
      std::string_view servlet_module_name) noexcept;

 private:
  std::map<std::string, std::vector<ClientServletRegistration>> servlet_groups_;
};

}  // namespace pcp::http
