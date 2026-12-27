#pragma once

// Базовый класс REST-сервлетов, парсеры параметров query-строки, JSON-тела,
// Canonical JSON валидация и ResolveRoomIdMixin PCP Server.
// Перевод synapse/http/servlet.py (Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/http/server.hpp"
#include "pcp/http/site.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/canonical_json.hpp"

#include <concepts>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <initializer_list>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::http {

// ============================================================================
// Парсеры целочисленных, булевых, байтовых, строковых и JSON query-параметров
// ============================================================================

// Разбирает целочисленный query-параметр (synapse/http/servlet.py: parse_integer_from_args).
[[nodiscard]] std::optional<std::int64_t> parse_integer_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<std::int64_t> default_val = std::nullopt,
    bool required = false,
    bool negative = false);

[[nodiscard]] std::optional<std::int64_t> parse_integer(
    const SynapseRequest& request,
    std::string_view name,
    std::optional<std::int64_t> default_val = std::nullopt,
    bool required = false,
    bool negative = false);

[[nodiscard]] std::int64_t parse_integer_required(
    const SynapseRequest& request,
    std::string_view name,
    bool negative = false);

[[nodiscard]] std::int64_t parse_integer_or(
    const SynapseRequest& request,
    std::string_view name,
    std::int64_t default_val,
    bool negative = false);

// Разбирает булев query-параметр ("true" / "false", parse_boolean_from_args).
[[nodiscard]] std::optional<bool> parse_boolean_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<bool> default_val = std::nullopt,
    bool required = false);

[[nodiscard]] std::optional<bool> parse_boolean(
    const SynapseRequest& request,
    std::string_view name,
    std::optional<bool> default_val = std::nullopt,
    bool required = false);

[[nodiscard]] bool parse_boolean_required(const SynapseRequest& request,
                                          std::string_view name);

[[nodiscard]] bool parse_boolean_or(const SynapseRequest& request,
                                    std::string_view name,
                                    bool default_val);

// Извлекает query-параметр как сырые байты (parse_bytes_from_args).
[[nodiscard]] std::optional<std::vector<std::uint8_t>> parse_bytes_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<std::vector<std::uint8_t>> default_val = std::nullopt,
    bool required = false);

[[nodiscard]] std::optional<std::vector<std::uint8_t>> parse_bytes(
    const SynapseRequest& request,
    std::string_view name,
    std::optional<std::vector<std::uint8_t>> default_val = std::nullopt,
    bool required = false);

// Разбирает список строковых значений query-параметра с проверкой кодировки и допустимых значений.
[[nodiscard]] std::optional<std::vector<std::string>> parse_strings_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<std::vector<std::string>> default_val = std::nullopt,
    bool required = false,
    const std::optional<std::vector<std::string>>& allowed_values = std::nullopt,
    std::string_view encoding = "ascii");

// Разбирает первое строковое значение query-параметра (parse_string_from_args / parse_string).
[[nodiscard]] std::optional<std::string> parse_string_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<std::string> default_val = std::nullopt,
    bool required = false,
    const std::optional<std::vector<std::string>>& allowed_values = std::nullopt,
    std::string_view encoding = "ascii");

[[nodiscard]] std::optional<std::string> parse_string(
    const SynapseRequest& request,
    std::string_view name,
    std::optional<std::string> default_val = std::nullopt,
    bool required = false,
    const std::optional<std::vector<std::string>>& allowed_values = std::nullopt,
    std::string_view encoding = "ascii");

[[nodiscard]] std::string parse_string_required(
    const SynapseRequest& request,
    std::string_view name,
    const std::optional<std::vector<std::string>>& allowed_values = std::nullopt,
    std::string_view encoding = "ascii");

[[nodiscard]] std::string parse_string_or(
    const SynapseRequest& request,
    std::string_view name,
    std::string default_val,
    const std::optional<std::vector<std::string>>& allowed_values = std::nullopt,
    std::string_view encoding = "ascii");

// Разбирает JSON-объект из query-параметра (parse_json_from_args / parse_json).
[[nodiscard]] std::optional<pcp::Json> parse_json_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    std::optional<pcp::Json> default_val = std::nullopt,
    bool required = false,
    std::string_view encoding = "ascii");

[[nodiscard]] std::optional<pcp::Json> parse_json(
    const SynapseRequest& request,
    std::string_view name,
    std::optional<pcp::Json> default_val = std::nullopt,
    bool required = false,
    std::string_view encoding = "ascii");

// ============================================================================
// Парсер перечислений (parse_enum)
// ============================================================================

// Точка расширения сопоставления строковых значений для перечисления EnumT.
template <typename EnumT>
struct EnumTraits {
  static constexpr bool is_specialized = false;
};

template <>
struct EnumTraits<pcp::api::Direction> {
  static constexpr bool is_specialized = true;
  [[nodiscard]] static const std::vector<std::pair<std::string, pcp::api::Direction>>&
  values() {
    static const std::vector<std::pair<std::string, pcp::api::Direction>> kValues = {
        {"f", pcp::api::Direction::FORWARDS},
        {"b", pcp::api::Direction::BACKWARDS},
    };
    return kValues;
  }
};

template <typename EnumT>
concept HasEnumTraits = EnumTraits<EnumT>::is_specialized;

// Разбирает query-параметр перечисления по явно переданной таблице (строка -> значение).
template <typename EnumT>
[[nodiscard]] std::optional<EnumT> parse_enum_from_args(
    const QueryArgsMap& args,
    std::string_view name,
    const std::vector<std::pair<std::string, EnumT>>& enum_values,
    std::optional<EnumT> default_val = std::nullopt,
    bool required = false) {
  std::vector<std::string> allowed;
  allowed.reserve(enum_values.size());
  std::optional<std::string> default_str;
  for (const auto& [str_val, enum_val] : enum_values) {
    allowed.push_back(str_val);
    if (default_val.has_value() && *default_val == enum_val &&
        !default_str.has_value()) {
      default_str = str_val;
    }
  }

  const auto parsed = parse_string_from_args(args, name, default_str, required,
                                             allowed, "ascii");
  if (!parsed.has_value()) {
    return std::nullopt;
  }

  for (const auto& [str_val, enum_val] : enum_values) {
    if (str_val == *parsed) {
      return enum_val;
    }
  }

  return default_val;
}

template <typename EnumT>
[[nodiscard]] std::optional<EnumT> parse_enum(
    const SynapseRequest& request,
    std::string_view name,
    const std::vector<std::pair<std::string, EnumT>>& enum_values,
    std::optional<EnumT> default_val = std::nullopt,
    bool required = false) {
  return parse_enum_from_args(request.query_params, name, enum_values,
                              default_val, required);
}

// Перегрузка для перечислений со специализацией EnumTraits<EnumT>.
template <typename EnumT>
  requires HasEnumTraits<EnumT>
[[nodiscard]] std::optional<EnumT> parse_enum(
    const SynapseRequest& request,
    std::string_view name,
    std::optional<EnumT> default_val = std::nullopt,
    bool required = false) {
  return parse_enum_from_args(request.query_params, name,
                              EnumTraits<EnumT>::values(), default_val,
                              required);
}

// ============================================================================
// Разбор и валидация JSON-тела запроса и Canonical JSON
// ============================================================================

// Разбирает произвольное JSON-значение из тела запроса (с кэшированием в request.parsed_json_cache).
[[nodiscard]] std::optional<pcp::Json> parse_json_value_from_request(
    const SynapseRequest& request, bool allow_empty_body = false);

// Разбирает JSON-объект из тела запроса (бросает 400 M_NOT_JSON или M_BAD_JSON).
[[nodiscard]] pcp::Json parse_json_object_from_request(
    const SynapseRequest& request, bool allow_empty_body = false);

// Проверяет соответствие JSON-значения правилам Matrix Canonical JSON.
// При нарушении выбрасывает pcp::api::SynapseError(400, ..., Codes::BAD_JSON).
void validate_canonicaljson(
    const pcp::Json& value,
    pcp::util::CanonicalizationOptions options =
        pcp::util::CanonicalizationOptions::strict());

// Разбирает JSON-объект из тела запроса и проверяет его на соответствие Canonical JSON.
[[nodiscard]] pcp::Json parse_canonical_json_object_from_request(
    const SynapseRequest& request,
    bool allow_empty_body = false,
    pcp::util::CanonicalizationOptions options =
        pcp::util::CanonicalizationOptions::strict());

// Валидирует десериализованный JSON-объект с помощью модели, предоставляющей `ModelT::from_json`.
template <typename ModelT>
  requires requires(const pcp::Json& j) {
    { ModelT::from_json(j) } -> std::same_as<ModelT>;
  }
[[nodiscard]] ModelT validate_json_object(const pcp::Json& content) {
  if (!content.is_object()) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST,
                                 "Content must be a JSON object.",
                                 pcp::api::Codes::BAD_JSON);
  }
  try {
    return ModelT::from_json(content);
  } catch (const pcp::api::SynapseError&) {
    throw;
  } catch (const std::exception& e) {
    throw pcp::api::SynapseError(pcp::api::HttpStatus::BAD_REQUEST, e.what(),
                                 pcp::api::Codes::BAD_JSON);
  }
}

// Разбирает JSON-объект из тела запроса и валидирует его через ModelT::from_json.
template <typename ModelT>
  requires requires(const pcp::Json& j) {
    { ModelT::from_json(j) } -> std::same_as<ModelT>;
  }
[[nodiscard]] ModelT parse_and_validate_json_object_from_request(
    const SynapseRequest& request) {
  const pcp::Json content =
      parse_json_object_from_request(request, /*allow_empty_body=*/false);
  return validate_json_object<ModelT>(content);
}

// Проверяет наличие всех обязательных ключей в JSON-объекте; иначе бросает 400 M_MISSING_PARAM.
void assert_params_in_dict(const pcp::Json& body,
                           const std::vector<std::string>& required);

void assert_params_in_dict(const pcp::Json& body,
                           std::initializer_list<std::string_view> required);

// ============================================================================
// Базовый класс RestServlet (перевод RestServlet из synapse/http/servlet.py)
// ============================================================================

class RestServlet : public std::enable_shared_from_this<RestServlet> {
 public:
  virtual ~RestServlet() = default;

  // Список regex-шаблонов маршрутов сервлета (аналог атрибута PATTERNS/PATTERN).
  std::vector<CompiledRoutePattern> PATTERN;

  // Возвращает список шаблонов для регистрации (по умолчанию возвращает PATTERN).
  [[nodiscard]] virtual std::vector<CompiledRoutePattern> patterns() const {
    return PATTERN;
  }

  // Имя класса сервлета для метрик Prometheus и спанов OpenTracing.
  [[nodiscard]] virtual std::string servlet_name() const {
    return "RestServlet";
  }

  // Необязательный явный перечень поддерживаемых HTTP-методов (например, {"GET", "POST"}).
  // Если пуст, register_servlet регистрирует GET/PUT/POST/DELETE с откатом по ServletMethodNotHandledError.
  [[nodiscard]] virtual std::vector<std::string> supported_methods() const {
    return {};
  }

  // Возвращает true, если указанный метод помечен как отменяемый (@cancellable).
  [[nodiscard]] virtual bool is_cancellable(
      std::string_view /*method*/) const noexcept {
    return false;
  }

  // Виртуальные обработчики HTTP-методов (по умолчанию возвращают 405 Method Not Allowed,
  // а on_OPTIONS отвечает 204 No Content с заголовками CORS).
  virtual ServletResult on_GET(SynapseRequest& request);
  virtual ServletResult on_POST(SynapseRequest& request);
  virtual ServletResult on_PUT(SynapseRequest& request);
  virtual ServletResult on_DELETE(SynapseRequest& request);
  virtual ServletResult on_OPTIONS(SynapseRequest& request);

  // Регистрирует данный сервлет на HTTP-сервере (в C++ `register` — ключевое слово).
  virtual void register_servlet(HttpServer& http_server);

  // Массовая регистрация списка сервлетов на HTTP-сервере.
  static void register_servlets(
      HttpServer& http_server,
      const std::vector<std::shared_ptr<RestServlet>>& servlets);
};

// Свободная функция массовой регистрации сервлетов на HTTP-сервере.
void register_servlets(
    HttpServer& http_server,
    const std::vector<std::shared_ptr<RestServlet>>& servlets);

// ============================================================================
// ResolveRoomIdMixin (перевод ResolveRoomIdMixin из synapse/http/servlet.py)
// ============================================================================

class ResolveRoomIdMixin {
 public:
  using LookupRoomAliasFn = std::function<std::pair<
      pcp::types::RoomID,
      std::optional<std::vector<std::string>>>(const pcp::types::RoomAlias&)>;

  explicit ResolveRoomIdMixin(LookupRoomAliasFn lookup_fn = {});

  // Разрешает идентификатор комнаты (`!id` или `#alias:domain`) в room_id
  // и обновлённый список remote_room_hosts. Бросает SynapseError(400) при невалидном формате.
  [[nodiscard]] std::pair<std::string, std::optional<std::vector<std::string>>>
  resolve_room_id(std::string_view room_identifier,
                  std::optional<std::vector<std::string>> remote_room_hosts =
                      std::nullopt) const;

 protected:
  void set_lookup_room_alias_fn(LookupRoomAliasFn lookup_fn) {
    lookup_room_alias_fn_ = std::move(lookup_fn);
  }

 private:
  LookupRoomAliasFn lookup_room_alias_fn_;
};

}  // namespace pcp::http
