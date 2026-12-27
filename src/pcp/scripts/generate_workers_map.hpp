#pragma once

// Утилита генерации карты воркеров Synapse (generate_workers_map.py).
// Перечисляет зарегистрированные HTTP-эндпоинты главного процесса и
// generic_worker, группирует их по категориям и печатает в документационном
// формате (перевод synapse/_scripts/generate_workers_map.py).

#include "pcp/pch.hpp"

#include <iostream>
#include <map>
#include <optional>
#include <ostream>
#include <set>
#include <string>
#include <utility>
#include <vector>

namespace pcp::config {
class HomeServerConfig;
}  // namespace pcp::config

namespace pcp::scripts {

// Описание одного эндпоинта (аналог EndpointDescription).
struct EndpointDescription {
  std::string servlet_class;
  std::optional<std::string> category;

  bool operator==(const EndpointDescription&) const = default;
};

// Ключ регистрации эндпоинта: (HTTP-метод, regex-шаблон пути).
using EndpointKey = std::pair<std::string, std::string>;
using EndpointMap = std::map<EndpointKey, EndpointDescription>;

// Собирает карту зарегистрированных путей для заданного режима воркера
// (is_worker == true — worker_app задан). Аналог
// get_registered_paths_for_hs + get_registered_paths_for_default.
[[nodiscard]] EndpointMap get_registered_paths_for_default(
    std::optional<std::string> worker_app,
    pcp::config::HomeServerConfig& base_config);

// Убирает HTTP-методы (заменяя на "*"), если воркер может обслужить все
// возможные методы для данного пути (перевод elide_http_methods_if_unconflicting).
[[nodiscard]] EndpointMap elide_http_methods_if_unconflicting(
    const EndpointMap& registrations,
    const EndpointMap& all_possible_registrations);

// Заменяет именованные группы (?P<...>...) на ".*" в шаблонах путей
// (перевод simplify_path_regexes).
[[nodiscard]] EndpointMap simplify_path_regexes(
    const EndpointMap& registrations);

// Печатает категорию в документационном стиле (перевод print_category).
void print_category(std::optional<std::string> category_name,
                    const EndpointMap& elided_worker_paths,
                    std::ostream& out = std::cout);

// Точка входа скрипта. Возвращает код выхода процесса.
[[nodiscard]] int generate_workers_map_main(
    const std::vector<std::string>& argv_options,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

[[nodiscard]] int generate_workers_map_main(
    int argc, char* const* argv,
    std::ostream& out = std::cout,
    std::ostream& err = std::cerr);

}  // namespace pcp::scripts
