#pragma once

// Форкающий лаунчер Complement: запускает несколько процессов Synapse в одном
// адресном пространстве через fork(), предварительно подготовив базу данных
// (перевод synapse/app/complement_fork_starter.py Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/app/complement_fork_proxied_reactor.hpp"

#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

namespace pcp::app {

// Тип функции точки входа воркера (аналог модульного main()).
using WorkerMainFunction = std::function<int(const std::vector<std::string>&)>;

// Восстанавливает исходные обработчики сигналов в дочернем процессе.
void restore_original_signal_handlers();

// Запускает функцию воркера в дочернем процессе с установленным реальным
// прокси-реактором (перевод _worker_entrypoint).
int run_forked_worker_entrypoint(
    const WorkerMainFunction& func,
    ProxiedReactor& proxy_reactor,
    const std::vector<std::string>& args);

// Разбивает аргументы на группы воркеров по разделителю "--" (аналог
// itertools.groupby в complement_fork_starter.main).
[[nodiscard]] std::vector<std::vector<std::string>> split_worker_args(
    const std::vector<std::string>& args);

// Сопоставляет имя модуля Synapse (например, "synapse.app.homeserver") с
// точкой входа C++ или возвращает std::nullopt для неизвестного имени.
[[nodiscard]] std::optional<WorkerMainFunction> resolve_worker_entrypoint(
    const std::string& module_name);

// Основная точка входа лаунчера (перевод complement_fork_starter.main).
// db_config — путь к файлу конфигурации БД, args — группы аргументов воркеров.
[[nodiscard]] int complement_fork_starter_main(
    const std::string& db_config,
    const std::vector<std::string>& args);

// Перегрузка для вызова из C main(int argc, char** argv):
// argv = [program, db_config, worker_args...].
[[nodiscard]] int complement_fork_starter_main(
    int argc, char* const* argv);

}  // namespace pcp::app
