#pragma once

// Прокси-реактор для форкающего лаунчера Complement
// (перевод synapse/app/complement_fork_proxied_reactor.py Matrix Synapse v1.167.1).
//
// Twisted хранит «установленный» реактор как глобальную переменную. Созданный до
// fork() epoll-реактор работает некорректно в дочернем процессе. ProxiedReactor
// предотвращает создание и установку реального реактора при импорте модулей,
// а после fork() дочерний процесс устанавливает реальный реактор через
// install_real_reactor().

#include "pcp/pch.hpp"

#include <memory>
#include <mutex>
#include <string>

namespace pcp::app {

class ProxiedReactor {
 public:
  ProxiedReactor() = default;
  ~ProxiedReactor() = default;

  ProxiedReactor(const ProxiedReactor&) = delete;
  ProxiedReactor& operator=(const ProxiedReactor&) = delete;

  // Устанавливает реальный реактор, на который будут перенаправляться вызовы.
  // Аналог ProxiedReactor._install_real_reactor.
  void install_real_reactor(std::shared_ptr<void> new_reactor) {
    std::lock_guard<std::mutex> lock(mutex_);
    reactor_target_ = std::move(new_reactor);
  }

  // Псевдоним с именем из upstream Python.
  void _install_real_reactor(std::shared_ptr<void> new_reactor) {
    install_real_reactor(std::move(new_reactor));
  }

  [[nodiscard]] std::shared_ptr<void> target() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return reactor_target_;
  }

  [[nodiscard]] bool has_real_reactor() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return reactor_target_ != nullptr;
  }

  // Обобщённое перенаправление обращения по имени атрибута к реальному реактору
  // (аналог __getattr__). Возвращает std::nullopt, если реальный реактор не
  // установлен или атрибут отсутствует в таблице зарегистрированных свойств.
  template <typename T>
  [[nodiscard]] std::optional<T> get_attribute(
      const std::string& attr_name,
      const std::function<std::optional<T>(std::shared_ptr<void>)>& getter) const {
    auto real = target();
    if (!real) {
      return std::nullopt;
    }
    return getter(real);
  }

 private:
  mutable std::mutex mutex_;
  std::shared_ptr<void> reactor_target_;
};

}  // namespace pcp::app
