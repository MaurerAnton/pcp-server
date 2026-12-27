#pragma once

// Конфигурация пагинации и источники потоковых событий Matrix Synapse.
// Перевод synapse/streams/__init__.py, synapse/streams/config.py и
// synapse/streams/events.py (включая реализации EventSource для потоков
// room, presence, typing, receipt, account_data, to_device и device_list)
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/events/event.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/types/types.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <ostream>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::config {
class ApplicationService;
}  // namespace pcp::config

namespace pcp::http {
class SynapseRequest;
}  // namespace pcp::http

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::util {
class Clock;
}  // namespace pcp::util

namespace pcp::streams {

// ============================================================================
// Конфигурация пагинации (перевод synapse/streams/config.py)
// ============================================================================

// Максимальный допустимый лимит событий в одном запросе пагинации.
inline constexpr std::int64_t MAX_LIMIT = 1000;

// Объект конфигурации, хранящий разобранные параметры пагинации HTTP-запроса.
struct PaginationConfig {
  static constexpr std::int64_t kMaxLimit = MAX_LIMIT;

  std::optional<pcp::types::StreamToken> from_token;
  std::optional<pcp::types::StreamToken> to_token;
  pcp::api::Direction direction = pcp::api::Direction::FORWARDS;
  std::int64_t limit = 10;

  PaginationConfig() = default;
  PaginationConfig(
      std::optional<pcp::types::StreamToken> from_token_in,
      std::optional<pcp::types::StreamToken> to_token_in,
      pcp::api::Direction direction_in,
      std::int64_t limit_in)
      : from_token(std::move(from_token_in)),
        to_token(std::move(to_token_in)),
        direction(direction_in),
        limit(limit_in) {}

  // Разбирает параметры пагинации ("dir", "from", "to", "limit") из SynapseRequest
  // с использованием InstanceMapResolver из DataStore (полный аналог
  // PaginationConfig.from_request в synapse/streams/config.py).
  [[nodiscard]] static PaginationConfig from_request(
      const pcp::storage::main::DataStore& store,
      const pcp::http::SynapseRequest& request,
      std::int64_t default_limit,
      pcp::api::Direction default_dir = pcp::api::Direction::FORWARDS);

  // Перегрузка с произвольным указателем на InstanceMapResolver (может быть nullptr).
  [[nodiscard]] static PaginationConfig from_request(
      const pcp::types::InstanceMapResolver* resolver,
      const pcp::http::SynapseRequest& request,
      std::int64_t default_limit,
      pcp::api::Direction default_dir = pcp::api::Direction::FORWARDS);

  // Перегрузка без резолвера (для токенов без m-частей или автономного использования).
  [[nodiscard]] static PaginationConfig from_request(
      const pcp::http::SynapseRequest& request,
      std::int64_t default_limit,
      pcp::api::Direction default_dir = pcp::api::Direction::FORWARDS);

  // Конвертация в/из pcp::types::PaginationConfig (из pcp/types/rest_types.hpp).
  [[nodiscard]] static PaginationConfig from_types(
      const pcp::types::PaginationConfig& cfg);
  [[nodiscard]] pcp::types::PaginationConfig to_types() const;

  // Строковое представление в стиле Synapse PaginationConfig.__repr__.
  [[nodiscard]] std::string repr() const;

  [[nodiscard]] bool operator==(const PaginationConfig& other) const = default;
};

std::ostream& operator<<(std::ostream& os, const PaginationConfig& config);

// ============================================================================
// Интерфейсы источников потоковых событий (перевод synapse/streams/__init__.py)
// ============================================================================

// Обобщённый элемент, возвращаемый источниками событий при полиморфном обходе
// (событие комнаты EventPtr, состояние присутствия UserPresenceState или JSON EDU/account_data).
using StreamEventItem =
    std::variant<pcp::events::EventPtr, pcp::api::UserPresenceState, pcp::Json>;

// Полиморфный результат выборки: (список элементов, новый ключ потока).
using StreamEventsBatch =
    std::pair<std::vector<StreamEventItem>, pcp::types::StreamToken::FieldValue>;

// Полиморфный нешаблонный базовый интерфейс источника событий, позволяющий
// итерироваться по гетерогенным источникам в EventSourcesInner::get_sources().
class AnyEventSource {
 public:
  virtual ~AnyEventSource() = default;

  // Тип потока в составном StreamToken.
  [[nodiscard]] virtual pcp::types::StreamKeyType stream_key_type()
      const noexcept = 0;

  // Возвращает текущую позицию потока в обёртке StreamToken::FieldValue.
  [[nodiscard]] virtual pcp::types::StreamToken::FieldValue
  get_current_key_variant() = 0;

  // Выбирает новые события для пользователя после from_key.
  [[nodiscard]] virtual StreamEventsBatch get_new_events_variant(
      const pcp::types::UserID& user,
      const pcp::types::StreamToken::FieldValue& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id = std::nullopt) = 0;

  // Выбирает новые события для сервиса приложений после from_key.
  [[nodiscard]] virtual StreamEventsBatch get_new_events_as_variant(
      const pcp::types::StreamToken::FieldValue& from_key,
      std::int64_t limit,
      const pcp::config::ApplicationService& service) = 0;
};

namespace detail {

template <typename KeyT>
[[nodiscard]] const KeyT& extract_stream_key(
    const pcp::types::StreamToken::FieldValue& value,
    pcp::types::StreamKeyType expected_stream) {
  if (const auto* ptr = std::get_if<KeyT>(&value)) {
    return *ptr;
  }
  throw std::invalid_argument(
      "Mismatched StreamToken::FieldValue type for stream '" +
      std::string(pcp::types::stream_key_type_to_string(expected_stream)) +
      "'");
}

}  // namespace detail

// Типизированный абстрактный интерфейс источника событий
// (точный перевод EventSource[KeyType, ResultType] из synapse/streams/__init__.py).
template <typename KeyT, typename ResultT>
class EventSource : public AnyEventSource {
 public:
  using KeyType = KeyT;
  using ResultType = ResultT;

  ~EventSource() override = default;

  // Возвращает текущую позицию данного потока.
  [[nodiscard]] virtual KeyT get_current_key() = 0;

  // Возвращает новые события после from_key для пользователя и обновлённый ключ потока.
  [[nodiscard]] virtual std::pair<std::vector<ResultT>, KeyT> get_new_events(
      const pcp::types::UserID& user,
      const KeyT& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id = std::nullopt) = 0;

  // Возвращает новые события после from_key для сервиса приложений.
  // По умолчанию не реализовано (аналог NotImplementedError в synapse/streams/__init__.py).
  [[nodiscard]] virtual std::pair<std::vector<ResultT>, KeyT> get_new_events_as(
      const KeyT& from_key,
      std::int64_t limit,
      const pcp::config::ApplicationService& service) {
    throw std::logic_error(
        "get_new_events_as is not implemented for stream '" +
        std::string(pcp::types::stream_key_type_to_string(stream_key_type())) +
        "'");
  }

  [[nodiscard]] pcp::types::StreamToken::FieldValue get_current_key_variant()
      override {
    return pcp::types::StreamToken::FieldValue{get_current_key()};
  }

  [[nodiscard]] StreamEventsBatch get_new_events_variant(
      const pcp::types::UserID& user,
      const pcp::types::StreamToken::FieldValue& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id =
          std::nullopt) override {
    const auto& typed_key =
        detail::extract_stream_key<KeyT>(from_key, stream_key_type());
    auto [events, end_key] = get_new_events(
        user, typed_key, limit, is_guest, room_ids, explicit_room_id);
    std::vector<StreamEventItem> wrapped;
    wrapped.reserve(events.size());
    for (auto& item : events) {
      wrapped.emplace_back(std::move(item));
    }
    return {std::move(wrapped),
            pcp::types::StreamToken::FieldValue{std::move(end_key)}};
  }

  [[nodiscard]] StreamEventsBatch get_new_events_as_variant(
      const pcp::types::StreamToken::FieldValue& from_key,
      std::int64_t limit,
      const pcp::config::ApplicationService& service) override {
    const auto& typed_key =
        detail::extract_stream_key<KeyT>(from_key, stream_key_type());
    auto [events, end_key] = get_new_events_as(typed_key, limit, service);
    std::vector<StreamEventItem> wrapped;
    wrapped.reserve(events.size());
    for (auto& item : events) {
      wrapped.emplace_back(std::move(item));
    }
    return {std::move(wrapped),
            pcp::types::StreamToken::FieldValue{std::move(end_key)}};
  }
};

// ============================================================================
// Реализации источников событий для всех 7 потоков Matrix Synapse
// ============================================================================

// 1. Поток событий комнат (перевод RoomEventSource из synapse/handlers/room.py).
class RoomEventSource
    : public EventSource<pcp::types::RoomStreamToken, pcp::events::EventPtr> {
 public:
  explicit RoomEventSource(
      std::shared_ptr<pcp::storage::main::DataStore> store = nullptr);
  ~RoomEventSource() override = default;

  [[nodiscard]] pcp::types::StreamKeyType stream_key_type()
      const noexcept override {
    return pcp::types::StreamKeyType::ROOM;
  }

  [[nodiscard]] pcp::types::RoomStreamToken get_current_key() override;

  // Возвращает текущий RoomStreamToken для конкретной комнаты (для пагинации).
  [[nodiscard]] virtual pcp::types::RoomStreamToken get_current_key_for_room(
      const std::string& room_id);

  [[nodiscard]] std::pair<std::vector<pcp::events::EventPtr>,
                          pcp::types::RoomStreamToken>
  get_new_events(
      const pcp::types::UserID& user,
      const pcp::types::RoomStreamToken& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id =
          std::nullopt) override;

  // Автономный режим без DataStore (для тестов и встроенных инстансов).
  void set_fallback_key(pcp::types::RoomStreamToken key);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  mutable std::mutex fallback_mutex_;
  pcp::types::RoomStreamToken fallback_key_{0};
};

// Результат маршрутизации присутствия (аналог PresenceRouter.ALL_USERS | set[str]).
struct PresenceRouterResult {
  bool all_users = false;
  std::unordered_set<std::string> users;
};

// Интерфейс маршрутизатора присутствия для разрыва циклической зависимости
// Notifier -> PresenceEventSource -> PresenceRouter.
class PresenceRouterInterface {
 public:
  virtual ~PresenceRouterInterface() = default;

  [[nodiscard]] virtual PresenceRouterResult get_interested_users(
      const std::string& user_id) = 0;

  [[nodiscard]] virtual std::unordered_map<
      std::string,
      std::vector<pcp::api::UserPresenceState>>
  get_users_for_states(
      const std::vector<pcp::api::UserPresenceState>& states) = 0;
};

// 2. Поток присутствия (перевод PresenceEventSource из synapse/handlers/presence.py).
class PresenceEventSource
    : public EventSource<std::int64_t, pcp::api::UserPresenceState> {
 public:
  using CurrentStatesLookup =
      std::function<std::map<std::string, pcp::api::UserPresenceState>(
          const std::vector<std::string>& user_ids)>;

  explicit PresenceEventSource(
      std::shared_ptr<pcp::storage::main::DataStore> store = nullptr,
      std::string server_name = "localhost",
      std::set<std::string> rooms_to_exclude_from_presence = {},
      std::shared_ptr<PresenceRouterInterface> presence_router = nullptr,
      CurrentStatesLookup current_states_lookup = {});
  ~PresenceEventSource() override = default;

  [[nodiscard]] pcp::types::StreamKeyType stream_key_type()
      const noexcept override {
    return pcp::types::StreamKeyType::PRESENCE;
  }

  [[nodiscard]] std::int64_t get_current_key() override;

  [[nodiscard]] std::pair<std::vector<pcp::api::UserPresenceState>,
                          std::int64_t>
  get_new_events(
      const pcp::types::UserID& user,
      const std::int64_t& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id =
          std::nullopt) override;

  // Расширенная версия с поддержкой from_key == std::nullopt и include_offline
  // (соответствует полной сигнатуре PresenceEventSource.get_new_events).
  [[nodiscard]] std::pair<std::vector<pcp::api::UserPresenceState>,
                          std::int64_t>
  get_new_events_with_options(
      const pcp::types::UserID& user,
      std::optional<std::int64_t> from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id = std::nullopt,
      bool include_offline = true);

  void set_presence_router(std::shared_ptr<PresenceRouterInterface> router);
  void set_current_states_lookup(CurrentStatesLookup lookup);
  void set_fallback_key(std::int64_t key);
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }

 private:
  [[nodiscard]] std::vector<pcp::api::UserPresenceState>
  filter_all_presence_updates_for_user(const std::string& user_id,
                                       bool include_offline,
                                       std::optional<std::int64_t> from_key);

  [[nodiscard]] std::map<std::string, pcp::api::UserPresenceState>
  fetch_current_states(const std::vector<std::string>& user_ids);

  [[nodiscard]] static std::vector<pcp::api::UserPresenceState>
  filter_offline_presence_state(
      const std::vector<pcp::api::UserPresenceState>& states);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::string server_name_;
  std::set<std::string> rooms_to_exclude_from_presence_;
  mutable std::mutex hooks_mutex_;
  std::shared_ptr<PresenceRouterInterface> presence_router_;
  CurrentStatesLookup current_states_lookup_;
  std::int64_t fallback_key_ = 0;
};

// Снимок состояния печати в комнатах для подключения внешнего TypingHandler
// (разрыв цикла Typing -> Notifier -> TypingNotificationEventSource -> Typing).
struct TypingSnapshot {
  std::int64_t latest_room_serial = 0;
  std::unordered_map<std::string, std::int64_t> room_serials;
  std::unordered_map<std::string, std::set<std::string>> room_typing;
};

// Интерфейс поставщика состояния печати.
class TypingStateProvider {
 public:
  virtual ~TypingStateProvider() = default;

  [[nodiscard]] virtual std::int64_t latest_room_serial() const = 0;
  [[nodiscard]] virtual TypingSnapshot snapshot() const = 0;
};

// 3. Поток уведомлений о наборе текста
// (перевод TypingNotificationEventSource из synapse/handlers/typing.py).
class TypingNotificationEventSource
    : public EventSource<std::int64_t, pcp::Json> {
 public:
  explicit TypingNotificationEventSource(
      std::shared_ptr<pcp::storage::main::DataStore> store = nullptr,
      std::string server_name = "localhost",
      std::shared_ptr<TypingStateProvider> provider = nullptr);
  ~TypingNotificationEventSource() override = default;

  [[nodiscard]] pcp::types::StreamKeyType stream_key_type()
      const noexcept override {
    return pcp::types::StreamKeyType::TYPING;
  }

  [[nodiscard]] std::int64_t get_current_key() override;

  [[nodiscard]] std::pair<std::vector<pcp::Json>, std::int64_t> get_new_events(
      const pcp::types::UserID& user,
      const std::int64_t& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id =
          std::nullopt) override;

  // Перегрузка с явной верхней границей to_key (synapse/handlers/typing.py).
  [[nodiscard]] std::pair<std::vector<pcp::Json>, std::int64_t>
  get_new_events_in_range(
      const pcp::types::UserID& user,
      std::int64_t from_key,
      std::optional<std::int64_t> to_key,
      const std::vector<std::string>& room_ids);

  [[nodiscard]] std::pair<std::vector<pcp::Json>, std::int64_t>
  get_new_events_as(
      const std::int64_t& from_key,
      std::int64_t limit,
      const pcp::config::ApplicationService& service) override;

  // Подключает внешний TypingHandler/провайдер после инициализации.
  void set_provider(std::shared_ptr<TypingStateProvider> provider);

  // Потокобезопасное встроенное обновление состояния печати (возвращает новый serial).
  std::int64_t set_room_typing(const std::string& room_id,
                               std::set<std::string> typing_user_ids);
  [[nodiscard]] std::set<std::string> get_room_typing(
      const std::string& room_id) const;
  [[nodiscard]] std::optional<std::int64_t> get_room_serial(
      const std::string& room_id) const;
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }

 private:
  [[nodiscard]] static pcp::Json make_typing_event(
      const std::string& room_id, const std::set<std::string>& user_ids);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::string server_name_;

  mutable std::mutex mutex_;
  std::shared_ptr<TypingStateProvider> provider_;
  std::int64_t latest_room_serial_ = 0;
  std::unordered_map<std::string, std::int64_t> room_serials_;
  std::unordered_map<std::string, std::set<std::string>> room_typing_;
};

// 4. Поток квитанций прочтения
// (перевод ReceiptEventSource из synapse/handlers/receipts.py).
class ReceiptEventSource
    : public EventSource<pcp::types::MultiWriterStreamToken, pcp::Json> {
 public:
  explicit ReceiptEventSource(
      std::shared_ptr<pcp::storage::main::DataStore> store = nullptr);
  ~ReceiptEventSource() override = default;

  [[nodiscard]] pcp::types::StreamKeyType stream_key_type()
      const noexcept override {
    return pcp::types::StreamKeyType::RECEIPT;
  }

  // Проверяет, разрешено ли показывать квитанцию другим пользователям
  // (приватные квитанции и любые квитанции в комнатах объявлений скрываются).
  [[nodiscard]] static bool read_receipt_should_be_shared(
      std::string_view receipt_type,
      const std::string& room_id,
      const std::set<std::string>& announcement_room_ids);

  // Удаляет из списка сериализованных EDU m.receipt непубличные квитанции чужих пользователей.
  [[nodiscard]] static std::vector<pcp::Json> filter_out_private_receipts(
      const std::vector<pcp::Json>& rooms,
      std::string_view user_id,
      const std::set<std::string>& announcement_room_ids);

  // Обобщённая фильтрация приватных квитанций по предикату видимости пользователя.
  [[nodiscard]] static std::vector<pcp::Json> filter_private_receipts(
      const std::vector<pcp::Json>& rooms,
      const std::function<bool(std::string_view)>& is_visible,
      const std::set<std::string>& announcement_room_ids);

  [[nodiscard]] pcp::types::MultiWriterStreamToken get_current_key() override;

  [[nodiscard]] std::pair<std::vector<pcp::Json>,
                          pcp::types::MultiWriterStreamToken>
  get_new_events(
      const pcp::types::UserID& user,
      const pcp::types::MultiWriterStreamToken& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id =
          std::nullopt) override;

  // Перегрузка с явной верхней границей to_key.
  [[nodiscard]] std::pair<std::vector<pcp::Json>,
                          pcp::types::MultiWriterStreamToken>
  get_new_events_in_range(
      const pcp::types::UserID& user,
      const pcp::types::MultiWriterStreamToken& from_key,
      const std::optional<pcp::types::MultiWriterStreamToken>& to_key,
      const std::vector<std::string>& room_ids);

  [[nodiscard]] std::pair<std::vector<pcp::Json>,
                          pcp::types::MultiWriterStreamToken>
  get_new_events_as(
      const pcp::types::MultiWriterStreamToken& from_key,
      std::int64_t limit,
      const pcp::config::ApplicationService& service) override;

  // Перегрузка с явной верхней границей to_key (соответствует ReceiptEventSource.get_new_events_as).
  [[nodiscard]] std::pair<std::vector<pcp::Json>,
                          pcp::types::MultiWriterStreamToken>
  get_new_events_as_in_range(
      const pcp::types::MultiWriterStreamToken& from_key,
      const pcp::types::MultiWriterStreamToken& to_key,
      const pcp::config::ApplicationService& service,
      std::int64_t limit = 100);

  void set_fallback_key(pcp::types::MultiWriterStreamToken key);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  mutable std::mutex fallback_mutex_;
  pcp::types::MultiWriterStreamToken fallback_key_{0};
};

// 5. Поток данных аккаунта и тегов комнат
// (перевод AccountDataEventSource из synapse/handlers/account_data.py).
class AccountDataEventSource : public EventSource<std::int64_t, pcp::Json> {
 public:
  explicit AccountDataEventSource(
      std::shared_ptr<pcp::storage::main::DataStore> store = nullptr);
  ~AccountDataEventSource() override = default;

  [[nodiscard]] pcp::types::StreamKeyType stream_key_type()
      const noexcept override {
    return pcp::types::StreamKeyType::ACCOUNT_DATA;
  }

  [[nodiscard]] std::int64_t get_current_key() override;

  [[nodiscard]] std::pair<std::vector<pcp::Json>, std::int64_t> get_new_events(
      const pcp::types::UserID& user,
      const std::int64_t& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id =
          std::nullopt) override;

  void set_fallback_key(std::int64_t key);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  mutable std::mutex fallback_mutex_;
  std::int64_t fallback_key_ = 0;
};

// 6. Поток to-device сообщений (очередь DeviceInboxStore).
class ToDeviceEventSource : public EventSource<std::int64_t, pcp::Json> {
 public:
  explicit ToDeviceEventSource(
      std::shared_ptr<pcp::storage::main::DataStore> store = nullptr);
  ~ToDeviceEventSource() override = default;

  [[nodiscard]] pcp::types::StreamKeyType stream_key_type()
      const noexcept override {
    return pcp::types::StreamKeyType::TO_DEVICE;
  }

  [[nodiscard]] std::int64_t get_current_key() override;

  [[nodiscard]] std::pair<std::vector<pcp::Json>, std::int64_t> get_new_events(
      const pcp::types::UserID& user,
      const std::int64_t& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id =
          std::nullopt) override;

  // Выборка to-device сообщений для конкретного устройства пользователя
  // (используется в /sync, с возвратом достигнутого stream_id).
  [[nodiscard]] std::pair<std::vector<pcp::Json>, std::int64_t>
  get_new_events_for_device(const std::string& user_id,
                            const std::string& device_id,
                            std::int64_t from_key,
                            std::optional<std::int64_t> to_key = std::nullopt,
                            std::int64_t limit = 100);

  void set_fallback_key(std::int64_t key);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  mutable std::mutex fallback_mutex_;
  std::int64_t fallback_key_ = 0;
};

// 7. Поток изменений списков устройств E2EE (DeviceStore).
class DeviceListEventSource
    : public EventSource<pcp::types::MultiWriterStreamToken, pcp::Json> {
 public:
  explicit DeviceListEventSource(
      std::shared_ptr<pcp::storage::main::DataStore> store = nullptr);
  ~DeviceListEventSource() override = default;

  [[nodiscard]] pcp::types::StreamKeyType stream_key_type()
      const noexcept override {
    return pcp::types::StreamKeyType::DEVICE_LIST;
  }

  [[nodiscard]] pcp::types::MultiWriterStreamToken get_current_key() override;

  [[nodiscard]] std::pair<std::vector<pcp::Json>,
                          pcp::types::MultiWriterStreamToken>
  get_new_events(
      const pcp::types::UserID& user,
      const pcp::types::MultiWriterStreamToken& from_key,
      std::optional<std::int64_t> limit = std::nullopt,
      bool is_guest = false,
      const std::vector<std::string>& room_ids = {},
      const std::optional<std::string>& explicit_room_id =
          std::nullopt) override;

  // Возвращает множество пользователей, чьи списки устройств изменились в
  // указанных комнатах в интервале (from_key, to_key].
  [[nodiscard]] std::pair<std::set<std::string>,
                          pcp::types::MultiWriterStreamToken>
  get_changed_users(
      const std::vector<std::string>& room_ids,
      const pcp::types::MultiWriterStreamToken& from_key,
      const std::optional<pcp::types::MultiWriterStreamToken>& to_key =
          std::nullopt);

  void set_fallback_key(pcp::types::MultiWriterStreamToken key);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  mutable std::mutex fallback_mutex_;
  pcp::types::MultiWriterStreamToken fallback_key_{0};
};

// ============================================================================
// EventSourcesInner и EventSources (перевод synapse/streams/events.py)
// ============================================================================

// Контейнер всех источников событий (перевод _EventSourcesInner из events.py).
struct EventSourcesInner {
  std::shared_ptr<RoomEventSource> room;
  std::shared_ptr<PresenceEventSource> presence;
  std::shared_ptr<TypingNotificationEventSource> typing;
  std::shared_ptr<ReceiptEventSource> receipt;
  std::shared_ptr<AccountDataEventSource> account_data;
  std::shared_ptr<ToDeviceEventSource> to_device;
  std::shared_ptr<DeviceListEventSource> device_list;

  // Возвращает 5 классических источников потока /events в каноническом порядке Synapse
  // (ROOM, PRESENCE, TYPING, RECEIPT, ACCOUNT_DATA).
  [[nodiscard]] std::vector<
      std::pair<pcp::types::StreamKeyType, std::shared_ptr<AnyEventSource>>>
  get_sources() const;

  // Возвращает все 7 источников (включая TO_DEVICE и DEVICE_LIST).
  [[nodiscard]] std::vector<
      std::pair<pcp::types::StreamKeyType, std::shared_ptr<AnyEventSource>>>
  get_all_sources() const;
};

// Псевдоним с именем из upstream Synapse.
using _EventSourcesInner = EventSourcesInner;

// Параметры инициализации агрегатора EventSources.
struct EventSourcesOptions {
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::string instance_name;
  std::string server_name;
  pcp::util::Clock* clock = nullptr;

  // Необязательные внешние зависимости для presence и typing.
  std::shared_ptr<PresenceRouterInterface> presence_router;
  PresenceEventSource::CurrentStatesLookup presence_states_lookup;
  std::shared_ptr<TypingStateProvider> typing_provider;

  // Необязательные пользовательские переопределения конкретных источников.
  std::shared_ptr<RoomEventSource> room_source;
  std::shared_ptr<PresenceEventSource> presence_source;
  std::shared_ptr<TypingNotificationEventSource> typing_source;
  std::shared_ptr<ReceiptEventSource> receipt_source;
  std::shared_ptr<AccountDataEventSource> account_data_source;
  std::shared_ptr<ToDeviceEventSource> to_device_source;
  std::shared_ptr<DeviceListEventSource> device_list_source;
};

// Агрегатор всех потоковых источников событий и генератор составного StreamToken
// (точный перевод EventSources из synapse/streams/events.py).
class EventSources {
 public:
  EventSources();
  explicit EventSources(EventSourcesOptions options);
  explicit EventSources(
      std::shared_ptr<pcp::storage::main::DataStore> store,
      std::string instance_name = "",
      pcp::util::Clock* clock = nullptr);

  ~EventSources() = default;

  // Возвращает актуальный составной StreamToken по всем 14 полям потоков.
  [[nodiscard]] pcp::types::StreamToken get_current_token() const;

  // Ограничивает позиции токена «из будущего» максимальными фактически выделенными
  // позициями генераторов БД (точный перевод EventSources.bound_future_token).
  [[nodiscard]] pcp::types::StreamToken bound_future_token(
      pcp::types::StreamToken token) const;

  // Возвращает стартовый токен для пагинации комнаты (StreamToken::START()).
  [[nodiscard]] pcp::types::StreamToken get_start_token_for_pagination(
      const std::string& room_id) const;

  // Возвращает текущий токен для пагинации конкретной комнаты (только поле room_key).
  [[nodiscard]] pcp::types::StreamToken get_current_token_for_pagination(
      const std::string& room_id) const;

  [[nodiscard]] const std::string& instance_name() const noexcept {
    return instance_name_;
  }
  [[nodiscard]] pcp::util::Clock* clock() const noexcept { return clock_; }

  // Публичные поля в точном соответствии с upstream Synapse (`self.sources`, `self.store`).
  EventSourcesInner sources;
  std::shared_ptr<pcp::storage::main::DataStore> store;

 private:
  std::string instance_name_ = "master";
  pcp::util::Clock* clock_ = nullptr;
};

}  // namespace pcp::streams
