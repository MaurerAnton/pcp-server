#pragma once

// Система уведомлений о новых событиях, долгого опроса (/sync и /events),
// отслеживания слушателей пользователей/комнат/appservices и уведомлений репликации.
// Перевод synapse/notifier.py (1056 строк) Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/events/event.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/util/system_utils.hpp"
#include "pcp/visibility.hpp"

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::http {
class MatrixFederationHttpClient;
}  // namespace pcp::http

namespace pcp::push {
class PusherPool;
}  // namespace pcp::push

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp {

// ============================================================================
// Метрики Prometheus модуля notifier (synapse/notifier.py:74-109)
// ============================================================================

[[nodiscard]] pcp::metrics::Counter& notified_events_counter();
[[nodiscard]] pcp::metrics::Counter& users_woken_by_stream_counter();
[[nodiscard]] pcp::metrics::Counter& wait_for_stream_token_timeout_counter();

[[nodiscard]] pcp::metrics::LaterGauge& notifier_listeners_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& notifier_rooms_gauge();
[[nodiscard]] pcp::metrics::LaterGauge& notifier_users_gauge();

// ============================================================================
// Вспомогательные функции (synapse/notifier.py:114-138)
// ============================================================================

// Форматирует описание отстающих потоков для логирования, например:
// `quarantined_media_key (at 4, waiting for 6)`.
[[nodiscard]] std::string describe_lagging_streams(
    const pcp::types::StreamToken& target_token,
    const pcp::types::StreamToken& current_token,
    const std::vector<pcp::types::StreamKeyType>& lagging_stream_keys);

// Псевдоним с именем из upstream Synapse.
[[nodiscard]] inline std::string _describe_lagging_streams(
    const pcp::types::StreamToken& target_token,
    const pcp::types::StreamToken& current_token,
    const std::vector<pcp::types::StreamKeyType>& lagging_stream_keys) {
  return describe_lagging_streams(target_token, current_token,
                                  lagging_stream_keys);
}

// Подсчитывает количество элементов в диапазоне it, для которых func(x) истинно
// (перевод count из synapse/notifier.py:131).
template <typename Pred, typename Range>
[[nodiscard]] std::size_t count(Pred&& func, const Range& it) {
  std::size_t n = 0;
  for (const auto& x : it) {
    if (std::invoke(func, x)) {
      ++n;
    }
  }
  return n;
}

// ============================================================================
// ReplicationNotifier (synapse/notifier.py:1036-1056)
// ============================================================================

// Отслеживает колбэки подсистем, заинтересованных в изменениях потоков репликации.
// Вынесен отдельно от Notifier для предотвращения циклических зависимостей
// (используется также через forward-declaration в storage/util/id_generators.hpp).
class ReplicationNotifier {
 public:
  using ReplicationCallback = std::function<void()>;

  ReplicationNotifier() = default;
  ~ReplicationNotifier() = default;

  // Регистрирует колбэк, вызываемый при появлении новых данных репликации.
  void add_replication_callback(ReplicationCallback cb);

  // Уведомляет всех зарегистрированных слушателей репликации о новом событии.
  void notify_replication();

  [[nodiscard]] std::size_t callback_count() const;

 private:
  mutable std::mutex mutex_;
  std::vector<ReplicationCallback> replication_callbacks_;
};

// ============================================================================
// _NotificationListener (примитив пробуждения /sync long-polling на CV)
// ============================================================================

// Потокобезопасный слушатель уведомления о продвижении StreamToken с поддержкой
// блокирующего ожидания через std::condition_variable, таймаута, отмены и колбэков.
class _NotificationListener
    : public std::enable_shared_from_this<_NotificationListener> {
 public:
  enum class State : std::uint8_t {
    Pending,
    Notified,
    TimedOut,
    Cancelled,
  };

  using CancelCallback = std::function<void(_NotificationListener*)>;
  using NotifyCallback = std::function<void(const pcp::types::StreamToken&)>;

  explicit _NotificationListener(CancelCallback on_cancel = {});
  ~_NotificationListener() = default;

  _NotificationListener(const _NotificationListener&) = delete;
  _NotificationListener& operator=(const _NotificationListener&) = delete;

  // Создаёт слушателя, уже разрешённого указанным токеном (немедленное пробуждение).
  [[nodiscard]] static std::shared_ptr<_NotificationListener> resolved(
      pcp::types::StreamToken token);

  // Пробуждает ожидающий поток новым токеном потока; возвращает true, если
  // слушатель перешёл из Pending в Notified.
  bool notify(const pcp::types::StreamToken& token);

  // Отменяет ожидание слушателя и вызывает on_cancel (вне блокировки мьютекса).
  bool cancel();

  // Помечает слушателя истёкшим по таймауту и вызывает on_cancel (вне блокировки).
  bool mark_timed_out();

  // Ожидает уведомления до timeout_ms миллисекунд с использованием
  // std::condition_variable (и часов Clock при наличии, включая TestClock).
  // Возвращает полученный StreamToken при пробуждении или std::nullopt при таймауте/отмене.
  [[nodiscard]] std::optional<pcp::types::StreamToken> wait_for_ms(
      std::int64_t timeout_ms, pcp::util::Clock* clock = nullptr);

  // Ожидает уведомления без ограничения времени (до notify() или cancel()).
  [[nodiscard]] std::optional<pcp::types::StreamToken> wait_until_notified();

  // Регистрирует колбэк, вызываемый при разрешении токеном (или немедленно, если уже Notified).
  void add_callback(NotifyCallback cb);

  [[nodiscard]] State state() const noexcept;
  [[nodiscard]] bool is_resolved() const noexcept;
  [[nodiscard]] bool is_notified() const noexcept;
  [[nodiscard]] bool is_timed_out() const noexcept;
  [[nodiscard]] bool is_cancelled() const noexcept;
  [[nodiscard]] std::optional<pcp::types::StreamToken> token() const;

 private:
  mutable std::mutex mutex_;
  std::condition_variable cv_;
  State state_ = State::Pending;
  std::optional<pcp::types::StreamToken> token_;
  CancelCallback on_cancel_;
  std::vector<NotifyCallback> notify_callbacks_;
};

using NotificationListener = _NotificationListener;

// ============================================================================
// _NotifierUserStream (synapse/notifier.py:140-234)
// ============================================================================

class Notifier;

// Представляет пользователя, подключённого к потоку событий (/sync или /events).
// Хранит последний актуальный StreamToken, набор отслеживаемых комнат и активных слушателей.
class _NotifierUserStream
    : public std::enable_shared_from_this<_NotifierUserStream> {
 public:
  _NotifierUserStream(std::string user_id,
                      std::unordered_set<std::string> rooms,
                      pcp::types::StreamToken current_token,
                      std::int64_t time_now_ms);

  _NotifierUserStream(std::string user_id,
                      const std::vector<std::string>& rooms,
                      pcp::types::StreamToken current_token,
                      std::int64_t time_now_ms);

  _NotifierUserStream(std::string user_id,
                      const std::set<std::string>& rooms,
                      pcp::types::StreamToken current_token,
                      std::int64_t time_now_ms);

  ~_NotifierUserStream() = default;

  _NotifierUserStream(const _NotifierUserStream&) = delete;
  _NotifierUserStream& operator=(const _NotifierUserStream&) = delete;

  // Обновляет токен пользователя (монотонно по всем не-typing полям) и время
  // последнего уведомления, возвращая активных слушателей и итоговый токен.
  [[nodiscard]] std::pair<std::vector<std::shared_ptr<_NotificationListener>>,
                          pcp::types::StreamToken>
  update_and_fetch_listeners(const pcp::types::StreamToken& new_token,
                             std::int64_t time_now_ms);

  // Псевдоним в стиле upstream Synapse (`update_and_fetch_deferreds`).
  [[nodiscard]] std::vector<std::shared_ptr<_NotificationListener>>
  update_and_fetch_deferreds(const pcp::types::StreamToken& new_token,
                             std::int64_t time_now_ms);

  // Удаляет поток пользователя из всех индексов Notifier (user_to_user_stream и
  // room_to_user_streams).
  void remove(Notifier& notifier);

  // Создаёт слушателя, который будет пробуждён при появлении токена,
  // отличающегося от переданного token (если current_token уже отличается —
  // возвращает немедленно разрешённого слушателя).
  [[nodiscard]] std::shared_ptr<_NotificationListener> new_listener(
      const pcp::types::StreamToken& token);

  // Удаляет указанного слушателя из набора активных (вызывается при отмене/таймауте).
  void discard_listener(const _NotificationListener* listener);

  // Отменяет всех активных слушателей (используется при shutdown()).
  std::vector<std::shared_ptr<_NotificationListener>> detach_all_listeners();

  // Добавляет комнату в список отслеживаемых пользователем комнат.
  void add_room(const std::string& room_id);

  [[nodiscard]] const std::string& user_id() const noexcept { return user_id_; }
  [[nodiscard]] std::unordered_set<std::string> rooms() const;
  [[nodiscard]] bool has_room(const std::string& room_id) const;
  [[nodiscard]] pcp::types::StreamToken current_token() const;
  [[nodiscard]] std::int64_t last_notified_ms() const noexcept;
  [[nodiscard]] std::size_t count_listeners() const;

 private:
  friend class Notifier;

  std::string user_id_;
  mutable std::mutex mutex_;
  std::unordered_set<std::string> rooms_;
  pcp::types::StreamToken current_token_;
  std::int64_t last_notified_ms_ = 0;
  std::unordered_set<std::shared_ptr<_NotificationListener>> listeners_;
};

using NotifierUserStream = _NotifierUserStream;

// ============================================================================
// Структуры результатов и очереди событий (synapse/notifier.py:236-255)
// ============================================================================

// Элемент результата потока /events (JSON для присутствия/typing/receipt/account_data
// или FilteredEvent для событий комнаты).
using EventStreamItem = std::variant<pcp::Json, pcp::FilteredEvent>;

// Результат выборки get_events_for (перевод EventStreamResult из synapse/notifier.py:237).
struct EventStreamResult {
  std::vector<EventStreamItem> events;
  pcp::types::StreamToken start_token;
  pcp::types::StreamToken end_token;

  EventStreamResult() = default;
  EventStreamResult(std::vector<EventStreamItem> events_in,
                    pcp::types::StreamToken start_in,
                    pcp::types::StreamToken end_in)
      : events(std::move(events_in)),
        start_token(std::move(start_in)),
        end_token(std::move(end_in)) {}

  [[nodiscard]] explicit operator bool() const noexcept {
    return !events.empty();
  }
  [[nodiscard]] bool empty() const noexcept { return events.empty(); }
};

// Запись о событии комнаты, ожидающем завершения сохранения более ранних событий
// перед рассылкой уведомлений клиентам (перевод _PendingRoomEventEntry).
struct PendingRoomEventEntry {
  pcp::types::PersistedEventPosition event_pos;
  std::vector<pcp::types::UserID> extra_users;
  std::string room_id;
  std::string type;
  std::optional<std::string> state_key;
  std::optional<std::string> membership;

  [[nodiscard]] bool operator==(const PendingRoomEventEntry&) const = default;
};

using _PendingRoomEventEntry = PendingRoomEventEntry;

// ============================================================================
// Интерфейсы внешних обработчиков для разрыва циклических зависимостей DI
// ============================================================================

// Интерфейс обработчика сервисов приложений (ApplicationServiceHandler).
class ApplicationServiceNotifierInterface {
 public:
  virtual ~ApplicationServiceNotifierInterface() = default;

  virtual void notify_interested_services(
      const pcp::types::RoomStreamToken& max_room_stream_token) = 0;

  virtual void notify_interested_services_ephemeral(
      pcp::types::StreamKeyType stream_key,
      const pcp::types::StreamToken::FieldValue& new_token,
      const std::vector<std::string>& users) = 0;
};

// Интерфейс отправителя федерации (FederationSender).
class FederationSenderNotifierInterface {
 public:
  virtual ~FederationSenderNotifierInterface() = default;

  virtual void notify_new_events(
      const pcp::types::RoomStreamToken& max_room_stream_token) = 0;

  virtual void wake_destination(const std::string& destination) = 0;

  virtual void notify_new_server_joined(const std::string& server,
                                        const std::string& room_id) = 0;
};

// Интерфейс колбэков сторонних правил событий (ThirdPartyEventRules).
class ThirdPartyEventRulesNotifierInterface {
 public:
  virtual ~ThirdPartyEventRulesNotifierInterface() = default;

  virtual void on_new_event(const std::string& event_id) = 0;
};

// ============================================================================
// Слушатель потока событий для сервиса приложений (per-appservice tracking)
// ============================================================================

// Фильтр заинтересованности сервиса приложений в событии потока.
// Принимает (stream_key, affected_users, affected_rooms).
using AppServiceEventFilter = std::function<bool(
    pcp::types::StreamKeyType,
    const std::vector<std::string>&,
    const std::vector<std::string>&)>;

// Поток слушателей конкретного сервиса приложений (аналогично _NotifierUserStream).
class _NotifierAppServiceStream
    : public std::enable_shared_from_this<_NotifierAppServiceStream> {
 public:
  _NotifierAppServiceStream(std::string appservice_id,
                            pcp::types::StreamToken current_token,
                            std::int64_t time_now_ms,
                            AppServiceEventFilter filter = {});
  ~_NotifierAppServiceStream() = default;

  _NotifierAppServiceStream(const _NotifierAppServiceStream&) = delete;
  _NotifierAppServiceStream& operator=(const _NotifierAppServiceStream&) = delete;

  [[nodiscard]] bool matches(pcp::types::StreamKeyType stream_key,
                             const std::vector<std::string>& users,
                             const std::vector<std::string>& rooms) const;

  [[nodiscard]] std::pair<std::vector<std::shared_ptr<_NotificationListener>>,
                          pcp::types::StreamToken>
  update_and_fetch_listeners(const pcp::types::StreamToken& new_token,
                             std::int64_t time_now_ms);

  [[nodiscard]] std::shared_ptr<_NotificationListener> new_listener(
      const pcp::types::StreamToken& token);

  void discard_listener(const _NotificationListener* listener);
  std::vector<std::shared_ptr<_NotificationListener>> detach_all_listeners();

  [[nodiscard]] const std::string& appservice_id() const noexcept {
    return appservice_id_;
  }
  [[nodiscard]] pcp::types::StreamToken current_token() const;
  [[nodiscard]] std::int64_t last_notified_ms() const noexcept;
  [[nodiscard]] std::size_t count_listeners() const;

 private:
  std::string appservice_id_;
  AppServiceEventFilter filter_;
  mutable std::mutex mutex_;
  pcp::types::StreamToken current_token_;
  std::int64_t last_notified_ms_ = 0;
  std::unordered_set<std::shared_ptr<_NotificationListener>> listeners_;
};

// ============================================================================
// Вспомогательная проверка «истинности» результата callback в wait_for_events
// ============================================================================

namespace detail {

// Корректно вычисляет Python-подобную «истинность» результата callback
// (в частности, безопасно обрабатывает nlohmann::json / pcp::Json без исключения
// type_error при проверке объектов и массивов).
template <typename T>
[[nodiscard]] bool is_truthy(const T& value) {
  using Decayed = std::decay_t<T>;
  if constexpr (std::is_same_v<Decayed, pcp::Json>) {
    if (value.is_null()) {
      return false;
    }
    if (value.is_boolean()) {
      return value.template get<bool>();
    }
    if (value.is_number_integer()) {
      return value.template get<std::int64_t>() != 0;
    }
    if (value.is_number_unsigned()) {
      return value.template get<std::uint64_t>() != 0;
    }
    if (value.is_number_float()) {
      return value.template get<double>() != 0.0;
    }
    return !value.empty();
  } else if constexpr (std::is_same_v<Decayed, bool>) {
    return value;
  } else if constexpr (requires(const Decayed& x) { static_cast<bool>(x); }) {
    return static_cast<bool>(value);
  } else if constexpr (requires(const Decayed& x) { x.empty(); }) {
    return !value.empty();
  } else {
    return true;
  }
}

}  // namespace detail

// ============================================================================
// Конфигурация зависимостей и класс Notifier (synapse/notifier.py:257-1034)
// ============================================================================

// Зависимости Notifier (инъекция через HomeServer или автономно в тестах).
struct NotifierDependencies {
  std::string server_name = "localhost";
  std::string homeserver_instance_id;

  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<pcp::streams::EventSources> event_sources;
  std::shared_ptr<ReplicationNotifier> replication_notifier;
  std::shared_ptr<pcp::util::Clock> clock;

  std::shared_ptr<pcp::push::PusherPool> pusher_pool;
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> federation_client;
  std::shared_ptr<ApplicationServiceNotifierInterface> appservice_handler;
  std::shared_ptr<FederationSenderNotifierInterface> federation_sender;
  std::shared_ptr<ThirdPartyEventRulesNotifierInterface> third_party_rules;

  // Необязательное переопределение хранилища видимости событий; если не задано,
  // при наличии store и storage_controllers строится автоматически.
  std::shared_ptr<VisibilityStorage> visibility_storage;

  // Запускать ли фоновый LoopingCall очистки устаревших потоков пользователей.
  bool enable_expiry_loop = true;
};

// Центральный диспетчер уведомлений о новых событиях для /sync, /events,
// сервисов приложений, пушеров, федерации и репликации.
class Notifier {
 public:
  // Время неактивности потока пользователя без слушателей перед удалением (10 мин).
  static constexpr pcp::util::Duration UNUSED_STREAM_EXPIRY =
      pcp::util::Duration::from_minutes(10);

  using ReplicationCallback = std::function<void()>;
  using NewJoinInRoomCallback =
      std::function<void(const std::string& event_id,
                         const std::string& room_id)>;
  using LockReleasedCallback =
      std::function<void(const std::string& instance_name,
                         const std::string& lock_name,
                         const std::string& lock_key)>;

  Notifier();
  explicit Notifier(NotifierDependencies deps);
  ~Notifier();

  Notifier(const Notifier&) = delete;
  Notifier& operator=(const Notifier&) = delete;

  // Корректно останавливает фоновую очистку, снимает метрики LaterGauge и
  // отменяет всех активных слушателей long-polling.
  void shutdown();

  // --- Сеттеры для разрыва циклических зависимостей DI ---

  void set_appservice_handler(
      std::shared_ptr<ApplicationServiceNotifierInterface> handler);
  void set_federation_sender(
      std::shared_ptr<FederationSenderNotifierInterface> sender);
  void set_federation_client(
      std::shared_ptr<pcp::http::MatrixFederationHttpClient> client);
  void set_pusher_pool(std::shared_ptr<pcp::push::PusherPool> pool);
  void set_third_party_rules(
      std::shared_ptr<ThirdPartyEventRulesNotifierInterface> rules);
  void set_visibility_storage(std::shared_ptr<VisibilityStorage> storage);

  // --- Регистрация колбэков ---

  // Регистрирует колбэк, вызываемый при появлении новых данных для репликации.
  void add_replication_callback(ReplicationCallback cb);

  // Регистрирует колбэк, вызываемый при реальном входе пользователя в комнату
  // (event_id, room_id).
  void add_new_join_in_room_callback(NewJoinInRoomCallback cb);

  // Регистрирует колбэк, вызываемый при освобождении распределённой блокировки.
  void add_lock_released_callback(LockReleasedCallback callback);

  // --- Уведомления о новых событиях комнат и потоков ---

  // Создаёт PendingRoomEventEntry для каждого события и вызывает notify_new_room_events.
  void on_new_room_events(
      const std::vector<std::pair<pcp::events::EventPtr,
                                  pcp::types::PersistedEventPosition>>&
          events_and_pos,
      const pcp::types::RoomStreamToken& max_room_stream_token,
      const std::vector<pcp::types::UserID>& extra_users = {});

  // Удобная перегрузка для одного события комнаты.
  void on_new_room_event(
      const pcp::events::EventPtr& event,
      const pcp::types::PersistedEventPosition& pos,
      const pcp::types::RoomStreamToken& max_room_stream_token,
      const std::vector<pcp::types::UserID>& extra_users = {});

  // Будит всех слушателей комнаты при завершении де-партиализации (un-partial-state)
  // и уведомляет репликацию.
  void on_un_partial_stated_room(const std::string& room_id,
                                 std::int64_t new_token);

  // Ставит события комнат в очередь ожидания (с учётом out-of-order персистенции),
  // уведомляет модули third_party_rules, пробуждает слушателей готовых событий и
  // дёргает репликацию.
  void notify_new_room_events(
      const std::vector<std::pair<PendingRoomEventEntry, std::string>>&
          event_entries,
      const pcp::types::RoomStreamToken& max_room_stream_token);

  // Фабрика записи PendingRoomEventEntry (synapse/notifier.py:443).
  [[nodiscard]] PendingRoomEventEntry create_pending_room_event_entry(
      const pcp::types::PersistedEventPosition& event_pos,
      const std::vector<pcp::types::UserID>& extra_users,
      const std::string& room_id,
      const std::string& event_type,
      const std::optional<std::string>& state_key,
      const std::optional<std::string>& membership) const;

  // Уведомляет слушателей о новом событии в произвольном потоке (users + rooms + appservices).
  void on_new_event(
      pcp::types::StreamKeyType stream_key,
      const pcp::types::StreamToken::FieldValue& new_token,
      const std::vector<std::string>& users = {},
      const std::vector<std::string>& rooms = {});

  // Типизированные перегрузки on_new_event (для UserID, int64_t, RoomStreamToken,
  // MultiWriterStreamToken — зеркалят @overload в synapse/notifier.py:524-567).
  void on_new_event(
      pcp::types::StreamKeyType stream_key,
      const pcp::types::StreamToken::FieldValue& new_token,
      const std::vector<pcp::types::UserID>& users,
      const std::vector<std::string>& rooms = {});

  void on_new_event(pcp::types::StreamKeyType stream_key,
                    std::int64_t new_token,
                    const std::vector<std::string>& users = {},
                    const std::vector<std::string>& rooms = {});

  void on_new_event(pcp::types::StreamKeyType stream_key,
                    std::int64_t new_token,
                    const std::vector<pcp::types::UserID>& users,
                    const std::vector<std::string>& rooms = {});

  void on_new_event(pcp::types::StreamKeyType stream_key,
                    const pcp::types::RoomStreamToken& new_token,
                    const std::vector<std::string>& users = {},
                    const std::vector<std::string>& rooms = {});

  void on_new_event(pcp::types::StreamKeyType stream_key,
                    const pcp::types::RoomStreamToken& new_token,
                    const std::vector<pcp::types::UserID>& users,
                    const std::vector<std::string>& rooms = {});

  void on_new_event(pcp::types::StreamKeyType stream_key,
                    const pcp::types::MultiWriterStreamToken& new_token,
                    const std::vector<std::string>& users = {},
                    const std::vector<std::string>& rooms = {});

  void on_new_event(pcp::types::StreamKeyType stream_key,
                    const pcp::types::MultiWriterStreamToken& new_token,
                    const std::vector<pcp::types::UserID>& users,
                    const std::vector<std::string>& rooms = {});

  // Информирует слушателей репликации без пробуждения пользовательских потоков.
  void on_new_replication_data();

  // --- Long-polling (/sync и /events) и ожидание токенов ---

  // Ожидает новых событий для user_id с использованием std::condition_variable и
  // таймаута timeout (мс), пока callback(prev_token, current_token) не вернёт
  // непустой (truthy) результат или не истечёт время / не произойдёт отмена.
  template <typename Callback>
  auto wait_for_events(
      const std::string& user_id,
      std::int64_t timeout,
      Callback&& callback,
      const std::optional<std::vector<std::string>>& room_ids = std::nullopt,
      const pcp::types::StreamToken& from_token =
          pcp::types::StreamToken::START(),
      pcp::util::CancellationToken cancel_token = {})
      -> std::invoke_result_t<Callback&,
                              const pcp::types::StreamToken&,
                              const pcp::types::StreamToken&> {
    using ResultT = std::invoke_result_t<Callback&,
                                         const pcp::types::StreamToken&,
                                         const pcp::types::StreamToken&>;

    auto user_stream = get_or_create_user_stream(user_id, room_ids);

    std::optional<ResultT> result;
    pcp::types::StreamToken prev_token = from_token;

    if (timeout > 0) {
      const std::int64_t end_time = clock_->time_msec() + timeout;

      while (!result.has_value() || !detail::is_truthy(*result)) {
        auto span = pcp::logging::start_active_span("wait_for_events");

        const std::int64_t now = clock_->time_msec();
        if (end_time <= now) {
          break;
        }
        if (cancel_token.is_cancelled() ||
            shutdown_called_.load(std::memory_order_acquire)) {
          pcp::logging::log_kv(pcp::Json{{"wait_for_events", "cancelled"}});
          break;
        }

        auto listener = user_stream->new_listener(prev_token);

        pcp::util::CancellationCallbackGuard cancel_guard;
        if (cancel_token.can_be_cancelled()) {
          std::weak_ptr<_NotificationListener> weak_listener = listener;
          cancel_guard = cancel_token.on_cancel_scoped([weak_listener]() {
            if (auto locked = weak_listener.lock()) {
              locked->cancel();
            }
          });
        }

        pcp::logging::log_kv(pcp::Json{
            {"wait_for_events", "sleep"},
            {"token", prev_token.debug_string()},
        });

        std::optional<pcp::types::StreamToken> woken_token;
        {
          pcp::logging::PreserveLoggingContext preserve;
          woken_token = listener->wait_for_ms(end_time - now, clock_.get());
        }

        cancel_guard.reset();

        if (!woken_token.has_value()) {
          if (listener->is_cancelled()) {
            pcp::logging::log_kv(pcp::Json{{"wait_for_events", "cancelled"}});
          } else {
            pcp::logging::log_kv(pcp::Json{{"wait_for_events", "timeout"}});
          }
          break;
        }

        const pcp::types::StreamToken current_token =
            user_stream->current_token();
        pcp::logging::log_kv(pcp::Json{
            {"wait_for_events", "woken"},
            {"token", current_token.debug_string()},
        });

        result.emplace(callback(prev_token, current_token));
        const bool has_data = detail::is_truthy(*result);
        pcp::logging::log_kv(pcp::Json{
            {"wait_for_events", "result"},
            {"result", has_data},
        });
        if (has_data) {
          break;
        }

        // Между старым prev_token и current_token значимых данных не оказалось —
        // сдвигаем prev_token вперёд перед следующей итерацией ожидания.
        prev_token = current_token;
      }
    }

    if (!result.has_value()) {
      const pcp::types::StreamToken current_token = user_stream->current_token();
      result.emplace(callback(prev_token, current_token));
    }

    return std::move(*result);
  }

  // Возвращает новые события для пользователя (и при необходимости ждёт до timeout мс).
  // Полный перевод Notifier.get_events_for из synapse/notifier.py:757-856.
  [[nodiscard]] EventStreamResult get_events_for(
      const pcp::types::UserID& user,
      const pcp::streams::PaginationConfig& pagination_config,
      std::int64_t timeout,
      bool is_guest = false,
      const std::optional<std::string>& explicit_room_id = std::nullopt,
      pcp::util::CancellationToken cancel_token = {});

  // Ожидает, пока потоки текущего воркера не догонят указанный stream_token
  // (таймаут по умолчанию 10 000 мс, возвращает true при успехе, false при таймауте).
  [[nodiscard]] bool wait_for_stream_token(
      const pcp::types::StreamToken& stream_token,
      std::int64_t timeout_ms = 10'000);

  // --- Отслеживание слушателей сервисов приложений (per-appservice) ---

  // Регистрирует поток слушателей для сервиса приложений.
  std::shared_ptr<_NotifierAppServiceStream> register_appservice_listener(
      const std::string& appservice_id, AppServiceEventFilter filter = {});

  // Удаляет поток слушателей сервиса приложений и отменяет ожидающие запросы.
  void unregister_appservice_listener(const std::string& appservice_id);

  // Ожидает новые события, релевантные для сервиса приложений appservice_id.
  [[nodiscard]] std::optional<pcp::types::StreamToken>
  wait_for_appservice_events(
      const std::string& appservice_id,
      const pcp::types::StreamToken& from_token,
      std::int64_t timeout_ms,
      pcp::util::CancellationToken cancel_token = {});

  // --- Уведомления федерации, членства, репликации и блокировок ---

  // Удаляет потоки пользователей без активных слушателей, не получавшие
  // уведомлений дольше UNUSED_STREAM_EXPIRY.
  void remove_expired_streams();

  void notify_replication();
  void notify_user_joined_room(const std::string& event_id,
                               const std::string& room_id);
  void notify_remote_server_up(const std::string& server);
  void notify_new_server_joined(const std::string& server,
                                const std::string& room_id);
  void notify_lock_released(const std::string& instance_name,
                            const std::string& lock_name,
                            const std::string& lock_key);

  // --- Внутренние методы (открыты для модульных тестов и совместимости с Synapse) ---

  void _notify_pending_new_room_events(
      const pcp::types::RoomStreamToken& max_room_stream_token);
  void _on_updated_room_token(
      const pcp::types::RoomStreamToken& max_room_stream_token);
  void _notify_app_services(
      const pcp::types::RoomStreamToken& max_room_stream_token);
  void _notify_pusher_pool(
      const pcp::types::RoomStreamToken& max_room_stream_token);

  [[nodiscard]] std::pair<std::vector<std::string>, bool> _get_room_ids(
      const pcp::types::UserID& user,
      const std::optional<std::string>& explicit_room_id);
  [[nodiscard]] bool _is_world_readable(const std::string& room_id);

  void _register_with_keys(
      const std::shared_ptr<_NotifierUserStream>& user_stream);
  void _user_joined_room(const std::string& user_id,
                         const std::string& room_id);

  // --- Инспекция состояния и метрик ---

  [[nodiscard]] std::size_t listener_count() const;
  [[nodiscard]] std::size_t tracked_user_count() const;
  [[nodiscard]] std::size_t tracked_room_count() const;
  [[nodiscard]] std::size_t tracked_appservice_count() const;
  [[nodiscard]] bool has_user_stream(const std::string& user_id) const;
  [[nodiscard]] bool is_user_listening_to_room(const std::string& user_id,
                                               const std::string& room_id) const;

  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::streams::EventSources>&
  event_sources() const noexcept {
    return event_sources_;
  }
  [[nodiscard]] const std::shared_ptr<ReplicationNotifier>&
  replication_notifier() const noexcept {
    return replication_notifier_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::util::Clock>& clock()
      const noexcept {
    return clock_;
  }

 private:
  friend class _NotifierUserStream;

  // Возвращает существующий _NotifierUserStream пользователя или создаёт новый
  // (запрашивая комнаты из БД при room_ids == std::nullopt без удержания mutex_).
  [[nodiscard]] std::shared_ptr<_NotifierUserStream> get_or_create_user_stream(
      const std::string& user_id,
      const std::optional<std::vector<std::string>>& room_ids);

  // Удаляет user_stream из user_to_user_stream_ и room_to_user_streams_ (под mutex_).
  void remove_user_stream_locked(
      const std::shared_ptr<_NotifierUserStream>& stream);

  // Будит потоки, ожидающие в wait_for_stream_token.
  void signal_stream_token_waiters();

  // Порядок блокировок (строгий, без циклов):
  //   1. mutex_ (индексы пользователей, комнат, appservices, pending_new_room_events_)
  //   2. _NotifierUserStream::mutex_ / _NotifierAppServiceStream::mutex_
  //   3. _NotificationListener::mutex_ (НИКОГДА не захватывается при удержании 1 или 2)
  mutable std::mutex mutex_;
  std::unordered_map<std::string, std::shared_ptr<_NotifierUserStream>>
      user_to_user_stream_;
  std::unordered_map<std::string,
                     std::unordered_set<std::shared_ptr<_NotifierUserStream>>>
      room_to_user_streams_;
  std::unordered_map<std::string, std::shared_ptr<_NotifierAppServiceStream>>
      appservice_to_stream_;
  std::vector<PendingRoomEventEntry> pending_new_room_events_;

  // Отдельный мьютекс для списков колбэков и опциональных внешних обработчиков.
  mutable std::mutex callbacks_mutex_;
  std::vector<NewJoinInRoomCallback> new_join_in_room_callbacks_;
  std::vector<LockReleasedCallback> lock_released_callbacks_;
  std::shared_ptr<ApplicationServiceNotifierInterface> appservice_handler_;
  std::shared_ptr<FederationSenderNotifierInterface> federation_sender_;
  std::shared_ptr<pcp::http::MatrixFederationHttpClient> federation_client_;
  std::shared_ptr<pcp::push::PusherPool> pusher_pool_;
  std::shared_ptr<ThirdPartyEventRulesNotifierInterface> third_party_rules_;
  std::shared_ptr<VisibilityStorage> visibility_storage_;

  // Примитив немедленного пробуждения для wait_for_stream_token.
  std::mutex stream_token_wait_mutex_;
  std::condition_variable stream_token_wait_cv_;
  std::uint64_t stream_token_wait_epoch_ = 0;

  std::string server_name_;
  std::string homeserver_instance_id_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  std::shared_ptr<pcp::streams::EventSources> event_sources_;
  std::shared_ptr<ReplicationNotifier> replication_notifier_;
  std::shared_ptr<pcp::util::Clock> clock_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> expiry_loop_;
  std::atomic<bool> shutdown_called_{false};
};

}  // namespace pcp
