#pragma once

// Базовые протокольные единицы федерации (Edu, Transaction), проверка подписей
// и хешей PDU (FederationBase), сохранение ответов транзакций (TransactionActions)
// и очередь репликации исходящей федерации на воркеры (FederationRemoteSendQueue).
// Перевод synapse/federation/{units.py,federation_base.py,persistence.py,send_queue.py}
// и методов _check_sigs_and_hash_and_fetch* из synapse/federation/federation_client.py
// Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/presence.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/event.hpp"
#include "pcp/metrics/metrics.hpp"
#include "pcp/notifier.hpp"
#include "pcp/replication/tcp/streams.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

namespace pcp::crypto {
class Keyring;
}  // namespace pcp::crypto

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::federation {

class FederationSender;

// ============================================================================
// Протокольные единицы федерации: Edu и Transaction (synapse/federation/units.py)
// ============================================================================

// Ключ дедупликации (замещения) для keyed EDU (аналог tuple[str, ...] в Python,
// например (room_id,) для m.typing или (user_id,) для m.presence).
using EduKey = std::vector<std::string>;

// Эфемерная единица данных (Ephemeral Data Unit), передаваемая между парой
// серверов федерации без долговременного сохранения на диске и без DAG-ссылок.
struct Edu {
  std::string edu_type;
  pcp::Json content = pcp::Json::object();
  std::string origin;
  std::string destination;

  Edu() = default;
  Edu(std::string edu_type_in,
      pcp::Json content_in,
      std::string origin_in,
      std::string destination_in)
      : edu_type(std::move(edu_type_in)),
        content(std::move(content_in)),
        origin(std::move(origin_in)),
        destination(std::move(destination_in)) {}

  // Возвращает внешний формат EDU для поля `edus` федеративной транзакции.
  [[nodiscard]] pcp::Json get_dict() const;

  // Возвращает внутренний словарь EDU, включая `origin` и `destination`
  // (используется при передаче по потоку репликации).
  [[nodiscard]] pcp::Json get_internal_dict() const;

  // Извлекает сериализованный контекст OpenTracing из content["org.matrix.opentracing_context"].
  [[nodiscard]] std::string get_context() const;

  // Очищает контекст OpenTracing в content, заменяя его на "{}".
  void strip_context();

  // Восстанавливает Edu из словаря формата get_internal_dict().
  [[nodiscard]] static Edu from_internal_dict(const pcp::Json& data);

  [[nodiscard]] bool operator==(const Edu&) const = default;
};

// Федеративная транзакция: пакет PDU и EDU с метаданными отправителя.
struct Transaction {
  std::string transaction_id;
  std::string origin;
  std::string destination;
  std::int64_t origin_server_ts = 0;
  std::vector<pcp::Json> pdus;
  std::vector<pcp::Json> edus;

  Transaction() = default;
  Transaction(std::string transaction_id_in,
              std::string origin_in,
              std::string destination_in,
              std::int64_t origin_server_ts_in,
              std::vector<pcp::Json> pdus_in = {},
              std::vector<pcp::Json> edus_in = {})
      : transaction_id(std::move(transaction_id_in)),
        origin(std::move(origin_in)),
        destination(std::move(destination_in)),
        origin_server_ts(origin_server_ts_in),
        pdus(std::move(pdus_in)),
        edus(std::move(edus_in)) {}

  // Возвращает JSON-словарь транзакции для отправки по /_matrix/federation/v1/send/{txnId}.
  [[nodiscard]] pcp::Json get_dict() const;

  [[nodiscard]] bool operator==(const Transaction&) const = default;
};

// Отбрасывает PDU, у которых отсутствует поле `depth` либо его значение выходит
// за допустимый диапазон Canonical JSON [CANONICALJSON_MIN_INT, CANONICALJSON_MAX_INT].
[[nodiscard]] std::vector<pcp::Json> filter_pdus_for_valid_depth(
    const std::vector<pcp::Json>& pdus);

// Сериализует события через EventBase::get_pdu_json(time_now) и фильтрует по валидной глубине.
[[nodiscard]] std::vector<pcp::Json> serialize_and_filter_pdus(
    const std::vector<pcp::events::EventPtr>& pdus,
    std::optional<std::int64_t> time_now = std::nullopt);

// ============================================================================
// Проверка подписей, хешей, политики и спама PDU (federation_base.py)
// ============================================================================

// Исключение невалидной подписи события федерации.
// what() содержит только сообщение об ошибке без упоминания event_id;
// сам идентификатор доступен через поле event_id.
class InvalidEventSignatureError : public std::runtime_error {
 public:
  InvalidEventSignatureError(const std::string& message,
                             std::string event_id_in)
      : std::runtime_error(message), event_id(std::move(event_id_in)) {}

  std::string event_id;
};

// Колбэк фиксации ошибки проверки подписи или подмены содержимого события.
using RecordFailureCallback =
    std::function<void(const pcp::events::EventPtr&, const std::string&)>;

// Интерфейс обработчика сервера политик комнаты (RoomPolicyHandler).
class FederationRoomPolicyInterface {
 public:
  virtual ~FederationRoomPolicyInterface() = default;

  // Возвращает true, если событие разрешено сервером политик комнаты.
  [[nodiscard]] virtual bool is_event_allowed(
      const pcp::events::EventPtr& pdu) = 0;
};

// Интерфейс колбэков модулей проверки спама (SpamCheckerModuleApiCallbacks).
class FederationSpamCheckerInterface {
 public:
  static constexpr std::string_view NOT_SPAM = "NOT_SPAM";

  virtual ~FederationSpamCheckerInterface() = default;

  // Возвращает NOT_SPAM, если событие не является спамом, либо код/причину отклонения.
  [[nodiscard]] virtual std::string check_event_for_spam(
      const pcp::events::EventPtr& pdu) = 0;
};

// Интерфейс дозагрузки PDU с удалённых серверов (для _check_sigs_and_hash_and_fetch*).
class FederationPduFetcherInterface {
 public:
  virtual ~FederationPduFetcherInterface() = default;

  // Запрашивает PDU по event_id у указанных серверов; возвращает nullptr, если
  // получить валидную копию события не удалось.
  [[nodiscard]] virtual pcp::events::EventPtr fetch_pdu(
      const std::vector<std::string>& destinations,
      const std::string& event_id,
      const pcp::api::RoomVersion& room_version,
      std::int64_t timeout_ms) = 0;
};

// Зависимости базового класса федерации FederationBase (DI без циклов).
struct FederationBaseDependencies {
  std::string server_name = "localhost";
  std::function<bool(std::string_view)> is_mine_server_name;
  std::shared_ptr<pcp::crypto::Keyring> keyring;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::util::Clock> clock;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  std::shared_ptr<FederationSpamCheckerInterface> spam_checker;
  std::shared_ptr<FederationRoomPolicyInterface> policy_handler;
  // Ленивая фабрика RoomPolicyHandler для разрыва циклической зависимости
  // RoomPolicyHandler -> FederationClient -> FederationBase -> RoomPolicyHandler.
  std::function<std::shared_ptr<FederationRoomPolicyInterface>()>
      policy_handler_factory;
  std::shared_ptr<FederationPduFetcherInterface> pdu_fetcher;
};

// Базовый класс федеративного клиента и сервера (перевод FederationBase).
class FederationBase {
 public:
  explicit FederationBase(FederationBaseDependencies deps);
  virtual ~FederationBase() = default;

  FederationBase(const FederationBase&) = delete;
  FederationBase& operator=(const FederationBase&) = delete;

  // Лениво возвращает обработчик сервера политик комнаты (если подключён).
  [[nodiscard]] std::shared_ptr<FederationRoomPolicyInterface>
  lazily_get_policy_handler();
  [[nodiscard]] std::shared_ptr<FederationRoomPolicyInterface>
  _lazily_get_policy_handler() {
    return lazily_get_policy_handler();
  }

  // Сеттеры для отложенного связывания зависимостей.
  void set_policy_handler(
      std::shared_ptr<FederationRoomPolicyInterface> handler);
  void set_spam_checker(std::shared_ptr<FederationSpamCheckerInterface> checker);
  void set_pdu_fetcher(std::shared_ptr<FederationPduFetcherInterface> fetcher);

  // Проверяет подписи события, хеш содержимого (редактируя при несовпадении),
  // политику комнаты (soft-fail без редакции) и спам-чекер (редакция + soft-fail).
  // При ошибке проверки подписи выбрасывает InvalidEventSignatureError.
  [[nodiscard]] pcp::events::EventPtr check_sigs_and_hash(
      const pcp::api::RoomVersion& room_version,
      const pcp::events::EventPtr& pdu,
      const RecordFailureCallback& record_failure_callback = {});

  // Псевдоним с именем из upstream Synapse.
  [[nodiscard]] pcp::events::EventPtr _check_sigs_and_hash(
      const pcp::api::RoomVersion& room_version,
      const pcp::events::EventPtr& pdu,
      const RecordFailureCallback& record_failure_callback = {}) {
    return check_sigs_and_hash(room_version, pdu, record_failure_callback);
  }

  // Проверяет подпись и хеш одного PDU; если подпись невалидна, ищет событие в
  // локальной БД, а при отсутствии запрашивает у исходного сервера отправителя
  // (если он отличается от origin). Возвращает nullptr, если валидной копии нет.
  [[nodiscard]] pcp::events::EventPtr check_sigs_and_hash_and_fetch_one(
      const pcp::events::EventPtr& pdu,
      const std::string& origin,
      const pcp::api::RoomVersion& room_version,
      const RecordFailureCallback& record_failure_callback = {});

  [[nodiscard]] pcp::events::EventPtr _check_sigs_and_hash_and_fetch_one(
      const pcp::events::EventPtr& pdu,
      const std::string& origin,
      const pcp::api::RoomVersion& room_version,
      const RecordFailureCallback& record_failure_callback = {}) {
    return check_sigs_and_hash_and_fetch_one(
        pdu, origin, room_version, record_failure_callback);
  }

  // Проверяет список PDU через check_sigs_and_hash_and_fetch_one, возвращая
  // только события с валидными подписями (исходный список не изменяется).
  [[nodiscard]] std::vector<pcp::events::EventPtr> check_sigs_and_hash_and_fetch(
      const std::string& origin,
      const std::vector<pcp::events::EventPtr>& pdus,
      const pcp::api::RoomVersion& room_version,
      const RecordFailureCallback& record_failure_callback = {});

  [[nodiscard]] std::vector<pcp::events::EventPtr> _check_sigs_and_hash_and_fetch(
      const std::string& origin,
      const std::vector<pcp::events::EventPtr>& pdus,
      const pcp::api::RoomVersion& room_version,
      const RecordFailureCallback& record_failure_callback = {}) {
    return check_sigs_and_hash_and_fetch(
        origin, pdus, room_version, record_failure_callback);
  }

  // Вариант check_sigs_and_hash_and_fetch для загруженных (pulled) событий,
  // дополнительно записывающий неудачные попытки через store->federation->record_event_failed_pull_attempt.
  [[nodiscard]] std::vector<pcp::events::EventPtr>
  check_sigs_and_hash_for_pulled_events_and_fetch(
      const std::string& origin,
      const std::vector<pcp::events::EventPtr>& pdus,
      const pcp::api::RoomVersion& room_version);

  [[nodiscard]] std::vector<pcp::events::EventPtr>
  _check_sigs_and_hash_for_pulled_events_and_fetch(
      const std::string& origin,
      const std::vector<pcp::events::EventPtr>& pdus,
      const pcp::api::RoomVersion& room_version) {
    return check_sigs_and_hash_for_pulled_events_and_fetch(
        origin, pdus, room_version);
  }

  // --- Доступ к зависимостям ---

  [[nodiscard]] bool is_mine_server_name(std::string_view name) const;
  [[nodiscard]] const std::string& server_name() const noexcept {
    return server_name_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::crypto::Keyring>& keyring()
      const noexcept {
    return keyring_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::storage::main::DataStore>& store()
      const noexcept {
    return store_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::util::Clock>& clock() const noexcept {
    return clock_;
  }
  [[nodiscard]] const std::shared_ptr<pcp::storage::controllers::StorageControllers>&
  storage_controllers() const noexcept {
    return storage_controllers_;
  }

 protected:
  // Переопределяемый хук загрузки PDU (по умолчанию использует pdu_fetcher_).
  [[nodiscard]] virtual pcp::events::EventPtr fetch_pdu_for_verification(
      const std::vector<std::string>& destinations,
      const std::string& event_id,
      const pcp::api::RoomVersion& room_version,
      std::int64_t timeout_ms);

  std::string server_name_;
  std::function<bool(std::string_view)> is_mine_server_name_;
  std::shared_ptr<pcp::crypto::Keyring> keyring_;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;

  mutable std::mutex callbacks_mutex_;
  std::shared_ptr<FederationSpamCheckerInterface> spam_checker_;
  std::shared_ptr<FederationRoomPolicyInterface> policy_handler_;
  std::function<std::shared_ptr<FederationRoomPolicyInterface>()>
      policy_handler_factory_;
  std::shared_ptr<FederationPduFetcherInterface> pdu_fetcher_;
};

// Проверяет обязательные подписи на PDU: домен отправителя (кроме 3PID-приглашений),
// домен event_id для комнат v1/v2 и домен авторизующего пользователя для restricted join.
// При ошибке выбрасывает InvalidEventSignatureError.
void check_sigs_on_pdu(pcp::crypto::Keyring& keyring,
                       const pcp::api::RoomVersion& room_version,
                       const pcp::events::EventPtr& pdu);

inline void _check_sigs_on_pdu(pcp::crypto::Keyring& keyring,
                               const pcp::api::RoomVersion& room_version,
                               const pcp::events::EventPtr& pdu) {
  check_sigs_on_pdu(keyring, room_version, pdu);
}

// Определяет, освобождено ли событие от проверки подписи сервера отправителя
// как корректное приглашение по 3PID (с учётом редакции в комнатах v1-v10).
[[nodiscard]] bool is_exempt_3pid_invite(const pcp::events::EventBase& pdu);
[[nodiscard]] bool is_exempt_3pid_invite(const pcp::events::EventPtr& pdu);

inline bool _is_exempt_3pid_invite(const pcp::events::EventBase& pdu) {
  return is_exempt_3pid_invite(pdu);
}
inline bool _is_exempt_3pid_invite(const pcp::events::EventPtr& pdu) {
  return is_exempt_3pid_invite(pdu);
}

// Проверяет, является ли событие приглашением m.room.member через third_party_invite.signed.
[[nodiscard]] bool is_invite_via_3pid(const pcp::events::EventBase& event);
[[nodiscard]] bool is_invite_via_3pid(const pcp::events::EventPtr& event);

inline bool _is_invite_via_3pid(const pcp::events::EventBase& event) {
  return is_invite_via_3pid(event);
}
inline bool _is_invite_via_3pid(const pcp::events::EventPtr& event) {
  return is_invite_via_3pid(event);
}

// Фильтрует список JSON-словарей PDU по валидной глубине и преобразует их в EventPtr.
[[nodiscard]] std::vector<pcp::events::EventPtr> parse_events_from_pdu_json(
    const std::vector<pcp::Json>& pdus_json,
    const pcp::api::RoomVersion& room_version,
    std::optional<std::int64_t> received_time = std::nullopt);

// Создаёт EventPtr из сырого JSON PDU, полученного по федерации:
// проверяет наличие type/depth, очищает unsigned, преобразует age -> age_ts,
// валидирует depth, Canonical JSON и правило MSC4291 для auth_events.
[[nodiscard]] pcp::events::EventPtr event_from_pdu_json(
    pcp::Json pdu_json,
    const pcp::api::RoomVersion& room_version,
    std::optional<std::int64_t> received_time = std::nullopt);

// Удаляет неразрешённые ключи из поля `unsigned` словаря PDU на месте.
void strip_unsigned_values(pcp::Json& pdu_dict);

inline void _strip_unsigned_values(pcp::Json& pdu_dict) {
  strip_unsigned_values(pdu_dict);
}

// ============================================================================
// Сохранение ответов на входящие транзакции (synapse/federation/persistence.py)
// ============================================================================

class TransactionActions {
 public:
  explicit TransactionActions(
      std::shared_ptr<pcp::storage::main::DataStore> datastore);

  // Проверяет, был ли уже сохранён ответ на данную транзакцию от сервера origin.
  // Возвращает пару (code, response_json) либо std::nullopt.
  [[nodiscard]] std::optional<std::pair<int, pcp::Json>> have_responded(
      const std::string& origin, const Transaction& transaction);

  // Сохраняет код и JSON-тело ответа на обработанную входящую транзакцию.
  void set_response(const std::string& origin,
                    const Transaction& transaction,
                    int code,
                    const pcp::Json& response);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

// ============================================================================
// Абстрактный интерфейс отправителя федерации (sender/__init__.py:AbstractFederationSender)
// ============================================================================

class AbstractFederationSender : public pcp::FederationSenderNotifierInterface {
 public:
  ~AbstractFederationSender() override = default;

  // Останавливает отправку новых транзакций и фоновые задачи отправителя.
  virtual void shutdown() = 0;

  // Уведомляет отправитель о появлении новых событий в БД до max_token.
  void notify_new_events(
      const pcp::types::RoomStreamToken& max_token) override = 0;

  // Уведомляет отправитель о входе нового удалённого сервера в комнату.
  void notify_new_server_joined(const std::string& server,
                                const std::string& room_id) override = 0;

  // Создаёт EDU и ставит его в очередь отправки на указанный удалённый сервер.
  virtual void build_and_send_edu(
      const std::string& destination,
      const std::string& edu_type,
      pcp::Json content,
      const std::optional<EduKey>& key = std::nullopt) = 0;

  // Ставит квитанцию прочтения в очередь рассылки серверам комнаты.
  virtual void send_read_receipt(const pcp::types::ReadReceipt& receipt) = 0;

  // Ставит обновления присутствия в очередь отправки указанным серверам.
  virtual void send_presence_to_destinations(
      const std::vector<pcp::api::UserPresenceState>& states,
      const std::vector<std::string>& destinations) = 0;

  // Уведомляет очереди о появлении новых to-device / device-list сообщений.
  virtual void send_device_messages(
      const pcp::types::StrCollection& destinations,
      bool immediate = true) = 0;

  // Будит очередь отправки для указанного удалённого сервера.
  void wake_destination(const std::string& server) override = 0;

  // Возвращает текущий потоковый токен очереди репликации федерации.
  [[nodiscard]] virtual std::int64_t get_current_token() const = 0;

  // Подтверждает обработку потока репликации федерации воркером instance_name до token.
  virtual void federation_ack(const std::string& instance_name,
                              std::int64_t token) = 0;

  // Возвращает пакет строк потока репликации федерации в интервале (from_token, to_token].
  [[nodiscard]] virtual pcp::replication::tcp::StreamUpdateResult
  get_replication_rows(const std::string& instance_name,
                       std::int64_t from_token,
                       std::int64_t to_token,
                       std::int64_t target_row_count) = 0;
};

// ============================================================================
// Очередь репликации исходящей федерации (synapse/federation/send_queue.py)
// ============================================================================

enum class QueueNames : std::uint8_t {
  PRESENCE_MAP,
  KEYED_EDU,
  KEYED_EDU_CHANGED,
  EDUS,
  POS_TIME,
  PRESENCE_DESTINATIONS,
};

[[nodiscard]] std::string_view queue_name_to_string(QueueNames name) noexcept;

// Глобальная метрика LaterGauge для размера указанной внутренней очереди send_queue.
[[nodiscard]] pcp::metrics::LaterGauge& send_queue_size_gauge(QueueNames name);

// Промежуточный буфер разобранных строк потока репликации `federation`
// для пакетной передачи в FederationSender.
struct ParsedFederationStreamData {
  std::vector<std::pair<pcp::api::UserPresenceState, std::vector<std::string>>>
      presence_destinations;
  // destination -> { edu_key -> Edu }
  std::map<std::string, std::map<EduKey, Edu>> keyed_edus;
  // destination -> [Edu]
  std::map<std::string, std::vector<Edu>> edus;
};

// Базовый класс строки потока репликации исходящей федерации.
class BaseFederationRow {
 public:
  virtual ~BaseFederationRow() = default;

  [[nodiscard]] virtual std::string_view type_id() const noexcept = 0;
  [[nodiscard]] virtual pcp::Json to_data() const = 0;
  virtual void add_to_buffer(ParsedFederationStreamData& buff) const = 0;
};

// Строка репликации присутствия для конкретных серверов (TypeId = "pd").
class PresenceDestinationsRow final : public BaseFederationRow {
 public:
  static constexpr std::string_view TypeId = "pd";

  pcp::api::UserPresenceState state;
  std::vector<std::string> destinations;

  PresenceDestinationsRow() = default;
  PresenceDestinationsRow(pcp::api::UserPresenceState state_in,
                          std::vector<std::string> destinations_in)
      : state(std::move(state_in)), destinations(std::move(destinations_in)) {}

  [[nodiscard]] static PresenceDestinationsRow from_data(const pcp::Json& data);
  [[nodiscard]] std::string_view type_id() const noexcept override {
    return TypeId;
  }
  [[nodiscard]] pcp::Json to_data() const override;
  void add_to_buffer(ParsedFederationStreamData& buff) const override;

  [[nodiscard]] bool operator==(const PresenceDestinationsRow&) const = default;
};

// Строка репликации keyed EDU с ключом замещения (TypeId = "k").
class KeyedEduRow final : public BaseFederationRow {
 public:
  static constexpr std::string_view TypeId = "k";

  EduKey key;
  Edu edu;

  KeyedEduRow() = default;
  KeyedEduRow(EduKey key_in, Edu edu_in)
      : key(std::move(key_in)), edu(std::move(edu_in)) {}

  [[nodiscard]] static KeyedEduRow from_data(const pcp::Json& data);
  [[nodiscard]] std::string_view type_id() const noexcept override {
    return TypeId;
  }
  [[nodiscard]] pcp::Json to_data() const override;
  void add_to_buffer(ParsedFederationStreamData& buff) const override;

  [[nodiscard]] bool operator==(const KeyedEduRow&) const = default;
};

// Строка репликации обычного EDU без ключа замещения (TypeId = "e").
class EduRow final : public BaseFederationRow {
 public:
  static constexpr std::string_view TypeId = "e";

  Edu edu;

  EduRow() = default;
  explicit EduRow(Edu edu_in) : edu(std::move(edu_in)) {}

  [[nodiscard]] static EduRow from_data(const pcp::Json& data);
  [[nodiscard]] std::string_view type_id() const noexcept override {
    return TypeId;
  }
  [[nodiscard]] pcp::Json to_data() const override;
  void add_to_buffer(ParsedFederationStreamData& buff) const override;

  [[nodiscard]] bool operator==(const EduRow&) const = default;
};

// Разбирает строку потока `federation` по строковому идентификатору типа ("pd", "k", "e").
// Возвращает nullptr для неизвестных типов.
[[nodiscard]] std::unique_ptr<BaseFederationRow> parse_federation_stream_row(
    std::string_view row_type, const pcp::Json& data);

// Зависимости FederationRemoteSendQueue.
struct FederationRemoteSendQueueDependencies {
  std::string server_name = "localhost";
  std::string homeserver_instance_id;
  std::shared_ptr<pcp::util::Clock> clock;
  std::shared_ptr<pcp::Notifier> notifier;
  // Необязательный колбэк уведомления репликации, если notifier == nullptr.
  std::function<void()> on_new_replication_data;
  std::function<bool(std::string_view)> is_mine_id;
  std::function<bool(std::string_view)> is_mine_server_name;
  // Список инстансов-отправителей федерации из federation_shard_config.instances.
  std::vector<std::string> sender_instances;
  // Включает периодическую очистку очередей каждые 30 секунд.
  bool enable_clear_queue_loop = true;
};

// Замена FederationSender для главного процесса / воркеров, не отправляющих
// федерацию напрямую: накапливает presence и EDU в памяти и отдаёт их
// воркерам-отправителям через поток репликации `federation`.
class FederationRemoteSendQueue final : public AbstractFederationSender {
 public:
  explicit FederationRemoteSendQueue(FederationRemoteSendQueueDependencies deps);
  ~FederationRemoteSendQueue() override;

  FederationRemoteSendQueue(const FederationRemoteSendQueue&) = delete;
  FederationRemoteSendQueue& operator=(const FederationRemoteSendQueue&) = delete;

  void shutdown() override;

  void notify_new_events(const pcp::types::RoomStreamToken& max_token) override;
  void notify_new_server_joined(const std::string& server,
                                const std::string& room_id) override;

  void build_and_send_edu(
      const std::string& destination,
      const std::string& edu_type,
      pcp::Json content,
      const std::optional<EduKey>& key = std::nullopt) override;

  void send_read_receipt(const pcp::types::ReadReceipt& receipt) override;

  void send_presence_to_destinations(
      const std::vector<pcp::api::UserPresenceState>& states,
      const std::vector<std::string>& destinations) override;

  void send_device_messages(const pcp::types::StrCollection& destinations,
                            bool immediate = true) override;

  void wake_destination(const std::string& server) override;

  [[nodiscard]] std::int64_t get_current_token() const override;

  void federation_ack(const std::string& instance_name,
                      std::int64_t token) override;

  [[nodiscard]] pcp::replication::tcp::StreamUpdateResult get_replication_rows(
      const std::string& instance_name,
      std::int64_t from_token,
      std::int64_t to_token,
      std::int64_t target_row_count) override;

  // Периодическая очистка записей старше 5 минут (открыта для тестов).
  void clear_queue();
  void _clear_queue() { clear_queue(); }

  // Удаляет все записи всех внутренних очередей с позицией < position_to_delete.
  void clear_queue_before_pos(std::int64_t position_to_delete);
  void _clear_queue_before_pos(std::int64_t position_to_delete) {
    clear_queue_before_pos(position_to_delete);
  }

  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const;
  [[nodiscard]] bool is_mine_server_name(std::string_view name) const;

 private:
  [[nodiscard]] std::int64_t next_pos_locked();
  void notify_replication_data();

  std::string server_name_;
  std::string homeserver_instance_id_;
  std::shared_ptr<pcp::util::Clock> clock_;
  std::shared_ptr<pcp::Notifier> notifier_;
  std::function<void()> on_new_replication_data_;
  std::function<bool(std::string_view)> is_mine_id_;
  std::function<bool(std::string_view)> is_mine_server_name_;

  std::vector<std::string> sender_instances_;

  mutable std::mutex mutex_;
  std::unordered_map<std::string, std::int64_t> sender_positions_;

  // user_id -> актуальное состояние присутствия.
  std::unordered_map<std::string, pcp::api::UserPresenceState> presence_map_;
  // stream_pos -> (user_id, destinations).
  std::map<std::int64_t, std::pair<std::string, std::vector<std::string>>>
      presence_destinations_;
  // (destination, key) -> последний EDU.
  std::map<std::pair<std::string, EduKey>, Edu> keyed_edu_;
  // stream_pos -> (destination, key).
  std::map<std::int64_t, std::pair<std::string, EduKey>> keyed_edu_changed_;
  // stream_pos -> обычный EDU.
  std::map<std::int64_t, Edu> edus_;

  // Следующий свободный идентификатор позиции потока.
  std::int64_t pos_ = 1;
  // Метка времени (мс) -> максимальная позиция потока, созданная в эту миллисекунду.
  std::map<std::int64_t, std::int64_t> pos_time_;

  std::shared_ptr<std::atomic<bool>> alive_flag_;
  std::shared_ptr<pcp::util::LoopingCall> clear_queue_loop_;
  std::atomic<bool> shutdown_called_{false};
};

// Разбирает пакет строк потока репликации `federation` и помещает их в
// соответствующие очереди отправителя FederationSender.
void process_rows_for_federation(
    FederationSender& transaction_queue,
    const std::vector<pcp::replication::tcp::FederationStreamRow>& rows);

// ============================================================================
// Внутренний мост к StreamWorkerStore (изолирует main/stream.hpp от main/state.hpp)
// ============================================================================

namespace detail {

struct StreamNewEventIdsResult {
  std::int64_t next_id = 0;
  std::vector<std::pair<std::string, std::optional<std::int64_t>>>
      event_to_received_ts;
};

[[nodiscard]] std::int64_t stream_get_federation_out_pos(
    pcp::storage::main::DataStore& store, const std::string& typ);

void stream_update_federation_out_pos(pcp::storage::main::DataStore& store,
                                      const std::string& typ,
                                      std::int64_t stream_id);

[[nodiscard]] StreamNewEventIdsResult stream_get_all_new_event_ids_stream(
    pcp::storage::main::DataStore& store,
    std::int64_t from_id,
    std::int64_t current_id,
    std::int64_t limit);

}  // namespace detail

}  // namespace pcp::federation
