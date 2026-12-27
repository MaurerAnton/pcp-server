#pragma once

// Определение всех потоков репликации Matrix Synapse, форматов их строк,
// фабричного реестра STREAMS_MAP и HTTP-функции дозагрузки обновлений.
// Перевод synapse/replication/tcp/streams/{_base.py,events.py,federation.py,
// partial_state.py,__init__.py} из Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/http/client.hpp"
#include "pcp/replication/tcp/protocol.hpp"
#include "pcp/storage/base.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/util/id_generators.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::replication::tcp {

// ============================================================================
// Константы и базовые типы потоков репликации (streams/_base.py, events.py)
// ============================================================================

// Целевое число строк, запрашиваемых за один вызов update_function.
inline constexpr std::int64_t STREAM_UPDATE_TARGET_ROW_COUNT = 100;

// Порог обновлений состояния одной комнаты в одном пакете EventsStream,
// при превышении которого вместо отдельных "state" отправляется одна строка "state-all".
inline constexpr std::size_t MAX_STATE_UPDATES_PER_ROOM = 150;

// Позиция в потоке sticky_events (аналог StickyEventStreamPosition = NewType).
using StickyEventStreamPosition = std::int64_t;

// Одна запись обновления потока: (stream_token, raw_wire_row_json).
using StreamUpdate = std::pair<Token, StreamRow>;

// Результат выборки обновлений потока: (updates, new_last_token, limited).
struct StreamUpdateResult {
  std::vector<StreamUpdate> updates;
  Token new_last_token = 0;
  bool limited = false;

  [[nodiscard]] bool operator==(const StreamUpdateResult&) const = default;
};

// Функция выборки обновлений потока:
// (instance_name, from_token, to_token, target_row_count) -> StreamUpdateResult.
using UpdateFunction = std::function<StreamUpdateResult(
    const std::string& instance_name,
    Token from_token,
    Token to_token,
    std::int64_t target_row_count)>;

using CurrentTokenFunction = std::function<Token(const std::string& instance_name)>;

// Преобразует функцию получения токена без имени инстанса в CurrentTokenFunction.
[[nodiscard]] CurrentTokenFunction current_token_without_instance(
    std::function<Token()> fn);

// ============================================================================
// Среда выполнения потоков репликации (лёгкий фасад зависимостей HomeServer)
// ============================================================================

struct StreamRuntime {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::http::ReplicationClient> http_client;

  // Опциональный генератор потока кэшей для CachesStream::minimal_local_current_token.
  const pcp::storage::util::AbstractStreamIdGenerator* cache_id_gen = nullptr;

  // Хуки для потоков, данные которых обслуживаются обработчиками в памяти
  // (PresenceHandler, PresenceFederationQueue, TypingHandler, FederationSender).
  UpdateFunction presence_updates_fn;
  UpdateFunction presence_federation_updates_fn;
  CurrentTokenFunction presence_federation_token_fn;
  UpdateFunction typing_updates_fn;
  std::function<Token()> typing_current_token_fn;
  UpdateFunction federation_updates_fn;
  std::function<Token()> federation_current_token_fn;
  UpdateFunction public_rooms_updates_fn;
  CurrentTokenFunction public_rooms_token_fn;

  [[nodiscard]] std::string instance_name() const;
  [[nodiscard]] bool should_send_federation() const noexcept;
  [[nodiscard]] bool is_main_process() const noexcept;
};

// Создаёт UpdateFunction, опрашивающую процесс-писатель по HTTP-эндпоинту
// GET /_synapse/replication/get_repl_stream_updates/<stream_name>.
[[nodiscard]] UpdateFunction make_http_update_function(
    const StreamRuntime& runtime,
    std::string stream_name);

// ============================================================================
// Типизированные строки всех потоков репликации
// ============================================================================

// --- EventsStream (synapse/replication/tcp/streams/events.py) ---

struct EventsStreamEventRow {
  static constexpr std::string_view TypeId = "ev";

  std::string event_id;
  std::string room_id;
  std::string type;
  std::optional<std::string> state_key;
  std::optional<std::string> redacts;
  std::optional<std::string> relates_to;
  std::optional<std::string> membership;
  bool rejected = false;
  bool outlier = false;

  [[nodiscard]] static EventsStreamEventRow from_data(const pcp::Json& data);
  [[nodiscard]] pcp::Json to_wire_data() const;
  [[nodiscard]] bool operator==(const EventsStreamEventRow&) const = default;
};

struct EventsStreamCurrentStateRow {
  static constexpr std::string_view TypeId = "state";

  std::string room_id;
  std::string type;
  std::string state_key;
  std::optional<std::string> event_id;

  [[nodiscard]] static EventsStreamCurrentStateRow from_data(
      const pcp::Json& data);
  [[nodiscard]] pcp::Json to_wire_data() const;
  [[nodiscard]] bool operator==(
      const EventsStreamCurrentStateRow&) const = default;
};

struct EventsStreamAllStateRow {
  static constexpr std::string_view TypeId = "state-all";

  std::string room_id;

  [[nodiscard]] static EventsStreamAllStateRow from_data(const pcp::Json& data);
  [[nodiscard]] pcp::Json to_wire_data() const;
  [[nodiscard]] bool operator==(const EventsStreamAllStateRow&) const = default;
};

using EventsStreamRowData = std::variant<EventsStreamEventRow,
                                         EventsStreamCurrentStateRow,
                                         EventsStreamAllStateRow>;

struct EventsStreamRow {
  std::string type;
  EventsStreamRowData data;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const EventsStreamRow&) const = default;
};

// --- BackfillStream ---
struct BackfillStreamRow {
  std::string event_id;
  std::string room_id;
  std::string type;
  std::optional<std::string> state_key;
  std::optional<std::string> redacts;
  std::optional<std::string> relates_to;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const BackfillStreamRow&) const = default;
};

// --- PresenceStream ---
struct PresenceStreamRow {
  std::string user_id;
  std::string state;
  std::int64_t last_active_ts = 0;
  std::int64_t last_federation_update_ts = 0;
  std::int64_t last_user_sync_ts = 0;
  std::optional<std::string> status_msg;
  bool currently_active = false;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const PresenceStreamRow&) const = default;
};

// --- PresenceFederationStream ---
struct PresenceFederationStreamRow {
  std::string destination;
  std::string user_id;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(
      const PresenceFederationStreamRow&) const = default;
};

// --- TypingStream ---
struct TypingStreamRow {
  std::string room_id;
  std::vector<std::string> user_ids;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const TypingStreamRow&) const = default;
};

// --- ReceiptsStream ---
struct ReceiptsStreamRow {
  std::string room_id;
  std::string receipt_type;
  std::string user_id;
  std::string event_id;
  std::optional<std::string> thread_id;
  pcp::Json data = pcp::Json::object();

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const ReceiptsStreamRow&) const = default;
};

// --- PushRulesStream ---
struct PushRulesStreamRow {
  std::string user_id;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const PushRulesStreamRow&) const = default;
};

// --- PushersStream ---
struct PushersStreamRow {
  std::string user_id;
  std::string app_id;
  std::string pushkey;
  bool deleted = false;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const PushersStreamRow&) const = default;
};

// --- CachesStream ---
struct CachesStreamRow {
  std::string cache_func;
  // std::nullopt означает полную инвалидацию кэша (invalidate_all).
  std::optional<std::vector<pcp::Json>> keys;
  std::int64_t invalidation_ts = 0;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const CachesStreamRow&) const = default;
};

// --- DeviceListsStream ---
struct DeviceListsStreamRow {
  std::string user_id;
  bool is_signature = false;
  bool hosts_calculated = false;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const DeviceListsStreamRow&) const = default;
};

// --- ToDeviceStream ---
struct ToDeviceStreamRow {
  std::string entity;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const ToDeviceStreamRow&) const = default;
};

// --- FederationStream (streams/federation.py) ---
struct FederationStreamRow {
  std::string type;
  pcp::Json data = pcp::Json::object();

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const FederationStreamRow&) const = default;
};

// --- AccountDataStream & TagAccountDataStream ---
struct AccountDataStreamRow {
  std::string user_id;
  std::optional<std::string> room_id;
  std::string data_type;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const AccountDataStreamRow&) const = default;
};

struct TagAccountDataStreamRow {
  std::string user_id;
  std::string room_id;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const TagAccountDataStreamRow&) const = default;
};

// --- ThreadSubscriptionsStream ---
struct ThreadSubscriptionsStreamRow {
  std::string user_id;
  std::string room_id;
  std::string event_id;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(
      const ThreadSubscriptionsStreamRow&) const = default;
};

// --- ProfileUpdatesStream ---
struct ProfileUpdatesStreamRow {
  pcp::types::UserID user_id;
  pcp::api::ProfileUpdateAction action = pcp::api::ProfileUpdateAction::UPDATE;
  std::optional<std::set<std::string>> affected_fields;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const ProfileUpdatesStreamRow&) const = default;
};

// --- StickyEventsStream ---
struct StickyEventsStreamRow {
  std::string room_id;
  std::string event_id;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const StickyEventsStreamRow&) const = default;
};

// --- UnPartialStatedRoomStream & UnPartialStatedEventStream (partial_state.py) ---
struct UnPartialStatedRoomStreamRow {
  std::string room_id;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(
      const UnPartialStatedRoomStreamRow&) const = default;
};

struct UnPartialStatedEventStreamRow {
  std::string event_id;
  bool rejection_status_changed = false;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(
      const UnPartialStatedEventStreamRow&) const = default;
};

// --- QuarantinedMediaStream ---
struct QuarantinedMediaStreamRow {
  std::optional<std::string> origin;
  std::string media_id;
  bool quarantined = false;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(
      const QuarantinedMediaStreamRow&) const = default;
};

// --- PublicRoomsStream (совместимость) ---
struct PublicRoomsStreamRow {
  std::string room_id;
  std::string visibility;
  std::optional<std::string> appservice_id;
  std::optional<std::string> network_id;

  [[nodiscard]] pcp::Json to_wire_row() const;
  [[nodiscard]] bool operator==(const PublicRoomsStreamRow&) const = default;
};

// Объединённый тип разобранной строки любого потока репликации.
using ParsedStreamRow = std::variant<EventsStreamRow,
                                     BackfillStreamRow,
                                     PresenceStreamRow,
                                     PresenceFederationStreamRow,
                                     TypingStreamRow,
                                     ReceiptsStreamRow,
                                     PushRulesStreamRow,
                                     PushersStreamRow,
                                     CachesStreamRow,
                                     DeviceListsStreamRow,
                                     ToDeviceStreamRow,
                                     FederationStreamRow,
                                     AccountDataStreamRow,
                                     TagAccountDataStreamRow,
                                     ThreadSubscriptionsStreamRow,
                                     ProfileUpdatesStreamRow,
                                     StickyEventsStreamRow,
                                     UnPartialStatedRoomStreamRow,
                                     UnPartialStatedEventStreamRow,
                                     QuarantinedMediaStreamRow,
                                     PublicRoomsStreamRow>;

// Конвертирует разобранную строку потока в pcp::storage::ReplicationRow,
// полностью совместимый со всеми компонентными хранилищами DataStore.
[[nodiscard]] pcp::storage::ReplicationRow to_storage_replication_row(
    const ParsedStreamRow& parsed_row);

// Разбирает сырую строку потока по его строковому имени (аналог STREAMS_MAP[name].parse_row).
[[nodiscard]] ParsedStreamRow parse_stream_row_by_name(
    std::string_view stream_name,
    const StreamRow& row);

// ============================================================================
// Базовые классы потоков: Stream и StreamFromIdGen (streams/_base.py)
// ============================================================================

class Stream {
 public:
  Stream(std::string local_instance_name, UpdateFunction update_function);
  virtual ~Stream() = default;

  Stream(const Stream&) = delete;
  Stream& operator=(const Stream&) = delete;

  // Уникальное имя потока репликации (NAME).
  [[nodiscard]] virtual std::string_view name() const noexcept = 0;

  // Текущая позиция указанного писателя в потоке.
  [[nodiscard]] virtual Token current_token(
      const std::string& instance_name) const = 0;

  // Минимальная локальная позиция (последняя успешная локальная запись либо current_token).
  [[nodiscard]] virtual Token minimal_local_current_token() const = 0;

  // Можно ли отбросить POSITION-команду без дозагрузки обновлений.
  [[nodiscard]] virtual bool can_discard_position(
      const std::string& instance_name,
      Token prev_token,
      Token new_token) const;

  // Разбирает сырую JSON-строку из RDATA в типизированный ParsedStreamRow.
  [[nodiscard]] virtual ParsedStreamRow parse_row(
      const StreamRow& row) const = 0;

  // Продвигает last_token без чтения строк (когда нет подключённых подписчиков).
  void discard_updates_and_advance();

  // Получает все новые обновления с момента предыдущего вызова (или создания потока).
  [[nodiscard]] StreamUpdateResult get_updates();

  // Получает обновления указанного писателя в диапазоне (from_token, upto_token].
  [[nodiscard]] StreamUpdateResult get_updates_since(
      const std::string& instance_name,
      Token from_token,
      Token upto_token);

  [[nodiscard]] const std::string& local_instance_name() const noexcept {
    return local_instance_name_;
  }
  [[nodiscard]] Token last_token() const noexcept { return last_token_; }
  void set_last_token(Token tok) noexcept { last_token_ = tok; }

 protected:
  // Инициализирует last_token после полной конструкции производного класса.
  void init_last_token();

  std::string local_instance_name_;
  UpdateFunction update_function_;
  Token last_token_ = 0;
  bool initialized_ = false;
};

// Базовый класс потоков, опирающихся на AbstractStreamIdGenerator (_StreamFromIdGen).
class StreamFromIdGen : public Stream {
 public:
  StreamFromIdGen(std::string local_instance_name,
                  UpdateFunction update_function,
                  const pcp::storage::util::AbstractStreamIdGenerator* id_gen);

  [[nodiscard]] Token current_token(
      const std::string& instance_name) const override;
  [[nodiscard]] Token minimal_local_current_token() const override;
  [[nodiscard]] bool can_discard_position(const std::string& instance_name,
                                          Token prev_token,
                                          Token new_token) const override;

 protected:
  const pcp::storage::util::AbstractStreamIdGenerator* stream_id_gen_ = nullptr;
};

// ============================================================================
// Конкретные потоки репликации (все 19 потоков Synapse v1.167.1 + совместимость)
// ============================================================================

class EventsStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "events";
  using Row = EventsStreamRow;

  explicit EventsStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static EventsStreamRow parse_typed_row(const StreamRow& row);

 private:
  StreamUpdateResult fetch_updates(const std::string& instance_name,
                                   Token from_token,
                                   Token current_token,
                                   std::int64_t target_row_count);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class BackfillStream final : public Stream {
 public:
  static constexpr std::string_view NAME = "backfill";
  using Row = BackfillStreamRow;

  explicit BackfillStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] Token current_token(
      const std::string& instance_name) const override;
  [[nodiscard]] Token minimal_local_current_token() const override;
  [[nodiscard]] bool can_discard_position(const std::string& instance_name,
                                          Token prev_token,
                                          Token new_token) const override;
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static BackfillStreamRow parse_typed_row(const StreamRow& row);

 private:
  StreamUpdateResult fetch_updates(const std::string& instance_name,
                                   Token from_token,
                                   Token current_token,
                                   std::int64_t limit);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class PresenceStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "presence";
  using Row = PresenceStreamRow;

  explicit PresenceStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static PresenceStreamRow parse_typed_row(const StreamRow& row);
};

class PresenceFederationStream final : public Stream {
 public:
  static constexpr std::string_view NAME = "presence_federation";
  using Row = PresenceFederationStreamRow;

  explicit PresenceFederationStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] Token current_token(
      const std::string& instance_name) const override;
  [[nodiscard]] Token minimal_local_current_token() const override;
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static PresenceFederationStreamRow parse_typed_row(
      const StreamRow& row);

 private:
  CurrentTokenFunction current_token_fn_;
};

class TypingStream final : public Stream {
 public:
  static constexpr std::string_view NAME = "typing";
  using Row = TypingStreamRow;

  explicit TypingStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] Token current_token(
      const std::string& instance_name) const override;
  [[nodiscard]] Token minimal_local_current_token() const override;
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static TypingStreamRow parse_typed_row(const StreamRow& row);

 private:
  std::function<Token()> current_token_fn_;
};

class ReceiptsStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "receipts";
  using Row = ReceiptsStreamRow;

  explicit ReceiptsStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static ReceiptsStreamRow parse_typed_row(const StreamRow& row);
};

class PushRulesStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "push_rules";
  using Row = PushRulesStreamRow;

  explicit PushRulesStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static PushRulesStreamRow parse_typed_row(const StreamRow& row);
};

class PushersStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "pushers";
  using Row = PushersStreamRow;

  explicit PushersStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static PushersStreamRow parse_typed_row(const StreamRow& row);
};

class CachesStream final : public Stream {
 public:
  static constexpr std::string_view NAME = "caches";
  using Row = CachesStreamRow;

  explicit CachesStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] Token current_token(
      const std::string& instance_name) const override;
  [[nodiscard]] Token minimal_local_current_token() const override;
  [[nodiscard]] bool can_discard_position(const std::string& instance_name,
                                          Token prev_token,
                                          Token new_token) const override;
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static CachesStreamRow parse_typed_row(const StreamRow& row);

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  const pcp::storage::util::AbstractStreamIdGenerator* cache_id_gen_ = nullptr;
};

class DeviceListsStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "device_lists";
  using Row = DeviceListsStreamRow;

  explicit DeviceListsStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static DeviceListsStreamRow parse_typed_row(
      const StreamRow& row);

 private:
  StreamUpdateResult fetch_updates(const std::string& instance_name,
                                   Token from_token,
                                   Token current_token,
                                   std::int64_t target_row_count);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class ToDeviceStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "to_device";
  using Row = ToDeviceStreamRow;

  explicit ToDeviceStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static ToDeviceStreamRow parse_typed_row(const StreamRow& row);
};

class FederationStream final : public Stream {
 public:
  static constexpr std::string_view NAME = "federation";
  using Row = FederationStreamRow;

  explicit FederationStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] Token current_token(
      const std::string& instance_name) const override;
  [[nodiscard]] Token minimal_local_current_token() const override;
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static FederationStreamRow parse_typed_row(const StreamRow& row);

 private:
  static Token stub_current_token(const std::string& instance_name) noexcept;
  static StreamUpdateResult stub_update_function(
      const std::string& instance_name,
      Token from_token,
      Token upto_token,
      std::int64_t limit);

  CurrentTokenFunction current_token_fn_;
};

class AccountDataStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "account_data";
  using Row = AccountDataStreamRow;

  explicit AccountDataStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static AccountDataStreamRow parse_typed_row(
      const StreamRow& row);

 private:
  StreamUpdateResult fetch_updates(const std::string& instance_name,
                                   Token from_token,
                                   Token to_token,
                                   std::int64_t limit);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class TagAccountDataStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "tag_account_data";
  using Row = TagAccountDataStreamRow;

  explicit TagAccountDataStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static TagAccountDataStreamRow parse_typed_row(
      const StreamRow& row);
};

class ThreadSubscriptionsStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "thread_subscriptions";
  using Row = ThreadSubscriptionsStreamRow;

  explicit ThreadSubscriptionsStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static ThreadSubscriptionsStreamRow parse_typed_row(
      const StreamRow& row);

 private:
  StreamUpdateResult fetch_updates(const std::string& instance_name,
                                   Token from_token,
                                   Token to_token,
                                   std::int64_t limit);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class ProfileUpdatesStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "profile_updates";
  using Row = ProfileUpdatesStreamRow;

  explicit ProfileUpdatesStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static ProfileUpdatesStreamRow parse_typed_row(
      const StreamRow& row);

 private:
  StreamUpdateResult fetch_updates(const std::string& instance_name,
                                   Token from_token,
                                   Token to_token,
                                   std::int64_t limit);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class StickyEventsStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "sticky_events";
  using Row = StickyEventsStreamRow;

  explicit StickyEventsStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static StickyEventsStreamRow parse_typed_row(
      const StreamRow& row);

 private:
  StreamUpdateResult fetch_updates(const std::string& instance_name,
                                   Token from_token,
                                   Token to_token,
                                   std::int64_t limit);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class UnPartialStatedRoomStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "un_partial_stated_room";
  using Row = UnPartialStatedRoomStreamRow;

  explicit UnPartialStatedRoomStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static UnPartialStatedRoomStreamRow parse_typed_row(
      const StreamRow& row);
};

// Псевдоним для совместимости имён (UnPartialStatedRoomsStream -> UnPartialStatedRoomStream).
using UnPartialStatedRoomsStream = UnPartialStatedRoomStream;

class UnPartialStatedEventStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "un_partial_stated_event";
  using Row = UnPartialStatedEventStreamRow;

  explicit UnPartialStatedEventStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static UnPartialStatedEventStreamRow parse_typed_row(
      const StreamRow& row);
};

class QuarantinedMediaStream final : public StreamFromIdGen {
 public:
  static constexpr std::string_view NAME = "quarantined_media";
  using Row = QuarantinedMediaStreamRow;

  explicit QuarantinedMediaStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static QuarantinedMediaStreamRow parse_typed_row(
      const StreamRow& row);

 private:
  StreamUpdateResult fetch_updates(const std::string& instance_name,
                                   Token from_token,
                                   Token to_token,
                                   std::int64_t limit);

  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

class PublicRoomsStream final : public Stream {
 public:
  static constexpr std::string_view NAME = "public_rooms";
  using Row = PublicRoomsStreamRow;

  explicit PublicRoomsStream(const StreamRuntime& runtime);

  [[nodiscard]] std::string_view name() const noexcept override { return NAME; }
  [[nodiscard]] Token current_token(
      const std::string& instance_name) const override;
  [[nodiscard]] Token minimal_local_current_token() const override;
  [[nodiscard]] ParsedStreamRow parse_row(const StreamRow& row) const override;
  [[nodiscard]] static PublicRoomsStreamRow parse_typed_row(
      const StreamRow& row);

 private:
  CurrentTokenFunction current_token_fn_;
};

// ============================================================================
// Реестр всех потоков репликации (STREAMS_MAP из streams/__init__.py)
// ============================================================================

struct StreamDescriptor {
  std::string name;
  std::function<std::shared_ptr<Stream>(const StreamRuntime&)> factory;
  std::function<ParsedStreamRow(const StreamRow&)> parse_row;
};

// Реестр всех 19 канонических потоков Synapse v1.167.1 (STREAMS_MAP).
[[nodiscard]] const std::map<std::string, StreamDescriptor>& streams_map();

// Создаёт экземпляры всех 19 потоков из STREAMS_MAP для указанного StreamRuntime.
[[nodiscard]] std::map<std::string, std::shared_ptr<Stream>>
create_all_streams(const StreamRuntime& runtime);

// Безопасный мост обновления позиции исходящей федерации в StreamWorkerStore
// (изолирует включение main/stream.hpp от единиц трансляции, включающих controllers.hpp).
void update_federation_out_pos_in_store(pcp::storage::main::DataStore& store,
                                        const std::string& typ,
                                        Token stream_id);

}  // namespace pcp::replication::tcp
