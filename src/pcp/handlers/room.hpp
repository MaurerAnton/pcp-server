#pragma once

// Обработчики жизненного цикла комнат Matrix: создание и апгрейд комнат
// (RoomCreationHandler), контекст события /context (RoomContextHandler),
// поиск события по временной метке /timestamp_to_event (TimestampLookupHandler),
// источник потока событий комнат (RoomEventSource) и административное
// закрытие/блокировка комнат (RoomShutdownHandler).
// Перевод synapse/handlers/room.py (2630 строк) Matrix Synapse v1.167.1 в C++23.

#include "pcp/pch.hpp"

#include "pcp/api/auth.hpp"
#include "pcp/api/auth_blocking.hpp"
#include "pcp/api/constants.hpp"
#include "pcp/api/errors.hpp"
#include "pcp/api/filtering.hpp"
#include "pcp/api/ratelimiting.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/config/homeserver.hpp"
#include "pcp/events/builder.hpp"
#include "pcp/events/event.hpp"
#include "pcp/events/utils.hpp"
#include "pcp/federation/federation_client.hpp"
#include "pcp/module_api/module_api.hpp"
#include "pcp/streams/events.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/types/state.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/caches/deferred_cache.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"
#include "pcp/visibility.hpp"

#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

namespace pcp {
class HomeServer;
}  // namespace pcp

namespace pcp::replication::tcp {
class ReplicationDataHandler;
}  // namespace pcp::replication::tcp

namespace pcp::state {
class StateHandler;
}  // namespace pcp::state

namespace pcp::storage::controllers {
class StorageControllers;
}  // namespace pcp::storage::controllers

namespace pcp::storage::main {
class DataStore;
}  // namespace pcp::storage::main

namespace pcp::storage::state {
class StateGroupStore;
}  // namespace pcp::storage::state

namespace pcp::handlers {

// Предварительное объявление соседнего обработчика членства без циклического #include.
class RoomMemberHandler;

// ============================================================================
// Вспомогательные типы данных и интерфейсы зависимостей обработчиков комнат
// ============================================================================

// Упорядоченная карта начального состояния комнаты (сохраняет порядок вставки
// событий из initial_state, аналогично OrderedDict в synapse/handlers/room.py).
class OrderedStateMap {
 public:
  using Key = pcp::types::StateKey;
  using Entry = std::pair<Key, pcp::Json>;

  void set(Key key, pcp::Json value);
  [[nodiscard]] bool contains(const Key& key) const;
  [[nodiscard]] const pcp::Json* find(const Key& key) const;
  [[nodiscard]] pcp::Json* find(const Key& key);
  [[nodiscard]] std::optional<pcp::Json> pop(const Key& key);
  [[nodiscard]] bool empty() const noexcept { return entries_.empty(); }
  [[nodiscard]] std::size_t size() const noexcept { return entries_.size(); }
  [[nodiscard]] const std::vector<Entry>& entries() const noexcept {
    return entries_;
  }
  [[nodiscard]] std::vector<Entry>& entries() noexcept { return entries_; }

 private:
  std::vector<Entry> entries_;
};

// Конфигурация одного пресета создания комнаты (private_chat, trusted_private_chat,
// public_chat) с учётом флага принудительного шифрования по умолчанию.
struct RoomPresetConfig {
  std::string join_rules;
  std::string history_visibility;
  bool original_invitees_have_ops = false;
  bool guest_can_join = false;
  bool encrypted = false;
  pcp::Json power_level_content_override = pcp::Json::object();
};

// Результат запроса /context (перевод dataclass EventContext из synapse/handlers/room.py).
struct EventContext {
  std::vector<pcp::FilteredEvent> events_before;
  pcp::FilteredEvent event;
  std::vector<pcp::FilteredEvent> events_after;
  std::vector<pcp::events::EventPtr> state;
  pcp::events::BundledAggregationsMap aggregations;
  std::string start;
  std::string end;
};

// Результат выборки соседних событий вокруг целевого event_id (аналог EventsAround).
struct RoomEventsAroundResult {
  std::vector<pcp::events::EventPtr> events_before;
  std::vector<pcp::events::EventPtr> events_after;
  pcp::types::RoomStreamToken start;
  pcp::types::RoomStreamToken end;
};

// Проверяет, что инициатор запроса является администратором сервера;
// в противном случае выбрасывает AuthError(403, "You are not a server admin").
void assert_user_is_admin(const pcp::api::BaseAuth& auth,
                          const pcp::types::Requester& requester);

// Абстрактный интерфейс обработчика создания событий (EventCreationHandler)
// для RoomCreationHandler и RoomShutdownHandler (устраняет циклические зависимости).
class RoomEventCreationHandlerInterface {
 public:
  virtual ~RoomEventCreationHandlerInterface() = default;

  // Создаёт новое событие и его несохранённый контекст состояния.
  [[nodiscard]] virtual std::pair<
      pcp::events::EventPtr,
      std::shared_ptr<pcp::events::UnpersistedEventContextBase>>
  create_event(
      const pcp::types::Requester& requester,
      const pcp::Json& event_dict,
      const std::optional<std::vector<std::string>>& prev_event_ids =
          std::nullopt,
      const std::optional<std::vector<std::string>>& prev_state_events =
          std::nullopt,
      std::optional<std::int64_t> depth = std::nullopt,
      const std::optional<pcp::types::StateMap<std::string>>& state_map =
          std::nullopt,
      bool for_batch = false) = 0;

  // Авторизует, сохраняет и рассылает пакет подготовленных клиентских событий;
  // возвращает последнее сохранённое событие.
  [[nodiscard]] virtual pcp::events::EventPtr handle_new_client_event(
      const pcp::types::Requester& requester,
      const std::vector<pcp::events::EventPersistencePair>& events_and_context,
      const std::vector<pcp::types::UserID>& extra_users = {},
      bool ratelimit = true,
      bool ignore_shadow_ban = false) = 0;

  // Создаёт и отправляет одиночное не-membership событие (возвращает событие и stream_id).
  [[nodiscard]] virtual std::pair<pcp::events::EventPtr, std::int64_t>
  create_and_send_nonmember_event(const pcp::types::Requester& requester,
                                  const pcp::Json& event_dict,
                                  bool ratelimit = true) = 0;

  // Создаёт и пакетно отправляет список новых клиентских событий в комнате.
  virtual void create_and_send_new_client_events(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::optional<std::string>& prev_event_id,
      const std::vector<pcp::Json>& event_dicts,
      bool ratelimit = true) = 0;

  // Проверяет принятие пользователем политики конфиденциальности (consent).
  virtual void assert_accepted_privacy_policy(
      const pcp::types::Requester& requester) = 0;
};

// Абстрактный интерфейс обработчика авторизации событий (EventAuthHandler)
// для проверки прав на отправку tombstone перед апгрейдом комнаты.
class RoomEventAuthHandlerInterface {
 public:
  virtual ~RoomEventAuthHandlerInterface() = default;

  virtual void check_auth_rules_from_context(
      const pcp::events::EventPtr& event) = 0;
};

// Абстрактный интерфейс обработчика каталога псевдонимов (DirectoryHandler).
class RoomDirectoryHandlerInterface {
 public:
  virtual ~RoomDirectoryHandlerInterface() = default;

  virtual void create_association(const pcp::types::Requester& requester,
                                  const std::string& room_id,
                                  const pcp::types::RoomAlias& room_alias,
                                  const std::vector<std::string>& servers,
                                  bool check_membership = true) = 0;
};

// Абстрактный интерфейс обработчика связей и вложенных агрегаций (RelationsHandler).
class RoomRelationsHandlerInterface {
 public:
  virtual ~RoomRelationsHandlerInterface() = default;

  [[nodiscard]] virtual pcp::events::BundledAggregationsMap
  get_bundled_aggregations(
      const std::vector<pcp::events::FilteredEvent>& events,
      const std::string& user_id) = 0;
};

// Абстрактный интерфейс обработчика федеративных событий (FederationEventHandler)
// для дозагрузки события по ID при поиске /timestamp_to_event.
class RoomFederationEventHandlerInterface {
 public:
  virtual ~RoomFederationEventHandlerInterface() = default;

  [[nodiscard]] virtual pcp::federation::PulledPduInfo backfill_event_id(
      const std::vector<std::string>& destinations,
      const std::string& room_id,
      const std::string& event_id) = 0;
};

// ============================================================================
// RoomCreationHandler (перевод synapse/handlers/room.py:RoomCreationHandler)
// ============================================================================

// Зависимости RoomCreationHandler (внедряются через конструктор без привязки к HomeServer).
struct RoomCreationHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  std::string hostname;

  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::state::StateGroupStore> state_store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;

  pcp::api::BaseAuth* auth = nullptr;
  pcp::api::AuthBlocking* auth_blocking = nullptr;
  pcp::api::RequestRatelimiter* request_ratelimiter = nullptr;
  pcp::api::RatelimitModuleCallbacks* ratelimit_callbacks = nullptr;

  pcp::module_api::SpamCheckerModuleApiCallbacks* spam_checker_callbacks =
      nullptr;
  pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks*
      third_party_event_rules = nullptr;

  RoomEventCreationHandlerInterface* event_creation_handler = nullptr;
  RoomEventAuthHandlerInterface* event_auth_handler = nullptr;
  RoomDirectoryHandlerInterface* directory_handler = nullptr;
  RoomMemberHandler* room_member_handler = nullptr;
  pcp::replication::tcp::ReplicationDataHandler* replication = nullptr;

  // Опциональное переопределение хранилища групп состояния для batch_persist.
  pcp::events::EventContextStateStoreInterface* state_group_store_adapter =
      nullptr;

  // Опциональная ссылка на HomeServer (необязательна при прямой инъекции).
  pcp::HomeServer* hs = nullptr;
};

class RoomCreationHandler {
 public:
  explicit RoomCreationHandler(RoomCreationHandlerDeps deps);
  ~RoomCreationHandler();

  RoomCreationHandler(const RoomCreationHandler&) = delete;
  RoomCreationHandler& operator=(const RoomCreationHandler&) = delete;

  // Сеттеры для отложенной привязки взаимно зависимых обработчиков после создания.
  void set_room_member_handler(RoomMemberHandler* handler) noexcept {
    room_member_handler_ = handler;
  }
  void set_directory_handler(RoomDirectoryHandlerInterface* handler) noexcept {
    directory_handler_ = handler;
  }
  void set_event_creation_handler(
      RoomEventCreationHandlerInterface* handler) noexcept {
    event_creation_handler_ = handler;
  }
  void set_event_auth_handler(
      RoomEventAuthHandlerInterface* handler) noexcept {
    event_auth_handler_ = handler;
  }

  // Заменяет существующую комнату новой комнатой указанной версии (с дедупликацией
  // через ResponseCache и повторами при PartialStateConflictError).
  [[nodiscard]] std::string upgrade_room(
      const pcp::types::Requester& requester,
      const std::string& old_room_id,
      const pcp::api::RoomVersion& new_version,
      const std::optional<std::vector<std::string>>& additional_creators =
          std::nullopt,
      bool auto_member = false,
      bool ratelimit = true);

  // Внутренний шаг апгрейда комнаты: сохранение новой комнаты, клонирование
  // состояния и участников, отправка m.room.tombstone, перенос алиасов и PL.
  [[nodiscard]] std::string _upgrade_room(
      const pcp::types::Requester& requester,
      const std::string& old_room_id,
      std::pair<bool, bool> old_room,
      const std::string& new_room_id,
      const pcp::api::RoomVersion& new_version,
      const pcp::events::EventPtr& tombstone_event,
      const std::shared_ptr<pcp::events::EventContext>& tombstone_context,
      const std::optional<std::vector<std::string>>& additional_creators,
      const std::optional<pcp::events::EventPersistencePair>&
          creation_event_with_context = std::nullopt,
      bool auto_member = false);

  // Ограничивает уровни прав в старой комнате после апгрейда и восстанавливает
  // исходные уровни прав в новой комнате (с учётом MSC4289).
  void _update_upgraded_room_pls(
      const pcp::types::Requester& requester,
      const std::string& old_room_id,
      const std::string& new_room_id,
      const pcp::types::StateMap<std::string>& old_room_state,
      const std::optional<std::vector<std::string>>& additional_creators);

  // Формирует content события m.room.create для обновлённой комнаты.
  [[nodiscard]] pcp::Json _calculate_upgraded_room_creation_content(
      const pcp::events::EventBase& old_room_create_event,
      const std::optional<std::string>& tombstone_event_id,
      const pcp::api::RoomVersion& new_room_version,
      const std::optional<std::vector<std::string>>& additional_creators) const;

  // Заполняет новую комнату состоянием, банами и (при auto_member) участниками старой комнаты.
  void clone_existing_room(
      const pcp::types::Requester& requester,
      const std::string& old_room_id,
      const std::string& new_room_id,
      const pcp::api::RoomVersion& new_room_version,
      const std::string& tombstone_event_id,
      const std::optional<std::vector<std::string>>& additional_creators,
      const std::optional<pcp::events::EventPersistencePair>&
          creation_event_with_context = std::nullopt,
      bool auto_member = false);

  // Переносит локальные псевдонимы и обновляет m.room.canonical_alias в обеих комнатах.
  void _move_aliases_to_new_room(
      const pcp::types::Requester& requester,
      const std::string& old_room_id,
      const std::string& new_room_id,
      const pcp::types::StateMap<std::string>& old_room_state);

  // Создаёт новую комнату по конфигурации /createRoom.
  // Возвращает кортеж (room_id, optional<RoomAlias>, last_stream_id).
  [[nodiscard]] std::tuple<std::string,
                           std::optional<pcp::types::RoomAlias>,
                           std::int64_t>
  create_room(const pcp::types::Requester& requester,
              pcp::Json config,
              bool ratelimit = true,
              const std::optional<pcp::Json>& creator_join_profile =
                  std::nullopt,
              bool ignore_forced_encryption = false);

  // Создаёт и сохраняет m.room.create для комнат v12+ (MSC4291), где room_id
  // вычисляется из хеша события создания, с до 5 повторами при коллизии.
  [[nodiscard]] pcp::events::EventPersistencePair
  _generate_create_event_for_room_id(
      const pcp::types::Requester& creator,
      const pcp::Json& creation_content,
      bool is_public,
      const pcp::api::RoomVersion& room_version);

  // Отправляет начальный набор событий новой комнаты (create, join, power_levels,
  // canonical_alias, join_rules, history_visibility, guest_access, initial_state,
  // encryption, name, topic) с пакетным сохранением контекстов состояния.
  // Возвращает (last_stream_ordering, last_event_id, next_depth).
  [[nodiscard]] std::tuple<std::int64_t, std::string, std::int64_t>
  _send_events_for_new_room(
      const pcp::types::Requester& creator,
      const std::string& room_id,
      const pcp::api::RoomVersion& room_version,
      const pcp::Json& room_config,
      const std::vector<std::string>& invite_list,
      OrderedStateMap initial_state,
      pcp::Json creation_content,
      const std::optional<pcp::types::RoomAlias>& room_alias = std::nullopt,
      const std::optional<pcp::Json>& power_level_content_override =
          std::nullopt,
      const std::optional<pcp::Json>& creator_join_profile = std::nullopt,
      bool ignore_forced_encryption = false,
      const std::optional<pcp::events::EventPersistencePair>&
          creation_event_with_context = std::nullopt);

  // Валидирует параметры запроса /createRoom до создания комнаты в БД.
  void _validate_room_config(const pcp::Json& config,
                             std::string_view visibility) const;

  // Рекурсивно объединяет override поверх power_level_content (вложенные объекты
  // сливаются, остальные значения копируются и заменяются).
  [[nodiscard]] pcp::Json _deepmerge_power_level_content(
      pcp::Json power_level_content, const pcp::Json& override_json) const;

  // Определяет имя пресета и его конфигурацию по room_config; при неизвестном
  // пресете выбрасывает SynapseError(400, ..., Codes::BAD_JSON).
  [[nodiscard]] std::pair<std::string, RoomPresetConfig> _room_preset_config(
      const pcp::Json& room_config) const;

  // Возвращает копию content события m.room.power_levels с удалёнными из карты
  // users создателем и дополнительными создателями комнаты (требование MSC4289).
  [[nodiscard]] pcp::Json _copy_and_remove_creators_from_pl_users_map(
      const pcp::Json& power_levels_content,
      const std::string& creator,
      const std::optional<std::vector<std::string>>& additional_creators) const;

  // Генерирует случайный room_id формата "!<18 символов [a-zA-Z]>:<hostname>".
  [[nodiscard]] std::string _generate_room_id() const;

  // Генерирует room_id и сохраняет запись комнаты в БД (до 5 попыток при коллизии).
  [[nodiscard]] std::string _generate_and_create_room_id(
      const std::string& creator_id,
      bool is_public,
      const pcp::api::RoomVersion& room_version);

  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const noexcept;
  [[nodiscard]] const std::string& hostname() const noexcept {
    return hostname_;
  }
  [[nodiscard]] pcp::HomeServer* homeserver() const noexcept { return hs_; }

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::unique_ptr<pcp::util::SystemClock> owned_clock_;
  pcp::util::Clock* clock_ = nullptr;
  std::string hostname_;
  std::string server_name_;

  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::state::StateGroupStore> state_store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;

  pcp::api::BaseAuth* auth_ = nullptr;
  pcp::api::AuthBlocking* auth_blocking_ = nullptr;
  pcp::api::RequestRatelimiter* common_request_ratelimiter_ = nullptr;
  std::unique_ptr<pcp::api::RatelimitStoreInterface> owned_ratelimit_store_;
  std::unique_ptr<pcp::api::Ratelimiter> creation_ratelimiter_;

  pcp::module_api::SpamCheckerModuleApiCallbacks* spam_checker_callbacks_ =
      nullptr;
  pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks*
      third_party_event_rules_ = nullptr;

  RoomEventCreationHandlerInterface* event_creation_handler_ = nullptr;
  RoomEventAuthHandlerInterface* event_auth_handler_ = nullptr;
  RoomDirectoryHandlerInterface* directory_handler_ = nullptr;
  RoomMemberHandler* room_member_handler_ = nullptr;
  pcp::replication::tcp::ReplicationDataHandler* replication_ = nullptr;
  pcp::events::EventContextStateStoreInterface* state_group_store_adapter_ =
      nullptr;
  pcp::HomeServer* hs_ = nullptr;

  std::map<std::string, RoomPresetConfig> presets_dict_;
  std::optional<std::map<std::string, pcp::Json>>
      default_power_level_content_override_;
  std::optional<std::string> server_notices_mxid_;

  pcp::util::caches::ResponseCache<std::pair<std::string, std::string>,
                                   std::string>
      upgrade_response_cache_;
};

// ============================================================================
// RoomContextHandler (перевод synapse/handlers/room.py:RoomContextHandler)
// ============================================================================

struct RoomContextHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  pcp::util::Clock* clock = nullptr;
  pcp::api::BaseAuth* auth = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  RoomRelationsHandlerInterface* relations_handler = nullptr;
  // Необязательный адаптер видимости; если nullptr, строится поверх DataStore.
  const pcp::VisibilityStorage* visibility_storage = nullptr;
  // Необязательный хук выборки событий вокруг event_id (если nullptr, выполняется SQL-запрос).
  std::function<RoomEventsAroundResult(const std::string& room_id,
                                       const std::string& event_id,
                                       std::int64_t before_limit,
                                       std::int64_t after_limit,
                                       const pcp::api::Filter* event_filter)>
      get_events_around;
  pcp::HomeServer* hs = nullptr;
};

class RoomContextHandler {
 public:
  explicit RoomContextHandler(RoomContextHandlerDeps deps);
  ~RoomContextHandler() = default;

  RoomContextHandler(const RoomContextHandler&) = delete;
  RoomContextHandler& operator=(const RoomContextHandler&) = delete;

  // Возвращает события до/после, состояние и токены пагинации вокруг event_id,
  // либо std::nullopt, если событие не найдено.
  [[nodiscard]] std::optional<EventContext> get_event_context(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      const std::string& event_id,
      std::int64_t limit,
      const pcp::api::Filter* event_filter,
      bool use_admin_priviledge = false);

  [[nodiscard]] pcp::HomeServer* homeserver() const noexcept { return hs_; }

 private:
  const pcp::config::HomeServerConfig* config_ = nullptr;
  pcp::util::Clock* clock_ = nullptr;
  pcp::api::BaseAuth* auth_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  RoomRelationsHandlerInterface* relations_handler_ = nullptr;
  const pcp::VisibilityStorage* visibility_storage_ = nullptr;
  std::function<RoomEventsAroundResult(const std::string&,
                                       const std::string&,
                                       std::int64_t,
                                       std::int64_t,
                                       const pcp::api::Filter*)>
      get_events_around_;
  pcp::HomeServer* hs_ = nullptr;
};

// ============================================================================
// TimestampLookupHandler (перевод synapse/handlers/room.py:TimestampLookupHandler)
// ============================================================================

struct TimestampLookupHandlerDeps {
  std::shared_ptr<pcp::storage::main::DataStore> store;
  pcp::state::StateHandler* state_handler = nullptr;
  pcp::federation::FederationClient* federation_client = nullptr;
  RoomFederationEventHandlerInterface* federation_event_handler = nullptr;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers;
  pcp::HomeServer* hs = nullptr;
};

class TimestampLookupHandler {
 public:
  explicit TimestampLookupHandler(TimestampLookupHandlerDeps deps);
  ~TimestampLookupHandler() = default;

  TimestampLookupHandler(const TimestampLookupHandler&) = delete;
  TimestampLookupHandler& operator=(const TimestampLookupHandler&) = delete;

  // Находит ближайшее к timestamp событие в направлении direction.
  // При отсутствии локального события или примыкании к разрыву истории (gap)
  // опрашивает удалённые homeserver-ы комнаты по федерации и дозагружает событие.
  // Возвращает пару (event_id, origin_server_ts); при неудаче бросает SynapseError(404).
  [[nodiscard]] std::pair<std::string, std::int64_t> get_event_for_timestamp(
      const pcp::types::Requester& requester,
      const std::string& room_id,
      std::int64_t timestamp,
      pcp::api::Direction direction);

  [[nodiscard]] pcp::state::StateHandler* state_handler() const noexcept {
    return state_handler_;
  }
  [[nodiscard]] pcp::HomeServer* homeserver() const noexcept { return hs_; }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  pcp::state::StateHandler* state_handler_ = nullptr;
  pcp::federation::FederationClient* federation_client_ = nullptr;
  RoomFederationEventHandlerInterface* federation_event_handler_ = nullptr;
  std::shared_ptr<pcp::storage::controllers::StorageControllers>
      storage_controllers_;
  pcp::HomeServer* hs_ = nullptr;
};

// ============================================================================
// RoomEventSource (реэкспорт реализации из pcp/streams/events.hpp)
// ============================================================================

using RoomEventSource = pcp::streams::RoomEventSource;

// ============================================================================
// RoomShutdownHandler (перевод synapse/handlers/room.py:RoomShutdownHandler)
// ============================================================================

struct RoomShutdownHandlerDeps {
  const pcp::config::HomeServerConfig* config = nullptr;
  std::string hostname;
  RoomMemberHandler* room_member_handler = nullptr;
  RoomCreationHandler* room_creation_handler = nullptr;
  pcp::replication::tcp::ReplicationDataHandler* replication = nullptr;
  pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks* third_party_rules =
      nullptr;
  RoomEventCreationHandlerInterface* event_creation_handler = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store;
  pcp::HomeServer* hs = nullptr;
};

class RoomShutdownHandler {
 public:
  static constexpr std::string_view DEFAULT_MESSAGE =
      "Sharing illegal content on this server is not permitted and rooms in"
      " violation will be blocked.";
  static constexpr std::string_view DEFAULT_ROOM_NAME =
      "Content Violation Notification";

  using UpdateResultCallback =
      std::function<void(const pcp::types::ShutdownRoomResponse&)>;

  explicit RoomShutdownHandler(RoomShutdownHandlerDeps deps);
  ~RoomShutdownHandler() = default;

  RoomShutdownHandler(const RoomShutdownHandler&) = delete;
  RoomShutdownHandler& operator=(const RoomShutdownHandler&) = delete;

  // Закрывает комнату: при необходимости блокирует её, создаёт комнату-уведомление,
  // выводит всех локальных пользователей, вызывает forget, переводит их в новую
  // комнату, отправляет уведомление и переносит локальные псевдонимы.
  [[nodiscard]] pcp::types::ShutdownRoomResponse shutdown_room(
      const std::string& room_id,
      const pcp::types::ShutdownRoomParams& params,
      std::optional<pcp::types::ShutdownRoomResponse> result = std::nullopt,
      UpdateResultCallback update_result_fct = {});

  [[nodiscard]] pcp::HomeServer* homeserver() const noexcept { return hs_; }

 private:
  [[nodiscard]] bool is_mine_id(std::string_view entity_id) const noexcept;

  const pcp::config::HomeServerConfig* config_ = nullptr;
  std::string hostname_;
  RoomMemberHandler* room_member_handler_ = nullptr;
  RoomCreationHandler* room_creation_handler_ = nullptr;
  pcp::replication::tcp::ReplicationDataHandler* replication_ = nullptr;
  pcp::module_api::ThirdPartyEventRulesModuleApiCallbacks* third_party_rules_ =
      nullptr;
  RoomEventCreationHandlerInterface* event_creation_handler_ = nullptr;
  std::shared_ptr<pcp::storage::main::DataStore> store_;
  pcp::HomeServer* hs_ = nullptr;
};

}  // namespace pcp::handlers
