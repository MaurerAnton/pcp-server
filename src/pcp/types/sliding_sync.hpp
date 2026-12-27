#pragma once

// Типы обработчика Sliding Sync (MSC3575 / MSC4186 / MSC3884 / MSC3885 /
// MSC3959 / MSC3960 / MSC3961 / MSC4262 / MSC4308 / MSC4354 / MSC4480)
// (перевод synapse/types/handlers/sliding_sync.py из Matrix Synapse v1.167.1).

#include "pcp/pch.hpp"

#include "pcp/api/constants.hpp"
#include "pcp/types/rest_types.hpp"
#include "pcp/types/types.hpp"
#include "pcp/util/clock.hpp"
#include "pcp/util/duration.hpp"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <ostream>
#include <set>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::types {

// Интервал обновления метки времени last_seen_ts для лениво загруженных участников (1 час).
inline constexpr pcp::util::Duration LAZY_MEMBERS_UPDATE_INTERVAL =
    pcp::util::Duration::from_hours(1);

// Конфигурация запроса Sliding Sync для обработчика (расширяет SlidingSyncBody
// полями user и requester).
struct SlidingSyncConfig : SlidingSyncBody {
  UserID user;
  Requester requester;

  [[nodiscard]] static SlidingSyncConfig from_body(
      UserID user_in, Requester requester_in, SlidingSyncBody body);

  [[nodiscard]] bool operator==(const SlidingSyncConfig& other) const = default;
};

// Типы операций над скользящим окном списка комнат (Sliding Sync window ops).
enum class OperationType : std::uint8_t {
  SYNC,
  INSERT,
  DELETE,
  INVALIDATE,
};

[[nodiscard]] std::string_view operation_type_to_string(
    OperationType op) noexcept;
[[nodiscard]] std::optional<OperationType> operation_type_from_string(
    std::string_view value) noexcept;

void to_json(pcp::Json& j, OperationType op);
void from_json(const pcp::Json& j, OperationType& op);

// Результат обработки запроса Sliding Sync, готовый к сериализации в JSON-ответ.
struct SlidingSyncResult {
  // Данные одной комнаты в ответе Sliding Sync.
  struct RoomResult {
    // Усечённые сведения об участнике (hero), используемом для вычисления имени комнаты.
    struct StrippedHero {
      std::string user_id;
      std::optional<std::string> display_name;
      std::optional<std::string> avatar_url;

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static StrippedHero from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(const StrippedHero& other) const = default;
    };

    std::optional<std::string> name;
    std::optional<std::string> avatar;
    std::optional<std::vector<StrippedHero>> heroes;
    bool is_dm = false;
    bool initial = false;
    bool unstable_expanded_timeline = false;
    // Пусто для комнат invite/knock со stripped_state.
    std::vector<pcp::Json> required_state;
    // Пусто для комнат invite/knock со stripped_state.
    std::vector<pcp::Json> timeline_events;
    std::optional<std::map<std::string, pcp::Json>> bundled_aggregations;
    // Sticky-события комнаты (MSC4354 / MSC4480); не учитываются в operator bool().
    std::optional<std::vector<pcp::Json>> sticky_events;
    // Усечённые события состояния (invite/knock).
    std::vector<JsonDict> stripped_state;
    std::optional<StreamToken> prev_batch;
    std::optional<bool> limited;
    std::optional<std::int64_t> num_live;
    std::optional<std::int64_t> bump_stamp;
    std::optional<std::int64_t> joined_count;
    std::optional<std::int64_t> invited_count;
    std::int64_t notification_count = 0;
    std::int64_t highlight_count = 0;

    // Возвращает true, если по комнате есть немедленные обновления для клиента.
    // Поле sticky_events намеренно не учитывается (см. SlidingSyncResult.RoomResult.__bool__).
    [[nodiscard]] explicit operator bool() const noexcept;

    [[nodiscard]] pcp::Json to_json(const InstanceMapResolver& resolver) const;
    [[nodiscard]] pcp::Json to_json() const;

    [[nodiscard]] bool operator==(const RoomResult& other) const = default;
  };

  // Результат по одному списку комнат (SlidingWindowList).
  struct SlidingWindowList {
    struct Operation {
      OperationType op = OperationType::SYNC;
      std::pair<std::int64_t, std::int64_t> range{0, 0};
      std::vector<std::string> room_ids;

      [[nodiscard]] pcp::Json to_json() const;
      [[nodiscard]] static Operation from_json(const pcp::Json& j);

      [[nodiscard]] bool operator==(const Operation& other) const = default;
    };

    std::int64_t count = 0;
    std::vector<Operation> ops;

    [[nodiscard]] pcp::Json to_json() const;
    [[nodiscard]] static SlidingWindowList from_json(const pcp::Json& j);

    [[nodiscard]] bool operator==(const SlidingWindowList& other) const = default;
  };

  // Ответы расширений Sliding Sync.
  struct Extensions {
    // Расширение to-device (MSC3885).
    struct ToDeviceExtension {
      std::string next_batch;
      std::vector<JsonMapping> events;

      [[nodiscard]] explicit operator bool() const noexcept {
        return !events.empty();
      }
      [[nodiscard]] pcp::Json to_json() const;

      [[nodiscard]] bool operator==(
          const ToDeviceExtension& other) const = default;
    };

    // Расширение E2EE (MSC3884).
    struct E2eeExtension {
      std::optional<DeviceListUpdates> device_list_updates;
      std::map<std::string, std::int64_t> device_one_time_keys_count;
      std::vector<std::string> device_unused_fallback_key_types;

      // Поля device_one_time_keys_count и device_unused_fallback_key_types
      // намеренно не влияют на немедленное пробуждение sync (как в Synapse).
      [[nodiscard]] explicit operator bool() const noexcept {
        return device_list_updates.has_value() &&
               static_cast<bool>(*device_list_updates);
      }
      [[nodiscard]] pcp::Json to_json() const;

      [[nodiscard]] bool operator==(const E2eeExtension& other) const = default;
    };

    // Расширение account_data (MSC3959 / MSC4548).
    struct AccountDataExtension {
      std::map<std::string, JsonMapping> global_account_data_map;
      std::map<std::string, std::map<std::string, JsonMapping>>
          account_data_by_room_map;

      [[nodiscard]] explicit operator bool() const noexcept {
        return !global_account_data_map.empty() ||
               !account_data_by_room_map.empty();
      }
      [[nodiscard]] pcp::Json to_json() const;

      [[nodiscard]] bool operator==(
          const AccountDataExtension& other) const = default;
    };

    // Расширение receipts (MSC3960 / MSC4551).
    struct ReceiptsExtension {
      std::map<std::string, JsonMapping> room_id_to_receipt_map;

      [[nodiscard]] explicit operator bool() const noexcept {
        return !room_id_to_receipt_map.empty();
      }
      [[nodiscard]] pcp::Json to_json() const;

      [[nodiscard]] bool operator==(
          const ReceiptsExtension& other) const = default;
    };

    // Расширение typing (MSC3961 / MSC4508).
    struct TypingExtension {
      std::map<std::string, JsonMapping> room_id_to_typing_map;

      [[nodiscard]] explicit operator bool() const noexcept {
        return !room_id_to_typing_map.empty();
      }
      [[nodiscard]] pcp::Json to_json() const;

      [[nodiscard]] bool operator==(const TypingExtension& other) const = default;
    };

    // Расширение thread_subscriptions (MSC4308).
    struct ThreadSubscriptionsExtension {
      struct ThreadSubscription {
        std::optional<bool> automatic;
        std::int64_t bump_stamp = 0;

        [[nodiscard]] pcp::Json to_json() const;

        [[nodiscard]] bool operator==(
            const ThreadSubscription& other) const = default;
      };

      struct ThreadUnsubscription {
        std::int64_t bump_stamp = 0;

        [[nodiscard]] pcp::Json to_json() const;

        [[nodiscard]] bool operator==(
            const ThreadUnsubscription& other) const = default;
      };

      std::optional<std::map<std::string, std::map<std::string, ThreadSubscription>>>
          subscribed;
      std::optional<
          std::map<std::string, std::map<std::string, ThreadUnsubscription>>>
          unsubscribed;
      std::optional<ThreadSubscriptionsToken> prev_batch;

      [[nodiscard]] explicit operator bool() const noexcept;
      [[nodiscard]] pcp::Json to_json() const;

      [[nodiscard]] bool operator==(
          const ThreadSubscriptionsExtension& other) const = default;
    };

    // Расширение sticky_events (MSC4354 / MSC4480).
    struct StickyEventsExtension {
      std::map<std::string, std::vector<pcp::Json>> room_id_to_sticky_events;

      [[nodiscard]] explicit operator bool() const noexcept {
        return !room_id_to_sticky_events.empty();
      }

      // Сериализует sticky-события, исключая те, что уже попали в timeline комнаты.
      [[nodiscard]] pcp::Json to_json(
          const std::map<std::string, RoomResult>& ref_rooms = {}) const;

      [[nodiscard]] bool operator==(
          const StickyEventsExtension& other) const = default;
    };

    // Расширение profiles (MSC4262).
    struct ProfilesExtension {
      std::map<std::string, std::optional<JsonMapping>> users;

      [[nodiscard]] explicit operator bool() const noexcept {
        return !users.empty();
      }
      [[nodiscard]] pcp::Json to_json() const;

      [[nodiscard]] bool operator==(
          const ProfilesExtension& other) const = default;
    };

    std::optional<ToDeviceExtension> to_device;
    std::optional<E2eeExtension> e2ee;
    std::optional<AccountDataExtension> account_data;
    std::optional<ReceiptsExtension> receipts;
    std::optional<TypingExtension> typing;
    std::optional<ThreadSubscriptionsExtension> thread_subscriptions;
    std::optional<StickyEventsExtension> sticky_events;
    std::optional<ProfilesExtension> profiles;

    [[nodiscard]] explicit operator bool() const noexcept;
    [[nodiscard]] pcp::Json to_json(
        const std::map<std::string, RoomResult>& ref_rooms = {}) const;

    [[nodiscard]] bool operator==(const Extensions& other) const = default;
  };

  SlidingSyncStreamToken next_pos;
  std::map<std::string, SlidingWindowList> lists;
  std::map<std::string, RoomResult> rooms;
  Extensions extensions;

  // Возвращает true, если есть хотя бы одна комната с обновлениями или обновления в расширениях.
  // Поле lists намеренно не учитывается.
  [[nodiscard]] explicit operator bool() const noexcept;

  // Создаёт пустой результат с указанной позицией next_pos.
  [[nodiscard]] static SlidingSyncResult empty(SlidingSyncStreamToken next_pos);

  // Сериализует ответ Sliding Sync в JSON-формат MSC3575 / MSC4186.
  [[nodiscard]] pcp::Json to_json(const InstanceMapResolver& resolver) const;
  [[nodiscard]] pcp::Json to_json() const;

  [[nodiscard]] bool operator==(const SlidingSyncResult& other) const = default;
};

// Специальные значения в кортежах (type, state_key) поля required_state.
struct StateValues {
  static constexpr std::string_view WILDCARD = "*";
  static constexpr std::string_view LAZY = "$LAZY";
  static constexpr std::string_view ME = "$ME";
};

// Конфигурация выборки данных по отдельной комнате в рамках Sliding Sync.
struct RoomSyncConfig {
  std::int64_t timeline_limit = 0;
  std::map<std::string, std::set<std::string>> required_state_map;
  // Не сохраняется в per-connection state и не учитывается в requests_more_than().
  bool sticky_events = false;

  // Строит канонизированную RoomSyncConfig с дедупликацией wildcard из CommonRoomParameters.
  [[nodiscard]] static RoomSyncConfig from_room_config(
      const SlidingSyncBody::CommonRoomParameters& room_params,
      bool sticky_events = false);

  // Объединяет две конфигурации (максимум timeline_limit + объединение required_state_map).
  [[nodiscard]] RoomSyncConfig combine_room_sync_config(
      const RoomSyncConfig& other_room_sync_config) const;

  // Возвращает true, если self запрашивает больший timeline_limit или новые required_state
  // по сравнению с other_room_sync_config (sticky_events игнорируется).
  [[nodiscard]] bool requests_more_than(
      const RoomSyncConfig& other_room_sync_config) const;

  // Проверяет, нужно ли ожидать полного состояния комнаты (await_full_state).
  [[nodiscard]] bool must_await_full_state(
      const std::function<bool(std::string_view)>& is_mine_id) const;

  [[nodiscard]] pcp::Json to_json() const;
  [[nodiscard]] static RoomSyncConfig from_json(const pcp::Json& j);

  [[nodiscard]] bool operator==(const RoomSyncConfig& other) const = default;
};

void to_json(pcp::Json& j, const RoomSyncConfig& cfg);
void from_json(const pcp::Json& j, RoomSyncConfig& cfg);

// ============================================================================
// Состояние соединения Sliding Sync (PerConnectionState / RoomStatusMap)
// ============================================================================

// Флаг состояния отправки комнаты по соединению Sliding Sync.
enum class HaveSentRoomFlag : std::uint8_t {
  NEVER,
  PREVIOUSLY,
  LIVE,
};

[[nodiscard]] std::string_view have_sent_room_flag_to_string(
    HaveSentRoomFlag flag) noexcept;
[[nodiscard]] std::optional<HaveSentRoomFlag> have_sent_room_flag_from_string(
    std::string_view value) noexcept;

void to_json(pcp::Json& j, HaveSentRoomFlag flag);
void from_json(const pcp::Json& j, HaveSentRoomFlag& flag);

// Состояние отправки конкретного потока комнаты с опциональным токеном last_token.
template <typename T>
struct HaveSentRoom {
  HaveSentRoomFlag status = HaveSentRoomFlag::NEVER;
  std::optional<T> last_token;

  HaveSentRoom() = default;
  HaveSentRoom(HaveSentRoomFlag status_in, std::optional<T> token_in)
      : status(status_in), last_token(std::move(token_in)) {}

  [[nodiscard]] static HaveSentRoom<T> live() {
    return HaveSentRoom<T>(HaveSentRoomFlag::LIVE, std::nullopt);
  }

  [[nodiscard]] static HaveSentRoom<T> previously(T token) {
    return HaveSentRoom<T>(HaveSentRoomFlag::PREVIOUSLY, std::move(token));
  }

  [[nodiscard]] static const HaveSentRoom<T>& never() noexcept {
    static const HaveSentRoom<T> kNever(HaveSentRoomFlag::NEVER, std::nullopt);
    return kNever;
  }

  [[nodiscard]] bool operator==(const HaveSentRoom<T>& other) const = default;
};

template <typename T>
class MutableRoomStatusMap;

// Неизменяемая карта статусов комнат для одного потока (events / receipts / account_data / sticky).
template <typename T>
class RoomStatusMap {
 public:
  using MapType = std::map<std::string, HaveSentRoom<T>>;

  RoomStatusMap() = default;
  explicit RoomStatusMap(MapType statuses) : statuses_(std::move(statuses)) {}

  [[nodiscard]] HaveSentRoom<T> have_sent_room(std::string_view room_id) const {
    const auto it = statuses_.find(std::string(room_id));
    if (it != statuses_.end()) {
      return it->second;
    }
    return HaveSentRoom<T>::never();
  }

  [[nodiscard]] MutableRoomStatusMap<T> get_mutable() const;

  [[nodiscard]] RoomStatusMap<T> copy() const {
    return RoomStatusMap<T>(statuses_);
  }

  [[nodiscard]] const MapType& statuses() const noexcept { return statuses_; }
  [[nodiscard]] std::size_t size() const noexcept { return statuses_.size(); }
  [[nodiscard]] bool empty() const noexcept { return statuses_.empty(); }

  [[nodiscard]] bool operator==(const RoomStatusMap<T>& other) const = default;

 private:
  MapType statuses_;
};

// Изменяемая обёртка над RoomStatusMap с раздельным хранением дельты обновлений
// (аналог ChainMap({}, statuses) в MutableRoomStatusMap из Synapse).
template <typename T>
class MutableRoomStatusMap {
 public:
  using MapType = std::map<std::string, HaveSentRoom<T>>;

  MutableRoomStatusMap() = default;
  explicit MutableRoomStatusMap(MapType base_statuses)
      : base_(std::move(base_statuses)) {}

  [[nodiscard]] HaveSentRoom<T> have_sent_room(std::string_view room_id) const {
    const std::string key(room_id);
    if (auto it = updates_.find(key); it != updates_.end()) {
      return it->second;
    }
    if (auto it = base_.find(key); it != base_.end()) {
      return it->second;
    }
    return HaveSentRoom<T>::never();
  }

  // Возвращает только изменённые записи в текущем запросе.
  [[nodiscard]] const MapType& get_updates() const noexcept { return updates_; }

  // Помечает комнаты как отправленные в ответе (перевод в LIVE, если ещё не LIVE).
  void record_sent_rooms(const StrCollection& room_ids) {
    for (const auto& room_id : room_ids) {
      if (have_sent_room(room_id).status == HaveSentRoomFlag::LIVE) {
        continue;
      }
      updates_[room_id] = HaveSentRoom<T>::live();
    }
  }

  void record_sent_rooms(const std::set<std::string>& room_ids) {
    for (const auto& room_id : room_ids) {
      if (have_sent_room(room_id).status == HaveSentRoomFlag::LIVE) {
        continue;
      }
      updates_[room_id] = HaveSentRoom<T>::live();
    }
  }

  // Помечает комнаты как частично отправленные до last_token (используется для sticky events).
  void record_partially_sent_rooms(
      const StrCollection& room_ids, const T& last_token) {
    for (const auto& room_id : room_ids) {
      updates_[room_id] = HaveSentRoom<T>::previously(last_token);
    }
  }

  void record_partially_sent_rooms(
      const std::set<std::string>& room_ids, const T& last_token) {
    for (const auto& room_id : room_ids) {
      updates_[room_id] = HaveSentRoom<T>::previously(last_token);
    }
  }

  // Помечает комнаты с обновлениями, которые не попали в текущий ответ:
  // только LIVE -> PREVIOUSLY(from_token); PREVIOUSLY и NEVER остаются без изменений.
  void record_unsent_rooms(
      const StrCollection& room_ids, const T& from_token) {
    for (const auto& room_id : room_ids) {
      if (have_sent_room(room_id).status != HaveSentRoomFlag::LIVE) {
        continue;
      }
      updates_[room_id] = HaveSentRoom<T>::previously(from_token);
    }
  }

  void record_unsent_rooms(
      const std::set<std::string>& room_ids, const T& from_token) {
    for (const auto& room_id : room_ids) {
      if (have_sent_room(room_id).status != HaveSentRoomFlag::LIVE) {
        continue;
      }
      updates_[room_id] = HaveSentRoom<T>::previously(from_token);
    }
  }

  // Сводит base_ и updates_ в новую неизменяемую карту RoomStatusMap<T>.
  [[nodiscard]] RoomStatusMap<T> copy() const {
    MapType merged = base_;
    for (const auto& [k, v] : updates_) {
      merged[k] = v;
    }
    return RoomStatusMap<T>(std::move(merged));
  }

  [[nodiscard]] std::size_t size() const {
    std::size_t count = base_.size();
    for (const auto& [k, v] : updates_) {
      (void)v;
      if (!base_.contains(k)) {
        ++count;
      }
    }
    return count;
  }

  [[nodiscard]] bool empty() const noexcept {
    return base_.empty() && updates_.empty();
  }

 private:
  MapType base_;
  MapType updates_;
};

template <typename T>
MutableRoomStatusMap<T> RoomStatusMap<T>::get_mutable() const {
  return MutableRoomStatusMap<T>(statuses_);
}

// Изменения лениво загруженных членств комнаты (RoomLazyMembershipChanges).
struct RoomLazyMembershipChanges {
  // user_id -> время последнего показа (мс) или nullopt, если отправлен впервые.
  std::map<std::string, std::optional<std::int64_t>>
      returned_user_id_to_last_seen_ts_map;
  // Множество user_id, чьё последнее членство не было отправлено клиенту.
  std::set<std::string> invalidated_user_ids;

  [[nodiscard]] StrCollection get_returned_user_ids_to_update(
      const pcp::util::Clock& clock) const;
  [[nodiscard]] StrCollection get_returned_user_ids_to_update(
      std::int64_t now_ms) const;

  [[nodiscard]] bool has_updates(const pcp::util::Clock& clock) const;
  [[nodiscard]] bool has_updates(std::int64_t now_ms) const;

  [[nodiscard]] bool operator==(
      const RoomLazyMembershipChanges& other) const = default;
};

struct MutablePerConnectionState;

// Неизменяемый снимок состояния соединения Sliding Sync (PerConnectionState).
struct PerConnectionState {
  std::optional<std::int64_t> last_used_ts;

  RoomStatusMap<RoomStreamToken> rooms;
  RoomStatusMap<MultiWriterStreamToken> receipts;
  RoomStatusMap<std::int64_t> account_data;
  RoomStatusMap<MultiWriterStreamToken> sticky_events;

  std::map<std::string, RoomSyncConfig> room_configs;

  [[nodiscard]] MutablePerConnectionState get_mutable() const;
  [[nodiscard]] PerConnectionState copy() const;
  [[nodiscard]] std::size_t size() const noexcept;

  [[nodiscard]] bool operator==(const PerConnectionState& other) const = default;
};

// Изменяемая версия PerConnectionState для накопления обновлений в рамках одного запроса.
struct MutablePerConnectionState {
  std::optional<std::int64_t> last_used_ts;

  MutableRoomStatusMap<RoomStreamToken> rooms;
  MutableRoomStatusMap<MultiWriterStreamToken> receipts;
  MutableRoomStatusMap<std::int64_t> account_data;
  MutableRoomStatusMap<MultiWriterStreamToken> sticky_events;

  // Базовые и обновлённые конфигурации комнат (аналог ChainMap({}, room_configs)).
  std::map<std::string, RoomSyncConfig> base_room_configs;
  std::map<std::string, RoomSyncConfig> room_config_updates;

  // Карта room_id -> изменения лениво загруженных членств.
  std::map<std::string, RoomLazyMembershipChanges> room_lazy_membership;

  [[nodiscard]] std::optional<RoomSyncConfig> get_room_config(
      std::string_view room_id) const;
  void set_room_config(std::string room_id, RoomSyncConfig config);

  [[nodiscard]] const std::map<std::string, RoomSyncConfig>&
  get_room_config_updates() const noexcept {
    return room_config_updates;
  }

  [[nodiscard]] std::map<std::string, RoomSyncConfig>
  flattened_room_configs() const;

  [[nodiscard]] bool has_updates(const pcp::util::Clock& clock) const;
  [[nodiscard]] bool has_updates(std::int64_t now_ms) const;

  [[nodiscard]] PerConnectionState copy() const;
  [[nodiscard]] std::size_t size() const;
};

}  // namespace pcp::types
