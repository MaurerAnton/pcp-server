// Реализация обработчика Matrix Sync v2 (/sync) PCP Server.
// Полный перевод synapse/handlers/sync.py (4399 строк)
// Matrix Synapse v1.167.1 в C++23.
//
// ВАЖНО: данная единица трансляции включает pcp/storage/databases/main/stream.hpp
// и намеренно НЕ включает main/state.hpp, controllers.hpp или server_notices.hpp
// во избежание конфликта объявлений filter_results_by_stream (см. мост в
// pcp::handlers::detail, реализованный в initial_sync.cpp).

#include "pcp/handlers/sync.hpp"

#include "pcp/api/errors.hpp"
#include "pcp/api/room_versions.hpp"
#include "pcp/events/internal_metadata.hpp"
#include "pcp/logging/context.hpp"
#include "pcp/logging/logger.hpp"
#include "pcp/logging/opentracing.hpp"
#include "pcp/push/base_rules.hpp"
#include "pcp/push/evaluator.hpp"
#include "pcp/storage/databases/main/account_data.hpp"
#include "pcp/storage/databases/main/admin_misc_stores.hpp"
#include "pcp/storage/databases/main/appservice_ips_lock.hpp"
#include "pcp/storage/databases/main/datastore.hpp"
#include "pcp/storage/databases/main/deviceinbox.hpp"
#include "pcp/storage/databases/main/devices.hpp"
#include "pcp/storage/databases/main/end_to_end_keys.hpp"
#include "pcp/storage/databases/main/event_push_actions.hpp"
#include "pcp/storage/databases/main/events_worker.hpp"
#include "pcp/storage/databases/main/msc_stores.hpp"
#include "pcp/storage/databases/main/profile_filtering_tags.hpp"
#include "pcp/storage/databases/main/push_rule_pusher.hpp"
#include "pcp/storage/databases/main/receipts_presence.hpp"
#include "pcp/storage/databases/main/relations.hpp"
#include "pcp/storage/databases/main/room.hpp"
#include "pcp/storage/databases/main/roommember.hpp"
#include "pcp/storage/databases/main/stream.hpp"
#include "pcp/util/async_helpers.hpp"
#include "pcp/util/canonical_json.hpp"
#include "pcp/util/runtime_helpers.hpp"
#include "pcp/visibility.hpp"

#include <openssl/rand.h>

#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <exception>
#include <iterator>
#include <map>
#include <set>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

namespace pcp::handlers {

namespace {

// Тег комнат системных уведомлений сервера (совпадает с SERVER_NOTICE_ROOM_TAG
// из pcp/server_notices/server_notices.hpp без включения controllers.hpp).
inline constexpr std::string_view kServerNoticeRoomTag = "m.server_notice";

std::shared_ptr<pcp::logging::Logger> sync_logger() {
  static auto logger = pcp::logging::get_logger("synapse.handlers.sync");
  return logger;
}

// Проверяет «истинность» произвольного JSON-значения в стиле Python.
[[nodiscard]] bool is_json_truthy(const pcp::Json& value) noexcept {
  if (value.is_null()) {
    return false;
  }
  if (value.is_boolean()) {
    return value.get<bool>();
  }
  if (value.is_number_integer()) {
    return value.get<std::int64_t>() != 0;
  }
  if (value.is_number_unsigned()) {
    return value.get<std::uint64_t>() != 0;
  }
  if (value.is_number_float()) {
    return value.get<double>() != 0.0;
  }
  if (value.is_string()) {
    return !value.get_ref<const std::string&>().empty();
  }
  if (value.is_array() || value.is_object()) {
    return !value.empty();
  }
  return false;
}

// ============================================================================
// RFC 7693 keyed BLAKE2b (16-байтовый дайджест с 32-байтовым ключом)
// Совпадает побитово с Python hashlib.blake2b(data, key=key32, digest_size=16).
// ============================================================================

inline constexpr std::array<std::uint64_t, 8> kBlake2bIv = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL,
};

inline constexpr std::array<std::array<std::uint8_t, 16>, 12> kBlake2bSigma = {{
    {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}},
    {{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}},
    {{11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4}},
    {{7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8}},
    {{9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13}},
    {{2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9}},
    {{12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11}},
    {{13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10}},
    {{6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5}},
    {{10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0}},
    {{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}},
    {{14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}},
}};

inline std::uint64_t load_le64(const std::uint8_t* p) noexcept {
  return static_cast<std::uint64_t>(p[0]) |
         (static_cast<std::uint64_t>(p[1]) << 8U) |
         (static_cast<std::uint64_t>(p[2]) << 16U) |
         (static_cast<std::uint64_t>(p[3]) << 24U) |
         (static_cast<std::uint64_t>(p[4]) << 32U) |
         (static_cast<std::uint64_t>(p[5]) << 40U) |
         (static_cast<std::uint64_t>(p[6]) << 48U) |
         (static_cast<std::uint64_t>(p[7]) << 56U);
}

inline void store_le64(std::uint8_t* p, std::uint64_t v) noexcept {
  p[0] = static_cast<std::uint8_t>(v & 0xffU);
  p[1] = static_cast<std::uint8_t>((v >> 8U) & 0xffU);
  p[2] = static_cast<std::uint8_t>((v >> 16U) & 0xffU);
  p[3] = static_cast<std::uint8_t>((v >> 24U) & 0xffU);
  p[4] = static_cast<std::uint8_t>((v >> 32U) & 0xffU);
  p[5] = static_cast<std::uint8_t>((v >> 40U) & 0xffU);
  p[6] = static_cast<std::uint8_t>((v >> 48U) & 0xffU);
  p[7] = static_cast<std::uint8_t>((v >> 56U) & 0xffU);
}

inline void blake2b_g(std::array<std::uint64_t, 16>& v,
                      std::size_t a,
                      std::size_t b,
                      std::size_t c,
                      std::size_t d,
                      std::uint64_t x,
                      std::uint64_t y) noexcept {
  v[a] = v[a] + v[b] + x;
  v[d] = std::rotr(v[d] ^ v[a], 32);
  v[c] = v[c] + v[d];
  v[b] = std::rotr(v[b] ^ v[c], 24);
  v[a] = v[a] + v[b] + y;
  v[d] = std::rotr(v[d] ^ v[a], 16);
  v[c] = v[c] + v[d];
  v[b] = std::rotr(v[b] ^ v[c], 63);
}

void blake2b_compress(std::array<std::uint64_t, 8>& h,
                      const std::uint8_t block[128],
                      std::uint64_t t_low,
                      std::uint64_t t_high,
                      bool is_last) noexcept {
  std::array<std::uint64_t, 16> m{};
  for (std::size_t i = 0; i < 16; ++i) {
    m[i] = load_le64(block + i * 8U);
  }

  std::array<std::uint64_t, 16> v{};
  for (std::size_t i = 0; i < 8; ++i) {
    v[i] = h[i];
    v[i + 8] = kBlake2bIv[i];
  }
  v[12] ^= t_low;
  v[13] ^= t_high;
  if (is_last) {
    v[14] = ~v[14];
  }

  for (std::size_t round = 0; round < 12; ++round) {
    const auto& s = kBlake2bSigma[round];
    blake2b_g(v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
    blake2b_g(v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
    blake2b_g(v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
    blake2b_g(v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
    blake2b_g(v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
    blake2b_g(v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
    blake2b_g(v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
    blake2b_g(v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
  }

  for (std::size_t i = 0; i < 8; ++i) {
    h[i] ^= v[i] ^ v[i + 8];
  }
}

[[nodiscard]] ProfileFieldDigest blake2b_keyed_16(
    std::string_view message,
    const std::array<std::uint8_t, 32>& key) noexcept {
  std::array<std::uint64_t, 8> h = kBlake2bIv;
  // Параметр: fanout = 1, depth = 1, keylen = 32, outlen = 16.
  h[0] ^= 0x01010000ULL ^ (static_cast<std::uint64_t>(key.size()) << 8U) ^
          static_cast<std::uint64_t>(LAZY_LOADED_PROFILE_FIELDS_CACHE_DIGEST_SIZE);

  std::uint8_t buf[128]{};
  std::size_t buf_len = 0;
  std::uint64_t t_low = 0;
  std::uint64_t t_high = 0;

  auto add_counter = [&](std::size_t inc) noexcept {
    const std::uint64_t prev = t_low;
    t_low += static_cast<std::uint64_t>(inc);
    if (t_low < prev) {
      ++t_high;
    }
  };

  // Первый блок 128 байт заполняется ключом (32 байта) и нулевым дополнением.
  std::memcpy(buf, key.data(), key.size());
  buf_len = 128;

  const auto* data = reinterpret_cast<const std::uint8_t*>(message.data());
  std::size_t remaining = message.size();
  while (remaining > 0) {
    if (buf_len == 128) {
      add_counter(128);
      blake2b_compress(h, buf, t_low, t_high, false);
      buf_len = 0;
    }
    const std::size_t to_copy = std::min<std::size_t>(128 - buf_len, remaining);
    std::memcpy(buf + buf_len, data, to_copy);
    buf_len += to_copy;
    data += to_copy;
    remaining -= to_copy;
  }

  add_counter(buf_len);
  if (buf_len < 128) {
    std::memset(buf + buf_len, 0, 128 - buf_len);
  }
  blake2b_compress(h, buf, t_low, t_high, true);

  ProfileFieldDigest out{};
  store_le64(out.data(), h[0]);
  store_le64(out.data() + 8U, h[1]);
  return out;
}

// Преобразует EventPtr в легковесное представление для FilterCollection.
[[nodiscard]] pcp::api::FilterableEvent to_filterable_event(
    const pcp::events::EventPtr& ev) {
  pcp::api::FilterableEvent fe;
  fe.event_id = ev->event_id();
  fe.type = ev->type();
  fe.sender = ev->sender();
  fe.room_id = ev->room_id();
  fe.state_key = ev->state_key();
  fe.content = ev->content();
  if (const auto rel = ev->get_relation(); rel.has_value()) {
    fe.rel_type = rel->rel_type;
  }
  fe.is_room_event = true;
  return fe;
}

// Фильтрует вектор EventPtr через FilterCollection::filter_room_timeline.
[[nodiscard]] std::vector<pcp::events::EventPtr> filter_room_timeline_events(
    const pcp::api::FilterCollection& filter_collection,
    const std::vector<pcp::events::EventPtr>& events) {
  if (events.empty()) {
    return {};
  }
  std::vector<pcp::api::FilterableEvent> filterables;
  filterables.reserve(events.size());
  std::unordered_map<std::string, pcp::events::EventPtr> by_id;
  by_id.reserve(events.size());

  for (const auto& ev : events) {
    if (!ev) {
      continue;
    }
    filterables.push_back(to_filterable_event(ev));
    by_id.emplace(ev->event_id(), ev);
  }

  const auto kept = filter_collection.filter_room_timeline(filterables);
  std::vector<pcp::events::EventPtr> out;
  out.reserve(kept.size());
  for (const auto& fe : kept) {
    if (!fe.event_id.has_value()) {
      continue;
    }
    if (const auto it = by_id.find(*fe.event_id); it != by_id.end()) {
      out.push_back(it->second);
    }
  }
  return out;
}

// Фильтрует вектор EventPtr через FilterCollection::filter_room_state.
[[nodiscard]] std::vector<pcp::events::EventPtr> filter_room_state_events(
    const pcp::api::FilterCollection& filter_collection,
    const std::vector<pcp::events::EventPtr>& events) {
  if (events.empty()) {
    return {};
  }
  std::vector<pcp::api::FilterableEvent> filterables;
  filterables.reserve(events.size());
  std::unordered_map<std::string, pcp::events::EventPtr> by_id;
  by_id.reserve(events.size());

  for (const auto& ev : events) {
    if (!ev) {
      continue;
    }
    filterables.push_back(to_filterable_event(ev));
    by_id.emplace(ev->event_id(), ev);
  }

  const auto kept = filter_collection.filter_room_state(filterables);
  std::vector<pcp::events::EventPtr> out;
  out.reserve(kept.size());
  for (const auto& fe : kept) {
    if (!fe.event_id.has_value()) {
      continue;
    }
    if (const auto it = by_id.find(*fe.event_id); it != by_id.end()) {
      out.push_back(it->second);
    }
  }
  return out;
}

// Конвертирует pcp::FilteredEvent (visibility.hpp) в pcp::events::FilteredEvent.
[[nodiscard]] std::vector<pcp::events::FilteredEvent>
convert_visibility_filtered_events(
    std::vector<pcp::FilteredEvent>&& vis_events) {
  std::vector<pcp::events::FilteredEvent> out;
  out.reserve(vis_events.size());
  for (auto& item : vis_events) {
    out.emplace_back(std::move(item.event), std::move(item.membership));
  }
  return out;
}

// Встроенный адаптер DataStore к BundledAggregationsStoreInterface
// (используется, если внешний RelationsHandler не передан в SyncHandlerDeps).
class DataStoreBundledAggregationsStore final
    : public pcp::events::BundledAggregationsStoreInterface {
 public:
  explicit DataStoreBundledAggregationsStore(
      std::shared_ptr<pcp::storage::main::DataStore> store)
      : store_(std::move(store)) {}

  std::unordered_set<std::string> ignored_users(
      const std::string& user_id) override {
    if (!store_ || !store_->account_data) {
      return {};
    }
    const auto ignored = store_->account_data->ignored_users(user_id);
    return std::unordered_set<std::string>(ignored.begin(), ignored.end());
  }

  std::unordered_map<std::string, pcp::events::ThreadAggregation>
  get_threads_for_events(
      const std::unordered_map<std::string, pcp::events::EventPtr>&
          events_by_id,
      const std::unordered_map<std::string, std::string>& /*relations_by_id*/,
      const std::string& user_id,
      const std::unordered_set<std::string>& ignored) override {
    if (!store_ || !store_->relations || events_by_id.empty()) {
      return {};
    }

    std::vector<std::string> event_ids;
    event_ids.reserve(events_by_id.size());
    for (const auto& [eid, _] : events_by_id) {
      event_ids.push_back(eid);
    }

    const auto summaries = store_->relations->get_thread_summaries(event_ids);
    const auto participated =
        store_->relations->get_threads_participated(event_ids, user_id);

    std::map<std::pair<std::string, std::string>, std::int64_t> ignored_counts;
    if (!ignored.empty()) {
      const std::set<std::string> ignored_set(ignored.begin(), ignored.end());
      ignored_counts = store_->relations->get_threaded_messages_per_user(
          event_ids, ignored_set);
    }

    std::unordered_map<std::string, pcp::events::ThreadAggregation> out;
    for (const auto& [eid, summary_opt] : summaries) {
      if (!summary_opt.has_value() || !summary_opt->latest_event) {
        continue;
      }
      std::int64_t count = summary_opt->count;
      if (!ignored.empty()) {
        for (const auto& ignored_user : ignored) {
          if (const auto it = ignored_counts.find({eid, ignored_user});
              it != ignored_counts.end()) {
            count -= it->second;
          }
        }
      }
      if (count <= 0) {
        continue;
      }
      bool user_participated = false;
      if (const auto p_it = participated.find(eid); p_it != participated.end()) {
        user_participated = p_it->second;
      }
      out.emplace(eid, pcp::events::ThreadAggregation(summary_opt->latest_event,
                                                      count,
                                                      user_participated));
    }
    return out;
  }

  std::unordered_map<std::string, std::vector<pcp::events::EventPtr>>
  get_references_for_events(
      const std::vector<std::string>& event_ids,
      const std::unordered_set<std::string>& ignored) override {
    if (!store_ || !store_->relations || !store_->events_worker ||
        event_ids.empty()) {
      return {};
    }
    const auto raw_refs =
        store_->relations->get_references_for_events(event_ids);

    std::vector<std::string> ref_event_ids;
    for (const auto& [_, rels] : raw_refs) {
      for (const auto& rel : rels) {
        if (!ignored.contains(rel.sender)) {
          ref_event_ids.push_back(rel.event_id);
        }
      }
    }
    if (ref_event_ids.empty()) {
      return {};
    }

    const auto fetched = store_->events_worker->get_events(ref_event_ids);
    std::unordered_map<std::string, std::vector<pcp::events::EventPtr>> out;
    for (const auto& [parent_id, rels] : raw_refs) {
      std::vector<pcp::events::EventPtr> list;
      for (const auto& rel : rels) {
        if (ignored.contains(rel.sender)) {
          continue;
        }
        if (const auto it = fetched.find(rel.event_id);
            it != fetched.end() && it->second) {
          list.push_back(it->second);
        }
      }
      if (!list.empty()) {
        out.emplace(parent_id, std::move(list));
      }
    }
    return out;
  }

  std::unordered_map<std::string, pcp::events::EventPtr> get_applicable_edits(
      const std::vector<std::string>& event_ids) override {
    if (!store_ || !store_->relations || event_ids.empty()) {
      return {};
    }
    return store_->relations->get_applicable_edits(event_ids);
  }

 private:
  std::shared_ptr<pcp::storage::main::DataStore> store_;
};

}  // namespace

// ============================================================================
// Глобальные метрики и ключ процесса BLAKE2b (sync.py:109-139)
// ============================================================================

pcp::metrics::Counter& non_empty_sync_counter() {
  static pcp::metrics::Counter counter(
      "synapse_handlers_sync_nonempty_total",
      "Count of non empty sync responses. type is "
      "initial_sync/full_state_sync/incremental_sync. lazy_loaded indicates "
      "if lazy loaded members were enabled for that request.",
      pcp::metrics::LabelNames{
          "type",
          "lazy_loaded",
          std::string(pcp::metrics::SERVER_NAME_LABEL),
      });
  return counter;
}

const std::array<std::uint8_t, 32>&
lazy_loaded_profile_fields_cache_digest_key() {
  static const std::array<std::uint8_t, 32> key = []() {
    std::array<std::uint8_t, 32> buf{};
    if (RAND_bytes(buf.data(), static_cast<int>(buf.size())) != 1) {
      throw std::runtime_error(
          "Failed to generate random BLAKE2b key with OpenSSL RAND_bytes");
    }
    return buf;
  }();
  return key;
}

// ============================================================================
// Мостовые функции StreamWorkerStore и хэширование токенов (pcp::handlers::detail)
// ============================================================================

namespace detail {

std::pair<std::vector<pcp::events::EventPtr>, pcp::types::RoomStreamToken>
stream_get_recent_events_for_room(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::string& room_id,
    std::int64_t limit,
    const pcp::types::RoomStreamToken& end_token) {
  if (!store || !store->stream) {
    return {{}, end_token};
  }
  return store->stream->get_recent_events_for_room(room_id, limit, end_token);
}

pcp::types::PersistedEventPosition stream_get_position_for_event(
    const std::shared_ptr<pcp::storage::main::DataStore>& store,
    const std::string& event_id) {
  if (!store || !store->stream) {
    throw std::runtime_error("DataStore::stream is not initialized");
  }
  return store->stream->get_position_for_event(event_id);
}

std::size_t hash_room_stream_token(
    const pcp::types::RoomStreamToken& token) noexcept {
  std::size_t seed = std::hash<std::int64_t>{}(token.stream);
  if (token.topological.has_value()) {
    seed = pcp::util::caches::hash_combine(
        seed, std::hash<std::int64_t>{}(*token.topological));
  } else {
    seed = pcp::util::caches::hash_combine(seed, 0x9e3779b97f4a7c15ULL);
  }
  for (const auto& [inst, pos] : token.instance_map) {
    seed = pcp::util::caches::hash_combine(seed, std::hash<std::string>{}(inst));
    seed = pcp::util::caches::hash_combine(seed, std::hash<std::int64_t>{}(pos));
  }
  return seed;
}

std::size_t hash_multi_writer_stream_token(
    const pcp::types::MultiWriterStreamToken& token) noexcept {
  std::size_t seed = std::hash<std::int64_t>{}(token.stream);
  for (const auto& [inst, pos] : token.instance_map) {
    seed = pcp::util::caches::hash_combine(seed, std::hash<std::string>{}(inst));
    seed = pcp::util::caches::hash_combine(seed, std::hash<std::int64_t>{}(pos));
  }
  return seed;
}

std::size_t hash_stream_token(const pcp::types::StreamToken& token) noexcept {
  std::size_t seed = hash_room_stream_token(token.room_key);
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<std::int64_t>{}(token.presence_key));
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<std::int64_t>{}(token.typing_key));
  seed = pcp::util::caches::hash_combine(
      seed, hash_multi_writer_stream_token(token.receipt_key));
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<std::int64_t>{}(token.account_data_key));
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<std::int64_t>{}(token.push_rules_key));
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<std::int64_t>{}(token.to_device_key));
  seed = pcp::util::caches::hash_combine(
      seed, hash_multi_writer_stream_token(token.device_list_key));
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<std::int64_t>{}(token.groups_key));
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<std::int64_t>{}(token.un_partial_stated_rooms_key));
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<std::int64_t>{}(token.thread_subscriptions_key));
  seed = pcp::util::caches::hash_combine(
      seed, hash_multi_writer_stream_token(token.sticky_events_key));
  seed = pcp::util::caches::hash_combine(
      seed, hash_multi_writer_stream_token(token.quarantined_media_key));
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<std::int64_t>{}(token.profile_updates_key));
  return seed;
}

}  // namespace detail

std::size_t ProfileFieldDigestHash::operator()(
    const ProfileFieldDigest& digest) const noexcept {
  std::uint64_t lo = 0;
  std::uint64_t hi = 0;
  std::memcpy(&lo, digest.data(), sizeof(lo));
  std::memcpy(&hi, digest.data() + sizeof(lo), sizeof(hi));
  return pcp::util::caches::hash_combine(
      static_cast<std::size_t>(lo), static_cast<std::size_t>(hi));
}

// ============================================================================
// SyncRequestKey — вывод и хэширование
// ============================================================================

std::ostream& operator<<(std::ostream& os, const SyncRequestKey& key) {
  os << "(" << key.user_id << ", " << key.timeout << ", "
     << (key.since.has_value() ? *key.since : "None") << ", " << key.filter_id
     << ", " << (key.full_state ? "true" : "false") << ", "
     << (key.device_id.has_value() ? *key.device_id : "None") << ", "
     << (key.use_state_after ? "true" : "false") << ")";
  return os;
}

// ============================================================================
// LazyLoadedMembersHandle и LazyLoadedMembersCache (sync.py:141-358)
// ============================================================================

LazyLoadedMembersHandle::LazyLoadedMembersHandle(
    LazyLoadedMembersCache* cache,
    std::optional<pcp::types::RoomStreamToken> since)
    : cache_(cache), since_(std::move(since)) {}

bool LazyLoadedMembersHandle::was_sent(const std::string& user_id,
                                       const std::string& event_id) const {
  if (!since_.has_value() || cache_ == nullptr) {
    return false;
  }
  return cache_->was_sent(user_id, event_id, *since_);
}

void LazyLoadedMembersHandle::mark_sent(const std::string& user_id,
                                        const std::string& event_id) {
  std::lock_guard<std::mutex> lock(staged_mutex_);
  staged_[user_id] = event_id;
}

std::unordered_map<std::string, std::string>
LazyLoadedMembersHandle::staged_snapshot() const {
  std::lock_guard<std::mutex> lock(staged_mutex_);
  return staged_;
}

void LazyLoadedMembersHandle::set_next_batch(pcp::types::RoomStreamToken token) {
  std::lock_guard<std::mutex> lock(staged_mutex_);
  next_batch_ = std::move(token);
}

LazyLoadedMembersCache::BuildingResponseScope::BuildingResponseScope(
    LazyLoadedMembersCache* cache,
    const std::optional<pcp::types::StreamToken>& since_token)
    : cache_(cache),
      handle_(cache,
              since_token.has_value()
                  ? std::optional<pcp::types::RoomStreamToken>(
                        since_token->room_key)
                  : std::nullopt),
      uncaught_on_enter_(std::uncaught_exceptions()) {
  if (cache_ != nullptr && handle_.since().has_value()) {
    // Запрос достиг позиции `since`, независимо от того, завершился ли здесь
    // ранее построенный ответ.
    cache_->_raise_newest(*handle_.since());
  }
}

LazyLoadedMembersCache::BuildingResponseScope::~BuildingResponseScope() {
  // Если построение ответа прервалось исключением или отменой,
  // правила 2 и 3 не применяются (клиент повторит запрос с тем же since).
  if (!committed_ && std::uncaught_exceptions() == uncaught_on_enter_) {
    try {
      commit();
    } catch (...) {
      // Исключения не должны покидать деструктор.
    }
  }
}

void LazyLoadedMembersCache::BuildingResponseScope::commit() {
  if (committed_ || cache_ == nullptr) {
    return;
  }
  committed_ = true;
  cache_->finish_response(handle_);
}

LazyLoadedMembersCache::BuildingResponseScope
LazyLoadedMembersCache::building_response(
    const std::optional<pcp::types::StreamToken>& since_token) {
  return BuildingResponseScope(this, since_token);
}

void LazyLoadedMembersCache::finish_response(
    const LazyLoadedMembersHandle& handle) {
  std::optional<pcp::types::RoomStreamToken> next_batch_copy;
  std::unordered_map<std::string, std::string> staged_copy;
  {
    std::lock_guard<std::mutex> staged_lock(handle.staged_mutex_);
    next_batch_copy = handle.next_batch_;
    staged_copy = handle.staged_;
  }

  assert(next_batch_copy.has_value());
  if (!next_batch_copy.has_value()) {
    return;
  }

  std::lock_guard<std::mutex> lock(mutex_);

  // Правило 2: удаляем все кэшированные записи, записанные после `since`.
  forget_after_locked(handle.since());

  // Правило 3: обновляем кэш, только если `next_batch` строго позже `_newest`.
  if (newest_.has_value() && next_batch_copy->is_before_or_eq(*newest_)) {
    return;
  }

  newest_ = *next_batch_copy;
  for (const auto& [user_id, event_id] : staged_copy) {
    record_locked(user_id, event_id, *next_batch_copy);
  }
}

void LazyLoadedMembersCache::raise_newest_locked(
    const pcp::types::RoomStreamToken& position) {
  if (!newest_.has_value() || newest_->is_before_or_eq(position)) {
    newest_ = position;
  }
}

void LazyLoadedMembersCache::_raise_newest(
    const pcp::types::RoomStreamToken& position) {
  std::lock_guard<std::mutex> lock(mutex_);
  raise_newest_locked(position);
}

void LazyLoadedMembersCache::forget_after_locked(
    const std::optional<pcp::types::RoomStreamToken>& since) {
  if (!since.has_value()) {
    sent_order_.clear();
    sent_index_.clear();
    return;
  }

  // Частый стационарный случай: ничего не записывалось после `since`.
  if (!newest_.has_value() || newest_->is_before_or_eq(*since)) {
    return;
  }

  for (auto it = sent_order_.begin(); it != sent_order_.end();) {
    if (!it->sent_at.is_before_or_eq(*since)) {
      sent_index_.erase(it->user_id);
      it = sent_order_.erase(it);
    } else {
      ++it;
    }
  }
}

void LazyLoadedMembersCache::_forget_after(
    const std::optional<pcp::types::RoomStreamToken>& since) {
  std::lock_guard<std::mutex> lock(mutex_);
  forget_after_locked(since);
}

bool LazyLoadedMembersCache::was_sent(
    const std::string& user_id,
    const std::string& event_id,
    const pcp::types::RoomStreamToken& since) {
  std::lock_guard<std::mutex> lock(mutex_);
  const auto it = sent_index_.find(user_id);
  if (it == sent_index_.end() || it->second->event_id != event_id) {
    return false;
  }
  if (!it->second->sent_at.is_before_or_eq(since)) {
    return false;
  }
  // move_to_end: переносим элемент в хвост LRU-списка (самый свежий).
  sent_order_.splice(sent_order_.end(), sent_order_, it->second);
  return true;
}

void LazyLoadedMembersCache::record_locked(
    const std::string& user_id,
    const std::string& event_id,
    const pcp::types::RoomStreamToken& sent_at) {
  if (const auto it = sent_index_.find(user_id); it != sent_index_.end()) {
    it->second->event_id = event_id;
    it->second->sent_at = sent_at;
    sent_order_.splice(sent_order_.end(), sent_order_, it->second);
  } else {
    sent_order_.push_back(Entry{user_id, event_id, sent_at});
    sent_index_.emplace(user_id, std::prev(sent_order_.end()));
  }

  while (sent_order_.size() > LAZY_LOADED_MEMBERS_CACHE_MAX_SIZE) {
    sent_index_.erase(sent_order_.front().user_id);
    sent_order_.pop_front();
  }
  raise_newest_locked(sent_at);
}

void LazyLoadedMembersCache::record(const std::string& user_id,
                                    const std::string& event_id,
                                    const pcp::types::RoomStreamToken& sent_at) {
  std::lock_guard<std::mutex> lock(mutex_);
  record_locked(user_id, event_id, sent_at);
}

std::size_t LazyLoadedMembersCache::size() const {
  std::lock_guard<std::mutex> lock(mutex_);
  return sent_order_.size();
}

std::optional<pcp::types::RoomStreamToken> LazyLoadedMembersCache::newest()
    const {
  std::lock_guard<std::mutex> lock(mutex_);
  return newest_;
}

// ============================================================================
// JoinedSyncResult, SyncResult, SyncResultBuilder и свободные хелперы
// ============================================================================

std::set<std::string> JoinedSyncResult::lazy_loading_members_user_ids() const {
  std::set<std::string> senders;
  for (const auto& ev : timeline.events) {
    if (ev.event) {
      senders.insert(ev.event->sender());
    }
  }
  for (const auto& ev : sticky) {
    if (ev.event) {
      senders.insert(ev.event->sender());
    }
  }
  return senders;
}

SyncResult SyncResult::empty(
    pcp::types::StreamToken next_batch,
    std::map<std::string, std::int64_t> device_one_time_keys_count,
    std::vector<std::string> device_unused_fallback_key_types) {
  SyncResult res;
  res.next_batch = std::move(next_batch);
  res.device_lists = pcp::types::DeviceListUpdates{};
  res.device_one_time_keys_count = std::move(device_one_time_keys_count);
  res.device_unused_fallback_key_types =
      std::move(device_unused_fallback_key_types);
  return res;
}

SyncResultBuilder::SyncResultBuilder(
    SyncConfig sync_config_in,
    bool full_state_in,
    std::optional<pcp::types::StreamToken> since_token_in,
    pcp::types::StreamToken now_token_in,
    std::set<std::string> joined_room_ids_in,
    std::set<std::string> synthetic_join_announcement_room_ids_in,
    std::set<std::string> excluded_room_ids_in,
    std::set<std::string> forced_newly_joined_room_ids_in,
    std::vector<pcp::events::EventPtr> membership_change_events_in)
    : sync_config(std::move(sync_config_in)),
      full_state(full_state_in),
      since_token(std::move(since_token_in)),
      now_token(std::move(now_token_in)),
      joined_room_ids(std::move(joined_room_ids_in)),
      synthetic_join_announcement_room_ids(
          std::move(synthetic_join_announcement_room_ids_in)),
      excluded_room_ids(std::move(excluded_room_ids_in)),
      forced_newly_joined_room_ids(std::move(forced_newly_joined_room_ids_in)),
      membership_change_events(std::move(membership_change_events_in)),
      write_mutex_(std::make_shared<std::mutex>()) {}

void SyncResultBuilder::append_joined(JoinedSyncResult result) {
  std::lock_guard<std::mutex> lock(*write_mutex_);
  joined.push_back(std::move(result));
}

void SyncResultBuilder::append_archived(ArchivedSyncResult result) {
  std::lock_guard<std::mutex> lock(*write_mutex_);
  archived.push_back(std::move(result));
}

std::pair<std::set<std::string>, std::set<std::string>>
SyncResultBuilder::calculate_user_changes() const {
  std::set<std::string> newly_joined_or_invited_or_knocked_users;
  std::set<std::string> newly_left_users;

  if (!since_token.has_value()) {
    return {std::move(newly_joined_or_invited_or_knocked_users),
            std::move(newly_left_users)};
  }

  for (const auto& joined_sync : joined) {
    if (synthetic_join_announcement_room_ids.contains(joined_sync.room_id)) {
      continue;
    }

    auto process_event = [&](const pcp::events::EventPtr& event) {
      if (!event || event->type() != pcp::api::EventTypes::Member ||
          !event->state_key().has_value()) {
        return;
      }
      const std::string& target_user = *event->state_key();
      const auto membership = event->membership();
      if (membership.has_value() &&
          (*membership == pcp::api::Membership::JOIN ||
           *membership == pcp::api::Membership::INVITE ||
           *membership == pcp::api::Membership::KNOCK)) {
        newly_joined_or_invited_or_knocked_users.insert(target_user);
        // Если пользователь вышел и снова вошёл в том же пакете — считаем его вошедшим.
        newly_left_users.erase(target_user);
      } else {
        const auto prev_content = event->unsigned_data().prev_content();
        if (prev_content.has_value() && prev_content->is_object()) {
          const auto pm_it = prev_content->find("membership");
          if (pm_it != prev_content->end() && pm_it->is_string() &&
              pm_it->get_ref<const std::string&>() ==
                  pcp::api::Membership::JOIN) {
            newly_left_users.insert(target_user);
          }
        }
        // Если пользователь вошёл и вышел в том же пакете — считаем его вышедшим.
        newly_joined_or_invited_or_knocked_users.erase(target_user);
      }
    };

    for (const auto& [_, ev] : joined_sync.state) {
      process_event(ev);
    }
    for (const auto& fe : joined_sync.timeline.events) {
      process_event(fe.event);
    }
  }

  return {std::move(newly_joined_or_invited_or_knocked_users),
          std::move(newly_left_users)};
}

bool action_has_highlight(const std::vector<pcp::Json>& actions) {
  for (const auto& action : actions) {
    if (!action.is_object()) {
      continue;
    }
    const auto tweak_it = action.find("set_tweak");
    if (tweak_it != action.end() && tweak_it->is_string() &&
        tweak_it->get_ref<const std::string&>() == "highlight") {
      const auto val_it = action.find("value");
      if (val_it == action.end()) {
        return true;
      }
      return is_json_truthy(*val_it);
    }
  }
  return false;
}

bool _action_has_highlight(const std::vector<pcp::Json>& actions) {
  return action_has_highlight(actions);
}

pcp::types::StateMap<std::string> calculate_state(
    const pcp::types::StateMap<std::string>& timeline_contains,
    const pcp::types::StateMap<std::string>& timeline_start,
    const pcp::types::StateMap<std::string>& timeline_end,
    const pcp::types::StateMap<std::string>& previous_timeline_end,
    bool lazy_load_members) {
  std::unordered_map<std::string, pcp::types::StateKey> event_id_to_state_key;
  event_id_to_state_key.reserve(timeline_contains.size() +
                                timeline_start.size() + timeline_end.size() +
                                previous_timeline_end.size());

  auto register_map = [&](const pcp::types::StateMap<std::string>& src) {
    for (const auto& [state_key, event_id] : src) {
      event_id_to_state_key[event_id] = state_key;
    }
  };
  register_map(timeline_contains);
  register_map(timeline_start);
  register_map(timeline_end);
  register_map(previous_timeline_end);

  std::unordered_set<std::string> timeline_end_ids;
  timeline_end_ids.reserve(timeline_end.size());
  for (const auto& [_, eid] : timeline_end) {
    timeline_end_ids.insert(eid);
  }

  std::unordered_set<std::string> timeline_start_ids;
  timeline_start_ids.reserve(timeline_start.size());
  for (const auto& [_, eid] : timeline_start) {
    timeline_start_ids.insert(eid);
  }

  std::unordered_set<std::string> previous_timeline_end_ids;
  previous_timeline_end_ids.reserve(previous_timeline_end.size());
  for (const auto& [_, eid] : previous_timeline_end) {
    previous_timeline_end_ids.insert(eid);
  }

  std::unordered_set<std::string> timeline_contains_ids;
  timeline_contains_ids.reserve(timeline_contains.size());
  for (const auto& [_, eid] : timeline_contains) {
    timeline_contains_ids.insert(eid);
  }

  // При ленивой загрузке удаляем из previous_timeline_end_ids события членства
  // отправителей текущей ленты (уже отфильтрованные в timeline_start), чтобы они
  // гарантированно попали в возвращаемый блок state.
  if (lazy_load_members) {
    for (const auto& [state_key, eid] : timeline_start) {
      if (state_key.first == pcp::api::EventTypes::Member) {
        previous_timeline_end_ids.erase(eid);
      }
    }
  }

  // state_ids = (timeline_end_ids | timeline_start_ids)
  //             - previous_timeline_end_ids - timeline_contains_ids
  std::unordered_set<std::string> result_ids = std::move(timeline_end_ids);
  result_ids.insert(timeline_start_ids.begin(), timeline_start_ids.end());

  pcp::types::StateMap<std::string> result;
  for (const auto& eid : result_ids) {
    if (previous_timeline_end_ids.contains(eid) ||
        timeline_contains_ids.contains(eid)) {
      continue;
    }
    const auto it = event_id_to_state_key.find(eid);
    if (it != event_id_to_state_key.end()) {
      result[it->second] = eid;
    }
  }
  return result;
}

pcp::types::StateMap<std::string> _calculate_state(
    const pcp::types::StateMap<std::string>& timeline_contains,
    const pcp::types::StateMap<std::string>& timeline_start,
    const pcp::types::StateMap<std::string>& timeline_end,
    const pcp::types::StateMap<std::string>& previous_timeline_end,
    bool lazy_load_members) {
  return calculate_state(timeline_contains, timeline_start, timeline_end,
                         previous_timeline_end, lazy_load_members);
}

// ============================================================================
// SyncHandler — конструктор и базовые хелперы (sync.py:562-632)
// ============================================================================

SyncHandler::SyncHandler(SyncHandlerDeps deps)
    : server_name_(std::move(deps.server_name)),
      hs_config_(deps.config),
      store_(std::move(deps.store)),
      storage_controllers_(std::move(deps.storage_controllers)),
      notifier_(std::move(deps.notifier)),
      event_sources_(std::move(deps.event_sources)),
      clock_(std::move(deps.clock)),
      is_mine_id_(std::move(deps.is_mine_id)),
      auth_blocking_(std::move(deps.auth_blocking)),
      presence_handler_(std::move(deps.presence_handler)),
      relations_handler_(std::move(deps.relations_handler)),
      push_rules_handler_(std::move(deps.push_rules_handler)),
      device_handler_(std::move(deps.device_handler)),
      visibility_storage_(std::move(deps.visibility_storage)),
      hs_(deps.hs) {
  if (hs_config_ == nullptr && store_) {
    hs_config_ = store_->config_ptr();
  }
  if (server_name_.empty()) {
    if (hs_config_ != nullptr && !hs_config_->server.server_name.empty()) {
      server_name_ = hs_config_->server.server_name;
    } else if (store_) {
      server_name_ = store_->server_name();
    } else {
      server_name_ = "localhost";
    }
  }
  if (!clock_) {
    clock_ = std::make_shared<pcp::util::SystemClock>(server_name_);
  }
  if (!event_sources_ && notifier_) {
    event_sources_ = notifier_->event_sources();
  }
  if (hs_config_ != nullptr) {
    should_calculate_push_rules_ = hs_config_->push.enable_push;
    rooms_to_exclude_globally_ = hs_config_->server.rooms_to_exclude_from_sync;
  }
  if (!visibility_storage_ && store_ && storage_controllers_) {
    visibility_storage_ =
        detail::make_visibility_storage(store_, storage_controllers_, clock_);
  }

  std::optional<pcp::util::Duration> cache_timeout;
  if (hs_config_ != nullptr) {
    cache_timeout = hs_config_->caches.sync_response_cache_duration;
  }

  response_cache_ =
      std::make_unique<pcp::util::caches::ResponseCache<SyncRequestKey, SyncResult>>(
          *clock_, "sync", server_name_, cache_timeout);

  lazy_loaded_members_cache_ = std::make_unique<
      pcp::util::caches::ExpiringCache<UserDeviceCacheKey,
                                       std::shared_ptr<LazyLoadedMembersCache>>>(
      "lazy_loaded_members_cache",
      server_name_,
      *clock_,
      /*max_len=*/0,
      LAZY_LOADED_MEMBERS_CACHE_MAX_AGE,
      /*reset_expiry_on_get=*/true);

  lazy_loaded_profile_fields_cache_ = std::make_unique<
      pcp::util::caches::ExpiringCache<UserDeviceCacheKey,
                                       std::shared_ptr<ProfileFieldsLruCache>>>(
      "lazy_loaded_profile_fields_cache",
      server_name_,
      *clock_,
      /*max_len=*/0,
      LAZY_LOADED_PROFILE_FIELDS_CACHE_MAX_AGE,
      /*reset_expiry_on_get=*/false);
}

bool SyncHandler::is_mine_id(std::string_view entity_id) const {
  if (is_mine_id_) {
    return is_mine_id_(entity_id);
  }
  const std::size_t colon = entity_id.find(':');
  return colon != std::string_view::npos &&
         entity_id.substr(colon + 1) == server_name_;
}

pcp::Json SyncHandler::fetch_push_rules_for_user(
    const pcp::types::UserID& user) {
  if (push_rules_handler_) {
    return push_rules_handler_->push_rules_for_user(user);
  }
  if (store_ && store_->push_rules) {
    const auto rules =
        store_->push_rules->get_push_rules_for_user(user.to_string());
    return pcp::push::format_push_rules_for_user(user, rules);
  }
  return pcp::Json{{"global", pcp::Json::object()}};
}

std::vector<pcp::api::UserPresenceState> SyncHandler::fetch_presence_states(
    const std::vector<std::string>& user_ids) {
  if (user_ids.empty()) {
    return {};
  }
  if (presence_handler_) {
    return presence_handler_->get_states(user_ids);
  }
  if (store_ && store_->presence) {
    const auto states_map = store_->presence->get_presence_for_users(user_ids);
    std::vector<pcp::api::UserPresenceState> out;
    out.reserve(user_ids.size());
    for (const auto& uid : user_ids) {
      if (const auto it = states_map.find(uid); it != states_map.end()) {
        out.push_back(it->second);
      } else {
        out.push_back(pcp::api::UserPresenceState::default_state(uid));
      }
    }
    return out;
  }
  return {};
}

pcp::events::BundledAggregationsMap SyncHandler::fetch_bundled_aggregations(
    const std::vector<pcp::events::FilteredEvent>& filtered_events,
    const std::string& user_id) {
  if (filtered_events.empty()) {
    return {};
  }
  if (relations_handler_) {
    return relations_handler_->get_bundled_aggregations(filtered_events,
                                                        user_id);
  }
  if (store_) {
    DataStoreBundledAggregationsStore adapter(store_);
    return pcp::events::get_bundled_aggregations(adapter, filtered_events,
                                                 user_id);
  }
  return {};
}

std::vector<pcp::events::FilteredEvent>
SyncHandler::filter_events_for_client_visibility(
    const std::string& user_id,
    const std::vector<pcp::events::EventPtr>& events,
    const std::unordered_set<std::string>& always_include_ids) {
  if (events.empty()) {
    return {};
  }
  if (visibility_storage_) {
    auto vis = pcp::filter_and_transform_events_for_client(
        *visibility_storage_, user_id, events, /*is_peeking=*/false,
        always_include_ids);
    return convert_visibility_filtered_events(std::move(vis));
  }
  std::vector<pcp::events::FilteredEvent> passthrough;
  passthrough.reserve(events.size());
  for (const auto& ev : events) {
    if (ev) {
      passthrough.emplace_back(ev, std::nullopt);
    }
  }
  return passthrough;
}

// ============================================================================
// wait_for_sync_for_user / _wait_for_sync_for_user / current_sync_for_user
// (sync.py:633-852)
// ============================================================================

SyncResult SyncHandler::wait_for_sync_for_user(
    const pcp::types::Requester& requester,
    const SyncConfig& sync_config,
    const SyncRequestKey& request_key,
    const std::optional<pcp::types::StreamToken>& since_token,
    std::int64_t timeout,
    bool full_state,
    pcp::util::CancellationToken cancel_token) {
  const std::string user_id = sync_config.user.to_string();

  // Проверяем блокировку пользователя по лимитам MAU / отключению сервера.
  if (auth_blocking_) {
    pcp::api::AuthBlockingRequester auth_req;
    auth_req.authenticated_entity = requester.authenticated_entity.empty()
                                        ? requester.user_id
                                        : requester.authenticated_entity;
    auth_req.app_service_id = requester.app_service_id;
    auth_blocking_->check_auth_blocking(std::nullopt, std::nullopt,
                                        std::nullopt, auth_req);
  }

  auto result = response_cache_->wrap(
      request_key,
      pcp::util::make_cancellable(
          [this, sync_config, since_token, timeout, full_state](
              pcp::util::caches::ResponseCacheContext<SyncRequestKey>&
                  cache_context,
              const pcp::util::CancellationToken& bg_cancel) -> SyncResult {
            return this->_wait_for_sync_for_user(sync_config, since_token,
                                                 timeout, full_state,
                                                 cache_context, bg_cancel);
          }),
      cancel_token);

  sync_logger()->debugf("Returning sync response for %s", user_id.c_str());
  return result;
}

SyncResult SyncHandler::_wait_for_sync_for_user(
    const SyncConfig& sync_config,
    const std::optional<pcp::types::StreamToken>& since_token_in,
    std::int64_t timeout,
    bool full_state,
    pcp::util::caches::ResponseCacheContext<SyncRequestKey>& cache_context,
    const pcp::util::CancellationToken& cancel_token) {
  std::optional<pcp::types::StreamToken> since_token = since_token_in;

  std::string_view sync_type;
  if (!since_token.has_value()) {
    sync_type = "initial_sync";
  } else if (full_state) {
    sync_type = "full_state_sync";
  } else {
    sync_type = "incremental_sync";
  }

  const std::string sync_label = "sync_v2:" + std::string(sync_type);

  if (auto ctx = pcp::logging::current_context(); ctx && !ctx->is_sentinel()) {
    ctx->tag = sync_label;
  }

  const std::string user_id = sync_config.user.to_string();

  if (since_token.has_value()) {
    // Ограничиваем позиции токена «из будущего» фактически сохранёнными в БД.
    if (event_sources_) {
      since_token = event_sources_->bound_future_token(*since_token);
    }

    // Убеждаемся, что текущий воркер догнал указанный since_token.
    // Если ожидание истекло — возвращаем пустой ответ без кэширования.
    const std::int64_t start_ms = clock_->time_msec();
    if (notifier_ && !notifier_->wait_for_stream_token(*since_token)) {
      sync_logger()->warning(
          "Timed out waiting for worker to catch up. Returning empty response");
      std::map<std::string, std::int64_t> one_time_keys_count;
      std::vector<std::string> unused_fallback_key_types;
      if (sync_config.device_id.has_value() && !sync_config.device_id->empty() &&
          store_ && store_->e2e_keys) {
        one_time_keys_count = store_->e2e_keys->count_e2e_one_time_keys(
            user_id, *sync_config.device_id);
        unused_fallback_key_types =
            store_->e2e_keys->get_e2e_unused_fallback_key_types(
                user_id, *sync_config.device_id);
      }

      // Не кэшируем пустые ответы при таймауте догонки воркера.
      cache_context.should_cache = false;
      return SyncResult::empty(*since_token, std::move(one_time_keys_count),
                               std::move(unused_fallback_key_types));
    }

    // Если ожидание догонки заняло > 1 секунды, вычитаем это время из timeout.
    const std::int64_t now_ms = clock_->time_msec();
    if (now_ms - start_ms > 1000) {
      timeout -= (now_ms - start_ms);
      timeout = std::max<std::int64_t>(timeout, 0);
    }

    // Удаляем to-device сообщения, доставка которых подтверждена этим since_token.
    const std::int64_t since_stream_id = since_token->to_device_key;
    if (store_ && store_->deviceinbox) {
      const std::int64_t deleted =
          store_->deviceinbox->delete_messages_for_device(
              user_id, sync_config.device_id, since_stream_id);
      sync_logger()->debugf(
          "Deleted %lld to-device messages up to %lld",
          static_cast<long long>(deleted),
          static_cast<long long>(since_stream_id));
    }
  }

  SyncResult result;
  if (timeout <= 0 || !since_token.has_value() || full_state || !notifier_) {
    // Возвращаем ответ немедленно, не регистрируя слушателя в Notifier.
    result = current_sync_for_user(sync_config, since_token, full_state);
  } else {
    auto current_sync_callback =
        [this, &sync_config, &since_token](
            const pcp::types::StreamToken& /*before_token*/,
            const pcp::types::StreamToken& /*after_token*/) -> SyncResult {
      return this->current_sync_for_user(sync_config, since_token,
                                         /*full_state=*/false);
    };

    result = notifier_->wait_for_events(user_id, timeout, current_sync_callback,
                                        /*room_ids=*/std::nullopt, *since_token,
                                        cancel_token);
  }

  // Если за время ожидания ничего не произошло и next_batch == since_token,
  // запрещаем кэширование ответа во избежание бесконечного цикла повторов (issue #8518).
  if (since_token.has_value() && result.next_batch == *since_token) {
    cache_context.should_cache = false;
  }

  if (static_cast<bool>(result)) {
    const std::string lazy_loaded =
        sync_config.filter_collection.lazy_load_members() ? "true" : "false";
    non_empty_sync_counter()
        .labels(pcp::metrics::LabelValues{sync_label, lazy_loaded, server_name_})
        .inc();
  }

  return result;
}

SyncResult SyncHandler::current_sync_for_user(
    const SyncConfig& sync_config,
    const std::optional<pcp::types::StreamToken>& since_token,
    bool full_state) {
  auto span = pcp::logging::start_active_span("sync.current_sync_for_user");
  pcp::logging::log_kv(pcp::Json{
      {"since_token",
       since_token.has_value() ? pcp::Json(since_token->debug_string())
                               : pcp::Json(nullptr)},
  });

  SyncResult sync_result =
      generate_sync_result(sync_config, since_token, full_state);

  pcp::logging::set_tag(std::string(pcp::logging::SynapseTags::SYNC_RESULT),
                        static_cast<bool>(sync_result));
  return sync_result;
}

// ============================================================================
// ephemeral_by_room / sticky_events_by_room / sticky_events_for_newly_joined_rooms
// (sync.py:853-1006)
// ============================================================================

std::pair<pcp::types::StreamToken, std::map<std::string, std::vector<pcp::Json>>>
SyncHandler::ephemeral_by_room(
    const SyncResultBuilder& sync_result_builder,
    pcp::types::StreamToken now_token,
    const std::optional<pcp::types::StreamToken>& since_token) {
  const auto& sync_config = sync_result_builder.sync_config;
  std::map<std::string, std::vector<pcp::Json>> ephemeral_map;

  pcp::util::Measure measure(*clock_, "ephemeral_by_room", server_name_);

  const std::vector<std::string> room_ids(
      sync_result_builder.joined_room_ids.begin(),
      sync_result_builder.joined_room_ids.end());

  const std::int64_t typing_from =
      since_token.has_value() ? since_token->typing_key : 0;

  if (event_sources_ && event_sources_->sources.typing) {
    auto [typing_events, typing_key] =
        event_sources_->sources.typing->get_new_events(
            sync_config.user, typing_from,
            sync_config.filter_collection.ephemeral_limit(),
            sync_config.is_guest, room_ids);
    now_token = now_token.copy_and_replace(pcp::types::StreamKeyType::TYPING,
                                           typing_key);
    for (auto& event : typing_events) {
      if (const auto it = event.find("room_id");
          it != event.end() && it->is_string()) {
        ephemeral_map[it->get_ref<const std::string&>()].push_back(
            std::move(event));
      }
    }
  }

  pcp::types::MultiWriterStreamToken receipt_from =
      since_token.has_value() ? since_token->receipt_key
                              : pcp::types::MultiWriterStreamToken{0};
  pcp::types::MultiWriterStreamToken receipt_key = now_token.receipt_key;

  if (event_sources_ && event_sources_->sources.receipt) {
    auto [receipts, new_receipt_key] =
        event_sources_->sources.receipt->get_new_events(
            sync_config.user, receipt_from,
            sync_config.filter_collection.ephemeral_limit(),
            sync_config.is_guest, room_ids);
    receipt_key = new_receipt_key;
    now_token = now_token.copy_and_replace(pcp::types::StreamKeyType::RECEIPT,
                                           receipt_key);
    for (auto& event : receipts) {
      if (const auto it = event.find("room_id");
          it != event.end() && it->is_string()) {
        ephemeral_map[it->get_ref<const std::string&>()].push_back(
            std::move(event));
      }
    }
  }

  // Собственные квитанции пользователя для синтетических комнат объявлений.
  if (store_ && store_->receipts &&
      !sync_result_builder.synthetic_join_announcement_room_ids.empty()) {
    const std::vector<std::string> ann_room_ids(
        sync_result_builder.synthetic_join_announcement_room_ids.begin(),
        sync_result_builder.synthetic_join_announcement_room_ids.end());
    const auto announcement_receipts =
        store_->receipts->get_linearized_receipts_for_user_in_rooms(
            sync_config.user.to_string(),
            ann_room_ids,
            receipt_key,
            since_token.has_value()
                ? std::optional<pcp::types::MultiWriterStreamToken>(
                      since_token->receipt_key)
                : std::nullopt);
    for (const auto& [room_id, room_receipts] : announcement_receipts) {
      ephemeral_map[room_id].push_back(pcp::Json{
          {"room_id", room_id},
          {"type", std::string(pcp::api::EduTypes::RECEIPT)},
          {"content",
           pcp::storage::main::ReceiptInRoom::merge_to_content(room_receipts)},
      });
    }
  }

  return {std::move(now_token), std::move(ephemeral_map)};
}

std::pair<pcp::types::StreamToken,
          std::map<std::string, std::vector<std::string>>>
SyncHandler::sticky_events_by_room(
    const SyncResultBuilder& sync_result_builder,
    pcp::types::StreamToken now_token,
    const std::optional<pcp::types::StreamToken>& since_token) {
  const std::int64_t now_ms = clock_->time_msec();
  pcp::util::Measure measure(*clock_, "sticky_events_by_room", server_name_);

  if (!store_ || !store_->msc.sticky_events) {
    return {std::move(now_token), {}};
  }

  const pcp::types::MultiWriterStreamToken from_token =
      since_token.has_value()
          ? since_token->sticky_events_key
          : pcp::types::StreamToken::START().sticky_events_key;

  const std::vector<std::string> room_ids(
      sync_result_builder.joined_room_ids.begin(),
      sync_result_builder.joined_room_ids.end());

  auto [to_token, sticky_by_room] =
      store_->msc.sticky_events->get_sticky_events_in_rooms(
          room_ids,
          from_token,
          now_token.sticky_events_key,
          now_ms,
          static_cast<std::int64_t>(
              pcp::api::StickyEvent::MAX_STICKY_EVENTS_IN_SYNC));

  now_token = now_token.copy_and_replace(
      pcp::types::StreamKeyType::STICKY_EVENTS, to_token);
  return {std::move(now_token), std::move(sticky_by_room)};
}

std::map<std::string, std::vector<std::string>>
SyncHandler::sticky_events_for_newly_joined_rooms(
    const pcp::types::StreamToken& now_token,
    const std::vector<std::string>& newly_joined_rooms) {
  const std::int64_t now_ms = clock_->time_msec();
  pcp::util::Measure measure(*clock_, "sticky_events_for_newly_joined_rooms",
                             server_name_);

  if (!store_ || !store_->msc.sticky_events || newly_joined_rooms.empty()) {
    return {};
  }

  auto [_, sticky_by_room] =
      store_->msc.sticky_events->get_sticky_events_in_rooms(
          newly_joined_rooms,
          pcp::types::StreamToken::START().sticky_events_key,
          now_token.sticky_events_key,
          now_ms,
          std::nullopt);
  return sticky_by_room;
}

// ============================================================================
// _load_filtered_recents (sync.py:1007-1264)
// ============================================================================

TimelineBatch SyncHandler::_load_filtered_recents(
    const std::string& room_id,
    const SyncResultBuilder& sync_result_builder,
    const SyncConfig& sync_config,
    pcp::types::StreamToken upto_token,
    const std::optional<pcp::types::StreamToken>& since_token,
    std::optional<std::vector<pcp::events::EventPtr>> potential_recents,
    bool newly_joined_room) {
  std::vector<pcp::events::FilteredEvent> filtered_recents;
  pcp::types::StreamToken prev_batch_token = upto_token;
  bool limited = false;
  std::optional<pcp::types::RoomStreamToken> gap_token;

  {
    pcp::util::Measure measure(*clock_, "load_filtered_recents", server_name_);

    const std::int64_t timeline_limit =
        sync_config.filter_collection.timeline_limit();
    const bool block_all_timeline =
        sync_config.filter_collection.blocks_all_room_timeline();

    if (!potential_recents.has_value() || newly_joined_room ||
        !since_token.has_value() ||
        timeline_limit <
            static_cast<std::int64_t>(potential_recents->size())) {
      limited = true;
    } else {
      limited = false;
    }

    // Проверяем наличие разрыва (gap) в ленте комнаты.
    if (store_ && store_->stream) {
      gap_token = store_->stream->get_timeline_gaps(
          room_id,
          since_token.has_value()
              ? std::optional<pcp::types::RoomStreamToken>(
                    since_token->room_key)
              : std::nullopt,
          sync_result_builder.now_token.room_key);
    }
    if (gap_token.has_value()) {
      // При наличии разрыва отбрасываем potential_recents (кроме out-of-band leave
      // при initial sync, который пагинация не найдёт в истории комнаты).
      if (since_token.has_value() || !potential_recents.has_value()) {
        potential_recents.reset();
        upto_token = sync_result_builder.now_token;
      }
      limited = true;
    }

    pcp::logging::log_kv(pcp::Json{{"limited", limited}});

    const std::string user_id = sync_config.user.to_string();

    if (potential_recents.has_value() && !potential_recents->empty()) {
      auto recents = filter_room_timeline_events(sync_config.filter_collection,
                                                 *potential_recents);
      pcp::logging::log_kv(
          pcp::Json{{"recents_after_sync_filtering", recents.size()}});

      // Если среди событий есть state-события, передаём текущее состояние в
      // always_include_ids для гарантии отображения текущего состояния комнаты.
      std::unordered_set<std::string> current_state_ids;
      std::vector<std::string> state_event_ids;
      for (const auto& ev : recents) {
        if (ev && ev->is_state()) {
          state_event_ids.push_back(ev->event_id());
        }
      }
      if (!state_event_ids.empty()) {
        const auto in_curr = detail::state_check_if_events_in_current_state(
            store_, room_id, state_event_ids);
        current_state_ids.insert(in_curr.begin(), in_curr.end());
      }

      filtered_recents = filter_events_for_client_visibility(
          user_id, recents, current_state_ids);
      pcp::logging::log_kv(pcp::Json{
          {"recents_after_visibility_filtering", filtered_recents.size()}});
    }

    if (!limited || block_all_timeline) {
      prev_batch_token = upto_token;
      if (!filtered_recents.empty()) {
        const auto ordering =
            filtered_recents.front().event->internal_metadata().stream_ordering();
        assert(ordering.has_value());
        if (ordering.has_value()) {
          const pcp::types::RoomStreamToken room_key(*ordering - 1);
          prev_batch_token = upto_token.copy_and_replace(
              pcp::types::StreamKeyType::ROOM, room_key);
        }
      }
      return TimelineBatch{
          .prev_batch = std::move(prev_batch_token),
          .events = std::move(filtered_recents),
          .limited = false,
          .bundled_aggregations = std::nullopt,
      };
    }

    constexpr std::int64_t kFilteringFactor = 2;
    const std::int64_t load_limit =
        std::max<std::int64_t>(timeline_limit * kFilteringFactor, 10);
    int max_repeat = 5;
    pcp::types::RoomStreamToken room_key = upto_token.room_key;
    pcp::types::RoomStreamToken end_key = room_key;

    std::optional<pcp::types::RoomStreamToken> since_key;
    if (since_token.has_value() && gap_token.has_value()) {
      since_key = gap_token;
    } else if (since_token.has_value() && !newly_joined_room) {
      since_key = since_token->room_key;
    }

    while (limited &&
           static_cast<std::int64_t>(filtered_recents.size()) <
               timeline_limit &&
           max_repeat > 0 && store_ && store_->stream) {
      // Для начальной синхронизации (since_key == nullopt) пагинируем по
      // topological_ordering; для инкрементальной — по stream_ordering.
      pcp::storage::main::PaginateEventsResult page =
          !since_key.has_value()
              ? store_->stream->paginate_room_events_by_topological_ordering(
                    room_id, end_key, since_key, pcp::api::Direction::BACKWARDS,
                    load_limit)
              : store_->stream->paginate_room_events_by_stream_ordering(
                    room_id, end_key, since_key, pcp::api::Direction::BACKWARDS,
                    load_limit);

      end_key = page.next_token;
      limited = page.limited;

      // Разворачиваем события в хронологический (возрастающий) порядок.
      std::reverse(page.events.begin(), page.events.end());
      pcp::logging::log_kv(pcp::Json{{"loaded_recents", page.events.size()}});

      auto loaded_recents = filter_room_timeline_events(
          sync_config.filter_collection, page.events);
      pcp::logging::log_kv(pcp::Json{
          {"loaded_recents_after_sync_filtering", loaded_recents.size()}});

      std::unordered_set<std::string> current_state_ids;
      std::vector<std::string> state_event_ids;
      for (const auto& ev : loaded_recents) {
        if (ev && ev->is_state()) {
          state_event_ids.push_back(ev->event_id());
        }
      }
      if (!state_event_ids.empty()) {
        const auto in_curr = detail::state_check_if_events_in_current_state(
            store_, room_id, state_event_ids);
        current_state_ids.insert(in_curr.begin(), in_curr.end());
      }

      auto loaded_filtered_recents = filter_events_for_client_visibility(
          user_id, loaded_recents, current_state_ids);
      pcp::logging::log_kv(
          pcp::Json{{"loaded_recents_after_client_filtering",
                     loaded_filtered_recents.size()}});

      loaded_filtered_recents.reserve(loaded_filtered_recents.size() +
                                      filtered_recents.size());
      for (auto& existing : filtered_recents) {
        loaded_filtered_recents.push_back(std::move(existing));
      }
      filtered_recents = std::move(loaded_filtered_recents);

      --max_repeat;
    }

    if (timeline_limit > 0 &&
        static_cast<std::int64_t>(filtered_recents.size()) > timeline_limit) {
      limited = true;
      const auto trim_offset =
          static_cast<std::ptrdiff_t>(filtered_recents.size()) -
          static_cast<std::ptrdiff_t>(timeline_limit);
      filtered_recents.erase(filtered_recents.begin(),
                             filtered_recents.begin() + trim_offset);
      const auto ordering =
          filtered_recents.front().event->internal_metadata().stream_ordering();
      assert(ordering.has_value());
      if (ordering.has_value()) {
        room_key = pcp::types::RoomStreamToken(*ordering - 1);
      }
    }

    prev_batch_token =
        upto_token.copy_and_replace(pcp::types::StreamKeyType::ROOM, room_key);
  }

  // Вложенные агрегации (bundled aggregations) вычисляем только при limited
  // или для вновь присоединённой комнаты.
  std::optional<pcp::events::BundledAggregationsMap> bundled_aggregations;
  if (limited || newly_joined_room) {
    bundled_aggregations = fetch_bundled_aggregations(
        filtered_recents, sync_config.user.to_string());
  }

  return TimelineBatch{
      .prev_batch = std::move(prev_batch_token),
      .events = std::move(filtered_recents),
      .limited = limited || newly_joined_room || gap_token.has_value(),
      .bundled_aggregations = std::move(bundled_aggregations),
  };
}

// ============================================================================
// compute_summary и ленивые кэши (sync.py:1265-1428)
// ============================================================================

std::optional<pcp::Json> SyncHandler::compute_summary(
    const std::string& room_id,
    const SyncConfig& sync_config,
    const TimelineBatch& batch,
    pcp::types::MutableStateMap<pcp::events::EventPtr>& state,
    const pcp::types::StreamToken& now_token,
    LazyLoadedMembersHandle* lazy_loaded_members) {
  if (!store_ || !store_->stream || !store_->roommember ||
      !store_->events_worker) {
    return std::nullopt;
  }

  auto [last_events, _] = store_->stream->get_recent_event_ids_for_room(
      room_id, /*limit=*/1, now_token.room_key);

  if (last_events.empty()) {
    return std::nullopt;
  }

  const auto& last_event = last_events.back();
  const auto state_ids = detail::state_get_state_ids_for_event(
      storage_controllers_,
      last_event.event_id,
      pcp::types::StateFilter::from_types({
          {std::string(pcp::api::EventTypes::Name), std::string("")},
          {std::string(pcp::api::EventTypes::CanonicalAlias), std::string("")},
      }));

  const auto details = store_->roommember->get_room_summary(room_id);

  pcp::Json summary = pcp::Json::object();
  const pcp::storage::MemberSummary empty_ms{};

  auto get_summary = [&](std::string_view membership)
      -> const pcp::storage::MemberSummary& {
    if (const auto it = details.find(std::string(membership));
        it != details.end()) {
      return it->second;
    }
    return empty_ms;
  };

  summary["m.joined_member_count"] =
      get_summary(pcp::api::Membership::JOIN).count;
  summary["m.invited_member_count"] =
      get_summary(pcp::api::Membership::INVITE).count;

  // Если у комнаты задано непустое имя или canonical_alias, расчёт heroes не нужен.
  if (const auto name_it =
          state_ids.find({std::string(pcp::api::EventTypes::Name), ""});
      name_it != state_ids.end()) {
    const auto name_ev = store_->events_worker->get_event(
        name_it->second,
        pcp::events::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        /*allow_none=*/true);
    if (name_ev && name_ev->content().is_object()) {
      if (const auto n_it = name_ev->content().find("name");
          n_it != name_ev->content().end() && is_json_truthy(*n_it)) {
        return summary;
      }
    }
  }

  if (const auto alias_it = state_ids.find(
          {std::string(pcp::api::EventTypes::CanonicalAlias), ""});
      alias_it != state_ids.end()) {
    const auto alias_ev = store_->events_worker->get_event(
        alias_it->second,
        pcp::events::EventRedactBehaviour::redact,
        /*get_prev_content=*/false,
        /*allow_rejected=*/false,
        /*allow_none=*/true);
    if (alias_ev && alias_ev->content().is_object()) {
      if (const auto a_it = alias_ev->content().find("alias");
          a_it != alias_ev->content().end() && is_json_truthy(*a_it)) {
        return summary;
      }
    }
  }

  std::unordered_map<std::string, std::string> member_ids;
  for (const std::string_view membership : {
           pcp::api::Membership::JOIN,
           pcp::api::Membership::INVITE,
           pcp::api::Membership::LEAVE,
           pcp::api::Membership::BAN,
       }) {
    for (const auto& [uid, eid] : get_summary(membership).members) {
      member_ids[uid] = eid;
    }
  }

  const std::string me = sync_config.user.to_string();
  const auto heroes =
      pcp::storage::main::extract_heroes_from_room_summary(details, me);
  summary["m.heroes"] = heroes;

  if (!sync_config.filter_collection.lazy_load_members()) {
    return summary;
  }

  // Гарантируем отправку событий членства героев при включённой ленивой загрузке.
  assert(lazy_loaded_members != nullptr);
  if (lazy_loaded_members == nullptr) {
    return summary;
  }

  std::unordered_set<std::string> existing_members;
  for (const auto& [key, _] : state) {
    if (key.first == pcp::api::EventTypes::Member) {
      existing_members.insert(key.second);
    }
  }
  for (const auto& ev : batch.events) {
    if (ev.event && ev.event->type() == pcp::api::EventTypes::Member &&
        ev.event->state_key().has_value()) {
      existing_members.insert(*ev.event->state_key());
    }
  }

  std::vector<std::string> missing_hero_event_ids;
  for (const auto& hero_id : heroes) {
    const auto m_it = member_ids.find(hero_id);
    if (m_it == member_ids.end()) {
      continue;
    }
    if (!lazy_loaded_members->was_sent(hero_id, m_it->second) &&
        !existing_members.contains(hero_id)) {
      missing_hero_event_ids.push_back(m_it->second);
    }
  }

  if (!missing_hero_event_ids.empty()) {
    const auto missing_hero_state =
        store_->events_worker->get_events(missing_hero_event_ids);
    for (const auto& [_, ev] : missing_hero_state) {
      if (ev && ev->state_key().has_value()) {
        lazy_loaded_members->mark_sent(*ev->state_key(), ev->event_id());
        state[{std::string(pcp::api::EventTypes::Member), *ev->state_key()}] =
            ev;
      }
    }
  }

  return summary;
}

std::shared_ptr<LazyLoadedMembersCache>
SyncHandler::get_lazy_loaded_members_cache(const UserDeviceCacheKey& cache_key) {
  if (auto existing = lazy_loaded_members_cache_->get(cache_key);
      existing.has_value() && *existing) {
    sync_logger()->debugf("found LazyLoadedMembersCache for (%s, %s)",
                          cache_key.first.c_str(),
                          cache_key.second.has_value()
                              ? cache_key.second->c_str()
                              : "None");
    return *existing;
  }

  std::lock_guard<std::mutex> lock(lazy_cache_init_mutex_);
  if (auto existing = lazy_loaded_members_cache_->get(cache_key);
      existing.has_value() && *existing) {
    return *existing;
  }

  sync_logger()->debugf("creating LazyLoadedMembersCache for (%s, %s)",
                        cache_key.first.c_str(),
                        cache_key.second.has_value() ? cache_key.second->c_str()
                                                     : "None");
  auto created = std::make_shared<LazyLoadedMembersCache>();
  lazy_loaded_members_cache_->set(cache_key, created);
  return created;
}

std::shared_ptr<SyncHandler::ProfileFieldsLruCache>
SyncHandler::get_lazy_loaded_profile_fields_cache(
    const UserDeviceCacheKey& cache_key) {
  if (auto existing = lazy_loaded_profile_fields_cache_->get(cache_key);
      existing.has_value() && *existing) {
    sync_logger()->debugf("found LruCache for (%s, %s)",
                          cache_key.first.c_str(),
                          cache_key.second.has_value()
                              ? cache_key.second->c_str()
                              : "None");
    return *existing;
  }

  std::lock_guard<std::mutex> lock(lazy_cache_init_mutex_);
  if (auto existing = lazy_loaded_profile_fields_cache_->get(cache_key);
      existing.has_value() && *existing) {
    return *existing;
  }

  sync_logger()->debugf("creating LruCache for (%s, %s)",
                        cache_key.first.c_str(),
                        cache_key.second.has_value() ? cache_key.second->c_str()
                                                     : "None");
  auto created = std::make_shared<ProfileFieldsLruCache>(
      LAZY_LOADED_PROFILE_FIELDS_CACHE_MAX_SIZE, *clock_, server_name_);
  lazy_loaded_profile_fields_cache_->set(cache_key, created);
  return created;
}

// ============================================================================
// compute_state_delta и помощники (sync.py:1429-2216)
// ============================================================================

pcp::types::MutableStateMap<pcp::events::EventPtr>
SyncHandler::compute_state_delta(
    const std::string& room_id,
    const TimelineBatch& batch,
    const std::vector<pcp::events::FilteredEvent>& sticky_events,
    const SyncConfig& sync_config,
    const std::optional<pcp::types::StreamToken>& since_token,
    const pcp::types::StreamToken& end_token,
    bool full_state,
    bool joined,
    LazyLoadedMembersHandle* lazy_loaded_members) {
  pcp::types::StateMap<std::string> state_ids;

  {
    pcp::util::Measure measure(*clock_, "compute_state_delta", server_name_);

    std::optional<std::set<std::string>> members_to_fetch;
    std::unordered_map<std::string, pcp::events::EventPtr>
        first_event_by_sender_map;
    pcp::types::StateMap<std::string> timeline_state;

    const bool lazy_load_members =
        sync_config.filter_collection.lazy_load_members();
    const bool include_redundant_members =
        sync_config.filter_collection.include_redundant_members();

    if (lazy_load_members) {
      members_to_fetch.emplace();
      // Включаем отправителей MSC4354 sticky-событий.
      for (const auto& ev : sticky_events) {
        if (ev.event) {
          members_to_fetch->insert(ev.event->sender());
          first_event_by_sender_map.try_emplace(ev.event->sender(), ev.event);
        }
      }

      for (const auto& fe : batch.events) {
        if (!fe.event) {
          continue;
        }
        const auto& ev = fe.event;
        first_event_by_sender_map.try_emplace(ev->sender(), ev);

        // При state_after (MSC4222) не делаем исключения для членств из timeline.
        if (sync_config.use_state_after) {
          members_to_fetch->insert(ev->sender());
        } else if (!timeline_state.contains(
                       {std::string(pcp::api::EventTypes::Member),
                        ev->sender()})) {
          members_to_fetch->insert(ev->sender());
        }

        if (ev->is_state() && ev->state_key().has_value()) {
          timeline_state[{ev->type(), *ev->state_key()}] = ev->event_id();
        }
      }
    } else {
      for (const auto& fe : batch.events) {
        if (fe.event && fe.event->is_state() &&
            fe.event->state_key().has_value()) {
          timeline_state[{fe.event->type(), *fe.event->state_key()}] =
              fe.event->event_id();
        }
      }
    }

    std::set<pcp::types::StateKey> changed_keys;

    // Проверяем признак partial-state ДО выборки состояния комнаты.
    const bool is_partial_state_room =
        (store_ && store_->room) ? store_->room->is_partial_state_room(room_id)
                                 : false;

    if (full_state) {
      state_ids = _compute_state_delta_for_full_sync(
          room_id, sync_config, batch, end_token, members_to_fetch,
          timeline_state, joined);
    } else {
      assert(since_token.has_value());
      auto [incr_state, incr_changed] =
          _compute_state_delta_for_incremental_sync(
              room_id, sync_config, batch, *since_token, end_token,
              members_to_fetch, timeline_state, joined);
      state_ids = std::move(incr_state);
      changed_keys = std::move(incr_changed);
    }

    // В partial-state комнате недостающие события членства добираем из auth_events.
    if (lazy_load_members && is_partial_state_room &&
        members_to_fetch.has_value()) {
      const auto additional_state_ids = _find_missing_partial_state_memberships(
          room_id, *members_to_fetch, first_event_by_sender_map, state_ids);
      for (const auto& [k, v] : additional_state_ids) {
        state_ids[k] = v;
      }
    }

    // При ленивой загрузке без include_redundant_members отфильтровываем уже
    // отправленные клиенту события членства (кроме реально изменившихся ключей).
    if (lazy_load_members && !include_redundant_members) {
      assert(lazy_loaded_members != nullptr);
      if (lazy_loaded_members != nullptr) {
        if (!full_state) {
          pcp::types::StateMap<std::string> filtered_ids;
          for (const auto& [key, event_id] : state_ids) {
            if (changed_keys.contains(key) ||
                !lazy_loaded_members->was_sent(key.second, event_id)) {
              filtered_ids.emplace(key, event_id);
            }
          }
          state_ids = std::move(filtered_ids);
        }

        // Регистрируем в кэше все события членства из state и timeline.
        for (const auto& [key, event_id] : state_ids) {
          if (key.first == pcp::api::EventTypes::Member) {
            lazy_loaded_members->mark_sent(key.second, event_id);
          }
        }
        for (const auto& [key, event_id] : timeline_state) {
          if (key.first == pcp::api::EventTypes::Member) {
            lazy_loaded_members->mark_sent(key.second, event_id);
          }
        }
      }
    }
  }

  std::vector<pcp::events::EventPtr> fetched_events;
  if (!state_ids.empty() && store_ && store_->events_worker) {
    std::vector<std::string> ids;
    ids.reserve(state_ids.size());
    for (const auto& [_, eid] : state_ids) {
      ids.push_back(eid);
    }
    const auto state_map = store_->events_worker->get_events(ids);
    fetched_events.reserve(state_map.size());
    for (const auto& [_, ev] : state_map) {
      if (ev) {
        fetched_events.push_back(ev);
      }
    }
  }

  const auto filtered_state =
      filter_room_state_events(sync_config.filter_collection, fetched_events);

  pcp::types::MutableStateMap<pcp::events::EventPtr> out;
  for (const auto& ev : filtered_state) {
    // Пропускаем устаревшие события m.room.aliases (до MSC2261).
    if (ev && ev->type() != pcp::api::EventTypes::Aliases &&
        ev->state_key().has_value()) {
      out[{ev->type(), *ev->state_key()}] = ev;
    }
  }
  return out;
}

pcp::types::StateMap<std::string>
SyncHandler::_compute_state_delta_for_full_sync(
    const std::string& room_id,
    const SyncConfig& sync_config,
    const TimelineBatch& batch,
    const pcp::types::StreamToken& end_token,
    const std::optional<std::set<std::string>>& members_to_fetch,
    const pcp::types::StateMap<std::string>& timeline_state,
    bool joined) {
  pcp::types::StateFilter state_filter;
  bool await_full_state = true;
  bool lazy_load_members = false;

  if (members_to_fetch.has_value()) {
    // При ленивой загрузке на full_state всегда включаем собственное членство.
    std::set<std::string> members_with_self = *members_to_fetch;
    members_with_self.insert(sync_config.user.to_string());
    state_filter =
        pcp::types::StateFilter::from_lazy_load_member_list(members_with_self);
    await_full_state = false;
    lazy_load_members = true;
  } else {
    state_filter = pcp::types::StateFilter::all();
    await_full_state = true;
    lazy_load_members = false;
  }

  // Режим MSC4222 state_after: возвращаем состояние на момент конца timeline.
  if (sync_config.use_state_after) {
    if (joined) {
      auto state_ids = detail::state_get_current_state_ids(
          storage_controllers_, room_id, state_filter, await_full_state);

      // Откатываем изменения текущего состояния между end_token и текущим max_token.
      const pcp::types::RoomStreamToken max_token =
          store_ ? store_->get_room_max_token() : end_token.room_key;
      const auto deltas =
          detail::state_get_current_state_deltas_for_room_by_event_position(
              store_, room_id, end_token.room_key, max_token);
      if (!deltas.empty()) {
        for (auto it = deltas.rbegin(); it != deltas.rend(); ++it) {
          const pcp::types::StateKey key{it->event_type, it->state_key};
          if (it->prev_event_id.has_value()) {
            state_ids[key] = *it->prev_event_id;
          } else {
            state_ids.erase(key);
          }
        }
      }
      return state_ids;
    }

    return detail::state_get_state_ids_at(
        storage_controllers_, room_id, end_token, state_filter,
        await_full_state);
  }

  const auto state_at_timeline_end = detail::state_get_state_ids_at(
      storage_controllers_, room_id, end_token, state_filter, await_full_state);

  pcp::types::StateMap<std::string> state_at_timeline_start;
  if (!batch.events.empty() && batch.events.front().event &&
      !batch.events.front().event->internal_metadata().is_outlier()) {
    state_at_timeline_start = detail::state_get_state_ids_for_event(
        storage_controllers_, batch.events.front().event->event_id(),
        state_filter, await_full_state);
  } else {
    state_at_timeline_start = state_at_timeline_end;
  }

  return _calculate_state(timeline_state, state_at_timeline_start,
                          state_at_timeline_end,
                          pcp::types::StateMap<std::string>{},
                          lazy_load_members);
}

std::pair<pcp::types::StateMap<std::string>, std::set<pcp::types::StateKey>>
SyncHandler::_compute_state_delta_for_incremental_sync(
    const std::string& room_id,
    const SyncConfig& sync_config,
    const TimelineBatch& batch,
    const pcp::types::StreamToken& since_token,
    const pcp::types::StreamToken& end_token,
    const std::optional<std::set<std::string>>& members_to_fetch,
    const pcp::types::StateMap<std::string>& timeline_state,
    bool joined) {
  pcp::types::StateFilter state_filter;
  bool await_full_state = true;
  bool lazy_load_members = false;

  if (members_to_fetch.has_value()) {
    state_filter =
        pcp::types::StateFilter::from_lazy_load_member_list(*members_to_fetch);
    await_full_state = false;
    lazy_load_members = true;
  } else {
    state_filter = pcp::types::StateFilter::all();
    await_full_state = true;
    lazy_load_members = false;
  }

  // Режим MSC4222 state_after: опираемся на current_state_delta_stream.
  if (sync_config.use_state_after) {
    pcp::types::StateMap<std::string> delta_state_ids;
    std::set<pcp::types::StateKey> changed_keys;

    if (members_to_fetch.has_value() && !members_to_fetch->empty()) {
      std::vector<pcp::types::StateFilter::TypeStateKeyPair> member_types;
      member_types.reserve(members_to_fetch->size());
      for (const auto& member : *members_to_fetch) {
        member_types.emplace_back(std::string(pcp::api::EventTypes::Member),
                                  member);
      }
      const auto member_filter =
          pcp::types::StateFilter::from_types(member_types);

      pcp::types::StateMap<std::string> member_ids;
      if (joined) {
        member_ids = detail::state_get_current_state_ids(
            storage_controllers_, room_id, member_filter, await_full_state);
      } else {
        member_ids = detail::state_get_state_ids_at(
            storage_controllers_, room_id, end_token, member_filter,
            await_full_state);
      }
      for (auto& [k, v] : member_ids) {
        delta_state_ids[k] = std::move(v);
      }
    }

    const auto deltas =
        detail::state_get_current_state_deltas_for_room_by_event_position(
            store_, room_id, since_token.room_key, end_token.room_key);

    const pcp::types::StateKey own_membership_key{
        std::string(pcp::api::EventTypes::Member),
        sync_config.user.to_string()};
    std::set<pcp::types::StateKey> state_keys_to_look_up;

    for (const auto& delta : deltas) {
      const pcp::types::StateKey key{delta.event_type, delta.state_key};
      if (!delta.event_id.has_value()) {
        // Удаление из current_state (state reset или уход сервера из комнаты):
        // добираем состояние на end_token, если ключ в timeline или это своё членство.
        if (timeline_state.contains(key) || key == own_membership_key) {
          state_keys_to_look_up.insert(key);
        }
        continue;
      }

      delta_state_ids[key] = *delta.event_id;
      changed_keys.insert(key);
      state_keys_to_look_up.erase(key);
    }

    if (state_keys_to_look_up.contains(own_membership_key)) {
      // Сервер покинул комнату в этом окне — добавляем все ключи из timeline.
      for (const auto& [k, _] : timeline_state) {
        state_keys_to_look_up.insert(k);
      }
    }

    if (!state_keys_to_look_up.empty()) {
      std::vector<pcp::types::StateFilter::TypeStateKeyPair> lookup_types;
      lookup_types.reserve(state_keys_to_look_up.size());
      for (const auto& [typ, sk] : state_keys_to_look_up) {
        lookup_types.emplace_back(typ, sk);
      }
      const auto state_at_end = detail::state_get_state_ids_at(
          storage_controllers_,
          room_id,
          end_token,
          pcp::types::StateFilter::from_types(lookup_types),
          /*await_full_state=*/false);
      for (const auto& [k, v] : state_at_end) {
        delta_state_ids[k] = v;
        changed_keys.insert(k);
      }
    }

    return {std::move(delta_state_ids), std::move(changed_keys)};
  }

  // Проверяем линейность цепочки событий в не-gappy синхронизации (issue #16941).
  bool is_linear_timeline = true;
  if (!batch.events.empty()) {
    std::optional<std::string> last_event_id_prev_batch;
    if (store_ && store_->stream) {
      last_event_id_prev_batch =
          store_->stream->get_last_event_id_in_room_before_stream_ordering(
              room_id, since_token.room_key);
    }

    std::optional<std::string> prev_event_id = last_event_id_prev_batch;
    for (const auto& fe : batch.events) {
      if (!fe.event) {
        is_linear_timeline = false;
        break;
      }
      const auto prevs = fe.event->prev_event_ids();
      if (!prev_event_id.has_value() || prevs.size() != 1 ||
          prevs[0] != *prev_event_id) {
        is_linear_timeline = false;
        break;
      }
      prev_event_id = fe.event->event_id();
    }
  }

  if (is_linear_timeline && !batch.limited) {
    pcp::types::StateMap<std::string> state_ids;
    if (lazy_load_members && members_to_fetch.has_value() &&
        !members_to_fetch->empty()) {
      std::vector<pcp::types::StateFilter::TypeStateKeyPair> member_types;
      member_types.reserve(members_to_fetch->size());
      for (const auto& member : *members_to_fetch) {
        member_types.emplace_back(std::string(pcp::api::EventTypes::Member),
                                  member);
      }
      const auto member_filter =
          pcp::types::StateFilter::from_types(member_types);

      if (!batch.events.empty() && batch.events.front().event) {
        state_ids = detail::state_get_state_ids_for_event(
            storage_controllers_, batch.events.front().event->event_id(),
            member_filter, /*await_full_state=*/false);
      } else {
        // Лента пуста — запрашиваем членства для sticky-событий на end_token.
        state_ids = detail::state_get_state_ids_at(
            storage_controllers_, room_id, end_token, member_filter,
            /*await_full_state=*/false);
      }
    }
    return {std::move(state_ids), {}};
  }

  pcp::types::StateMap<std::string> state_at_timeline_start;
  if (static_cast<bool>(batch) && batch.events.front().event) {
    state_at_timeline_start = detail::state_get_state_ids_for_event(
        storage_controllers_, batch.events.front().event->event_id(),
        state_filter, await_full_state);
  } else {
    state_at_timeline_start = detail::state_get_state_ids_at(
        storage_controllers_, room_id, end_token, state_filter,
        await_full_state);
  }

  if (batch.limited) {
    // Для gappy sync отключаем LL-фильтрацию для previous/end (см. riot-web #7211).
    state_filter = pcp::types::StateFilter::all();
  }

  const auto state_at_previous_sync = detail::state_get_state_ids_at(
      storage_controllers_, room_id, since_token, state_filter,
      await_full_state);

  const auto state_at_timeline_end = detail::state_get_state_ids_at(
      storage_controllers_, room_id, end_token, state_filter, await_full_state);

  auto state_ids = _calculate_state(timeline_state, state_at_timeline_start,
                                    state_at_timeline_end,
                                    state_at_previous_sync, lazy_load_members);

  // Ключи, отличающиеся от состояния на момент предыдущего sync, считаются изменёнными.
  std::set<pcp::types::StateKey> changed_keys;
  for (const auto& [key, event_id] : state_ids) {
    const auto prev_it = state_at_previous_sync.find(key);
    if (prev_it == state_at_previous_sync.end() || prev_it->second != event_id) {
      changed_keys.insert(key);
    }
  }

  return {std::move(state_ids), std::move(changed_keys)};
}

pcp::types::StateMap<std::string>
SyncHandler::_find_missing_partial_state_memberships(
    const std::string& room_id,
    const std::set<std::string>& members_to_fetch,
    const std::unordered_map<std::string, pcp::events::EventPtr>&
        events_with_membership_auth,
    const pcp::types::StateMap<std::string>& found_state_ids) {
  pcp::types::StateMap<std::string> additional_state_ids;
  std::set<std::string> missing_members;
  std::set<std::string> auth_event_ids_set;

  for (const auto& member : members_to_fetch) {
    if (found_state_ids.contains(
            {std::string(pcp::api::EventTypes::Member), member})) {
      continue;
    }

    const auto ev_it = events_with_membership_auth.find(member);
    if (ev_it == events_with_membership_auth.end() || !ev_it->second) {
      throw std::out_of_range("Missing auth event mapping for member " + member);
    }
    const auto& ev = ev_it->second;

    const bool is_create =
        ev->is_state() && ev->type() == pcp::api::EventTypes::Create;
    const bool is_join =
        ev->is_state() && ev->type() == pcp::api::EventTypes::Member &&
        ev->state_key().has_value() && *ev->state_key() == member &&
        ev->membership().has_value() &&
        *ev->membership() == pcp::api::Membership::JOIN;

    if (!is_create && !is_join) {
      missing_members.insert(member);
    }
    for (const auto& auth_id : ev->auth_event_ids()) {
      auth_event_ids_set.insert(auth_id);
    }
  }

  std::unordered_map<std::string, pcp::events::EventPtr> auth_events;
  if (!auth_event_ids_set.empty() && store_ && store_->events_worker) {
    const std::vector<std::string> auth_ids_vec(auth_event_ids_set.begin(),
                                                auth_event_ids_set.end());
    auth_events = store_->events_worker->get_events(auth_ids_vec);
  }

  for (const auto& member : members_to_fetch) {
    if (found_state_ids.contains(
            {std::string(pcp::api::EventTypes::Member), member})) {
      continue;
    }

    const auto& ev = events_with_membership_auth.at(member);
    for (const auto& auth_id : ev->auth_event_ids()) {
      const auto auth_it = auth_events.find(auth_id);
      if (auth_it == auth_events.end() || !auth_it->second) {
        continue;
      }
      const auto& auth_event = auth_it->second;
      if (auth_event->type() == pcp::api::EventTypes::Member &&
          auth_event->state_key().has_value() &&
          *auth_event->state_key() == member) {
        missing_members.erase(member);
        additional_state_ids[{std::string(pcp::api::EventTypes::Member),
                              member}] = auth_event->event_id();
        break;
      }
    }
  }

  if (!missing_members.empty()) {
    std::ostringstream members_ss;
    std::ostringstream events_ss;
    bool first = true;
    for (const auto& m : missing_members) {
      if (!first) {
        members_ss << ", ";
        events_ss << ", ";
      }
      first = false;
      members_ss << m;
      events_ss << events_with_membership_auth.at(m)->event_id();
    }
    sync_logger()->errorf(
        "Failed to find memberships for {%s} in partial state room %s in the "
        "auth events of [%s].",
        members_ss.str().c_str(), room_id.c_str(), events_ss.str().c_str());
  }

  return additional_state_ids;
}

// ============================================================================
// unread_notifs_for_room_id и _compute_unread_counts (sync.py:2217-2233, 4070-4104)
// ============================================================================

pcp::push::RoomNotifCounts SyncHandler::unread_notifs_for_room_id(
    const std::string& room_id, const SyncConfig& sync_config) {
  if (!should_calculate_push_rules_ || !store_ || !store_->push_actions) {
    return pcp::push::RoomNotifCounts{};
  }

  pcp::util::Measure measure(*clock_, "unread_notifs_for_room_id", server_name_);
  return store_->push_actions->get_unread_event_push_actions_by_room_for_user(
      room_id, sync_config.user.to_string());
}

void SyncHandler::_compute_unread_counts(JoinedSyncResult& room_sync,
                                         const SyncConfig& sync_config) {
  const pcp::push::RoomNotifCounts notifs =
      room_sync.is_announcement
          ? pcp::push::RoomNotifCounts{}
          : unread_notifs_for_room_id(room_sync.room_id, sync_config);

  std::int64_t notify_count = notifs.main_timeline.notify_count;
  std::int64_t highlight_count = notifs.main_timeline.highlight_count;
  std::int64_t unread_count = notifs.main_timeline.unread_count;

  if (sync_config.filter_collection.unread_thread_notifications()) {
    pcp::Json thread_notifs_json = pcp::Json::object();
    for (const auto& [thread_id, counts] : notifs.threads) {
      if (!thread_id.empty()) {
        thread_notifs_json[thread_id] = pcp::Json{
            {"notification_count", counts.notify_count},
            {"highlight_count", counts.highlight_count},
        };
      }
    }
    room_sync.unread_thread_notifications = std::move(thread_notifs_json);
  } else {
    for (const auto& [_, counts] : notifs.threads) {
      notify_count += counts.notify_count;
      highlight_count += counts.highlight_count;
      unread_count += counts.unread_count;
    }
  }

  room_sync.unread_notifications = pcp::Json{
      {"notification_count", notify_count},
      {"highlight_count", highlight_count},
  };
  room_sync.unread_count = unread_count;
}

// ============================================================================
// generate_sync_result / _generate_sync_result / get_sync_result_builder
// (sync.py:2234-2598)
// ============================================================================

SyncResult SyncHandler::generate_sync_result(
    const SyncConfig& sync_config,
    const std::optional<pcp::types::StreamToken>& since_token,
    bool full_state) {
  if (!sync_config.filter_collection.lazy_load_members()) {
    return _generate_sync_result(sync_config, since_token, full_state,
                                 /*lazy_loaded_members=*/nullptr);
  }

  auto cache = get_lazy_loaded_members_cache(
      {sync_config.user.to_string(), sync_config.device_id});
  auto scope = cache->building_response(since_token);
  return _generate_sync_result(sync_config, since_token, full_state,
                               &scope.handle());
}

SyncResult SyncHandler::_generate_sync_result(
    const SyncConfig& sync_config,
    const std::optional<pcp::types::StreamToken>& since_token,
    bool full_state,
    LazyLoadedMembersHandle* lazy_loaded_members) {
  const std::string user_id = sync_config.user.to_string();

  // Сервисам приложений запрещено напрямую использовать клиентский /sync.
  if (store_ && store_->appservice &&
      store_->appservice->get_app_service_by_user_id(user_id).has_value()) {
    throw std::logic_error("Application service users cannot call /sync");
  }

  SyncResultBuilder sync_result_builder =
      get_sync_result_builder(sync_config, since_token, full_state);
  sync_result_builder.lazy_loaded_members = lazy_loaded_members;
  if (lazy_loaded_members != nullptr) {
    // Последующие шаги могут заменять другие поля now_token, но никогда room_key.
    lazy_loaded_members->set_next_batch(sync_result_builder.now_token.room_key);
  }

  sync_logger()->debugf(
      "Calculating sync response for %s between %s and %s",
      user_id.c_str(),
      sync_result_builder.since_token.has_value()
          ? sync_result_builder.since_token->debug_string().c_str()
          : "None",
      sync_result_builder.now_token.debug_string().c_str());

  sync_logger()->debug("Fetching account data");
  if (!sync_config.filter_collection.blocks_all_global_account_data()) {
    _generate_sync_entry_for_account_data(sync_result_builder);
  }

  // Присутствие включается при включённом presence или если у клиента есть
  // непрочитанные обновления (например, массовый переход в offline при выключении).
  bool presence_enabled =
      hs_config_ != nullptr ? hs_config_->server.presence_enabled : true;
  if (!presence_enabled && since_token.has_value()) {
    presence_enabled =
        since_token->presence_key < sync_result_builder.now_token.presence_key;
  }
  const bool include_presence_data =
      presence_enabled &&
      !sync_config.filter_collection.blocks_all_presence();

  const bool include_device_list_updates =
      since_token.has_value() &&
      (since_token->device_list_key.stream != 0 ||
       !since_token->device_list_key.instance_map.empty());

  pcp::types::DeviceListUpdates device_lists;
  if (!sync_result_builder.sync_config.filter_collection.blocks_all_rooms() ||
      include_presence_data || include_device_list_updates) {
    sync_logger()->debug("Fetching room data");

    auto [newly_joined_rooms, newly_left_rooms] =
        _generate_sync_entry_for_rooms(sync_result_builder);

    if (include_presence_data || include_device_list_updates) {
      auto [newly_joined_or_invited_or_knocked_users, newly_left_users] =
          sync_result_builder.calculate_user_changes();

      if (include_presence_data) {
        sync_logger()->debug("Fetching presence data");
        _generate_sync_entry_for_presence(
            sync_result_builder, newly_joined_rooms,
            newly_joined_or_invited_or_knocked_users);
      }

      if (include_device_list_updates) {
        assert(since_token.has_value());
        device_lists = _generate_sync_entry_for_device_lists(
            user_id,
            *since_token,
            sync_result_builder.now_token,
            sync_result_builder.joined_room_ids,
            newly_joined_rooms,
            newly_joined_or_invited_or_knocked_users,
            newly_left_rooms,
            newly_left_users);
      }
    }
  }

  sync_logger()->debug("Fetching to-device data");
  _generate_sync_entry_for_to_device(sync_result_builder);

  sync_logger()->debug("Fetching OTK data");
  std::map<std::string, std::int64_t> one_time_keys_count;
  std::vector<std::string> unused_fallback_key_types;
  if (sync_config.device_id.has_value() && !sync_config.device_id->empty() &&
      store_ && store_->e2e_keys) {
    one_time_keys_count = store_->e2e_keys->count_e2e_one_time_keys(
        user_id, *sync_config.device_id);
    unused_fallback_key_types =
        store_->e2e_keys->get_e2e_unused_fallback_key_types(
            user_id, *sync_config.device_id);
  }

  std::size_t num_events = 0;
  for (const auto& joined_room : sync_result_builder.joined) {
    num_events += joined_room.timeline.events.size();
  }
  pcp::logging::log_kv(pcp::Json{
      {"joined_rooms_in_result", sync_result_builder.joined.size()},
      {"events_in_result", num_events},
  });

  // Вычисляем обновления профилей после формирования секций комнат, чтобы
  // использовать собранные списки отправителей для ленивой загрузки профилей.
  if (hs_config_ != nullptr &&
      hs_config_->server.include_profile_updates_in_sync) {
    _generate_sync_entry_for_profile_updates(sync_result_builder);
  }

  sync_logger()->debug("Sync response calculation complete");
  return SyncResult{
      .next_batch = std::move(sync_result_builder.now_token),
      .presence = std::move(sync_result_builder.presence),
      .account_data = std::move(sync_result_builder.account_data),
      .profile_updates = std::move(sync_result_builder.profile_updates),
      .joined = std::move(sync_result_builder.joined),
      .invited = std::move(sync_result_builder.invited),
      .knocked = std::move(sync_result_builder.knocked),
      .archived = std::move(sync_result_builder.archived),
      .to_device = std::move(sync_result_builder.to_device),
      .device_lists = std::move(device_lists),
      .device_one_time_keys_count = std::move(one_time_keys_count),
      .device_unused_fallback_key_types = std::move(unused_fallback_key_types),
  };
}

SyncResultBuilder SyncHandler::get_sync_result_builder(
    const SyncConfig& sync_config,
    const std::optional<pcp::types::StreamToken>& since_token,
    bool full_state) {
  const std::string user_id = sync_config.user.to_string();

  // Получаем список комнат пользователя ДО снятия now_token, чтобы затем
  // скорректировать гонку по событиям членства в узком окне между двумя вызовами.
  const pcp::types::StreamToken token_before_rooms =
      event_sources_ ? event_sources_->get_current_token()
                     : pcp::types::StreamToken::START();

  std::set<std::string> mutable_joined_room_ids;
  if (store_ && store_->roommember) {
    mutable_joined_room_ids = store_->roommember->get_rooms_for_user(user_id);
  }

  const pcp::types::StreamToken now_token =
      event_sources_ ? event_sources_->get_current_token()
                     : pcp::types::StreamToken::START();
  pcp::logging::log_kv(pcp::Json{{"now_token", now_token.debug_string()}});

  std::vector<pcp::events::EventPtr> membership_change_events;
  if (since_token.has_value() && store_ && store_->stream) {
    membership_change_events = store_->stream->get_membership_changes_for_user(
        user_id, since_token->room_key, now_token.room_key,
        rooms_to_exclude_globally_);

    std::unordered_map<std::string, pcp::events::EventPtr>
        last_membership_change_by_room_id;
    for (const auto& ev : membership_change_events) {
      if (ev) {
        last_membership_change_by_room_id[ev->room_id()] = ev;
      }
    }

    for (const auto& [room_id, event] : last_membership_change_by_room_id) {
      const auto ordering = event->internal_metadata().stream_ordering();
      assert(ordering.has_value());
      if (!ordering.has_value() ||
          *ordering < token_before_rooms.room_key.stream) {
        continue;
      }

      const auto membership = event->membership();
      sync_logger()->infof(
          "User membership change between getting rooms and current token: "
          "%s %s %s",
          user_id.c_str(),
          membership.has_value() ? membership->c_str() : "None",
          room_id.c_str());

      if (membership.has_value() &&
          *membership == pcp::api::Membership::JOIN) {
        if (store_->roommember) {
          const auto users_in_room =
              store_->roommember->get_users_in_room(room_id);
          if (std::find(users_in_room.begin(), users_in_room.end(), user_id) !=
              users_in_room.end()) {
            mutable_joined_room_ids.insert(room_id);
          }
        }
      } else {
        mutable_joined_room_ids.erase(room_id);
      }
    }
  }

  // Для eager-синхронизации (без lazy_load_members) исключаем partial-state комнаты.
  std::set<std::string> mutable_rooms_to_exclude(
      rooms_to_exclude_globally_.begin(), rooms_to_exclude_globally_.end());

  if (!sync_config.filter_collection.lazy_load_members() && store_ &&
      store_->room) {
    const std::vector<std::string> joined_vec(mutable_joined_room_ids.begin(),
                                              mutable_joined_room_ids.end());
    const auto partial_map =
        store_->room->is_partial_state_room_batched(joined_vec);
    for (const auto& [room_id, is_partial] : partial_map) {
      if (is_partial) {
        mutable_rooms_to_exclude.insert(room_id);
      }
    }
    std::erase_if(membership_change_events,
                  [&](const pcp::events::EventPtr& ev) {
                    if (!ev) {
                      return true;
                    }
                    const auto it = partial_map.find(ev->room_id());
                    return it != partial_map.end() && it->second;
                  });
  }

  // В инкрементальной eager-синхронизации комнаты, завершившие переход из
  // partial-state в full-state за этот период, трактуем как newly_joined.
  std::set<std::string> forced_newly_joined_room_ids;
  if (since_token.has_value() &&
      !sync_config.filter_collection.lazy_load_members() && store_ &&
      store_->room) {
    const std::vector<std::string> joined_vec(mutable_joined_room_ids.begin(),
                                              mutable_joined_room_ids.end());
    const auto un_partial_stated =
        store_->room->get_un_partial_stated_rooms_between(
            since_token->un_partial_stated_rooms_key,
            now_token.un_partial_stated_rooms_key, joined_vec);
    if (!un_partial_stated.empty()) {
      const std::vector<std::string> un_partial_vec(un_partial_stated.begin(),
                                                    un_partial_stated.end());
      const auto partial_check =
          store_->room->is_partial_state_room_batched(un_partial_vec);
      for (const auto& [room_id, is_partial] : partial_check) {
        if (!is_partial) {
          forced_newly_joined_room_ids.insert(room_id);
        }
      }
    }
  }

  std::set<std::string> joined_room_ids;
  for (const auto& room_id : mutable_joined_room_ids) {
    if (!mutable_rooms_to_exclude.contains(room_id)) {
      joined_room_ids.insert(room_id);
    }
  }

  // Синтетические комнаты серверных объявлений для пользователей, не состоящих в них.
  std::unordered_map<std::string, std::optional<std::string>>
      last_membership_by_room_id;
  for (const auto& ev : membership_change_events) {
    if (ev) {
      last_membership_by_room_id[ev->room_id()] = ev->membership();
    }
  }

  std::set<std::string> synthetic_join_announcement_room_ids;
  if (store_ && store_->announcements) {
    const auto ann_rooms_set =
        store_->announcements->get_server_announcement_room_ids_for_user(
            user_id);
    const std::vector<std::string> ann_rooms_vec(ann_rooms_set.begin(),
                                                 ann_rooms_set.end());
    const auto filtered_ann_rooms =
        sync_config.filter_collection.filter_rooms(ann_rooms_vec);

    for (const auto& room_id : filtered_ann_rooms) {
      if (mutable_joined_room_ids.contains(room_id) ||
          mutable_rooms_to_exclude.contains(room_id)) {
        continue;
      }
      const auto m_it = last_membership_by_room_id.find(room_id);
      const bool allowed_last_membership =
          (m_it == last_membership_by_room_id.end()) ||
          !m_it->second.has_value() ||
          *m_it->second == pcp::api::Membership::LEAVE ||
          *m_it->second == pcp::api::Membership::BAN;
      if (allowed_last_membership) {
        synthetic_join_announcement_room_ids.insert(room_id);
      }
    }
  }

  return SyncResultBuilder(
      sync_config,
      full_state,
      since_token,
      now_token,
      std::move(joined_room_ids),
      std::move(synthetic_join_announcement_room_ids),
      std::move(mutable_rooms_to_exclude),
      std::move(forced_newly_joined_room_ids),
      std::move(membership_change_events));
}

// ============================================================================
// _generate_sync_entry_for_to_device / account_data / profile_updates / presence / device_lists
// (sync.py:2599-3061)
// ============================================================================

void SyncHandler::_generate_sync_entry_for_to_device(
    SyncResultBuilder& sync_result_builder) {
  auto span =
      pcp::logging::start_active_span("_generate_sync_entry_for_to_device");

  const std::string user_id =
      sync_result_builder.sync_config.user.to_string();
  const auto& device_id = sync_result_builder.sync_config.device_id;
  const auto& now_token = sync_result_builder.now_token;

  std::int64_t since_stream_id = 0;
  if (sync_result_builder.since_token.has_value()) {
    since_stream_id = sync_result_builder.since_token->to_device_key;
  }

  if (device_id.has_value() && !device_id->empty() &&
      since_stream_id != now_token.to_device_key && store_ &&
      store_->deviceinbox) {
    auto [messages, stream_id] = store_->deviceinbox->get_messages_for_device(
        user_id, *device_id, since_stream_id, now_token.to_device_key);

    const std::string msgid_key(pcp::api::EventContentFields::TO_DEVICE_MSGID);
    for (const auto& message : messages) {
      pcp::Json msgid = nullptr;
      if (const auto c_it = message.find("content");
          c_it != message.end() && c_it->is_object()) {
        if (const auto m_it = c_it->find(msgid_key); m_it != c_it->end()) {
          msgid = *m_it;
        }
      }
      pcp::logging::log_kv(pcp::Json{
          {"event", "to_device_message"},
          {"sender", message.value("sender", "")},
          {"type", message.value("type", "")},
          {msgid_key, msgid},
      });
    }

    auto issue_log = pcp::logging::issue9533_logger();
    if (!messages.empty() && issue_log &&
        issue_log->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      pcp::Json msgids = pcp::Json::array();
      for (const auto& message : messages) {
        if (const auto c_it = message.find("content");
            c_it != message.end() && c_it->is_object()) {
          if (const auto m_it = c_it->find(msgid_key); m_it != c_it->end()) {
            msgids.push_back(*m_it);
            continue;
          }
        }
        msgids.push_back(nullptr);
      }
      issue_log->debugf(
          "Returning to-device messages with stream_ids (%lld, %lld]; now: "
          "%lld; msgids: %s",
          static_cast<long long>(since_stream_id),
          static_cast<long long>(stream_id),
          static_cast<long long>(now_token.to_device_key),
          msgids.dump().c_str());
    }

    sync_result_builder.now_token = now_token.copy_and_replace(
        pcp::types::StreamKeyType::TO_DEVICE, stream_id);
    sync_result_builder.to_device = std::move(messages);
  } else {
    sync_result_builder.to_device.clear();
  }
}

void SyncHandler::_generate_sync_entry_for_account_data(
    SyncResultBuilder& sync_result_builder) {
  const auto& sync_config = sync_result_builder.sync_config;
  const std::string user_id = sync_config.user.to_string();
  const auto& since_token = sync_result_builder.since_token;

  pcp::storage::main::GlobalAccountDataMap global_account_data;

  if (since_token.has_value() && !sync_result_builder.full_state) {
    if (store_ && store_->account_data) {
      global_account_data =
          store_->account_data->get_updated_global_account_data_for_user(
              user_id, since_token->account_data_key);
    }

    const bool push_rules_changed =
        (store_ && store_->push_rules)
            ? store_->push_rules->have_push_rules_changed_for_user(
                  user_id, since_token->push_rules_key)
            : false;

    if (push_rules_changed) {
      global_account_data[std::string(pcp::api::AccountDataTypes::PUSH_RULES)] =
          fetch_push_rules_for_user(sync_config.user);
    }
  } else {
    if (store_ && store_->account_data) {
      global_account_data =
          store_->account_data->get_global_account_data_for_user(user_id);
    }
    global_account_data[std::string(pcp::api::AccountDataTypes::PUSH_RULES)] =
        fetch_push_rules_for_user(sync_config.user);
  }

  std::vector<pcp::Json> raw_events;
  raw_events.reserve(global_account_data.size());
  for (const auto& [account_data_type, content] : global_account_data) {
    raw_events.push_back(pcp::Json{
        {"type", account_data_type},
        {"content", content},
    });
  }

  sync_result_builder.account_data =
      sync_config.filter_collection.filter_global_account_data(raw_events);
}

void SyncHandler::_generate_initial_sync_entry_for_profile_updates(
    const std::string& user_id,
    SyncResultBuilder& sync_result_builder,
    const std::unordered_set<std::string>& profile_fields,
    const std::optional<std::set<std::string>>& include_users) {
  if (!store_ || !store_->roommember || !store_->profile) {
    return;
  }

  // На данный момент поддерживаются обновления профилей только локальных пользователей.
  std::set<std::string> user_ids =
      store_->roommember->get_local_users_who_share_room_with_user(user_id);
  user_ids.insert(user_id);

  if (include_users.has_value() && !include_users->empty()) {
    std::set<std::string> filtered;
    for (const auto& uid : user_ids) {
      if (include_users->contains(uid)) {
        filtered.insert(uid);
      }
    }
    user_ids = std::move(filtered);
  }

  if (user_ids.empty()) {
    return;
  }

  const std::set<std::string> field_names(profile_fields.begin(),
                                          profile_fields.end());
  const auto profile_data_by_user =
      store_->profile->get_profile_data_for_users(user_ids, field_names);

  ProfileUpdatesMap profile_updates;
  for (const auto& other_user_id : user_ids) {
    const auto it = profile_data_by_user.find(other_user_id);
    if (it == profile_data_by_user.end() || it->second.is_null()) {
      continue;
    }
    profile_updates.emplace(other_user_id, it->second);
  }

  if (!profile_updates.empty()) {
    sync_result_builder.profile_updates = std::move(profile_updates);
  }
}

void SyncHandler::_generate_sync_entry_for_profile_updates(
    SyncResultBuilder& sync_result_builder) {
  const auto& sync_config = sync_result_builder.sync_config;
  const auto& profile_fields = sync_config.filter_collection.profile_fields();
  if (profile_fields.empty() || !store_ || !store_->profile) {
    return;
  }

  const std::string user_id = sync_config.user.to_string();
  const auto& since_token = sync_result_builder.since_token;
  const auto& now_token = sync_result_builder.now_token;

  const bool lazy_load_members =
      sync_config.filter_collection.lazy_load_members();
  std::optional<std::set<std::string>> include_users;

  if (lazy_load_members) {
    include_users.emplace();
    for (const auto& invited : sync_result_builder.invited) {
      if (invited.invite && is_mine_id(invited.invite->sender())) {
        include_users->insert(invited.invite->sender());
      }
    }
    for (const auto& joined : sync_result_builder.joined) {
      for (const auto& sender : joined.lazy_loading_members_user_ids()) {
        if (is_mine_id(sender)) {
          include_users->insert(sender);
        }
      }
    }
    for (const auto& knocked : sync_result_builder.knocked) {
      if (knocked.knock && is_mine_id(knocked.knock->sender())) {
        include_users->insert(knocked.knock->sender());
      }
    }
    for (const auto& archived : sync_result_builder.archived) {
      for (const auto& timeline_event : archived.timeline.events) {
        if (timeline_event.event &&
            is_mine_id(timeline_event.event->sender())) {
          include_users->insert(timeline_event.event->sender());
        }
      }
    }
  }

  if (!since_token.has_value()) {
    _generate_initial_sync_entry_for_profile_updates(
        user_id, sync_result_builder, profile_fields, include_users);
    return;
  }

  const std::set<std::string> field_names(profile_fields.begin(),
                                          profile_fields.end());
  const auto updates = store_->profile->get_profile_updates_for_user_and_fields(
      since_token->profile_updates_key, now_token.profile_updates_key, user_id,
      field_names);

  const std::string_view kLeftRoomAction =
      pcp::api::to_string(pcp::api::ProfileUpdateAction::LEFT_ROOM);
  const std::string_view kJoinedRoomAction =
      pcp::api::to_string(pcp::api::ProfileUpdateAction::JOINED_ROOM);
  const std::string_view kUpdateAction =
      pcp::api::to_string(pcp::api::ProfileUpdateAction::UPDATE);

  std::set<std::string> left_room_user_ids;
  std::set<std::string> joined_room_user_ids;
  std::set<std::string> updated_users;
  for (const auto& update : updates) {
    if (update.action == kLeftRoomAction) {
      left_room_user_ids.insert(update.user_id);
    } else if (update.action == kJoinedRoomAction) {
      joined_room_user_ids.insert(update.user_id);
    } else if (update.action == kUpdateAction) {
      updated_users.insert(update.user_id);
    }
  }

  std::set<std::string> users;
  if (include_users.has_value() && !include_users->empty()) {
    users.insert(include_users->begin(), include_users->end());
  }
  users.insert(updated_users.begin(), updated_users.end());
  users.insert(joined_room_user_ids.begin(), joined_room_user_ids.end());

  if (users.empty() && left_room_user_ids.empty()) {
    return;
  }

  ProfileUpdatesMap profile_updates;

  if (!users.empty()) {
    std::unordered_map<std::string, std::set<std::string>> updated_user_fields;
    for (const auto& update : updates) {
      if (update.action != kUpdateAction ||
          !update.affected_fields.has_value() ||
          !users.contains(update.user_id)) {
        continue;
      }
      for (const auto& f : *update.affected_fields) {
        if (profile_fields.contains(f)) {
          updated_user_fields[update.user_id].insert(f);
        }
      }
    }

    const auto profile_data_by_user =
        store_->profile->get_profile_data_for_users(users, field_names);

    const auto& digest_key = lazy_loaded_profile_fields_cache_digest_key();
    const UserDeviceCacheKey device_cache_key{user_id, sync_config.device_id};

    for (const auto& other_user_id : users) {
      pcp::Json profile_data = pcp::Json::object();
      if (const auto pd_it = profile_data_by_user.find(other_user_id);
          pd_it != profile_data_by_user.end() && pd_it->second.is_object()) {
        profile_data = pd_it->second;
      }

      const auto updated_fields_it = updated_user_fields.find(other_user_id);
      pcp::Json per_user_updates = pcp::Json::object();

      if (include_users.has_value() && include_users->contains(other_user_id)) {
        std::set<std::string> fields;
        for (auto it = profile_data.begin(); it != profile_data.end(); ++it) {
          if (profile_fields.contains(it.key())) {
            fields.insert(it.key());
          }
        }
        if (updated_fields_it != updated_user_fields.end()) {
          for (const auto& f : updated_fields_it->second) {
            if (profile_fields.contains(f)) {
              fields.insert(f);
            }
          }
        }

        auto cache = get_lazy_loaded_profile_fields_cache(device_cache_key);
        for (const auto& field_name : fields) {
          const std::string key_input = other_user_id + "-" + field_name;
          const ProfileFieldDigest cache_value =
              blake2b_keyed_16(key_input, digest_key);

          const pcp::Json field_val = profile_data.contains(field_name)
                                          ? profile_data.at(field_name)
                                          : pcp::Json(nullptr);
          const pcp::Json wrapped = pcp::Json::array({field_val});
          const std::string encoded_val = pcp::util::encode_canonical_json(
              wrapped, pcp::util::CanonicalizationOptions::relaxed());
          const ProfileFieldDigest value_hash =
              blake2b_keyed_16(encoded_val, digest_key);

          const auto cached_hash = cache->get(cache_value);
          if (!cached_hash.has_value() || *cached_hash != value_hash) {
            per_user_updates[field_name] = field_val;
            cache->set(cache_value, value_hash);
          }
        }
      } else {
        std::set<std::string> candidate_fields;
        if (joined_room_user_ids.contains(other_user_id)) {
          candidate_fields.insert(profile_fields.begin(), profile_fields.end());
        } else if (updated_fields_it != updated_user_fields.end()) {
          candidate_fields = updated_fields_it->second;
        }

        std::set<std::string> fields;
        for (auto it = profile_data.begin(); it != profile_data.end(); ++it) {
          if (candidate_fields.contains(it.key())) {
            fields.insert(it.key());
          }
        }
        if (updated_fields_it != updated_user_fields.end()) {
          for (const auto& f : updated_fields_it->second) {
            if (candidate_fields.contains(f)) {
              fields.insert(f);
            }
          }
        }

        for (const auto& field_name : fields) {
          per_user_updates[field_name] = profile_data.contains(field_name)
                                             ? profile_data.at(field_name)
                                             : pcp::Json(nullptr);
        }
      }

      if (!per_user_updates.empty()) {
        profile_updates[other_user_id] = std::move(per_user_updates);
      }
    }
  }

  for (const auto& other_user_id : left_room_user_ids) {
    profile_updates[other_user_id] = std::nullopt;
  }

  if (!profile_updates.empty()) {
    sync_result_builder.profile_updates = std::move(profile_updates);
  }
}

void SyncHandler::_generate_sync_entry_for_presence(
    SyncResultBuilder& sync_result_builder,
    const std::set<std::string>& newly_joined_rooms,
    const std::set<std::string>& newly_joined_or_invited_users) {
  const auto& now_token = sync_result_builder.now_token;
  const auto& sync_config = sync_result_builder.sync_config;
  const auto& user = sync_config.user;
  const auto& since_token = sync_result_builder.since_token;

  std::optional<std::int64_t> presence_from;
  bool include_offline = false;
  if (since_token.has_value() && !sync_result_builder.full_state) {
    presence_from = since_token->presence_key;
    include_offline = true;
  }

  const bool force_offline =
      hs_config_ != nullptr &&
      hs_config_->server.presence_include_offline_users_on_sync;

  std::vector<pcp::api::UserPresenceState> presence;
  if (event_sources_ && event_sources_->sources.presence) {
    auto [events, presence_key] =
        event_sources_->sources.presence->get_new_events_with_options(
            user,
            presence_from,
            /*limit=*/std::nullopt,
            sync_config.is_guest,
            /*room_ids=*/{},
            /*explicit_room_id=*/std::nullopt,
            force_offline ? true : include_offline);
    presence = std::move(events);
    sync_result_builder.now_token = now_token.copy_and_replace(
        pcp::types::StreamKeyType::PRESENCE, presence_key);
  }

  std::set<std::string> extra_user_ids = newly_joined_or_invited_users;
  if (store_ && store_->roommember) {
    for (const auto& room_id : newly_joined_rooms) {
      const auto users = store_->roommember->get_users_in_room(room_id);
      extra_user_ids.insert(users.begin(), users.end());
    }
  }
  extra_user_ids.erase(user.to_string());

  std::vector<std::string> valid_extra_users;
  valid_extra_users.reserve(extra_user_ids.size());
  for (const auto& uid : extra_user_ids) {
    if (is_mine_id(uid) || pcp::types::is_compliant_user_id(uid)) {
      valid_extra_users.push_back(uid);
    }
  }

  if (!valid_extra_users.empty()) {
    auto extra_states = fetch_presence_states(valid_extra_users);
    presence.insert(presence.end(),
                    std::make_move_iterator(extra_states.begin()),
                    std::make_move_iterator(extra_states.end()));

    // Дедуплицируем по user_id, сохраняя последнее состояние для каждого пользователя.
    std::unordered_map<std::string, std::size_t> last_index;
    last_index.reserve(presence.size());
    for (std::size_t i = 0; i < presence.size(); ++i) {
      last_index[presence[i].user_id] = i;
    }
    std::vector<pcp::api::UserPresenceState> deduped;
    deduped.reserve(last_index.size());
    for (std::size_t i = 0; i < presence.size(); ++i) {
      if (last_index[presence[i].user_id] == i) {
        deduped.push_back(std::move(presence[i]));
      }
    }
    presence = std::move(deduped);
  }

  sync_result_builder.presence =
      sync_config.filter_collection.filter_presence(presence);
}

pcp::types::DeviceListUpdates SyncHandler::_generate_sync_entry_for_device_lists(
    const std::string& user_id,
    const pcp::types::StreamToken& since_token,
    const pcp::types::StreamToken& now_token,
    const std::set<std::string>& joined_room_ids,
    const std::set<std::string>& newly_joined_rooms,
    const std::set<std::string>& newly_joined_or_invited_or_knocked_users,
    const std::set<std::string>& newly_left_rooms,
    const std::set<std::string>& newly_left_users) {
  if (device_handler_) {
    return device_handler_->generate_sync_entry_for_device_list(
        user_id, since_token, now_token, joined_room_ids, newly_joined_rooms,
        newly_joined_or_invited_or_knocked_users, newly_left_rooms,
        newly_left_users);
  }

  // Встроенный расчёт дельт списков устройств напрямую через DeviceStore + RoomMemberStore.
  pcp::types::DeviceListUpdates updates;
  if (!store_ || !store_->devices) {
    return updates;
  }

  const auto& from_key = since_token.device_list_key;
  const auto& to_key = now_token.device_list_key;

  // 1a. Изменения устройств участников общих комнат и собственных устройств
  // пользователя (device.py:548-597 get_device_changes_in_shared_rooms).
  std::set<std::string> users_that_have_changed;
  const auto room_changed = store_->devices->get_device_list_changes_in_rooms(
      std::vector<std::string>(joined_room_ids.begin(), joined_room_ids.end()),
      from_key, to_key);
  if (room_changed.has_value()) {
    users_that_have_changed = *room_changed;
    const auto self_changed = store_->devices->get_users_whose_devices_changed(
        from_key, {user_id}, to_key);
    users_that_have_changed.insert(self_changed.begin(), self_changed.end());
  } else if (store_->roommember) {
    // Если `from_key` слишком старая, ищем изменения устройств среди всех
    // пользователей, разделяющих с нами комнату, плюс сам пользователь.
    std::set<std::string> tracked_users =
        store_->roommember->get_users_who_share_room_with_user(user_id);
    tracked_users.insert(user_id);
    const std::vector<std::string> tracked_vec(tracked_users.begin(),
                                               tracked_users.end());
    users_that_have_changed = store_->devices->get_users_whose_devices_changed(
        from_key, tracked_vec, to_key);
  }

  // 1b. Пользователи из вновь присоединённых комнат
  // (device.py:785-788).
  std::set<std::string> changed_candidates =
      newly_joined_or_invited_or_knocked_users;
  if (store_->roommember) {
    for (const auto& room_id : newly_joined_rooms) {
      const auto joined_users = store_->roommember->get_users_in_room(room_id);
      changed_candidates.insert(joined_users.begin(), joined_users.end());
    }
  }
  users_that_have_changed.insert(changed_candidates.begin(),
                                 changed_candidates.end());

  // Изменения собственных кросс-подписей пользователя (device.py:794-797).
  const auto sig_changed =
      store_->devices->get_users_whose_signatures_changed(user_id, from_key);
  users_that_have_changed.insert(sig_changed.begin(), sig_changed.end());

  // Фильтрация changed по is_mine_id или is_compliant_user_id (device.py:810-816).
  for (const auto& uid : users_that_have_changed) {
    if (is_mine_id(uid) || pcp::types::is_compliant_user_id(uid)) {
      updates.changed.insert(uid);
    }
  }

  // 2. Кандидаты в `left`: участники покинутых нами комнат и пользователи,
  // покинувшие общие комнаты (device.py:799-822).
  std::set<std::string> left_candidates = newly_left_users;
  if (store_->roommember) {
    for (const auto& room_id : newly_left_rooms) {
      const auto left_users = store_->roommember->get_users_in_room(room_id);
      left_candidates.insert(left_users.begin(), left_users.end());
    }
  }
  left_candidates.erase(user_id);

  for (const auto& left_uid : left_candidates) {
    if (!(is_mine_id(left_uid) || pcp::types::is_compliant_user_id(left_uid))) {
      continue;
    }
    bool still_shares_joined_room = false;
    if (store_->roommember) {
      const auto rooms_for_user =
          store_->roommember->get_rooms_for_user(left_uid);
      for (const auto& rid : rooms_for_user) {
        if (joined_room_ids.contains(rid)) {
          still_shares_joined_room = true;
          break;
        }
      }
    }
    if (!still_shares_joined_room) {
      updates.left.insert(left_uid);
    }
  }

  return updates;
}

// ============================================================================
// _generate_sync_entry_for_rooms и категоризация комнат (sync.py:3062-3802)
// ============================================================================

std::pair<std::set<std::string>, std::set<std::string>>
SyncHandler::_generate_sync_entry_for_rooms(
    SyncResultBuilder& sync_result_builder) {
  const auto& since_token = sync_result_builder.since_token;
  const auto& sync_config = sync_result_builder.sync_config;
  const std::string user_id = sync_config.user.to_string();

  const bool blocks_all_rooms =
      sync_config.filter_collection.blocks_all_rooms();

  // 0. Загружаем комнатные данные аккаунта (если не заблокированы фильтром).
  pcp::storage::main::RoomAccountDataMap account_data_by_room;
  if (!blocks_all_rooms &&
      !sync_config.filter_collection.blocks_all_room_account_data() &&
      store_ && store_->account_data) {
    if (since_token.has_value() && !sync_result_builder.full_state) {
      account_data_by_room =
          store_->account_data->get_updated_room_account_data_for_user(
              user_id, since_token->account_data_key);
    } else {
      account_data_by_room =
          store_->account_data->get_room_account_data_for_user(user_id);
    }
  }

  // 1. Загружаем эфемерные события (typing + receipts) по комнатам.
  std::map<std::string, std::vector<pcp::Json>> ephemeral_map;
  const bool block_all_room_ephemeral =
      blocks_all_rooms ||
      sync_config.filter_collection.blocks_all_room_ephemeral();
  if (!block_all_room_ephemeral) {
    auto [updated_token, fetched_ephemeral] = ephemeral_by_room(
        sync_result_builder, sync_result_builder.now_token, since_token);
    sync_result_builder.now_token = std::move(updated_token);
    ephemeral_map = std::move(fetched_ephemeral);
  }

  // Загружаем закреплённые события (MSC4354), если расширение включено.
  std::map<std::string, std::vector<std::string>> sticky_by_room;
  const bool msc4354_enabled =
      hs_config_ != nullptr && hs_config_->experimental.msc4354_enabled;
  if (msc4354_enabled) {
    auto [updated_token, fetched_sticky] = sticky_events_by_room(
        sync_result_builder, sync_result_builder.now_token, since_token);
    sync_result_builder.now_token = std::move(updated_token);
    sticky_by_room = std::move(fetched_sticky);
  }

  // 2. Быстрое завершение (short-circuit) для инкрементального /sync без изменений.
  if (!sync_result_builder.full_state) {
    if (since_token.has_value() && ephemeral_map.empty() &&
        account_data_by_room.empty() && sticky_by_room.empty()) {
      const bool have_changed = _may_have_rooms_changed(sync_result_builder);
      pcp::logging::log_kv(pcp::Json{{"rooms_have_changed", have_changed}});
      if (!have_changed) {
        pcp::storage::main::UserTagsByRoomMap tags_check;
        if (store_ && store_->tags) {
          tags_check = store_->tags->get_updated_tags(
              user_id, since_token->account_data_key);
        }
        if (tags_check.empty()) {
          sync_logger()->debug("no-oping sync");
          return {{}, {}};
        }
      }
    }
  }

  // 3. Определяем перечень изменившихся комнат и их категории.
  std::unordered_set<std::string> ignored_users;
  if (store_ && store_->account_data) {
    const auto raw_ignored = store_->account_data->ignored_users(user_id);
    ignored_users.insert(raw_ignored.begin(), raw_ignored.end());
  }

  pcp::storage::main::UserTagsByRoomMap tags_by_room;
  RoomChanges room_changes;

  if (since_token.has_value()) {
    if (store_ && store_->tags) {
      tags_by_room = store_->tags->get_updated_tags(
          user_id, since_token->account_data_key);
    }

    std::set<std::string> account_data_room_ids;
    for (const auto& [rid, _] : account_data_by_room) {
      account_data_room_ids.insert(rid);
    }
    for (const auto& [rid, _] : tags_by_room) {
      account_data_room_ids.insert(rid);
    }

    std::set<std::string> ephemeral_room_ids;
    for (const auto& [rid, _] : ephemeral_map) {
      ephemeral_room_ids.insert(rid);
    }

    room_changes = _get_room_changes_for_incremental_sync(
        sync_result_builder, ignored_users, account_data_room_ids,
        ephemeral_room_ids);
  } else {
    if (store_ && store_->tags) {
      tags_by_room = store_->tags->get_tags_for_user(user_id);
    }
    room_changes =
        _get_room_changes_for_initial_sync(sync_result_builder, ignored_users);
  }

  pcp::logging::log_kv(
      pcp::Json{{"rooms_changed", room_changes.room_entries.size()}});

  if (msc4354_enabled && !room_changes.newly_joined_rooms.empty()) {
    auto new_room_sticky = sticky_events_for_newly_joined_rooms(
        sync_result_builder.now_token, room_changes.newly_joined_rooms);
    for (auto& [rid, ids] : new_room_sticky) {
      sticky_by_room[rid] = std::move(ids);
    }
  }

  // 4. Параллельно формируем записи для всех комнат join / archived (limit = 10).
  const std::vector<pcp::Json> empty_ephemeral;
  const std::map<std::string, pcp::Json> empty_account_data;
  const std::vector<std::string> empty_sticky;

  auto handle_room_entry = [&](const RoomSyncResultBuilder& room_entry) {
    sync_logger()->debugf("Generating room entry for %s",
                          room_entry.room_id.c_str());

    const auto eph_it = ephemeral_map.find(room_entry.room_id);
    const auto tag_it = tags_by_room.find(room_entry.room_id);
    const auto acc_it = account_data_by_room.find(room_entry.room_id);
    const auto stk_it = sticky_by_room.find(room_entry.room_id);

    this->_generate_room_entry(
        sync_result_builder,
        room_entry,
        eph_it != ephemeral_map.end() ? eph_it->second : empty_ephemeral,
        tag_it != tags_by_room.end()
            ? std::optional<std::map<std::string, pcp::Json>>(tag_it->second)
            : std::nullopt,
        acc_it != account_data_by_room.end() ? acc_it->second
                                             : empty_account_data,
        stk_it != sticky_by_room.end() ? stk_it->second : empty_sticky,
        sync_result_builder.full_state);

    sync_logger()->debugf("Generated room entry for %s",
                          room_entry.room_id.c_str());
  };

  {
    auto span = pcp::logging::start_active_span("sync.generate_room_entries");
    pcp::util::concurrently_execute(handle_room_entry,
                                    room_changes.room_entries,
                                    /*limit=*/10);
  }

  sync_result_builder.invited.insert(
      sync_result_builder.invited.end(),
      std::make_move_iterator(room_changes.invited.begin()),
      std::make_move_iterator(room_changes.invited.end()));
  sync_result_builder.knocked.insert(
      sync_result_builder.knocked.end(),
      std::make_move_iterator(room_changes.knocked.begin()),
      std::make_move_iterator(room_changes.knocked.end()));

  return {
      std::set<std::string>(room_changes.newly_joined_rooms.begin(),
                            room_changes.newly_joined_rooms.end()),
      std::set<std::string>(room_changes.newly_left_rooms.begin(),
                            room_changes.newly_left_rooms.end()),
  };
}

bool SyncHandler::_may_have_rooms_changed(
    const SyncResultBuilder& sync_result_builder) const {
  assert(sync_result_builder.since_token.has_value());
  if (!sync_result_builder.since_token.has_value()) {
    return true;
  }

  if (!sync_result_builder.membership_change_events.empty() ||
      !sync_result_builder.forced_newly_joined_room_ids.empty()) {
    return true;
  }

  if (!store_ || !store_->stream) {
    return true;
  }

  const std::int64_t stream_id =
      sync_result_builder.since_token->room_key.stream;
  for (const auto& room_id : sync_result_builder.joined_room_ids) {
    if (store_->stream->has_room_changed_since(room_id, stream_id)) {
      return true;
    }
  }
  for (const auto& room_id :
       sync_result_builder.synthetic_join_announcement_room_ids) {
    if (store_->stream->has_room_changed_since(room_id, stream_id)) {
      return true;
    }
  }
  return false;
}

RoomChanges SyncHandler::_get_room_changes_for_incremental_sync(
    const SyncResultBuilder& sync_result_builder,
    const std::unordered_set<std::string>& ignored_users,
    const std::set<std::string>& account_data_room_ids,
    const std::set<std::string>& ephemeral_room_ids) {
  const std::string user_id =
      sync_result_builder.sync_config.user.to_string();
  assert(sync_result_builder.since_token.has_value());
  const auto& since_token = *sync_result_builder.since_token;
  const auto& now_token = sync_result_builder.now_token;
  const auto& sync_config = sync_result_builder.sync_config;

  // Группируем изменения членства по room_id с сохранением порядка первого появления.
  std::vector<std::string> mem_room_order;
  std::unordered_map<std::string, std::vector<pcp::events::EventPtr>>
      mem_change_events_by_room_id;
  for (const auto& ev : sync_result_builder.membership_change_events) {
    if (!ev) {
      continue;
    }
    auto [it, inserted] =
        mem_change_events_by_room_id.try_emplace(ev->room_id());
    if (inserted) {
      mem_room_order.push_back(ev->room_id());
    }
    it->second.push_back(ev);
  }

  std::vector<std::string> newly_joined_rooms(
      sync_result_builder.forced_newly_joined_room_ids.begin(),
      sync_result_builder.forced_newly_joined_room_ids.end());
  std::unordered_set<std::string> newly_joined_set(newly_joined_rooms.begin(),
                                                   newly_joined_rooms.end());
  std::vector<std::string> newly_left_rooms;
  std::set<std::string> left_announcement_room_ids;
  std::vector<RoomSyncResultBuilder> room_entries;
  std::vector<InvitedSyncResult> invited;
  std::vector<KnockedSyncResult> knocked;

  std::shared_ptr<const pcp::push::InviteRulesConfig> invite_config;
  if (store_ && store_->account_data) {
    invite_config = store_->account_data->get_invite_config_for_user(user_id);
  }
  if (!invite_config) {
    invite_config = std::make_shared<pcp::push::AllowAllInviteRulesConfig>();
  }

  for (const auto& room_id : mem_room_order) {
    const auto& events = mem_change_events_by_room_id.at(room_id);

    if (sync_logger()->is_enabled_for(pcp::logging::LogLevel::DEBUG)) {
      std::ostringstream oss;
      for (std::size_t i = 0; i < events.size(); ++i) {
        if (i > 0) {
          oss << ", ";
        }
        const auto m = events[i]->membership();
        oss << events[i]->event_id() << " (" << (m.has_value() ? *m : "None")
            << ")";
      }
      sync_logger()->debugf("Membership changes in %s: [%s]", room_id.c_str(),
                            oss.str().c_str());
    }

    std::vector<pcp::events::EventPtr> non_joins;
    for (const auto& ev : events) {
      const auto m = ev->membership();
      if (!m.has_value() || *m != pcp::api::Membership::JOIN) {
        non_joins.push_back(ev);
      }
    }
    const bool has_join = non_joins.size() != events.size();
    const bool currently_joined =
        sync_result_builder.joined_room_ids.contains(room_id);

    if (currently_joined && !non_joins.empty()) {
      // Пользователь вышел и повторно вошёл в комнату за период синхронизации.
      newly_joined_rooms.push_back(room_id);
      newly_joined_set.insert(room_id);
      continue;
    }

    std::optional<pcp::types::StateMap<std::string>> old_state_ids;
    pcp::events::EventPtr old_mem_ev;

    auto ensure_old_membership_loaded = [&]() {
      if (old_state_ids.has_value()) {
        return;
      }
      old_state_ids = detail::state_get_state_ids_at(
          storage_controllers_,
          room_id,
          since_token,
          pcp::types::StateFilter::from_types(
              {{std::string(pcp::api::EventTypes::Member), user_id}}));
      const auto it = old_state_ids->find(
          {std::string(pcp::api::EventTypes::Member), user_id});
      if (it != old_state_ids->end() && store_ && store_->events_worker) {
        old_mem_ev = store_->events_worker->get_event(
            it->second,
            pcp::events::EventRedactBehaviour::redact,
            /*get_prev_content=*/false,
            /*allow_rejected=*/false,
            /*allow_none=*/true);
      }
    };

    if (currently_joined || has_join) {
      ensure_old_membership_loaded();
      const auto old_m = old_mem_ev ? old_mem_ev->membership() : std::nullopt;
      if (!old_m.has_value() || *old_m != pcp::api::Membership::JOIN) {
        newly_joined_rooms.push_back(room_id);
        newly_joined_set.insert(room_id);
      }
    }

    if (currently_joined || non_joins.empty()) {
      continue;
    }

    const auto& last_non_join = non_joins.back();
    const auto last_event_membership = events.back()->membership();

    if (!last_event_membership.has_value() ||
        *last_event_membership != pcp::api::Membership::JOIN) {
      if (has_join) {
        newly_left_rooms.push_back(room_id);
      } else {
        ensure_old_membership_loaded();
        const auto old_m = old_mem_ev ? old_mem_ev->membership() : std::nullopt;
        if (old_m.has_value() && *old_m == pcp::api::Membership::JOIN) {
          newly_left_rooms.push_back(room_id);
        }
      }
    }

    const auto last_non_join_m = last_non_join->membership();

    // Актуальное приглашение (invite), не отфильтрованное ignored_users и InviteRulesConfig.
    if (last_non_join_m.has_value() &&
        *last_non_join_m == pcp::api::Membership::INVITE) {
      if (!ignored_users.contains(last_non_join->sender()) &&
          invite_config->get_invite_rule(last_non_join->sender()) !=
              pcp::push::InviteRule::Ignore) {
        InvitedSyncResult invite_sync{room_id, last_non_join};
        if (static_cast<bool>(invite_sync)) {
          invited.push_back(std::move(invite_sync));
        }
      }
    }

    // Актуальный запрос на вход (knock).
    if (last_non_join_m.has_value() &&
        *last_non_join_m == pcp::api::Membership::KNOCK) {
      KnockedSyncResult knock_sync{room_id, last_non_join};
      if (static_cast<bool>(knock_sync)) {
        knocked.push_back(std::move(knock_sync));
      }
    }

    if (sync_result_builder.synthetic_join_announcement_room_ids.contains(
            room_id)) {
      left_announcement_room_ids.insert(room_id);
      continue;
    }

    // Включаем последнее событие выхода или бана (archived).
    pcp::events::EventPtr last_leave_event;
    for (const auto& ev : non_joins) {
      const auto m = ev->membership();
      if (m.has_value() && (*m == pcp::api::Membership::LEAVE ||
                            *m == pcp::api::Membership::BAN)) {
        last_leave_event = ev;
      }
    }

    if (last_leave_event && store_ && store_->stream) {
      const auto leave_position =
          store_->stream->get_position_for_event(last_leave_event->event_id());

      if (!leave_position.persisted_after(since_token.room_key)) {
        continue;
      }

      const pcp::types::StreamToken leave_token = since_token.copy_and_replace(
          pcp::types::StreamKeyType::ROOM,
          leave_position.to_room_stream_token());

      const bool is_oob =
          last_leave_event->internal_metadata().is_out_of_band_membership();
      std::optional<std::vector<pcp::events::EventPtr>> batch_events;
      if (is_oob) {
        batch_events = std::vector<pcp::events::EventPtr>{last_leave_event};
      }

      room_entries.push_back(RoomSyncResultBuilder{
          .room_id = room_id,
          .rtype = "archived",
          .events = std::move(batch_events),
          .newly_joined = newly_joined_set.contains(room_id),
          .full_state = false,
          .since_token = since_token,
          .upto_token = leave_token,
          .end_token = leave_token,
          .out_of_band = is_oob,
      });
    }
  }

  const std::int64_t timeline_limit =
      sync_config.filter_collection.timeline_limit();

  std::unordered_map<std::string, pcp::storage::main::PaginateEventsResult>
      room_to_events;
  if (store_ && store_->stream &&
      !sync_result_builder.joined_room_ids.empty()) {
    const std::vector<std::string> joined_vec(
        sync_result_builder.joined_room_ids.begin(),
        sync_result_builder.joined_room_ids.end());
    room_to_events = store_->stream->get_room_events_stream_for_rooms(
        joined_vec, now_token.room_key, since_token.room_key,
        pcp::api::Direction::BACKWARDS, timeline_limit + 1);
  }

  for (const auto& room_id : sync_result_builder.joined_room_ids) {
    const bool newly_joined = newly_joined_set.contains(room_id);
    if (auto it = room_to_events.find(room_id);
        it != room_to_events.end() && !it->second.events.empty()) {
      auto events = std::move(it->second.events);
      std::reverse(events.begin(), events.end());

      const pcp::types::StreamToken prev_batch_token =
          now_token.copy_and_replace(pcp::types::StreamKeyType::ROOM,
                                     it->second.next_token);

      room_entries.push_back(RoomSyncResultBuilder{
          .room_id = room_id,
          .rtype = "joined",
          .events = std::move(events),
          .newly_joined = newly_joined,
          .full_state = false,
          .since_token = newly_joined
                             ? std::nullopt
                             : std::optional<pcp::types::StreamToken>(
                                   since_token),
          .upto_token = prev_batch_token,
          .end_token = now_token,
          .out_of_band = false,
      });
    } else {
      room_entries.push_back(RoomSyncResultBuilder{
          .room_id = room_id,
          .rtype = "joined",
          .events = std::vector<pcp::events::EventPtr>{},
          .newly_joined = newly_joined,
          .full_state = false,
          .since_token = since_token,
          .upto_token = since_token,
          .end_token = now_token,
          .out_of_band = false,
      });
    }
  }

  auto announcement_entries = _get_announcement_room_entries(
      sync_result_builder,
      sync_result_builder.synthetic_join_announcement_room_ids,
      left_announcement_room_ids,
      account_data_room_ids,
      ephemeral_room_ids);
  room_entries.insert(room_entries.end(),
                      std::make_move_iterator(announcement_entries.begin()),
                      std::make_move_iterator(announcement_entries.end()));

  return RoomChanges{
      .room_entries = std::move(room_entries),
      .invited = std::move(invited),
      .knocked = std::move(knocked),
      .newly_joined_rooms = std::move(newly_joined_rooms),
      .newly_left_rooms = std::move(newly_left_rooms),
  };
}

std::vector<RoomSyncResultBuilder> SyncHandler::_get_announcement_room_entries(
    const SyncResultBuilder& sync_result_builder,
    const std::set<std::string>& room_ids,
    const std::set<std::string>& left_room_ids,
    const std::set<std::string>& account_data_room_ids,
    const std::set<std::string>& ephemeral_room_ids) {
  if (room_ids.empty() || !store_ || !store_->stream) {
    return {};
  }

  const auto& since_token = sync_result_builder.since_token;
  const auto& now_token = sync_result_builder.now_token;
  const std::int64_t timeline_limit =
      sync_result_builder.sync_config.filter_collection.timeline_limit();

  const std::vector<std::string> room_ids_vec(room_ids.begin(), room_ids.end());
  auto room_to_events = store_->stream->get_room_events_stream_for_rooms(
      room_ids_vec,
      now_token.room_key,
      since_token.has_value()
          ? std::optional<pcp::types::RoomStreamToken>(since_token->room_key)
          : std::nullopt,
      pcp::api::Direction::BACKWARDS,
      timeline_limit + 1);

  // Комнаты с новым объявлением (не-state событием) после since_token.
  std::set<std::string> room_ids_to_include = left_room_ids;
  for (const auto& [rid, page] : room_to_events) {
    const bool has_non_state = std::any_of(
        page.events.begin(), page.events.end(),
        [](const pcp::events::EventPtr& ev) { return ev && !ev->is_state(); });
    if (has_non_state) {
      room_ids_to_include.insert(rid);
    }
  }

  std::set<std::string> room_ids_to_check;
  if (!since_token.has_value() || sync_result_builder.full_state) {
    for (const auto& rid : room_ids) {
      if (!room_ids_to_include.contains(rid)) {
        room_ids_to_check.insert(rid);
      }
    }
  } else {
    for (const auto& [rid, page] : room_to_events) {
      if (!page.events.empty() && !left_room_ids.contains(rid) &&
          !room_ids_to_include.contains(rid)) {
        room_ids_to_check.insert(rid);
      }
    }
    for (const auto& rid : room_ids) {
      if (!room_ids_to_include.contains(rid) &&
          (account_data_room_ids.contains(rid) ||
           ephemeral_room_ids.contains(rid))) {
        room_ids_to_check.insert(rid);
      }
    }
  }

  std::unordered_map<std::string, pcp::types::PersistedEventPosition>
      first_announcement_positions;
  if (!room_ids_to_check.empty()) {
    const std::vector<std::string> check_vec(room_ids_to_check.begin(),
                                             room_ids_to_check.end());
    first_announcement_positions =
        store_->stream->get_first_non_state_event_positions(
            check_vec, now_token.room_key.get_max_stream_pos());
    for (const auto& [rid, _] : first_announcement_positions) {
      room_ids_to_include.insert(rid);
    }
  }

  std::vector<RoomSyncResultBuilder> room_entries;
  room_entries.reserve(room_ids_to_include.size());

  for (const auto& room_id : room_ids_to_include) {
    std::vector<pcp::events::EventPtr> events;
    pcp::types::StreamToken upto_token = now_token;

    if (auto it = room_to_events.find(room_id); it != room_to_events.end()) {
      events = std::move(it->second.events);
      std::reverse(events.begin(), events.end());
      upto_token = now_token.copy_and_replace(pcp::types::StreamKeyType::ROOM,
                                              it->second.next_token);
    } else {
      assert(since_token.has_value());
      if (since_token.has_value()) {
        upto_token = *since_token;
      }
    }

    const auto pos_it = first_announcement_positions.find(room_id);
    const bool entry_full_state =
        !since_token.has_value() ||
        pos_it == first_announcement_positions.end() ||
        pos_it->second.persisted_after(since_token->room_key);

    room_entries.push_back(RoomSyncResultBuilder{
        .room_id = room_id,
        .rtype = "joined",
        .events = std::move(events),
        .newly_joined = false,
        .full_state = entry_full_state,
        .since_token = since_token,
        .upto_token = std::move(upto_token),
        .end_token = now_token,
        .out_of_band = false,
    });
  }

  return room_entries;
}

RoomChanges SyncHandler::_get_room_changes_for_initial_sync(
    const SyncResultBuilder& sync_result_builder,
    const std::unordered_set<std::string>& ignored_users) {
  const std::string user_id =
      sync_result_builder.sync_config.user.to_string();
  const auto& since_token = sync_result_builder.since_token;
  const auto& now_token = sync_result_builder.now_token;
  const auto& sync_config = sync_result_builder.sync_config;

  std::vector<std::string> all_memberships;
  all_memberships.reserve(pcp::api::Membership::LIST.size());
  for (const auto m : pcp::api::Membership::LIST) {
    all_memberships.emplace_back(m);
  }
  const std::vector<std::string> excluded_vec(
      sync_result_builder.excluded_room_ids.begin(),
      sync_result_builder.excluded_room_ids.end());

  std::vector<pcp::storage::RoomsForUser> room_list;
  if (store_ && store_->roommember) {
    room_list =
        store_->roommember->get_rooms_for_local_user_where_membership_is(
            user_id, all_memberships, excluded_vec);
  }

  std::shared_ptr<const pcp::push::InviteRulesConfig> invite_config;
  if (store_ && store_->account_data) {
    invite_config = store_->account_data->get_invite_config_for_user(user_id);
  }
  if (!invite_config) {
    invite_config = std::make_shared<pcp::push::AllowAllInviteRulesConfig>();
  }

  const auto& known_versions = pcp::api::known_room_versions();

  std::vector<RoomSyncResultBuilder> room_entries;
  std::vector<InvitedSyncResult> invited;
  std::vector<KnockedSyncResult> knocked;
  std::vector<pcp::storage::RoomsForUser> left_or_banned;

  for (const auto& entry : room_list) {
    if (!known_versions.contains(entry.room_version_id)) {
      continue;
    }

    if (entry.membership == pcp::api::Membership::JOIN) {
      room_entries.push_back(RoomSyncResultBuilder{
          .room_id = entry.room_id,
          .rtype = "joined",
          .events = std::nullopt,
          .newly_joined = false,
          .full_state = true,
          .since_token = since_token,
          .upto_token = now_token,
          .end_token = now_token,
          .out_of_band = false,
      });
    } else if (entry.membership == pcp::api::Membership::INVITE) {
      if (ignored_users.contains(entry.sender)) {
        continue;
      }
      if (invite_config->get_invite_rule(entry.sender) ==
          pcp::push::InviteRule::Ignore) {
        continue;
      }
      if (store_ && store_->events_worker) {
        const auto invite_ev = store_->events_worker->get_event(entry.event_id);
        invited.push_back(InvitedSyncResult{entry.room_id, invite_ev});
      }
    } else if (entry.membership == pcp::api::Membership::KNOCK) {
      if (store_ && store_->events_worker) {
        const auto knock_ev = store_->events_worker->get_event(entry.event_id);
        knocked.push_back(KnockedSyncResult{entry.room_id, knock_ev});
      }
    } else if (entry.membership == pcp::api::Membership::LEAVE ||
               entry.membership == pcp::api::Membership::BAN) {
      // Бывшие участники комнаты объявлений получают синтетический join.
      if (sync_result_builder.synthetic_join_announcement_room_ids.contains(
              entry.room_id)) {
        continue;
      }

      // Всегда отдаём комнаты, откуда нас выгнали или забанили;
      // добровольный выход отдаём только при include_leave == true.
      if (!sync_config.filter_collection.include_leave()) {
        if (entry.membership == pcp::api::Membership::LEAVE &&
            user_id == entry.sender) {
          continue;
        }
      }

      left_or_banned.push_back(entry);
    }
  }

  std::unordered_map<std::string, pcp::events::EventPtr> membership_events;
  if (!left_or_banned.empty() && store_ && store_->events_worker) {
    std::vector<std::string> ev_ids;
    ev_ids.reserve(left_or_banned.size());
    for (const auto& entry : left_or_banned) {
      ev_ids.push_back(entry.event_id);
    }
    membership_events = store_->events_worker->get_events(ev_ids);
  }

  for (const auto& entry : left_or_banned) {
    const pcp::types::StreamToken leave_token = now_token.copy_and_replace(
        pcp::types::StreamKeyType::ROOM,
        pcp::types::RoomStreamToken(entry.event_pos.stream));

    std::optional<std::vector<pcp::events::EventPtr>> oob_events;
    if (const auto ev_it = membership_events.find(entry.event_id);
        ev_it != membership_events.end() && ev_it->second &&
        ev_it->second->internal_metadata().is_outlier() &&
        ev_it->second->internal_metadata().is_out_of_band_membership()) {
      oob_events = std::vector<pcp::events::EventPtr>{ev_it->second};
    }

    room_entries.push_back(RoomSyncResultBuilder{
        .room_id = entry.room_id,
        .rtype = "archived",
        .events = std::move(oob_events),
        .newly_joined = false,
        .full_state = true,
        .since_token = since_token,
        .upto_token = leave_token,
        .end_token = leave_token,
        .out_of_band = false,
    });
  }

  std::set<std::string> room_ids_in_response;
  for (const auto& entry : room_entries) {
    room_ids_in_response.insert(entry.room_id);
  }
  for (const auto& inv : invited) {
    room_ids_in_response.insert(inv.room_id);
  }
  for (const auto& knk : knocked) {
    room_ids_in_response.insert(knk.room_id);
  }

  std::set<std::string> remaining_announcement_rooms;
  for (const auto& rid :
       sync_result_builder.synthetic_join_announcement_room_ids) {
    if (!room_ids_in_response.contains(rid)) {
      remaining_announcement_rooms.insert(rid);
    }
  }

  auto announcement_entries = _get_announcement_room_entries(
      sync_result_builder, remaining_announcement_rooms);
  room_entries.insert(room_entries.end(),
                      std::make_move_iterator(announcement_entries.begin()),
                      std::make_move_iterator(announcement_entries.end()));

  return RoomChanges{
      .room_entries = std::move(room_entries),
      .invited = std::move(invited),
      .knocked = std::move(knocked),
      .newly_joined_rooms = {},
      .newly_left_rooms = {},
  };
}

// ============================================================================
// _generate_room_entry (sync.py:3803-4126)
// ============================================================================

void SyncHandler::_generate_room_entry(
    SyncResultBuilder& sync_result_builder,
    const RoomSyncResultBuilder& room_builder,
    const std::vector<pcp::Json>& ephemeral_in,
    std::optional<std::map<std::string, pcp::Json>> tags,
    const std::map<std::string, pcp::Json>& account_data,
    std::vector<std::string> sticky_event_ids,
    bool always_include) {
  const bool newly_joined = room_builder.newly_joined;
  const bool full_state =
      room_builder.full_state || newly_joined || sync_result_builder.full_state;
  const auto& events = room_builder.events;

  // Ранний выход при заведомом отсутствии изменений в комнате.
  if (!(always_include || !account_data.empty() || !ephemeral_in.empty() ||
        full_state || !sticky_event_ids.empty())) {
    if (events.has_value() && events->empty() && !tags.has_value()) {
      return;
    }
  }

  const auto& now_token = sync_result_builder.now_token;
  const auto& sync_config = sync_result_builder.sync_config;
  const std::string& room_id = room_builder.room_id;
  const auto& since_token = room_builder.since_token;
  const auto& upto_token = room_builder.upto_token;

  auto span = pcp::logging::start_active_span("sync.generate_room_entry");
  pcp::logging::set_tag("room_id", room_id);
  pcp::logging::log_kv(pcp::Json{
      {"events", events.has_value() ? events->size() : std::size_t{0}},
  });
  pcp::logging::log_kv(pcp::Json{
      {"since_token",
       since_token.has_value() ? pcp::Json(since_token->debug_string())
                               : pcp::Json(nullptr)},
      {"upto_token", upto_token.debug_string()},
      {"end_token", room_builder.end_token.debug_string()},
  });

  TimelineBatch batch = _load_filtered_recents(
      room_id, sync_result_builder, sync_config, upto_token, since_token,
      events, newly_joined);

  pcp::logging::log_kv(pcp::Json{
      {"batch_events", batch.events.size()},
      {"prev_batch", batch.prev_batch.debug_string()},
      {"batch_limited", batch.limited},
  });

  // При full_state всегда загружаем текущие теги комнаты.
  if (full_state) {
    const std::string user_id = sync_config.user.to_string();
    if (store_ && store_->tags) {
      auto fetched_tags = store_->tags->get_tags_for_room(user_id, room_id);
      if (fetched_tags.empty()) {
        tags.reset();
      } else {
        tags = std::move(fetched_tags);
      }
    } else {
      tags.reset();
    }
  }

  // Для синтетических комнат объявлений добавляем тег m.server_notice.
  if (sync_result_builder.synthetic_join_announcement_room_ids.contains(
          room_id)) {
    std::map<std::string, pcp::Json> merged_tags;
    merged_tags.emplace(std::string(kServerNoticeRoomTag), pcp::Json::object());
    if (tags.has_value()) {
      for (const auto& [tag_name, tag_content] : *tags) {
        merged_tags[tag_name] = tag_content;
      }
    }
    tags = std::move(merged_tags);
  }

  std::vector<pcp::Json> account_data_events;
  if (tags.has_value()) {
    pcp::Json tags_obj = pcp::Json::object();
    for (const auto& [tag_name, tag_content] : *tags) {
      tags_obj[tag_name] = tag_content;
    }
    account_data_events.push_back(pcp::Json{
        {"type", std::string(pcp::api::AccountDataTypes::TAG)},
        {"content", pcp::Json{{"tags", std::move(tags_obj)}}},
    });
  }
  for (const auto& [account_data_type, content] : account_data) {
    account_data_events.push_back(pcp::Json{
        {"type", account_data_type},
        {"content", content},
    });
  }

  account_data_events =
      sync_config.filter_collection.filter_room_account_data(
          account_data_events);

  // По спецификации Matrix эфемерные события (m.typing, m.receipt) в ответе /sync
  // не должны содержать поля room_id.
  const auto filtered_ephemeral =
      sync_config.filter_collection.filter_room_ephemeral(ephemeral_in);
  std::vector<pcp::Json> ephemeral;
  ephemeral.reserve(filtered_ephemeral.size());
  for (const auto& ev : filtered_ephemeral) {
    pcp::Json stripped = ev;
    if (stripped.is_object()) {
      stripped.erase("room_id");
    }
    ephemeral.push_back(std::move(stripped));
  }

  if (!(always_include || static_cast<bool>(batch) ||
        !account_data_events.empty() || !ephemeral.empty() || full_state ||
        !sticky_event_ids.empty())) {
    return;
  }

  // MSC4354 sticky-события для присоединённых комнат (исключая уже попавшие в timeline).
  std::vector<pcp::events::FilteredEvent> sticky_events;
  if (room_builder.rtype == "joined" && !sticky_event_ids.empty()) {
    std::unordered_set<std::string> timeline_event_id_set;
    timeline_event_id_set.reserve(batch.events.size());
    for (const auto& fe : batch.events) {
      if (fe.event) {
        timeline_event_id_set.insert(fe.event->event_id());
      }
    }

    // Сохраняем порядок потока sticky_events.
    std::vector<std::string> remaining_sticky_ids;
    remaining_sticky_ids.reserve(sticky_event_ids.size());
    for (auto& eid : sticky_event_ids) {
      if (!timeline_event_id_set.contains(eid)) {
        remaining_sticky_ids.push_back(std::move(eid));
      }
    }

    if (!remaining_sticky_ids.empty() && store_ && store_->events_worker) {
      const auto raw_sticky =
          store_->events_worker->get_events_as_list(remaining_sticky_ids);
      sticky_events = filter_events_for_client_visibility(
          sync_config.user.to_string(), raw_sticky);
    }
  }

  pcp::types::MutableStateMap<pcp::events::EventPtr> state;
  if (!room_builder.out_of_band) {
    state = compute_state_delta(
        room_id, batch, sticky_events, sync_config, since_token,
        room_builder.end_token, full_state,
        /*joined=*/room_builder.rtype == "joined",
        sync_result_builder.lazy_loaded_members);
  }

  // Для клиентов с state_after (MSC4222) out-of-band членство должно попасть в state.
  if (sync_config.use_state_after && events.has_value() && !events->empty()) {
    const auto& last_event = events->back();
    if (last_event && last_event->type() == pcp::api::EventTypes::Member &&
        last_event->state_key().has_value() &&
        *last_event->state_key() == sync_config.user.to_string() &&
        (room_builder.out_of_band ||
         last_event->internal_metadata().is_outlier()) &&
        last_event->internal_metadata().is_out_of_band_membership()) {
      const auto passed = filter_room_state_events(
          sync_config.filter_collection, {last_event});
      if (!passed.empty()) {
        state[{last_event->type(), *last_event->state_key()}] = last_event;
      }
    }
  }

  std::optional<pcp::Json> summary = pcp::Json::object();

  // Включаем блок summary при ленивой загрузке, когда членство могло измениться
  // или при первичной синхронизации.
  if (!room_builder.out_of_band &&
      sync_config.filter_collection.lazy_load_members()) {
    const bool has_member_in_timeline = std::any_of(
        batch.events.begin(), batch.events.end(),
        [](const pcp::events::FilteredEvent& fe) {
          return fe.event && fe.event->type() == pcp::api::EventTypes::Member;
        });
    const bool has_member_in_limited_state =
        batch.limited &&
        std::any_of(state.begin(), state.end(), [](const auto& kv) {
          return kv.first.first == pcp::api::EventTypes::Member;
        });

    if (has_member_in_timeline || has_member_in_limited_state ||
        !since_token.has_value()) {
      summary = compute_summary(room_id, sync_config, batch, state, now_token,
                                sync_result_builder.lazy_loaded_members);
    }
  }

  if (room_builder.rtype == "joined") {
    const bool is_limited_with_since = batch.limited && since_token.has_value();
    const std::size_t state_size = state.size();

    JoinedSyncResult room_sync{
        .room_id = room_id,
        .timeline = std::move(batch),
        .state = std::move(state),
        .ephemeral = std::move(ephemeral),
        .account_data = std::move(account_data_events),
        .sticky = std::move(sticky_events),
        .unread_notifications = pcp::Json::object(),
        .unread_thread_notifications = pcp::Json::object(),
        .summary = std::move(summary),
        .unread_count = 0,
        .is_announcement =
            sync_result_builder.synthetic_join_announcement_room_ids.contains(
                room_id),
    };

    if (static_cast<bool>(room_sync) || always_include) {
      _compute_unread_counts(room_sync, sync_config);
      sync_result_builder.append_joined(std::move(room_sync));
    }

    if (is_limited_with_since) {
      const std::string user_id = sync_config.user.to_string();
      sync_logger()->debugf(
          "Incremental gappy sync of %s for user %s with %zu state events",
          room_id.c_str(), user_id.c_str(), state_size);
    }
  } else if (room_builder.rtype == "archived") {
    ArchivedSyncResult archived_room_sync{
        .room_id = room_id,
        .timeline = std::move(batch),
        .state = std::move(state),
        .account_data = std::move(account_data_events),
    };
    if (static_cast<bool>(archived_room_sync) || always_include) {
      sync_result_builder.append_archived(std::move(archived_room_sync));
    }
  } else {
    throw std::invalid_argument("Unrecognized rtype: " + room_builder.rtype);
  }
}

}  // namespace pcp::handlers

// ============================================================================
// std::hash<pcp::handlers::SyncRequestKey>
// ============================================================================

namespace std {

std::size_t hash<pcp::handlers::SyncRequestKey>::operator()(
    const pcp::handlers::SyncRequestKey& key) const noexcept {
  std::size_t seed = std::hash<std::string>{}(key.user_id);
  seed = pcp::util::caches::hash_combine(seed,
                                         std::hash<std::int64_t>{}(key.timeout));
  seed = pcp::util::caches::hash_combine(
      seed,
      key.since.has_value() ? std::hash<std::string>{}(*key.since)
                            : 0x9e3779b97f4a7c15ULL);
  seed = pcp::util::caches::hash_combine(seed,
                                         std::hash<std::string>{}(key.filter_id));
  seed = pcp::util::caches::hash_combine(seed,
                                         std::hash<bool>{}(key.full_state));
  seed = pcp::util::caches::hash_combine(
      seed,
      key.device_id.has_value() ? std::hash<std::string>{}(*key.device_id)
                                : 0x517cc1b727220a95ULL);
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<bool>{}(key.use_state_after));
  seed = pcp::util::caches::hash_combine(
      seed, std::hash<bool>{}(key.use_unstable_state_after_name));
  for (const auto& part : key.extra_parts) {
    seed = pcp::util::caches::hash_combine(seed, std::hash<std::string>{}(part));
  }
  return seed;
}

}  // namespace std
