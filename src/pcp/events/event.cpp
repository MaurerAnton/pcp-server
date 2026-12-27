#include "pcp/events/event.hpp"

#include "pcp/util/canonical_json.hpp"
#include "pcp/util/hash.hpp"
#include "pcp/util/stringutils.hpp"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <limits>
#include <mutex>
#include <set>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace pcp::events {

namespace {

// Вычисление SHA-256 через OpenSSL 3 EVP.
std::array<std::uint8_t, 32> sha256_evp(std::string_view input) {
  static constexpr std::uint8_t kEmptySentinel = 0;
  std::array<std::uint8_t, 32> digest{};
  unsigned int digest_len = 0;
  const std::uint8_t* ptr =
      input.empty() ? &kEmptySentinel : reinterpret_cast<const std::uint8_t*>(input.data());
  if (EVP_Digest(ptr, input.size(), digest.data(), &digest_len, EVP_sha256(), nullptr) != 1 ||
      digest_len != digest.size()) {
    throw std::runtime_error("OpenSSL EVP_Digest(SHA-256) failed");
  }
  return digest;
}

std::int64_t require_i64(const pcp::Json& val, std::string_view field_name) {
  if (!val.is_number_integer()) {
    throw std::invalid_argument(
        "Field '" + std::string(field_name) + "' must be a 64-bit integer");
  }
  if (val.is_number_unsigned()) {
    const auto u = val.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      throw std::invalid_argument(
          "Field '" + std::string(field_name) + "' exceeds int64 range");
    }
    return static_cast<std::int64_t>(u);
  }
  return val.get<std::int64_t>();
}

std::string require_string(const pcp::Json& val, std::string_view field_name) {
  if (!val.is_string()) {
    throw std::invalid_argument("Field '" + std::string(field_name) + "' must be a string");
  }
  return val.get<std::string>();
}

const pcp::Json& require_field(const pcp::Json& obj, std::string_view field_name) {
  const auto it = obj.find(std::string(field_name));
  if (it == obj.end()) {
    throw std::invalid_argument("Missing required field '" + std::string(field_name) + "'");
  }
  return *it;
}

std::map<std::string, std::string> require_string_map(
    const pcp::Json& val, std::string_view field_name) {
  if (!val.is_object()) {
    throw std::invalid_argument(
        "Field '" + std::string(field_name) + "' must be a JSON object");
  }
  std::map<std::string, std::string> out;
  for (auto it = val.begin(); it != val.end(); ++it) {
    if (!it.value().is_string()) {
      throw std::invalid_argument(
          "Field '" + std::string(field_name) + "' values must be strings");
    }
    out.emplace(it.key(), it.value().get<std::string>());
  }
  return out;
}

std::vector<std::string> require_string_array(
    const pcp::Json& val, std::string_view field_name) {
  if (!val.is_array()) {
    throw std::invalid_argument("Field '" + std::string(field_name) + "' must be an array");
  }
  std::vector<std::string> out;
  out.reserve(val.size());
  for (const auto& elem : val) {
    if (!elem.is_string()) {
      throw std::invalid_argument(
          "Elements of '" + std::string(field_name) + "' must be strings");
    }
    out.push_back(elem.get<std::string>());
  }
  return out;
}

std::vector<EventHashReference> require_v1_event_refs(
    const pcp::Json& val, std::string_view field_name) {
  if (!val.is_array()) {
    throw std::invalid_argument("Field '" + std::string(field_name) + "' must be an array");
  }
  std::vector<EventHashReference> out;
  out.reserve(val.size());
  for (const auto& elem : val) {
    if (!elem.is_array() || elem.size() != 2) {
      throw std::invalid_argument(
          "Elements of '" + std::string(field_name) + "' must be [event_id, hashes] pairs");
    }
    std::string id = require_string(elem[0], field_name);
    auto hashes = require_string_map(elem[1], field_name);
    out.emplace_back(std::move(id), std::move(hashes));
  }
  return out;
}

pcp::Json v1_event_refs_to_json(const std::vector<EventHashReference>& refs) {
  pcp::Json arr = pcp::Json::array();
  for (const auto& [id, hashes] : refs) {
    pcp::Json hash_obj = pcp::Json::object();
    for (const auto& [alg, digest] : hashes) {
      hash_obj[alg] = digest;
    }
    pcp::Json pair_arr = pcp::Json::array();
    pair_arr.push_back(id);
    pair_arr.push_back(std::move(hash_obj));
    arr.push_back(std::move(pair_arr));
  }
  return arr;
}

// Сериализует составные части события в единый плоский JSON-объект Matrix PDU.
pcp::Json serialize_formatted_event(
    const EventCommonFields& common_fields,
    const EventFormatVariant& specific_fields,
    const Signatures& signatures,
    const Unsigned& unsigned_data,
    bool unsigned_for_persistence = false) {
  pcp::Json obj = pcp::Json::object();

  obj[std::string(event_field::SIGNATURES)] = signatures.to_json();
  obj[std::string(event_field::UNSIGNED)] =
      unsigned_for_persistence ? unsigned_data.for_persistence() : unsigned_data.for_event();

  std::visit(
      [&obj](const auto& fmt) {
        using T = std::decay_t<decltype(fmt)>;
        if constexpr (std::is_same_v<T, EventFormatV1>) {
          obj[std::string(event_field::AUTH_EVENTS)] = v1_event_refs_to_json(fmt.auth_events);
          obj[std::string(event_field::PREV_EVENTS)] = v1_event_refs_to_json(fmt.prev_events);
          obj[std::string(event_field::ROOM_ID)] = fmt.room_id;
          obj[std::string(event_field::EVENT_ID)] = fmt.event_id;
        } else if constexpr (std::is_same_v<T, EventFormatV2V3>) {
          obj[std::string(event_field::ROOM_ID)] = fmt.room_id;
          obj[std::string(event_field::AUTH_EVENTS)] = fmt.auth_events;
          obj[std::string(event_field::PREV_EVENTS)] = fmt.prev_events;
        } else if constexpr (std::is_same_v<T, EventFormatV4>) {
          if (fmt.room_id.has_value()) {
            obj[std::string(event_field::ROOM_ID)] = *fmt.room_id;
          }
          obj[std::string(event_field::AUTH_EVENTS)] = fmt.auth_events;
          obj[std::string(event_field::PREV_EVENTS)] = fmt.prev_events;
        } else if constexpr (std::is_same_v<T, EventFormatVMSC4242>) {
          obj[std::string(event_field::PREV_STATE_EVENTS)] = fmt.prev_state_events;
          obj[std::string(event_field::PREV_EVENTS)] = fmt.prev_events;
          if (fmt.room_id.has_value()) {
            obj[std::string(event_field::ROOM_ID)] = *fmt.room_id;
          }
        }
      },
      specific_fields);

  obj[std::string(event_field::CONTENT)] = common_fields.content;
  obj[std::string(event_field::DEPTH)] = common_fields.depth;

  pcp::Json hashes_obj = pcp::Json::object();
  for (const auto& [alg, digest] : common_fields.hashes) {
    hashes_obj[alg] = digest;
  }
  obj[std::string(event_field::HASHES)] = std::move(hashes_obj);

  obj[std::string(event_field::ORIGIN_SERVER_TS)] = common_fields.origin_server_ts;
  obj[std::string(event_field::SENDER)] = common_fields.sender;
  if (common_fields.state_key.has_value()) {
    obj[std::string(event_field::STATE_KEY)] = *common_fields.state_key;
  }
  obj[std::string(event_field::TYPE)] = common_fields.type;

  for (const auto& [k, v] : common_fields.other_fields) {
    obj[k] = v;
  }

  return obj;
}

// Промежуточная структура разобранного события (аналог Rust FormattedEvent).
struct ParsedFormattedEvent {
  std::shared_ptr<EventCommonFields> common_fields;
  std::shared_ptr<EventFormatVariant> specific_fields;
  Signatures signatures;
  Unsigned unsigned_data;

  pcp::Json to_json(bool unsigned_for_persistence = false) const {
    return serialize_formatted_event(
        *common_fields, *specific_fields, signatures, unsigned_data, unsigned_for_persistence);
  }
};

// Парсит JSON-объект события в соответствии с event_format версии комнаты и выполняет валидацию.
ParsedFormattedEvent parse_formatted_event(
    const pcp::Json& obj, const api::RoomVersion& room_version) {
  if (!obj.is_object()) {
    throw std::invalid_argument("Event JSON must be an object");
  }

  // Проверяем корректность UTF-8 и отсутствие NaN/Infinity во всём дереве JSON.
  try {
    pcp::util::validate_canonical_json(obj, pcp::util::CanonicalizationOptions::relaxed());
  } catch (const pcp::util::CanonicalJsonError& err) {
    throw std::invalid_argument(err.what());
  }

  ParsedFormattedEvent parsed;
  parsed.common_fields = std::make_shared<EventCommonFields>();

  std::set<std::string_view> consumed_keys = {
      event_field::SIGNATURES,
      event_field::UNSIGNED,
      event_field::CONTENT,
      event_field::DEPTH,
      event_field::HASHES,
      event_field::ORIGIN_SERVER_TS,
      event_field::SENDER,
      event_field::STATE_KEY,
      event_field::TYPE,
  };

  // Поле signatures опционально (#[serde(default)]).
  if (const auto it = obj.find(std::string(event_field::SIGNATURES)); it != obj.end()) {
    parsed.signatures = Signatures::from_json(*it);
  }

  // Поле unsigned опционально (#[serde(default)]).
  if (const auto it = obj.find(std::string(event_field::UNSIGNED)); it != obj.end()) {
    parsed.unsigned_data = Unsigned::from_json(*it);
  }

  // Общие обязательные поля EventCommonFields.
  const auto& content_val = require_field(obj, event_field::CONTENT);
  if (!content_val.is_object()) {
    throw std::invalid_argument("Field 'content' must be a JSON object");
  }
  parsed.common_fields->content = content_val;
  parsed.common_fields->depth =
      require_i64(require_field(obj, event_field::DEPTH), event_field::DEPTH);
  parsed.common_fields->hashes =
      require_string_map(require_field(obj, event_field::HASHES), event_field::HASHES);
  parsed.common_fields->origin_server_ts = require_i64(
      require_field(obj, event_field::ORIGIN_SERVER_TS), event_field::ORIGIN_SERVER_TS);
  parsed.common_fields->sender =
      require_string(require_field(obj, event_field::SENDER), event_field::SENDER);
  parsed.common_fields->type =
      require_string(require_field(obj, event_field::TYPE), event_field::TYPE);

  // Поле state_key опционально, но если присутствует, обязано быть строкой (не null).
  if (const auto it = obj.find(std::string(event_field::STATE_KEY)); it != obj.end()) {
    parsed.common_fields->state_key = require_string(*it, event_field::STATE_KEY);
  }

  // Разбор полей, специфичных для версии формата событий.
  switch (room_version.event_format) {
    case api::EventFormatVersions::ROOM_V1_V2: {
      consumed_keys.insert(event_field::AUTH_EVENTS);
      consumed_keys.insert(event_field::PREV_EVENTS);
      consumed_keys.insert(event_field::ROOM_ID);
      consumed_keys.insert(event_field::EVENT_ID);

      EventFormatV1 fmt;
      fmt.auth_events = require_v1_event_refs(
          require_field(obj, event_field::AUTH_EVENTS), event_field::AUTH_EVENTS);
      fmt.prev_events = require_v1_event_refs(
          require_field(obj, event_field::PREV_EVENTS), event_field::PREV_EVENTS);
      fmt.room_id =
          require_string(require_field(obj, event_field::ROOM_ID), event_field::ROOM_ID);
      fmt.event_id =
          require_string(require_field(obj, event_field::EVENT_ID), event_field::EVENT_ID);
      parsed.specific_fields = std::make_shared<EventFormatVariant>(std::move(fmt));
      break;
    }

    case api::EventFormatVersions::ROOM_V3:
    case api::EventFormatVersions::ROOM_V4_PLUS: {
      consumed_keys.insert(event_field::ROOM_ID);
      consumed_keys.insert(event_field::AUTH_EVENTS);
      consumed_keys.insert(event_field::PREV_EVENTS);

      EventFormatV2V3 fmt;
      fmt.room_id =
          require_string(require_field(obj, event_field::ROOM_ID), event_field::ROOM_ID);
      fmt.auth_events = require_string_array(
          require_field(obj, event_field::AUTH_EVENTS), event_field::AUTH_EVENTS);
      fmt.prev_events = require_string_array(
          require_field(obj, event_field::PREV_EVENTS), event_field::PREV_EVENTS);
      parsed.specific_fields = std::make_shared<EventFormatVariant>(std::move(fmt));
      break;
    }

    case api::EventFormatVersions::ROOM_V11_HYDRA_PLUS: {
      consumed_keys.insert(event_field::ROOM_ID);
      consumed_keys.insert(event_field::AUTH_EVENTS);
      consumed_keys.insert(event_field::PREV_EVENTS);

      EventFormatV4 fmt;
      if (const auto it = obj.find(std::string(event_field::ROOM_ID)); it != obj.end()) {
        fmt.room_id = require_string(*it, event_field::ROOM_ID);
      }
      fmt.auth_events = require_string_array(
          require_field(obj, event_field::AUTH_EVENTS), event_field::AUTH_EVENTS);
      fmt.prev_events = require_string_array(
          require_field(obj, event_field::PREV_EVENTS), event_field::PREV_EVENTS);
      parsed.specific_fields = std::make_shared<EventFormatVariant>(std::move(fmt));
      break;
    }

    case api::EventFormatVersions::ROOM_VMSC4242: {
      consumed_keys.insert(event_field::PREV_STATE_EVENTS);
      consumed_keys.insert(event_field::PREV_EVENTS);
      consumed_keys.insert(event_field::ROOM_ID);

      EventFormatVMSC4242 fmt;
      fmt.prev_state_events = require_string_array(
          require_field(obj, event_field::PREV_STATE_EVENTS), event_field::PREV_STATE_EVENTS);
      fmt.prev_events = require_string_array(
          require_field(obj, event_field::PREV_EVENTS), event_field::PREV_EVENTS);
      if (const auto it = obj.find(std::string(event_field::ROOM_ID)); it != obj.end()) {
        fmt.room_id = require_string(*it, event_field::ROOM_ID);
      }
      parsed.specific_fields = std::make_shared<EventFormatVariant>(std::move(fmt));
      break;
    }

    default:
      throw std::invalid_argument(
          "Unsupported room version: " + std::string(room_version.identifier));
  }

  // Все остальные поля верхнего уровня сохраняются в other_fields без потерь.
  for (auto it = obj.begin(); it != obj.end(); ++it) {
    if (!consumed_keys.contains(it.key())) {
      parsed.common_fields->other_fields.emplace(it.key(), it.value());
    }
  }

  // Проверка инвариантов конкретного формата событий.
  std::visit(
      [&](const auto& fmt) { fmt.validate(*parsed.common_fields); }, *parsed.specific_fields);

  return parsed;
}

}  // namespace

// ============================================================================
// Signatures
// ============================================================================

struct Signatures::Inner {
  mutable std::shared_mutex mutex;
  SignaturesMap signatures;

  Inner() = default;
  explicit Inner(SignaturesMap sigs) : signatures(std::move(sigs)) {}
  Inner(const Inner& other) : signatures(other.signatures) {}
};

Signatures::Signatures() : inner_(std::make_unique<Inner>()) {}

Signatures::Signatures(SignaturesMap signatures) {
  // Отбрасываем серверы без единой подписи (соответствует Rust Signatures::py_new).
  for (auto it = signatures.begin(); it != signatures.end();) {
    if (it->second.empty()) {
      it = signatures.erase(it);
    } else {
      ++it;
    }
  }
  inner_ = std::make_unique<Inner>(std::move(signatures));
}

Signatures::Signatures(const Signatures& other) {
  if (other.inner_ != nullptr) {
    std::shared_lock lock(other.inner_->mutex);
    inner_ = std::make_unique<Inner>(*other.inner_);
  } else {
    inner_ = std::make_unique<Inner>();
  }
}

Signatures& Signatures::operator=(const Signatures& other) {
  if (this != &other) {
    Signatures copy(other);
    std::swap(inner_, copy.inner_);
  }
  return *this;
}

Signatures::Signatures(Signatures&& other) noexcept = default;
Signatures& Signatures::operator=(Signatures&& other) noexcept = default;
Signatures::~Signatures() = default;

Signatures::Inner& Signatures::require_inner() const {
  if (inner_ == nullptr) {
    throw std::logic_error("Signatures is in a moved-from state");
  }
  return *inner_;
}

Signatures Signatures::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw std::invalid_argument("Signatures must be a JSON object");
  }
  SignaturesMap map;
  for (auto server_it = j.begin(); server_it != j.end(); ++server_it) {
    if (!server_it.value().is_object()) {
      throw std::invalid_argument(
          "Signatures entry for server '" + server_it.key() + "' must be a JSON object");
    }
    std::map<std::string, std::string> server_sigs;
    for (auto key_it = server_it.value().begin(); key_it != server_it.value().end(); ++key_it) {
      if (!key_it.value().is_string()) {
        throw std::invalid_argument(
            "Signature value for '" + server_it.key() + "' / '" + key_it.key() +
            "' must be a string");
      }
      server_sigs.emplace(key_it.key(), key_it.value().get<std::string>());
    }
    map.emplace(server_it.key(), std::move(server_sigs));
  }
  // Сохраняем десериализованную карту как есть (точное соответствие serde::Deserialize).
  Signatures result;
  result.inner_->signatures = std::move(map);
  return result;
}

Signatures Signatures::deep_copy() const {
  return Signatures(*this);
}

bool Signatures::contains(std::string_view server_name) const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.signatures.find(std::string(server_name)) != inner.signatures.end();
}

std::size_t Signatures::size() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.signatures.size();
}

bool Signatures::empty() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.signatures.empty();
}

std::optional<std::string> Signatures::get_signature(
    std::string_view server_name, std::string_view key_id) const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  const auto server_it = inner.signatures.find(std::string(server_name));
  if (server_it == inner.signatures.end()) {
    return std::nullopt;
  }
  const auto key_it = server_it->second.find(std::string(key_id));
  if (key_it == server_it->second.end()) {
    return std::nullopt;
  }
  return key_it->second;
}

std::optional<std::map<std::string, std::string>> Signatures::get_server_signatures(
    std::string_view server_name) const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  const auto server_it = inner.signatures.find(std::string(server_name));
  if (server_it == inner.signatures.end()) {
    return std::nullopt;
  }
  return server_it->second;
}

std::map<std::string, std::string> Signatures::at(std::string_view server_name) const {
  auto opt = get_server_signatures(server_name);
  if (!opt.has_value()) {
    throw std::out_of_range("No signatures for server '" + std::string(server_name) + "'");
  }
  return *opt;
}

std::vector<std::string> Signatures::server_names() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  std::vector<std::string> servers;
  servers.reserve(inner.signatures.size());
  for (const auto& [server, _] : inner.signatures) {
    servers.push_back(server);
  }
  return servers;
}

void Signatures::add_signature(
    std::string server_name, std::string key_id, std::string signature) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.signatures[std::move(server_name)][std::move(key_id)] = std::move(signature);
}

void Signatures::update(const SignaturesMap& other) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  for (const auto& [server_name, server_sigs] : other) {
    if (!server_sigs.empty()) {
      inner.signatures[server_name] = server_sigs;
    } else {
      inner.signatures.erase(server_name);
    }
  }
}

void Signatures::update(const pcp::Json& other) const {
  if (!other.is_object()) {
    throw std::invalid_argument("Signatures::update expects a JSON object");
  }
  SignaturesMap map;
  for (auto server_it = other.begin(); server_it != other.end(); ++server_it) {
    if (!server_it.value().is_object()) {
      throw std::invalid_argument(
          "Signatures entry for server '" + server_it.key() + "' must be a JSON object");
    }
    std::map<std::string, std::string> server_sigs;
    for (auto key_it = server_it.value().begin(); key_it != server_it.value().end(); ++key_it) {
      if (!key_it.value().is_string()) {
        throw std::invalid_argument(
            "Signature value for '" + server_it.key() + "' / '" + key_it.key() +
            "' must be a string");
      }
      server_sigs.emplace(key_it.key(), key_it.value().get<std::string>());
    }
    map.emplace(server_it.key(), std::move(server_sigs));
  }
  update(map);
}

SignaturesMap Signatures::as_map() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.signatures;
}

pcp::Json Signatures::as_dict() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  pcp::Json obj = pcp::Json::object();
  for (const auto& [server, key_map] : inner.signatures) {
    pcp::Json server_obj = pcp::Json::object();
    for (const auto& [key_id, sig] : key_map) {
      server_obj[key_id] = sig;
    }
    obj[server] = std::move(server_obj);
  }
  return obj;
}

std::string Signatures::repr() const {
  return "Signatures(" + as_dict().dump() + ")";
}

bool Signatures::operator==(const Signatures& other) const {
  if (this == &other) {
    return true;
  }
  const auto& lhs = require_inner();
  const auto& rhs = other.require_inner();
  std::shared_lock lock_lhs(lhs.mutex, std::defer_lock);
  std::shared_lock lock_rhs(rhs.mutex, std::defer_lock);
  std::lock(lock_lhs, lock_rhs);
  return lhs.signatures == rhs.signatures;
}

std::ostream& operator<<(std::ostream& os, const Signatures& signatures) {
  return os << signatures.repr();
}

void to_json(pcp::Json& j, const Signatures& signatures) {
  j = signatures.to_json();
}

void from_json(const pcp::Json& j, Signatures& signatures) {
  signatures = Signatures::from_json(j);
}

// ============================================================================
// Unsigned
// ============================================================================

std::optional<UnsignedField> parse_unsigned_field(std::string_view key) noexcept {
  if (key == unsigned_field::AGE_TS) {
    return UnsignedField::AgeTs;
  }
  if (key == unsigned_field::REPLACES_STATE) {
    return UnsignedField::ReplacesState;
  }
  if (key == unsigned_field::INVITE_ROOM_STATE) {
    return UnsignedField::InviteRoomState;
  }
  if (key == unsigned_field::KNOCK_ROOM_STATE) {
    return UnsignedField::KnockRoomState;
  }
  if (key == unsigned_field::PREV_CONTENT) {
    return UnsignedField::PrevContent;
  }
  if (key == unsigned_field::PREV_SENDER) {
    return UnsignedField::PrevSender;
  }
  return std::nullopt;
}

struct Unsigned::Inner {
  mutable std::shared_mutex mutex;

  // Поля, сохраняемые в базе данных (PersistedUnsignedFields).
  std::optional<pcp::Json> age_ts;  // Гарантированно JSON-число (is_number()).
  std::optional<std::string> replaces_state;
  std::optional<std::vector<pcp::Json>> invite_room_state;
  std::optional<std::vector<pcp::Json>> knock_room_state;

  // Поля, существующие только в памяти.
  std::optional<pcp::Json> prev_content;
  std::optional<std::string> prev_sender;

  Inner() = default;

  Inner(const Inner& other)
      : age_ts(other.age_ts),
        replaces_state(other.replaces_state),
        invite_room_state(other.invite_room_state),
        knock_room_state(other.knock_room_state),
        prev_content(other.prev_content),
        prev_sender(other.prev_sender) {}

  pcp::Json for_persistence_unlocked() const {
    pcp::Json obj = pcp::Json::object();
    if (age_ts.has_value()) {
      obj[std::string(unsigned_field::AGE_TS)] = *age_ts;
    }
    if (replaces_state.has_value()) {
      obj[std::string(unsigned_field::REPLACES_STATE)] = *replaces_state;
    }
    if (invite_room_state.has_value()) {
      obj[std::string(unsigned_field::INVITE_ROOM_STATE)] = *invite_room_state;
    }
    if (knock_room_state.has_value()) {
      obj[std::string(unsigned_field::KNOCK_ROOM_STATE)] = *knock_room_state;
    }
    return obj;
  }

  pcp::Json for_event_unlocked() const {
    pcp::Json obj = for_persistence_unlocked();
    if (prev_content.has_value()) {
      obj[std::string(unsigned_field::PREV_CONTENT)] = *prev_content;
    }
    if (prev_sender.has_value()) {
      obj[std::string(unsigned_field::PREV_SENDER)] = *prev_sender;
    }
    return obj;
  }

  bool equals_unlocked(const Inner& other) const {
    return age_ts == other.age_ts && replaces_state == other.replaces_state &&
           invite_room_state == other.invite_room_state &&
           knock_room_state == other.knock_room_state && prev_content == other.prev_content &&
           prev_sender == other.prev_sender;
  }
};

Unsigned::Unsigned() : inner_(std::make_unique<Inner>()) {}

Unsigned::Unsigned(const Unsigned& other) {
  if (other.inner_ != nullptr) {
    std::shared_lock lock(other.inner_->mutex);
    inner_ = std::make_unique<Inner>(*other.inner_);
  } else {
    inner_ = std::make_unique<Inner>();
  }
}

Unsigned& Unsigned::operator=(const Unsigned& other) {
  if (this != &other) {
    Unsigned copy(other);
    std::swap(inner_, copy.inner_);
  }
  return *this;
}

Unsigned::Unsigned(Unsigned&& other) noexcept = default;
Unsigned& Unsigned::operator=(Unsigned&& other) noexcept = default;
Unsigned::~Unsigned() = default;

Unsigned::Inner& Unsigned::require_inner() const {
  if (inner_ == nullptr) {
    throw std::logic_error("Unsigned is in a moved-from state");
  }
  return *inner_;
}

Unsigned Unsigned::from_json(const pcp::Json& j) {
  if (!j.is_object()) {
    throw std::invalid_argument("Unsigned must be a JSON object");
  }
  Unsigned result;
  auto& inner = result.require_inner();

  if (const auto it = j.find(std::string(unsigned_field::AGE_TS));
      it != j.end() && !it->is_null()) {
    if (!it->is_number() || (it->is_number_float() && !std::isfinite(it->get<double>()))) {
      throw std::invalid_argument("Unsigned field 'age_ts' must be a finite number");
    }
    inner.age_ts = *it;
  }
  if (const auto it = j.find(std::string(unsigned_field::REPLACES_STATE));
      it != j.end() && !it->is_null()) {
    if (!it->is_string()) {
      throw std::invalid_argument("Unsigned field 'replaces_state' must be a string");
    }
    inner.replaces_state = it->get<std::string>();
  }
  if (const auto it = j.find(std::string(unsigned_field::INVITE_ROOM_STATE));
      it != j.end() && !it->is_null()) {
    if (!it->is_array()) {
      throw std::invalid_argument("Unsigned field 'invite_room_state' must be an array");
    }
    inner.invite_room_state = it->get<std::vector<pcp::Json>>();
  }
  if (const auto it = j.find(std::string(unsigned_field::KNOCK_ROOM_STATE));
      it != j.end() && !it->is_null()) {
    if (!it->is_array()) {
      throw std::invalid_argument("Unsigned field 'knock_room_state' must be an array");
    }
    inner.knock_room_state = it->get<std::vector<pcp::Json>>();
  }
  if (const auto it = j.find(std::string(unsigned_field::PREV_CONTENT));
      it != j.end() && !it->is_null()) {
    inner.prev_content = *it;
  }
  if (const auto it = j.find(std::string(unsigned_field::PREV_SENDER));
      it != j.end() && !it->is_null()) {
    if (!it->is_string()) {
      throw std::invalid_argument("Unsigned field 'prev_sender' must be a string");
    }
    inner.prev_sender = it->get<std::string>();
  }

  return result;
}

Unsigned Unsigned::from_json_str(std::string_view unsigned_json) {
  try {
    const pcp::Json parsed = pcp::util::decode_json(unsigned_json);
    return from_json(parsed);
  } catch (const pcp::util::CanonicalJsonError& err) {
    throw std::invalid_argument(std::string("Failed to parse unsigned: ") + err.what());
  }
}

Unsigned Unsigned::deep_copy() const {
  return Unsigned(*this);
}

bool Unsigned::contains(std::string_view key) const {
  const auto field = parse_unsigned_field(key);
  if (!field.has_value()) {
    return false;
  }
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  switch (*field) {
    case UnsignedField::AgeTs:
      return inner.age_ts.has_value();
    case UnsignedField::ReplacesState:
      return inner.replaces_state.has_value();
    case UnsignedField::InviteRoomState:
      return inner.invite_room_state.has_value();
    case UnsignedField::KnockRoomState:
      return inner.knock_room_state.has_value();
    case UnsignedField::PrevContent:
      return inner.prev_content.has_value();
    case UnsignedField::PrevSender:
      return inner.prev_sender.has_value();
  }
  return false;
}

bool Unsigned::empty() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return !inner.age_ts.has_value() && !inner.replaces_state.has_value() &&
         !inner.invite_room_state.has_value() && !inner.knock_room_state.has_value() &&
         !inner.prev_content.has_value() && !inner.prev_sender.has_value();
}

pcp::Json Unsigned::at(std::string_view key) const {
  auto opt = get(key);
  if (!opt.has_value()) {
    throw std::out_of_range("Unsigned has no key '" + std::string(key) + "'");
  }
  return std::move(*opt);
}

std::optional<pcp::Json> Unsigned::get(std::string_view key) const {
  const auto field = parse_unsigned_field(key);
  if (!field.has_value()) {
    return std::nullopt;
  }
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  switch (*field) {
    case UnsignedField::AgeTs:
      return inner.age_ts;
    case UnsignedField::ReplacesState:
      if (inner.replaces_state.has_value()) {
        return pcp::Json(*inner.replaces_state);
      }
      return std::nullopt;
    case UnsignedField::InviteRoomState:
      if (inner.invite_room_state.has_value()) {
        return pcp::Json(*inner.invite_room_state);
      }
      return std::nullopt;
    case UnsignedField::KnockRoomState:
      if (inner.knock_room_state.has_value()) {
        return pcp::Json(*inner.knock_room_state);
      }
      return std::nullopt;
    case UnsignedField::PrevContent:
      return inner.prev_content;
    case UnsignedField::PrevSender:
      if (inner.prev_sender.has_value()) {
        return pcp::Json(*inner.prev_sender);
      }
      return std::nullopt;
  }
  return std::nullopt;
}

pcp::Json Unsigned::get(std::string_view key, pcp::Json default_value) const {
  auto opt = get(key);
  if (opt.has_value()) {
    return std::move(*opt);
  }
  return default_value;
}

void Unsigned::set(std::string_view key, pcp::Json value) const {
  const auto field = parse_unsigned_field(key);
  if (!field.has_value()) {
    throw std::out_of_range("Unsigned has no key '" + std::string(key) + "'");
  }
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  switch (*field) {
    case UnsignedField::AgeTs:
      if (!value.is_number() ||
          (value.is_number_float() && !std::isfinite(value.get<double>()))) {
        throw std::invalid_argument("Unsigned field 'age_ts' must be a finite number");
      }
      inner.age_ts = std::move(value);
      return;
    case UnsignedField::ReplacesState:
      if (!value.is_string()) {
        throw std::invalid_argument("Unsigned field 'replaces_state' must be a string");
      }
      inner.replaces_state = value.get<std::string>();
      return;
    case UnsignedField::InviteRoomState:
      if (!value.is_array()) {
        throw std::invalid_argument("Unsigned field 'invite_room_state' must be an array");
      }
      inner.invite_room_state = value.get<std::vector<pcp::Json>>();
      return;
    case UnsignedField::KnockRoomState:
      if (!value.is_array()) {
        throw std::invalid_argument("Unsigned field 'knock_room_state' must be an array");
      }
      inner.knock_room_state = value.get<std::vector<pcp::Json>>();
      return;
    case UnsignedField::PrevContent:
      inner.prev_content = std::move(value);
      return;
    case UnsignedField::PrevSender:
      if (!value.is_string()) {
        throw std::invalid_argument("Unsigned field 'prev_sender' must be a string");
      }
      inner.prev_sender = value.get<std::string>();
      return;
  }
}

void Unsigned::erase(std::string_view key) const {
  const auto field = parse_unsigned_field(key);
  if (!field.has_value()) {
    throw std::out_of_range("Unsigned has no key '" + std::string(key) + "'");
  }
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  switch (*field) {
    case UnsignedField::AgeTs:
      inner.age_ts.reset();
      return;
    case UnsignedField::ReplacesState:
      inner.replaces_state.reset();
      return;
    case UnsignedField::InviteRoomState:
      inner.invite_room_state.reset();
      return;
    case UnsignedField::KnockRoomState:
      inner.knock_room_state.reset();
      return;
    case UnsignedField::PrevContent:
      inner.prev_content.reset();
      return;
    case UnsignedField::PrevSender:
      inner.prev_sender.reset();
      return;
  }
}

std::optional<std::int64_t> Unsigned::age_ts() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  if (!inner.age_ts.has_value() || !inner.age_ts->is_number_integer()) {
    return std::nullopt;
  }
  if (inner.age_ts->is_number_unsigned()) {
    const auto u = inner.age_ts->get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return std::nullopt;
    }
    return static_cast<std::int64_t>(u);
  }
  return inner.age_ts->get<std::int64_t>();
}

std::optional<pcp::Json> Unsigned::age_ts_json() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.age_ts;
}

void Unsigned::set_age_ts(std::optional<std::int64_t> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  if (value.has_value()) {
    inner.age_ts = pcp::Json(*value);
  } else {
    inner.age_ts.reset();
  }
}

std::optional<std::string> Unsigned::replaces_state() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.replaces_state;
}

void Unsigned::set_replaces_state(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.replaces_state = std::move(value);
}

std::optional<std::vector<pcp::Json>> Unsigned::invite_room_state() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.invite_room_state;
}

void Unsigned::set_invite_room_state(std::optional<std::vector<pcp::Json>> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.invite_room_state = std::move(value);
}

std::optional<std::vector<pcp::Json>> Unsigned::knock_room_state() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.knock_room_state;
}

void Unsigned::set_knock_room_state(std::optional<std::vector<pcp::Json>> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.knock_room_state = std::move(value);
}

std::optional<pcp::Json> Unsigned::prev_content() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.prev_content;
}

void Unsigned::set_prev_content(std::optional<pcp::Json> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.prev_content = std::move(value);
}

std::optional<std::string> Unsigned::prev_sender() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.prev_sender;
}

void Unsigned::set_prev_sender(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.prev_sender = std::move(value);
}

pcp::Json Unsigned::for_persistence() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.for_persistence_unlocked();
}

pcp::Json Unsigned::for_event() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.for_event_unlocked();
}

std::string Unsigned::repr() const {
  return "Unsigned(" + for_event().dump() + ")";
}

bool Unsigned::operator==(const Unsigned& other) const {
  if (this == &other) {
    return true;
  }
  const auto& lhs = require_inner();
  const auto& rhs = other.require_inner();
  std::shared_lock lock_lhs(lhs.mutex, std::defer_lock);
  std::shared_lock lock_rhs(rhs.mutex, std::defer_lock);
  std::lock(lock_lhs, lock_rhs);
  return lhs.equals_unlocked(rhs);
}

std::ostream& operator<<(std::ostream& os, const Unsigned& unsigned_data) {
  return os << unsigned_data.repr();
}

void to_json(pcp::Json& j, const Unsigned& unsigned_data) {
  j = unsigned_data.to_json();
}

void from_json(const pcp::Json& j, Unsigned& unsigned_data) {
  unsigned_data = Unsigned::from_json(j);
}

// ============================================================================
// EventCommonFields и форматы событий (V1, V2V3, V4, VMSC4242)
// ============================================================================

std::optional<std::pair<std::string_view, std::string_view>>
EventCommonFields::type_state_key_tuple() const noexcept {
  if (!state_key.has_value()) {
    return std::nullopt;
  }
  return std::pair<std::string_view, std::string_view>{type, *state_key};
}

void EventFormatV1::validate(const EventCommonFields& /*common_fields*/) const {}

std::vector<std::string> EventFormatV1::auth_event_ids() const {
  std::vector<std::string> ids;
  ids.reserve(auth_events.size());
  for (const auto& [id, _] : auth_events) {
    ids.push_back(id);
  }
  return ids;
}

std::vector<std::string> EventFormatV1::prev_event_ids() const {
  std::vector<std::string> ids;
  ids.reserve(prev_events.size());
  for (const auto& [id, _] : prev_events) {
    ids.push_back(id);
  }
  return ids;
}

void EventFormatV2V3::validate(const EventCommonFields& common_fields) const {
  if (common_fields.other_fields.contains(std::string(event_field::EVENT_ID))) {
    throw std::invalid_argument("v2/v3 events must not have an explicit event_id");
  }
}

std::vector<std::string> EventFormatV2V3::auth_event_ids() const {
  return auth_events;
}

std::vector<std::string> EventFormatV2V3::prev_event_ids() const {
  return prev_events;
}

std::optional<std::string> validate_optional_room_id(
    const std::optional<std::string>& room_id, const EventCommonFields& common_fields) {
  const auto key_tuple = common_fields.type_state_key_tuple();
  const bool is_create_event =
      key_tuple.has_value() && key_tuple->first == event_type::M_ROOM_CREATE &&
      key_tuple->second.empty();

  if (!is_create_event) {
    if (!room_id.has_value()) {
      throw std::invalid_argument("non-create event must have a room ID");
    }
    if (!room_id->starts_with('!')) {
      throw std::invalid_argument("room_id must start with '!': " + *room_id);
    }
    return *room_id;
  }

  if (room_id.has_value()) {
    throw std::invalid_argument("create event must not have a room ID");
  }
  return std::nullopt;
}

std::string get_room_id_for_optional_room_id(
    const std::optional<std::string>& room_id,
    std::string_view event_id,
    const EventCommonFields& common_fields) {
  auto validated = validate_optional_room_id(room_id, common_fields);
  if (validated.has_value()) {
    return std::move(*validated);
  }
  // Для события m.room.create в v12 / HydraV11 room_id выводится заменой ведущего '$' на '!'.
  if (!event_id.starts_with('$')) {
    throw std::invalid_argument(
        "Create event ID does not start with '$': " + std::string(event_id));
  }
  std::string derived;
  derived.reserve(event_id.size());
  derived.push_back('!');
  derived.append(event_id.substr(1));
  return derived;
}

void EventFormatV4::validate(const EventCommonFields& common_fields) const {
  if (common_fields.other_fields.contains(std::string(event_field::EVENT_ID))) {
    throw std::invalid_argument("v4 events must not have an explicit event_id");
  }
  (void)validate_optional_room_id(room_id, common_fields);
}

std::string EventFormatV4::resolve_room_id(
    std::string_view event_id, const EventCommonFields& common_fields) const {
  return get_room_id_for_optional_room_id(room_id, event_id, common_fields);
}

std::vector<std::string> EventFormatV4::auth_event_ids(
    const EventCommonFields& common_fields) const {
  const auto key_tuple = common_fields.type_state_key_tuple();
  const bool is_create =
      key_tuple.has_value() && key_tuple->first == event_type::M_ROOM_CREATE &&
      key_tuple->second.empty();

  if (is_create) {
    // Само событие m.room.create не имеет неявных auth_events.
    return auth_events;
  }

  if (!room_id.has_value()) {
    throw std::invalid_argument("non-create event has no room_id");
  }
  if (!room_id->starts_with('!')) {
    throw std::invalid_argument("room_id must start with '!': " + *room_id);
  }

  std::string create_event_id;
  create_event_id.reserve(room_id->size());
  create_event_id.push_back('$');
  create_event_id.append(std::string_view(*room_id).substr(1));

  if (std::find(auth_events.begin(), auth_events.end(), create_event_id) != auth_events.end()) {
    throw std::invalid_argument(
        "The create event ID is implicitly part of the auth chain and should not be explicitly "
        "be in the auth_events");
  }

  std::vector<std::string> result = auth_events;
  result.push_back(std::move(create_event_id));
  return result;
}

std::vector<std::string> EventFormatV4::prev_event_ids() const {
  return prev_events;
}

void EventFormatVMSC4242::validate(const EventCommonFields& common_fields) const {
  if (common_fields.other_fields.contains(std::string(event_field::AUTH_EVENTS))) {
    throw std::invalid_argument("MSC4242 events must not have explicit auth_events");
  }
  if (common_fields.other_fields.contains(std::string(event_field::EVENT_ID))) {
    throw std::invalid_argument("MSC4242 events must not have an explicit event_id");
  }
  (void)validate_optional_room_id(room_id, common_fields);
}

std::string EventFormatVMSC4242::resolve_room_id(
    std::string_view event_id, const EventCommonFields& common_fields) const {
  return get_room_id_for_optional_room_id(room_id, event_id, common_fields);
}

std::vector<std::string> EventFormatVMSC4242::auth_event_ids(const EventBase& event) const {
  auto calculated = event.internal_metadata().get_calculated_auth_event_ids();
  if (!calculated.has_value()) {
    throw std::logic_error(
        "'EventInternalMetadata' has no attribute 'calculated_auth_event_ids'");
  }

  const auto key_tuple = event.common_fields().type_state_key_tuple();
  const bool is_create =
      key_tuple.has_value() && key_tuple->first == event_type::M_ROOM_CREATE &&
      key_tuple->second.empty();

  if (!is_create && calculated->empty()) {
    throw std::logic_error(
        "auth_event_ids has not been calculated for event_id='" + event.event_id() +
        "'. This is most likely a Synapse programming error.");
  }

  return *calculated;
}

std::vector<std::string> EventFormatVMSC4242::prev_event_ids() const {
  return prev_events;
}

// ============================================================================
// StrippedStateEvent
// ============================================================================

pcp::Json StrippedStateEvent::as_json_dict() const {
  pcp::Json obj = pcp::Json::object();
  obj[std::string(event_field::TYPE)] = type;
  obj[std::string(event_field::STATE_KEY)] = state_key;
  obj[std::string(event_field::SENDER)] = sender;
  obj[std::string(event_field::CONTENT)] = content;
  return obj;
}

std::optional<StrippedStateEvent> StrippedStateEvent::from_json_dict(
    const pcp::Json& raw_stripped_event) {
  if (!raw_stripped_event.is_object()) {
    return std::nullopt;
  }
  const auto type_it = raw_stripped_event.find(std::string(event_field::TYPE));
  const auto sk_it = raw_stripped_event.find(std::string(event_field::STATE_KEY));
  const auto sender_it = raw_stripped_event.find(std::string(event_field::SENDER));
  const auto content_it = raw_stripped_event.find(std::string(event_field::CONTENT));
  if (type_it == raw_stripped_event.end() || sk_it == raw_stripped_event.end() ||
      sender_it == raw_stripped_event.end() || content_it == raw_stripped_event.end()) {
    return std::nullopt;
  }
  if (!type_it->is_string() || !sk_it->is_string() || !sender_it->is_string() ||
      !content_it->is_object()) {
    return std::nullopt;
  }
  return StrippedStateEvent{
      type_it->get<std::string>(),
      sk_it->get<std::string>(),
      sender_it->get<std::string>(),
      *content_it,
  };
}

void to_json(pcp::Json& j, const StrippedStateEvent& event) {
  j = event.as_json_dict();
}

// ============================================================================
// EventBase
// ============================================================================

EventBase::EventBase(
    PassKey,
    std::shared_ptr<const EventCommonFields> common_fields,
    std::shared_ptr<const EventFormatVariant> specific_fields,
    Signatures signatures,
    Unsigned unsigned_data,
    std::string event_id,
    std::string room_id,
    api::RoomVersion room_version,
    EventInternalMetadata internal_metadata,
    std::optional<std::string> rejected_reason)
    : common_fields_(std::move(common_fields)),
      specific_fields_(std::move(specific_fields)),
      signatures_(std::move(signatures)),
      unsigned_(std::move(unsigned_data)),
      event_id_(std::move(event_id)),
      room_id_(std::move(room_id)),
      room_version_(room_version),
      internal_metadata_(std::move(internal_metadata)),
      rejected_reason_(std::move(rejected_reason)) {}

MutableEventPtr EventBase::from_dict(
    const pcp::Json& event_dict,
    const api::RoomVersion& room_version,
    EventInternalMetadata metadata,
    std::optional<std::string> rejected_reason) {
  ParsedFormattedEvent parsed;
  try {
    parsed = parse_formatted_event(event_dict, room_version);
  } catch (const std::exception& err) {
    throw std::invalid_argument(
        "Failed to parse event for room version " + std::string(room_version.identifier) + ": " +
        err.what());
  }

  std::string computed_event_id;
  if (const auto* v1 = std::get_if<EventFormatV1>(parsed.specific_fields.get())) {
    computed_event_id = v1->event_id;
  } else {
    try {
      const pcp::Json normalized = parsed.to_json();
      computed_event_id = calculate_event_id(normalized, room_version);
    } catch (const std::exception& err) {
      throw std::invalid_argument(std::string("Failed to calculate event_id: ") + err.what());
    }
  }

  std::string computed_room_id;
  try {
    computed_room_id = std::visit(
        [&](const auto& fmt) -> std::string {
          using T = std::decay_t<decltype(fmt)>;
          if constexpr (std::is_same_v<T, EventFormatV1>) {
            return fmt.room_id;
          } else if constexpr (std::is_same_v<T, EventFormatV2V3>) {
            return fmt.room_id;
          } else if constexpr (std::is_same_v<T, EventFormatV4>) {
            return fmt.resolve_room_id(computed_event_id, *parsed.common_fields);
          } else {
            return fmt.resolve_room_id(computed_event_id, *parsed.common_fields);
          }
        },
        *parsed.specific_fields);
  } catch (const std::exception& err) {
    throw std::invalid_argument(
        "Failed to calculate room_id for event " + computed_event_id + ": " + err.what());
  }

  // Синхронизируем rejected_reason между EventBase и EventInternalMetadata.
  if (!rejected_reason.has_value()) {
    rejected_reason = metadata.rejected_reason();
  } else {
    metadata.set_rejected_reason(rejected_reason);
  }

  return std::make_shared<EventBase>(
      PassKey{},
      std::const_pointer_cast<const EventCommonFields>(std::move(parsed.common_fields)),
      std::const_pointer_cast<const EventFormatVariant>(std::move(parsed.specific_fields)),
      std::move(parsed.signatures),
      std::move(parsed.unsigned_data),
      std::move(computed_event_id),
      std::move(computed_room_id),
      room_version,
      std::move(metadata),
      std::move(rejected_reason));
}

MutableEventPtr EventBase::from_json_str(
    std::string_view event_json,
    const api::RoomVersion& room_version,
    EventInternalMetadata metadata,
    std::optional<std::string> rejected_reason) {
  pcp::Json parsed_json;
  try {
    parsed_json = pcp::util::decode_json(event_json);
  } catch (const std::exception& err) {
    throw std::invalid_argument(
        "Failed to parse event for room version " + std::string(room_version.identifier) + ": " +
        err.what());
  }
  return from_dict(parsed_json, room_version, std::move(metadata), std::move(rejected_reason));
}

const std::string& EventBase::require_state_key() const {
  if (!common_fields_->state_key.has_value()) {
    throw std::logic_error("Event is not a state event: no state_key");
  }
  return *common_fields_->state_key;
}

std::optional<types::StateKey> EventBase::state_key_tuple() const {
  if (!common_fields_->state_key.has_value()) {
    return std::nullopt;
  }
  return types::StateKey{common_fields_->type, *common_fields_->state_key};
}

std::optional<std::string> EventBase::membership() const {
  if (common_fields_->type != event_type::M_ROOM_MEMBER) {
    return std::nullopt;
  }
  const auto it = common_fields_->content.find(std::string(membership_field::MEMBERSHIP));
  if (it == common_fields_->content.end() || !it->is_string()) {
    return std::nullopt;
  }
  return it->get<std::string>();
}

std::optional<pcp::Json> EventBase::membership_value() const {
  if (common_fields_->type != event_type::M_ROOM_MEMBER) {
    return std::nullopt;
  }
  const auto it = common_fields_->content.find(std::string(membership_field::MEMBERSHIP));
  if (it == common_fields_->content.end()) {
    return std::nullopt;
  }
  return std::optional<pcp::Json>(*it);
}

std::vector<std::string> EventBase::prev_event_ids() const {
  return std::visit([](const auto& fmt) { return fmt.prev_event_ids(); }, *specific_fields_);
}

std::vector<std::string> EventBase::auth_event_ids() const {
  return std::visit(
      [this](const auto& fmt) -> std::vector<std::string> {
        using T = std::decay_t<decltype(fmt)>;
        if constexpr (std::is_same_v<T, EventFormatV1>) {
          return fmt.auth_event_ids();
        } else if constexpr (std::is_same_v<T, EventFormatV2V3>) {
          return fmt.auth_event_ids();
        } else if constexpr (std::is_same_v<T, EventFormatV4>) {
          return fmt.auth_event_ids(*common_fields_);
        } else {
          return fmt.auth_event_ids(*this);
        }
      },
      *specific_fields_);
}

std::vector<std::string> EventBase::prev_state_events() const {
  const auto* msc = std::get_if<EventFormatVMSC4242>(specific_fields_.get());
  if (msc == nullptr) {
    throw std::logic_error("prev_state_events is only available on MSC4242 events");
  }
  return msc->prev_state_events;
}

std::optional<std::vector<std::string>> EventBase::try_prev_state_events() const {
  const auto* msc = std::get_if<EventFormatVMSC4242>(specific_fields_.get());
  if (msc == nullptr) {
    return std::nullopt;
  }
  return msc->prev_state_events;
}

std::optional<pcp::Json> EventBase::redacts_json() const {
  if (room_version_.updated_redaction_rules) {
    const auto it = common_fields_->content.find(std::string(redaction_field::REDACTS));
    if (it == common_fields_->content.end()) {
      return std::nullopt;
    }
    return std::optional<pcp::Json>(*it);
  }
  const auto it = common_fields_->other_fields.find(std::string(redaction_field::REDACTS));
  if (it == common_fields_->other_fields.end()) {
    return std::nullopt;
  }
  return std::optional<pcp::Json>(it->second);
}

std::optional<std::string> EventBase::redacts() const {
  const auto raw = redacts_json();
  if (!raw.has_value() || !raw->is_string()) {
    return std::nullopt;
  }
  return raw->get<std::string>();
}

pcp::Json EventBase::get_dict() const {
  return serialize_formatted_event(
      *common_fields_, *specific_fields_, signatures_, unsigned_, false);
}

pcp::Json EventBase::get_dict_for_persistence() const {
  return serialize_formatted_event(
      *common_fields_, *specific_fields_, signatures_, unsigned_, true);
}

pcp::Json EventBase::get_pdu_json(std::optional<std::int64_t> time_now) const {
  pcp::Json dict = get_dict();

  if (const auto unsigned_it = dict.find(std::string(event_field::UNSIGNED));
      unsigned_it != dict.end() && unsigned_it->is_object()) {
    auto& unsigned_obj = *unsigned_it;

    if (time_now.has_value()) {
      if (const auto age_ts_it = unsigned_obj.find(std::string(unsigned_field::AGE_TS));
          age_ts_it != unsigned_obj.end()) {
        const std::int64_t age_ts = require_i64(*age_ts_it, unsigned_field::AGE_TS);
        unsigned_obj[std::string(unsigned_field::AGE)] = *time_now - age_ts;
        unsigned_obj.erase(std::string(unsigned_field::AGE_TS));
      }
    }

    unsigned_obj.erase(std::string(unsigned_field::REDACTED_BECAUSE));
  }

  return dict;
}

pcp::Json EventBase::get_templated_pdu_json() const {
  pcp::Json dict = get_dict();
  dict.erase(std::string(event_field::SIGNATURES));
  dict.erase(std::string(event_field::UNSIGNED));
  dict.erase(std::string(event_field::HASHES));
  return dict;
}

pcp::Json EventBase::get_redacted_dict() const {
  return redact_event_dict(get_dict(), room_version_);
}

bool EventBase::is_redacted() const {
  return internal_metadata_.is_redacted();
}

pcp::Json EventBase::get_entities_json() const {
  pcp::Json entities = pcp::Json::object();
  entities[std::string(event_field::EVENT_ID)] = event_id_;
  entities[std::string(event_field::ROOM_ID)] = room_id_;
  entities[std::string(event_field::SENDER)] = common_fields_->sender;
  entities[std::string(event_field::TYPE)] = common_fields_->type;

  if (common_fields_->state_key.has_value()) {
    entities[std::string(event_field::STATE_KEY)] = *common_fields_->state_key;
  }

  entities[std::string(event_field::PREV_EVENTS)] = prev_event_ids();

  // Для MSC4242 auth_event_ids могут быть ещё не вычислены; не бросаем исключение.
  if (const auto* msc = std::get_if<EventFormatVMSC4242>(specific_fields_.get())) {
    entities[std::string(event_field::PREV_STATE_EVENTS)] = msc->prev_state_events;
    if (auto calc = internal_metadata_.get_calculated_auth_event_ids(); calc.has_value()) {
      entities[std::string(event_field::AUTH_EVENTS)] = *calc;
    } else {
      entities[std::string(event_field::AUTH_EVENTS)] = pcp::Json::array();
    }
  } else {
    entities[std::string(event_field::AUTH_EVENTS)] = auth_event_ids();
  }

  if (auto r = redacts(); r.has_value()) {
    entities[std::string(redaction_field::REDACTS)] = *r;
  }

  if (auto m = membership(); m.has_value()) {
    entities[std::string(membership_field::MEMBERSHIP)] = *m;
  }

  if (auto rel = get_relation(); rel.has_value()) {
    pcp::Json rel_obj = pcp::Json::object();
    rel_obj["event_id"] = rel->parent_id;
    rel_obj["rel_type"] = rel->rel_type;
    if (rel->aggregation_key.has_value()) {
      rel_obj["key"] = *rel->aggregation_key;
    }
    entities[std::string(event_field::M_RELATES_TO)] = std::move(rel_obj);
  }

  if (const auto mentions_it =
          common_fields_->content.find(std::string(api::EventContentFields::MENTIONS));
      mentions_it != common_fields_->content.end() && mentions_it->is_object()) {
    entities[std::string(api::EventContentFields::MENTIONS)] = *mentions_it;
  }

  entities["servers"] = signatures_.server_names();
  return entities;
}

std::optional<EventRelation> EventBase::get_relation() const {
  return relation_from_event(*this);
}

std::optional<pcp::Json> EventBase::relates_to() const {
  const auto it = common_fields_->content.find(std::string(event_field::M_RELATES_TO));
  if (it == common_fields_->content.end() || !it->is_object()) {
    return std::nullopt;
  }
  return std::optional<pcp::Json>(*it);
}

std::optional<pcp::util::Duration> EventBase::sticky_duration() const {
  if (internal_metadata_.policy_server_spammy() || internal_metadata_.spam_checker_spammy() ||
      rejected_reason_.has_value()) {
    // Спам-события и отклонённые события не могут быть sticky согласно MSC4354.
    return std::nullopt;
  }

  const auto it = common_fields_->other_fields.find(std::string(event_field::MSC4354_STICKY));
  if (it == common_fields_->other_fields.end() || !it->second.is_object()) {
    return std::nullopt;
  }

  const auto dur_it = it->second.find("duration_ms");
  if (dur_it == it->second.end() || !dur_it->is_number_integer()) {
    return std::nullopt;
  }

  std::uint64_t duration_ms = 0;
  if (dur_it->is_number_unsigned()) {
    duration_ms = dur_it->get<std::uint64_t>();
  } else {
    const auto signed_ms = dur_it->get<std::int64_t>();
    if (signed_ms <= 0) {
      return std::nullopt;
    }
    duration_ms = static_cast<std::uint64_t>(signed_ms);
  }

  if (duration_ms == 0) {
    return std::nullopt;
  }

  constexpr auto kMaxDurationMs =
      static_cast<std::uint64_t>(api::StickyEvent::MAX_DURATION_MS);
  const auto clamped_ms = std::min(duration_ms, kMaxDurationMs);
  return pcp::util::Duration::from_milliseconds(static_cast<std::int64_t>(clamped_ms));
}

std::optional<std::int64_t> EventBase::locally_sticky_until_ts() const {
  const auto duration = sticky_duration();
  if (!duration.has_value()) {
    return std::nullopt;
  }
  const auto received_ts = internal_metadata_.received_ts();
  if (!received_ts.has_value()) {
    return std::nullopt;
  }
  const std::int64_t start_ts = std::min(common_fields_->origin_server_ts, *received_ts);
  return start_ts + duration->as_millis();
}

bool EventBase::contains(std::string_view key) const {
  const pcp::Json dict = get_dict();
  return dict.contains(std::string(key));
}

std::optional<pcp::Json> EventBase::get(std::string_view key) const {
  const pcp::Json dict = get_dict();
  const auto it = dict.find(std::string(key));
  if (it == dict.end()) {
    return std::nullopt;
  }
  return std::optional<pcp::Json>(*it);
}

pcp::Json EventBase::get(std::string_view key, pcp::Json default_value) const {
  auto opt = get(key);
  if (opt.has_value()) {
    return std::move(*opt);
  }
  return default_value;
}

pcp::Json EventBase::at(std::string_view key) const {
  auto opt = get(key);
  if (!opt.has_value()) {
    throw std::out_of_range("Event has no key '" + std::string(key) + "'");
  }
  return std::move(*opt);
}

std::vector<std::string> EventBase::keys() const {
  const pcp::Json dict = get_dict();
  std::vector<std::string> result;
  result.reserve(dict.size());
  for (auto it = dict.begin(); it != dict.end(); ++it) {
    result.push_back(it.key());
  }
  return result;
}

std::vector<std::pair<std::string, pcp::Json>> EventBase::items() const {
  const pcp::Json dict = get_dict();
  std::vector<std::pair<std::string, pcp::Json>> result;
  result.reserve(dict.size());
  for (auto it = dict.begin(); it != dict.end(); ++it) {
    result.emplace_back(it.key(), it.value());
  }
  return result;
}

MutableEventPtr EventBase::deep_copy() const {
  return std::make_shared<EventBase>(
      PassKey{},
      common_fields_,
      specific_fields_,
      signatures_.deep_copy(),
      unsigned_.deep_copy(),
      event_id_,
      room_id_,
      room_version_,
      internal_metadata_.deep_copy(),
      rejected_reason_);
}

std::string EventBase::repr() const {
  std::vector<std::pair<std::string_view, std::string_view>> fields;
  fields.reserve(6);

  if (rejected_reason_.has_value()) {
    fields.emplace_back("REJECTED", *rejected_reason_);
  }

  fields.emplace_back("event_id", event_id_);
  fields.emplace_back("type", common_fields_->type);

  if (common_fields_->state_key.has_value()) {
    fields.emplace_back("state_key", *common_fields_->state_key);
  }

  if (common_fields_->type == event_type::M_ROOM_MEMBER && is_state()) {
    const auto it = common_fields_->content.find(std::string(membership_field::MEMBERSHIP));
    if (it != common_fields_->content.end() && it->is_string()) {
      fields.emplace_back("membership", it->get_ref<const std::string&>());
    }
  }

  if (internal_metadata_.is_outlier()) {
    fields.emplace_back("outlier", "true");
  }

  std::string out = "<Event ";
  for (std::size_t i = 0; i < fields.size(); ++i) {
    if (i > 0) {
      out.append(", ");
    }
    out.append(fields[i].first);
    out.push_back('=');
    out.append(fields[i].second);
  }
  out.push_back('>');
  return out;
}

std::ostream& operator<<(std::ostream& os, const EventBase& event) {
  return os << event.repr();
}

// ============================================================================
// Фабрики, редакция, хеширование и вспомогательные функции
// ============================================================================

MutableEventPtr make_event_from_dict(
    const pcp::Json& event_dict,
    const api::RoomVersion& room_version,
    EventInternalMetadata metadata,
    std::optional<std::string> rejected_reason) {
  try {
    return EventBase::from_dict(
        event_dict, room_version, std::move(metadata), std::move(rejected_reason));
  } catch (const std::invalid_argument&) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST, "Invalid event JSON", api::Codes::BAD_JSON);
  } catch (const pcp::util::CanonicalJsonError&) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST, "Invalid event JSON", api::Codes::BAD_JSON);
  }
}

MutableEventPtr make_event_from_json(
    std::string_view event_json,
    const api::RoomVersion& room_version,
    EventInternalMetadata metadata,
    std::optional<std::string> rejected_reason) {
  try {
    return EventBase::from_json_str(
        event_json, room_version, std::move(metadata), std::move(rejected_reason));
  } catch (const std::invalid_argument&) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST, "Invalid event JSON", api::Codes::BAD_JSON);
  } catch (const pcp::util::CanonicalJsonError&) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST, "Invalid event JSON", api::Codes::BAD_JSON);
  }
}

pcp::Json redact_event_dict(const pcp::Json& event, const api::RoomVersion& room_version) {
  if (!event.is_object()) {
    throw std::invalid_argument("Event is not a JSON object");
  }

  std::set<std::string_view> allowed_keys = {
      event_field::EVENT_ID,
      event_field::SENDER,
      event_field::ROOM_ID,
      event_field::HASHES,
      event_field::SIGNATURES,
      event_field::CONTENT,
      event_field::TYPE,
      event_field::STATE_KEY,
      event_field::DEPTH,
      event_field::PREV_EVENTS,
      event_field::ORIGIN_SERVER_TS,
  };

  // Более ранние версии комнат сохраняли prev_state, membership и origin.
  if (!room_version.updated_redaction_rules) {
    allowed_keys.insert(event_field::PREV_STATE);
    allowed_keys.insert(event_field::MEMBERSHIP);
    allowed_keys.insert(event_field::ORIGIN);
  }

  // В комнатах с MSC4242 используется prev_state_events вместо auth_events.
  if (room_version.msc4242_state_dags) {
    allowed_keys.insert(event_field::PREV_STATE_EVENTS);
  } else {
    allowed_keys.insert(event_field::AUTH_EVENTS);
  }

  const auto type_it = event.find(std::string(event_field::TYPE));
  if (type_it == event.end()) {
    throw std::invalid_argument("Missing type field in json");
  }
  if (!type_it->is_string()) {
    throw std::invalid_argument("type field is not a string");
  }
  const std::string_view ev_type = type_it->get_ref<const std::string&>();

  const auto content_it = event.find(std::string(event_field::CONTENT));
  if (content_it == event.end()) {
    throw std::invalid_argument("Missing content field in json");
  }
  const pcp::Json& event_content = *content_it;

  pcp::Json new_content = pcp::Json::object();
  const auto add_content_field = [&event_content, &new_content](std::string_view field) {
    if (!event_content.is_object()) {
      return;
    }
    const auto it = event_content.find(std::string(field));
    if (it != event_content.end()) {
      new_content[std::string(field)] = *it;
    }
  };

  if (ev_type == event_type::M_ROOM_MEMBER) {
    add_content_field(membership_field::MEMBERSHIP);
    if (room_version.restricted_join_rule_fix) {
      add_content_field(membership_field::JOIN_AUTHORISED_VIA_USERS_SERVER);
    }
    if (room_version.updated_redaction_rules && event_content.is_object()) {
      const auto tpi_it = event_content.find(std::string(membership_field::THIRD_PARTY_INVITE));
      if (tpi_it != event_content.end() && tpi_it->is_object()) {
        pcp::Json new_tpi = pcp::Json::object();
        const auto signed_it = tpi_it->find(std::string(membership_field::SIGNED));
        if (signed_it != tpi_it->end()) {
          new_tpi[std::string(membership_field::SIGNED)] = *signed_it;
        }
        new_content[std::string(membership_field::THIRD_PARTY_INVITE)] = std::move(new_tpi);
      }
    }
  } else if (ev_type == event_type::M_ROOM_CREATE) {
    if (room_version.updated_redaction_rules && event_content.is_object()) {
      // По правилам MSC2176 / v11+ содержимое m.room.create не редактируется.
      for (auto it = event_content.begin(); it != event_content.end(); ++it) {
        new_content[it.key()] = it.value();
      }
    }
    if (!room_version.implicit_room_creator) {
      add_content_field(create_field::CREATOR);
    }
    if (room_version.msc4291_room_ids_as_hashes) {
      // В комнатах с MSC4291 у события m.room.create отсутствует поле room_id.
      allowed_keys.erase(event_field::ROOM_ID);
    }
  } else if (ev_type == event_type::M_ROOM_JOIN_RULES) {
    add_content_field(join_rules_field::JOIN_RULE);
    if (room_version.restricted_join_rule) {
      add_content_field(join_rules_field::ALLOW);
    }
  } else if (ev_type == event_type::M_ROOM_POWER_LEVELS) {
    add_content_field(power_levels_field::USERS);
    add_content_field(power_levels_field::USERS_DEFAULT);
    add_content_field(power_levels_field::EVENTS);
    add_content_field(power_levels_field::EVENTS_DEFAULT);
    add_content_field(power_levels_field::STATE_DEFAULT);
    add_content_field(power_levels_field::BAN);
    add_content_field(power_levels_field::KICK);
    add_content_field(power_levels_field::REDACT);
    if (room_version.updated_redaction_rules) {
      add_content_field(power_levels_field::INVITE);
    }
  } else if (ev_type == event_type::M_ROOM_ALIASES && room_version.special_case_aliases_auth) {
    add_content_field(aliases_field::ALIASES);
  } else if (ev_type == event_type::M_ROOM_HISTORY_VISIBILITY) {
    add_content_field(history_visibility_field::HISTORY_VISIBILITY);
  } else if (ev_type == event_type::M_ROOM_REDACTION && room_version.updated_redaction_rules) {
    add_content_field(redaction_field::REDACTS);
  }

  pcp::Json allowed_fields = pcp::Json::object();
  for (auto it = event.begin(); it != event.end(); ++it) {
    if (allowed_keys.contains(it.key())) {
      allowed_fields[it.key()] = it.value();
    }
  }

  if (room_version.msc3389_relation_redactions && event_content.is_object()) {
    const auto rel_it = event_content.find(std::string(event_field::M_RELATES_TO));
    if (rel_it != event_content.end() && rel_it->is_object()) {
      pcp::Json new_relates_to = pcp::Json::object();
      for (const std::string_view field :
           {std::string_view("rel_type"), std::string_view("event_id")}) {
        const auto f_it = rel_it->find(std::string(field));
        if (f_it != rel_it->end()) {
          new_relates_to[std::string(field)] = *f_it;
        }
      }
      if (!new_relates_to.empty()) {
        new_content[std::string(event_field::M_RELATES_TO)] = std::move(new_relates_to);
      }
    }
  }

  allowed_fields[std::string(event_field::CONTENT)] = std::move(new_content);

  // Копируем разрешённые ключи из unsigned (age_ts, replaces_state).
  if (const auto unsigned_it = event.find(std::string(event_field::UNSIGNED));
      unsigned_it != event.end()) {
    pcp::Json new_unsigned = pcp::Json::object();
    if (unsigned_it->is_object()) {
      for (const std::string_view key :
           {unsigned_field::AGE_TS, event_field::REPLACES_STATE}) {
        const auto u_it = unsigned_it->find(std::string(key));
        if (u_it != unsigned_it->end()) {
          new_unsigned[std::string(key)] = *u_it;
        }
      }
    }
    allowed_fields[std::string(event_field::UNSIGNED)] = std::move(new_unsigned);
  }

  return allowed_fields;
}

MutableEventPtr redact_event(const EventBase& event) {
  const pcp::Json redacted_value = redact_event_dict(event.get_dict(), event.room_version());

  ParsedFormattedEvent redacted_parsed;
  try {
    redacted_parsed = parse_formatted_event(redacted_value, event.room_version());
  } catch (const std::exception& err) {
    throw std::invalid_argument(
        std::string("Failed to deserialize redacted event: ") + err.what());
  }

  EventInternalMetadata new_metadata = event.internal_metadata().deep_copy();
  new_metadata.set_redacted(true);

  return std::make_shared<EventBase>(
      EventBase::PassKey{},
      std::const_pointer_cast<const EventCommonFields>(std::move(redacted_parsed.common_fields)),
      std::const_pointer_cast<const EventFormatVariant>(
          std::move(redacted_parsed.specific_fields)),
      std::move(redacted_parsed.signatures),
      std::move(redacted_parsed.unsigned_data),
      event.event_id(),
      event.room_id(),
      event.room_version(),
      std::move(new_metadata),
      event.rejected_reason());
}

MutableEventPtr prune_event(const EventBase& event) {
  return redact_event(event);
}

MutableEventPtr clone_event(const EventBase& event) {
  return event.deep_copy();
}

std::array<std::uint8_t, 32> compute_event_reference_hash_bytes(
    const pcp::Json& event_dict, const api::RoomVersion& room_version) {
  pcp::Json redacted = redact_event_dict(event_dict, room_version);

  redacted.erase(std::string(event_field::SIGNATURES));
  redacted.erase(std::string(event_field::UNSIGNED));
  redacted.erase(std::string(unsigned_field::AGE_TS));

  // Используем CanonicalizationOptions::relaxed() для совместимости с ранее принятыми
  // событиями, содержащими целые числа вне строгого диапазона [-2^53+1, 2^53-1].
  const std::string canonical =
      pcp::util::encode_canonical_json(redacted, pcp::util::CanonicalizationOptions::relaxed());
  return sha256_evp(canonical);
}

std::array<std::uint8_t, 32> compute_event_reference_hash_bytes(const EventBase& event) {
  return compute_event_reference_hash_bytes(event.get_dict(), event.room_version());
}

std::string compute_event_reference_hash(
    const pcp::Json& event_dict, const api::RoomVersion& room_version) {
  const auto digest = compute_event_reference_hash_bytes(event_dict, room_version);
  if (room_version.event_format == api::EventFormatVersions::ROOM_V1_V2 ||
      room_version.event_format == api::EventFormatVersions::ROOM_V3) {
    return pcp::util::b64encode_unpadded(digest.data(), digest.size());
  }
  return pcp::util::b64encode_urlsafe_unpadded(digest.data(), digest.size());
}

std::string compute_event_reference_hash(const EventBase& event) {
  return compute_event_reference_hash(event.get_dict(), event.room_version());
}

std::string calculate_event_id(
    const pcp::Json& event_dict, const api::RoomVersion& room_version) {
  switch (room_version.event_format) {
    case api::EventFormatVersions::ROOM_V1_V2:
      throw std::invalid_argument(
          "Attempted to calculate event_id using reference hash for room version v1/v2");
    case api::EventFormatVersions::ROOM_V3:
    case api::EventFormatVersions::ROOM_V4_PLUS:
    case api::EventFormatVersions::ROOM_V11_HYDRA_PLUS:
    case api::EventFormatVersions::ROOM_VMSC4242: {
      std::string event_id = "$";
      event_id.append(compute_event_reference_hash(event_dict, room_version));
      return event_id;
    }
    default:
      throw std::invalid_argument(
          "Unknown event format version " + std::to_string(room_version.event_format) +
          ". This is a Synapse programming error.");
  }
}

std::array<std::uint8_t, 32> compute_event_content_hash_bytes(const pcp::Json& event_dict) {
  if (!event_dict.is_object()) {
    throw std::invalid_argument("Event must be a JSON object to compute content hash");
  }
  pcp::Json stripped = event_dict;
  stripped.erase(std::string(unsigned_field::AGE_TS));
  stripped.erase(std::string(event_field::UNSIGNED));
  stripped.erase(std::string(event_field::SIGNATURES));
  stripped.erase(std::string(event_field::HASHES));
  stripped.erase("outlier");
  stripped.erase("destinations");

  const std::string canonical =
      pcp::util::encode_canonical_json(stripped, pcp::util::CanonicalizationOptions::relaxed());
  return sha256_evp(canonical);
}

std::array<std::uint8_t, 32> compute_event_content_hash_bytes(const EventBase& event) {
  return compute_event_content_hash_bytes(event.get_pdu_json());
}

std::string compute_event_content_hash(const pcp::Json& event_dict) {
  const auto digest = compute_event_content_hash_bytes(event_dict);
  return pcp::util::b64encode_unpadded(digest.data(), digest.size());
}

std::string compute_event_content_hash(const EventBase& event) {
  return compute_event_content_hash(event.get_pdu_json());
}

bool check_event_content_hash(const EventBase& event) {
  const auto expected_hash = compute_event_content_hash_bytes(event);
  const auto& hashes = event.hashes();
  const auto it = hashes.find("sha256");
  if (it == hashes.end()) {
    std::string available = "[";
    bool first = true;
    for (const auto& [alg, _] : hashes) {
      if (!first) {
        available.append(", ");
      }
      first = false;
      available.push_back('\'');
      available.append(alg);
      available.push_back('\'');
    }
    available.push_back(']');
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST,
        "Algorithm sha256 not in hashes " + available,
        api::Codes::UNAUTHORIZED);
  }

  std::vector<std::uint8_t> message_hash_bytes;
  try {
    message_hash_bytes = pcp::util::b64decode_unpadded(it->second);
  } catch (const std::exception&) {
    throw api::SynapseError(
        api::HttpStatus::BAD_REQUEST,
        "Invalid base64: " + it->second,
        api::Codes::UNAUTHORIZED);
  }

  return pcp::util::constant_time_compare(
      message_hash_bytes.data(),
      message_hash_bytes.size(),
      expected_hash.data(),
      expected_hash.size());
}

std::optional<EventRelation> relation_from_event(const EventBase& event) {
  const auto& content = event.content();
  if (!content.is_object()) {
    return std::nullopt;
  }

  const auto rel_it = content.find(std::string(event_field::M_RELATES_TO));
  if (rel_it == content.end() || !rel_it->is_object() || rel_it->empty()) {
    return std::nullopt;
  }

  const auto rel_type_it = rel_it->find("rel_type");
  if (rel_type_it == rel_it->end() || !rel_type_it->is_string()) {
    return std::nullopt;
  }

  const auto parent_it = rel_it->find("event_id");
  if (parent_it == rel_it->end() || !parent_it->is_string()) {
    return std::nullopt;
  }

  std::string rel_type = rel_type_it->get<std::string>();
  std::string parent_id = parent_it->get<std::string>();

  std::optional<std::string> aggregation_key;
  if (rel_type == api::RelationTypes::ANNOTATION) {
    const auto key_it = rel_it->find("key");
    if (key_it != rel_it->end() && key_it->is_string()) {
      aggregation_key = key_it->get<std::string>();
    }
  }

  return EventRelation{
      std::move(parent_id),
      std::move(rel_type),
      std::move(aggregation_key),
  };
}

bool event_exists_in_state_dag(const EventBase& event) noexcept {
  return event.is_state();
}

bool event_exists_in_state_dag(const EventMetadata& meta) noexcept {
  return meta.state_key.has_value();
}

bool event_exists_in_state_dag(const types::StateKey& /*state_key*/) noexcept {
  return true;
}

bool is_creator(const EventBase& create, std::string_view user_id) {
  if (create.type() != api::EventTypes::Create) {
    throw std::invalid_argument("is_creator expects an m.room.create event");
  }
  if (create.sender() == user_id) {
    return true;
  }
  if (create.room_version().msc4289_creator_power_enabled) {
    const auto& content = create.content();
    const auto it = content.find(std::string(api::EventContentFields::ADDITIONAL_CREATORS));
    if (it != content.end() && it->is_array()) {
      for (const auto& elem : *it) {
        if (elem.is_string() && elem.get_ref<const std::string&>() == user_id) {
          return true;
        }
      }
    }
  }
  return false;
}

bool supports_msc4242_state_dag(const EventBase& event) noexcept {
  return event.room_version().msc4242_state_dags;
}

}  // namespace pcp::events
