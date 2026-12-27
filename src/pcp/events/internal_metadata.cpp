#include "pcp/events/internal_metadata.hpp"

#include "pcp/logging/logger.hpp"

#include <algorithm>
#include <cstdint>
#include <limits>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

namespace pcp::events {

namespace {

// Теги полей, хранимых в JSON-столбце `internal_metadata` базы данных.
enum class MetadataFieldTag : std::uint8_t {
  OutOfBandMembership,
  SendOnBehalfOf,
  RecheckRedaction,
  SoftFailed,
  ProactivelySend,
  PolicyServerSpammy,
  SpamCheckerSpammy,
  Redacted,
  TxnId,
  DelayId,
  TokenId,
  DeviceId,
  CalculatedAuthEventIds,
  Redacts,
  NeedToRecordInState,
};

using MetadataFieldValue =
    std::variant<bool, std::int64_t, std::string, std::vector<std::string>>;

struct MetadataEntry {
  MetadataFieldTag tag;
  MetadataFieldValue value;

  bool operator==(const MetadataEntry&) const = default;
};

constexpr std::string_view tag_to_key(MetadataFieldTag tag) noexcept {
  switch (tag) {
    case MetadataFieldTag::OutOfBandMembership:
      return "out_of_band_membership";
    case MetadataFieldTag::SendOnBehalfOf:
      return "send_on_behalf_of";
    case MetadataFieldTag::RecheckRedaction:
      return "recheck_redaction";
    case MetadataFieldTag::SoftFailed:
      return "soft_failed";
    case MetadataFieldTag::ProactivelySend:
      return "proactively_send";
    case MetadataFieldTag::PolicyServerSpammy:
      return "policy_server_spammy";
    case MetadataFieldTag::SpamCheckerSpammy:
      return "spam_checker_spammy";
    case MetadataFieldTag::Redacted:
      return "redacted";
    case MetadataFieldTag::TxnId:
      return "txn_id";
    case MetadataFieldTag::DelayId:
      return "delay_id";
    case MetadataFieldTag::TokenId:
      return "token_id";
    case MetadataFieldTag::DeviceId:
      return "device_id";
    case MetadataFieldTag::CalculatedAuthEventIds:
      return "calculated_auth_event_ids";
    case MetadataFieldTag::Redacts:
      return "redacts";
    case MetadataFieldTag::NeedToRecordInState:
      return "need_to_record_in_state";
  }
  return "";
}

std::optional<std::int64_t> try_extract_i64(const pcp::Json& val) noexcept {
  if (!val.is_number_integer()) {
    return std::nullopt;
  }
  if (val.is_number_unsigned()) {
    const auto u = val.get<std::uint64_t>();
    if (u > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max())) {
      return std::nullopt;
    }
    return static_cast<std::int64_t>(u);
  }
  return val.get<std::int64_t>();
}

std::optional<std::vector<std::string>> try_extract_str_vec(const pcp::Json& val) {
  if (!val.is_array()) {
    return std::nullopt;
  }
  std::vector<std::string> out;
  out.reserve(val.size());
  for (const auto& elem : val) {
    if (!elem.is_string()) {
      return std::nullopt;
    }
    out.push_back(elem.get<std::string>());
  }
  return out;
}

// Статус разбора одной пары ключ/значение для столбца `internal_metadata`.
enum class ParseEntryStatus : std::uint8_t {
  Parsed,
  UnknownKey,
  InvalidType,
};

std::pair<ParseEntryStatus, std::optional<MetadataEntry>> parse_metadata_entry(
    std::string_view key, const pcp::Json& value) {
  if (key == "out_of_band_membership") {
    if (!value.is_boolean()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::OutOfBandMembership, value.get<bool>()}};
  }
  if (key == "send_on_behalf_of") {
    if (!value.is_string()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::SendOnBehalfOf, value.get<std::string>()}};
  }
  if (key == "recheck_redaction") {
    if (!value.is_boolean()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::RecheckRedaction, value.get<bool>()}};
  }
  if (key == "soft_failed") {
    if (!value.is_boolean()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::SoftFailed, value.get<bool>()}};
  }
  if (key == "proactively_send") {
    if (!value.is_boolean()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::ProactivelySend, value.get<bool>()}};
  }
  if (key == "policy_server_spammy") {
    if (!value.is_boolean()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::PolicyServerSpammy, value.get<bool>()}};
  }
  if (key == "spam_checker_spammy") {
    if (!value.is_boolean()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::SpamCheckerSpammy, value.get<bool>()}};
  }
  if (key == "redacted") {
    if (!value.is_boolean()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::Redacted, value.get<bool>()}};
  }
  if (key == "txn_id") {
    if (!value.is_string()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::TxnId, value.get<std::string>()}};
  }
  if (key == "delay_id") {
    if (!value.is_string()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::DelayId, value.get<std::string>()}};
  }
  if (key == "token_id") {
    const auto parsed = try_extract_i64(value);
    if (!parsed.has_value()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed, MetadataEntry{MetadataFieldTag::TokenId, *parsed}};
  }
  if (key == "device_id") {
    if (!value.is_string()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::DeviceId, value.get<std::string>()}};
  }
  if (key == "calculated_auth_event_ids") {
    auto parsed = try_extract_str_vec(value);
    if (!parsed.has_value()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::CalculatedAuthEventIds, std::move(*parsed)}};
  }
  if (key == "redacts") {
    if (!value.is_string()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::Redacts, value.get<std::string>()}};
  }
  if (key == "need_to_record_in_state") {
    if (!value.is_boolean()) {
      return {ParseEntryStatus::InvalidType, std::nullopt};
    }
    return {ParseEntryStatus::Parsed,
            MetadataEntry{MetadataFieldTag::NeedToRecordInState, value.get<bool>()}};
  }

  return {ParseEntryStatus::UnknownKey, std::nullopt};
}

pcp::Json entry_value_to_json(const MetadataFieldValue& val) {
  return std::visit([](const auto& v) -> pcp::Json { return pcp::Json(v); }, val);
}

}  // namespace

struct EventInternalMetadata::Inner {
  mutable std::shared_mutex mutex;

  // Компактное векторное хранилище установленных полей (аналог Vec<EventInternalMetadataData>).
  std::vector<MetadataEntry> data;

  // Поля отдельных столбцов БД и динамические поля.
  std::optional<std::int64_t> stream_ordering;
  std::optional<std::int64_t> received_ts;
  std::optional<std::string> instance_name;
  std::optional<std::string> redacted_by;
  std::optional<std::string> rejected_reason;
  bool outlier = false;

  Inner() = default;

  Inner(const Inner& other)
      : data(other.data),
        stream_ordering(other.stream_ordering),
        received_ts(other.received_ts),
        instance_name(other.instance_name),
        redacted_by(other.redacted_by),
        rejected_reason(other.rejected_reason),
        outlier(other.outlier) {}

  template <typename T>
  std::optional<T> get_prop_unlocked(MetadataFieldTag tag) const {
    for (const auto& entry : data) {
      if (entry.tag == tag) {
        return std::get<T>(entry.value);
      }
    }
    return std::nullopt;
  }

  template <typename T>
  void set_prop_unlocked(MetadataFieldTag tag, T val) {
    for (auto& entry : data) {
      if (entry.tag == tag) {
        entry.value = std::move(val);
        return;
      }
    }
    data.push_back(MetadataEntry{tag, MetadataFieldValue(std::move(val))});
  }

  void erase_prop_unlocked(MetadataFieldTag tag) {
    data.erase(
        std::remove_if(
            data.begin(),
            data.end(),
            [tag](const MetadataEntry& entry) { return entry.tag == tag; }),
        data.end());
  }

  bool equals_unlocked(const Inner& other) const {
    if (outlier != other.outlier || stream_ordering != other.stream_ordering ||
        received_ts != other.received_ts || instance_name != other.instance_name ||
        redacted_by != other.redacted_by || rejected_reason != other.rejected_reason) {
      return false;
    }
    if (data.size() != other.data.size()) {
      return false;
    }
    for (const auto& entry : data) {
      const auto it = std::find_if(
          other.data.begin(),
          other.data.end(),
          [&entry](const MetadataEntry& rhs) { return rhs.tag == entry.tag; });
      if (it == other.data.end() || it->value != entry.value) {
        return false;
      }
    }
    return true;
  }

  pcp::Json get_dict_unlocked() const {
    pcp::Json dict = pcp::Json::object();
    for (const auto& entry : data) {
      dict[std::string(tag_to_key(entry.tag))] = entry_value_to_json(entry.value);
    }
    return dict;
  }
};

EventInternalMetadata::EventInternalMetadata() : inner_(std::make_unique<Inner>()) {}

EventInternalMetadata::EventInternalMetadata(const pcp::Json& internal_metadata_dict)
    : EventInternalMetadata(from_dict(internal_metadata_dict)) {}

EventInternalMetadata::EventInternalMetadata(const EventInternalMetadata& other) {
  if (other.inner_ != nullptr) {
    std::shared_lock lock(other.inner_->mutex);
    inner_ = std::make_unique<Inner>(*other.inner_);
  } else {
    inner_ = std::make_unique<Inner>();
  }
}

EventInternalMetadata& EventInternalMetadata::operator=(const EventInternalMetadata& other) {
  if (this != &other) {
    EventInternalMetadata copy(other);
    std::swap(inner_, copy.inner_);
  }
  return *this;
}

EventInternalMetadata::EventInternalMetadata(EventInternalMetadata&& other) noexcept = default;
EventInternalMetadata& EventInternalMetadata::operator=(EventInternalMetadata&& other) noexcept =
    default;
EventInternalMetadata::~EventInternalMetadata() = default;

EventInternalMetadata::Inner& EventInternalMetadata::require_inner() const {
  if (inner_ == nullptr) {
    throw std::logic_error("EventInternalMetadata is in a moved-from state");
  }
  return *inner_;
}

EventInternalMetadata EventInternalMetadata::from_dict(const pcp::Json& dict) {
  EventInternalMetadata meta;
  if (dict.is_null()) {
    return meta;
  }
  if (!dict.is_object()) {
    throw std::invalid_argument("EventInternalMetadata expects a JSON object");
  }

  auto& inner = meta.require_inner();
  inner.data.reserve(dict.size());

  for (auto it = dict.begin(); it != dict.end(); ++it) {
    auto [status, entry] = parse_metadata_entry(it.key(), it.value());
    if (status == ParseEntryStatus::Parsed && entry.has_value()) {
      // При наличии дублирующегося ключа обновляем существующую запись, иначе добавляем.
      auto existing = std::find_if(
          inner.data.begin(),
          inner.data.end(),
          [tag = entry->tag](const MetadataEntry& e) { return e.tag == tag; });
      if (existing != inner.data.end()) {
        existing->value = std::move(entry->value);
      } else {
        inner.data.push_back(std::move(*entry));
      }
    } else if (status == ParseEntryStatus::InvalidType) {
      pcp::logging::get_logger("pcp.events.internal_metadata")
          ->warning(
              "Ignoring internal metadata field '" + it.key() +
              "', as failed to convert due to invalid type");
    }
  }

  inner.data.shrink_to_fit();
  return meta;
}

EventInternalMetadata EventInternalMetadata::from_json(const pcp::Json& j) {
  EventInternalMetadata meta = from_dict(j);
  if (j.is_null()) {
    return meta;
  }

  auto& inner = meta.require_inner();
  if (const auto it = j.find("outlier"); it != j.end() && !it->is_null()) {
    if (!it->is_boolean()) {
      throw std::invalid_argument("EventInternalMetadata field 'outlier' must be a boolean");
    }
    inner.outlier = it->get<bool>();
  }

  if (const auto it = j.find("stream_ordering"); it != j.end() && !it->is_null()) {
    const auto parsed = try_extract_i64(*it);
    if (!parsed.has_value() || *parsed == 0) {
      throw std::invalid_argument(
          "EventInternalMetadata field 'stream_ordering' must be a non-zero integer");
    }
    inner.stream_ordering = *parsed;
  }

  if (const auto it = j.find("received_ts"); it != j.end() && !it->is_null()) {
    const auto parsed = try_extract_i64(*it);
    if (!parsed.has_value()) {
      throw std::invalid_argument("EventInternalMetadata field 'received_ts' must be an integer");
    }
    inner.received_ts = *parsed;
  }

  if (const auto it = j.find("instance_name"); it != j.end() && !it->is_null()) {
    if (!it->is_string()) {
      throw std::invalid_argument("EventInternalMetadata field 'instance_name' must be a string");
    }
    inner.instance_name = it->get<std::string>();
  }

  if (const auto it = j.find("redacted_by"); it != j.end() && !it->is_null()) {
    if (!it->is_string()) {
      throw std::invalid_argument("EventInternalMetadata field 'redacted_by' must be a string");
    }
    inner.redacted_by = it->get<std::string>();
  }

  if (const auto it = j.find("rejected_reason"); it != j.end() && !it->is_null()) {
    if (!it->is_string()) {
      throw std::invalid_argument(
          "EventInternalMetadata field 'rejected_reason' must be a string");
    }
    inner.rejected_reason = it->get<std::string>();
  }

  return meta;
}

EventInternalMetadata EventInternalMetadata::deep_copy() const {
  return EventInternalMetadata(*this);
}

pcp::Json EventInternalMetadata::get_dict() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_dict_unlocked();
}

pcp::Json EventInternalMetadata::to_json() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  pcp::Json obj = inner.get_dict_unlocked();
  obj["outlier"] = inner.outlier;
  if (inner.stream_ordering.has_value()) {
    obj["stream_ordering"] = *inner.stream_ordering;
  }
  if (inner.received_ts.has_value()) {
    obj["received_ts"] = *inner.received_ts;
  }
  if (inner.instance_name.has_value()) {
    obj["instance_name"] = *inner.instance_name;
  }
  if (inner.redacted_by.has_value()) {
    obj["redacted_by"] = *inner.redacted_by;
  }
  if (inner.rejected_reason.has_value()) {
    obj["rejected_reason"] = *inner.rejected_reason;
  }
  return obj;
}

bool EventInternalMetadata::is_outlier() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.outlier;
}

bool EventInternalMetadata::is_out_of_band_membership() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::OutOfBandMembership).value_or(false);
}

std::optional<std::string> EventInternalMetadata::get_send_on_behalf_of() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<std::string>(MetadataFieldTag::SendOnBehalfOf);
}

bool EventInternalMetadata::need_to_check_redaction() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::RecheckRedaction).value_or(false);
}

bool EventInternalMetadata::is_soft_failed() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::SoftFailed).value_or(false);
}

bool EventInternalMetadata::should_proactively_send() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::ProactivelySend).value_or(true);
}

bool EventInternalMetadata::is_redacted() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::Redacted).value_or(false);
}

bool EventInternalMetadata::is_notifiable() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return !inner.outlier ||
         inner.get_prop_unlocked<bool>(MetadataFieldTag::OutOfBandMembership).value_or(false);
}

bool EventInternalMetadata::policy_server_spammy() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::PolicyServerSpammy).value_or(false);
}

bool EventInternalMetadata::spam_checker_spammy() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::SpamCheckerSpammy).value_or(false);
}

bool EventInternalMetadata::need_to_record_in_state() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::NeedToRecordInState).value_or(false);
}

std::optional<std::int64_t> EventInternalMetadata::stream_ordering() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.stream_ordering;
}

void EventInternalMetadata::set_stream_ordering(std::optional<std::int64_t> value) const {
  if (value.has_value() && *value == 0) {
    throw std::invalid_argument("stream_ordering must be non-zero");
  }
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.stream_ordering = value;
}

std::optional<std::int64_t> EventInternalMetadata::received_ts() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.received_ts;
}

void EventInternalMetadata::set_received_ts(std::optional<std::int64_t> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.received_ts = value;
}

std::optional<std::string> EventInternalMetadata::instance_name() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.instance_name;
}

void EventInternalMetadata::set_instance_name(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.instance_name = std::move(value);
}

std::optional<std::string> EventInternalMetadata::redacted_by() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.redacted_by;
}

void EventInternalMetadata::set_redacted_by(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.redacted_by = std::move(value);
}

std::optional<std::string> EventInternalMetadata::rejected_reason() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.rejected_reason;
}

void EventInternalMetadata::set_rejected_reason(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.rejected_reason = std::move(value);
}

void EventInternalMetadata::set_outlier(bool value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.outlier = value;
}

std::optional<bool> EventInternalMetadata::get_out_of_band_membership() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::OutOfBandMembership);
}

void EventInternalMetadata::set_out_of_band_membership(bool value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.set_prop_unlocked(MetadataFieldTag::OutOfBandMembership, value);
}

void EventInternalMetadata::clear_out_of_band_membership() const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.erase_prop_unlocked(MetadataFieldTag::OutOfBandMembership);
}

void EventInternalMetadata::set_send_on_behalf_of(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  if (value.has_value()) {
    inner.set_prop_unlocked(MetadataFieldTag::SendOnBehalfOf, std::move(*value));
  } else {
    inner.erase_prop_unlocked(MetadataFieldTag::SendOnBehalfOf);
  }
}

std::optional<bool> EventInternalMetadata::get_recheck_redaction() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::RecheckRedaction);
}

void EventInternalMetadata::set_recheck_redaction(bool value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.set_prop_unlocked(MetadataFieldTag::RecheckRedaction, value);
}

void EventInternalMetadata::clear_recheck_redaction() const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.erase_prop_unlocked(MetadataFieldTag::RecheckRedaction);
}

std::optional<bool> EventInternalMetadata::get_soft_failed() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::SoftFailed);
}

void EventInternalMetadata::set_soft_failed(bool value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.set_prop_unlocked(MetadataFieldTag::SoftFailed, value);
}

void EventInternalMetadata::clear_soft_failed() const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.erase_prop_unlocked(MetadataFieldTag::SoftFailed);
}

std::optional<bool> EventInternalMetadata::get_proactively_send() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::ProactivelySend);
}

void EventInternalMetadata::set_proactively_send(bool value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.set_prop_unlocked(MetadataFieldTag::ProactivelySend, value);
}

void EventInternalMetadata::clear_proactively_send() const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.erase_prop_unlocked(MetadataFieldTag::ProactivelySend);
}

void EventInternalMetadata::set_policy_server_spammy(bool value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.set_prop_unlocked(MetadataFieldTag::PolicyServerSpammy, value);
}

void EventInternalMetadata::set_spam_checker_spammy(bool value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.set_prop_unlocked(MetadataFieldTag::SpamCheckerSpammy, value);
}

std::optional<bool> EventInternalMetadata::get_redacted() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::Redacted);
}

void EventInternalMetadata::set_redacted(bool value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.set_prop_unlocked(MetadataFieldTag::Redacted, value);
}

void EventInternalMetadata::clear_redacted() const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.erase_prop_unlocked(MetadataFieldTag::Redacted);
}

std::optional<std::string> EventInternalMetadata::txn_id() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<std::string>(MetadataFieldTag::TxnId);
}

void EventInternalMetadata::set_txn_id(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  if (value.has_value()) {
    inner.set_prop_unlocked(MetadataFieldTag::TxnId, std::move(*value));
  } else {
    inner.erase_prop_unlocked(MetadataFieldTag::TxnId);
  }
}

std::optional<std::string> EventInternalMetadata::delay_id() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<std::string>(MetadataFieldTag::DelayId);
}

void EventInternalMetadata::set_delay_id(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  if (value.has_value()) {
    inner.set_prop_unlocked(MetadataFieldTag::DelayId, std::move(*value));
  } else {
    inner.erase_prop_unlocked(MetadataFieldTag::DelayId);
  }
}

std::optional<std::int64_t> EventInternalMetadata::token_id() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<std::int64_t>(MetadataFieldTag::TokenId);
}

void EventInternalMetadata::set_token_id(std::optional<std::int64_t> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  if (value.has_value()) {
    inner.set_prop_unlocked(MetadataFieldTag::TokenId, *value);
  } else {
    inner.erase_prop_unlocked(MetadataFieldTag::TokenId);
  }
}

std::optional<std::string> EventInternalMetadata::device_id() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<std::string>(MetadataFieldTag::DeviceId);
}

void EventInternalMetadata::set_device_id(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  if (value.has_value()) {
    inner.set_prop_unlocked(MetadataFieldTag::DeviceId, std::move(*value));
  } else {
    inner.erase_prop_unlocked(MetadataFieldTag::DeviceId);
  }
}

std::optional<std::vector<std::string>> EventInternalMetadata::calculated_auth_event_ids() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<std::vector<std::string>>(
      MetadataFieldTag::CalculatedAuthEventIds);
}

void EventInternalMetadata::set_calculated_auth_event_ids(
    std::optional<std::vector<std::string>> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  if (value.has_value()) {
    inner.set_prop_unlocked(MetadataFieldTag::CalculatedAuthEventIds, std::move(*value));
  } else {
    inner.erase_prop_unlocked(MetadataFieldTag::CalculatedAuthEventIds);
  }
}

std::optional<std::string> EventInternalMetadata::redacts() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<std::string>(MetadataFieldTag::Redacts);
}

void EventInternalMetadata::set_redacts(std::optional<std::string> value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  if (value.has_value()) {
    inner.set_prop_unlocked(MetadataFieldTag::Redacts, std::move(*value));
  } else {
    inner.erase_prop_unlocked(MetadataFieldTag::Redacts);
  }
}

std::optional<bool> EventInternalMetadata::get_need_to_record_in_state() const {
  const auto& inner = require_inner();
  std::shared_lock lock(inner.mutex);
  return inner.get_prop_unlocked<bool>(MetadataFieldTag::NeedToRecordInState);
}

void EventInternalMetadata::set_need_to_record_in_state(bool value) const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.set_prop_unlocked(MetadataFieldTag::NeedToRecordInState, value);
}

void EventInternalMetadata::clear_need_to_record_in_state() const {
  auto& inner = require_inner();
  std::unique_lock lock(inner.mutex);
  inner.erase_prop_unlocked(MetadataFieldTag::NeedToRecordInState);
}

std::string EventInternalMetadata::repr() const {
  return "EventInternalMetadata(" + to_json().dump() + ")";
}

bool EventInternalMetadata::operator==(const EventInternalMetadata& other) const {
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

std::ostream& operator<<(std::ostream& os, const EventInternalMetadata& metadata) {
  return os << metadata.repr();
}

void to_json(pcp::Json& j, const EventInternalMetadata& metadata) {
  j = metadata.to_json();
}

void from_json(const pcp::Json& j, EventInternalMetadata& metadata) {
  metadata = EventInternalMetadata::from_json(j);
}

}  // namespace pcp::events
