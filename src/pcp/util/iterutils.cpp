#include "pcp/util/iterutils.hpp"

#include <algorithm>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace pcp::util {

std::vector<std::string_view> chunk_seq(std::string_view seq, std::size_t maxlen) {
  if (maxlen == 0) {
    throw std::invalid_argument("chunk_seq maxlen must be greater than zero");
  }
  std::vector<std::string_view> chunks;
  if (seq.empty()) {
    return chunks;
  }
  chunks.reserve((seq.size() + maxlen - 1) / maxlen);
  for (std::size_t i = 0; i < seq.size(); i += maxlen) {
    chunks.push_back(seq.substr(i, std::min(maxlen, seq.size() - i)));
  }
  return chunks;
}

std::vector<std::string> chunk_seq(const std::string& seq, std::size_t maxlen) {
  if (maxlen == 0) {
    throw std::invalid_argument("chunk_seq maxlen must be greater than zero");
  }
  std::vector<std::string> chunks;
  if (seq.empty()) {
    return chunks;
  }
  chunks.reserve((seq.size() + maxlen - 1) / maxlen);
  for (std::size_t i = 0; i < seq.size(); i += maxlen) {
    chunks.push_back(seq.substr(i, std::min(maxlen, seq.size() - i)));
  }
  return chunks;
}

std::vector<std::string> chunk_seq(const char* seq, std::size_t maxlen) {
  if (seq == nullptr) {
    if (maxlen == 0) {
      throw std::invalid_argument("chunk_seq maxlen must be greater than zero");
    }
    return {};
  }
  const auto views = chunk_seq(std::string_view(seq), maxlen);
  std::vector<std::string> chunks;
  chunks.reserve(views.size());
  for (const auto v : views) {
    chunks.emplace_back(v);
  }
  return chunks;
}

FrozenJson::FrozenJson() : data_(std::make_shared<const pcp::Json>(nullptr)) {}

FrozenJson::FrozenJson(const pcp::Json& value)
    : data_(std::make_shared<const pcp::Json>(value)) {}

FrozenJson::FrozenJson(pcp::Json&& value)
    : data_(std::make_shared<const pcp::Json>(std::move(value))) {}

bool FrozenJson::contains(std::string_view key) const {
  return data_->is_object() && data_->contains(std::string(key));
}

const pcp::Json& FrozenJson::at(std::string_view key) const {
  return data_->at(std::string(key));
}

std::size_t FrozenJson::size() const noexcept {
  return data_->size();
}

bool FrozenJson::empty() const noexcept {
  return data_->empty();
}

pcp::Json FrozenJson::unfreeze() const {
  return *data_;
}

bool FrozenJson::operator==(const FrozenJson& other) const {
  return data_ == other.data_ || *data_ == *other.data_;
}

bool FrozenJson::operator==(const pcp::Json& other) const {
  return *data_ == other;
}

FrozenJson freeze(const pcp::Json& value) {
  return FrozenJson(value);
}

FrozenJson freeze(pcp::Json&& value) {
  return FrozenJson(std::move(value));
}

FrozenJson freeze(const FrozenJson& value) noexcept {
  return value;
}

pcp::Json unfreeze(const FrozenJson& value) {
  return value.unfreeze();
}

pcp::Json unfreeze(const pcp::Json& value) {
  return value;
}

}  // namespace pcp::util
