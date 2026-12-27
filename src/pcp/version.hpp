#pragma once
#include <string_view>

namespace pcp {
inline constexpr std::string_view SYNAPSE_VERSION = "1.167.1";
inline constexpr std::string_view PCP_VERSION = "1.167.1";
std::string get_version_string();
}  // namespace pcp
