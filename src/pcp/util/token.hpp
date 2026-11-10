#pragma once
#include <string>
#include <string_view>

namespace pcp::util {

std::string generate_access_token();
std::string generate_event_id(std::string_view origin);

}  // namespace pcp::util
