#include "pcp/version.hpp"
#include <string>

namespace pcp {
std::string get_version_string() {
  return std::string("PCP-Synapse/") + std::string(SYNAPSE_VERSION);
}
}  // namespace pcp
