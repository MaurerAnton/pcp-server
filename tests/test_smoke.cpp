#include <gtest/gtest.h>
#include "pcp/version.hpp"

TEST(SmokeTest, VersionMatchesUpstreamSynapse) {
  EXPECT_EQ(pcp::SYNAPSE_VERSION, "1.167.1");
  EXPECT_FALSE(pcp::get_version_string().empty());
}
