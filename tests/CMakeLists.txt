add_executable(pcp_tests
  test_smoke.cpp
)
target_link_libraries(pcp_tests PRIVATE pcp GTest::gtest_main)
include(GoogleTest)
gtest_discover_tests(pcp_tests)
