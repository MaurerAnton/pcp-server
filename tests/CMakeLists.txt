add_executable(pcp_tests
  test_core_util.cpp
  test_events_crypto_state_push.cpp
  test_rest_api.cpp
  test_smoke.cpp
  test_storage_handlers.cpp
)
target_link_libraries(pcp_tests PRIVATE pcp GTest::gtest_main)
include(GoogleTest)
gtest_discover_tests(pcp_tests)
