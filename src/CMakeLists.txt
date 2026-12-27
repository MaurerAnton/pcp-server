set(PCP_SOURCES
  pcp/api/auth.cpp
  pcp/api/auth_blocking.cpp
  pcp/api/constants.cpp
  pcp/api/errors.cpp
  pcp/api/filtering.cpp
  pcp/api/presence.cpp
  pcp/api/ratelimiting.cpp
  pcp/api/room_versions.cpp
  pcp/api/urls.cpp
  pcp/config/api_ratelimit.cpp
  pcp/config/auth.cpp
  pcp/config/base.cpp
  pcp/config/cache_redis.cpp
  pcp/config/database.cpp
  pcp/config/experimental_modules.cpp
  pcp/config/federation_rooms.cpp
  pcp/config/homeserver.cpp
  pcp/config/key.cpp
  pcp/config/notices_announcements.cpp
  pcp/config/ops_observability.cpp
  pcp/config/push_email.cpp
  pcp/config/registration.cpp
  pcp/config/repository.cpp
  pcp/config/server.cpp
  pcp/config/sso_oidc_saml.cpp
  pcp/config/workers.cpp
  pcp/crypto/context_factory.cpp
  pcp/crypto/event_signing.cpp
  pcp/crypto/keyring.cpp
  pcp/event_auth.cpp
  pcp/events/builder.cpp
  pcp/events/event.cpp
  pcp/events/helpers.cpp
  pcp/events/internal_metadata.cpp
  pcp/events/utils.cpp
  pcp/logging/context.cpp
  pcp/logging/logger.cpp
  pcp/logging/opentracing.cpp
  pcp/metrics/background_process_metrics.cpp
  pcp/metrics/metrics.cpp
  pcp/metrics/system_metrics.cpp
  pcp/push/base_rules.cpp
  pcp/push/evaluator.cpp
  pcp/push/pushers.cpp
  pcp/state/acl.cpp
  pcp/state/state_handler.cpp
  pcp/state/v1.cpp
  pcp/state/v2.cpp
  pcp/types/rest_types.cpp
  pcp/types/sliding_sync.cpp
  pcp/types/state.cpp
  pcp/types/types.cpp
  pcp/util/async_helpers.cpp
  pcp/util/caches/deferred_cache.cpp
  pcp/util/caches/lrucache.cpp
  pcp/util/caches/specialized_caches.cpp
  pcp/util/caches/stream_change_cache.cpp
  pcp/util/canonical_json.cpp
  pcp/util/clock.cpp
  pcp/util/duration.cpp
  pcp/util/hash.cpp
  pcp/util/iterutils.cpp
  pcp/util/macaroons.cpp
  pcp/util/ratelimitutils.cpp
  pcp/util/retryutils.cpp
  pcp/util/runtime_helpers.cpp
  pcp/util/stringutils.cpp
  pcp/util/system_utils.cpp
  pcp/util/task_scheduler.cpp
  pcp/util/threepids.cpp
  pcp/util/wheel_timer.cpp
  pcp/visibility.cpp
)

add_library(pcp STATIC
  pcp/version.cpp
  ${PCP_SOURCES}
)

target_include_directories(pcp PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}"
  ${PCP_EXTRA_INCS}
)

target_link_libraries(pcp PUBLIC
  nlohmann_json::nlohmann_json
  yaml-cpp::yaml-cpp
  OpenSSL::SSL
  OpenSSL::Crypto
  ZLIB::ZLIB
  Threads::Threads
  resolv
  ${PCP_EXTRA_LIBS}
)

if(PCP_USE_SQLITE AND DEFINED PCP_SQLITE_TARGET)
  target_link_libraries(pcp PUBLIC ${PCP_SQLITE_TARGET})
  target_compile_definitions(pcp PUBLIC PCP_HAS_SQLITE=1)
endif()

if(PCP_USE_POSTGRES AND PostgreSQL_FOUND)
  target_link_libraries(pcp PUBLIC PostgreSQL::PostgreSQL)
  target_compile_definitions(pcp PUBLIC PCP_HAS_POSTGRES=1)
endif()

target_compile_definitions(pcp PUBLIC
  PCP_SCHEMA_DIR="${PCP_SCHEMA_DIR}"
  ${PCP_EXTRA_DEFS}
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(pcp PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

if(PCP_USE_PCH)
  target_precompile_headers(pcp PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/pcp/pch.hpp")
endif()

add_executable(pcp-server main.cpp)
target_link_libraries(pcp-server PRIVATE pcp)
