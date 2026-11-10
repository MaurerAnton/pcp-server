# PCP server library
add_library(pcp STATIC
  pcp/types/matrix_id.cpp
  pcp/types/requester.cpp
  pcp/types/state_map.cpp
  pcp/config/config.cpp
  pcp/config/server_config.cpp
  pcp/config/database_config.cpp
  pcp/config/yaml.cpp
  pcp/events/event.cpp
  pcp/events/event_factory.cpp
  pcp/events/unsafe_event.cpp
  pcp/events/signatures.cpp
  pcp/json/canonical.cpp
  pcp/json/json_writer.cpp
  pcp/crypto/signing.cpp
  pcp/crypto/key.cpp
  pcp/storage/database.cpp
  pcp/storage/engine.cpp
  pcp/storage/schema.cpp
  pcp/storage/migration.cpp
  pcp/http/server.cpp
  pcp/http/router.cpp
  pcp/auth/auth.cpp
  pcp/auth/event_auth.cpp
  pcp/rest/client/endpoints.cpp
  pcp/media/media.cpp
  pcp/sync/lazy_members.cpp
  pcp/storage/connection_pool.cpp
  pcp/federation/backfill.cpp
  pcp/worker/pool.cpp
  pcp/sync/sliding_sync.cpp
  pcp/federation/auth.cpp
  pcp/federation/federation_server.cpp
  pcp/federation/federation_client.cpp
  pcp/federation/sender.cpp
  pcp/irc/parser.cpp
  pcp/irc/server.cpp
  pcp/irc/services.cpp
  pcp/xmpp/server.cpp
  pcp/xmpp/extensions.cpp
  pcp/lemmy/types.cpp
  pcp/lemmy/server.cpp
  pcp/activitypub/types.cpp
  pcp/ratelimit/ratelimit.cpp
  pcp/rest/key/v2/server_key.cpp
  pcp/state/room_version.cpp
  pcp/state/event_auth.cpp
  pcp/state/state_resolution.cpp
  pcp/state/state_group.cpp
  pcp/bg/runner.cpp
  pcp/push/types.cpp
  pcp/push/utils.cpp
  pcp/push/evaluator.cpp
  pcp/push/gateway.cpp
  pcp/push/base_rules.cpp
  pcp/handlers/event_creation.cpp
  pcp/handlers/auth_handler.cpp
  pcp/handlers/device_handler.cpp
  pcp/handlers/e2e_keys_handler.cpp
  pcp/handlers/message_handler.cpp
  pcp/handlers/admin_handler.cpp
  pcp/handlers/more_handlers.cpp
  pcp/handlers/remaining_handlers.cpp
  pcp/worker/replication.cpp
  pcp/handlers/sync_handler.cpp
  pcp/handlers/full_handlers.cpp
  pcp/sync/engine.cpp
  pcp/server/server.cpp
  pcp/util/random.cpp
  pcp/util/time.cpp
  pcp/util/token.cpp
)

target_include_directories(pcp PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}"
  "${CMAKE_CURRENT_BINARY_DIR}/.."
)

target_link_libraries(pcp PUBLIC
  Boost::boost
  Boost::url
  Boost::json
  nlohmann_json::nlohmann_json
  OpenSSL::SSL
  OpenSSL::Crypto
)

target_compile_definitions(pcp PRIVATE
  BOOST_BEAST_USE_STD_STRING_VIEW=1
)

target_compile_options(pcp PRIVATE -Wno-error=return-type -fpermissive)

if(SQLite3_FOUND OR TARGET PkgConfig::SQLite3)
  if(TARGET SQLite::SQLite3)
    target_link_libraries(pcp PUBLIC SQLite::SQLite3)
  elseif(TARGET PkgConfig::SQLite3)
    target_link_libraries(pcp PUBLIC PkgConfig::SQLite3)
  endif()
  target_compile_definitions(pcp PUBLIC PCP_HAS_SQLITE=1)
endif()

if(PostgreSQL_FOUND)
  target_link_libraries(pcp PUBLIC PostgreSQL::PostgreSQL)
  target_compile_definitions(pcp PUBLIC PCP_HAS_POSTGRES=1)
endif()

# Main executable
add_executable(pcp-server
  main.cpp
)
target_link_libraries(pcp-server PRIVATE pcp)
