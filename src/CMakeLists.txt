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
  pcp/app/admin_cmd.cpp
  pcp/app/app_base.cpp
  pcp/app/complement_fork_starter.cpp
  pcp/app/generic_worker.cpp
  pcp/app/homeserver.cpp
  pcp/app/phone_stats_home.cpp
  pcp/appservice/appservice.cpp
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
  pcp/federation/federation_base.cpp
  pcp/federation/federation_client.cpp
  pcp/federation/federation_server.cpp
  pcp/federation/sender.cpp
  pcp/handlers/admin_misc.cpp
  pcp/handlers/auth.cpp
  pcp/handlers/device.cpp
  pcp/handlers/discovery.cpp
  pcp/handlers/e2e_keys.cpp
  pcp/handlers/ephemeral.cpp
  pcp/handlers/external_auth.cpp
  pcp/handlers/federation.cpp
  pcp/handlers/federation_event.cpp
  pcp/handlers/identity_email.cpp
  pcp/handlers/initial_sync.cpp
  pcp/handlers/message.cpp
  pcp/handlers/pagination_events.cpp
  pcp/handlers/presence.cpp
  pcp/handlers/profile_account_data.cpp
  pcp/handlers/register_account.cpp
  pcp/handlers/room.cpp
  pcp/handlers/room_member.cpp
  pcp/handlers/search_relations.cpp
  pcp/handlers/sliding_sync.cpp
  pcp/handlers/sliding_sync_extensions.cpp
  pcp/handlers/sliding_sync_room_lists.cpp
  pcp/handlers/sso.cpp
  pcp/handlers/sync.cpp
  pcp/http/client.cpp
  pcp/http/matrixfederationclient.cpp
  pcp/http/server.cpp
  pcp/http/servlet.cpp
  pcp/http/site.cpp
  pcp/logging/context.cpp
  pcp/logging/logger.cpp
  pcp/logging/opentracing.cpp
  pcp/media/media_repository.cpp
  pcp/media/media_storage.cpp
  pcp/media/thumbnailer.cpp
  pcp/metrics/background_process_metrics.cpp
  pcp/metrics/metrics.cpp
  pcp/metrics/system_metrics.cpp
  pcp/module_api/module_api.cpp
  pcp/notifier.cpp
  pcp/push/base_rules.cpp
  pcp/push/evaluator.cpp
  pcp/push/pushers.cpp
  pcp/replication/http/base.cpp
  pcp/replication/http/endpoints.cpp
  pcp/replication/tcp/handler.cpp
  pcp/replication/tcp/protocol.cpp
  pcp/replication/tcp/streams.cpp
  pcp/rest/admin/ops.cpp
  pcp/rest/admin/rooms_media.cpp
  pcp/rest/admin/users.cpp
  pcp/rest/client/auth_account.cpp
  pcp/rest/client/e2ee_devices.cpp
  pcp/rest/client/profile_push_misc.cpp
  pcp/rest/client/room.cpp
  pcp/rest/client/room_extras.cpp
  pcp/rest/client/state_ephemeral.cpp
  pcp/rest/client/sync.cpp
  pcp/rest/key/v2/key_resources.cpp
  pcp/rest/media/media_resources.cpp
  pcp/rest/synapse_extra.cpp
  pcp/scripts/export_signing_key.cpp
  pcp/scripts/generate_config.cpp
  pcp/scripts/generate_log_config.cpp
  pcp/scripts/generate_signing_key.cpp
  pcp/scripts/generate_workers_map.cpp
  pcp/scripts/hash_password.cpp
  pcp/scripts/move_remote_media_to_new_store.cpp
  pcp/scripts/port_db.cpp
  pcp/scripts/register_new_matrix_user.cpp
  pcp/scripts/review_recent_signups.cpp
  pcp/scripts/synctl.cpp
  pcp/scripts/update_synapse_database.cpp
  pcp/server.cpp
  pcp/server_notices/server_notices.cpp
  pcp/state/acl.cpp
  pcp/state/state_handler.cpp
  pcp/state/v1.cpp
  pcp/state/v2.cpp
  pcp/storage/background_updates.cpp
  pcp/storage/base.cpp
  pcp/storage/controllers/controllers.cpp
  pcp/storage/database.cpp
  pcp/storage/databases/databases.cpp
  pcp/storage/databases/main/account_data.cpp
  pcp/storage/databases/main/admin_misc_stores.cpp
  pcp/storage/databases/main/appservice_ips_lock.cpp
  pcp/storage/databases/main/datastore.cpp
  pcp/storage/databases/main/deviceinbox.cpp
  pcp/storage/databases/main/devices.cpp
  pcp/storage/databases/main/directory.cpp
  pcp/storage/databases/main/e2e_room_keys.cpp
  pcp/storage/databases/main/end_to_end_keys.cpp
  pcp/storage/databases/main/event_federation.cpp
  pcp/storage/databases/main/event_push_actions.cpp
  pcp/storage/databases/main/events.cpp
  pcp/storage/databases/main/events_bg_updates.cpp
  pcp/storage/databases/main/events_worker.cpp
  pcp/storage/databases/main/keys.cpp
  pcp/storage/databases/main/media_repository.cpp
  pcp/storage/databases/main/msc_stores.cpp
  pcp/storage/databases/main/profile_filtering_tags.cpp
  pcp/storage/databases/main/push_rule_pusher.cpp
  pcp/storage/databases/main/receipts_presence.cpp
  pcp/storage/databases/main/registration.cpp
  pcp/storage/databases/main/relations.cpp
  pcp/storage/databases/main/room.cpp
  pcp/storage/databases/main/roommember.cpp
  pcp/storage/databases/main/search.cpp
  pcp/storage/databases/main/sliding_sync.cpp
  pcp/storage/databases/main/state.cpp
  pcp/storage/databases/main/stats_mau_metrics.cpp
  pcp/storage/databases/main/stream.cpp
  pcp/storage/databases/main/transactions_cache.cpp
  pcp/storage/databases/main/user_directory.cpp
  pcp/storage/databases/state/store.cpp
  pcp/storage/engines/postgres.cpp
  pcp/storage/engines/sqlite.cpp
  pcp/storage/prepare_database.cpp
  pcp/storage/types.cpp
  pcp/storage/util/id_generators.cpp
  pcp/storage/util/sequence.cpp
  pcp/streams/events.cpp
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
