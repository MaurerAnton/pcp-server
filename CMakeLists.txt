cmake_minimum_required(VERSION 3.22)
project(pcp-server
  VERSION 1.167.1
  DESCRIPTION "PCP Server — Full C++23 translation of Matrix Synapse 1.167.1"
  LANGUAGES C CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(PCP_BUILD_TESTS "Build unit and integration tests" ON)
option(PCP_USE_POSTGRES "Enable PostgreSQL backend if libpq is available" ON)
option(PCP_USE_SQLITE "Enable SQLite3 backend" ON)
option(PCP_USE_PCH "Use precompiled headers for faster builds" ON)

include(FetchContent)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)
find_package(ZLIB REQUIRED)
find_package(PkgConfig QUIET)

# nlohmann_json
find_package(nlohmann_json 3.11 QUIET)
if(NOT nlohmann_json_FOUND)
  FetchContent_Declare(nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.12.0
    GIT_SHALLOW TRUE
  )
  set(JSON_BuildTests OFF CACHE INTERNAL "")
  FetchContent_MakeAvailable(nlohmann_json)
endif()

# yaml-cpp
find_package(yaml-cpp QUIET)
if(NOT yaml-cpp_FOUND)
  FetchContent_Declare(yaml-cpp
    URL https://github.com/jbeder/yaml-cpp/archive/refs/tags/0.8.0.tar.gz
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE
  )
  set(YAML_CPP_BUILD_TESTS OFF CACHE INTERNAL "")
  set(YAML_CPP_BUILD_TOOLS OFF CACHE INTERNAL "")
  set(YAML_CPP_BUILD_CONTRIB OFF CACHE INTERNAL "")
  set(YAML_CPP_INSTALL OFF CACHE INTERNAL "")
  FetchContent_MakeAvailable(yaml-cpp)
endif()

# SQLite3: system package or official amalgamation
if(PCP_USE_SQLITE)
  find_package(SQLite3 QUIET)
  if(SQLite3_FOUND)
    set(PCP_SQLITE_TARGET SQLite::SQLite3)
  else()
    FetchContent_Declare(sqlite3_amalgamation
      URL https://www.sqlite.org/2025/sqlite-amalgamation-3490100.zip
      DOWNLOAD_EXTRACT_TIMESTAMP TRUE
    )
    FetchContent_MakeAvailable(sqlite3_amalgamation)
    add_library(pcp_sqlite3 STATIC "${sqlite3_amalgamation_SOURCE_DIR}/sqlite3.c")
    target_include_directories(pcp_sqlite3 PUBLIC "${sqlite3_amalgamation_SOURCE_DIR}")
    target_compile_definitions(pcp_sqlite3 PRIVATE
      SQLITE_ENABLE_FTS5=1
      SQLITE_ENABLE_JSON1=1
      SQLITE_ENABLE_RTREE=1
      SQLITE_THREADSAFE=1
      SQLITE_DQS=0
      SQLITE_DEFAULT_FOREIGN_KEYS=1
    )
    target_link_libraries(pcp_sqlite3 PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
      target_compile_options(pcp_sqlite3 PRIVATE -w)
    endif()
    set(PCP_SQLITE_TARGET pcp_sqlite3)
  endif()
endif()

# PostgreSQL (optional native libpq)
if(PCP_USE_POSTGRES)
  find_package(PostgreSQL QUIET)
endif()

# Optional media/compression/HTTP libraries
set(PCP_EXTRA_LIBS "")
set(PCP_EXTRA_DEFS "")
set(PCP_EXTRA_INCS "")

if(PkgConfig_FOUND)
  pkg_check_modules(LIBZSTD QUIET libzstd)
  if(LIBZSTD_FOUND)
    list(APPEND PCP_EXTRA_LIBS ${LIBZSTD_LIBRARIES})
    list(APPEND PCP_EXTRA_INCS ${LIBZSTD_INCLUDE_DIRS})
    list(APPEND PCP_EXTRA_DEFS PCP_HAS_ZSTD=1)
  endif()

  pkg_check_modules(LIBCURL QUIET libcurl)
  if(LIBCURL_FOUND)
    list(APPEND PCP_EXTRA_LIBS ${LIBCURL_LIBRARIES})
    list(APPEND PCP_EXTRA_INCS ${LIBCURL_INCLUDE_DIRS})
    list(APPEND PCP_EXTRA_DEFS PCP_HAS_CURL=1)
  endif()

  pkg_check_modules(LIBJPEG QUIET libjpeg)
  if(LIBJPEG_FOUND)
    list(APPEND PCP_EXTRA_LIBS ${LIBJPEG_LIBRARIES})
    list(APPEND PCP_EXTRA_INCS ${LIBJPEG_INCLUDE_DIRS})
    list(APPEND PCP_EXTRA_DEFS PCP_HAS_JPEG=1)
  endif()

  pkg_check_modules(LIBPNG QUIET libpng)
  if(LIBPNG_FOUND)
    list(APPEND PCP_EXTRA_LIBS ${LIBPNG_LIBRARIES})
    list(APPEND PCP_EXTRA_INCS ${LIBPNG_INCLUDE_DIRS})
    list(APPEND PCP_EXTRA_DEFS PCP_HAS_PNG=1)
  endif()

  pkg_check_modules(LIBWEBP QUIET libwebp)
  if(LIBWEBP_FOUND)
    list(APPEND PCP_EXTRA_LIBS ${LIBWEBP_LIBRARIES})
    list(APPEND PCP_EXTRA_INCS ${LIBWEBP_INCLUDE_DIRS})
    list(APPEND PCP_EXTRA_DEFS PCP_HAS_WEBP=1)
  endif()
endif()

# GoogleTest
if(PCP_BUILD_TESTS)
  FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v1.17.0
    GIT_SHALLOW TRUE
  )
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  set(BUILD_GMOCK ON CACHE BOOL "" FORCE)
  FetchContent_MakeAvailable(googletest)
endif()

# Schema directory path embedded for default runtime discovery
set(PCP_SCHEMA_DIR "${CMAKE_CURRENT_SOURCE_DIR}/src/pcp/storage/schema")

add_subdirectory(src)

if(PCP_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
