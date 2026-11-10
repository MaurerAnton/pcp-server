cmake_minimum_required(VERSION 3.22)
project(pcp-server
  VERSION 0.1.0
  DESCRIPTION "PCP Matrix homeserver in C++"
  LANGUAGES CXX
)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(PCP_BUILD_TESTS "Build tests" ON)
option(PCP_USE_POSTGRES "Enable PostgreSQL support" ON)
option(PCP_USE_SQLITE "Enable SQLite support" ON)

include(FetchContent)

# nlohmann_json
FetchContent_Declare(nlohmann_json
  GIT_REPOSITORY https://github.com/nlohmann/json.git
  GIT_TAG v3.12.0
  GIT_SHALLOW TRUE
)
FetchContent_MakeAvailable(nlohmann_json)

# Googletest
if(PCP_BUILD_TESTS)
  FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v1.17.0
    GIT_SHALLOW TRUE
  )
  FetchContent_MakeAvailable(googletest)
endif()

find_package(Boost CONFIG REQUIRED COMPONENTS url json)
find_package(OpenSSL REQUIRED)

if(PCP_USE_POSTGRES)
  find_package(PostgreSQL QUIET)
endif()

if(PCP_USE_SQLITE)
  find_package(SQLite3 QUIET)
  if(NOT SQLite3_FOUND)
    # Fallback: try pkg-config
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
      pkg_check_modules(SQLite3 IMPORTED_TARGET sqlite3)
    endif()
  endif()
endif()

# Subdirectories
add_subdirectory(src)
if(PCP_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()
