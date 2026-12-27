# PCP Server — Full C++23 Translation of Matrix Synapse (v1.167.1)

This document defines the strict architectural and coding contract for translating `element-hq/synapse` (v1.167.1) 1:1 into modern C++23 (`src/pcp/`).

## 1. Directory & Namespace Mirror

Every upstream Synapse module maps 1:1 to C++23 under `src/pcp/`:

| Upstream Synapse Path | C++23 Path | Namespace |
|---|---|---|
| `synapse/api/*` + `rust/src/room_versions.rs` | `src/pcp/api/*` | `pcp::api` |
| `synapse/types/*` | `src/pcp/types/*` | `pcp::types` |
| `synapse/util/*` + `rust/src/canonical_json.rs` | `src/pcp/util/*` | `pcp::util` |
| `synapse/logging/*` | `src/pcp/logging/*` | `pcp::logging` |
| `synapse/metrics/*` | `src/pcp/metrics/*` | `pcp::metrics` |
| `synapse/config/*` | `src/pcp/config/*` | `pcp::config` |
| `synapse/events/*` + `rust/src/events/*` | `src/pcp/events/*` | `pcp::events` |
| `synapse/crypto/*` | `src/pcp/crypto/*` | `pcp::crypto` |
| `synapse/event_auth.py` | `src/pcp/event_auth.{hpp,cpp}` | `pcp` |
| `synapse/visibility.py` | `src/pcp/visibility.{hpp,cpp}` | `pcp` |
| `synapse/state/*` + `rust/src/acl.rs` | `src/pcp/state/*` | `pcp::state` |
| `synapse/push/*` + `rust/src/push/*` | `src/pcp/push/*` | `pcp::push` |
| `synapse/storage/*` | `src/pcp/storage/*` | `pcp::storage` |
| `synapse/storage/engines/*` | `src/pcp/storage/engines/*` | `pcp::storage::engines` |
| `synapse/storage/databases/main/*` | `src/pcp/storage/databases/main/*` | `pcp::storage::main` |
| `synapse/storage/databases/state/*` | `src/pcp/storage/databases/state/*` | `pcp::storage::state` |
| `synapse/storage/controllers/*` | `src/pcp/storage/controllers/*` | `pcp::storage::controllers` |
| `synapse/storage/util/*` | `src/pcp/storage/util/*` | `pcp::storage::util` |
| `synapse/http/*` | `src/pcp/http/*` | `pcp::http` |
| `synapse/replication/*` | `src/pcp/replication/*` | `pcp::replication` |
| `synapse/streams/*` | `src/pcp/streams/*` | `pcp::streams` |
| `synapse/notifier.py` | `src/pcp/notifier.{hpp,cpp}` | `pcp` |
| `synapse/server.py` | `src/pcp/server.{hpp,cpp}` | `pcp` |
| `synapse/federation/*` | `src/pcp/federation/*` | `pcp::federation` |
| `synapse/media/*` | `src/pcp/media/*` | `pcp::media` |
| `synapse/appservice/*` | `src/pcp/appservice/*` | `pcp::appservice` |
| `synapse/module_api/*` | `src/pcp/module_api/*` | `pcp::module_api` |
| `synapse/server_notices/*` | `src/pcp/server_notices/*` | `pcp::server_notices` |
| `synapse/handlers/*` | `src/pcp/handlers/*` | `pcp::handlers` |
| `synapse/rest/client/*` | `src/pcp/rest/client/*` | `pcp::rest::client` |
| `synapse/rest/admin/*` | `src/pcp/rest/admin/*` | `pcp::rest::admin` |
| `synapse/rest/media/*` | `src/pcp/rest/media/*` | `pcp::rest::media` |
| `synapse/rest/key/v2/*` | `src/pcp/rest/key/v2/*` | `pcp::rest::key::v2` |
| `synapse/rest/synapse/*` | `src/pcp/rest/synapse/*` | `pcp::rest::synapse` |
| `synapse/rest/consent/*` | `src/pcp/rest/consent/*` | `pcp::rest::consent` |
| `synapse/app/*` | `src/pcp/app/*` | `pcp::app` |
| `synapse/_scripts/*` | `src/pcp/scripts/*` | `pcp::scripts` |

## 2. Coding & Compilation Rules (Mandatory)

1. **100% Compiled Code**: Every `.cpp` file under `src/` MUST be listed in `src/CMakeLists.txt` and linked into `libpcp` / `pcp-server`. Zero orphan/uncompiled files.
2. **Strict C++23**: No `-fpermissive`, compiles cleanly with `-Wall -Wextra -Wno-unused-parameter`.
3. **Real Parameterized SQL**: Every SQL query uses `SqlValue` bind parameters (`?` translated to `$1..$N` on PostgreSQL). Never interpolate untrusted strings into SQL.
4. **Real Upstream Schema**: Uses authentic Synapse schema v72 + deltas in `src/pcp/storage/schema/`.
5. **Real Cryptography**: OpenSSL 3 EVP for Ed25519 signing/verification, SHA-256/SHA-512, HMAC-SHA1/SHA-256, PBKDF2/scrypt/bcrypt, AES-256-GCM, TLS, CSPRNG.
6. **Lightweight Headers**: Use forward declarations (`class HomeServer;`, `class DataStore;`) in headers to keep compilation fast and RAM usage low. Include `pcp/pch.hpp` via CMake PCH.
7. **Faithful Upstream Translation**: Translate actual upstream logic, validation rules, error codes (`pcp::api::Codes`), edge cases, cache invalidation, and data structures from the corresponding `element-hq/synapse` v1.167.1 `.py`/`.rs` files. Never emit empty stubs or synthetic filler.
8. **Builds in CI Only**: Do not invoke local compilers/cmake on the host; CI verifies Ubuntu GCC, Clang 19, macOS, PostgreSQL, and E2E builds/tests.
