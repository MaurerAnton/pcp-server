# PCP Server — Full C++23 Translation of Matrix Synapse (v1.167.1)

**PCP Server** is a full, 1:1 C++23 translation of [Matrix Synapse v1.167.1](https://github.com/element-hq/synapse) (Python + Rust + SQL schemas), built without Boost or Python runtime dependencies.

[![CI](https://github.com/conceptsforsher/pcp-server/actions/workflows/ci.yml/badge.svg)](https://github.com/conceptsforsher/pcp-server/actions/workflows/ci.yml)

## Architecture & Module Parity

Every upstream Synapse subsystem maps 1:1 to `src/pcp/`, and **100% of `.cpp` files under `src/pcp/` (194 translation units)** are registered in [src/CMakeLists.txt](src/CMakeLists.txt) and linked into `libpcp` / `pcp-server`. See [ARCHITECTURE.md](ARCHITECTURE.md) for the full module contract.

| Subsystem | Upstream Synapse v1.167.1 (Py+Rust LOC) | PCP Server C++23 (`src/pcp/`) LOC | C++23 SLOC | Files |
|---|---:|---:|---:|---:|
| `storage/` (engines, DB pool, 58 main + state stores, controllers) | 74,677 (+14,580 SQL) | 109,713 (+19,096 SQL) | 91,326 | 86 (+439 SQL) |
| `handlers/` (all 60 business-logic handlers incl. sync & sliding sync) | 55,880 | 80,495 | 65,672 | 48 |
| `rest/` (all 113 client, admin, media, key/v2, well-known, SSO/MAS servlets) | 24,538 | 35,053 | 27,353 | 26 |
| `util/` + `util/caches/` + `canonical_json` | 13,451 | 27,777 | 22,805 | 38 |
| `config/` (all 53 YAML config sections + `HomeServerConfig`) | 10,924 | 25,082 | 20,230 | 34 |
| `replication/` (TCP/Redis streams + all 16 HTTP worker RPCs) | 8,511 | 16,869 | 13,675 | 10 |
| `server` + `event_auth` + `visibility` + `notifier` (root) | 4,761 | 16,294 | 13,798 | 11 |
| `http/` (POSIX+OpenSSL HTTP/1.1 server, site, servlet, outbound & federation client) | 11,500 | 15,869 | 12,941 | 10 |
| `federation/` (sender, queues, client, server, X-Matrix auth & v1/v2 routes) | 11,137 | 15,203 | 12,523 | 8 |
| `media/` (storage, libjpeg/libpng/libwebp thumbnailer, oEmbed, URL previewer) | 6,591 | 11,899 | 9,869 | 6 |
| `push/` (base rules, evaluator, HTTP/Email pushers, mailer, pool) | 6,581 | 10,237 | 8,630 | 6 |
| `api/` (constants, room versions V1–V12/Hydra/MSC4242, errors, filtering, ratelimiting, auth) | 5,223 | 10,131 | 8,076 | 18 |
| `types/` (IDs, Requester, StreamToken, StateFilter, SlidingSync & REST types) | 5,079 | 9,224 | 7,459 | 8 |
| `events/` (V1–V5 event formats, builder, validator, pruner, serializer) | 8,317 | 8,566 | 6,787 | 10 |
| `scripts/` (CLI admin, user registration, password hashing, SQLite→Postgres `port_db`, `synctl`) | 3,570 | 6,792 | 5,545 | 24 |
| `metrics/` (Prometheus counters/gauges/histograms, background & Linux system collectors) | 2,366 | 6,334 | 5,098 | 6 |
| `logging/` (LoggingContext, structured/JSON/remote loggers, OpenTracing W3C/Jaeger) | 3,865 | 6,050 | 5,145 | 6 |
| `state/` (State Resolution V1, V2, V2.1 MSC4297, StateHandler, Server ACL) | 2,703 | 5,848 | 4,703 | 8 |
| `crypto/` (OpenSSL 3 Ed25519 signing/verification, Keyring, TLS context factory) | 2,022 | 5,595 | 4,317 | 6 |
| `app/` (`homeserver`, `generic_worker`, `admin_cmd`, `phone_stats_home`, complement fork starter) | 3,211 | 5,581 | 4,441 | 13 |
| `module_api/`, `appservice/`, `streams/`, `server_notices/` | 7,318 | 10,990 | 8,883 | 8 |
| **Total Production Code** | **280,712** (200,168 SLOC) | **439,602** (+ `main.cpp` 890) | **359,276** | **391** |
| **SQL Schemas (full v72 + deltas through v97)** | **14,580** | **19,096** | — | **439** |
| **Unit & Integration Tests (`tests/`)** | — | **6,509** (+ `integration.sh`) | — | **6** |

## Stack & Dependencies

- **Compiler**: C++23 (`GCC 14+` or `Clang 19+`), CMake 3.22+, Ninja
- **Cryptography & TLS**: OpenSSL 3+ (Ed25519, SHA-256/512, HMAC, PBKDF2/scrypt, AES-256-GCM, TLS)
- **Database**: SQLite3 (system or official amalgamation with FTS5 + JSON1 + WAL) and PostgreSQL (`libpq`, optional)
- **Media & Compression**: zlib, zstd, libjpeg, libpng, libwebp, libresolv, optional libcurl
- **JSON & YAML**: `nlohmann/json` v3.12+, `yaml-cpp` 0.8+ (auto-fetched via CMake `FetchContent` when not installed)
- **Testing**: GoogleTest v1.17+ + live HTTP E2E script (`tests/integration.sh`)
- **CI**: GitHub Actions (`.github/workflows/ci.yml`) — Ubuntu 24.04/latest GCC, Clang 19, macOS, PostgreSQL 17, and live E2E tests

## Building (CI or Workstation)

```bash
cmake -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DPCP_BUILD_TESTS=ON
cmake --build build --parallel $(nproc)
ctest --test-dir build --output-on-failure
```

## CLI Usage

```bash
# Generate a Synapse-compatible homeserver.yaml and Ed25519 signing key
./build/src/pcp-server --generate-config -H example.com -c homeserver.yaml --report-stats=no

# Run the homeserver
./build/src/pcp-server -c homeserver.yaml

# Run a generic worker
./build/src/pcp-server --worker -c homeserver.yaml -c worker.yaml

# CLI tools (translated from synapse/_scripts/*)
./build/src/pcp-server --register-user -c homeserver.yaml
./build/src/pcp-server --hash-password
./build/src/pcp-server --export-signing-key homeserver.signing.key
./build/src/pcp-server --update-database --database-config homeserver.yaml --run-background-updates
./build/src/pcp-server --port-db --sqlite-database homeserver.db --postgres-config postgres.yaml
./build/src/pcp-server --review-signups -c homeserver.yaml -s 7d
```

## License

Translated from Matrix Synapse (AGPL-3.0). See upstream license notices in translated source files.
