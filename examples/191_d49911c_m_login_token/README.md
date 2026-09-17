# Step 191 — "Add 'm.login.token' authentication" (Conduit `d49911c`)

Source: [`timokoesters/conduit@d49911c`](https://github.com/timokoesters/conduit/commit/d49911c) (2021-02-07)

Upstream adds an `m.login.token` flow: the `token` is a JWT verified with
the configured `jwt_secret` (`jsonwebtoken` HS256 + default validation);
the `sub` claim identifies the user. Without a secret, token login answers
"not supported".

This directory is the step-179 snapshot plus this change.

## What changed vs step 179

| Rust change | C++ translation |
|---|---|
| `login_info::Token` arm: JWT HS256 verify, `sub` → user id; exact error strings | **Implemented** — `login_route` (`src/handlers.cpp`) branches on `login_type`; same messages/status codes (`Token is invalid.` / `Username is invalid.` → 400 `M_INVALID_USERNAME`; no secret → 400 `M_UNKNOWN` "…no jwt decoding key") |
| `jsonwebtoken::decode::<Claims>` + `Validation::default()` | **Implemented** — `crypto::jwt_verify_hs256` (`src/crypto.{hpp,cpp}`): `alg == HS256`, HMAC-SHA256 constant-time compare, unsigned-`exp`-in-future check |
| `jwt_secret` config → `DecodingKey` | **Adapted** — `Data::jwt_secret` accessor (like `hostname_`) + `--jwt-secret` CLI flag (`src/main.cpp`); no config system exists in this base |
| Top-level `type`/`token` login fields | **Implemented** — `LoginRequest::login_type` (defaults to `m.login.password`) + `token` (`src/ruma_wrapper.*`) |

## Tests

`src/test.cpp` extends the step-179 suite; the server spawns with
`--jwt-secret testsecret123` and the harness crafts real HS256 JWTs
(run `./build/tests`):

- valid token for the registered user → 200 + usable `access_token`;
- expired `exp` → 400; wrong-secret signature → 400; garbage → 400.

```console
$ cmake -B build -S . -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j2
$ ./build/tests
ALL TESTS PASSED
```

## Environment notes (shared with steps 175/177/179–181)

- Route-closing `});` written `} );` (GCC 16.2.1 rejects `});` with a
  spurious "expected ';' before ')' token"); no `catch (...)`; shared
  FetchContent `httplib.h` uses `ex_var` for its exception variable.
- System RocksDB (`librocksdb.so.11.1.1`) aborts closing any multi-CF
  database (reproducible with raw RocksDB calls); the helper-process unit
  checks `_exit()` around teardown.
- Build needs ~4 GB RAM; background the build (foreground tool timeouts
  kill `cc1plus` mid-compile and surface as `Terminated`).
