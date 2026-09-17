# Step 177 — "Support creating rooms with a version" (Conduit `989a20e`)

Source: [`timokoesters/conduit@989a20e`](https://github.com/timokoesters/conduit/commit/989a20e) (2021-08-07)

Upstream `create_room_route` honors `body.room_version` when it is room
version 5 or 6, rejects anything else with `M_UNSUPPORTED_ROOM_VERSION`,
and defaults to version 6.

This directory is the step-175 snapshot plus this change.

## What changed vs step 175

| Rust change | C++ translation |
|---|---|
| `content.room_version = match body.room_version` (5/6 ok, else `UnsupportedRoomVersion`, default 6) | **Implemented** — `create_room_route` (`src/main.cpp`) validates `body.room_version` and stores `{"creator", …, "room_version", …}` in the `m.room.create` event |
| `body.room_version` request field | **Implemented** — `CreateRoomRequest::room_version` (`src/ruma_wrapper.hpp`) parsed in `from_request` (`src/ruma_wrapper.cpp`); `ErrorKind::UnsupportedRoomVersion` → `M_UNSUPPORTED_ROOM_VERSION` |
| — | `utils::random_string` now draws from OpenSSL `RAND_bytes` (proper translation of Conduit's `rand::rng()` ChaCha CSPRNG; the MT19937 version leaked its state through access tokens/salts/ids) |

## Tests

`src/test.cpp` extends the step-175 suite (run `./build/tests`):

- `createRoom` with `{"room_version": "5"}` → 200, and the room's
  `m.room.create` event (via `/sync`) carries `"room_version": "5"`;
- `createRoom` with `{"room_version": "1"}` → 400 `M_UNSUPPORTED_ROOM_VERSION`;
- `createRoom` without a version → 200, create event defaults to `"6"`.

```console
$ cmake -B build -S . -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j2
$ ./build/tests
ALL TESTS PASSED
```

## Environment notes (shared with step 175)

- Route-closing `});` written `} );` (GCC 16.2.1 rejects `});` with a
  spurious "expected ';' before ')' token"); no `catch (...)`; shared
  FetchContent `httplib.h` uses `ex_var` for its exception variable.
- System RocksDB (`librocksdb.so.11.1.1`) aborts closing any multi-CF
  database (reproducible with raw RocksDB calls); the auth-chain unit
  checks run in a forked child that `_exit()`s around teardown.
- Build needs ~4 GB RAM; background the build (foreground tool timeouts
  kill `cc1plus` mid-compile and surface as `Terminated`).
