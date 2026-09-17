# Step 180 — "Try to set canonical room alias on room creation" (Conduit `4cf3c43`)

Source: [`timokoesters/conduit@4cf3c43`](https://github.com/timokoesters/conduit/commit/4cf3c43) (2021-08-12)

When a room is created with `room_alias_name` (as Element's creation dialog
sends), upstream additionally emits an `m.room.canonical_alias` state event
(`{"alias": …, "alt_aliases": []}`), matching Synapse behavior.

This directory is the step-177 snapshot plus this change.

## What changed vs step 177

| Rust change | C++ translation |
|---|---|
| `m.room.canonical_alias` state event appended when `alias` is `Some` | **Implemented** — `create_room_route` (`src/main.cpp`) emits the event right after the alias mapping, via the existing `append_state` helper |

## Tests

`src/test.cpp` extends the step-177 suite (run `./build/tests`):

- `createRoom` with `{"room_alias_name": "canoncheck"}` → 200, and the
  room's `/sync` timeline contains `m.room.canonical_alias` with
  `"alias": "#canoncheck:localhost"`;
- `createRoom` without an alias → 200, no `m.room.canonical_alias` event.

```console
$ cmake -B build -S . -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j2
$ ./build/tests
ALL TESTS PASSED
```

## Environment notes (shared with steps 175/177)

- Route-closing `});` written `} );` (GCC 16.2.1 rejects `});` with a
  spurious "expected ';' before ')' token"); no `catch (...)`; shared
  FetchContent `httplib.h` uses `ex_var` for its exception variable.
- System RocksDB (`librocksdb.so.11.1.1`) aborts closing any multi-CF
  database (reproducible with raw RocksDB calls); the auth-chain unit
  checks run in a forked child that `_exit()`s around teardown.
- Build needs ~4 GB RAM; background the build (foreground tool timeouts
  kill `cc1plus` mid-compile and surface as `Terminated`).
