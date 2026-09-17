# Step 186 — "WIP: send out push notification, impl pusher routes" (Conduit `2d69e81`)

Source: [`timokoesters/conduit@2d69e81`](https://github.com/timokoesters/conduit/commit/2d69e81) (2021-01-26)

Upstream adds pusher storage (`senderkey_pusher` tree) with `GET /pushers`
and `POST /pushers/set` routes. The notification-*sending* half of the
commit is explicitly unfinished upstream (`todo!("send an email")`,
`YAHOOO` debug log), so only storage + routes are translated here.

This directory is the step-191 snapshot (newest verified base) plus this
change — it also forward-ports the step-181 push-ruleset storage, routes
and registration seeding, so no previously-DONE feature regresses.

## What changed vs step 191

| Rust change | C++ translation |
|---|---|
| `senderkey_pusher` tree, `set_pusher`/`get_pusher` keyed by sender+pushkey | **Implemented** — `userid_pushers` tree (`src/database.*`), `Data::pusher_set`/`pushers_get` (`src/data.{hpp,cpp}`), same key layout |
| `GET /pushers`, `POST /pushers/set` | **Implemented** — authed routes in `src/main.cpp`; set requires a non-empty `pushkey` (400 `M_INVALID_PARAM` otherwise), same pushkey updates in place |
| `send_push_notice` / `send_notice` | **Out of scope** — upstream `todo!()`; translating a stub would add another hollow |

## Tests

`src/test.cpp` extends the step-191 suite (run `./build/tests`): pushers
start empty, set → listed with fields, same-pushkey update replaces
instead of duplicating, missing pushkey → 400, unauthenticated read → 401.

```console
$ cmake -B build -S . -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j2
$ ./build/tests
ALL TESTS PASSED
```

## Environment notes (shared with steps 175/177/179–181/191)

- Route-closing `});` written `} );` (GCC 16.2.1 rejects `});` with a
  spurious "expected ';' before ')' token"); no `catch (...)`; shared
  FetchContent `httplib.h` uses `ex_var` for its exception variable.
- System RocksDB (`librocksdb.so.11.1.1`) aborts closing any multi-CF
  database (reproducible with raw RocksDB calls); the helper-process unit
  checks `_exit()` around teardown.
- Build needs ~4 GB RAM; background the build (foreground tool timeouts
  kill `cc1plus` mid-compile and surface as `Terminated`).
