# Step 187 — "Add general rules matching for pusher, calc unread msgs" (Conduit `7312462`)

Source: [`timokoesters/conduit@7312462`](https://github.com/timokoesters/conduit/commit/7312462) (2021-01-29)

This directory is the step-186 snapshot plus the portable part of this change.

## What changed vs step 186

| Rust change | C++ translation |
|---|---|
| `set_pusher`: "the spec says: null deletes the pusher" (`kind.is_none()` → `remove`) | **Implemented** — `POST /pushers/set` with missing/`null` `kind` removes the pushkey (`Data::pusher_remove`, `src/data.{hpp,cpp}`, route in `src/main.cpp`) |
| Per-rule-ID matching engine ending in `send_notice` (push-gateway HTTP delivery) | **Out of scope** — delivery needs the async sending loop, push gateway client and read-receipt tracking, none of which exist in this lineage; the match arms are unobservable without it |
| Unread counts from `private_read_get` + `pdus_since` | **Out of scope** — no read-receipt store in this base |

## Tests

`src/test.cpp` extends the step-186 suite (run `./build/tests`): after the
update-in-place check, a null-kind set returns 200 and the pusher list is
empty again.

```console
$ cmake -B build -S . -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j2
$ ./build/tests
ALL TESTS PASSED
```

## Environment notes (shared with steps 175/177/179–181/186/191)

- Route-closing `});` written `} );` (GCC 16.2.1 rejects `});` with a
  spurious "expected ';' before ')' token"); no `catch (...)`; shared
  FetchContent `httplib.h` uses `ex_var` for its exception variable.
- System RocksDB (`librocksdb.so.11.1.1`) aborts closing any multi-CF
  database (reproducible with raw RocksDB calls); the helper-process unit
  checks `_exit()` around teardown.
- Build needs ~4 GB RAM; background the build (foreground tool timeouts
  kill `cc1plus` mid-compile and surface as `Terminated`).
