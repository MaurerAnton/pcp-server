# Step 162 — "improvement: more efficient state res" (Conduit `ac00277`)

Source: [`timokoesters/conduit@ac00277`](https://github.com/timokoesters/conduit/commit/ac00277) (2021-07-13)

Upstream makes two changes:

1. **PDU cache shrinks 1M → 10k entries** (`database.rs`): the 1M-entry cache
   from `05821d6` was oversized.
2. **Auth events are collected instead of fetched** (`server_server.rs`,
   `handle_incoming_pdu`): instead of calling `fetch_and_handle_events` for
   every auth event of every fork state (a remote fetch per event when not
   cached), the auth event IDs are now taken directly from the already-loaded
   PDUs.

## What changed vs step 161

**Nothing in `src/` — both halves are already covered by the port.**

- The port's step-154 PDU cache (`examples/154_05821d6_pdu_sync_cache`) was
  implemented with a **10k** entry `LruCache` from the start, matching this
  commit's final size.
- The port's incoming-PDU path (`/_matrix/federation/v1/send/` in
  `src/main.cpp`) appends PDUs without any per-auth-event remote fetch, and
  `state_res::resolve` receives its `EventMap`/auth chain as parameters
  (`src/state_res.cpp`), so there is no fetch loop to remove.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/conduit162 && ./build/tests
```
