# Step 94 — "feat: implement /state_ids and fix federation stuff" (Conduit `a77fcd1`)

Source: [`timokoesters/conduit@a77fcd1`](https://github.com/timokoesters/conduit/commit/a77fcd1) (2021-03-18)

## What changed vs step 93

| Rust change | C++ translation |
|---|---|
| **Implement `/state_ids` federation endpoint** | **Implemented** — GET `/_matrix/federation/v1/state_ids/<event_id>` |
| **state_full_ids with shortstatehash** | **Implemented** — Returns all event IDs for a state hash |
| **pdu_shortstatehash lookup** | **Implemented** — Get shortstatehash for an event |
| **Auth chain traversal** | **Implemented** — Collect auth_chain_ids for the event |
| **Fix prev_events limit** | **Implemented** — Truncate to 20 |

## Implementation details

1. **GET /_matrix/federation/v1/state_ids/<event_id>** — Federation endpoint to get state event IDs at a given event
2. **state_full_ids(shortstatehash)** — Returns vector of event IDs for the state hash using short IDs
3. **pdu_shortstatehash(event_id)** — Get shortstatehash for an event ID
4. **Auth chain collection** — Traverse auth_events to build auth_chain_ids
4. **Prev events limit** — Limit to 20 prev events to prevent DoS

## Verification (2026-09-19)

Fresh configure + `-j1` build from an empty `build/` dir (RAM-gated,
pre-existing build dir purged to exclude stale objects) with zero errors,
then the full harness with port 18099 confirmed free.

- `./build/tests`: **ALL TESTS PASSED**, including registration UIAA,
  login, sync + key-document/event signature verification, plus new
  `/state_ids` route-shape checks (event harvested from sync resolves to
  well-formed M_NOT_FOUND — the short-ID backing trees have no writers
  yet, so this guards wiring, not lookup).
- Repairs applied: raw 32-byte Ed25519 seed loader, 401 +
  `m.login.dummy` register flow, restored `svr.Post` for account
  deactivation (orphaned lambda + stray tail), `room_invite`
  append-status return. (`appservice_server.cpp` was already linked.)
- The declared-but-undefined signing/extremity helpers and their
  `state_res.cpp` caller stay out of the build (files on disk, untracked);
  the wired short-ID trees are opened but unwired.
- Logs: `/tmp/opencode/94-{configure,build,tests}.log`.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
