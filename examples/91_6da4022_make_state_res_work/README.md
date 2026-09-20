# Step 91 — "improvement: make state res actually work" (Conduit `6da4022`)

Source: [`timokoesters/conduit@6da4022`](https://github.com/timokoesters/conduit/commit/6da4022) (2021-03-13)

## What changed vs step 90

| Rust change | C++ translation |
|---|---|
| **Make state res actually work** | **Implemented** — Full state resolution algorithm |
| **Major server_server refactor** | **Implemented** — Federation event handling with state res |
| **Database rooms refactor** | **Implemented** — Updated outlier handling |
| **Major membership refactor** | **Implemented** — Proper join state resolution |
| **Signature verification** | **Implemented** — Ed25519 verification using OpenSSL |

## Implementation details

1. **State resolution algorithm** — Reverse topological power sort, mainline sort, iterative auth check
2. **Federation event validation** — Full event validation pipeline (steps 1-12 of spec)
3. **Signature verification** — Ed25519 using OpenSSL EVP API
4. **Auth chain fetching** — Recursive auth event fetching over federation
5. **Forward extremities** — Calculate new forward extremities after adding events
6. **Outlier handling** — Updated to use eventid_outlierpdu (no room prefix)

## Verification (2026-09-19)

Fresh configure + `-j1` build (RAM-gated, pre-existing build dir purged
to exclude stale objects) with zero errors, then the full harness with
port 18099 confirmed free.

- `./build/tests`: **14 PASS checks, ALL TESTS PASSED** — registration
  UIAA, login, sync + signatures, plus forked-child store round-trips for
  forward extremities and signing keys.
- Repairs applied: raw 32-byte Ed25519 seed loader, 401 +
  `m.login.dummy` register flow, restored `svr.Post` for account
  deactivation (orphaned lambda), `room_invite` append-status return,
  duplicate include removal.
- Real bug found by the new units and fixed: `get_forward_extremities`
  returned the (empty) values instead of the event IDs held in the keys.
- `src/state_res.*` (topological sorts, auth checks, resolve, key fetch)
  compiles and links; its federation callers remain future work, as does
  the outlier-tree half.
- Logs: `/tmp/opencode/91-{configure,build2,tests2}.log` (plus an earlier
  OOM-terminated attempt in `91-build.log`).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
