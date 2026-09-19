# 2026-tail — "fix: only allow request to pass auth with token query if auth type is None" (Conduit `08366bf`)

Source: [`timokoesters/conduit@08366bf`](https://github.com/timokoesters/conduit/commit/08366bf) (2026-08-26)

## What changed vs step 93 (last numbered step)

| Rust change | C++ translation |
|---|---|
| `openid/request_token` enforces `body.user_id == sender_user`; `extract_token` prefers Authorization header over `?access_token=`. | **Already implemented** — `extract_token` prefers Authorization header |

## Implementation details

The `extract_token` function in handlers.cpp already:
1. First checks for `Authorization: Bearer <token>` header
2. Falls back to `access_token` query parameter if no header
2. Returns nullopt if neither present

This matches the Conduit fix.

**Status:** Already implemented

## Step 105 remediation — join signature verification (2026-09-19)

Step 105 (`5049d0e`, "check signatures on join") was the first precisely
evidenced translation gap: no inbound signature verification existed
anywhere. Closed here, in the living lineage tip:

| Upstream (`5049d0e`: `membership.rs` + `server_server.rs`) | This port |
|---|---|
| `verify_event` on inbound PDUs | `crypto::verify_event` (`src/crypto.cpp`): strip signatures+unsigned (the exact payload this lineage signs), accept on first valid signature; malformed → false, never throws |
| `fetch_required_signing_keys` | `federation::fetch_server_keys` (`src/server_server.cpp`): HTTPS GET `/_matrix/key/v2/server`, merge `verify_keys` + `old_verify_keys`; empty on any failure |
| Verify-before-ingest on join | Join ingest loop (`src/main.cpp`) fetches keys once per sender server, skips unverifiable PDUs with a warning |

Deliberately out of scope: claimed-vs-calculated event-ID validation is
impossible without changing this lineage's redacted form (it retains
`event_id`, so recomputation can never match) — that would invalidate every
stored event and signature and is a migration-sized follow-up. Upstream's
outlier/auth-chain ingest paths have no counterpart here either.

### Verification (2026-09-19)

Fresh configure + `-j1` build (RAM-gated) with zero errors.

- `./build/tests`: **ALL TESTS PASSED** — 6 new `verify_event` units (fresh
  signature verifies; tampered/wrong-server/unknown-key/missing-signatures/
  non-object all fail) plus the full pre-existing suite (which needed the
  standard stale pre-UIAA register repair: 401 + `m.login.dummy` flow).
- `python3 test_join_verification.py`: **3 PASS checks**. A fake HTTPS
  homeserver (self-signed cert, `cryptography`-generated ed25519 key)
  serves make_join/send_join/keys: the join completes (200), a garbage-signed
  PDU is skipped (404 afterwards), and a properly signed PDU is ingested
  (200 with sender intact). Isolated ports/dirs.
- Logs: `/tmp/opencode/105-{configure,build,tests2,join}.log`.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
$ python3 test_join_verification.py
```