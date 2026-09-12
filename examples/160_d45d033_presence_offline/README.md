# Step 160 — "fix: send presence updates when going offline" (Conduit `d45d033`)

Source: [`timokoesters/conduit@d45d033`](https://github.com/timokoesters/conduit/commit/d45d033) (2021-01-10)

Upstream's periodic presence task flips users to offline once their last
presence update is older than 5 minutes (and records the update timestamp
instead of deleting it, so the check keeps working).

This directory used to be an honest no-op ("we don't have presence yet").
Step 126 added presence, so the maintain step is now implemented for real.

## What changed vs step 151

| Rust change | C++ translation |
|---|---|
| **`presence_maintain`: offline after 5 min quiet + keep the update timestamp** | **Implemented** — `Data::presence_maintain(user, offline_after_ms = 5min)` rewrites stale online events to offline in every joined room |
| **Periodic background task over all users** | **Adapted** — this port has no background tasks; `GET /presence` runs maintain for the requested user on read (same outcome, no timer thread) |
| **Cumulative: arbitrary proxies (`b2d55160`)** | **Included** — `src/proxy.{hpp,cpp}` + `--proxy` / `CONDUIT_PROXY` + `apply_proxy` in federation sends (see `156_b2d5516_arbitrary_proxies`) |
| **Cumulative: invalid-UTF-8 `M_NOT_JSON` (`699f7767`)** | **Included** — UIAA branches of `/register`, `/account/password`, `/account/deactivate` (see `159_699f776_utf8_error`) |

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/conduit160
# create a room first (presence is stored per-room), then:
$ curl -s -X PUT -H "Authorization: Bearer $ALICE" -d '{"presence":"online"}' \
    http://127.0.0.1:8000/_matrix/client/r0/presence/@alice:localhost/status
$ curl -s -H "Authorization: Bearer $ALICE" \
    http://127.0.0.1:8000/_matrix/client/r0/presence/@alice:localhost/status
{"last_active_ago":250,"presence":"online","status_msg":"testing"}
# invalid UTF-8 -> 400 M_NOT_JSON
$ printf '\x80\x81\x82' | curl -s -X POST http://localhost:8000/_matrix/client/r0/account/password \
    -H "Authorization: Bearer $ALICE" -H 'Content-Type: application/json' --data-binary @-
{"errcode":"M_NOT_JSON","error":"Not json."}
$ ./build/tests   # UIAA register -> login -> signatures, all pass
```
