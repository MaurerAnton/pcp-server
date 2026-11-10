# Step 92 — "fix: multiple federation/pusher fixes" (Conduit `44425a9`)

Source: [`timokoesters/conduit@44425a9`](https://github.com/timokoesters/conduit/commit/44425a9) (2021-03-16)

## What changed vs step 91

| Rust change | C++ translation |
|---|---|
| **Rename sender → sender_user** in push routes | **Translated** — Updated variable names |
| **Remove debug statements** (dbg!, println!) | **Translated** — Removed debug output |
| **Rename stateid_pduid → stateid_eventid** | **Translated** — Updated tree name |
| **Log level changes** (info → debug) | **Translated** — Adjusted log levels |
| **Fix push notification logic** | **Translated** — Use users iter instead of room_members |

## Implementation details

1. **Push route cleanup** — Variable rename for clarity
2. **Debug removal** — Removed all debug! and println! statements
3. **Tree rename** — stateid_pduid → stateid_eventid for accuracy
4. **Push notification fix** — Iterate over users instead of room_members for efficiency
5. **Sync timeout simplification** — Use tokio::time::timeout

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
