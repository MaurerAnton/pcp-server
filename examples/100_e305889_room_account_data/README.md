# Step 100 — "feat: room_account_data endpoints" (Conduit `e305889`)

Source: [`timokoesters/conduit@e305889`](https://github.com/timokoesters/conduit/commit/e305889) (2021-03-24)

## What changed vs step 99

| Rust change | C++ translation |
|---|---|
| **Set room account data endpoint** | **Implemented** — PUT `/_matrix/client/r0/user/<user_id>/rooms/<room_id>/account_data/<event_type>` |
| **Get room account data endpoint** | **Implemented** — GET `/_matrix/client/r0/user/<user_id>/rooms/<room_id>/account_data/<event_type>` |

## Implementation details

1. **Set room account data** — Stores per-room user account data (custom events)
2. **Get room account data** — Retrieves per-room user account data
3. **AccountData updates** — Updated to support room-specific data storage

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
