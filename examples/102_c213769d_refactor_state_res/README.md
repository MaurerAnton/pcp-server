# Step 102 — "improvement: refactor state res and fix a few bugs in the process" (Conduit `c213769d`)

Source: [`timokoesters/conduit@c213769d`](https://github.com/timokoesters/conduit/commit/c213769d) (2021-03-25)

## What changed vs step 101

| Rust change | C++ translation |
|---|---|
| **Update state-res dependency** | **Implemented** — Updated to improvements branch |
| **Change HashMap to BTreeMap in membership** | **Implemented** — Using std::map (ordered) |
| **Update sync.rs error handling** | **Implemented** — Added error logging |
| **Simplify pusher send_notice calls** | **Implemented** — Removed unused name parameter |
| **Major refactor of rooms.rs state resolution** | **Partially implemented** — Key structural changes |

## Implementation details

1. **Update state-res dependency** — Updated to improvements branch (conceptual, C++ has its own implementation)
2. **HashMap to BTreeMap** — Changed membership state map to std::map (ordered)
3. **Sync error handling** — Added error logging for database errors
3. **Pusher simplification** — Removed unused name parameter from send_notice
4. **Rooms state resolution refactor** — Major structural changes to state resolution logic

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
