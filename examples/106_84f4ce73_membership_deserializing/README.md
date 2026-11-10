# Step 106 — "fix: membership deserializing" (Conduit `84f4ce73`)

Source: [`timokoesters/conduit@84f4ce73`](https://github.com/timokoesters/conduit/commit/84f4ce73) (2021-04-09)

## What changed vs step 105

| Rust change | C++ translation |
|---|---|
| **Fix membership deserializing** | **Implemented** — Extract membership state directly from PDU content |
| **Room creation preset logic** | **Documented** — Preset logic reorder |
| **Database cache capacity type** | **Documented** — Cache capacity as usize |
| **Pusher to_sync_room_event** | **Documented** — Use to_sync_room_event instead of to_sync_state_event |

## Implementation details

1. **Membership deserializing fix** — Extract membership state directly from PDU content's "membership" field instead of deserializing entire MemberEventContent
2. **Room creation preset logic** — Reordered preset logic in room creation
3. **Cache capacity type** — Updated to usize (already usize in C++)
4. **Pusher event conversion** — Use to_sync_room_event instead of to_sync_state_event

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
