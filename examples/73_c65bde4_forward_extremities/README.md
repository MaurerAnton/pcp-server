# Step 73 — "WIP gather and update forward extremities" (Conduit `c65bde4`)

Source: [`timokoesters/conduit@c65bde4`](https://github.com/timokoesters/conduit/commit/c65bde4) (2021-01-18)

## What changed vs step 72

| Rust change | C++ translation |
|---|---|
| **Gather and update forward extremities** | **Partially translated** — `roomid_pduleaves` tree exists |
| **WIP: state resolution improvements** | **Partial** — Forward extremity tracking exists but state resolution WIP |

## Implementation details

1. **`roomid_pduleaves` tree** — Already exists as `MultiValue roomid_pduleaves` in database.hpp (maps room_id to list of leaf PDU IDs)

2. **Forward extremity tracking** — Partially implemented via `pdu_leaves_replace()` in data.cpp which updates the leaves when new PDUs are appended

3. **State resolution improvements** — Still WIP, requires full state resolution infrastructure (forward_extremities function, fork state resolution)

**Status:** Partial implementation (database structure exists, logic WIP)

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
```