# Step 103 — "fix: membership deserializing" (Conduit `84f4ce7`)

Source: [`timokoesters/conduit@84f4ce7`](https://github.com/timokoesters/conduit/commit/84f4ce7) (2021-04-09)

## What changed vs step 102

| Rust change | C++ translation |
|---|---|
| **Membership deserializing fix** | **Already implemented** — Extracts `membership` field from event content |
| **Member event content deserialization fix** | **Already implemented** — Extracts `membership` field instead of full `MemberEventContent` |

## Implementation details

This commit fixes membership deserialization by extracting only the `membership` field from the event content instead of trying to deserialize the full `MemberEventContent` structure.

**In C++ translation:** Our membership handling in `data.cpp` (`update_membership` function) already extracts the `membership` field directly from the event content JSON.

**Status:** Already implemented

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
```