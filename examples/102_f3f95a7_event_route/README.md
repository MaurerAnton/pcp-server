# Step 102 — "improvement: /event route" (Conduit `f3f95a7`)

Source: [`timokoesters/conduit@f3f95a7`](https://github.com/timokoesters/conduit/commit/f3f95a7) (2021-04-07)

## What changed vs step 101

| Rust change | C++ translation |
|---|---|
| **/event route** | **Already implemented** — GET /_matrix/federation/v1/event/{event_id} |

## Implementation details

**Already implemented** — The endpoint `GET /_matrix/federation/v1/event/{event_id}` exists in main.cpp and returns the PDU JSON.

**Status:** Already implemented

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
```