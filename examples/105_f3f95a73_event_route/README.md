# Step 105 — "improvement: /event route" (Conduit `f3f95a73`)

Source: [`timokoesters/conduit@f3f95a73`](https://github.com/timokoesters/conduit/commit/f3f95a73) (2021-04-07)

## What changed vs step 104

| Rust change | C++ translation |
|---|---|
| **Add /event federation route** | **Implemented** — GET /_matrix/federation/v1/event/<event_id> |

## Implementation details

1. **Add /event federation route** — GET /_matrix/federation/v1/event/<event_id> endpoint for federation

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
