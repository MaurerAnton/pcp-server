# Step 96 — "Send proper Host header in federation requests" (Conduit `7b3fe88`)

Source: [`timokoesters/conduit@7b3fe88`](https://github.com/timokoesters/conduit/commit/7b3fe88) (2021-03-13)

## What changed vs step 95

| Rust change | C++ translation |
|---|---|
| **Fix Host header in federation requests** | **Implemented** — Always send Host header in federation requests |
| **Simplify destination cache** | **Implemented** — Cache always stores host |

## Implementation details

1. **Host header** — Always set Host header in federation requests (removed conditional)
2. **Destination cache** — Simplified to always store host alongside destination

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
