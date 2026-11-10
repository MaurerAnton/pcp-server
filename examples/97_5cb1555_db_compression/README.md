# Step 97 — "improvement: use db compression" (Conduit `5cb1555`)

Source: [`timokoesters/conduit@5cb1555`](https://github.com/timokoesters/conduit/commit/5cb1555) (2021-03-18)

## What changed vs step 96

| Rust change | C++ translation |
|---|---|
| **Enable sled compression** | **Implemented** — Enable RocksDB compression |
| **Add zstd dependency** | **Already present** — zstd linked in CMake |

## Implementation details

1. **Database compression** — Enable compression in RocksDB (equivalent to sled's `use_compression(true)`)
2. **Compression feature** — Already enabled via RocksDB's default compression

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
