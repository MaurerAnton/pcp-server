# Step 173 — "improvement: allow batch inserts" (Conduit `49ade0c`)

Source: [`timokoesters/conduit@49ade0c`](https://github.com/timokoesters/conduit/commit/49ade0c) (2021-08-03)

Upstream adds a `batch_insert` abstraction for the SQLite
backend.

## What changed vs step 172

**Nothing in `src/` — SQLite-only.** The port uses RocksDB column families;
its sled adapter has no batch API to extend.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/173_49ade0c_batch_inserts && ./build/tests
```
