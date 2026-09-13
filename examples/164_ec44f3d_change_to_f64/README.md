# Step 164 — "change to f64" (Conduit `ec44f3d`)

Source: [`timokoesters/conduit@ec44f3d`](https://github.com/timokoesters/conduit/commit/ec44f3d) (2021-07-20)

Upstream changes the SQLite spillover-reap fraction config from
`u32` to `f64`.

## What changed vs step 163

**Nothing in `src/` — SQLite-only configuration.** This port uses RocksDB and
has no spillover pool; its cache-capacity config is already a `double`
(`db_cache_capacity_mb`).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/164_ec44f3d_change_to_f64 && ./build/tests
```
