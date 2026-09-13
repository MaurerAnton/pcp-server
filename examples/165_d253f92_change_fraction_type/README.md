# Step 165 — "change fraction type" (Conduit `d253f92`)

Source: [`timokoesters/conduit@d253f92`](https://github.com/timokoesters/conduit/commit/d253f92) (2021-07-20)

Upstream adjusts the SQLite spillover-reap fraction type
(`u32` → `f64` usage).

## What changed vs step 164

**Nothing in `src/` — SQLite-only configuration**, same rationale as
`164_ec44f3d` (this port uses RocksDB).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/165_d253f92_change_fraction_type && ./build/tests
```
