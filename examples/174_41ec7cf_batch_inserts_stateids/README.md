# Step 174 — "improvement: batch inserts for stateids" (Conduit `41ec7cf`)

Source: [`timokoesters/conduit@41ec7cf`](https://github.com/timokoesters/conduit/commit/41ec7cf) (2021-08-03)

Upstream batches state-id inserts for SQLite.

## What changed vs step 173

**Nothing in `src/` — SQLite-only.** Same rationale as `173_49ade0c`.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/174_41ec7cf_batch_inserts_stateids && ./build/tests
```
