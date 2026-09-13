# Step 172 — "fix: improve locks" (Conduit `0eeba86`)

Source: [`timokoesters/conduit@0eeba86`](https://github.com/timokoesters/conduit/commit/0eeba86) (2021-08-03)

Upstream reworks lock scopes across sync/admin/globals/rooms to
avoid holding locks across awaits.

## What changed vs step 171

**Nothing in `src/` — async lock refactor.** The port's request handlers are
synchronous and guard shared state with short-lived `std::mutex`/`std::lock_guard`
scopes (PDU/sync/auth-chain caches), so there is no await-induced lock
contention to fix.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/172_0eeba86_improve_locks && ./build/tests
```
