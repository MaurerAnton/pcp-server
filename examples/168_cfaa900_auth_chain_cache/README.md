# Step 168 — "improvement: auth chain cache" (Conduit `cfaa900`)

Source: [`timokoesters/conduit@cfaa900`](https://github.com/timokoesters/conduit/commit/cfaa900) (2021-07-18)

Upstream adds an LRU cache for auth-chain computation
(`Rooms::auth_chain_cache`: event id → transitive set of auth event ids) and
switches several `Globals` maps from `BTreeMap` to `HashMap` for cheaper
lookups. The recursive walk now consults the cache before descending and
inserts the result after.

This directory is the cumulative snapshot of the step-161 implementation plus
this change.

## What changed vs step 161

| Rust change | C++ translation |
|---|---|
| **`LruCache<EventId, HashSet<EventId>>` auth chain cache** | **Implemented** — `database::Database::auth_chain_cache` (10k entries) with `Data::auth_chain_cache_get/put` passthrough |
| **`get_auth_chain_recursive` checks/populates the cache** | **Implemented** — `federation::get_auth_chain` now memoizes per-event chains in the persistent cache plus a per-call map |
| **`Globals` maps `BTreeMap` → `HashMap`** | **No-op** — the port's equivalent maps are `std::map`/`std::unordered_map` already; no behavioral change |

## Implementation details

1. `src/database.hpp/.cpp` — new `mutable LRUCache<std::string, std::set<std::string>> auth_chain_cache` (capacity 10000), initialized in the constructor.
2. `src/data.hpp/.cpp` — `auth_chain_cache_get(event_id)` / `auth_chain_cache_put(event_id, chain)` passthroughs.
3. `src/server_server.cpp` — `get_auth_chain_recursive` (memoized, cache-first) replaces the iterative walk; `get_auth_chain` seeds it per starting event with a shared per-call memo, mirroring upstream's single `MutexGuard` per request.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/conduit168 && ./build/tests
```
