# Step 154 — "improvement: pdu cache, /sync cache" (Conduit `05821d6`)

Source: [`timokoesters/conduit@05821d6`](https://github.com/timokoesters/conduit/commit/05821d6) (2021-06-30)

## What changed vs step 153

| Rust change | C++ translation |
|---|---|
| **PDU cache** (`lru-cache` 1M, `Rooms::get_pdu`) | **Implemented** — `LruCache<event_id, pdu_json>` (10k entries, RAM-budgeted; upstream uses 1M) checked in `Data::pdu_get`, warmed on `pdu_append`, refreshed on `redact_pdu` |
| **/sync cache** (`Globals::sync_receivers`, watch channel) | **Implemented** — per-(user, device) `sync_cache_` in `Data` storing `(since, response, next_batch)`; repeated `since` returns cached `SyncResponse`; only `since != next_batch` responses cached (synchronous port: no long-poll hang, returns immediately) |
| **Top-level `next_batch`** (`current_count`) | **Implemented** — `Data::sync_next_batch()` = max `last_pdu_index` over joined rooms; `SyncResponse::next_batch` emitted by the responder (was hardcoded `""`) |
| **Directory / sync / error refactors** (formatting, `.clone()` for `Arc<PduEvent>`, `to_response`) | **Folded as no-ops** — C++ already copies `nlohmann::json` by value; directory code only reformatted upstream; compression already off in `sled.cpp` (documented) |

## Implementation details

1. `src/data.hpp` — new `LruCache<K,V>` template + `SyncCacheValue` + `sync_cache_get/put/remove` + `sync_next_batch()` + mutable `pdu_cache_` / `sync_cache_` members.
2. `src/data.cpp` — `pdu_get` cache-first, `pdu_append` warms cache, `redact_pdu` refreshes cache; new sync-cache method bodies.
3. `src/ruma_wrapper.{hpp,cpp}` — `SyncResponse::next_batch` field; responder emits `r.next_batch`.
4. `src/main.cpp` — `sync_route` sets `resp.next_batch`; new `sync_route_cached()` wrapper; `GET /sync` resolves `device_from_token` and routes through the cache.
5. `src/sled.cpp` — documents upstream `use_compression(false)` parity (already default-off here).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 18054 --data-dir /tmp/test154 &
$ TOKEN=$(curl -s -X POST http://localhost:18054/_matrix/client/r0/register -H 'Content-Type: application/json' -d '{"username":"u","password":"p","auth":{"type":"m.login.dummy"}}' | jq -r .access_token)
$ curl "http://localhost:18054/_matrix/client/r0/sync?since=0" -H "Authorization: Bearer $TOKEN" | jq .next_batch
# repeat same since -> cached response with identical next_batch
$ ./build/tests
```
