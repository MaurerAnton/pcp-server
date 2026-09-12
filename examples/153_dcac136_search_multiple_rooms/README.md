# Step 153 — "improvement: /search works for multiple rooms" (Conduit `dcac136`)

Source: [`timokoesters/conduit@dcac136`](https://github.com/timokoesters/conduit/commit/dcac136) (2021-06-21)

## What changed vs step 152

| Rust change | C++ translation |
|---|---|
| **/search works for multiple rooms** | **Translated** — Multi-room search |

## Implementation details

1. **Multi-room search** — `POST /_matrix/client/r0/search` accepts
   `search_categories.room_events.search_term` plus optional
   `filter.rooms[]` / `filter.limit` (default 10, default = all joined rooms).
2. **Membership gate** — each candidate room is checked with
   `Data::room_user_joined()`; rooms the user left/are not in are skipped.
3. **PDU scan** — `Data::search_pdus(room, term, limit)` scans `pduid_pdus`
   keys with prefix `d{room}#`, substring-matches `content.body`, returns
   `SearchResult{room_id, event_id, sender, content, timestamp}`.
4. **Merge** — results merged across rooms, sorted newest-first by
   `origin_server_ts`, truncated to `limit`; `highlights` echoes matched
   bodies, `count` = returned size, `next_batch` empty (TODO pagination).
5. **Build fixes folded in** — link `src/appservice_server.cpp`, mutable
   appservice mutex, `room_invite` returns true, fixed
   `/account/deactivate` route registration.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 18055 --data-dir /tmp/test153 &
$ TOKEN=$(curl -s -X POST http://localhost:18055/_matrix/client/r0/register -H 'Content-Type: application/json' -d '{"username":"u","password":"p","auth":{"type":"m.login.dummy"}}' | jq -r .access_token)
$ curl -X POST http://localhost:18055/_matrix/client/r0/search -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"search_categories":{"room_events":{"search_term":"hello"}}}'
# -> {"count":0,"results":[]} when nothing matches
```
