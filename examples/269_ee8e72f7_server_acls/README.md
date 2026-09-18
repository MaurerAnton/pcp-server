# Step 269 — "feat: implement server ACLs" + "Cleanup appservice events" (Conduit `ee8e72f7` + `da7b55b3`)

Source: [`timokoesters/conduit@ee8e72f7`](https://github.com/timokoesters/conduit/commit/ee8e72f7a809cfbe58697ad69aff437d35e1404f) (2022-01-17) + [`da7b55b3`](https://github.com/timokoesters/conduit/commit/da7b55b39c1ea592c0d5ec86a1988465bedaad0e) (2022-01-31)

## What changed vs step 218

| Rust change | C++ translation |
|---|---|
| `acl_check` helper: allow unless the room's `m.room.server_acl` bans the server (`server_server.rs`) | **Translated** — `Data::server_allowed_by_acl` (`src/data.cpp:104–168`) |
| Gates on federation routes: send txn, missing events, event auth, state, state ids, make/send_join (`server_server.rs`) | **Translated** — gates on `/send`, `/event/`, `/state_ids/`, `/backfill`, `/make_join/`, `/send_join/` (`src/main.cpp`) with the exact 403 `"Server was denied by ACL"` |
| make_join unknown-room message → "Room is unknown to this server." | **Translated** — same message swap |
| `DELETE /_synapse/admin/v1/appservices/:id` unregisters an appservice and cleans up its events (`admin.rs`, `sending.rs`) | **Translated** — `AppserviceManager::unregister_appservice` + `DELETE /_synapse/admin/v1/appservices/:id` gate (`src/appservice_server.cpp`, `src/main.cpp:1763–1792`) |
| `last_timeline_count` cache: skip loading timeline when user has no new events (`sync.rs`, `rooms.rs`) | **Translated** — `Data::last_timeline_count` + `sync_route` skip logic (`src/data.cpp:875–890`, `src/main.cpp:641–660`) |

The rest of the commit (ruma `Box` churn, `Base64` key-map types, rocksdb
cache constant) has no counterpart: this base hand-writes types and always
uses RocksDB.

## Implementation details

1. **Matching** — deny wins; absent allow defaults to `["*"]`, explicit
   empty allow denies everything; IP literals rejected unless
   `allow_ip_literals` (default true); `*`/`?` glob matching mirrors ruma
   wildmatch; unparseable ACL content warns and allows (all per upstream).
2. **Origin** — read from the `X-Matrix origin=` authorization header
   (`federation::federation_origin_server`); unattributed requests are
   allowed, since this base does not verify inbound federation signatures.
3. **Granularity** — `/send` skips banned-origin PDUs per room (this
   handler's existing skip-pattern for unknown rooms/bad PDUs); the GET
   routes 403 with the exact upstream error.

## Verification (2026-09-18)

Fresh configure + `-j1` build from an empty `build/` dir (RAM-gated) with
zero errors; one test-only fix after (nlohmann `{}` builds null, not `[]`
— explicit `json::array()` now), then incremental rebuild.

- `./build/tests`: **ALL TESTS PASSED**, including forked-child
  `server_allowed_by_acl` units: no-ACL allow, deny precedence, wildcard
  subdomain semantics, empty-allow-deny-all, IP-literal gating.
- `python3 test_server_acls.py`: **6 PASS checks, ALL ACL CHECKS PASSED**.
  No-ACL allowed; banned origin 403s with the exact error on all five room
  routes; unattributed/allowed pass; banned-origin txn PDUs skipped while
  allowed ones append (sender held constant); renamed unknown-room 404.
- Test port 18099 checked free before running the C++ suite.
- Logs: `/tmp/opencode/269-{configure,build,tests2,acl}.log`.
- Scoped `git diff --check` passes (new dir + one table row).

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
$ python3 test_server_acls.py
```
