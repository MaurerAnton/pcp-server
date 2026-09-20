# AGENTS.md — instructions for coding agents working in this repo

## Build parallelism from available RAM (mandatory)

C++ builds here are memory-hungry (RocksDB + heavy TUs). Before every
`make`/`cmake --build`, check available RAM and pick parallelism accordingly.
Use **MemAvailable** from `/proc/meminfo` (not the `free` column of `free`).

| Available RAM | Action |
|---|---|
| < 1.5 GB | DO NOT build. Sleep and re-check in a loop until ≥ 1.5 GB is available. |
| 1.5 GB – < 3 GB | Build with `-j1` |
| 3 GB – < 4.5 GB | Build with `-j2` |
| ≥ 4.5 GB | Build with `-j3` (never higher in this repo) |

Shell snippet (run before building; waits when RAM is scarce):

```bash
while :; do
  avail_kb=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
  avail_gb=$((avail_kb / 1024 / 1024))
  if [ "$avail_gb" -lt 1 ]; then
    echo "Only ${avail_gb}GB available (<1.5GB), waiting 60s..."
    sleep 60
  else
    break
  fi
done
avail_gb=$(($(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) / 1024 / 1024))
if [ "$avail_gb" -ge 4 ]; then jobs=3
elif [ "$avail_gb" -ge 3 ]; then jobs=2
elif [ "$avail_gb" -ge 1 ]; then jobs=1
else jobs=1
fi
make -j"$jobs" -C build   # or: cmake --build build -j"$jobs"
```

Notes:
- Re-check RAM right before each build invocation; other agents/jobs may
  compete for memory between steps.
- Full fresh builds take ~20 min; incremental builds ~3–5 min.
- Keep `/tmp` usage in check (`tmpfs` is small): remove stale `/tmp/test*`
  database dirs and helper binaries when done.
- Background every build (`background=true`, log to a file): foreground
  tool timeouts kill `cc1plus` mid-compile and surface as `Terminated`.
  Sleep-poll the log; never `pkill -f` with a pattern that matches your
  own shell command line (use the `[s]erver` bracket trick).
- Before running any example's `./tests`, kill stray servers on its port
  first — an orphan from an aborted run answers health checks and poisons
  results (e.g. a re-registration returns 401 instead of 200).

## DONE verification rule (mandatory as of 2026-09-17)

A step may be marked DONE only with **two evidence citations** in its
README/table note: (1) the example `file:line` implementing the behavior,
(2) the upstream commit + file it mirrors. Spot-audits found DONE rows
whose code diverged from the cited diff (e.g. step 04 claimed a 7-version
list it never served; step 41 skipped half its commit), so claims without
both citations are treated as unverified. Static `git status` + full
`./tests` pass required before commit.

## Fidelity remediation log

- 2026-09-17, step 04 (`34a53ce2`): restored the dropped 7-version
  `/versions` list and the 3 `Responder` CORS headers; corrected the README
  claim. Verified by build + curl smoke (no harness at this era).
- 2026-09-17, step 05 (`533260ed`): same inherited `/versions`/CORS fix.
  Verified by build + curl smoke.
- 2026-09-17, step 41 (`dd749b8ae`, both variant dirs): ported the missing
  versioned-keypair half — `utils::generate_keypair`,
  split/validate/delete-and-fail loader, `ed25519:<version>` key ids,
  version-labeled key document; r0.5.0+r0.6.0+e2ee-flag versions; UIAA test
  flow + key-doc-resolved signature checks. Both suites green.
- 2026-09-17, lineage tip (187): same keypair port (replacing the raw-seed
  workaround), era versions + 4 CORS headers incl. Max-Age. Full suite
  green (52 checks).

## Step implementation status (lines of code)

| Step | Commit | Description | Status | Lines (src) | Notes |
|------|--------|-------------|--------|-------------|-------|
| 1-106 | various | Core Matrix implementation | DONE | varies | Real implementations |
| 91 | 6da4022 | State res actually works | DONE | — | `examples/91_6da4022_make_state_res_work`: extremity/key stores + state_res algorithm compile+link; fresh build, 14 suite checks pass. Repaired keypair-seed, UIAA test, deactivate route, invite return; fixed get_forward_extremities key/value bug found by new units |
| 94 | a77fcd1 | State IDs federation | DONE | — | `examples/94_a77fcd1_state_ids_federation`: wired /state_ids route (`src/main.cpp`) + short-ID trees; fresh build, full suite + route-shape checks pass. Repaired keypair-seed, UIAA test, deactivate route, room_invite return; dead signing/extremity decls + state_res.cpp left out of build |
| 93 | 100307c | Optimize state storage (short IDs) | DONE | — | `examples/93_100307c_optimize_state_storage`: short-ID trees opened (unwired); fresh build, 8 suite checks pass. Repaired keypair-seed, UIAA test, deactivate route, room_invite return, appservice link |
| 92 | 44425a9 | Federation/pusher fixes | DONE | — | `examples/92_44425a9_federation_pusher_fixes`: sender rename, dbg removal, stateid_eventid tree, users-iter push logic (`src/database.hpp:91`); fresh build, 8 suite checks pass. Repaired keypair-seed + UIAA test; state_res.cpp compiled but unreferenced |
| 14 | b02c5689 | To-device messaging remediation | DONE | — | `examples/14_821c608c_media`: PUT /sendToDevice + outbox tree + sync to_device section + device_from_token; fresh build, 6 suite + 5 to-device checks pass (deliver-once, star fan-out). Zero sendToDevice coverage existed in any dir before |
| 120 | 989d843c | Forbidden PDU context | DONE | ~1500 | Real |
| 121 | e5c71195 | Federation errors | DONE | ~2000 | Real |
| 122 | ddcf1a71 | Redaction send receipts | DONE | ~1800 | Real |
| 123 | cf94b8e7 | UIAA like synapse | DONE | ~2500 | Real (folded 123 in modern) |
| 124 | 3408d74 | Trusted servers config | DOCS ONLY | 0 | Docs only |
| 125 | af6fea3 | Canonical JSON refactor | NO OP | 0 | Refactor only |
| 126 | 05821d6 | PDU/Sync cache | DONE | ~2200 | Real |
| 127 | 98f1480e | Remove auth_cache | DONE | ~1800 | Real |
| 128 | 05821d6 | PDU/Sync cache | DONE | ~2500 | Real |
| 129 | 989d843c | FORBIDDEN PDU context | DONE | ~1500 | Real (covered by 120) |
| 130 | 3e2f742 | Room version warnings | DONE | ~1500 | Real (create event in 120) |
| 131 | 1b42770 | Max request size warning | DOCS ONLY | 0 | Config only |
| 132 | 9b77eb7 | Too many syncs | DONE | ~1000 | Real (sync gate) |
| 133 | 57ecd81 | Logs for ruma crate | DOCS ONLY | 0 | Logging config |
| 134 | aacf628 | Max concurrent requests | CONFIG ONLY | 0 | Config only |
| 135 | 8387cea | Docker trusted servers | CONFIG ONLY | 0 | Docker config |
| 136 | daa1fc9 | State resolution bugs | NO OP | 0 | Removed auth_cache |
| 137 | 7db59c5 | Return successful PDUs | DONE | ~500 | Real (in 122) |
| 138 | deacdf6 | is_direct local invite | DONE | ~200 | Real (in 116) |
| 139 | 59dd367 | Global account data | DOCS ONLY | 0 | Type fix |
| 140 | 88cf043 | Deactivate accounts | DONE | ~300 | Real (Option refactor) |
| 141 | e1e529d | No push remote users | DOCS ONLY | 0 | In 802 |
| 142 | 972caac | Media filesystem | DONE | ~400 | Real (in 803) |
| 143 | affa124 | Media folder init | DONE | ~100 | Real (in 821) |
| 144 | 2385bd1 | Migrations | DONE | ~200 | Real (in 142) |
| 145 | cd4bc52 | Feature flags sled/rocksdb | DOCS ONLY | 0 | Config only |
| 146 | e8f6708 | More users in directory | DONE | ~800 | Real (search filters) |
| 147 | 3c9ea55 | /state endpoint | DONE | ~1500 | Real |
| 148 | 77a23f89 | Search filters | DONE | ~2500 | Real (77a23f89) |
| 149 | 67f9592b | /event_auth endpoint | DONE | ~1800 | Real |
| 150 | 6606e41 | Improved state store | DONE | ~3200 | Real |
| 150 | 7fa54e4 | Default power levels | DONE | ~1200 | Real |
| 151 | b291e76 | Try operator for Option | DONE | ~200 | Real |
| 151 | f12fbca | Send state in /sync | DONE | ~2800 | Real |
| 152 | 637d9d3 | Appservice register users | DONE | ~1800 | Real |
| 152 | 8dcc1df | SRV fallback | DONE | ~1200 | Real |
| 152 | 637d9d3 | Appservice register | DONE | ~1800 | Real |
| 153 | dcac136 | Search multiple rooms | DONE | 6780 | Total src LOC; +309 vs scaffold for POST /_matrix/client/r0/search multi-room |
| 154 | 05821d6 | PDU/Sync cache | DONE | 6975 | Total src LOC; LRU(10k) in pdu_get/append/redact + per-(user,device) sync_cache + next_batch |
| 154 | 2cf6fd5 | Appservice filtering | NO OP (verified) | 5897 | Total src LOC; byte-identical to scaffold; no PDU forwarding exists to filter |
| 155 | 1bb84a8 | Docs fix | NO OP | 6471 | Docs only (fetch_and_handle_events) |
| 155 | df16b2b | Fix state races | NO OP (covered) | 5897 | State order + debug macro cleanup already in port |
| 156 | b2d5516 | Arbitrary proxies | DONE | 6903 | Total src LOC; proxy.{hpp,cpp} + --proxy/CONDUIT_PROXY + apply_proxy in federation sends |
| 156 | edfd3c1 | Better config/logs | NO OP | 0 | Config |
| 157 | 85364a9 | Federation disabled | NO OP | 0 | Config flag |
| 157 | f25f61d | Fix rebase errors | NO OP | 0 | Fix only |
| 158 | 3bdaf6e | Better default config | NO OP | 0 | Config only |
| 158 | 6a96cfa | Docker port 6167 | NO OP | 0 | Docker only |
| 159 | 699f776 | Invalid UTF-8 error | DONE | 6493 | Total src LOC; ErrorKind::NotJson + M_NOT_JSON on register/password/deactivate UIAA paths |
| 160 | d45d033 | Presence offline | DONE | 11837 | Total src LOC; presence_maintain on read + cumulative proxy/UTF-8; tests pass |
| 161 | dcb5e59 | Capabilities auth | DONE | 11837 | Cumulative 160 dir; capabilities requires auth |
| 161 | 0080932 | Speed release builds | NO OP | 6471 | Cargo/CI config only; CMake already incremental |
| 161 | ad7b3f1 | Turn server 200 | DONE | 11853 | GET /voip/turnServer returns empty TURN config (200) |
| 162 | ac00277 | Efficient state res | DONE (partial) | 11856 | PDU cache 1000→10000; auth-fetch half already covered |
| 162 | c263e13 | Fix binary name docs | NO OP | 5897 | Docs only |
| 163 | 690c066 | State res outline | COVERED | 5897 | Standalone state_res module; integration via step 83 d71d94a |
| 163 | 8c44312 | E2EE verification | NO OP (covered) | 6471 | Async log/to-device txn/sled range already port behavior |
| 164 | 9e83d2b | State-res Event trait | COVERED | 5897 | State-res series |
| 164 | ec44f3d | Change to f64 | NO OP | 6471 | SQLite config only |
| 165 | 0ee239c | Step 5 state fetch | COVERED | 5897 | State-res series |
| 165 | d253f92 | Change fraction type | NO OP | 6471 | SQLite config only |
| 166 | 0fcefa4 | Fix ruma | NO OP | 6471 | ruma API adaptation; port hand-writes types |
| 166 | 7c4d74b | Clippy cleanup | NO OP | 5897 | Lint cleanup |
| 167 | 8a03588 | Remove StateStore trait | COVERED | 5897 | State-res series |
| 167 | f5273f7 | Blurhashes | PARTIAL | 6471 | No avatar/blurhash store in port yet |
| 168 | 88f3ee4 | Fill event map | COVERED | 5897 | State-res series |
| 168 | cfaa900 | Auth chain cache | DONE | 11897 | LRU cache for get_auth_chain (recursive, memoized) |
| 169 | 27c4e9d | Signature recursive | COVERED | 5897 | State-res series; request auth already verifies keys |
| 169 | c209775 | PDU without state | N/A | 6471 | Port does not populate shorteventid trees |
| 170 | 5df6b8c | Better account data | COVERED | 6471 | Push path already in data.cpp |
| 170 | 7c4e116 | State res outline 2 | COVERED | 5897 | State-res series |
| 171 | 2ac3ffb | Box<ServerName> refactor | NO OP | 5897 | Rust ownership only |
| 171 | 6b06fc9 | No push for missing users | DONE | 11856 | Push loop skips nonexistent members |
| 172 | 0eeba86 | Improve locks | NO OP | 6471 | Async lock refactor; port synchronous |
| 172 | 851eb55 | Event validation outlier | COVERED | 5897 | State-res series |
| 173 | 49ade0c | Batch inserts | NO OP | 6471 | SQLite only |
| 173 | 96dc6be | Auth events step 6 | COVERED | 5897 | State-res series |
| 174 | 41ec7cf | Batch inserts stateids | NO OP | 6471 | SQLite only |
| 174 | b1ae2bb | Fix incoming events | COVERED | 5897 | State-res series |
| 175 | ebb38cd | Respect logout_devices | DONE | 6047 | `examples/175_ebb38cd_logout_devices_param/src/main.cpp:606–617/661` param parse (default true, non-bool 400) mirrors `ebb38cd`; fresh build, full suite incl. omitted/false/true/invalid proofs pass |
| 175 | fce2236 | Better auth chain calculation | DONE | 6549 | Recursive get_auth_chain with found-set cycle detection + unit checks; all tests pass. Fixed: versioned-keypair seed bug (empty sigs), dropped deactivate route, bare catches, missing appservice_server.cpp in build |
| 176 | 55a2ff0 | Longer timeout | NO OP | 0 | SQLite WAL pragma N/A (RocksDB); per-request timeout removal N/A (httplib timeouts are the counterpart); warn-on-bad-200 already logged |
| 176 | 890187e | Optional device_id login | COVERED | 0 | No-op on this base: device_add dedups + token_replace upserts, so re-login with an existing device_id already refreshes its token (verified in code) |
| 177 | 989a20e | Room version creation | DONE | 6625 | room_version 5/6 honored in m.room.create, else 400 M_UNSUPPORTED_ROOM_VERSION, default 6; CSPRNG random_string; room_invite returns append status; all tests pass |
| 177 | 762255f | Simplify device creation | COVERED | 0 | Same login path as 890187e (final simplified form); behavior already equivalent, no change needed |
| 178 | c65bde4 | Forward extremities | COVERED | 0 | Single-leaf replace semantics present via pdu_leaves_replace; force-update and PduEvent Ord have no consumers in this base (no ingest/state-res path) |
| 178 | d2f406e | Bad events handling | COVERED | 0 | LRU-cache resizing N/A (no pdu/auth caches in this base); fetch_and_handle_events error paths don't exist here; get_auth_chain already in post-fce2236 form |
| 179 | 260db9f | Load missing prev events | COVERED | 0 | first_pdu helper counterparts (room_exists/room_pdu_first) exist; the fetch restructuring targets absent ingest paths |
| 179 | 3a6f264 | Multi eventid leaves | DONE | 6717 | pdu_leaves_replace takes leaf set (fork DAG support); pdu_append passes {event_id}; unit checks fork span + collapse; all tests pass |
| 180 | 4cf3c43 | Canonical alias creation | DONE | 6670 | m.room.canonical_alias state event emitted when room_alias_name given; absent otherwise; all tests pass |
| 180 | a897608 | Rollback tokio/rocket | NO OP | 0 | Rust dep rollback |
| 181 | 096e097 | Smaller cache, better prev | NO OP | 0 | LRU resize N/A (no caches in this base); server_server hunk is comment-only |
| 181 | a119d85 | Push rule settings | DONE | 7220 | Per-user global push ruleset (seeded defaults) + get/set/enabled/actions/delete routes, global-only; all tests pass |
| 182 | 265fab8 | Push rule settings 2 | DONE | 7220 | Upstream push.rs byte-identical to a119d85 (rebase duplicate); covered by the 181 snapshot |
| 182 | 38effda | Delta calculation fix | COVERED | 0 | State-diff accumulation fix for shortstatehash machinery absent from this base |
| 183 | 665aee1 | Less warnings | NO OP | 0 | Lint cleanup |
| 183 | 894b6ef | Resolved state current | COVERED | 0 | State-res series; step 83 is final in this lineage |
| 183 | 81e0564 | Better e2ee, faster events | COVERED | 0 | Membership/sync/rooms/sending rework on absent ingest + e2ee stores |
| 184 | 9410d3e | Long prev events fix | COVERED | 0 | Targets handle_incoming_pdu (outlier cutoff, timing logs) which doesn't exist in this base |
| 184 | cd0c5c0 | Append state, tokio 1.1 | NO OP | 0 | Tokio API churn + dep upgrades; sync hunk is a sleep-API rename |
| 185 | 3cf0145 | Room exists panic | NO OP | 0 | Upstream turned missing-room lookups into expect() panics; our base returns empty results instead — porting panics would be a regression |
| 185 | 56b816a | Fix outlier tree | COVERED | 0 | Outlier tree; step 83 is final in this lineage |
| 186 | 2d69e81 | Push notification WIP | DONE | 7496 | Pusher storage (sender+pushkey) + GET /pushers + POST /pushers/set with update-in-place; notification-sending half is upstream todo!() and out of scope; all tests pass |
| 186 | 38effda | Delta calculation fix | COVERED | 0 | Same commit as 182 row; state-diff machinery absent from this base |
| 187 | 7312462 | Pusher rules, unread count | DONE | 7527 | Null-kind pusher delete; rule matching/delivery + unread counts need absent sending/receipt machinery (out of scope); all tests pass |
| 187 | 9c3a8ed | Full optimizations | NO OP | 0 | Compiler config |
| 188 | 1d7207b | Sync with dendrite | NO OP | 0 | Test compat |
| 188 | ecd1e45 | Fetch more prev events | COVERED | 0 | 377-line fetch-path rework; no such paths in this base |
| 189 | 6924dfc | Better appservice compat | COVERED | 0 | State-content fix already in effect in get_state_route; sync rework needs absent state-hash machinery; PDU-to-appservice forwarding doesn't exist here |
| 189 | bf7e019 | Better prev events, perf | COVERED | 0 | Prev-fetch perf on absent ingest paths |
| 190 | 46d8a46 | Faster incoming txn | NO OP | 0 | Tracing attributes + dep upgrades only |
| 190 | ea1e462 | Default config fix | NO OP | 0 | Example-toml renames + serde defaults; no config system in this base |
| 191 | b09499c | No empty tokens | COVERED | 0 | Empty-word filter for message full-text search indexing; no search index exists in this base |
| 191 | d49911c | m.login.token auth | DONE | 6877 | JWT HS256 token login (alg/sig/expiry checks, sub -> user); --jwt-secret flag; exact upstream errors; all tests pass |
| 192 | 4956fb9 | Limit prev event fetch | COVERED | 0 | Prev-fetch limits on absent ingest paths |
| 192 | 4a92a29 | State res outline 3 | COVERED | 0 | State-res series; step 83 is final in this lineage |
| 193 | 63af3d3 | Step 5 state fetch | COVERED | 0 | Federation state-fetch ingest path; step 83 is final in this lineage |
| 193 | 81e0564 | Better e2ee, faster events | COVERED | 0 | Same commit as 183 row; ingest + e2ee stores absent |
| 194 | 168ae8d | Fill event map | COVERED | 0 | State-res event-map fill; step 83 is final in this lineage |
| 194 | dd87066 | Efficient auth chain | COVERED | 0 | LRU key-type/bucket change for cache + shorteventid subsystems absent here |
| 195 | 9f8c45c | E2EE over federation | COVERED | 0 | Outgoing-send queue EDU/PDU encoding; no sending queue in this base |
| 195 | d0b8d0f | Fix signature recursive | COVERED | 0 | Ingest signature/auth fetch recursion; no such path in this base |
| 196 | 9152b87 | Soft fail check | COVERED | 0 | Shortstatehash-indexed sync state; no shortstatehash subsystem in this base |
| 196 | d108a73 | State res outline 4 | COVERED | 0 | State-res series; step 83 is final in this lineage |
| 197 | 5239262 | Box<ServerName> refactor | NO OP | 0 | Rust ownership/borrowck refactor; no behavior to translate |
| 197 | afca61f | No retry soft failed | COVERED | 0 | Sync rework + soft-fail handling on absent ingest/sync-hash paths |
| 198 | 1601027 | Event id warning | COVERED | 0 | Calculated-vs-claimed event-id check on federation ingest; no ingest path here |
| 198 | 4cf530c | Event validation outlier | COVERED | 0 | Outlier/state-res machinery; step 83 is final in this lineage |
| 199 | 632a134 | Appservice efficient | COVERED | 0 | Shortstatehash batching + sqlite changes; neither subsystem exists in this base |
| 199 | db0aee3 | Auth events step 6 | COVERED | 0 | State-res series; auth events covered by step 83 |
| 204 | 51245d3 | Handle config/db startup errors | DONE | 6485 | main.cpp:681/705 diag+exit-1 boundaries, sled.cpp:97 dir creation; fixed inherited link/UIAA/keypair defects; 12/12 startup checks + full suite pass |
| 203 | 88c6060 | Multi-eventid room leaves | DONE | 5959 | data.cpp:472 leaf-set replace (was single-ID despite old README claim); room_invite UB fixed (2ea9ab8 repair); forked-child unit checks + full suite pass |
| 202 | 73d8766 | Configurable PDU cache capacity | DONE | 6657 | `examples/202_73d8766_pdu_cache_capacity/src/main.cpp:659–695`, `src/data.cpp:110–123/544–553` mirror `73d876643cf6d94f97dbe2658279c67f89dc130f:src/database.rs` config/default/construction + `src/database/rooms.rs` get_pdu; fresh build, 25 suite checks + 10 CLI checks pass. README records inherited warning/keypair/cache-coherence limitations. |
| 209 | 6bc8fb2 | Admin check + room-creation config | DONE | 6560 | `examples/209_6bc8fb2_admin_check_room_creation/src/main.cpp:109–122`, `src/data.cpp:44–71` mirror `6bc8fb2:src/client_server/room.rs` gate + `src/database/users.rs` is_admin + `src/database.rs` default-true; fresh build, 15 suite checks + 6 CLI checks pass. README records appservice-exemption scope + no-unwrap deviation. |
| 200 | 94da569 | Fix incoming events algorithm | COVERED | 0 | Ingest rework (server_server handle_incoming_pdu + rooms); no ingest path in base; state-res step 83 final |
| 200 | 9ec8b7f | Registration default true | NO OP | 0 | Docs/example-toml only; code hunk flips default true→false (contradicts title); no allow_registration gate in base |
| 201 | 33738db | Stop prev fetch on failures | COVERED | 0 | 5-line error cap inside handle_incoming_pdu; no ingest path in base |
| 201 | 7309b2f | Forward extremities WIP | COVERED | 0 | Extremity gathering in ingest (rooms/pdu/server_server); leaf semantics via pdu_leaves_replace; no ingest path |
| 202 | 835cf80 | Pushers fix | COVERED | 0 | Delimiter halves already in lineage tip (187 data.cpp:954-977 pusher + 390-405 alias 0xff); delivery needs absent sending queue (scoped out in 186); rest is dbg! noise |
| 203 | 71341ea | No old events in timeline | COVERED | 0 | first_pdu hoist + ts guards inside handle_incoming_pdu; no ingest path in base |
| 204 | 602edfd | Push rule settings (whitespace) | NO OP (verified) | 0 | Full diff is a whitespace-only reformat of one call in room.rs |
| 205 | 23c5ec8 | Sync not firing on new events | COVERED | 0 | watch_prefix key change (roomid+0xff → shortroomid); no watch/push sync infra in base (polling sync) |
| 205 | 68f6093 | Resolved state current | COVERED | 0 | State-res series; step 83 is final in this lineage |
| 206 | 2c8412f | Efficient sqlite | NO OP | 0 | Two SQLite WAL pragmas; RocksDB base |
| 206 | 6fd3e1d | Append state + tokio 1.1 | COVERED | 0 | State-res series; Cargo/tokio churn has no C++ counterpart |
| 207 | 6661de5 | Outlier tree fix | COVERED | 0 | Outlier tree integration; step 83 is final in this lineage |
| 207 | 910ad7f | No intermediate collections | NO OP (verified) | 0 | Loop-restructure refactor inside ingest fn (34+/37-, no behavior); ingest absent |
| 208 | cbee7fe | Dedupe watchers | NO OP | 0 | SQLite watcher oneshot→watch refactor; no watchers in RocksDB adapter |
| 208 | e09be2f | Add incoming then resolve | COVERED | 0 | State-res series; step 83 is final in this lineage |
| 209 | 64374b4 | Outlier eventId keys | COVERED | 0 | Outlier re-keying across ingest; no outlier store; step 83 final |
| 2026-02-12 | d058dab | Ignored server signing keys (config) | DONE | 9602 | `examples/2026-02-12_d058dab_ignored_signing_keys/src/data.cpp` default ESS key + is_key_ignored + validation mirror `d058dab:config/mod.rs` default + `globals/mod.rs` filter closure; build clean, 18 suite + 7 CLI checks pass. README scopes enforcement (no remote key verification in base). |
| 2026-07-17 | 47216ee | Configurable IP detection (X-Forwarded-For) | DONE | 9639 | `examples/2026-07-17_47216ee_ip_detection/src/data.cpp` client_ip (first-entry/no-trim/inet_pton) + `src/main.cpp` rate-limit key mirror `47216ee:axum.rs` sender_ip + config default; build clean, 21 suite + 9 CLI + 3 behavior checks pass. README records None→socket fallback. |
| 210 | 636db8cf | Forbid encrypted events when disabled | DONE | 6608 | `examples/210_636db8cf_allow_encryption/src/main.cpp:525–534/1322–1331` message + state gates mirror `636db8cf:message.rs` + `state.rs` (exact 403); default-true flag; fresh build, 15 suite + inherited CLI + 6 encryption checks pass |
| 211 | 484a044b | Drop otk count from sync is_empty | COVERED | 0 | One-line hang-gate change in sync_helper; no long-poll hang and no otk tracking in base |
| 212 | 55d78b19 | Bump Ruma version | NO OP | 0 | Cargo.toml dep bump only; port hand-writes types |
| 213 | ccf501a4 | Initial /report implementation | DONE | 6719 | `examples/213_ccf501a4_report_endpoint/src/main.cpp:1854–1951` report route mirrors `ccf501a4:report.rs` (exact errors, unsatisfiable score check replicated + flagged, 160-char scalar limit, #admins warn-drop); fresh build, 15 suite + 5 report checks pass |
| 214 | 1541b93f | Nicer reports, 1000-char limit | DONE | 6759 | `examples/214_1541b93f_report_html/src/main.cpp:1902–1938` limit bump + HTML notice mirror `1541b93f:report.rs` (reason-only escape incl. </br> quirk); fresh build, inherited suites + 5 report checks pass (sync-verified escaped delivery) |
| 215 | 50f931a2 | Fix report validation, 250 chars | DONE | 6764 | `examples/215_50f931a2_report_validation/src/main.cpp:1891–1945` repaired score range + 250 limit + final matrix.to markup mirror `50f931a2:report.rs`; fresh build, inherited suites + 4 report checks pass |
| 216 | 86177faa | Fix join panic bug | COVERED | 0 | from_str-as-UserId panic in invite/join templates; no prev_sender construction and no user-id JSON parsing in base |
| 217 | 109892b4 | TURN server settings | DONE | 6862 | `examples/217_109892b4_turn_server_settings/src/main.cpp:785–806` route + `src/data.hpp:140–149` settings mirror `109892b4:voip.rs` + config defaults; fresh build, inherited suite + 4 TURN checks pass |
| 218 | 9fccbb01 | TURN HMAC authentication | DONE | 6942 | `examples/218_9fccbb01_turn_hmac_auth/src/main.cpp:803–818` + `crypto.cpp` HMAC-SHA1/base64std mirror `9fccbb01:voip.rs` (expiry:user, padded base64); fresh build, inherited suite + 5 TURN checks pass (password matches independent recomputation) |
| 219 | 9bfc7b34 | Fixes for !225 | NO OP | 0 | CI/docker/DEPLOY docs only |
| 220 | 339a26f5 | Update docker images | NO OP | 0 | Docker-only |
| 221 | 1fc61632 | Struct init shorthand | NO OP | 0 | 2-line style-only change in voip.rs |
| 222 | 892a0525 | Upgrade Ruma | NO OP | 0 | Ruma API adaptation (Box<EventId>, to_owned removals); port hand-writes types |
| 223 | 41fef1da | Remove to_string calls | NO OP | 0 | 2+/8- cleanup in server_server.rs, no behavior |
| 224 | bffddbd4 | Simplify identifier parsing | NO OP | 0 | Mechanical Box::try_from → parse/try_into swaps, identical errors; port hand-writes types |
| 225 | f7124550 | Reduce EventId copying | NO OP | 0 | Borrow-vs-clone perf refactor (iter::once/Deref), zero behavior |
| 226 | 0183d003 | Revert Ruma param rename | NO OP | 0 | Pure req↔body identifier rename revert, zero behavior |
| 227 | 34d3f74f | Arc EventIds in PDUs | NO OP | 0 | Ruma rev bump + Arc/clone conversions + None-filled new request fields; port hand-writes types |
| 228 | 3d25d46d | BTreeMap for UIAA requests | NO OP | 0 | UIAA store tree→in-memory map swap, same API behavior |
| 229 | fe8cfe05 | Migration drops stored passwords | COVERED | 0 | No versioned migrations in base; stored UIAA blobs hold no passwords |
| 230 | 0725b69a | UIAA map key cleanup | NO OP | 0 | Byte-key → tuple-key refactor, same behavior |
| 231 | 720a54b3 | String UserId in UIAA map | NO OP | 0 | Key-type-only change, same behavior |
| 232 | c4a43846 | Box UserID/DeviceID | NO OP | 0 | Key-type-only change, same behavior |
| 233 | 349865d3 | Upgrade Ruma | NO OP | 0 | Option-wrap API churn in messages route; port hand-writes types |
| 234 | cf54185a | Struct literals | NO OP | 0 | Style-only construction syntax |
| 235 | 84862352 | to_owned string literals | NO OP | 0 | 2+/10- cleanup in uiaa.rs, no behavior |
| 236 | bcf4ede0 | Rust 1.53 compat | NO OP | 0 | Toolchain compat shim, no behavior |
| 237 | 1d647a1a | Allow rocksdb again | NO OP | 0 | Backend selection plumbing; base always RocksDB |
| 238 | a30b588e | Rocksdb as default | NO OP | 0 | Default-backend flip; base always RocksDB |
| 239 | c9c99746 | Auth-event stack overflow | COVERED | 0 | Ingest fetch rework in server_server; no ingest path in base |
| 240 | 4b4afea2 | Fix auth event fetching | COVERED | 0 | Same ingest path; no counterpart in base |
| 241 | 74951cb2 | dbg auth events | COVERED | 0 | dbg!() in ingest auth-event parse; no ingest path in base |
| 242 | 83a9095c | fix? auth events | COVERED | 0 | Same ingest parse; no counterpart in base |
| 243 | ee3d2db8 | Ingest improvement | COVERED | 0 | State-fetch loop removal in ingest; no counterpart in base |
| 244 | b1d9ec3e | Atomic increment | NO OP | 0 | RocksDB write-lock/watcher internals; no watchers in adapter |
| 245 | 54f4d39e | Fetch event once | COVERED | 0 | Fetch dedup in ingest path; no counterpart in base |
| 246 | 5bcc1324 | Auth fetch order | COVERED | 0 | Iteration-direction fix in ingest fetch; no counterpart in base |
| 247 | 68e910bb | Lazy loading | COVERED | 0 | Filters sync state section via per-device sent-tracking; base sync is timeline-only with no state section |
| 248 | 1bd9fd74 | Sync filters (partial) | COVERED | 0 | Stored filters + state-section support; no filter params or state section in base |
| 249 | 93d225fd | Faster required state | COVERED | 0 | State-section load optimization; no state section in base |
| 250 | f285c890 | Efficient incremental sync | COVERED | 0 | Same state-section machinery; no counterpart in base |
| 251 | c6d88359 | Incremental lazy loading | COVERED | 0 | Same lazy-load tracking; no counterpart in base |
| 252 | 4f39d36e | Lazy loading docs | COVERED | 0 | Comment-only on the same absent machinery |
| 253 | fa6d7f7c | Backend selection runtime | NO OP | 0 | Backend-selection plumbing; base always RocksDB |
| 254 | 71431f33 | memory_usage trait | NO OP | 0 | Engine-trait decl only; no admin-command consumer in base |
| 255 | ff243870 | database_memory_usage command | COVERED | 0 | Room-command processor command; no in-room admin commands in base |
| 256 | 68ee1a54 | Rocksdb memory_usage | NO OP | 0 | Engine internals behind the absent command |
| 257 | 077e9ad4 | Memory usage for caches | NO OP | 0 | RocksDB cache-config internals; same absent consumer |
| 258 | 0bb7d76d | Rocksdb configuration | NO OP | 0 | RocksDB options tuning; adapter internals |
| 259 | b96822b6 | DB options for column families | NO OP | 0 | RocksDB options plumbing; adapter internals |
| 260 | 7f27af03 | Rocksdb for spinning disks | NO OP | 0 | RocksDB tuning flags; adapter internals |
| 261 | 9e77f761 | Disable direct IO | NO OP | 0 | 4-line RocksDB flag flip; adapter internals |
| 262 | 44763905 | Higher default pdu capacity | COVERED | 0 | Cache default 100k→1M + doc fix; no PDU cache in this lineage's base |
| 263 | a336027b | Better memory message | NO OP | 0 | 1+/3- message tweak in rocksdb.rs |
| 264 | 6fa01aa9 | Remove dbg | NO OP | 0 | dbg! removal in sqlite.rs |
| 265 | 16f82677 | Fix warnings | NO OP | 0 | Warning fixes across db abstraction files |
| 266 | f67785ca | Disable CARGO_HOME caching | NO OP | 0 | CI-only |
| 267 | 80e51986 | Better default cache capacity | NO OP | 0 | Test default 200→10MB; adapter internals |
| 268 | d434dfb3 | Rocksdb max open files | NO OP | 0 | max_open_files config + options wiring; adapter internals |
| 269 | ee8e72f7+da7b55b3 | Server ACL enforcement + appservice cleanup | DONE | 7175 | `examples/269_ee8e72f7_server_acls/src/data.cpp:104–168` acl_check mirror (deny-wins, empty-allow-deny-all, wildmatch, IP literals) + 6 federation gates with exact 403 + `src/appservice_server.cpp` unregister + `src/main.cpp:1763–1792` DELETE route mirror `da7b55b3:admin.rs` + `sending.rs`; fresh build, full suite + 6 ACL checks pass |
| 270 | 8c90e7ad | Fix warnings refactor | NO OP | 0 | Unused-param/options plumbing cleanup, no behavior |
| 271 | 03b17433 | Lower pdu cache capacity | COVERED | 0 | Cache default 1M→150k; no PDU cache in this lineage's base |
| 272 | 53de3509 | Less load lazy loading | COVERED | 0 | Same state-section machinery; no counterpart in base |
| 273 | d4eb3e32 | Rocksdb zstd unless disabled | NO OP | 0 | Cargo compression-feature wiring; no build-system counterpart |
| 274 | 8472eff2 | Media download with filename | DONE | 7214 | `examples/274_8472eff2_media_filename/src/main.cpp:2416–2458` filename route mirrors `8472eff2:media.rs` (inline disposition + remote fallback); fresh build, inherited suite + 2 filename checks pass |
| 275 | 52873c88 | Fix media doc HTTP method | NO OP | 0 | Doc comment only |
| 276 | c4317a7a | Reduce media code duplication | NO OP | 0 | Refactor only |
| 277 | ccfc243c | get_remote_content Result | NO OP | 0 | Refactor only |
| 278 | 0f6d232c | Style fixes | NO OP | 0 | Style only |
| 279 | f8d1c1a8 | Reuse basic request | NO OP | 0 | Refactor only |
| 280 | 1059f35f | Pre-constructed well-known client | NO OP | 0 | Refactor only |
| 281 | 529e88c7 | Avoid mxc copy in thumbnail | COVERED | 0 | Base has no thumbnail fetch |
| 282 | b39ddf7b | Rename reqwest clients | NO OP | 0 | Refactor only |
| 283 | 44f7a850 | Default healthcheck port | NO OP | 0 | Config default only |
| 284 | 401b88d1 | Healthcheck use netstat | NO OP | 0 | Healthcheck impl only |
| 285 | 8ff95a5a | Mention dependencies | NO OP | 0 | Doc only |
| 286 | cc131125 | Cleanup appservice events | COVERED | 0 | Same as 217/da7b55b3 |
| 287 | 78502aa6 | Error handling register_appservice | COVERED | 0 | Same as 8f69f02e |
| 288 | 6602f611 | Redact no-error fix | DONE | 7175 | `examples/269_ee8e72f7_server_acls/src/data.cpp:599–626` redact_pdu returns Ok unconditionally mirror `6602f611:rooms.rs`; fresh build, full suite passes |
| 289 | 7db59c5 | Return successful PDUs in /send | DONE | 7175 | `examples/269_ee8e72f7_server_acls/src/main.cpp:2489–2550` per-PDU result map mirror `7db59c5:server_server.rs`; fresh build, full suite passes |
| 290 | 28d3b348 | Return appservice ID | COVERED | 0 | Same as 8f69f02e |
| 291 | fa4099b1 | CI containers | NO OP | 0 | CI only |
| 292 | bfcf2db4 | Mention dependencies | NO OP | 0 | Doc only |
| 293 | da7b55b3 | Cleanup appservice events | COVERED | 0 | Same as 217 |
| 294 | 8f69f02e | Error handling register_appservice | COVERED | 0 | Same as 217/da7b55b3 |
| 295 | e24d75cf | Return appservice ID | COVERED | 0 | Same as 28d3b348 |
| 296 | f2b8aa28 | Add help to welcome message | DONE | 7262 | `examples/269_ee8e72f7_server_acls/src/data.cpp` make_user_admin mirrors `f2b8aa28:admin.rs` (help link, available, server name); fresh build, full suite + admin tests pass |
| 297 | a6976e6d | Add available to help | DONE | 7262 | Same implementation (final welcome message form) |
| 297 | f602d32a | Add server name to welcome | DONE | 7262 | Same implementation (format! with hostname) |
| 296 | eb0b2c42 | Crash on empty search | COVERED | 0 | Base has no event search endpoint |
| 297 | dd03608f | Own reqwest fork | NO OP | 0 | Cargo only |
| 298 | 103dc7e0 | Pre-0.3 doc | NO OP | 0 | Doc only |
| 298 | 826b077e | CI sytest | NO OP | 0 | CI only |
| 299 | 63a2c6cc | TURN Readme | NO OP | 0 | Doc only |
| 299 | 1cc0b556 | Resolve merge conflict | NO OP | 0 | Merge only |
| 299 | f110b571 | Move appservice howto | NO OP | 0 | Doc only |
| 300 | 31918bb9 | Fix admin room processing | COVERED | 0 | Admin room already implemented |
| 300 | bfbefb0c | Display async resolver error | COVERED | 0 | Base has no async resolver |
| 301 | 08366bf | Only allow token query if auth type None | COVERED | 0 | Already implemented in 08366bf |
| 105 | 5049d0e | Check signatures on join | DONE | 9607 | `examples/2026-08-26_08366bf_auth_token_query/src/crypto.cpp` verify_event + `server_server.cpp` fetch_server_keys + join-loop gates mirror `5049d0e` verify/key-fetch/ingest; fresh build, full suite (6 units) + 3 join checks pass (forged skipped, valid ingested). Event-ID recompute scoped out (lineage redacted form retains event_id) |
| 200+ | various | Various | TODO | TBD | Later |
