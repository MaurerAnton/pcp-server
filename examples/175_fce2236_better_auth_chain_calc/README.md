# Step 175 — "improvement: better auth chain calculation" (Conduit `fce2236`)

Source: [`timokoesters/conduit@fce2236`](https://github.com/timokoesters/conduit/commit/fce2236) (2021-08-03)

Upstream threads a `found` set through the recursive auth-chain walk so
cyclic auth graphs terminate and shared sub-chains are not re-walked.

This directory is the cumulative snapshot of the step-161 implementation plus
this change.

## What changed vs step 161

| Rust change | C++ translation |
|---|---|
| `get_auth_chain_recursive(event_id, found, db)` — `found` threaded through recursion, visited events skipped | `src/server_server.cpp:204–231` mirrors Conduit `fce22362d401227bd41e50a26cf53b697d6fb019:src/server_server.rs`. Inserts unseen IDs before recursion; missing PDUs warn. Port-specific deviation: malformed PDUs are ignored. |
| `get_auth_chain(starting_events, db)` unions per-event chains | `src/server_server.cpp:234–241` mirrors Conduit `fce22362d401227bd41e50a26cf53b697d6fb019:src/server_server.rs`. Port-specific deviation: no upstream per-event cache. |
| — | `Data::debug_insert_pdu` test hook (`src/data.{hpp,cpp}`) stores fixtures verbatim (`pdu_append` rewrites `auth_events` with its upstream `$auth_eventid` placeholder) |

## Tests

Verification on 2026-09-17: `cmake --build build --clean-first -j1`
completed successfully, followed by `./build/tests` with **ALL TESTS PASSED**
(port 18099 checked unused first). Logs: `/tmp/opencode/175-clean-build.log`
and `/tmp/opencode/175-verified-tests.log`. `ctest --test-dir build` found no
registered tests, so it is not additional test coverage. The failed route-split
files are no longer included or present in this example. Static-context capture
warnings remain; this verification does not claim all C++ issues are fixed.

`src/test.cpp` keeps the step-161 end-to-end suite (UIAA register, login,
signatures, key document) and adds `fce2236` unit checks that run in a
forked helper process:

- chain of `$A` over a `$A <-> $B` cycle plus `$C` yields `{$A, $B, $C}`
  (terminates instead of recursing forever);
- chain of `$C` (no auth events) is empty;
- dangling `$missing` ref is collected while the missing PDU is skipped.

```console
$ cmake -B build -S . -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j2
$ ./build/tests
ALL TESTS PASSED
```

## C++-only fixes applied in this snapshot (not upstream)

- `src/main.cpp`: restored the dropped `svr.Post("/_matrix/client/r0/account/deactivate", …)`
  registration. The historical `} );` spacing is not evidence of a GCC bug:
  whitespace does not change these C++ tokens. Catch clauses now name exception
  types, but handlers that ignore an exception or substitute an empty JSON object
  still suppress errors; this is not a complete error-handling fix.
- `src/server_server.cpp`: exception variable renamed `e` → `ex_var`
  (see shared-httplib note); explicit `<set>`/`<string>`/`<vector>` includes.
- `src/data.cpp` / `src/utils.{hpp,cpp}`: the `dd749b8` "versioned keypair"
  translation stored a 34–44 byte blob as the Ed25519 seed, but every
  consumer requires the raw 32-byte seed (`Ed25519Key` rejects anything
  else), so all signatures came out empty (`"ed25519:"`). The loader now
  returns the raw seed (tolerating/stripping a legacy version prefix) and
  `utils::generate_keypair()` returns 32 CSPRNG bytes.
- `CMakeLists.txt`: added missing `src/appservice_server.cpp` to
  `conduit_core` (undefined `AppserviceManager` references at link);
  removed stray `src/state_res.cpp` (untracked copy from a newer lineage
  needing `Data` methods absent here); precompiled header `src/pch.h`.

## Environment notes (not fixable in-repo)

- Shared FetchContent cache `/home/user/deps-cache/httplib-src/httplib.h`:
  its `catch (std::exception &e)` / `e.what()` renamed to `ex_var` for the
  same `e`-shadowing reason as above. Internal to that header, invisible to
  consumers.
- System RocksDB (`librocksdb.so.11.1.1`) aborts in `~ColumnFamilySet`
  when closing ANY database with >1 column family — reproducible with raw
  RocksDB calls, no wrapper involved. The server never closes its database
  (exits via signal), so production is unaffected; the unit checks above run
  in a forked child that `_exit()`s to avoid the teardown path.
- Build needs ~4 GB RAM; use `-j2` per `AGENTS.md` (single TUs still exceed
  2 GB during template instantiation, so background the build — foreground
  tool timeouts kill `cc1plus` mid-compile and surface as `Terminated`).
