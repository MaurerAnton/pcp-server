# Step 181 — "feature: push rule settings" (Conduit `a119d85`, duplicated as `265fab8`)

Sources: [`timokoesters/conduit@a119d85`](https://github.com/timokoesters/conduit/commit/a119d85)
/ [`265fab8`](https://github.com/timokoesters/conduit/commit/265fab8) (identical
`push.rs`; same feature, implemented once here).

Upstream adds per-rule get/set/enabled/actions/delete endpoints over the
per-user global push ruleset (kept in the `m.push_rules` account-data event,
seeded from `push_rules::default_pushrules` at registration).

This directory is the step-179 snapshot plus this change.

## What changed vs step 179

| Rust change | C++ translation |
|---|---|
| Ruleset in account-data event | **Adapted** — same JSON in a new `userid_pushrules` tree (`src/database.*`, `Data::pushrules_get/set`); this base has no account-data store |
| `default_pushrules(user_id)` seed at registration | **Implemented** — `push::default_ruleset(localpart)` (`src/push.{hpp,cpp}`, transcribed 1:1 incl. the `.m.rule.member_event` pattern quirk), seeded in `register_route` (`src/handlers.cpp`) |
| get/set rule, get/set enabled, get/set actions, delete rule; `global`-only scopes | **Implemented** — 8 routes in `src/main.cpp` (`/pushrules/…`; 4-segment routes precede 3-segment ones); unknown rule → 400 `M_NOT_FOUND`, non-global scope → 400 `M_INVALID_PARAM`, missing-rule enabled/actions reads → `false`/`[]` (all like upstream) |

## Tests

`src/test.cpp` extends the step-179 suite (run `./build/tests`): seeded
defaults readable, single-rule read, enabled toggle persisted, default
actions readable, custom content-rule lifecycle
(create → read → delete → 400), non-global scope rejected.

```console
$ cmake -B build -S . -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j2
$ ./build/tests
ALL TESTS PASSED
```

## Environment notes (shared with steps 175/177/179/180)

- Route-closing `});` written `} );` (GCC 16.2.1 rejects `});` with a
  spurious "expected ';' before ')' token"); no `catch (...)`; shared
  FetchContent `httplib.h` uses `ex_var` for its exception variable.
- System RocksDB (`librocksdb.so.11.1.1`) aborts closing any multi-CF
  database (reproducible with raw RocksDB calls); the helper-process unit
  checks `_exit()` around teardown.
- Build needs ~4 GB RAM; background the build (foreground tool timeouts
  kill `cc1plus` mid-compile and surface as `Terminated`).
