# Step 170 — "improvement: better account data implementation" (Conduit `5df6b8c`)

Source: [`timokoesters/conduit@5df6b8c`](https://github.com/timokoesters/conduit/commit/5df6b8c) (2021-07-30)

Upstream refactors account-data handling: typed pusher/account
data trees, a `RoomAccountData`/`AccountData` split, and a push-notification
path that pre-loads power levels and builds the sync room event once.

## What changed vs step 169

**Covered/N-A.** The port stores push rules and notification counts directly
in `data.cpp` (`get_push_rules`, `reset_notification_counts`, the per-member
loop) and does not model the typed account-data structures; the observable
behavior (per-member push-rule evaluation) is already implemented.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/170_5df6b8c_better_account_data && ./build/tests
```
