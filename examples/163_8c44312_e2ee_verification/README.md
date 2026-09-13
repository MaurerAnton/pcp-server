# Step 163 — "fix: e2ee verification" (Conduit `8c44312`)

Source: [`timokoesters/conduit@8c44312`](https://github.com/timokoesters/conduit/commit/8c44312) (2021-06-30)

Upstream fixes four small E2EE-adjacent issues: log (instead of
silently ignoring) a failed sync-channel wait, comment out the to-device
`txn_id` dedup check pending an Element Android fix, make the sled backwards
range inclusive (`..=from`), and exclude the event at `until` in
`pdus_until` by using `until.saturating_sub(1)`.

## What changed vs step 162

**Nothing in `src/` — all four fixes are already the port's behavior or N/A.**

- The port's `/sync` is synchronous (no watch channel), so there is no
  `rx.changed()` error to log.
- The port has no client `sendToDevice` route, so the `txn_id` workaround
  does not apply.
- `Tree::get_lt` is strictly-less-than (`SeekForPrev` + `Prev`), which is the
  net behavior of upstream's inclusive range + `until - 1`.
- `Data::pdus_until` walks with `get_lt`, so the event at `until` is already
  excluded.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/163_8c44312_e2ee_verification && ./build/tests
```
