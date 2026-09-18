# Step 205 — "fix sync not firing on new events in room" (Conduit `23c5ec8`)

Source: [`timokoesters/conduit@23c5ec8`](https://github.com/timokoesters/conduit/commit/23c5ec8) (2021-09-08)

## Status: COVERED — no port needed

Upstream changes which key prefix `/sync` watches for new PDUs
(`roomid + 0xff` → shortroomid bytes via `watch_prefix` in
`src/database.rs`). This base has no `watch_prefix` and no push-on-write
sync infrastructure — sync is polling-based — so there is nothing to
translate.

The prior claim that this snapshot translates the sync-firing fix was
incorrect: this directory contains no sync-watch code at all.
