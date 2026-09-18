# Step 202 — "fix: pushers" (Conduit `835cf80`)

Source: [`timokoesters/conduit@835cf80`](https://github.com/timokoesters/conduit/commit/835cf80) (2021-02)

## Status: COVERED — portable halves already in effect, rest out of scope

Upstream `835cf80` (verified full diff) mixes debug-print noise
(`dbg!`/`println!`) with three behavioral parts:

1. **Pusher key delimiter** (`sender + 0xff + pushkey`, prefix scan on
   `sender + 0xff`): already in effect in this lineage —
   `examples/187_7312462_pusher_kind_delete/src/data.cpp:954–977`
   (`pusher_set`/`pushers_get`/`pusher_remove`).
2. **Alias key delimiter** (`room_id + 0xff + …`): already in effect —
   same file, `set_alias` at `data.cpp:390–405`.
3. **Push-delivery half** (`sending.rs`: un-comment `send_request`,
   `m.notice` skip, drop admin-room skip): no counterpart exists here.
   This base has no PDU-to-push sending queue (scoped out in step 186,
   whose notification-sending half is upstream `todo!()`), and no
   `send_push_notice`, so there is nothing to translate.

The prior claim that this snapshot "implements the pusher system" was
incorrect: this directory contains no pusher code at all.
