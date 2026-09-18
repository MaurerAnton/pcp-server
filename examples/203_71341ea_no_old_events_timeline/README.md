# Step 203 — "fix: make sure old events don't sneek into the timeline" (Conduit `71341ea`)

Source: [`timokoesters/conduit@71341ea`](https://github.com/timokoesters/conduit/commit/71341ea) (2021-09-03)

## Status: COVERED — no port needed

Upstream hoists `first_pdu_in_room` and adds `origin_server_ts` guards, all
inside `handle_incoming_pdu` in `src/server_server.rs` (verified full diff:
12 insertions, 14 deletions, one file). This base has no
`handle_incoming_pdu`, no outlier store, and no `first_pdu_in_room`
consumer, so there is nothing to translate.

The prior claim that this snapshot translates the timeline guard was
incorrect: this directory contains no timeline-ingest code at all.
