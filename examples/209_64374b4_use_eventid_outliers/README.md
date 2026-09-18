# Step 209 — "Use eventId when saving outliers" (Conduit `64374b4`)

Source: [`timokoesters/conduit@64374b4`](https://github.com/timokoesters/conduit/commit/64374b4) (2021-02)

## Status: COVERED — no port needed

Upstream re-keys outlier storage by event ID across the ingest path
(`src/database/rooms.rs`, `src/server_server.rs`, plus `sync.rs`/`database.rs`
one-liners). This base has no outlier store and no ingest path; outlier and
auth-event handling are covered by the state-res series (step 83 is final in
this lineage).

The prior claim that this snapshot "uses event ID as the key" was
incorrect: this directory contains no outlier storage at all.
