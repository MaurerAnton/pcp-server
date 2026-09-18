# Step 208 — "improvement: deduplicate watchers" (Conduit `cbee7fe`)

Source: [`timokoesters/conduit@cbee7fe`](https://github.com/timokoesters/conduit/commit/cbee7fe) (2021-09-13)

## Status: NO-OP — SQLite-watcher internals, nothing to port

Upstream changes the SQLite adapter's watcher map from
`Vec<oneshot::Sender>` to a shared `watch::Sender/Receiver` pair in
`src/database/abstraction/sqlite.rs` (verified full diff). This base uses
RocksDB behind the `sled` adapter, which has no watcher infrastructure at
all, so there is nothing to translate.

The prior claim that this snapshot "dedupes watchers" was incorrect: this
directory contains no watcher code at all.
