# Step 207 — "Get rid of more unnecessary intermediate collections" (Conduit `910ad7f`)

Source: [`timokoesters/conduit@910ad7f`](https://github.com/timokoesters/conduit/commit/910ad7f) (2021-09-13)

## Status: NO-OP (verified) — pure refactor of absent code

The full upstream diff restructures loops inside
`upgrade_outlier_to_timeline_pdu` in `src/server_server.rs` (34 insertions,
37 deletions, zero behavior change: pre-sized `Vec`s and one combined loop
instead of iterator chains). The enclosing ingest function does not exist in
this base, so there is nothing to translate.

The prior claim that this snapshot is "cleaner code" was incorrect: this
directory contains no corresponding code at all.
