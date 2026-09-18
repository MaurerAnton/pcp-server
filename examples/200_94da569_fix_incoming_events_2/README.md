# Step 200 — "Fixing the incoming events algorithm (review with time)" (Conduit `94da569`)

Source: [`timokoesters/conduit@94da569`](https://github.com/timokoesters/conduit/commit/94da569) (2021-02)

## Status: COVERED — no port needed

Upstream reworks the federation ingest path (`src/server_server.rs`
`handle_incoming_pdu`, 138 insertions, plus `src/database/rooms.rs`). This
base has no ingest path (`handle_incoming_pdu` does not exist in any
`src/*.cpp`), so there is nothing to translate. Incoming-event state handling
is covered by the state-resolution series (step 83 is final in this lineage).

The prior claim that this snapshot "translates" the fix was incorrect: this
directory contains no ingest code at all.
