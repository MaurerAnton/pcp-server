# Step 201 — "WIP gather and update forward extremities" (Conduit `7309b2f`)

Source: [`timokoesters/conduit@7309b2f`](https://github.com/timokoesters/conduit/commit/7309b2f) (2021-02)

## Status: COVERED — no port needed

Upstream gathers/updates forward extremities inside the federation ingest
path (`src/database/rooms.rs`, `src/pdu.rs`, `src/server_server.rs`). The
leaf-set semantics this base needs are present via `pdu_leaves_replace`,
and the ingest/state-res machinery it targets does not exist here (step 83
is final in this lineage).

The prior claim that this snapshot "translates" the change via
`pdu_leaves_replace` overstated a scaffold: this directory contains no
extremity-gathering code beyond the shared leaf helper.
