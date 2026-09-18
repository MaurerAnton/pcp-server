# Step 205 — "Resolved state is set as the current room state on incoming events" (Conduit `68f6093`)

Source: [`timokoesters/conduit@68f6093`](https://github.com/timokoesters/conduit/commit/68f6093) (2021-02)

## Status: COVERED — no port needed

Upstream reworks resolved-state assignment inside the federation ingest
path (`src/server_server.rs`, 13 insertions / 30 deletions). This base has
no ingest path; state resolution is covered by the state-res series (step 83
is final in this lineage).

The prior claim that this snapshot "does this" via state-res overstated a
scaffold: this directory contains no state-resolution code beyond the shared
base.
