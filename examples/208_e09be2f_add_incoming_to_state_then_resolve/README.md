# Step 208 — "Add incoming event to the current room state then resolve" (Conduit `e09be2f`)

Source: [`timokoesters/conduit@e09be2f`](https://github.com/timokoesters/conduit/commit/e09be2f) (2021-02)

## Status: COVERED — no port needed

Upstream reorders ingest to insert the incoming event into state before
resolving (`src/server_server.rs`, 11 insertions / 6 deletions). The ingest
path does not exist in this base; add-then-resolve semantics are covered by
the state-res series (step 83 is final in this lineage).

The prior claim that this snapshot "follows the same pattern" overstated a
scaffold: this directory contains no ingest/resolution code beyond the
shared base.
