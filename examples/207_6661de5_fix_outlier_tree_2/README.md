# Step 207 — "Fix and integrate outlier tree, build forks after adding event to DB" (Conduit `6661de5`)

Source: [`timokoesters/conduit@6661de5`](https://github.com/timokoesters/conduit/commit/6661de5) (2021-02)

## Status: COVERED — no port needed

Upstream integrates the outlier tree into federation ingest
(`src/database/rooms.rs`, `src/server_server.rs`, 262 insertions). This
base has no outlier store and no ingest path; outlier/state-res handling is
covered by the state-res series (step 83 is final in this lineage).

The prior claim that this snapshot handles outliers via state-res
overstated a scaffold: this directory contains no outlier code at all.
