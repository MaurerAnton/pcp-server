# Step 206 — "Append state event that pass resolution to DB, update to tokio 1.1" (Conduit `6fd3e1d`)

Source: [`timokoesters/conduit@6fd3e1d`](https://github.com/timokoesters/conduit/commit/6fd3e1d) (2021-02)

## Status: COVERED — no port needed

Upstream appends post-resolution state inside the federation ingest path
(`src/server_server.rs`, `src/database.rs`, `src/database/globals.rs`);
the remaining hunks are tokio 1.1 / Cargo dependency churn. The ingest
machinery does not exist in this base (step 83 is final in this lineage),
and C++ has no Tokio/Cargo counterparts, so there is nothing to translate.

The prior claim that this snapshot "writes resolved state to DB" overstated
a scaffold: this directory contains no state-append code beyond the shared
base.
