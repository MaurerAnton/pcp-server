# Step 204 — "feature: push rule settings" (Conduit `602edfd`)

Source: [`timokoesters/conduit@602edfd`](https://github.com/timokoesters/conduit/commit/602edfd) (2021-02)

## Status: NO-OP (verified) — whitespace-only diff

The full upstream diff is a single whitespace reformat of one
`build_and_append_pdu` call in `src/client_server/room.rs` (2 insertions,
6 deletions, zero behavior change). There is nothing to translate; push-rule
settings themselves were ported in steps 181–182.

The prior claim of a "continuation" implemented here was incorrect: this
directory contains no push-rule code at all.
