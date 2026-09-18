# Step 201 — "improvement: stop prev event fetching if too many events fail" (Conduit `33738db`)

Source: [`timokoesters/conduit@33738db`](https://github.com/timokoesters/conduit/commit/33738db) (2021-08-31)

## Status: COVERED — no port needed

Upstream adds a 5-line error cap (`errors >= 5` break) inside
`handle_incoming_pdu` in `src/server_server.rs`. This base has no
`handle_incoming_pdu` and no prev-event fetching machinery, so there is
nothing to translate.

The prior claim that this snapshot "translates" the change was incorrect:
this directory contains no prev-event fetching code at all.
