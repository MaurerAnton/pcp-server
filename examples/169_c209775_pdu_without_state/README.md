# Step 169 — "fix: pdu without state bug" (Conduit `c209775`)

Source: [`timokoesters/conduit@c209775`](https://github.com/timokoesters/conduit/commit/c209775) (2021-07-29)

Upstream generates `eventid_shorteventid`/`shorteventid_eventid`
entries for PDUs appended without state, fixing a state-res lookup bug.

## What changed vs step 168

**Not applicable as-is.** The port's `pdu_append` does not populate the
short-event-id trees (only the state-res helper reads them), so there is no
"pdu without state" path to fix until that subsystem is wired in.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/169_c209775_pdu_without_state && ./build/tests
```
