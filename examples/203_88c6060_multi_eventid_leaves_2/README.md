# Step 203 — "Add ability to update room leaves with multiple eventIds" (Conduit `88c6060`)

Source: [`timokoesters/conduit@88c60605b457d0163b0b8d427e51cd07b0dd1f4c`](https://github.com/timokoesters/conduit/commit/88c60605b457d0163b0b8d427e51cd07b0dd1f4c) (2021-01-18)

**Status: DONE (verified 2026-09-17).** Build succeeded (RAM-gated `-j1`,
`/tmp/opencode/203-build3.log`, no `-Wreturn-type` warning) and the full
suite passed: `ALL TESTS PASSED` (`/tmp/opencode/203-tests2.log`). An earlier
session README claimed this was already translated; that claim was false —
the previous `pdu_leaves_replace(room_id, event_id)` took a single event id
and always collapsed the room to one leaf.

## What changed vs the inherited snapshot

| Upstream change (`88c6060`) | C++ translation |
|---|---|
| `replace_pdu_leaves(room_id, event_ids: &[EventId])` replaces the leaf set, enabling multiple `prev_events` | `src/data.cpp:472` — `pdu_leaves_replace(room_id, event_ids)` clears and installs every provided id; returns the previous leaves. Declared in `src/data.hpp:75` |
| `append_pdu(..., leaves: &[EventId], db)` — callers choose the leaf set; local appends pass `&[pdu.event_id]` | `src/data.cpp:490` — `pdu_append` passes `{event_id}` (local-append caller), with the previous leaves captured for ordering |
| `membership.rs` join helper passes `&pdu.prev_events` | Out of scope for this snapshot: its federation join path has no leaf-level ingest (see deviations below) |

## Tests

`src/test.cpp:262–278` (forked child, `_exit()` teardown per the RocksDB
`~ColumnFamilySet` limitation documented for step 175):

- first replace with `{"$L1", "$L2"}` returns an empty previous set;
- second replace with `{"$L3"}` returns the prior set `{L1, L2}`.

The pre-existing end-to-end flow (UIAA register 401→200, login, signatures,
key document) passes unchanged.

### Inherited defects repaired while verifying

- `Data::room_invite` (`src/data.cpp:946`) fell off the end of a `bool`
  function (`-Wreturn-type`; undefined behavior). Repaired per the step-175
  fixup commit `2ea9ab8`: capture `pdu_append`'s status, track the invite only
  when appended, and return the status.
- The register test predated UIAA and expected a direct 200; the server
  correctly returns 401 + flows (upstream `register_login` semantics). The
  test now completes the `m.login.dummy` stage.

## Build

```console
$ cmake -S . -B build -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF
$ cmake --build build -j1   # RAM-gated per AGENTS.md; background long builds
$ ./build/tests
ALL TESTS PASSED
```
