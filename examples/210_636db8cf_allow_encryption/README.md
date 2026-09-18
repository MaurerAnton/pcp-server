# Step 210 — "Make allow_encryption work again, fixing #115" (Conduit `636db8cf`)

Source: [`timokoesters/conduit@636db8cf`](https://github.com/timokoesters/conduit/commit/636db8cfaaedf60ff535acdfc545ffcfa26bb364) (2021-09-24)

## What changed vs step 209

| Rust change | C++ translation |
|---|---|
| Forbid `m.room.encrypted` message events when encryption is disabled (403 M_FORBIDDEN) | **Translated** — gate at the top of `create_message_event_route` (`src/main.cpp`) |
| Forbid `m.room.encryption` state events when encryption is disabled (403 M_FORBIDDEN) | **Translated** — gate in the state `PUT` handler (`src/main.cpp`) |

Upstream is 16 insertions across `src/client_server/message.rs` and
`src/client_server/state.rs`; the `allow_encryption` config (default true)
predates it. This port adds the same default-true `Data::allow_encryption`
alongside step 209's `allow_room_creation`, configured via
`--allow-encryption true|false` / `--no-allow-encryption` (pre-validated
before the database opens, so usage errors exit 1).

## Implementation details

1. **Message gate** — `create_message_event_route` rejects
   `body.event_type == "m.room.encrypted"` with 403 M_FORBIDDEN
   `"Encryption has been disabled"` when the flag is off, placed before
   txn-dedup like upstream (after auth, before anything else).
2. **State gate** — the state `PUT` handler rejects
   `event_type == "m.room.encryption"` with the same 403 body.
3. **Default allowed** — plain `m.room.message` traffic is never gated
   (covered as a control in the proof script).

Note (pre-existing, out of scope): this base's message route stores every
event with the literal type `m.room.message`, ignoring the URL event type.
The gate keys on the requested type exactly like upstream; honoring the URL
type at storage is a separate follow-up.

## Verification (2026-09-18)

Fresh configure + `-j1` build from an empty `build/` dir (RAM-gated,
2,133,920 KiB) with zero errors. No source files were edited during the
build.

- `./build/tests`: **15 PASS checks, ALL TESTS PASSED** (inherited 209
  suite: UIAA, signatures, admin checks — intact).
- `python3 test_room_creation_cli.py`: inherited gate checks pass.
- `python3 test_allow_encryption.py`: **6 PASS checks, ALL ENCRYPTION
  CHECKS PASSED**. Per mode (default / explicit-true / explicit-false /
  no-flag): control message always 200; `m.room.encrypted` and
  `m.room.encryption` return 200 when allowed, 403 M_FORBIDDEN "…disabled."
  when forbidden; missing/malformed flag values exit 1. Isolated
  databases and ports per case.
- Test port 18099 checked free before running the C++ suite.
- Logs: `/tmp/opencode/210-{configure,build,tests,inherited-cli,encryption}.log`.
- Scoped `git diff --check` passes (new dir + one table row).

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
$ python3 test_allow_encryption.py
```
