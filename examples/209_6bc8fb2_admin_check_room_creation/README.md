# Step 209 — admin check + config option for room creation (Conduit `6bc8fb2`)

Source: [`6bc8fb2ae7a895628e52c88f2b347dd1389b8858`](https://github.com/timokoesters/conduit/commit/6bc8fb2ae7a895628e52c88f2b347dd1389b8858), 2021-09-24.

## Status: DONE for this commit's behavior

| Behavior | Example evidence | Upstream evidence |
|---|---|---|
| `allow_room_creation` defaults to true and reaches startup | `src/data.hpp:34–37` (`load_or_create` default `true`), `src/data.cpp:63–75`, `src/main.cpp:659–695` (`--allow-room-creation` / `--no-allow-room-creation`) | `6bc8fb2:src/database.rs`: `#[serde(default = "true_fn")] allow_room_creation`; `src/database/globals.rs`: `allow_room_creation()` |
| Admin = member of `#admins:<server>` via alias lookup | `src/data.cpp:77–86` (`Data::is_admin`) | `6bc8fb2:src/database/users.rs`: `is_admin` via `id_from_alias(#admins:…)` + `is_joined` |
| Disabled creation rejects non-admins with 403 M_FORBIDDEN "Room creation has been disabled." | `src/main.cpp:109–124` (`create_room_route` gate) | `6bc8fb2:src/client_server/room.rs`: `create_room_route` gate (`ErrorKind::Forbidden`) |

The C++ startup equivalent is `--allow-room-creation true|false` (also
`--no-allow-room-creation`); the default is allowed. The upstream appservice
exemption (`body.from_appservice`) has no counterpart here: this base has no
appservice createRoom sender, so the gate applies to all token-authenticated
callers. This is documented, not silently dropped.

Deviation (safer than upstream): upstream `is_admin` calls `.unwrap()` on the
alias lookup and panics when no `#admins` room exists. This port returns
`false` instead of crashing the server.

## Verification (2026-09-18)

A fresh configure and build from an empty generated `build/` directory passed
with `-j1` after the RAM gate (1,813,868 KiB). No source files were edited
during that build. Zero build errors; the pre-existing `room_invite`
missing-return warning is gone (now returns the append status).

- `./build/tests`: **15 PASS checks, ALL TESTS PASSED**. Includes registration
  UIAA/login and published-key signature checks, plus forked-child `Data` unit
  checks: nobody-admin without an admin room, default-allowed, admin-room
  member is admin, non-member is not, disable flag sticks
  (`src/test.cpp:228–262`).
- `python3 test_room_creation_cli.py`: **6 PASS checks, ALL CLI CHECKS PASSED**.
  Missing/malformed flag values exit 1; default and explicit-true startups
  create rooms (200 + `room_id`); explicit-false and `--no-allow-room-creation`
  startups reject with 403 M_FORBIDDEN "…disabled.". Servers use isolated
  database directories and ports.
- Test port 18099 checked free before running the C++ suite.
- Logs: `/tmp/opencode/209-{configure,build,tests,cli}.log` (local artifacts).
- Scoped `git diff --check` passes. Other examples contain unrelated existing
  modifications and are excluded from this commit.

Reproduce configuration with:

```sh
cmake -S . -B build -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache \
  -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF
```

Then build **in the background**, using the RAM thresholds in root `AGENTS.md`
(never more than `-j3`), check port 18099 for stray servers, and run:

```sh
./build/tests
python3 test_room_creation_cli.py
```

The test harness starts its own server; do not start a separate server first.

## Inherited C++ repairs needed to verify this snapshot

- Added `appservice_server.cpp` to `conduit_core`, removed its duplicate
  definitions/stray `EOF`, and made the const-accessor mutex mutable.
- Restored the missing `svr.Post` registration for account deactivation.
- Replaced the unusable keypair blob on the active loader path with an OpenSSL
  32-byte seed. Raw seeds containing `0xff` are preserved on reload. This is a
  compatibility repair for this snapshot's consumers, **not** a complete port
  of upstream versioned-keypair handling; the unused legacy generator remains.
- Restored the registration test's 401 challenge + `m.login.dummy` completion
  instead of expecting pre-UIAA direct registration.
- Fixed the `room_invite` missing-return UB (returns append status, records the
  invite only on success — same repair as step 203).

## Known limitations / separate follow-ups

- Existing static `Context` lambda-capture warnings remain.
- This snapshot has no outlier-PDU store and no shortroomid/state-hash
  machinery, so adjacent commits touching those paths remain out of scope.
