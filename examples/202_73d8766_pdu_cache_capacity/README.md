# Step 202 — configurable PDU cache capacity (Conduit `73d8766`)

Source: [`73d876643cf6d94f97dbe2658279c67f89dc130f`](https://github.com/timokoesters/conduit/commit/73d876643cf6d94f97dbe2658279c67f89dc130f), 2021-09-01.

## Status: DONE for this commit's configurable-cache behavior

The old snapshot claimed this feature without implementing a PDU cache. This
port supplies that missing prerequisite and wires startup configuration into it.

| Behavior | Example evidence | Upstream evidence |
|---|---|---|
| Default 100,000 entries; configured capacity reaches cache construction | `src/data.hpp:37–40`, `src/main.cpp:659–695`, `src/data.cpp:110–123` | `73d876643cf6d94f97dbe2658279c67f89dc130f`, `src/database.rs`: `Config.pdu_cache_capacity`, `default_pdu_cache_capacity`, `LruCache::new(config.pdu_cache_capacity...)` |
| Lookup fills the LRU, cache hits promote entries, overflow evicts least recently used | `src/data.cpp:52–108`, `src/data.cpp:544–553` | Prerequisite at `73d876643cf6d94f97dbe2658279c67f89dc130f`, `src/database/rooms.rs:1084–1117`: `get_pdu` uses `get_mut` and `insert` |

The C++ startup equivalent is `--pdu-cache-capacity N`, accepting unsigned
32-bit counts (0 through 4294967295). Zero retains no entries. This is an entry
count, **not** the separate, still-unimplemented RocksDB block-cache byte option.
The port caches serialized PDU JSON rather than Rust `Arc<PduEvent>` objects.

## Verification (2026-09-17)

A fresh configure and build from an empty generated `build/` directory passed
with `-j1` after checking `MemAvailable` (1,605,744 KiB). No source files were
edited during that build.

- `./build/tests`: **25 PASS checks, ALL TESTS PASSED**. Includes registration
  UIAA/login and published-key signature checks, plus actual `Data` lookups for
  LRU promotion, deterministic eviction, unchanged refetch, missing IDs, and
  capacities 0, 1 and 2 (`src/test.cpp:237–301`).
- `python3 test_cache_cli.py`: **10 PASS checks, ALL CLI CHECKS PASSED**.
  Valid/default/zero/max startup plus missing, negative, malformed and
  overflowing arguments. Servers use isolated database directories and ports.
- Test port 18099 checked free before running the C++ suite.
- Logs: `/tmp/opencode/202-fresh-{configure,build,tests,cli}.log` (local artifacts).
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
python3 test_cache_cli.py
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

## Known limitations / separate follow-ups

- `src/data.cpp:965–983`: pre-existing `room_invite` falls off a `bool` function
  without returning and records the invitation regardless of append success.
  The fresh build warns about this; this cache-focused step does not repair it.
- Existing static `Context` lambda-capture warnings remain.
- At upstream `73d8766`, `src/database/rooms.rs:1146–1160` (`replace_pdu`, used by
  `redact_pdu`) does not invalidate the PDU cache. This port preserves that
  historical limitation: a cached PDU can remain stale after redaction until
  eviction/clear. It is not a claim of production-ready cache coherence.
- This snapshot has no outlier-PDU store, so the upstream outlier fallback in
  `get_pdu` has no counterpart here.
