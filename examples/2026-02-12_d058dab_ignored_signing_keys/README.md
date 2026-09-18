# 2026-tail — "feat: add option to ignore specific server signing keys" (Conduit `d058dab`)

Source: [`timokoesters/conduit@d058dab`](https://github.com/timokoesters/conduit/commit/d058dab7aa5e9e41ef7cbab14f6ef030486f3ca8) (2026-02-12)

## Status: DONE — config surface + key predicate (enforcement scoped, see below)

| Behavior | Example evidence | Upstream evidence |
|---|---|---|
| `ignored_keys` defaults to the compromised ESS key | `src/data.hpp` (member default), `src/data.cpp:97–99` (`kDefaultIgnoredSigningKey`, byte-identical to upstream) | `d058dab:src/config/mod.rs`: `default_ignored_keys()` (GHSA-qwcj-h6m8-vp6q) |
| List manageable at startup: repeatable flag appends, clear flag empties | `src/data.cpp` (`set_ignored_keys`/`clear_ignored_keys`/`add_ignored_key`), `src/main.cpp` (`--ignored-signing-key` / `--no-ignored-signing-keys`) | `d058dab:src/config/mod.rs`: `ignored_keys: Vec<VerifyKey>` config field (+ docs row) |
| Membership predicate mirrors the filter closure | `src/data.cpp` (`Data::is_key_ignored`) | `d058dab:src/service/globals/mod.rs`: `filter_ignored_keys = !ignored_keys.contains(key)` |
| Only well-formed base64 enters the list | `src/data.cpp` (`Data::is_valid_signing_key`, shared by startup parsing and add) | `d058dab`: `VerifyKey` deserializes via ruma `Base64` (rejects malformed input) |

Validation happens BEFORE the database opens, so usage errors exit 1
instead of aborting in static destruction (lesson learned implementing
47216ee in this repo).

Explicit scope limit: upstream enforces the list inside
`filter_keys_single_server` / `filter_keys_server_map`
(`src/service/globals/mod.rs`) and `filter_required_signing_keys`
(`src/service/rooms/event_handler/mod.rs`). This base never verifies remote
server keys — `ed25519_verify` is only exercised client-side in tests — so
the enforcement half has no hook point yet. The config surface and predicate
are implemented and tested; binding them into verification awaits a remote
key-verification path. This matches how step 186 scoped its `todo!()`
sending half.

## Verification (2026-09-18)

Configure + `-j1` build (RAM-gated, 2,421,832 KiB) with zero errors
(only the pre-existing static-`Context` capture warnings). No source files
were edited during the final build.

- `./build/tests`: **18 PASS checks, ALL TESTS PASSED**. Includes
  registration UIAA/login and published-key signature checks, plus
  forked-child `Data` unit checks: ESS default present and ignored, unknown
  key accepted, add grows the list, duplicate add idempotent, empty /
  malformed / oversize rejected, clear empties, replace sets the exact list
  (`src/test.cpp`).
- `python3 test_ignored_keys_cli.py`: **7 PASS checks, ALL CLI CHECKS
  PASSED**. Missing/empty/malformed/oversize values exit 1 with the flag
  named on stderr; default, append, and clear startups all serve.
- Test port 18099 checked free before running the C++ suite.
- Logs: `/tmp/opencode/d058dab-{configure,build,tests,cli}.log`.
- Scoped `git diff --check` passes. Unrelated examples untouched.

Reproduce with:

```sh
cmake -S . -B build -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache \
  -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF
```

Then build **in the background** under the root `AGENTS.md` RAM thresholds,
check port 18099, and run `./build/tests` plus
`python3 test_ignored_keys_cli.py`. The harnesses start their own servers;
do not start one first.

## Inherited C++ repairs needed to verify this snapshot

- Restored the registration test's 401 challenge + `m.login.dummy`
  completion instead of expecting pre-UIAA direct registration (the server
  already implemented UIAA). No other inherited defects were present:
  keypair seed, appservice link, and deactivate route were already healthy
  in this snapshot.

## Known limitations / separate follow-ups

- Enforcement binding pending (see scope limit above).
- Existing static `Context` lambda-capture warnings remain.
