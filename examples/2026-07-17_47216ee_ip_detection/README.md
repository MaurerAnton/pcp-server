# 2026-tail — "feat: make IP address detection method configurable" (Conduit `47216ee`)

Source: [`timokoesters/conduit@47216ee`](https://github.com/timokoesters/conduit/commit/47216ee8dbf5723c76be208e29ecf09cd25b0d50) (2026-07-17)

## Status: DONE — WELL_KNOWN overrides (pre-existing) + configurable IP detection (this change)

| Behavior | Example evidence | Upstream evidence |
|---|---|---|
| Detection mode + header name configurable, default `Header("X-Forwarded-For")` | `src/data.hpp` (`IpDetection`, default members), `src/data.cpp` (setters), `src/main.cpp` (`--ip-detection` / `CONDUIT_IP_DETECTION` parse) | `47216ee:conduit-config/src/lib.rs`: `IpAddrDetection::{SocketAddress, Header}`, `Default = Header("X-Forwarded-For")` |
| First comma-separated entry, no trim, must parse as IP literal | `src/data.cpp` (`Data::client_ip` + `is_ip_literal` via `inet_pton`) | `47216ee:conduit/src/api/ruma_wrapper/axum.rs`: `split_once(',')` → first part → `IpAddr::from_str(ip).ok()` |
| Rate-limit buckets keyed by detected IP, not raw socket peer | `src/main.cpp` (pre-routing handler bucket key) | Same `axum.rs` hunk (`sender_ip_address`, consumed by rate limiting); docs: "currently used for rate limiting" |

The C++ startup equivalent is `--ip-detection socket_address|header|header:<name>`
(pre-validated before the database opens, so usage errors exit 1 instead of
aborting in static destruction). `CONDUIT_IP_DETECTION` env is accepted; CLI
wins. This mirrors the snapshot's existing `WELL_KNOWN_*` env/setter config
style (there is no TOML layer in this base).

Deviation (documented): upstream propagates `None` when detection yields
nothing (missing/unparseable header); the C++ rate limiter needs a key, so
`client_ip` falls back to the socket peer, keeping limits enforced rather
than keyed on empty.

## Verification (2026-09-18)

Configure + `-j1` build (RAM-gated, 2,451,708 KiB) with zero errors. No
source files were edited during the final build.

- `./build/tests`: **21 PASS checks, ALL TESTS PASSED**. Includes
  registration UIAA/login and published-key signature checks, plus
  forked-child `Data` unit checks: header default, first-entry wins,
  missing/unparseable/leading-space fallback (the no-trim quirk matches
  upstream), IPv6, empty-name rejection, socket mode, custom header
  (`src/test.cpp:238–294`).
- `python3 test_ip_detection_cli.py`: **9 PASS checks, ALL CLI CHECKS
  PASSED**. Missing/malformed/empty values exit 1; default, socket,
  socket_address, header, custom-header, and env-var startups all serve.
- `python3 test_ip_detection_behavior.py`: **3 PASS checks, ALL BEHAVIOR
  CHECKS PASSED**. With `CONDUIT_RATE_LIMIT_TEST=3`: same-socket logins
  share a bucket (403×3 then 429); distinct `X-Forwarded-For` values get
  distinct buckets (no 429); `--ip-detection socket` ignores the header
  (429 again). This proves the rate limiter actually consumes the detection.
- Test port 18099 checked free before running the C++ suite.
- Logs: `/tmp/opencode/47216ee-{configure,build,tests2,cli}.log`.
- Scoped `git diff --check` passes. Unrelated examples untouched.

Reproduce with:

```sh
cmake -S . -B build -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache \
  -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF
```

Then build **in the background** under the root `AGENTS.md` RAM thresholds,
check port 18099, and run `./build/tests`,
`python3 test_ip_detection_cli.py`, and
`python3 test_ip_detection_behavior.py`. The harnesses start their own
servers; do not start one first.

## Inherited C++ repairs needed to verify this snapshot

- Restored the registration test's 401 challenge + `m.login.dummy`
  completion instead of expecting pre-UIAA direct registration (the server
  already implemented UIAA).
- Two defects the new checks exposed and fixed: (1) the forked unit child
  held its `Data` in a scoped local, so it still ran the multi-CF RocksDB
  close before `_exit` and aborted — the child now intentionally leaks the
  heap `Data`; (2) invalid `--ip-detection` values returned after `static
  Data` construction, aborting in static destruction (exit -6) — the mode is
  now validated before the database opens, exiting cleanly with 1.

## Known limitations / separate follow-ups

- Existing static `Context` lambda-capture warnings remain.
- `CONDUIT_RATE_LIMIT_TEST` (test-only burst override) predates this change
  and is used here only as a deterministic behavioral probe.
