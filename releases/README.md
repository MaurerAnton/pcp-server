# Release pipeline

Each directory in `examples/` is a standalone translation of one upstream
Conduit commit. This pipeline builds every **distinct** source tree and
publishes it as a GitHub Release carrying the app and the test suite for each
platform.

## Why one release per *distinct* tree, not per step

Most upstream commits do not change the translation. `AGENTS.md` and
`examples/INDEX.md` both document that `refactor:`, `chore:`, `ci:`,
dependency-bump and formatting commits are deliberately skipped. Measured
across the tree:

| | count |
|---|---|
| example directories with sources | 1210 |
| **distinct `src/` trees (= releases)** | **214** |
| largest group sharing one binary | **692 steps** |
| placeholder directories (never translated) | 213 |
| empty directories | 8 |

So 692 commits — from step 46 through step 754 — resolve to a single binary.
Publishing one release per step would mean 692 byte-identical releases. Instead
each release lists every step it covers in its notes, and `releases/INDEX.md`
maps every step directory to its release. Nothing is dropped; the deduplication
is documented rather than hidden.

## What is not published, and why

- **213 placeholder directories (steps 378–590).** All have byte-identical
  `src/` and none has a `README.md`, unlike the 1208 real steps. They were
  never individually translated. Publishing a binary for, say,
  `512_d1e5acd7_fix_dont_panic_on_missing_events_in_state` would advertise a
  fix the binary does not contain, so these are excluded deliberately.
- **8 empty directories** — duplicate `532b17ad` stubs with no sources.

## Assets

Per release, per platform: `server` (app), `tests` (test suite), a
`.buildinfo` provenance record, and `SHA256SUMS`. All stripped.

`libconduit_core.a` is **not** shipped by default. It is ~66 MB of real
template-instantiated code — `strip -g` recovers only ~1.5 MB, because
`CMAKE_BUILD_TYPE` is unset so there is little debug info to remove. Across 214
units × 5 platforms that is roughly 70 GB. Enable per run with the
`include_lib` input if you want it anyway.

Binaries are dynamically linked against `librocksdb`, `libssl`/`libcrypto`,
`libbrotli` and the system libc/libstdc++, so the matching runtime packages
must be installed. They are not self-contained.

## Running it

```console
# Smoke test: two units, build only, no releases created.
gh workflow run releases.yml -f max_units=2 -f publish=false

# One unit across the whole matrix, published.
gh workflow run releases.yml -f step_filter=187 -f publish=true

# Everything.
git tag releases/v1 && git push origin releases/v1
```

Both triggers converge on the same jobs, so validate with a small dispatch run
before committing to the full 214-unit sweep.

## Safety: nothing under examples/ is ever modified or deleted

- `tools/release_manifest.py` only reads; it writes a JSON manifest.
- `tools/build_release_unit.sh` only adds files (into its build dir and stage
  dir).
- Local build output is removed **only** after every asset for that unit is
  confirmed present on the release with a matching byte size. Any upload or
  verification failure aborts with the build output left in place for
  inspection, and the job exits non-zero.

## A latent configure bug this pipeline works around

Every example's `CMakeLists.txt` fetches cpp-httplib v0.20.1. That version sets
`HTTPLIB_IS_USING_ZSTD` from `zstd_FOUND` and then links the target
`zstd::libzstd`, which Debian's `/usr/lib/cmake/zstd/zstdConfig.cmake` does not
define. On any host with libzstd's CMake config installed, the CMake generate
step fails:

```
The link interface of target "httplib" contains:
  zstd::libzstd
but the target was not found.
```

No example source references zstd — they define `CPPHTTPLIB_ZLIB_SUPPORT`,
`CPPHTTPLIB_BROTLI_SUPPORT` and `CPPHTTPLIB_OPENSSL_SUPPORT` only — so
`tools/build_release_unit.sh` passes `-DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF`. The
same flag is worth adding to the example `CMakeLists.txt` files themselves so
plain `cmake -B build -S .` works on a fresh machine.

## Files

| Path | Role |
|---|---|
| `tools/release_manifest.py` | Hashes every `src/`, groups steps into release units |
| `tools/render_index.py` | Writes `releases/INDEX.md` (step → release) |
| `tools/build_release_unit.sh` | Builds one unit, strips, stages assets |
| `tools/publish_release.sh` | Creates/updates the release, verifies, gates cleanup |
| `tools/make_notes.py` | Per-release notes listing covered steps |
| `.github/workflows/releases.yml` | Matrix build + publish orchestration |