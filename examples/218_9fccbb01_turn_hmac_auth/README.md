# Step 218 — "Implement TURN server authentication with hmac" (Conduit `9fccbb01`)

Source: [`timokoesters/conduit@9fccbb01`](https://github.com/timokoesters/conduit/commit/9fccbb014a3297961fd169ce12363564e56afbc3) (2021-10-02)

## What changed vs step 217

| Rust change | C++ translation |
|---|---|
| `turn_secret` config (default `""`) | **Translated** — `Data::turn_secret` + `--turn-secret` (`src/main.cpp:683–693`) |
| With secret: username `"<expiry>:<sender>"`, password `base64(HMAC-SHA1(secret, username))`, expiry `now + ttl` | **Translated** — `src/main.cpp:803–818` via new `crypto::hmac_sha1` (OpenSSL) + `crypto::base64_standard` |
| Without secret: static username/password fallback | **Translated** — unchanged 217 path |

Upstream's `Cargo.toml`/`Cargo.lock` hunks (hmac/sha-1 crates) have no
counterpart: this base already links OpenSSL.

## Implementation details

1. **Secret config** — `--turn-secret` appends to startup state; empty
   (default) keeps the static credentials.
2. **Credentials** — expiry in whole unix seconds, `username =
   "<expiry>:<sender>"`, `password = base64std(HMAC-SHA1(secret,
   username))`, matching upstream's `base64::STANDARD` exactly (padding
   kept, unlike the base64url helpers elsewhere here).
3. **uris/ttl** — unchanged from step 217.

## Verification (2026-09-18)

Fresh configure + `-j1` build from an empty `build/` dir (RAM-gated,
2,273,368 KiB) with zero errors. No source files were edited during the
build.

- `./build/tests`: **ALL TESTS PASSED** (inherited 217 suite intact).
- `python3 test_turn_server.py`: **5 PASS checks, ALL TURN CHECKS PASSED**.
  Default empty config, configured statics, and — with `--turn-secret` —
  username shape `<expiry>:<user>`, expiry within ±30 s of `now + ttl`,
  and password equal to an **independent Python recomputation**
  (`hmac.new(secret, username, sha1)` + `base64.b64encode`); invalid
  `--turn-ttl` still exits 1. Isolated databases and ports.
- Test port 18099 checked free before running the C++ suite.
- Logs: `/tmp/opencode/218-{configure,build,tests,turn}.log`.
- Scoped `git diff --check` passes (new dir + one table row).

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
$ python3 test_turn_server.py
```
