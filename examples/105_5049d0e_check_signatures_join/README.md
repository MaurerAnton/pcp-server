# Step 105 — "improvement: check signatures on join" (Conduit `5049d0e`)

Source: [`timokoesters/conduit@5049d0e`](https://github.com/timokoesters/conduit/commit/5049d0e) (2021-04-13)

## What changed vs step 104

| Rust change | C++ translation |
|---|---|
| **Check signatures on join** | **Requires signature verification infrastructure** |
| **Major membership refactor** | **Partial** — Join logic exists but signature verification missing |

## Implementation details

This commit adds signature verification when joining rooms via federation:

1. **Signature verification** — Validates event signatures using `ruma::signatures::verify_event` and `fetch_required_signing_keys`
2. **Event ID validation** — Computes and verifies event IDs using reference hashes
3. **Public key fetching** — Fetches required signing keys from remote servers

**Status:** Requires signature verification infrastructure (not yet implemented in C++)

**Our current state:** Our federation join handler (step 29/31) handles basic join logic but doesn't verify signatures.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
```