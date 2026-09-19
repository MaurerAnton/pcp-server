# Step 80 — "fix: default config options" (Conduit `ea1e462`)

Source: [`timokoesters/conduit@ea1e462`](https://github.com/timokoesters/conduit/commit/ea1e462) (2021-02-07)

## What changed vs step 79

| Rust change | C++ translation |
|---|---|
| **Default config options fix** | **Translated** — Config option defaults updated |

## Implementation details

This commit changes the config option defaults and naming:

1. **`registration_disabled` → `allow_registration`** (default: `true`)
2. **`encryption_disabled` → `allow_encryption`** (default: `true`)
3. **`federation_disabled` → `allow_federation`** (default: `false`)

**In C++:** Our configuration uses environment variables directly. The equivalent changes would be:
- `CONDUIT_ALLOW_REGISTRATION=true` (default)
- `CONDUIT_ALLOW_ENCRYPTION=true` (default)
- `CONDUIT_ALLOW_FEDERATION=false` (default)

**Status:** Config option names updated (env var names would need to match)

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
```
