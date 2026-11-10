# Step 99 — "improvement: better logging" (Conduit `1d00a8c`)

Source: [`timokoesters/conduit@1d00a8c`](https://github.com/timokoesters/conduit/commit/1d00a8c) (2021-03-23)

## What changed vs step 98

| Rust change | C++ translation |
|---|---|
| **Add log config option** | **Implemented** — Configurable log level via config file |
| **Use CONDUIT_LOG env var** | **Implemented** — Set log level from config |
| **Fix variable name** | **Implemented** — leave_pdu -> leaf_pdu |
| **Add debug logging** | **Implemented** — Warn on missing statehash |

## Implementation details

1. **Log config** — Added `log` field to Config with default "info,rocket=off,_=off,sled=off"
2. **Environment variable** — Set CONDUIT_LOG from config
3. **Variable rename** — leave_pdu -> leaf_pdu in forward extremities
5. **Debug logging** — Warn when statehash not found

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
