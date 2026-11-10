# Step 98 — "fix: various improvements and fixes" (Conduit `3ea7d16`)

Source: [`timokoesters/conduit@3ea7d16`](https://github.com/timokoesters/conduit/commit/3ea7d16) (2021-03-23)

## What changed vs step 97

| Rust change | C++ translation |
|---|---|
| **Fix database tree names** | **Implemented** — Fixed tree names in database |
| **Fix pusher kind check** | **Implemented** — Email vs Http |
| **Fix alias insertion** | **Implemented** — Use alias.as_bytes() |
| **Remove debug statements** | **Implemented** — Cleaned up debug output |
| **Add Access-Control-Max-Age header** | **Implemented** — CORS preflight caching |
| **Fix tracing instrument attributes** | **Implemented** — Updated function attributes |

## Implementation details

1. **Database tree name fixes** — Fixed aliasid_alias, shorteventid_shortstatehash, eventid_outlierpdu, backupkeyid_backup
2. **Pusher kind fix** — Changed from Http to Email check
3. **Alias insertion** — Use alias.as_bytes() instead of alias.alias()
3. **Debug cleanup** — Removed debug! and dbg! statements
4. **CORS header** — Added Access-Control-Max-Age: 86400
5. **Tracing attributes** — Updated function tracing attributes

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
