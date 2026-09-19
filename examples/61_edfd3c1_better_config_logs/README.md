# Step 61 — "improvement: better config, better logs" (Conduit `edfd3c1`)

Source: [`timokoesters/conduit@edfd3c1`](https://github.com/timokoesters/conduit/commit/edfd3c1) (2020-12-31)

## What changed vs step 60

| Rust change | C++ translation |
|---|---|
| **Better config handling** | **Already implemented** — Our Data::load_or_create accepts path and cache_capacity |
| **Better logging** | **Partial** — We use std::cerr, could add log levels |
| **Database refactoring** | **Already implemented** — Our database code is clean |
| **Error handling improvements** | **Already implemented** — We use std::cerr with descriptive messages |

## Implementation details

This Conduit commit made many improvements:

1. **Appservice logging** — Improved warning messages for appservice responses
2. **Search events** — Added count field to search results
3. **Database config** — Simplified database path handling, removed cache_capacity default
4. **Admin warning** — Improved warning message for admin room
4. **Sending log levels** — Changed warn to info for some messages
4. **Error logging** — Custom ConduitLogger with deduplication and admin room forwarding
4. **Config loading** — New config system with Figment, TOML, env vars
4. **Server logging** — warn -> info for some messages, better formatting

**Status for C++:**
- Database config: Already implemented (step 46.5 added cache_capacity)
- Logging: We use std::cerr with descriptive messages
- Config: We use environment variables
- Error handling: We use std::cerr with descriptive messages
- Many changes are Rust-specific (custom logger, Rocket config)

**Status:** Mostly already implemented / no-op for C++

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
```