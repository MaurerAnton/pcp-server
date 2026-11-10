# Step 95 — "fix: join appservice room with alias" (Conduit `a0fa0ee`)

Source: [`timokoesters/conduit@a0fa0ee`](https://github.com/timokoesters/conduit/commit/a0fa0ee) (2021-03-18)

## What changed vs step 94

| Rust change | C++ translation |
|---|---|
| **Fix appservice alias regex handling** | **Implemented** — Support multiple regex patterns in appservice registration |
| **Fix appservice room alias matching** | **Implemented** — Updated alias matching logic in rooms.rs |

## Implementation details

1. **Appservice alias regex** — Changed from single regex to sequence of regexes to support multiple alias patterns in appservice registration
2. **Appservice room alias matching** — Updated matching logic to iterate over multiple regex patterns

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
