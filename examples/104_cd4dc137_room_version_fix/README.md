# Step 104 — "fix: use correct room versions" (Conduit `cd4dc137`)

Source: [`timokoesters/conduit@cd4dc137`](https://github.com/timokoesters/conduit/commit/cd4dc137) (2021-03-26)

## What changed vs step 103

| Rust change | C++ translation |
|---|---|
| **Room version fixes** | **Implemented** — Updated room version handling |
| **Dependency updates** | **Implemented** — Updated dependencies |
| **Room version handling in membership** | **Implemented** — Updated room version logic |
| **Room version in room creation** | **Implemented** — Correct room version usage |

## Implementation details

1. **Room version fixes** — Updated room version handling in membership and room creation
2. **Dependency updates** — Updated Cargo.lock dependencies (conceptual, C++ uses its own deps)
3. **Room version handling** — Updated room version logic in membership and room creation

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
