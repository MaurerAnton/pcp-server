# Step 161 — "Speed up release builds" (Conduit `0080932`)

Source: [`timokoesters/conduit@0080932`](https://github.com/timokoesters/conduit/commit/0080932) (2021-07-12)

Upstream sets `CARGO_INCREMENTAL=true` and
`CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16` in `.gitlab-ci.yml` to cache
partial release builds. There is no C++ equivalent to translate: the port
builds with CMake + make, whose object-file caching is already incremental,
and `-j` parallelism is governed by the RAM rules in `AGENTS.md`.

## What changed vs step 160

**Nothing in `src/` — build/CI configuration only.**

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/conduit161a && ./build/tests
```
