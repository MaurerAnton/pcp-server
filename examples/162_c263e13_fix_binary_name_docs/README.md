# Step 162 — "fix: update binary file name in docs for consistency" (Conduit `c263e13`)

Source: [`timokoesters/conduit@c263e13`](https://github.com/timokoesters/conduit/commit/c263e13) (2021-01-11)

Upstream fixes the binary name in `DEPLOY.md` (docs only).

## What changed vs step 161

**Nothing in `src/` — documentation only.**

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/conduit162b && ./build/tests
```
