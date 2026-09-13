# Step 166 — "Fix clippy warnings remove unused imports" (Conduit `7c4d74b`)

Source: [`timokoesters/conduit@7c4d74b`](https://github.com/timokoesters/conduit/commit/7c4d74b) (2021-01-05)

Upstream removes unused imports and fixes clippy warnings.

## What changed vs step 165

**Nothing in `src/` — lint cleanup only.**

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/166_7c4d74b_fix_clippy_remove_unused && ./build/tests
```
