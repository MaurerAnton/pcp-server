# Step 171 — "Convert uses of Box<ServerName> to a ref" (Conduit `2ac3ffb`)

Source: [`timokoesters/conduit@2ac3ffb`](https://github.com/timokoesters/conduit/commit/2ac3ffb) (2021-01-14)

Upstream converts `Box<ServerName>` uses to references.

## What changed vs step 170

**Nothing in `src/` — Rust ownership refactor.** The port passes
`std::string`/`const std::string&` throughout; no equivalent change.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/171_2ac3ffb_convert_box_servername && ./build/tests
```
