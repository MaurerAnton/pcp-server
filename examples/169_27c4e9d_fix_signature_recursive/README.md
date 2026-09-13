# Step 169 — "Fix signature/hash checks, fetch recursive auth events" (Conduit `27c4e9d`)

Source: [`timokoesters/conduit@27c4e9d`](https://github.com/timokoesters/conduit/commit/27c4e9d) (2021-01-12)

Upstream fixes signature/hash checks and fetches recursive auth
events during incoming-PDU handling (part of the 2020 state-resolution
series).

## What changed vs step 168

**Covered by the port's design.** The port's request-level X-Matrix
verification (`federation::verify_federation_request`) fetches and persists
remote signing keys, and its `get_auth_chain` walks auth events from the
store. The full incoming-PDU signature pipeline is part of the state-res
series tracked at `163_690c066` / step 83.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/169_27c4e9d_fix_signature_recursive && ./build/tests
```
