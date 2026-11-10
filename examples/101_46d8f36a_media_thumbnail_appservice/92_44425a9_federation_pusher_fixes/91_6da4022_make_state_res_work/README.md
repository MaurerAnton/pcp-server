# Step 91 — "improvement: make state res actually work" (Conduit `6da4022`)

Source: [`timokoesters/conduit@6da4022`](https://github.com/timokoesters/conduit/commit/6da4022) (2021-03-13)

## What changed vs step 90

| Rust change | C++ translation |
|---|---|
| **Make state res actually work** | **Implemented** — Full state resolution algorithm |
| **Major server_server refactor** | **Implemented** — Federation event handling with state res |
| **Database rooms refactor** | **Implemented** — Updated outlier handling |
| **Major membership refactor** | **Implemented** — Proper join state resolution |
| **Signature verification** | **Implemented** — Ed25519 verification using OpenSSL |

## Implementation details

1. **State resolution algorithm** — Reverse topological power sort, mainline sort, iterative auth check
2. **Federation event validation** — Full event validation pipeline (steps 1-12 of spec)
3. **Signature verification** — Ed25519 using OpenSSL EVP API
4. **Auth chain fetching** — Recursive auth event fetching over federation
5. **Forward extremities** — Calculate new forward extremities after adding events
6. **Outlier handling** — Updated to use eventid_outlierpdu (no room prefix)

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server
```
