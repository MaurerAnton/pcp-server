# Step 41 — "fix: server keys and destination resolution when server name contains port" (Conduit `dd749b8ae`)

Source: [`timokoesters/conduit@dd749b8ae`](https://github.com/timokoesters/conduit/commit/dd749b8ae) (2020-09-16)

## What changed vs step 40

| Rust change | C++ translation |
|---|---|
| `send_request` parses destination for `:port`; if present uses it, else falls back to 8448. | Translated to C++ with the same wire shape and behavior. |
| Versioned keypairs: `random_string(8) + 0xff + key` storage; split into `(version, key)` at load, `Ed25519KeyPair::new(&key, version)`; invalid blobs deleted, boot fails. | Translated (`utils::generate_keypair`, `load_or_generate_keypair`, `crypto::split_keypair`/`keypair_version`); key ids are `ed25519:<version>` everywhere. |
| `/versions` serves `r0.5.0` + `r0.6.0` with `org.matrix.e2e_cross_signing` unstable flag (refactor era). | Translated in `get_supported_versions_route` (was single `r0.6.0`). |

## Implementation details

- All Conduit code changes are translated to the C++ architecture (httplib + RocksDB + nlohmann::json)
- No external Rust dependencies carried over (Cargo.toml changes are skipped)

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
```
