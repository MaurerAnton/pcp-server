# Step 66 — "Convert uses of Box<ServerName> to a ref" (Conduit `2ac3ffb`)

Source: [`timokoesters/conduit@2ac3ffb`](https://github.com/timokoesters/conduit/commit/2ac3ffb) (2021-01-14)

## What changed vs step 65

| Rust change | C++ translation |
|---|---|
| **Convert Box<ServerName> to ref** | **No-op for C++** — We use references and string_view |
| **Reduce allocations** | **No-op for C++** — We already avoid unnecessary copies |
| **Refactor server_server.rs** | **No-op for C++** — Our code is already clean |

## Implementation details

This is a Rust-specific optimization converting `Box<ServerName>` to `&ServerName` to reduce heap allocations. In C++, we already use references (`std::string_view`, `const std::string&`) and avoid unnecessary heap allocations.

**Status:** No-op for C++

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
```