# Step 175 — "improvement: respect logout_devices param on password change" (Conduit `ebb38cd`)

Source: [`timokoesters/conduit@ebb38cd`](https://github.com/timokoesters/conduit/commit/ebb38cd) (2021-01)

## What changed vs step 174

| Rust change | C++ translation |
|---|---|
| Improvement: respect `logout_devices` param on password change. When user changes password, optionally log out all other devices. | **Implemented** — `POST /_matrix/client/r0/account/password` now accepts optional `logout_devices` and preserves Matrix's default-`true` behavior. |

## Implementation details

- Parses `logout_devices` only when present: explicit `false` leaves other devices signed in, while omitted and explicit `true` remove every device except the request's current device.
- Rejects a present but non-boolean `logout_devices` with `400 M_INVALID_PARAM`, matching request-deserialization behavior.
- No external Rust dependencies carried over (Cargo.toml changes are skipped)

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build
$ ./build/tests
```
