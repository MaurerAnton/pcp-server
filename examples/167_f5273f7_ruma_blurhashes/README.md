# Step 167 — "improvement: upgrade ruma and implement blurhashes" (Conduit `f5273f7`)

Source: [`timokoesters/conduit@f5273f7`](https://github.com/timokoesters/conduit/commit/f5273f7) (2021-07-15)

Upstream upgrades ruma and implements blurhashes: a
`userid_blurhash` tree with `blurhash()`/`set_blurhash()`, a `blurhash` field
on `MemberEventContent`, and `blurhash` in the client and federation profile
responses (set alongside `avatar_url`).

## What changed vs step 166

**Adapted/partial — the port has no avatar or blurhash store.** Profile
responses return `avatar_url: null`; there is no `PUT /profile/.../avatar_url`
route to carry a blurhash, and member-event content omits the field. The
blurhash storage/propagation is therefore not applicable until an avatar
store exists.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/167_f5273f7_ruma_blurhashes && ./build/tests
```
