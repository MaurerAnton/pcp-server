# Step 159 — "Return proper error in case of invalid UTF-8 in json_body" (Conduit `699f776`)

Source: [`timokoesters/conduit@699f776`](https://github.com/timokoesters/conduit/commit/699f776) (2021-07-11)

## What changed vs step 158

| Rust change | C++ translation |
|---|---|
| **`body.json_body` None check in UIAA routes** (`register`, `change_password`, `deactivate`, device deletion, signing-key upload) | **Implemented** — invalid JSON/UTF-8 bodies now return `400 M_NOT_JSON {"error":"Not json."}` instead of starting a UIAA session with an empty body (upstream `.expect("body is json")` panicked) |
| **`ErrorKind::NotJson`** | **Implemented** — new enum value + `errcode()` mapping `M_NOT_JSON` |
| **Device deletion / signing-key upload routes** | **Not applicable** — this port has no such routes yet |

## Implementation details

1. `src/ruma_wrapper.hpp` — `ErrorKind::NotJson`; `src/ruma_wrapper.cpp` — `errcode()` maps it to `M_NOT_JSON`.
2. `src/main.cpp` `/register` — track `body_is_json` from the non-throwing parse; when `auth` is absent and the body is invalid, return 400 before creating a session.
3. `src/main.cpp` `/account/password` and `/account/deactivate` — same `body_is_json` guard on their UIAA branches.
4. Folded scaffold fixes: missing `svr.Post` registration for `/account/deactivate`, `room_invite` return value, appservice link/mutex/duplicate-definition fixes.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/conduit159 &
$ TOKEN=... # register via UIAA
# invalid UTF-8 body -> 400 M_NOT_JSON
$ printf '\x80\x81\x82' | curl -s -X POST http://localhost:8000/_matrix/client/r0/account/password \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' --data-binary @- 
{"errcode":"M_NOT_JSON","error":"Not json."}
# valid empty body -> 401 UIAA flows
$ curl -s -X POST http://localhost:8000/_matrix/client/r0/account/password \
    -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{}'
{"completed":[],"flows":[{"stages":["m.login.password"]}],"params":{}}
```
