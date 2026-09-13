# Step 165 — "Step 5 in /send just fetches state from incoming server" (Conduit `0ee239c`)

Source: [`timokoesters/conduit@0ee239c`](https://github.com/timokoesters/conduit/commit/0ee239c) (2021-01-03)

The 2020 state-resolution series is translated as a standalone module
(`src/state_res.{hpp,cpp}`) and its production integration is covered by the
later full implementation (step 83 `d71d94a_msc4297_state_res_v2` and the
port's `server_server.cpp` verification/state paths).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/165_0ee239c_step5_state_fetch && ./build/tests
```
