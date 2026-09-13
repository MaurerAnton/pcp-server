# Step 170 — "State resolution outline for /send" (Conduit `7c4e116`)

Source: [`timokoesters/conduit@7c4e116`](https://github.com/timokoesters/conduit/commit/7c4e116) (2020-12-22)

The 2020 state-resolution series is translated as a standalone module
(`src/state_res.{hpp,cpp}`) and its production integration is covered by the
later full implementation (step 83 `d71d94a_msc4297_state_res_v2` and the
port's `server_server.cpp` verification/state paths).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/170_7c4e116_state_res_outline_2 && ./build/tests
```
