# Step 167 — "Remove StateStore trait from state-res collect events needed" (Conduit `8a03588`)

Source: [`timokoesters/conduit@8a03588`](https://github.com/timokoesters/conduit/commit/8a03588) (2021-01-06)

The 2020 state-resolution series is translated as a standalone module
(`src/state_res.{hpp,cpp}`) and its production integration is covered by the
later full implementation (step 83 `d71d94a_msc4297_state_res_v2` and the
port's `server_server.cpp` verification/state paths).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/167_8a03588_remove_statestore_trait && ./build/tests
```
