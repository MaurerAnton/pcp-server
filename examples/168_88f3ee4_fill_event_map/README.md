# Step 168 — "Fill event_map with all events that will be needed for resolution" (Conduit `88f3ee4`)

Source: [`timokoesters/conduit@88f3ee4`](https://github.com/timokoesters/conduit/commit/88f3ee4) (2021-01-06)

The 2020 state-resolution series is translated as a standalone module
(`src/state_res.{hpp,cpp}`) and its production integration is covered by the
later full implementation (step 83 `d71d94a_msc4297_state_res_v2` and the
port's `server_server.cpp` verification/state paths).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/168_88f3ee4_fill_event_map && ./build/tests
```
