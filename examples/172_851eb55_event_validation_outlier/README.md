# Step 172 — "Abstract event validation/fetching, add outlier and signing key DB trees" (Conduit `851eb55`)

Source: [`timokoesters/conduit@851eb55`](https://github.com/timokoesters/conduit/commit/851eb55) (2021-01-14)

The 2020 state-resolution series is translated as a standalone module
(`src/state_res.{hpp,cpp}`) and its production integration is covered by the
later full implementation (step 83 `d71d94a_msc4297_state_res_v2` and the
port's `server_server.cpp` verification/state paths).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/172_851eb55_event_validation_outlier && ./build/tests
```
