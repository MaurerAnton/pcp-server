# Step 173 — "Use the auth_events for step 6, WIP forward_extremity_ids fn" (Conduit `96dc6be`)

Source: [`timokoesters/conduit@96dc6be`](https://github.com/timokoesters/conduit/commit/96dc6be) (2021-01-15)

The 2020 state-resolution series is translated as a standalone module
(`src/state_res.{hpp,cpp}`) and its production integration is covered by the
later full implementation (step 83 `d71d94a_msc4297_state_res_v2` and the
port's `server_server.cpp` verification/state paths).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/173_96dc6be_use_auth_events_step6 && ./build/tests
```
