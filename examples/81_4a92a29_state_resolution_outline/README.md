# Step 81 — "State resolution outline for /send" (Conduit `4a92a29`)

Source: [`timokoesters/conduit@4a92a29`](https://github.com/timokoesters/conduit/commit/4a92a29) (2021-02-09)

## What changed vs step 80

| Rust change | C++ translation |
|---|---|
| **State resolution outline for /send** | **Requires full state resolution** — Not yet implemented |
| **Major server_server refactor** | **Requires state resolution infrastructure** — Not yet implemented |

## Implementation details

This is another state resolution commit for the federation `/send` endpoint:

1. **Adds `PrevEvents` enum** — Handles sequential vs forked previous events
2. **State resolution integration** — Uses `state_res::StateMap` and `StateResolution::resolve`
3. **Auth checks** — Multiple auth checks at different stages (auth events, state at event, state at forks, current state)
4. **Forward extremities** — Finds forward extremities for state resolution
5. **Auth checks** — Multiple auth checks at different stages (auth events, state at event, state at forks, current state)
6. **Soft fail handling** — Events that fail auth checks are soft-failed

**Status:** Requires full state resolution infrastructure (state_res crate equivalent) which is not yet implemented in C++. Our federation `/send` handler only has basic PDU storage.

**Note:** This is a major federation feature that requires the state resolution infrastructure from step 93 (short ID system) and step 57 (state resolution basics).

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
```
