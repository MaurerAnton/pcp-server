# Step 204 — Handle configuration and database startup errors

Upstream: [`51245d34f172f9025699e8d9653be62625872a49`](https://github.com/timokoesters/conduit/commit/51245d34f172f9025699e8d9653be62625872a49).

**Status: DONE (verified 2026-09-17).** Build succeeded (RAM-gated `-j1`,
`/tmp/opencode/204-rebuild-seed2.log`), the startup suite passed all 12 checks
(`/tmp/opencode/204-startup-final.log`), and the example's end-to-end suite
passed (`/tmp/opencode/204-full-tests4.log`). This is an inherited scaffold,
not a verified cumulative implementation of every earlier step; verification
covers only the behaviors tested below.


## What changed vs the inherited scaffold

| Behavior | Example evidence | Upstream evidence |
|---|---|---|
| Invalid startup configuration prints a diagnostic and returns 1 | `src/main.cpp:681` (argument validation and exception boundary) | `51245d34:src/main.rs`, configuration extraction error branch |
| Database initialization failures print context and return 1 | `src/main.cpp:705` (database initialization exception boundary; ownership moved to a `unique_ptr` at `src/main.cpp:700` so the error path returns before the server starts) | `51245d34:src/main.rs`, `Database::load_or_create` error branch |
| Create missing database directories; explain creation failures | `src/sled.cpp:97–105` (`Db::open` uses the `std::error_code` overload and throws a descriptive `std::runtime_error`) | `51245d34:src/database.rs`, `create_dir_all` error mapping |

The C++ example uses CLI flags rather than Rust's configuration deserializer.
Strict `--port` validation, missing-value errors, and unknown-option errors are
its counterpart. No configuration-file parser was invented for this step.

### Inherited defects repaired while making this example buildable

- `src/appservice_server.cpp` was excluded from `conduit_core`
  (`CMakeLists.txt:67`), so the server failed to link
  (`AppserviceManager` symbols undefined). Including it surfaced four more
  defects, all fixed: duplicate `generate_token()` definitions, a duplicate
  `response` local in `handle_transaction`, a stray heredoc `EOF` marker after
  the closing namespace, and a non-`mutable` mutex locked from a `const`
  method (`src/appservice_server.hpp:54`).
- The registration test predated UIAA and expected register to succeed without
  an `auth` stage; the server (matching upstream) returns 401 + flows first.
  `src/test.cpp` now completes the `m.login.dummy` stage, mirroring upstream's
  `register_login` test.
- The keypair loader stored a 43+ byte "versioned" blob
  (`random_string(8) + 0xff + …` — the separator landed at index 8, not 1, and
  `random_string` is alphanumeric-only), so `Ed25519Key` (32-byte seeds only)
  never initialized and every signature was empty. `utils::generate_keypair()`
  (`src/utils.cpp`) now returns `crypto::ed25519_generate_seed()` (32 CSPRNG
  bytes) and `load_or_generate_keypair` (`src/data.cpp:27`) strips any legacy
  prefix before use — the same repair documented for step 175.

A separate inherited syntax defect was repaired: the account-deactivation
handler was missing its `svr.Post` registration. No whitespace workaround is
needed for C++ lambda closing tokens.

## Verification

Configure with the shared dependency cache:

```sh
cmake -S . -B build -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF
```

Follow the repository RAM thresholds and background-build requirements before
`cmake --build build -jN`; never exceed three jobs.

```sh
python3 test_startup.py ./build/server
./build/tests
```

`test_startup.py` launches the exact supplied server binary and checks malformed
ports, missing option values, unknown options, an empty database path, directory
creation failures, successful nested-directory creation, and failure to open an
already locked database. Failure cases must exit normally with status 1 and a
diagnostic, not abort. It owns and reaps its child server and removes its temporary
database. The older `./build/tests` harness uses port 18099; check for stray
servers before running it.
