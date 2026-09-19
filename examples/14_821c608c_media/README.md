# Step 14 — "feat: media" (Conduit `821c608c`)

Source: [`timokoesters/conduit@821c608c`](https://github.com/timokoesters/conduit/commit/821c608c) (2020-05-18)

## What changed vs step 13

| Rust change | C++ translation |
|---|---|
| Adds the media repository: `mxc://` upload, download, and thumbnails. New `database/media.rs` with `Media { mediaid_file }` tree; keys are MXC+0xff+filename+0xff+content_type. `GET /_matrix/media/r0/config` returns 20 MB upload size. | Translated to C++ with the same wire shape and behavior. |

## Implementation details

- All Conduit code changes are translated to the C++ architecture (httplib + RocksDB + nlohmann::json)
- No external Rust dependencies carried over (Cargo.toml changes are skipped)

## Step 14 remediation — to-device messaging (2026-09-19)

Upstream `b02c5689` ("feat: notifications", May 2020) introduced to-device
messaging, but no step implemented it — verified zero `sendToDevice`
coverage across all example dirs. Closed here:

| Upstream (`b02c5689`) | This port |
|---|---|
| `PUT /sendToDevice/{type}/{txnId}` with `{messages: {user: {device: content}}}`, `*` fan-out, silent skip of unknown targets | Same route in `src/main.cpp`, same semantics |
| Per-device outbox, delivered via `/sync` `to_device.events`, consumed on read | `todevice_events` tree (`user+0xff+device+0xff+unique`), `Data::todevice_add/take`, `SyncResponse::to_device_events` |

Device identity for sync delivery resolves via `Data::device_from_token`
(reverse token lookup); the era base previously had no token→device path.

### Verification (2026-09-19)

Configure + `-j1` build (RAM-gated) with zero errors (only the
pre-existing static-`Context` capture warnings).

- `./build/tests`: **ALL TESTS PASSED** (6 checks, pre-existing suite
  intact — the sync shape change is additive).
- `python3 test_todevice.py`: **5 PASS checks**. Unauthenticated → 401;
  malformed body → 400; unknown recipients silently skipped with 200;
  direct send delivered exactly once with type/sender/content, absent on
  second sync; `*` fans out to every known device of the user. Isolated
  database and port.
- Logs: `/tmp/opencode/14-{build,tests,todevice}.log`.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
$ python3 test_todevice.py
```
