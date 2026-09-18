# Step 274 — "Implement media download with custom filename" (Conduit `8472eff2`)

Source: [`timokoesters/conduit@8472eff2`](https://github.com/timokoesters/conduit/commit/8472eff277faf55808dc794a8eb9023fafb75763) (2022-01-27)

## What changed vs step 269

| Rust change | C++ translation |
|---|---|
| New `GET /_matrix/media/r0/download/{server}/{media}/{filename}` serving local content with `inline; filename=<name>` (`media.rs`) | **Translated** — same route in `src/main.cpp:2416–2458` |
| Remote fallback fetches the filename route with `allow_remote: false` | **Translated** — fetches the same filename path on the remote (no recursion: plain `send_request`, guarded by `server_name != hostname`) |

## Implementation details

1. **Route** — resolves `mxc://<server>/<media>` locally; unknown media →
   404 M_NOT_FOUND "Media not found." (same shape as the plain route).
2. **Disposition** — always `inline; filename=<requested>`, ignoring any
   stored filename (upstream uses the requested name, not the stored
   `content_disposition`).
3. **Remote** — mirrors the plain route's fetch-and-store pattern against
   the filename path.

## Verification (2026-09-18)

Fresh configure + `-j1` build from an empty `build/` dir (RAM-gated,
2,322,632 KiB) with zero errors. One later script-only fix (wrong upload
path prefix in the proof); binaries unchanged since the verified build.

- `./build/tests`: **ALL TESTS PASSED** (inherited 269 suite intact).
- `python3 test_media_filename.py`: **2 PASS checks, ALL FILENAME CHECKS
  PASSED**. Upload → plain download intact; filename download returns
  identical bytes with exactly `inline; filename=custom.txt` and the
  uploaded content type; unknown media 404s with M_NOT_FOUND. Isolated
  database and port.
- Test port 18099 checked free before running the C++ suite.
- Logs: `/tmp/opencode/274-{configure,build,tests,filename}.log`.
- Scoped `git diff --check` passes (new dir + table rows).

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
$ ./build/server & ./build/tests
$ python3 test_media_filename.py
```
