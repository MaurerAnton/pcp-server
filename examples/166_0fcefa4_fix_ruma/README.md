# Step 166 — "fix: ruma" (Conduit `0fcefa4`)

Source: [`timokoesters/conduit@0fcefa4`](https://github.com/timokoesters/conduit/commit/0fcefa4) (2021-07-15)

Upstream adapts to a ruma API upgrade: `RuleKind::_Custom(_)` →
`_` match arms, a new `get_non_outlier_pdu_json`, an admin `get_pdu` command,
and canonical-value conversions.

## What changed vs step 165

**Nothing in `src/` — ruma API adaptation.** The port hand-writes its API
types (`ruma_wrapper.*`) and has no ruma crate to upgrade; the admin command
interface is not translated.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/166_0fcefa4_fix_ruma && ./build/tests
```
