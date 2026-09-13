# Step 171 — "fix: don't run push rules for users that don't exist" (Conduit `6b06fc9`)

Source: [`timokoesters/conduit@6b06fc9`](https://github.com/timokoesters/conduit) (2021-08-03)

Upstream flips the deactivated-user guard in the push-rules loop from
`unwrap_or(false)` to `unwrap_or(true)`: when the user lookup fails (the user
doesn't exist), treat them as deactivated and skip their push rules instead of
running them against a non-existent account.

This directory is the cumulative snapshot of the step-161 implementation plus
this one-line fix.

## What changed vs step 161

| Rust change | C++ translation |
|---|---|
| **`!db.users.is_deactivated(user_id).unwrap_or(true)`** | **Implemented** — the push loop now skips members where `!user_exists(member) || is_deactivated(member)` |

## Implementation details

1. `src/data.cpp` — in the per-member push-rules loop of the PDU append path:
   `if (is_deactivated(member)) continue;` became
   `if (!user_exists(member) || is_deactivated(member)) continue;`.
   The port's `is_deactivated()` returns false for unknown users, so the
   explicit `user_exists()` check reproduces upstream's `unwrap_or(true)`.

## Smoke test

```console
$ cmake -B build -S . -DCMAKE_BUILD_TYPE=Release -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF -DFETCHCONTENT_BASE_DIR=/home/user/deps-cache && cmake --build build -j
$ ./build/server --port 8000 --data-dir /tmp/conduit171 && ./build/tests
```
