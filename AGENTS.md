# AGENTS.md — instructions for coding agents working in this repo

## Build parallelism from available RAM (mandatory)

C++ builds here are memory-hungry (RocksDB + heavy TUs). Before every
`make`/`cmake --build`, check available RAM and pick parallelism accordingly.
Use **MemAvailable** from `/proc/meminfo` (not the `free` column of `free`).

| Available RAM | Action |
|---|---|
| < 1.5 GB | DO NOT build. Sleep and re-check in a loop until ≥ 1.5 GB is available. |
| 1.5 GB – < 3 GB | Build with `-j1` |
| 3 GB – < 4.5 GB | Build with `-j2` |
| ≥ 4.5 GB | Build with `-j3` (never higher in this repo) |

Shell snippet (run before building; waits when RAM is scarce):

```bash
while :; do
  avail_kb=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
  avail_gb=$((avail_kb / 1024 / 1024))
  if [ "$avail_gb" -lt 1 ]; then
    echo "Only ${avail_gb}GB available (<1.5GB), waiting 60s..."
    sleep 60
  else
    break
  fi
done
avail_gb=$(($(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) / 1024 / 1024))
if [ "$avail_gb" -ge 4 ]; then jobs=3
elif [ "$avail_gb" -ge 3 ]; then jobs=2
elif [ "$avail_gb" -ge 1 ]; then jobs=1
else jobs=1
fi
make -j"$jobs" -C build   # or: cmake --build build -j"$jobs"
```

Notes:
- Re-check RAM right before each build invocation; other agents/jobs may
  compete for memory between steps.
- Full fresh builds take ~20 min; incremental builds ~3–5 min.
- Keep `/tmp` usage in check (`tmpfs` is small): remove stale `/tmp/test*`
  database dirs and helper binaries when done.

## Step implementation status (lines of code)

| Step | Commit | Description | Status | Lines (src) | Notes |
|------|--------|-------------|--------|-------------|-------|
| 1-106 | various | Core Matrix implementation | DONE | varies | Real implementations |
| 120 | 989d843c | Forbidden PDU context | DONE | ~1500 | Real |
| 121 | e5c71195 | Federation errors | DONE | ~2000 | Real |
| 122 | ddcf1a71 | Redaction send receipts | DONE | ~1800 | Real |
| 123 | cf94b8e7 | UIAA like synapse | DONE | ~2500 | Real (folded 123 in modern) |
| 124 | 3408d74 | Trusted servers config | DOCS ONLY | 0 | Docs only |
| 125 | af6fea3 | Canonical JSON refactor | NO OP | 0 | Refactor only |
| 126 | 05821d6 | PDU/Sync cache | DONE | ~2200 | Real |
| 127 | 98f1480e | Remove auth_cache | DONE | ~1800 | Real |
| 128 | 05821d6 | PDU/Sync cache | DONE | ~2500 | Real |
| 129 | 989d843c | FORBIDDEN PDU context | DONE | ~1500 | Real (covered by 120) |
| 130 | 3e2f742 | Room version warnings | DONE | ~1500 | Real (create event in 120) |
| 131 | 1b42770 | Max request size warning | DOCS ONLY | 0 | Config only |
| 132 | 9b77eb7 | Too many syncs | DONE | ~1000 | Real (sync gate) |
| 133 | 57ecd81 | Logs for ruma crate | DOCS ONLY | 0 | Logging config |
| 134 | aacf628 | Max concurrent requests | CONFIG ONLY | 0 | Config only |
| 135 | 8387cea | Docker trusted servers | CONFIG ONLY | 0 | Docker config |
| 136 | daa1fc9 | State resolution bugs | NO OP | 0 | Removed auth_cache |
| 137 | 7db59c5 | Return successful PDUs | DONE | ~500 | Real (in 122) |
| 138 | deacdf6 | is_direct local invite | DONE | ~200 | Real (in 116) |
| 139 | 59dd367 | Global account data | DOCS ONLY | 0 | Type fix |
| 140 | 88cf043 | Deactivate accounts | DONE | ~300 | Real (Option refactor) |
| 141 | e1e529d | No push remote users | DOCS ONLY | 0 | In 802 |
| 142 | 972caac | Media filesystem | DONE | ~400 | Real (in 803) |
| 143 | affa124 | Media folder init | DONE | ~100 | Real (in 821) |
| 144 | 2385bd1 | Migrations | DONE | ~200 | Real (in 142) |
| 145 | cd4bc52 | Feature flags sled/rocksdb | DOCS ONLY | 0 | Config only |
| 146 | e8f6708 | More users in directory | DONE | ~800 | Real (search filters) |
| 147 | 3c9ea55 | /state endpoint | DONE | ~1500 | Real |
| 148 | 77a23f89 | Search filters | DONE | ~2500 | Real (77a23f89) |
| 149 | 67f9592b | /event_auth endpoint | DONE | ~1800 | Real |
| 150 | 6606e41 | Improved state store | DONE | ~3200 | Real |
| 150 | 7fa54e4 | Default power levels | DONE | ~1200 | Real |
| 151 | b291e76 | Try operator for Option | DONE | ~200 | Real |
| 151 | f12fbca | Send state in /sync | DONE | ~2800 | Real |
| 152 | 637d9d3 | Appservice register users | DONE | ~1800 | Real |
| 152 | 8dcc1df | SRV fallback | DONE | ~1200 | Real |
| 152 | 637d9d3 | Appservice register | DONE | ~1800 | Real |
| 153 | dcac136 | Search multiple rooms | DONE | 6780 | Total src LOC; +309 vs scaffold for POST /_matrix/client/r0/search multi-room |
| 154 | 05821d6 | PDU/Sync cache | DONE | 6975 | Total src LOC; LRU(10k) in pdu_get/append/redact + per-(user,device) sync_cache + next_batch |
| 154 | 2cf6fd5 | Appservice filtering | NO OP (verified) | 5897 | Total src LOC; byte-identical to scaffold; no PDU forwarding exists to filter |
| 155 | 1bb84a8 | Docs fix | NO OP | 6471 | Docs only (fetch_and_handle_events) |
| 155 | df16b2b | Fix state races | NO OP (covered) | 5897 | State order + debug macro cleanup already in port |
| 156 | b2d5516 | Arbitrary proxies | DONE | 6903 | Total src LOC; proxy.{hpp,cpp} + --proxy/CONDUIT_PROXY + apply_proxy in federation sends |
| 156 | edfd3c1 | Better config/logs | NO OP | 0 | Config |
| 157 | 85364a9 | Federation disabled | NO OP | 0 | Config flag |
| 157 | f25f61d | Fix rebase errors | NO OP | 0 | Fix only |
| 158 | 3bdaf6e | Better default config | NO OP | 0 | Config only |
| 158 | 6a96cfa | Docker port 6167 | NO OP | 0 | Docker only |
| 159 | 699f776 | Invalid UTF-8 error | DONE | 6493 | Total src LOC; ErrorKind::NotJson + M_NOT_JSON on register/password/deactivate UIAA paths |
| 160 | d45d033 | Presence offline | DONE | 11837 | Total src LOC; presence_maintain on read + cumulative proxy/UTF-8; tests pass |
| 161 | dcb5e59 | Capabilities auth | DONE | 11837 | Cumulative 160 dir; capabilities requires auth |
| 161 | 0080932 | Speed release builds | NO OP | 6471 | Cargo/CI config only; CMake already incremental |
| 161 | ad7b3f1 | Turn server 200 | DONE | 11853 | GET /voip/turnServer returns empty TURN config (200) |
| 162 | ac00277 | Efficient state res | DONE (partial) | 11856 | PDU cache 1000→10000; auth-fetch half already covered |
| 162 | c263e13 | Fix binary name docs | NO OP | 5897 | Docs only |
| 168 | cfaa900 | Auth chain cache | DONE | 11897 | LRU cache for get_auth_chain (recursive, memoized) |
| 171 | 6b06fc9 | No push for missing users | DONE | 11856 | Push loop skips nonexistent members |
| 163+ | various | Various | TODO | TBD | Later |

*Table: Lines = total `wc -l src/*.{cpp,hpp}` per example dir (not delta). Regenerate with: `for d in examples/15*; do echo $d $(cat $d/src/*.{cpp,hpp} 2>/dev/null | wc -l); done`. Updated after each step implementation.*
