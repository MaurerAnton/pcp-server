#!/usr/bin/env python3
"""Generate the release manifest for examples/.

Every example directory is a standalone translation of one upstream Conduit
commit. Many consecutive commits are deliberately no-ops for the C++
translation (see AGENTS.md "Step implementation status" and the "Skipped
upstream commits" section of examples/INDEX.md), so many directories contain
byte-identical ``src/`` trees.

This script groups directories by the SHA-256 of their ``src/`` tree so each
distinct build is produced exactly once, and records which steps that build
covers. It never deletes or moves anything -- it only reads and writes a JSON
manifest.

Usage:
    python3 tools/release_manifest.py [--examples-dir DIR] [--out FILE]
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
from collections import defaultdict

# Rows look like:  | 125 | af6fea3 | Canonical JSON refactor | NO OP | 0 | ... |
STATUS_ROW = re.compile(
    r"^\|\s*(?P<step>\d+(?:-\d+)?)\s*\|\s*(?P<sha>[0-9a-f]{6,40})\s*\|"
    r"\s*(?P<desc>[^|]*)\|\s*(?P<status>[A-Z][A-Za-z ]*?)\s*\|"
)

PLACEHOLDER_MIN_STEP = 378
PLACEHOLDER_MAX_STEP = 590


def hash_tree(path: str) -> tuple[str, int]:
    """SHA-256 over (relative path, contents) for every file under *path*.

    Returns (hex digest, file count).
    """
    digest = hashlib.sha256()
    count = 0
    for dirpath, dirnames, filenames in os.walk(path):
        dirnames.sort()
        for name in sorted(filenames):
            full = os.path.join(dirpath, name)
            if os.path.islink(full):
                continue
            rel = os.path.relpath(full, path)
            digest.update(rel.encode("utf-8"))
            digest.update(b"\0")
            with open(full, "rb") as handle:
                for chunk in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(chunk)
            digest.update(b"\0")
            count += 1
    return digest.hexdigest(), count


def step_number(name: str) -> int:
    """Leading integer of a directory name, or -1 for date-based names."""
    head = name.split("_", 1)[0]
    return int(head) if head.isdigit() else -1


def load_agents_status(agents_md: str) -> dict[int, dict[str, str]]:
    """Parse the step status table out of AGENTS.md.

    Returns {step_number: {"status": ..., "description": ..., "sha": ...}}.
    """
    statuses: dict[int, dict[str, str]] = {}
    if not os.path.isfile(agents_md):
        return statuses
    with open(agents_md, encoding="utf-8") as handle:
        for line in handle:
            match = STATUS_ROW.match(line.strip())
            if not match:
                continue
            raw = match.group("step")
            status = match.group("status").strip()
            record = {
                "status": status,
                "description": match.group("desc").strip(),
                "sha": match.group("sha"),
            }
            if "-" in raw:
                lo, hi = (int(x) for x in raw.split("-", 1))
                for step in range(lo, hi + 1):
                    statuses[step] = record
            else:
                statuses[int(raw)] = record
    return statuses


def classify(name: str, src_hash: str, nfiles: int, has_readme: bool) -> str:
    """Decide whether a directory is publishable.

    build      -- has sources, publish normally
    placeholder-- sources present but no README.md: never translated, and
                 siblings in the 378..590 block are byte-identical. Shipping a
                 binary here would advertise a fix the binary does not contain.
    empty      -- nothing to build
    """
    if nfiles == 0:
        return "empty"
    step = step_number(name)
    if not has_readme and PLACEHOLDER_MIN_STEP <= step <= PLACEHOLDER_MAX_STEP:
        return "placeholder"
    return "build"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--examples-dir",
        default=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "examples"),
    )
    parser.add_argument("--agents-md", default=None)
    parser.add_argument("--out", default="-")
    args = parser.parse_args()

    examples = args.examples_dir
    agents_md = args.agents_md or os.path.join(
        os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "AGENTS.md"
    )
    statuses = load_agents_status(agents_md)

    groups: dict[str, list[dict]] = defaultdict(list)
    tally: dict[str, int] = defaultdict(int)
    entries = 0

    for name in sorted(os.listdir(examples)):
        path = os.path.join(examples, name)
        if not os.path.isdir(path) or os.path.islink(path):
            continue
        src = os.path.join(path, "src")
        if not os.path.isdir(src):
            tally["no_src_dir"] += 1
            continue
        entries += 1
        src_hash, nfiles = hash_tree(src)
        kind = classify(
            name, src_hash, nfiles, os.path.isfile(os.path.join(path, "README.md"))
        )
        tally[kind] += 1
        if kind != "build":
            continue
        step = step_number(name)
        agents = statuses.get(step)
        groups[src_hash].append(
            {
                "dir": name,
                "step": step,
                "agents_status": (agents or {}).get("status"),
                "description": (agents or {}).get("description") or None,
                "agents_sha": (agents or {}).get("sha"),
            }
        )

    units = []
    for src_hash, members in groups.items():
        members.sort(key=lambda m: (m["step"] < 0, m["step"], m["dir"]))
        canonical = members[0]
        units.append(
            {
                "unit": canonical["dir"],
                "src_hash": src_hash,
                "step": canonical["step"],
                "agents_status": canonical["agents_status"],
                "description": canonical["description"],
                "agents_sha": canonical["agents_sha"],
                "step_count": len(members),
                "steps": [m["dir"] for m in members],
            }
        )
    units.sort(key=lambda u: (u["step"] < 0, u["step"], u["unit"]))

    manifest = {
        "examples_dir": os.path.basename(os.path.abspath(examples)),
        "unit_count": len(units),
        "step_dirs": entries,
        "skipped": dict(tally),
        "units": units,
    }

    payload = json.dumps(manifest, indent=2, sort_keys=False)
    if args.out == "-":
        sys.stdout.write(payload + "\n")
    else:
        os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
        with open(args.out, "w", encoding="utf-8") as handle:
            handle.write(payload + "\n")
        print(
            f"wrote {args.out}: {len(units)} units from {entries} step dirs "
            f"(skipped: {dict(tally)})",
            file=sys.stderr,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())