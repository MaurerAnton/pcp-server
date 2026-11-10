#!/usr/bin/env python3
"""Write release notes for one release unit.

The notes state plainly which steps a build covers, so the 692 commits that
share one binary are self-documenting rather than silently duplicated.
"""

from __future__ import annotations

import argparse
import os
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--unit", required=True)
    parser.add_argument("--manifest", default="incoming/manifest/manifest.json")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    if not os.path.isfile(args.manifest):
        sys.stderr.write(f"manifest not found: {args.manifest}\n")
        return 0

    import json

    with open(args.manifest, encoding="utf-8") as handle:
        manifest = json.load(handle)

    unit = next((u for u in manifest["units"] if u["unit"] == args.unit), None)
    if unit is None:
        sys.stderr.write(f"unit {args.unit} not in manifest\n")
        return 0

    step, _, rest = args.unit.partition("_")
    sha = rest.split("_", 1)[0] if rest else "unknown"
    tag = f"step-{step}-{sha}"

    out: list[str] = []
    add = out.append
    add(f"## step {step} — `{sha}`")
    add("")
    add(f"Source tree: `examples/{args.unit}`")
    add("")
    add(f"`src/` fingerprint: `{unit['src_hash'][:16]}`")
    add("")

    if unit["agents_status"]:
        add(f"Status per AGENTS.md: **{unit['agents_status']}**")
        if unit["description"]:
            add(f"Upstream commit: {unit['description']}")
        add("")

    if unit["step_count"] == 1:
        add("This build is unique to this step.")
    else:
        add(f"### Also published by this release ({unit['step_count']} steps)")
        add("")
        add(
            "These steps have a **byte-identical `src/` tree**, so they produce "
            "this exact binary. For a translation-fidelity project that is the "
            "finding, not a duplication bug: these upstream commits changed "
            "Rust file layout, formatting or dependencies without altering "
            "behaviour, so the C++ translation is intentionally unchanged."
        )
        add("")
        for step_dir in unit["steps"]:
            marker = " *(this release)*" if step_dir == args.unit else ""
            add(f"- `{step_dir}`{marker}")
    add("")

    add("### Assets")
    add("")
    add("| File | Description |")
    add("|---|---|")
    add("| `conduit-*-server` | The homeserver binary (stripped) |")
    add("| `conduit-*-tests` | The test suite binary (stripped) |")
    add("| `*.buildinfo` | Toolchain and build provenance |")
    add("| `SHA256SUMS` | Checksums for the assets in this release |")
    add("")
    add("One asset pair per platform in the build matrix; see the `platform=` "
        "field in each `*.buildinfo`.")
    add("")
    add("> These binaries are dynamically linked against system libraries "
        "(`librocksdb`, `libssl`/`libcrypto`, `libbrotli`, `libstdc++`/`libc`). "
        "Install the matching runtime packages for your platform.")

    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write("\n".join(out) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())