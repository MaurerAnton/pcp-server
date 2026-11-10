#!/usr/bin/env python3
"""Render releases/INDEX.md: a step -> release lookup for every example dir.

Every step directory gets an entry, including the ones that share a build with
an earlier step or are excluded from publishing, so the index is a complete map
rather than only the published subset.
"""

from __future__ import annotations

import argparse
import json
import re
import sys

TAG_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def tag_for(unit_dir: str) -> str:
    step, _, rest = unit_dir.partition("_")
    sha = rest.split("_", 1)[0] if rest else "unknown"
    return f"step-{step}-{sha}"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--examples-dir", required=True)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()

    with open(args.manifest, encoding="utf-8") as handle:
        manifest = json.load(handle)

    release_of: dict[str, str] = {}
    for unit in manifest["units"]:
        for step_dir in unit["steps"]:
            release_of[step_dir] = tag_for(unit["unit"])

    skipped = manifest.get("skipped", {})
    lines: list[str] = []
    add = lines.append

    add("# Release index")
    add("")
    add(f"{manifest['unit_count']} releases cover {skipped.get('build', 0)} example "
        f"directories with sources. Directories that produce no distinct binary:")
    add("")
    add(f"- **{skipped.get('placeholder', 0)} placeholder** — steps "
        f"{378}–{590} have byte-identical sources and no `README.md`; never "
        "translated, so no binary is published for them. Publishing one would "
        "advertise a fix the binary does not contain.")
    add(f"- **{skipped.get('empty', 0)} empty** — duplicate `532b17ad` stubs with no sources.")
    add(f"- **{skipped.get('no_src_dir', 0)}** have no `src/` directory at all.")
    add("")
    add("Steps sharing a build are listed under the earliest one. Each release "
        "carries `server` and `tests` for every platform in the build matrix.")
    add("")
    add("| Step dir | Release | Steps covered |")
    add("|---|---|---|")

    import os

    for name in sorted(os.listdir(args.examples_dir)):
        if not os.path.isdir(os.path.join(args.examples_dir, name)):
            continue
        release = release_of.get(name)
        if release is None:
            add(f"| `{name}` | _not published_ | — |")
            continue
        unit = next(u for u in manifest["units"] if name in u["steps"])
        covered = unit["step_count"]
        share = "" if covered == 1 else f" (1 of {covered})"
        add(f"| `{name}` | [`{release}`](releases/tag/{release}) | {name}{share} |")

    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
    print(f"wrote {args.out}: {len(lines)} lines", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())