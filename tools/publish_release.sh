#!/usr/bin/env bash
# Create or update one GitHub Release from a staged asset directory, then
# verify every asset landed before allowing any local cleanup.
#
# Cleanup contract (important): the local build directory is removed ONLY when
# every staged file is confirmed present on the release with a matching size.
# If any upload or verification fails, nothing is deleted and the script exits
# non-zero with a report, leaving the build output in place for inspection.

set -euo pipefail

REPO="${REPO:?set REPO, e.g. owner/name}"
TAG="${TAG:?set TAG}"
STAGE_DIR="${STAGE_DIR:?set STAGE_DIR}"
TITLE="${TITLE:-$TAG}"
NOTES_FILE="${NOTES_FILE:-${STAGE_DIR}/NOTES.md}"
CLEAN_BUILD_DIR="${CLEAN_BUILD_DIR:-}"

cd "${STAGE_DIR}"

assets=()
while IFS= read -r f; do assets+=("$f"); done < <(find . -maxdepth 1 -type f -exec basename {} \; | grep -v '^NOTES.md$' | sort)
[ "${#assets[@]}" -gt 0 ] || { echo "no assets to publish in ${STAGE_DIR}" >&2; exit 1; }

echo "==> publishing ${TAG} to ${REPO} (${#assets[@]} assets)"

# --- create the release if it does not exist yet ---------------------------
if ! gh release view "${TAG}" --repo "${REPO}" >/dev/null 2>&1; then
  gh release create "${TAG}" --repo "${REPO}" --title "${TITLE}" \
    --notes-file "${NOTES_FILE}" --target main
  echo "    created release ${TAG}"
else
  gh release edit "${TAG}" --repo "${REPO}" --title "${TITLE}" \
    --notes-file "${NOTES_FILE}" >/dev/null
  echo "    updated release ${TAG}"
fi

# --- upload ----------------------------------------------------------------
upload_failed=0
for a in "${assets[@]}"; do
  if ! gh release upload "${TAG}" "${a}" --repo "${REPO}" --clobber; then
    echo "    UPLOAD FAILED: ${a}" >&2
    upload_failed=1
  fi
done

# --- verify ----------------------------------------------------------------
# Compare what the release reports against what we staged, by name and size.
remote_json='{"assets":[]}'
if ! fetched="$(gh release view "${TAG}" --repo "${REPO}" --json assets 2>/dev/null)"; then
  echo "    warning: could not list release assets; treating all as unverified" >&2
else
  remote_json="${fetched}"
fi
verify_failed=0
for a in "${assets[@]}"; do
  local_size=$(stat -c%s "$a" 2>/dev/null || stat -f%z "$a")
  remote_size=$(printf '%s' "$remote_json" \
    | python3 -c 'import json,sys;d=json.load(sys.stdin);print(next((str(x["size"]) for x in d["assets"] if x["name"]==sys.argv[1]),"0"))' "$a")
  if [ "${local_size}" != "${remote_size}" ]; then
    echo "    VERIFY FAILED: ${a} local=${local_size} remote=${remote_size}" >&2
    verify_failed=1
  else
    echo "    ok ${a} (${local_size} bytes)"
  fi
done

# --- cleanup, gated on full success ----------------------------------------
if [ "${upload_failed}" -ne 0 ] || [ "${verify_failed}" -ne 0 ]; then
  echo >&2
  echo "PUBLISH INCOMPLETE -- nothing deleted." >&2
  if [ -n "${CLEAN_BUILD_DIR}" ]; then
    echo "Build output kept at ${CLEAN_BUILD_DIR} for inspection." >&2
  fi
  exit 1
fi

echo "==> all ${#assets[@]} assets verified on release ${TAG}"

if [ -n "${CLEAN_BUILD_DIR}" ] && [ "${CONFIRM_CLEANUP:-0}" = "1" ]; then
  rm -rf "${CLEAN_BUILD_DIR}"
  echo "==> removed verified build dir ${CLEAN_BUILD_DIR}"
fi