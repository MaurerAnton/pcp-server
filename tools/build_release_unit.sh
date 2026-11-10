#!/usr/bin/env bash
# Build one release unit (a single examples/ directory) and stage its assets.
#
# This script only ADDS files. It never deletes the source tree and never
# removes a build directory -- cleanup is the caller's job and must happen only
# after the upload has been verified (see publish_release.sh).
#
# Honours the mandatory build-parallelism rule from AGENTS.md: parallelism is
# derived from /proc/meminfo MemAvailable and is never higher than 3.

set -euo pipefail

UNIT_DIR="${1:?usage: build_release_unit.sh <examples-unit-dir> <stage-dir> [platform-triple]}"
STAGE_DIR="${2:?usage: build_release_unit.sh <examples-unit-dir> <stage-dir> [platform-triple]}"
PLATFORM="${3:-$(uname -s)-$(uname -m)}"

UNIT_NAME="$(basename "${UNIT_DIR}")"
STEP="${UNIT_NAME%%_*}"
SRC_SHA="$(printf '%s' "${UNIT_NAME}" | sed -n 's/^[0-9]*_\([0-9a-f]*\)_.*/\1/p')"
[ -n "${SRC_SHA}" ] || SRC_SHA="unknown"

DEPS_CACHE="${DEPS_CACHE:-${HOME}/deps-cache}"
BUILD_DIR="${BUILD_DIR:-${UNIT_DIR}/build}"
BUILD_TYPE="${RELEASE_BUILD_TYPE:-}"
INCLUDE_LIB="${INCLUDE_LIB:-0}"

mkdir -p "${STAGE_DIR}" "${DEPS_CACHE}"

# Portable helpers: macOS ships BSD userland (no find -printf, no stat -c,
# no sha256sum), so pick implementations once instead of branching everywhere.
list_files() { find "$1" -maxdepth 1 -type f -exec basename {} \; | sort; }
if command -v sha256sum >/dev/null 2>&1; then
  write_sums() { ( cd "$1" && sha256sum $(list_files . | grep -v '^SHA256SUMS$') ); }
else
  write_sums() { ( cd "$1" && shasum -a 256 $(list_files . | grep -v '^SHA256SUMS$') ); }
fi

# --- mandatory parallelism rule (AGENTS.md) ---------------------------------
wait_for_ram() {
  while :; do
    avail_gb=$(( $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) / 1024 / 1024 ))
    if [ "${avail_gb}" -lt 1 ]; then
      echo "Only ${avail_gb}GB available (<1.5GB), waiting 60s..." >&2
      sleep 60
    else
      break
    fi
  done
}
wait_for_ram
avail_gb=$(( $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo) / 1024 / 1024 ))
if   [ "${avail_gb}" -ge 4 ]; then jobs=3
elif [ "${avail_gb}" -ge 3 ]; then jobs=2
else jobs=1
fi
echo "building ${UNIT_NAME} on ${PLATFORM} with -j${jobs} (MemAvailable ${avail_gb}GB)" >&2

# --- configure -------------------------------------------------------------
# HTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF is required, not cosmetic.
# httplib v0.20.1 sets HTTPLIB_IS_USING_ZSTD from zstd_FOUND but links the
# target `zstd::libzstd`, which Debian's /usr/lib/cmake/zstd/zstdConfig.cmake
# does not define. On any host with libzstd's CMake config installed, the
# generate step dies with:
#   The link interface of target "httplib" contains: zstd::libzstd
#   but the target was not found.
# No example source references zstd (they define CPPHTTPLIB_ZLIB_SUPPORT,
# _BROTLI_SUPPORT and _OPENSSL_SUPPORT only), so disabling it is a no-op for
# behaviour and removes the failure.
cmake -S "${UNIT_DIR}" -B "${BUILD_DIR}" \
  -DCMAKE_BUILD_TYPE="${BUILD_TYPE}" \
  -DFETCHCONTENT_BASE_DIR="${DEPS_CACHE}" \
  -DHTTPLIB_USE_ZSTD_IF_AVAILABLE=OFF \
  -DCMAKE_C_COMPILER_LAUNCHER=ccache \
  -DCMAKE_CXX_COMPILER_LAUNCHER=ccache

# --- build -----------------------------------------------------------------
# Re-check RAM right before each build invocation; other jobs may compete.
wait_for_ram
cmake --build "${BUILD_DIR}" --parallel "${jobs}" --target conduit_core server tests

# --- stage assets ----------------------------------------------------------
case "$(uname -s)" in
  Darwin) strip_flags="-S" ;;
  Linux)  strip_flags="--strip-unneeded" ;;
  *)      strip_flags="" ;;
esac

exe_suffix() {
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*) echo ".exe" ;;
    *) echo "" ;;
  esac
}

stage_one() {
  local name="$1" base="$2" ext="$3"
  local src="${BUILD_DIR}/${base}"
  [ -f "${src}" ] || src="${src}$(exe_suffix)"
  [ -f "${src}" ] || { echo "missing expected artifact: ${BUILD_DIR}/${base}[.exe]" >&2; return 1; }
  local out="${STAGE_DIR}/conduit-${STEP}-${SRC_SHA}-${PLATFORM}-${name}${ext}"
  cp "${src}" "${out}"
  # No strip(1) on Windows; MSVC produces no ELF/Mach-O debug sections anyway.
  if [ -n "${strip_flags}" ] && command -v strip >/dev/null 2>&1; then
    strip ${strip_flags} "${out}" || echo "warn: strip failed on ${out}" >&2
  fi
  chmod +x "${out}" 2>/dev/null || true
  echo "${out}"
}

stage_one server      server      ""
stage_one tests       tests       ""

if [ "${INCLUDE_LIB}" = "1" ]; then
  stage_one conduit_core libconduit_core.a ".a"
fi

# --- provenance ------------------------------------------------------------
cat > "${STAGE_DIR}/conduit-${STEP}-${SRC_SHA}-${PLATFORM}.buildinfo" <<EOF
unit=${UNIT_NAME}
step=${STEP}
upstream_sha=${SRC_SHA}
platform=${PLATFORM}
cmake_build_type=${BUILD_TYPE:-<unset>}
uname=$(uname -srm)
compiler=$(${CXX:-c++} --version 2>/dev/null | head -1 || echo "unknown")
built_at=$(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF

# --- checksums -------------------------------------------------------------
write_sums "${STAGE_DIR}" > "${STAGE_DIR}/SHA256SUMS"

echo "staged $(list_files "${STAGE_DIR}" | wc -l) files in ${STAGE_DIR}" >&2