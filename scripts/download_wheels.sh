#!/usr/bin/env bash
# Pre-download every wheel needed to build the image without internet access.
# (Same job as scripts/download_wheels.py; use whichever you like.)
#
# The repository already ships a filled wheelhouse/. Run this only to refresh it,
# after requirements.lock changes, on a machine WITH internet access, from the repo root:
#
#   bash scripts/download_wheels.sh
#
# or inside the same base image as the build:
#
#   docker run --rm -v "$PWD:/w" -w /w registry.access.redhat.com/ubi9/python-312 bash scripts/download_wheels.sh
#
# Then copy the repository (including wheelhouse/) to the offline side and build:
#
#   oc start-build itom-mcp --from-dir=. --build-arg OFFLINE=1 --follow
#   docker build --build-arg OFFLINE=1 -t itom-mcp .
set -euo pipefail

cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python3}"
PY_VERSION="${PY_VERSION:-3.12}"
# UBI 9 has glibc 2.34. pip does not expand a manylinux tag to older glibc tags,
# so list them explicitly.
PLATFORMS="${PLATFORMS:-manylinux_2_34_x86_64 manylinux_2_28_x86_64 manylinux_2_17_x86_64 manylinux2014_x86_64}"
DEST="${DEST:-wheelhouse}"

mkdir -p "$DEST"

download() {
  local platform_args=()
  local platform
  for platform in $PLATFORMS; do
    platform_args+=(--platform "$platform")
  done
  "$PYTHON" -m pip download \
    --dest "$DEST" \
    --only-binary=:all: \
    "${platform_args[@]}" \
    --python-version "$PY_VERSION" \
    --implementation cp \
    "$@"
}

# Runtime dependencies, pinned and hash-checked by requirements.lock.
# --no-deps: the lockfile is complete, and markers would otherwise be evaluated for THIS machine.
download --no-deps --require-hashes -r requirements.lock

# Build backend, needed to build the itom-mcp wheel itself offline
download hatchling

echo "Wheels in $DEST:"
ls -1 "$DEST" | grep -v '^.gitkeep$'
