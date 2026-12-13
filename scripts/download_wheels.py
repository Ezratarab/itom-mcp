"""Pre-download every wheel needed to build the image without internet access.

Run this on a machine WITH internet access (Windows, Linux or macOS, any Python 3.9+),
from the repository root:

    python scripts/download_wheels.py

It fills wheelhouse/ with Linux x86_64 wheels for Python 3.12 (the UBI 9 base image):
the runtime dependencies from requirements.lock (hash-checked) and the hatchling build
backend. Then copy the repository, including wheelhouse/, to the on-prem side and build
with OFFLINE=1 (see "Air-gapped / on-prem build" in README.md):

    oc start-build itom-mcp --from-dir=. --build-arg OFFLINE=1 --follow
    docker build --build-arg OFFLINE=1 -t itom-mcp .

Overrides (environment variables): PY_VERSION (default 3.12), PLATFORMS
(space-separated wheel platform tags), DEST (default wheelhouse), HATCHLING (version spec).
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PY_VERSION = os.environ.get("PY_VERSION", "3.12")
# UBI 9 has glibc 2.34. pip does not expand a manylinux tag to older glibc tags,
# so every accepted tag is listed explicitly.
PLATFORMS = os.environ.get(
    "PLATFORMS",
    "manylinux_2_34_x86_64 manylinux_2_28_x86_64 manylinux_2_17_x86_64 manylinux2014_x86_64",
).split()
DEST = ROOT / os.environ.get("DEST", "wheelhouse")
HATCHLING = os.environ.get("HATCHLING", "hatchling")


def download(*args: str) -> None:
    cmd = [
        sys.executable, "-m", "pip", "download",
        "--dest", str(DEST),
        "--only-binary=:all:",
        "--python-version", PY_VERSION,
        "--implementation", "cp",
    ]
    for platform in PLATFORMS:
        cmd += ["--platform", platform]
    cmd += list(args)
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, check=True, cwd=ROOT)


def main() -> int:
    DEST.mkdir(exist_ok=True)
    # Runtime dependencies, exactly as pinned (and hash-checked) by requirements.lock.
    # --no-deps: the lockfile already lists every package, and pip would otherwise evaluate
    # dependency markers against THIS machine (e.g. ask for pywin32 when run on Windows).
    download("--no-deps", "--require-hashes", "-r", str(ROOT / "requirements.lock"))
    # Build backend for the itom-mcp wheel itself (pure Python, with its dependencies).
    download(HATCHLING)

    wheels = sorted(p.name for p in DEST.glob("*.whl"))
    print(f"\n{len(wheels)} wheels in {DEST}:")
    for name in wheels:
        print("  " + name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
