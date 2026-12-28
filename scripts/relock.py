"""Regenerate (or check) the hash-pinned lock files in requirements/.

Usage:
    python scripts/relock.py           # rewrite requirements/*.lock
    python scripts/relock.py --check   # exit 1 if a fresh resolution differs

The resolution is made reproducible by three fixed inputs: the exact pins in
pyproject.toml, the target CPython minor version, and an --exclude-newer
cut-off so that packages published later cannot change the result. To take
newer packages, move EXCLUDE_NEWER forward deliberately and review the diff.

Requires `uv` (https://docs.astral.sh/uv/) on PATH and network access to PyPI.
"""

from __future__ import annotations

import pathlib
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
PYTHON_VERSION = "3.12"
EXCLUDE_NEWER = "2026-11-17T00:00:00Z"
# extra -> lock file. One isolated environment per role (docs/ARCHITECTURE.md).
LOCKS = {"canary": "canary.lock", "gateway": "gateway.lock", "platform": "platform.lock", "dev": "dev.lock"}


def compile_lock(extra: str, out: pathlib.Path) -> None:
    cmd = [
        "uv", "pip", "compile", "pyproject.toml",
        "--extra", extra,
        "--generate-hashes",
        "--universal",
        "--python-version", PYTHON_VERSION,
        "--exclude-newer", EXCLUDE_NEWER,
        "--custom-compile-command", "python scripts/relock.py",
        "--quiet",
        "-o", str(out),
    ]  # fmt: skip
    subprocess.run(cmd, cwd=ROOT, check=True)


def _body(path: pathlib.Path) -> list[str]:
    # The header names the output path, which differs in --check mode.
    return [line for line in path.read_text(encoding="utf-8").splitlines() if not line.startswith("#")]


def main(argv: list[str]) -> int:
    check = "--check" in argv
    status = 0
    for extra, name in LOCKS.items():
        target = ROOT / "requirements" / name
        if not check:
            compile_lock(extra, target)
            print(f"wrote requirements/{name}")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            fresh = pathlib.Path(tmp) / name
            compile_lock(extra, fresh)
            if not target.exists() or _body(fresh) != _body(target):
                print(f"DRIFT: requirements/{name} differs from a fresh resolution")
                status = 1
            else:
                print(f"ok: requirements/{name} is reproducible")
    return status


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
