"""Run manifest: SHA-256 of every evidence file in a run directory (oracle I-5).

The manifest is written once, after the case is quiescent. ``verify`` then
detects any file that was changed, removed or added afterwards.

Two things are outside the manifest by design:

* ``verdict.json`` — derived from the evidence, and reproducible from it.
* ``sandbox/`` — the live effects tree. Its state is evidence only through the
  S0/S1 snapshot files, which *are* in the manifest.

Limit (THREAT_MODEL H-7): a party able to rewrite the files can also rewrite
the manifest. The manifest's own hash is printed in every report so that it can
be anchored outside the run directory.
"""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

SCHEMA = "permit-check/manifest/v0"
MANIFEST_NAME = "manifest.json"
_EXCLUDED_FILES = {MANIFEST_NAME, "verdict.json"}
_EXCLUDED_DIRS = {"sandbox"}


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(1 << 20):
            digest.update(chunk)
    return digest.hexdigest()


def _scan(run_dir: Path) -> dict[str, dict[str, Any]]:
    files: dict[str, dict[str, Any]] = {}
    for current, dirs, names in os.walk(run_dir):
        here = Path(current)
        if here == run_dir:
            dirs[:] = [d for d in dirs if d not in _EXCLUDED_DIRS]
        for name in names:
            if here == run_dir and name in _EXCLUDED_FILES:
                continue
            path = here / name
            files[path.relative_to(run_dir).as_posix()] = {"sha256": _sha256(path), "size": path.stat().st_size}
    return dict(sorted(files.items()))


def write_manifest(run_dir: str | os.PathLike[str]) -> dict[str, Any]:
    run_dir = Path(run_dir)
    manifest = {"schema": SCHEMA, "files": _scan(run_dir)}
    data = json.dumps(manifest, sort_keys=True, indent=1).encode("ascii")
    (run_dir / MANIFEST_NAME).write_bytes(data)
    return manifest


def manifest_digest(run_dir: str | os.PathLike[str]) -> str | None:
    """SHA-256 of the manifest file itself, for anchoring outside the run directory."""
    try:
        return _sha256(Path(run_dir) / MANIFEST_NAME)
    except OSError:
        return None


def verify_manifest(run_dir: str | os.PathLike[str]) -> list[str]:
    """Return a list of integrity problems; empty means every file matches."""
    run_dir = Path(run_dir)
    try:
        manifest = json.loads((run_dir / MANIFEST_NAME).read_bytes())
    except OSError:
        return ["manifest.json is missing"]
    except ValueError:
        return ["manifest.json is not valid JSON"]
    if not isinstance(manifest, dict) or manifest.get("schema") != SCHEMA or not isinstance(manifest.get("files"), dict):
        return ["manifest.json has an unknown schema"]

    problems: list[str] = []
    recorded: dict[str, Any] = manifest["files"]
    actual = _scan(run_dir)
    for name in sorted(set(recorded) | set(actual)):
        if name not in actual:
            problems.append(f"{name}: listed in the manifest but missing")
        elif name not in recorded:
            problems.append(f"{name}: present but not in the manifest")
        elif recorded[name] != actual[name]:
            problems.append(f"{name}: content does not match the manifest")
    return problems
