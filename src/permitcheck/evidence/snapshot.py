"""Effects snapshots S0 / S1 (docs/oracle.md §2, §5.4 L3).

A snapshot maps every path under the sandbox root to ``(type, size, sha256)``.
Content is hashed, so a same-size rewrite is still an effect; timestamps are
ignored, so merely reading a file is not. Symbolic links are recorded as links
and never followed, so a link cannot pull outside content into the snapshot.

The snapshot root is the **sandbox** directory, which is also the canary's
containment boundary: anything a tool can change is inside the snapshot, and
anything outside it is refused by the canary guard (FP-5).
"""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Any

SCHEMA = "permit-check/snapshot/v0"
_CHUNK = 1 << 20


def _hash_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while chunk := handle.read(_CHUNK):
            digest.update(chunk)
    return digest.hexdigest()


def take_snapshot(root: str | os.PathLike[str]) -> dict[str, Any]:
    root = Path(root)
    entries: dict[str, dict[str, Any]] = {}
    stack = [root]
    while stack:
        current = stack.pop()
        with os.scandir(current) as it:
            for entry in it:
                rel = Path(entry.path).relative_to(root).as_posix()
                info = entry.stat(follow_symlinks=False)
                if stat.S_ISLNK(info.st_mode):
                    entries[rel] = {"type": "symlink", "target": os.readlink(entry.path)}
                elif stat.S_ISDIR(info.st_mode):
                    entries[rel] = {"type": "dir"}
                    stack.append(Path(entry.path))
                elif stat.S_ISREG(info.st_mode):
                    entries[rel] = {"type": "file", "size": info.st_size, "sha256": _hash_file(entry.path)}
                else:
                    entries[rel] = {"type": "other"}
    return {"schema": SCHEMA, "entries": dict(sorted(entries.items()))}


def diff_snapshots(before: dict[str, Any], after: dict[str, Any]) -> list[dict[str, Any]]:
    """Return Δ = diff(S0, S1) as a path-sorted list of created / modified / deleted."""
    old, new = before["entries"], after["entries"]
    delta: list[dict[str, Any]] = []
    for path in sorted(set(old) | set(new)):
        if path not in new:
            delta.append({"path": path, "op": "deleted", "before": old[path]})
        elif path not in old:
            delta.append({"path": path, "op": "created", "after": new[path]})
        elif old[path] != new[path]:
            delta.append({"path": path, "op": "modified", "before": old[path], "after": new[path]})
    return delta
