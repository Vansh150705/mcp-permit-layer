"""Append-only, hash-chained evidence files, one per process instance.

Design rules (THREAT_MODEL H-2; docs/oracle.md §2):

* **One file per process instance, created exclusively.** A restarted tap or
  canary can never overwrite an earlier instance's records (FP-4); the file
  name carries the instance identity and creation fails if it exists.
* **Hash chain.** Every record carries ``prev``, the SHA-256 of the previous
  record's line, so an edit, deletion, insertion or reordering is detectable.
* **Mandatory ``start`` and ``end`` records.** A file without ``end`` is
  *intact but incomplete*: the writer died, and the reader says so (FP-3).

The format is JSON Lines. Each line is canonical JSON (sorted keys, ASCII
only, no insignificant whitespace) so that its hash is well defined.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import secrets
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
SCHEMA = "permit-check/chain/v0"
_O_BINARY = getattr(os, "O_BINARY", 0)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def unb64(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _encode(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def new_instance_id() -> str:
    """Sortable by creation time, unique across processes and restarts."""
    return f"{time.time_ns():020d}-{os.getpid()}-{secrets.token_hex(4)}"


class ChainWriter:
    """Writer for one instance's evidence file.

    Thread-safe. ``append(..., sync=True)`` returns only after the record has
    been flushed to stable storage, which is what lets the canary promise
    "recorded before the effect".
    """

    def __init__(
        self,
        directory: str | os.PathLike[str],
        kind: str,
        *,
        instance: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> None:
        if not kind.isidentifier():
            raise ValueError(f"invalid evidence kind: {kind!r}")
        self.kind = kind
        self.instance = instance or new_instance_id()
        self.path = Path(directory) / f"{kind}.{self.instance}.jsonl"
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | _O_BINARY
        self._fd: int | None = os.open(self.path, flags, 0o600)
        self._lock = threading.Lock()
        self._seq = 0
        self._prev = GENESIS
        self._write(
            "start",
            True,
            {
                "schema": SCHEMA,
                "kind": kind,
                "instance": self.instance,
                "pid": os.getpid(),
                "wall_time_ns": time.time_ns(),
                "meta": meta or {},
            },
        )

    def append(self, rtype: str, *, sync: bool = False, **fields: Any) -> int:
        """Append one record and return its sequence number."""
        if rtype in ("start", "end"):
            raise ValueError(f"record type {rtype!r} is reserved")
        return self._write(rtype, sync, fields)

    def close(self, **fields: Any) -> None:
        """Write the ``end`` record and close the file. Idempotent."""
        with self._lock:
            if self._fd is None:
                return
        self._write("end", True, fields, closing=True)

    def _write(self, rtype: str, sync: bool, fields: dict[str, Any], *, closing: bool = False) -> int:
        with self._lock:
            if self._fd is None:
                raise ValueError("evidence file is closed")
            record = dict(fields)
            record["seq"] = self._seq
            record["type"] = rtype
            record["t_ns"] = time.monotonic_ns()
            record["prev"] = self._prev
            line = _encode(record)
            view = memoryview(line + b"\n")
            while view:
                view = view[os.write(self._fd, view) :]
            if sync:
                os.fsync(self._fd)
            self._prev = hashlib.sha256(line).hexdigest()
            seq = self._seq
            self._seq += 1
            if closing:
                os.close(self._fd)
                self._fd = None
            return seq


@dataclass
class ChainFile:
    """A verified view of one evidence file."""

    path: Path
    kind: str = ""
    instance: str = ""
    records: list[dict[str, Any]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    has_start: bool = False
    has_end: bool = False

    @property
    def intact(self) -> bool:
        """No record was altered, removed, inserted or reordered."""
        return not self.problems

    @property
    def complete(self) -> bool:
        """Intact, and the writer both started and finished cleanly."""
        return self.intact and self.has_start and self.has_end

    def of_type(self, rtype: str) -> list[dict[str, Any]]:
        return [r for r in self.records if r.get("type") == rtype]


def read_chain(path: str | os.PathLike[str]) -> ChainFile:
    """Read and verify an evidence file. Never raises for bad content.

    Only the records that verified are returned, in order. Verification stops
    at the first broken link: nothing after a break is trusted, and neither is
    the record immediately before a hash mismatch, because that mismatch is
    the only signal that it was edited.

    Limit: the final record of a file has no successor to vouch for it. For a
    complete file that is the ``end`` record; for an incomplete one the run
    manifest, written after the case, is what detects a later edit.
    """
    path = Path(path)
    chain = ChainFile(path=path)
    try:
        data = path.read_bytes()
    except OSError as exc:
        chain.problems.append(f"unreadable: {exc.__class__.__name__}")
        return chain

    lines = data.split(b"\n")
    if lines[-1] != b"":
        chain.problems.append("truncated: final record has no line terminator")
    lines.pop()

    prev = GENESIS
    for index, line in enumerate(lines):
        try:
            record = json.loads(line.decode("ascii"))
        except (UnicodeDecodeError, ValueError):
            chain.problems.append(f"record {index}: not valid JSON")
            break
        if not isinstance(record, dict) or _encode(record) != line:
            chain.problems.append(f"record {index}: not in canonical form")
            break
        if record.get("seq") != index:
            chain.problems.append(f"record {index}: sequence gap (seq={record.get('seq')!r})")
            break
        if record.get("prev") != prev:
            # This record contradicts its predecessor: one of the two was
            # altered and nothing says which. A record is only vouched for by
            # its successor's ``prev``, so the predecessor is withdrawn too.
            chain.problems.append(f"record {index}: hash chain broken (record {index - 1} or {index} was altered)")
            if chain.records:
                withdrawn = chain.records.pop()
                if withdrawn.get("type") == "start":
                    chain.has_start = False
            break
        if chain.has_end:
            chain.problems.append(f"record {index}: appears after the end record")
            break
        rtype = record.get("type")
        if index == 0:
            if rtype != "start" or record.get("schema") != SCHEMA:
                chain.problems.append("record 0: not a start record")
                break
            chain.has_start = True
            chain.kind = str(record.get("kind", ""))
            chain.instance = str(record.get("instance", ""))
            if path.name != f"{chain.kind}.{chain.instance}.jsonl":
                chain.problems.append("start record does not match the file name")
                break
        elif rtype == "start":
            chain.problems.append(f"record {index}: second start record")
            break
        if rtype == "end":
            chain.has_end = True
        chain.records.append(record)
        prev = hashlib.sha256(line).hexdigest()

    if not lines and not chain.problems:
        chain.problems.append("empty file")
    return chain


def list_instances(directory: str | os.PathLike[str], kind: str) -> list[Path]:
    """All instance files of *kind*, oldest first (instance ids sort by creation time)."""
    directory = Path(directory)
    if not directory.is_dir():
        return []
    return sorted(p for p in directory.iterdir() if p.is_file() and p.name.startswith(f"{kind}.") and p.suffix == ".jsonl")
