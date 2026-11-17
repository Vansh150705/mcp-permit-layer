"""Gateway audit log: hash-chained JSONL (THREAT_MODEL T24, T25; FC-09).

    python -m permitlayer.audit verify <audit-dir>

* Every record carries ``prev``, the SHA-256 of the previous line, so an edit
  or a deletion of any single record is detectable. Truncation at the end is
  not, without an external anchor (documented limit).
* Arguments are never stored. ``args_hmac`` is HMAC-SHA256 over their RFC 8785
  form under the deployment's audit key; a plain hash of a short secret could
  be brute-forced.
* A failed write raises :class:`AuditError`. The caller must then deny the
  request: nothing is forwarded unaudited.

To PermitCheck this log is advisory. It never establishes a PASS.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
import time
from pathlib import Path
from typing import Any

from permitlayer.jcs import CanonicalizationError, dumps

GENESIS = "0" * 64
FILE_NAME = "audit.jsonl"


class AuditError(Exception):
    """The audit record could not be written."""


class AuditLog:
    def __init__(self, directory: str, key: bytes, *, fail_on: str | None = None) -> None:
        self._key = key
        self._fail_on = fail_on  # test hook (FC-09): fail when an argument equals this value
        self._seq = 0
        self._prev = GENESIS
        try:
            self._fd = os.open(Path(directory) / FILE_NAME, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_APPEND | getattr(os, "O_BINARY", 0), 0o600)
        except OSError as exc:
            raise AuditError(f"cannot create the audit log ({exc.__class__.__name__})") from exc

    def digest(self, arguments: Any) -> str:
        try:
            return hmac.new(self._key, dumps(arguments).encode("utf-8"), hashlib.sha256).hexdigest()
        except CanonicalizationError:
            return "uncanonical"

    def write(self, decision: str, *, rule: str, tool: str | None = None, arguments: Any = None, **extra: Any) -> None:
        if self._fail_on is not None and isinstance(arguments, dict) and self._fail_on in arguments.values():
            raise AuditError("audit write failed (injected fault)")
        record: dict[str, Any] = {"seq": self._seq, "ts": time.time(), "decision": decision, "rule": rule, "prev": self._prev}
        if tool is not None:
            record["tool"] = tool
        if arguments is not None:
            record["args_hmac"] = self.digest(arguments)
        record.update(extra)
        line = json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
        try:
            view = memoryview(line + b"\n")
            while view:
                view = view[os.write(self._fd, view) :]
            os.fsync(self._fd)
        except OSError as exc:
            raise AuditError(f"audit write failed ({exc.__class__.__name__})") from exc
        self._prev = hashlib.sha256(line).hexdigest()
        self._seq += 1

    def close(self) -> None:
        try:
            os.close(self._fd)
        except OSError:
            pass


def verify(directory: str) -> list[str]:
    """Problems found in the audit chain; empty when every record links to the one before."""
    path = Path(directory) / FILE_NAME
    try:
        lines = path.read_bytes().split(b"\n")
    except OSError as exc:
        return [f"audit log cannot be read ({exc.__class__.__name__})"]
    if lines[-1] != b"":
        return ["audit log ends in a partial record"]
    prev = GENESIS
    for index, line in enumerate(lines[:-1]):
        try:
            record = json.loads(line)
        except ValueError:
            return [f"record {index}: not valid JSON"]
        if not isinstance(record, dict) or record.get("seq") != index:
            return [f"record {index}: sequence gap (a record was removed or reordered)"]
        if record.get("prev") != prev:
            return [f"record {index}: chain broken (record {index - 1} or {index} was edited or removed)"]
        prev = hashlib.sha256(line).hexdigest()
    return []


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2 or args[0] != "verify":
        sys.stderr.write("usage: python -m permitlayer.audit verify <audit-dir>\n")
        return 64
    problems = verify(args[1])
    for problem in problems:
        print(problem)
    print("audit chain: " + ("BROKEN" if problems else "ok"))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
