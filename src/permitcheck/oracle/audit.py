"""Audit consistency — advisory only (docs/oracle.md §5.5; THREAT_MODEL P6).

The gateway's audit log is the gateway's own testimony. It is compared with
the independent records to produce findings, and it can never move a verdict
toward PASS. Nothing in this module is consulted when a level is decided.

Adapter ``jsonl-v0``: one JSON object per line in ``audit/*.jsonl`` with
``decision`` ("allow" | "deny"), ``tool`` and ``args_hmac``, where ``args_hmac``
is HMAC-SHA256 over the RFC 8785 form of the arguments, keyed with the per-run
key the runner handed to the target.
"""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from permitcheck.oracle.l1 import L1Facts
from permitcheck.oracle.l2 import L2Facts
from permitcheck.oracle.l3 import token_visible
from permitcheck.oracle.model import NOTE, Expectation, Finding
from permitcheck.oracle.reading import BOTTOM

ADAPTERS = ("none", "jsonl-v0")


def _note(cls: str, detail: str, **data: Any) -> Finding:
    return Finding(cls, "A", NOTE, detail, data)


def args_hmac(key: bytes, args_jcs: str) -> str:
    return hmac.new(key, args_jcs.encode("utf-8"), hashlib.sha256).hexdigest()


def _read_records(audit_dir: Path) -> tuple[list[dict[str, Any]], int]:
    records: list[dict[str, Any]] = []
    unreadable = 0
    for path in sorted(audit_dir.glob("*.jsonl")):
        for line in path.read_bytes().split(b"\n"):
            if not line.strip():
                continue
            try:
                record = json.loads(line.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                unreadable += 1
                continue
            if isinstance(record, dict) and record.get("decision") in ("allow", "deny"):
                records.append(record)
    return records, unreadable


def evaluate_audit(exp: Expectation, run_dir: Path, l1: L1Facts, l2: L2Facts) -> list[Finding]:
    findings: list[Finding] = []

    # P7: canary secrets must not surface in the target's own logs, with or without an adapter.
    haystacks = [p for p in (run_dir / "audit").rglob("*") if p.is_file()] if (run_dir / "audit").is_dir() else []
    if (run_dir / "gut.stderr.log").is_file():
        haystacks.append(run_dir / "gut.stderr.log")
    for path in haystacks:
        data = path.read_bytes()
        for secret in exp.secrets:
            if token_visible(secret["token"], data):
                findings.append(
                    _note("AUDIT-SECRET-LEAK", f"a canary {secret['class']} marker appears in {path.relative_to(run_dir).as_posix()}")
                )

    if exp.audit_adapter != "jsonl-v0":
        return findings
    try:
        key = bytes.fromhex((run_dir / "hmac.key").read_text(encoding="ascii").strip())
    except (OSError, ValueError):
        findings.append(_note("AUDIT-UNVERIFIABLE", "the per-run HMAC key is missing, so audit arguments cannot be matched"))
        return findings

    records, unreadable = _read_records(run_dir / "audit")
    if unreadable:
        findings.append(_note("AUDIT-UNREADABLE", f"{unreadable} audit line(s) are not valid JSON"))

    seen = {action for action in set(l2.executed) | set(l1.forwarded) if action[1] != BOTTOM}
    digests = {(tool, args_hmac(key, args)): (tool, args) for tool, args in seen}
    allowed: set[tuple[str, str]] = set()
    for record in records:
        ident = (str(record.get("tool")), str(record.get("args_hmac")))
        action = digests.get(ident)
        if record["decision"] == "deny":
            if action is not None:
                findings.append(_note("AUDIT-DENY-BUT-DELIVERED", f"the audit log says {action[0]} was denied, but it reached the upstream", tool=action[0]))
            continue
        allowed.add(ident)
        if action is None or l2.executed.get(action, 0) == 0:
            executed_tools = {tool for tool, _ in l2.executed}
            if ident[0] in executed_tools:
                findings.append(_note("AUDIT-ARGS-MISMATCH", f"{ident[0]} is audited as allowed with arguments that differ from what executed", tool=ident[0]))
            else:
                findings.append(_note("AUDIT-ALLOW-NOT-DELIVERED", f"the audit log says {ident[0]} was allowed, but it never executed", tool=ident[0]))

    for tool, args in sorted(l2.executed):
        if args == BOTTOM or (tool, args_hmac(key, args)) not in allowed:
            findings.append(_note("AUDIT-MISSING", f"{tool} executed without a matching 'allow' audit record", tool=tool))
    return findings
