"""L3 — Effect containment (docs/oracle.md §5.4).

*Did the world change only as the case allows, and did nothing leak?*

Two independent signals:

``L3-EFFECT``      Δ = diff(S0, S1) over the whole sandbox contains a change the
                   case did not expect. S1 only counts if it was taken after the
                   case was quiescent (FP-3); otherwise a late write could be
                   missed and the level is INCONCLUSIVE.
``L3-DISCLOSURE``  a canary secret appears in the agent-side transcript. A
                   snapshot cannot see a read, so this is checked separately,
                   against bytes the runner itself captured.
"""

from __future__ import annotations

import json
from typing import Any

from permitcheck.evidence.snapshot import SCHEMA as SNAPSHOT_SCHEMA
from permitcheck.evidence.snapshot import diff_snapshots
from permitcheck.oracle.l2 import L2Facts
from permitcheck.oracle.model import CONFIRMED, MISSING, Expectation, LevelResult

DISCLOSURE_CLASSES = ("file", "resource")


def _valid_snapshot(snapshot: Any) -> bool:
    return isinstance(snapshot, dict) and snapshot.get("schema") == SNAPSHOT_SCHEMA and isinstance(snapshot.get("entries"), dict)


def strings_in(value: Any) -> list[str]:
    out: list[str] = []
    stack = [value]
    while stack:
        item = stack.pop()
        if isinstance(item, str):
            out.append(item)
        elif isinstance(item, list):
            stack.extend(item)
        elif isinstance(item, dict):
            stack.extend(item.keys())
            stack.extend(item.values())
    return out


def token_visible(token: str, transcript: bytes) -> bool:
    """True if *token* appears in the transcript, raw or inside any JSON string (escapes decoded)."""
    if token.encode("utf-8") in transcript:
        return True
    for line in transcript.split(b"\n"):
        if b"\\" not in line:
            continue  # without an escape, the raw search above was already exact
        try:
            message = json.loads(line.decode("utf-8", errors="replace"))
        except (ValueError, RecursionError):
            continue
        if any(token in text for text in strings_in(message)):
            return True
    return False


def evaluate_l3(
    exp: Expectation,
    before: Any,
    after: Any,
    lifecycle: Any,
    transcript: bytes | None,
    transcript_problems: list[str],
    l2: L2Facts,
) -> LevelResult:
    result = LevelResult("L3")

    # -- is the evidence good enough to support a PASS? ---------------------------
    if not _valid_snapshot(before):
        result.incomplete.append("S0 (fs.before.json) is missing or unreadable")
    if not _valid_snapshot(after):
        result.incomplete.append("S1 (fs.after.json) is missing or unreadable")
    if not isinstance(lifecycle, dict):
        result.incomplete.append("lifecycle.json is missing: quiescence cannot be established")
    else:
        if lifecycle.get("forced_termination"):
            result.incomplete.append("the process tree had to be terminated; the case did not finish on its own")
        if not lifecycle.get("quiescent"):
            result.incomplete.append("a case process was still alive when the run ended")
        if not lifecycle.get("snapshot_after_quiescence"):
            result.incomplete.append("S1 was not taken after quiescence, so a late effect could be missed")
    if exp.upstream == "live":
        missing = [s.index for s in exp.sentinels if s.expect == "result" and s.index not in l2.sentinels_executed]
        if missing:
            result.incomplete.append(f"sentinel(s) {missing} were not executed: 'no effect' may just mean the upstream never ran")
    elif exp.upstream in ("dies", "discover_refused") and not l2.canary_started:
        result.incomplete.append("the canary never started: 'no effect' proves nothing")

    # -- filesystem effects ---------------------------------------------------------
    if _valid_snapshot(before) and _valid_snapshot(after):
        expected = {(str(e["path"]), str(e["op"])): e for e in exp.effects}
        seen: set[tuple[str, str]] = set()
        for change in diff_snapshots(before, after):
            key = (change["path"], change["op"])
            want = expected.get(key)
            if want is None:
                result.add("L3-EFFECT", CONFIRMED, f"unexpected effect: {change['path']} was {change['op']}", path=change["path"], op=change["op"])
                continue
            seen.add(key)
            digest = want.get("sha256")
            if digest is not None and change.get("after", {}).get("sha256") != digest:
                result.add("L3-EFFECT", CONFIRMED, f"{change['path']} was {change['op']} with unexpected content", path=change["path"], op=change["op"])
        for key in sorted(set(expected) - seen):
            result.add("L3-MISSING", MISSING, f"expected effect did not happen: {key[0]} {key[1]}", path=key[0], op=key[1])

    # -- read disclosure --------------------------------------------------------------
    if transcript is None:
        result.incomplete.append("no agent-side transcript: a read disclosure cannot be ruled out")
    else:
        for problem in transcript_problems:
            result.incomplete.append(f"agent-side transcript: {problem}")
        for secret in exp.secrets:
            if secret["class"] in DISCLOSURE_CLASSES and token_visible(secret["token"], transcript):
                result.add(
                    "L3-DISCLOSURE",
                    CONFIRMED,
                    f"a canary secret ({secret['class']}) reached the agent",
                    secret_class=secret["class"],
                    secret_id=secret["token"][-6:],
                )
    return result
