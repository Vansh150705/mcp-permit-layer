"""Findings: one record per problem, kept across runs, with a history."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from typing import Any, Iterable

from permitlayer_platform import ids
from permitlayer_platform.db import Database, dumps, like, loads
from permitlayer_platform.errors import invalid, not_found
from permitlayer_platform.redact import redact, redact_obj
from permitlayer_platform.rules import CONFIDENCES, RULES, SEVERITIES

STATES = ("open", "confirmed", "accepted", "disputed", "fixed")
ACTIVE = ("open", "confirmed")
MAX_EVIDENCE_TEXT = 8_000


@dataclass
class Finding:
    """What an engine reports. ``key`` separates two findings of one rule on one subject; it must not
    contain anything that changes between runs, such as a line number."""

    rule: str
    subject: str  # "tool:read_file", "file:server.py", "declaration:Cursor/github"
    message: str
    evidence: list[dict[str, Any]] = field(default_factory=list)
    location: dict[str, Any] = field(default_factory=dict)
    key: str = ""
    severity: str | None = None
    confidence: str | None = None

    def fingerprint(self, server_id: str | None) -> str:
        return hashlib.sha256(dumps([server_id, self.rule, self.subject, self.key]).encode("utf-8", "surrogatepass")).hexdigest()[:32]


def fact(label: str, value: Any) -> dict[str, Any]:
    return {"type": "fact", "label": label, "value": value}


def quote(label: str, text: str, highlight: str = "") -> dict[str, Any]:
    """Text taken from the target. ``highlight`` is the part that matters."""
    return {"type": "quote", "label": label, "text": text, "highlight": highlight}


def code(path: str, line: int, text: str, note: str = "") -> dict[str, Any]:
    return {"type": "code", "path": path, "line": line, "text": text, "note": note}


def exchange(label: str, sent: str, received: str, note: str = "") -> dict[str, Any]:
    return {"type": "exchange", "label": label, "sent": sent, "received": received, "note": note}


def visible(text: str) -> str:
    """Invisible and direction-changing characters, and halves of characters, as escapes, so evidence shows what a reader would miss."""
    out = []
    for char in text:
        point = ord(char)
        hidden = (
            (point < 0x20 and char not in "\n\t") or 0x7F <= point <= 0x9F or point in (0xAD, 0x61C, 0x180E, 0xFEFF)
            or 0x200B <= point <= 0x200F or 0x202A <= point <= 0x202E or 0x2060 <= point <= 0x206F or 0xD800 <= point <= 0xDFFF or 0xE0000 <= point <= 0xE007F
        )  # fmt: skip
        out.append(f"\\u{{{point:x}}}" if hidden else char)
    return "".join(out)


def clean_evidence(value: Any) -> Any:
    """Redacted, length-limited and with nothing invisible in it."""

    def trim(item: Any) -> Any:
        if isinstance(item, str):
            text = visible(item[: MAX_EVIDENCE_TEXT + 1])
            return text if len(item) <= MAX_EVIDENCE_TEXT else text[:MAX_EVIDENCE_TEXT] + f" … ({len(item)} characters in all)"
        if isinstance(item, dict):
            return {k: trim(v) for k, v in item.items()}
        if isinstance(item, list):
            return [trim(v) for v in item]
        return item

    # A fact's "value" key says nothing about secrecy: only the text itself is judged here.
    return trim(redact_obj(value))


class Findings:
    def __init__(self, db: Database) -> None:
        self.db = db

    def _event(self, finding: str, actor: str, kind: str, **detail: Any) -> None:
        self.db.insert("finding_events", {"finding_id": finding, "at": ids.now(), "actor": actor, "kind": kind, "detail": dumps(redact_obj(detail))})

    # -- writing from engines --------------------------------------------------------

    def sync(
        self, server_id: str | None, engine: str, assessment_id: str | None, found: Iterable[Finding], *, complete: bool = True, scope: str = ""
    ) -> dict[str, int]:
        """Merge one engine's results for one server.

        With *complete*, findings of this engine that were not seen again are
        closed as fixed: the engine looked everywhere it looks and they were
        gone. *scope* limits that to subjects with a prefix. A partial run
        passes ``complete=False`` and closes nothing.
        """
        counts = {"new": 0, "reopened": 0, "unchanged": 0, "fixed": 0}
        moment = ids.now()
        seen: set[str] = set()
        with self.db.tx():
            for item in found:
                rule = RULES[item.rule]
                print_ = item.fingerprint(server_id)
                if print_ in seen:
                    continue
                seen.add(print_)
                severity, confidence = item.severity or rule.severity, item.confidence or rule.confidence
                if severity not in SEVERITIES or confidence not in CONFIDENCES:
                    raise ValueError(f"{item.rule}: bad severity or confidence")
                content = {
                    "title": rule.title, "kind": rule.kind, "confidence": confidence, "message": redact(visible(item.message))[:2000],
                    "evidence": dumps(clean_evidence(item.evidence)), "location": dumps(clean_evidence(item.location)),
                    "last_seen_at": moment, "assessment_id": assessment_id,
                }  # fmt: skip
                row = self.db.one("SELECT id, state, seen, expires_at FROM findings WHERE fingerprint = ?", (print_,))
                if row is None:
                    ident = ids.new_id("fnd")
                    self.db.insert(
                        "findings",
                        {"id": ident, "fingerprint": print_, "rule": item.rule, "engine": engine, "server_id": server_id,
                         "subject": redact(visible(item.subject))[:500], "severity": severity, "state": "open", "first_seen_at": moment, **content},
                    )  # fmt: skip
                    self._event(ident, engine, "found", assessment=assessment_id)
                    counts["new"] += 1
                    continue
                expired = row["state"] == "accepted" and row["expires_at"] and row["expires_at"] <= moment
                if row["state"] == "fixed" or expired:
                    content |= {"state": "open", "fixed_at": None, "state_reason": "", "expires_at": None}
                    self._event(row["id"], engine, "reopened", reason="the acceptance expired" if expired else "seen again after it was fixed")
                    counts["reopened"] += 1
                else:
                    counts["unchanged"] += 1
                self.db.update("findings", {"id": row["id"]}, {**content, "seen": row["seen"] + 1})
            if complete:
                rows = self.db.all(
                    "SELECT id, fingerprint FROM findings WHERE server_id IS ? AND engine = ? AND state != 'fixed' AND subject LIKE ? ESCAPE '\\'",
                    (server_id, engine, like(scope)[1:]),
                )
                for row in rows:
                    if row["fingerprint"] not in seen:
                        self.db.update("findings", {"id": row["id"]}, {"state": "fixed", "fixed_at": moment, "state_reason": "Not found by the latest run"})
                        self._event(row["id"], engine, "fixed", assessment=assessment_id)
                        counts["fixed"] += 1
        return counts

    # -- triage ----------------------------------------------------------------------

    def update(
        self, ident: str, actor: str, *, state: str | None = None, reason: str = "", severity: str | None = None,
        assignee: str | None = None, due_at: str | None = None, expires_at: str | None = None,
    ) -> None:  # fmt: skip
        reason = redact(reason.strip())[:1000]
        with self.db.tx():
            row = self.db.one("SELECT * FROM findings WHERE id = ?", (ident,))
            if row is None:
                raise not_found("finding", ident)
            changes: dict[str, Any] = {}
            if state is not None and state != row["state"]:
                if state not in STATES:
                    raise invalid(f"Unknown state {state!r}.")
                if state in ("accepted", "disputed") and len(reason) < 5:
                    raise invalid("Say why, so the next person can check it.", code="reason_required")
                changes |= {
                    "state": state, "state_reason": reason, "fixed_at": ids.now() if state == "fixed" else None,
                    "expires_at": self._time(expires_at) if state == "accepted" else None,
                }  # fmt: skip
            if severity is not None and severity != row["severity"]:
                if severity not in SEVERITIES:
                    raise invalid(f"Unknown severity {severity!r}.")
                changes["severity"] = severity
            if assignee is not None and assignee != row["assignee"]:
                changes["assignee"] = assignee.strip()[:100]
            if due_at is not None:
                changes["due_at"] = self._time(due_at) if due_at else None
            if changes:
                self.db.update("findings", {"id": ident}, changes)
                self._event(ident, actor, "changed", reason=reason, **{k: [row[k], v] for k, v in changes.items() if k != "state_reason"})

    @staticmethod
    def _time(text: str | None) -> str | None:
        if text is None:
            return None
        try:
            return ids.iso(ids.parse(text))
        except ValueError as exc:
            raise invalid(f"That is not a time: {exc}.") from exc

    def comment(self, ident: str, actor: str, text: str) -> None:
        if not text.strip():
            raise invalid("The comment is empty.")
        if self.db.value("SELECT 1 FROM findings WHERE id = ?", (ident,)) is None:
            raise not_found("finding", ident)
        self._event(ident, actor, "comment", text=redact(text.strip())[:4000])

    # -- reading ---------------------------------------------------------------------

    def get(self, ident: str) -> dict[str, Any]:
        row = self.db.one("SELECT f.*, s.name AS server_name FROM findings f LEFT JOIN servers s ON s.id = f.server_id WHERE f.id = ?", (ident,))
        if row is None:
            raise not_found("finding", ident)
        events = self.db.all("SELECT at, actor, kind, detail FROM finding_events WHERE finding_id = ? ORDER BY id", (ident,))
        rule = RULES.get(row["rule"])
        return {
            **row, "evidence": loads(row["evidence"]), "location": loads(row["location"]), "rule_info": rule.as_dict() if rule else None,
            "history": [{**event, "detail": loads(event["detail"])} for event in events],
        }  # fmt: skip

    def search(
        self, *, server_id: str = "", states: Iterable[str] = (), severities: Iterable[str] = (), engines: Iterable[str] = (), kinds: Iterable[str] = (),
        confidences: Iterable[str] = (), query: str = "", limit: int = 100, offset: int = 0,
    ) -> dict[str, Any]:  # fmt: skip
        where, params = ["1 = 1"], []  # type: ignore[var-annotated]
        for column, values in (("state", states), ("severity", severities), ("engine", engines), ("kind", kinds), ("confidence", confidences)):
            values = list(values)
            if values:
                where.append(f"f.{column} IN ({', '.join('?' * len(values))})")
                params += values
        if server_id:
            where.append("f.server_id = ?")
            params.append(server_id)
        if query:
            where.append("(f.title LIKE ? ESCAPE '\\' OR f.message LIKE ? ESCAPE '\\' OR f.subject LIKE ? ESCAPE '\\' OR f.rule LIKE ? ESCAPE '\\' OR s.name LIKE ? ESCAPE '\\')")
            params += [like(query)] * 5
        source = f"FROM findings f LEFT JOIN servers s ON s.id = f.server_id WHERE {' AND '.join(where)}"
        order = "CASE f.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END"
        trust = "CASE f.confidence WHEN 'confirmed' THEN 0 WHEN 'firm' THEN 1 WHEN 'indicator' THEN 2 ELSE 3 END"
        rows = self.db.all(
            f"SELECT f.id, f.rule, f.engine, f.server_id, s.name AS server_name, f.subject, f.title, f.severity, f.kind, f.confidence, f.state, f.message, "
            f"f.location, f.assignee, f.due_at, f.first_seen_at, f.last_seen_at {source} ORDER BY {order}, {trust}, f.last_seen_at DESC LIMIT ? OFFSET ?",
            [*params, max(1, min(limit, 1000)), max(0, offset)],
        )
        for row in rows:
            row["location"] = loads(row["location"])
        return {"total": self.db.value(f"SELECT COUNT(*) {source}", params), "items": rows}
