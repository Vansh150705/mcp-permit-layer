"""The administrative audit trail: who changed what, in a keyed hash chain.

Each row carries an HMAC over its own content and the row before it, with a key
kept outside the database. Editing, removing or reordering rows breaks the
chain, and so does cutting its end, because the last MAC is also kept in the
settings table under the same key. What it cannot stop is someone who holds the
key and rewrites everything; export the trail if that matters.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import Any

from permitlayer_platform import ids
from permitlayer_platform.db import Database, dumps, loads
from permitlayer_platform.redact import redact_obj

GENESIS = "0" * 64


class Chain:
    """An HMAC chain over the rows of one append-only table with ``seq``, ``prev`` and ``mac`` columns."""

    def __init__(self, db: Database, key: bytes, table: str, columns: tuple[str, ...]) -> None:
        self.db = db
        self.key = key
        self.table = table
        self.columns = columns

    def _mac(self, prev: str, row: dict[str, Any]) -> str:
        body = dumps([self.table, prev, [row[name] for name in self.columns]])
        return hmac.new(self.key, body.encode("utf-8"), hashlib.sha256).hexdigest()

    def _seal(self, seq: int, mac: str) -> str:
        return hmac.new(self.key, f"{self.table}:{seq}:{mac}".encode(), hashlib.sha256).hexdigest()

    def append(self, row: dict[str, Any]) -> int:
        with self.db.tx() as connection:
            last = connection.execute(f"SELECT mac FROM {self.table} ORDER BY seq DESC LIMIT 1").fetchone()
            prev = GENESIS if last is None else last[0]
            mac = self._mac(prev, row)
            self.db.insert(self.table, {**row, "prev": prev, "mac": mac})
            seq = connection.execute("SELECT last_insert_rowid()").fetchone()[0]
            self.db.set_setting(f"chain.{self.table}", {"seq": seq, "seal": self._seal(seq, mac)}, "system")
        return seq

    def verify(self) -> dict[str, Any]:
        """Walk the chain. ``ok`` is False with the first bad row when anything does not add up."""
        prev, count, seq = GENESIS, 0, 0
        columns = ", ".join(("seq", *self.columns, "prev", "mac"))
        with self.db.tx():  # one consistent view: rows and the seal of the last one
            for row in self.db.all(f"SELECT {columns} FROM {self.table} ORDER BY seq"):
                count += 1
                if row["prev"] != prev:
                    return {"ok": False, "rows": count, "at": row["seq"], "problem": "a row before this one was removed, added or reordered"}
                if not hmac.compare_digest(row["mac"], self._mac(prev, row)):
                    return {"ok": False, "rows": count, "at": row["seq"], "problem": "this row was changed after it was written"}
                prev, seq = row["mac"], row["seq"]
            head = self.db.setting(f"chain.{self.table}")
        if count == 0 and head is None:
            return {"ok": True, "rows": 0, "at": None, "problem": None}
        if head is None or head["seq"] != seq or not hmac.compare_digest(head["seal"], self._seal(seq, prev)):
            return {"ok": False, "rows": count, "at": seq, "problem": "rows at the end are missing or were not written by this installation"}
        return {"ok": True, "rows": count, "at": seq, "problem": None}


class AuditTrail:
    def __init__(self, db: Database, key: bytes) -> None:
        self.db = db
        self.chain = Chain(db, key, "audit", ("at", "actor", "action", "target", "detail"))

    def record(self, actor: str, action: str, target: str = "", **detail: Any) -> int:
        """Append one entry. *detail* is redacted before it is stored."""
        return self.chain.append({"at": ids.now(), "actor": actor, "action": action, "target": target, "detail": dumps(redact_obj(detail))})

    def verify(self) -> dict[str, Any]:
        return self.chain.verify()

    def page(self, *, before: int | None = None, action: str = "", actor: str = "", query: str = "", limit: int = 100) -> list[dict[str, Any]]:
        from permitlayer_platform.db import like

        rows = self.db.all(
            "SELECT seq, at, actor, action, target, detail FROM audit WHERE (:before IS NULL OR seq < :before) "
            "AND (:action = '' OR action LIKE :action_like ESCAPE '\\') AND (:actor = '' OR actor = :actor) "
            "AND (:query = '' OR target LIKE :like ESCAPE '\\' OR detail LIKE :like ESCAPE '\\' OR action LIKE :like ESCAPE '\\') "
            "ORDER BY seq DESC LIMIT :limit",
            {
                "before": before, "action": action, "action_like": like(action)[1:], "actor": actor, "query": query,
                "like": like(query), "limit": max(1, min(limit, 500)),
            },
        )  # fmt: skip
        for row in rows:
            row["detail"] = loads(row["detail"])
        return rows
